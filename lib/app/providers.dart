import 'dart:async';
import 'dart:io';

import 'package:dio/dio.dart' show CancelToken, DioException, DioExceptionType;
import 'package:flutter/foundation.dart' show protected;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:uuid/uuid.dart';

import '../data/services/auto_select_service.dart';
import '../data/services/core_downloader_service.dart';
import '../data/services/device_identity_service.dart';
import '../data/services/ip_check_service.dart';
import '../data/services/leak_check_service.dart';
import '../data/services/local_crash_logger.dart';
import '../data/services/protected_profile_codec.dart';
import '../data/services/real_delay_service.dart';
import '../data/services/routing_rules_codec.dart';
import '../data/services/ruleset_service.dart';
import '../data/services/speed_test_service.dart';
import '../data/services/subscription_service.dart';
import '../data/services/warp_service.dart';
import '../data/storage/tros_storage.dart';
import '../domain/models/app_settings.dart';
import '../domain/models/auto_select_config.dart';
import '../domain/models/chain_config.dart';
import '../domain/models/connection_state.dart';
import '../domain/models/core_selection_engine.dart';
import '../domain/models/dns_config.dart';
import '../domain/models/inbounds_config.dart';
import '../domain/models/log_entry.dart';
import '../domain/models/routing_rule.dart';
import '../domain/models/server_profile.dart';
import '../domain/models/subscription.dart';
import '../domain/models/tls_tricks_config.dart';
import '../domain/models/vpn_core_type.dart';
import '../domain/models/vpn_protocol.dart';
import '../domain/models/xray_tun_plan.dart';
import '../engine/contracts/core_adapter.dart';
import '../engine/orchestrator/core_orchestrator.dart';
import '../engine/platform/windows/windows_autostart.dart';
import '../engine/platform/windows/windows_service_client.dart';
import '../engine/telemetry/core_telemetry_client.dart';
import 'windows_setup.dart';

// An installer restart restores the previous session without changing autoConnect.
final resumeAfterUpdateProvider = Provider<bool?>((_) => null);

/// Only the log view and connection inspector display the live connection
/// list. Riverpod shares one subscription until the last view is closed.
final connectionDetailsProvider = Provider.autoDispose<void>((ref) {
  final telemetry = ref.watch(trosProvider.notifier)._telemetry;
  telemetry.setConnectionsVisible(true);
  ref.onDispose(() => telemetry.setConnectionsVisible(false));
});

class TrosAppState {
  const TrosAppState({
    this.initialized = false,
    this.setupGate = SetupGate.ready,
    this.settingUp = false,
    this.serviceRegistered = false,
    this.settings = const AppSettings(),
    this.profiles = const [],
    this.subscriptions = const [],
    this.rules = const [],
    this.selectedProfileId,
    this.runtime = const VpnRuntimeState(),
    this.logs = const [],
    this.coreBinaries = const [],
    this.coresDirectory = '',
    this.ruleSets = const RuleSetPaths(),
    this.serviceStatus = const TrosServiceStatus(),
    this.isManagingService = false,
    this.downloadingCore,
    this.externalIp,
    this.isCheckingIp = false,
    this.isTestingLatency = false,
    this.isTestingSpeed = false,
    this.activeSpeedTest = const ActiveSpeedTestState(),
    this.isUpdatingSubscription = false,
    this.isUpdatingRuleSets = false,
    this.warpAccount,
    this.isRegisteringWarp = false,
    this.firewallCheck,
    this.isCheckingFirewall = false,
    this.uiVisible = true,
  });

  final bool initialized;
  final SetupGate setupGate;
  final bool settingUp;
  final bool serviceRegistered;
  bool get canUseInstalled =>
      setupPlan.ready &&
      (!settings.killSwitch || !settings.killSwitchFirewallBlock ||
          serviceStatus.hasWfpFilters);

  bool get setupPending => setupGate == SetupGate.skipped &&
      !setupPlan.xrayBlocked && !canUseInstalled;

  bool needsWintunFor(VpnCoreType core) =>
      settings.effectiveForCore.connectionMode == ConnectionMode.tun &&
      (core == VpnCoreType.mihomo ||
          (core == VpnCoreType.xray && setupPlan.nativeXray)) &&
      coreBinaries.any((b) => b.coreType == core &&
          (core != VpnCoreType.xray || XrayTunPlan.supportedVersion(b.versionText)) &&
          b.missingWintun && b.versionText != null && b.isInstalled &&
          p.windows.equals(p.windows.dirname(b.resolvedPath!),
              CoreOrchestrator.trustedServiceCoresDirectory()));

  bool get connectionAllowed =>
      initialized && !settingUp &&
      (setupGate == SetupGate.ready ||
          (setupGate == SetupGate.skipped && (canUseInstalled || setupPlan.xrayBlocked)));

  WindowsSetupPlan get setupPlan {
    final tun = settings.effectiveForCore.connectionMode == ConnectionMode.tun;
    final profile = selectedProfile;
    final selection = profile == null ? null : _resolveProfile(profile);
    final plan = selection?.plan;
    final native = plan?.native == true;
    return WindowsSetupPlan(
      tun: tun,
      resolution: selection?.resolution,
      nativeXray: native,
      xrayBlocked: plan?.blocked == true,
      registered: serviceRegistered,
      installed: {
        if (serviceRegistered && serviceStatus.reachable && serviceStatus.elevated &&
            serviceStatus.version.isNotEmpty &&
            (!(native || settings.killSwitch && settings.killSwitchFirewallBlock) ||
                serviceStatus.supportsNativeXrayTun) &&
            (!native || !settings.effectiveForCore.isLocalProxyActive ||
                serviceStatus.supportsNativePorts))
          SetupPart.service,
        for (final binary in coreBinaries)
          if (binary.isInstalled && binary.versionText != null &&
              (!native || binary.coreType != VpnCoreType.xray || binary.readyForNativeXray) &&
              (!(tun || binary.coreType == VpnCoreType.amneziaWg) ||
                  binary.readyForService))
            SetupPart.forEngine(binary.coreType),
      },
    );
  }

  XrayTunPlan? get selectedXrayPlan {
    final profile = selectedProfile;
    return profile == null ? null : _resolveProfile(profile).plan;
  }

  final AppSettings settings;
  final List<ServerProfile> profiles;
  final List<Subscription> subscriptions;
  final List<RoutingRule> rules;
  final String? selectedProfileId;
  final VpnRuntimeState runtime;
  final List<LogEntry> logs;
  final List<CoreBinaryStatus> coreBinaries;
  final String coresDirectory;
  final RuleSetPaths ruleSets;
  final TrosServiceStatus serviceStatus;
  final bool isManagingService;
  final VpnCoreType? downloadingCore;
  final ExternalIpInfo? externalIp;
  final bool isCheckingIp;
  final bool isTestingLatency;
  final bool isTestingSpeed;
  final ActiveSpeedTestState activeSpeedTest;
  final bool isUpdatingSubscription;
  final bool isUpdatingRuleSets;
  final WarpAccount? warpAccount;
  final bool isRegisteringWarp;
  final FirewallCheckSnapshot? firewallCheck;
  final bool isCheckingFirewall;
  final bool uiVisible;

  ServerProfile? get selectedProfile {
    if (profiles.isEmpty) return null;
    if (selectedProfileId == null) return profiles.first;
    return profiles.where((p) => p.id == selectedProfileId).firstOrNull ??
        profiles.first;
  }

  /// Profile currently carrying traffic (updates live when Auto Select
  /// switches nodes over Clash API), falling back to [selectedProfile].
  ServerProfile? get activeDisplayProfile {
    if (runtime.phase.isActive && runtime.activeProfileId != null) {
      final live =
          profiles.where((p) => p.id == runtime.activeProfileId).firstOrNull;
      if (live != null) return live;
    }
    return selectedProfile;
  }

  Set<VpnCoreType> get installedCoreSet => coreBinaries
      .where((b) => b.isInstalled)
      .map((b) => b.coreType)
      .toSet();

  /// Deterministic, zero-I/O core resolution for [profile] matching the exact
  /// Chain, Auto-select pool, and installed-binary context used at connect time.
  CoreResolution resolveCoreFor(
    ServerProfile profile, {
    bool includeAutoSelectPool = true,
  }) => _resolveProfile(profile, includeAutoSelectPool: includeAutoSelectPool).resolution;

  ({CoreResolution resolution, XrayTunPlan? plan}) _resolveProfile(
    ServerProfile profile, {
    bool includeAutoSelectPool = true,
  }) {
    final installed = coreBinaries.isEmpty ? null : installedCoreSet;
    final chain = ChainResolver.resolveForCoreSelection(
      mainProfile: profile,
      settings: settings,
      allProfiles: profiles,
      warpAccount: warpAccount,
    );
    var pool = includeAutoSelectPool
        ? AutoSelectPoolResolver.resolve(
            anchorProfile: profile,
            allProfiles: profiles,
            settings: settings,
            rules: rules,
            installedCores: installed ??
                const {
                  VpnCoreType.singBox,
                  VpnCoreType.xray,
                  VpnCoreType.mihomo,
                  VpnCoreType.amneziaWg,
                },
            chain: chain,
            warpAccount: warpAccount,
          )
        : null;
    final initial = AutoSelectPoolResolver.nativeInitial(profile, settings, pool);
    if (initial != null) {
      profile = initial;
      pool = null;
    }
    final resolution = CoreSelectionEngine.resolve(
      profile: profile,
      settings: settings,
      rules: rules,
      chain: chain,
      installedCores: installed,
      multiNodeAutoSelect: pool != null && pool.isMultiNode,
      // The resolver already filtered out incompatible Spread candidates.
      hasSpreadCandidatesForMihomo: pool == null || pool.resolvedCore == VpnCoreType.mihomo,
    );
    final effective = settings.effectiveForCore;
    final plan = settings.strictPrivacy || resolution.primaryCore == VpnCoreType.xray &&
            effective.connectionMode == ConnectionMode.tun
        ? XrayTunPlan.resolve(
            core: resolution.primaryCore, profile: profile, settings: effective,
            rules: settings.effectiveRulesForCore(rules),
            hasChainOrPool: pool?.isMultiNode == true || chain.isNotEmpty,
            chain: chain, hasPool: pool?.isMultiNode == true,
            nativeInstalled: serviceStatus.supportsNativeXrayTun &&
                coreBinaries.any((b) => b.readyForNativeXray),
          )
        : null;
    return (resolution: resolution, plan: plan);
  }

  TrosAppState copyWith({
    bool? initialized,
    SetupGate? setupGate,
    bool? settingUp,
    bool? serviceRegistered,
    AppSettings? settings,
    List<ServerProfile>? profiles,
    List<Subscription>? subscriptions,
    List<RoutingRule>? rules,
    String? selectedProfileId,
    bool clearSelectedProfile = false,
    VpnRuntimeState? runtime,
    List<LogEntry>? logs,
    List<CoreBinaryStatus>? coreBinaries,
    String? coresDirectory,
    RuleSetPaths? ruleSets,
    TrosServiceStatus? serviceStatus,
    bool? isManagingService,
    VpnCoreType? downloadingCore,
    bool clearDownloadingCore = false,
    ExternalIpInfo? externalIp,
    bool clearExternalIp = false,
    bool? isCheckingIp,
    bool? isTestingLatency,
    bool? isTestingSpeed,
    ActiveSpeedTestState? activeSpeedTest,
    bool? isUpdatingSubscription,
    bool? isUpdatingRuleSets,
    WarpAccount? warpAccount,
    bool clearWarpAccount = false,
    bool? isRegisteringWarp,
    FirewallCheckSnapshot? firewallCheck,
    bool? isCheckingFirewall,
    bool? uiVisible,
  }) {
    final sessionChanged =
        runtime != null && runtime.sessionKey != this.runtime.sessionKey;
    return TrosAppState(
      initialized: initialized ?? this.initialized,
      setupGate: setupGate ?? this.setupGate,
      settingUp: settingUp ?? this.settingUp,
      serviceRegistered: serviceRegistered ?? this.serviceRegistered,
      settings: settings ?? this.settings,
      profiles: profiles ?? this.profiles,
      subscriptions: subscriptions ?? this.subscriptions,
      rules: rules ?? this.rules,
      selectedProfileId: clearSelectedProfile
          ? null
          : (selectedProfileId ?? this.selectedProfileId),
      runtime: runtime ?? this.runtime,
      logs: logs ?? this.logs,
      coreBinaries: coreBinaries ?? this.coreBinaries,
      coresDirectory: coresDirectory ?? this.coresDirectory,
      ruleSets: ruleSets ?? this.ruleSets,
      serviceStatus: serviceStatus ?? this.serviceStatus,
      isManagingService: isManagingService ?? this.isManagingService,
      downloadingCore: clearDownloadingCore
          ? null
          : (downloadingCore ?? this.downloadingCore),
      externalIp: sessionChanged || clearExternalIp
          ? null
          : externalIp ?? this.externalIp,
      isCheckingIp: sessionChanged ? false : isCheckingIp ?? this.isCheckingIp,
      isTestingLatency: isTestingLatency ?? this.isTestingLatency,
      isTestingSpeed: isTestingSpeed ?? this.isTestingSpeed,
      activeSpeedTest: activeSpeedTest ?? this.activeSpeedTest,
      isUpdatingSubscription:
          isUpdatingSubscription ?? this.isUpdatingSubscription,
      isUpdatingRuleSets: isUpdatingRuleSets ?? this.isUpdatingRuleSets,
      warpAccount:
          clearWarpAccount ? null : (warpAccount ?? this.warpAccount),
      isRegisteringWarp: isRegisteringWarp ?? this.isRegisteringWarp,
      firewallCheck: firewallCheck ?? this.firewallCheck,
      isCheckingFirewall: isCheckingFirewall ?? this.isCheckingFirewall,
      uiVisible: uiVisible ?? this.uiVisible,
    );
  }
}

class TrosController extends Notifier<TrosAppState> {
  static const _uuid = Uuid();
  static const _maxLogEntries = 1500;

  final _storage = TrosStorage();
  late final SubscriptionService _subscriptionService;
  late final CoreDownloaderService _coreDownloader;
  CancelToken? _coreDownload;
  late final CoreOrchestrator _orchestrator;
  final _telemetry = CoreTelemetryClient(connectionsVisible: false);
  Timer? _idleProtectionTimer;
  Timer? _subAutoUpdateTimer;
  Timer? _autoSelectTimer;
  Timer? _autoSelectInitialTimer;
  int? _autoSelectInFlight;
  bool _exitingForUpdate = false;
  bool _connectAfterSetup = false;
  int _autoSelectConsecutiveFails = 0;
  int _autoSelectGeneration = 0;
  SpeedTestCancelToken? _activeSpeedCancelToken;
  int _activeSpeedGeneration = 0;
  IpCheckService? _ipCheck;
  IpCheckService? _leakCheck;

  @override
  TrosAppState build() {
    _subscriptionService = SubscriptionService();
    _coreDownloader = CoreDownloaderService();
    _orchestrator = CoreOrchestrator(
      telemetry: _telemetry,
      onStateChanged: (nextRuntime) {
        final prevPhase = state.runtime.phase;
        final prevActiveId = state.runtime.activeProfileId;
        if (state.runtime.sessionKey != nextRuntime.sessionKey) {
          _ipCheck?.close();
          cancelLeakCheck();
        }
        state = state.copyWith(runtime: nextRuntime);
        if (state.initialized && state.settings.killSwitch &&
            prevPhase != nextRuntime.phase && !nextRuntime.phase.isBusy) {
          unawaited(refreshServiceStatus());
        }
        if (!nextRuntime.phase.isActive ||
            (prevActiveId != null &&
                nextRuntime.activeProfileId != prevActiveId)) {
          _cancelActiveTunnelSpeedTest();
        }
        if (nextRuntime.phase == VpnPhase.connected &&
            nextRuntime.activeProfileId != null &&
            (prevPhase != VpnPhase.connected ||
                prevActiveId != nextRuntime.activeProfileId)) {
          _clearStaleFailedLatency(nextRuntime.activeProfileId!);
        }
      },
      onLog: _pushLogEntry,
    );

    ref.onDispose(() {
      _ipCheck?.close();
      cancelLeakCheck();
      cancelCoreDownload();
      _subAutoUpdateTimer?.cancel();
      _idleProtectionTimer?.cancel();
      _stopAutoSelectLoop();
      _cancelActiveTunnelSpeedTest(resetState: false);
      unawaited(_orchestrator.dispose());
    });

    unawaited(_start());
    return const TrosAppState();
  }

  Future<void> _start() async {
    try {
      await _bootstrap();
    } catch (error) {
      if (!ref.mounted) return;
      _appendLog('APP', LogLevel.error, 'Ошибка подготовки клиента: $error');
      if (Platform.isWindows && !state.initialized) {
        state = state.copyWith(setupGate: SetupGate.scanFailed);
      }
    }
  }

  Future<void> retryStartup() async {
    if (state.setupGate != SetupGate.scanFailed) return;
    state = state.copyWith(setupGate: SetupGate.ready);
    await _start();
  }

  String? get diagnosticTestUrl => _orchestrator.diagnosticTestUrl;
  Future<Map<String, dynamic>?> readNetworkMetrics() => _orchestrator.readNetworkMetrics();

  void setUiVisible(bool visible) {
    if (state.uiVisible == visible) return;
    state = state.copyWith(uiVisible: visible);
    _orchestrator.setUiVisible(visible);
    if (visible && state.initialized && state.settings.killSwitch) {
      unawaited(refreshServiceStatus());
    }
  }

  Future<void> _bootstrap() async {
    // Probe loopback while preferences and binaries load. Reuse this response
    // during recovery instead of waiting for two timeouts on a clean Windows PC.
    final serviceProbe = _orchestrator.checkServiceStatus();
    var settings = await _storage.loadSettings();
    var settingsDirty = false;
    LocalCrashLogger.enabled = settings.localCrashReports;
    if (settings.deviceHwid.trim().isEmpty) {
      settings = settings.copyWith(
        deviceHwid: DeviceIdentityService.generateRandomHwid(),
      );
      settingsDirty = true;
    }
    if (AppSettings.isWeakOrEmptyProxyPassword(settings.proxyPassword)) {
      settings = settings.copyWith(
        proxyPassword: InboundsHelper.generateProxyPassword(),
      );
      settingsDirty = true;
    }
    try {
      final keyPair = await DeviceIdentityService.loadOrCreateKeyPair();
      if (settings.configEncryptionPublicKey != keyPair.publicKeyB64) {
        settings = settings.copyWith(
          configEncryptionPublicKey: keyPair.publicKeyB64,
        );
        settingsDirty = true;
      }
    } catch (_) {}
    if (Platform.isWindows) {
      if (!WindowsAutostart.repair()) {
        _appendLog('WINDOWS', LogLevel.warn, 'Не удалось обновить путь автозапуска tros.');
      }
      if (WindowsAutostart.canManage) {
        final regAutoStart = WindowsAutostart.isEnabled;
        if (regAutoStart != settings.autoStart) {
          settings = settings.copyWith(autoStart: regAutoStart);
          settingsDirty = true;
        }
      }
    }
    if (settingsDirty) {
      await _storage.saveSettings(settings);
    }
    final profiles = await _storage.loadProfiles();
    final subscriptions = await _storage.loadSubscriptions();
    final rawRules = await _storage.loadRules();
    final rules = RoutingRule.ensureBuiltInRules(
      rawRules,
      bypassLan: settings.bypassLan,
      bypassRu: settings.bypassRu,
      blockAds: settings.blockAds,
    );
    if (rules.length != rawRules.length) {
      await _storage.saveRules(rules);
    }
    final selectedId = await _storage.loadSelectedProfileId();
    final binaries = await _orchestrator.detectBinaries(forceRefresh: true);
    final xrayPath = binaries
        .where((b) => b.coreType == VpnCoreType.xray)
        .firstOrNull
        ?.resolvedPath;
    final ruleSets = await _orchestrator.refreshRuleSetPaths(
      xrayBinaryPath: xrayPath,
    );
    final resumeAfterUpdate = ref.read(resumeAfterUpdateProvider);
    final strict = Platform.isWindows &&
        settings.killSwitch &&
        settings.killSwitchFirewallBlock;
    var svcStatus = await serviceProbe;
    // The SCM can report RUNNING just before the local service API is ready.
    final restoringTun = resumeAfterUpdate == true &&
        settings.connectionMode == ConnectionMode.tun;
    final registered = WindowsServiceClient.registeredAt(
      CoreOrchestrator.trustedServiceBinaryPath(),
    );
    if (registered || (resumeAfterUpdate != null && (strict || restoringTun))) {
      for (var i = 1; i <= 3 && !svcStatus.reachable; i++) {
        await Future<void>.delayed(Duration(milliseconds: 250 * i));
        svcStatus = await _orchestrator.checkServiceStatus();
      }
    }
    final warpAccount = await WarpService.loadAccount();

    // Strict Kill Switch re-arm on app launch if left enabled from previous session.
    if (strict && svcStatus.reachable && !svcStatus.hasWfpFilters) {
      try {
        svcStatus = await _orchestrator.setKillSwitch(
          enabled: true,
          settings: settings,
        );
      } catch (e) {
        _appendLog('KILLSWITCH', LogLevel.warn, 'Не удалось восстановить фаервол при запуске: $e');
      }
    }

    await _orchestrator.initialize(startupService: svcStatus);
    final coresDir = await _orchestrator.coresFolder(binaries, svcStatus);
    final snapshot = state.copyWith(
      initialized: true,
      serviceRegistered: registered,
      settings: settings,
      profiles: profiles,
      subscriptions: subscriptions,
      rules: rules,
      selectedProfileId:
          selectedId ?? (profiles.isNotEmpty ? profiles.first.id : null),
      coreBinaries: binaries,
      coresDirectory: coresDir,
      ruleSets: ruleSets,
      serviceStatus: svcStatus,
      warpAccount: warpAccount,
    );

    final restored = resumeAfterUpdate ?? settings.autoConnect;
    // Older versions remembered the entire automatic bundle, including
    // optional engines. That list must never prevent a working connection.
    final showSetup = Platform.isWindows && snapshot.setupPlan.needsSetup;
    _connectAfterSetup = showSetup && restored && snapshot.selectedProfile != null;
    state = snapshot.copyWith(
      setupGate: showSetup ? SetupGate.choose : SetupGate.ready,
    );

    // Connected sessions already poll the service through the orchestrator.
    // While disconnected the protection banner must still reflect service loss.
    _idleProtectionTimer?.cancel();
    if (Platform.isWindows) {
      _idleProtectionTimer = Timer.periodic(const Duration(seconds: 5), (_) {
        if (!ref.mounted || !state.uiVisible || !state.settings.killSwitch ||
            !state.settings.killSwitchFirewallBlock || state.runtime.phase.isActive ||
            state.runtime.phase.isBusy || state.settingUp || _exitingForUpdate) {
          return;
        }
        unawaited(refreshServiceStatus());
      });
    }
    _subAutoUpdateTimer?.cancel();
    _subAutoUpdateTimer = Timer.periodic(const Duration(minutes: 30), (_) {
      unawaited(_checkDueSubscriptionUpdates());
    });
    unawaited(_checkDueSubscriptionUpdates());

    if (state.connectionAllowed && restored &&
        !state.runtime.phase.isActive &&
        !state.runtime.phase.isBusy &&
        state.selectedProfile != null) {
      if (resumeAfterUpdate != null &&
          strict &&
          !svcStatus.hasWfpFilters) {
        _appendLog(
          'KILLSWITCH',
          LogLevel.error,
          'После обновления не удалось подтвердить защиту. Проверьте службу tros.',
        );
        return;
      }
      _appendLog('APP', LogLevel.info, 'Автоподключение при запуске...');
      unawaited(toggleConnection());
    }
  }

  Future<void> _checkDueSubscriptionUpdates() async {
    if (!state.connectionAllowed || _exitingForUpdate) return;
    final now = DateTime.now();
    for (final sub in state.subscriptions) {
      if (sub.autoUpdateHours <= 0) continue;
      final last = sub.lastUpdatedAt;
      if (last == null ||
          now.difference(last).inHours >= sub.autoUpdateHours) {
        await refreshSubscription(sub.id);
      }
    }
  }

  Future<void> refreshCoreBinaries() async {
    final registered = WindowsServiceClient.registeredAt(
      CoreOrchestrator.trustedServiceBinaryPath(),
    );
    final service = state.settingUp && !registered
        ? Future.value(const TrosServiceStatus())
        : _orchestrator.checkServiceStatus();
    final binaries = await _orchestrator.detectBinaries(forceRefresh: true);
    final xrayPath = binaries
        .where((b) => b.coreType == VpnCoreType.xray)
        .firstOrNull
        ?.resolvedPath;
    final ruleSets = await _orchestrator.refreshRuleSetPaths(
      xrayBinaryPath: xrayPath,
    );
    final svcStatus = await service;
    final coresDir = await _orchestrator.coresFolder(binaries, svcStatus);
    state = state.copyWith(
      coreBinaries: binaries,
      coresDirectory: coresDir,
      ruleSets: ruleSets,
      serviceStatus: svcStatus,
      serviceRegistered: registered,
    );
  }

  void openSetup() {
    if (!state.initialized || state.settingUp || state.runtime.phase.isActive ||
        state.runtime.phase.isBusy || _exitingForUpdate) {
      return;
    }
    state = state.copyWith(setupGate: SetupGate.choose);
  }

  void skipSetup() {
    if (state.setupGate == SetupGate.choose && !state.settingUp) {
      _connectAfterSetup = false;
      state = state.copyWith(
        setupGate: state.canUseInstalled ? SetupGate.ready : SetupGate.skipped,
      );
    }
  }

  Future<void> setupWindows(Set<SetupPart> selected) async {
    if (state.setupGate != SetupGate.choose || state.settingUp ||
        state.isManagingService || state.downloadingCore != null ||
        state.runtime.phase.isActive || state.runtime.phase.isBusy || _exitingForUpdate) {
      throw const SetupFailure(SetupIssue.busy);
    }
    state = state.copyWith(settingUp: true);
    try {
      await installSetupParts(
        selected: selected,
        scan: () async {
          await refreshCoreBinaries();
          return state.setupPlan;
        },
        install: (part) async {
          if (part == SetupPart.service) {
            await _setupService(reinstall: (state.setupPlan.nativeXray ||
                state.settings.killSwitch && state.settings.killSwitchFirewallBlock) &&
                state.serviceRegistered && !state.serviceStatus.supportsNativeXrayTun);
            return;
          }
          final issue = await downloadOrUpdateCore(part.engine!, refresh: false);
          if (!ref.mounted) throw const SetupFailure(SetupIssue.cancelled);
          if (issue != null) {
            // The executable can already be installed when Wintun fails.
            await refreshCoreBinaries();
            throw SetupFailure(issue, part);
          }
        },
      );
      final settings = state.settings;
      if (settings.killSwitch && settings.killSwitchFirewallBlock &&
          !state.serviceStatus.hasWfpFilters) {
        try {
          final status = await _orchestrator.setKillSwitch(enabled: true, settings: settings);
          state = state.copyWith(serviceStatus: status);
          if (!status.hasWfpFilters) throw StateError('No filters');
        } catch (_) {
          throw const SetupFailure(SetupIssue.protection);
        }
      }
      await _storage.saveSetupComponents(
        state.setupPlan.expand(selected).map((part) => part.name).toList(),
      );
      state = state.copyWith(setupGate: SetupGate.ready);
    } on SetupFailure {
      rethrow;
    } catch (error) {
      _appendLog('SETUP', LogLevel.error, 'Ошибка проверки компонентов: $error');
      throw const SetupFailure(SetupIssue.verify);
    } finally {
      if (ref.mounted) state = state.copyWith(settingUp: false);
    }
    if (!ref.mounted) return;
    unawaited(_checkDueSubscriptionUpdates());
    if (_connectAfterSetup) {
      _connectAfterSetup = false;
      if (!state.runtime.phase.isActive && !state.runtime.phase.isBusy) {
        unawaited(toggleConnection());
      }
    }
  }

  @protected
  Future<bool> startSetupService({required bool startOnly}) async {
    if (await _orchestrator.findServiceBinaryPath() == null) {
      throw const SetupFailure(SetupIssue.missingService, SetupPart.service);
    }
    return _orchestrator.installWindowsService(startOnly: startOnly);
  }

  Future<void> _setupService({bool reinstall = false}) async {
    state = state.copyWith(isManagingService: true);
    try {
      final started = await startSetupService(
        startOnly: !reinstall && state.serviceRegistered && !state.serviceStatus.reachable,
      );
      if (!started) throw const SetupFailure(SetupIssue.service, SetupPart.service);
    } on ProcessException catch (error) {
      throw SetupFailure.service(error.errorCode);
    } on TimeoutException {
      throw const SetupFailure(SetupIssue.service, SetupPart.service);
    } finally {
      if (ref.mounted) state = state.copyWith(isManagingService: false);
    }
  }

  void cancelCoreDownload() => _coreDownload?.cancel();

  Future<SetupIssue?> downloadOrUpdateCore(VpnCoreType coreType, {bool refresh = true}) async {
    if (state.downloadingCore != null) return SetupIssue.busy;
    final token = _coreDownload = CancelToken();
    Timer? deadline;
    var timedOut = false;
    final wintunOnly = state.needsWintunFor(coreType);
    final nativeXray = coreType == VpnCoreType.xray && state.setupPlan.nativeXray;
    state = state.copyWith(downloadingCore: coreType);
    try {
      // P1.9: Stop active core if we are updating the currently running binary,
      // including sing-box.exe when Xray is running in TUN mode (sing-box pre-core).
      final isReplacingActiveCore = state.runtime.phase.isActive &&
          (state.runtime.activeCore == coreType ||
              (coreType == VpnCoreType.singBox &&
                  state.runtime.activeCore == VpnCoreType.xray &&
                  !state.runtime.nativeXrayTun &&
                  state.runtime.activeMode == ConnectionMode.tun));
      if (isReplacingActiveCore) {
        await disconnect();
      }

      // P0.1: When TrosVpnService (>= 1.4.0) is reachable, install verified official
      // binaries straight into admin-protected C:\ProgramData\tros\cores (0 UAC prompts!).
      final svcStatus = Platform.isWindows && (!state.settingUp || state.serviceRegistered)
          ? await _orchestrator.checkServiceStatus()
          : const TrosServiceStatus();
      if (token.isCancelled) return SetupIssue.cancelled;
      if (Platform.isWindows &&
          svcStatus.reachable &&
          svcStatus.supportsCoreInstall &&
          coreType != VpnCoreType.amneziaWg &&
          coreType != VpnCoreType.auto) {
        final res = await _orchestrator.installCoreViaService(
          coreType,
          cancelled: token.whenCancel,
          wintunOnly: wintunOnly,
        );
        _appendLog(
          'CORES',
          LogLevel.info,
          '${wintunOnly ? 'Wintun' : coreType.badge} обновлено до ${res.versionTag} (${res.installedPath}).',
        );
        if (nativeXray && !wintunOnly &&
            !await CoreDownloaderService.hasNativeWintun(res.installedPath)) {
          if (token.isCancelled) return SetupIssue.cancelled;
          try {
            await _orchestrator.installCoreViaService(
              coreType, wintunOnly: true, cancelled: token.whenCancel,
            );
          } catch (_) {
            if (token.isCancelled) return SetupIssue.cancelled;
            if (refresh) await refreshCoreBinaries();
            return SetupIssue.wintun;
          }
        }
        if (coreType == VpnCoreType.mihomo && !wintunOnly &&
            state.settings.effectiveForCore.connectionMode == ConnectionMode.tun &&
            res.wintunPath.isEmpty) {
          if (refresh) await refreshCoreBinaries();
          return SetupIssue.wintun;
        }
      } else {
        // A user-directory binary can never satisfy a TUN install.
        if (Platform.isWindows &&
            state.settings.effectiveForCore.connectionMode == ConnectionMode.tun) {
          return SetupIssue.service;
        }
        final coresDir = await _orchestrator.getCoresInstallDirectory();
        deadline = Timer(const Duration(seconds: 90), () {
          timedOut = true;
          token.cancel();
        });
        final res = await _coreDownloader.downloadLatest(
          coreType: coreType,
          targetCoresDir: coresDir,
          cancelToken: token,
          onStatus: (msg) => _appendLog('CORES', LogLevel.info, msg),
        );
        _appendLog(
          'CORES',
          LogLevel.info,
          'Ядро ${coreType.badge} обновлено до ${res.versionTag} (${res.installedPath}).',
        );
      }
      if (refresh) await refreshCoreBinaries();
      return null;
    } catch (e) {
      if (!ref.mounted || (token.isCancelled && !timedOut)) return SetupIssue.cancelled;
      _appendLog('CORES', LogLevel.error, 'Ошибка загрузки ${coreType.badge}: $e');
      if (wintunOnly) return SetupIssue.wintun;
      if (timedOut || e is TimeoutException ||
          (e is DioException && (e.type == DioExceptionType.connectionTimeout ||
              e.type == DioExceptionType.receiveTimeout))) {
        return SetupIssue.timeout;
      }
      return SetupIssue.download;
    } finally {
      deadline?.cancel();
      _coreDownload = null;
      if (ref.mounted) state = state.copyWith(clearDownloadingCore: true);
    }
  }

  Future<void> refreshServiceStatus() async {
    final session = state.runtime.sessionKey;
    final settings = state.settings;
    final svcStatus = await _orchestrator.checkServiceStatus();
    if (!ref.mounted || state.runtime.sessionKey != session ||
        !identical(settings, state.settings)) {
      return;
    }
    state = state.copyWith(
      serviceStatus: svcStatus,
      serviceRegistered: WindowsServiceClient.registeredAt(
        CoreOrchestrator.trustedServiceBinaryPath(),
      ),
    );
  }

  /// Actively verifies both `TrosVpnService` health AND real Windows Firewall
  /// outbound policy (`netsh advfirewall`).
  Future<FirewallCheckSnapshot> checkFirewallStatus() async {
    state = state.copyWith(isCheckingFirewall: true);
    try {
      final svcStatus = await _orchestrator.checkServiceStatus();
      final snap = await LeakCheckService.checkFirewallStatus(
        serviceStatus: svcStatus,
      );
      state = state.copyWith(
        serviceStatus: svcStatus,
        firewallCheck: snap,
        isCheckingFirewall: false,
      );
      return snap;
    } catch (_) {
      state = state.copyWith(isCheckingFirewall: false);
      return FirewallCheckSnapshot(
        serviceReachable: state.serviceStatus.reachable,
        serviceKillSwitchActive: state.serviceStatus.hasWfpFilters,
        osOutboundBlocked: false,
        trosRulesDetected: false,
        serviceVersion: state.serviceStatus.version,
        checkedAt: DateTime.now(),
      );
    }
  }

  /// TUN probes follow the OS routing table, including any direct rules.
  /// Only require a loopback proxy in an active, non-TUN proxy session.
  IpCheckService? _newDiagnostic() {
    final runtime = state.runtime;
    if (runtime.phase.isBusy) return null;
    if (!runtime.phase.isActive ||
        runtime.activeCore == VpnCoreType.amneziaWg ||
        runtime.activeMode == ConnectionMode.tun) {
      return IpCheckService();
    }
    final ctx = _orchestrator.activeProbeContext;
    if (ctx == null) return null;
    if (ctx.isRawProfile) {
      final port = ctx.httpProxyPort;
      if (port == null || port <= 0) return null;
      return IpCheckService(localHttpProxyPort: port);
    }
    // URL tests deliberately omit the proxy for direct-by-default rules.
    // Leak checks must still use that listener to exercise those rules.
    final s = state.settings;
    return IpCheckService(
      localHttpProxyPort: ctx.httpProxyPort ??
          (runtime.activeCore == VpnCoreType.xray ? s.mixedPort + 1 : s.mixedPort),
      proxyUsername: ctx.proxyUsername ??
          (s.requireLocalProxyAuth ? InboundsHelper.defaultProxyUsername : null),
      proxyPassword: ctx.proxyPassword ??
          (s.requireLocalProxyAuth ? s.effectiveProxyPassword : null),
    );
  }

  void cancelLeakCheck() {
    _leakCheck?.close();
    _leakCheck = null;
  }

  Future<LeakCheckReport?> runLeakCheck() async {
    cancelLeakCheck();
    final session = _leakCheck = _newDiagnostic();
    if (session == null) return null;
    try {
      final svcStatus = await _orchestrator.checkServiceStatus();
      if (!ref.mounted || session.isClosed) return null;
      state = state.copyWith(serviceStatus: svcStatus);
      final report = await LeakCheckService.runLeakTest(
        session: session,
        settings: state.settings,
        rules: state.rules,
        firewallCheck: LeakCheckService.checkFirewallStatus(
          serviceStatus: svcStatus,
        ),
        vpnConnected: state.runtime.phase.isActive,
      );
      if (!ref.mounted || session.isClosed) return null;
      state = state.copyWith(
        firewallCheck: report.firewall,
        externalIp: report.ipv4,
        clearExternalIp: report.ipv4 == null,
      );
      final review = report.hasDnsLeak || report.hasIpv6Leak;
      _appendLog(
        'LEAK-TEST',
        review ? LogLevel.warn : LogLevel.info,
        'Проверка соединения. IPv4 — ${report.ipv4 == null ? 'нет данных' : 'получен'}, '
        'IPv6 — ${report.ipv6Address == null ? 'нет данных' : 'получен'}. '
        'DNS-серверов обнаружено: ${report.dns?.servers.length ?? 0}.'
        '${report.hasDnsLeak ? ' Проверьте DNS.' : ''}'
        '${report.hasIpv6Leak ? ' Проверьте IPv6.' : ''}',
      );
      return report;
    } finally {
      session.close();
      if (identical(_leakCheck, session)) _leakCheck = null;
    }
  }

  /// Ordinary exit releases the block. Strict privacy requires an explicit
  /// opt-out, including when a user quits the tray process.
  Future<void> prepareForAppExit() async {
    _stopAutoSelectLoop();
    try {
      await _orchestrator.disconnect(forceCheckService: true);
    } catch (_) {}
    if (Platform.isWindows && !state.settings.strictPrivacy) {
      try {
        final health = await _orchestrator.checkServiceStatus();
        if (health.reachable && health.killSwitch) {
          await _orchestrator.setKillSwitch(
            enabled: false,
            settings: state.settings,
          );
        }
      } catch (_) {}
    }
  }

  /// Unlike normal exit, installation must not proceed on a best-effort stop.
  /// Only called after UAC and a second check of the user's hold-to-stop policy.
  Future<void> prepareForUpdate({required void Function() confirmSession}) async {
    if (state.settings.strictPrivacy) {
      throw StateError(state.settings.language == AppLanguage.en
          ? 'Leave Strict privacy before installing an update.'
          : 'Отключите строгую приватность перед установкой обновления.');
    }
    final before = await _orchestrator.checkServiceStatus();
    confirmSession();
    if (!before.reachable && (state.serviceStatus.reachable ||
        state.settings.killSwitch || state.serviceStatus.killSwitch)) {
      throw StateError('Cannot confirm service status');
    }
    _exitingForUpdate = true;
    _stopAutoSelectLoop();
    _cancelActiveTunnelSpeedTest();
    await _orchestrator.disconnect(forceCheckService: true);
    var status = await _orchestrator.checkServiceStatus();
    if (status.running || (before.reachable && !status.reachable)) {
      throw StateError('Cannot confirm core shutdown');
    }
    if (status.killSwitch) {
      await _orchestrator.setKillSwitch(enabled: false, settings: state.settings);
      status = await _orchestrator.checkServiceStatus();
      if (!status.reachable || status.killSwitch || status.running) {
        throw StateError('Cannot confirm filter release');
      }
    }
    state = state.copyWith(serviceStatus: status);
  }

  Future<void> recoverFromUpdate({required bool resume}) async {
    if (!_exitingForUpdate) return;
    _exitingForUpdate = false;
    final settings = state.settings;
    var status = await _orchestrator.checkServiceStatus();
    final strict = settings.killSwitch && settings.killSwitchFirewallBlock;
    try {
      if (strict && status.reachable && !status.hasWfpFilters) {
        status = await _orchestrator.setKillSwitch(enabled: true, settings: settings);
      }
    } finally {
      state = state.copyWith(serviceStatus: status);
    }
    if (strict && !status.hasWfpFilters) {
      throw StateError('Cannot confirm filter recovery');
    }
    if (resume && !status.running && !state.runtime.phase.isBusy &&
        !state.runtime.phase.isActive) {
      await toggleConnection();
    }
  }

  Future<SetupIssue?> installWindowsService() async {
    if (state.isManagingService || state.settingUp) return SetupIssue.busy;
    try {
      await _setupService(reinstall: true);
      await refreshServiceStatus();
      return state.setupPlan.installed.contains(SetupPart.service)
          ? null : SetupIssue.service;
    } on SetupFailure catch (failure) {
      return failure.issue;
    } catch (_) {
      return SetupIssue.service;
    }
  }

  Future<void> uninstallWindowsService() async {
    if (state.isManagingService) return;
    state = state.copyWith(isManagingService: true);
    try {
      await _orchestrator.uninstallWindowsService();
      await refreshServiceStatus();
      state = state.copyWith(isManagingService: false);
    } catch (_) {
      state = state.copyWith(isManagingService: false);
    }
  }

  Future<String?> updateRuleSets() async {
    if (state.isUpdatingRuleSets) return null;
    state = state.copyWith(isUpdatingRuleSets: true);
    try {
      final xrayPath = state.coreBinaries
          .where((b) => b.coreType == VpnCoreType.xray)
          .firstOrNull
          ?.resolvedPath;
      final updated = await _orchestrator.downloadRuleSets(
        xrayBinaryPath: xrayPath,
      );
      state = state.copyWith(ruleSets: updated, isUpdatingRuleSets: false);
      return null;
    } catch (e) {
      state = state.copyWith(isUpdatingRuleSets: false);
      _appendLog('RULESETS', LogLevel.error, 'Ошибка обновления баз правил: $e');
      return e.toString();
    }
  }

  Future<void> checkExternalIp() async {
    if (state.isCheckingIp) return;
    final session = _ipCheck = _newDiagnostic();
    if (session == null) return;
    state = state.copyWith(isCheckingIp: true, clearExternalIp: true);
    try {
      final info = await session.check();
      if (!ref.mounted || session.isClosed) return;
      state = state.copyWith(externalIp: info, isCheckingIp: false);
      _appendLog(
        'IP-CHECK',
        LogLevel.info,
        info.viaProxy
            ? 'Внешний IP получен через локальный прокси.'
            : 'Внешний IP получен. Маршрут не подтверждён.',
      );
    } catch (_) {
      if (!ref.mounted || session.isClosed) return;
      state = state.copyWith(isCheckingIp: false);
      _appendLog('IP-CHECK', LogLevel.warn, 'Не удалось определить внешний IP.');
    } finally {
      session.close();
      if (identical(_ipCheck, session)) _ipCheck = null;
    }
  }

  Future<void> closeAllActiveConnections() =>
      _orchestrator.closeAllActiveConnections();

  Set<VpnCoreType> _installedCoreSet() {
    return state.coreBinaries
        .where((b) => b.isInstalled)
        .map((b) => b.coreType)
        .toSet();
  }

  AutoSelectPool? _resolveAutoSelectPool(
    ServerProfile anchor,
    AppSettings settings, {
    List<String>? preferredSpreadIds,
  }) {
    return AutoSelectPoolResolver.resolve(
      anchorProfile: anchor,
      allProfiles: state.profiles,
      settings: settings,
      rules: state.rules,
      installedCores: _installedCoreSet(),
      warpAccount: state.warpAccount,
      preferredSpreadIds: preferredSpreadIds,
    );
  }

  ConfigBuildResult previewConfigFor(
    ServerProfile profile, {
    VpnCoreType? overrideCore,
  }) {
    var pool = overrideCore == null
        ? _resolveAutoSelectPool(profile, state.settings)
        : null;
    final initial = AutoSelectPoolResolver.nativeInitial(profile, state.settings, pool);
    if (initial != null) {
      profile = initial;
      pool = null;
    }
    final chainTarget = pool != null
        ? (pool.candidates
                .where((c) => c.id == pool?.initialProfileId)
                .firstOrNull ??
            profile)
        : profile;
    final resolved = ChainResolver.resolve(
      mainProfile: chainTarget,
      settings: state.settings,
      allProfiles: state.profiles,
      warpAccount: state.warpAccount,
    );
    return _orchestrator.previewConfig(
      profile: profile,
      settings: state.settings,
      rules: state.rules,
      overrideCore: overrideCore,
      chain: resolved.chain,
      autoSelectPool: pool,
      installedCores:
          state.coreBinaries.isEmpty ? null : _installedCoreSet(),
      nativeServiceReady: state.serviceStatus.supportsNativeXrayTun,
    );
  }

  /// Resolves active Chain hops (auto-registering free Cloudflare WARP on
  /// first use if required) and logs any loop-protection warnings.
  Future<ChainContext> _prepareChainForConnect(
    ServerProfile mainProfile,
    AppSettings settings,
  ) async {
    if (!settings.hasChainEnabled) return const ChainContext();

    var warp = state.warpAccount;
    final needsWarp = settings.chainExitMode == ChainHopMode.warp ||
        settings.chainEntryMode == ChainHopMode.warp;
    if (needsWarp && (warp == null || !warp.isValid)) {
      _appendLog(
        'WARP',
        LogLevel.info,
        'Автоматическая регистрация бесплатного аккаунта Cloudflare WARP...',
      );
      try {
        warp = await ensureWarpRegistered();
      } catch (e) {
        _appendLog('WARP', LogLevel.error, e.toString());
      }
    }

    final resolved = ChainResolver.resolve(
      mainProfile: mainProfile,
      settings: settings,
      allProfiles: state.profiles,
      warpAccount: warp,
    );
    for (final w in resolved.warnings) {
      _appendLog('CHAIN', LogLevel.warn, w);
    }
    if (resolved.chain.isNotEmpty) {
      final path = <String>[
        if (resolved.chain.entryHop != null)
          'Вход: ${resolved.chain.entryHop!.name}',
        'Основной: ${mainProfile.name}',
        if (resolved.chain.exitHop != null)
          'Выход: ${resolved.chain.exitHop!.name}',
      ].join(' → ');
      _appendLog('CHAIN', LogLevel.info, 'Активна цепь: $path');
    }
    return resolved.chain;
  }

  Future<WarpAccount> ensureWarpRegistered() async {
    if (state.warpAccount != null && state.warpAccount!.isValid) {
      return state.warpAccount!;
    }
    state = state.copyWith(isRegisteringWarp: true);
    try {
      final account = await WarpService.ensureRegistered(
        customEndpoint: state.settings.warpEndpoint,
      );
      state = state.copyWith(
        warpAccount: account,
        isRegisteringWarp: false,
      );
      _appendLog(
        'WARP',
        LogLevel.info,
        'Аккаунт Cloudflare WARP готов (${account.ipv4}, reserved=${account.reserved}).',
      );
      return account;
    } catch (e) {
      state = state.copyWith(isRegisteringWarp: false);
      rethrow;
    }
  }

  Future<String?> resetWarpAccount() async {
    state = state.copyWith(isRegisteringWarp: true);
    try {
      await WarpService.deleteAccount();
      final fresh = await WarpService.registerFreeAccount(
        customEndpoint: state.settings.warpEndpoint,
      );
      state = state.copyWith(
        warpAccount: fresh,
        isRegisteringWarp: false,
      );
      if (state.settings.warpLicenseKey.isNotEmpty) {
        await updateSettings(state.settings.copyWith(warpLicenseKey: ''));
      }
      _appendLog(
        'WARP',
        LogLevel.info,
        'Создан новый аккаунт Cloudflare WARP (${fresh.ipv4}, reserved=${fresh.reserved}).',
      );
      return null;
    } catch (e) {
      state = state.copyWith(isRegisteringWarp: false);
      _appendLog('WARP', LogLevel.error, 'Сброс WARP не удался: $e');
      return e.toString();
    }
  }

  Future<String?> updateWarpSettings({
    required String endpoint,
    required String licenseKey,
  }) async {
    final cleanEndpoint = endpoint.trim().isEmpty
        ? WarpAccount.defaultEndpoint
        : endpoint.trim();
    final cleanLicense = licenseKey.trim();
    final prevLicense = state.settings.warpLicenseKey.trim();

    var nextSettings = state.settings.copyWith(
      warpEndpoint: cleanEndpoint,
      warpLicenseKey: cleanLicense,
    );

    if (cleanLicense != prevLicense && cleanLicense.isNotEmpty) {
      state = state.copyWith(isRegisteringWarp: true);
      try {
        final account = await ensureWarpRegistered();
        final updated = await WarpService.applyLicenseKey(
          account: account,
          licenseKey: cleanLicense,
        );
        state = state.copyWith(
          warpAccount: updated,
          isRegisteringWarp: false,
        );
        _appendLog('WARP', LogLevel.info, 'Ключ WARP+ успешно привязан к аккаунту.');
      } catch (e) {
        state = state.copyWith(isRegisteringWarp: false);
        _appendLog('WARP', LogLevel.error, 'Ошибка привязки WARP+ ключа: $e');
        return e.toString();
      }
    } else if (state.warpAccount != null) {
      final updated = state.warpAccount!.copyWith(
        endpoint: cleanEndpoint,
        licenseKey: cleanLicense,
      );
      await WarpService.saveAccount(updated);
      state = state.copyWith(warpAccount: updated);
    }

    await updateSettings(
      nextSettings,
      reconnectIfActive: state.settings.chainExitMode == ChainHopMode.warp ||
          state.settings.chainEntryMode == ChainHopMode.warp,
    );
    return null;
  }

  /// Updates the exit node with automatic loop &
  /// WARP-collision guards, transparently registering WARP if chosen.
  Future<String?> setChainExit(
    ChainHopMode mode, {
    String? profileId,
  }) async {
    final s = state.settings;
    var next = s.copyWith(
      chainExitMode: mode,
      chainExitProfileId: mode == ChainHopMode.profile ? profileId : null,
      clearChainExitProfile: mode != ChainHopMode.profile,
    );

    // Prevent WARP-on-WARP collision (same WireGuard interface/IP).
    if (mode == ChainHopMode.warp && s.chainEntryMode == ChainHopMode.warp) {
      next = next.copyWith(
        chainEntryMode: ChainHopMode.disabled,
        clearChainEntryProfile: true,
      );
    }
    // Prevent Entry == Exit profile collision.
    if (mode == ChainHopMode.profile &&
        profileId != null &&
        s.chainEntryMode == ChainHopMode.profile &&
        s.chainEntryProfileId == profileId) {
      next = next.copyWith(
        chainEntryMode: ChainHopMode.disabled,
        clearChainEntryProfile: true,
      );
    }

    String? warpErr;
    if (mode == ChainHopMode.warp &&
        (state.warpAccount == null || !state.warpAccount!.isValid)) {
      try {
        await ensureWarpRegistered();
      } catch (e) {
        warpErr = e.toString();
      }
    }

    await updateSettings(next, reconnectIfActive: true);
    return warpErr;
  }

  /// Updates the entry node with automatic loop &
  /// WARP-collision guards, transparently registering WARP if chosen.
  Future<String?> setChainEntry(
    ChainHopMode mode, {
    String? profileId,
  }) async {
    final s = state.settings;
    var next = s.copyWith(
      chainEntryMode: mode,
      chainEntryProfileId: mode == ChainHopMode.profile ? profileId : null,
      clearChainEntryProfile: mode != ChainHopMode.profile,
    );

    if (mode == ChainHopMode.warp && s.chainExitMode == ChainHopMode.warp) {
      next = next.copyWith(
        chainExitMode: ChainHopMode.disabled,
        clearChainExitProfile: true,
      );
    }
    if (mode == ChainHopMode.profile &&
        profileId != null &&
        s.chainExitMode == ChainHopMode.profile &&
        s.chainExitProfileId == profileId) {
      next = next.copyWith(
        chainExitMode: ChainHopMode.disabled,
        clearChainExitProfile: true,
      );
    }

    String? warpErr;
    if (mode == ChainHopMode.warp &&
        (state.warpAccount == null || !state.warpAccount!.isValid)) {
      try {
        await ensureWarpRegistered();
      } catch (e) {
        warpErr = e.toString();
      }
    }

    await updateSettings(next, reconnectIfActive: true);
    return warpErr;
  }

  void _stopAutoSelectLoop() {
    _autoSelectGeneration++;
    _autoSelectTimer?.cancel();
    _autoSelectTimer = null;
    _autoSelectInitialTimer?.cancel();
    _autoSelectInitialTimer = null;
    _autoSelectConsecutiveFails = 0;
  }

  void _startAutoSelectLoop({bool runInitialSoon = false}) {
    _stopAutoSelectLoop();
    if (state.runtime.nativeXrayTun || !state.runtime.phase.isActive ||
        state.settings.autoSelectManualOverride) {
      return;
    }
    final gen = _autoSelectGeneration;
    final intervalMin =
        state.settings.effectiveAutoSelectIntervalMinutes.clamp(1, 120);
    _autoSelectTimer = Timer.periodic(
      Duration(minutes: intervalMin),
      (_) => unawaited(
        _runAutoSelectRound(generation: gen, isInitialRound: false),
      ),
    );
    if (runInitialSoon) {
      _autoSelectInitialTimer = Timer(
        const Duration(milliseconds: 550),
        () => unawaited(
          _runAutoSelectRound(generation: gen, isInitialRound: true),
        ),
      );
    }
  }

  /// Clears a stale failed URL-test badge (`latencyMs < 0`, "Нет ответа")
  /// once the node successfully connects so the UI never shows a misleading
  /// red offline pill on an active, working tunnel.
  void _clearStaleFailedLatency(String profileId) {
    final target = state.profiles.where((p) => p.id == profileId).firstOrNull;
    if (target == null || target.latencyMs == null || target.latencyMs! >= 0) {
      return;
    }
    final updated = state.profiles
        .map((p) => p.id == profileId ? p.copyWith(clearLatency: true) : p)
        .toList();
    state = state.copyWith(profiles: updated);
    unawaited(_storage.saveProfiles(updated));
  }

  Future<void> _connectWithProfile(
    ServerProfile profile,
    AppSettings settings, {
    List<String>? preferredSpreadIds,
  }) async {
    if (_exitingForUpdate || !state.connectionAllowed) return;
    _stopAutoSelectLoop();
    final generation = _autoSelectGeneration;
    var pool = _resolveAutoSelectPool(
      profile,
      settings,
      preferredSpreadIds: preferredSpreadIds,
    );
    final initial = AutoSelectPoolResolver.nativeInitial(profile, settings, pool);
    if (initial != null) {
      profile = initial;
      pool = null;
      _appendLog('AUTO-SELECT', LogLevel.info, settings.language == AppLanguage.en
          ? 'Native TUN selects once at startup using saved latency.'
          : 'Native TUN выбирает узел один раз при запуске по сохранённым задержкам.');
    }
    if (pool != null) {
      if (pool.autoSwitchedToMihomo) {
        _appendLog(
          'AUTO-SELECT',
          LogLevel.info,
          'Режим «Распределение»: автоматически выбрано ядро Mihomo (consistent-hashing по ${pool.spreadMemberIds.length} узлам).',
        );
      }
      if (pool.warning != null) {
        _appendLog('AUTO-SELECT', LogLevel.warn, pool.warning!);
      }
    }

    final chainTarget = pool != null
        ? (pool.candidates
                .where((c) => c.id == pool?.initialProfileId)
                .firstOrNull ??
            profile)
        : profile;
    // Resolve explicit hops locally. Never register WARP for an unsupported request.
    final chain = XrayTunPlan.explicitlyRequested(profile, settings)
        ? ChainResolver.resolveForCoreSelection(
            mainProfile: chainTarget, settings: settings,
            allProfiles: state.profiles, warpAccount: state.warpAccount,
          )
        : await _prepareChainForConnect(chainTarget, settings);
    // A user disconnect or newer selection wins over delayed chain preparation.
    if (!ref.mounted || generation != _autoSelectGeneration ||
        _exitingForUpdate || !state.connectionAllowed) {
      return;
    }

    await _orchestrator.connect(
      profile: profile,
      settings: settings,
      rules: state.rules,
      chain: chain,
      autoSelectPool: pool,
    );

    if (ref.mounted && generation == _autoSelectGeneration &&
        state.runtime.phase.isActive &&
        !settings.autoSelectManualOverride &&
        pool != null &&
        pool.isMultiNode) {
      _startAutoSelectLoop(runInitialSoon: true);
    }
  }

  /// Runs one live Auto Select probe & evaluation pass (either over Clash API
  /// without dropping TUN or via batch fallback on Xray).
  Future<void> _runAutoSelectRound({
    required int generation,
    required bool isInitialRound,
    bool logManualPing = false,
  }) async {
    if (state.runtime.nativeXrayTun || _autoSelectInFlight == generation ||
        generation != _autoSelectGeneration ||
        !state.runtime.phase.isActive ||
        state.settings.autoSelectManualOverride) {
      return;
    }

    final livePool = _orchestrator.activePool;
    final anchor = state.activeDisplayProfile ?? state.selectedProfile;
    final pool = livePool ??
        (anchor != null
            ? _resolveAutoSelectPool(anchor, state.settings)
            : null);
    if (pool == null || !pool.isMultiNode) return;

    _autoSelectInFlight = generation;
    _orchestrator.updateLiveAutoSelectTelemetry(isProbing: true);

    try {
      final currentId = state.runtime.activeProfileId ?? pool.initialProfileId;
      final useClashLive =
          livePool != null && _orchestrator.activeSelectorGroupName != null;

      final Map<String, NodeHealthMetrics> metrics;
      if (useClashLive) {
        metrics = await AutoSelectService.probePoolLive(
          pool: livePool,
          controlPort: _orchestrator.activeControlPort,
          clashApiSecret: _orchestrator.activeClashApiSecret,
          settings: state.settings,
          currentProfileId: currentId,
          isInitialRound: isInitialRound,
        );
      } else {
        final installedMap = <VpnCoreType, String>{};
        for (final bin in state.coreBinaries) {
          if (bin.resolvedPath != null) {
            installedMap[bin.coreType] = bin.resolvedPath!;
          }
        }
        final runtimeCandidates =
            await _resolveProfilesForMeasurement(pool.candidates);
        if (!ref.mounted || generation != _autoSelectGeneration) return;
        final runtimePool = pool.copyWith(candidates: runtimeCandidates);
        final activeTunRunning = state.runtime.phase.isActive &&
            (state.runtime.activeMode == ConnectionMode.tun ||
                state.runtime.activeCore == VpnCoreType.amneziaWg);
        metrics = await AutoSelectService.probePoolOffline(
          pool: runtimePool,
          settings: state.settings,
          installedBinaries: installedMap,
          activeContext: _orchestrator.activeProbeContext,
          bypassActiveTun: activeTunRunning,
        );
      }

      if (!ref.mounted || generation != _autoSelectGeneration ||
          !state.runtime.phase.isActive ||
          state.settings.autoSelectManualOverride) {
        return;
      }

      // Sync measured latencies into profiles list so Profiles screen stays fresh.
      if (metrics.isNotEmpty) {
        final merged = state.profiles.map((p) {
          final m = metrics[p.id];
          return m != null ? p.copyWith(latencyMs: m.latencyMs) : p;
        }).toList();
        state = state.copyWith(profiles: merged);
        unawaited(_storage.saveProfiles(merged));
      }

      final curMetric = metrics[currentId];
      if (curMetric != null) {
        if (curMetric.isAlive) {
          _autoSelectConsecutiveFails = 0;
        } else {
          _autoSelectConsecutiveFails++;
        }
      }

      final decision = AutoSelectEvaluator.evaluate(
        goal: pool.effectiveGoal,
        orderedCandidates: pool.candidates,
        metricsById: metrics,
        currentProfileId: currentId,
        currentSpreadIds: state.runtime.activeSpreadProfileIds,
        currentConsecutiveFailures: _autoSelectConsecutiveFails,
      );

      if (pool.usesSpreadGroup &&
          decision.spreadTopIds.length >= 2) {
        if (decision.spreadSetChanged) {
          _appendLog(
            'AUTO-SELECT',
            LogLevel.info,
            'Обновление тройки «Распределение»: ${decision.reason}',
          );
          final target = state.profiles
                  .where((p) => p.id == decision.winnerProfileId)
                  .firstOrNull ??
              anchor;
          if (target != null) {
            await _connectWithProfile(
              target,
              state.settings,
              preferredSpreadIds: decision.spreadTopIds,
            );
          }
        } else {
          _orchestrator.updateLiveAutoSelectTelemetry(
            latencyMs: decision.winnerMetrics?.latencyMs,
            clearJitter: true,
            isProbing: false,
            spreadIds: decision.spreadTopIds,
          );
        }
        return;
      }

      if (decision.shouldSwitch && decision.winnerProfileId != null) {
        final winnerId = decision.winnerProfileId!;
        final winnerName = state.profiles
                .where((p) => p.id == winnerId)
                .firstOrNull
                ?.name ??
            winnerId;
        if (useClashLive) {
          final switched = await _orchestrator.switchLivePoolNode(
            profileId: winnerId,
            latencyMs: decision.winnerMetrics?.latencyMs,
            jitterMs: decision.winnerMetrics?.jitterMs,
          );
          if (!ref.mounted || generation != _autoSelectGeneration) return;
          if (switched) {
            _autoSelectConsecutiveFails = 0;
            _appendLog(
              'AUTO-SELECT',
              LogLevel.info,
              'Переключение без разрыва TUN → «$winnerName». ${decision.reason}',
            );
          }
        } else {
          final winner = state.profiles
              .where((p) => p.id == winnerId)
              .firstOrNull;
          if (winner != null) {
            _appendLog(
              'AUTO-SELECT',
              LogLevel.info,
              'Автовыбор (Xray) → «$winnerName». ${decision.reason}',
            );
            await _connectWithProfile(winner, state.settings);
          }
        }
      } else {
        _orchestrator.updateLiveAutoSelectTelemetry(
          latencyMs: decision.winnerMetrics?.latencyMs,
          jitterMs: decision.winnerMetrics?.jitterMs,
          clearJitter: decision.winnerMetrics?.jitterMs == null,
          isProbing: false,
        );
        if (logManualPing) {
          final targetId = decision.winnerProfileId ?? currentId;
          final targetName = state.profiles
                  .where((p) => p.id == targetId)
                  .firstOrNull
                  ?.name ??
              targetId;
          final m = decision.winnerMetrics ?? metrics[targetId];
          final coreLabel = state.runtime.activeCore?.badge ?? 'CORE';
          final methodLabel = useClashLive
              ? DelayMeasureMethod.activeClashApi.logLabel
              : DelayMeasureMethod.activeProxy.logLabel;
          if (m != null && m.latencyMs > 0) {
            _appendLog(
              'URL-TEST',
              LogLevel.info,
              'Пинг «$targetName» ($coreLabel · $methodLabel): ${m.latencyMs} ms.',
            );
          } else {
            _appendLog(
              'URL-TEST',
              LogLevel.warn,
              'Узел «$targetName» ($coreLabel · $methodLabel) не ответил на URL-test.',
            );
          }
        }
      }
    } catch (e) {
      if (ref.mounted && generation == _autoSelectGeneration) {
        _appendLog('AUTO-SELECT', LogLevel.warn, 'Ошибка фоновой проверки: $e');
      }
    } finally {
      if (_autoSelectInFlight == generation) {
        _autoSelectInFlight = null;
        if (ref.mounted && state.runtime.isAutoSelectProbing) {
          _orchestrator.updateLiveAutoSelectTelemetry(isProbing: false);
        }
      }
    }
  }

  /// Selects an Auto Select goal (clears manual pin, matching Hiddify 6.0).
  Future<void> selectAutoSelectGoal(AutoSelectGoal goal) async {
    if (state.runtime.phase == VpnPhase.recovering) await disconnect();
    _stopAutoSelectLoop();
    final generation = _autoSelectGeneration;
    final prev = state.settings;
    final next = prev.copyWith(
      autoSelectGoal: goal,
      autoSelectManualOverride: false,
    );
    state = state.copyWith(settings: next);
    await _storage.saveSettings(next);
    if (!ref.mounted || generation != _autoSelectGeneration) return;

    if (!state.runtime.nativeXrayTun) {
      _appendLog('AUTO-SELECT', LogLevel.info,
          'Цель автовыбора: ${goal.id} (проверка каждые ${next.effectiveAutoSelectIntervalMinutes} мин).');
    }

    if (!state.runtime.phase.isActive) return;

    final anchor = state.activeDisplayProfile ?? state.selectedProfile;
    if (anchor == null) return;

    final desiredPool = _resolveAutoSelectPool(anchor, next);
    final livePool = _orchestrator.activePool;
    final canSwitchLive = livePool != null &&
        desiredPool != null &&
        _orchestrator.activeSelectorGroupName != null &&
        livePool.resolvedCore == desiredPool.resolvedCore &&
        livePool.usesSpreadGroup == desiredPool.usesSpreadGroup;

    if (canSwitchLive) {
      _orchestrator.updateActivePoolGoal(
        desiredPool.goal,
        effectiveGoal: desiredPool.effectiveGoal,
        warning: desiredPool.warning,
      );
      if (desiredPool.warning != null) {
        _appendLog('AUTO-SELECT', LogLevel.warn, desiredPool.warning!);
      }
      if (desiredPool.usesSpreadGroup) {
        await _orchestrator.switchLivePoolToSpread(
          primaryProfileId:
              state.runtime.activeProfileId ?? desiredPool.initialProfileId,
          spreadIds: desiredPool.spreadMemberIds,
        );
        if (!ref.mounted || generation != _autoSelectGeneration) return;
      }
      _startAutoSelectLoop(runInitialSoon: false);
      unawaited(
        _runAutoSelectRound(
          generation: _autoSelectGeneration,
          isInitialRound: true,
        ),
      );
    } else {
      await _connectWithProfile(anchor, next);
    }
  }

  /// Updates the periodic check interval (`0` = default for the active goal)
  /// without restarting the active tunnel.
  Future<void> setAutoSelectInterval(int minutes) async {
    final clean = minutes.clamp(0, 120);
    final next = state.settings.copyWith(autoSelectIntervalMinutes: clean);
    state = state.copyWith(settings: next);
    await _storage.saveSettings(next);
    if (state.runtime.phase.isActive && !next.autoSelectManualOverride) {
      _startAutoSelectLoop(runInitialSoon: false);
    }
  }

  /// Re-enables Auto Select using the currently saved goal (e.g. from the top
  /// row of the Home dropdown).
  Future<void> enableAutoSelect() =>
      selectAutoSelectGoal(state.settings.autoSelectGoal);

  /// Triggers an immediate live probe round when connected in Auto Select mode
  /// (falling back seamlessly to single-node active ping when only 1 node is
  /// present or no multi-node pool is active).
  Future<void> runAutoSelectNow() async {
    if (!state.runtime.phase.isActive ||
        state.settings.autoSelectManualOverride) {
      return;
    }
    final livePool = _orchestrator.activePool;
    final anchor = state.activeDisplayProfile ?? state.selectedProfile;
    if (state.runtime.nativeXrayTun) {
      if (anchor != null) await testSingleLatency(anchor.id);
      return;
    }
    final pool = livePool ??
        (anchor != null
            ? _resolveAutoSelectPool(anchor, state.settings)
            : null);
    if (pool == null || !pool.isMultiNode) {
      if (anchor != null) {
        await testSingleLatency(anchor.id);
      }
      return;
    }
    await _runAutoSelectRound(
      generation: _autoSelectGeneration,
      isInitialRound: true,
      logManualPing: true,
    );
  }

  Future<void> toggleConnection() async {
    if (state.runtime.phase == VpnPhase.recovering) return disconnect();
    if (_exitingForUpdate || state.runtime.phase.isBusy) return;
    if (state.runtime.phase.isActive) {
      _stopAutoSelectLoop();
      _cancelActiveTunnelSpeedTest();
      await _orchestrator.disconnect();
      return;
    }

    if (!state.connectionAllowed) {
      if (state.setupGate == SetupGate.skipped) openSetup();
      return;
    }
    final profile = state.selectedProfile;
    if (profile == null) {
      _appendLog(
        'UI',
        LogLevel.warn,
        'Нет выбранного профиля. Импортируйте ссылку или добавьте сервер.',
      );
      return;
    }

    // A profile may have been imported, or TUN enabled, after a minimal
    // manual installation. Guide the user back before starting a core.
    if (Platform.isWindows && state.setupPlan.needsSetup) {
      openSetup();
      return;
    }
    await _connectWithProfile(profile, state.settings);
  }

  Future<void> disconnect() async {
    _stopAutoSelectLoop();
    _cancelActiveTunnelSpeedTest();
    await _orchestrator.disconnect();
  }

  Future<void> selectProfile(
    String profileId, {
    bool autoSwitchIfConnected = true,
    bool pinManual = true,
  }) async {
    if (state.runtime.phase == VpnPhase.recovering) await disconnect();
    var nextSettings = state.settings;
    if (pinManual) _stopAutoSelectLoop();
    final generation = _autoSelectGeneration;
    final pinnedChanged = pinManual && !nextSettings.autoSelectManualOverride;
    if (pinnedChanged) {
      nextSettings = nextSettings.copyWith(autoSelectManualOverride: true);
    }

    state = state.copyWith(
      selectedProfileId: profileId,
      settings: nextSettings,
    );
    await _storage.saveSelectedProfileId(profileId);
    if (pinnedChanged) {
      await _storage.saveSettings(nextSettings);
    }

    bool stillSelected() => ref.mounted && generation == _autoSelectGeneration &&
        state.selectedProfileId == profileId && state.runtime.phase.isActive;
    if (autoSwitchIfConnected && stillSelected()) {
      final profile = state.selectedProfile;
      if (profile != null) {
        final livePool = _orchestrator.activePool;
        final activeCore = state.runtime.activeCore;
        final targetCore = state
            .resolveCoreFor(profile, includeAutoSelectPool: false)
            .primaryCore;
        if (livePool != null &&
            livePool.containsProfile(profile.id) &&
            activeCore != null &&
            targetCore == activeCore) {
          final switched = await _orchestrator.switchLivePoolNode(
            profileId: profile.id,
            latencyMs: profile.latencyMs,
          );
          if (!stillSelected()) return;
          if (switched) {
            _appendLog(
              'PROFILES',
              LogLevel.info,
              'Ручной выбор без разрыва TUN → «${profile.name}» (закреплено до выбора цели в Auto select).',
            );
            return;
          }
        }
        await _connectWithProfile(profile, nextSettings);
      }
    }
  }

  Future<void> updateSettings(
    AppSettings next, {
    bool reconnectIfActive = false,
  }) async {
    next = next.withRequiredProtection;
    if (state.runtime.phase == VpnPhase.recovering &&
        (reconnectIfActive || next.nativeTun != state.settings.nativeTun ||
         next.killSwitch != state.settings.killSwitch ||
         next.killSwitchFirewallBlock != state.settings.killSwitchFirewallBlock ||
         next.killSwitchAllowLan != state.settings.killSwitchAllowLan ||
         next.routingMode != state.settings.routingMode ||
         next.globalCore != state.settings.globalCore ||
         next.xrayTunMode != state.settings.xrayTunMode ||
         next.connectionMode != state.settings.connectionMode)) {
      await disconnect();
    }
    if (next.strictPrivacy != state.settings.strictPrivacy &&
        (state.runtime.phase.isActive || state.runtime.phase.isBusy)) {
      _appendLog('ROUTING', LogLevel.warn, 'Перед сменой строгой приватности отключите туннель.');
      return;
    }
    if ((next.lanSharingEnabled || next.requireLocalProxyAuth) &&
        AppSettings.isWeakOrEmptyProxyPassword(next.proxyPassword)) {
      next = next.copyWith(
        proxyPassword: InboundsHelper.generateProxyPassword(),
      );
    }
    final prev = state.settings;
    final prevAutoStart = prev.autoStart;
    final prevStartMinimized = prev.startMinimized;
    final prevKillSwitch = prev.killSwitch;
    final prevFwBlock = prev.killSwitchFirewallBlock;
    final prevKsLan = prev.killSwitchAllowLan;
    final prevCrash = prev.localCrashReports;
    final prevVerboseLogs = prev.verboseCoreLogs;
    if (Platform.isWindows &&
        (next.autoStart != prevAutoStart ||
            (next.autoStart &&
                next.startMinimized != prevStartMinimized &&
                WindowsAutostart.canManage))) {
      final saved = WindowsAutostart.setEnabled(
        next.autoStart,
        minimized: next.startMinimized,
      );
      if (!saved) {
        _appendLog('WINDOWS', LogLevel.warn, 'Не удалось изменить автозапуск tros.');
        next = next.copyWith(
          autoStart: prevAutoStart,
          startMinimized: prevStartMinimized,
        );
      } else if (next.autoStart != prevAutoStart) {
        _appendLog(
          'WINDOWS',
          LogLevel.info,
          next.autoStart
              ? 'Автозапуск с Windows включён (HKCU\\...\\Run${next.startMinimized ? ', свёрнуто' : ''}).'
              : 'Автозапуск с Windows отключён.',
        );
      }
    }
    state = state.copyWith(settings: next);
    await _storage.saveSettings(next);

    if (next.localCrashReports != prevCrash) {
      LocalCrashLogger.enabled = next.localCrashReports;
      _appendLog(
        'DIAG',
        LogLevel.info,
        next.localCrashReports
            ? 'Локальные отчёты о сбоях включены (logs/crash.log, ротация до 2 МБ, без отправки в сеть).'
            : 'Локальные отчёты о сбоях отключены.',
      );
    }

    if (next.verboseCoreLogs != prevVerboseLogs) {
      final reconnectNote = state.runtime.phase.isActive
          ? ' Изменение уровня логов ядра вступит в силу при следующем подключении.'
          : '';
      _appendLog(
        'DIAG',
        LogLevel.info,
        next.verboseCoreLogs
            ? 'Подробные логи (Debug) включены: ядра будут писать info + access логи.$reconnectNote'
            : 'Подробные логи (Debug) выключены: активен тихий режим (только предупреждения и ошибки ядер).$reconnectNote',
      );
    }

    final prevFwActive = prevKillSwitch && prevFwBlock;
    final nextFwActive = next.killSwitch && next.killSwitchFirewallBlock;
    final needsFirewallSync = Platform.isWindows &&
        (nextFwActive != prevFwActive ||
            (nextFwActive && next.killSwitchAllowLan != prevKsLan) ||
            (next.strictPrivacy && !prev.strictPrivacy));

    if (needsFirewallSync) {
      try {
        final svcStatus = await _orchestrator.setKillSwitch(
          enabled: nextFwActive,
          settings: next,
        );
        state = state.copyWith(serviceStatus: svcStatus);
        unawaited(checkFirewallStatus());
      } catch (e) {
        _appendLog('KILLSWITCH', LogLevel.error, e.toString());
        final reverted = next.copyWith(
          routingMode: prev.routingMode,
          killSwitch: prevKillSwitch,
          killSwitchFirewallBlock: prevFwBlock,
          killSwitchAllowLan: prevKsLan,
        );
        state = state.copyWith(settings: reverted);
        await _storage.saveSettings(reverted);
        return;
      }
    }

    final shouldReconnect = reconnectIfActive ||
        nextFwActive != prevFwActive ||
        next.routingMode != prev.routingMode ||
        next.killSwitch != prevKillSwitch ||
        (next.killSwitch && next.killSwitchAllowLan != prevKsLan);

    if (shouldReconnect && state.runtime.phase.isActive) {
      final profile = state.activeDisplayProfile ?? state.selectedProfile;
      if (profile != null) {
        await _connectWithProfile(profile, next);
      }
    }
  }

  Future<String> resetDeviceHwid() async {
    final fresh = DeviceIdentityService.generateRandomHwid();
    await updateSettings(state.settings.copyWith(deviceHwid: fresh));
    _appendLog('DEVICE', LogLevel.info, 'Сгенерирован новый ID устройства (HWID).');
    return fresh;
  }

  Future<String> regenerateConfigEncryptionKey() async {
    final fresh = await DeviceIdentityService.regenerateKeyPair();
    await updateSettings(
      state.settings.copyWith(configEncryptionPublicKey: fresh.publicKeyB64),
    );
    _appendLog(
      'CRYPTO',
      LogLevel.info,
      'Создана новая X25519-пара ключей для шифрования конфигов tros.',
    );
    return fresh.publicKeyB64;
  }

  Future<String> encryptProfileForPublicKey(
    ServerProfile profile, {
    required String recipientPublicKeyB64,
  }) {
    return ProtectedProfileCodec.encryptProfile(
      profile,
      recipientPublicKeyB64: recipientPublicKeyB64,
    );
  }

  Future<int> importFromText(String rawText) async {
    final List<ServerProfile> parsed;
    try {
      parsed = await ProtectedProfileCodec.parseBatchAsync(rawText);
    } catch (e) {
      _appendLog('PARSER', LogLevel.error, 'Ошибка импорта/расшифровки: $e');
      rethrow;
    }
    if (parsed.isEmpty) return 0;

    final updated = [...parsed, ...state.profiles];
    final nextSelected = state.selectedProfileId ?? parsed.first.id;
    state = state.copyWith(
      profiles: updated,
      selectedProfileId: nextSelected,
    );
    await _storage.saveProfiles(updated);
    await _storage.saveSelectedProfileId(nextSelected);
    final protectedCount = parsed.where((p) => p.isProtected).length;
    _appendLog(
      'PARSER',
      LogLevel.info,
      protectedCount > 0
          ? 'Импортировано профилей: ${parsed.length} (защищённых X25519: $protectedCount).'
          : 'Импортировано профилей: ${parsed.length}.',
    );
    return parsed.length;
  }

  Future<void> addRawProfile({
    required String name,
    required VpnCoreType coreType,
    required String rawConfig,
  }) async {
    final profile = ServerProfile(
      id: _uuid.v4(),
      name: name.trim().isEmpty ? 'Raw ${coreType.badge}' : name.trim(),
      protocol: VpnProtocol.raw,
      address: 'raw-config',
      port: 0,
      preferredCore: coreType,
      rawCoreType: coreType,
      rawConfig: rawConfig,
      createdAt: DateTime.now(),
    );
    final updated = [profile, ...state.profiles];
    state = state.copyWith(
      profiles: updated,
      selectedProfileId: profile.id,
    );
    await _storage.saveProfiles(updated);
    await _storage.saveSelectedProfileId(profile.id);
    _appendLog(
      'PROFILES',
      LogLevel.info,
      'Добавлен изолированный Raw-профиль «${profile.name}» для ${coreType.badge}.',
    );
  }

  /// Imports already-parsed standard [ServerProfile](s) extracted from an
  /// inbound-less sing-box / Xray JSON snippet so tros automatically manages
  /// TUN, local proxy ports, DNS, and core auto-selection.
  Future<int> addParsedProfiles({
    required List<ServerProfile> profiles,
    String? customName,
  }) async {
    if (profiles.isEmpty) return 0;
    final trimmedName = customName?.trim() ?? '';
    final normalized = (profiles.length == 1 && trimmedName.isNotEmpty)
        ? [profiles.first.copyWith(name: trimmedName)]
        : profiles;
    final updated = [...normalized, ...state.profiles];
    final nextSelected = normalized.first.id;
    state = state.copyWith(
      profiles: updated,
      selectedProfileId: nextSelected,
    );
    await _storage.saveProfiles(updated);
    await _storage.saveSelectedProfileId(nextSelected);
    _appendLog(
      'PROFILES',
      LogLevel.info,
      normalized.length == 1
          ? 'Импортирован обычный профиль «${normalized.first.name}» из JSON (TUN/порты и DNS управляются tros).'
          : 'Импортировано обычных профилей из JSON: ${normalized.length} (TUN/порты и DNS управляются tros).',
    );
    return normalized.length;
  }

  Future<void> updateProfile(ServerProfile updatedProfile) async {
    final updated = state.profiles
        .map((p) => p.id == updatedProfile.id ? updatedProfile : p)
        .toList();
    state = state.copyWith(profiles: updated);
    await _storage.saveProfiles(updated);
    _appendLog('PROFILES', LogLevel.info, 'Профиль «${updatedProfile.name}» обновлён.');

    if (state.runtime.phase.isActive &&
        state.runtime.activeProfileId == updatedProfile.id) {
      await _connectWithProfile(updatedProfile, state.settings);
    }
  }

  Future<void> deleteProfile(String profileId) async {
    if (state.runtime.phase.isActive &&
        state.runtime.activeProfileId == profileId) {
      await disconnect();
    }
    final updated = state.profiles.where((p) => p.id != profileId).toList();
    final nextSelected = state.selectedProfileId == profileId
        ? (updated.isNotEmpty ? updated.first.id : null)
        : state.selectedProfileId;
    var nextSettings = state.settings;
    var settingsChanged = false;
    if (nextSettings.chainExitMode == ChainHopMode.profile &&
        nextSettings.chainExitProfileId == profileId) {
      nextSettings = nextSettings.copyWith(
        chainExitMode: ChainHopMode.disabled,
        clearChainExitProfile: true,
      );
      settingsChanged = true;
    }
    if (nextSettings.chainEntryMode == ChainHopMode.profile &&
        nextSettings.chainEntryProfileId == profileId) {
      nextSettings = nextSettings.copyWith(
        chainEntryMode: ChainHopMode.disabled,
        clearChainEntryProfile: true,
      );
      settingsChanged = true;
    }
    state = state.copyWith(
      profiles: updated,
      settings: nextSettings,
      selectedProfileId: nextSelected,
      clearSelectedProfile: nextSelected == null,
    );
    await _storage.saveProfiles(updated);
    await _storage.saveSelectedProfileId(nextSelected);
    if (settingsChanged) {
      await _storage.saveSettings(nextSettings);
    }
  }

  Future<String?> addSubscription({
    required String name,
    required String url,
  }) async {
    state = state.copyWith(isUpdatingSubscription: true);
    try {
      final customName = name.trim();
      final sub = Subscription(
        id: _uuid.v4(),
        name: customName.isEmpty
            ? Uri.tryParse(url)?.host ?? 'Подписка'
            : customName,
        url: url.trim(),
      );
      final result = await _subscriptionService.fetch(
        sub,
        settings: state.settings,
        preferServerTitle: customName.isEmpty,
      );
      final nextSubs = [result.subscription, ...state.subscriptions];
      final nextProfiles = [...result.profiles, ...state.profiles];

      state = state.copyWith(
        subscriptions: nextSubs,
        profiles: nextProfiles,
        selectedProfileId: state.selectedProfileId ??
            (result.profiles.isNotEmpty ? result.profiles.first.id : null),
        isUpdatingSubscription: false,
      );
      await _storage.saveSubscriptions(nextSubs);
      await _storage.saveProfiles(nextProfiles);
      _appendLog(
        'SUBSCRIPTION',
        LogLevel.info,
        'Подписка «${result.subscription.name}»: загружено ${result.profiles.length} узлов.',
      );
      return null;
    } catch (e) {
      state = state.copyWith(isUpdatingSubscription: false);
      _appendLog('SUBSCRIPTION', LogLevel.error, 'Ошибка загрузки подписки: $e');
      return e.toString();
    }
  }

  Future<String?> refreshSubscription(String subscriptionId) async {
    final target =
        state.subscriptions.where((s) => s.id == subscriptionId).firstOrNull;
    if (target == null) return null;

    state = state.copyWith(isUpdatingSubscription: true);
    try {
      final result = await _subscriptionService.fetch(
        target,
        settings: state.settings,
      );

      // Preserve stable profile IDs, preferredCore overrides, and last latency
      // so refreshing a subscription NEVER resets selectedProfileId or activeProfileId.
      final oldByEndpoint = <String, List<ServerProfile>>{};
      for (final p in state.profiles.where((p) => p.subscriptionId == subscriptionId)) {
        final key = p.isProtected
            ? 'enc:${p.name}:${p.protocol.id}'
            : '${p.address}:${p.port}:${p.protocol.id}';
        oldByEndpoint.putIfAbsent(key, () => []).add(p);
      }

      final mergedNewNodes = result.profiles.map((node) {
        final key = node.isProtected
            ? 'enc:${node.name}:${node.protocol.id}'
            : '${node.address}:${node.port}:${node.protocol.id}';
        final candidates = oldByEndpoint[key];
        final old = (candidates != null && candidates.isNotEmpty)
            ? candidates.removeAt(0)
            : null;
        if (old != null) {
          return node.copyWith(
            id: old.id,
            latencyMs: old.latencyMs,
            preferredCore: node.protocol == VpnProtocol.raw
                ? (node.rawCoreType ?? old.preferredCore)
                : VpnCoreType.auto,
          );
        }
        return node;
      }).toList();

      final keptOtherProfiles =
          state.profiles.where((p) => p.subscriptionId != subscriptionId).toList();
      final nextProfiles = [...mergedNewNodes, ...keptOtherProfiles];
      final nextSubs = state.subscriptions
          .map((s) => s.id == subscriptionId ? result.subscription : s)
          .toList();

      final selectedStillExists =
          nextProfiles.any((p) => p.id == state.selectedProfileId);
      final nextSelected = selectedStillExists
          ? state.selectedProfileId
          : (nextProfiles.isNotEmpty ? nextProfiles.first.id : null);

      state = state.copyWith(
        subscriptions: nextSubs,
        profiles: nextProfiles,
        selectedProfileId: nextSelected,
        clearSelectedProfile: nextSelected == null,
        isUpdatingSubscription: false,
      );
      await _storage.saveSubscriptions(nextSubs);
      await _storage.saveProfiles(nextProfiles);
      await _storage.saveSelectedProfileId(nextSelected);
      _appendLog(
        'SUBSCRIPTION',
        LogLevel.info,
        'Подписка «${result.subscription.name}» обновлена (${mergedNewNodes.length} узлов).',
      );
      return null;
    } catch (e) {
      state = state.copyWith(isUpdatingSubscription: false);
      _appendLog(
        'SUBSCRIPTION',
        LogLevel.error,
        'Не удалось обновить «${target.name}»: $e',
      );
      return e.toString();
    }
  }

  Future<void> refreshAllSubscriptions() async {
    for (final sub in List<Subscription>.from(state.subscriptions)) {
      await refreshSubscription(sub.id);
    }
  }

  Future<void> deleteSubscription(String subscriptionId) async {
    final activeId = state.runtime.activeProfileId;
    final deletingActive = state.profiles.any(
      (p) => p.id == activeId && p.subscriptionId == subscriptionId,
    );
    if (deletingActive && state.runtime.phase.isActive) {
      await disconnect();
    }

    final nextSubs =
        state.subscriptions.where((s) => s.id != subscriptionId).toList();
    final nextProfiles =
        state.profiles.where((p) => p.subscriptionId != subscriptionId).toList();
    final remainingIds = nextProfiles.map((p) => p.id).toSet();
    var nextSettings = state.settings;
    var settingsChanged = false;
    if (nextSettings.chainExitMode == ChainHopMode.profile &&
        nextSettings.chainExitProfileId != null &&
        !remainingIds.contains(nextSettings.chainExitProfileId)) {
      nextSettings = nextSettings.copyWith(
        chainExitMode: ChainHopMode.disabled,
        clearChainExitProfile: true,
      );
      settingsChanged = true;
    }
    if (nextSettings.chainEntryMode == ChainHopMode.profile &&
        nextSettings.chainEntryProfileId != null &&
        !remainingIds.contains(nextSettings.chainEntryProfileId)) {
      nextSettings = nextSettings.copyWith(
        chainEntryMode: ChainHopMode.disabled,
        clearChainEntryProfile: true,
      );
      settingsChanged = true;
    }
    final selectedStillExists =
        nextProfiles.any((p) => p.id == state.selectedProfileId);
    final nextSelected = selectedStillExists
        ? state.selectedProfileId
        : (nextProfiles.isNotEmpty ? nextProfiles.first.id : null);

    state = state.copyWith(
      subscriptions: nextSubs,
      profiles: nextProfiles,
      settings: nextSettings,
      selectedProfileId: nextSelected,
      clearSelectedProfile: nextSelected == null,
    );
    await _storage.saveSubscriptions(nextSubs);
    await _storage.saveProfiles(nextProfiles);
    await _storage.saveSelectedProfileId(nextSelected);
    if (settingsChanged) {
      await _storage.saveSettings(nextSettings);
    }
    _appendLog('SUBSCRIPTION', LogLevel.info, 'Подписка и её узлы удалены.');
  }

  /// Fast batch URL-test (`generate_204`) using a single ephemeral Clash API
  /// instance per core. Merges latency updates by profile ID so concurrent
  /// profile edits/additions are never overwritten.
  Future<void> testAllLatencies() async {
    if (state.isTestingLatency || state.profiles.isEmpty) return;
    state = state.copyWith(isTestingLatency: true);
    final snapshot = List<ServerProfile>.from(state.profiles);
    _appendLog(
      'URL-TEST',
      LogLevel.info,
      'Запуск пакетного URL-test (generate_204) для ${snapshot.length} узлов...',
    );

    final installedMap = <VpnCoreType, String>{};
    for (final bin in state.coreBinaries) {
      if (bin.resolvedPath != null) {
        installedMap[bin.coreType] = bin.resolvedPath!;
      }
    }

    final activeCtx = _orchestrator.activeProbeContext;
    final activeTunRunning = state.runtime.phase.isActive &&
        (state.runtime.activeMode == ConnectionMode.tun ||
            state.runtime.activeCore == VpnCoreType.amneziaWg);

    final runtimeSnapshot = await _resolveProfilesForMeasurement(snapshot);
    final measured = await RealDelayService.measureBatch(
      profiles: runtimeSnapshot,
      settings: state.settings,
      installedBinaries: installedMap,
      activeContext: activeCtx,
      bypassActiveTun: activeTunRunning,
      onProgress: (profileId, ms) {
        final merged = state.profiles
            .map((p) => p.id == profileId ? p.copyWith(latencyMs: ms) : p)
            .toList();
        state = state.copyWith(profiles: merged);
        if (state.runtime.phase.isActive &&
            state.runtime.activeProfileId == profileId) {
          _orchestrator.updateLiveAutoSelectTelemetry(
            latencyMs: ms > 0 ? ms : null,
            clearLatency: ms <= 0,
            clearJitter: true,
          );
        }
      },
      onDetail: (profileId, result) {
        if (result.latencyMs > 0 &&
            activeCtx != null &&
            profileId == activeCtx.activeProfileId) {
          final name = snapshot
                  .where((p) => p.id == profileId)
                  .firstOrNull
                  ?.name ??
              profileId;
          final coreLabel = result.testedCore?.badge ?? 'PROXY';
          final detail = result.timingLogDetail;
          final timingSuffix = detail.isNotEmpty ? ' ($detail)' : '';
          _appendLog(
            'URL-TEST',
            LogLevel.info,
            'Пинг «$name» ($coreLabel · ${result.methodLabel}): ${result.latencyMs} ms$timingSuffix.',
          );
        }
      },
      onError: (profileId, reason) {
        final name = snapshot
                .where((p) => p.id == profileId)
                .firstOrNull
                ?.name ??
            profileId;
        _appendLog('URL-TEST', LogLevel.warn, '«$name»: $reason');
      },
    );

    state = state.copyWith(isTestingLatency: false);
    await _storage.saveProfiles(state.profiles);

    final reachable = measured.values.where((ms) => ms > 0).length;
    _appendLog(
      'URL-TEST',
      LogLevel.info,
      'URL-test завершён: доступно $reachable из ${snapshot.length} узлов.',
    );
  }

  void _cancelActiveTunnelSpeedTest({bool resetState = true}) {
    _activeSpeedGeneration++;
    _activeSpeedCancelToken?.cancel();
    _activeSpeedCancelToken = null;
    if (resetState &&
        state.activeSpeedTest.phase != ActiveSpeedTestPhase.idle) {
      state = state.copyWith(activeSpeedTest: const ActiveSpeedTestState());
    }
  }

  /// Starts or cancels a live multi-stream Download + Upload speed test
  /// directly through the active tunnel (zero temporary core spawned).
  Future<void> toggleActiveTunnelSpeedTest() async {
    if (!state.runtime.phase.isActive) return;

    if (state.activeSpeedTest.isRunning) {
      _cancelActiveTunnelSpeedTest(resetState: true);
      _appendLog(
        'SPEED-TEST',
        LogLevel.info,
        'Проверка скорости остановлена пользователем.',
      );
      return;
    }

    _cancelActiveTunnelSpeedTest(resetState: false);
    final gen = _activeSpeedGeneration;
    final token = SpeedTestCancelToken();
    _activeSpeedCancelToken = token;

    final profile = state.activeDisplayProfile ?? state.selectedProfile;
    final profileId = profile?.id;
    final sizeMb = state.settings.speedTestSizeMb;
    final activeCtx = _orchestrator.activeProbeContext;

    state = state.copyWith(
      activeSpeedTest: ActiveSpeedTestState(
        phase: ActiveSpeedTestPhase.downloading,
        profileId: profileId,
      ),
    );

    try {
      final res = await SpeedTestService.measureActiveTunnel(
        sizeMb: sizeMb,
        direction: SpeedTestDirection.both,
        activeContext: activeCtx,
        cancelToken: token,
        onProgress: (phase, down, up) {
          if (gen != _activeSpeedGeneration || !state.runtime.phase.isActive) {
            return;
          }
          state = state.copyWith(
            activeSpeedTest: ActiveSpeedTestState(
              phase: phase,
              profileId: profileId,
              downloadMbps: down,
              uploadMbps: up,
            ),
          );
        },
      );

      if (gen != _activeSpeedGeneration ||
          res.cancelled ||
          !state.runtime.phase.isActive) {
        return;
      }

      if (res.downloadMbps == null && res.uploadMbps == null) {
        state = state.copyWith(
          activeSpeedTest: ActiveSpeedTestState(
            phase: ActiveSpeedTestPhase.failed,
            profileId: profileId,
            error: res.error,
          ),
        );
        _appendLog(
          'SPEED-TEST',
          LogLevel.warn,
          'Не удалось измерить скорость «${profile?.name ?? 'Текущее подключение'}» '
              '(${res.routeLabel}): ${res.error ?? 'нет ответа'}.',
        );
        return;
      }

      final completedState = ActiveSpeedTestState(
        phase: ActiveSpeedTestPhase.completed,
        profileId: profileId,
        downloadMbps: res.downloadMbps,
        uploadMbps: res.uploadMbps,
      );

      if (profileId != null) {
        final merged = state.profiles.map((p) {
          if (p.id != profileId) return p;
          return p.copyWith(
            downloadMbps: res.downloadMbps ?? p.downloadMbps,
            uploadMbps: res.uploadMbps ?? p.uploadMbps,
          );
        }).toList();
        state = state.copyWith(
          profiles: merged,
          activeSpeedTest: completedState,
        );
        await _storage.saveProfiles(merged);
      } else {
        state = state.copyWith(activeSpeedTest: completedState);
      }

      final parts = <String>[
        if (res.downloadMbps != null)
          '↓ ${res.downloadMbps!.toStringAsFixed(1)} Мбит/с'
              '${res.usedDownloadFallback ? ' (fallback)' : ''}',
        if (res.uploadMbps != null)
          '↑ ${res.uploadMbps!.toStringAsFixed(1)} Мбит/с',
      ].join(' · ');
      final phaseErrors = <String>[
        if (res.downloadMbps == null)
          '↓ ошибка: ${res.downloadError ?? 'нет ответа'}',
        if (res.uploadMbps == null)
          '↑ ошибка: ${res.uploadError ?? 'нет ответа'}',
      ].join('; ');
      final errorSuffix = phaseErrors.isNotEmpty ? ' ($phaseErrors)' : '';
      _appendLog(
        'SPEED-TEST',
        phaseErrors.isNotEmpty ? LogLevel.warn : LogLevel.info,
        'Скорость «${profile?.name ?? 'Текущее подключение'}» (${res.routeLabel} · $sizeMb МБ): $parts$errorSuffix.',
      );
    } catch (e) {
      if (gen != _activeSpeedGeneration || !state.runtime.phase.isActive) {
        return;
      }
      state = state.copyWith(
        activeSpeedTest: ActiveSpeedTestState(
          phase: ActiveSpeedTestPhase.failed,
          profileId: profileId,
          error: e.toString(),
        ),
      );
      _appendLog('SPEED-TEST', LogLevel.warn, 'Ошибка теста скорости: $e');
    } finally {
      if (identical(_activeSpeedCancelToken, token)) {
        _activeSpeedCancelToken = null;
      }
    }
  }

  /// Real throughput speed test (Download / Upload / Both) honoring General
  /// speed test settings (direction, MB per node, top-N fastest nodes).
  Future<void> runSpeedTest() async {
    if (state.isTestingSpeed || state.profiles.isEmpty) return;
    state = state.copyWith(isTestingSpeed: true);
    final snapshot = List<ServerProfile>.from(state.profiles);
    final settings = state.settings;
    final candidates = SpeedTestService.selectCandidates(
      snapshot,
      maxNodes: settings.speedTestMaxNodes,
    );
    _appendLog(
      'SPEED-TEST',
      LogLevel.info,
      'Запуск теста скорости (${settings.speedTestDirection.label}, '
          '${settings.speedTestSizeMb} МБ) для ${candidates.length} узлов...',
    );

    final installedMap = <VpnCoreType, String>{};
    for (final bin in state.coreBinaries) {
      if (bin.resolvedPath != null) {
        installedMap[bin.coreType] = bin.resolvedPath!;
      }
    }

    try {
      final runtimeSnapshot = await _resolveProfilesForMeasurement(snapshot);
      await SpeedTestService.runBatch(
        profiles: runtimeSnapshot,
        settings: settings,
        installedBinaries: installedMap,
        onProgress: (res, done, total) {
          final merged = state.profiles.map((p) {
            if (p.id != res.profileId) return p;
            return p.copyWith(
              downloadMbps: res.downloadMbps,
              uploadMbps: res.uploadMbps,
            );
          }).toList();
          state = state.copyWith(profiles: merged);
          final name = snapshot
                  .where((p) => p.id == res.profileId)
                  .firstOrNull
                  ?.name ??
              res.profileId;
          final dStr = res.downloadMbps != null
              ? '↓ ${res.downloadMbps!.toStringAsFixed(1)} Mbps'
              : '';
          final uStr = res.uploadMbps != null
              ? '↑ ${res.uploadMbps!.toStringAsFixed(1)} Mbps'
              : '';
          final summary = [dStr, uStr].where((s) => s.isNotEmpty).join(' · ');
          _appendLog(
            'SPEED-TEST',
            LogLevel.info,
            '[$done/$total] «$name»: ${summary.isEmpty ? 'нет ответа' : summary}',
          );
        },
      );
      await _storage.saveProfiles(state.profiles);
      _appendLog('SPEED-TEST', LogLevel.info, 'Тест скорости завершён.');
    } finally {
      state = state.copyWith(isTestingSpeed: false);
    }
  }

  /// Real delay test for a single profile (e.g., from Home ping pill or node menu).
  Future<int> testSingleLatency(String profileId) async {
    if (state.isTestingLatency) return -1;
    final target = state.profiles.where((p) => p.id == profileId).firstOrNull;
    if (target == null) return -1;

    state = state.copyWith(isTestingLatency: true);
    try {
      final installedMap = <VpnCoreType, String>{};
      for (final bin in state.coreBinaries) {
        if (bin.resolvedPath != null) {
          installedMap[bin.coreType] = bin.resolvedPath!;
        }
      }
      final activeCtx = _orchestrator.activeProbeContext;
      final activeTunRunning = state.runtime.phase.isActive &&
          (state.runtime.activeMode == ConnectionMode.tun ||
              state.runtime.activeCore == VpnCoreType.amneziaWg);
      final runtimeTarget = await ProtectedProfileCodec.resolveForRuntime(target);
      final result = await RealDelayService.measure(
        profile: runtimeTarget,
        settings: state.settings,
        installedBinaries: installedMap,
        activeContext: activeCtx,
        bypassActiveTun: activeTunRunning,
      );
      final merged = state.profiles
          .map((p) => p.id == profileId ? p.copyWith(latencyMs: result.latencyMs) : p)
          .toList();
      state = state.copyWith(profiles: merged, isTestingLatency: false);
      if (state.runtime.phase.isActive &&
          state.runtime.activeProfileId == profileId) {
        _orchestrator.updateLiveAutoSelectTelemetry(
          latencyMs: result.latencyMs > 0 ? result.latencyMs : null,
          clearLatency: result.latencyMs <= 0,
          clearJitter: true,
        );
      }
      await _storage.saveProfiles(merged);
      final coreLabel = result.testedCore?.badge ?? (result.isRealProxyTest ? 'PROXY' : 'TCP');
      if (result.latencyMs > 0) {
        final detail = result.timingLogDetail;
        final timingSuffix = detail.isNotEmpty ? ' ($detail)' : '';
        _appendLog(
          'URL-TEST',
          LogLevel.info,
          'Пинг «${target.name}» ($coreLabel · ${result.methodLabel}): ${result.latencyMs} ms$timingSuffix.',
        );
      } else {
        final detail = result.errorDetail?.trim() ?? '';
        _appendLog(
          'URL-TEST',
          LogLevel.warn,
          detail.isNotEmpty
              ? 'Узел «${target.name}» ($coreLabel · ${result.methodLabel}) не ответил на URL-test: $detail'
              : 'Узел «${target.name}» ($coreLabel · ${result.methodLabel}) не ответил на URL-test.',
        );
      }
      return result.latencyMs;
    } catch (e) {
      state = state.copyWith(isTestingLatency: false);
      _appendLog(
        'URL-TEST',
        LogLevel.warn,
        'Ошибка URL-test для «${target.name}»: $e',
      );
      return -1;
    }
  }

  Future<List<ServerProfile>> _resolveProfilesForMeasurement(
    List<ServerProfile> input,
  ) async {
    final resolved = <ServerProfile>[];
    for (final profile in input) {
      if (!profile.isProtected) {
        resolved.add(profile);
        continue;
      }
      try {
        resolved.add(await ProtectedProfileCodec.resolveForRuntime(profile));
      } catch (e) {
        _appendLog(
          'CRYPTO',
          LogLevel.warn,
          'Пропущен защищённый профиль «${profile.name}»: $e',
        );
      }
    }
    return resolved;
  }

  /// Selects the profile with the lowest measured positive real delay.
  Future<ServerProfile?> selectFastestProfile() async {
    final valid = state.profiles
        .where((p) => p.latencyMs != null && p.latencyMs! > 0)
        .toList()
      ..sort((a, b) => a.latencyMs!.compareTo(b.latencyMs!));
    if (valid.isEmpty) return null;

    final fastest = valid.first;
    await selectProfile(fastest.id);
    _appendLog(
      'URL-TEST',
      LogLevel.info,
      'Автовыбор лучшего узла: «${fastest.name}» (${fastest.latencyMs} ms).',
    );
    return fastest;
  }

  Future<void> _reconnectAfterRoutingChange(AppSettings settings) async {
    if (!state.runtime.phase.isActive) return;
    final profile = state.activeDisplayProfile ?? state.selectedProfile;
    if (profile != null) {
      await _connectWithProfile(profile, settings);
    }
  }

  Future<void> addRoutingRule({
    required RuleMatchType matchType,
    String pattern = '',
    List<String>? patterns,
    required RoutingAction action,
    String name = '',
    String note = '',
  }) async {
    final normalizedPatterns = (patterns != null && patterns.isNotEmpty
            ? patterns
            : pattern.split(RegExp(r'[\r\n,;]+')))
        .map((e) {
          if (matchType == RuleMatchType.processName) {
            return RoutingRule.processPattern(e);
          }
          if (matchType == RuleMatchType.domainSuffix) {
            return RoutingRule.normalizeSiteEntry(e);
          }
          return e.trim();
        })
        .where((e) => e.isNotEmpty)
        .toSet()
        .toList();
    if (normalizedPatterns.isEmpty) return;

    final rule = RoutingRule(
      id: _uuid.v4(),
      name: name.trim(),
      matchType: matchType,
      pattern: normalizedPatterns.first,
      patterns: normalizedPatterns,
      action: action,
      note: note.trim(),
    );
    final updated = [...state.rules, rule];
    state = state.copyWith(rules: updated);
    await _storage.saveRules(updated);
    await _reconnectAfterRoutingChange(state.settings);
  }

  Future<void> updateRoutingRule(RoutingRule updatedRule) async {
    final updated = state.rules
        .map((r) => r.id == updatedRule.id ? updatedRule : r)
        .toList();
    state = state.copyWith(rules: updated);
    await _storage.saveRules(updated);
    await _reconnectAfterRoutingChange(state.settings);
  }

  Future<void> toggleRoutingRule(String id, bool enabled) async {
    RoutingRule? toggled;
    final updated = state.rules.map((r) {
      if (r.id == id) {
        toggled = r.copyWith(enabled: enabled);
        return toggled!;
      }
      return r;
    }).toList();

    var nextSettings = state.settings;
    var settingsChanged = false;
    if (toggled?.builtInKey == BuiltInRuleKeys.lan) {
      nextSettings = nextSettings.copyWith(bypassLan: enabled);
      settingsChanged = true;
    } else if (toggled?.builtInKey == BuiltInRuleKeys.ru) {
      nextSettings = nextSettings.copyWith(bypassRu: enabled);
      settingsChanged = true;
    } else if (toggled?.builtInKey == BuiltInRuleKeys.ads) {
      nextSettings = nextSettings.copyWith(blockAds: enabled);
      settingsChanged = true;
    }

    state = state.copyWith(rules: updated, settings: nextSettings);
    await _storage.saveRules(updated);
    if (settingsChanged) {
      await _storage.saveSettings(nextSettings);
    }
    await _reconnectAfterRoutingChange(nextSettings);
  }

  Future<void> reorderRoutingRules(int oldIndex, int newIndex) async {
    if (oldIndex < 0 || oldIndex >= state.rules.length) return;
    final targetIndex = newIndex.clamp(0, state.rules.length - 1);
    if (oldIndex == targetIndex) return;

    final updated = List<RoutingRule>.from(state.rules);
    final item = updated.removeAt(oldIndex);
    updated.insert(targetIndex, item);
    state = state.copyWith(rules: updated);
    await _storage.saveRules(updated);
    await _reconnectAfterRoutingChange(state.settings);
  }

  Future<void> deleteRoutingRule(String id) async {
    final target = state.rules.where((r) => r.id == id).firstOrNull;
    if (target == null || target.isBuiltIn) return;
    final updated = state.rules.where((r) => r.id != id).toList();
    state = state.copyWith(rules: updated);
    await _storage.saveRules(updated);
    await _reconnectAfterRoutingChange(state.settings);
  }

  String exportRoutingRulesJson() =>
      RoutingRulesCodec.exportRulesJson(state.rules);

  Future<int> importRoutingRulesFromText(String raw) async {
    final parsed = RoutingRulesCodec.importRules(raw);
    if (parsed.rules.isEmpty) return 0;

    // Update built-in toggle states if imported JSON includes built-ins;
    // append custom rules deduplicating by ID.
    final current = List<RoutingRule>.from(state.rules);
    var nextSettings = state.settings;
    var importedCount = 0;

    for (final rule in parsed.rules) {
      if (rule.isBuiltIn) {
        final idx =
            current.indexWhere((r) => r.builtInKey == rule.builtInKey);
        if (idx >= 0) {
          current[idx] = current[idx].copyWith(enabled: rule.enabled);
          if (rule.builtInKey == BuiltInRuleKeys.lan) {
            nextSettings = nextSettings.copyWith(bypassLan: rule.enabled);
          } else if (rule.builtInKey == BuiltInRuleKeys.ru) {
            nextSettings = nextSettings.copyWith(bypassRu: rule.enabled);
          } else if (rule.builtInKey == BuiltInRuleKeys.ads) {
            nextSettings = nextSettings.copyWith(blockAds: rule.enabled);
          }
          importedCount++;
        }
      } else {
        final uniqueId =
            current.any((r) => r.id == rule.id) ? _uuid.v4() : rule.id;
        current.add(rule.copyWith(id: uniqueId));
        importedCount++;
      }
    }

    state = state.copyWith(rules: current, settings: nextSettings);
    await _storage.saveRules(current);
    await _storage.saveSettings(nextSettings);
    _appendLog(
      'ROUTING',
      LogLevel.info,
      'Импортировано правил маршрутизации: $importedCount (${parsed.formatLabel}).',
    );
    await _reconnectAfterRoutingChange(nextSettings);
    return importedCount;
  }

  Future<void> resetRoutingRulesToDefault() async {
    final defaults = RoutingRule.defaultBuiltInRules();
    final nextSettings = state.settings.copyWith(
      bypassLan: true,
      bypassRu: true,
      blockAds: false,
      resolveDestination: false,
      blockQuicMode: BlockQuicMode.bySubscription,
    );
    state = state.copyWith(rules: defaults, settings: nextSettings);
    await _storage.saveRules(defaults);
    await _storage.saveSettings(nextSettings);
    _appendLog(
      'ROUTING',
      LogLevel.info,
      'Правила маршрутизации восстановлены по умолчанию.',
    );
    await _reconnectAfterRoutingChange(nextSettings);
  }

  // --- AmneziaVPN-style Site & App Split Tunneling ---

  Future<void> setSiteSplitMode(SplitTunnelMode mode) {
    return updateSettings(
      state.settings.copyWith(siteSplitMode: mode),
      reconnectIfActive: true,
    );
  }

  Future<int> addSiteSplitEntries(List<String> rawEntries) async {
    final existing = state.settings.siteSplitEntries
        .map(RoutingRule.normalizeSiteEntry)
        .where((e) => e.isNotEmpty)
        .toList();
    final seen = existing.toSet();
    var added = 0;
    for (final raw in rawEntries) {
      final norm = RoutingRule.normalizeSiteEntry(raw);
      if (norm.isNotEmpty && seen.add(norm)) {
        existing.add(norm);
        added++;
      }
    }
    if (added == 0) return 0;
    await updateSettings(
      state.settings.copyWith(siteSplitEntries: existing),
      reconnectIfActive: true,
    );
    return added;
  }

  Future<void> removeSiteSplitEntry(String entry) {
    final next = state.settings.siteSplitEntries
        .where((e) => e != entry)
        .toList();
    return updateSettings(
      state.settings.copyWith(siteSplitEntries: next),
      reconnectIfActive: true,
    );
  }

  Future<void> clearSiteSplitEntries() {
    return updateSettings(
      state.settings.copyWith(siteSplitEntries: const []),
      reconnectIfActive: true,
    );
  }

  Future<int> importAmneziaSitesFromText(
    String raw, {
    bool replace = false,
  }) async {
    final parsed = RoutingRulesCodec.importAmneziaSiteList(raw);
    if (parsed.isEmpty) return 0;
    if (replace) {
      await updateSettings(
        state.settings.copyWith(siteSplitEntries: parsed),
        reconnectIfActive: true,
      );
      _appendLog(
        'ROUTING',
        LogLevel.info,
        'Загружен список сайтов (${parsed.length} адресов, замена).',
      );
      return parsed.length;
    }
    final added = await addSiteSplitEntries(parsed);
    _appendLog(
      'ROUTING',
      LogLevel.info,
      'Добавлено в список сайтов: $added из ${parsed.length}.',
    );
    return added;
  }

  Future<void> setAppSplitMode(SplitTunnelMode mode) {
    return updateSettings(
      state.settings.copyWith(splitTunnelMode: mode),
      reconnectIfActive: true,
    );
  }

  Future<int> addAppSplitEntries(List<String> rawExes) async {
    final existing = [...state.settings.splitTunnelApps];
    final seen = existing.map((name) => RoutingRule.processPattern(name).toLowerCase()).toSet();
    var added = 0;
    for (final raw in rawExes) {
      final norm = RoutingRule.processPattern(raw);
      if (norm.isNotEmpty && seen.add(norm.toLowerCase())) {
        existing.add(norm);
        added++;
      }
    }
    if (added == 0) return 0;
    await updateSettings(
      state.settings.copyWith(splitTunnelApps: existing),
      reconnectIfActive: true,
    );
    return added;
  }

  Future<void> removeAppSplitEntry(String exe) {
    final next = state.settings.splitTunnelApps
        .where((e) => e != exe)
        .toList();
    return updateSettings(
      state.settings.copyWith(splitTunnelApps: next),
      reconnectIfActive: true,
    );
  }

  Future<void> clearAppSplitEntries() {
    return updateSettings(
      state.settings.copyWith(splitTunnelApps: const []),
      reconnectIfActive: true,
    );
  }

  // ── DNS cache & reset ──────────────────────────────────────────────────────

  Future<({int deletedFiles, bool liveFlushed, bool systemFlushed})>
      clearDnsCache() {
    return _orchestrator.clearDnsCache();
  }

  Future<void> resetDnsSettingsToDefault() {
    return updateSettings(
      state.settings.copyWith(
        dnsMode: DnsMode.fakeIp,
        remoteDns: DnsConfigCatalog.defaultRemoteDns,
        remoteDnsDomainStrategy: DnsDomainStrategy.preferIpv4,
        directDns: DnsConfigCatalog.defaultDirectDns,
        directDnsDomainStrategy: DnsDomainStrategy.preferIpv4,
        bootstrapDns: DnsConfigCatalog.defaultDirectDns,
      ),
      reconnectIfActive: true,
    );
  }

  // ── Inbounds (Local proxy, LAN sharing, Direct port) ───────────────────────

  Future<String> regenerateProxyPassword() async {
    final fresh = InboundsHelper.generateProxyPassword();
    await updateSettings(
      state.settings.copyWith(proxyPassword: fresh),
      reconnectIfActive: state.settings.lanSharingEnabled ||
          state.settings.requireLocalProxyAuth,
    );
    return fresh;
  }

  Future<void> resetInboundsSettingsToDefault() {
    return updateSettings(
      state.settings.copyWith(
        strictRoute: true,
        tunStack: TunStack.mixed,
        tunMtu: 1500,
        mixedPort: InboundsHelper.defaultMixedPort,
        localProxyEnabled: true,
        keepLocalProxyInTun: false,
        requireLocalProxyAuth: false,
        lanSharingEnabled: false,
        lanSharingPort: InboundsHelper.defaultLanSharingPort,
        directPortEnabled: false,
        directPort: InboundsHelper.defaultDirectPort,
      ),
      reconnectIfActive: true,
    );
  }

  // ── TLS tricks presets & reset ───────────────────────────────────────────

  Future<void> applyTlsFragmentPreset(TlsFragmentPreset preset) {
    return updateSettings(
      state.settings.copyWith(
        tlsFragmentEnabled: true,
        tlsFragmentPackets: preset.packets,
        tlsFragmentLength: preset.length,
        tlsFragmentInterval: preset.interval,
        singBoxFragmentMode: preset.singBoxMode,
      ),
      reconnectIfActive: true,
    );
  }

  Future<void> resetTlsTricksToDefault() {
    return updateSettings(
      state.settings.copyWith(
        tlsFragmentEnabled: false,
        tlsFragmentPackets: TlsTricksHelper.defaultFragmentPackets,
        tlsFragmentLength: TlsTricksHelper.defaultFragmentLength,
        tlsFragmentInterval: TlsTricksHelper.defaultFragmentInterval,
        singBoxFragmentMode: TlsTricksHelper.defaultSingBoxFragmentMode,
        tlsMixedSniCase: false,
        tlsEchEnabled: false,
        utlsFingerprint: TlsTricksHelper.defaultUtlsFingerprint,
        muxEnabled: false,
      ),
      reconnectIfActive: true,
    );
  }

  void clearLogs() {
    state = state.copyWith(logs: const []);
  }

  void _pushLogEntry(LogEntry entry) {
    state = state.copyWith(
      logs: LogRingBuffer.append(
        state.logs,
        entry,
        maxEntries: _maxLogEntries,
      ),
    );
  }

  void _appendLog(String source, LogLevel level, String message) {
    _pushLogEntry(
      LogEntry(
        timestamp: DateTime.now(),
        source: source,
        level: level,
        message: message,
      ),
    );
  }
}

final trosProvider = NotifierProvider<TrosController, TrosAppState>(
  TrosController.new,
);
