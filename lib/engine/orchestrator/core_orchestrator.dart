import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:uuid/uuid.dart';

import '../../data/services/auto_select_service.dart';
import '../../data/services/core_downloader_service.dart';
import '../../data/services/protected_profile_codec.dart';
import '../../data/services/real_delay_service.dart';
import '../../data/services/ruleset_service.dart';
import '../../data/storage/atomic_file_writer.dart';
import '../../domain/models/active_connection.dart';
import '../../domain/models/app_settings.dart';
import '../../domain/models/auto_select_config.dart';
import '../../domain/models/chain_config.dart';
import '../../domain/models/connection_state.dart';
import '../../domain/models/core_selection_engine.dart';
import '../../domain/models/inbounds_config.dart';
import '../../domain/models/log_entry.dart';
import '../../domain/models/routing_rule.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/models/vpn_protocol.dart';
import '../../domain/models/xray_tun_plan.dart';
import '../builders/amneziawg_config_builder.dart';
import '../builders/mihomo_config_builder.dart';
import '../builders/singbox_config_builder.dart';
import '../builders/singbox_tun_precore_builder.dart';
import '../builders/xray_config_builder.dart';
import '../contracts/clash_api_auth.dart';
import '../contracts/core_adapter.dart';
import '../platform/android/android_core_runner.dart';
import '../platform/windows/windows_core_runner.dart';
import '../platform/windows/windows_dns_cache.dart';
import '../platform/windows/windows_service_client.dart';
import '../platform/windows/windows_system_proxy.dart';
import '../platform/windows/xray_tun_probe.dart';
import '../telemetry/core_telemetry_client.dart';

/// Production multi-core lifecycle orchestrator supporting ALL 4 cores:
///   - sing-box (JSON, System Proxy + Privileged TUN + native WireGuard endpoints)
///   - Xray-core (JSON, System Proxy, native or bridged TUN, gRPC stats)
///   - Mihomo / Clash.Meta (YAML, System Proxy + Privileged TUN)
///   - AmneziaWG (INI `.conf`, Privileged native tunnel service + live transfer stats)
class CoreOrchestrator {
  CoreOrchestrator({
    required this.onStateChanged,
    required this.onLog,
    CoreProcessRunner? runner,
    WindowsServiceClient? serviceClient,
    CoreTelemetryClient? telemetry,
    this.customCoresDir,
    this.customRuntimeRootDir,
    this.customRuleSetsDir,
    this.enableSystemProxy = true,
    this.winTunSettleDelay = const Duration(milliseconds: 450),
    this.tunProbe = XrayTunProbe.verify,
    this.strictProbeInterval = const Duration(seconds: 30),
    this.recoveryDelays = const [Duration(seconds: 1), Duration(seconds: 4), Duration(seconds: 12)],
    this.isPortFree = _checkLoopbackPort,
  })  : _runner = runner ??
            (Platform.isWindows ? WindowsCoreRunner() : AndroidCoreRunner()),
        _serviceClient = serviceClient ?? WindowsServiceClient(),
        _telemetry = telemetry ?? CoreTelemetryClient() {
    _bindRunnerStreams();
  }

  static const _dirtyProxyKey = 'tros_dirty_system_proxy';
  static const _xrayTunPreCoreControlPort = 19094;
  static const expectedServiceVersion =
      WindowsServiceClient.expectedServiceVersion;

  final void Function(VpnRuntimeState state) onStateChanged;
  final void Function(LogEntry entry) onLog;

  final CoreProcessRunner _runner;
  final WindowsServiceClient _serviceClient;
  final String? customCoresDir;
  final String? customRuntimeRootDir;
  final String? customRuleSetsDir;
  final bool enableSystemProxy;
  final Duration winTunSettleDelay;
  final Future<void> Function(String, Future<void>) tunProbe;
  final Duration strictProbeInterval;
  final List<Duration> recoveryDelays;
  int _networkEpoch = 0;
  Timer? _networkCheck;
  Future<void> Function()? _checkAfterChange;
  Future<void> Function()? _resumeNative;
  _NativeRecovery? _recovery;
  final _retryClock = Stopwatch()..start();
  final _recentRetries = <Duration>[];
  int _manualIntent = 0;
  Timer? _strictProbeTimer;
  Completer<void>? _strictProbeCancel;
  final Future<bool> Function(int) isPortFree;
  final CoreTelemetryClient _telemetry;
  final RuleSetService _ruleSetService = RuleSetService();
  RuleSetPaths _cachedRuleSets = const RuleSetPaths();
  List<CoreBinaryStatus>? _cachedBinaries;

  RuleSetPaths get ruleSets => _cachedRuleSets;

  final Map<VpnCoreType, CoreConfigBuilder> _builders = const {
    VpnCoreType.singBox: SingBoxConfigBuilder(),
    VpnCoreType.xray: XrayConfigBuilder(),
    VpnCoreType.mihomo: MihomoConfigBuilder(),
    VpnCoreType.amneziaWg: AmneziaWgConfigBuilder(),
  };

  VpnRuntimeState _state = const VpnRuntimeState();
  VpnRuntimeState get state => _state;

  Future<void> _transitionLock = Future<void>.value();
  StreamSubscription<String>? _outSub;
  StreamSubscription<String>? _errSub;
  StreamSubscription<int>? _exitSub;
  Timer? _servicePollTimer;
  bool _servicePollInFlight = false;
  int _lastServiceLogSeq = 0;
  bool _usingPrivilegedService = false;
  bool _ownsSystemProxy = false;
  int _missingServiceStatus = 0;
  String? _nativeSession;
  String? _runToken;
  bool get _hasOwnedSession => _nativeSession != null || _runToken != null;
  int? _nativePid;
  AppLanguage _serviceLanguage = AppLanguage.ru;
  int _disconnectSequence = 0;
  Completer<void>? _nativeCancel;
  bool _intentionalStop = false;
  bool _uiVisible = true;
  int _activeControlPort = AppSettings.defaultClashApiPort;
  String? _activeClashApiSecret;
  AutoSelectPool? _activePool;
  AppSettings? _activeCoreSettings;
  (String, int)? _diagnosticPeer;

  // Equality only, in memory. Do not copy addresses, tokens or configuration
  // into a diagnostic report. Connection mode is the only test variable.
  static int? comparisonFingerprint(ServerProfile profile, AppSettings settings,
      List<RoutingRule> rules, String? engineVersion) {
    try {
      final profileData = profile.toJson()
        ..remove('latencyMs')..remove('downloadMbps')..remove('uploadMbps');
      final preferences = settings.toJson()..remove('xrayTunMode');
      return Object.hash(jsonEncode(profileData), jsonEncode(preferences),
          jsonEncode(rules.map((r) => r.toJson()).toList()), engineVersion);
    } catch (_) {
      return null;
    }
  }

  String? get diagnosticTestUrl => _activeCoreSettings?.connectionTestUrl;

  Future<Map<String, dynamic>?> readNetworkMetrics() async {
    final pid = _state.activePid;
    if (!_usingPrivilegedService || !_state.phase.isActive ||
        _state.engineSession?.hostMetrics != true ||
        _state.activeMode != ConnectionMode.tun || pid == null) {
      return null;
    }
    return _serviceClient.readNetworkMetrics(pid, _diagnosticPeer,
        session: _nativeSession ?? _runToken ?? '',
        allowGateway: _state.engineSession?.allowGateway == true);
  }
  bool _activeHasExitHop = false;
  bool _activeIsRawProfile = false;
  int? _activeRawHttpPort;
  int? get _clashPort => !_state.supportsLiveConnections ? null :
      _state.activeCore == VpnCoreType.xray ? _xrayTunPreCoreControlPort : _activeControlPort;
  DateTime? _lastPrivilegedStopAt;
  final List<String> _recentCoreErrors = [];

  int get activeControlPort => _activeControlPort;
  String? get activeClashApiSecret => _activeClashApiSecret;
  AutoSelectPool? get activePool => _activePool;

  /// Returns live proxy / Clash API coordinates of the active routing
  /// core so URL-test can probe the active node (and live pool siblings)
  /// without spawning temporary binaries.
  ActiveVpnProbeContext? get activeProbeContext {
    final activeCore = _state.activeCore;
    final activeProfileId = _state.activeProfileId;
    final activeMode = _state.activeMode;
    final s = _activeCoreSettings;
    if (_state.phase != VpnPhase.connected ||
        activeCore == null ||
        activeProfileId == null ||
        activeMode == null ||
        s == null) {
      return null;
    }

    final isDefaultDirect = s.routingMode == RoutingMode.direct ||
        (s.routingMode == RoutingMode.rule && s.hasIncludeSplitTunnel);
    final authUser =
        s.requireLocalProxyAuth ? InboundsHelper.defaultProxyUsername : null;
    final authPass =
        s.requireLocalProxyAuth ? s.effectiveProxyPassword : null;

    final poolTags = <String, String>{};
    final pool = _activePool;
    if (pool != null && pool.isMultiNode) {
      for (var i = 0; i < pool.candidates.length; i++) {
        poolTags[pool.candidates[i].id] = AutoSelectPool.nodeTagForIndex(i);
      }
    }

    if (_activeIsRawProfile) {
      return ActiveVpnProbeContext(
        activeProfileId: activeProfileId,
        activeCore: activeCore,
        activeMode: activeMode,
        isRawProfile: true,
        httpProxyPort: _activeRawHttpPort,
      );
    }

    switch (activeCore) {
      case VpnCoreType.xray:
        if (activeMode == ConnectionMode.tun) {
          final nativeProxy = _state.nativeXrayTun && s.isLocalProxyActive && !isDefaultDirect;
          return ActiveVpnProbeContext(
            activeProfileId: activeProfileId,
            activeCore: activeCore,
            activeMode: activeMode,
            socksProxyPort: !_state.nativeXrayTun
                ? InboundsHelper.xrayTunBridgePort(s) : nativeProxy ? s.mixedPort : null,
            httpProxyPort: nativeProxy ? s.mixedPort + 1 : null,
            proxyUsername: nativeProxy ? authUser : null,
            proxyPassword: nativeProxy ? authPass : null,
            clashControlPort: _clashPort,
            clashApiSecret: _activeClashApiSecret,
            activeClashProxyTag: _state.nativeXrayTun ? null : 'xray-socks',
          );
        }
        return ActiveVpnProbeContext(
          activeProfileId: activeProfileId,
          activeCore: activeCore,
          activeMode: activeMode,
          socksProxyPort: !isDefaultDirect ? s.mixedPort : null,
          httpProxyPort: !isDefaultDirect ? s.mixedPort + 1 : null,
          proxyUsername: !isDefaultDirect ? authUser : null,
          proxyPassword: !isDefaultDirect ? authPass : null,
        );

      case VpnCoreType.singBox:
        final activeTag = _activeHasExitHop
            ? 'chain-exit'
            : (poolTags[activeProfileId] ?? 'proxy');
        final canUseMixed = s.isLocalProxyActive && !isDefaultDirect;
        return ActiveVpnProbeContext(
          activeProfileId: activeProfileId,
          activeCore: activeCore,
          activeMode: activeMode,
          isDefaultDirect: isDefaultDirect,
          clashControlPort: _activeControlPort,
          clashApiSecret: _activeClashApiSecret,
          activeClashProxyTag: activeTag,
          poolTagByProfileId: _activeHasExitHop ? const {} : poolTags,
          socksProxyPort: canUseMixed ? s.mixedPort : null,
          httpProxyPort: canUseMixed ? s.mixedPort : null,
          proxyUsername: canUseMixed ? authUser : null,
          proxyPassword: canUseMixed ? authPass : null,
        );

      case VpnCoreType.mihomo:
        final activeTag = _activeHasExitHop
            ? 'tros-exit'
            : (poolTags[activeProfileId] ?? 'tros-node');
        final canUseMixed = s.isLocalProxyActive && !isDefaultDirect;
        return ActiveVpnProbeContext(
          activeProfileId: activeProfileId,
          activeCore: activeCore,
          activeMode: activeMode,
          isDefaultDirect: isDefaultDirect,
          clashControlPort: _activeControlPort,
          clashApiSecret: _activeClashApiSecret,
          activeClashProxyTag: activeTag,
          poolTagByProfileId: _activeHasExitHop ? const {} : poolTags,
          socksProxyPort: canUseMixed ? s.mixedPort : null,
          httpProxyPort: canUseMixed ? s.mixedPort : null,
          proxyUsername: canUseMixed ? authUser : null,
          proxyPassword: canUseMixed ? authPass : null,
        );

      case VpnCoreType.amneziaWg:
      case VpnCoreType.auto:
        return ActiveVpnProbeContext(
          activeProfileId: activeProfileId,
          activeCore: activeCore,
          activeMode: activeMode,
        );
    }
  }

  String? get activeSelectorGroupName {
    if (_activePool == null || !_activePool!.isMultiNode) return null;
    return switch (_state.activeCore) {
      VpnCoreType.singBox => AutoSelectPool.singBoxSelectorTag,
      VpnCoreType.mihomo => AutoSelectPool.mihomoSelectorTag,
      _ => null,
    };
  }

  void setUiVisible(bool visible) {
    _uiVisible = visible;
    _telemetry.setUiVisible(visible);
    if (_usingPrivilegedService) {
      _startServicePolling();
    }
  }

  void _bindRunnerStreams() {
    _outSub = _runner.stdoutLines.listen((line) {
      if (line.trim().isEmpty) return;
      _log(
        _state.activeCore?.badge ?? 'CORE',
        LogEntry.inferLevel(line, fallback: LogLevel.info),
        line,
      );
    });
    _errSub = _runner.stderrLines.listen((line) {
      if (line.trim().isEmpty) return;
      _recentCoreErrors.add(line);
      if (_recentCoreErrors.length > 20) _recentCoreErrors.removeAt(0);
      _log(
        _state.activeCore?.badge ?? 'CORE',
        LogEntry.inferLevel(line, fallback: LogLevel.warn),
        line,
      );
    });
    _exitSub = _runner.exitCodes.listen((code) {
      if (!_intentionalStop &&
          !_usingPrivilegedService &&
          _state.phase == VpnPhase.connected) {
        _log(
          'ORCHESTRATOR',
          LogLevel.error,
          'Процесс ядра завершился неожиданно (код $code). Выполняю откат системного прокси.',
        );
        unawaited(disconnect());
      }
    });
  }

  Future<void> initialize({TrosServiceStatus? startupService}) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final wasDirty = prefs.getBool(_dirtyProxyKey) ?? false;
      if (wasDirty && enableSystemProxy && Platform.isWindows) {
        _log(
          'RECOVERY',
          LogLevel.warn,
          'Обнаружено незавершённое состояние прошлой сессии — восстанавливаю настройки прокси Windows.',
        );
        await WindowsSystemProxy.disable();
        await prefs.setBool(_dirtyProxyKey, false);
      }
    } catch (_) {}

    // Startup orphan recovery: if a previous tros.exe crashed or was force-killed
    // while TrosVpnService was still holding WinTUN (xray + tun-precore / sing-box),
    // cleanly stop the orphaned core now so the first Connect never hits WinTUN races.
    if (Platform.isWindows) {
      try {
        final health = startupService ?? await _serviceClient.checkHealth();
        if (health.reachable && health.running) {
          _log(
            'RECOVERY',
            LogLevel.warn,
            'Обнаружен осиротевший процесс ядра в TrosVpnService (${health.coreType}) — останавливаю и освобождаю WinTUN.',
          );
          await _stopServiceCoreAndWait(
            session: health.nativeXrayTun && health.nativeSession.isNotEmpty
                ? health.nativeSession : null,
            pid: health.pids.firstOrNull,
            runToken: health.runToken.isEmpty ? null : health.runToken,
          );
        }
      } catch (_) {}
    }

    _log(
      'ORCHESTRATOR',
      LogLevel.info,
      'Мульти-ядерный движок готов: sing-box, Xray-core (gRPC), Mihomo, AmneziaWG + Windows Service IPC.',
    );
  }

  Future<TrosServiceStatus> checkServiceStatus() => _serviceClient.checkHealth();

  /// Canonical admin-protected core binaries directory (`C:\ProgramData\tros\cores`).
  static String trustedServiceCoresDirectory() {
    final pd = Platform.environment['ProgramData'] ?? r'C:\ProgramData';
    return p.join(pd, 'tros', 'cores');
  }

  /// Canonical admin-protected service executable path (`C:\ProgramData\tros\service\tros-service.exe`).
  static String trustedServiceBinaryPath() {
    final pd = Platform.environment['ProgramData'] ?? r'C:\ProgramData';
    return p.join(pd, 'tros', 'service', 'tros-service.exe');
  }

  /// Returns true when [binaryPath] resides in a trusted admin-protected
  /// directory accepted by `tros-service.exe` (never user-writable `%APPDATA%`).
  static bool isPathTrustedForService(String binaryPath, VpnCoreType coreType) {
    final dirLower = p.normalize(p.dirname(binaryPath)).toLowerCase();
    if (dirLower.contains(r'\appdata\') || dirLower.contains(r'\temp\')) {
      return false;
    }
    if (dirLower == p.normalize(trustedServiceCoresDirectory()).toLowerCase()) {
      return true;
    }
    for (final envName in const ['ProgramFiles', 'ProgramFiles(x86)']) {
      final pf = Platform.environment[envName];
      if (pf == null || pf.isEmpty) continue;
      if (dirLower == p.normalize(p.join(pf, 'tros', 'cores')).toLowerCase()) {
        return true;
      }
      if (coreType == VpnCoreType.amneziaWg &&
          dirLower == p.normalize(p.join(pf, 'AmneziaWG')).toLowerCase()) {
        return true;
      }
    }
    return false;
  }

  Future<String?> findServiceBinaryPath() async {
    // This file may be elevated. Never pick a newer file from AppData or
    // the current working directory over the one shipped with the client.
    final bundled = p.join(p.dirname(Platform.resolvedExecutable), 'cores', 'tros-service.exe');
    for (final candidate in [bundled, trustedServiceBinaryPath()]) {
      if (await File(candidate).exists()) return candidate;
    }
    return null;
  }

  Future<bool> installWindowsService({bool startOnly = false}) async {
    final exe = await findServiceBinaryPath();
    if (exe == null) {
      _log('SERVICE', LogLevel.error, 'Бинарник tros-service.exe не найден.');
      return false;
    }
    // P0.1: Always stage tros-service.exe inside admin-protected ProgramData\tros\service,
    // NEVER inside user-writable %APPDATA%.
    _log('SERVICE', LogLevel.info, 'Запрос UAC для установки/обновления TrosVpnService...');
    final ok = await WindowsServiceClient.installServiceWithUac(
      exe,
      startOnly: startOnly,
    );
    var status = await checkServiceStatus();
    for (var i = 0; ok && !status.reachable && i < 8; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 350));
      status = await checkServiceStatus();
    }
    if (status.reachable) {
      _log('SERVICE', LogLevel.info, 'Сервис TrosVpnService v${status.version} активен.');
    } else if (!ok) {
      _log('SERVICE', LogLevel.warn, 'Установка сервиса отменена пользователем или завершилась ошибкой.');
    }
    return status.reachable;
  }

  /// Installs/updates an official core binary directly into admin-protected
  /// `C:\ProgramData\tros\cores` through `tros-service.exe` (0 UAC prompts).
  Future<TrosServiceInstallResult> installCoreViaService(
    VpnCoreType coreType, {
    Future<void>? cancelled,
    bool wintunOnly = false,
  }) async {
    final target = wintunOnly ? 'wintun' : coreType.id;
    _log(
      'CORES',
      LogLevel.info,
      'Установка $target через TrosVpnService в ${trustedServiceCoresDirectory()}...',
    );
    final res = await _serviceClient.installCore(target, cancelled: cancelled);
    _cachedBinaries = null;
    return res;
  }

  Future<bool> uninstallWindowsService() async {
    final exe = await findServiceBinaryPath();
    if (exe == null) return false;
    if (_usingPrivilegedService) {
      await disconnect();
    }
    _log('SERVICE', LogLevel.info, 'Запрос UAC для удаления TrosVpnService...');
    await WindowsServiceClient.uninstallServiceWithUac(exe);
    await Future<void>.delayed(const Duration(milliseconds: 500));
    final status = await checkServiceStatus();
    if (!status.reachable) {
      _log('SERVICE', LogLevel.info, 'Сервис TrosVpnService удалён, правила Firewall восстановлены.');
    }
    return !status.reachable;
  }

  /// Only the service knows the validated process paths, adapter and AWG
  /// endpoints. The client supplies user preferences, never WFP exceptions.
  Future<TrosServiceStatus> setKillSwitch({
    required bool enabled,
    required AppSettings settings,
  }) async {
    final health = await _serviceClient.checkHealth();
    if (!health.reachable) {
      throw StateError(
        'Kill Switch требует установленного фонового сервиса TrosVpnService (Настройки → Установить сервис).',
      );
    }
    settings = settings.effectiveForCore;
    if (enabled && settings.strictPrivacy && !health.supportsNativeXrayTun) {
      throw StateError('Обновите службу Windows для строгой приватности.');
    }
    final bootstrapDns = settings.bootstrapDns.trim();
    final st = await _serviceClient.setKillSwitch(
      enabled: enabled,
      allowLan: settings.killSwitchAllowLan,
      bootstrapDns: bootstrapDns.isNotEmpty ? [bootstrapDns] : const [],
    );
    if (st.killSwitch != enabled ||
        (enabled && (!st.hasWfpFilters || settings.strictPrivacy && !st.supportsNativeXrayTun))) {
      throw StateError('Windows не подтвердила состояние фильтров Kill Switch.');
    }
    final isWfp = st.supportsWfpKillSwitch || st.killSwitchBackend == 'wfp';
    _log(
      'KILLSWITCH',
      LogLevel.info,
      enabled
          ? (isWfp
              ? 'Kill Switch включён через Windows Filtering Platform (WFP, фильтров=${st.killSwitchFilters}, LAN=${settings.killSwitchAllowLan ? 'разрешён' : 'заблокирован'}).'
              : 'Kill Switch включён через Windows Firewall (LAN=${settings.killSwitchAllowLan ? 'разрешён' : 'заблокирован'}).')
          : (isWfp
              ? 'Kill Switch выключен, фильтры Windows Filtering Platform (WFP) удалены.'
              : 'Kill Switch выключен, Windows Firewall восстановлен.'),
    );
    return st;
  }

  static const Set<String> _previewSafeExtraKeys = {
    'alterId',
    'congestionControl',
    'udpRelayMode',
    'upMbps',
    'downMbps',
    'obfs',
    'mtu',
    'persistentKeepalive',
    'tlsTricks',
    'utlsDisabled',
    'multiplex',
    'zeroRttHandshake',
    'heartbeat',
    'socksVersion',
    'udpOverTcp',
    'globalPadding',
    'authenticatedLength',
    'maxEarlyData',
    'earlyDataHeaderName',
    'grpcIdleTimeout',
    'grpcPermitWithoutStream',
    'clientVersion',
    'hostKeyAlgorithms',
    'realityKeyShare',
    'plugin',
  };

  static const Set<String> _previewMaskedExtraKeys = {
    'password',
    'obfsPassword',
    'presharedKey',
    'privateKey',
    'username',
  };

  /// Returns a preview-safe copy of [profile] when `profile.isProtected` (or
  /// [forceMask]) is true, scrubbing top-level credentials, all sensitive
  /// `extraParams` secrets (`presharedKey`, `password`, `privateKey`,
  /// `obfsPassword`, `headers`, `httpHosts`, `xhttpExtra`, `wgPeers`, AWG
  /// obfuscation params, unknown keys), and nested `detourChain` hops.
  static ServerProfile maskProfileForPreview(
    ServerProfile profile, {
    bool forceMask = false,
  }) {
    if (!forceMask && !profile.isProtected) return profile;

    final safeExtra = <String, dynamic>{};
    for (final entry in profile.extraParams.entries) {
      final k = entry.key;
      final v = entry.value;
      if (k == 'detourChain' && v is List) {
        final maskedHops = <Map<String, dynamic>>[];
        for (final item in v) {
          if (item is Map) {
            try {
              final hop = ServerProfile.fromJson(
                Map<String, dynamic>.from(item),
              );
              maskedHops.add(
                maskProfileForPreview(hop, forceMask: true).toJson(),
              );
            } catch (_) {}
          }
        }
        if (maskedHops.isNotEmpty) {
          safeExtra['detourChain'] = maskedHops;
        }
      } else if (_previewMaskedExtraKeys.contains(k)) {
        final str = v?.toString() ?? '';
        if (str.isNotEmpty) {
          safeExtra[k] = '••••••••';
        }
      } else if (_previewSafeExtraKeys.contains(k)) {
        safeExtra[k] = v;
      }
      // All other keys (headers, httpHosts, xhttpExtra, wgPeers, hostKey,
      // privateKeyPath, privateKeyPassphrase, pluginOpts, echConfig, ech,
      // reserved, address, dns, allowedIps, AWG H1..H4/I1..I5, custom secrets)
      // are intentionally stripped so nothing leaks into config preview.
    }

    return profile.copyWith(
      address: '••••••••.encrypted',
      port: 443,
      uuidOrPassword: '••••••••-••••-••••-••••-••••••••••••',
      sni: '••••••••',
      publicKey: '••••••••••••••••••••••••••••••••',
      shortId: '••••••••',
      spiderX: profile.spiderX.isNotEmpty ? '/••••••••' : '',
      path: '/••••••••',
      host: '••••••••',
      serviceName: '••••••••',
      extraParams: safeExtra,
      rawConfig: profile.rawConfig != null
          ? '// Зашифрованный профиль (tros-enc:v1): содержимое скрыто'
          : null,
      clearEncryptedBlob: true,
    );
  }

  ConfigBuildResult previewConfig({
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    VpnCoreType? overrideCore,
    ChainContext? chain,
    AutoSelectPool? autoSelectPool,
    Set<VpnCoreType>? installedCores,
    bool nativeServiceReady = false,
  }) {
    final usePool = autoSelectPool != null &&
        autoSelectPool.isMultiNode &&
        overrideCore == null;
    final resolved = overrideCore != null && overrideCore.isConcrete
        ? overrideCore
        : (usePool && !XrayTunPlan.explicitlyRequested(profile, settings)
            ? autoSelectPool.resolvedCore
            : CoreSelectionEngine.resolve(
                profile: profile,
                settings: settings,
                rules: rules,
                chain: chain,
                installedCores: installedCores ??
                    _cachedBinaries
                        ?.where((b) => b.isInstalled)
                        .map((b) => b.coreType)
                        .toSet(),
                multiNodeAutoSelect: false,
              ).primaryCore);

    final plan = XrayTunPlan.resolve(
      core: resolved, profile: profile, settings: settings.effectiveForCore,
      rules: settings.effectiveRulesForCore(rules),
      hasChainOrPool: chain?.isNotEmpty == true || usePool,
      chain: chain, hasPool: usePool,
      nativeInstalled: nativeServiceReady &&
          (_cachedBinaries?.any((b) => b.readyForNativeXray) ?? false),
    );
    final builder = resolved == VpnCoreType.xray
        ? XrayConfigBuilder(tunPlan: plan, preview: true, versionText: _cachedBinaries
            ?.where((b) => b.coreType == resolved).firstOrNull?.versionText)
        : _builders[resolved];
    if (builder == null) {
      return ConfigBuildResult(
        coreType: resolved,
        configContent: '// Неподдерживаемое ядро ${resolved.badge}.',
        fileExtension: 'txt',
      );
    }

    final previewProfile = maskProfileForPreview(profile);
    final previewChain = chain == null || chain.isEmpty
        ? null
        : ChainContext(
            entryHop: chain.entryHop != null
                ? maskProfileForPreview(chain.entryHop!)
                : null,
            exitHop: chain.exitHop != null
                ? maskProfileForPreview(chain.exitHop!)
                : null,
          );
    final previewPool = usePool
        ? autoSelectPool.copyWith(
            candidates:
                autoSelectPool.candidates.map(maskProfileForPreview).toList(),
          )
        : null;
    final hasAnyProtected = profile.isProtected ||
        (chain?.entryHop?.isProtected ?? false) ||
        (chain?.exitHop?.isProtected ?? false) ||
        (autoSelectPool?.candidates.any((c) => c.isProtected) ?? false);

    final effSettings = settings.effectiveForCore;
    final effRules = settings.effectiveRulesForCore(rules);

    try {
      if (plan.blocked) throw UnsupportedError(plan.reason!);
      final result = builder.build(
        profile: previewProfile,
        settings: effSettings,
        rules: effRules,
        controlPort: _controlPortFor(resolved, effSettings),
        ruleSets: _cachedRuleSets,
        chain: previewChain,
        autoSelectPool: previewPool,
      );
      if (hasAnyProtected) {
        return ConfigBuildResult(
          coreType: result.coreType,
          configContent: result.configContent,
          fileExtension: result.fileExtension,
          warnings: [
            'Защищённый конфиг (tros-enc:v1): сервер, UUID и ключи скрыты в предпросмотре.',
            ...result.warnings,
          ],
        );
      }
      return result;
    } on UnsupportedError catch (e) {
      return ConfigBuildResult(
        coreType: resolved,
        configContent: '// Несовместимо с ${resolved.badge}: ${e.message}',
        fileExtension: 'txt',
        warnings: [e.message ?? 'Несовместимый профиль'],
      );
    }
  }

  /// Detects installed core binaries. Uses an in-memory cache so repeated
  /// `connect()` calls avoid spawning 3 version-query processes (~500ms saved).
  Future<List<CoreBinaryStatus>> detectBinaries({
    bool forceRefresh = false,
  }) async {
    if (!forceRefresh && _cachedBinaries != null) {
      final stillValid = _cachedBinaries!.every(
        (b) => b.resolvedPath == null || File(b.resolvedPath!).existsSync(),
      );
      if (stillValid) return _cachedBinaries!;
    }

    final searchDirs = await _coreSearchDirectories();
    final specs = <(VpnCoreType, List<String>)>[
      (VpnCoreType.singBox, [Platform.isWindows ? 'sing-box.exe' : 'sing-box']),
      (VpnCoreType.xray, [Platform.isWindows ? 'xray.exe' : 'xray']),
      (VpnCoreType.mihomo, [Platform.isWindows ? 'mihomo.exe' : 'mihomo']),
      (
        VpnCoreType.amneziaWg,
        Platform.isWindows
            ? ['amneziawg.exe', 'amneziawg-go.exe']
            : ['amneziawg-go'],
      ),
    ];

    final results = await Future.wait(specs.map((spec) async {
      final (type, fileNames) = spec;
      String? found;
      if (type == VpnCoreType.amneziaWg && Platform.isWindows && customCoresDir == null) {
        final system = p.join(Platform.environment['ProgramFiles'] ?? r'C:\Program Files',
            'AmneziaWG', 'amneziawg.exe');
        if (File(system).existsSync()) found = system;
      }
      for (final dir in searchDirs) {
        if (found != null) break;
        for (final name in fileNames) {
          final candidate = p.join(dir, name);
          if (File(candidate).existsSync()) {
            found = candidate;
            break;
          }
        }
        if (found != null) break;
      }

      if (found == null &&
          type == VpnCoreType.amneziaWg &&
          Platform.isWindows) {
        const standardAwg = r'C:\Program Files\AmneziaWG\amneziawg.exe';
        if (File(standardAwg).existsSync()) {
          found = standardAwg;
        }
      }

      String? versionText;
      if (found != null) {
        if (type == VpnCoreType.amneziaWg &&
            p.basename(found).toLowerCase() == 'amneziawg.exe') {
          versionText = 'AmneziaWG Windows Tunnel Service';
        } else {
          versionText = await _runner.queryVersion(
            coreType: type,
            binaryPath: found,
          );
        }
      }

      final missingWintun = Platform.isWindows && found != null &&
          ((type == VpnCoreType.mihomo &&
              !File(p.join(p.dirname(found), 'wintun.dll')).existsSync()) ||
           (type == VpnCoreType.xray && XrayTunPlan.supportedVersion(versionText) &&
              !await CoreDownloaderService.hasNativeWintun(found)));
      return CoreBinaryStatus(
        coreType: type,
        expectedFileName: fileNames.first,
        resolvedPath: found,
        versionText: versionText,
        missingWintun: missingWintun,
        readyForService: !Platform.isWindows || (found != null &&
            isPathTrustedForService(found, type) &&
            (type != VpnCoreType.mihomo || !missingWintun) &&
            (type != VpnCoreType.amneziaWg ||
                p.basename(found).toLowerCase() == 'amneziawg.exe')),
      );
    }));
    _cachedBinaries = results;
    return results;
  }

  // Explorer should open the actual installation, not the writable fallback.
  // AmneziaWG has its own installer and a separate per-core folder link.
  Future<String> coresFolder(
    List<CoreBinaryStatus> binaries,
    TrosServiceStatus service,
  ) async {
    if (customCoresDir != null || !Platform.isWindows) {
      return getCoresInstallDirectory();
    }
    final trusted = trustedServiceCoresDirectory();
    final folders = binaries
        .where((b) => b.isInstalled && b.coreType != VpnCoreType.amneziaWg)
        .map((b) => p.dirname(b.resolvedPath!));
    if (folders.any((dir) => p.equals(dir, trusted))) return trusted;
    if (folders.isNotEmpty) return folders.first;
    if (service.reachable && service.supportsCoreInstall &&
        await Directory(trusted).exists()) {
      return trusted;
    }
    return getCoresInstallDirectory();
  }

  /// Unprivileged downloads must never write to the service's trusted folder.
  Future<String> getCoresInstallDirectory() async {
    if (customCoresDir != null) {
      final dir = Directory(customCoresDir!);
      if (!dir.existsSync()) await dir.create(recursive: true);
      return dir.path;
    }
    final support = await getApplicationSupportDirectory();
    final dir = Directory(p.join(support.path, 'cores'));
    if (!dir.existsSync()) {
      await dir.create(recursive: true);
    }
    return dir.path;
  }

  Future<RuleSetPaths> refreshRuleSetPaths({String? xrayBinaryPath}) async {
    String? xrayPath = xrayBinaryPath;
    if (xrayPath == null) {
      final bins = await detectBinaries();
      xrayPath = bins
          .where((b) => b.coreType == VpnCoreType.xray)
          .firstOrNull
          ?.resolvedPath;
    }
    _cachedRuleSets = await _ruleSetService.discover(
      customRuleSetsDir: customRuleSetsDir,
      xrayBinaryPath: xrayPath,
    );
    return _cachedRuleSets;
  }

  Future<RuleSetPaths> downloadRuleSets({String? xrayBinaryPath}) async {
    _log('RULESETS', LogLevel.info, 'Загрузка актуальных бинарных баз .srs (RU / Ads) и Xray GeoIP/GeoSite...');
    Future<bool> Function()? trustedXrayGeoUpdater;
    if (Platform.isWindows) {
      final svc = await _serviceClient.checkHealth();
      if (svc.reachable && svc.supportsCoreInstall) {
        trustedXrayGeoUpdater = () async {
          try {
            await _serviceClient.installCore('xray-geo');
            return true;
          } catch (_) {
            return false;
          }
        };
      }
    }
    _cachedRuleSets = await _ruleSetService.updateRuleSets(
      xrayBinaryPath: xrayBinaryPath,
      updateTrustedXrayGeo: trustedXrayGeoUpdater,
    );
    _log(
      'RULESETS',
      LogLevel.info,
      'Базы правил обновлены: ${_cachedRuleSets.installedSrsCount}/3 .srs, '
      'Xray geo=${_cachedRuleSets.hasXrayGeoAssets ? 'OK' : 'нет'}.',
    );
    return _cachedRuleSets;
  }

  Future<bool> closeAllActiveConnections() async {
    final port = _clashPort;
    if (port == null) return false;
    final session = _state.sessionKey;
    final ok = await _telemetry.closeAllClashConnections(port, secret: _activeClashApiSecret);
    if (!ok || _state.sessionKey != session) return false;
    _emit(_state.copyWith(activeConnections: const []));
    _log('ORCHESTRATOR', LogLevel.info, 'Все активные соединения сброшены.');
    return true;
  }

  /// Clears persistent core DNS/FakeIP cache files (`cache.db`), flushes live
  /// FakeIP/DNS caches via Clash API when connected, and flushes Windows'
  /// native DNS resolver cache (`DnsFlushResolverCache`).
  Future<({int deletedFiles, bool liveFlushed, bool systemFlushed})>
      clearDnsCache() async {
    var liveFlushed = false;
    final activeCore = _state.activeCore;
    if (_state.phase.isActive && activeCore != null) {
      final clashPort = _clashPort;
      if (clashPort != null) {
        final pathsToFlush = <String>[
          '/cache/fakeip/flush',
          if (activeCore == VpnCoreType.mihomo) '/cache/dns/flush',
        ];
        final client = HttpClient()
          ..connectionTimeout = const Duration(milliseconds: 1200)
          ..findProxy = (_) => 'DIRECT';
        try {
          for (final endpoint in pathsToFlush) {
            try {
              final req = await client
                  .postUrl(Uri.parse('http://127.0.0.1:$clashPort$endpoint'))
                  .timeout(const Duration(milliseconds: 1500));
              final bearer = ClashApiAuth.bearerHeader(_activeClashApiSecret);
              if (bearer != null) {
                req.headers.set(HttpHeaders.authorizationHeader, bearer);
              }
              final resp =
                  await req.close().timeout(const Duration(milliseconds: 1500));
              await resp.drain<void>();
              if (resp.statusCode >= 200 && resp.statusCode < 300) {
                liveFlushed = true;
              }
            } catch (_) {}
          }
        } finally {
          client.close(force: true);
        }
      }
    }

    var deletedFiles = 0;
    try {
      final runtimeRoot = customRuntimeRootDir ??
          p.join((await getApplicationSupportDirectory()).path, 'runtime');
      final candidates = <String>[
        p.join(runtimeRoot, VpnCoreType.singBox.id, 'cache.db'),
        p.join(runtimeRoot, VpnCoreType.xray.id, 'precore_cache.db'),
        p.join(runtimeRoot, VpnCoreType.mihomo.id, 'cache.db'),
        if (Platform.isWindows &&
            (Platform.environment['USERPROFILE']?.isNotEmpty ?? false))
          p.join(
            Platform.environment['USERPROFILE']!,
            '.config',
            'mihomo',
            'cache.db',
          ),
      ];
      for (final filePath in candidates) {
        final f = File(filePath);
        if (!f.existsSync()) continue;
        try {
          await f.delete();
          deletedFiles++;
        } catch (_) {
          // File may be open by active core; live API flush handled it above.
        }
      }
    } catch (_) {}

    final systemFlushed = WindowsDnsCache.flushSystemDnsCache();
    _log(
      'DNS',
      LogLevel.info,
      'Кэш DNS очищен: файлов удалено=$deletedFiles, '
      'кэш ядра=${liveFlushed ? 'сброшен' : 'неактивен'}, '
      'Windows DNS=${systemFlushed ? 'сброшен' : 'пропущен'}.',
    );
    return (
      deletedFiles: deletedFiles,
      liveFlushed: liveFlushed,
      systemFlushed: systemFlushed,
    );
  }

  /// Switches the active proxy node inside the already-running Clash API pool
  /// (`sing-box` / `Mihomo`) in ~1ms without restarting the core or dropping TUN.
  Future<bool> switchLivePoolNode({
    required String profileId,
    int? latencyMs,
    int? jitterMs,
  }) async {
    final group = activeSelectorGroupName;
    final pool = _activePool;
    if (_state.phase != VpnPhase.connected || group == null || pool == null) {
      return false;
    }
    final tag = pool.tagForProfileId(profileId);
    if (tag == null) return false;

    final session = _state.sessionKey;
    final ok = await ClashProxyApi.selectProxy(
      port: _activeControlPort,
      groupName: group,
      proxyName: tag,
      secret: _activeClashApiSecret,
    );
    if (!ok || _state.sessionKey != session || !identical(pool, _activePool)) return false;

    _emit(
      _state.copyWith(
        activeProfileId: profileId,
        activeLatencyMs: latencyMs,
        clearActiveLatency: latencyMs == null,
        activeJitterMs: jitterMs,
        clearActiveJitter: jitterMs == null,
        activeSpreadProfileIds: const [],
      ),
    );
    return true;
  }

  /// Re-engages Mihomo's `tros-spread` load-balance group live via Clash API.
  Future<bool> switchLivePoolToSpread({
    required String primaryProfileId,
    required List<String> spreadIds,
    int? latencyMs,
  }) async {
    final pool = _activePool;
    if (_state.phase != VpnPhase.connected ||
        _state.activeCore != VpnCoreType.mihomo ||
        pool == null ||
        !pool.usesSpreadGroup) {
      return false;
    }
    final session = _state.sessionKey;
    final ok = await ClashProxyApi.selectProxy(
      port: _activeControlPort,
      groupName: AutoSelectPool.mihomoSelectorTag,
      proxyName: AutoSelectPool.mihomoSpreadGroupTag,
      secret: _activeClashApiSecret,
    );
    if (!ok || _state.sessionKey != session || !identical(pool, _activePool)) return false;

    _emit(
      _state.copyWith(
        activeProfileId: primaryProfileId,
        activeLatencyMs: latencyMs,
        clearActiveLatency: latencyMs == null,
        clearActiveJitter: true,
        activeSpreadProfileIds: spreadIds,
      ),
    );
    return true;
  }

  /// Updates the active pool's goal in place when switching goals live over
  /// Clash API without restarting the core.
  void updateActivePoolGoal(
    AutoSelectGoal goal, {
    AutoSelectGoal? effectiveGoal,
    String? warning,
  }) {
    final pool = _activePool;
    if (pool == null) return;
    _activePool = pool.copyWith(
      goal: goal,
      effectiveGoal: effectiveGoal ?? goal,
      warning: warning,
    );
    _emit(
      _state.copyWith(
        autoSelectNote: warning,
        clearAutoSelectNote: warning == null,
      ),
    );
  }

  /// Updates live Auto Select ping/jitter telemetry without touching the tunnel.
  void updateLiveAutoSelectTelemetry({
    int? latencyMs,
    bool clearLatency = false,
    int? jitterMs,
    bool clearJitter = false,
    bool? isProbing,
    List<String>? spreadIds,
    String? note,
    bool clearNote = false,
  }) {
    if (_state.phase != VpnPhase.connected) return;
    _emit(
      _state.copyWith(
        activeLatencyMs: latencyMs,
        clearActiveLatency: clearLatency,
        activeJitterMs: jitterMs,
        clearActiveJitter: clearJitter,
        isAutoSelectProbing: isProbing,
        activeSpreadProfileIds: spreadIds,
        autoSelectNote: note,
        clearAutoSelectNote: clearNote,
      ),
    );
  }

  /// Connects (or atomically switches) to [profile] with full isolation & pre-flight checks.
  Future<void> connect({
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    ChainContext? chain,
    AutoSelectPool? autoSelectPool,
  }) {
    if (_recovery != null) _cancelNativeStart();
    _manualIntent++;
    _recentRetries.clear();
    return _connect(profile: profile, settings: settings, rules: rules,
        chain: chain, autoSelectPool: autoSelectPool);
  }

  Future<void> _connect({
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    ChainContext? chain,
    AutoSelectPool? autoSelectPool,
  }) {
    final connectSequence = _disconnectSequence;
    final connecting = Stopwatch()..start();
    return _enqueue(() async {
      if (connectSequence != _disconnectSequence) return;
      if (_hasOwnedSession && !_usingPrivilegedService &&
          !await _releaseServiceSession()) {
        _emit(VpnRuntimeState(phase: VpnPhase.error, errorMessage: _serviceStopError));
        return;
      }
      final wasConnected = _state.phase == VpnPhase.connected ||
          _runner.isRunning ||
          _usingPrivilegedService;
      final previousState = _state;
      // Older settings files may combine "All traffic" with a proxy-only
      // inbound. Do not start a partial route under the full-tunnel label.
      if (settings.routingMode == RoutingMode.global &&
          settings.effectiveForCore.connectionMode != ConnectionMode.tun) {
        _emit(previousState.copyWith(
          phase: wasConnected ? VpnPhase.connected : VpnPhase.error,
          errorMessage: settings.language == AppLanguage.en
              ? 'All traffic requires TUN. Select TUN or switch to Rules.'
              : 'Для режима «Весь трафик» нужен TUN. Включите TUN или выберите «По правилам».',
        ));
        return;
      }

      // 0. Decrypt protected profiles (main + chain hops + auto-select pool) transiently in memory.
      final ServerProfile runtimeProfile;
      ChainContext? runtimeChain;
      AutoSelectPool? runtimePool;
      try {
        runtimeProfile = await ProtectedProfileCodec.resolveForRuntime(profile);
        if (chain != null && chain.isNotEmpty) {
          final entry = chain.entryHop != null
              ? await ProtectedProfileCodec.resolveForRuntime(chain.entryHop!)
              : null;
          final exit = chain.exitHop != null
              ? await ProtectedProfileCodec.resolveForRuntime(chain.exitHop!)
              : null;
          runtimeChain = ChainContext(entryHop: entry, exitHop: exit);
        }
        if (autoSelectPool != null && autoSelectPool.isMultiNode) {
          final decryptedCands = <ServerProfile>[];
          for (final cand in autoSelectPool.candidates) {
            try {
              decryptedCands.add(
                await ProtectedProfileCodec.resolveForRuntime(cand),
              );
            } catch (e) {
              _log(
                'AUTO-SELECT',
                LogLevel.warn,
                'Узел «${cand.name}» пропущен (ошибка расшифровки): $e',
              );
            }
          }
          if (decryptedCands.length >= 2) {
            final initId =
                decryptedCands.any((c) => c.id == autoSelectPool.initialProfileId)
                    ? autoSelectPool.initialProfileId
                    : decryptedCands.first.id;
            runtimePool = autoSelectPool.copyWith(
              candidates: decryptedCands,
              initialProfileId: initId,
            );
          }
        }
      } catch (e) {
        final msg = e.toString();
        _log('CRYPTO', LogLevel.error, msg);
        _emit(
          previousState.copyWith(
            phase: wasConnected ? VpnPhase.connected : VpnPhase.error,
            errorMessage: msg,
          ),
        );
        return;
      }

      final effSettings = settings.effectiveForCore;
      final effRules = settings.effectiveRulesForCore(rules);
      if (effSettings.killSwitch) {
        _log(
          'KILLSWITCH',
          LogLevel.info,
          'Строгий режим Kill Switch: TUN + strict_route, прямые маршруты для региона отключены, LAN=${settings.killSwitchAllowLan ? 'разрешён' : 'заблокирован'}.',
        );
      }

      // 1. Locate binaries (cached!) & deterministically resolve primary + 1x silent fallback core.
      final allBins = await detectBinaries();
      final installedCores = allBins
          .where((b) => b.isInstalled)
          .map((b) => b.coreType)
          .toSet();

      final initialActiveProfileId =
          runtimePool != null ? runtimePool.initialProfileId : profile.id;
      final initialRuntimeProfile = runtimePool != null
          ? (runtimePool.candidates
                  .where((c) => c.id == initialActiveProfileId)
                  .firstOrNull ??
              runtimeProfile)
          : runtimeProfile;

      final resolution = CoreSelectionEngine.resolve(
        profile: initialRuntimeProfile,
        settings: settings,
        rules: effRules,
        chain: runtimeChain,
        installedCores: installedCores,
        multiNodeAutoSelect: runtimePool != null,
      );

      if (!resolution.isCompatible) {
        final msg = resolution.incompatibilityError ?? 'Несовместимая конфигурация цепи/профиля.';
        _log('ORCHESTRATOR', LogLevel.error, msg);
        _emit(
          previousState.copyWith(
            phase: wasConnected ? VpnPhase.connected : VpnPhase.error,
            errorMessage: msg,
          ),
        );
        return;
      }

      if (resolution.warning != null && runtimePool == null) {
        _log('ORCHESTRATOR', LogLevel.warn, resolution.warning!);
      }

      final requested = XrayTunPlan.explicitlyRequested(runtimeProfile, settings);
      final primaryCore = requested
          ? VpnCoreType.xray
          : runtimePool?.resolvedCore ?? resolution.primaryCore;
      final autoNativeReady = Platform.isWindows &&
          effSettings.connectionMode == ConnectionMode.tun &&
          effSettings.xrayTunMode == XrayTunMode.auto &&
          allBins.any((b) => b.readyForNativeXray) &&
          (await _serviceClient.checkHealth()).supportsNativeXrayTun;
      XrayTunPlan planFor(VpnCoreType core) => XrayTunPlan.resolve(
        core: core,
        profile: requested ? runtimeProfile : initialRuntimeProfile,
        settings: effSettings,
        rules: effRules,
        hasChainOrPool: runtimeChain?.isNotEmpty == true ||
            runtimePool != null || (requested && autoSelectPool?.isMultiNode == true),
        chain: runtimeChain,
        hasPool: runtimePool != null || (requested && autoSelectPool?.isMultiNode == true),
        nativeInstalled: autoNativeReady,
      );
      final plan = planFor(primaryCore);
      if (plan.blocked) {
        final message = '${primaryCore.badge} · ${plan.reason}';
        _log('XRAY', LogLevel.warn, message);
        _emit(previousState.copyWith(
          phase: wasConnected ? VpnPhase.connected : VpnPhase.error,
          errorMessage: message,
        ));
        return;
      }
      final fallbackCore = settings.globalCore.isConcrete || plan.native
          ? null
          : (runtimePool != null ? runtimePool.fallbackCore : resolution.fallbackCore);
      final previousCore = previousState.activeCore;

      _log(
        'ORCHESTRATOR',
        LogLevel.info,
        'Выбор ядра: ${primaryCore.badge} (${resolution.reason})${fallbackCore != null ? ', резерв: ${fallbackCore.badge}' : ''}.',
      );

      // 2. Attempt #1 on the deterministically selected primary core.
      final firstAttempt = await _attemptCoreConnect(
        connectSequence: connectSequence,
        plan: plan,
        connecting: connecting,
        resolution: resolution,
        resolvedCore: primaryCore,
        initialActiveProfileId: initialActiveProfileId,
        initialRuntimeProfile: initialRuntimeProfile,
        settings: settings,
        effSettings: effSettings,
        effRules: effRules,
        runtimeChain: runtimeChain,
        runtimePool: runtimePool,
        allBins: allBins,
        wasConnected: wasConnected,
        previousCore: previousCore,
      );
      if (connectSequence != _disconnectSequence) return;
      if (firstAttempt.succeeded) {
        if (plan.native && _state.phase == VpnPhase.connected && effSettings.nativeTun.recovery) {
          // Keep the original encrypted profiles, never the transient decoded hops.
          final savedRules = List<RoutingRule>.unmodifiable(rules);
          _resumeNative = () => _connect(
            profile: profile, chain: chain, rules: savedRules,
            settings: settings.copyWith(xrayTunMode: XrayTunMode.native,
                globalCore: VpnCoreType.xray, autoSelectManualOverride: true),
          );
        }
        return;
      }

      // 3. Silent 1x Fallback (`sing-box <-> Xray`, `Mihomo -> sing-box`, or
      //    plain WireGuard `AmneziaWG -> sing-box`). Strictly bounded to 1 retry,
      //    never runs for Raw configs, Debug Overrides, or environmental errors.
      final canTryFallback = firstAttempt.fallbackEligible &&
          fallbackCore != null &&
          fallbackCore != primaryCore &&
          initialRuntimeProfile.protocol != VpnProtocol.raw &&
          !settings.globalCore.isConcrete;

      final fallbackPlan = canTryFallback ? planFor(fallbackCore) : null;
      final fallbackHasBinary = canTryFallback && fallbackPlan != null &&
          allBins.any((b) => b.coreType == fallbackCore && b.isInstalled) &&
          !fallbackPlan.blocked &&
          (!fallbackPlan.bridge ||
              allBins.any(
                (b) => b.coreType == VpnCoreType.singBox && b.isInstalled,
              ));

      if (canTryFallback && fallbackHasBinary) {
        _log(
          'ORCHESTRATOR',
          LogLevel.warn,
          '${primaryCore.badge} не запустился (${firstAttempt.errorMessage}) — тихий переход на ${fallbackCore.badge} (1/1)...',
        );

        AutoSelectPool? fallbackPool;
        if (runtimePool != null &&
            (fallbackCore == VpnCoreType.singBox ||
                fallbackCore == VpnCoreType.mihomo)) {
          final compatCands = runtimePool.candidates
              .where(
                (c) => CoreCapabilities.check(
                  core: fallbackCore,
                  protocol: c.protocol,
                  transport: c.transport,
                  security: c.security,
                  rawCoreType: c.rawCoreType,
                ).supported,
              )
              .toList();
          if (compatCands.length >= 2) {
            final initId =
                compatCands.any((c) => c.id == initialActiveProfileId)
                    ? initialActiveProfileId
                    : compatCands.first.id;
            fallbackPool = runtimePool.copyWith(
              resolvedCore: fallbackCore,
              clearFallbackCore: true,
              candidates: compatCands,
              initialProfileId: initId,
              effectiveGoal: fallbackCore == VpnCoreType.mihomo
                  ? runtimePool.effectiveGoal
                  : (runtimePool.effectiveGoal == AutoSelectGoal.spread
                      ? AutoSelectGoal.mostStable
                      : runtimePool.effectiveGoal),
              spreadMemberIds: fallbackCore == VpnCoreType.mihomo
                  ? runtimePool.spreadMemberIds
                  : const [],
            );
          }
        }

        final secondAttempt = await _attemptCoreConnect(
          connectSequence: connectSequence,
          plan: fallbackPlan,
          connecting: connecting,
          resolution: resolution,
          fallbackFrom: primaryCore,
          failure: firstAttempt.failure,
          resolvedCore: fallbackCore,
          initialActiveProfileId: fallbackPool?.initialProfileId ?? initialActiveProfileId,
          initialRuntimeProfile: fallbackPool?.candidates
              .where((p) => p.id == fallbackPool!.initialProfileId).firstOrNull ?? initialRuntimeProfile,
          settings: settings,
          effSettings: effSettings,
          effRules: effRules,
          runtimeChain: runtimeChain,
          runtimePool: fallbackPool,
          allBins: allBins,
          wasConnected: wasConnected && !firstAttempt.toreDownPrevious,
          previousCore:
              firstAttempt.toreDownPrevious ? primaryCore : previousCore,
        );
        if (secondAttempt.succeeded) {
          _log(
            'ORCHESTRATOR',
            LogLevel.info,
            'Тихий переход на ${fallbackCore.badge} выполнен успешно.',
          );
          return;
        }

        final toreDown =
            firstAttempt.toreDownPrevious || secondAttempt.toreDownPrevious;
        final combinedErr =
            '${primaryCore.badge}: ${firstAttempt.errorMessage} · Запасное ${fallbackCore.badge}: ${secondAttempt.errorMessage}';
        _emit(
          toreDown
              ? VpnRuntimeState(phase: VpnPhase.error, errorMessage: combinedErr)
              : previousState.copyWith(
                  phase: wasConnected ? VpnPhase.connected : VpnPhase.error,
                  errorMessage: combinedErr,
                ),
        );
        return;
      }

      _emit(
        firstAttempt.toreDownPrevious
            ? VpnRuntimeState(
                phase: VpnPhase.error,
                errorMessage: firstAttempt.errorMessage,
              )
            : previousState.copyWith(
                phase: wasConnected ? VpnPhase.connected : VpnPhase.error,
                errorMessage: firstAttempt.errorMessage,
              ),
      );
    });
  }

  /// Executes a single isolated connect attempt for [resolvedCore]. Never recurses.
  Future<_CoreAttemptResult> _attemptCoreConnect({
    required int connectSequence,
    required XrayTunPlan plan,
    required Stopwatch connecting,
    required CoreResolution resolution,
    VpnCoreType? fallbackFrom,
    StartFailure? failure,
    required VpnCoreType resolvedCore,
    required String initialActiveProfileId,
    required ServerProfile initialRuntimeProfile,
    required AppSettings settings,
    required AppSettings effSettings,
    required List<RoutingRule> effRules,
    required ChainContext? runtimeChain,
    required AutoSelectPool? runtimePool,
    required List<CoreBinaryStatus> allBins,
    required bool wasConnected,
    required VpnCoreType? previousCore,
  }) async {
    EngineSession sessionInfo([TrosServiceStatus? service]) {
      final profile = initialRuntimeProfile;
      final tun = effSettings.connectionMode == ConnectionMode.tun;
      final oneNode = runtimePool == null && runtimeChain?.isNotEmpty != true &&
          !profile.hasDetourChain && profile.protocol != VpnProtocol.raw;
      final isManaged = tun && profile.protocol != VpnProtocol.raw &&
          (resolvedCore == VpnCoreType.xray || resolvedCore == VpnCoreType.singBox);
      final lan = effRules.where((r) => r.builtInKey == BuiltInRuleKeys.lan)
          .firstOrNull?.enabled ?? effSettings.bypassLan;
      final automatic = runtimePool != null;
      final manual = resolution.isDebugOverride;
      final protocol = profile.protocol.label;
      final explanation = manual ? 'Ядро выбрано вручную'
          : automatic ? 'Автовыбор сервера · ${resolvedCore.badge}'
          : resolution.reason;
      final english = manual ? 'Manually selected engine'
          : automatic ? 'Auto select · ${resolvedCore.badge}'
          : profile.protocol == VpnProtocol.raw ? 'Engine specified by the imported configuration'
          : effSettings.tlsFragmentEnabled ? 'TLS fragmentation · $protocol'
          : !oneNode ? 'Engine compatible with all hops'
          : profile.security == SecurityType.reality ? '$protocol + REALITY · ${resolution.primaryCore.badge}'
          : '$protocol · ${resolution.primaryCore.badge}';
      return EngineSession(
        connectMs: connecting.elapsedMilliseconds,
        selection: explanation,
        selectionEn: english,
        bridgeReason: plan.bridge ? plan.reason : null,
        fallbackFrom: fallbackFrom,
        failure: failure,
        managedTun: isManaged,
        hostMetrics: service?.supportsNetworkMetrics == true,
        allowGateway: service?.supportsNetworkMetrics == true && isManaged &&
            lan && !effSettings.killSwitch && !effSettings.strictPrivacy,
        comparisonKey: oneNode && resolvedCore == VpnCoreType.xray && tun &&
            fallbackFrom == null && !wasConnected && effSettings.routingMode == RoutingMode.global
            ? comparisonFingerprint(profile, effSettings, effRules,
                allBins.where((b) => b.coreType == resolvedCore).firstOrNull?.versionText)
            : null,
      );
    }

    // 1. Validate capability matrix across main profile, embedded detour chains, AND Chain hops BEFORE touching tunnel.
    final hopsToCheck = <(ServerProfile, bool)>[
      (initialRuntimeProfile, false),
      for (final d in initialRuntimeProfile.detourChainProfiles) (d, true),
      if (runtimeChain?.entryHop != null) ...[
        (runtimeChain!.entryHop!, true),
        for (final d in runtimeChain.entryHop!.detourChainProfiles) (d, true),
      ],
      if (runtimeChain?.exitHop != null) ...[
        (runtimeChain!.exitHop!, true),
        for (final d in runtimeChain.exitHop!.detourChainProfiles) (d, true),
      ],
    ];
    for (final (hop, isChainHop) in hopsToCheck) {
      final compat = CoreCapabilities.check(
        core: resolvedCore,
        protocol: hop.protocol,
        transport: hop.transport,
        security: hop.security,
        rawCoreType: hop.rawCoreType,
        isChainHop: isChainHop,
      );
      if (!compat.supported) {
        final msg = compat.reason ?? 'Несовместимое ядро ${resolvedCore.badge}';
        _log('ORCHESTRATOR', LogLevel.error, msg);
        return _CoreAttemptResult.fallbackEligible(msg, failure: StartFailure.config, toreDownPrevious: false);
      }
    }

    final builder = _builders[resolvedCore];
    if (builder == null) {
      final msg = 'Адаптер ${resolvedCore.badge} недоступен.';
      _log('ORCHESTRATOR', LogLevel.error, msg);
      return _CoreAttemptResult.fallbackEligible(msg, failure: StartFailure.missing, toreDownPrevious: false);
    }

    final needsPrivilegedService = Platform.isWindows &&
        (effSettings.connectionMode == ConnectionMode.tun ||
            resolvedCore == VpnCoreType.amneziaWg);

    TrosServiceStatus? svcHealth;
    if (needsPrivilegedService) {
      svcHealth = await _serviceClient.checkHealth();
      if (!svcHealth.reachable) {
        final msg = resolvedCore == VpnCoreType.amneziaWg
            ? 'Для AmneziaWG требуется фоновый сервис TrosVpnService. Откройте Настройки → «Установить сервис (1× UAC)».'
            : 'Для режима TUN / Kill Switch требуется фоновый сервис TrosVpnService. Откройте Настройки → Kill switch или Движок → «Установить сервис (1× UAC)».';
        _log('SERVICE', LogLevel.warn, msg);
        return _CoreAttemptResult.hardFailure(msg);
      }
    }

    if (effSettings.killSwitch && effSettings.killSwitchFirewallBlock &&
        (svcHealth == null || !svcHealth.hasWfpFilters || !svcHealth.supportsNativeXrayTun)) {
      return _CoreAttemptResult.hardFailure(settings.language == AppLanguage.en
          ? 'Update the Windows service to 1.6.1+ and verify Kill Switch before connecting.'
          : 'Обновите службу Windows до 1.6.1+ и проверьте Kill Switch перед подключением.');
    }
    var effectiveBins = allBins;
    if (plan.native) {
      if (effSettings.isLocalProxyActive && svcHealth?.supportsNativePorts != true) {
        return _CoreAttemptResult.hardFailure(settings.language == AppLanguage.en
            ? 'Local proxy ports in Native TUN require Windows service 1.7.0+.'
            : 'Для локальных портов Native TUN обновите службу Windows до 1.7.0+.');
      }
      final protected = effSettings.killSwitch && effSettings.killSwitchFirewallBlock;
      if (svcHealth == null || !svcHealth.supportsNativeXrayTun ||
          protected != svcHealth.killSwitch || (protected && !svcHealth.hasWfpFilters)) {
        return _CoreAttemptResult.hardFailure(settings.language == AppLanguage.en
            ? 'Xray Native TUN requires service 1.6.1+ and matching Kill Switch state.'
            : 'Для Xray Native TUN нужны служба 1.6.1+ и подтверждённое состояние Kill Switch.');
      }
      final xray = allBins.where((b) => b.coreType == VpnCoreType.xray).firstOrNull;
      if (xray == null || !xray.readyForNativeXray ||
          !File(p.join(p.dirname(xray.resolvedPath!), 'wintun.dll')).existsSync() ||
          !XrayTunPlan.supportedVersion(await _runner.queryVersion(
            coreType: VpnCoreType.xray, binaryPath: xray.resolvedPath!,
          ))) {
        _cachedBinaries = null;
        return _CoreAttemptResult.hardFailure(settings.language == AppLanguage.en
            ? 'Update Xray to ${XrayTunPlan.minimumVersion}+ and install Wintun in Engine & cores.'
            : 'Обновите Xray до ${XrayTunPlan.minimumVersion}+ и установите Wintun в разделе «Движок и ядра».');
      }
      _log('XRAY', LogLevel.info, 'Xray Native TUN · Wintun → Xray-core');
    } else if (plan.bridge) {
      _log('XRAY', LogLevel.info,
          'TUN · sing-box → SOCKS5 → Xray-core${plan.reason == null ? '' : ' · ${plan.reason}'}');
    }

    // P0.1: When launching via privileged SYSTEM service, binaries MUST live in
    // admin-protected directories (e.g. C:\ProgramData\tros\cores), never %APPDATA%.
    // Seamlessly provision verified official binaries via /core/install (0 UAC!)
    // if only a legacy %APPDATA% copy exists.
    if (needsPrivilegedService &&
        customCoresDir == null &&
        svcHealth != null &&
        svcHealth.supportsCoreInstall) {
      Future<void> ensureTrustedCore(VpnCoreType targetCore) async {
        if (targetCore == VpnCoreType.amneziaWg || targetCore == VpnCoreType.auto) {
          return;
        }
        final current = effectiveBins
            .where((b) => b.coreType == targetCore)
            .firstOrNull
            ?.resolvedPath;
        if (current != null && isPathTrustedForService(current, targetCore)) {
          return;
        }
        _log(
          'SERVICE',
          LogLevel.info,
          'Синхронизация доверенного ядра ${targetCore.badge} в ${trustedServiceCoresDirectory()}...',
        );
        await _serviceClient.installCore(targetCore.id);
        effectiveBins = await detectBinaries(forceRefresh: true);
      }

      try {
        await ensureTrustedCore(resolvedCore);
        if (plan.bridge) {
          await ensureTrustedCore(VpnCoreType.singBox);
        }
      } catch (e) {
        final msg =
            'Не удалось установить доверенное ядро ${resolvedCore.badge} в ${trustedServiceCoresDirectory()}: $e';
        _log('SERVICE', LogLevel.error, msg);
        return _CoreAttemptResult.fallbackEligible(msg, failure: StartFailure.missing, toreDownPrevious: false);
      }
    }

    // 2. Refresh rule-sets & prepare isolated runtime paths (passing our own
    //    active control port so same-core switches never drift to a new port — P1.7).
    final xrayBinPath = effectiveBins
        .where((b) => b.coreType == VpnCoreType.xray)
        .firstOrNull
        ?.resolvedPath;
    final singBoxBinPath = effectiveBins
        .where((b) => b.coreType == VpnCoreType.singBox)
        .firstOrNull
        ?.resolvedPath;

    await refreshRuleSetPaths(xrayBinaryPath: xrayBinPath);

    final paths = await _prepareRuntimePaths(
      resolvedCore,
      allBins: effectiveBins,
      extension: _configExtensionFor(resolvedCore),
      settings: effSettings,
      ownActiveControlPort: wasConnected ? _activeControlPort : null,
      xrayAssetDir: _cachedRuleSets.xrayAssetDir,
    );
    if (!paths.hasBinary) {
      final coresDir = await coresFolder(
        effectiveBins, svcHealth ?? const TrosServiceStatus(),
      );
      final msg =
          'Бинарник ${resolvedCore.badge} не найден. Скачайте ядро в Настройках или проверьте $coresDir.';
      _log('ORCHESTRATOR', LogLevel.error, msg);
      return _CoreAttemptResult.fallbackEligible(msg, failure: StartFailure.missing, toreDownPrevious: false);
    }

    // P1.5: Mihomo TUN requires wintun.dll next to mihomo.exe on clean Windows.
    if (needsPrivilegedService &&
        resolvedCore == VpnCoreType.mihomo &&
        customCoresDir == null) {
      final mihomoDir = p.dirname(paths.binaryPath!);
      final wintunFile = File(p.join(mihomoDir, 'wintun.dll'));
      if (!wintunFile.existsSync()) {
        if (svcHealth != null && svcHealth.supportsCoreInstall) {
          try {
            _log('SERVICE', LogLevel.info, 'Загрузка официального wintun.dll для Mihomo TUN...');
            await _serviceClient.installCore('wintun');
          } catch (e) {
            _log('SERVICE', LogLevel.warn, 'Не удалось загрузить wintun.dll для Mihomo TUN: $e');
          }
        }
        if (!wintunFile.existsSync()) {
          const msg =
              'Для Mihomo TUN отсутствует wintun.dll рядом с mihomo.exe. Обновите Mihomo в Настройках → Движок.';
          _log('ORCHESTRATOR', LogLevel.warn, msg);
          return const _CoreAttemptResult.fallbackEligible(
            msg,
            failure: StartFailure.missing, toreDownPrevious: false,
          );
        }
      }
    }

    // 3. Build candidate config + optional Xray TUN pre-core config.
    final sessionClashApiSecret = ClashApiAuth.generateSecret();

    final ConfigBuildResult buildResult;
    try {
      final sessionBuilder = resolvedCore == VpnCoreType.xray
          ? XrayConfigBuilder(tunPlan: plan, versionText: effectiveBins
              .where((b) => b.coreType == resolvedCore).firstOrNull?.versionText)
          : builder;
      buildResult = sessionBuilder.build(
        profile: initialRuntimeProfile,
        settings: effSettings,
        rules: effRules,
        controlPort: paths.controlPort,
        clashApiSecret: sessionClashApiSecret,
        ruleSets: _cachedRuleSets,
        chain: runtimeChain,
        autoSelectPool: runtimePool,
      );
    } on UnsupportedError catch (e) {
      final msg = e.message ?? 'Профиль несовместим с ${resolvedCore.badge}';
      _log(resolvedCore.badge, LogLevel.error, msg);
      return _CoreAttemptResult.fallbackEligible(msg, failure: StartFailure.config, toreDownPrevious: false);
    }

    for (final w in buildResult.warnings) {
      _log(resolvedCore.badge, LogLevel.warn, w);
    }

    final candidateFile = File(paths.candidateConfigPath);
    await candidateFile.writeAsString(buildResult.configContent, flush: true);

    // Pre-flight native validation BEFORE touching active connection.
    if (resolvedCore != VpnCoreType.amneziaWg) {
      _log(
        'ORCHESTRATOR',
        LogLevel.info,
        'Pre-flight проверка конфига через ${resolvedCore.badge}...',
      );
      final CoreValidationResult validation;
      try {
        validation = await _runner.validateConfig(
          paths: paths,
          configFilePath: paths.candidateConfigPath,
        );
      } on Exception catch (e) {
        final msg = settings.language == AppLanguage.en
            ? 'Could not validate ${resolvedCore.badge} configuration.'
            : 'Не удалось проверить конфигурацию ${resolvedCore.badge}.';
        _log('ORCHESTRATOR', LogLevel.error, '$msg (${e.runtimeType})');
        return _CoreAttemptResult.hardFailure(msg);
      }
      if (!validation.valid) {
        final detail = validation.output.isEmpty
            ? 'Конфиг не прошёл проверку ${resolvedCore.badge}.'
            : validation.output;
        _log(
          resolvedCore.badge,
          LogLevel.error,
          'Валидация провалена (текущее подключение не затронуто): $detail',
        );
        return _CoreAttemptResult.fallbackEligible(
          'Ошибка конфига ${resolvedCore.badge}: $detail',
          failure: StartFailure.config, toreDownPrevious: false,
        );
      }
      _log('ORCHESTRATOR', LogLevel.info, 'Конфиг ${resolvedCore.badge} валиден.');
    }

    // For Xray in TUN mode, also prepare & validate the sing-box TUN pre-core config.
    String? xrayPreCoreConfigPath;
    if (needsPrivilegedService && plan.bridge) {
      if (singBoxBinPath == null) {
        const msg =
            'Для Xray TUN-связки требуется sing-box.exe в папке ядер (используется как TUN pre-core).';
        _log('ORCHESTRATOR', LogLevel.error, msg);
        return const _CoreAttemptResult.fallbackEligible(
          msg,
          failure: StartFailure.missing, toreDownPrevious: false,
        );
      }
      final preCoreJson = SingBoxTunPreCoreBuilder.build(
        xraySocksPort: InboundsHelper.xrayTunBridgePort(effSettings),
        settings: effSettings,
        rules: effRules,
        ruleSets: _cachedRuleSets,
        preCoreControlPort: _xrayTunPreCoreControlPort,
        clashApiSecret: sessionClashApiSecret,
      );
      final preCandidatePath =
          p.join(paths.workingDir.path, 'tun_precore.candidate.json');
      await File(preCandidatePath).writeAsString(preCoreJson, flush: true);

      final sbPaths = CoreRuntimePaths(
        coreType: VpnCoreType.singBox,
        workingDir: paths.workingDir,
        configFilePath: preCandidatePath,
        candidateConfigPath: preCandidatePath,
        controlPort: _xrayTunPreCoreControlPort,
        binaryPath: singBoxBinPath,
      );
      final preCheck = await _runner.validateConfig(
        paths: sbPaths,
        configFilePath: preCandidatePath,
      );
      if (!preCheck.valid) {
        final msg =
            'Ошибка валидации TUN pre-core (sing-box): ${preCheck.output}';
        _log('ORCHESTRATOR', LogLevel.error, msg);
        return _CoreAttemptResult.fallbackEligible(
          msg,
          failure: StartFailure.config, toreDownPrevious: false,
        );
      }
      xrayPreCoreConfigPath = p.join(paths.workingDir.path, 'tun_precore.json');
      await AtomicFileWriter.replaceFile(
        preCandidatePath,
        xrayPreCoreConfigPath,
      );
    }

    // 4. Clean teardown of previous core (whether local or privileged service).
    final isRawProfile = initialRuntimeProfile.protocol == VpnProtocol.raw;
    final requiredPorts = isRawProfile
        ? const <int>[]
        : <int>[
            if (resolvedCore != VpnCoreType.amneziaWg &&
                effSettings.isLocalProxyActive)
              effSettings.mixedPort,
            if (resolvedCore == VpnCoreType.xray &&
                (effSettings.connectionMode != ConnectionMode.tun ||
                    plan.native && effSettings.isLocalProxyActive))
              effSettings.mixedPort + 1,
            if (plan.bridge)
              InboundsHelper.xrayTunBridgePort(effSettings),
            if (resolvedCore != VpnCoreType.amneziaWg &&
                effSettings.lanSharingEnabled)
              effSettings.lanSharingPort,
            if (resolvedCore != VpnCoreType.amneziaWg &&
                effSettings.isDirectPortActive)
              effSettings.directPort,
            if (resolvedCore != VpnCoreType.amneziaWg) paths.controlPort,
            if (xrayPreCoreConfigPath != null) _xrayTunPreCoreControlPort,
          ];

    var didTeardown = false;
    if (connectSequence != _disconnectSequence) {
      // The serialized disconnect immediately follows this attempt.
      return const _CoreAttemptResult.success();
    }
    if (wasConnected) {
      _emit(_state.copyWith(phase: VpnPhase.switching, clearError: true));
      _log(
        'ORCHESTRATOR',
        LogLevel.info,
        'Переключение ядра: остановка ${_state.activeCore?.badge ?? 'активного'} перед запуском ${resolvedCore.badge}...',
      );
      await _teardownActiveCore();
      if (_hasOwnedSession) {
        return _CoreAttemptResult.hardFailure(_serviceStopError, toreDownPrevious: true);
      }
      didTeardown = true;
    } else {
      _emit(_state.copyWith(phase: VpnPhase.preparing, clearError: true));
    }

    // Flush stale FakeIP entries from Windows DNS cache when changing cores.
    if (effSettings.enableFakeDns &&
        previousCore != null &&
        previousCore != resolvedCore) {
      WindowsDnsCache.flushSystemDnsCache();
    }

    if (requiredPorts.isNotEmpty) {
      final busyPort = await _waitForPortsFree(requiredPorts);
      if (busyPort != null) {
        final msg =
            'Порт $busyPort занят другим процессом. Освободите порт или измените Mixed Port в Настройках.';
        _log('ORCHESTRATOR', LogLevel.error, msg);
        // Only Xray needs `mixedPort + 1` in System Proxy mode; sing-box does not.
        if (resolvedCore == VpnCoreType.xray &&
            busyPort == effSettings.mixedPort + 1) {
          return _CoreAttemptResult.fallbackEligible(
            msg,
            failure: StartFailure.port, toreDownPrevious: didTeardown,
          );
        }
        return _CoreAttemptResult.hardFailure(
          msg,
          toreDownPrevious: didTeardown,
        );
      }
    }

    if (connectSequence != _disconnectSequence) return const _CoreAttemptResult.success();

    // 5. Atomically promote validated candidate -> active config file.
    await AtomicFileWriter.replaceFile(candidateFile.path, paths.configFilePath);

    final livePoolCapable = runtimePool != null &&
        runtimePool.isMultiNode &&
        (resolvedCore == VpnCoreType.singBox ||
            resolvedCore == VpnCoreType.mihomo);

    _emit(
      _state.copyWith(
        phase: VpnPhase.connecting,
        nativeXrayTun: plan.native,
        activeDnsMode: effSettings.dnsMode,
        activeRoutingMode: effSettings.routingMode,
        activeProfileId: initialActiveProfileId,
        activeCore: resolvedCore,
        activeMode: resolvedCore == VpnCoreType.amneziaWg
            ? ConnectionMode.tun
            : effSettings.connectionMode,
        activeConfigPath: paths.configFilePath,
        activeSpreadProfileIds: runtimePool?.usesSpreadGroup == true
            ? runtimePool!.spreadMemberIds
            : const [],
        autoSelectNote: runtimePool?.warning,
        clearAutoSelectNote: runtimePool?.warning == null,
        isLivePoolActive: livePoolCapable,
        clearActiveLatency: true,
        clearActiveJitter: true,
        isAutoSelectProbing: false,
        clearError: true,
      ),
    );

    // Publish one coherent snapshot before notifying listeners. In particular
    // a diagnostics listener can read the probe target on the very first tick.
    Future<void> connected(int? pid, {TrosServiceStatus? service, int? rawPort}) async {
      final bridge = xrayPreCoreConfigPath != null;
      final source = bridge ? VpnCoreType.singBox : resolvedCore;
      _activeControlPort = paths.controlPort;
      _activeClashApiSecret = (source == VpnCoreType.singBox || source == VpnCoreType.mihomo) &&
          (!isRawProfile || bridge) ? sessionClashApiSecret : null;
      _activePool = livePoolCapable ? runtimePool : null;
      _activeCoreSettings = effSettings;
      _activeHasExitHop = runtimeChain?.exitHop != null;
      _activeIsRawProfile = isRawProfile;
      _activeRawHttpPort = isRawProfile ? rawPort : null;
      _usingPrivilegedService = service != null;
      final peer = plan.native
          ? effSettings.nativeTun.serverIp(initialRuntimeProfile.address)
          : initialRuntimeProfile.address;
      _diagnosticPeer = service?.supportsNetworkMetrics == true && peer != null &&
          runtimePool == null && runtimeChain?.isNotEmpty != true &&
          !initialRuntimeProfile.hasDetourChain && !isRawProfile &&
          InternetAddress.tryParse(peer)?.type == InternetAddressType.IPv4
          ? (peer, initialRuntimeProfile.port) : null;
      _emit(_state.copyWith(
        phase: VpnPhase.connected,
        connectedAt: DateTime.now(),
        engineSession: sessionInfo(service),
        activePid: pid,
        clearPid: pid == null,
        downBytesPerSec: 0,
        upBytesPerSec: 0,
        speedHistory: const [],
        activeConnections: const [],
        totalDownBytes: 0,
        totalUpBytes: 0,
        clearError: true,
      ));
      if (service != null) {
        _missingServiceStatus = 0;
        _startServicePolling();
      }
      if (plan.native && (effSettings.strictPrivacy || effSettings.nativeTun.recovery)) {
        _networkEpoch = service!.networkEpoch;
        _watchNativeTunnel(effSettings);
      }
      await _telemetry.start(
        coreType: source,
        controlPort: bridge ? _xrayTunPreCoreControlPort : paths.controlPort,
        clashApiSecret: _activeClashApiSecret,
        serviceClient: source == VpnCoreType.amneziaWg ? _serviceClient : null,
        xrayOutboundTags: source == VpnCoreType.xray && !isRawProfile
            ? {_activeHasExitHop ? 'chain-exit' : 'proxy', 'direct'} : null,
        onSample: _handleTelemetrySample,
        onConnections: _state.supportsLiveConnections ? _handleConnectionsUpdate : null,
      );
    }

    // 6A. Launch via Go Privileged Windows Service (TUN / Xray TUN / AmneziaWG).
    if (needsPrivilegedService) {
      final cancel = plan.native ? Completer<void>() : null;
      _nativeCancel = cancel;
      try {
        // Ensure no stale/orphaned core is still running inside TrosVpnService
        // and enforce a clean WinTUN settle window after any recent stop.
        final guarded = svcHealth!.supportsOwnedRuns;
        await _ensureServiceIdleAndTunSettled(legacy: !guarded && !plan.native);

        // Newer services clear logs on start. Their sequence numbers also
        // restart at zero after a service restart or upgrade.
        if (guarded || plan.native) {
          _lastServiceLogSeq = 0;
        } else {
          await _advanceServiceLogCursor();
        }

        if (connectSequence != _disconnectSequence) return const _CoreAttemptResult.success();
        _serviceLanguage = effSettings.language;
        if (plan.native) {
          _nativeSession = const Uuid().v4();
        } else if (guarded) {
          _runToken = const Uuid().v4();
        }
        var svcStatus = await _startViaService(
          nativeSession: _nativeSession,
          core: resolvedCore,
          paths: paths,
          settings: effSettings,
          isRawProfile: isRawProfile,
          singBoxBinPath: singBoxBinPath,
          xrayPreCoreConfigPath: xrayPreCoreConfigPath,
        );

        if (effSettings.killSwitch && effSettings.killSwitchFirewallBlock &&
            (!svcStatus.hasWfpFilters || !svcStatus.protectionVerified)) {
          throw StateError('Windows не подтвердила фильтры активного туннеля.');
        }
        if (cancel != null) {
          // A local gRPC listener or a synthetic TCP SYN-ACK from the
          // userspace network stack does not prove a working connection.
          final session = _nativeSession!;
          final pid = svcStatus.pids.firstOrNull;
          if (!svcStatus.matchesNativeSession(session, pid, protection: effSettings.killSwitch && effSettings.killSwitchFirewallBlock, strict: effSettings.strictPrivacy)) {
            throw StateError('Xray Native TUN: invalid service session');
          }
          _nativePid = pid;
          if (!cancel.isCompleted) {
            try {
              await _probeNative(effSettings, cancel);
            } catch (e) {
              _recovery?.retryable = e is IOException || e is TimeoutException;
              rethrow;
            }
          }
          if (!cancel.isCompleted &&
              !(await _serviceClient.checkHealth()).matchesNativeSession(session, pid, protection: effSettings.killSwitch && effSettings.killSwitchFirewallBlock, strict: effSettings.strictPrivacy)) {
            throw StateError('Xray Native TUN: service session changed');
          }
          if (cancel.isCompleted) {
            await _teardownActiveCore();
            return const _CoreAttemptResult.success();
          }
        }

        // Compatibility guard when an older TrosVpnService (< 1.3.0) is still
        // installed: verify the TUN process survives initial WinTUN bring-up
        // and retry once after a settle pause if `The object already exists` occurred.
        if (!TrosServiceStatus.isServiceVersionAtLeast(svcStatus.version, 1, 3, 0) &&
            resolvedCore != VpnCoreType.amneziaWg &&
            effSettings.connectionMode == ConnectionMode.tun) {
          svcStatus = await _verifyLegacyServiceTunStart(
            initialStatus: svcStatus,
            core: resolvedCore,
            paths: paths,
            settings: effSettings,
            isRawProfile: isRawProfile,
            singBoxBinPath: singBoxBinPath,
            xrayPreCoreConfigPath: xrayPreCoreConfigPath,
          );
        }

        if (connectSequence != _disconnectSequence) {
          _usingPrivilegedService = true;
          await _teardownActiveCore();
          return const _CoreAttemptResult.success();
        }
        if (!svcStatus.running || svcStatus.coreType != resolvedCore.id ||
            (_runToken != null && svcStatus.runToken != _runToken) ||
            (resolvedCore == VpnCoreType.amneziaWg
                ? svcStatus.awgTunnel != 'tros_awg'
                : svcStatus.pids.length != (plan.bridge ? 2 : 1))) {
          throw StateError('Windows service returned a different or incomplete session');
        }
        await connected(svcStatus.pids.firstOrNull, service: svcStatus,
            rawPort: isRawProfile ? detectRawHttpProxyPort(initialRuntimeProfile.rawConfig, resolvedCore) : null);
        return const _CoreAttemptResult.success();
      } catch (e) {
        final errText = e.toString();
        _log('SERVICE', LogLevel.error, 'Сбой запуска через сервис: $errText');
        await _teardownActiveCore(forceCheckService: !plan.native && !svcHealth!.supportsOwnedRuns);
        if (_hasOwnedSession) {
          return _CoreAttemptResult.hardFailure(_serviceStopError, toreDownPrevious: true);
        }
        if (cancel?.isCompleted == true) return const _CoreAttemptResult.success();
        if (plan.native) {
          final en = effSettings.language == AppLanguage.en;
          final failure = e is TimeoutException || e is SocketException || e is TlsException
                  ? (en ? 'Xray TUN did not pass the connection check. Check DNS and server availability.'
                        : 'Xray TUN не прошёл проверку связи. Проверьте DNS и доступность сервера.')
                  : (en ? 'Xray TUN could not start. See Logs for details.'
                        : 'Не удалось запустить Xray TUN. Подробности во вкладке «Логи».');
          return _CoreAttemptResult.hardFailure(failure, toreDownPrevious: true);
        }
        // If another network client owns WinTUN 172.19.0.1, switching cores won't help —
        // surface the exact conflict message immediately.
        if (errText.contains('Конфликт WinTUN:') ||
            errText.toLowerCase().contains('object already exists')) {
          return _CoreAttemptResult.hardFailure(
            errText.replaceFirst('Bad state: ', ''),
            toreDownPrevious: true,
          );
        }
        return _CoreAttemptResult.fallbackEligible(
          'Ошибка сервиса (${resolvedCore.badge}): $errText',
          failure: StartFailure.startup, toreDownPrevious: true,
        );
      } finally {
        _nativeCancel = null;
        if (cancel != null && !cancel.isCompleted) cancel.complete();
      }
    }

    // 6B. Launch directly in user space (System Proxy / Local Port).
    _recentCoreErrors.clear();
    _intentionalStop = false;
    try {
      final startResult = await _runner.start(paths: paths);
      _log(
        resolvedCore.badge,
        LogLevel.info,
        'Запущен PID=${startResult.pid} (JobObject=${startResult.attachedToJobObject ? 'OK' : 'OFF'}, режим=${effSettings.connectionMode.badge})',
      );

      final int? probePort;
      if (isRawProfile) {
        probePort = detectRawHttpProxyPort(initialRuntimeProfile.rawConfig, resolvedCore);
      } else {
        probePort = resolvedCore == VpnCoreType.xray
            ? effSettings.mixedPort + 1
            : effSettings.mixedPort;
      }

      if (probePort != null) {
        final ready = await _waitForPortListening(probePort);
        if (!ready || !_runner.isRunning) {
          final errHint = _recentCoreErrors.isNotEmpty
              ? _recentCoreErrors.last
              : 'Ядро не открыло порт $probePort в течение 4 сек.';
          throw StateError(errHint);
        }
      } else {
        await Future<void>.delayed(const Duration(milliseconds: 350));
        if (!_runner.isRunning) {
          final errHint = _recentCoreErrors.isNotEmpty
              ? _recentCoreErrors.last
              : 'Ядро завершилось сразу после запуска.';
          throw StateError(errHint);
        }
      }

      if (effSettings.connectionMode == ConnectionMode.systemProxy &&
          enableSystemProxy &&
          Platform.isWindows &&
          probePort != null) {
        _ownsSystemProxy = true;
        await _markDirtyProxy(true);
        await WindowsSystemProxy.enable(httpPort: probePort);
        _log(
          'WINDOWS',
          LogLevel.info,
          'Системный прокси применён (advapi32 FFI + WinInet) → 127.0.0.1:$probePort',
        );
      }

      if (connectSequence != _disconnectSequence) {
        await _teardownActiveCore();
        return const _CoreAttemptResult.success();
      }
      await connected(startResult.pid, rawPort: probePort);
      return const _CoreAttemptResult.success();
    } catch (e) {
      _log('ORCHESTRATOR', LogLevel.error, 'Сбой запуска ${resolvedCore.badge}: $e');
      await _teardownActiveCore();
      return _CoreAttemptResult.fallbackEligible(
        'Ошибка запуска ${resolvedCore.badge}: $e',
        failure: StartFailure.startup, toreDownPrevious: true,
      );
    }
  }

  /// Extracts an HTTP/mixed proxy port from a Raw Mihomo YAML, sing-box JSON,
  /// or Xray-core JSON config so System Proxy & readiness checks work reliably.
  static int? detectRawHttpProxyPort(String? rawConfig, VpnCoreType core) {
    if (rawConfig == null || rawConfig.isEmpty) return null;
    if (core == VpnCoreType.mihomo) {
      final mixedMatch = RegExp(
        r'^mixed-port\s*:\s*(\d+)',
        multiLine: true,
      ).firstMatch(rawConfig);
      final portMatch = RegExp(
        r'^port\s*:\s*(\d+)',
        multiLine: true,
      ).firstMatch(rawConfig);
      final parsed =
          int.tryParse(mixedMatch?.group(1) ?? portMatch?.group(1) ?? '');
      if (parsed != null && parsed >= 1024 && parsed <= 65535) return parsed;
      return null;
    }

    if (core == VpnCoreType.singBox || core == VpnCoreType.xray) {
      try {
        final decoded = jsonDecode(rawConfig);
        if (decoded is! Map<String, dynamic>) return null;
        final inbounds = decoded['inbounds'];
        if (inbounds is! List) return null;

        if (core == VpnCoreType.singBox) {
          for (final wantType in const ['mixed', 'http']) {
            for (final item in inbounds) {
              if (item is! Map) continue;
              final type = item['type']?.toString().toLowerCase();
              if (type != wantType) continue;
              final portRaw = item['listen_port'];
              final port = portRaw is num
                  ? portRaw.toInt()
                  : int.tryParse(portRaw?.toString() ?? '');
              if (port != null && port >= 1024 && port <= 65535) return port;
            }
          }
        } else {
          for (final wantProto in const ['http', 'mixed']) {
            for (final item in inbounds) {
              if (item is! Map) continue;
              final proto = item['protocol']?.toString().toLowerCase();
              if (proto != wantProto) continue;
              final portRaw = item['port'];
              final port = portRaw is num
                  ? portRaw.toInt()
                  : int.tryParse(portRaw?.toString() ?? '');
              if (port != null && port >= 1024 && port <= 65535) return port;
            }
          }
        }
      } catch (_) {}
    }
    return null;
  }

  Future<TrosServiceStatus> _startViaService({
    String? nativeSession,
    required VpnCoreType core,
    required CoreRuntimePaths paths,
    required AppSettings settings,
    required bool isRawProfile,
    required String? singBoxBinPath,
    required String? xrayPreCoreConfigPath,
  }) async {
    if (core == VpnCoreType.amneziaWg) {
      return _serviceClient.startCore(
        coreType: 'amneziawg',
        runToken: _runToken,
        binaryPath: paths.binaryPath!,
        args: const [],
        workingDir: paths.workingDir.path,
        requireKillSwitch: settings.killSwitch && settings.killSwitchFirewallBlock,
        awgTunnelName: 'tros_awg',
        awgConfigPath: paths.configFilePath,
      );
    }

    final args = core == VpnCoreType.mihomo
        ? ['-f', paths.configFilePath] : ['run', '-c', paths.configFilePath];

    final xrayAssetDir = (paths.xrayAssetDir != null &&
            Directory(paths.xrayAssetDir!).existsSync())
        ? paths.xrayAssetDir!
        : p.dirname(paths.binaryPath!);
    final env = <String, String>{
      if (core == VpnCoreType.xray) 'XRAY_LOCATION_ASSET': xrayAssetDir,
      if (core == VpnCoreType.xray)
        'XRAY_LOCATION_CONFIG': p.dirname(paths.binaryPath!),
    };

    // Wait on the port that is GUARANTEED to be open before starting pre-core:
    // - Xray: StatsService for native TUN, SOCKS5 only for the bridge.
    // - sing-box / Mihomo TUN: Clash API `controlPort` (even when local mixedPort is closed!)
    // - Raw profiles: skip readyPort probe because user-supplied ports vary.
    final int readyPort;
    if (isRawProfile) {
      readyPort = 0;
    } else if (core == VpnCoreType.xray && xrayPreCoreConfigPath != null) {
      readyPort = InboundsHelper.xrayTunBridgePort(settings);
    } else if (core == VpnCoreType.singBox || core == VpnCoreType.mihomo || core == VpnCoreType.xray) {
      readyPort = paths.controlPort;
    } else {
      readyPort = 0;
    }

    return _serviceClient.startCore(
      coreType: core.id,
      binaryPath: paths.binaryPath!,
      args: args,
      workingDir: paths.workingDir.path,
      env: env,
      readyPort: readyPort,
      preCoreBinary: xrayPreCoreConfigPath != null ? singBoxBinPath : null,
      preCoreArgs: xrayPreCoreConfigPath != null
          ? ['run', '-c', xrayPreCoreConfigPath]
          : null,
      preCoreDir: xrayPreCoreConfigPath != null ? paths.workingDir.path : null,
      preCoreReadyPort:
          xrayPreCoreConfigPath != null ? _xrayTunPreCoreControlPort : 0,
      nativeSession: nativeSession,
      runToken: _runToken,
      strictPrivacy: settings.strictPrivacy,
      requireKillSwitch: settings.killSwitch && settings.killSwitchFirewallBlock,
      tunInterface: nativeSession != null ? XrayTunPlan.interfaceName : 'tros-tun',
    );
  }

  Future<void> _advanceServiceLogCursor() async {
    try {
      final prePoll = await _serviceClient.pollLogsAndStatus(_lastServiceLogSeq);
      for (final r in prePoll.logs) {
        if (r.seq > _lastServiceLogSeq) _lastServiceLogSeq = r.seq;
      }
    } catch (_) {}
  }

  Future<void> _ensureServiceIdleAndTunSettled({required bool legacy}) async {
    if (legacy) {
      final health = await _serviceClient.checkHealth();
      if (health.reachable && health.running) {
        if (health.supportsOwnedRuns || health.nativeSession.isNotEmpty || health.runToken.isNotEmpty) {
          throw StateError(_serviceStopError);
        }
        _log(
          'SERVICE',
          LogLevel.info,
          'Остановка предыдущего процесса в TrosVpnService (${health.coreType}) перед запуском туннеля...',
        );
        if (!await _stopServiceCoreAndWait()) throw StateError(_serviceStopError);
      }
    }

    final lastStop = _lastPrivilegedStopAt;
    if (lastStop != null && winTunSettleDelay > Duration.zero) {
      final elapsed = DateTime.now().difference(lastStop);
      if (elapsed < winTunSettleDelay) {
        await Future<void>.delayed(winTunSettleDelay - elapsed);
      }
    }
  }

  String get _serviceStopError => _serviceLanguage == AppLanguage.en
      ? 'Could not confirm tunnel shutdown. Check the Windows service and retry.'
      : 'Не удалось подтвердить остановку туннеля. Проверьте службу Windows и повторите попытку.';

  Future<bool> _releaseServiceSession() async {
    final session = _nativeSession;
    if (!_hasOwnedSession) return true;
    if (!await _stopServiceCoreAndWait(session: session, pid: _nativePid, runToken: _runToken)) {
      _log('SERVICE', LogLevel.error, _serviceStopError);
      return false;
    }
    _nativeSession = null;
    _runToken = null;
    _nativePid = null;
    return true;
  }

  Future<bool> _stopServiceCoreAndWait({String? session, int? pid, String? runToken}) async {
    bool released(TrosServiceStatus status) => status.reachable &&
        (!status.running || (runToken != null && status.runToken != runToken) || (session != null &&
            (status.nativeSession != session ||
                (pid != null && !status.pids.contains(pid)))));
    var stoppedOk = false;
    for (var attempt = 0; attempt < 2; attempt++) {
      try {
        final st = session == null
            ? await _serviceClient.stopCore(runToken: runToken)
            : await _serviceClient.stopNativeXray(session, pid);
        if (released(st)) {
          stoppedOk = true;
          break;
        }
      } catch (e) {
        if (attempt == 1) {
          _log(
            'SERVICE',
            LogLevel.warn,
            'Ошибка остановки ядра в TrosVpnService: $e',
          );
        }
      }
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }

    if (!stoppedOk) {
      for (var i = 0; i < 12; i++) {
        try {
          final st = await _serviceClient.checkHealth();
          if (released(st)) {
            stoppedOk = true;
            break;
          }
          if (!st.reachable || session != null || runToken != null) break;
        } catch (_) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    _lastPrivilegedStopAt = DateTime.now();
    return stoppedOk;
  }

  Future<TrosServiceStatus> _verifyLegacyServiceTunStart({
    required TrosServiceStatus initialStatus,
    required VpnCoreType core,
    required CoreRuntimePaths paths,
    required AppSettings settings,
    required bool isRawProfile,
    required String? singBoxBinPath,
    required String? xrayPreCoreConfigPath,
  }) async {
    var status = initialStatus;
    final probeDelay = winTunSettleDelay > Duration.zero
        ? winTunSettleDelay
        : const Duration(milliseconds: 40);

    for (var retry = 0; retry < 2; retry++) {
      await Future<void>.delayed(probeDelay);
      final poll = await _serviceClient.pollLogsAndStatus(_lastServiceLogSeq);
      var sawObjectExists = false;
      for (final r in poll.logs) {
        if (r.seq > _lastServiceLogSeq) _lastServiceLogSeq = r.seq;
        _log(
          r.source,
          LogEntry.inferLevel(r.message, fallback: LogLevel.info),
          r.message,
        );
        if (r.message.toLowerCase().contains('object already exists')) {
          sawObjectExists = true;
        }
      }
      final st = poll.status;
      if (st == null || st.running) {
        return st ?? status;
      }
      if (!sawObjectExists) {
        final reason = st.lastError.isNotEmpty
            ? st.lastError
            : 'Фоновое ядро сервиса остановилось при запуске.';
        throw StateError(reason);
      }
      if (retry == 0) {
        _log(
          'SERVICE',
          LogLevel.warn,
          'WinTUN интерфейс ещё освобождается (The object already exists) — пауза и повторная попытка запуска...',
        );
        await _stopServiceCoreAndWait();
        if (winTunSettleDelay > Duration.zero) {
          await Future<void>.delayed(winTunSettleDelay);
        }
        await _advanceServiceLogCursor();
        status = await _startViaService(
          core: core,
          paths: paths,
          settings: settings,
          isRawProfile: isRawProfile,
          singBoxBinPath: singBoxBinPath,
          xrayPreCoreConfigPath: xrayPreCoreConfigPath,
        );
        continue;
      }
      throw StateError(
        'Конфликт WinTUN: set ipv4 address: The object already exists. '
        'Проверьте, свободен ли адаптер WinTUN. При необходимости обновите службу в разделе «Настройки → Движок и ядра».',
      );
    }
    return status;
  }

  Future<void> disconnect({bool forceCheckService = false}) {
    _cancelNativeStart();
    return _enqueue(() async {
      if (!forceCheckService &&
          _state.phase == VpnPhase.disconnected &&
          !_runner.isRunning &&
          !_usingPrivilegedService) {
        return;
      }

      final wasDisconnected = _state.phase == VpnPhase.disconnected &&
          !_runner.isRunning &&
          !_usingPrivilegedService;

      if (!wasDisconnected) {
        _emit(_state.copyWith(phase: VpnPhase.disconnecting, clearError: true));
        _log(
          'ORCHESTRATOR',
          LogLevel.info,
          'Остановка ${_state.activeCore?.badge ?? 'ядра'} и восстановление сетевых параметров...',
        );
      }

      await _teardownActiveCore(forceCheckService: forceCheckService);
      if (_hasOwnedSession) {
        _emit(VpnRuntimeState(phase: VpnPhase.error, errorMessage: _serviceStopError));
        return;
      }

      if (!wasDisconnected) {
        _emit(const VpnRuntimeState(phase: VpnPhase.disconnected));
        _log('ORCHESTRATOR', LogLevel.info, 'Отключено. Порты освобождены, сеть восстановлена.');
      }
    });
  }

  // Both probe legs bind to the TUN source. Never fall back to the system
  // resolver or to an HTTP proxy when the primary host is unavailable.
  Future<void> _probeNative(AppSettings settings, Completer<void> cancel) async {
    final primary = settings.connectionTestUrl;
    final backup = settings.nativeTun.backupProbe;
    Future<void> check(String host) async {
      final stop = Completer<void>();
      final finished = Future.any([cancel.future, stop.future]);
      try {
        await Future.any([
          tunProbe(host, finished).timeout(const Duration(seconds: 9)),
          cancel.future,
        ]);
      } finally {
        stop.complete();
      }
    }

    try {
      await check(primary);
    } catch (e) {
      if (cancel.isCompleted) return;
      if (backup.isEmpty || XrayTunProbe.target(backup).host == XrayTunProbe.target(primary).host ||
          e is! IOException && e is! TimeoutException) {
        rethrow;
      }
      await check(backup);
    }
  }

  void _scheduleNetworkCheck() {
    // Coalesce the burst of address, route and power notifications. In
    // particular, a new default route does not by itself warrant a restart.
    if (_checkAfterChange == null || _networkCheck?.isActive == true) return;
    _networkCheck = Timer(const Duration(seconds: 2), () {
      final check = _checkAfterChange;
      if (check != null) unawaited(check());
    });
  }

  void _watchNativeTunnel(AppSettings settings) {
    _stopNativeProbe();
    final session = _nativeSession;
    if (session == null) return;
    var failures = 0;
    Future<void> check() async {
      if (_strictProbeCancel != null || _state.phase != VpnPhase.connected ||
          session != _nativeSession) {
        return;
      }
      final cancelled = Completer<void>();
      _strictProbeCancel = cancelled;
      try {
        await _probeNative(settings, cancelled);
        failures = 0;
      } catch (_) {
        if (cancelled.isCompleted) return;
        if (++failures < 2) {
          _scheduleNetworkCheck();
          return;
        }
        await _enqueue(() async {
          if (cancelled.isCompleted || session != _nativeSession ||
              _state.phase != VpnPhase.connected) {
            return;
          }
          final reason = settings.language == AppLanguage.en
              ? 'The tunnel failed two DNS/TLS checks. Check the server and DNS.'
              : 'Туннель дважды не прошёл проверку DNS и TLS. Проверьте сервер и DNS.';
          await _recoverOrStop(reason);
        });
      } finally {
        if (!cancelled.isCompleted) cancelled.complete();
        if (identical(cancelled, _strictProbeCancel)) _strictProbeCancel = null;
      }
    }

    _checkAfterChange = check;
    _strictProbeTimer = Timer.periodic(strictProbeInterval, (_) => unawaited(check()));
  }

  void _stopNativeProbe() {
    _networkCheck?.cancel();
    _networkCheck = null;
    _checkAfterChange = null;
    _strictProbeTimer?.cancel();
    _strictProbeTimer = null;
    _strictProbeCancel?.complete();
    _strictProbeCancel = null;
  }

  // Runs under the transition lock. The timer never waits for a new
  // connection from inside that lock. A manual intent invalidates the ticket.
  Future<void> _recoverOrStop(String reason) async {
    final intent = _manualIntent;
    final resume = _resumeNative;
    final active = _activeCoreSettings!;
    final protected = active.killSwitch && active.killSwitchFirewallBlock;
    final sequence = _disconnectSequence;
    final session = _nativeSession;
    if (resume != null && session != null && recoveryDelays.isNotEmpty) {
      final status = await _serviceClient.checkHealth();
      if (sequence != _disconnectSequence || intent != _manualIntent) return;
      if (status.supportsNativeXrayTun && protected == status.killSwitch &&
          (!protected || status.hasWfpFilters) &&
          ((!status.running && status.recoverableSession == session) ||
              status.matchesNativeSession(session, _nativePid,
              protection: protected, strict: active.strictPrivacy))) {
        _recovery = _NativeRecovery(resume, protected, reason);
        _emit(const VpnRuntimeState(phase: VpnPhase.recovering));
      } else {
        reason = active.language == AppLanguage.en
            ? 'Cannot verify the Xray session or Kill Switch. Automatic recovery stopped.'
            : 'Не удалось подтвердить сессию Xray или Kill Switch. Восстановление остановлено.';
      }
    }
    await _teardownActiveCore();
    if (sequence != _disconnectSequence) return;
    final attempt = _recovery;
    if (attempt != null && !_hasOwnedSession) {
      _scheduleRetry(attempt);
    } else {
      _recovery = null;
      _log('XRAY', LogLevel.error, reason);
      _emit(VpnRuntimeState(phase: VpnPhase.error,
          errorMessage: _hasOwnedSession ? _serviceStopError : reason));
    }
  }

  void _scheduleRetry(_NativeRecovery attempt) {
    // A flapping tunnel can pass one check and immediately die again.
    // Limit automatic launches even across briefly successful sessions.
    final now = _retryClock.elapsed;
    _recentRetries.removeWhere((t) => now - t >= const Duration(minutes: 2));
    if (_recentRetries.length >= recoveryDelays.length) {
      _recovery = null;
      _emit(VpnRuntimeState(phase: VpnPhase.error, errorMessage:
          _serviceLanguage == AppLanguage.en
              ? 'Repeated tunnel failures. Check your connection and retry manually.'
              : 'Туннель несколько раз прерывался. Проверьте сеть и подключитесь вручную.'));
      return;
    }
    attempt.timer = Timer(recoveryDelays[attempt.attempts++], () async {
      if (_recovery != attempt) return;
      attempt.retryable = false;
      try {
        final status = await _serviceClient.checkHealth();
        if (_recovery != attempt) return;
        if (status.supportsNativeXrayTun && !status.running &&
            status.killSwitch == attempt.protected &&
            (!attempt.protected || status.hasWfpFilters)) {
          _log('XRAY', LogLevel.info,
              'Native TUN · ${attempt.attempts}/${recoveryDelays.length}');
          _recentRetries.add(_retryClock.elapsed);
          await attempt.resume();
        } else {
          attempt.error = _serviceLanguage == AppLanguage.en
              ? 'Windows service, session or Kill Switch changed. Reconnect manually.'
              : 'Изменилась служба, сессия или Kill Switch. Подключитесь вручную.';
        }
      } catch (_) {
        attempt.retryable = false;
      }
      if (_recovery != attempt) return;
      if (attempt.retryable && !_hasOwnedSession && attempt.attempts < recoveryDelays.length) {
        _scheduleRetry(attempt);
      } else {
        _recovery = null;
        _emit(VpnRuntimeState(phase: VpnPhase.error, errorMessage: attempt.error));
      }
    });
  }

  /// Polls service logs + live crash status (1s while visible, 4s while hidden in tray).
  void _startServicePolling() {
    _servicePollTimer?.cancel();
    final interval = _uiVisible
        ? const Duration(seconds: 1)
        : const Duration(seconds: 4);
    _servicePollTimer = Timer.periodic(interval, (timer) async {
      if (!_usingPrivilegedService || _servicePollInFlight) return;
      _servicePollInFlight = true;
      try {
        final poll = await _serviceClient.pollLogsAndStatus(_lastServiceLogSeq);
        if (!timer.isActive || !_usingPrivilegedService) return;
        var st = poll.status;
        if (_state.phase != VpnPhase.connected) return;
        final session = _nativeSession;
        final protected = _activeCoreSettings?.killSwitch == true &&
            _activeCoreSettings?.killSwitchFirewallBlock == true;
        if (st == null) {
          if (++_missingServiceStatus < 3) return;
          st = await _serviceClient.checkHealth();
          if (!timer.isActive) return;
        }
        _missingServiceStatus = 0;
        // An idle service can verify the blocking filters but no longer
        // has an adapter to attest. Require both while a process is active.
        final lostProtection = protected &&
            (!st.hasWfpFilters || st.running && !st.protectionVerified);
        final sameCore = st.running && st.coreType == _state.activeCore?.id;
        final ownsProcess = sameCore && (_state.activeCore == VpnCoreType.amneziaWg
            ? st.awgTunnel == 'tros_awg'
            : st.pids.isNotEmpty && st.pids.first == _state.activePid);
        final matches = session != null
            ? st.matchesNativeSession(session, _nativePid, protection: protected,
                strict: _activeCoreSettings?.strictPrivacy == true)
            : ownsProcess && !st.nativeXrayTun && st.runToken == (_runToken ?? '') &&
                (_state.activeCore != VpnCoreType.xray || st.pids.length == 2);
        if (matches) {
          for (final r in poll.logs) {
            if (r.seq > _lastServiceLogSeq) _lastServiceLogSeq = r.seq;
            _log(
              r.source,
              LogEntry.inferLevel(r.message, fallback: LogLevel.info),
              r.message,
            );
          }
          if (!lostProtection) {
            if (session != null && _networkEpoch != st.networkEpoch) {
              _networkEpoch = st.networkEpoch;
              _scheduleNetworkCheck();
            }
            return;
          }
        }
        final stopUnprotected = lostProtection && matches;
        final reason = lostProtection
            ? (_activeCoreSettings?.language == AppLanguage.en
                ? 'Windows could not confirm Kill Switch protection.'
                : 'Windows не подтвердила защиту Kill Switch.')
            : st.lastError.isNotEmpty
            ? st.lastError
            : session != null
                ? (_activeCoreSettings?.language == AppLanguage.en
                    ? 'Could not confirm the active Xray TUN session.'
                    : 'Не удалось подтвердить активную сессию Xray TUN.')
                : 'Фоновое ядро сервиса остановилось неожиданно.';
        await _enqueue(() async {
          // A disconnect, reconnect or tray transition may have won the race.
          if (!timer.isActive || _state.phase != VpnPhase.connected) return;
          _log('SERVICE', LogLevel.error, reason);
          if (session != null && !st!.running && st.reachable &&
              st.recoverableSession == session &&
              (!protected || st.hasWfpFilters) && _resumeNative != null) {
            await _recoverOrStop(reason);
            return;
          }
          // Guarded stops can safely race a replacement. Never issue an
          // unqualified legacy stop after losing process ownership.
          if (!stopUnprotected) _usingPrivilegedService = false;
          _emit(VpnRuntimeState(phase: VpnPhase.error, errorMessage: reason));
          await _teardownActiveCore();
        });
      } finally {
        _servicePollInFlight = false;
      }
    });
  }

  void _handleTelemetrySample(TrafficInterval interval) {
    final downBps = interval.downRate;
    final upBps = interval.upRate;
    if (_state.phase != VpnPhase.connected) return;
    final nextHistory = [
      ..._state.speedHistory,
      SpeedSample(downBytesPerSec: downBps, upBytesPerSec: upBps),
    ];
    final trimmed = nextHistory.length > 36
        ? nextHistory.sublist(nextHistory.length - 36)
        : nextHistory;

    _emit(
      _state.copyWith(
        downBytesPerSec: downBps,
        upBytesPerSec: upBps,
        totalDownBytes: _state.totalDownBytes + interval.downloaded,
        totalUpBytes: _state.totalUpBytes + interval.uploaded,
        speedHistory: trimmed,
      ),
    );
  }

  void _handleConnectionsUpdate(List<ActiveConnection> connections) {
    if (_state.phase != VpnPhase.connected) return;
    _emit(_state.copyWith(activeConnections: connections));
  }

  Future<void> _teardownActiveCore({bool forceCheckService = false}) async {
    _intentionalStop = true;
    _resumeNative = null;
    _stopNativeProbe();
    _activeClashApiSecret = null;
    _activeControlPort = AppSettings.defaultClashApiPort;
    _activePool = null;
    _activeCoreSettings = null;
    _diagnosticPeer = null;
    _activeHasExitHop = false;
    _activeIsRawProfile = false;
    _activeRawHttpPort = null;
    _servicePollTimer?.cancel();
    _servicePollTimer = null;
    await _telemetry.stop();

    if (_hasOwnedSession) {
      _usingPrivilegedService = false;
      await _releaseServiceSession();
    } else if (_usingPrivilegedService) {
      _usingPrivilegedService = false;
      await _stopServiceCoreAndWait();
    } else if (forceCheckService && Platform.isWindows) {
      try {
        final health = await _serviceClient.checkHealth();
        if (health.reachable && health.running && !health.supportsOwnedRuns &&
            health.nativeSession.isEmpty && health.runToken.isEmpty) {
          await _stopServiceCoreAndWait();
        }
      } catch (_) {}
    }

    if (_ownsSystemProxy) {
      await WindowsSystemProxy.disable();
      _ownsSystemProxy = false;
      await _markDirtyProxy(false);
    }

    await _runner.stop();
  }

  Future<int?> _waitForPortsFree(List<int> ports) async {
    for (var attempt = 0; attempt < 15; attempt++) {
      int? busyPort;
      for (final port in ports) {
        if (!await isPortFree(port)) {
          busyPort = port;
          break;
        }
      }
      if (busyPort == null) return null;
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    for (final port in ports) {
      if (!await isPortFree(port)) return port;
    }
    return null;
  }

  static Future<bool> _checkLoopbackPort(int port) async {
    try {
      final server = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        port,
        shared: false,
      );
      await server.close();
      return true;
    } catch (_) {
      return false;
    }
  }

  Future<bool> _waitForPortListening(int port) async {
    for (var attempt = 0; attempt < 25; attempt++) {
      if (!_runner.isRunning) return false;
      try {
        final socket = await Socket.connect(
          InternetAddress.loopbackIPv4,
          port,
          timeout: const Duration(milliseconds: 250),
        );
        socket.destroy();
        return true;
      } catch (_) {
        await Future<void>.delayed(const Duration(milliseconds: 160));
      }
    }
    return false;
  }

  String _configExtensionFor(VpnCoreType core) {
    return switch (core) {
      VpnCoreType.mihomo => 'yaml',
      VpnCoreType.amneziaWg => 'conf',
      VpnCoreType.singBox || VpnCoreType.xray || VpnCoreType.auto => 'json',
    };
  }

  Future<CoreRuntimePaths> _prepareRuntimePaths(
    VpnCoreType core, {
    required List<CoreBinaryStatus> allBins,
    required String extension,
    required AppSettings settings,
    int? ownActiveControlPort,
    String? xrayAssetDir,
  }) async {
    final runtimeRoot = customRuntimeRootDir ??
        p.join((await getApplicationSupportDirectory()).path, 'runtime');
    final workDir = Directory(p.join(runtimeRoot, core.id));
    if (!workDir.existsSync()) {
      await workDir.create(recursive: true);
    }
    final match = allBins.where((b) => b.coreType == core).firstOrNull;
    final fileName =
        core == VpnCoreType.amneziaWg ? 'tros_awg.conf' : 'config.$extension';
    final candidateName = core == VpnCoreType.amneziaWg
        ? 'tros_awg.candidate.conf'
        : 'config.candidate.$extension';

    final desiredPort = _controlPortFor(core, settings);
    final controlPort = core == VpnCoreType.amneziaWg
        ? desiredPort
        : await _pickAvailablePort(
            desiredPort,
            settings: settings,
            ownActiveControlPort: ownActiveControlPort,
          );

    return CoreRuntimePaths(
      coreType: core,
      workingDir: workDir,
      configFilePath: p.join(workDir.path, fileName),
      candidateConfigPath: p.join(workDir.path, candidateName),
      controlPort: controlPort,
      binaryPath: match?.resolvedPath,
      memoryLimitEnabled: settings.memoryLimitEnabled,
      xrayAssetDir: xrayAssetDir,
    );
  }

  Future<int> _pickAvailablePort(
    int desired, {
    required AppSettings settings,
    int? ownActiveControlPort,
  }) async {
    // P1.7: If the desired control port is currently held by OUR OWN active core
    // (which will be stopped in Step 4 before launching the new process), keep
    // it without drifting to a new port or logging false conflict warnings.
    if (ownActiveControlPort != null &&
        desired == ownActiveControlPort &&
        desired != settings.mixedPort &&
        desired != settings.mixedPort + 1) {
      return desired;
    }

    Future<bool> isFree(int port) async {
      if (port == settings.mixedPort || port == settings.mixedPort + 1) {
        return false;
      }
      return isPortFree(port);
    }

    if (await isFree(desired)) return desired;

    for (var offset = 1; offset <= 20; offset++) {
      final candidate = desired + offset;
      if (candidate <= 65535 && await isFree(candidate)) {
        _log(
          'ORCHESTRATOR',
          LogLevel.warn,
          'Порт API $desired занят другим процессом — используем свободный порт $candidate.',
        );
        return candidate;
      }
    }

    try {
      final s = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final ephemeral = s.port;
      await s.close();
      _log(
        'ORCHESTRATOR',
        LogLevel.warn,
        'Порт API $desired занят другим процессом — используем свободный порт $ephemeral.',
      );
      return ephemeral;
    } catch (_) {
      return desired;
    }
  }

  Future<List<String>> _coreSearchDirectories() async {
    final dirs = <String>[];
    if (customCoresDir != null) {
      dirs.add(customCoresDir!);
    }
    // P0.1: Prefer admin-protected system core directories on Windows first.
    if (Platform.isWindows) {
      dirs.add(trustedServiceCoresDirectory());
      for (final envName in const ['ProgramFiles', 'ProgramFiles(x86)']) {
        final pf = Platform.environment[envName];
        if (pf != null && pf.isNotEmpty) {
          dirs.add(p.join(pf, 'tros', 'cores'));
        }
      }
    }
    try {
      final support = await getApplicationSupportDirectory();
      dirs.add(p.join(support.path, 'cores'));
    } catch (_) {}

    final exeDir = File(Platform.resolvedExecutable).parent.path;
    dirs.add(p.join(exeDir, 'cores'));

    final cwd = Directory.current.path;
    dirs.add(p.join(cwd, 'native', 'cores'));

    return dirs;
  }

  int _controlPortFor(VpnCoreType core, AppSettings settings) {
    int safePort(int desired) {
      var port = desired.clamp(1024, 65535);
      while (port == settings.mixedPort ||
          port == settings.mixedPort + 1 ||
          port == settings.lanSharingPort ||
          port == settings.directPort) {
        port = port >= 65535 ? AppSettings.defaultClashApiPort : port + 1;
      }
      return port;
    }

    final clashPort = safePort(settings.clashApiPort);
    return switch (core) {
      VpnCoreType.singBox || VpnCoreType.mihomo || VpnCoreType.auto =>
        clashPort,
      VpnCoreType.xray => safePort(clashPort == 19091 ? 19092 : 19091),
      VpnCoreType.amneziaWg => 19093,
    };
  }

  Future<void> _markDirtyProxy(bool dirty) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setBool(_dirtyProxyKey, dirty);
    } catch (_) {}
  }

  Future<void> _enqueue(Future<void> Function() action) {
    final next = _transitionLock.then((_) => action());
    _transitionLock = next.catchError((_) {});
    return next;
  }

  void _emit(VpnRuntimeState next) {
    final recovery = _recovery;
    if (recovery != null) {
      if (next.phase == VpnPhase.connected) {
        _recovery = null;
      } else if (next.phase == VpnPhase.error) {
        recovery.error = next.errorMessage ?? recovery.error;
        return;
      } else if (next.phase.isBusy) {
        next = next.copyWith(phase: VpnPhase.recovering);
      }
    }
    _state = next;
    onStateChanged(next);
  }

  static final _ansiEscapeRe = RegExp(r'\x1B\[[0-9;]*[A-Za-z]');

  void _log(String source, LogLevel level, String message) {
    final clean = message.replaceAll(_ansiEscapeRe, '');
    onLog(
      LogEntry(
        timestamp: DateTime.now(),
        source: source,
        level: level,
        message: clean,
      ),
    );
  }

  void _cancelNativeStart() {
    _disconnectSequence++;
    _recovery?.timer?.cancel();
    _recovery = null;
    _resumeNative = null;
    _stopNativeProbe();
    final cancel = _nativeCancel;
    if (cancel != null && !cancel.isCompleted) cancel.complete();
  }

  Future<void> dispose() async {
    _cancelNativeStart();
    await _transitionLock;
    _servicePollTimer?.cancel();
    await _outSub?.cancel();
    await _errSub?.cancel();
    await _exitSub?.cancel();
    await _teardownActiveCore();
    await _telemetry.dispose();
    _serviceClient.dispose();
    await _runner.dispose();
  }
}

class _NativeRecovery {
  _NativeRecovery(this.resume, this.protected, this.error);
  final Future<void> Function() resume;
  final bool protected;
  String error;
  int attempts = 0;
  bool retryable = false;
  Timer? timer;
}

class _CoreAttemptResult {
  const _CoreAttemptResult.success()
      : succeeded = true,
        failure = null,
        fallbackEligible = false,
        toreDownPrevious = false,
        errorMessage = '';

  const _CoreAttemptResult.hardFailure(
    this.errorMessage, {
    this.toreDownPrevious = false,
  })  : succeeded = false,
        failure = null,
        fallbackEligible = false;

  const _CoreAttemptResult.fallbackEligible(
    this.errorMessage, {
    required this.failure,
    required this.toreDownPrevious,
  })  : succeeded = false,
        fallbackEligible = true;

  final StartFailure? failure;
  final bool succeeded;
  final bool fallbackEligible;
  final bool toreDownPrevious;
  final String errorMessage;
}
