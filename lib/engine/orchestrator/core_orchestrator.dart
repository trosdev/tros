import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../../data/services/auto_select_service.dart';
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
import '../telemetry/core_telemetry_client.dart';

/// Production multi-core lifecycle orchestrator supporting ALL 4 cores:
///   - sing-box (JSON, System Proxy + Privileged TUN + native WireGuard endpoints)
///   - Xray-core (JSON, System Proxy + Privileged Chained sing-box TUN pre-core + gRPC stats)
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
  final CoreTelemetryClient _telemetry;
  final RuleSetService _ruleSetService = RuleSetService();
  RuleSetPaths _cachedRuleSets = const RuleSetPaths();
  List<CoreBinaryStatus>? _cachedBinaries;
  List<String> _activeTunSubnets = const [];
  String? _activeTunInterface;
  List<String> _activeKillSwitchEndpoints = const [];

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
  bool _intentionalStop = false;
  bool _uiVisible = true;
  int _activeControlPort = AppSettings.defaultClashApiPort;
  String? _activeClashApiSecret;
  AutoSelectPool? _activePool;
  AppSettings? _activeCoreSettings;
  bool _activeHasExitHop = false;
  bool _activeIsRawProfile = false;
  int? _activeRawHttpPort;
  bool _activeHasXrayPreCore = false;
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
          return ActiveVpnProbeContext(
            activeProfileId: activeProfileId,
            activeCore: activeCore,
            activeMode: activeMode,
            socksProxyPort: InboundsHelper.xrayTunBridgePort(s),
            clashControlPort:
                _activeHasXrayPreCore ? _xrayTunPreCoreControlPort : null,
            clashApiSecret:
                _activeHasXrayPreCore ? _activeClashApiSecret : null,
            activeClashProxyTag: _activeHasXrayPreCore ? 'xray-socks' : null,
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
          await _stopServiceCoreAndWait();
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

  /// Extracts remote server `host:port` endpoints for the active tunnel
  /// so `tros-service` native WFP Kill Switch can permit kernel-mode WireGuardNT
  /// (`System`, PID 4) and initial handshakes without whitelisting all of System.
  static List<String> extractKillSwitchEndpoints({
    required ServerProfile profile,
    required VpnCoreType core,
    ChainContext? chain,
    AutoSelectPool? pool,
  }) {
    final out = <String>[];
    final seen = <String>{};

    void addRaw(String raw) {
      final trimmed = raw.trim();
      if (trimmed.isEmpty || out.length >= 32) return;
      final key = trimmed.toLowerCase();
      if (seen.add(key)) out.add(trimmed);
    }

    void addHostPort(String host, int port) {
      final h = host.trim();
      if (h.isEmpty) return;
      final lower = h.toLowerCase();
      if (lower == 'localhost' ||
          lower == '127.0.0.1' ||
          lower == '::1' ||
          lower == '0.0.0.0') {
        return;
      }
      if (port > 0 && port <= 65535) {
        final formatted = h.contains(':') && !h.startsWith('[')
            ? '[$h]:$port'
            : '$h:$port';
        addRaw(formatted);
      } else {
        addRaw(h);
      }
    }

    void addProfile(ServerProfile p) {
      if (p.protocol == VpnProtocol.raw && core == VpnCoreType.amneziaWg) {
        final raw = p.rawConfig ?? '';
        for (final line in raw.split(RegExp(r'\r?\n'))) {
          final t = line.trim();
          if (t.isEmpty || t.startsWith('#') || t.startsWith(';')) continue;
          final eq = t.indexOf('=');
          if (eq <= 0) continue;
          if (t.substring(0, eq).trim().toLowerCase() == 'endpoint') {
            addRaw(t.substring(eq + 1));
          }
        }
        return;
      }
      addHostPort(p.address, p.port);
    }

    if (chain?.entryHop != null) {
      addProfile(chain!.entryHop!);
    } else if (pool != null && pool.isMultiNode) {
      for (final cand in pool.candidates) {
        addProfile(cand);
      }
    } else {
      addProfile(profile);
    }
    return out;
  }

  Future<TrosServiceStatus> setKillSwitch({
    required bool enabled,
    required AppSettings settings,
    List<String>? tunSubnets,
    String? tunInterface,
    List<String>? serverEndpoints,
  }) async {
    final health = await _serviceClient.checkHealth();
    if (!health.reachable) {
      throw StateError(
        'Kill Switch требует установленного фонового сервиса TrosVpnService (Настройки → Установить сервис).',
      );
    }
    final bins = await detectBinaries();
    final paths = bins
        .map((b) => b.resolvedPath)
        .whereType<String>()
        .toList();
    final bootstrapDns = settings.bootstrapDns.trim();
    final st = await _serviceClient.setKillSwitch(
      enabled: enabled,
      allowLan: settings.killSwitchAllowLan,
      corePaths: paths,
      tunSubnets: tunSubnets ?? _activeTunSubnets,
      tunInterface: tunInterface ?? _activeTunInterface,
      serverEndpoints: serverEndpoints ?? _activeKillSwitchEndpoints,
      bootstrapDns: bootstrapDns.isNotEmpty ? [bootstrapDns] : const [],
    );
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
  }) {
    final usePool = autoSelectPool != null &&
        autoSelectPool.isMultiNode &&
        overrideCore == null;
    final resolved = overrideCore != null && overrideCore.isConcrete
        ? overrideCore
        : (usePool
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

    final builder = _builders[resolved];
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

      final missingWintun = Platform.isWindows && type == VpnCoreType.mihomo &&
          found != null && !File(p.join(p.dirname(found), 'wintun.dll')).existsSync();
      return CoreBinaryStatus(
        coreType: type,
        expectedFileName: fileNames.first,
        resolvedPath: found,
        versionText: versionText,
        missingWintun: missingWintun,
        readyForService: !Platform.isWindows || (found != null &&
            isPathTrustedForService(found, type) &&
            !missingWintun &&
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
    final activeCore = _state.activeCore;
    if (!_state.phase.isActive || activeCore == null) return false;
    final port = (activeCore == VpnCoreType.xray &&
            _state.activeMode == ConnectionMode.tun)
        ? _xrayTunPreCoreControlPort
        : _activeControlPort;
    if (activeCore == VpnCoreType.singBox ||
        activeCore == VpnCoreType.mihomo ||
        (activeCore == VpnCoreType.xray &&
            _state.activeMode == ConnectionMode.tun)) {
      final ok = await _telemetry.closeAllClashConnections(
        port,
        secret: _activeClashApiSecret,
      );
      if (ok) {
        _emit(_state.copyWith(activeConnections: const []));
        _log('ORCHESTRATOR', LogLevel.info, 'Все активные соединения сброшены.');
      }
      return ok;
    }
    return false;
  }

  /// Clears persistent core DNS/FakeIP cache files (`cache.db`), flushes live
  /// FakeIP/DNS caches via Clash API when connected, and flushes Windows'
  /// native DNS resolver cache (`DnsFlushResolverCache`).
  Future<({int deletedFiles, bool liveFlushed, bool systemFlushed})>
      clearDnsCache() async {
    var liveFlushed = false;
    final activeCore = _state.activeCore;
    if (_state.phase.isActive && activeCore != null) {
      final clashPort = (activeCore == VpnCoreType.xray &&
              _state.activeMode == ConnectionMode.tun)
          ? _xrayTunPreCoreControlPort
          : ((activeCore == VpnCoreType.singBox ||
                  activeCore == VpnCoreType.mihomo)
              ? _activeControlPort
              : null);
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

    final ok = await ClashProxyApi.selectProxy(
      port: _activeControlPort,
      groupName: group,
      proxyName: tag,
      secret: _activeClashApiSecret,
    );
    if (!ok) return false;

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
    final ok = await ClashProxyApi.selectProxy(
      port: _activeControlPort,
      groupName: AutoSelectPool.mihomoSelectorTag,
      proxyName: AutoSelectPool.mihomoSpreadGroupTag,
      secret: _activeClashApiSecret,
    );
    if (!ok) return false;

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
    return _enqueue(() async {
      final wasConnected = _state.phase == VpnPhase.connected ||
          _runner.isRunning ||
          _usingPrivilegedService;
      final previousState = _state;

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
      if (settings.killSwitch) {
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

      final primaryCore =
          runtimePool != null ? runtimePool.resolvedCore : resolution.primaryCore;
      final fallbackCore = settings.globalCore.isConcrete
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
      if (firstAttempt.succeeded) return;

      // 3. Silent 1x Fallback (`sing-box <-> Xray`, `Mihomo -> sing-box`, or
      //    plain WireGuard `AmneziaWG -> sing-box`). Strictly bounded to 1 retry,
      //    never runs for Raw configs, Debug Overrides, or environmental errors.
      final canTryFallback = firstAttempt.fallbackEligible &&
          fallbackCore != null &&
          fallbackCore != primaryCore &&
          initialRuntimeProfile.protocol != VpnProtocol.raw &&
          !settings.globalCore.isConcrete;

      final fallbackHasBinary = canTryFallback &&
          allBins.any((b) => b.coreType == fallbackCore && b.isInstalled) &&
          (fallbackCore != VpnCoreType.xray ||
              effSettings.connectionMode != ConnectionMode.tun ||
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
          resolvedCore: fallbackCore,
          initialActiveProfileId: initialActiveProfileId,
          initialRuntimeProfile: initialRuntimeProfile,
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
        return _CoreAttemptResult.fallbackEligible(msg, toreDownPrevious: false);
      }
    }

    final builder = _builders[resolvedCore];
    if (builder == null) {
      final msg = 'Адаптер ${resolvedCore.badge} недоступен.';
      _log('ORCHESTRATOR', LogLevel.error, msg);
      return _CoreAttemptResult.fallbackEligible(msg, toreDownPrevious: false);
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

    var effectiveBins = allBins;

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
        if (resolvedCore == VpnCoreType.xray) {
          await ensureTrustedCore(VpnCoreType.singBox);
        }
      } catch (e) {
        final msg =
            'Не удалось установить доверенное ядро ${resolvedCore.badge} в ${trustedServiceCoresDirectory()}: $e';
        _log('SERVICE', LogLevel.error, msg);
        return _CoreAttemptResult.fallbackEligible(msg, toreDownPrevious: false);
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
      return _CoreAttemptResult.fallbackEligible(msg, toreDownPrevious: false);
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
            toreDownPrevious: false,
          );
        }
      }
    }

    // 3. Build candidate config + optional Xray TUN pre-core config.
    final sessionClashApiSecret = ClashApiAuth.generateSecret();

    final ConfigBuildResult buildResult;
    try {
      buildResult = builder.build(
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
      return _CoreAttemptResult.fallbackEligible(msg, toreDownPrevious: false);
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
      final validation = await _runner.validateConfig(
        paths: paths,
        configFilePath: paths.candidateConfigPath,
      );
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
          toreDownPrevious: false,
        );
      }
      _log('ORCHESTRATOR', LogLevel.info, 'Конфиг ${resolvedCore.badge} валиден.');
    }

    // For Xray in TUN mode, also prepare & validate the sing-box TUN pre-core config.
    String? xrayPreCoreConfigPath;
    if (needsPrivilegedService && resolvedCore == VpnCoreType.xray) {
      if (singBoxBinPath == null) {
        const msg =
            'Для Xray TUN-связки требуется sing-box.exe в папке ядер (используется как TUN pre-core).';
        _log('ORCHESTRATOR', LogLevel.error, msg);
        return const _CoreAttemptResult.fallbackEligible(
          msg,
          toreDownPrevious: false,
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
          toreDownPrevious: false,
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
                effSettings.connectionMode != ConnectionMode.tun)
              effSettings.mixedPort + 1,
            if (resolvedCore == VpnCoreType.xray &&
                effSettings.connectionMode == ConnectionMode.tun)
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
    if (wasConnected) {
      _emit(_state.copyWith(phase: VpnPhase.switching, clearError: true));
      _log(
        'ORCHESTRATOR',
        LogLevel.info,
        'Переключение ядра: остановка ${_state.activeCore?.badge ?? 'активного'} перед запуском ${resolvedCore.badge}...',
      );
      await _teardownActiveCore();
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
            toreDownPrevious: didTeardown,
          );
        }
        return _CoreAttemptResult.hardFailure(
          msg,
          toreDownPrevious: didTeardown,
        );
      }
    }

    // 5. Atomically promote validated candidate -> active config file.
    await AtomicFileWriter.replaceFile(candidateFile.path, paths.configFilePath);

    _activeTunSubnets =
        _extractProfileTunSubnets(initialRuntimeProfile, resolvedCore);
    _activeTunInterface = resolvedCore == VpnCoreType.amneziaWg
        ? 'tros_awg'
        : (effSettings.connectionMode == ConnectionMode.tun
            ? 'tros-tun'
            : null);
    _activeKillSwitchEndpoints = extractKillSwitchEndpoints(
      profile: initialRuntimeProfile,
      core: resolvedCore,
      chain: runtimeChain,
      pool: runtimePool,
    );
    final livePoolCapable = runtimePool != null &&
        runtimePool.isMultiNode &&
        (resolvedCore == VpnCoreType.singBox ||
            resolvedCore == VpnCoreType.mihomo);

    _emit(
      _state.copyWith(
        phase: VpnPhase.connecting,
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

    // 6A. Launch via Go Privileged Windows Service (TUN / Xray TUN / AmneziaWG).
    if (needsPrivilegedService) {
      try {
        // Ensure no stale/orphaned core is still running inside TrosVpnService
        // and enforce a clean WinTUN settle window after any recent stop.
        await _ensureServiceIdleAndTunSettled();

        // Advance our service log cursor past any pre-existing stop/old entries
        // before starting a fresh session so old disconnect lines never bleed in.
        await _advanceServiceLogCursor();

        var svcStatus = await _startViaService(
          core: resolvedCore,
          paths: paths,
          settings: effSettings,
          isRawProfile: isRawProfile,
          singBoxBinPath: singBoxBinPath,
          xrayPreCoreConfigPath: xrayPreCoreConfigPath,
        );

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

        _usingPrivilegedService = true;
        _startServicePolling();

        if (settings.killSwitch && settings.killSwitchFirewallBlock) {
          await setKillSwitch(
            enabled: true,
            settings: settings,
            tunSubnets: _activeTunSubnets,
            tunInterface: _activeTunInterface,
            serverEndpoints: _activeKillSwitchEndpoints,
          );
        }

        _emit(
          _state.copyWith(
            phase: VpnPhase.connected,
            connectedAt: DateTime.now(),
            activePid: svcStatus.pids.isNotEmpty ? svcStatus.pids.first : null,
            clearPid: svcStatus.pids.isEmpty,
            downBytesPerSec: 0,
            upBytesPerSec: 0,
            speedHistory: const [],
            activeConnections: const [],
            totalDownBytes: 0,
            totalUpBytes: 0,
            clearError: true,
          ),
        );

        // Real telemetry for ALL 4 privileged TUN cores (including AmneziaWG!).
        _activeControlPort = paths.controlPort;
        _activeClashApiSecret =
            (!isRawProfile || xrayPreCoreConfigPath != null)
                ? sessionClashApiSecret
                : null;
        _activePool = livePoolCapable ? runtimePool : null;
        _activeCoreSettings = effSettings;
        _activeHasExitHop = runtimeChain?.exitHop != null;
        _activeIsRawProfile = isRawProfile;
        _activeRawHttpPort = isRawProfile
            ? _detectRawHttpProxyPort(initialRuntimeProfile, resolvedCore)
            : null;
        _activeHasXrayPreCore = xrayPreCoreConfigPath != null;
        if (resolvedCore == VpnCoreType.singBox ||
            resolvedCore == VpnCoreType.mihomo) {
          await _telemetry.start(
            coreType: resolvedCore,
            controlPort: paths.controlPort,
            clashApiSecret: _activeClashApiSecret,
            onSample: _handleTelemetrySample,
            onConnections: _handleConnectionsUpdate,
          );
        } else if (resolvedCore == VpnCoreType.xray &&
            xrayPreCoreConfigPath != null) {
          await _telemetry.start(
            coreType: VpnCoreType.singBox,
            controlPort: _xrayTunPreCoreControlPort,
            clashApiSecret: sessionClashApiSecret,
            onSample: _handleTelemetrySample,
            onConnections: _handleConnectionsUpdate,
          );
        } else if (resolvedCore == VpnCoreType.amneziaWg) {
          await _telemetry.start(
            coreType: VpnCoreType.amneziaWg,
            controlPort: paths.controlPort,
            serviceClient: _serviceClient,
            onSample: _handleTelemetrySample,
            onConnections: _handleConnectionsUpdate,
          );
        }
        return const _CoreAttemptResult.success();
      } catch (e) {
        final errText = e.toString();
        _log('SERVICE', LogLevel.error, 'Сбой запуска через сервис: $errText');
        await _teardownActiveCore(forceCheckService: true);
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
          toreDownPrevious: true,
        );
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
        probePort = _detectRawHttpProxyPort(
          initialRuntimeProfile,
          resolvedCore,
        );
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
        await _markDirtyProxy(true);
        await WindowsSystemProxy.enable(httpPort: probePort);
        _log(
          'WINDOWS',
          LogLevel.info,
          'Системный прокси применён (advapi32 FFI + WinInet) → 127.0.0.1:$probePort',
        );
      }

      _emit(
        _state.copyWith(
          phase: VpnPhase.connected,
          connectedAt: DateTime.now(),
          activePid: startResult.pid,
          downBytesPerSec: 0,
          upBytesPerSec: 0,
          speedHistory: const [],
          activeConnections: const [],
          totalDownBytes: 0,
          totalUpBytes: 0,
          clearError: true,
        ),
      );

      _activeControlPort = paths.controlPort;
      _activeClashApiSecret = isRawProfile ? null : sessionClashApiSecret;
      _activePool = livePoolCapable ? runtimePool : null;
      _activeCoreSettings = effSettings;
      _activeHasExitHop = runtimeChain?.exitHop != null;
      _activeIsRawProfile = isRawProfile;
      _activeRawHttpPort = isRawProfile ? probePort : null;
      _activeHasXrayPreCore = false;
      await _telemetry.start(
        coreType: resolvedCore,
        controlPort: paths.controlPort,
        clashApiSecret: _activeClashApiSecret,
        xrayOutboundTags: resolvedCore == VpnCoreType.xray && !isRawProfile
            ? <String>{
                runtimeChain?.exitHop != null ? 'chain-exit' : 'proxy',
                'direct',
              }
            : null,
        onSample: _handleTelemetrySample,
        onConnections: _handleConnectionsUpdate,
      );
      return const _CoreAttemptResult.success();
    } catch (e) {
      _log('ORCHESTRATOR', LogLevel.error, 'Сбой запуска ${resolvedCore.badge}: $e');
      await _teardownActiveCore();
      return _CoreAttemptResult.fallbackEligible(
        'Ошибка запуска ${resolvedCore.badge}: $e',
        toreDownPrevious: true,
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

  int? _detectRawHttpProxyPort(ServerProfile profile, VpnCoreType core) =>
      detectRawHttpProxyPort(profile.rawConfig, core);

  List<String> _extractProfileTunSubnets(
    ServerProfile profile,
    VpnCoreType core,
  ) {
    if (core != VpnCoreType.amneziaWg) return const [];
    final raw = profile.extraParams['address']?.toString() ?? '';
    if (raw.isEmpty) return const [];
    return raw
        .split(',')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
  }

  Future<TrosServiceStatus> _startViaService({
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
        binaryPath: paths.binaryPath!,
        args: const [],
        workingDir: paths.workingDir.path,
        awgTunnelName: 'tros_awg',
        awgConfigPath: paths.configFilePath,
      );
    }

    final args = switch (core) {
      VpnCoreType.singBox => ['run', '-c', paths.configFilePath],
      VpnCoreType.xray => ['run', '-c', paths.configFilePath],
      VpnCoreType.mihomo => ['-f', paths.configFilePath],
      VpnCoreType.amneziaWg || VpnCoreType.auto => ['run', '-c', paths.configFilePath],
    };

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
    // - Xray TUN: internal loopback SOCKS5 bridge (`xrayTunBridgePort`)
    // - sing-box / Mihomo TUN: Clash API `controlPort` (even when local mixedPort is closed!)
    // - Raw profiles: skip readyPort probe because user-supplied ports vary.
    final int readyPort;
    if (isRawProfile) {
      readyPort = 0;
    } else if (core == VpnCoreType.xray) {
      readyPort = InboundsHelper.xrayTunBridgePort(settings);
    } else if (core == VpnCoreType.singBox || core == VpnCoreType.mihomo) {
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
      tunInterface: 'tros-tun',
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

  Future<void> _ensureServiceIdleAndTunSettled() async {
    try {
      final health = await _serviceClient.checkHealth();
      if (health.reachable && health.running) {
        _log(
          'SERVICE',
          LogLevel.info,
          'Остановка предыдущего процесса в TrosVpnService (${health.coreType}) перед запуском туннеля...',
        );
        await _stopServiceCoreAndWait();
      }
    } catch (_) {}

    final lastStop = _lastPrivilegedStopAt;
    if (lastStop != null && winTunSettleDelay > Duration.zero) {
      final elapsed = DateTime.now().difference(lastStop);
      if (elapsed < winTunSettleDelay) {
        await Future<void>.delayed(winTunSettleDelay - elapsed);
      }
    }
  }

  Future<void> _stopServiceCoreAndWait() async {
    var stoppedOk = false;
    for (var attempt = 0; attempt < 2; attempt++) {
      try {
        final st = await _serviceClient.stopCore();
        if (!st.running) {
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
          if (!st.reachable || !st.running) break;
        } catch (_) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    _lastPrivilegedStopAt = DateTime.now();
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

      if (!wasDisconnected) {
        _emit(const VpnRuntimeState(phase: VpnPhase.disconnected));
        _log('ORCHESTRATOR', LogLevel.info, 'Отключено. Порты освобождены, сеть восстановлена.');
      }
    });
  }

  /// Polls service logs + live crash status (1s while visible, 4s while hidden in tray).
  void _startServicePolling() {
    _servicePollTimer?.cancel();
    final interval = _uiVisible
        ? const Duration(seconds: 1)
        : const Duration(seconds: 4);
    _servicePollTimer = Timer.periodic(interval, (_) async {
      if (!_usingPrivilegedService || _servicePollInFlight) return;
      _servicePollInFlight = true;
      try {
        final poll = await _serviceClient.pollLogsAndStatus(_lastServiceLogSeq);
        for (final r in poll.logs) {
          if (r.seq > _lastServiceLogSeq) _lastServiceLogSeq = r.seq;
          _log(
            r.source,
            LogEntry.inferLevel(r.message, fallback: LogLevel.info),
            r.message,
          );
        }
        final st = poll.status;
        if (st != null &&
            !st.running &&
            _usingPrivilegedService &&
            _state.phase == VpnPhase.connected) {
          final reason = st.lastError.isNotEmpty
              ? st.lastError
              : 'Фоновое ядро сервиса остановилось неожиданно.';
          _log('SERVICE', LogLevel.error, reason);
          _usingPrivilegedService = false;
          _servicePollTimer?.cancel();
          _servicePollTimer = null;
          await _telemetry.stop();
          _emit(VpnRuntimeState(phase: VpnPhase.error, errorMessage: reason));
        }
      } finally {
        _servicePollInFlight = false;
      }
    });
  }

  void _handleTelemetrySample(int downBps, int upBps) {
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
        totalDownBytes: _state.totalDownBytes + downBps,
        totalUpBytes: _state.totalUpBytes + upBps,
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
    _activeClashApiSecret = null;
    _activePool = null;
    _activeCoreSettings = null;
    _activeHasExitHop = false;
    _activeIsRawProfile = false;
    _activeRawHttpPort = null;
    _activeHasXrayPreCore = false;
    _activeTunSubnets = const [];
    _activeTunInterface = null;
    _activeKillSwitchEndpoints = const [];
    _servicePollTimer?.cancel();
    _servicePollTimer = null;
    await _telemetry.stop();

    if (_usingPrivilegedService) {
      _usingPrivilegedService = false;
      await _stopServiceCoreAndWait();
    } else if (forceCheckService && Platform.isWindows) {
      try {
        final health = await _serviceClient.checkHealth();
        if (health.reachable && health.running) {
          await _stopServiceCoreAndWait();
        }
      } catch (_) {}
    }

    if (enableSystemProxy && Platform.isWindows) {
      await WindowsSystemProxy.disable();
      await _markDirtyProxy(false);
    }

    await _runner.stop();
  }

  Future<int?> _waitForPortsFree(List<int> ports) async {
    for (var attempt = 0; attempt < 15; attempt++) {
      int? busyPort;
      for (final port in ports) {
        if (!await _isPortFree(port)) {
          busyPort = port;
          break;
        }
      }
      if (busyPort == null) return null;
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    for (final port in ports) {
      if (!await _isPortFree(port)) return port;
    }
    return null;
  }

  Future<bool> _isPortFree(int port) async {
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
      try {
        final s = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
        await s.close();
        return true;
      } catch (_) {
        return false;
      }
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

  Future<void> dispose() async {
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

class _CoreAttemptResult {
  const _CoreAttemptResult.success()
      : succeeded = true,
        fallbackEligible = false,
        toreDownPrevious = false,
        errorMessage = '';

  const _CoreAttemptResult.hardFailure(
    this.errorMessage, {
    this.toreDownPrevious = false,
  })  : succeeded = false,
        fallbackEligible = false;

  const _CoreAttemptResult.fallbackEligible(
    this.errorMessage, {
    required this.toreDownPrevious,
  })  : succeeded = false,
        fallbackEligible = true;

  final bool succeeded;
  final bool fallbackEligible;
  final bool toreDownPrevious;
  final String errorMessage;
}
