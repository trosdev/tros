import 'auto_select_config.dart';
import 'native_tun_options.dart';
import 'chain_config.dart';
import 'dns_config.dart';
import 'inbounds_config.dart';
import 'routing_rule.dart';
import 'tls_tricks_config.dart';
import 'vpn_core_type.dart';

enum AppLanguage {
  ru('ru', 'Русский'),
  en('en', 'English');

  const AppLanguage(this.id, this.label);

  final String id;
  final String label;

  static AppLanguage fromId(String? id) {
    return AppLanguage.values.firstWhere(
      (l) => l.id == id,
      orElse: () => AppLanguage.ru,
    );
  }
}

enum WindowCloseAction {
  hide('hide', 'Скрыть'),
  exit('exit', 'Выход'),
  ask('ask', 'Спрашивать');

  const WindowCloseAction(this.id, this.label);

  final String id;
  final String label;

  static WindowCloseAction fromId(String? id) {
    return WindowCloseAction.values.firstWhere(
      (a) => a.id == id,
      orElse: () => WindowCloseAction.hide,
    );
  }
}

enum SpeedTestDirection {
  download('download', 'Скачивание'),
  upload('upload', 'Отдача'),
  both('both', 'Оба');

  const SpeedTestDirection(this.id, this.label);

  final String id;
  final String label;

  static SpeedTestDirection fromId(String? id) {
    return SpeedTestDirection.values.firstWhere(
      (d) => d.id == id,
      orElse: () => SpeedTestDirection.both,
    );
  }
}

enum SpeedTestSizePreset {
  fast(25),
  standard(50),
  accurate(100);

  const SpeedTestSizePreset(this.sizeMb);

  final int sizeMb;

  static SpeedTestSizePreset fromSizeMb(int mb) {
    if (mb <= 25) return SpeedTestSizePreset.fast;
    if (mb <= 50) return SpeedTestSizePreset.standard;
    return SpeedTestSizePreset.accurate;
  }
}

enum TrustedCertStore {
  chrome('chrome', "Chrome's list (recommended)"),
  mozilla('mozilla', "Mozilla's list"),
  system('system', 'System store'),
  none('none', 'None');

  const TrustedCertStore(this.id, this.label);

  final String id;
  final String label;

  static TrustedCertStore fromId(String? id) {
    return TrustedCertStore.values.firstWhere(
      (s) => s.id == id,
      orElse: () => TrustedCertStore.chrome,
    );
  }
}

enum ConnectionMode {
  systemProxy(
    'system_proxy',
    'Системный прокси',
    'Обычный режим без прав администратора',
  ),
  tun('tun', 'TUN (весь ПК)', 'Перехватывает трафик всех программ и игр'),
  manual(
    'manual',
    'Локальный порт',
    'Только прокси-порт без изменений в Windows',
  );

  const ConnectionMode(this.id, this.badge, this.description);

  final String id;
  final String badge;
  final String description;

  static ConnectionMode fromId(String? id) {
    return ConnectionMode.values.firstWhere(
      (m) => m.id == id,
      orElse: () => ConnectionMode.systemProxy,
    );
  }
}

enum TrosThemePreference {
  system('system', 'Системная'),
  inkBlack('dark', 'Тёмная'),
  paperWhite('light', 'Светлая');

  const TrosThemePreference(this.id, this.label);

  final String id;
  final String label;

  static TrosThemePreference fromId(String? id) {
    return TrosThemePreference.values.firstWhere(
      (t) => t.id == id,
      orElse: () => TrosThemePreference.inkBlack,
    );
  }
}

enum DnsMode {
  remote('remote', 'Удалённый DNS'),
  fakeIp('fakeip', 'Fake-IP');

  const DnsMode(this.id, this.label);

  final String id;
  final String label;

  static DnsMode fromId(String? id) {
    return DnsMode.values.firstWhere(
      (d) => d.id == id,
      orElse: () => DnsMode.fakeIp,
    );
  }
}

enum Ipv6Mode {
  disable('disable', 'Выкл. (только IPv4)'),
  preferIpv4('prefer_ipv4', 'Приоритет IPv4'),
  enable('enable', 'Приоритет IPv6'),
  ipv6Only('ipv6_only', 'Только IPv6');

  const Ipv6Mode(this.id, this.label);

  final String id;
  final String label;

  static Ipv6Mode fromId(String? id) {
    return Ipv6Mode.values.firstWhere(
      (m) => m.id == id,
      orElse: () => Ipv6Mode.disable,
    );
  }
}

enum BlockQuicMode {
  bySubscription('by_subscription', 'По подписке'),
  always('always', 'Всегда'),
  never('never', 'Никогда');

  const BlockQuicMode(this.id, this.label);

  final String id;
  final String label;

  static BlockQuicMode fromId(String? id) {
    return BlockQuicMode.values.firstWhere(
      (m) => m.id == id,
      orElse: () => BlockQuicMode.bySubscription,
    );
  }
}

enum SplitTunnelMode {
  disabled('disabled', 'Выкл'),
  exclude('exclude', 'Исключить'),
  include('include', 'Только выбранные');

  const SplitTunnelMode(this.id, this.label);

  final String id;
  final String label;

  static SplitTunnelMode fromId(String? id) {
    return SplitTunnelMode.values.firstWhere(
      (m) => m.id == id,
      orElse: () => SplitTunnelMode.disabled,
    );
  }
}

/// Only affects Xray in TUN mode. Older settings keep their existing bridge.
enum XrayTunMode {
  compatible,
  auto,
  native;

  static XrayTunMode fromJson(Object? value) =>
      values.where((mode) => mode.name == value).firstOrNull ?? compatible;
}

enum TunStack {
  system('system', 'System'),
  mixed('mixed', 'Mixed'),
  gvisor('gvisor', 'gVisor');

  const TunStack(this.id, this.label);

  final String id;
  final String label;

  static TunStack fromId(String? id) {
    return TunStack.values.firstWhere(
      (s) => s.id == id,
      orElse: () => TunStack.mixed,
    );
  }
}

class AppSettings {
  const AppSettings({
    this.language = AppLanguage.ru,
    this.theme = TrosThemePreference.inkBlack,
    this.localCrashReports = false,
    this.verboseCoreLogs = false,
    this.reduceAnimations = false,
    this.autoCheckUpdates = true,
    this.windowCloseAction = WindowCloseAction.hide,
    this.startMinimized = false,
    this.memoryLimitEnabled = false,
    this.connectionTestUrl = defaultConnectionTestUrl,
    this.speedTestDirection = SpeedTestDirection.both,
    this.speedTestSizeMb = defaultSpeedTestSizeMb,
    this.speedTestMaxNodes = 20,
    this.clashApiPort = defaultClashApiPort,
    this.useSystemTls = true,
    this.trustedCertStore = TrustedCertStore.chrome,
    this.subscriptionUserAgent = '',
    this.sendDeviceHwid = true,
    this.perProviderHwid = true,
    this.deviceHwid = '',
    this.configEncryptionPublicKey = '',
    this.chainExitMode = ChainHopMode.disabled,
    this.chainExitProfileId,
    this.chainEntryMode = ChainHopMode.disabled,
    this.chainEntryProfileId,
    this.warpEndpoint = WarpAccount.defaultEndpoint,
    this.warpLicenseKey = '',
    this.connectionMode = ConnectionMode.systemProxy,
    this.globalCore = VpnCoreType.auto,
    this.xrayTunMode = XrayTunMode.compatible,
    this.nativeTun = const NativeTunOptions(),
    this.routingMode = RoutingMode.rule,
    this.bypassLan = true,
    this.bypassRu = true,
    this.blockAds = false,
    this.resolveDestination = false,
    this.blockQuicMode = BlockQuicMode.bySubscription,
    this.siteSplitMode = SplitTunnelMode.disabled,
    this.siteSplitEntries = const [],
    this.splitTunnelMode = SplitTunnelMode.disabled,
    this.splitTunnelApps = const [],
    this.dnsMode = DnsMode.fakeIp,
    this.remoteDns = DnsConfigCatalog.defaultRemoteDns,
    this.remoteDnsDomainStrategy = DnsDomainStrategy.preferIpv4,
    this.directDns = DnsConfigCatalog.defaultDirectDns,
    this.directDnsDomainStrategy = DnsDomainStrategy.preferIpv4,
    this.bootstrapDns = DnsConfigCatalog.defaultDirectDns,
    this.ipv6Mode = Ipv6Mode.disable,
    this.killSwitch = false,
    this.killSwitchFirewallBlock = true,
    this.killSwitchAllowLan = true,
    this.killSwitchHoldToStop = true,
    this.killSwitchShowInQuickSettings = false,
    this.autoSelectGoal = AutoSelectGoal.mostStable,
    this.autoSelectIntervalMinutes = 0,
    this.autoSelectManualOverride = false,
    this.strictRoute = true,
    this.tunMtu = 1500,
    this.tunStack = TunStack.mixed,
    this.mixedPort = InboundsHelper.defaultMixedPort,
    this.localProxyEnabled = true,
    this.keepLocalProxyInTun = false,
    this.requireLocalProxyAuth = false,
    this.lanSharingEnabled = false,
    this.lanSharingPort = InboundsHelper.defaultLanSharingPort,
    this.proxyPassword = '',
    this.directPortEnabled = false,
    this.directPort = InboundsHelper.defaultDirectPort,
    this.tlsFragmentEnabled = false,
    this.tlsFragmentPackets = TlsTricksHelper.defaultFragmentPackets,
    this.tlsFragmentLength = TlsTricksHelper.defaultFragmentLength,
    this.tlsFragmentInterval = TlsTricksHelper.defaultFragmentInterval,
    this.singBoxFragmentMode = TlsTricksHelper.defaultSingBoxFragmentMode,
    this.tlsMixedSniCase = false,
    this.tlsEchEnabled = false,
    this.sniffingEnabled = true,
    this.muxEnabled = false,
    this.utlsFingerprint = TlsTricksHelper.defaultUtlsFingerprint,
    this.autoStart = false,
    this.autoConnect = false,
  });

  static const defaultConnectionTestUrl =
      'http://www.gstatic.com/generate_204';
  static const legacyCloudflareConnectionTestUrl =
      'http://cp.cloudflare.com/generate_204';
  static const legacyAppleConnectionTestUrl =
      'http://captive.apple.com/hotspot-detect.html';
  static const defaultSpeedTestSizeMb = 50;
  static const legacyDefaultSpeedTestSizeMb = 10;
  static const defaultClashApiPort = 16756;
  static const defaultSubscriptionUserAgent =
      'Tros/1.0.0 (windows) like HiddifyNext ClashMeta v2ray sing-box';
  static const hiddifyUserAgentPreset =
      'HiddifyNext/6.0.0 (windows) like ClashMeta v2ray sing-box';
  static const clashMetaUserAgentPreset = 'ClashMeta/1.19 (windows)';

  final AppLanguage language;
  final TrosThemePreference theme;
  final bool localCrashReports;
  final bool verboseCoreLogs;
  final bool reduceAnimations;
  final bool autoCheckUpdates;
  final WindowCloseAction windowCloseAction;
  final bool startMinimized;
  final bool memoryLimitEnabled;
  final String connectionTestUrl;
  final SpeedTestDirection speedTestDirection;
  final int speedTestSizeMb;
  final int speedTestMaxNodes;
  final int clashApiPort;
  final bool useSystemTls;
  final TrustedCertStore trustedCertStore;
  final String subscriptionUserAgent;
  final bool sendDeviceHwid;
  final bool perProviderHwid;
  final String deviceHwid;
  final String configEncryptionPublicKey;
  final ChainHopMode chainExitMode;
  final String? chainExitProfileId;
  final ChainHopMode chainEntryMode;
  final String? chainEntryProfileId;
  final String warpEndpoint;
  final String warpLicenseKey;

  final ConnectionMode connectionMode;
  final VpnCoreType globalCore;
  final XrayTunMode xrayTunMode;
  final NativeTunOptions nativeTun;
  final RoutingMode routingMode;
  final bool bypassLan;
  final bool bypassRu;
  final bool blockAds;
  final bool resolveDestination;
  final BlockQuicMode blockQuicMode;
  final SplitTunnelMode siteSplitMode;
  final List<String> siteSplitEntries;
  final SplitTunnelMode splitTunnelMode;
  final List<String> splitTunnelApps;
  final DnsMode dnsMode;
  final String remoteDns;
  final DnsDomainStrategy remoteDnsDomainStrategy;
  final String directDns;
  final DnsDomainStrategy directDnsDomainStrategy;
  final String bootstrapDns;
  final Ipv6Mode ipv6Mode;
  final bool killSwitch;
  final bool killSwitchFirewallBlock;
  final bool killSwitchAllowLan;
  final bool killSwitchHoldToStop;
  final bool killSwitchShowInQuickSettings;
  final AutoSelectGoal autoSelectGoal;
  final int autoSelectIntervalMinutes;
  final bool autoSelectManualOverride;
  final bool strictRoute;
  final int tunMtu;
  final TunStack tunStack;
  final int mixedPort;
  final bool localProxyEnabled;
  final bool keepLocalProxyInTun;
  final bool requireLocalProxyAuth;
  final bool lanSharingEnabled;
  final int lanSharingPort;
  final String proxyPassword;
  final bool directPortEnabled;
  final int directPort;
  final bool tlsFragmentEnabled;
  final TlsFragmentPackets tlsFragmentPackets;
  final String tlsFragmentLength;
  final String tlsFragmentInterval;
  final SingBoxFragmentMode singBoxFragmentMode;
  final bool tlsMixedSniCase;
  final bool tlsEchEnabled;
  final bool sniffingEnabled;
  final bool muxEnabled;
  final String utlsFingerprint;
  final bool autoStart;
  final bool autoConnect;

  /// Preset bucket corresponding to [speedTestSizeMb] (25 / 50 / 100 MB).
  SpeedTestSizePreset get speedTestSizePreset =>
      SpeedTestSizePreset.fromSizeMb(speedTestSizeMb);

  /// Backwards-compatible alias for legacy code checking tray hide behavior.
  bool get minimizeToTray => windowCloseAction == WindowCloseAction.hide;

  /// Effective subscription User-Agent sent on HTTP requests.
  String get effectiveSubscriptionUserAgent {
    final trimmed = subscriptionUserAgent.trim();
    return trimmed.isEmpty ? defaultSubscriptionUserAgent : trimmed;
  }

  /// Whether the user overrode the default branded User-Agent.
  bool get hasCustomSubscriptionUserAgent {
    final trimmed = subscriptionUserAgent.trim();
    return trimmed.isNotEmpty && trimmed != defaultSubscriptionUserAgent;
  }

  /// Whether at least one chain node (entry or exit) is enabled.
  bool get hasChainEnabled =>
      chainExitMode != ChainHopMode.disabled ||
      chainEntryMode != ChainHopMode.disabled;

  /// Whether FakeDNS (FakeIP) is enabled.
  bool get enableFakeDns => dnsMode == DnsMode.fakeIp;

  /// Effective sing-box/core domain strategy for Remote DNS (resolving `auto`
  /// against the Routing `ipv6Mode` policy).
  String get effectiveRemoteDnsStrategy =>
      _resolveDomainStrategy(remoteDnsDomainStrategy);

  /// Effective sing-box/core domain strategy for Direct / Outbound Server Resolver.
  String get effectiveDirectDnsStrategy =>
      _resolveDomainStrategy(directDnsDomainStrategy);

  String _resolveDomainStrategy(DnsDomainStrategy strategy) {
    // When IPv6 is explicitly disabled in Routing ("Off · IPv4 only"), force
    // ipv4_only across both remote and direct resolvers so AAAA queries never
    // leak out or stall on IPv4-only TUN adapters.
    if (ipv6Mode == Ipv6Mode.disable) return 'ipv4_only';
    if (strategy != DnsDomainStrategy.auto) return strategy.id;
    return switch (ipv6Mode) {
      Ipv6Mode.disable => 'ipv4_only',
      Ipv6Mode.preferIpv4 => 'prefer_ipv4',
      Ipv6Mode.enable => 'prefer_ipv6',
      Ipv6Mode.ipv6Only => 'ipv6_only',
    };
  }

  /// Effective Auto Select probe interval in minutes (`0` = goal default).
  int get effectiveAutoSelectIntervalMinutes => autoSelectIntervalMinutes > 0
      ? autoSelectIntervalMinutes
      : autoSelectGoal.defaultIntervalMinutes;

  /// True when either Site or App split tunneling is configured in Include
  /// ("Tunnel only listed destinations") mode, inverting the default route to `direct`.
  bool get hasIncludeSplitTunnel =>
      (siteSplitMode == SplitTunnelMode.include &&
          siteSplitEntries.isNotEmpty) ||
      (splitTunnelMode == SplitTunnelMode.include &&
          splitTunnelApps.isNotEmpty);

  /// Whether any split tunneling (sites or apps) is enabled.
  bool get hasAnySplitTunnel =>
      siteSplitMode != SplitTunnelMode.disabled ||
      splitTunnelMode != SplitTunnelMode.disabled;

  /// Backwards-compatible alias for legacy `allowLan` checks.
  bool get allowLan => lanSharingEnabled;

  /// Whether the local proxy inbound (`127.0.0.1:mixedPort`) should be open
  /// for the current connection mode.
  /// - In System Proxy / Local Port modes it is always required.
  /// - In TUN mode it is closed by default unless both
  ///   `localProxyEnabled` and `keepLocalProxyInTun` are turned on.
  bool get isLocalProxyActive {
    if (connectionMode == ConnectionMode.tun) {
      return localProxyEnabled && keepLocalProxyInTun;
    }
    return true;
  }

  /// Whether the local `direct` port (`127.0.0.1:directPort`) is active.
  /// Always blocked when strict Kill Switch is enabled to prevent leaks.
  bool get isDirectPortActive => directPortEnabled && !killSwitch;

  static const String _legacyWeakProxyPassword = 'tros-share-key';
  static String? _ephemeralFallbackPassword;

  /// Returns true when [password] is empty or matches the deprecated legacy
  /// hardcoded fallback credential.
  static bool isWeakOrEmptyProxyPassword(String password) {
    final trimmed = password.trim();
    return trimmed.isEmpty || trimmed == _legacyWeakProxyPassword;
  }

  /// Effective non-empty proxy password used for LAN sharing and optional local auth.
  /// Never returns a static hardcoded password: falls back to a per-session
  /// cryptographically random password from [InboundsHelper.generateProxyPassword].
  String get effectiveProxyPassword {
    final trimmed = proxyPassword.trim();
    if (!isWeakOrEmptyProxyPassword(trimmed)) return trimmed;
    return _ephemeralFallbackPassword ??=
        InboundsHelper.generateProxyPassword();
  }

  bool get strictPrivacy => routingMode == RoutingMode.strict;

  /// Stored protection cannot be downgraded by stale settings or imports.
  AppSettings get withRequiredProtection => strictPrivacy
      ? copyWith(killSwitch: true, killSwitchFirewallBlock: true,
          killSwitchAllowLan: false, killSwitchHoldToStop: true)
      : this;

  /// Effective core settings applying strict Kill Switch overrides transiently
  /// without mutating the user's saved preferences:
  /// - forces TUN mode with `strict_route: true`
  /// - disables direct regional routes (`bypassRu = false`)
  /// - aligns direct LAN access and LAN sharing with `killSwitchAllowLan`
  /// - disables the direct port (`directPortEnabled = false`)
  /// - prevents leaks through direct or split routes
  AppSettings get effectiveForCore {
    if (strictPrivacy) {
      return withRequiredProtection.copyWith(
        connectionMode: ConnectionMode.tun, xrayTunMode: XrayTunMode.native,
        strictRoute: true, bypassRu: false, bypassLan: false,
        lanSharingEnabled: false, directPortEnabled: false,
        keepLocalProxyInTun: false, dnsMode: DnsMode.remote,
        siteSplitMode: SplitTunnelMode.disabled,
        splitTunnelMode: SplitTunnelMode.disabled,
      );
    }
    if (routingMode == RoutingMode.global && !killSwitch) {
      return copyWith(bypassRu: false, siteSplitMode: SplitTunnelMode.disabled,
          splitTunnelMode: SplitTunnelMode.disabled, directPortEnabled: false);
    }
    if (!killSwitch) return this;
    return copyWith(
      connectionMode: ConnectionMode.tun,
      strictRoute: true,
      bypassRu: false,
      bypassLan: killSwitchAllowLan,
      lanSharingEnabled: killSwitchAllowLan ? lanSharingEnabled : false,
      directPortEnabled: false,
      routingMode: routingMode == RoutingMode.direct
          ? RoutingMode.rule
          : routingMode,
      siteSplitMode: SplitTunnelMode.disabled,
      splitTunnelMode: SplitTunnelMode.disabled,
    );
  }

  /// Filters routing rules when Kill Switch is active so user `direct` rules
  /// (and built-in RU/Microsoft direct rules) never leak traffic outside the tunnel.
  /// Direct LAN access is honored only when `killSwitchAllowLan == true`.
  List<RoutingRule> effectiveRulesForCore(List<RoutingRule> rules) {
    if (strictPrivacy || routingMode == RoutingMode.global) {
      return rules.where((r) =>
        (!strictPrivacy && r.builtInKey == BuiltInRuleKeys.lan &&
          (!killSwitch || killSwitchAllowLan)) ||
        (r.action == RoutingAction.block &&
          (!r.isBuiltIn || r.builtInKey == BuiltInRuleKeys.ads))).toList();
    }
    if (!killSwitch) return rules;
    return rules.where((r) {
      if (r.builtInKey == BuiltInRuleKeys.ru ||
          r.builtInKey == BuiltInRuleKeys.microsoft) {
        return false;
      }
      if (r.builtInKey != BuiltInRuleKeys.lan && r.action != RoutingAction.direct) return true;
      return r.builtInKey == BuiltInRuleKeys.lan && killSwitchAllowLan;
    }).toList();
  }

  AppSettings copyWith({
    AppLanguage? language,
    TrosThemePreference? theme,
    bool? localCrashReports,
    bool? verboseCoreLogs,
    bool? reduceAnimations,
    bool? autoCheckUpdates,
    WindowCloseAction? windowCloseAction,
    bool? minimizeToTray,
    bool? startMinimized,
    bool? memoryLimitEnabled,
    String? connectionTestUrl,
    SpeedTestDirection? speedTestDirection,
    int? speedTestSizeMb,
    int? speedTestMaxNodes,
    int? clashApiPort,
    bool? useSystemTls,
    TrustedCertStore? trustedCertStore,
    String? subscriptionUserAgent,
    bool? sendDeviceHwid,
    bool? perProviderHwid,
    String? deviceHwid,
    String? configEncryptionPublicKey,
    ChainHopMode? chainExitMode,
    String? chainExitProfileId,
    bool clearChainExitProfile = false,
    ChainHopMode? chainEntryMode,
    String? chainEntryProfileId,
    bool clearChainEntryProfile = false,
    String? warpEndpoint,
    String? warpLicenseKey,
    ConnectionMode? connectionMode,
    VpnCoreType? globalCore,
    XrayTunMode? xrayTunMode,
    NativeTunOptions? nativeTun,
    RoutingMode? routingMode,
    bool? bypassLan,
    bool? bypassRu,
    bool? blockAds,
    bool? resolveDestination,
    BlockQuicMode? blockQuicMode,
    SplitTunnelMode? siteSplitMode,
    List<String>? siteSplitEntries,
    SplitTunnelMode? splitTunnelMode,
    List<String>? splitTunnelApps,
    DnsMode? dnsMode,
    String? remoteDns,
    DnsDomainStrategy? remoteDnsDomainStrategy,
    String? directDns,
    DnsDomainStrategy? directDnsDomainStrategy,
    String? bootstrapDns,
    Ipv6Mode? ipv6Mode,
    bool? killSwitch,
    bool? killSwitchFirewallBlock,
    bool? killSwitchAllowLan,
    bool? killSwitchHoldToStop,
    bool? killSwitchShowInQuickSettings,
    AutoSelectGoal? autoSelectGoal,
    int? autoSelectIntervalMinutes,
    bool? autoSelectManualOverride,
    bool? strictRoute,
    int? tunMtu,
    TunStack? tunStack,
    int? mixedPort,
    bool? localProxyEnabled,
    bool? keepLocalProxyInTun,
    bool? requireLocalProxyAuth,
    bool? lanSharingEnabled,
    bool? allowLan,
    int? lanSharingPort,
    String? proxyPassword,
    bool? directPortEnabled,
    int? directPort,
    bool? tlsFragmentEnabled,
    TlsFragmentPackets? tlsFragmentPackets,
    String? tlsFragmentLength,
    String? tlsFragmentInterval,
    SingBoxFragmentMode? singBoxFragmentMode,
    bool? tlsMixedSniCase,
    bool? tlsEchEnabled,
    bool? sniffingEnabled,
    bool? muxEnabled,
    String? utlsFingerprint,
    bool? autoStart,
    bool? autoConnect,
  }) {
    final resolvedCloseAction = windowCloseAction ??
        (minimizeToTray != null
            ? (minimizeToTray
                ? WindowCloseAction.hide
                : WindowCloseAction.exit)
            : this.windowCloseAction);
    final resolvedRequireLocalAuth =
        requireLocalProxyAuth ?? this.requireLocalProxyAuth;
    final resolvedLanSharing =
        lanSharingEnabled ?? allowLan ?? this.lanSharingEnabled;
    var resolvedProxyPassword = proxyPassword ?? this.proxyPassword;
    if ((resolvedLanSharing || resolvedRequireLocalAuth) &&
        isWeakOrEmptyProxyPassword(resolvedProxyPassword)) {
      resolvedProxyPassword = InboundsHelper.generateProxyPassword();
    }

    return AppSettings(
      language: language ?? this.language,
      theme: theme ?? this.theme,
      localCrashReports: localCrashReports ?? this.localCrashReports,
      verboseCoreLogs: verboseCoreLogs ?? this.verboseCoreLogs,
      reduceAnimations: reduceAnimations ?? this.reduceAnimations,
      autoCheckUpdates: autoCheckUpdates ?? this.autoCheckUpdates,
      windowCloseAction: resolvedCloseAction,
      startMinimized: startMinimized ?? this.startMinimized,
      memoryLimitEnabled: memoryLimitEnabled ?? this.memoryLimitEnabled,
      connectionTestUrl: connectionTestUrl ?? this.connectionTestUrl,
      speedTestDirection: speedTestDirection ?? this.speedTestDirection,
      speedTestSizeMb: speedTestSizeMb ?? this.speedTestSizeMb,
      speedTestMaxNodes: speedTestMaxNodes ?? this.speedTestMaxNodes,
      clashApiPort: clashApiPort ?? this.clashApiPort,
      useSystemTls: useSystemTls ?? this.useSystemTls,
      trustedCertStore: trustedCertStore ?? this.trustedCertStore,
      subscriptionUserAgent:
          subscriptionUserAgent ?? this.subscriptionUserAgent,
      sendDeviceHwid: sendDeviceHwid ?? this.sendDeviceHwid,
      perProviderHwid: perProviderHwid ?? this.perProviderHwid,
      deviceHwid: deviceHwid ?? this.deviceHwid,
      configEncryptionPublicKey:
          configEncryptionPublicKey ?? this.configEncryptionPublicKey,
      chainExitMode: chainExitMode ?? this.chainExitMode,
      chainExitProfileId: clearChainExitProfile
          ? null
          : (chainExitProfileId ?? this.chainExitProfileId),
      chainEntryMode: chainEntryMode ?? this.chainEntryMode,
      chainEntryProfileId: clearChainEntryProfile
          ? null
          : (chainEntryProfileId ?? this.chainEntryProfileId),
      warpEndpoint: warpEndpoint ?? this.warpEndpoint,
      warpLicenseKey: warpLicenseKey ?? this.warpLicenseKey,
      connectionMode: connectionMode ?? this.connectionMode,
      globalCore: globalCore ?? this.globalCore,
      xrayTunMode: xrayTunMode ?? this.xrayTunMode,
      nativeTun: nativeTun ?? this.nativeTun,
      routingMode: routingMode ?? this.routingMode,
      bypassLan: bypassLan ?? this.bypassLan,
      bypassRu: bypassRu ?? this.bypassRu,
      blockAds: blockAds ?? this.blockAds,
      resolveDestination: resolveDestination ?? this.resolveDestination,
      blockQuicMode: blockQuicMode ?? this.blockQuicMode,
      siteSplitMode: siteSplitMode ?? this.siteSplitMode,
      siteSplitEntries: siteSplitEntries ?? this.siteSplitEntries,
      splitTunnelMode: splitTunnelMode ?? this.splitTunnelMode,
      splitTunnelApps: splitTunnelApps ?? this.splitTunnelApps,
      dnsMode: dnsMode ?? this.dnsMode,
      remoteDns: remoteDns ?? this.remoteDns,
      remoteDnsDomainStrategy:
          remoteDnsDomainStrategy ?? this.remoteDnsDomainStrategy,
      directDns: directDns ?? this.directDns,
      directDnsDomainStrategy:
          directDnsDomainStrategy ?? this.directDnsDomainStrategy,
      bootstrapDns: bootstrapDns ?? this.bootstrapDns,
      ipv6Mode: ipv6Mode ?? this.ipv6Mode,
      killSwitch: killSwitch ?? this.killSwitch,
      killSwitchFirewallBlock:
          killSwitchFirewallBlock ?? this.killSwitchFirewallBlock,
      killSwitchAllowLan: killSwitchAllowLan ?? this.killSwitchAllowLan,
      killSwitchHoldToStop: killSwitchHoldToStop ?? this.killSwitchHoldToStop,
      killSwitchShowInQuickSettings:
          killSwitchShowInQuickSettings ?? this.killSwitchShowInQuickSettings,
      autoSelectGoal: autoSelectGoal ?? this.autoSelectGoal,
      autoSelectIntervalMinutes:
          autoSelectIntervalMinutes ?? this.autoSelectIntervalMinutes,
      autoSelectManualOverride:
          autoSelectManualOverride ?? this.autoSelectManualOverride,
      strictRoute: strictRoute ?? this.strictRoute,
      tunMtu: tunMtu ?? this.tunMtu,
      tunStack: tunStack ?? this.tunStack,
      mixedPort: mixedPort ?? this.mixedPort,
      localProxyEnabled: localProxyEnabled ?? this.localProxyEnabled,
      keepLocalProxyInTun: keepLocalProxyInTun ?? this.keepLocalProxyInTun,
      requireLocalProxyAuth: resolvedRequireLocalAuth,
      lanSharingEnabled: resolvedLanSharing,
      lanSharingPort: lanSharingPort ?? this.lanSharingPort,
      proxyPassword: resolvedProxyPassword,
      directPortEnabled: directPortEnabled ?? this.directPortEnabled,
      directPort: directPort ?? this.directPort,
      tlsFragmentEnabled: tlsFragmentEnabled ?? this.tlsFragmentEnabled,
      tlsFragmentPackets: tlsFragmentPackets ?? this.tlsFragmentPackets,
      tlsFragmentLength: tlsFragmentLength ?? this.tlsFragmentLength,
      tlsFragmentInterval: tlsFragmentInterval ?? this.tlsFragmentInterval,
      singBoxFragmentMode: singBoxFragmentMode ?? this.singBoxFragmentMode,
      tlsMixedSniCase: tlsMixedSniCase ?? this.tlsMixedSniCase,
      tlsEchEnabled: tlsEchEnabled ?? this.tlsEchEnabled,
      sniffingEnabled: sniffingEnabled ?? this.sniffingEnabled,
      muxEnabled: muxEnabled ?? this.muxEnabled,
      utlsFingerprint: utlsFingerprint ?? this.utlsFingerprint,
      autoStart: autoStart ?? this.autoStart,
      autoConnect: autoConnect ?? this.autoConnect,
    );
  }

  Map<String, dynamic> toJson() => {
        'language': language.id,
        'theme': theme.id,
        'localCrashReports': localCrashReports,
        'verboseCoreLogs': verboseCoreLogs,
        'reduceAnimations': reduceAnimations,
        'autoCheckUpdates': autoCheckUpdates,
        'windowCloseAction': windowCloseAction.id,
        'minimizeToTray': minimizeToTray,
        'startMinimized': startMinimized,
        'memoryLimitEnabled': memoryLimitEnabled,
        'connectionTestUrl': connectionTestUrl,
        'speedTestDirection': speedTestDirection.id,
        'speedTestSizeMb': speedTestSizeMb,
        'speedTestMaxNodes': speedTestMaxNodes,
        'clashApiPort': clashApiPort,
        'useSystemTls': useSystemTls,
        'trustedCertStore': trustedCertStore.id,
        'subscriptionUserAgent': subscriptionUserAgent,
        'sendDeviceHwid': sendDeviceHwid,
        'perProviderHwid': perProviderHwid,
        'deviceHwid': deviceHwid,
        'configEncryptionPublicKey': configEncryptionPublicKey,
        'chainExitMode': chainExitMode.id,
        'chainExitProfileId': chainExitProfileId,
        'chainEntryMode': chainEntryMode.id,
        'chainEntryProfileId': chainEntryProfileId,
        'warpEndpoint': warpEndpoint,
        'warpLicenseKey': warpLicenseKey,
        'connectionMode': connectionMode.id,
        'globalCore': globalCore.id,
        'xrayTunMode': xrayTunMode.name,
        'nativeTun': nativeTun.toJson(),
        'routingMode': routingMode.id,
        'bypassLan': bypassLan,
        'bypassRu': bypassRu,
        'blockAds': blockAds,
        'resolveDestination': resolveDestination,
        'blockQuicMode': blockQuicMode.id,
        'siteSplitMode': siteSplitMode.id,
        'siteSplitEntries': siteSplitEntries,
        'splitTunnelMode': splitTunnelMode.id,
        'splitTunnelApps': splitTunnelApps,
        'dnsMode': dnsMode.id,
        'remoteDns': remoteDns,
        'remoteDnsDomainStrategy': remoteDnsDomainStrategy.id,
        'directDns': directDns,
        'directDnsDomainStrategy': directDnsDomainStrategy.id,
        'bootstrapDns': bootstrapDns,
        'ipv6Mode': ipv6Mode.id,
        'killSwitch': killSwitch,
        'killSwitchFirewallBlock': killSwitchFirewallBlock,
        'killSwitchAllowLan': killSwitchAllowLan,
        'killSwitchHoldToStop': killSwitchHoldToStop,
        'killSwitchShowInQuickSettings': killSwitchShowInQuickSettings,
        'autoSelectGoal': autoSelectGoal.id,
        'autoSelectIntervalMinutes': autoSelectIntervalMinutes,
        'autoSelectManualOverride': autoSelectManualOverride,
        'strictRoute': strictRoute,
        'tunMtu': tunMtu,
        'tunStack': tunStack.id,
        'mixedPort': mixedPort,
        'localProxyEnabled': localProxyEnabled,
        'keepLocalProxyInTun': keepLocalProxyInTun,
        'requireLocalProxyAuth': requireLocalProxyAuth,
        'lanSharingEnabled': lanSharingEnabled,
        'allowLan': lanSharingEnabled,
        'lanSharingPort': lanSharingPort,
        'proxyPassword': proxyPassword,
        'directPortEnabled': directPortEnabled,
        'directPort': directPort,
        'tlsFragmentEnabled': tlsFragmentEnabled,
        'tlsFragmentPackets': tlsFragmentPackets.id,
        'tlsFragmentLength': tlsFragmentLength,
        'tlsFragmentInterval': tlsFragmentInterval,
        'singBoxFragmentMode': singBoxFragmentMode.id,
        'tlsMixedSniCase': tlsMixedSniCase,
        'tlsEchEnabled': tlsEchEnabled,
        'sniffingEnabled': true,
        'muxEnabled': muxEnabled,
        'utlsFingerprint': utlsFingerprint,
        'autoStart': autoStart,
        'autoConnect': autoConnect,
      };

  factory AppSettings.fromJson(Map<String, dynamic> json) {
    final rawClose = json['windowCloseAction'] as String?;
    final WindowCloseAction closeAction;
    if (rawClose != null) {
      closeAction = WindowCloseAction.fromId(rawClose);
    } else {
      final legacyTray = json['minimizeToTray'] as bool? ?? true;
      closeAction =
          legacyTray ? WindowCloseAction.hide : WindowCloseAction.exit;
    }

    final rawClashPort =
        (json['clashApiPort'] as num?)?.toInt() ?? defaultClashApiPort;
    final safeClashPort =
        (rawClashPort >= 1024 && rawClashPort <= 65535)
            ? rawClashPort
            : defaultClashApiPort;

    final rawTestUrl = (json['connectionTestUrl'] as String?)?.trim();

    return AppSettings(
      language: AppLanguage.fromId(json['language'] as String?),
      theme: TrosThemePreference.fromId(json['theme'] as String?),
      localCrashReports: json['localCrashReports'] as bool? ?? false,
      verboseCoreLogs: json['verboseCoreLogs'] as bool? ?? false,
      reduceAnimations: json['reduceAnimations'] as bool? ?? false,
      autoCheckUpdates: json['autoCheckUpdates'] as bool? ?? true,
      windowCloseAction: closeAction,
      startMinimized: json['startMinimized'] as bool? ?? false,
      memoryLimitEnabled: json['memoryLimitEnabled'] as bool? ?? false,
      connectionTestUrl: (rawTestUrl != null && rawTestUrl.isNotEmpty)
          ? rawTestUrl
          : defaultConnectionTestUrl,
      speedTestDirection: SpeedTestDirection.fromId(
        json['speedTestDirection'] as String?,
      ),
      speedTestSizeMb:
          ((json['speedTestSizeMb'] as num?)?.toInt() ?? defaultSpeedTestSizeMb)
              .clamp(1, 200),
      speedTestMaxNodes:
          ((json['speedTestMaxNodes'] as num?)?.toInt() ?? 20).clamp(0, 500),
      clashApiPort: safeClashPort,
      useSystemTls: json['useSystemTls'] as bool? ?? true,
      trustedCertStore: TrustedCertStore.fromId(
        json['trustedCertStore'] as String?,
      ),
      subscriptionUserAgent:
          (json['subscriptionUserAgent'] as String?)?.trim() ?? '',
      sendDeviceHwid: json['sendDeviceHwid'] as bool? ?? true,
      perProviderHwid: json['perProviderHwid'] as bool? ?? true,
      deviceHwid: (json['deviceHwid'] as String?)?.trim() ?? '',
      configEncryptionPublicKey:
          (json['configEncryptionPublicKey'] as String?)?.trim() ?? '',
      chainExitMode: ChainHopMode.fromId(json['chainExitMode'] as String?),
      chainExitProfileId: json['chainExitProfileId'] as String?,
      chainEntryMode: ChainHopMode.fromId(json['chainEntryMode'] as String?),
      chainEntryProfileId: json['chainEntryProfileId'] as String?,
      warpEndpoint:
          (json['warpEndpoint'] as String?)?.trim().isNotEmpty == true
              ? (json['warpEndpoint'] as String).trim()
              : WarpAccount.defaultEndpoint,
      warpLicenseKey: (json['warpLicenseKey'] as String?)?.trim() ?? '',
      connectionMode: ConnectionMode.fromId(json['connectionMode'] as String?),
      globalCore: VpnCoreType.fromId(json['globalCore'] as String?),
      nativeTun: NativeTunOptions.fromJson(json['nativeTun']),
      xrayTunMode: XrayTunMode.fromJson(json['xrayTunMode']),
      routingMode: RoutingMode.fromId(json['routingMode'] as String?),
      bypassLan: json['bypassLan'] as bool? ?? true,
      bypassRu: json['bypassRu'] as bool? ?? true,
      blockAds: json['blockAds'] as bool? ?? false,
      resolveDestination: json['resolveDestination'] as bool? ?? false,
      blockQuicMode: BlockQuicMode.fromId(json['blockQuicMode'] as String?),
      siteSplitMode: SplitTunnelMode.fromId(json['siteSplitMode'] as String?),
      siteSplitEntries: (json['siteSplitEntries'] as List<dynamic>?)
              ?.map((e) => e.toString())
              .toList() ??
          const [],
      splitTunnelMode:
          SplitTunnelMode.fromId(json['splitTunnelMode'] as String?),
      splitTunnelApps: (json['splitTunnelApps'] as List<dynamic>?)
              ?.map((e) => e.toString())
              .toList() ??
          const [],
      dnsMode: DnsMode.fromId(json['dnsMode'] as String?),
      remoteDns: (json['remoteDns'] as String?)?.trim().isNotEmpty == true
          ? (json['remoteDns'] as String).trim()
          : DnsConfigCatalog.defaultRemoteDns,
      remoteDnsDomainStrategy: DnsDomainStrategy.fromId(
        json['remoteDnsDomainStrategy'] as String?,
      ),
      directDns: () {
        final raw = (json['directDns'] as String?)?.trim();
        if (raw == null ||
            raw.isEmpty ||
            raw == DnsConfigCatalog.legacyTypoDirectDns) {
          return DnsConfigCatalog.defaultDirectDns;
        }
        return raw;
      }(),
      directDnsDomainStrategy: DnsDomainStrategy.fromId(
        json['directDnsDomainStrategy'] as String?,
      ),
      bootstrapDns: (json['bootstrapDns'] as String?)?.trim().isNotEmpty == true
          ? (json['bootstrapDns'] as String).trim()
          : DnsConfigCatalog.defaultDirectDns,
      ipv6Mode: Ipv6Mode.fromId(json['ipv6Mode'] as String?),
      killSwitch: json['killSwitch'] as bool? ?? false,
      killSwitchFirewallBlock:
          json['killSwitchFirewallBlock'] as bool? ?? true,
      killSwitchAllowLan: json['killSwitchAllowLan'] as bool? ?? true,
      killSwitchHoldToStop: json['killSwitchHoldToStop'] as bool? ?? true,
      killSwitchShowInQuickSettings:
          json['killSwitchShowInQuickSettings'] as bool? ?? false,
      autoSelectGoal:
          AutoSelectGoal.fromId(json['autoSelectGoal'] as String?),
      autoSelectIntervalMinutes:
          ((json['autoSelectIntervalMinutes'] as num?)?.toInt() ?? 0)
              .clamp(0, 120),
      autoSelectManualOverride:
          json['autoSelectManualOverride'] as bool? ?? false,
      strictRoute: json['strictRoute'] as bool? ?? true,
      tunMtu: ((json['tunMtu'] as num?)?.toInt() ?? 1500).clamp(1280, 9000),
      tunStack: TunStack.fromId(json['tunStack'] as String?),
      mixedPort: ((json['mixedPort'] as num?)?.toInt() ??
              InboundsHelper.defaultMixedPort)
          .clamp(1024, 65000),
      localProxyEnabled: json['localProxyEnabled'] as bool? ?? true,
      keepLocalProxyInTun: json['keepLocalProxyInTun'] as bool? ?? false,
      requireLocalProxyAuth: json['requireLocalProxyAuth'] as bool? ?? false,
      lanSharingEnabled: json.containsKey('lanSharingEnabled')
          ? (json['lanSharingEnabled'] as bool? ?? false)
          : (json['allowLan'] as bool? ?? false),
      lanSharingPort: ((json['lanSharingPort'] as num?)?.toInt() ??
              InboundsHelper.defaultLanSharingPort)
          .clamp(1024, 65000),
      proxyPassword: _resolveLoadedProxyPassword(json),
      directPortEnabled: json['directPortEnabled'] as bool? ?? false,
      directPort: ((json['directPort'] as num?)?.toInt() ??
              InboundsHelper.defaultDirectPort)
          .clamp(1024, 65000),
      tlsFragmentEnabled: json['tlsFragmentEnabled'] as bool? ?? false,
      tlsFragmentPackets: TlsFragmentPackets.fromId(
        json['tlsFragmentPackets'] as String?,
      ),
      tlsFragmentLength: TlsTricksHelper.sanitizeRange(
        json['tlsFragmentLength'] as String? ??
            TlsTricksHelper.defaultFragmentLength,
        fallback: TlsTricksHelper.defaultFragmentLength,
        minAllowed: TlsTricksHelper.minFragmentLength,
        maxAllowed: TlsTricksHelper.maxFragmentLength,
      ),
      tlsFragmentInterval: TlsTricksHelper.sanitizeRange(
        json['tlsFragmentInterval'] as String? ??
            TlsTricksHelper.defaultFragmentInterval,
        fallback: TlsTricksHelper.defaultFragmentInterval,
        minAllowed: TlsTricksHelper.minFragmentInterval,
        maxAllowed: TlsTricksHelper.maxFragmentInterval,
      ),
      singBoxFragmentMode: SingBoxFragmentMode.fromId(
        json['singBoxFragmentMode'] as String?,
      ),
      tlsMixedSniCase: json['tlsMixedSniCase'] as bool? ?? false,
      tlsEchEnabled: json['tlsEchEnabled'] as bool? ?? false,
      // Always kept enabled under the hood so domain routing & split tunnel
      // never break silently from legacy saved prefs.
      sniffingEnabled: true,
      muxEnabled: json['muxEnabled'] as bool? ?? false,
      utlsFingerprint: json['utlsFingerprint'] as String? ??
          TlsTricksHelper.defaultUtlsFingerprint,
      autoStart: json['autoStart'] as bool? ?? false,
      autoConnect: json['autoConnect'] as bool? ?? false,
    ).withRequiredProtection;
  }

  static String _resolveLoadedProxyPassword(Map<String, dynamic> json) {
    final raw = (json['proxyPassword'] as String?)?.trim() ?? '';
    if (!isWeakOrEmptyProxyPassword(raw)) return raw;
    final lanEnabled = json.containsKey('lanSharingEnabled')
        ? (json['lanSharingEnabled'] as bool? ?? false)
        : (json['allowLan'] as bool? ?? false);
    final authEnabled = json['requireLocalProxyAuth'] as bool? ?? false;
    if (lanEnabled || authEnabled) {
      return InboundsHelper.generateProxyPassword();
    }
    return '';
  }
}
