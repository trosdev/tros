import 'app_settings.dart';
import 'chain_config.dart';
import 'native_tun_options.dart';
import 'routing_policy.dart';
import 'routing_rule.dart';
import 'server_profile.dart';
import 'vpn_core_type.dart';
import 'vpn_protocol.dart';

/// Resolved once per attempt. Setup, preview and launch must agree on who
/// owns Wintun. This choice never changes the VLESS protocol engine.
class XrayTunPlan {
  const XrayTunPlan._({this.native = false, this.bridge = false, this.reason});

  final bool native;
  final bool bridge;
  final String? reason;
  bool get blocked => !native && !bridge && reason != null;

  static const interfaceName = 'tros-xray';
  static const address = '172.29.254.1';
  static const dnsAddress = '172.29.254.2';
  static const minimumVersion = '26.12.22';

  static bool explicitlyRequested(
    ServerProfile profile,
    AppSettings settings,
  ) =>
      settings.effectiveForCore.connectionMode == ConnectionMode.tun &&
      settings.effectiveForCore.xrayTunMode == XrayTunMode.native &&
      (settings.globalCore == VpnCoreType.auto ||
          settings.globalCore == VpnCoreType.xray) &&
      profile.protocol == VpnProtocol.vless &&
      profile.security == SecurityType.reality;

  // Official Xray "version" output uses a calendar version. Older builds
  // can silently ignore newer TUN options even if 'run -test' succeeds.
  static bool supportedVersion(String? banner) {
    final parts = RegExp(r'^Xray v?(\d{2})\.(\d{1,2})\.(\d{1,2})(?:\s|$)')
        .firstMatch(banner?.trim() ?? '');
    if (parts == null) return false;
    final year = 2000 + int.parse(parts[1]!);
    final month = int.parse(parts[2]!);
    final day = int.parse(parts[3]!);
    final date = DateTime.utc(year, month, day);
    return date.month == month &&
        date.day == day &&
        !date.isBefore(DateTime.utc(2026, 12, 22));
  }

  static bool publicV4(String host) => NativeTunOptions.publicV4(host);

  static bool supportsNode(ServerProfile p, AppSettings s) {
    if (p.protocol != VpnProtocol.vless ||
        p.security != SecurityType.reality ||
        p.rawConfig != null ||
        p.hasDetourChain ||
        (!p.isProtected && s.nativeTun.serverIp(p.address) == null)) {
      return false;
    }
    return p.transport == TransportType.tcp ||
        (p.flow.isEmpty &&
            (p.transport == TransportType.grpc ||
                p.transport == TransportType.xhttp &&
                    p.extraParams['xhttpExtra'] == null));
  }

  /// Explicitly validate every hop before letting the builder use dialerProxy.
  /// A missing hop must never reduce a chain to an ordinary connection.
  static bool supportsChain(
    ServerProfile p,
    AppSettings s,
    ChainContext? chain,
  ) {
    if (chain == null ||
        chain.isEmpty ||
        s.strictPrivacy ||
        s.chainEntryMode == ChainHopMode.warp ||
        s.chainExitMode == ChainHopMode.warp ||
        (s.chainEntryMode == ChainHopMode.profile &&
            (!chain.hasEntry || s.chainEntryProfileId != chain.entryHop!.id)) ||
        (s.chainExitMode == ChainHopMode.profile &&
            (!chain.hasExit || s.chainExitProfileId != chain.exitHop!.id))) {
      return false;
    }
    final ids = <String>{};
    final targets = <String>{};
    for (final hop in [?chain.entryHop, p, ?chain.exitHop]) {
      if (!supportsNode(hop, s) ||
          !ids.add(hop.id) ||
          !targets.add('${s.nativeTun.serverIp(hop.address)}:${hop.port}')) {
        return false;
      }
    }
    return true;
  }

  static XrayTunPlan resolve({
    required VpnCoreType core,
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    required bool hasChainOrPool,
    ChainContext? chain,
    bool hasPool = false,
    required bool nativeInstalled,
  }) {
    final policy = RoutingPolicy(settings, rules);
    settings = policy.settings;
    rules = policy.rules;
    final reason = policy.check(core, profile, hasChainOrPool);
    if (reason != null) return XrayTunPlan._(reason: reason);
    if (core != VpnCoreType.xray ||
        settings.connectionMode != ConnectionMode.tun) {
      return const XrayTunPlan._();
    }
    if (settings.xrayTunMode == XrayTunMode.compatible) {
      return const XrayTunPlan._(bridge: true);
    }
    final auto = settings.xrayTunMode == XrayTunMode.auto;
    final en = settings.language == AppLanguage.en;
    XrayTunPlan unsupported(String ru, String english) =>
        XrayTunPlan._(bridge: auto, reason: en ? english : ru);

    if (!supportsNode(profile, settings)) {
      return unsupported(
        'Нужен VLESS + REALITY по TCP или gRPC/XHTTP без Vision. Для домена закрепите IPv4 в настройках Xray TUN.',
        'Use VLESS + REALITY over TCP or gRPC/XHTTP without Vision. Pin an IPv4 for a hostname in Xray TUN settings.',
      );
    }
    if (hasPool ||
        ((hasChainOrPool ||
                settings.hasChainEnabled ||
                chain?.isNotEmpty == true) &&
            !supportsChain(profile, settings, chain))) {
      return unsupported(
        'Нужны совместимые узлы VLESS + REALITY без WARP и балансировки. В строгом режиме выберите один сервер.',
        'Use compatible VLESS + REALITY nodes without WARP or load balancing. Strict privacy requires one server.',
      );
    }
    if (settings.routingMode == RoutingMode.direct || policy.remoteSets) {
      return unsupported(
        'Для прямого режима и правил .srs нужен совместимый Xray TUN',
        'Direct mode and .srs rules require compatible Xray TUN',
      );
    }
    final domainSites =
        policy.sites &&
        settings.siteSplitEntries
            .map(RoutingRule.normalizeSiteEntry)
            .any((v) => v.isNotEmpty && !RoutingRule.isIpOrCidr(v));
    bool inherited(String key, bool active) =>
        active && !rules.any((r) => r.builtInKey == key);
    if (!settings.sniffingEnabled &&
        (domainSites ||
            policy.active.any(
              (r) =>
                  r.matchType == RuleMatchType.domainSuffix ||
                  r.matchType == RuleMatchType.domainKeyword ||
                  const {
                    BuiltInRuleKeys.ru,
                    BuiltInRuleKeys.ads,
                    BuiltInRuleKeys.microsoft,
                  }.contains(r.builtInKey),
            ) ||
            inherited(BuiltInRuleKeys.ads, settings.blockAds) ||
            inherited(BuiltInRuleKeys.ru, settings.bypassRu) ||
            settings.dnsMode == DnsMode.fakeIp ||
            settings.blockQuicMode == BlockQuicMode.always)) {
      return unsupported(
        'Включите распознавание трафика для правил сайтов, QUIC и FakeDNS',
        'Enable sniffing for site rules, QUIC and FakeDNS',
      );
    }
    if (settings.dnsMode == DnsMode.fakeIp && settings.resolveDestination) {
      return unsupported(
        'Для разрешения IP перед маршрутизацией выберите удалённый DNS.',
        'Choose remote DNS to resolve IP addresses before routing.',
      );
    }
    if (settings.lanSharingEnabled ||
        settings.isDirectPortActive ||
        settings.strictPrivacy && settings.isLocalProxyActive ||
        settings.isLocalProxyActive &&
            (settings.mixedPort < 1024 || settings.mixedPort >= 65535)) {
      return unsupported(
        'Отключите общий доступ и прямой порт. Для локального прокси выберите порт 1024–65534.',
        'Disable sharing and the direct port. Use a local proxy port between 1024 and 65534.',
      );
    }
    if (!NativeTunOptions.resolver(settings.remoteDns) ||
        !settings.nativeTun.valid ||
        settings.nativeTun.backupDns.isNotEmpty &&
            NativeTunOptions.sameResolver(
              settings.nativeTun.backupDns,
              settings.remoteDns,
            )) {
      return unsupported(
        'Проверьте параметры Xray TUN. Нужны разные DNS по IPv4 (TCP, HTTPS или UDP 53).',
        'Check Xray TUN settings. Use distinct IPv4 DNS servers (TCP, HTTPS or UDP 53).',
      );
    }
    if (settings.effectiveRemoteDnsStrategy == 'ipv6_only' ||
        settings.ipv6Mode == Ipv6Mode.ipv6Only ||
        !settings.strictRoute ||
        settings.tunMtu < 1280 ||
        settings.tunMtu > 9000) {
      return unsupported(
        'Нужны IPv4 или двойной стек, строгая маршрутизация и MTU 1280–9000',
        'Requires IPv4 or dual stack, strict routing and MTU 1280–9000',
      );
    }
    if (auto && !nativeInstalled) {
      return unsupported(
        'Для прямого TUN нужны Xray $minimumVersion+, Wintun и служба 1.6.1+',
        'Direct TUN needs Xray $minimumVersion+, Wintun and service 1.6.1+',
      );
    }
    return const XrayTunPlan._(native: true);
  }
}
