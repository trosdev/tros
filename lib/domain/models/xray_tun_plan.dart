import 'dart:io';

import 'app_settings.dart';
import 'dns_config.dart';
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

  static bool publicV4(String host) {
    final ip = InternetAddress.tryParse(host);
    if (ip == null ||
        ip.type != InternetAddressType.IPv4 ||
        ip.address != host) {
      return false;
    }
    final bytes = ip.rawAddress;
    final a = bytes[0], b = bytes[1];
    return a != 0 &&
        a != 10 &&
        a != 127 &&
        a < 224 &&
        !(a == 100 && b >= 64 && b < 128) &&
        !(a == 169 && b == 254) &&
        !(a == 172 && b >= 16 && b <= 31) &&
        !(a == 192 && (b == 168 || (b == 0 && bytes[2] == 0))) &&
        !(a == 198 && (b == 18 || b == 19));
  }

  static XrayTunPlan resolve({
    required VpnCoreType core,
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    required bool hasChainOrPool,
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

    if (profile.protocol != VpnProtocol.vless ||
        profile.security != SecurityType.reality ||
        profile.transport != TransportType.tcp ||
        (!profile.isProtected && !publicV4(profile.address)) ||
        profile.rawConfig != null) {
      return unsupported(
        'Нужен профиль VLESS + REALITY по TCP с IPv4-адресом сервера',
        'Requires VLESS + REALITY over TCP with an IPv4 server address',
      );
    }
    if (hasChainOrPool || settings.hasChainEnabled || profile.hasDetourChain) {
      return unsupported(
        'Нужен один сервер без цепи и автовыбора',
        'Select a single server without a chain or auto select',
      );
    }
    if (settings.routingMode == RoutingMode.direct || policy.remoteSets) {
      return unsupported(
        'Для прямого режима и правил .srs нужен совместимый Xray TUN',
        'Direct mode and .srs rules require compatible Xray TUN',
      );
    }
    if (!settings.sniffingEnabled &&
        (policy.sites ||
            policy.active.any(
              (r) =>
                  r.matchType == RuleMatchType.domainSuffix ||
                  r.matchType == RuleMatchType.domainKeyword,
            ) ||
            settings.blockAds ||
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
    if (settings.isLocalProxyActive ||
        settings.lanSharingEnabled ||
        settings.isDirectPortActive) {
      return unsupported(
        'Для локальных портов и общего доступа нужен совместимый режим',
        'Local ports and LAN sharing require compatibility mode',
      );
    }
    final dns = DnsConfigCatalog.parse(settings.remoteDns);
    if (dns == null ||
        !publicV4(dns.host) ||
        !(dns.scheme == DnsScheme.https ||
            dns.scheme == DnsScheme.tcp ||
            (dns.scheme == DnsScheme.udp && (dns.port ?? 53) == 53))) {
      return unsupported(
        'Нужен удалённый DNS по IPv4 (TCP, HTTPS или UDP 53)',
        'Requires remote DNS over IPv4 (TCP, HTTPS or UDP 53)',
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
