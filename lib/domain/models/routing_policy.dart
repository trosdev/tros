import 'dart:io';

import 'app_settings.dart';
import 'dns_config.dart';
import 'routing_rule.dart';
import 'server_profile.dart';
import 'vpn_core_type.dart';
import 'vpn_protocol.dart';

/// Shared input for setup, preview and every launch attempt, including fallback.
/// Filter by mode before inspecting capabilities. A suspended exception must
/// never be translated into a direct route by a core-specific rule shortcut.
class RoutingPolicy {
  RoutingPolicy(AppSettings preferences, List<RoutingRule> source)
    : settings = preferences.effectiveForCore,
      rules = preferences.effectiveRulesForCore(source);

  final AppSettings settings;
  final List<RoutingRule> rules;

  Iterable<RoutingRule> get active => rules.where((r) => r.enabled);
  bool get apps =>
      settings.routingMode == RoutingMode.rule &&
          settings.splitTunnelMode != SplitTunnelMode.disabled &&
          settings.splitTunnelApps.isNotEmpty ||
      active.any((r) => r.matchType == RuleMatchType.processName);
  bool get sites =>
      settings.routingMode == RoutingMode.rule &&
      settings.siteSplitMode != SplitTunnelMode.disabled &&
      settings.siteSplitEntries.isNotEmpty;
  bool get remoteSets =>
      active.any((r) => r.matchType == RuleMatchType.ruleSetUrl);

  static bool validPrefix(String raw) {
    final parts = raw.split('/');
    final ip = InternetAddress.tryParse(parts.first);
    if (ip == null || parts.length > 2 || raw.contains('%')) return false;
    if (parts.length == 1) return true;
    final n = int.tryParse(parts.last);
    return n != null &&
        n.toString() == parts.last &&
        n >= 0 &&
        n <= ip.rawAddress.length * 8;
  }

  String? check(VpnCoreType core, ServerProfile profile, bool multi) {
    final s = settings;
    String msg(String ru, String en) => s.language == AppLanguage.en ? en : ru;
    final tun = s.connectionMode == ConnectionMode.tun;
    if (s.strictPrivacy &&
        (core != VpnCoreType.xray ||
            !tun ||
            profile.protocol != VpnProtocol.vless ||
            profile.security != SecurityType.reality ||
            (s.globalCore.isConcrete && s.globalCore != VpnCoreType.xray))) {
      return msg(
        'Для строгой приватности выберите Xray и VLESS + REALITY.',
        'Strict privacy requires Xray and VLESS + REALITY.',
      );
    }
    if (profile.protocol == VpnProtocol.raw) {
      if (s.killSwitch || s.routingMode == RoutingMode.global) {
        return msg(
          'Внешний конфиг управляет маршрутами. Выберите обычный профиль.',
          'A raw config owns routing. Select a managed profile.',
        );
      }
      return null;
    }
    final dns = DnsConfigCatalog.parse(s.remoteDns);
    final awg = core == VpnCoreType.amneziaWg;
    final profileDns =
        awg &&
        (profile.extraParams['dns']?.toString().trim().isNotEmpty ?? false);
    if (!profileDns &&
        (s.routingMode == RoutingMode.global || s.killSwitch) &&
        (dns?.scheme == DnsScheme.local || dns?.scheme == DnsScheme.dhcp)) {
      return msg(
        'Выберите удалённый DNS. Системный DNS и DHCP могут использовать прямой маршрут.',
        'Choose remote DNS. System DNS and DHCP can use a direct route.',
      );
    }
    if (awg) {
      final allowed =
          profile.extraParams['allowedIps']?.toString().trim() ?? '';
      if (s.routingMode == RoutingMode.global && allowed.isNotEmpty) {
        final routes = allowed.split(',').map((v) => v.trim()).toSet();
        if (s.ipv6Mode != Ipv6Mode.ipv6Only && !routes.contains('0.0.0.0/0') ||
            s.ipv6Mode != Ipv6Mode.disable && !routes.contains('::/0')) {
          return msg(
            'AllowedIPs в профиле AmneziaWG не покрывает весь трафик выбранных IP-версий.',
            'AmneziaWG AllowedIPs does not cover all traffic for the selected IP versions.',
          );
        }
      }
      if (!profileDns &&
          (dns == null ||
              dns.scheme != DnsScheme.udp ||
              !dns.isIpLiteral ||
              (dns.port ?? 53) != 53)) {
        return msg(
          'Укажите в профиле AmneziaWG адрес DNS или выберите обычный DNS по IP на порту 53.',
          'Set DNS in the AmneziaWG profile or select plain DNS by IP on port 53.',
        );
      }
      if (s.lanSharingEnabled ||
          s.directPortEnabled ||
          s.localProxyEnabled && s.keepLocalProxyInTun ||
          s.tlsFragmentEnabled ||
          s.tlsMixedSniCase ||
          s.tlsEchEnabled) {
        return msg(
          'Для AmneziaWG отключите локальные прокси-порты и модификации TLS.',
          'Turn off local proxy listeners and TLS modifications for AmneziaWG.',
        );
      }
    }
    final awgIpList =
        awg &&
        sites &&
        s.siteSplitMode == SplitTunnelMode.include &&
        s.siteSplitEntries.every((v) {
          final cidr = RoutingRule.normalizeSiteEntry(v);
          return validPrefix(cidr) &&
              (s.ipv6Mode != Ipv6Mode.disable || !cidr.contains(':')) &&
              (s.ipv6Mode != Ipv6Mode.ipv6Only || cidr.contains(':'));
        });
    if (awg &&
        (apps ||
            sites && !awgIpList ||
            multi ||
            s.enableFakeDns ||
            s.blockQuicMode == BlockQuicMode.always ||
            s.blockAds ||
            active.any((r) => r.builtInKey != BuiltInRuleKeys.lan) ||
            s.routingMode == RoutingMode.rule &&
                s.bypassRu &&
                !rules.any((r) => r.builtInKey == BuiltInRuleKeys.ru))) {
      return msg(
        'Для AmneziaWG выберите удалённый DNS без FakeIP, один сервер и отключите правила, кроме списка IP/CIDR для включения.',
        'Use remote DNS without FakeIP, one server and no rules except an IP/CIDR include list with AmneziaWG.',
      );
    }
    final processes = [
      if (s.routingMode == RoutingMode.rule && s.splitTunnelMode != SplitTunnelMode.disabled)
        ...s.splitTunnelApps,
      for (final r in active)
        if (r.matchType == RuleMatchType.processName) ...r.effectivePatterns,
    ];
    for (final pattern in processes.where(RoutingRule.isProcessPath)) {
      if (RoutingRule.processPattern(pattern).isEmpty) {
        return msg('Нужен полный путь к .exe или папке с / в конце.',
            'Use an absolute .exe path or end a folder path with /.');
      }
      if (core != VpnCoreType.xray || !tun || s.xrayTunMode != XrayTunMode.native) {
        return msg('Для полных путей и папок выберите прямой Xray TUN или укажите только имя .exe.',
            'For full paths or folders select Native Xray TUN, or use the .exe name only.');
      }
    }
    if (core == VpnCoreType.xray && !tun && apps) {
      return msg(
        'Для правил приложений Xray нужен режим TUN.',
        'Xray app rules require TUN mode.',
      );
    }
    if (remoteSets &&
        core != VpnCoreType.singBox &&
        !(core == VpnCoreType.xray && tun)) {
      return msg(
        'Для наборов .srs нужен sing-box или совместимый Xray TUN.',
        'Remote .srs rules require sing-box or compatible Xray TUN.',
      );
    }
    if (!profileDns && s.routingMode != RoutingMode.direct && dns == null) {
      return msg(
        'Проверьте адрес удалённого DNS.',
        'Check the remote DNS address.',
      );
    }
    for (final r in active) {
      final values = r.effectivePatterns;
      if (values.isEmpty ||
          r.matchType == RuleMatchType.ipCidr &&
              values.any((v) => !validPrefix(v)) ||
          r.matchType == RuleMatchType.ruleSetUrl &&
              values.any((v) {
                final uri = Uri.tryParse(v);
                return uri == null ||
                    !['https', 'http'].contains(uri.scheme) ||
                    uri.host.isEmpty;
              })) {
        return msg(
          'Проверьте правило «${r.displayName}».',
          'Check rule “${r.displayName}”.',
        );
      }
    }
    if (sites &&
        s.siteSplitEntries.any((raw) {
          final v = RoutingRule.normalizeSiteEntry(raw);
          return v.isEmpty ||
              RoutingRule.isIpOrCidr(v) && !validPrefix(v) ||
              !raw.contains('://') &&
                  raw.contains('/') &&
                  InternetAddress.tryParse(raw.split('/').first) != null &&
                  !validPrefix(raw);
        })) {
      return msg(
        'Проверьте адреса и маски CIDR в исключениях.',
        'Check split routing addresses and CIDR masks.',
      );
    }
    return null;
  }
}
