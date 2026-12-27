import 'dart:convert';

import '../../data/services/ruleset_service.dart';
import '../../domain/models/app_settings.dart';
import '../../domain/models/routing_rule.dart';
import 'singbox_config_builder.dart';

/// Builds an isolated `sing-box` TUN pre-core config used ONLY when running
/// Xray-core in TUN mode (the battle-tested v2rayN pattern):
///   Windows Apps -> WinTUN (`tros-tun`) -> sing-box pre-core -> `SOCKS5(127.0.0.1:xraySocksPort)` -> Xray-core -> Internet
///
/// Reuses [SingBoxSharedBuilder] so custom rules (including `process_name`),
/// `blockAds`, `bypassRu`, `remoteDns`/`directDns`, FakeIP IPv6, and anti-loop
/// rules behave identically to native sing-box TUN mode.
class SingBoxTunPreCoreBuilder {
  const SingBoxTunPreCoreBuilder._();

  static String build({
    required int xraySocksPort,
    required AppSettings settings,
    required List<RoutingRule> rules,
    required RuleSetPaths ruleSets,
    required int preCoreControlPort,
    String? clashApiSecret,
  }) {
    if (settings.strictPrivacy) {
      throw UnsupportedError('Strict privacy requires native Xray TUN');
    }
    rules = settings.effectiveRulesForCore(rules);
    settings = settings.effectiveForCore;
    final useFakeIp = settings.dnsMode == DnsMode.fakeIp;

    final dns = SingBoxSharedBuilder.buildDnsBlock(
      settings: settings,
      rules: rules,
      ruleSets: ruleSets,
      useFakeIp: useFakeIp,
      proxyOutboundTag: 'xray-socks',
    );

    final route = SingBoxSharedBuilder.buildRouteBlock(
      settings: settings,
      rules: rules,
      ruleSets: ruleSets,
      proxyOutboundTag: 'xray-socks',
    );

    final excludeLan = SingBoxSharedBuilder.isLanBypassEnabled(settings, rules);

    final config = <String, dynamic>{
      'log': {
        'disabled': false,
        'level': settings.verboseCoreLogs ? 'info' : 'warn',
        'timestamp': true,
      },
      'certificate': {'store': settings.trustedCertStore.id},
      'dns': dns,
      'inbounds': [
        ...SingBoxSharedBuilder.buildProxyInbounds(settings),
        SingBoxSharedBuilder.buildTunInbound(settings, excludeLan: excludeLan),
      ],
      'outbounds': [
        {
          'type': 'socks',
          'tag': 'xray-socks',
          'server': '127.0.0.1',
          'server_port': xraySocksPort,
          'version': '5',
        },
        {'type': 'direct', 'tag': 'direct'},
      ],
      'route': route,
      'experimental': {
        'clash_api': {
          'external_controller': '127.0.0.1:$preCoreControlPort',
          if (clashApiSecret != null && clashApiSecret.isNotEmpty)
            'secret': clashApiSecret,
          'access_control_allow_origin': const ['http://127.0.0.1'],
          'access_control_allow_private_network': false,
        },
        'cache_file': {
          'enabled': true,
          'path': 'precore_cache.db',
          'store_fakeip': true,
          'store_dns': true,
        },
      },
    };

    return const JsonEncoder.withIndent('  ').convert(config);
  }
}
