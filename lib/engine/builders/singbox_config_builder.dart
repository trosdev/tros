import 'dart:convert';
import 'dart:io' show Platform;

import '../../data/services/ruleset_service.dart';
import '../../domain/models/app_settings.dart';
import '../../domain/models/auto_select_config.dart';
import '../../domain/models/chain_config.dart';
import '../../domain/models/dns_config.dart';
import '../../domain/models/inbounds_config.dart';
import '../../domain/models/routing_rule.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/tls_tricks_config.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/models/vpn_protocol.dart';
import '../contracts/core_adapter.dart';

/// Shared sing-box v1.12–1.14+ DNS & routing components reused by both
/// [SingBoxConfigBuilder] and [SingBoxTunPreCoreBuilder] so user rules,
/// direct regional routes, AdBlock, DNS split, and IPv6 policy behave identically.
class SingBoxSharedBuilder {
  const SingBoxSharedBuilder._();

  static const basicAdDomains = BuiltInRuleKeys.basicAdDomains;

  static const ruDomainSuffixes = ['.ru', '.su', '.rf', '.рф', '.xn--p1ai'];

  static const coreBypassProcesses = [
    'sing-box.exe',
    'xray.exe',
    'mihomo.exe',
    'tros-service.exe',
  ];

  // Separate latency probes only need unrelated engines in rule mode.
  static List<String> _bypassProcesses(AppSettings settings, String proxyTag) =>
      settings.routingMode == RoutingMode.rule && !settings.killSwitch
          ? coreBypassProcesses
          : ['sing-box.exe', if (proxyTag == 'xray-socks') 'xray.exe', 'tros-service.exe'];

  /// Private LAN, link-local, multicast, and broadcast ranges excluded from
  /// `tun-in` routing when direct LAN access is enabled. Deliberately omits
  /// `172.19.0.0/16` (contains `tros-tun` `172.19.0.1/30` + TUN DNS `172.19.0.2`)
  /// and `198.18.0.0/15` (FakeIP IPv4 pool).
  static const List<String> tunLanExcludeIpv4 = [
    '10.0.0.0/8',
    '172.16.0.0/15',
    '172.18.0.0/16',
    '172.20.0.0/14',
    '172.24.0.0/13',
    '192.168.0.0/16',
    '169.254.0.0/16',
    '224.0.0.0/4',
    '255.255.255.255/32',
  ];

  /// IPv6 link-local & multicast ranges excluded from `tun-in` when IPv6 and
  /// direct LAN access are enabled. Deliberately omits `fc00::/7` so IPv6 FakeIP
  /// (`fc00::/18`) and TUN IPv6 (`fdfe:dcba:9876::1/126`) stay inside TUN.
  static const List<String> tunLanExcludeIpv6 = [
    'fe80::/10',
    'ff00::/8',
  ];

  static bool isLanBypassEnabled(AppSettings settings, List<RoutingRule> rules) {
    return _isBuiltInEnabled(
      rules,
      BuiltInRuleKeys.lan,
      fallback: settings.bypassLan,
    );
  }

  static String dnsStrategyFor(Ipv6Mode mode) {
    return switch (mode) {
      Ipv6Mode.disable => 'ipv4_only',
      Ipv6Mode.preferIpv4 => 'prefer_ipv4',
      Ipv6Mode.enable => 'prefer_ipv6',
      Ipv6Mode.ipv6Only => 'ipv6_only',
    };
  }

  static List<String> _normalizedApps(AppSettings settings) {
    return settings.splitTunnelApps
        .map(RoutingRule.normalizeProcessName)
        .where((e) => e.isNotEmpty)
        .toSet()
        .toList();
  }

  static ({List<String> domains, List<String> cidrs}) _partitionSiteEntries(
    List<String> entries,
  ) {
    final domains = <String>{};
    final cidrs = <String>{};
    for (final raw in entries) {
      final norm = RoutingRule.normalizeSiteEntry(raw);
      if (norm.isEmpty) continue;
      if (RoutingRule.isIpOrCidr(norm)) {
        cidrs.add(RoutingRule.normalizeIpCidr(norm));
      } else {
        domains.add(norm);
      }
    }
    return (domains: domains.toList(), cidrs: cidrs.toList());
  }

  static bool _isBuiltInEnabled(
    List<RoutingRule> rules,
    String key, {
    required bool fallback,
  }) {
    final match = rules.where((r) => r.builtInKey == key).firstOrNull;
    if (match != null) return match.enabled;
    return fallback;
  }

  static bool _isDefaultFinalDirect(AppSettings settings) {
    if (settings.routingMode == RoutingMode.direct) return true;
    if (settings.routingMode == RoutingMode.rule &&
        settings.hasIncludeSplitTunnel) {
      return true;
    }
    return false;
  }

  static Map<String, dynamic> outboundDomainResolver(AppSettings settings) {
    return {
      'server': 'dns_direct',
      'strategy': settings.effectiveDirectDnsStrategy,
    };
  }

  /// Builds an IP-based `dns_bootstrap` server inside sing-box so hostname-based
  /// DoH/DoT/DoQ upstreams resolve directly through the allowlisted core binary
  /// instead of Windows `svchost.exe` (`type: local`), preventing Kill Switch
  /// DNS bootstrap deadlocks.
  static Map<String, dynamic> buildBootstrapDnsServer(AppSettings settings) {
    final bootParsed = DnsConfigCatalog.parse(settings.bootstrapDns);
    if (bootParsed != null && bootParsed.isIpLiteral) {
      return parseTypedDnsServer(
        tag: 'dns_bootstrap',
        address: settings.bootstrapDns,
      );
    }
    final directParsed = DnsConfigCatalog.parse(settings.directDns);
    if (directParsed != null && directParsed.isIpLiteral) {
      return parseTypedDnsServer(
        tag: 'dns_bootstrap',
        address: settings.directDns,
      );
    }
    return {
      'tag': 'dns_bootstrap',
      'type': 'udp',
      'server': DnsConfigCatalog.defaultDirectDns,
    };
  }

  static Map<String, dynamic> parseTypedDnsServer({
    required String tag,
    required String address,
    String? detour,
    String? domainResolver,
  }) {
    final parsed = DnsConfigCatalog.parse(address);
    if (parsed == null) {
      return {
        'tag': tag,
        'type': 'udp',
        'server': DnsConfigCatalog.defaultDirectDns,
        'detour': ?detour,
      };
    }

    switch (parsed.scheme) {
      case DnsScheme.local:
        return {'tag': tag, 'type': 'local'};
      case DnsScheme.dhcp:
        return {
          'tag': tag,
          'type': 'dhcp',
          if (parsed.host.toLowerCase() != 'auto') 'interface': parsed.host,
        };
      case DnsScheme.https:
      case DnsScheme.h3:
        return {
          'tag': tag,
          'type': parsed.scheme.id,
          'server': parsed.host,
          if (parsed.hasExplicitPort && parsed.port != null)
            'server_port': parsed.port,
          if (parsed.path.isNotEmpty) 'path': parsed.path,
          if (parsed.needsBootstrapResolver && domainResolver != null)
            'domain_resolver': domainResolver,
          'detour': ?detour,
        };
      case DnsScheme.tls:
      case DnsScheme.quic:
      case DnsScheme.tcp:
      case DnsScheme.udp:
        return {
          'tag': tag,
          'type': parsed.scheme.id,
          'server': parsed.host,
          if (parsed.hasExplicitPort && parsed.port != null)
            'server_port': parsed.port,
          if (parsed.needsBootstrapResolver && domainResolver != null)
            'domain_resolver': domainResolver,
          'detour': ?detour,
        };
    }
  }

  static Map<String, dynamic> buildDnsBlock({
    required AppSettings settings,
    required List<RoutingRule> rules,
    required RuleSetPaths ruleSets,
    required bool useFakeIp,
    required String proxyOutboundTag,
  }) {
    final isDirectOnly = settings.routingMode == RoutingMode.direct;
    final defaultDirect = _isDefaultFinalDirect(settings);

    final remoteParsed = DnsConfigCatalog.parse(settings.remoteDns);
    final directParsed = DnsConfigCatalog.parse(settings.directDns);
    final needsBootstrap = (remoteParsed?.needsBootstrapResolver ?? false) ||
        (directParsed?.needsBootstrapResolver ?? false);

    final servers = <Map<String, dynamic>>[
      parseTypedDnsServer(
        tag: 'dns_remote',
        address: settings.remoteDns,
        detour: isDirectOnly ? null : proxyOutboundTag,
        domainResolver: needsBootstrap ? 'dns_bootstrap' : null,
      ),
      parseTypedDnsServer(
        tag: 'dns_direct',
        address: settings.directDns,
        domainResolver: needsBootstrap ? 'dns_bootstrap' : null,
      ),
      if (needsBootstrap) buildBootstrapDnsServer(settings),
      if (useFakeIp)
        {
          'tag': 'dns_fakeip',
          'type': 'fakeip',
          'inet4_range': '198.18.0.0/15',
          if (settings.ipv6Mode != Ipv6Mode.disable) 'inet6_range': 'fc00::/18',
        },
    ];

    final dnsRules = <Map<String, dynamic>>[];
    final fakeIpQueryTypes = settings.ipv6Mode == Ipv6Mode.disable
        ? const ['A']
        : const ['A', 'AAAA'];

    // When IPv6 is explicitly disabled, answer AAAA immediately with an empty
    // local NOERROR so Windows/browser IPv6 probes never hit remote/direct DNS.
    if (settings.ipv6Mode == Ipv6Mode.disable) {
      dnsRules.add({
        'query_type': ['AAAA'],
        'action': 'predefined',
        'rcode': 'NOERROR',
      });
    }

    // Core binaries (and ephemeral URL-test processes) must always resolve
    // via Direct DNS, never FakeIP or Remote DNS.
    dnsRules.add({
      'process_name': _bypassProcesses(settings, proxyOutboundTag),
      'server': 'dns_direct',
    });

    if (settings.isDirectPortActive) {
      dnsRules.add({
        'inbound': ['direct-in'],
        'server': 'dns_direct',
      });
    }

    // Always resolve LAN suffixes and Windows NCSI/NTP system domains directly
    // (independent of FakeIP) so background OS checks never flood remote DNS
    // or stall behind the tunnel. Under strict Kill Switch, system domains
    // stay inside the tunnel (`dns_remote`) to prevent zero-leak violations.
    final lanBypassOn = isLanBypassEnabled(settings, rules);
    if (lanBypassOn && (!settings.killSwitch || settings.killSwitchAllowLan)) {
      dnsRules.add({
        'domain_suffix': DnsConfigCatalog.fakeIpLanBypassSuffixes,
        'server': 'dns_direct',
      });
    }
    if (!settings.killSwitch && settings.routingMode == RoutingMode.rule) {
      dnsRules.add({
        'domain_suffix': DnsConfigCatalog.fakeIpSystemBypassSuffixes,
        'server': 'dns_direct',
      });
    } else if (useFakeIp) {
      dnsRules.add({
        'domain_suffix': DnsConfigCatalog.fakeIpSystemBypassSuffixes,
        'server': 'dns_remote',
      });
    }

    // STUN needs real addresses for voice and WebRTC. When FakeIP is on,
    // resolve these domains using remote DNS.
    if (useFakeIp) {
      dnsRules.add({
        'domain': DnsConfigCatalog.fakeIpStunBypassDomains,
        'server': isDirectOnly ? 'dns_direct' : 'dns_remote',
      });
    }

    if (settings.routingMode != RoutingMode.direct) {
      final apps = _normalizedApps(settings);
      final sites = _partitionSiteEntries(settings.siteSplitEntries);

      // 1. App Split Tunneling DNS alignment (highest user priority).
      if (settings.splitTunnelMode == SplitTunnelMode.exclude &&
          apps.isNotEmpty) {
        dnsRules.add({
          'process_name': apps,
          'server': 'dns_direct',
        });
      } else if (settings.splitTunnelMode == SplitTunnelMode.include &&
          apps.isNotEmpty) {
        if (useFakeIp) {
          dnsRules.add({
            'process_name': apps,
            'query_type': fakeIpQueryTypes,
            'server': 'dns_fakeip',
          });
        }
        dnsRules.add({
          'process_name': apps,
          'server': 'dns_remote',
        });
      }

      // 2. Site Split Tunneling DNS alignment (second user priority).
      if (settings.siteSplitMode == SplitTunnelMode.exclude &&
          sites.domains.isNotEmpty) {
        dnsRules.add({
          'domain_suffix': sites.domains,
          'server': 'dns_direct',
        });
      } else if (settings.siteSplitMode == SplitTunnelMode.include &&
          sites.domains.isNotEmpty) {
        if (useFakeIp) {
          dnsRules.add({
            'domain_suffix': sites.domains,
            'query_type': fakeIpQueryTypes,
            'server': 'dns_fakeip',
          });
        }
        dnsRules.add({
          'domain_suffix': sites.domains,
          'server': 'dns_remote',
        });
      }

      void addDnsActionRule(
        Map<String, dynamic> matcher,
        RoutingAction action,
      ) {
        if (action == RoutingAction.block) {
          dnsRules.add({
            ...matcher,
            'action': 'predefined',
            'rcode': 'NXDOMAIN',
          });
          return;
        }
        if (action == RoutingAction.direct || isDirectOnly) {
          dnsRules.add({
            ...matcher,
            'server': 'dns_direct',
          });
          return;
        }
        if (useFakeIp) {
          dnsRules.add({
            ...matcher,
            'query_type': fakeIpQueryTypes,
            'server': 'dns_fakeip',
          });
        }
        dnsRules.add({
          ...matcher,
          'server': 'dns_remote',
        });
      }

      // 3. Synchronized drag-and-drop user & built-in rules order matching
      //    `buildRouteBlock` 1:1 (PROXY -> FakeIP/dns_remote, DIRECT -> dns_direct,
      //    BLOCK -> predefined NXDOMAIN, including user `ruleSetUrl` rule-sets).
      final hasRuInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ru);
      final hasAdsInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ads);

      if (!hasAdsInList && settings.blockAds) {
        if (ruleSets.geositeAdsSrs != null) {
          addDnsActionRule(
            {'rule_set': ['geosite-ads']},
            RoutingAction.block,
          );
        } else {
          addDnsActionRule(
            {'domain_suffix': basicAdDomains},
            RoutingAction.block,
          );
        }
      }

      var remoteRsCounter = 0;
      for (final rule in rules.where((r) => r.enabled)) {
        if (rule.builtInKey == BuiltInRuleKeys.lan) {
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.ru) {
          if (ruleSets.geositeRuSrs != null) {
            addDnsActionRule(
              {'rule_set': ['geosite-ru']},
              RoutingAction.direct,
            );
          }
          addDnsActionRule(
            {'domain_suffix': ruDomainSuffixes},
            RoutingAction.direct,
          );
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.microsoft) {
          addDnsActionRule(
            {'domain_suffix': BuiltInRuleKeys.microsoftDomainSuffixes},
            RoutingAction.direct,
          );
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.ads) {
          if (ruleSets.geositeAdsSrs != null) {
            addDnsActionRule(
              {'rule_set': ['geosite-ads']},
              RoutingAction.block,
            );
          } else {
            addDnsActionRule(
              {'domain_suffix': basicAdDomains},
              RoutingAction.block,
            );
          }
          continue;
        }

        if (rule.matchType == RuleMatchType.ruleSetUrl) {
          final tags = <String>[];
          for (final url in rule.effectivePatterns) {
            if (!url.startsWith('http://') && !url.startsWith('https://')) {
              continue;
            }
            tags.add('rs_user_${remoteRsCounter++}');
          }
          if (tags.isNotEmpty) {
            addDnsActionRule({'rule_set': tags}, rule.action);
          }
          continue;
        }

        final vals = rule.effectivePatterns;
        if (vals.isEmpty) continue;
        switch (rule.matchType) {
          case RuleMatchType.domainSuffix:
            addDnsActionRule({'domain_suffix': vals}, rule.action);
          case RuleMatchType.domainKeyword:
            addDnsActionRule({'domain_keyword': vals}, rule.action);
          case RuleMatchType.processName:
            final procs = vals
                .map(RoutingRule.normalizeProcessName)
                .where((e) => e.isNotEmpty)
                .toList();
            if (procs.isNotEmpty) {
              addDnsActionRule({'process_name': procs}, rule.action);
            }
          case RuleMatchType.ipCidr:
          case RuleMatchType.ruleSetUrl:
            break;
        }
      }

      if (!hasRuInList && settings.bypassRu) {
        if (ruleSets.geositeRuSrs != null) {
          addDnsActionRule(
            {'rule_set': ['geosite-ru']},
            RoutingAction.direct,
          );
        }
        addDnsActionRule(
          {'domain_suffix': ruDomainSuffixes},
          RoutingAction.direct,
        );
      }
    }

    if (useFakeIp && !defaultDirect) {
      dnsRules.add({
        'query_type': fakeIpQueryTypes,
        'server': 'dns_fakeip',
      });
    }

    return {
      'servers': servers,
      'rules': dnsRules,
      // sing-box 1.14 forbids setting `final` to a `fakeip` server; FakeIP
      // matches via `query_type: [A, AAAA]` rules above, while non-A/AAAA
      // queries (TXT/SRV/HTTPS) cleanly fall back to `dns_remote` / `dns_direct`.
      'final': defaultDirect ? 'dns_direct' : 'dns_remote',
      'strategy': settings.effectiveRemoteDnsStrategy,
      'optimistic': true,
    };
  }

  static Map<String, dynamic> buildRouteBlock({
    required AppSettings settings,
    required List<RoutingRule> rules,
    required RuleSetPaths ruleSets,
    required String proxyOutboundTag,
  }) {
    final routeRules = <Map<String, dynamic>>[
      {'action': 'sniff'},
      // Route the engines, service and temporary probes directly before
      // hijack-dns so their connections and DNS queries cannot loop back
      // into the active TUN interface or receive FakeIP addresses.
      {
        'process_name': _bypassProcesses(settings, proxyOutboundTag),
        'outbound': 'direct',
      },
      {
        'protocol': 'dns',
        'action': 'hijack-dns',
      },
      if (settings.isDirectPortActive)
        {
          'inbound': ['direct-in'],
          'outbound': 'direct',
        },
      // Keep NTP (UDP:123, e.g. 162.159.200.123:123) and Windows NCSI probes
      // direct unless strict Kill Switch is enabled so clock sync never loops
      // or wastes proxy UDP tunnels.
      if (!settings.killSwitch && settings.routingMode == RoutingMode.rule) ...[
        {
          'network': 'udp',
          'port': 123,
          'outbound': 'direct',
        },
        {
          'domain_suffix': DnsConfigCatalog.fakeIpSystemBypassSuffixes,
          'outbound': 'direct',
        },
      ],
    ];

    // Block QUIC (UDP:443 / QUIC protocol) when explicitly enabled.
    if (settings.blockQuicMode == BlockQuicMode.always) {
      routeRules.add({
        'protocol': 'quic',
        'action': 'reject',
      });
      routeRules.add({
        'network': 'udp',
        'port': 443,
        'action': 'reject',
      });
    }

    // Resolve destination domains early so subsequent IP / GeoIP rules match.
    if (settings.resolveDestination) {
      routeRules.add({
        'action': 'resolve',
        'strategy': dnsStrategyFor(settings.ipv6Mode),
      });
    }

    final localRuleSets = <Map<String, dynamic>>[];
    final addedRuleSetTags = <String>{};

    void ensureLocalRuleSet(String tag, String path) {
      if (!addedRuleSetTags.add(tag)) return;
      localRuleSets.add({
        'tag': tag,
        'type': 'local',
        'format': 'binary',
        'path': path,
      });
    }

    void ensureRemoteRuleSet(String tag, String url) {
      if (!addedRuleSetTags.add(tag)) return;
      final isJson = url.toLowerCase().endsWith('.json');
      localRuleSets.add({
        'tag': tag,
        'type': 'remote',
        'format': isJson ? 'source' : 'binary',
        'url': url,
        'download_detour': proxyOutboundTag,
      });
    }

    // Priority 1 (User): App Split Tunneling by case-insensitive process_name.
    final apps = _normalizedApps(settings);
    if (settings.routingMode == RoutingMode.rule &&
        settings.splitTunnelMode != SplitTunnelMode.disabled &&
        apps.isNotEmpty) {
      routeRules.add({
        'process_name': apps,
        'outbound': settings.splitTunnelMode == SplitTunnelMode.exclude
            ? 'direct'
            : proxyOutboundTag,
      });
    }

    // Priority 2 (User): Site Split Tunneling (domains + IP/CIDR).
    final sites = _partitionSiteEntries(settings.siteSplitEntries);
    if (settings.routingMode == RoutingMode.rule &&
        settings.siteSplitMode != SplitTunnelMode.disabled) {
      final siteTarget = settings.siteSplitMode == SplitTunnelMode.exclude
          ? 'direct'
          : proxyOutboundTag;
      if (sites.domains.isNotEmpty) {
        routeRules.add({
          'domain_suffix': sites.domains,
          'outbound': siteTarget,
        });
      }
      if (sites.cidrs.isNotEmpty) {
        routeRules.add({
          'ip_cidr': sites.cidrs,
          'outbound': siteTarget,
        });
      }
    }

    // Track whether built-in preset rules are already managed inside `rules`.
    final hasLanInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.lan);
    final hasRuInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ru);
    final hasAdsInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ads);

    if (!hasLanInList && settings.bypassLan) {
      routeRules.add({
        'ip_is_private': true,
        'outbound': 'direct',
      });
    }

    // Priority 3 (User): Ordered Routing Rules list (built-ins + custom rules
    // emitted in exact drag-and-drop order).
    if (settings.routingMode != RoutingMode.direct) {
      if (!hasAdsInList && settings.blockAds) {
        if (ruleSets.geositeAdsSrs != null) {
          ensureLocalRuleSet('geosite-ads', ruleSets.geositeAdsSrs!);
          routeRules.add({
            'rule_set': ['geosite-ads'],
            'action': 'reject',
          });
        } else {
          routeRules.add({
            'domain_suffix': basicAdDomains,
            'action': 'reject',
          });
        }
      }

      var remoteRsCounter = 0;
      for (final rule in rules.where((r) => r.enabled)) {
        if (rule.builtInKey == BuiltInRuleKeys.lan) {
          routeRules.add({
            'ip_is_private': true,
            'outbound': 'direct',
          });
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.ru) {
          final ruTags = <String>[];
          if (ruleSets.geositeRuSrs != null) {
            ensureLocalRuleSet('geosite-ru', ruleSets.geositeRuSrs!);
            ruTags.add('geosite-ru');
          }
          if (ruleSets.geoipRuSrs != null) {
            ensureLocalRuleSet('geoip-ru', ruleSets.geoipRuSrs!);
            ruTags.add('geoip-ru');
          }
          if (ruTags.isNotEmpty) {
            routeRules.add({
              'rule_set': ruTags,
              'outbound': 'direct',
            });
          }
          routeRules.add({
            'domain_suffix': ruDomainSuffixes,
            'outbound': 'direct',
          });
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.microsoft) {
          routeRules.add({
            'domain_suffix': BuiltInRuleKeys.microsoftDomainSuffixes,
            'outbound': 'direct',
          });
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.ads) {
          if (ruleSets.geositeAdsSrs != null) {
            ensureLocalRuleSet('geosite-ads', ruleSets.geositeAdsSrs!);
            routeRules.add({
              'rule_set': ['geosite-ads'],
              'action': 'reject',
            });
          } else {
            routeRules.add({
              'domain_suffix': basicAdDomains,
              'action': 'reject',
            });
          }
          continue;
        }

        if (rule.matchType == RuleMatchType.ruleSetUrl) {
          final tags = <String>[];
          for (final url in rule.effectivePatterns) {
            if (!url.startsWith('http://') && !url.startsWith('https://')) {
              continue;
            }
            final tag = 'rs_user_${remoteRsCounter++}';
            ensureRemoteRuleSet(tag, url);
            tags.add(tag);
          }
          if (tags.isNotEmpty) {
            routeRules.add({
              'rule_set': tags,
              if (rule.action == RoutingAction.block)
                'action': 'reject'
              else
                'outbound': rule.action == RoutingAction.direct
                    ? 'direct'
                    : proxyOutboundTag,
            });
          }
          continue;
        }

        final mapped = _mapRule(rule, proxyOutboundTag: proxyOutboundTag);
        if (mapped != null) routeRules.add(mapped);
      }

      if (!hasRuInList && settings.bypassRu) {
        final ruTags = <String>[];
        if (ruleSets.geositeRuSrs != null) {
          ensureLocalRuleSet('geosite-ru', ruleSets.geositeRuSrs!);
          ruTags.add('geosite-ru');
        }
        if (ruleSets.geoipRuSrs != null) {
          ensureLocalRuleSet('geoip-ru', ruleSets.geoipRuSrs!);
          ruTags.add('geoip-ru');
        }
        if (ruTags.isNotEmpty) {
          routeRules.add({
            'rule_set': ruTags,
            'outbound': 'direct',
          });
        }
        routeRules.add({
          'domain_suffix': ruDomainSuffixes,
          'outbound': 'direct',
        });
      }
    }

    final finalOutbound =
        _isDefaultFinalDirect(settings) ? 'direct' : proxyOutboundTag;

    return {
      if (localRuleSets.isNotEmpty) 'rule_set': localRuleSets,
      'rules': routeRules,
      'final': finalOutbound,
      'auto_detect_interface': true,
      'default_domain_resolver': outboundDomainResolver(settings),
    };
  }

  /// Builds Hiddify 6.0-aligned proxy inbounds:
  /// - `mixed-in`: `127.0.0.1:mixedPort` (closed in TUN unless `keepLocalProxyInTun`)
  /// - `lan-in`: dedicated `0.0.0.0:lanSharingPort` with mandatory password auth
  /// - `direct-in`: `127.0.0.1:directPort` routed to `direct`
  static List<Map<String, dynamic>> buildProxyInbounds(AppSettings settings) {
    final pwd = settings.effectiveProxyPassword;
    final authUsers = [
      {
        'username': InboundsHelper.defaultProxyUsername,
        'password': pwd,
      },
    ];

    return <Map<String, dynamic>>[
      if (settings.isLocalProxyActive)
        {
          'type': 'mixed',
          'tag': 'mixed-in',
          'listen': '127.0.0.1',
          'listen_port': settings.mixedPort,
          if (settings.requireLocalProxyAuth) 'users': authUsers,
        },
      if (settings.lanSharingEnabled)
        {
          'type': 'mixed',
          'tag': 'lan-in',
          'listen': '0.0.0.0',
          'listen_port': settings.lanSharingPort,
          'users': authUsers,
        },
      if (settings.isDirectPortActive)
        {
          'type': 'mixed',
          'tag': 'direct-in',
          'listen': '127.0.0.1',
          'listen_port': settings.directPort,
          if (settings.requireLocalProxyAuth) 'users': authUsers,
        },
    ];
  }

  static Map<String, dynamic> buildTunInbound(
    AppSettings settings, {
    bool excludeLan = true,
  }) {
    final shouldExcludeLan =
        excludeLan && (!settings.killSwitch || settings.killSwitchAllowLan);
    final routeExclude = shouldExcludeLan
        ? <String>[
            ...tunLanExcludeIpv4,
            if (settings.ipv6Mode != Ipv6Mode.disable) ...tunLanExcludeIpv6,
          ]
        : const <String>[];

    return {
      'type': 'tun',
      'tag': 'tun-in',
      'interface_name': 'tros-tun',
      'address': [
        '172.19.0.1/30',
        if (settings.ipv6Mode != Ipv6Mode.disable) 'fdfe:dcba:9876::1/126',
      ],
      'mtu': settings.tunMtu,
      'auto_route': true,
      'strict_route': settings.strictRoute,
      'endpoint_independent_nat': true,
      if (routeExclude.isNotEmpty) 'route_exclude_address': routeExclude,
      'stack': settings.tunStack.id,
    };
  }

  static Map<String, dynamic>? _mapRule(
    RoutingRule rule, {
    required String proxyOutboundTag,
  }) {
    final values = rule.effectivePatterns;
    if (values.isEmpty) return null;

    final map = <String, dynamic>{};
    switch (rule.matchType) {
      case RuleMatchType.domainSuffix:
        map['domain_suffix'] = values;
      case RuleMatchType.domainKeyword:
        map['domain_keyword'] = values;
      case RuleMatchType.ipCidr:
        map['ip_cidr'] = values.map(RoutingRule.normalizeIpCidr).toList();
      case RuleMatchType.processName:
        final procs = values
            .map(RoutingRule.normalizeProcessName)
            .where((e) => e.isNotEmpty)
            .toList();
        if (procs.isEmpty) return null;
        map['process_name'] = procs;
      case RuleMatchType.ruleSetUrl:
        return null;
    }

    if (rule.action == RoutingAction.block) {
      map['action'] = 'reject';
    } else {
      map['outbound'] =
          rule.action == RoutingAction.direct ? 'direct' : proxyOutboundTag;
    }
    return map;
  }
}

/// Generates isolated, modern sing-box v1.12–1.14+ compliant JSON configs.
/// Uses typed DNS servers, route actions (sniff/hijack-dns/reject),
/// WireGuard `endpoints`, `default_domain_resolver`, and zero silent direct leaks.
class SingBoxConfigBuilder implements CoreConfigBuilder {
  const SingBoxConfigBuilder();

  @override
  VpnCoreType get coreType => VpnCoreType.singBox;

  @override
  ConfigBuildResult build({
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    required int controlPort,
    String? clashApiSecret,
    RuleSetPaths ruleSets = const RuleSetPaths(),
    ChainContext? chain,
    AutoSelectPool? autoSelectPool,
    String? outboundBindInterface,
  }) {
    if (settings.strictPrivacy) throw UnsupportedError('Strict privacy requires native Xray TUN');
    rules = settings.effectiveRulesForCore(rules);
    settings = settings.effectiveForCore;
    if (profile.protocol == VpnProtocol.raw && profile.rawConfig != null) {
      return ConfigBuildResult(
        coreType: VpnCoreType.singBox,
        configContent: profile.rawConfig!,
        fileExtension: 'json',
      );
    }

    final warnings = <String>[];
    final useFakeIp = settings.dnsMode == DnsMode.fakeIp &&
        settings.connectionMode == ConnectionMode.tun;
    final excludeLan = SingBoxSharedBuilder.isLanBypassEnabled(settings, rules);

    final inbounds = <Map<String, dynamic>>[
      ...SingBoxSharedBuilder.buildProxyInbounds(settings),
      if (settings.connectionMode == ConnectionMode.tun)
        SingBoxSharedBuilder.buildTunInbound(settings, excludeLan: excludeLan),
    ];

    final endpoints = <Map<String, dynamic>>[];
    final outbounds = <Map<String, dynamic>>[];

    void addSingleNode(
      ServerProfile hop, {
      required String tag,
      String? detour,
    }) {
      final iface = (detour == null &&
              outboundBindInterface != null &&
              outboundBindInterface.isNotEmpty &&
              !InboundsHelper.isLoopbackHost(hop.address))
          ? outboundBindInterface
          : null;
      if (hop.protocol == VpnProtocol.wireguard) {
        endpoints.add(
          buildWireGuardEndpoint(
            hop,
            tag: tag,
            detour: detour,
            domainResolver: SingBoxSharedBuilder.outboundDomainResolver(settings),
            bindInterface: iface,
          ),
        );
      } else {
        outbounds.add(
          buildProxyOutbound(
            hop,
            settings,
            warnings,
            tag: tag,
            detour: detour,
            bindInterface: iface,
          ),
        );
      }
    }

    void addHop(
      ServerProfile hop, {
      required String tag,
      String? detour,
    }) {
      final embedded = hop.detourChainProfiles;
      String? effectiveDetour = detour;
      if (embedded.isNotEmpty) {
        // Build from outermost (ISP-facing) hop inward to immediate parent hop.
        for (var i = embedded.length - 1; i >= 0; i--) {
          final hopTag = '$tag-detour-$i';
          addSingleNode(embedded[i], tag: hopTag, detour: effectiveDetour);
          effectiveDetour = hopTag;
        }
      }
      addSingleNode(hop, tag: tag, detour: effectiveDetour);
    }

    final entryHop = chain?.entryHop;
    final exitHop = chain?.exitHop;

    if (entryHop != null) {
      addHop(entryHop, tag: 'chain-entry');
    }

    String mainProxyTag = 'proxy';
    if (autoSelectPool != null && autoSelectPool.isMultiNode) {
      final candidateTags = <String>[];
      String? defaultTag;
      for (var i = 0; i < autoSelectPool.candidates.length; i++) {
        final cand = autoSelectPool.candidates[i];
        final tag = AutoSelectPool.nodeTagForIndex(i);
        try {
          addHop(
            cand,
            tag: tag,
            detour: entryHop != null ? 'chain-entry' : null,
          );
          candidateTags.add(tag);
          if (cand.id == autoSelectPool.initialProfileId) {
            defaultTag = tag;
          }
        } on UnsupportedError catch (e) {
          warnings.add('Узел «${cand.name}» пропущен в автовыборе: ${e.message}');
        }
      }
      if (candidateTags.length >= 2) {
        outbounds.add({
          'type': 'selector',
          'tag': AutoSelectPool.singBoxSelectorTag,
          'outbounds': candidateTags,
          'default': defaultTag ?? candidateTags.first,
          'interrupt_exist_connections': false,
        });
        mainProxyTag = AutoSelectPool.singBoxSelectorTag;
      } else {
        // Fallback cleanly to single-node if < 2 candidates survived compilation.
        addHop(
          profile,
          tag: 'proxy',
          detour: entryHop != null ? 'chain-entry' : null,
        );
      }
    } else {
      addHop(
        profile,
        tag: 'proxy',
        detour: entryHop != null ? 'chain-entry' : null,
      );
    }

    if (exitHop != null) {
      addHop(exitHop, tag: 'chain-exit', detour: mainProxyTag);
    }

    outbounds.add({'type': 'direct', 'tag': 'direct'});

    final effectiveProxyTag = exitHop != null ? 'chain-exit' : mainProxyTag;

    final dns = SingBoxSharedBuilder.buildDnsBlock(
      settings: settings,
      rules: rules,
      ruleSets: ruleSets,
      useFakeIp: useFakeIp,
      proxyOutboundTag: effectiveProxyTag,
    );

    final route = SingBoxSharedBuilder.buildRouteBlock(
      settings: settings,
      rules: rules,
      ruleSets: ruleSets,
      proxyOutboundTag: effectiveProxyTag,
    );

    final config = <String, dynamic>{
      'log': {
        'disabled': false,
        'level': settings.verboseCoreLogs ? 'info' : 'warn',
        'timestamp': true,
      },
      'certificate': {
        'store': settings.trustedCertStore.id,
      },
      'dns': dns,
      if (endpoints.isNotEmpty) 'endpoints': endpoints,
      'inbounds': inbounds,
      'outbounds': outbounds,
      'route': route,
      'experimental': {
        'clash_api': {
          'external_controller': '127.0.0.1:$controlPort',
          if (clashApiSecret != null && clashApiSecret.isNotEmpty)
            'secret': clashApiSecret,
          'access_control_allow_origin': const ['http://127.0.0.1'],
          'access_control_allow_private_network': false,
        },
        'cache_file': {
          'enabled': true,
          'path': 'cache.db',
          'store_fakeip': true,
          'store_dns': true,
        },
      },
    };

    const encoder = JsonEncoder.withIndent('  ');
    return ConfigBuildResult(
      coreType: VpnCoreType.singBox,
      configContent: encoder.convert(config),
      fileExtension: 'json',
      warnings: warnings,
    );
  }

  /// Builds a sing-box v1.12–1.14+ WireGuard endpoint object (with optional
  /// Cloudflare WARP `reserved` client_id bytes and `detour` chaining).
  static Map<String, dynamic> buildWireGuardEndpoint(
    ServerProfile p, {
    required String tag,
    String? detour,
    Map<String, dynamic>? domainResolver,
    String? bindInterface,
  }) {
    final extra = p.extraParams;
    final rawAddr = extra['address']?.toString() ?? '10.8.0.2/32';
    final addresses = rawAddr
        .split(',')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    final rawAllowed = extra['allowedIps']?.toString() ?? '0.0.0.0/0, ::/0';
    final allowedIps = rawAllowed
        .split(',')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    final mtu = (extra['mtu'] as num?)?.toInt() ?? 1280;
    final psk = extra['presharedKey']?.toString() ?? '';
    final keepalive = (extra['persistentKeepalive'] as num?)?.toInt() ?? 25;
    final rawReserved = extra['reserved'];
    final reserved = rawReserved is List && rawReserved.length == 3
        ? rawReserved.map((e) => (e as num).toInt().clamp(0, 255)).toList()
        : null;

    final List<Map<String, dynamic>> peersList;
    final rawPeers = extra['peers'];
    if (rawPeers is List && rawPeers.isNotEmpty) {
      peersList = <Map<String, dynamic>>[];
      for (final item in rawPeers) {
        if (item is! Map) continue;
        final pm = Map<String, dynamic>.from(item);
        final pAddr = (pm['address'] ?? '').toString().trim();
        final pPort = (pm['port'] as num?)?.toInt() ?? 51820;
        final pPub = (pm['public_key'] ?? '').toString().trim();
        if (pAddr.isEmpty || pPub.isEmpty) continue;
        final pPsk = (pm['pre_shared_key'] ?? '').toString().trim();
        final pAllowed = pm['allowed_ips'] is List
            ? (pm['allowed_ips'] as List).map((e) => e.toString()).toList()
            : const ['0.0.0.0/0', '::/0'];
        final pKeep = (pm['persistent_keepalive_interval'] as num?)?.toInt();
        final pRawRes = pm['reserved'];
        final pRes = pRawRes is List && pRawRes.length == 3
            ? pRawRes.map((e) => (e as num).toInt().clamp(0, 255)).toList()
            : null;
        peersList.add({
          'address': pAddr,
          'port': pPort,
          'public_key': pPub,
          if (pPsk.isNotEmpty) 'pre_shared_key': pPsk,
          'allowed_ips': pAllowed.isEmpty ? ['0.0.0.0/0'] : pAllowed,
          if (pKeep != null && pKeep > 0) 'persistent_keepalive_interval': pKeep,
          'reserved': ?pRes,
        });
      }
      if (peersList.isEmpty) {
        peersList.add({
          'address': p.address,
          'port': p.port,
          'public_key': p.publicKey,
          if (psk.isNotEmpty) 'pre_shared_key': psk,
          'allowed_ips': allowedIps.isEmpty ? ['0.0.0.0/0'] : allowedIps,
          if (keepalive > 0) 'persistent_keepalive_interval': keepalive,
          'reserved': ?reserved,
        });
      }
    } else {
      peersList = [
        {
          'address': p.address,
          'port': p.port,
          'public_key': p.publicKey,
          if (psk.isNotEmpty) 'pre_shared_key': psk,
          'allowed_ips': allowedIps.isEmpty ? ['0.0.0.0/0'] : allowedIps,
          if (keepalive > 0) 'persistent_keepalive_interval': keepalive,
          'reserved': ?reserved,
        },
      ];
    }

    final effectiveBindIf = (detour == null &&
            bindInterface != null &&
            bindInterface.isNotEmpty &&
            !InboundsHelper.isLoopbackHost(p.address))
        ? bindInterface
        : null;

    return {
      'type': 'wireguard',
      'tag': tag,
      'address': addresses.isEmpty ? ['10.8.0.2/32'] : addresses,
      'private_key': p.uuidOrPassword,
      'mtu': mtu,
      if (detour == null)
        'domain_resolver': domainResolver ?? 'dns_direct',
      'bind_interface': ?effectiveBindIf,
      if (detour != null && detour.isNotEmpty) 'detour': detour,
      'peers': peersList,
    };
  }

  /// Exposed for reuse by batch URL-test (`RealDelayService`).
  static Map<String, dynamic> buildProxyOutbound(
    ServerProfile p,
    AppSettings settings,
    List<String> warnings, {
    required String tag,
    String? detour,
    String? bindInterface,
  }) {
    final map = _buildProxyOutboundBody(
      p,
      settings,
      warnings,
      tag: tag,
      detour: detour,
    );
    final hasDetour = detour != null && detour.isNotEmpty;
    if (!hasDetour &&
        bindInterface != null &&
        bindInterface.isNotEmpty &&
        !InboundsHelper.isLoopbackHost(p.address)) {
      map['bind_interface'] = bindInterface;
    }
    return map;
  }

  static Map<String, dynamic> _buildProxyOutboundBody(
    ServerProfile p,
    AppSettings settings,
    List<String> warnings, {
    required String tag,
    String? detour,
  }) {
    final utlsDisabled = p.utlsExplicitlyDisabled;
    final fp = utlsDisabled
        ? ''
        : (p.fingerprint.isNotEmpty ? p.fingerprint : settings.utlsFingerprint);
    final hasDetour = detour != null && detour.isNotEmpty;
    final hasExplicitCustomUtls = p.fingerprint.isNotEmpty ||
        utlsDisabled ||
        (settings.utlsFingerprint.isNotEmpty &&
            settings.utlsFingerprint != 'chrome');
    final profileTricks = p.profileTlsTricks;
    final wantsFragment =
        settings.tlsFragmentEnabled || p.hasProfileTlsFragment;
    final applyTcpFragment = !hasDetour &&
        wantsFragment &&
        TlsTricksHelper.isTcpTlsFragmentable(
          protocol: p.protocol,
          transport: p.transport,
          security: p.security,
        );
    final profileEchMap = p.extraParams['ech'] is Map
        ? Map<String, dynamic>.from(p.extraParams['ech'] as Map)
        : null;
    final applyPlainTlsEch = (settings.tlsEchEnabled ||
            (profileEchMap != null && profileEchMap['enabled'] == true)) &&
        p.security == SecurityType.tls;
    final wantsMixedSni = settings.tlsMixedSniCase || p.hasProfileMixedSniCase;
    final applyPlainTlsMixedSni =
        wantsMixedSni && p.security == SecurityType.tls;
    // Windows SChannel TLS engine does not support fragment, ECH, or
    // disable_sni, and may normalize SNI casing differently from Go uTLS.
    final canUseSystemTls = Platform.isWindows &&
        settings.useSystemTls &&
        p.security == SecurityType.tls &&
        p.extraParams['disableSni'] != true &&
        !hasExplicitCustomUtls &&
        !applyTcpFragment &&
        !applyPlainTlsEch &&
        !applyPlainTlsMixedSni &&
        (p.protocol == VpnProtocol.vless ||
            p.protocol == VpnProtocol.vmess ||
            p.protocol == VpnProtocol.trojan);

    String resolveServerName({required bool allowMixedCase}) {
      final raw = p.sni.isNotEmpty ? p.sni : p.address;
      if (allowMixedCase && wantsMixedSni) {
        return TlsTricksHelper.randomizeSniCase(raw);
      }
      return raw;
    }

    Map<String, dynamic>? buildEchBlock({required bool enabled}) {
      if (profileEchMap != null && profileEchMap['enabled'] == true) {
        return Map<String, dynamic>.from(profileEchMap);
      }
      if (!enabled) return null;
      final customEch = p.extraParams['echConfig']?.toString().trim() ?? '';
      return {
        'enabled': true,
        if (customEch.isNotEmpty) 'config': [customEch],
      };
    }

    Map<String, dynamic>? buildTls() {
      if (p.security == SecurityType.none) return null;
      final sni = resolveServerName(
        allowMixedCase: p.security == SecurityType.tls,
      );
      final ech = buildEchBlock(enabled: applyPlainTlsEch);
      final intervalRange =
          (profileTricks?['fragmentInterval']?.toString().trim().isNotEmpty ==
                  true)
              ? profileTricks!['fragmentInterval'].toString().trim()
              : settings.tlsFragmentInterval;
      final emitTcpFrag = applyTcpFragment &&
          ((settings.tlsFragmentEnabled &&
                  (settings.singBoxFragmentMode == SingBoxFragmentMode.tcp ||
                      settings.singBoxFragmentMode ==
                          SingBoxFragmentMode.both)) ||
              (p.hasProfileTlsFragment && !p.hasProfileRecordFragment));
      final emitRecordFrag = applyTcpFragment &&
          ((settings.tlsFragmentEnabled &&
                  (settings.singBoxFragmentMode == SingBoxFragmentMode.record ||
                      settings.singBoxFragmentMode ==
                          SingBoxFragmentMode.both)) ||
              p.hasProfileRecordFragment);
      final tls = <String, dynamic>{
        'enabled': true,
        'server_name': sni,
        if (p.extraParams['disableSni'] == true) 'disable_sni': true,
        if (p.extraParams['tlsMinVersion'] != null)
          'min_version': p.extraParams['tlsMinVersion'].toString(),
        if (p.extraParams['tlsMaxVersion'] != null)
          'max_version': p.extraParams['tlsMaxVersion'].toString(),
        if (p.allowInsecure) 'insecure': true,
        if (p.alpn.isNotEmpty) 'alpn': p.alpn,
        if (emitTcpFrag) ...{
          'fragment': true,
          'fragment_fallback_delay':
              TlsTricksHelper.singBoxFallbackDelay(intervalRange),
        },
        if (emitRecordFrag) 'record_fragment': true,
        'ech': ?ech,
        if (canUseSystemTls)
          'engine': 'windows'
        else if (!utlsDisabled && fp.isNotEmpty)
          'utls': {
            'enabled': true,
            'fingerprint': fp,
          },
      };
      if (p.security == SecurityType.reality) {
        tls['reality'] = {
          'enabled': true,
          'public_key': p.publicKey,
          'short_id': p.shortId,
        };
      }
      return tls;
    }

    Map<String, String> buildMergedHeaders({required bool includeHost}) {
      final merged = <String, String>{};
      final raw = p.extraParams['headers'];
      if (raw is Map) {
        for (final e in raw.entries) {
          final k = e.key.toString().trim();
          final v = e.value?.toString() ?? '';
          if (k.isEmpty || v.isEmpty) continue;
          if (!includeHost && k.toLowerCase() == 'host') continue;
          merged[k] = v;
        }
      }
      if (includeHost &&
          p.host.isNotEmpty &&
          !merged.keys.any((k) => k.toLowerCase() == 'host')) {
        merged['Host'] = p.host;
      }
      return merged;
    }

    Map<String, dynamic>? buildTransport() {
      switch (p.transport) {
        case TransportType.ws:
          final headers = buildMergedHeaders(includeHost: true);
          final maxEd = (p.extraParams['maxEarlyData'] as num?)?.toInt();
          final edHeader =
              p.extraParams['earlyDataHeaderName']?.toString().trim() ?? '';
          return {
            'type': 'ws',
            'path': p.path.isEmpty ? '/' : p.path,
            if (headers.isNotEmpty) 'headers': headers,
            if (maxEd != null && maxEd > 0) 'max_early_data': maxEd,
            if (edHeader.isNotEmpty) 'early_data_header_name': edHeader,
          };
        case TransportType.grpc:
          final idle = p.extraParams['grpcIdleTimeout']?.toString().trim() ?? '';
          final ping = p.extraParams['grpcPingTimeout']?.toString().trim() ?? '';
          final pws = p.extraParams['grpcPermitWithoutStream'] == true;
          return {
            'type': 'grpc',
            'service_name': p.serviceName,
            if (idle.isNotEmpty) 'idle_timeout': idle,
            if (ping.isNotEmpty) 'ping_timeout': ping,
            if (pws) 'permit_without_stream': true,
          };
        case TransportType.http:
          final rawHosts = p.extraParams['httpHosts'];
          final hosts = rawHosts is List && rawHosts.isNotEmpty
              ? rawHosts.map((e) => e.toString()).toList()
              : (p.host.isNotEmpty ? <String>[p.host] : const <String>[]);
          final method = p.extraParams['httpMethod']?.toString().trim() ?? '';
          final headers = buildMergedHeaders(includeHost: false);
          final idle = p.extraParams['httpIdleTimeout']?.toString().trim() ?? '';
          final ping = p.extraParams['httpPingTimeout']?.toString().trim() ?? '';
          return {
            'type': 'http',
            if (hosts.isNotEmpty) 'host': hosts,
            if (p.path.isNotEmpty) 'path': p.path,
            if (method.isNotEmpty) 'method': method,
            if (headers.isNotEmpty) 'headers': headers,
            if (idle.isNotEmpty) 'idle_timeout': idle,
            if (ping.isNotEmpty) 'ping_timeout': ping,
          };
        case TransportType.httpUpgrade:
          final headers = buildMergedHeaders(includeHost: false);
          return {
            'type': 'httpupgrade',
            'path': p.path.isEmpty ? '/' : p.path,
            if (p.host.isNotEmpty) 'host': p.host,
            if (headers.isNotEmpty) 'headers': headers,
          };
        case TransportType.tcp:
        case TransportType.quic:
        case TransportType.udp:
          return null;
        case TransportType.xhttp:
          throw UnsupportedError(
            'Транспорт XHTTP не поддерживается sing-box — используйте Xray-core.',
          );
      }
    }

    Map<String, dynamic>? buildMux() {
      if (p.flow.isNotEmpty) return null;
      final profMux = p.profileMultiplex;
      if (profMux != null) {
        if (profMux['enabled'] == false) return null;
        final out = <String, dynamic>{
          'enabled': true,
          'protocol': (profMux['protocol'] ?? 'h2mux').toString(),
          if (profMux['max_connections'] is num)
            'max_connections': (profMux['max_connections'] as num).toInt(),
          if (profMux['min_streams'] is num)
            'min_streams': (profMux['min_streams'] as num).toInt(),
          if (profMux['max_streams'] is num)
            'max_streams': (profMux['max_streams'] as num).toInt(),
          if (profMux['padding'] is bool) 'padding': profMux['padding'],
        };
        if (profMux['brutal'] is Map) {
          final b = Map<String, dynamic>.from(profMux['brutal'] as Map);
          if (b['enabled'] == true) {
            out['brutal'] = {
              'enabled': true,
              if (b['up_mbps'] is num) 'up_mbps': (b['up_mbps'] as num).toInt(),
              if (b['down_mbps'] is num)
                'down_mbps': (b['down_mbps'] as num).toInt(),
            };
          }
        }
        return out;
      }
      if (!settings.muxEnabled) return null;
      return {
        'enabled': true,
        'protocol': 'h2mux',
        'max_connections': 4,
        'padding': true,
      };
    }

    final mux = buildMux();
    final outboundResolver = SingBoxSharedBuilder.outboundDomainResolver(settings);
    final explicitNetwork = p.extraParams['network']?.toString().trim() ?? '';

    switch (p.protocol) {
      case VpnProtocol.vless:
        final tls = buildTls();
        final transport = buildTransport();
        final rawPacketEnc =
            p.extraParams['packetEncoding']?.toString().trim() ?? 'xudp';
        final packetEncoding =
            rawPacketEnc.toLowerCase() == 'none' ? '' : rawPacketEnc;
        return {
          'type': 'vless',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          'uuid': p.uuidOrPassword,
          if (p.flow.isNotEmpty) 'flow': p.flow,
          if (packetEncoding.isNotEmpty) 'packet_encoding': packetEncoding,
          if (explicitNetwork.isNotEmpty) 'network': explicitNetwork,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
          'tls': ?tls,
          'transport': ?transport,
          'multiplex': ?mux,
        };

      case VpnProtocol.vmess:
        final tls = buildTls();
        final transport = buildTransport();
        final rawPacketEnc =
            p.extraParams['packetEncoding']?.toString().trim() ?? '';
        final packetEncoding =
            rawPacketEnc.toLowerCase() == 'none' ? '' : rawPacketEnc;
        return {
          'type': 'vmess',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          'uuid': p.uuidOrPassword,
          'security': p.encryption.isEmpty ? 'auto' : p.encryption,
          'alter_id': (p.extraParams['alterId'] as num?)?.toInt() ?? 0,
          if (p.extraParams['globalPadding'] == true) 'global_padding': true,
          if (p.extraParams['authenticatedLength'] == true)
            'authenticated_length': true,
          if (packetEncoding.isNotEmpty) 'packet_encoding': packetEncoding,
          if (explicitNetwork.isNotEmpty) 'network': explicitNetwork,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
          'tls': ?tls,
          'transport': ?transport,
          'multiplex': ?mux,
        };

      case VpnProtocol.trojan:
        final tls = buildTls();
        final transport = buildTransport();
        return {
          'type': 'trojan',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          'password': p.uuidOrPassword,
          if (explicitNetwork.isNotEmpty) 'network': explicitNetwork,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
          'tls': ?tls,
          'transport': ?transport,
          'multiplex': ?mux,
        };

      case VpnProtocol.shadowsocks:
        final plugin = p.extraParams['plugin']?.toString().trim() ?? '';
        final pluginOpts = p.extraParams['pluginOpts']?.toString().trim() ?? '';
        final uot = p.extraParams['udpOverTcp'];
        return {
          'type': 'shadowsocks',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          'method': p.ssMethod,
          'password': p.uuidOrPassword,
          if (plugin.isNotEmpty) 'plugin': plugin,
          if (pluginOpts.isNotEmpty) 'plugin_opts': pluginOpts,
          'udp_over_tcp': ?uot,
          if (explicitNetwork.isNotEmpty) 'network': explicitNetwork,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
          'multiplex': ?mux,
        };

      case VpnProtocol.hysteria2:
        final obfs = p.extraParams['obfs']?.toString();
        final obfsPass = p.extraParams['obfsPassword']?.toString();
        final upMbps = (p.extraParams['upMbps'] as num?)?.toInt();
        final downMbps = (p.extraParams['downMbps'] as num?)?.toInt();
        final serverPorts = _normalizeHysteria2ServerPorts(
          p.extraParams['serverPorts'] ?? p.extraParams['mport'],
        );
        final hopInterval =
            p.extraParams['hopInterval']?.toString().trim() ?? '';
        final h2Ech = buildEchBlock(enabled: settings.tlsEchEnabled);
        return {
          'type': 'hysteria2',
          'tag': tag,
          'server': p.address,
          if (serverPorts.isNotEmpty)
            'server_ports': serverPorts
          else
            'server_port': p.port,
          if (hopInterval.isNotEmpty) 'hop_interval': hopInterval,
          'password': p.uuidOrPassword,
          'up_mbps': ?upMbps,
          'down_mbps': ?downMbps,
          if (explicitNetwork.isNotEmpty) 'network': explicitNetwork,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
          if (obfs != null && obfs.isNotEmpty)
            'obfs': {
              'type': obfs,
              'password': obfsPass ?? '',
            },
          'tls': {
            'enabled': true,
            'server_name': resolveServerName(allowMixedCase: true),
            if (p.allowInsecure) 'insecure': true,
            if (p.alpn.isNotEmpty) 'alpn': p.alpn,
            'ech': ?h2Ech,
          },
        };

      case VpnProtocol.tuic:
        final tuicEch = buildEchBlock(enabled: settings.tlsEchEnabled);
        final zeroRtt = p.extraParams['zeroRttHandshake'] == true;
        final heartbeat = p.extraParams['heartbeat']?.toString().trim() ?? '';
        return {
          'type': 'tuic',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          'uuid': p.uuidOrPassword,
          'password': p.extraParams['password']?.toString() ?? '',
          'congestion_control':
              p.extraParams['congestionControl']?.toString() ?? 'bbr',
          'udp_relay_mode':
              p.extraParams['udpRelayMode']?.toString() ?? 'native',
          if (zeroRtt) 'zero_rtt_handshake': true,
          if (heartbeat.isNotEmpty) 'heartbeat': heartbeat,
          if (explicitNetwork.isNotEmpty) 'network': explicitNetwork,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
          'tls': {
            'enabled': true,
            'server_name': resolveServerName(allowMixedCase: true),
            if (p.allowInsecure) 'insecure': true,
            if (p.alpn.isNotEmpty) 'alpn': p.alpn,
            'ech': ?tuicEch,
          },
        };

      case VpnProtocol.ssh:
        final user = p.extraParams['username']?.toString().trim() ?? '';
        final privKey = p.extraParams['privateKey']?.toString() ?? '';
        final privKeyPath =
            p.extraParams['privateKeyPath']?.toString().trim() ?? '';
        final passPhrase =
            p.extraParams['privateKeyPassphrase']?.toString() ?? '';
        final hostKey = p.extraParams['hostKey'] is List
            ? (p.extraParams['hostKey'] as List)
                .map((e) => e.toString())
                .toList()
            : const <String>[];
        final hostKeyAlgs = p.extraParams['hostKeyAlgorithms'] is List
            ? (p.extraParams['hostKeyAlgorithms'] as List)
                .map((e) => e.toString())
                .toList()
            : const <String>[];
        final clientVer =
            p.extraParams['clientVersion']?.toString().trim() ?? '';
        return {
          'type': 'ssh',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          if (user.isNotEmpty) 'user': user,
          if (p.uuidOrPassword.isNotEmpty) 'password': p.uuidOrPassword,
          if (privKey.isNotEmpty) 'private_key': privKey,
          if (privKeyPath.isNotEmpty) 'private_key_path': privKeyPath,
          if (passPhrase.isNotEmpty) 'private_key_passphrase': passPhrase,
          if (hostKey.isNotEmpty) 'host_key': hostKey,
          if (hostKeyAlgs.isNotEmpty) 'host_key_algorithms': hostKeyAlgs,
          if (clientVer.isNotEmpty) 'client_version': clientVer,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
        };

      case VpnProtocol.socks:
        final user = p.extraParams['username']?.toString() ?? '';
        final ver = p.extraParams['socksVersion']?.toString().trim() ?? '5';
        final uot = p.extraParams['udpOverTcp'];
        return {
          'type': 'socks',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          'version': ver.isEmpty ? '5' : ver,
          if (user.isNotEmpty) 'username': user,
          if (p.uuidOrPassword.isNotEmpty) 'password': p.uuidOrPassword,
          'udp_over_tcp': ?uot,
          if (explicitNetwork.isNotEmpty) 'network': explicitNetwork,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
        };

      case VpnProtocol.http:
        final user = p.extraParams['username']?.toString() ?? '';
        final headers = buildMergedHeaders(includeHost: false);
        final tls = buildTls();
        return {
          'type': 'http',
          'tag': tag,
          'server': p.address,
          'server_port': p.port,
          if (user.isNotEmpty) 'username': user,
          if (p.uuidOrPassword.isNotEmpty) 'password': p.uuidOrPassword,
          if (p.path.isNotEmpty) 'path': p.path,
          if (headers.isNotEmpty) 'headers': headers,
          if (!hasDetour) 'domain_resolver': outboundResolver,
          if (hasDetour) 'detour': detour,
          'tls': ?tls,
        };

      case VpnProtocol.wireguard:
      case VpnProtocol.amneziaWg:
      case VpnProtocol.raw:
        throw UnsupportedError(
          'Протокол ${p.protocol.label} не может быть собран как sing-box outbound.',
        );
    }
  }

  /// Normalizes Hysteria2 `serverPorts` / legacy `mport` entries into
  /// sing-box `server_ports` format (`"start:end"`), splitting comma-separated
  /// strings, converting `-` ranges to `:`, and turning bare single ports
  /// (`"443"`) into `"443:443"`.
  static List<String> _normalizeHysteria2ServerPorts(dynamic raw) {
    if (raw == null) return const [];
    final tokens = <String>[];
    if (raw is List) {
      for (final item in raw) {
        tokens.addAll(item.toString().split(','));
      }
    } else {
      tokens.addAll(raw.toString().split(','));
    }
    final out = <String>[];
    final singlePortRe = RegExp(r'^\d+$');
    for (final token in tokens) {
      var cleaned = token.trim().replaceAll('-', ':');
      if (cleaned.isEmpty) continue;
      if (singlePortRe.hasMatch(cleaned)) {
        cleaned = '$cleaned:$cleaned';
      }
      out.add(cleaned);
    }
    return out;
  }
}
