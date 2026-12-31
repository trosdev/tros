import 'dart:convert';
import 'dart:io';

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
import '../../domain/models/xray_tun_plan.dart';
import '../contracts/core_adapter.dart';
import '../platform/windows/xray_tun_probe.dart';

/// Generates isolated, modern Xray-core v25/v26 compliant JSON configs.
/// First-class support for VLESS + REALITY + XTLS-Vision + XHTTP (+ XMUX extra)
/// + VLESS Encryption + TLS Fragmentation dialerProxy + split Direct/Remote DNS
/// + StatsService API. Zero silent direct leaks.
class XrayConfigBuilder implements CoreConfigBuilder {
  const XrayConfigBuilder({this.tunPlan, this.versionText, this.preview = false});
  final bool preview;
  final String? versionText;

  // The orchestrator resolves Auto using the installed binaries. Never
  // guess that an unverified binary supports native Windows routing.
  final XrayTunPlan? tunPlan;

  static final _basicAdDomains =
      BuiltInRuleKeys.basicAdDomains.map((d) => 'domain:$d').toList();

  @override
  VpnCoreType get coreType => VpnCoreType.xray;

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
    rules = settings.effectiveRulesForCore(rules);
    settings = settings.effectiveForCore;
    final plan = tunPlan ?? XrayTunPlan.resolve(
      core: coreType,
      profile: profile,
      settings: settings,
      rules: rules,
      hasChainOrPool: chain?.isNotEmpty == true || autoSelectPool?.isMultiNode == true,
      chain: chain, hasPool: autoSelectPool?.isMultiNode == true,
      nativeInstalled: false,
    );
    if (plan.blocked) throw UnsupportedError(plan.reason!);
    if (profile.protocol == VpnProtocol.raw && profile.rawConfig != null) {
      return ConfigBuildResult(
        coreType: VpnCoreType.xray,
        configContent: profile.rawConfig!,
        fileExtension: 'json',
      );
    }

    final warnings = <String>[];
    final isTunBacked = plan.bridge;
    final fake = plan.native && settings.dnsMode == DnsMode.fakeIp;
    final dual = plan.native && settings.ipv6Mode != Ipv6Mode.disable;
    final native = settings.nativeTun;
    if (plan.native) {
      // Pin the transport address only. The REALITY handshake keeps its SNI.
      ServerProfile pinned(ServerProfile p) {
        final ip = native.serverIp(p.address);
        if (ip == null) {
          if (preview && p.address == '••••••••.encrypted') {
            return p; // redacted protected preview only
          }
          throw UnsupportedError('Xray TUN: missing server IPv4');
        }
        return ip == p.address ? p : p.copyWith(
          address: ip, sni: p.sni.isEmpty ? p.address : p.sni);
      }
      profile = pinned(profile);
      if (chain != null) {
        chain = ChainContext(
          entryHop: chain.entryHop == null ? null : pinned(chain.entryHop!),
          exitHop: chain.exitHop == null ? null : pinned(chain.exitHop!),
        );
      }
    }
    final lanBypass = rules.where((r) => r.builtInKey == BuiltInRuleKeys.lan)
        .firstOrNull?.enabled ?? settings.bypassLan;
    final pwd = settings.effectiveProxyPassword;
    final authAccounts = [
      {
        'user': InboundsHelper.defaultProxyUsername,
        'pass': pwd,
      },
    ];
    final sniffingBlock = {
      'enabled': true,
      'destOverride': ['http', 'tls', 'quic'],
      'routeOnly': true,
    };

    final inbounds = <Map<String, dynamic>>[];

    if (plan.native) {
      inbounds.add({
        'tag': 'tun-in',
        'protocol': 'tun',
        'settings': {
          'name': XrayTunPlan.interfaceName,
          'mtu': settings.tunMtu,
          'gateway': ['${XrayTunPlan.address}/30', if (dual) 'fd74:726f:7300::1/126'],
          'dns': [XrayTunPlan.dnsAddress],
          'autoSystemRoutingTable': ['0.0.0.0/0', if (dual) '::/0'],
          'autoOutboundsInterface': 'auto',
          // Xray owns transient filters only while running. The persistent
          // user preference for tros Kill Switch is handled by the planner.
          'autoSystemWfpBlockLeak': [
            lanBypass ? 'allexceptlan' : 'all',
            'dns', 'misconfigtun',
          ],
        },
      });
    } else if (isTunBacked) {
      // The compatibility bridge already handles all sniffing and FakeIP.
      inbounds.add({
        'tag': 'socks-in',
        'port': InboundsHelper.xrayTunBridgePort(settings),
        'listen': '127.0.0.1',
        'protocol': 'socks',
        'settings': {'auth': 'noauth', 'udp': true, 'ip': '127.0.0.1'},
      });
    }
    if (!isTunBacked && (!plan.native || settings.isLocalProxyActive)) {
      final socksPort = settings.mixedPort;
      final httpPort = settings.mixedPort + 1;
      if (plan.native && (socksPort == controlPort || httpPort == controlPort)) {
        throw UnsupportedError('Xray TUN: proxy port conflicts with stats');
      }

      inbounds.addAll([
        {
          'tag': 'socks-in',
          'port': socksPort,
          'listen': '127.0.0.1',
          'protocol': 'socks',
          'settings': {
            'auth': settings.requireLocalProxyAuth ? 'password' : 'noauth',
            if (settings.requireLocalProxyAuth) 'accounts': authAccounts,
            'udp': true,
            if (plan.native) 'ip': '127.0.0.1',
          },
          'sniffing': sniffingBlock,
        },
        {
          'tag': 'http-in',
          'port': httpPort,
          'listen': '127.0.0.1',
          'protocol': 'http',
          'settings': {
            if (settings.requireLocalProxyAuth) 'accounts': authAccounts,
          },
          'sniffing': sniffingBlock,
        },
      ]);

      if (settings.lanSharingEnabled) {
        inbounds.add({
          'tag': 'lan-http-in',
          'port': settings.lanSharingPort,
          'listen': '0.0.0.0',
          'protocol': 'http',
          'settings': {
            'accounts': authAccounts,
          },
          'sniffing': sniffingBlock,
        });
        final lanSocksPort = settings.lanSharingPort + 1;
        final usedPorts = {
          socksPort,
          httpPort,
          controlPort,
          if (settings.isDirectPortActive) settings.directPort,
        };
        if (lanSocksPort <= 65000 && !usedPorts.contains(lanSocksPort)) {
          inbounds.add({
            'tag': 'lan-socks-in',
            'port': lanSocksPort,
            'listen': '0.0.0.0',
            'protocol': 'socks',
            'settings': {
              'auth': 'password',
              'accounts': authAccounts,
              'udp': true,
            },
            'sniffing': sniffingBlock,
          });
          warnings.add(
            'Xray (System Proxy): общий доступ LAN — HTTP на порту ${settings.lanSharingPort}, SOCKS5 на $lanSocksPort (в режиме TUN оба работают на одном порту).',
          );
        } else {
          warnings.add(
            'Xray (System Proxy): общий доступ LAN работает по HTTP на порту ${settings.lanSharingPort}.',
          );
        }
      }

      if (settings.isDirectPortActive) {
        inbounds.add({
          'tag': 'direct-in',
          'port': settings.directPort,
          'listen': '127.0.0.1',
          'protocol': 'socks',
          'settings': {
            'auth': settings.requireLocalProxyAuth ? 'password' : 'noauth',
            if (settings.requireLocalProxyAuth) 'accounts': authAccounts,
            'udp': true,
          },
          'sniffing': sniffingBlock,
        });
      }
    }

    inbounds.add({
      'tag': 'api-in',
      'port': controlPort,
      'listen': '127.0.0.1',
      'protocol': 'dokodemo-door',
      'settings': {'address': '127.0.0.1'},
    });

    final entryHop = chain?.entryHop;
    final exitHop = chain?.exitHop;
    final effectiveProxyTag = exitHop != null ? 'chain-exit' : 'proxy';
    final useFragment = settings.tlsFragmentEnabled;

    // Collect embedded Hiddify `detourChain` hops for `profile` (and optional
    // `entryHop` / `exitHop`) so `dialerProxy` links every relay hop cleanly.
    final proxyChainHops = <Map<String, dynamic>>[];
    String? buildWithDetours(
      ServerProfile hop, {
      required String tag,
      required String? baseDialerProxy,
      required bool isOutermostChain,
    }) {
      final embedded = hop.detourChainProfiles;
      String? currentDialer = baseDialerProxy;
      if (embedded.isNotEmpty) {
        for (var i = embedded.length - 1; i >= 0; i--) {
          final hopTag = '$tag-detour-$i';
          final subHop = embedded[i];
          final isIspFacing = isOutermostChain &&
              currentDialer == null &&
              i == embedded.length - 1;
          proxyChainHops.add(
            _buildProxyOutbound(
              subHop,
              settings,
              warnings,
              tag: hopTag,
              dialerProxy: currentDialer,
              bindInterface: isIspFacing ? outboundBindInterface : null,
              applyFragment: isIspFacing &&
                  (useFragment || subHop.hasProfileTlsFragment) &&
                  TlsTricksHelper.isTcpTlsFragmentable(
                    protocol: subHop.protocol,
                    transport: subHop.transport,
                    security: subHop.security,
                  ),
            ),
          );
          currentDialer = hopTag;
        }
      }
      return currentDialer;
    }

    String? entryTargetTag;
    if (entryHop != null) {
      final entryInnerDialer = buildWithDetours(
        entryHop,
        tag: 'chain-entry',
        baseDialerProxy: null,
        isOutermostChain: true,
      );
      proxyChainHops.add(
        _buildProxyOutbound(
          entryHop,
          settings,
          warnings,
          tag: 'chain-entry',
          dialerProxy: entryInnerDialer,
          bindInterface: entryInnerDialer == null ? outboundBindInterface : null,
          applyFragment: entryInnerDialer == null &&
              (useFragment || entryHop.hasProfileTlsFragment) &&
              TlsTricksHelper.isTcpTlsFragmentable(
                protocol: entryHop.protocol,
                transport: entryHop.transport,
                security: entryHop.security,
              ),
        ),
      );
      entryTargetTag = 'chain-entry';
    }

    final mainDialer = buildWithDetours(
      profile,
      tag: 'proxy',
      baseDialerProxy: entryTargetTag,
      isOutermostChain: entryHop == null,
    );

    // Xray uses outbounds[0] as default outbound: put chain-exit first when present.
    // Attach modern `streamSettings.finalmask.tcp` fragmentation to the outermost
    // TCP hop talking directly to the ISP (`chain-entry` / outermost detour / `proxy`).
    final mainOutbound = _buildProxyOutbound(
      profile,
      settings,
      warnings,
      tag: 'proxy',
      dialerProxy: mainDialer,
      bindInterface: mainDialer == null ? outboundBindInterface : null,
      applyFragment: mainDialer == null &&
          (useFragment || profile.hasProfileTlsFragment) &&
          TlsTricksHelper.isTcpTlsFragmentable(
            protocol: profile.protocol,
            transport: profile.transport,
            security: profile.security,
          ),
    );

    Map<String, dynamic>? exitOutbound;
    if (exitHop != null) {
      final exitDialer = buildWithDetours(
        exitHop,
        tag: 'chain-exit',
        baseDialerProxy: 'proxy',
        isOutermostChain: false,
      );
      exitOutbound = _buildProxyOutbound(
        exitHop,
        settings,
        warnings,
        tag: 'chain-exit',
        dialerProxy: exitDialer ?? 'proxy',
      );
    }

    final directDomainStrategy = switch (settings.effectiveDirectDnsStrategy) {
      'ipv4_only' => 'UseIPv4',
      'prefer_ipv4' => 'UseIPv4v6',
      'prefer_ipv6' => 'UseIPv6v4',
      'ipv6_only' => 'UseIPv6',
      _ => 'UseIPv4v6',
    };

    final outbounds = <Map<String, dynamic>>[
      ?exitOutbound,
      mainOutbound,
      ...proxyChainHops,
      if (plan.native)
        {
          'tag': 'dns-out',
          'protocol': 'dns',
          'settings': {'nonIPQuery': 'drop'},
        },
      if (!plan.native || lanBypass ||
          (settings.routingMode == RoutingMode.rule && !settings.killSwitch)) {
        'tag': 'direct',
        'protocol': 'freedom',
        'settings': <String, dynamic>{},
        'streamSettings': {
          'sockopt': {'domainStrategy': directDomainStrategy},
        },
      },
    ];

    final directParsed = DnsConfigCatalog.parse(settings.directDns);
    final remoteParsed = DnsConfigCatalog.parse(settings.remoteDns);
    final directUdpIp = directParsed == null
        ? DnsConfigCatalog.defaultDirectDns
        : (directParsed.scheme == DnsScheme.udp && directParsed.isIpLiteral
            ? directParsed.host
            : null);
    final directUdpCollidesWithRemote = !isTunBacked &&
        settings.routingMode != RoutingMode.direct &&
        directUdpIp != null &&
        remoteParsed != null &&
        remoteParsed.isIpLiteral &&
        directUdpIp == remoteParsed.host;
    final forceDirectTcpLocal = directUdpCollidesWithRemote ||
        (directParsed != null &&
            directParsed.scheme == DnsScheme.udp &&
            !directParsed.isIpLiteral);

    final routingRules = <Map<String, dynamic>>[
      {
        'type': 'field',
        'inboundTag': ['api-in'],
        'outboundTag': 'api',
      },
      if (plan.native) ...[
        // The resolver and server use numeric IPv4 addresses. No direct
        // bootstrap or fallback to the Windows resolver is necessary.
        {'inboundTag': ['dns-internal'], 'outboundTag': effectiveProxyTag},
        {'inboundTag': ['tun-in'], 'port': '53', 'outboundTag': 'dns-out'},
      ] else if (isTunBacked) ...[
        // Ensure Xray's own internal DNS queries (resolving the server's
        // hostname in TUN mode) ALWAYS exit directly and never loop back into
        // `outbounds[0]` (`proxy`), preventing bootstrap deadlocks.
        {
          'type': 'field',
          'inboundTag': ['dns-internal'],
          'outboundTag': 'direct',
        },
        // In TUN mode, sing-box TUN pre-core already executes 100% of routing,
        // FakeIP, App Split (`process_name`), Site Split, direct RU/LAN routes, QUIC
        // blocking, and Include-mode defaultDirect. Xray acts purely as the
        // outbound tunnel for traffic forwarded by pre-core so it never drops
        // Include-mode app traffic into `direct` or duplicates DNS/routing work.
        {
          'type': 'field',
          'inboundTag': ['socks-in'],
          'outboundTag': effectiveProxyTag,
        },
      ] else ...[
        // Route router-bound Direct UDP DNS queries straight to `direct` (when
        // directDnsIp != remoteDnsIp; if they collide, directDns uses tcp+local
        // to skip the routing table so remoteDns never leaks direct).
        if (settings.routingMode != RoutingMode.direct &&
            directUdpIp != null &&
            !forceDirectTcpLocal)
          {
            'type': 'field',
            'inboundTag': ['dns-internal'],
            'ip': [directUdpIp],
            'outboundTag': 'direct',
          },
        {
          'type': 'field',
          'inboundTag': ['dns-internal'],
          'outboundTag': settings.routingMode == RoutingMode.direct
              ? 'direct'
              : effectiveProxyTag,
        },
        if (settings.isDirectPortActive)
          {
            'type': 'field',
            'inboundTag': ['direct-in'],
            'outboundTag': 'direct',
          },
      ],
    ];

    final directDnsDomains = <String>[];
    final vpnDnsDomains = <String>[];

    if (!isTunBacked) {
      // Always resolve outbound proxy server hostnames via Direct DNS so Xray
      // never deadlocks trying to resolve its own server through remoteDns.
      void addServerDirectHost(ServerProfile hop) {
        final host = hop.address.trim();
        if (host.isNotEmpty && !DnsConfigCatalog.isIpLiteral(host)) {
          directDnsDomains.add('full:$host');
        }
        for (final sub in hop.detourChainProfiles) {
          addServerDirectHost(sub);
        }
      }

      addServerDirectHost(profile);
      if (entryHop != null) addServerDirectHost(entryHop);
      if (exitHop != null) addServerDirectHost(exitHop);

      // Keep NTP (UDP:123) and Windows NCSI connectivity probes direct unless
      // strict Kill Switch is enabled.
      if (!settings.killSwitch && !plan.native && settings.routingMode == RoutingMode.rule) {
        routingRules.add({
          'type': 'field',
          'network': 'udp',
          'port': '123',
          'outboundTag': 'direct',
        });
        final sysDomains = DnsConfigCatalog.fakeIpSystemBypassSuffixes
            .map((d) => 'domain:$d')
            .toList();
        directDnsDomains.addAll(sysDomains);
        routingRules.add({
          'type': 'field',
          'domain': sysDomains,
          'outboundTag': 'direct',
        });
      }

      if (settings.blockQuicMode == BlockQuicMode.always) {
        routingRules.add({
          'type': 'field',
          'protocol': ['quic'],
          'outboundTag': 'block',
        });
        routingRules.add({
          'type': 'field',
          'network': 'udp',
          'port': '443',
          'outboundTag': 'block',
        });
      }

      if (plan.native && settings.routingMode == RoutingMode.rule &&
          settings.splitTunnelMode != SplitTunnelMode.disabled &&
          settings.splitTunnelApps.isNotEmpty) {
        routingRules.add({
          'process': _processNames(settings.splitTunnelApps),
          'outboundTag': settings.splitTunnelMode == SplitTunnelMode.include
              ? effectiveProxyTag : 'direct',
        });
      }

      // Partition Site Split Tunneling entries.
      final siteDomains = <String>[];
      final siteCidrs = <String>[];
      for (final raw in settings.siteSplitEntries) {
        final norm = RoutingRule.normalizeSiteEntry(raw);
        if (norm.isEmpty) continue;
        if (RoutingRule.isIpOrCidr(norm)) {
          siteCidrs.add(RoutingRule.normalizeIpCidr(norm));
        } else {
          siteDomains.add('domain:$norm');
        }
      }

      if (settings.routingMode == RoutingMode.rule &&
          settings.siteSplitMode != SplitTunnelMode.disabled) {
        final siteTarget = settings.siteSplitMode == SplitTunnelMode.exclude
            ? 'direct'
            : effectiveProxyTag;
        if (siteDomains.isNotEmpty) {
          routingRules.add({
            'type': 'field',
            'domain': siteDomains,
            'outboundTag': siteTarget,
          });
          if (settings.siteSplitMode == SplitTunnelMode.exclude) {
            directDnsDomains.addAll(siteDomains);
          } else {
            vpnDnsDomains.addAll(siteDomains);
          }
        }
        if (siteCidrs.isNotEmpty) {
          routingRules.add({
            'type': 'field',
            'ip': siteCidrs,
            'outboundTag': siteTarget,
          });
        }
      }

      final hasLanInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.lan);
      final hasRuInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ru);
      final hasAdsInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ads);

      if (!hasLanInList && settings.bypassLan) {
        routingRules.add({
          'type': 'field',
          'ip': BuiltInRuleKeys.lanCidrs,
          'outboundTag': 'direct',
        });
      }

      if (settings.routingMode != RoutingMode.direct) {
        if (!hasAdsInList && settings.blockAds) {
          routingRules.add({
            'type': 'field',
            'domain': ruleSets.hasXrayGeoAssets
                ? ['geosite:category-ads-all']
                : _basicAdDomains,
            'outboundTag': 'block',
          });
        }

        for (final rule in rules.where((r) => r.enabled)) {
          if (rule.builtInKey == BuiltInRuleKeys.lan) {
            routingRules.add({
              'type': 'field',
              'ip': BuiltInRuleKeys.lanCidrs,
              'outboundTag': 'direct',
            });
            continue;
          }
          if (rule.builtInKey == BuiltInRuleKeys.ru) {
            final ruDomains = [
              if (ruleSets.hasXrayGeoAssets) 'geosite:category-ru',
              'domain:ru',
              'domain:su',
              'domain:xn--p1ai',
            ];
            directDnsDomains.addAll(ruDomains);
            routingRules.add({
              'type': 'field',
              'domain': ruDomains,
              'outboundTag': 'direct',
            });
            if (ruleSets.hasXrayGeoAssets) {
              routingRules.add({
                'type': 'field',
                'ip': ['geoip:ru'],
                'outboundTag': 'direct',
              });
            }
            continue;
          }
          if (rule.builtInKey == BuiltInRuleKeys.microsoft) {
            final msDomains = BuiltInRuleKeys.microsoftDomainSuffixes
                .map((d) => 'domain:$d')
                .toList();
            directDnsDomains.addAll(msDomains);
            routingRules.add({
              'type': 'field',
              'domain': msDomains,
              'outboundTag': 'direct',
            });
            continue;
          }
          if (rule.builtInKey == BuiltInRuleKeys.ads) {
            routingRules.add({
              'type': 'field',
              'domain': ruleSets.hasXrayGeoAssets
                  ? ['geosite:category-ads-all']
                  : _basicAdDomains,
              'outboundTag': 'block',
            });
            continue;
          }

          final mapped = _mapRule(rule, proxyOutboundTag: effectiveProxyTag);
          if (mapped != null) routingRules.add(mapped);
          if (rule.action == RoutingAction.direct ||
              rule.action == RoutingAction.proxy) {
            final targetDnsList = rule.action == RoutingAction.direct
                ? directDnsDomains
                : vpnDnsDomains;
            for (final v in rule.effectivePatterns) {
              if (rule.matchType == RuleMatchType.domainSuffix) {
                targetDnsList.add('domain:$v');
              } else if (rule.matchType == RuleMatchType.domainKeyword) {
                targetDnsList.add('keyword:$v');
              }
            }
          }
        }

        if (!hasRuInList && settings.bypassRu) {
          final ruDomains = [
            if (ruleSets.hasXrayGeoAssets) 'geosite:category-ru',
            'domain:ru',
            'domain:su',
            'domain:xn--p1ai',
          ];
          directDnsDomains.addAll(ruDomains);
          routingRules.add({
            'type': 'field',
            'domain': ruDomains,
            'outboundTag': 'direct',
          });
          if (ruleSets.hasXrayGeoAssets) {
            routingRules.add({
              'type': 'field',
              'ip': ['geoip:ru'],
              'outboundTag': 'direct',
            });
          }
        }
      }
    }

    final defaultDirect = !isTunBacked &&
        (settings.routingMode == RoutingMode.direct ||
            (settings.routingMode == RoutingMode.rule &&
                settings.hasIncludeSplitTunnel));

    if (plan.native) {
      routingRules.add({
        'inboundTag': ['tun-in', if (settings.isLocalProxyActive) ...['socks-in', 'http-in']],
        'outboundTag': defaultDirect ? 'direct' : effectiveProxyTag,
      });
    } else if (defaultDirect) {
      routingRules.add({
        'type': 'field',
        'network': 'tcp,udp',
        'outboundTag': 'direct',
      });
    }

    // Only attach a sink when a rule uses it. A freedom outbound can
    // resolve blocked domains, and is forbidden by the strict service scope.
    if (routingRules.any((rule) => rule['outboundTag'] == 'block')) {
      outbounds.add({
        'tag': 'block',
        'protocol': 'blackhole',
        'settings': {
          'response': {'type': 'http'},
        },
      });
    }

    final directDnsEntry = _normalizeXrayDns(
      settings.directDns,
      preferLocal: true,
      forceUdpToTcpLocal: forceDirectTcpLocal,
      warnings: warnings,
    );
    final directQueryStrategy = switch (settings.effectiveDirectDnsStrategy) {
      'ipv4_only' => 'UseIPv4',
      'ipv6_only' => 'UseIPv6',
      _ => 'UseIP',
    };

    final List<dynamic> dnsServers;
    final String effectiveQueryStrategy;

    if (plan.native) {
      // Only compiled rules determine whether payload inspection is needed,
      // including built-in lists, QUIC blocks and suspended exceptions.
      final payload = routingRules.any((r) =>
          r.containsKey('domain') || r.containsKey('protocol'));
      if (!settings.sniffingEnabled && (payload || fake)) {
        throw UnsupportedError('Xray TUN: traffic inspection is disabled');
      }
      // HTTP and SOCKS supply their own destinations, never synthetic TUN IPs.
      for (final inbound in inbounds.skip(1)) {
        if (inbound['tag'] == 'api-in') continue;
        if (!payload) inbound.remove('sniffing');
      }
      if (fake || payload) {
        inbounds.first['sniffing'] = {
          'enabled': true,
          'destOverride': [
            if (fake) 'fakedns',
            if (payload) ...['http', 'tls', 'quic'],
          ],
          if (!payload) 'metadataOnly': true,
          'routeOnly': !fake,
        };
      }
      final servers = {
        _normalizeXrayDns(settings.remoteDns),
        if (native.backupDns.isNotEmpty) _normalizeXrayDns(native.backupDns),
      };
      final timeout = native.timeoutMs > 0 ? native.timeoutMs :
          servers.length > 1 ? 1600 : 0;
      final domains = <String>{
        'full:${XrayTunProbe.target(settings.connectionTestUrl).host}',
        if (native.backupProbe.isNotEmpty)
          'full:${XrayTunProbe.target(native.backupProbe).host}',
        for (final d in DnsConfigCatalog.fakeIpStunBypassDomains) 'full:$d',
        for (final d in native.realDomains) 'domain:$d',
      };
      dnsServers = [
        for (final upstream in servers)
          if (fake || timeout > 0)
            {
              'address': upstream,
              if (timeout > 0) 'timeoutMs': timeout,
              if (fake) 'domains': domains.toList(),
              if (fake) 'skipFallback': true,
            }
          else upstream,
        if (fake) 'fakedns',
      ];
      effectiveQueryStrategy = !dual ? 'UseIPv4' : switch (settings.effectiveRemoteDnsStrategy) {
        'ipv4_only' => 'UseIPv4',
        'ipv6_only' => 'UseIPv6',
        _ => 'UseIP',
      };
    } else if (isTunBacked) {
      // In TUN mode, Xray only needs direct DNS to resolve its own outbound
      // proxy server hostname(s); sing-box pre-core handles all user DNS/FakeIP.
      dnsServers = <dynamic>[
        directDnsEntry,
        if (directParsed?.needsBootstrapResolver ?? false) 'localhost',
      ];
      effectiveQueryStrategy = directQueryStrategy;
    } else {
      final remoteDnsEntry = _normalizeXrayDns(
        settings.remoteDns,
        preferLocal: false,
        warnings: warnings,
      );
      final needsBootstrap = (remoteParsed?.needsBootstrapResolver ?? false) ||
          (directParsed?.needsBootstrapResolver ?? false);

      final remoteQueryStrategy = switch (settings.effectiveRemoteDnsStrategy) {
        'ipv4_only' => 'UseIPv4',
        'ipv6_only' => 'UseIPv6',
        _ => 'UseIP',
      };

      final uniqueDirectDnsDomains = directDnsDomains.toSet().toList();
      final uniqueVpnDnsDomains = vpnDnsDomains.toSet().toList();

      dnsServers = <dynamic>[
        if (defaultDirect) ...[
          directDnsEntry,
          if (uniqueVpnDnsDomains.isNotEmpty)
            {
              'address': remoteDnsEntry,
              'domains': uniqueVpnDnsDomains,
              'queryStrategy': remoteQueryStrategy,
            },
        ] else ...[
          remoteDnsEntry,
          if (uniqueDirectDnsDomains.isNotEmpty)
            {
              'address': directDnsEntry,
              'domains': uniqueDirectDnsDomains,
              'queryStrategy': directQueryStrategy,
            },
        ],
        if (needsBootstrap) 'localhost',
      ];
      effectiveQueryStrategy =
          defaultDirect ? directQueryStrategy : remoteQueryStrategy;
    }

    final config = <String, dynamic>{
      'log': settings.verboseCoreLogs
          ? {
              'access': '',
              'error': '',
              'loglevel': 'info',
              'dnsLog': true,
            }
          : {
              'access': 'none',
              'error': '',
              'loglevel': 'warning',
              'dnsLog': false,
            },
      'stats': <String, dynamic>{},
      'api': {
        'tag': 'api',
        'services': ['StatsService'],
      },
      'policy': {
        'levels': {
          '0': {
            'statsUserUplink': true,
            'statsUserDownlink': true,
          },
        },
        'system': {
          'statsInboundUplink': true,
          'statsInboundDownlink': true,
          'statsOutboundUplink': true,
          'statsOutboundDownlink': true,
        },
      },
      if (fake) 'fakedns': [
        {'ipPool': '198.18.0.0/15', 'poolSize': 32768},
        if (dual) {'ipPool': 'fd74:726f:7301::/96', 'poolSize': 32768},
      ],
      'dns': {
        if (plan.native) 'disableFallbackIfMatch': true,
        if (plan.native && native.parallelDns && native.backupDns.isNotEmpty)
          'enableParallelQuery': true,
        'tag': 'dns-internal',
        'servers': dnsServers,
        'queryStrategy': effectiveQueryStrategy,
      },
      'inbounds': inbounds,
      'outbounds': outbounds,
      'routing': {
        'domainStrategy': !isTunBacked && settings.resolveDestination
            ? (plan.native ? 'IPOnDemand' : 'IPIfNonMatch')
            : 'AsIs',
        'rules': routingRules,
      },
    };

    const encoder = JsonEncoder.withIndent('  ');
    return ConfigBuildResult(
      coreType: VpnCoreType.xray,
      configContent: encoder.convert(config),
      fileExtension: 'json',
      warnings: warnings,
    );
  }

  String _normalizeXrayDns(
    String raw, {
    bool preferLocal = false,
    bool forceUdpToTcpLocal = false,
    List<String>? warnings,
  }) {
    final parsed = DnsConfigCatalog.parse(raw);
    if (parsed == null) {
      return forceUdpToTcpLocal
          ? 'tcp+local://${DnsConfigCatalog.defaultDirectDns}:53'
          : DnsConfigCatalog.defaultDirectDns;
    }
    final hostPart =
        parsed.host.contains(':') ? '[${parsed.host}]' : parsed.host;
    final portSuffix = parsed.hasExplicitPort ? ':${parsed.port}' : '';

    switch (parsed.scheme) {
      case DnsScheme.local:
        return 'localhost';
      case DnsScheme.dhcp:
        warnings?.add(
          'Xray-core в режиме System Proxy не поддерживает dhcp:// — используется системный DNS (localhost).',
        );
        return 'localhost';
      case DnsScheme.https:
      case DnsScheme.h3:
        final scheme = preferLocal ? 'https+local' : 'https';
        return '$scheme://$hostPart$portSuffix${parsed.path}';
      case DnsScheme.quic:
        final scheme = preferLocal ? 'quic+local' : 'quic';
        return '$scheme://$hostPart$portSuffix';
      case DnsScheme.tcp:
        final scheme = preferLocal ? 'tcp+local' : 'tcp';
        return '$scheme://$hostPart:${parsed.port ?? 53}';
      case DnsScheme.tls:
        warnings?.add(
          'Xray-core не поддерживает tls:// (DoT) напрямую — адрес «${parsed.normalized}» адаптирован в DoH.',
        );
        final scheme = preferLocal ? 'https+local' : 'https';
        return '$scheme://$hostPart/dns-query';
      case DnsScheme.udp:
        if (forceUdpToTcpLocal) {
          return 'tcp+local://$hostPart:${parsed.port ?? 53}';
        }
        return parsed.host;
    }
  }

  Map<String, dynamic> _buildProxyOutbound(
    ServerProfile p,
    AppSettings settings,
    List<String> warnings, {
    required String tag,
    String? dialerProxy,
    String? bindInterface,
    bool applyFragment = false,
  }) {
    final effectiveBindIf = (dialerProxy == null &&
            bindInterface != null &&
            bindInterface.isNotEmpty &&
            !InboundsHelper.isLoopbackHost(p.address))
        ? bindInterface
        : null;
    if (p.protocol == VpnProtocol.wireguard) {
      final extra = p.extraParams;
      final rawAddr = extra['address']?.toString() ?? '10.8.0.2/32';
      final addresses = rawAddr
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
      final hostPart = p.address.contains(':') ? '[${p.address}]' : p.address;

      return {
        'tag': tag,
        'protocol': 'wireguard',
        'settings': {
          'secretKey': p.uuidOrPassword,
          'address': addresses.isEmpty ? ['10.8.0.2/32'] : addresses,
          'peers': [
            {
              'publicKey': p.publicKey,
              if (psk.isNotEmpty) 'preSharedKey': psk,
              'allowedIPs': ['0.0.0.0/0', '::/0'],
              'endpoint': '$hostPart:${p.port}',
              if (keepalive > 0) 'keepAlive': keepalive,
            },
          ],
          'mtu': mtu,
          'reserved': ?reserved,
        },
        if ((dialerProxy != null && dialerProxy.isNotEmpty) ||
            effectiveBindIf != null)
          'streamSettings': {
            'sockopt': {
              if (dialerProxy != null && dialerProxy.isNotEmpty)
                'dialerProxy': dialerProxy,
              'interface': ?effectiveBindIf,
            },
          },
      };
    }

    final streamSettings = _buildStreamSettings(
      p,
      settings,
      dialerProxy: dialerProxy,
      bindInterface: effectiveBindIf,
      applyFragment: applyFragment,
    );
    final profMux = p.profileMultiplex;
    final muxEnabledForNode = p.flow.isEmpty &&
        (profMux != null ? profMux['enabled'] != false : settings.muxEnabled);
    final muxConcurrency =
        (profMux?['max_connections'] as num?)?.toInt().clamp(1, 128) ?? 8;
    // Modern Xray rejects the old single-element vnext/servers wrappers.
    // Keep the previous encoding for older installations, including probes.
    final legacyMux = muxEnabledForNode
        ? {'enabled': true, 'concurrency': muxConcurrency}
        : {'enabled': false};
    final modern = settings.connectionMode == ConnectionMode.tun &&
        (tunPlan?.native ?? settings.xrayTunMode == XrayTunMode.native) ||
        XrayTunPlan.supportedVersion(versionText);

    Map<String, dynamic> endpoint(
      String protocol, {
      Map<String, dynamic> fields = const {},
      Map<String, dynamic> user = const {},
    }) {
      final useVnext = protocol == 'vless' || protocol == 'vmess';
      final server = {'address': p.address, 'port': p.port, ...fields};
      return {
        'tag': tag,
        'protocol': protocol,
        'settings': modern
            ? {
                ...server,
                ...user,
                if (useVnext && muxEnabledForNode)
                  'multiplex': {'maxInnerConns': muxConcurrency},
              }
            : {
                (useVnext ? 'vnext' : 'servers'): [
                  {
                    ...server,
                    if (user.isNotEmpty) 'users': [user],
                  },
                ],
              },
        if (protocol != 'socks')
          'streamSettings': streamSettings
        else if (dialerProxy != null && dialerProxy.isNotEmpty)
          'streamSettings': {
            'sockopt': {'dialerProxy': dialerProxy},
          },
        if (!modern && (useVnext || protocol == 'trojan')) 'mux': legacyMux,
      };
    }

    switch (p.protocol) {
      case VpnProtocol.vless:
        // The udp443 suffix is client-side only. Preserve the server's
        // Vision flow, unless the user explicitly blocks QUIC.
        // Xray negotiates XUDP itself. Do not mix Vision with multiplex.
        const vision = 'xtls-rprx-vision';
        final effectiveFlow = p.flow == vision || p.flow == '$vision-udp443'
            ? settings.blockQuicMode == BlockQuicMode.always ? vision : '$vision-udp443'
            : p.flow;
        return endpoint('vless', user: {
          'id': p.uuidOrPassword,
          'encryption': p.encryption.isEmpty ? 'none' : p.encryption,
          if (effectiveFlow.isNotEmpty) 'flow': effectiveFlow,
        });

      case VpnProtocol.vmess:
        return endpoint('vmess', user: {
          'id': p.uuidOrPassword,
          'security': p.encryption.isEmpty ? 'auto' : p.encryption,
          if (!modern) 'alterId': (p.extraParams['alterId'] as num?)?.toInt() ?? 0,
        });

      case VpnProtocol.trojan:
        return endpoint('trojan', fields: {'password': p.uuidOrPassword});

      case VpnProtocol.shadowsocks:
        return endpoint('shadowsocks', fields: {
          'method': p.ssMethod, 'password': p.uuidOrPassword,
        });

      case VpnProtocol.socks:
      case VpnProtocol.http:
        final user = p.extraParams['username']?.toString() ?? '';
        return endpoint(p.protocol == VpnProtocol.socks ? 'socks' : 'http',
            user: user.isEmpty ? const {} : {'user': user, 'pass': p.uuidOrPassword});

      case VpnProtocol.hysteria2:
      case VpnProtocol.tuic:
      case VpnProtocol.wireguard:
      case VpnProtocol.amneziaWg:
      case VpnProtocol.ssh:
      case VpnProtocol.raw:
        throw UnsupportedError(
          'Протокол ${p.protocol.label} не поддерживается нативным генератором Xray-core.',
        );
    }
  }

  Map<String, dynamic> _buildStreamSettings(
    ServerProfile p,
    AppSettings settings, {
    String? dialerProxy,
    String? bindInterface,
    bool applyFragment = false,
  }) {
    if (p.transport == TransportType.quic ||
        p.transport == TransportType.http) {
      throw UnsupportedError(
        'Транспорт ${p.transport.label} удалён в Xray-core v25/v26 — используйте sing-box.',
      );
    }
    final utlsDisabled = p.utlsExplicitlyDisabled;
    final fp = utlsDisabled
        ? ''
        : (p.fingerprint.isNotEmpty ? p.fingerprint : settings.utlsFingerprint);
    final network = switch (p.transport) {
      TransportType.tcp => 'raw',
      TransportType.ws => 'ws',
      TransportType.grpc => 'grpc',
      TransportType.xhttp => 'xhttp',
      TransportType.httpUpgrade => 'httpupgrade',
      TransportType.http => 'raw',
      TransportType.udp => 'raw',
      TransportType.quic => 'raw',
    };

    final stream = <String, dynamic>{
      'network': network,
      'security': switch (p.security) {
        SecurityType.tls => 'tls',
        SecurityType.reality => 'reality',
        SecurityType.none || SecurityType.vlessEncryption => 'none',
      },
    };

    final rawSni = p.sni.isNotEmpty ? p.sni : p.address;
    final wantsMixedSni = settings.tlsMixedSniCase || p.hasProfileMixedSniCase;

    if (p.security == SecurityType.tls) {
      final effectiveSni = wantsMixedSni
          ? TlsTricksHelper.randomizeSniCase(rawSni)
          : rawSni;
      final customEch = p.extraParams['echConfig']?.toString().trim() ?? '';
      final echQueryDomain =
          p.extraParams['echQueryDomain']?.toString().trim() ?? '';
      final echConfigList = customEch.isNotEmpty
          ? customEch
          : (settings.tlsEchEnabled
              ? _formatXrayEchConfigList(
                  settings.directDns,
                  queryDomain: echQueryDomain.isNotEmpty
                      ? echQueryDomain
                      : rawSni,
                )
              : null);
      stream['tlsSettings'] = {
        'serverName': effectiveSni,
        'allowInsecure': p.allowInsecure,
        if (!utlsDisabled && fp.isNotEmpty) 'fingerprint': fp,
        if (p.alpn.isNotEmpty) 'alpn': p.alpn,
        'echConfigList': ?echConfigList,
      };
    } else if (p.security == SecurityType.reality) {
      stream['realitySettings'] = {
        'serverName': rawSni,
        'fingerprint': fp.isEmpty ? 'chrome' : fp,
        'publicKey': p.publicKey,
        'shortId': p.shortId,
        if (p.spiderX.isNotEmpty) 'spiderX': p.spiderX,
      };
    }

    Map<String, String> customHeadersWithoutHost() {
      final res = <String, String>{};
      final raw = p.extraParams['headers'];
      if (raw is Map) {
        for (final e in raw.entries) {
          final k = e.key.toString().trim();
          final v = e.value?.toString() ?? '';
          if (k.isEmpty || v.isEmpty || k.toLowerCase() == 'host') continue;
          res[k] = v;
        }
      }
      return res;
    }

    switch (p.transport) {
      case TransportType.ws:
        var wsPath = p.path.isEmpty ? '/' : p.path;
        final maxEd = (p.extraParams['maxEarlyData'] as num?)?.toInt() ?? 0;
        if (maxEd > 0 && !wsPath.contains('ed=')) {
          wsPath = '$wsPath${wsPath.contains('?') ? '&' : '?'}ed=$maxEd';
        }
        final wsHeaders = customHeadersWithoutHost();
        stream['wsSettings'] = {
          'path': wsPath,
          if (p.host.isNotEmpty) 'host': p.host,
          if (wsHeaders.isNotEmpty) 'headers': wsHeaders,
        };
      case TransportType.grpc:
        final idleRaw = p.extraParams['grpcIdleTimeout']?.toString().trim() ?? '';
        final idleSec = int.tryParse(idleRaw.replaceAll(RegExp(r'[^0-9]'), ''));
        final pws = p.extraParams['grpcPermitWithoutStream'] == true;
        stream['grpcSettings'] = {
          'serviceName': p.serviceName,
          if (idleSec != null && idleSec >= 10) 'idle_timeout': idleSec,
          if (pws) 'permit_without_stream': true,
        };
      case TransportType.xhttp:
        final xhttp = <String, dynamic>{
          'mode': p.xhttpMode.isEmpty ? 'auto' : p.xhttpMode,
          'path': p.path.isEmpty ? '/' : p.path,
          if (p.host.isNotEmpty) 'host': p.host,
        };
        final extraRaw = p.extraParams['xhttpExtra'];
        if (extraRaw is Map<String, dynamic> && extraRaw.isNotEmpty) {
          xhttp['extra'] = extraRaw;
        } else if (extraRaw is String && extraRaw.trim().isNotEmpty) {
          try {
            final parsed = jsonDecode(extraRaw);
            if (parsed is Map<String, dynamic>) {
              xhttp['extra'] = parsed;
            }
          } catch (_) {}
        }
        stream['xhttpSettings'] = xhttp;
      case TransportType.httpUpgrade:
        final huHeaders = customHeadersWithoutHost();
        stream['httpupgradeSettings'] = {
          'path': p.path.isEmpty ? '/' : p.path,
          if (p.host.isNotEmpty) 'host': p.host,
          if (huHeaders.isNotEmpty) 'headers': huHeaders,
        };
      case TransportType.tcp:
      case TransportType.http:
      case TransportType.quic:
      case TransportType.udp:
        break;
    }

    if (applyFragment) {
      final pt = p.profileTlsTricks;
      final rawPackets = pt?['fragmentPackets']?.toString().trim() ?? '';
      final packets = rawPackets.isNotEmpty
          ? (rawPackets == 'tlshello' ? 'tlshello' : rawPackets)
          : settings.tlsFragmentPackets.id;
      final rawLen = pt?['fragmentLength']?.toString().trim() ?? '';
      final rawDelay = pt?['fragmentInterval']?.toString().trim() ?? '';
      final fragLen = TlsTricksHelper.sanitizeRange(
        rawLen.isNotEmpty ? rawLen : settings.tlsFragmentLength,
        fallback: TlsTricksHelper.defaultFragmentLength,
        minAllowed: TlsTricksHelper.minFragmentLength,
        maxAllowed: TlsTricksHelper.maxFragmentLength,
      );
      final fragDelay = TlsTricksHelper.sanitizeRange(
        rawDelay.isNotEmpty ? rawDelay : settings.tlsFragmentInterval,
        fallback: TlsTricksHelper.defaultFragmentInterval,
        minAllowed: TlsTricksHelper.minFragmentInterval,
        maxAllowed: TlsTricksHelper.maxFragmentInterval,
      );
      stream['finalmask'] = {
        'tcp': [
          {
            'type': 'fragment',
            'settings': {
              'packets': packets,
              'length': fragLen,
              'delay': fragDelay,
            },
          },
        ],
      };
    }

    final sockopt = <String, dynamic>{
      if (dialerProxy != null && dialerProxy.isNotEmpty)
        'dialerProxy': dialerProxy,
      if (bindInterface != null && bindInterface.isNotEmpty)
        'interface': bindInterface,
      if (applyFragment) 'tcpNoDelay': true,
    };
    if (sockopt.isNotEmpty) {
      stream['sockopt'] = sockopt;
    }

    return stream;
  }

  /// Formats an Xray `tlsSettings.echConfigList` DNS-query string in Xray-core
  /// v25/v26 `<domain>+<resolver>` syntax (e.g.
  /// `cloudflare-ech.com+https://1.1.1.1/dns-query` or
  /// `cdn.example.com+udp://77.88.8.8`).
  ///
  /// Never emits `+local` inside the resolver scheme (`https+local://` /
  /// `tcp+local://`) because Xray splits `echConfigList` on `+` into
  /// `<domain>` and `<resolver>`.
  static String _formatXrayEchConfigList(
    String directDns, {
    String? queryDomain,
  }) {
    final domain = _resolveEchQueryDomain(queryDomain);
    final parsed = DnsConfigCatalog.parse(directDns);
    if (parsed == null) return '$domain+https://1.1.1.1/dns-query';
    final hostPart =
        parsed.host.contains(':') ? '[${parsed.host}]' : parsed.host;
    final portSuffix = parsed.hasExplicitPort ? ':${parsed.port}' : '';
    final resolver = switch (parsed.scheme) {
      DnsScheme.https || DnsScheme.h3 =>
        'https://$hostPart$portSuffix${parsed.path}',
      DnsScheme.udp =>
        'udp://$hostPart${parsed.hasExplicitPort ? ':${parsed.port}' : ''}',
      DnsScheme.tcp => 'tcp://$hostPart:${parsed.port ?? 53}',
      DnsScheme.quic ||
      DnsScheme.tls ||
      DnsScheme.local ||
      DnsScheme.dhcp =>
        'https://1.1.1.1/dns-query',
    };
    return '$domain+$resolver';
  }

  static String _resolveEchQueryDomain(String? rawDomain) {
    final candidate = (rawDomain ?? '').trim().toLowerCase();
    if (candidate.isEmpty ||
        candidate.contains('+') ||
        candidate.contains(RegExp(r'\s'))) {
      return 'cloudflare-ech.com';
    }
    final stripped = candidate.startsWith('[') && candidate.endsWith(']')
        ? candidate.substring(1, candidate.length - 1)
        : candidate;
    if (InternetAddress.tryParse(stripped) != null) {
      return 'cloudflare-ech.com';
    }
    return candidate;
  }

  static List<String> _processNames(List<String> values) {
    final names = <String>{};
    for (final raw in values) {
      if (RoutingRule.isProcessPath(raw)) {
        final path = RoutingRule.processPattern(raw);
        if (path.isEmpty) throw const FormatException('Xray: invalid process path');
        names.add(path);
        continue;
      }
      final name = RoutingRule.processBasename(raw)
          .replaceFirst(RegExp(r'\.exe$', caseSensitive: false), '');
      if (name.isEmpty) continue;
      names.add(name);
      names.add(name.toLowerCase());
    }
    return names.toList();
  }

  Map<String, dynamic>? _mapRule(
    RoutingRule rule, {
    required String proxyOutboundTag,
  }) {
    final values = rule.effectivePatterns;
    if (values.isEmpty) return null;

    final outboundTag = switch (rule.action) {
      RoutingAction.proxy => proxyOutboundTag,
      RoutingAction.direct => 'direct',
      RoutingAction.block => 'block',
    };

    switch (rule.matchType) {
      case RuleMatchType.domainSuffix:
        return {
          'type': 'field',
          'domain': values.map((v) => 'domain:$v').toList(),
          'outboundTag': outboundTag,
        };
      case RuleMatchType.domainKeyword:
        return {
          'type': 'field',
          'domain': values.map((v) => 'keyword:$v').toList(),
          'outboundTag': outboundTag,
        };
      case RuleMatchType.ipCidr:
        return {
          'type': 'field',
          'ip': values.map(RoutingRule.normalizeIpCidr).toList(),
          'outboundTag': outboundTag,
        };
      case RuleMatchType.processName:
        return {'process': _processNames(values), 'outboundTag': outboundTag};
      case RuleMatchType.ruleSetUrl:
        return null;
    }
  }
}
