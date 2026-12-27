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

/// Generates isolated, modern Mihomo (Clash.Meta v1.19+) YAML configurations.
/// Supports VLESS (+ Reality, Vision, WS/gRPC), VMess, Trojan, Shadowsocks,
/// Hysteria2, TUIC, TUN mode, Clash API telemetry (`external-controller`),
/// Split Tunneling (`PROCESS-NAME`), sanitized YAML rules, and zero silent direct leaks.
class MihomoConfigBuilder implements CoreConfigBuilder {
  const MihomoConfigBuilder();

  static const _basicAdDomains = BuiltInRuleKeys.basicAdDomains;

  @override
  VpnCoreType get coreType => VpnCoreType.mihomo;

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
        coreType: VpnCoreType.mihomo,
        configContent: profile.rawConfig!,
        fileExtension: 'yaml',
      );
    }

    final warnings = <String>[];
    if (settings.tlsFragmentEnabled) {
      warnings.add(
        'Mihomo v1.19 не поддерживает нативную фрагментацию TLS — используйте режим ядра «Авто», Xray-core или sing-box.',
      );
    }
    final buf = StringBuffer();

    // Never emit `mode: global` (which bypasses PROXY group in favor of unselected GLOBAL).
    // Instead emulate global mode deterministically via `mode: rule` + `MATCH,PROXY`.
    final modeStr = settings.routingMode == RoutingMode.direct ? 'direct' : 'rule';
    final needsProcessMatch = settings.connectionMode == ConnectionMode.tun ||
        (settings.splitTunnelMode != SplitTunnelMode.disabled &&
            settings.splitTunnelApps.isNotEmpty) ||
        rules.any((r) => r.enabled && r.matchType == RuleMatchType.processName);

    final ipv6On = settings.ipv6Mode != Ipv6Mode.disable &&
        settings.effectiveRemoteDnsStrategy != 'ipv4_only';
    final defaultDirect = settings.routingMode == RoutingMode.direct ||
        (settings.routingMode == RoutingMode.rule &&
            settings.hasIncludeSplitTunnel);

    buf.writeln('mode: $modeStr');
    buf.writeln('log-level: ${settings.verboseCoreLogs ? 'info' : 'warning'}');
    buf.writeln('ipv6: $ipv6On');
    buf.writeln('external-controller: 127.0.0.1:$controlPort');
    if (clashApiSecret != null && clashApiSecret.isNotEmpty) {
      buf.writeln('secret: ${yamlStr(clashApiSecret)}');
    }
    buf.writeln('external-controller-cors:');
    buf.writeln('  allow-private-network: false');
    buf.writeln('  allow-origins: []');
    buf.writeln('find-process-mode: ${needsProcessMatch ? 'strict' : 'off'}');
    buf.writeln('unified-delay: true');
    buf.writeln('tcp-concurrent: true');
    buf.writeln('profile:');
    buf.writeln('  store-selected: false');
    buf.writeln('  store-fake-ip: true');

    // Modern Mihomo per-listener inbounds (independent auth for local vs LAN
    // sharing, genuine close-in-TUN behavior, and native `proxy: DIRECT` port).
    final hasAnyListener = settings.isLocalProxyActive ||
        settings.lanSharingEnabled ||
        settings.isDirectPortActive;
    if (hasAnyListener) {
      final pwd = settings.effectiveProxyPassword;
      buf.writeln('listeners:');
      if (settings.isLocalProxyActive) {
        buf.writeln('  - name: mixed-in');
        buf.writeln('    type: mixed');
        buf.writeln('    port: ${settings.mixedPort}');
        buf.writeln('    listen: 127.0.0.1');
        buf.writeln('    udp: true');
        if (settings.requireLocalProxyAuth) {
          buf.writeln('    users:');
          buf.writeln(
            '      - username: ${yamlStr(InboundsHelper.defaultProxyUsername)}',
          );
          buf.writeln('        password: ${yamlStr(pwd)}');
        }
      }
      if (settings.lanSharingEnabled) {
        buf.writeln('  - name: lan-in');
        buf.writeln('    type: mixed');
        buf.writeln('    port: ${settings.lanSharingPort}');
        buf.writeln('    listen: 0.0.0.0');
        buf.writeln('    udp: true');
        buf.writeln('    users:');
        buf.writeln(
          '      - username: ${yamlStr(InboundsHelper.defaultProxyUsername)}',
        );
        buf.writeln('        password: ${yamlStr(pwd)}');
      }
      if (settings.isDirectPortActive) {
        buf.writeln('  - name: direct-in');
        buf.writeln('    type: mixed');
        buf.writeln('    port: ${settings.directPort}');
        buf.writeln('    listen: 127.0.0.1');
        buf.writeln('    udp: true');
        buf.writeln('    proxy: DIRECT');
        if (settings.requireLocalProxyAuth) {
          buf.writeln('    users:');
          buf.writeln(
            '      - username: ${yamlStr(InboundsHelper.defaultProxyUsername)}',
          );
          buf.writeln('        password: ${yamlStr(pwd)}');
        }
      }
    }
    buf.writeln();

    // Partition Site Split Tunneling entries once for DNS + Rules.
    final siteDomains = <String>[];
    final siteCidrs = <String>[];
    for (final raw in settings.siteSplitEntries) {
      final norm = RoutingRule.normalizeSiteEntry(raw);
      if (norm.isEmpty) continue;
      if (RoutingRule.isIpOrCidr(norm)) {
        siteCidrs.add(RoutingRule.normalizeIpCidr(norm));
      } else {
        siteDomains.add(norm);
      }
    }

    // DNS block (with inverted default DNS when Include split mode is active,
    // `respect-rules: true` + explicit `#PROXY`/`#DIRECT` routing to prevent
    // direct DNS leaks, dedicated proxy-server-nameserver, and FakeIP filters).
    final useFakeIp = settings.dnsMode == DnsMode.fakeIp &&
        settings.connectionMode == ConnectionMode.tun;
    final remoteDnsVal = _formatMihomoDns(
      settings.remoteDns,
      fallback: DnsConfigCatalog.defaultRemoteDns,
    );
    final directDnsVal = _formatMihomoDns(
      settings.directDns,
      fallback: DnsConfigCatalog.defaultDirectDns,
    );
    final directDnsDirectVal = _withMihomoDnsProxy(directDnsVal, 'DIRECT');
    final remoteDnsProxyVal = settings.routingMode == RoutingMode.direct
        ? directDnsDirectVal
        : _withMihomoDnsProxy(remoteDnsVal, 'PROXY');

    final bootParsed = DnsConfigCatalog.parse(settings.bootstrapDns);
    final directParsed = DnsConfigCatalog.parse(settings.directDns);
    final bootDnsVal = (bootParsed != null && bootParsed.isIpLiteral)
        ? bootParsed.host
        : (directParsed != null && directParsed.isIpLiteral)
            ? directParsed.host
            : DnsConfigCatalog.defaultDirectDns;

    final nsPolicy = <String, String>{};
    final fakeIpFilters = <String>{...DnsConfigCatalog.mihomoFakeIpFilter};
    final lanMatch =
        rules.where((r) => r.builtInKey == BuiltInRuleKeys.lan).firstOrNull;
    final lanBypassOn = lanMatch != null ? lanMatch.enabled : settings.bypassLan;

    // Always route LAN & Windows NCSI/NTP domains via direct DNS (unless
    // strict Kill Switch forbids it) even when FakeIP is turned off.
    if (lanBypassOn && (!settings.killSwitch || settings.killSwitchAllowLan)) {
      for (final suffix in DnsConfigCatalog.fakeIpLanBypassSuffixes) {
        final clean = suffix.startsWith('.') ? suffix.substring(1) : suffix;
        if (clean.isNotEmpty) nsPolicy['+.$clean'] = directDnsDirectVal;
      }
    }
    if (!settings.killSwitch && settings.routingMode == RoutingMode.rule) {
      for (final d in DnsConfigCatalog.fakeIpSystemBypassSuffixes) {
        nsPolicy['+.$d'] = directDnsDirectVal;
      }
    }

    if (settings.routingMode != RoutingMode.direct) {
      if (defaultDirect) {
        if (settings.siteSplitMode == SplitTunnelMode.include) {
          for (final d in siteDomains) {
            nsPolicy['+.$d'] = remoteDnsProxyVal;
          }
        }
        for (final r in rules.where(
          (r) =>
              r.enabled &&
              !r.isBuiltIn &&
              r.action == RoutingAction.proxy &&
              r.matchType == RuleMatchType.domainSuffix,
        )) {
          for (final d in r.effectivePatterns) {
            final clean = d.startsWith('.') ? d.substring(1) : d;
            if (clean.isNotEmpty) nsPolicy['+.$clean'] = remoteDnsProxyVal;
          }
        }
      } else {
        if (settings.siteSplitMode == SplitTunnelMode.exclude) {
          for (final d in siteDomains) {
            nsPolicy['+.$d'] = directDnsDirectVal;
            fakeIpFilters.add('+.$d');
          }
        }
        for (final r in rules.where(
          (r) =>
              r.enabled &&
              !r.isBuiltIn &&
              r.action == RoutingAction.direct &&
              r.matchType == RuleMatchType.domainSuffix,
        )) {
          for (final d in r.effectivePatterns) {
            final clean = d.startsWith('.') ? d.substring(1) : d;
            if (clean.isNotEmpty) {
              nsPolicy['+.$clean'] = directDnsDirectVal;
              fakeIpFilters.add('+.$clean');
            }
          }
        }
        final ruMatch =
            rules.where((r) => r.builtInKey == BuiltInRuleKeys.ru).firstOrNull;
        if (ruMatch != null ? ruMatch.enabled : settings.bypassRu) {
          nsPolicy['+.ru'] = directDnsDirectVal;
          nsPolicy['+.su'] = directDnsDirectVal;
          nsPolicy['+.xn--p1ai'] = directDnsDirectVal;
          fakeIpFilters.addAll(['+.ru', '+.su', '+.xn--p1ai']);
        }
        final msMatch = rules
            .where((r) => r.builtInKey == BuiltInRuleKeys.microsoft)
            .firstOrNull;
        if (msMatch != null && msMatch.enabled) {
          for (final d in BuiltInRuleKeys.microsoftDomainSuffixes) {
            nsPolicy['+.$d'] = directDnsDirectVal;
            fakeIpFilters.add('+.$d');
          }
        }
      }
    }

    buf.writeln('dns:');
    buf.writeln('  enable: true');
    buf.writeln('  ipv6: $ipv6On');
    buf.writeln('  respect-rules: true');
    buf.writeln('  enhanced-mode: ${useFakeIp ? 'fake-ip' : 'redir-host'}');
    if (useFakeIp) {
      buf.writeln('  fake-ip-range: 198.18.0.1/16');
      if (ipv6On) {
        buf.writeln('  fake-ip-range6: fdfe:dcba:9876::1/64');
      }
      buf.writeln('  fake-ip-filter:');
      for (final f in fakeIpFilters) {
        buf.writeln('    - ${yamlStr(f)}');
      }
    }
    buf.writeln('  default-nameserver:');
    buf.writeln('    - ${yamlStr(bootDnsVal)}');
    buf.writeln('  proxy-server-nameserver:');
    buf.writeln('    - ${yamlStr(directDnsVal)}');
    buf.writeln('  nameserver:');
    buf.writeln(
      '    - ${yamlStr(defaultDirect ? directDnsDirectVal : remoteDnsProxyVal)}',
    );
    buf.writeln('  direct-nameserver:');
    buf.writeln('    - ${yamlStr(directDnsVal)}');
    if (nsPolicy.isNotEmpty) {
      buf.writeln('  nameserver-policy:');
      for (final entry in nsPolicy.entries) {
        buf.writeln('    ${yamlStr(entry.key)}: ${yamlStr(entry.value)}');
      }
    }
    buf.writeln();

    // Sniffer block: recover real domain names for FakeIP / pure-IP / TUN traffic
    // so domain-based routing rules match accurately across HTTP, TLS, and QUIC.
    buf.writeln('sniffer:');
    buf.writeln('  enable: true');
    buf.writeln('  force-dns-mapping: true');
    buf.writeln('  parse-pure-ip: true');
    buf.writeln('  override-destination: true');
    buf.writeln('  sniff:');
    buf.writeln('    HTTP:');
    buf.writeln('      ports: [80, 8080-8880]');
    buf.writeln('      override-destination: true');
    buf.writeln('    TLS:');
    buf.writeln('      ports: [443, 8443]');
    buf.writeln('    QUIC:');
    buf.writeln('      ports: [443, 8443]');
    buf.writeln();

    // TUN block
    if (settings.connectionMode == ConnectionMode.tun) {
      final stack = settings.tunStack.id;
      final shouldExcludeLan =
          lanBypassOn && (!settings.killSwitch || settings.killSwitchAllowLan);
      buf.writeln('tun:');
      buf.writeln('  enable: true');
      buf.writeln('  stack: $stack');
      buf.writeln('  device: tros-tun');
      buf.writeln('  mtu: ${settings.tunMtu}');
      buf.writeln('  auto-route: true');
      buf.writeln('  auto-detect-interface: true');
      buf.writeln('  strict-route: ${settings.strictRoute}');
      if (shouldExcludeLan) {
        buf.writeln('  route-exclude-address:');
        for (final cidr in const [
          '10.0.0.0/8',
          '172.16.0.0/15',
          '172.18.0.0/16',
          '172.20.0.0/14',
          '172.24.0.0/13',
          '192.168.0.0/16',
          '169.254.0.0/16',
          '224.0.0.0/4',
          '255.255.255.255/32',
        ]) {
          buf.writeln('    - $cidr');
        }
        if (ipv6On) {
          buf.writeln('    - fe80::/10');
          buf.writeln('    - ff00::/8');
        }
      }
      buf.writeln('  dns-hijack:');
      buf.writeln('    - any:53');
      buf.writeln('    - tcp://any:53');
      buf.writeln();
    }

    // Proxies block (single-node OR multi-node Auto Select pool + 2-hop/3-hop chain)
    final entryHop = chain?.entryHop;
    final exitHop = chain?.exitHop;
    final candidateTags = <String>[];
    final tagById = <String, String>{};
    var useMultiNode = false;

    buf.writeln('proxies:');
    if (entryHop != null) {
      writeProxyEntry(
        buf,
        entryHop,
        settings,
        warnings,
        name: 'tros-entry',
        bindInterface: outboundBindInterface,
      );
    }

    if (autoSelectPool != null && autoSelectPool.isMultiNode) {
      final poolBuf = StringBuffer();
      for (var i = 0; i < autoSelectPool.candidates.length; i++) {
        final cand = autoSelectPool.candidates[i];
        final tag = AutoSelectPool.nodeTagForIndex(i);
        final itemBuf = StringBuffer();
        try {
          writeProxyEntry(
            itemBuf,
            cand,
            settings,
            warnings,
            name: tag,
            dialerProxy: entryHop != null ? 'tros-entry' : null,
            bindInterface: entryHop == null ? outboundBindInterface : null,
          );
          poolBuf.write(itemBuf.toString());
          candidateTags.add(tag);
          tagById[cand.id] = tag;
        } on UnsupportedError catch (e) {
          warnings.add('Узел «${cand.name}» пропущен в автовыборе: ${e.message}');
        }
      }
      if (candidateTags.length >= 2) {
        buf.write(poolBuf.toString());
        useMultiNode = true;
      }
    }

    if (!useMultiNode) {
      writeProxyEntry(
        buf,
        profile,
        settings,
        warnings,
        name: 'tros-node',
        dialerProxy: entryHop != null ? 'tros-entry' : null,
        bindInterface: entryHop == null ? outboundBindInterface : null,
      );
    }

    if (exitHop != null) {
      writeProxyEntry(
        buf,
        exitHop,
        settings,
        warnings,
        name: 'tros-exit',
        dialerProxy:
            useMultiNode ? AutoSelectPool.mihomoSelectorTag : 'tros-node',
      );
    }
    buf.writeln();

    // Proxy groups
    buf.writeln('proxy-groups:');
    if (useMultiNode && autoSelectPool != null) {
      final spreadTags = autoSelectPool.usesSpreadGroup
          ? autoSelectPool.spreadMemberIds
              .map((id) => tagById[id])
              .whereType<String>()
              .toList()
          : const <String>[];
      final hasSpread = spreadTags.length >= 2;
      if (hasSpread) {
        final testUrl = settings.connectionTestUrl.trim().isNotEmpty
            ? settings.connectionTestUrl.trim()
            : AppSettings.defaultConnectionTestUrl;
        final intervalSec =
            (settings.effectiveAutoSelectIntervalMinutes * 60).clamp(60, 7200);
        buf.writeln('  - name: ${AutoSelectPool.mihomoSpreadGroupTag}');
        buf.writeln('    type: load-balance');
        buf.writeln('    strategy: consistent-hashing');
        buf.writeln('    url: ${yamlStr(testUrl)}');
        buf.writeln('    interval: $intervalSec');
        buf.writeln('    proxies:');
        for (final t in spreadTags) {
          buf.writeln('      - $t');
        }
      }

      // Order AUTO-POOL so Mihomo selects the desired initial member by default.
      final initialTag = tagById[autoSelectPool.initialProfileId];
      final orderedTags = <String>[
        if (hasSpread) AutoSelectPool.mihomoSpreadGroupTag,
        if (!hasSpread && initialTag != null) initialTag,
        for (final t in candidateTags)
          if (hasSpread || t != initialTag) t,
      ];
      buf.writeln('  - name: ${AutoSelectPool.mihomoSelectorTag}');
      buf.writeln('    type: select');
      buf.writeln('    proxies:');
      for (final t in orderedTags) {
        buf.writeln('      - $t');
      }

      final topTarget =
          exitHop != null ? 'tros-exit' : AutoSelectPool.mihomoSelectorTag;
      buf.writeln('  - name: PROXY');
      buf.writeln('    type: select');
      buf.writeln('    proxies:');
      buf.writeln('      - $topTarget');
      if (settings.routingMode == RoutingMode.rule && !settings.killSwitch) {
        buf.writeln('      - DIRECT');
      }
    } else {
      final effectiveNodeName = exitHop != null ? 'tros-exit' : 'tros-node';
      buf.writeln('  - name: PROXY');
      buf.writeln('    type: select');
      buf.writeln('    proxies:');
      buf.writeln('      - $effectiveNodeName');
      if (settings.routingMode == RoutingMode.rule && !settings.killSwitch) {
        buf.writeln('      - DIRECT');
      }
    }
    buf.writeln();

    // Rules (strict hierarchy: Core anti-loop -> Block QUIC -> App Split ->
    // Site Split -> Ordered rules list -> MATCH final)
    final noResolveFlag = settings.resolveDestination ? '' : ',no-resolve';

    buf.writeln('rules:');
    if (needsProcessMatch) {
      buf.writeln('  - PROCESS-NAME,mihomo.exe,DIRECT');
      if (settings.routingMode == RoutingMode.rule && !settings.killSwitch) {
        buf.writeln('  - PROCESS-NAME,sing-box.exe,DIRECT');
        buf.writeln('  - PROCESS-NAME,xray.exe,DIRECT');
      }
      buf.writeln('  - PROCESS-NAME,tros-service.exe,DIRECT');
    }

    if (settings.blockQuicMode == BlockQuicMode.always) {
      buf.writeln('  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT');
    }

    if (!settings.killSwitch && settings.routingMode == RoutingMode.rule) {
      buf.writeln('  - AND,((NETWORK,UDP),(DST-PORT,123)),DIRECT');
      for (final d in DnsConfigCatalog.fakeIpSystemBypassSuffixes) {
        final clean = _cleanRuleToken(d);
        if (clean.isNotEmpty) {
          buf.writeln('  - DOMAIN-SUFFIX,$clean,DIRECT');
        }
      }
    }

    // Priority 1 (User): App Split Tunneling by normalized process_name.
    if (settings.routingMode == RoutingMode.rule &&
        settings.splitTunnelMode != SplitTunnelMode.disabled &&
        settings.splitTunnelApps.isNotEmpty) {
      final target =
          settings.splitTunnelMode == SplitTunnelMode.exclude ? 'DIRECT' : 'PROXY';
      for (final rawExe in settings.splitTunnelApps) {
        final exe = _cleanRuleToken(RoutingRule.normalizeProcessName(rawExe));
        if (exe.isNotEmpty) {
          buf.writeln('  - ${yamlStr('PROCESS-NAME,$exe,$target')}');
        }
      }
    }

    // Priority 2 (User): Site Split Tunneling (domains + IP/CIDR).
    if (settings.routingMode == RoutingMode.rule &&
        settings.siteSplitMode != SplitTunnelMode.disabled) {
      final target =
          settings.siteSplitMode == SplitTunnelMode.exclude ? 'DIRECT' : 'PROXY';
      for (final d in siteDomains) {
        final clean = _cleanRuleToken(d);
        if (clean.isNotEmpty) {
          buf.writeln('  - ${yamlStr('DOMAIN-SUFFIX,$clean,$target')}');
        }
      }
      for (final cidr in siteCidrs) {
        final clean = _cleanRuleToken(cidr);
        if (clean.isEmpty) continue;
        final ruleType = clean.contains(':') ? 'IP-CIDR6' : 'IP-CIDR';
        buf.writeln('  - ${yamlStr('$ruleType,$clean,$target$noResolveFlag')}');
      }
    }

    final hasLanInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.lan);
    final hasRuInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ru);
    final hasAdsInList = rules.any((r) => r.builtInKey == BuiltInRuleKeys.ads);

    void writeLanRules() {
      for (final cidr in BuiltInRuleKeys.lanCidrs) {
        final ruleType = cidr.contains(':') ? 'IP-CIDR6' : 'IP-CIDR';
        buf.writeln('  - $ruleType,$cidr,DIRECT,no-resolve');
      }
    }

    if (!hasLanInList && settings.bypassLan) {
      writeLanRules();
    }

    if (settings.routingMode != RoutingMode.direct) {
      if (!hasAdsInList && settings.blockAds) {
        for (final ad in _basicAdDomains) {
          buf.writeln('  - DOMAIN-SUFFIX,$ad,REJECT');
        }
      }

      for (final rule in rules.where((r) => r.enabled)) {
        if (rule.builtInKey == BuiltInRuleKeys.lan) {
          writeLanRules();
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.ru) {
          buf.writeln('  - DOMAIN-SUFFIX,ru,DIRECT');
          buf.writeln('  - DOMAIN-SUFFIX,su,DIRECT');
          buf.writeln('  - DOMAIN-SUFFIX,xn--p1ai,DIRECT');
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.microsoft) {
          for (final d in BuiltInRuleKeys.microsoftDomainSuffixes) {
            buf.writeln('  - DOMAIN-SUFFIX,$d,DIRECT');
          }
          continue;
        }
        if (rule.builtInKey == BuiltInRuleKeys.ads) {
          for (final ad in _basicAdDomains) {
            buf.writeln('  - DOMAIN-SUFFIX,$ad,REJECT');
          }
          continue;
        }

        final action = switch (rule.action) {
          RoutingAction.proxy => 'PROXY',
          RoutingAction.direct => 'DIRECT',
          RoutingAction.block => 'REJECT',
        };
        for (final rawVal in rule.effectivePatterns) {
          final val = _cleanRuleToken(rawVal);
          if (val.isEmpty) continue;
          switch (rule.matchType) {
            case RuleMatchType.domainSuffix:
              final clean = val.startsWith('.') ? val.substring(1) : val;
              if (clean.isNotEmpty) {
                buf.writeln('  - ${yamlStr('DOMAIN-SUFFIX,$clean,$action')}');
              }
            case RuleMatchType.domainKeyword:
              buf.writeln('  - ${yamlStr('DOMAIN-KEYWORD,$val,$action')}');
            case RuleMatchType.ipCidr:
              final norm = _cleanRuleToken(RoutingRule.normalizeIpCidr(val));
              if (norm.isNotEmpty) {
                final ruleType = norm.contains(':') ? 'IP-CIDR6' : 'IP-CIDR';
                buf.writeln(
                  '  - ${yamlStr('$ruleType,$norm,$action$noResolveFlag')}',
                );
              }
            case RuleMatchType.processName:
              final proc = _cleanRuleToken(RoutingRule.normalizeProcessName(val));
              if (proc.isNotEmpty) {
                buf.writeln('  - ${yamlStr('PROCESS-NAME,$proc,$action')}');
              }
            case RuleMatchType.ruleSetUrl:
              break;
          }
        }
      }

      if (!hasRuInList && settings.bypassRu) {
        buf.writeln('  - DOMAIN-SUFFIX,ru,DIRECT');
        buf.writeln('  - DOMAIN-SUFFIX,su,DIRECT');
        buf.writeln('  - DOMAIN-SUFFIX,xn--p1ai,DIRECT');
      }
    }

    final finalTarget = defaultDirect ? 'DIRECT' : 'PROXY';
    buf.writeln('  - MATCH,$finalTarget');

    return ConfigBuildResult(
      coreType: VpnCoreType.mihomo,
      configContent: buf.toString(),
      fileExtension: 'yaml',
      warnings: warnings,
    );
  }

  /// Exposed for reuse by batch URL-test (`RealDelayService`).
  static void writeProxyEntry(
    StringBuffer buf,
    ServerProfile p,
    AppSettings settings,
    List<String> warnings, {
    required String name,
    String? dialerProxy,
    String? bindInterface,
  }) {
    // Emit embedded Hiddify `detourChain` hops outward-in before this proxy.
    final embeddedDetours = p.detourChainProfiles;
    String? effectiveDialer = dialerProxy;
    if (embeddedDetours.isNotEmpty) {
      for (var i = embeddedDetours.length - 1; i >= 0; i--) {
        final hopName = '$name-detour-$i';
        final isOutermost = effectiveDialer == null && i == embeddedDetours.length - 1;
        writeProxyEntry(
          buf,
          embeddedDetours[i],
          settings,
          warnings,
          name: hopName,
          dialerProxy: effectiveDialer,
          bindInterface: isOutermost ? bindInterface : null,
        );
        effectiveDialer = hopName;
      }
    }

    final utlsDisabled = p.utlsExplicitlyDisabled;
    final fp = utlsDisabled
        ? ''
        : (p.fingerprint.isNotEmpty ? p.fingerprint : settings.utlsFingerprint);
    final rawSni = p.sni.isNotEmpty ? p.sni : p.address;
    final isPlainTls = p.security == SecurityType.tls ||
        p.protocol == VpnProtocol.hysteria2 ||
        p.protocol == VpnProtocol.tuic;
    final wantsMixedSni = settings.tlsMixedSniCase || p.hasProfileMixedSniCase;
    final sni = (isPlainTls && wantsMixedSni)
        ? TlsTricksHelper.randomizeSniCase(rawSni)
        : rawSni;
    final echEnabled = isPlainTls && settings.tlsEchEnabled;
    final customEch = p.extraParams['echConfig']?.toString().trim() ?? '';
    final profMux = p.profileMultiplex;
    final smuxEnabled = p.flow.isEmpty &&
        (profMux != null ? profMux['enabled'] != false : settings.muxEnabled);

    void writeEchIfNeeded() {
      if (!echEnabled && customEch.isEmpty) return;
      buf.writeln('    ech-opts:');
      buf.writeln('      enable: true');
      if (customEch.isNotEmpty) {
        buf.writeln('      config: ${yamlStr(customEch)}');
      }
    }

    void writeSmuxIfNeeded() {
      if (!smuxEnabled) return;
      const allowedSmuxProtocols = {'smux', 'yamux', 'h2mux'};
      final rawProto =
          (profMux?['protocol'] ?? 'h2mux').toString().trim().toLowerCase();
      final proto =
          allowedSmuxProtocols.contains(rawProto) ? rawProto : 'h2mux';
      final maxConn = (profMux?['max_connections'] as num?)?.toInt() ?? 4;
      final minStreams = (profMux?['min_streams'] as num?)?.toInt();
      final maxStreams = (profMux?['max_streams'] as num?)?.toInt();
      final padding = profMux?['padding'] is bool ? profMux!['padding'] as bool : true;
      buf.writeln('    smux:');
      buf.writeln('      enabled: true');
      buf.writeln('      protocol: ${yamlStr(proto)}');
      buf.writeln('      max-connections: $maxConn');
      if (minStreams != null) buf.writeln('      min-streams: $minStreams');
      if (maxStreams != null) buf.writeln('      max-streams: $maxStreams');
      buf.writeln('      padding: $padding');
      if (profMux?['brutal'] is Map) {
        final b = Map<String, dynamic>.from(profMux!['brutal'] as Map);
        if (b['enabled'] == true) {
          buf.writeln('      brutal-opts:');
          buf.writeln('        enabled: true');
          if (b['up_mbps'] is num) {
            buf.writeln('        up: ${(b['up_mbps'] as num).toInt()}');
          }
          if (b['down_mbps'] is num) {
            buf.writeln('        down: ${(b['down_mbps'] as num).toInt()}');
          }
        }
      }
    }

    buf.writeln('  - name: ${yamlStr(name)}');
    switch (p.protocol) {
      case VpnProtocol.vless:
        buf.writeln('    type: vless');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        buf.writeln('    uuid: ${yamlStr(p.uuidOrPassword)}');
        buf.writeln('    udp: true');
        if (p.flow.isNotEmpty) buf.writeln('    flow: ${yamlStr(p.flow)}');
        _writeCommonTlsAndTransport(buf, p, sni: sni, fp: fp);
        writeEchIfNeeded();
        writeSmuxIfNeeded();

      case VpnProtocol.vmess:
        buf.writeln('    type: vmess');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        buf.writeln('    uuid: ${yamlStr(p.uuidOrPassword)}');
        buf.writeln('    alterId: ${(p.extraParams['alterId'] as num?)?.toInt() ?? 0}');
        buf.writeln('    cipher: ${yamlStr(p.encryption.isEmpty ? 'auto' : p.encryption)}');
        buf.writeln('    udp: true');
        _writeCommonTlsAndTransport(buf, p, sni: sni, fp: fp);
        writeEchIfNeeded();
        writeSmuxIfNeeded();

      case VpnProtocol.trojan:
        buf.writeln('    type: trojan');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        buf.writeln('    password: ${yamlStr(p.uuidOrPassword)}');
        buf.writeln('    udp: true');
        buf.writeln('    sni: ${yamlStr(sni)}');
        if (p.allowInsecure) buf.writeln('    skip-cert-verify: true');
        if (fp.isNotEmpty) buf.writeln('    client-fingerprint: ${yamlStr(fp)}');
        _writeTransportOnly(buf, p);
        writeEchIfNeeded();
        writeSmuxIfNeeded();

      case VpnProtocol.shadowsocks:
        buf.writeln('    type: ss');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        buf.writeln('    cipher: ${yamlStr(p.ssMethod)}');
        buf.writeln('    password: ${yamlStr(p.uuidOrPassword)}');
        buf.writeln('    udp: true');
        writeSmuxIfNeeded();

      case VpnProtocol.hysteria2:
        buf.writeln('    type: hysteria2');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        buf.writeln('    password: ${yamlStr(p.uuidOrPassword)}');
        buf.writeln('    sni: ${yamlStr(sni)}');
        if (p.allowInsecure) buf.writeln('    skip-cert-verify: true');
        final obfs = p.extraParams['obfs']?.toString();
        final obfsPw = p.extraParams['obfsPassword']?.toString();
        if (obfs != null && obfs.isNotEmpty) {
          buf.writeln('    obfs: ${yamlStr(obfs)}');
          if (obfsPw != null && obfsPw.isNotEmpty) {
            buf.writeln('    obfs-password: ${yamlStr(obfsPw)}');
          }
        }
        writeEchIfNeeded();

      case VpnProtocol.tuic:
        buf.writeln('    type: tuic');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        buf.writeln('    uuid: ${yamlStr(p.uuidOrPassword)}');
        buf.writeln('    password: ${yamlStr(p.extraParams['password']?.toString() ?? '')}');
        buf.writeln('    sni: ${yamlStr(sni)}');
        buf.writeln('    congestion-controller: ${yamlStr(p.extraParams['congestionControl']?.toString() ?? 'bbr')}');
        buf.writeln('    udp-relay-mode: ${yamlStr(p.extraParams['udpRelayMode']?.toString() ?? 'native')}');
        if (p.allowInsecure) buf.writeln('    skip-cert-verify: true');
        writeEchIfNeeded();

      case VpnProtocol.wireguard:
        final extra = p.extraParams;
        final rawAddr = extra['address']?.toString() ?? '10.8.0.2/32';
        final addrs = rawAddr
            .split(',')
            .map((e) => e.trim().split('/').first.trim())
            .where((e) => e.isNotEmpty)
            .toList();
        final ipv4 = addrs.where((a) => !a.contains(':')).firstOrNull ?? '172.16.0.2';
        final ipv6 = addrs.where((a) => a.contains(':')).firstOrNull;
        final mtu = (extra['mtu'] as num?)?.toInt() ?? 1280;
        final psk = extra['presharedKey']?.toString() ?? '';
        final rawReserved = extra['reserved'];
        final reserved = rawReserved is List && rawReserved.length == 3
            ? rawReserved.map((e) => (e as num).toInt().clamp(0, 255)).toList()
            : null;
        buf.writeln('    type: wireguard');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        buf.writeln('    ip: ${yamlStr(ipv4)}');
        if (ipv6 != null && ipv6.isNotEmpty) {
          buf.writeln('    ipv6: ${yamlStr(ipv6)}');
        }
        buf.writeln('    private-key: ${yamlStr(p.uuidOrPassword)}');
        buf.writeln('    public-key: ${yamlStr(p.publicKey)}');
        if (psk.isNotEmpty) buf.writeln('    pre-shared-key: ${yamlStr(psk)}');
        if (reserved != null) {
          buf.writeln('    reserved: [${reserved.join(', ')}]');
        }
        buf.writeln('    mtu: $mtu');
        buf.writeln('    udp: true');

      case VpnProtocol.socks:
        buf.writeln('    type: socks5');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        final socksUser = p.extraParams['username']?.toString() ?? '';
        if (socksUser.isNotEmpty) {
          buf.writeln('    username: ${yamlStr(socksUser)}');
        }
        if (p.uuidOrPassword.isNotEmpty) {
          buf.writeln('    password: ${yamlStr(p.uuidOrPassword)}');
        }
        buf.writeln('    udp: true');

      case VpnProtocol.http:
        buf.writeln('    type: http');
        buf.writeln('    server: ${yamlStr(p.address)}');
        buf.writeln('    port: ${p.port}');
        final httpUser = p.extraParams['username']?.toString() ?? '';
        if (httpUser.isNotEmpty) {
          buf.writeln('    username: ${yamlStr(httpUser)}');
        }
        if (p.uuidOrPassword.isNotEmpty) {
          buf.writeln('    password: ${yamlStr(p.uuidOrPassword)}');
        }
        if (p.security == SecurityType.tls) {
          buf.writeln('    tls: true');
          if (sni.isNotEmpty) buf.writeln('    sni: ${yamlStr(sni)}');
          if (p.allowInsecure) buf.writeln('    skip-cert-verify: true');
        }

      case VpnProtocol.amneziaWg:
      case VpnProtocol.ssh:
      case VpnProtocol.raw:
        throw UnsupportedError(
          'Протокол ${p.protocol.label} не поддерживается Mihomo-генератором.',
        );
    }

    if (effectiveDialer != null && effectiveDialer.isNotEmpty) {
      buf.writeln('    dialer-proxy: ${yamlStr(effectiveDialer)}');
    } else if (bindInterface != null &&
        bindInterface.isNotEmpty &&
        !InboundsHelper.isLoopbackHost(p.address)) {
      buf.writeln('    interface-name: ${yamlStr(bindInterface)}');
    }
  }

  static void _writeCommonTlsAndTransport(
    StringBuffer buf,
    ServerProfile p, {
    required String sni,
    required String fp,
  }) {
    final tlsOn = p.security == SecurityType.tls || p.security == SecurityType.reality;
    buf.writeln('    tls: $tlsOn');
    if (tlsOn) {
      buf.writeln('    servername: ${yamlStr(sni)}');
      if (p.allowInsecure) buf.writeln('    skip-cert-verify: true');
      if (fp.isNotEmpty) buf.writeln('    client-fingerprint: ${yamlStr(fp)}');
      if (p.security == SecurityType.reality) {
        buf.writeln('    reality-opts:');
        buf.writeln('      public-key: ${yamlStr(p.publicKey)}');
        if (p.shortId.isNotEmpty) {
          buf.writeln('      short-id: ${yamlStr(p.shortId)}');
        }
      }
    }
    _writeTransportOnly(buf, p);
  }

  static void _writeTransportOnly(StringBuffer buf, ServerProfile p) {
    switch (p.transport) {
      case TransportType.ws:
        buf.writeln('    network: ws');
        buf.writeln('    ws-opts:');
        buf.writeln('      path: ${yamlStr(p.path.isEmpty ? '/' : p.path)}');
        final wsHeaders = <String, String>{};
        if (p.extraParams['headers'] is Map) {
          for (final e in (p.extraParams['headers'] as Map).entries) {
            final k = e.key.toString().trim();
            final v = e.value?.toString() ?? '';
            if (k.isNotEmpty && v.isNotEmpty) wsHeaders[k] = v;
          }
        }
        if (p.host.isNotEmpty &&
            !wsHeaders.keys.any((k) => k.toLowerCase() == 'host')) {
          wsHeaders['Host'] = p.host;
        }
        if (wsHeaders.isNotEmpty) {
          final safeHeaders = <String, String>{};
          for (final entry in wsHeaders.entries) {
            final safeKey = _sanitizeHeaderKey(entry.key);
            if (safeKey.isEmpty) continue;
            safeHeaders[safeKey] = entry.value;
          }
          if (safeHeaders.isNotEmpty) {
            buf.writeln('      headers:');
            for (final entry in safeHeaders.entries) {
              buf.writeln(
                '        ${yamlStr(entry.key)}: ${yamlStr(entry.value)}',
              );
            }
          }
        }
        final maxEd = (p.extraParams['maxEarlyData'] as num?)?.toInt();
        final edHeader =
            p.extraParams['earlyDataHeaderName']?.toString().trim() ?? '';
        if (maxEd != null && maxEd > 0) {
          buf.writeln('      max-early-data: $maxEd');
        }
        if (edHeader.isNotEmpty) {
          buf.writeln('      early-data-header-name: ${yamlStr(edHeader)}');
        }
      case TransportType.grpc:
        buf.writeln('    network: grpc');
        buf.writeln('    grpc-opts:');
        buf.writeln('      grpc-service-name: ${yamlStr(p.serviceName)}');
      case TransportType.http:
        buf.writeln('    network: h2');
        buf.writeln('    h2-opts:');
        final rawHosts = p.extraParams['httpHosts'];
        final hosts = rawHosts is List && rawHosts.isNotEmpty
            ? rawHosts.map((e) => e.toString()).toList()
            : (p.host.isNotEmpty ? <String>[p.host] : const <String>[]);
        if (hosts.isNotEmpty) {
          buf.writeln('      host:');
          for (final h in hosts) {
            buf.writeln('        - ${yamlStr(h)}');
          }
        }
        buf.writeln('      path: ${yamlStr(p.path.isEmpty ? '/' : p.path)}');
      case TransportType.tcp:
      case TransportType.quic:
      case TransportType.udp:
        buf.writeln('    network: tcp');
      case TransportType.httpUpgrade:
      case TransportType.xhttp:
        throw UnsupportedError(
          'Транспорт ${p.transport.label} не поддерживается Mihomo-генератором.',
        );
    }
  }

  static final RegExp _yamlUnsafeCharsRe = RegExp(
    r'[\x00-\x08\x0A-\x1F\x7F\u0085\u2028\u2029]',
  );
  static final RegExp _headerKeyForbiddenRe = RegExp(
    r'[\r\n:\x00-\x1F\x7F\u0085\u2028\u2029]',
  );

  static String yamlStr(String value) {
    final clean = value.replaceAll(_yamlUnsafeCharsRe, '');
    final escaped = clean
        .replaceAll('\\', '\\\\')
        .replaceAll('"', '\\"')
        .replaceAll('\t', '\\t');
    return '"$escaped"';
  }

  /// Validates and sanitizes an HTTP header field-name for YAML mapping keys.
  /// Rejects keys containing line breaks, colons, or control characters so a
  /// malicious subscription can never inject YAML keys or smuggle HTTP headers.
  static String _sanitizeHeaderKey(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty || _headerKeyForbiddenRe.hasMatch(trimmed)) {
      return '';
    }
    return trimmed;
  }

  static String _withMihomoDnsProxy(String dnsVal, String proxyName) {
    if (dnsVal == 'system' || dnsVal.startsWith('dhcp://')) {
      return dnsVal;
    }
    final hashIdx = dnsVal.indexOf('#');
    if (hashIdx >= 0) {
      final base = dnsVal.substring(0, hashIdx);
      final params = dnsVal.substring(hashIdx + 1);
      if (params.isEmpty) return '$base#$proxyName';
      return '$base#$proxyName&$params';
    }
    return '$dnsVal#$proxyName';
  }

  static String _formatMihomoDns(String raw, {required String fallback}) {
    final parsed = DnsConfigCatalog.parse(raw);
    if (parsed == null) return fallback;
    final hostPart =
        parsed.host.contains(':') ? '[${parsed.host}]' : parsed.host;
    final portSuffix = parsed.hasExplicitPort ? ':${parsed.port}' : '';
    return switch (parsed.scheme) {
      DnsScheme.local => 'system',
      DnsScheme.dhcp => parsed.host.toLowerCase() == 'auto'
          ? 'system'
          : 'dhcp://${parsed.host}',
      DnsScheme.h3 => 'https://$hostPart$portSuffix${parsed.path}#h3=true',
      DnsScheme.https => 'https://$hostPart$portSuffix${parsed.path}',
      DnsScheme.tls => 'tls://$hostPart$portSuffix',
      DnsScheme.quic => 'quic://$hostPart$portSuffix',
      DnsScheme.tcp => 'tcp://$hostPart:${parsed.port ?? 53}',
      DnsScheme.udp =>
        parsed.hasExplicitPort ? '$hostPart:${parsed.port}' : parsed.host,
    };
  }

  static String _cleanRuleToken(String raw) {
    return raw
        .trim()
        .replaceAll(',', '')
        .replaceAll(_yamlUnsafeCharsRe, '')
        .replaceAll('\t', '');
  }
}
