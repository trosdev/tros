import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tros/data/services/auto_select_service.dart';
import 'package:tros/data/services/core_downloader_service.dart';
import 'package:tros/data/services/device_identity_service.dart';
import 'package:tros/data/services/diagnostic_report_sanitizer.dart';
import 'package:tros/data/services/dns_probe_service.dart';
import 'package:tros/data/services/ip_check_service.dart';
import 'package:tros/data/services/leak_check_service.dart';
import 'package:tros/data/services/local_crash_logger.dart';
import 'package:tros/data/services/protected_profile_codec.dart';
import 'package:tros/data/services/real_delay_service.dart';
import 'package:tros/data/services/routing_rules_codec.dart';
import 'package:tros/data/services/ruleset_service.dart';
import 'package:tros/data/services/speed_test_service.dart';
import 'package:tros/data/services/subscription_service.dart';
import 'package:tros/data/services/warp_service.dart';
import 'package:tros/data/storage/atomic_file_writer.dart';
import 'package:tros/data/storage/safe_zip_extractor.dart';
import 'package:tros/data/storage/tros_storage.dart';
import 'package:tros/data/storage/windows_dpapi.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/auto_select_config.dart';
import 'package:tros/domain/models/chain_config.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/domain/models/core_selection_engine.dart';
import 'package:tros/domain/models/dns_config.dart';
import 'package:tros/domain/models/inbounds_config.dart';
import 'package:tros/domain/models/log_entry.dart';
import 'package:tros/domain/models/routing_rule.dart';
import 'package:tros/domain/models/server_profile.dart';
import 'package:tros/domain/models/subscription.dart';
import 'package:tros/domain/models/tls_tricks_config.dart';
import 'package:tros/domain/models/vpn_core_type.dart';
import 'package:tros/domain/models/vpn_protocol.dart';
import 'package:tros/domain/parsers/uri_profile_parser.dart';
import 'package:tros/domain/parsers/uri_profile_serializer.dart';
import 'package:tros/engine/builders/amneziawg_config_builder.dart';
import 'package:tros/engine/builders/mihomo_config_builder.dart';
import 'package:tros/engine/builders/singbox_config_builder.dart';
import 'package:tros/engine/builders/singbox_tun_precore_builder.dart';
import 'package:tros/engine/builders/xray_config_builder.dart';
import 'package:tros/engine/contracts/clash_api_auth.dart';
import 'package:tros/engine/contracts/core_adapter.dart';
import 'package:tros/engine/orchestrator/core_orchestrator.dart';
import 'package:tros/engine/platform/windows/windows_service_client.dart';
import 'package:tros/engine/telemetry/core_telemetry_client.dart';
import 'package:tros/engine/telemetry/xray_grpc_stats_client.dart';

void main() {
  group('UriProfileParser & Serializer', () {
    test('parses VLESS Reality XHTTP (+ extra) and auto-selects Xray-core', () {
      const link =
          'vless://11111111-2222-3333-4444-555555555555@fra.example.net:443'
          '?type=xhttp&security=reality&pbk=PUBKEY123&sid=a1b2&sni=cdn.example.com'
          '&fp=firefox&path=%2Fxhttp&mode=auto&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D'
          '#DE%20Frankfurt%20XHTTP';

      final profile = UriProfileParser.parseSingle(link);
      expect(profile, isNotNull);
      expect(profile!.protocol, VpnProtocol.vless);
      expect(profile.transport, TransportType.xhttp);
      expect(profile.security, SecurityType.reality);
      expect(profile.sni, 'cdn.example.com');
      expect(profile.publicKey, 'PUBKEY123');
      expect(profile.shortId, 'a1b2');
      expect(profile.countryCode, 'DE');
      expect(profile.extraParams['xhttpExtra'], isA<Map<String, dynamic>>());
      expect(profile.resolveCore(VpnCoreType.auto), VpnCoreType.xray);
    });

    test('leaves fingerprint empty when omitted so global uTLS fingerprint works', () {
      const link =
          'vless://11111111-2222-3333-4444-555555555555@nl.example.net:443'
          '?type=tcp&security=tls&sni=nl.example.net#NL';
      final profile = UriProfileParser.parseSingle(link);
      expect(profile, isNotNull);
      expect(profile!.fingerprint, isEmpty);

      final built = const SingBoxConfigBuilder().build(
        profile: profile,
        settings: const AppSettings(utlsFingerprint: 'safari'),
        rules: const [],
        controlPort: 19090,
      );
      expect(built.configContent, contains('"fingerprint": "safari"'));
    });

    test('parses Hysteria2 and resolves sing-box', () {
      const link = 'hy2://secretpass@hel.example.net:8443?sni=hel.example.net&obfs=salamander&obfs-password=obfspw#FI%20Helsinki';
      final profile = UriProfileParser.parseSingle(link);
      expect(profile, isNotNull);
      expect(profile!.protocol, VpnProtocol.hysteria2);
      expect(profile.extraParams['obfs'], 'salamander');
      expect(profile.resolveCore(VpnCoreType.auto), VpnCoreType.singBox);
    });

    test('parses base64 batch subscription', () {
      const raw =
          'trojan://pass123@nl.example.net:443?sni=nl.example.net#NL%20Node\n'
          'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@us.example.net:8388#US%20SS';
      final encoded = base64Encode(utf8.encode(raw));
      final profiles = UriProfileParser.parseBatch(encoded);
      expect(profiles.length, 2);
      expect(profiles[0].protocol, VpnProtocol.trojan);
      expect(profiles[1].protocol, VpnProtocol.shadowsocks);
      expect(profiles[1].ssMethod, 'aes-256-gcm');
    });

    test('extracts countryCode from flag emoji and city names', () {
      final byEmoji = UriProfileParser.parseSingle(
        'vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#%F0%9F%87%AB%F0%9F%87%AE%20Node',
      );
      final byCity = UriProfileParser.parseSingle(
        'vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#Helsinki-Demo1-443',
      );
      expect(byEmoji?.countryCode, 'FI');
      expect(byCity?.countryCode, 'FI');
    });

    test('UriProfileSerializer round-trips VLESS, Hysteria2, Trojan, SS, and AmneziaWG', () {
      const inputs = [
        'vless://11111111-2222-3333-4444-555555555555@fra.example.net:443?type=xhttp&security=reality&pbk=PUBKEY123&sid=a1b2&sni=cdn.example.com&fp=firefox&path=%2Fxhttp&mode=auto#DE%20Frankfurt',
        'hy2://secretpass@hel.example.net:8443?sni=hel.example.net&obfs=salamander&obfs-password=obfspw#FI%20Helsinki',
        'trojan://pass123@nl.example.net:443?security=tls&sni=nl.example.net#NL%20Node',
        'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@us.example.net:8388#US%20SS',
        'awg://PRIVKEY123@198.51.100.40:51820?publicKey=PUBKEY456&address=10.66.0.2%2F32&Jc=5&Jmin=40&Jmax=70&H1=1001&I1=%3Cb+0xc7%3E#AWG%20Node',
      ];
      for (final raw in inputs) {
        final parsed = UriProfileParser.parseSingle(raw);
        expect(parsed, isNotNull, reason: 'Failed to parse $raw');
        final serialized = UriProfileSerializer.serialize(parsed!);
        expect(serialized, isNotNull, reason: 'Failed to serialize $raw');
        final reparsed = UriProfileParser.parseSingle(serialized!);
        expect(reparsed, isNotNull, reason: 'Failed to reparse $serialized');
        expect(reparsed!.protocol, parsed.protocol);
        expect(reparsed.address, parsed.address);
        expect(reparsed.port, parsed.port);
        expect(reparsed.uuidOrPassword, parsed.uuidOrPassword);
        expect(reparsed.transport, parsed.transport);
        expect(reparsed.security, parsed.security);
      }
    });
  });

  group('CoreCapabilities & Leak Prevention', () {
    test('rejects XHTTP on sing-box, Hysteria2/WireGuard/QUIC on Xray, WireGuard on Mihomo', () {
      expect(
        CoreCapabilities.check(
          core: VpnCoreType.singBox,
          protocol: VpnProtocol.vless,
          transport: TransportType.xhttp,
          security: SecurityType.reality,
        ).supported,
        isFalse,
      );
      expect(
        CoreCapabilities.check(
          core: VpnCoreType.xray,
          protocol: VpnProtocol.hysteria2,
          transport: TransportType.quic,
          security: SecurityType.tls,
        ).supported,
        isFalse,
      );
      expect(
        CoreCapabilities.check(
          core: VpnCoreType.xray,
          protocol: VpnProtocol.wireguard,
          transport: TransportType.udp,
          security: SecurityType.none,
        ).supported,
        isFalse,
      );
      expect(
        CoreCapabilities.check(
          core: VpnCoreType.mihomo,
          protocol: VpnProtocol.wireguard,
          transport: TransportType.udp,
          security: SecurityType.none,
        ).supported,
        isFalse,
      );
    });

    test('builders throw UnsupportedError for unsupported protocols instead of silently leaking to direct', () {
      final awgProfile = ServerProfile(
        id: 'awg1',
        name: 'AWG Test',
        protocol: VpnProtocol.amneziaWg,
        address: '198.51.100.55',
        port: 51820,
        uuidOrPassword: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        publicKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
        transport: TransportType.udp,
        security: SecurityType.none,
        createdAt: DateTime(2026),
      );

      expect(
        () => const XrayConfigBuilder().build(
          profile: awgProfile,
          settings: const AppSettings(),
          rules: const [],
          controlPort: 19091,
        ),
        throwsUnsupportedError,
      );
      expect(
        () => const MihomoConfigBuilder().build(
          profile: awgProfile,
          settings: const AppSettings(),
          rules: const [],
          controlPort: 19092,
        ),
        throwsUnsupportedError,
      );
      expect(
        () => const SingBoxConfigBuilder().build(
          profile: awgProfile,
          settings: const AppSettings(),
          rules: const [],
          controlPort: 19090,
        ),
        throwsUnsupportedError,
      );

      // Standard WireGuard builds a REAL WireGuard endpoint/outbound on sing-box, Xray, and Mihomo (NOT direct!)
      final wgProfile = awgProfile.copyWith(protocol: VpnProtocol.wireguard);
      final sbBuilt = const SingBoxConfigBuilder().build(
        profile: wgProfile,
        settings: const AppSettings(),
        rules: const [],
        controlPort: 19090,
      );
      final json = jsonDecode(sbBuilt.configContent) as Map<String, dynamic>;
      final endpoints = json['endpoints'] as List<dynamic>;
      expect(endpoints.length, 1);
      final ep = endpoints.first as Map<String, dynamic>;
      expect(ep['type'], 'wireguard');
      expect(ep['tag'], 'proxy');
    });

    test('locks Raw profiles strictly to their target core', () {
      final mismatch = CoreCapabilities.check(
        core: VpnCoreType.xray,
        protocol: VpnProtocol.raw,
        transport: TransportType.tcp,
        security: SecurityType.none,
        rawCoreType: VpnCoreType.singBox,
      );
      expect(mismatch.supported, isFalse);
    });
  });

  group('Isolated Config Builders', () {
    final profile = ServerProfile(
      id: 'p1',
      name: 'NL Test',
      protocol: VpnProtocol.vless,
      address: 'ams.example.net',
      port: 443,
      uuidOrPassword: '11111111-2222-3333-4444-555555555555',
      flow: 'xtls-rprx-vision',
      transport: TransportType.tcp,
      security: SecurityType.reality,
      sni: 'www.microsoft.com',
      publicKey: 'PUBKEY',
      shortId: 'abcd',
      createdAt: DateTime(2026),
    );

    const settings = AppSettings(
      connectionMode: ConnectionMode.tun,
      dnsMode: DnsMode.fakeIp,
      ipv6Mode: Ipv6Mode.enable,
      remoteDnsDomainStrategy: DnsDomainStrategy.auto,
      directDnsDomainStrategy: DnsDomainStrategy.auto,
      tlsFragmentEnabled: true,
      blockAds: true,
      bypassRu: true,
    );

    const rules = [
      RoutingRule(
        id: 'r1',
        matchType: RuleMatchType.domainSuffix,
        pattern: 'sberbank.ru',
        action: RoutingAction.direct,
      ),
      RoutingRule(
        id: 'r2',
        matchType: RuleMatchType.processName,
        pattern: 'steam.exe',
        action: RoutingAction.direct,
      ),
    ];

    test('SingBoxConfigBuilder emits typed DNS with dns_direct split, prefer_ipv6 & direct routing for tros-service', () {
      const builder = SingBoxConfigBuilder();
      final result = builder.build(
        profile: profile,
        settings: settings,
        rules: rules,
        controlPort: 19090,
      );
      final json = jsonDecode(result.configContent) as Map<String, dynamic>;
      final dns = json['dns'] as Map<String, dynamic>;
      expect(dns['strategy'], 'prefer_ipv6');
      expect(dns.containsKey('independent_cache'), isFalse);
      final dnsRules = dns['rules'] as List<dynamic>;
      expect(
        dnsRules.any((r) => (r as Map<String, dynamic>)['server'] == 'dns_direct'),
        isTrue,
      );
      final routeRules = (json['route'] as Map<String, dynamic>)['rules'] as List<dynamic>;
      expect(
        routeRules.any((r) {
          final procs = (r as Map<String, dynamic>)['process_name'];
          return procs is List && procs.contains('tros-service.exe');
        }),
        isTrue,
      );
    });

    test('SingBoxTunPreCoreBuilder honors custom rules, blockAds, remoteDns, and IPv6 FakeIP', () {
      final raw = SingBoxTunPreCoreBuilder.build(
        xraySocksPort: 20808,
        settings: settings.copyWith(remoteDns: 'https://dns.google/dns-query'),
        rules: rules,
        ruleSets: const RuleSetPaths(),
        preCoreControlPort: 19094,
      );
      final json = jsonDecode(raw) as Map<String, dynamic>;
      final dns = json['dns'] as Map<String, dynamic>;
      final servers = dns['servers'] as List<dynamic>;
      expect(
        servers.any((s) => (s as Map<String, dynamic>)['server'] == 'dns.google'),
        isTrue,
      );
      expect(
        servers.any((s) => (s as Map<String, dynamic>)['inet6_range'] == 'fc00::/18'),
        isTrue,
      );
      final routeRules = (json['route'] as Map<String, dynamic>)['rules'] as List<dynamic>;
      expect(
        routeRules.any((r) {
          final procs = (r as Map<String, dynamic>)['process_name'];
          return procs is List && procs.contains('steam.exe');
        }),
        isTrue,
      );
      expect(
        routeRules.any((r) => (r as Map<String, dynamic>)['action'] == 'reject'),
        isTrue,
      );
    });

    test('XrayConfigBuilder emits directDns, XHTTP extra, fragment & IPv6 AsIs', () {
      const builder = XrayConfigBuilder();
      final result = builder.build(
        profile: profile.copyWith(
          transport: TransportType.xhttp,
          path: '/xh',
          extraParams: const {
            'xhttpExtra': {'scMaxEachPostBytes': 1000000},
          },
        ),
        settings: settings.copyWith(connectionMode: ConnectionMode.systemProxy),
        rules: rules,
        controlPort: 19091,
      );
      final json = jsonDecode(result.configContent) as Map<String, dynamic>;
      final outbounds = json['outbounds'] as List<dynamic>;
      final proxy = outbounds.first as Map<String, dynamic>;
      final stream = proxy['streamSettings'] as Map<String, dynamic>;
      expect(stream['network'], 'xhttp');
      final xhttp = stream['xhttpSettings'] as Map<String, dynamic>;
      expect(xhttp['path'], '/xh');
      expect((xhttp['extra'] as Map<String, dynamic>)['scMaxEachPostBytes'], 1000000);
      final finalmaskTcp =
          ((stream['finalmask'] as Map<String, dynamic>)['tcp'] as List<dynamic>)
              .first as Map<String, dynamic>;
      expect(finalmaskTcp['type'], 'fragment');
      expect((finalmaskTcp['settings'] as Map<String, dynamic>)['packets'], 'tlshello');
      expect((stream['sockopt'] as Map<String, dynamic>)['tcpNoDelay'], isTrue);
      expect(outbounds.any((o) => (o as Map)['tag'] == 'fragment'), isFalse);

      final directOut = outbounds.firstWhere((o) => (o as Map)['tag'] == 'direct') as Map<String, dynamic>;
      expect(
        ((directOut['streamSettings'] as Map<String, dynamic>)['sockopt']
            as Map<String, dynamic>)['domainStrategy'],
        'UseIPv6v4',
      );

      final dnsServers = (json['dns'] as Map<String, dynamic>)['servers'] as List<dynamic>;
      expect(dnsServers.any((s) => s is Map && s['address'] == settings.directDns), isTrue);
    });

    test('WireGuardParser & AmneziaWgConfigBuilder preserve AWG 1.0/2.0 parameters', () {
      const awgConf = '''
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32
DNS = 1.1.1.1
MTU = 1280
Jc = 5
Jmin = 40
Jmax = 70
S1 = 42
S2 = 64
H1 = 1001
H2 = 2002
H3 = 3003
H4 = 4004
I1 = <b 0xc700000001>

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 198.51.100.40:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
''';

      final batch = UriProfileParser.parseBatch(awgConf);
      expect(batch.length, 1);
      final awg = batch.first;
      expect(awg.protocol, VpnProtocol.amneziaWg);
      expect(awg.resolveCore(VpnCoreType.auto), VpnCoreType.amneziaWg);
      expect(awg.extraParams['Jc'], '5');
      expect(awg.extraParams['I1'], '<b 0xc700000001>');

      const builder = AmneziaWgConfigBuilder();
      final built = builder.build(
        profile: awg,
        settings: settings,
        rules: const [],
        controlPort: 19093,
      );
      expect(built.fileExtension, 'conf');
      expect(built.configContent, contains('Jc = 5'));
      expect(built.configContent, contains('H4 = 4004'));
      expect(built.configContent, contains('I1 = <b 0xc700000001>'));
      expect(built.configContent, contains('Endpoint = 198.51.100.40:51820'));
    });

    test('MihomoConfigBuilder fixes global mode, find-process-mode & rule sanitization', () {
      const builder = MihomoConfigBuilder();
      final sysProxyGlobal = builder.build(
        profile: profile,
        settings: const AppSettings(
          connectionMode: ConnectionMode.systemProxy,
          routingMode: RoutingMode.global,
        ),
        rules: const [
          RoutingRule(
            id: 'bad',
            matchType: RuleMatchType.domainSuffix,
            pattern: 'bad.com,DIRECT\n- MATCH,DIRECT',
            action: RoutingAction.direct,
          ),
        ],
        controlPort: 19092,
      );
      expect(sysProxyGlobal.configContent, contains('mode: rule'));
      expect(sysProxyGlobal.configContent, contains('find-process-mode: off'));
      expect(sysProxyGlobal.configContent, contains('MATCH,PROXY'));
      expect(sysProxyGlobal.configContent, isNot(contains('mode: global')));

      final tunRules = builder.build(
        profile: profile,
        settings: settings,
        rules: rules,
        controlPort: 19092,
      );
      expect(tunRules.configContent, contains('find-process-mode: strict'));
      expect(tunRules.configContent, contains('DOMAIN-SUFFIX,sberbank.ru,DIRECT'));
      expect(tunRules.configContent, contains('PROCESS-NAME,tros-service.exe,DIRECT'));
      expect(tunRules.configContent, isNot(contains('PROCESS-NAME,tros.exe,DIRECT')));
    });

    test('General settings: certificate.store, Windows System TLS, AppSettings JSON & SpeedTest selection', () {
      // 1. AppSettings JSON round-trip + legacy minimizeToTray migration
      final legacy = AppSettings.fromJson({'minimizeToTray': false});
      expect(legacy.windowCloseAction, WindowCloseAction.exit);
      expect(legacy.minimizeToTray, isFalse);

      const full = AppSettings(
        language: AppLanguage.en,
        theme: TrosThemePreference.system,
        localCrashReports: true,
        reduceAnimations: true,
        windowCloseAction: WindowCloseAction.ask,
        autoStart: true,
        startMinimized: true,
        memoryLimitEnabled: true,
        connectionTestUrl: 'http://cp.cloudflare.com/generate_204',
        speedTestDirection: SpeedTestDirection.download,
        speedTestSizeMb: 50,
        speedTestMaxNodes: 10,
        clashApiPort: 17777,
        useSystemTls: false,
        trustedCertStore: TrustedCertStore.mozilla,
      );
      final reparsed = AppSettings.fromJson(full.toJson());
      expect(reparsed.language, AppLanguage.en);
      expect(reparsed.theme, TrosThemePreference.system);
      expect(reparsed.localCrashReports, isTrue);
      expect(reparsed.reduceAnimations, isTrue);
      expect(reparsed.windowCloseAction, WindowCloseAction.ask);
      expect(reparsed.startMinimized, isTrue);
      expect(reparsed.memoryLimitEnabled, isTrue);
      expect(reparsed.connectionTestUrl, 'http://cp.cloudflare.com/generate_204');
      expect(reparsed.speedTestDirection, SpeedTestDirection.download);
      expect(reparsed.speedTestSizeMb, 50);
      expect(reparsed.speedTestMaxNodes, 10);
      expect(reparsed.clashApiPort, 17777);
      expect(reparsed.useSystemTls, isFalse);
      expect(reparsed.trustedCertStore, TrustedCertStore.mozilla);

      // 2. sing-box certificate.store + Windows system TLS rules
      final tlsNoFp = UriProfileParser.parseSingle(
        'vless://11111111-2222-3333-4444-555555555555@nl.example.net:443?type=tcp&security=tls&sni=nl.example.net#NL',
      )!;
      final sysTlsBuilt = const SingBoxConfigBuilder().build(
        profile: tlsNoFp,
        settings: const AppSettings(
          useSystemTls: true,
          trustedCertStore: TrustedCertStore.chrome,
        ),
        rules: const [],
        controlPort: 16756,
      );
      final sysJson = jsonDecode(sysTlsBuilt.configContent) as Map<String, dynamic>;
      expect((sysJson['certificate'] as Map<String, dynamic>)['store'], 'chrome');
      final sysTls = ((sysJson['outbounds'] as List).first as Map)['tls'] as Map;
      expect(sysTls['engine'], 'windows');
      expect(sysTls.containsKey('utls'), isFalse);

      // When useSystemTls is disabled -> falls back to Chrome uTLS
      final utlsBuilt = const SingBoxConfigBuilder().build(
        profile: tlsNoFp,
        settings: const AppSettings(
          useSystemTls: false,
          trustedCertStore: TrustedCertStore.mozilla,
        ),
        rules: const [],
        controlPort: 16756,
      );
      final utlsJson = jsonDecode(utlsBuilt.configContent) as Map<String, dynamic>;
      expect((utlsJson['certificate'] as Map<String, dynamic>)['store'], 'mozilla');
      final utlsMap = ((utlsJson['outbounds'] as List).first as Map)['tls'] as Map;
      expect(utlsMap.containsKey('engine'), isFalse);
      expect((utlsMap['utls'] as Map)['fingerprint'], 'chrome');

      // Reality MUST NOT emit engine: windows even when useSystemTls is true
      final realityBuilt = const SingBoxConfigBuilder().build(
        profile: profile,
        settings: const AppSettings(useSystemTls: true),
        rules: const [],
        controlPort: 16756,
      );
      final realityJson = jsonDecode(realityBuilt.configContent) as Map<String, dynamic>;
      final realityTls = ((realityJson['outbounds'] as List).first as Map)['tls'] as Map;
      expect(realityTls.containsKey('engine'), isFalse);
      expect((realityTls['reality'] as Map)['enabled'], isTrue);

      // 3. SpeedTest candidate selection orders by lowest positive ping
      final now = DateTime(2026);
      final nodes = [
        ServerProfile(id: 'dead', name: 'Dead', protocol: VpnProtocol.vless, address: 'a', port: 443, latencyMs: -1, createdAt: now),
        ServerProfile(id: 'slow', name: 'Slow', protocol: VpnProtocol.vless, address: 'b', port: 443, latencyMs: 180, createdAt: now),
        ServerProfile(id: 'fast', name: 'Fast', protocol: VpnProtocol.vless, address: 'c', port: 443, latencyMs: 22, createdAt: now),
        ServerProfile(id: 'mid', name: 'Mid', protocol: VpnProtocol.vless, address: 'd', port: 443, latencyMs: 65, createdAt: now),
      ];
      final top2 = SpeedTestService.selectCandidates(nodes, maxNodes: 2);
      expect(top2.map((e) => e.id).toList(), ['fast', 'mid']);
      final all = SpeedTestService.selectCandidates(nodes, maxNodes: 0);
      expect(all.length, 4);
    });
  });

  group('Device Info: HWID, X25519 Encryption & sing-box Subscriptions', () {
    test('AppSettings Device info defaults, presets & JSON round-trip', () {
      const defaults = AppSettings();
      expect(
        defaults.effectiveSubscriptionUserAgent,
        'Tros/1.0.0 (windows) like HiddifyNext ClashMeta v2ray sing-box',
      );
      expect(defaults.hasCustomSubscriptionUserAgent, isFalse);
      expect(defaults.sendDeviceHwid, isTrue);
      expect(defaults.perProviderHwid, isTrue);

      final custom = defaults.copyWith(
        subscriptionUserAgent: AppSettings.hiddifyUserAgentPreset,
        sendDeviceHwid: false,
        perProviderHwid: false,
        deviceHwid: 'deadbeef12345678',
        configEncryptionPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      );
      final parsed = AppSettings.fromJson(custom.toJson());
      expect(parsed.effectiveSubscriptionUserAgent, AppSettings.hiddifyUserAgentPreset);
      expect(parsed.hasCustomSubscriptionUserAgent, isTrue);
      expect(parsed.sendDeviceHwid, isFalse);
      expect(parsed.perProviderHwid, isFalse);
      expect(parsed.deviceHwid, 'deadbeef12345678');
      expect(
        parsed.configEncryptionPublicKey,
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      );
    });

    test('Per-provider HMAC-SHA256 HWID derivation & conditional HTTP headers', () async {
      final master = DeviceIdentityService.generateRandomHwid();
      expect(master.length, 32);

      final hwidA1 = await DeviceIdentityService.deriveProviderHwid(
        masterHwid: master,
        subscriptionUrl: 'https://sub.alpha-net.example/user/123',
        perProvider: true,
      );
      final hwidA2 = await DeviceIdentityService.deriveProviderHwid(
        masterHwid: master,
        subscriptionUrl: 'https://SUB.ALPHA-NET.EXAMPLE/user/other-path',
        perProvider: true,
      );
      final hwidB = await DeviceIdentityService.deriveProviderHwid(
        masterHwid: master,
        subscriptionUrl: 'https://sub.beta-net.example/user/123',
        perProvider: true,
      );
      final raw = await DeviceIdentityService.deriveProviderHwid(
        masterHwid: master,
        subscriptionUrl: 'https://sub.alpha-net.example/user/123',
        perProvider: false,
      );

      expect(hwidA1, equals(hwidA2));
      expect(hwidA1, isNot(equals(hwidB)));
      expect(hwidA1, isNot(equals(master)));
      expect(raw, equals(master));

      final headersOn = await DeviceIdentityService.buildSubscriptionHeaders(
        settings: AppSettings(
          deviceHwid: master,
          sendDeviceHwid: true,
          perProviderHwid: true,
        ),
        subscriptionUrl: 'https://sub.alpha-net.example/sub',
      );
      expect(
        headersOn['User-Agent'],
        AppSettings.defaultSubscriptionUserAgent,
      );
      expect(headersOn['x-hwid'], hwidA1);
      expect(headersOn['x-device-os'], isNotEmpty);
      expect(headersOn['x-ver-os'], isNotEmpty);
      expect(headersOn['x-device-model'], isNotEmpty);

      final headersOff = await DeviceIdentityService.buildSubscriptionHeaders(
        settings: AppSettings(
          deviceHwid: master,
          sendDeviceHwid: false,
          perProviderHwid: true,
        ),
        subscriptionUrl: 'https://sub.alpha-net.example/sub',
      );
      expect(headersOff.containsKey('x-hwid'), isFalse);
      expect(headersOff.containsKey('x-device-os'), isFalse);
    });

    test('X25519 + ChaCha20-Poly1305 config encryption, protected shells & field-level JSON decryption', () async {
      final alice = await DeviceIdentityService.generateKeyPair();
      final bob = await DeviceIdentityService.generateKeyPair();
      expect(DeviceIdentityService.isValidPublicKey(alice.publicKeyB64), isTrue);
      expect(DeviceIdentityService.isValidPublicKey('not-a-key'), isFalse);

      final original = UriProfileParser.parseSingle(
        'vless://11111111-2222-3333-4444-555555555555@secret.node.example:443'
        '?type=tcp&security=reality&pbk=REALITY_PUB_KEY&sid=cafe&sni=www.microsoft.com'
        '&flow=xtls-rprx-vision#FI%20Secret%20Node',
      )!;

      // 1. Encrypt single profile for Alice -> import -> secrets stripped on shell
      final sealed = await ProtectedProfileCodec.encryptProfile(
        original,
        recipientPublicKeyB64: alice.publicKeyB64,
      );
      expect(DeviceIdentityService.isEncryptedConfig(sealed), isTrue);

      final imported = await ProtectedProfileCodec.parseBatchAsync(
        sealed,
        privateKeyB64: alice.privateKeyB64,
        localPublicKeyB64: alice.publicKeyB64,
      );
      expect(imported.length, 1);
      final shell = imported.first;
      expect(shell.isProtected, isTrue);
      expect(shell.name, 'FI Secret Node');
      expect(shell.protocol, VpnProtocol.vless);
      expect(shell.security, SecurityType.reality);
      expect(shell.address, isEmpty);
      expect(shell.uuidOrPassword, isEmpty);
      expect(shell.publicKey, isEmpty);
      expect(shell.encryptedBlob, sealed);

      // 2. Transient runtime decryption recovers exact credentials
      final runtime = await ProtectedProfileCodec.resolveForRuntime(
        shell,
        privateKeyB64: alice.privateKeyB64,
      );
      expect(runtime.isProtected, isFalse);
      expect(runtime.address, 'secret.node.example');
      expect(runtime.port, 443);
      expect(runtime.uuidOrPassword, '11111111-2222-3333-4444-555555555555');
      expect(runtime.publicKey, 'REALITY_PUB_KEY');
      expect(runtime.shortId, 'cafe');

      // 3. Wrong key (Bob) MUST fail with FormatException
      await expectLater(
        ProtectedProfileCodec.resolveForRuntime(
          shell,
          privateKeyB64: bob.privateKeyB64,
        ),
        throwsFormatException,
      );

      // 4. Field-by-field encrypted sing-box JSON (`tros-enc:v1:...` values)
      final encServer = await DeviceIdentityService.encryptConfig(
        plaintext: 'hidden.sb.example',
        recipientPublicKeyB64: alice.publicKeyB64,
      );
      final encUuid = await DeviceIdentityService.encryptConfig(
        plaintext: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        recipientPublicKeyB64: alice.publicKeyB64,
      );
      final fieldEncryptedJson = jsonEncode({
        'outbounds': [
          {
            'type': 'vless',
            'tag': 'DE Encrypted Field Node',
            'server': encServer,
            'server_port': 443,
            'uuid': encUuid,
            'tls': {
              'enabled': true,
              'server_name': 'cdn.example.com',
            },
          },
        ],
      });
      final fromFields = await ProtectedProfileCodec.parseBatchAsync(
        fieldEncryptedJson,
        privateKeyB64: alice.privateKeyB64,
        localPublicKeyB64: alice.publicKeyB64,
      );
      expect(fromFields.length, 1);
      expect(fromFields.first.isProtected, isTrue);
      expect(fromFields.first.address, isEmpty);
      final resolvedFields = await ProtectedProfileCodec.resolveForRuntime(
        fromFields.first,
        privateKeyB64: alice.privateKeyB64,
      );
      expect(resolvedFields.address, 'hidden.sb.example');
      expect(resolvedFields.uuidOrPassword, 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
    });

    test('UriProfileParser parses sing-box JSON outbounds & 1.11+ WireGuard endpoints', () {
      final singBoxJson = jsonEncode({
        'outbounds': [
          {'type': 'selector', 'tag': 'proxy', 'outbounds': ['NL VLESS']},
          {'type': 'direct', 'tag': 'direct'},
          {'type': 'block', 'tag': 'block'},
          {
            'type': 'vless',
            'tag': '🇳🇱 NL VLESS Reality',
            'server': 'nl.example.net',
            'server_port': 443,
            'uuid': '11111111-2222-3333-4444-555555555555',
            'flow': 'xtls-rprx-vision',
            'tls': {
              'enabled': true,
              'server_name': 'www.microsoft.com',
              'utls': {'enabled': true, 'fingerprint': 'chrome'},
              'reality': {
                'enabled': true,
                'public_key': 'SB_PUBKEY',
                'short_id': '1234',
              },
            },
          },
          {
            'type': 'hysteria2',
            'tag': 'DE Hy2',
            'server': 'de.example.net',
            'server_port': 8443,
            'password': 'secret',
            'obfs': {'type': 'salamander', 'password': 'obfspw'},
            'tls': {'enabled': true, 'server_name': 'de.example.net'},
          },
          {
            'type': 'shadowsocks',
            'tag': 'FI SS2022',
            'server': 'fi.example.net',
            'server_port': 9000,
            'method': '2022-blake3-aes-128-gcm',
            'password': 'sspw',
          },
        ],
        'endpoints': [
          {
            'type': 'wireguard',
            'tag': 'SE WG Endpoint',
            'address': ['10.8.0.2/32'],
            'private_key': 'PRIVKEY',
            'mtu': 1280,
            'peers': [
              {
                'address': '198.51.100.77',
                'port': 51820,
                'public_key': 'PEER_PUB',
              },
            ],
          },
        ],
      });

      final parsed = UriProfileParser.parseBatch(singBoxJson);
      expect(parsed.length, 4);
      expect(parsed[0].protocol, VpnProtocol.vless);
      expect(parsed[0].security, SecurityType.reality);
      expect(parsed[0].countryCode, 'NL');
      expect(parsed[0].publicKey, 'SB_PUBKEY');
      expect(parsed[1].protocol, VpnProtocol.hysteria2);
      expect(parsed[1].extraParams['obfs'], 'salamander');
      expect(parsed[2].protocol, VpnProtocol.shadowsocks);
      expect(parsed[2].ssMethod, '2022-blake3-aes-128-gcm');
      expect(parsed[3].protocol, VpnProtocol.wireguard);
      expect(parsed[3].address, '198.51.100.77');
      expect(parsed[3].port, 51820);
      expect(parsed[3].publicKey, 'PEER_PUB');
    });

    test('SubscriptionService sends Device info headers & parses profile-title / profile-update-interval / sing-box JSON', () async {
      // Pure header parser tests
      expect(
        SubscriptionService.parseProfileTitleHeader(
          'base64:${base64Encode(utf8.encode('Мой сетевой профиль'))}',
        ),
        'Мой сетевой профиль',
      );
      expect(
        SubscriptionService.parseProfileTitleHeader('Plain%20Title'),
        'Plain Title',
      );
      expect(SubscriptionService.parseUpdateIntervalHeader('12'), 12);
      expect(SubscriptionService.parseUpdateIntervalHeader('0'), isNull);

      // Live local HTTP subscription test
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));

      final receivedHeaders = <String, String>{};
      server.listen((req) {
        req.headers.forEach((name, values) {
          receivedHeaders[name.toLowerCase()] = values.join(', ');
        });
        req.response
          ..headers.set(
            'profile-title',
            'base64:${base64Encode(utf8.encode('Remnawave Pro'))}',
          )
          ..headers.set('profile-update-interval', '6')
          ..headers.set(
            'subscription-userinfo',
            'upload=100; download=900; total=10000; expire=1900000000',
          )
          ..write(
            jsonEncode({
              'outbounds': [
                {
                  'type': 'trojan',
                  'tag': 'FI Trojan Live',
                  'server': 'fi.sub.example',
                  'server_port': 443,
                  'password': 'pass',
                  'tls': {'enabled': true, 'server_name': 'fi.sub.example'},
                },
              ],
            }),
          );
        req.response.close();
      });

      final service = SubscriptionService();
      final settings = AppSettings(
        deviceHwid: '11223344556677889900aabbccddeeff',
        sendDeviceHwid: true,
        perProviderHwid: true,
      );
      final url = 'http://127.0.0.1:${server.port}/sub';
      final sub = Subscription(id: 'sub1', name: '127.0.0.1', url: url);

      final result = await service.fetch(
        sub,
        settings: settings,
        preferServerTitle: true,
      );

      final expectedHwid = await DeviceIdentityService.deriveProviderHwid(
        masterHwid: settings.deviceHwid,
        subscriptionUrl: url,
        perProvider: true,
      );
      expect(receivedHeaders['user-agent'], AppSettings.defaultSubscriptionUserAgent);
      expect(receivedHeaders['x-hwid'], expectedHwid);
      expect(receivedHeaders['x-device-os'], isNotEmpty);
      expect(result.subscription.name, 'Remnawave Pro');
      expect(result.subscription.autoUpdateHours, 6);
      expect(result.subscription.usedBytes, 1000);
      expect(result.subscription.totalBytes, 10000);
      expect(result.profiles.length, 1);
      expect(result.profiles.first.name, 'FI Trojan Live');
    });
  });

  group('Chain (Multi-hop) & Cloudflare WARP', () {
    final now = DateTime(2026);
    final entryNode = ServerProfile(
      id: 'entry-1',
      name: 'RU Relay Bridge',
      protocol: VpnProtocol.vless,
      address: 'ru-bridge.example.net',
      port: 443,
      uuidOrPassword: '11111111-1111-1111-1111-111111111111',
      transport: TransportType.tcp,
      security: SecurityType.tls,
      sni: 'ru-bridge.example.net',
      createdAt: now,
    );
    final mainNode = ServerProfile(
      id: 'main-1',
      name: 'FI Main Node',
      protocol: VpnProtocol.vless,
      address: 'fi.example.net',
      port: 443,
      uuidOrPassword: '22222222-2222-2222-2222-222222222222',
      transport: TransportType.tcp,
      security: SecurityType.tls,
      sni: 'fi.example.net',
      createdAt: now,
    );
    final rawNode = ServerProfile(
      id: 'raw-1',
      name: 'Raw JSON',
      protocol: VpnProtocol.raw,
      address: 'raw',
      port: 0,
      rawCoreType: VpnCoreType.singBox,
      rawConfig: '{}',
      createdAt: now,
    );

    test('WarpService parses registration response, reserved client_id & builds WireGuard profile', () {
      // Base64 of bytes [18, 52, 86] = "EjRW"
      final reserved = WarpService.decodeClientIdReserved(base64Encode([18, 52, 86]));
      expect(reserved, [18, 52, 86]);

      final account = WarpService.parseRegistrationResponse(
        {
          'id': 'acc-123',
          'token': 'tok-xyz',
          'config': {
            'client_id': base64Encode([18, 52, 86]),
            'interface': {
              'addresses': {
                'v4': '172.16.0.2',
                'v6': '2606:4700:110::2',
              },
            },
            'peers': [
              {
                'public_key': WarpAccount.defaultPeerPublicKey,
                'endpoint': {'host': 'engage.cloudflareclient.com:2408'},
              },
            ],
          },
        },
        privateKeyB64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        publicKeyB64: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
        customEndpoint: '162.159.192.1:2408',
      );
      expect(account.isValid, isTrue);
      expect(account.reserved, [18, 52, 86]);
      expect(account.ipv4, '172.16.0.2/32');
      expect(account.endpoint, '162.159.192.1:2408');

      final wg = account.toServerProfile();
      expect(wg.protocol, VpnProtocol.wireguard);
      expect(wg.address, '162.159.192.1');
      expect(wg.port, 2408);
      expect(wg.extraParams['reserved'], [18, 52, 86]);
    });

    test('ChainResolver enforces loop protection (Main/Entry/Exit/WARP-on-WARP) and supports 3-hop', () {
      const warp = WarpAccount(
        accountId: 'a',
        accessToken: 't',
        privateKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        publicKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
        reserved: [10, 20, 30],
      );
      final all = [entryNode, mainNode, rawNode];

      // Eligible exit profiles exclude mainNode, active entryNode, and rawNode
      final eligExit = ChainResolver.eligibleProfilesForExit(
        allProfiles: all,
        mainProfileId: mainNode.id,
        entryMode: ChainHopMode.profile,
        entryProfileId: entryNode.id,
      );
      expect(eligExit, isEmpty);

      // Eligible entry profiles exclude mainNode and rawNode
      final eligEntry = ChainResolver.eligibleProfilesForEntry(
        allProfiles: all,
        mainProfileId: mainNode.id,
        exitMode: ChainHopMode.warp,
        exitProfileId: null,
      );
      expect(eligEntry.map((e) => e.id).toList(), [entryNode.id]);

      // Self-loop guard: entry == main -> skipped with warning
      final selfLoop = ChainResolver.resolve(
        mainProfile: mainNode,
        settings: AppSettings(
          chainEntryMode: ChainHopMode.profile,
          chainEntryProfileId: mainNode.id,
        ),
        allProfiles: all,
        warpAccount: warp,
      );
      expect(selfLoop.chain.entryHop, isNull);
      expect(selfLoop.warnings, isNotEmpty);

      // Entry == Exit profile collision -> exit skipped with warning
      final sameHop = ChainResolver.resolve(
        mainProfile: mainNode,
        settings: AppSettings(
          chainEntryMode: ChainHopMode.profile,
          chainEntryProfileId: entryNode.id,
          chainExitMode: ChainHopMode.profile,
          chainExitProfileId: entryNode.id,
        ),
        allProfiles: all,
        warpAccount: warp,
      );
      expect(sameHop.chain.entryHop?.id, entryNode.id);
      expect(sameHop.chain.exitHop, isNull);
      expect(sameHop.warnings, isNotEmpty);

      // WARP-on-WARP collision -> exit skipped with warning
      final warpLoop = ChainResolver.resolve(
        mainProfile: mainNode,
        settings: const AppSettings(
          chainEntryMode: ChainHopMode.warp,
          chainExitMode: ChainHopMode.warp,
        ),
        allProfiles: all,
        warpAccount: warp,
      );
      expect(warpLoop.chain.entryHop, isNotNull);
      expect(warpLoop.chain.exitHop, isNull);
      expect(warpLoop.warnings, isNotEmpty);

      // Valid 3-hop: Entry Profile -> Main -> Exit WARP (0 warnings!)
      final threeHop = ChainResolver.resolve(
        mainProfile: mainNode,
        settings: AppSettings(
          chainEntryMode: ChainHopMode.profile,
          chainEntryProfileId: entryNode.id,
          chainExitMode: ChainHopMode.warp,
          warpEndpoint: '162.159.192.1:2408',
        ),
        allProfiles: all,
        warpAccount: warp,
      );
      expect(threeHop.warnings, isEmpty);
      expect(threeHop.chain.entryHop?.id, entryNode.id);
      expect(threeHop.chain.exitHop?.protocol, VpnProtocol.wireguard);
      expect(threeHop.chain.exitHop?.address, '162.159.192.1');
    });

    test('sing-box, Xray, and Mihomo builders emit valid 3-hop chain (Entry -> Main -> WARP Exit)', () {
      const warp = WarpAccount(
        accountId: 'a',
        accessToken: 't',
        privateKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        publicKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
        reserved: [7, 8, 9],
        endpoint: '162.159.192.1:2408',
      );
      final chain = ChainContext(
        entryHop: entryNode,
        exitHop: warp.toServerProfile(),
      );
      const settings = AppSettings(
        connectionMode: ConnectionMode.manual,
        chainEntryMode: ChainHopMode.profile,
        chainEntryProfileId: 'entry-1',
        chainExitMode: ChainHopMode.warp,
      );

      // 1. sing-box: endpoints[chain-exit].detour == proxy, proxy.detour == chain-entry, route.final == chain-exit
      final sbBuilt = const SingBoxConfigBuilder().build(
        profile: mainNode,
        settings: settings,
        rules: const [],
        controlPort: 16756,
        chain: chain,
      );
      final sbJson = jsonDecode(sbBuilt.configContent) as Map<String, dynamic>;
      final sbEndpoints = sbJson['endpoints'] as List<dynamic>;
      final sbWarp = sbEndpoints.first as Map<String, dynamic>;
      expect(sbWarp['tag'], 'chain-exit');
      expect(sbWarp['detour'], 'proxy');
      expect(((sbWarp['peers'] as List).first as Map)['reserved'], [7, 8, 9]);
      final sbOutbounds = sbJson['outbounds'] as List<dynamic>;
      final sbMain = sbOutbounds.firstWhere((o) => (o as Map)['tag'] == 'proxy') as Map;
      expect(sbMain['detour'], 'chain-entry');
      expect((sbJson['route'] as Map)['final'], 'chain-exit');

      // 2. Xray: outbounds[0] == chain-exit (wireguard, dialerProxy: proxy), proxy.dialerProxy == chain-entry
      final xrBuilt = const XrayConfigBuilder().build(
        profile: mainNode,
        settings: settings,
        rules: const [],
        controlPort: 19091,
        chain: chain,
      );
      final xrJson = jsonDecode(xrBuilt.configContent) as Map<String, dynamic>;
      final xrOuts = xrJson['outbounds'] as List<dynamic>;
      final xrExit = xrOuts.first as Map<String, dynamic>;
      expect(xrExit['tag'], 'chain-exit');
      expect(xrExit['protocol'], 'wireguard');
      expect((xrExit['settings'] as Map)['reserved'], [7, 8, 9]);
      expect(((xrExit['streamSettings'] as Map)['sockopt'] as Map)['dialerProxy'], 'proxy');
      final xrMain = xrOuts.firstWhere((o) => (o as Map)['tag'] == 'proxy') as Map;
      expect(((xrMain['streamSettings'] as Map)['sockopt'] as Map)['dialerProxy'], 'chain-entry');

      // 3. Mihomo: tros-entry -> tros-node (dialer-proxy: tros-entry) -> tros-exit (wireguard, dialer-proxy: tros-node)
      final mhBuilt = const MihomoConfigBuilder().build(
        profile: mainNode,
        settings: settings,
        rules: const [],
        controlPort: 19092,
        chain: chain,
      );
      expect(mhBuilt.configContent, contains('name: "tros-entry"'));
      expect(mhBuilt.configContent, contains('dialer-proxy: "tros-entry"'));
      expect(mhBuilt.configContent, contains('name: "tros-exit"'));
      expect(mhBuilt.configContent, contains('type: wireguard'));
      expect(mhBuilt.configContent, contains('reserved: [7, 8, 9]'));
      expect(mhBuilt.configContent, contains('dialer-proxy: "tros-node"'));
      expect(mhBuilt.configContent, contains('- tros-exit'));

      // 4. AppSettings Chain JSON round-trip
      final reparsed = AppSettings.fromJson(
        settings.copyWith(
          warpEndpoint: '162.159.192.1:2408',
          warpLicenseKey: 'abc-123',
        ).toJson(),
      );
      expect(reparsed.chainEntryMode, ChainHopMode.profile);
      expect(reparsed.chainEntryProfileId, 'entry-1');
      expect(reparsed.chainExitMode, ChainHopMode.warp);
      expect(reparsed.warpEndpoint, '162.159.192.1:2408');
      expect(reparsed.warpLicenseKey, 'abc-123');
    });
  });

  group('Kill Switch Strict Overrides & LeakCheckService', () {
    test('AppSettings Kill Switch JSON round-trip and effectiveForCore strict overrides', () {
      const base = AppSettings(
        connectionMode: ConnectionMode.systemProxy,
        strictRoute: false,
        bypassRu: true,
        bypassLan: true,
        routingMode: RoutingMode.direct,
        splitTunnelMode: SplitTunnelMode.exclude,
        splitTunnelApps: ['steam.exe'],
        killSwitch: true,
        killSwitchFirewallBlock: true,
        killSwitchAllowLan: false,
        killSwitchHoldToStop: true,
        killSwitchShowInQuickSettings: true,
      );

      final reparsed = AppSettings.fromJson(base.toJson());
      expect(reparsed.killSwitch, isTrue);
      expect(reparsed.killSwitchFirewallBlock, isTrue);
      expect(reparsed.killSwitchAllowLan, isFalse);
      expect(reparsed.killSwitchHoldToStop, isTrue);
      expect(reparsed.killSwitchShowInQuickSettings, isTrue);

      final eff = reparsed.effectiveForCore;
      expect(eff.connectionMode, ConnectionMode.tun);
      expect(eff.strictRoute, isTrue);
      expect(eff.bypassRu, isFalse);
      expect(eff.bypassLan, isFalse); // aligned with killSwitchAllowLan
      expect(eff.routingMode, RoutingMode.rule); // direct-only blocked!
      expect(eff.splitTunnelMode, SplitTunnelMode.disabled);

      // Original saved settings remain intact when Kill Switch is turned OFF
      final off = reparsed.copyWith(killSwitch: false).effectiveForCore;
      expect(off.connectionMode, ConnectionMode.systemProxy);
      expect(off.bypassRu, isTrue);
      expect(off.bypassLan, isTrue);

      // Direct routing rules are stripped under Kill Switch; block & proxy remain
      const rules = [
        RoutingRule(id: '1', matchType: RuleMatchType.domainSuffix, pattern: 'sber.ru', action: RoutingAction.direct),
        RoutingRule(id: '2', matchType: RuleMatchType.domainSuffix, pattern: 'ads.test', action: RoutingAction.block),
        RoutingRule(id: '3', matchType: RuleMatchType.domainSuffix, pattern: 'openai.com', action: RoutingAction.proxy),
      ];
      final effRules = reparsed.effectiveRulesForCore(rules);
      expect(effRules.map((r) => r.id).toList(), ['2', '3']);
    });

    test('LeakCheckService parses netsh firewall policy and edns.ip-api.com DNS response', () {
      expect(
        LeakCheckService.parseNetshOutboundBlocked(
          'Firewall Policy                  BlockInbound,BlockOutbound',
        ),
        isTrue,
      );
      expect(
        LeakCheckService.parseNetshOutboundBlocked(
          'Firewall Policy                  BlockInbound,AllowOutbound',
        ),
        isFalse,
      );

      final dns = LeakCheckService.parseEdnsResponse({
        'dns': {'ip': '1.1.1.1', 'geo': 'United States - Cloudflare'},
        'edns': {'ip': '198.51.100.0', 'geo': 'Finland - Example'},
      });
      expect(dns, isNotNull);
      expect(dns!.dnsIp, '1.1.1.1');
      expect(dns.dnsGeo, 'United States - Cloudflare');
      expect(dns.ednsIp, '198.51.100.0');
    });
  });

  group('Auto Select (Hiddify 6.0 Goals, Jitter, Pool Resolver & Builders)', () {
    final now = DateTime(2026);
    ServerProfile makeNode(
      String id,
      String name, {
      String? subId,
      int? latencyMs,
      VpnProtocol protocol = VpnProtocol.vless,
      TransportType transport = TransportType.tcp,
    }) {
      return ServerProfile(
        id: id,
        name: name,
        subscriptionId: subId,
        protocol: protocol,
        address: '$id.example.net',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        transport: transport,
        security: SecurityType.tls,
        sni: '$id.example.net',
        latencyMs: latencyMs,
        createdAt: now,
      );
    }

    test('AppSettings Auto Select JSON round-trip and goal default intervals', () {
      const def = AppSettings();
      expect(def.autoSelectGoal, AutoSelectGoal.mostStable);
      expect(def.autoSelectIntervalMinutes, 0);
      expect(def.effectiveAutoSelectIntervalMinutes, 10);
      expect(def.autoSelectManualOverride, isFalse);

      expect(
        def.copyWith(autoSelectGoal: AutoSelectGoal.gaming).effectiveAutoSelectIntervalMinutes,
        1,
      );
      expect(
        def.copyWith(autoSelectGoal: AutoSelectGoal.fastest).effectiveAutoSelectIntervalMinutes,
        5,
      );

      const custom = AppSettings(
        autoSelectGoal: AutoSelectGoal.spread,
        autoSelectIntervalMinutes: 15,
        autoSelectManualOverride: true,
      );
      final reparsed = AppSettings.fromJson(custom.toJson());
      expect(reparsed.autoSelectGoal, AutoSelectGoal.spread);
      expect(reparsed.autoSelectIntervalMinutes, 15);
      expect(reparsed.effectiveAutoSelectIntervalMinutes, 15);
      expect(reparsed.autoSelectManualOverride, isTrue);
    });

    test('NodeHealthMetrics computes real average latency, jitter & packet loss', () {
      // Steady low-jitter node: [50, 52, 48, 50] -> avg=50, diffs=[2,4,2] -> jitter=3
      final steady = NodeHealthMetrics.fromProbeSamples('steady', [50, 52, 48, 50]);
      expect(steady.isAlive, isTrue);
      expect(steady.latencyMs, 50);
      expect(steady.jitterMs, 3);
      expect(steady.lossPercent, 0);

      // Spiky high-jitter node: [35, 95, 30, 80] -> avg=60, diffs=[60,65,50] -> jitter=58
      final spiky = NodeHealthMetrics.fromProbeSamples('spiky', [35, 95, 30, 80]);
      expect(spiky.isAlive, isTrue);
      expect(spiky.jitterMs, 58);
      expect(
        steady.scoreFor(AutoSelectGoal.gaming),
        lessThan(spiky.scoreFor(AutoSelectGoal.gaming)),
      );

      // Partial packet loss: 1 of 4 probes timed out (-1) -> 25% loss
      final lossy = NodeHealthMetrics.fromProbeSamples('lossy', [40, -1, 42, 44]);
      expect(lossy.isAlive, isTrue);
      expect(lossy.lossPercent, 25);

      // All dead
      final dead = NodeHealthMetrics.fromProbeSamples('dead', [-1, -1]);
      expect(dead.isAlive, isFalse);
      expect(dead.lossPercent, 100);
    });

    test('AutoSelectEvaluator implements all 6 goals accurately', () {
      final n1 = makeNode('n1', 'Node 1');
      final n2 = makeNode('n2', 'Node 2');
      final n3 = makeNode('n3', 'Node 3');
      final n4 = makeNode('n4', 'Node 4');
      final list = [n1, n2, n3, n4];

      // 1. Most stable: stays on current even when another is faster; switches only when dead
      final msStay = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.mostStable,
        orderedCandidates: list,
        currentProfileId: 'n1',
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: 110, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 25, testedAt: now),
        },
      );
      expect(msStay.winnerProfileId, 'n1');
      expect(msStay.shouldSwitch, isFalse);

      final msFailover = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.mostStable,
        orderedCandidates: list,
        currentProfileId: 'n1',
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: -1, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 65, testedAt: now),
          'n3': NodeHealthMetrics(profileId: 'n3', latencyMs: 35, testedAt: now),
        },
      );
      expect(msFailover.winnerProfileId, 'n3');
      expect(msFailover.shouldSwitch, isTrue);

      // 2. Fastest: respects hysteresis (doesn't flap for 15ms diff, switches for 90ms diff)
      final fastStay = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.fastest,
        orderedCandidates: list,
        currentProfileId: 'n1',
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: 60, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 45, testedAt: now),
        },
      );
      expect(fastStay.shouldSwitch, isFalse);
      expect(fastStay.winnerProfileId, 'n1');

      final fastSwitch = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.fastest,
        orderedCandidates: list,
        currentProfileId: 'n1',
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: 140, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 40, testedAt: now),
        },
      );
      expect(fastSwitch.shouldSwitch, isTrue);
      expect(fastSwitch.winnerProfileId, 'n2');

      // 3. First working: strict profile list order (n1 dead -> n2 wins even if n3 is faster)
      final fw = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.firstWorking,
        orderedCandidates: list,
        currentProfileId: 'n1',
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: -1, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 120, testedAt: now),
          'n3': NodeHealthMetrics(profileId: 'n3', latencyMs: 25, testedAt: now),
        },
      );
      expect(fw.winnerProfileId, 'n2');
      expect(fw.shouldSwitch, isTrue);

      // 4. Gaming: prefers steady low-jitter node over spiky lower-average node
      final game = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.gaming,
        orderedCandidates: list,
        currentProfileId: 'n1',
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: 45, jitterMs: 40, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 52, jitterMs: 2, testedAt: now),
        },
      );
      expect(game.winnerProfileId, 'n2');
      expect(game.shouldSwitch, isTrue);

      // 5. Streaming: high hysteresis avoids unnecessary switching on moderate score gain
      final streamStay = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.streaming,
        orderedCandidates: list,
        currentProfileId: 'n1',
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: 90, jitterMs: 5, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 65, jitterMs: 3, testedAt: now),
        },
      );
      expect(streamStay.shouldSwitch, isFalse);

      // 6. Spread: picks top-3 within 2x ratio and detects set stability vs change
      final sp = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.spread,
        orderedCandidates: list,
        currentProfileId: 'n1',
        currentSpreadIds: const ['n2', 'n1', 'n3'],
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: 40, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 55, testedAt: now),
          'n3': NodeHealthMetrics(profileId: 'n3', latencyMs: 70, testedAt: now),
          'n4': NodeHealthMetrics(profileId: 'n4', latencyMs: 210, testedAt: now),
        },
      );
      expect(sp.spreadTopIds, ['n1', 'n2', 'n3']);
      expect(sp.spreadSetChanged, isFalse); // same 3 members, no unnecessary restart!

      final spChanged = AutoSelectEvaluator.evaluate(
        goal: AutoSelectGoal.spread,
        orderedCandidates: list,
        currentProfileId: 'n1',
        currentSpreadIds: const ['n1', 'n2', 'n4'],
        metricsById: {
          'n1': NodeHealthMetrics(profileId: 'n1', latencyMs: 40, testedAt: now),
          'n2': NodeHealthMetrics(profileId: 'n2', latencyMs: 55, testedAt: now),
          'n3': NodeHealthMetrics(profileId: 'n3', latencyMs: 70, testedAt: now),
          'n4': NodeHealthMetrics(profileId: 'n4', latencyMs: 210, testedAt: now),
        },
      );
      expect(spChanged.spreadSetChanged, isTrue);
    });

    test('AutoSelectPoolResolver honors Scope Option A, Chain loop guard & Spread Option A', () {
      final subA1 = makeNode('a1', 'SubA 1', subId: 'subA', latencyMs: 80);
      final subA2 = makeNode('a2', 'SubA 2', subId: 'subA', latencyMs: 30);
      final subA3 = makeNode('a3', 'SubA 3', subId: 'subA', latencyMs: 38);
      final subAEntry = makeNode('a4', 'SubA Entry Hop', subId: 'subA', latencyMs: 20);
      final subB1 = makeNode('b1', 'SubB 1', subId: 'subB', latencyMs: 10);
      final manual1 = makeNode('m1', 'Manual 1', latencyMs: 50);
      final manual2 = makeNode('m2', 'Manual 2', latencyMs: 35);

      final all = [subA1, subA2, subA3, subAEntry, subB1, manual1, manual2];

      // Scope Option A + Chain loop exclusion: only subA non-entry nodes included
      final poolSubA = AutoSelectPoolResolver.resolve(
        anchorProfile: subA1,
        allProfiles: all,
        settings: const AppSettings(
          autoSelectGoal: AutoSelectGoal.mostStable,
          chainEntryMode: ChainHopMode.profile,
          chainEntryProfileId: 'a4',
        ),
        installedCores: const {VpnCoreType.singBox, VpnCoreType.mihomo},
      );
      expect(poolSubA, isNotNull);
      expect(poolSubA!.candidates.map((p) => p.id).toList(), ['a1', 'a2', 'a3']);
      expect(poolSubA.initialProfileId, 'a2'); // fastest cached in subA!

      // Standalone anchor picks only standalone manual profiles
      final poolManual = AutoSelectPoolResolver.resolve(
        anchorProfile: manual1,
        allProfiles: all,
        settings: const AppSettings(autoSelectGoal: AutoSelectGoal.firstWorking),
        installedCores: const {VpnCoreType.singBox},
      );
      expect(poolManual, isNotNull);
      expect(poolManual!.candidates.map((p) => p.id).toList(), ['m1', 'm2']);
      expect(poolManual.initialProfileId, 'm1'); // first working order!

      // Spread Option A: auto-switches to Mihomo when globalCore == auto
      final poolSpreadAuto = AutoSelectPoolResolver.resolve(
        anchorProfile: subA1,
        allProfiles: all,
        settings: const AppSettings(
          autoSelectGoal: AutoSelectGoal.spread,
          globalCore: VpnCoreType.auto,
        ),
        installedCores: const {VpnCoreType.singBox, VpnCoreType.mihomo},
      );
      expect(poolSpreadAuto, isNotNull);
      expect(poolSpreadAuto!.resolvedCore, VpnCoreType.mihomo);
      expect(poolSpreadAuto.effectiveGoal, AutoSelectGoal.spread);
      expect(poolSpreadAuto.autoSwitchedToMihomo, isTrue);
      expect(poolSpreadAuto.usesSpreadGroup, isTrue);
      expect(poolSpreadAuto.spreadMemberIds.length, 3);

      // Spread Option A: forced sing-box -> honest warning + fallback to Most stable
      final poolSpreadForcedSb = AutoSelectPoolResolver.resolve(
        anchorProfile: subA1,
        allProfiles: all,
        settings: const AppSettings(
          autoSelectGoal: AutoSelectGoal.spread,
          globalCore: VpnCoreType.singBox,
        ),
        installedCores: const {VpnCoreType.singBox, VpnCoreType.mihomo},
      );
      expect(poolSpreadForcedSb, isNotNull);
      expect(poolSpreadForcedSb!.resolvedCore, VpnCoreType.singBox);
      expect(poolSpreadForcedSb.effectiveGoal, AutoSelectGoal.mostStable);
      expect(poolSpreadForcedSb.warning, isNotNull);

      // Manual override disables pool
      final pinned = AutoSelectPoolResolver.resolve(
        anchorProfile: subA1,
        allProfiles: all,
        settings: const AppSettings(autoSelectManualOverride: true),
        installedCores: const {VpnCoreType.singBox, VpnCoreType.mihomo},
      );
      expect(pinned, isNull);
    });

    test('SingBox & Mihomo builders emit multi-node selector and Mihomo Spread load-balance', () {
      final n1 = makeNode('n1', 'FI 1', latencyMs: 30);
      final n2 = makeNode('n2', 'DE 2', latencyMs: 45);
      final n3 = makeNode('n3', 'NL 3', latencyMs: 55);
      final pool = AutoSelectPool(
        goal: AutoSelectGoal.spread,
        effectiveGoal: AutoSelectGoal.spread,
        resolvedCore: VpnCoreType.mihomo,
        candidates: [n1, n2, n3],
        initialProfileId: 'n1',
        spreadMemberIds: const ['n1', 'n2', 'n3'],
      );

      // sing-box multi-node selector
      final sbOut = const SingBoxConfigBuilder().build(
        profile: n1,
        settings: const AppSettings(),
        rules: const [],
        controlPort: 16756,
        autoSelectPool: pool.copyWith(
          resolvedCore: VpnCoreType.singBox,
          effectiveGoal: AutoSelectGoal.mostStable,
        ),
      );
      final sbJson = jsonDecode(sbOut.configContent) as Map<String, dynamic>;
      final outs = (sbJson['outbounds'] as List).cast<Map<String, dynamic>>();
      final sel = outs.firstWhere((o) => o['type'] == 'selector');
      expect(sel['tag'], 'select');
      expect(sel['outbounds'], ['as_n_0', 'as_n_1', 'as_n_2']);
      expect(sel['default'], 'as_n_0');
      expect(sel['interrupt_exist_connections'], isFalse);
      expect((sbJson['route'] as Map<String, dynamic>)['final'], 'select');

      // Mihomo multi-node Spread (load-balance + consistent-hashing)
      final mhOut = const MihomoConfigBuilder().build(
        profile: n1,
        settings: const AppSettings(autoSelectGoal: AutoSelectGoal.spread),
        rules: const [],
        controlPort: 16756,
        autoSelectPool: pool,
      );
      expect(mhOut.configContent, contains('name: tros-spread'));
      expect(mhOut.configContent, contains('type: load-balance'));
      expect(mhOut.configContent, contains('strategy: consistent-hashing'));
      expect(mhOut.configContent, contains('name: AUTO-POOL'));
      expect(mhOut.configContent, contains('- tros-spread'));
      expect(mhOut.configContent, contains('- as_n_0'));
      expect(mhOut.configContent, contains('- as_n_2'));
    });

    test('AutoSelectService live prober fast-paths Most stable & First working and measures Gaming jitter', () async {
      final n1 = makeNode('n1', 'Node 1');
      final n2 = makeNode('n2', 'Node 2');
      final n3 = makeNode('n3', 'Node 3');
      final n4 = makeNode('n4', 'Node 4');

      // 1. Most stable non-initial round probes ONLY current node when healthy
      final msCalls = <String>[];
      final msPool = AutoSelectPool(
        goal: AutoSelectGoal.mostStable,
        effectiveGoal: AutoSelectGoal.mostStable,
        resolvedCore: VpnCoreType.singBox,
        candidates: [n1, n2, n3, n4],
        initialProfileId: 'n2',
      );
      final msRes = await AutoSelectService.probePoolLive(
        pool: msPool,
        controlPort: 16756,
        settings: const AppSettings(),
        currentProfileId: 'n2',
        isInitialRound: false,
        interProbeDelay: Duration.zero,
        probeOverride: (tag) async {
          msCalls.add(tag);
          return 42;
        },
      );
      expect(msCalls, ['as_n_1']); // only current node!
      expect(msRes['n2']?.latencyMs, 42);

      // 2. Gaming sends 4 probes per node and calculates jitter
      final gamingCounts = <String, int>{};
      final gamingSamples = {
        'as_n_0': [40, 42, 38, 40],
        'as_n_1': [30, 90, 25, 85],
      };
      final gamePool = AutoSelectPool(
        goal: AutoSelectGoal.gaming,
        effectiveGoal: AutoSelectGoal.gaming,
        resolvedCore: VpnCoreType.singBox,
        candidates: [n1, n2],
        initialProfileId: 'n1',
      );
      final gameRes = await AutoSelectService.probePoolLive(
        pool: gamePool,
        controlPort: 16756,
        settings: const AppSettings(autoSelectGoal: AutoSelectGoal.gaming),
        currentProfileId: 'n1',
        isInitialRound: true,
        interProbeDelay: Duration.zero,
        probeOverride: (tag) async {
          final i = gamingCounts[tag] ?? 0;
          gamingCounts[tag] = i + 1;
          return gamingSamples[tag]![i];
        },
      );
      expect(gamingCounts['as_n_0'], 4);
      expect(gamingCounts['as_n_1'], 4);
      expect(gameRes['n1']!.jitterMs, lessThan(5));
      expect(gameRes['n2']!.jitterMs, greaterThan(40));
    });
  });

  group('Routing Parity (Hiddify 6.0) & AmneziaVPN Split Tunneling', () {
    final now = DateTime(2026);
    final vlessNode = ServerProfile(
      id: 'rt-1',
      name: 'FI Node',
      protocol: VpnProtocol.vless,
      address: 'fi.example.net',
      port: 443,
      uuidOrPassword: '11111111-1111-1111-1111-111111111111',
      transport: TransportType.tcp,
      security: SecurityType.tls,
      sni: 'fi.example.net',
      createdAt: now,
    );

    test('Normalizers strip URLs, wildcards & brittle Windows app paths', () {
      expect(
        RoutingRule.normalizeSiteEntry('https://www.YouTube.com/watch?v=123'),
        'www.youtube.com',
      );
      expect(RoutingRule.normalizeSiteEntry('*.discord.gg:443'), 'discord.gg');
      expect(
        RoutingRule.normalizeSiteEntry('192.168.50.0/24'),
        '192.168.50.0/24',
      );
      expect(RoutingRule.isIpOrCidr('192.168.50.0/24'), isTrue);
      expect(RoutingRule.normalizeIpCidr('1.2.3.4'), '1.2.3.4/32');
      expect(RoutingRule.normalizeIpCidr('2001:db8::1'), '2001:db8::1/128');

      // Case-insensitive basename extraction for Electron/Discord updates
      expect(
        RoutingRule.normalizeProcessName(
          r'C:\Users\User\AppData\Local\Discord\app-1.0.9165\Discord.exe',
        ),
        'discord.exe',
      );
      expect(RoutingRule.normalizeProcessName('  Steam.EXE '), 'steam.exe');
    });

    test('RoutingRulesCodec imports/exports tros JSON, sing-box JSON, hiddify:// & AmneziaVPN JSON', () {
      // 1. tros JSON round-trip
      final builtIns = RoutingRule.defaultBuiltInRules();
      final custom = RoutingRule(
        id: 'u-1',
        name: 'Dev tools',
        matchType: RuleMatchType.domainSuffix,
        patterns: const ['github.com', 'gitlab.com'],
        action: RoutingAction.proxy,
      );
      final exported = RoutingRulesCodec.exportRulesJson([...builtIns, custom]);
      final imported = RoutingRulesCodec.importRules(exported);
      expect(imported.rules.length, 5);
      expect(imported.rules.last.name, 'Dev tools');
      expect(imported.rules.last.effectivePatterns, ['github.com', 'gitlab.com']);

      // 2. sing-box / Hiddify JSON with remote rule_set URL
      final sbJson = jsonEncode({
        'route': {
          'rule_set': [
            {
              'tag': 'geosite-youtube',
              'type': 'remote',
              'format': 'binary',
              'url': 'https://example.com/geosite-youtube.srs',
            },
          ],
          'rules': [
            {'domain_suffix': ['openai.com', 'chatgpt.com'], 'outbound': 'proxy'},
            {'rule_set': ['geosite-youtube'], 'outbound': 'proxy'},
            {'ip_cidr': ['10.20.0.0/16'], 'outbound': 'direct'},
          ],
        },
      });
      final fromSb = RoutingRulesCodec.importRules(sbJson);
      expect(fromSb.rules.length, 3);
      expect(fromSb.rules[0].matchType, RuleMatchType.domainSuffix);
      expect(fromSb.rules[1].matchType, RuleMatchType.ruleSetUrl);
      expect(fromSb.rules[1].pattern, 'https://example.com/geosite-youtube.srs');
      expect(fromSb.rules[2].action, RoutingAction.direct);

      // 3. Hiddify deep link
      final b64 = base64Url.encode(
        utf8.encode(
          jsonEncode([
            {'domain_suffix': ['netflix.com'], 'outbound': 'proxy'},
          ]),
        ),
      );
      final fromLink = RoutingRulesCodec.importRules(
        'hiddify:///settings/routing-options?routeRule=$b64',
      );
      expect(fromLink.rules.length, 1);
      expect(fromLink.rules.first.pattern, 'netflix.com');

      // 4. AmneziaVPN JSON site list round-trip
      const amneziaJson = '''
[
  {"hostname": "youtube.com", "ip": ""},
  {"hostname": "192.168.77.0/24", "ip": ""},
  {"hostname": "", "ip": "1.1.1.1"}
]
''';
      final sites = RoutingRulesCodec.importAmneziaSiteList(amneziaJson);
      expect(sites, ['youtube.com', '192.168.77.0/24', '1.1.1.1']);
      final reExported = RoutingRulesCodec.exportAmneziaSiteListJson(sites);
      final reparsedSites = RoutingRulesCodec.importAmneziaSiteList(reExported);
      expect(reparsedSites, sites);
    });

    test('AppSettings new Routing fields round-trip & Kill Switch strips non-LAN direct rules', () {
      const s = AppSettings(
        ipv6Mode: Ipv6Mode.ipv6Only,
        resolveDestination: true,
        blockQuicMode: BlockQuicMode.always,
        siteSplitMode: SplitTunnelMode.include,
        siteSplitEntries: ['youtube.com', 'discord.gg'],
        splitTunnelMode: SplitTunnelMode.include,
        splitTunnelApps: ['discord.exe'],
      );
      final reparsed = AppSettings.fromJson(s.toJson());
      expect(reparsed.ipv6Mode, Ipv6Mode.ipv6Only);
      expect(reparsed.resolveDestination, isTrue);
      expect(reparsed.blockQuicMode, BlockQuicMode.always);
      expect(reparsed.siteSplitMode, SplitTunnelMode.include);
      expect(reparsed.siteSplitEntries, ['youtube.com', 'discord.gg']);
      expect(reparsed.hasIncludeSplitTunnel, isTrue);

      // Under Kill Switch, split tunneling is disabled and only built-in LAN survives when allowed
      final ks = reparsed.copyWith(killSwitch: true, killSwitchAllowLan: true);
      expect(ks.effectiveForCore.siteSplitMode, SplitTunnelMode.disabled);
      expect(ks.effectiveForCore.splitTunnelMode, SplitTunnelMode.disabled);
      final builtIns = RoutingRule.defaultBuiltInRules(blockAds: true);
      final filtered = ks.effectiveRulesForCore(builtIns);
      expect(
        filtered.map((r) => r.builtInKey).toList(),
        [BuiltInRuleKeys.lan, BuiltInRuleKeys.ads],
      );
    });

    test('All 3 proxy builders obey strict priority hierarchy & invert default DNS to dns_direct in Include mode', () {
      const settings = AppSettings(
        connectionMode: ConnectionMode.tun,
        resolveDestination: true,
        blockQuicMode: BlockQuicMode.always,
        siteSplitMode: SplitTunnelMode.include,
        siteSplitEntries: ['youtube.com', '198.51.100.42'],
        splitTunnelMode: SplitTunnelMode.include,
        splitTunnelApps: [r'C:\Users\Me\AppData\Local\Discord\Discord.exe'],
      );
      final rules = RoutingRule.defaultBuiltInRules();

      // 1. sing-box
      final sb = const SingBoxConfigBuilder().build(
        profile: vlessNode,
        settings: settings,
        rules: rules,
        controlPort: 16756,
      );
      final sbJson = jsonDecode(sb.configContent) as Map<String, dynamic>;
      final sbDns = sbJson['dns'] as Map<String, dynamic>;
      final sbRoute = sbJson['route'] as Map<String, dynamic>;
      final sbRouteRules = (sbRoute['rules'] as List).cast<Map<String, dynamic>>();
      final sbDnsRules = (sbDns['rules'] as List).cast<Map<String, dynamic>>();

      expect(sbRoute['final'], 'direct');
      // Critical: default DNS MUST be dns_direct in Include mode!
      expect(sbDns['final'], 'dns_direct');
      expect(
        sbDnsRules.any(
          (r) =>
              r['server'] == 'dns_remote' &&
              (r['domain_suffix'] as List?)?.contains('youtube.com') == true,
        ),
        isTrue,
      );
      expect(
        sbDnsRules.any(
          (r) =>
              r['server'] == 'dns_remote' &&
              (r['process_name'] as List?)?.contains('discord.exe') == true,
        ),
        isTrue,
      );

      // Strict priority indices: QUIC -> resolve -> App Split -> Site Split -> LAN/Microsoft
      final idxQuic = sbRouteRules.indexWhere((r) => r['protocol'] == 'quic');
      final idxResolve = sbRouteRules.indexWhere((r) => r['action'] == 'resolve');
      final idxApp = sbRouteRules.indexWhere(
        (r) => (r['process_name'] as List?)?.contains('discord.exe') == true,
      );
      final idxSite = sbRouteRules.indexWhere(
        (r) => (r['domain_suffix'] as List?)?.contains('youtube.com') == true,
      );
      final idxMs = sbRouteRules.indexWhere(
        (r) => (r['domain_suffix'] as List?)?.contains('microsoft.com') == true,
      );
      expect(idxQuic, greaterThan(0));
      expect(idxResolve, greaterThan(idxQuic));
      expect(idxApp, greaterThan(idxResolve));
      expect(idxSite, greaterThan(idxApp));
      expect(idxMs, greaterThan(idxSite));

      // 2. Xray (System Proxy mode — Xray owns routing/DNS directly)
      final xr = const XrayConfigBuilder().build(
        profile: vlessNode,
        settings: settings.copyWith(connectionMode: ConnectionMode.systemProxy),
        rules: rules,
        controlPort: 19091,
      );
      final xrJson = jsonDecode(xr.configContent) as Map<String, dynamic>;
      final xrDnsServers = (xrJson['dns'] as Map<String, dynamic>)['servers'] as List;
      final xrRouting = xrJson['routing'] as Map<String, dynamic>;
      expect(xrRouting['domainStrategy'], 'IPIfNonMatch');
      // Default DNS server[0] must be directDns (77.88.8.8), NOT remoteDns!
      expect(xrDnsServers.first, '77.88.8.8');
      expect(
        xrDnsServers.any(
          (s) =>
              s is Map &&
              (s['domains'] as List?)?.contains('domain:youtube.com') == true,
        ),
        isTrue,
      );

      // 3. Mihomo
      final mh = const MihomoConfigBuilder().build(
        profile: vlessNode,
        settings: settings,
        rules: rules,
        controlPort: 16756,
      );
      expect(mh.configContent, contains('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'));
      expect(mh.configContent, contains('PROCESS-NAME,discord.exe,PROXY'));
      expect(mh.configContent, contains('DOMAIN-SUFFIX,youtube.com,PROXY'));
      expect(mh.configContent, contains('IP-CIDR,198.51.100.42/32,PROXY'));
      expect(mh.configContent, contains('MATCH,DIRECT'));
      expect(mh.configContent, contains('respect-rules: true'));
      expect(mh.configContent, contains('nameserver-policy:'));
      expect(mh.configContent, contains('"+.youtube.com": "tcp://1.1.1.1:53#PROXY"'));
      expect(
        mh.configContent.indexOf('PROCESS-NAME,discord.exe,PROXY'),
        lessThan(mh.configContent.indexOf('DOMAIN-SUFFIX,youtube.com,PROXY')),
      );

      // 4. AmneziaWG IP/CIDR include support + honest domain warning
      final awgNode = ServerProfile(
        id: 'awg-1',
        name: 'AWG',
        protocol: VpnProtocol.amneziaWg,
        address: '198.51.100.9',
        port: 51820,
        uuidOrPassword: 'PRIV',
        publicKey: 'PUB',
        createdAt: now,
      );
      final awg = const AmneziaWgConfigBuilder().build(
        profile: awgNode,
        settings: settings,
        rules: rules,
        controlPort: 19093,
      );
      expect(awg.configContent, contains('AllowedIPs = 198.51.100.42/32'));
      expect(awg.warnings, isNotEmpty);
    });
  });

  group('DNS Section — Hiddify 6.0 Parity, Validator, Probe & 4-Core Builders', () {
    test('AppSettings defaults heal legacy Yandex typo 77.88.88.8 -> 77.88.8.8 and persist domain strategies', () {
      const defaults = AppSettings();
      expect(defaults.remoteDns, 'tcp://1.1.1.1');
      expect(defaults.directDns, '77.88.8.8');
      expect(defaults.remoteDnsDomainStrategy, DnsDomainStrategy.preferIpv4);
      expect(defaults.directDnsDomainStrategy, DnsDomainStrategy.preferIpv4);
      expect(defaults.enableFakeDns, isTrue);
      expect(defaults.tunMtu, 1500);
      // With default ipv6Mode == disable, effective DNS strategies MUST enforce ipv4_only.
      expect(defaults.effectiveRemoteDnsStrategy, 'ipv4_only');
      expect(defaults.effectiveDirectDnsStrategy, 'ipv4_only');

      final healed = AppSettings.fromJson({
        'directDns': '77.88.88.8',
        'ipv6Mode': 'prefer_ipv4',
        'remoteDnsDomainStrategy': 'prefer_ipv6',
        'directDnsDomainStrategy': 'ipv4_only',
      });
      expect(healed.directDns, '77.88.8.8');
      expect(healed.remoteDnsDomainStrategy, DnsDomainStrategy.preferIpv6);
      expect(healed.directDnsDomainStrategy, DnsDomainStrategy.ipv4Only);
      expect(healed.effectiveRemoteDnsStrategy, 'prefer_ipv6');
      expect(healed.effectiveDirectDnsStrategy, 'ipv4_only');

      final autoMapped = const AppSettings(
        ipv6Mode: Ipv6Mode.disable,
        remoteDnsDomainStrategy: DnsDomainStrategy.preferIpv4,
        directDnsDomainStrategy: DnsDomainStrategy.preferIpv4,
      );
      expect(autoMapped.effectiveRemoteDnsStrategy, 'ipv4_only');
      expect(autoMapped.effectiveDirectDnsStrategy, 'ipv4_only');
    });

    test('DnsConfigCatalog validates all supported schemes and rejects malformed input', () {
      for (final validAddr in [
        'https://1.1.1.1/dns-query',
        'https://common.dot.dns.yandex.net/dns-query',
        'h3://1.1.1.1/dns-query',
        'tls://1.1.1.1',
        'tls://dns.google:853',
        'quic://dns.adguard-dns.com',
        'tcp://8.8.8.8:53',
        'udp://77.88.8.8',
        '77.88.8.8',
        '77.88.8.8:5353',
        '2606:4700:4700::1111',
        '[2606:4700:4700::1111]:53',
        'dhcp://auto',
        'dhcp://Ethernet',
        'local',
      ]) {
        final res = DnsConfigCatalog.validate(validAddr);
        expect(res.valid, isTrue, reason: 'Expected valid: $validAddr (${res.errorEn})');
        expect(res.parsed, isNotNull);
      }

      for (final invalidAddr in [
        '',
        '   ',
        'http://1.1.1.1/dns-query',
        'ftp://1.1.1.1',
        'fakeip',
        'https://1.1.1.1 /dns-query',
        '999.1.1.1',
        '77.88.8.8:99999',
        'dhcp://',
      ]) {
        final res = DnsConfigCatalog.validate(invalidAddr);
        expect(res.valid, isFalse, reason: 'Expected invalid: $invalidAddr');
        expect(res.errorRu, isNotNull);
        expect(res.errorEn, isNotNull);
      }

      // Core & ISP warnings
      final awgWarn = DnsConfigCatalog.validate(
        'https://dns.adguard-dns.com/dns-query',
        isRemote: true,
        activeCore: VpnCoreType.amneziaWg,
      );
      expect(awgWarn.valid, isTrue);
      expect(awgWarn.warningRu, isNotNull);

      final cfDirectWarn = DnsConfigCatalog.validate(
        'https://1.1.1.1/dns-query',
        isRemote: false,
      );
      expect(cfDirectWarn.valid, isTrue);
      expect(cfDirectWarn.warningRu, contains('ТСПУ'));
    });

    test('DnsProbeService builds and parses RFC 1035 A-record query/response packets', () {
      const txId = 0x42AF;
      final query = DnsProbeService.buildARecordQuery('example.com', txId: txId);
      expect(query.length, greaterThan(16));
      expect((query[0] << 8) | query[1], txId);

      // Synthetic RFC 1035 response answering example.com -> 93.184.216.34
      final response = Uint8List.fromList([
        0x42, 0xAF, // TXID
        0x81, 0x80, // QR=1, RD=1, RA=1, RCODE=0
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x01, // ANCOUNT=1
        0x00, 0x00, 0x00, 0x00,
        // Question: example.com A IN
        7, ...'example'.codeUnits, 3, ...'com'.codeUnits, 0,
        0x00, 0x01, 0x00, 0x01,
        // Answer: pointer to offset 12 (0xC00C), TYPE=A, CLASS=IN, TTL=60, RDLEN=4, IP
        0xC0, 0x0C,
        0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x04,
        93, 184, 216, 34,
      ]);

      final parsed = DnsProbeService.parseARecordResponse(
        response,
        expectedTxId: txId,
      );
      expect(parsed.valid, isTrue);
      expect(parsed.rcode, 0);
      expect(parsed.firstIpv4, '93.184.216.34');

      final badTx = DnsProbeService.parseARecordResponse(
        response,
        expectedTxId: 0x1111,
      );
      expect(badTx.valid, isFalse);
    });

    test('All 4 core builders emit upgraded DNS schemes, optimistic cache, store_fakeip, FakeIP bypasses & strategies', () {
      final now = DateTime.utc(2026, 12, 13);
      final vlessNode = ServerProfile(
        id: 'dns-vless',
        name: 'DNS Node',
        protocol: VpnProtocol.vless,
        address: 'hub.example.com',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        security: SecurityType.reality,
        sni: 'www.microsoft.com',
        publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        shortId: '01020304',
        createdAt: now,
      );
      const settings = AppSettings(
        connectionMode: ConnectionMode.tun,
        dnsMode: DnsMode.fakeIp,
        remoteDns: 'quic://dns.adguard-dns.com',
        remoteDnsDomainStrategy: DnsDomainStrategy.preferIpv4,
        directDns: 'https://common.dot.dns.yandex.net/dns-query',
        directDnsDomainStrategy: DnsDomainStrategy.ipv4Only,
        ipv6Mode: Ipv6Mode.preferIpv4,
      );
      final rules = RoutingRule.defaultBuiltInRules();

      // 1. sing-box 1.14
      final sb = const SingBoxConfigBuilder().build(
        profile: vlessNode,
        settings: settings,
        rules: rules,
        controlPort: 16756,
      );
      final sbJson = jsonDecode(sb.configContent) as Map<String, dynamic>;
      final sbDns = sbJson['dns'] as Map<String, dynamic>;
      final sbServers = (sbDns['servers'] as List).cast<Map<String, dynamic>>();
      final sbDnsRules = (sbDns['rules'] as List).cast<Map<String, dynamic>>();
      final sbExp = sbJson['experimental'] as Map<String, dynamic>;
      final sbRoute = sbJson['route'] as Map<String, dynamic>;

      expect(sbDns['optimistic'], isTrue);
      expect(sbDns['strategy'], 'prefer_ipv4');
      expect(sbRoute['default_domain_resolver'], {
        'server': 'dns_direct',
        'strategy': 'ipv4_only',
      });
      expect(sbExp['cache_file'], {
        'enabled': true,
        'path': 'cache.db',
        'store_fakeip': true,
        'store_dns': true,
      });
      // Hostname DNS servers auto-attach IP-based dns_bootstrap (never local/svchost)
      expect(
        sbServers.any(
          (s) =>
              s['tag'] == 'dns_bootstrap' &&
              s['type'] == 'udp' &&
              s['server'] == '77.88.8.8',
        ),
        isTrue,
      );
      expect(
        sbServers.any((s) => s['tag'] == 'dns_bootstrap' && s['type'] == 'local'),
        isFalse,
      );
      expect(sbServers.any((s) => s['tag'] == 'dns_remote' && s['type'] == 'quic' && s['server'] == 'dns.adguard-dns.com'), isTrue);
      expect(sbServers.any((s) => s['tag'] == 'dns_direct' && s['type'] == 'https' && s['server'] == 'common.dot.dns.yandex.net'), isTrue);
      // Automatic under-the-hood FakeIP bypasses (LAN, NCSI/NTP, STUN)
      expect(sbDnsRules.any((r) => (r['domain_suffix'] as List?)?.contains('.local') == true && r['server'] == 'dns_direct'), isTrue);
      expect(sbDnsRules.any((r) => (r['domain_suffix'] as List?)?.contains('msftconnecttest.com') == true && r['server'] == 'dns_direct'), isTrue);
      expect(sbDnsRules.any((r) => (r['domain'] as List?)?.contains('stun.l.google.com') == true && r['server'] == 'dns_remote'), isTrue);

      // Verify Kill Switch redirects Windows NCSI/NTP to dns_remote (zero leak)
      final ksSettings = settings.copyWith(killSwitch: true).effectiveForCore;
      final sbKs = const SingBoxConfigBuilder().build(
        profile: vlessNode,
        settings: ksSettings,
        rules: settings.effectiveRulesForCore(rules),
        controlPort: 16756,
      );
      final sbKsDnsRules = ((jsonDecode(sbKs.configContent) as Map<String, dynamic>)['dns']['rules'] as List)
          .cast<Map<String, dynamic>>();
      expect(
        sbKsDnsRules.any((r) => (r['domain_suffix'] as List?)?.contains('msftconnecttest.com') == true && r['server'] == 'dns_remote'),
        isTrue,
      );

      // 2. Xray-core 26 (System Proxy mode: valid dns.queryStrategy UseIP, never invalid UseIPv4v6!)
      final xr = const XrayConfigBuilder().build(
        profile: vlessNode,
        settings: settings.copyWith(connectionMode: ConnectionMode.systemProxy),
        rules: rules,
        controlPort: 19091,
      );
      final xrJson = jsonDecode(xr.configContent) as Map<String, dynamic>;
      final xrDns = xrJson['dns'] as Map<String, dynamic>;
      final xrOutbounds = (xrJson['outbounds'] as List).cast<Map<String, dynamic>>();
      final freedom = xrOutbounds.firstWhere((o) => o['tag'] == 'direct');
      expect(xrDns['queryStrategy'], 'UseIP');
      expect(
        ((freedom['streamSettings'] as Map<String, dynamic>)['sockopt']
            as Map<String, dynamic>)['domainStrategy'],
        'UseIPv4',
      );
      expect((xrDns['servers'] as List).first, 'quic://dns.adguard-dns.com');
      expect((xrDns['servers'] as List).last, 'localhost');

      // 3. Mihomo v1.19
      final mh = const MihomoConfigBuilder().build(
        profile: vlessNode,
        settings: settings,
        rules: rules,
        controlPort: 16756,
      );
      expect(mh.configContent, contains('store-fake-ip: true'));
      expect(mh.configContent, contains('proxy-server-nameserver:'));
      expect(mh.configContent, contains('fake-ip-filter:'));
      expect(mh.configContent, contains('"*.local"'));
      expect(mh.configContent, contains('"stun.*.*"'));

      // 4. AmneziaWG extracts IP from DoH URL and warns honestly on FakeIP
      final awgNode = ServerProfile(
        id: 'dns-awg',
        name: 'AWG',
        protocol: VpnProtocol.amneziaWg,
        address: '198.51.100.9',
        port: 51820,
        uuidOrPassword: 'PRIV',
        publicKey: 'PUB',
        createdAt: now,
      );
      final awg = const AmneziaWgConfigBuilder().build(
        profile: awgNode,
        settings: const AppSettings(
          dnsMode: DnsMode.fakeIp,
          remoteDns: 'https://1.1.1.1/dns-query',
        ),
        rules: rules,
        controlPort: 19093,
      );
      expect(awg.configContent, contains('DNS = 1.1.1.1'));
      expect(awg.warnings.any((w) => w.contains('FakeIP')), isTrue);
    });
  });

  group('Inbounds Section — Hiddify 6.0 Parity, Port Validator, Auth & 4-Core Builders', () {
    test('AppSettings defaults, legacy allowLan migration, TUN proxy gating & Kill Switch locks', () {
      const defaults = AppSettings();
      expect(defaults.mixedPort, 20808);
      expect(defaults.lanSharingPort, 12338);
      expect(defaults.directPort, 12337);
      expect(defaults.localProxyEnabled, isTrue);
      expect(defaults.keepLocalProxyInTun, isFalse);
      expect(defaults.requireLocalProxyAuth, isFalse);
      expect(defaults.lanSharingEnabled, isFalse);
      expect(defaults.directPortEnabled, isFalse);

      // In System Proxy mode local proxy is active; in TUN without keepLocalProxyInTun it closes.
      expect(defaults.isLocalProxyActive, isTrue);
      expect(defaults.copyWith(connectionMode: ConnectionMode.tun).isLocalProxyActive, isFalse);
      expect(
        defaults
            .copyWith(connectionMode: ConnectionMode.tun, keepLocalProxyInTun: true)
            .isLocalProxyActive,
        isTrue,
      );

      // Legacy allowLan: true migrates cleanly into lanSharingEnabled: true.
      final migrated = AppSettings.fromJson({'allowLan': true});
      expect(migrated.lanSharingEnabled, isTrue);
      expect(migrated.allowLan, isTrue);

      // Kill Switch forcibly disables directPortEnabled and blocks LAN sharing when LAN is disallowed.
      const ksActive = AppSettings(
        killSwitch: true,
        killSwitchAllowLan: false,
        lanSharingEnabled: true,
        directPortEnabled: true,
      );
      expect(ksActive.isDirectPortActive, isFalse);
      expect(ksActive.effectiveForCore.directPortEnabled, isFalse);
      expect(ksActive.effectiveForCore.lanSharingEnabled, isFalse);
    });

    test('InboundsHelper validates port ranges, conflicts, password generation & proxy URLs', () {
      const s = AppSettings(
        mixedPort: 20808,
        lanSharingPort: 12338,
        directPort: 12337,
        clashApiPort: 16756,
      );

      // Valid edits
      expect(
        InboundsHelper.validatePort(
          raw: '20810',
          kind: InboundPortKind.mixed,
          settings: s,
        ).valid,
        isTrue,
      );
      // Out of range / non-numeric
      expect(
        InboundsHelper.validatePort(
          raw: '80',
          kind: InboundPortKind.mixed,
          settings: s,
        ).valid,
        isFalse,
      );
      expect(
        InboundsHelper.validatePort(
          raw: 'abc',
          kind: InboundPortKind.direct,
          settings: s,
        ).valid,
        isFalse,
      );
      // Conflicts between mixed, mixed+1 (Xray HTTP), lanSharing, direct, clashApi, IPC
      expect(
        InboundsHelper.validatePort(
          raw: '12338',
          kind: InboundPortKind.mixed,
          settings: s,
        ).valid,
        isFalse,
      );
      expect(
        InboundsHelper.validatePort(
          raw: '20809',
          kind: InboundPortKind.lanSharing,
          settings: s,
        ).valid,
        isFalse,
      );
      expect(
        InboundsHelper.validatePort(
          raw: '16756',
          kind: InboundPortKind.direct,
          settings: s,
        ).valid,
        isFalse,
      );
      expect(
        InboundsHelper.validatePort(
          raw: '20899',
          kind: InboundPortKind.lanSharing,
          settings: s,
        ).valid,
        isFalse,
      );

      final pwd = InboundsHelper.generateProxyPassword();
      expect(pwd.length, 12);
      expect(RegExp(r'[0O1lI]').hasMatch(pwd), isFalse);

      expect(
        InboundsHelper.buildHttpProxyUrl(
          host: '192.168.1.42',
          port: 12338,
          password: 'SecRet@99',
        ),
        'http://tros:SecRet%4099@192.168.1.42:12338',
      );
      expect(
        InboundsHelper.buildSocks5ProxyUrl(
          host: '192.168.1.42',
          port: 12338,
          password: 'SecRet@99',
        ),
        'socks5://tros:SecRet%4099@192.168.1.42:12338',
      );

      final bridge = InboundsHelper.xrayTunBridgePort(s);
      expect(bridge, isNot(s.mixedPort));
      expect(bridge, isNot(s.lanSharingPort));
      expect(bridge, isNot(s.directPort));
    });

    test('All 4 core builders honor TUN close-local-proxy, authenticated LAN sharing, and direct port', () {
      final now = DateTime.utc(2026, 12, 13);
      final vlessNode = ServerProfile(
        id: 'inb-vless',
        name: 'Inbound Node',
        protocol: VpnProtocol.vless,
        address: 'hub.example.com',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        security: SecurityType.reality,
        sni: 'www.microsoft.com',
        publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        shortId: '01020304',
        createdAt: now,
      );
      final rules = RoutingRule.defaultBuiltInRules();

      // Case 1: Pure TUN with keepLocalProxyInTun = false -> mixed-in is NOT opened!
      const pureTunSettings = AppSettings(
        connectionMode: ConnectionMode.tun,
        keepLocalProxyInTun: false,
        lanSharingEnabled: false,
        directPortEnabled: false,
      );
      final sbPure = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: vlessNode,
              settings: pureTunSettings,
              rules: rules,
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbPureInbounds =
          (sbPure['inbounds'] as List).cast<Map<String, dynamic>>();
      expect(sbPureInbounds.any((i) => i['tag'] == 'mixed-in'), isFalse);
      expect(sbPureInbounds.any((i) => i['tag'] == 'tun-in'), isTrue);

      final mhPure = const MihomoConfigBuilder().build(
        profile: vlessNode,
        settings: pureTunSettings,
        rules: rules,
        controlPort: 16756,
      );
      expect(mhPure.configContent, isNot(contains('listeners:')));
      expect(mhPure.configContent, contains('tun:'));

      // Case 2: TUN + keepLocalProxyInTun + auth + Secure LAN sharing + direct port
      const fullInbounds = AppSettings(
        connectionMode: ConnectionMode.tun,
        keepLocalProxyInTun: true,
        requireLocalProxyAuth: true,
        lanSharingEnabled: true,
        lanSharingPort: 12338,
        proxyPassword: 'MyStrongPass9',
        directPortEnabled: true,
        directPort: 12337,
      );
      final sbFull = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: vlessNode,
              settings: fullInbounds,
              rules: rules,
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbInb = (sbFull['inbounds'] as List).cast<Map<String, dynamic>>();
      final sbRouteRules =
          (sbFull['route']['rules'] as List).cast<Map<String, dynamic>>();
      final sbDnsRules =
          (sbFull['dns']['rules'] as List).cast<Map<String, dynamic>>();

      final mixedIn = sbInb.firstWhere((i) => i['tag'] == 'mixed-in');
      final lanIn = sbInb.firstWhere((i) => i['tag'] == 'lan-in');
      final directIn = sbInb.firstWhere((i) => i['tag'] == 'direct-in');

      expect(mixedIn['listen'], '127.0.0.1');
      expect(mixedIn['listen_port'], 20808);
      expect((mixedIn['users'] as List).first['password'], 'MyStrongPass9');
      expect(lanIn['listen'], '0.0.0.0');
      expect(lanIn['listen_port'], 12338);
      expect((lanIn['users'] as List).first['username'], 'tros');
      expect(directIn['listen'], '127.0.0.1');
      expect(directIn['listen_port'], 12337);
      expect(
        sbRouteRules.any(
          (r) =>
              (r['inbound'] as List?)?.contains('direct-in') == true &&
              r['outbound'] == 'direct',
        ),
        isTrue,
      );
      expect(
        sbDnsRules.any(
          (r) =>
              (r['inbound'] as List?)?.contains('direct-in') == true &&
              r['server'] == 'dns_direct',
        ),
        isTrue,
      );

      // Mihomo listeners: mixed-in + lan-in + direct-in (proxy: DIRECT)
      final mhFull = const MihomoConfigBuilder().build(
        profile: vlessNode,
        settings: fullInbounds,
        rules: rules,
        controlPort: 16756,
      );
      expect(mhFull.configContent, contains('listeners:'));
      expect(mhFull.configContent, contains('name: mixed-in'));
      expect(mhFull.configContent, contains('name: lan-in'));
      expect(mhFull.configContent, contains('listen: 0.0.0.0'));
      expect(mhFull.configContent, contains('port: 12338'));
      expect(mhFull.configContent, contains('name: direct-in'));
      expect(mhFull.configContent, contains('proxy: DIRECT'));
      expect(mhFull.configContent, contains('password: "MyStrongPass9"'));

      // Xray System Proxy mode: auth + lan-http-in + lan-socks-in + direct-in -> direct
      final xrSys = const XrayConfigBuilder().build(
        profile: vlessNode,
        settings: fullInbounds.copyWith(connectionMode: ConnectionMode.systemProxy),
        rules: rules,
        controlPort: 19091,
      );
      final xrJson = jsonDecode(xrSys.configContent) as Map<String, dynamic>;
      final xrInb = (xrJson['inbounds'] as List).cast<Map<String, dynamic>>();
      final xrRoutes =
          (xrJson['routing']['rules'] as List).cast<Map<String, dynamic>>();
      expect(xrInb.any((i) => i['tag'] == 'lan-http-in' && i['port'] == 12338), isTrue);
      expect(xrInb.any((i) => i['tag'] == 'lan-socks-in' && i['port'] == 12339), isTrue);
      expect(xrInb.any((i) => i['tag'] == 'direct-in' && i['port'] == 12337), isTrue);
      expect(
        xrRoutes.any(
          (r) =>
              (r['inboundTag'] as List?)?.contains('direct-in') == true &&
              r['outboundTag'] == 'direct',
        ),
        isTrue,
      );

      // Xray TUN mode: Xray listens only on internal loopback bridge, while pre-core owns inbounds
      final xrTun = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: vlessNode,
              settings: fullInbounds,
              rules: rules,
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final xrTunInb = (xrTun['inbounds'] as List).cast<Map<String, dynamic>>();
      expect(xrTunInb.length, 2); // socks-in bridge + api-in
      expect(
        xrTunInb.first['port'],
        InboundsHelper.xrayTunBridgePort(fullInbounds),
      );
    });
  });

  group('TLS tricks (Hiddify 6.0 parity + finalmask.tcp + sing-box native + ECH + Mihomo smux)', () {
    final tlsNode = ServerProfile(
      id: 'tls-node',
      name: 'TLS Node',
      protocol: VpnProtocol.vless,
      address: '198.51.100.77',
      port: 443,
      uuidOrPassword: '11111111-2222-3333-4444-555555555555',
      transport: TransportType.tcp,
      security: SecurityType.tls,
      sni: 'cdn.example.com',
      fingerprint: '',
      createdAt: DateTime(2026),
    );

    final realityNode = ServerProfile(
      id: 'reality-node',
      name: 'Reality Node',
      protocol: VpnProtocol.vless,
      address: '198.51.100.88',
      port: 443,
      uuidOrPassword: '11111111-2222-3333-4444-555555555555',
      flow: 'xtls-rprx-vision',
      transport: TransportType.tcp,
      security: SecurityType.reality,
      sni: 'www.microsoft.com',
      publicKey: 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8',
      shortId: 'abcd',
      fingerprint: 'chrome',
      createdAt: DateTime(2026),
    );

    final hy2Node = ServerProfile(
      id: 'hy2-node',
      name: 'Hy2 Node',
      protocol: VpnProtocol.hysteria2,
      address: '198.51.100.99',
      port: 8443,
      uuidOrPassword: 'secret',
      transport: TransportType.quic,
      security: SecurityType.tls,
      sni: 'hy2.example.net',
      createdAt: DateTime(2026),
    );

    test('Range validator, SNI case randomizer, and AppSettings round-trip work accurately', () {
      expect(
        TlsTricksHelper.validateRange(
          ' 10 - 30 ',
          minAllowed: 1,
          maxAllowed: 1500,
          isEn: false,
        ).normalized,
        '10-30',
      );
      expect(
        TlsTricksHelper.validateRange(
          '25',
          minAllowed: 1,
          maxAllowed: 1500,
          isEn: false,
        ).normalized,
        '25',
      );
      expect(
        TlsTricksHelper.validateRange(
          '50-10',
          minAllowed: 1,
          maxAllowed: 1500,
          isEn: false,
        ).isValid,
        isFalse,
      );
      expect(
        TlsTricksHelper.validateRange(
          'abc',
          minAllowed: 1,
          maxAllowed: 1500,
          isEn: false,
        ).isValid,
        isFalse,
      );
      expect(
        TlsTricksHelper.validateRange(
          '0-10',
          minAllowed: 1,
          maxAllowed: 1500,
          isEn: false,
        ).isValid,
        isFalse,
      );

      final mixed = TlsTricksHelper.randomizeSniCase(
        'cdn.example.com',
        random: Random(42),
      );
      expect(mixed.toLowerCase(), 'cdn.example.com');
      expect(mixed != 'cdn.example.com', isTrue);
      expect(mixed != 'CDN.EXAMPLE.COM', isTrue);
      expect(TlsTricksHelper.randomizeSniCase('1.1.1.1'), '1.1.1.1');
      expect(TlsTricksHelper.randomizeSniCase('2001:db8::1'), '2001:db8::1');

      const s = AppSettings(
        tlsFragmentEnabled: true,
        tlsFragmentPackets: TlsFragmentPackets.p1_3,
        tlsFragmentLength: '10-20',
        tlsFragmentInterval: '5-15',
        singBoxFragmentMode: SingBoxFragmentMode.both,
        tlsMixedSniCase: true,
        tlsEchEnabled: true,
        muxEnabled: true,
        utlsFingerprint: 'randomized',
      );
      final restored = AppSettings.fromJson({
        ...s.toJson(),
        'sniffingEnabled': false, // legacy disabled flag must be upgraded to true
      });
      expect(restored.tlsFragmentEnabled, isTrue);
      expect(restored.tlsFragmentPackets, TlsFragmentPackets.p1_3);
      expect(restored.tlsFragmentLength, '10-20');
      expect(restored.tlsFragmentInterval, '5-15');
      expect(restored.singBoxFragmentMode, SingBoxFragmentMode.both);
      expect(restored.tlsMixedSniCase, isTrue);
      expect(restored.tlsEchEnabled, isTrue);
      expect(restored.sniffingEnabled, isTrue);
      expect(restored.muxEnabled, isTrue);
      expect(restored.utlsFingerprint, 'randomized');
    });

    test('Auto core Option A prefers Xray for TCP+TLS/REALITY when fragmentation is enabled', () {
      expect(
        tlsNode.resolveCore(VpnCoreType.auto, tlsFragmentEnabled: false),
        VpnCoreType.singBox,
      );
      expect(
        tlsNode.resolveCore(VpnCoreType.auto, tlsFragmentEnabled: true),
        VpnCoreType.xray,
      );
      expect(
        realityNode.resolveCore(VpnCoreType.auto, tlsFragmentEnabled: true),
        VpnCoreType.xray,
      );
      // UDP/QUIC protocols stay on sing-box even when fragmentation is ON.
      expect(
        hy2Node.resolveCore(VpnCoreType.auto, tlsFragmentEnabled: true),
        VpnCoreType.singBox,
      );
      // Explicit global or per-profile sing-box override is strictly respected.
      expect(
        tlsNode.resolveCore(VpnCoreType.singBox, tlsFragmentEnabled: true),
        VpnCoreType.singBox,
      );
    });

    test('SingBoxConfigBuilder emits native tls.fragment/record_fragment, ECH, mixed SNI (TLS only), and suppresses Windows engine', () {
      const s = AppSettings(
        useSystemTls: true,
        tlsFragmentEnabled: true,
        tlsFragmentInterval: '5-15',
        singBoxFragmentMode: SingBoxFragmentMode.both,
        tlsMixedSniCase: true,
        tlsEchEnabled: true,
        muxEnabled: true,
      );

      final tlsBuilt = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: tlsNode,
              settings: s,
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final tlsOut = (tlsBuilt['outbounds'] as List).first as Map<String, dynamic>;
      final tlsObj = tlsOut['tls'] as Map<String, dynamic>;
      expect(tlsObj['fragment'], isTrue);
      expect(tlsObj['record_fragment'], isTrue);
      expect(tlsObj['fragment_fallback_delay'], '15ms');
      expect((tlsObj['ech'] as Map<String, dynamic>)['enabled'], isTrue);
      expect(tlsObj.containsKey('engine'), isFalse); // Windows SChannel auto-disabled!
      expect((tlsObj['server_name'] as String).toLowerCase(), 'cdn.example.com');
      expect(tlsObj['server_name'] != 'cdn.example.com', isTrue);
      expect((tlsOut['multiplex'] as Map<String, dynamic>)['padding'], isTrue);

      // REALITY skips mixed SNI & ECH, keeps native fragment, and skips mux due to Vision flow.
      final realityBuilt = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: realityNode,
              settings: s.copyWith(singBoxFragmentMode: SingBoxFragmentMode.record),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final rOut = (realityBuilt['outbounds'] as List).first as Map<String, dynamic>;
      final rTls = rOut['tls'] as Map<String, dynamic>;
      expect(rTls['server_name'], 'www.microsoft.com');
      expect(rTls.containsKey('ech'), isFalse);
      expect(rTls['record_fragment'], isTrue);
      expect(rTls.containsKey('fragment'), isFalse);
      expect(rOut.containsKey('multiplex'), isFalse);
    });

    test('XrayConfigBuilder uses finalmask.tcp (including Chain entry hop), ECH, and mixed SNI for TLS only', () {
      const s = AppSettings(
        tlsFragmentEnabled: true,
        tlsFragmentPackets: TlsFragmentPackets.p1_3,
        tlsFragmentLength: '10-20',
        tlsFragmentInterval: '5-15',
        tlsMixedSniCase: true,
        tlsEchEnabled: true,
        directDns: '77.88.8.8',
      );

      final tlsBuilt = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: tlsNode,
              settings: s,
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final outbounds = (tlsBuilt['outbounds'] as List).cast<Map<String, dynamic>>();
      expect(outbounds.any((o) => o['tag'] == 'fragment'), isFalse);
      final proxyStream = outbounds.first['streamSettings'] as Map<String, dynamic>;
      final fm = ((proxyStream['finalmask']['tcp']) as List).first as Map<String, dynamic>;
      expect(fm['type'], 'fragment');
      expect(fm['settings']['packets'], '1-3');
      expect(fm['settings']['length'], '10-20');
      expect(fm['settings']['delay'], '5-15');
      expect(proxyStream['sockopt']['tcpNoDelay'], isTrue);
      final tlsSettings = proxyStream['tlsSettings'] as Map<String, dynamic>;
      expect((tlsSettings['serverName'] as String).toLowerCase(), 'cdn.example.com');
      expect(tlsSettings['serverName'] != 'cdn.example.com', isTrue);
      expect(tlsSettings['echConfigList'], 'cdn.example.com+udp://77.88.8.8');

      // Chained mode: finalmask.tcp goes onto chain-entry, proxy dials via chain-entry without inner fragment.
      final chainedBuilt = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: realityNode,
              settings: s,
              rules: const [],
              controlPort: 19091,
              chain: ChainContext(entryHop: tlsNode),
            )
            .configContent,
      ) as Map<String, dynamic>;
      final chainOuts =
          (chainedBuilt['outbounds'] as List).cast<Map<String, dynamic>>();
      final proxyOut = chainOuts.firstWhere((o) => o['tag'] == 'proxy');
      final entryOut = chainOuts.firstWhere((o) => o['tag'] == 'chain-entry');
      expect(proxyOut['streamSettings']['sockopt']['dialerProxy'], 'chain-entry');
      expect(
        (proxyOut['streamSettings'] as Map).containsKey('finalmask'),
        isFalse,
      );
      expect(
        (proxyOut['streamSettings']['realitySettings'] as Map)['serverName'],
        'www.microsoft.com',
      );
      expect(
        entryOut['streamSettings']['finalmask']['tcp'][0]['settings']['packets'],
        '1-3',
      );
    });

    test('MihomoConfigBuilder emits smux+padding, ech-opts, mixed SNI (TLS only), and honest fragment warning', () {
      const s = AppSettings(
        tlsFragmentEnabled: true,
        tlsMixedSniCase: true,
        tlsEchEnabled: true,
        muxEnabled: true,
      );

      final mhTls = const MihomoConfigBuilder().build(
        profile: tlsNode,
        settings: s,
        rules: const [],
        controlPort: 16756,
      );
      expect(mhTls.warnings.any((w) => w.contains('Mihomo')), isTrue);
      expect(mhTls.configContent, contains('smux:'));
      expect(mhTls.configContent, contains('protocol: "h2mux"'));
      expect(mhTls.configContent, contains('padding: true'));
      expect(mhTls.configContent, contains('ech-opts:'));
      expect(mhTls.configContent, contains('enable: true'));
      expect(mhTls.configContent, isNot(contains('servername: "cdn.example.com"')));

      // REALITY + Vision flow skips smux, ech-opts, and mixed SNI.
      final mhReality = const MihomoConfigBuilder().build(
        profile: realityNode,
        settings: s,
        rules: const [],
        controlPort: 16756,
      );
      expect(mhReality.configContent, contains('servername: "www.microsoft.com"'));
      expect(mhReality.configContent, isNot(contains('smux:')));
      expect(mhReality.configContent, isNot(contains('ech-opts:')));

      // Compatibility line returns null when all tricks off, concise summary when enabled.
      expect(
        TlsTricksHelper.buildCompatibilityLine(
          realityNode,
          const AppSettings(),
          isEn: false,
        ),
        isNull,
      );
      final summary = TlsTricksHelper.buildCompatibilityLine(
        realityNode,
        s,
        isEn: false,
      );
      expect(summary, isNotNull);
      expect(summary, contains('Xray'));
      expect(summary, contains('finalmask'));
      expect(summary, contains('REALITY'));
    });
  });

  group('CoreSelectionEngine, Clash YAML auto-detect & Silent 1x Fallback', () {
    final now = DateTime(2026);
    const allCores = {
      VpnCoreType.singBox,
      VpnCoreType.xray,
      VpnCoreType.mihomo,
      VpnCoreType.amneziaWg,
    };
    const noAwgCores = {
      VpnCoreType.singBox,
      VpnCoreType.xray,
      VpnCoreType.mihomo,
    };

    final vlessReality = ServerProfile(
      id: 'vless-r',
      name: 'FI VLESS REALITY',
      protocol: VpnProtocol.vless,
      address: 'fi.example.com',
      port: 443,
      uuidOrPassword: '11111111-2222-3333-4444-555555555555',
      transport: TransportType.tcp,
      security: SecurityType.reality,
      sni: 'www.microsoft.com',
      publicKey: 'PUBKEY',
      preferredCore: VpnCoreType.xray, // Legacy pinned override must be ignored!
      createdAt: now,
    );

    final vlessTls = ServerProfile(
      id: 'vless-t',
      name: 'DE VLESS TLS',
      protocol: VpnProtocol.vless,
      address: 'de.example.com',
      port: 443,
      uuidOrPassword: '11111111-2222-3333-4444-555555555555',
      transport: TransportType.ws,
      security: SecurityType.tls,
      sni: 'cdn.example.com',
      createdAt: now,
    );

    final vlessXhttp = ServerProfile(
      id: 'vless-x',
      name: 'NL XHTTP',
      protocol: VpnProtocol.vless,
      address: 'nl.example.com',
      port: 443,
      uuidOrPassword: '11111111-2222-3333-4444-555555555555',
      transport: TransportType.xhttp,
      security: SecurityType.reality,
      publicKey: 'PUBKEY',
      createdAt: now,
    );

    final hy2 = ServerProfile(
      id: 'hy2',
      name: 'SE Hysteria2',
      protocol: VpnProtocol.hysteria2,
      address: 'se.example.com',
      port: 8443,
      uuidOrPassword: 'secret',
      transport: TransportType.quic,
      security: SecurityType.tls,
      sni: 'se.example.com',
      createdAt: now,
    );

    final plainWg = ServerProfile(
      id: 'wg',
      name: 'Plain WireGuard',
      protocol: VpnProtocol.wireguard,
      address: 'wg.example.com',
      port: 51820,
      uuidOrPassword: 'PRIVKEY',
      publicKey: 'PUBKEY',
      transport: TransportType.udp,
      security: SecurityType.none,
      createdAt: now,
    );

    final awg = ServerProfile(
      id: 'awg',
      name: 'AmneziaWG',
      protocol: VpnProtocol.amneziaWg,
      address: 'awg.example.com',
      port: 51820,
      uuidOrPassword: 'PRIVKEY',
      publicKey: 'PUBKEY',
      transport: TransportType.udp,
      security: SecurityType.none,
      extraParams: const {'Jc': '4', 'Jmin': '40', 'Jmax': '70'},
      createdAt: now,
    );

    test('Deterministic priority matrix: AmneziaWG/WG (Variant A), XHTTP, Hysteria2, Chain, Debug override', () {
      // 1. AmneziaWG with obfuscation -> always AmneziaWG (no fallback)
      final rAwg = CoreSelectionEngine.resolve(
        profile: awg,
        settings: const AppSettings(connectionMode: ConnectionMode.systemProxy),
        installedCores: allCores,
      );
      expect(rAwg.primaryCore, VpnCoreType.amneziaWg);
      expect(rAwg.fallbackCore, isNull);

      // 2. Plain WireGuard Variant A:
      //    - Pure TUN (without FakeIP or routing rules) + amneziawg installed -> AmneziaWG (fallback sing-box)
      final rWgTun = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.remote,
          bypassRu: false,
          blockAds: false,
        ),
        installedCores: allCores,
      );
      expect(rWgTun.primaryCore, VpnCoreType.amneziaWg);
      expect(rWgTun.fallbackCore, VpnCoreType.singBox);

      //    - P1.14: Plain WireGuard with active routing rules (bypassRu/blockAds/custom) -> sing-box
      final rWgBypassRu = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.remote,
          bypassRu: true,
        ),
        installedCores: allCores,
      );
      expect(rWgBypassRu.primaryCore, VpnCoreType.singBox);

      final rWgBlockAds = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.remote,
          bypassRu: false,
          blockAds: true,
        ),
        installedCores: allCores,
      );
      expect(rWgBlockAds.primaryCore, VpnCoreType.singBox);

      final rWgCustomRule = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.remote,
          bypassRu: false,
          blockAds: false,
        ),
        rules: const [
          RoutingRule(
            id: 'c1',
            matchType: RuleMatchType.domainSuffix,
            pattern: 'example.org',
            action: RoutingAction.direct,
          ),
        ],
        installedCores: allCores,
      );
      expect(rWgCustomRule.primaryCore, VpnCoreType.singBox);

      //    - Plain WireGuard in RoutingMode.global (pure tunnel) -> AmneziaWG
      final rWgGlobal = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.remote,
          routingMode: RoutingMode.global,
          bypassRu: true,
        ),
        installedCores: allCores,
      );
      expect(rWgGlobal.primaryCore, VpnCoreType.amneziaWg);

      //    - Missing amneziawg binary -> sing-box
      final rWgNoBin = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(connectionMode: ConnectionMode.tun),
        installedCores: noAwgCores,
      );
      expect(rWgNoBin.primaryCore, VpnCoreType.singBox);

      //    - System Proxy -> sing-box
      final rWgSys = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(connectionMode: ConnectionMode.systemProxy),
        installedCores: allCores,
      );
      expect(rWgSys.primaryCore, VpnCoreType.singBox);

      //    - TUN + FakeIP -> sing-box
      final rWgFakeIp = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.fakeIp,
        ),
        installedCores: allCores,
      );
      expect(rWgFakeIp.primaryCore, VpnCoreType.singBox);

      //    - TUN + App Split -> sing-box
      final rWgSplit = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          splitTunnelMode: SplitTunnelMode.exclude,
          splitTunnelApps: ['steam.exe'],
        ),
        installedCores: allCores,
      );
      expect(rWgSplit.primaryCore, VpnCoreType.singBox);

      //    - TUN + Chain -> sing-box
      final rWgChain = CoreSelectionEngine.resolve(
        profile: plainWg,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          chainExitMode: ChainHopMode.warp,
        ),
        chain: ChainContext(exitHop: WarpAccount.placeholderProfile()),
        installedCores: allCores,
      );
      expect(rWgChain.primaryCore, VpnCoreType.singBox);

      // 3. VLESS + REALITY prioritizes Xray-core (native xtls/reality) with sing-box fallback;
      //    standard VLESS + TLS defaults to sing-box (fallback Xray).
      final rReality = CoreSelectionEngine.resolve(
        profile: vlessReality,
        settings: const AppSettings(),
        installedCores: allCores,
      );
      expect(rReality.primaryCore, VpnCoreType.xray);
      expect(rReality.fallbackCore, VpnCoreType.singBox);

      final rRealityNoXray = CoreSelectionEngine.resolve(
        profile: vlessReality,
        settings: const AppSettings(),
        installedCores: const {VpnCoreType.singBox},
      );
      expect(rRealityNoXray.primaryCore, VpnCoreType.singBox);

      final rDefaultTls = CoreSelectionEngine.resolve(
        profile: vlessTls,
        settings: const AppSettings(),
        installedCores: allCores,
      );
      expect(rDefaultTls.primaryCore, VpnCoreType.singBox);
      expect(rDefaultTls.fallbackCore, VpnCoreType.xray);

      // 4. XHTTP (on main OR on Chain hop!) -> Xray (no fallback)
      final rXhttp = CoreSelectionEngine.resolve(
        profile: vlessXhttp,
        settings: const AppSettings(),
        installedCores: allCores,
      );
      expect(rXhttp.primaryCore, VpnCoreType.xray);
      expect(rXhttp.fallbackCore, isNull);

      final rChainXhttp = CoreSelectionEngine.resolve(
        profile: vlessReality,
        settings: const AppSettings(),
        chain: ChainContext(entryHop: vlessXhttp),
        installedCores: allCores,
      );
      expect(rChainXhttp.primaryCore, VpnCoreType.xray);
      expect(rChainXhttp.fallbackCore, isNull);

      // 5. Hysteria2 in Chain overrides TLS fragment Xray preference -> sing-box
      final rChainHy2Frag = CoreSelectionEngine.resolve(
        profile: vlessTls,
        settings: const AppSettings(tlsFragmentEnabled: true),
        chain: ChainContext(exitHop: hy2),
        installedCores: allCores,
      );
      expect(rChainHy2Frag.primaryCore, VpnCoreType.singBox);
      expect(rChainHy2Frag.fallbackCore, isNull);

      // 6. Incompatible Chain (XHTTP + Hysteria2) -> deterministic incompatibility error
      final rBadChain = CoreSelectionEngine.resolve(
        profile: vlessXhttp,
        settings: const AppSettings(),
        chain: ChainContext(exitHop: hy2),
        installedCores: allCores,
      );
      expect(rBadChain.isCompatible, isFalse);
      expect(rBadChain.incompatibilityError, isNotNull);

      // 7. WARP entry hop + TLS fragment -> stays sing-box (outer hop is UDP, not TCP+TLS)
      final rWarpFrag = CoreSelectionEngine.resolve(
        profile: vlessTls,
        settings: const AppSettings(tlsFragmentEnabled: true),
        chain: ChainContext(entryHop: WarpAccount.placeholderProfile()),
        installedCores: allCores,
      );
      expect(rWarpFrag.primaryCore, VpnCoreType.singBox);
      expect(rWarpFrag.fallbackCore, VpnCoreType.xray);

      // 8. Deep-Settings debug override: honored when compatible (no fallback),
      //    safely bypassed with warning when incompatible.
      final rDebugOk = CoreSelectionEngine.resolve(
        profile: vlessReality,
        settings: const AppSettings(globalCore: VpnCoreType.xray),
        installedCores: allCores,
      );
      expect(rDebugOk.primaryCore, VpnCoreType.xray);
      expect(rDebugOk.fallbackCore, isNull);
      expect(rDebugOk.isDebugOverride, isTrue);

      final rDebugBypass = CoreSelectionEngine.resolve(
        profile: hy2,
        settings: const AppSettings(globalCore: VpnCoreType.xray),
        installedCores: allCores,
      );
      expect(rDebugBypass.primaryCore, VpnCoreType.singBox);
      expect(rDebugBypass.warning, isNotNull);
    });

    test('TLS Fragmentation vs Auto-select priority (Single -> Xray, Multi-node -> sing-box, Spread -> TLS fragmentation priority for Xray)', () {
      // Single profile + TLS fragment -> Xray (finalmask.tcp), fallback sing-box
      final rSingle = CoreSelectionEngine.resolve(
        profile: vlessTls,
        settings: const AppSettings(
          tlsFragmentEnabled: true,
          autoSelectManualOverride: true,
        ),
        installedCores: allCores,
        multiNodeAutoSelect: false,
      );
      expect(rSingle.primaryCore, VpnCoreType.xray);
      expect(rSingle.fallbackCore, VpnCoreType.singBox);

      // Multi-node Auto-select (Most stable) + TLS fragment -> sing-box (Clash API + native fragment)
      final poolRegular = AutoSelectPoolResolver.resolve(
        anchorProfile: vlessTls,
        allProfiles: [vlessTls, vlessReality],
        settings: const AppSettings(
          tlsFragmentEnabled: true,
          autoSelectGoal: AutoSelectGoal.mostStable,
          autoSelectManualOverride: false,
        ),
        installedCores: allCores,
      );
      expect(poolRegular, isNotNull);
      expect(poolRegular!.resolvedCore, VpnCoreType.singBox);
      expect(poolRegular.fallbackCore, VpnCoreType.xray);
      expect(poolRegular.effectiveGoal, AutoSelectGoal.mostStable);

      // Multi-node Auto-select (Spread) + TLS fragment -> TLS fragmentation priority for Xray + Spread rolls back to Most stable
      final poolSpreadDpi = AutoSelectPoolResolver.resolve(
        anchorProfile: vlessTls,
        allProfiles: [vlessTls, vlessReality],
        settings: const AppSettings(
          tlsFragmentEnabled: true,
          autoSelectGoal: AutoSelectGoal.spread,
          autoSelectManualOverride: false,
        ),
        installedCores: allCores,
      );
      expect(poolSpreadDpi, isNotNull);
      expect(poolSpreadDpi!.resolvedCore, VpnCoreType.xray);
      expect(poolSpreadDpi.fallbackCore, VpnCoreType.singBox);
      expect(poolSpreadDpi.effectiveGoal, AutoSelectGoal.mostStable);
      expect(poolSpreadDpi.warning, contains('фрагментации TLS'));

      // Multi-node Auto-select (Spread) WITHOUT TLS fragment -> Mihomo consistent-hashing
      final poolSpreadNormal = AutoSelectPoolResolver.resolve(
        anchorProfile: vlessTls,
        allProfiles: [vlessTls, vlessReality],
        settings: const AppSettings(
          tlsFragmentEnabled: false,
          autoSelectGoal: AutoSelectGoal.spread,
          autoSelectManualOverride: false,
        ),
        installedCores: allCores,
      );
      expect(poolSpreadNormal, isNotNull);
      expect(poolSpreadNormal!.resolvedCore, VpnCoreType.mihomo);
      expect(poolSpreadNormal.effectiveGoal, AutoSelectGoal.spread);
      expect(poolSpreadNormal.autoSwitchedToMihomo, isTrue);
    });

    test('Auto-detects Clash/Mihomo YAML on direct paste, Base64, and Raw format helper', () {
      const clashYaml = '''
# My Clash Provider
mixed-port: 7890
mode: rule
proxies:
  - name: "FI-1"
    type: vless
    server: fi.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - FI-1
rules:
  - MATCH,PROXY
''';
      expect(UriProfileParser.looksLikeClashYaml(clashYaml), isTrue);
      expect(UriProfileParser.detectRawCoreType(clashYaml), VpnCoreType.mihomo);
      expect(
        UriProfileParser.detectRawCoreType('[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y'),
        VpnCoreType.amneziaWg,
      );
      expect(
        UriProfileParser.detectRawCoreType('{"inbounds":[],"outbounds":[],"routing":{"rules":[]}}'),
        VpnCoreType.xray,
      );
      expect(
        UriProfileParser.detectRawCoreType('{"inbounds":[],"outbounds":[],"route":{"rules":[]}}'),
        VpnCoreType.singBox,
      );

      final directParsed = UriProfileParser.parseBatch(clashYaml);
      expect(directParsed.length, 1);
      expect(directParsed.first.protocol, VpnProtocol.raw);
      expect(directParsed.first.rawCoreType, VpnCoreType.mihomo);
      expect(directParsed.first.name, 'My Clash Provider');

      final b64Parsed =
          UriProfileParser.parseBatch(base64Encode(utf8.encode(clashYaml)));
      expect(b64Parsed.length, 1);
      expect(b64Parsed.first.rawCoreType, VpnCoreType.mihomo);

      final resolved = CoreSelectionEngine.resolve(
        profile: directParsed.first,
        settings: const AppSettings(),
        installedCores: allCores,
      );
      expect(resolved.primaryCore, VpnCoreType.mihomo);
      expect(resolved.fallbackCore, isNull);
    });

    test('XrayConfigBuilder in TUN mode delegates routing to sing-box pre-core (no Include Split leak!)', () {
      const s = AppSettings(
        connectionMode: ConnectionMode.tun,
        routingMode: RoutingMode.rule,
        splitTunnelMode: SplitTunnelMode.include,
        splitTunnelApps: ['discord.exe'],
        bypassRu: true,
        dnsMode: DnsMode.fakeIp,
      );

      final xrMap = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: vlessXhttp,
              settings: s,
              rules: RoutingRule.defaultBuiltInRules(),
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;

      final xrRules =
          (xrMap['routing']['rules'] as List).cast<Map<String, dynamic>>();
      // Must NOT emit `network: tcp,udp -> direct` (or any non-DNS direct rule)
      // when behind TUN pre-core! Only Xray's own `dns-internal` bootstrap exits direct.
      expect(
        xrRules.any(
          (r) =>
              r['outboundTag'] == 'direct' &&
              (r['inboundTag'] as List?)?.contains('dns-internal') != true,
        ),
        isFalse,
      );
      expect(
        xrRules.any(
          (r) =>
              (r['inboundTag'] as List?)?.contains('dns-internal') == true &&
              r['outboundTag'] == 'direct',
        ),
        isTrue,
      );
      expect(
        xrRules.any(
          (r) =>
              (r['inboundTag'] as List?)?.contains('socks-in') == true &&
              r['outboundTag'] == 'proxy',
        ),
        isTrue,
      );

      // Meanwhile sing-box TUN pre-core owns process_name include rule + final direct.
      final preCore = jsonDecode(
        SingBoxTunPreCoreBuilder.build(
          xraySocksPort: InboundsHelper.xrayTunBridgePort(s),
          settings: s,
          rules: RoutingRule.defaultBuiltInRules(),
          ruleSets: const RuleSetPaths(),
          preCoreControlPort: 19094,
        ),
      ) as Map<String, dynamic>;
      final preRules =
          (preCore['route']['rules'] as List).cast<Map<String, dynamic>>();
      expect(preCore['route']['final'], 'direct');
      expect(
        preRules.any(
          (r) =>
              (r['process_name'] as List?)?.contains('discord.exe') == true &&
              r['outbound'] == 'xray-socks',
        ),
        isTrue,
      );
    });

    test('CoreOrchestrator performs 1x silent fallback (sing-box <-> Xray), never loops, and respects debug override', () async {
      final tmp = await Directory.systemTemp.createTemp('tros_fallback_test_');
      final coresDir = Directory(p.join(tmp.path, 'cores'))..createSync();
      final runtimeDir = Directory(p.join(tmp.path, 'runtime'))..createSync();
      final sbName = Platform.isWindows ? 'sing-box.exe' : 'sing-box';
      final xrName = Platform.isWindows ? 'xray.exe' : 'xray';
      File(p.join(coresDir.path, sbName)).writeAsStringSync('stub');
      File(p.join(coresDir.path, xrName)).writeAsStringSync('stub');

      // Allocate a free port pair so `_waitForPortsFree` & fake listener never collide.
      final probeSock = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final freeMixedPort = probeSock.port;
      await probeSock.close();

      final baseSettings = AppSettings(
        connectionMode: ConnectionMode.manual,
        mixedPort: freeMixedPort,
        clashApiPort: freeMixedPort + 10,
      );

      try {
        // Case A: sing-box fails validation -> silent 1x fallback to Xray succeeds!
        final runnerA = _FakeCoreRunner(
          failValidateCores: {VpnCoreType.singBox},
          listenPortForCore: (core) =>
              core == VpnCoreType.xray ? freeMixedPort + 1 : freeMixedPort,
        );
        VpnRuntimeState stateA = const VpnRuntimeState();
        final orchA = CoreOrchestrator(
          onStateChanged: (s) => stateA = s,
          onLog: (_) {},
          runner: runnerA,
          customCoresDir: coresDir.path,
          customRuntimeRootDir: runtimeDir.path,
          enableSystemProxy: false,
        );
        await orchA.connect(
          profile: vlessTls,
          settings: baseSettings,
          rules: const [],
        );
        expect(stateA.phase, VpnPhase.connected);
        expect(stateA.activeCore, VpnCoreType.xray);
        expect(runnerA.validateOrder, [VpnCoreType.singBox, VpnCoreType.xray]);
        await orchA.dispose();

        // Case B: TLS fragment picks Xray, Xray fails start -> silent 1x fallback to sing-box succeeds!
        final runnerB = _FakeCoreRunner(
          failStartCores: {VpnCoreType.xray},
          listenPortForCore: (core) =>
              core == VpnCoreType.xray ? freeMixedPort + 1 : freeMixedPort,
        );
        VpnRuntimeState stateB = const VpnRuntimeState();
        final orchB = CoreOrchestrator(
          onStateChanged: (s) => stateB = s,
          onLog: (_) {},
          runner: runnerB,
          customCoresDir: coresDir.path,
          customRuntimeRootDir: runtimeDir.path,
          enableSystemProxy: false,
        );
        await orchB.connect(
          profile: vlessTls,
          settings: baseSettings.copyWith(tlsFragmentEnabled: true),
          rules: const [],
        );
        expect(stateB.phase, VpnPhase.connected);
        expect(stateB.activeCore, VpnCoreType.singBox);
        expect(runnerB.startOrder, [VpnCoreType.xray, VpnCoreType.singBox]);
        await orchB.dispose();

        // Case C: BOTH sing-box and Xray fail validation -> strictly max 2 attempts (zero infinite loops!)
        final runnerC = _FakeCoreRunner(
          failValidateCores: {VpnCoreType.singBox, VpnCoreType.xray},
        );
        VpnRuntimeState stateC = const VpnRuntimeState();
        final orchC = CoreOrchestrator(
          onStateChanged: (s) => stateC = s,
          onLog: (_) {},
          runner: runnerC,
          customCoresDir: coresDir.path,
          customRuntimeRootDir: runtimeDir.path,
          enableSystemProxy: false,
        );
        await orchC.connect(
          profile: vlessTls,
          settings: baseSettings,
          rules: const [],
        );
        expect(stateC.phase, VpnPhase.error);
        expect(runnerC.validateOrder, [VpnCoreType.singBox, VpnCoreType.xray]);
        expect(stateC.errorMessage, contains('SING-BOX'));
        expect(stateC.errorMessage, contains('XRAY-CORE'));
        await orchC.dispose();

        // Case D: Debug override (`globalCore: singBox`) disables silent fallback
        final runnerD = _FakeCoreRunner(
          failValidateCores: {VpnCoreType.singBox},
        );
        VpnRuntimeState stateD = const VpnRuntimeState();
        final orchD = CoreOrchestrator(
          onStateChanged: (s) => stateD = s,
          onLog: (_) {},
          runner: runnerD,
          customCoresDir: coresDir.path,
          customRuntimeRootDir: runtimeDir.path,
          enableSystemProxy: false,
        );
        await orchD.connect(
          profile: vlessTls,
          settings: baseSettings.copyWith(globalCore: VpnCoreType.singBox),
          rules: const [],
        );
        expect(stateD.phase, VpnPhase.error);
        expect(runnerD.validateOrder, [VpnCoreType.singBox]);
        await orchD.dispose();
      } finally {
        if (tmp.existsSync()) {
          await tmp.delete(recursive: true);
        }
      }
    });

    test('VLESS+REALITY TUN/DNS storm fixes: AAAA predefined NOERROR, non-FakeIP LAN/NTP exceptions, route_exclude_address, packet_encoding & no direct route for tros.exe', () {
      final rules = RoutingRule.defaultBuiltInRules();

      // 1. Default TUN settings: FakeIP ON, tcp://1.1.1.1, ipv6Mode == disable, MTU 1500
      const tunDefault = AppSettings(connectionMode: ConnectionMode.tun);
      final sbMap = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: vlessReality,
              settings: tunDefault,
              rules: rules,
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;

      final dns = sbMap['dns'] as Map<String, dynamic>;
      final dnsServers = (dns['servers'] as List).cast<Map<String, dynamic>>();
      final dnsRules = (dns['rules'] as List).cast<Map<String, dynamic>>();
      expect(dns['strategy'], 'ipv4_only');
      expect(
        dnsServers.any(
          (s) => s['tag'] == 'dns_remote' && s['type'] == 'tcp' && s['server'] == '1.1.1.1',
        ),
        isTrue,
      );
      expect(
        dnsServers.any((s) => s['tag'] == 'dns_fakeip' && s['type'] == 'fakeip'),
        isTrue,
      );
      // First DNS rule drops AAAA immediately with predefined NOERROR.
      expect(dnsRules.first['query_type'], ['AAAA']);
      expect(dnsRules.first['action'], 'predefined');
      expect(dnsRules.first['rcode'], 'NOERROR');

      // TUN inbound: MTU 1500 + route_exclude_address (excludes LAN/multicast, keeps 172.19/16 & 198.18/15!)
      final tunIn = (sbMap['inbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((i) => i['tag'] == 'tun-in');
      expect(tunIn['mtu'], 1500);
      final excl = (tunIn['route_exclude_address'] as List).cast<String>();
      expect(excl, containsAll(['10.0.0.0/8', '192.168.0.0/16', '224.0.0.0/4']));
      expect(excl, isNot(contains('172.16.0.0/12')));
      expect(excl, isNot(contains('172.19.0.0/16')));
      expect(excl, isNot(contains('198.18.0.0/15')));

      // tros.exe MUST NOT be bypassed so IP-check and Leak-check route through TUN!
      final routeRules =
          (sbMap['route']['rules'] as List).cast<Map<String, dynamic>>();
      final procBypass = routeRules.firstWhere(
        (r) => r['process_name'] is List && (r['process_name'] as List).contains('tros-service.exe'),
      );
      expect(procBypass['process_name'], isNot(contains('tros.exe')));

      // VLESS outbound explicitly emits packet_encoding: xudp
      final vlessOut = (sbMap['outbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((o) => o['tag'] == 'proxy');
      expect(vlessOut['packet_encoding'], 'xudp');

      // 2. FakeIP OFF in TUN: LAN & system/NTP domains STILL resolve via dns_direct!
      const tunNoFake = AppSettings(
        connectionMode: ConnectionMode.tun,
        dnsMode: DnsMode.remote,
        ipv6Mode: Ipv6Mode.disable,
      );
      final sbNoFake = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: vlessReality,
              settings: tunNoFake,
              rules: rules,
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final noFakeRules =
          (sbNoFake['dns']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        noFakeRules.any(
          (r) => (r['domain_suffix'] as List?)?.contains('.local') == true &&
              r['server'] == 'dns_direct',
        ),
        isTrue,
      );
      expect(
        noFakeRules.any(
          (r) => (r['domain_suffix'] as List?)?.contains('time.cloudflare.com') == true &&
              r['server'] == 'dns_direct',
        ),
        isTrue,
      );

      // 3. Kill Switch with killSwitchAllowLan = false MUST omit route_exclude_address
      final ksNoLan = const AppSettings(
        connectionMode: ConnectionMode.tun,
        killSwitch: true,
        killSwitchAllowLan: false,
      ).effectiveForCore;
      final sbKs = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: vlessReality,
              settings: ksNoLan,
              rules: ksNoLan.effectiveRulesForCore(rules),
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final ksTun = (sbKs['inbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((i) => i['tag'] == 'tun-in');
      expect(ksTun.containsKey('route_exclude_address'), isFalse);

      // 4. Multi-node Auto-select with VLESS+REALITY anchor stays on Xray-core (fallback sing-box)
      final realityPool = AutoSelectPoolResolver.resolve(
        anchorProfile: vlessReality,
        allProfiles: [vlessReality, vlessTls],
        settings: const AppSettings(
          autoSelectGoal: AutoSelectGoal.mostStable,
          autoSelectManualOverride: false,
        ),
        installedCores: allCores,
      );
      expect(realityPool, isNotNull);
      expect(realityPool!.resolvedCore, VpnCoreType.xray);
      expect(realityPool.fallbackCore, VpnCoreType.singBox);
    });

    test('Smart sing-box / Xray JSON & JSONC parser detects inbound-less exports and extracts standard ServerProfiles', () {
      // 1. Hiddify-style sing-box JSON without `inbounds` (with JSONC comment + trailing comma + packet_encoding)
      const hiddifyExport = '''
      // Exported from Hiddify
      {
        "outbounds": [
          {
            "type": "vless",
            "tag": "Helsinki-Demo1",
            "server": "198.51.100.192",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "packet_encoding": "packetaddr",
            "tls": {
              "enabled": true,
              "server_name": "fi.example.net",
              "utls": { "enabled": true, "fingerprint": "chrome" },
              "reality": {
                "enabled": true,
                "public_key": "PUBKEY_XYZ",
                "short_id": "a1b2",
              },
            },
          },
          { "type": "direct", "tag": "direct" },
        ],
      }
      ''';

      final inspectNoInb = UriProfileParser.inspectRawConfig(hiddifyExport);
      expect(inspectNoInb.detectedCore, VpnCoreType.singBox);
      expect(inspectNoInb.hasInbounds, isFalse);
      expect(inspectNoInb.isInboundlessConvertibleJson, isTrue);
      expect(inspectNoInb.parsedProfiles.length, 1);
      final p1 = inspectNoInb.parsedProfiles.first;
      expect(p1.protocol, VpnProtocol.vless);
      expect(p1.name, 'Helsinki-Demo1');
      expect(p1.countryCode, 'FI');
      expect(p1.flow, 'xtls-rprx-vision');
      expect(p1.extraParams['packetEncoding'], 'packetaddr');
      expect(p1.security, SecurityType.reality);
      expect(p1.publicKey, 'PUBKEY_XYZ');

      // Direct clipboard batch import also parses JSONC cleanly!
      expect(UriProfileParser.parseBatch(hiddifyExport).length, 1);

      // 2. Standalone single sing-box outbound with utls.enabled == false -> empty fingerprint
      const singleOutbound = '''
      {
        "type": "vless",
        "tag": "Standalone-DE",
        "server": "198.51.100.5",
        "server_port": 443,
        "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "tls": {
          "enabled": true,
          "server_name": "cdn.example.com",
          "utls": { "enabled": false, "fingerprint": "chrome" }
        }
      }
      ''';
      final inspectSingle = UriProfileParser.inspectRawConfig(singleOutbound);
      expect(inspectSingle.isInboundlessConvertibleJson, isTrue);
      expect(inspectSingle.parsedProfiles.single.fingerprint, isEmpty);

      // 3. Full sing-box JSON WITH inbounds -> STILL convertible to standard ServerProfile by default!
      const fullWithInbounds = '''
      {
        "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20808 }],
        "outbounds": [{ "type": "shadowsocks", "tag": "SS", "server": "198.51.100.6", "server_port": 8388, "method": "aes-256-gcm", "password": "pw" }]
      }
      ''';
      final inspectFull = UriProfileParser.inspectRawConfig(fullWithInbounds);
      expect(inspectFull.hasInbounds, isTrue);
      expect(inspectFull.isConvertibleJson, isTrue);
      expect(inspectFull.isInboundlessConvertibleJson, isFalse);
      expect(inspectFull.parsedProfiles.single.protocol, VpnProtocol.shadowsocks);

      // 4. Xray JSON without `inbounds` (VLESS + REALITY + XHTTP) -> detected as Xray & converted!
      const xrayNoInbounds = '''
      {
        "outbounds": [
          {
            "tag": "NL Xray XHTTP",
            "protocol": "vless",
            "settings": {
              "vnext": [{
                "address": "198.51.100.77",
                "port": 443,
                "users": [{
                  "id": "11111111-2222-3333-4444-555555555555",
                  "encryption": "none"
                }]
              }]
            },
            "streamSettings": {
              "network": "xhttp",
              "security": "reality",
              "realitySettings": {
                "serverName": "cdn.example.com",
                "fingerprint": "firefox",
                "publicKey": "XRAY_PUB",
                "shortId": "cafe",
                "spiderX": "/sp"
              },
              "xhttpSettings": {
                "path": "/xh",
                "mode": "packet-up"
              }
            }
          },
          { "tag": "direct", "protocol": "freedom" }
        ]
      }
      ''';
      final inspectXray = UriProfileParser.inspectRawConfig(xrayNoInbounds);
      expect(inspectXray.detectedCore, VpnCoreType.xray);
      expect(inspectXray.hasInbounds, isFalse);
      expect(inspectXray.isInboundlessConvertibleJson, isTrue);
      expect(inspectXray.parsedProfiles.length, 1);
      final xp = inspectXray.parsedProfiles.single;
      expect(xp.protocol, VpnProtocol.vless);
      expect(xp.transport, TransportType.xhttp);
      expect(xp.xhttpMode, 'packet-up');
      expect(xp.path, '/xh');
      expect(xp.security, SecurityType.reality);
      expect(xp.publicKey, 'XRAY_PUB');
      expect(xp.spiderX, '/sp');
      expect(xp.countryCode, 'NL');

      // 5. JSON array of outbounds `[...]`
      const jsonArray = '''
      [
        { "type": "trojan", "tag": "SE Trojan", "server": "198.51.100.8", "server_port": 443, "password": "pw", "tls": { "enabled": true, "server_name": "se.example.com" } }
      ]
      ''';
      final fromArr = UriProfileParser.parseBatch(jsonArray);
      expect(fromArr.length, 1);
      expect(fromArr.single.protocol, VpnProtocol.trojan);
    });

    test('Hiddify full JSON export preserves 100% of protocols, transports, multiplex.brutal, TLS tricks, WARP/AWG & detour chains', () {
      const fullHiddifyJson = '''
      /* Full Hiddify-core / sing-box export */
      {
        "log": { "level": "warn" },
        "dns": {
          "servers": [{ "tag": "dns-remote", "address": "https://1.1.1.1/dns-query" }]
        },
        "inbounds": [
          { "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true },
          { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 12334 }
        ],
        "outbounds": [
          {
            "type": "selector",
            "tag": "select",
            "outbounds": ["auto", "FI Reality Frag", "DE WS Brutal", "NL H2", "SE Hy2 Hop", "JP TUIC", "US SSH", "CH SOCKS", "UK HTTP", "WARP Endpoint", "AWG Obfs", "Chained Exit"],
            "default": "FI Reality Frag"
          },
          {
            "type": "urltest",
            "tag": "auto",
            "outbounds": ["FI Reality Frag", "DE WS Brutal"]
          },
          {
            "type": "vless",
            "tag": "FI Reality Frag",
            "server": "198.51.100.11",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "packet_encoding": "xudp",
            "tls": {
              "enabled": true,
              "server_name": "fi.example.net",
              "utls": { "enabled": true, "fingerprint": "chrome" },
              "reality": {
                "enabled": true,
                "public_key": "AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8",
                "short_id": "a1b2c3",
                "key_share": "auto"
              },
              "tls_tricks": {
                "mixedcase_sni": false,
                "padding_size": "1-1500"
              }
            },
            "tls_fragment": {
              "enabled": true,
              "method": "tlsHello",
              "size": "10-50",
              "sleep": "5-15"
            }
          },
          {
            "type": "vless",
            "tag": "DE WS Brutal",
            "server": "198.51.100.12",
            "server_port": 443,
            "uuid": "22222222-2222-3333-4444-555555555555",
            "tls": {
              "enabled": true,
              "server_name": "ws.example.com",
              "alpn": ["http/1.1"],
              "utls": { "enabled": true, "fingerprint": "firefox" },
              "tls_tricks": { "mixedcase_sni": true }
            },
            "transport": {
              "type": "ws",
              "path": "/stream",
              "headers": { "Host": "ws.example.com", "X-Token": "secret42" },
              "max_early_data": 2048,
              "early_data_header_name": "Sec-WebSocket-Protocol"
            },
            "multiplex": {
              "enabled": true,
              "protocol": "h2mux",
              "max_connections": 4,
              "min_streams": 4,
              "padding": true,
              "brutal": { "enabled": true, "up_mbps": 50, "down_mbps": 120 }
            }
          },
          {
            "type": "vless",
            "tag": "NL H2",
            "server": "198.51.100.13",
            "server_port": 443,
            "uuid": "33333333-2222-3333-4444-555555555555",
            "tls": { "enabled": true, "server_name": "h2.example.com" },
            "transport": {
              "type": "http",
              "host": ["h2.example.com", "alt.example.com"],
              "path": "/h2path",
              "method": "PUT",
              "headers": { "X-H2": "yes" }
            }
          },
          {
            "type": "hysteria2",
            "tag": "SE Hy2 Hop",
            "server": "198.51.100.14",
            "server_port": 443,
            "server_ports": ["20000:30000"],
            "hop_interval": "30s",
            "up_mbps": 60,
            "down_mbps": 250,
            "password": "hy2-pass",
            "obfs": { "type": "salamander", "password": "obfs-pw" },
            "tls": { "enabled": true, "server_name": "hy2.example.com", "alpn": ["h3"] }
          },
          {
            "type": "tuic",
            "tag": "JP TUIC",
            "server": "198.51.100.15",
            "server_port": 8443,
            "uuid": "44444444-2222-3333-4444-555555555555",
            "password": "tuic-pw",
            "congestion_control": "bbr",
            "udp_relay_mode": "quic",
            "zero_rtt_handshake": true,
            "heartbeat": "10s",
            "tls": { "enabled": true, "server_name": "tuic.example.com", "alpn": ["h3"] }
          },
          {
            "type": "ssh",
            "tag": "US SSH",
            "server": "198.51.100.16",
            "server_port": 2222,
            "user": "tunnel",
            "password": "ssh-pw",
            "client_version": "SSH-2.0-OpenSSH_9.0"
          },
          {
            "type": "socks",
            "tag": "CH SOCKS",
            "server": "198.51.100.17",
            "server_port": 1080,
            "version": "5",
            "username": "su",
            "password": "sp",
            "udp_over_tcp": true
          },
          {
            "type": "http",
            "tag": "UK HTTP",
            "server": "198.51.100.18",
            "server_port": 8443,
            "username": "hu",
            "password": "hp",
            "path": "/p",
            "headers": { "X-Proxy": "1" },
            "tls": { "enabled": true, "server_name": "proxy.example.com" }
          },
          {
            "type": "trojan",
            "tag": "Chained Exit",
            "server": "198.51.100.19",
            "server_port": 443,
            "password": "exit-pw",
            "detour": "Relay Hop",
            "tls": { "enabled": true, "server_name": "exit.example.com" }
          },
          {
            "type": "vless",
            "tag": "Relay Hop",
            "server": "198.51.100.20",
            "server_port": 443,
            "uuid": "55555555-2222-3333-4444-555555555555",
            "tls": { "enabled": true, "server_name": "relay.example.com" }
          },
          {
            "type": "wireguard",
            "tag": "AWG Obfs",
            "server": "198.51.100.21",
            "server_port": 51820,
            "local_address": ["10.9.0.2/32"],
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "peer_public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "mtu": 1340,
            "amnezia": {
              "jc": 5, "jmin": 40, "jmax": 70,
              "s1": 30, "s2": 40,
              "h1": 1001, "h2": 2002, "h3": 3003, "h4": 4004
            }
          },
          { "type": "direct", "tag": "direct" },
          { "type": "block", "tag": "block" },
          { "type": "dns", "tag": "dns-out" }
        ],
        "endpoints": [
          {
            "type": "wireguard",
            "tag": "WARP Endpoint",
            "address": ["172.16.0.2/32", "2606:4700:110::2/128"],
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "mtu": 1280,
            "fake_packets": "5-10",
            "fake_packets_size": "40-100",
            "peers": [
              {
                "address": "162.159.192.1",
                "port": 2408,
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "allowed_ips": ["0.0.0.0/0", "::/0"],
                "persistent_keepalive_interval": 25,
                "reserved": "EjRW"
              },
              {
                "address": "162.159.192.2",
                "port": 2408,
                "public_key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
                "allowed_ips": ["10.10.0.0/16"]
              }
            ]
          }
        ],
        "route": { "final": "select" }
      }
      ''';

      final inspect = UriProfileParser.inspectRawConfig(fullHiddifyJson);
      expect(inspect.detectedCore, VpnCoreType.singBox);
      expect(inspect.hasInbounds, isTrue);
      expect(inspect.isConvertibleJson, isTrue);

      final profiles = inspect.parsedProfiles;
      // 12 real proxy nodes (11 outbounds + 1 endpoint; service direct/block/dns-out/selector/urltest excluded)
      expect(profiles.length, 12);
      // Primary target from `route.final -> select.default` is ordered FIRST; relay-only detour hop LAST!
      expect(profiles.first.name, 'FI Reality Frag');
      expect(profiles.last.name, 'Relay Hop');

      ServerProfile byName(String name) =>
          ServerProfile.fromJson(profiles.firstWhere((p) => p.name == name).toJson());

      // 1. VLESS+REALITY + Hiddify tls_fragment + key_share -> Xray finalmask.tcp & valid sing-box fallback
      final fiReality = byName('FI Reality Frag');
      expect(fiReality.hasProfileTlsFragment, isTrue);
      expect(fiReality.realityKeyShare, 'auto');
      expect(fiReality.profileTlsTricks?['paddingSize'], '1-1500');
      expect(
        CoreSelectionEngine.resolve(
          profile: fiReality,
          settings: const AppSettings(),
          installedCores: allCores,
        ).primaryCore,
        VpnCoreType.xray,
      );
      final xrFi = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: fiReality,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final xrFiStream =
          ((xrFi['outbounds'] as List).first as Map)['streamSettings'] as Map<String, dynamic>;
      final xrFm = (xrFiStream['finalmask']['tcp'] as List).first as Map<String, dynamic>;
      expect(xrFm['settings']['packets'], 'tlshello');
      expect(xrFm['settings']['length'], '10-50');
      expect(xrFm['settings']['delay'], '5-15');
      // sing-box fallback strips Hiddify-only `key_share` / `tls_fragment` and emits native `tls.fragment`
      final sbFi = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: fiReality,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbFiOut = (sbFi['outbounds'] as List).first as Map<String, dynamic>;
      expect(sbFiOut['tls']['fragment'], isTrue);
      expect(sbFiOut['tls']['fragment_fallback_delay'], '15ms');
      expect((sbFiOut['tls']['reality'] as Map).containsKey('key_share'), isFalse);

      // 2. VLESS+WS + headers + max_early_data + multiplex.brutal + mixedcase_sni
      final deWs = byName('DE WS Brutal');
      expect(deWs.hasProfileMixedSniCase, isTrue);
      final sbDe = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: deWs,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbDeOut = (sbDe['outbounds'] as List).first as Map<String, dynamic>;
      expect(sbDeOut['transport']['max_early_data'], 2048);
      expect(sbDeOut['transport']['early_data_header_name'], 'Sec-WebSocket-Protocol');
      expect(sbDeOut['transport']['headers']['X-Token'], 'secret42');
      expect(sbDeOut['multiplex']['brutal']['up_mbps'], 50);
      expect(sbDeOut['multiplex']['brutal']['down_mbps'], 120);
      expect(sbDeOut['multiplex']['padding'], isTrue);
      expect((sbDeOut['tls']['server_name'] as String).toLowerCase(), 'ws.example.com');
      expect(sbDeOut['tls']['server_name'] != 'ws.example.com', isTrue);

      final xrDe = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: deWs,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final xrDeOut = (xrDe['outbounds'] as List).first as Map<String, dynamic>;
      expect(xrDeOut['streamSettings']['wsSettings']['path'], '/stream?ed=2048');
      expect(xrDeOut['streamSettings']['wsSettings']['headers']['X-Token'], 'secret42');
      expect(xrDeOut['mux']['enabled'], isTrue);
      expect(xrDeOut['mux']['concurrency'], 4);

      // 3. VLESS + HTTP transport -> routes to sing-box and keeps method, host[], headers
      final nlH2 = byName('NL H2');
      expect(nlH2.transport, TransportType.http);
      expect(
        CoreSelectionEngine.resolve(
          profile: nlH2,
          settings: const AppSettings(),
          installedCores: allCores,
        ).primaryCore,
        VpnCoreType.singBox,
      );
      final sbH2 = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: nlH2,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbH2Tr = ((sbH2['outbounds'] as List).first as Map)['transport'] as Map;
      expect(sbH2Tr['type'], 'http');
      expect(sbH2Tr['host'], ['h2.example.com', 'alt.example.com']);
      expect(sbH2Tr['method'], 'PUT');
      expect(sbH2Tr['headers']['X-H2'], 'yes');

      // 4. Hysteria2 (server_ports + hop_interval) & TUIC (zero_rtt_handshake + heartbeat)
      final hy2Hop = byName('SE Hy2 Hop');
      final sbHy2 = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: hy2Hop,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbHy2Out = (sbHy2['outbounds'] as List).first as Map;
      expect(sbHy2Out['server_ports'], ['20000:30000']);
      expect(sbHy2Out['hop_interval'], '30s');
      expect(sbHy2Out['up_mbps'], 60);
      expect(sbHy2Out['down_mbps'], 250);

      final jpTuic = byName('JP TUIC');
      final sbTuic = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: jpTuic,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbTuicOut = (sbTuic['outbounds'] as List).first as Map;
      expect(sbTuicOut['zero_rtt_handshake'], isTrue);
      expect(sbTuicOut['heartbeat'], '10s');

      // 5. SSH, SOCKS, HTTP outbounds
      final usSsh = byName('US SSH');
      expect(usSsh.protocol, VpnProtocol.ssh);
      expect(
        CoreSelectionEngine.resolve(
          profile: usSsh,
          settings: const AppSettings(),
          installedCores: allCores,
        ).primaryCore,
        VpnCoreType.singBox,
      );
      final sbSsh = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: usSsh,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbSshOut = (sbSsh['outbounds'] as List).first as Map;
      expect(sbSshOut['type'], 'ssh');
      expect(sbSshOut['user'], 'tunnel');
      expect(sbSshOut['client_version'], 'SSH-2.0-OpenSSH_9.0');

      final chSocks = byName('CH SOCKS');
      expect(chSocks.protocol, VpnProtocol.socks);
      expect(chSocks.extraParams['udpOverTcp'], isTrue);
      final ukHttp = byName('UK HTTP');
      expect(ukHttp.protocol, VpnProtocol.http);
      expect(ukHttp.security, SecurityType.tls);
      expect(ukHttp.path, '/p');

      // 6. Embedded `detour` chain (Chained Exit -> Relay Hop) works in both sing-box and Xray!
      final chained = byName('Chained Exit');
      expect(chained.detourChainProfiles.length, 1);
      expect(chained.detourChainProfiles.first.name, 'Relay Hop');
      final sbChain = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: chained,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbChainOuts = (sbChain['outbounds'] as List).cast<Map<String, dynamic>>();
      final sbProxy = sbChainOuts.firstWhere((o) => o['tag'] == 'proxy');
      final sbDetour0 = sbChainOuts.firstWhere((o) => o['tag'] == 'proxy-detour-0');
      expect(sbProxy['detour'], 'proxy-detour-0');
      expect(sbDetour0['server'], '198.51.100.20');

      final xrChain = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: chained,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final xrChainOuts = (xrChain['outbounds'] as List).cast<Map<String, dynamic>>();
      final xrProxy = xrChainOuts.firstWhere((o) => o['tag'] == 'proxy');
      expect(xrProxy['streamSettings']['sockopt']['dialerProxy'], 'proxy-detour-0');
      expect(xrChainOuts.any((o) => o['tag'] == 'proxy-detour-0'), isTrue);

      // 7. WireGuard/WARP endpoint (base64 reserved -> [18, 52, 86], 2 peers, noise preserved)
      final warpEp = byName('WARP Endpoint');
      expect(warpEp.protocol, VpnProtocol.wireguard);
      expect(warpEp.extraParams['reserved'], [18, 52, 86]);
      expect((warpEp.extraParams['wgNoise'] as Map)['fake_packets'], '5-10');
      final sbWarp = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: warpEp,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbWgEp = (sbWarp['endpoints'] as List).first as Map<String, dynamic>;
      expect((sbWgEp['peers'] as List).length, 2);
      expect((sbWgEp['peers'] as List).first['reserved'], [18, 52, 86]);

      // 8. AmneziaWG (`amnezia: { jc, jmin, jmax, s1, s2, h1-h4 }`) -> VpnProtocol.amneziaWg + valid INI
      final awgObfs = byName('AWG Obfs');
      expect(awgObfs.protocol, VpnProtocol.amneziaWg);
      final awgIni = const AmneziaWgConfigBuilder()
          .build(
            profile: awgObfs,
            settings: const AppSettings(),
            rules: const [],
            controlPort: 19093,
          )
          .configContent;
      expect(awgIni, contains('Jc = 5'));
      expect(awgIni, contains('Jmin = 40'));
      expect(awgIni, contains('Jmax = 70'));
      expect(awgIni, contains('S1 = 30'));
      expect(awgIni, contains('H4 = 4004'));
      expect(awgIni, contains('MTU = 1340'));
    });

    test('Xray TUN bridge fixes QUIC Vision flow, removes redundant TUN sniffing, and routes NTP direct', () {
      final visionProfile = ServerProfile(
        id: 'xray-vis-1',
        name: 'FI Vision Node',
        protocol: VpnProtocol.vless,
        address: 'hub.example.com',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        flow: 'xtls-rprx-vision',
        security: SecurityType.reality,
        sni: 'fi.example.net',
        publicKey: 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8',
        shortId: 'a1b2',
        createdAt: DateTime(2026),
      );

      // 1. Default blockQuicMode (bySubscription) in TUN upgrades Vision -> xtls-rprx-vision-udp443
      //    so QUIC/UDP:443 is not rejected on client, and omits redundant sniffing on internal socks-in.
      const tunSettings = AppSettings(
        connectionMode: ConnectionMode.tun,
        blockQuicMode: BlockQuicMode.bySubscription,
      );
      final tunBuilt = const XrayConfigBuilder().build(
        profile: visionProfile,
        settings: tunSettings,
        rules: const [],
        controlPort: 19091,
      );
      final tunMap = jsonDecode(tunBuilt.configContent) as Map<String, dynamic>;
      final tunInbounds = (tunMap['inbounds'] as List).cast<Map<String, dynamic>>();
      final tunSocksIn = tunInbounds.firstWhere((i) => i['tag'] == 'socks-in');
      expect(tunSocksIn['settings']['udp'], isTrue);
      expect(tunSocksIn['settings']['ip'], '127.0.0.1');
      expect(tunSocksIn.containsKey('sniffing'), isFalse);

      final tunOutbounds = (tunMap['outbounds'] as List).cast<Map<String, dynamic>>();
      final tunProxy = tunOutbounds.firstWhere((o) => o['tag'] == 'proxy');
      expect(
        tunProxy['settings']['vnext'][0]['users'][0]['flow'],
        'xtls-rprx-vision-udp443',
      );

      // 2. When BlockQuicMode.always is set, Vision stays xtls-rprx-vision.
      final blockQuicBuilt = const XrayConfigBuilder().build(
        profile: visionProfile,
        settings: tunSettings.copyWith(blockQuicMode: BlockQuicMode.always),
        rules: const [],
        controlPort: 19091,
      );
      final bqMap = jsonDecode(blockQuicBuilt.configContent) as Map<String, dynamic>;
      final bqProxy = (bqMap['outbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((o) => o['tag'] == 'proxy');
      expect(
        bqProxy['settings']['vnext'][0]['users'][0]['flow'],
        'xtls-rprx-vision',
      );

      // 3. In System Proxy / Manual mode, domain server address is pinned to Direct DNS
      //    and NTP (UDP:123) is routed direct when Kill Switch is off.
      final sysBuilt = const XrayConfigBuilder().build(
        profile: visionProfile,
        settings: const AppSettings(connectionMode: ConnectionMode.manual),
        rules: const [],
        controlPort: 19091,
      );
      final sysMap = jsonDecode(sysBuilt.configContent) as Map<String, dynamic>;
      final dnsServers = sysMap['dns']['servers'] as List;
      final directDnsRule = dnsServers.whereType<Map<String, dynamic>>().firstOrNull;
      expect(directDnsRule, isNotNull);
      expect(
        (directDnsRule!['domains'] as List),
        contains('full:hub.example.com'),
      );
      final sysRules = (sysMap['routing']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        sysRules.any((r) => r['network'] == 'udp' && r['port'] == '123' && r['outboundTag'] == 'direct'),
        isTrue,
      );

      // 4. sing-box TUN pre-core & native sing-box route NTP (UDP:123) direct & enable endpoint_independent_nat.
      final preCoreJson = SingBoxTunPreCoreBuilder.build(
        xraySocksPort: 20898,
        settings: tunSettings,
        rules: RoutingRule.defaultBuiltInRules(),
        ruleSets: const RuleSetPaths(),
        preCoreControlPort: 19094,
      );
      final preMap = jsonDecode(preCoreJson) as Map<String, dynamic>;
      final tunIn = (preMap['inbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((i) => i['type'] == 'tun');
      expect(tunIn['endpoint_independent_nat'], isTrue);
      final preRules = (preMap['route']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        preRules.any((r) => r['network'] == 'udp' && r['port'] == 123 && r['outbound'] == 'direct'),
        isTrue,
      );

      // 5. Under strict Kill Switch, direct NTP routing is disabled to preserve zero-leak guarantee.
      final ksPreJson = SingBoxTunPreCoreBuilder.build(
        xraySocksPort: 20898,
        settings: tunSettings.copyWith(killSwitch: true),
        rules: RoutingRule.defaultBuiltInRules(),
        ruleSets: const RuleSetPaths(),
        preCoreControlPort: 19094,
      );
      final ksPreMap = jsonDecode(ksPreJson) as Map<String, dynamic>;
      final ksRules = (ksPreMap['route']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        ksRules.any((r) => r['network'] == 'udp' && r['port'] == 123 && r['outbound'] == 'direct'),
        isFalse,
      );

      // 6. Mihomo routes NTP (UDP:123) direct unless Kill Switch is on.
      final mhBuilt = const MihomoConfigBuilder().build(
        profile: visionProfile,
        settings: tunSettings,
        rules: const [],
        controlPort: 16756,
      );
      expect(mhBuilt.configContent, contains('AND,((NETWORK,UDP),(DST-PORT,123)),DIRECT'));
      final mhKsBuilt = const MihomoConfigBuilder().build(
        profile: visionProfile,
        settings: tunSettings.copyWith(killSwitch: true),
        rules: const [],
        controlPort: 16756,
      );
      expect(mhKsBuilt.configContent, isNot(contains('DST-PORT,123')));
    });

    test('Active tunnel ping fast-path, warm-up 2nd-request RTT & direct routes in TUN mode', () async {
      // 1. Default connection test URL is lightweight HTTP 204 (zero double TLS).
      expect(
        AppSettings.defaultConnectionTestUrl,
        'http://www.gstatic.com/generate_204',
      );
      expect(
        const AppSettings().connectionTestUrl,
        'http://www.gstatic.com/generate_204',
      );

      // 2. Active sing-box TUN routes coreBypassProcesses -> direct BEFORE hijack-dns
      //    and pins coreBypassProcesses -> dns_direct in DNS rules (no FakeIP loop!).
      final tunProfile = ServerProfile(
        id: 'p-direct-probe-1',
        name: 'Direct Node',
        protocol: VpnProtocol.vless,
        address: '198.51.100.77',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        flow: 'xtls-rprx-vision',
        security: SecurityType.reality,
        sni: 'www.example.com',
        publicKey: 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8',
        shortId: 'a1b2',
        createdAt: DateTime(2026),
      );
      const tunSettings = AppSettings(
        connectionMode: ConnectionMode.tun,
        dnsMode: DnsMode.fakeIp,
      );
      final sbTun = const SingBoxConfigBuilder().build(
        profile: tunProfile,
        settings: tunSettings,
        rules: RoutingRule.defaultBuiltInRules(),
        controlPort: 16756,
      );
      final sbTunMap = jsonDecode(sbTun.configContent) as Map<String, dynamic>;
      final routeRules = (sbTunMap['route']['rules'] as List).cast<Map<String, dynamic>>();
      final bypassIdx = routeRules.indexWhere(
        (r) => r['process_name'] is List && (r['process_name'] as List).contains('xray.exe') && r['outbound'] == 'direct',
      );
      final hijackIdx = routeRules.indexWhere((r) => r['action'] == 'hijack-dns');
      expect(bypassIdx, greaterThanOrEqualTo(0));
      expect(hijackIdx, greaterThan(bypassIdx), reason: 'coreBypassProcesses must run BEFORE hijack-dns');

      final dnsRules = (sbTunMap['dns']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        dnsRules.any(
          (r) => r['process_name'] is List &&
              (r['process_name'] as List).contains('xray.exe') &&
              r['server'] == 'dns_direct',
        ),
        isTrue,
      );

      // 3. Outbound physical interface binding applied to outermost non-loopback
      //    outbounds on sing-box, Xray, and Mihomo, and skipped for loopback hosts.
      final sbBound = const SingBoxConfigBuilder().build(
        profile: tunProfile,
        settings: const AppSettings(connectionMode: ConnectionMode.manual),
        rules: const [],
        controlPort: 16756,
        outboundBindInterface: 'Wi-Fi',
      );
      final sbBoundOut = ((jsonDecode(sbBound.configContent)['outbounds'] as List)
          .cast<Map<String, dynamic>>())
          .firstWhere((o) => o['tag'] == 'proxy');
      expect(sbBoundOut['bind_interface'], 'Wi-Fi');

      final xrBound = const XrayConfigBuilder().build(
        profile: tunProfile,
        settings: const AppSettings(connectionMode: ConnectionMode.manual),
        rules: const [],
        controlPort: 19091,
        outboundBindInterface: 'Wi-Fi',
      );
      final xrBoundOut = ((jsonDecode(xrBound.configContent)['outbounds'] as List)
          .cast<Map<String, dynamic>>())
          .firstWhere((o) => o['tag'] == 'proxy');
      expect(xrBoundOut['streamSettings']['sockopt']['interface'], 'Wi-Fi');

      final mhBound = const MihomoConfigBuilder().build(
        profile: tunProfile,
        settings: const AppSettings(connectionMode: ConnectionMode.manual),
        rules: const [],
        controlPort: 16756,
        outboundBindInterface: 'Wi-Fi',
      );
      expect(mhBound.configContent, contains('interface-name: "Wi-Fi"'));

      final loopbackProfile = tunProfile.copyWith(address: '127.0.0.1');
      final xrLoop = const XrayConfigBuilder().build(
        profile: loopbackProfile,
        settings: const AppSettings(connectionMode: ConnectionMode.manual),
        rules: const [],
        controlPort: 19091,
        outboundBindInterface: 'Wi-Fi',
      );
      final xrLoopOut = ((jsonDecode(xrLoop.configContent)['outbounds'] as List)
          .cast<Map<String, dynamic>>())
          .firstWhere((o) => o['tag'] == 'proxy');
      expect((xrLoopOut['streamSettings'] as Map)['sockopt'], isNull);

      // 4. Active SOCKS5 warm-up + 2nd-request RTT: cold 1st request delayed
      //    by 180ms, warm 2nd request instant -> reported RTT reflects warm 2nd
      //    request (<< 140ms) with ZERO binaries spawned!
      final httpServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      var httpHits = 0;
      httpServer.listen((req) async {
        httpHits++;
        if (httpHits == 1) {
          await Future<void>.delayed(const Duration(milliseconds: 180));
        }
        req.response.statusCode = 204;
        await req.response.close();
      });

      final socksServer = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      socksServer.listen((client) {
        unawaited(() async {
          Socket? up;
          try {
            final buf = <int>[];
            final it = StreamIterator<Uint8List>(client);
            Future<bool> readN(int n) async {
              while (buf.length < n) {
                if (!await it.moveNext()) return false;
                buf.addAll(it.current);
              }
              return true;
            }

            if (!await readN(2)) return;
            final nM = buf[1];
            if (!await readN(2 + nM)) return;
            buf.removeRange(0, 2 + nM);
            client.add(const [5, 0]);
            await client.flush();

            if (!await readN(4)) return;
            final atyp = buf[3];
            final hLen = atyp == 1
                ? 10
                : (atyp == 3 && await readN(5) ? 7 + buf[4] : -1);
            if (hLen < 0 || !await readN(hLen)) return;
            final host = atyp == 1
                ? '${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}'
                : String.fromCharCodes(buf.sublist(5, 5 + buf[4]));
            final port = (buf[hLen - 2] << 8) | buf[hLen - 1];
            final rest = buf.sublist(hLen);
            up = await Socket.connect(host, port);
            client.add(const [5, 0, 0, 1, 127, 0, 0, 1, 0, 0]);
            await client.flush();
            if (rest.isNotEmpty) up.add(rest);
            final done = up.listen(client.add, onDone: () => client.destroy()).asFuture<void>();
            while (await it.moveNext()) {
              up.add(it.current);
            }
            await up.close();
            await done;
          } catch (_) {
            client.destroy();
            up?.destroy();
          }
        }());
      });

      // 5. Mock active Clash API server for sing-box / Mihomo active + sibling probing.
      final clashServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final clashRequests = <String>[];
      clashServer.listen((req) async {
        clashRequests.add(req.uri.path);
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType.json;
        req.response.write(jsonEncode({'delay': 26}));
        await req.response.close();
      });

      try {
        final testSettings = AppSettings(
          connectionTestUrl: 'http://127.0.0.1:${httpServer.port}/generate_204',
        );

        // Active Xray TUN fast-path via live SOCKS5 bridge (no binaries!).
        final activeXrayRes = await RealDelayService.measure(
          profile: tunProfile,
          settings: testSettings,
          installedBinaries: const {},
          activeContext: ActiveVpnProbeContext(
            activeProfileId: tunProfile.id,
            activeCore: VpnCoreType.xray,
            activeMode: ConnectionMode.tun,
            socksProxyPort: socksServer.port,
          ),
        );
        expect(activeXrayRes.method, DelayMeasureMethod.activeProxy);
        expect(activeXrayRes.testedCore, VpnCoreType.xray);
        expect(activeXrayRes.reusedKeepAlive, isTrue);
        expect(activeXrayRes.req1Ms, greaterThanOrEqualTo(150));
        expect(activeXrayRes.req2Ms, isNotNull);
        expect(activeXrayRes.latencyMs, activeXrayRes.req2Ms);
        expect(activeXrayRes.timingLogDetail, contains('keepAlive=true'));
        expect(
          activeXrayRes.latencyMs,
          lessThan(140),
          reason: '2nd keep-alive request must exclude 180ms cold warm-up (got ${activeXrayRes.latencyMs}ms)',
        );
        expect(httpHits, 2);

        // Connection: close endpoint must transparently report reusedKeepAlive=false.
        final closeServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        closeServer.listen((req) async {
          req.response.statusCode = 204;
          req.response.persistentConnection = false;
          req.response.headers.set(HttpHeaders.connectionHeader, 'close');
          await req.response.close();
        });
        try {
          final closeRes = await RealDelayService.measure(
            profile: tunProfile,
            settings: AppSettings(
              connectionTestUrl: 'http://127.0.0.1:${closeServer.port}/generate_204',
            ),
            installedBinaries: const {},
            activeContext: ActiveVpnProbeContext(
              activeProfileId: tunProfile.id,
              activeCore: VpnCoreType.xray,
              activeMode: ConnectionMode.tun,
              socksProxyPort: socksServer.port,
            ),
          );
          expect(closeRes.latencyMs, greaterThan(0));
          expect(closeRes.reusedKeepAlive, isFalse);
          expect(closeRes.req1Ms, closeRes.latencyMs);
          expect(closeRes.req2Ms, isNull);
          expect(closeRes.timingLogDetail, contains('keepAlive=false'));
        } finally {
          await closeServer.close(force: true);
        }

        // Active Mihomo Clash API + sibling node in live pool (no binaries!).
        final siblingProfile = tunProfile.copyWith(id: 'p-sibling-2', name: 'Sibling');
        final mihomoCtx = ActiveVpnProbeContext(
          activeProfileId: tunProfile.id,
          activeCore: VpnCoreType.mihomo,
          activeMode: ConnectionMode.tun,
          clashControlPort: clashServer.port,
          activeClashProxyTag: 'node_0',
          poolTagByProfileId: {
            tunProfile.id: 'node_0',
            siblingProfile.id: 'node_1',
          },
        );
        final activeMh = await RealDelayService.measure(
          profile: tunProfile,
          settings: testSettings,
          installedBinaries: const {},
          activeContext: mihomoCtx,
        );
        expect(activeMh.method, DelayMeasureMethod.activeClashApi);
        expect(activeMh.latencyMs, 26);

        final siblingMh = await RealDelayService.measure(
          profile: siblingProfile,
          settings: testSettings,
          installedBinaries: const {},
          activeContext: mihomoCtx,
        );
        expect(siblingMh.method, DelayMeasureMethod.activeClashApi);
        expect(siblingMh.latencyMs, 26);
        expect(clashRequests, containsAll(['/proxies/node_0/delay', '/proxies/node_1/delay']));

        // Active AmneziaWG TUN direct warm-up path (no binaries!).
        final awgRes = await RealDelayService.measure(
          profile: tunProfile,
          settings: testSettings,
          installedBinaries: const {},
          activeContext: ActiveVpnProbeContext(
            activeProfileId: tunProfile.id,
            activeCore: VpnCoreType.amneziaWg,
            activeMode: ConnectionMode.tun,
          ),
        );
        expect(awgRes.method, DelayMeasureMethod.activeTunnelDirect);
        expect(awgRes.reusedKeepAlive, isTrue);
        expect(awgRes.latencyMs, greaterThan(0));
      } finally {
        await clashServer.close(force: true);
        await socksServer.close();
        await httpServer.close(force: true);
      }
    });

    test('Quiet vs Debug core logging configs (Xray, sing-box, pre-core, Mihomo) & unified-delay', () {
      final profile = ServerProfile(
        id: 'log-test-node',
        name: 'Log Test VLESS',
        protocol: VpnProtocol.vless,
        address: '198.51.100.88',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        flow: 'xtls-rprx-vision',
        security: SecurityType.reality,
        sni: 'www.example.com',
        publicKey: 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8',
        shortId: 'a1b2',
        createdAt: DateTime(2026),
      );

      // Default is quiet mode (`verboseCoreLogs == false`) + JSON round-trip.
      const quietSettings = AppSettings(connectionMode: ConnectionMode.tun);
      expect(quietSettings.verboseCoreLogs, isFalse);
      final debugSettings = quietSettings.copyWith(verboseCoreLogs: true);
      expect(AppSettings.fromJson(debugSettings.toJson()).verboseCoreLogs, isTrue);
      expect(AppSettings.fromJson(const {}).verboseCoreLogs, isFalse);

      // 1. Xray quiet vs debug
      final xrQuiet = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: profile,
              settings: quietSettings,
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      expect(xrQuiet['log'], {
        'access': 'none',
        'error': '',
        'loglevel': 'warning',
        'dnsLog': false,
      });

      final xrDebug = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: profile,
              settings: debugSettings,
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      expect(xrDebug['log'], {
        'access': '',
        'error': '',
        'loglevel': 'info',
        'dnsLog': true,
      });

      // 2. sing-box quiet vs debug
      final sbQuiet = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: profile,
              settings: quietSettings,
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      expect(sbQuiet['log'], {
        'disabled': false,
        'level': 'warn',
        'timestamp': true,
      });

      final sbDebug = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: profile,
              settings: debugSettings,
              rules: const [],
              controlPort: 16756,
            )
            .configContent,
      ) as Map<String, dynamic>;
      expect(sbDebug['log'], {
        'disabled': false,
        'level': 'info',
        'timestamp': true,
      });

      // 3. sing-box TUN pre-core quiet vs debug
      final preQuiet = jsonDecode(
        SingBoxTunPreCoreBuilder.build(
          xraySocksPort: 20898,
          settings: quietSettings,
          rules: const [],
          ruleSets: const RuleSetPaths(),
          preCoreControlPort: 19094,
        ),
      ) as Map<String, dynamic>;
      expect(preQuiet['log'], {
        'disabled': false,
        'level': 'warn',
        'timestamp': true,
      });

      final preDebug = jsonDecode(
        SingBoxTunPreCoreBuilder.build(
          xraySocksPort: 20898,
          settings: debugSettings,
          rules: const [],
          ruleSets: const RuleSetPaths(),
          preCoreControlPort: 19094,
        ),
      ) as Map<String, dynamic>;
      expect(preDebug['log'], {
        'disabled': false,
        'level': 'info',
        'timestamp': true,
      });

      // 4. Mihomo quiet vs debug + unified-delay: true
      final mhQuiet = const MihomoConfigBuilder()
          .build(
            profile: profile,
            settings: quietSettings,
            rules: const [],
            controlPort: 16756,
          )
          .configContent;
      expect(mhQuiet, contains('log-level: warning'));
      expect(mhQuiet, contains('unified-delay: true'));

      final mhDebug = const MihomoConfigBuilder()
          .build(
            profile: profile,
            settings: debugSettings,
            rules: const [],
            controlPort: 16756,
          )
          .configContent;
      expect(mhDebug, contains('log-level: info'));
      expect(mhDebug, contains('unified-delay: true'));
    });

    test('LogRingBuffer deduplication (×N), core timestamp normalization, ring cap & crash log rotation', () async {
      final t0 = DateTime(2026, 12, 14, 18, 0, 0);
      var logs = <LogEntry>[];

      // 1. Exact consecutive duplicates within window collapse into (×3).
      logs = LogRingBuffer.append(
        logs,
        LogEntry(timestamp: t0, source: 'XRAY-CORE', level: LogLevel.warn, message: 'dial timeout'),
      );
      logs = LogRingBuffer.append(
        logs,
        LogEntry(
          timestamp: t0.add(const Duration(seconds: 2)),
          source: 'XRAY-CORE',
          level: LogLevel.warn,
          message: 'dial timeout',
        ),
      );
      logs = LogRingBuffer.append(
        logs,
        LogEntry(
          timestamp: t0.add(const Duration(seconds: 5)),
          source: 'XRAY-CORE',
          level: LogLevel.warn,
          message: 'dial timeout',
        ),
      );
      expect(logs.length, 1);
      expect(logs.single.repeatCount, 3);
      expect(logs.single.displayMessage, 'dial timeout (×3)');
      expect(logs.single.timestamp, t0.add(const Duration(seconds: 5)));

      // 2. Core lines differing only by timestamp / sing-box conn-id collapse cleanly.
      logs = LogRingBuffer.append(
        logs,
        LogEntry(
          timestamp: t0.add(const Duration(seconds: 10)),
          source: 'SING-BOX',
          level: LogLevel.warn,
          message: '+0300 2026-12-14 18:00:10 WARN [1042 0ms] outbound/socks[xray-socks]: i/o timeout',
        ),
      );
      logs = LogRingBuffer.append(
        logs,
        LogEntry(
          timestamp: t0.add(const Duration(seconds: 13)),
          source: 'SING-BOX',
          level: LogLevel.warn,
          message: '+0300 2026-12-14 18:00:13 WARN [1099 2ms] outbound/socks[xray-socks]: i/o timeout',
        ),
      );
      expect(logs.length, 2);
      expect(logs.last.repeatCount, 2);

      // 3. Same message OUTSIDE dedup window creates a new entry.
      logs = LogRingBuffer.append(
        logs,
        LogEntry(
          timestamp: t0.add(const Duration(minutes: 3)),
          source: 'SING-BOX',
          level: LogLevel.warn,
          message: '+0300 2026-12-14 18:03:00 WARN [2001 0ms] outbound/socks[xray-socks]: i/o timeout',
        ),
      );
      expect(logs.length, 3);
      expect(logs.last.repeatCount, 1);

      // 4. Different source or level does NOT collapse.
      logs = LogRingBuffer.append(
        logs,
        LogEntry(
          timestamp: t0.add(const Duration(minutes: 3, seconds: 1)),
          source: 'ORCHESTRATOR',
          level: LogLevel.warn,
          message: '+0300 2026-12-14 18:03:00 WARN [2001 0ms] outbound/socks[xray-socks]: i/o timeout',
        ),
      );
      expect(logs.length, 4);

      // 5. Ring buffer cap retains only the newest maxEntries items.
      var capped = <LogEntry>[];
      for (var i = 0; i < 12; i++) {
        capped = LogRingBuffer.append(
          capped,
          LogEntry(
            timestamp: t0.add(Duration(seconds: i)),
            source: 'APP',
            level: LogLevel.info,
            message: 'event-$i',
          ),
          maxEntries: 5,
        );
      }
      expect(capped.length, 5);
      expect(capped.first.message, 'event-7');
      expect(capped.last.message, 'event-11');

      // 6. Core severity inference & source classification.
      expect(LogEntry.inferLevel('FATAL[0000] invalid config'), LogLevel.error);
      expect(LogEntry.inferLevel('2026/12/14 18:00:00 [Warning] failed'), LogLevel.warn);
      expect(LogEntry.inferLevel('time="2026" level=error msg="boom"'), LogLevel.error);
      expect(LogEntry.inferLevel('ordinary info message'), LogLevel.info);
      expect(
        LogEntry(timestamp: t0, source: 'XRAY-CORE', level: LogLevel.info, message: 'x').isCoreSource,
        isTrue,
      );
      expect(
        LogEntry(timestamp: t0, source: 'ORCHESTRATOR', level: LogLevel.info, message: 'x').isCoreSource,
        isFalse,
      );

      // 7. Bounded disk log rotation keeps active + .1 backup strictly bounded.
      final tempDir = await Directory.systemTemp.createTemp('tros_log_rot_');
      try {
        final logFile = File('${tempDir.path}\\crash.log');
        await logFile.writeAsString('A' * 600, flush: true);
        await LocalCrashLogger.rotateIfNeeded(logFile, segmentLimitBytes: 512);
        expect(logFile.existsSync(), isFalse);
        final backup = File('${logFile.path}.1');
        expect(backup.existsSync(), isTrue);
        expect(await backup.length(), 600);

        await logFile.writeAsString('B' * 620, flush: true);
        await LocalCrashLogger.rotateIfNeeded(logFile, segmentLimitBytes: 512);
        expect(await backup.length(), 620);
      } finally {
        if (tempDir.existsSync()) await tempDir.delete(recursive: true);
      }
    });

    test('SpeedTestService.measureActiveTunnel measures multi-stream download + upload and honors time cap & cancel', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final chunk = Uint8List(64 * 1024);
      var throttleSlowDown = false;

      server.listen((HttpRequest req) async {
        try {
          if (req.uri.path == '/__down') {
            final requested = int.tryParse(req.uri.queryParameters['bytes'] ?? '') ?? (256 * 1024);
            req.response.statusCode = 200;
            req.response.headers.set(HttpHeaders.contentTypeHeader, 'application/octet-stream');
            var sent = 0;
            while (sent < requested) {
              final n = (requested - sent) > chunk.length ? chunk.length : (requested - sent);
              req.response.add(n == chunk.length ? chunk : Uint8List.sublistView(chunk, 0, n));
              sent += n;
              if (throttleSlowDown) {
                await req.response.flush();
                await Future<void>.delayed(const Duration(milliseconds: 80));
              }
            }
            await req.response.close();
          } else if (req.uri.path == '/__up') {
            await req.drain<void>();
            req.response.statusCode = 200;
            req.response.write('ok');
            await req.response.close();
          } else {
            req.response.statusCode = 404;
            await req.response.close();
          }
        } catch (_) {
          // Client closed early due to time cap or cancellation.
        }
      });

      try {
        final dlUri = Uri.parse('http://127.0.0.1:${server.port}/__down');
        final ulUri = Uri.parse('http://127.0.0.1:${server.port}/__up');

        // 1. Full multi-stream Download + Upload run
        final phasesSeen = <ActiveSpeedTestPhase>{};
        final full = await SpeedTestService.measureActiveTunnel(
          sizeMb: 2,
          direction: SpeedTestDirection.both,
          parallelStreams: 3,
          downloadBaseUri: dlUri,
          uploadUri: ulUri,
          onProgress: (phase, down, up) => phasesSeen.add(phase),
        );
        expect(full.cancelled, isFalse);
        expect(full.downloadMbps, isNotNull);
        expect(full.downloadMbps!, greaterThan(0));
        expect(full.uploadMbps, isNotNull);
        expect(full.uploadMbps!, greaterThan(0));
        expect(full.downloadedBytes, greaterThanOrEqualTo(2 * 1024 * 1024));
        expect(full.uploadedBytes, greaterThanOrEqualTo(2 * 1024 * 1024));
        expect(phasesSeen, containsAll([ActiveSpeedTestPhase.downloading, ActiveSpeedTestPhase.uploading]));

        // 2. Slow server hits strict wall-clock cap cleanly and still returns positive Mbps
        throttleSlowDown = true;
        final sw = Stopwatch()..start();
        final capped = await SpeedTestService.measureActiveTunnel(
          sizeMb: 50,
          direction: SpeedTestDirection.download,
          parallelStreams: 2,
          maxDownloadDuration: const Duration(milliseconds: 650),
          downloadBaseUri: dlUri,
          uploadUri: ulUri,
        );
        sw.stop();
        expect(sw.elapsedMilliseconds, lessThan(2200));
        expect(capped.cancelled, isFalse);
        expect(capped.downloadMbps, isNotNull);
        expect(capped.downloadMbps!, greaterThan(0));
        expect(capped.downloadedBytes, lessThan(50 * 1024 * 1024));

        // 3. Cancellation token aborts promptly
        final token = SpeedTestCancelToken();
        final cancelFuture = SpeedTestService.measureActiveTunnel(
          sizeMb: 50,
          direction: SpeedTestDirection.download,
          parallelStreams: 2,
          maxDownloadDuration: const Duration(seconds: 7),
          cancelToken: token,
          downloadBaseUri: dlUri,
          uploadUri: ulUri,
        );
        await Future<void>.delayed(const Duration(milliseconds: 180));
        token.cancel();
        final cancelledRes = await cancelFuture;
        expect(cancelledRes.cancelled, isTrue);
      } finally {
        await server.close(force: true);
      }
    });

    test('SpeedTestService caps per-request download <= 8 MiB, sends browser UA, falls back on 403, and surfaces phase errors', () async {
      final seenBytesParams = <int>[];
      final seenUserAgents = <String>[];
      var primaryStatus = 200;
      var fallbackStatus = 200;

      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final chunk = Uint8List(64 * 1024);

      server.listen((HttpRequest req) async {
        try {
          seenUserAgents.add(req.headers.value(HttpHeaders.userAgentHeader) ?? '');
          if (req.uri.path == '/__down') {
            final requested = int.tryParse(req.uri.queryParameters['bytes'] ?? '') ?? 0;
            seenBytesParams.add(requested);
            if (primaryStatus != 200) {
              req.response.statusCode = primaryStatus;
              req.response.write('0');
              await req.response.close();
              return;
            }
            req.response.statusCode = 200;
            var sent = 0;
            while (sent < requested) {
              final n = (requested - sent) > chunk.length ? chunk.length : (requested - sent);
              req.response.add(n == chunk.length ? chunk : Uint8List.sublistView(chunk, 0, n));
              sent += n;
            }
            await req.response.close();
          } else if (req.uri.path == '/fallback.bin') {
            if (fallbackStatus != 200) {
              req.response.statusCode = fallbackStatus;
              await req.response.close();
              return;
            }
            req.response.statusCode = 200;
            var sent = 0;
            const fileSize = 512 * 1024;
            while (sent < fileSize) {
              req.response.add(chunk);
              sent += chunk.length;
            }
            await req.response.close();
          } else if (req.uri.path == '/__up') {
            await req.drain<void>();
            req.response.statusCode = 200;
            await req.response.close();
          }
        } catch (_) {}
      });

      try {
        final dlUri = Uri.parse('http://127.0.0.1:${server.port}/__down');
        final fbUri = Uri.parse('http://127.0.0.1:${server.port}/fallback.bin');
        final ulUri = Uri.parse('http://127.0.0.1:${server.port}/__up');

        // 1. 50 MB download caps every single GET request to <= 8 MiB and sends Chrome UA
        final cappedReq = await SpeedTestService.measureActiveTunnel(
          sizeMb: 50,
          direction: SpeedTestDirection.download,
          parallelStreams: 4,
          maxDownloadDuration: const Duration(seconds: 3),
          downloadBaseUri: dlUri,
          fallbackDownloadUris: [fbUri],
          uploadUri: ulUri,
        );
        expect(cappedReq.downloadMbps, isNotNull);
        expect(cappedReq.usedDownloadFallback, isFalse);
        expect(seenBytesParams, isNotEmpty);
        for (final b in seenBytesParams) {
          expect(b, lessThanOrEqualTo(SpeedTestService.maxSingleDownloadRequestBytes));
        }
        expect(seenUserAgents.every((ua) => ua.contains('Chrome/')), isTrue);

        // 2. Primary 403 triggers fallback endpoint cleanly
        primaryStatus = 403;
        final withFallback = await SpeedTestService.measureActiveTunnel(
          sizeMb: 1,
          direction: SpeedTestDirection.both,
          parallelStreams: 2,
          downloadBaseUri: dlUri,
          fallbackDownloadUris: [fbUri],
          uploadUri: ulUri,
        );
        expect(withFallback.downloadMbps, isNotNull);
        expect(withFallback.usedDownloadFallback, isTrue);
        expect(withFallback.downloadError, isNull);
        expect(withFallback.uploadMbps, isNotNull);

        // 3. If both primary (403) and fallback (503) fail while upload succeeds,
        // downloadError MUST be populated (no silent disappearance!)
        fallbackStatus = 503;
        final partial = await SpeedTestService.measureActiveTunnel(
          sizeMb: 1,
          direction: SpeedTestDirection.both,
          parallelStreams: 2,
          downloadBaseUri: dlUri,
          fallbackDownloadUris: [fbUri],
          uploadUri: ulUri,
        );
        expect(partial.downloadMbps, isNull);
        expect(partial.downloadError, contains('HTTP 403'));
        expect(partial.downloadError, contains('HTTP 503'));
        expect(partial.uploadMbps, isNotNull);
      } finally {
        await server.close(force: true);
      }
    });

    test('SpeedTestService.measureActiveTunnel aborts stalled 0-byte primary and succeeds via fallback', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final chunk = Uint8List(32 * 1024);

      server.listen((req) async {
        try {
          if (req.uri.path == '/__down') {
            // Simulate a blackholed/stalled Cloudflare endpoint that never writes bytes.
            await Future<void>.delayed(const Duration(seconds: 6));
            try {
              await req.response.close();
            } catch (_) {}
          } else if (req.uri.path == '/fallback.bin') {
            req.response.statusCode = 200;
            for (var i = 0; i < 16; i++) {
              req.response.add(chunk);
            }
            await req.response.close();
          }
        } catch (_) {}
      });

      try {
        final dlUri = Uri.parse('http://127.0.0.1:${server.port}/__down');
        final fbUri = Uri.parse('http://127.0.0.1:${server.port}/fallback.bin');

        final res = await SpeedTestService.measureActiveTunnel(
          sizeMb: 1,
          direction: SpeedTestDirection.download,
          parallelStreams: 2,
          maxDownloadDuration: const Duration(milliseconds: 2400),
          downloadBaseUri: dlUri,
          fallbackDownloadUris: [fbUri],
        );

        expect(res.downloadMbps, isNotNull);
        expect(res.usedDownloadFallback, isTrue);
        expect(res.downloadError, isNull);
      } finally {
        await server.close(force: true);
      }
    });
  });

  group('WinTUN Service Lifecycle & Race Prevention (CoreOrchestrator)', () {
    test('initialize() stops orphaned TrosVpnService core and disconnect(forceCheckService) cleans lingering cores', () async {
      final svc = _FakeWindowsServiceClient(running: true, version: '1.3.0');
      final logs = <LogEntry>[];
      final orch = CoreOrchestrator(
        onStateChanged: (_) {},
        onLog: logs.add,
        runner: _FakeCoreRunner(),
        serviceClient: svc,
        enableSystemProxy: false,
        winTunSettleDelay: const Duration(milliseconds: 10),
      );

      await orch.initialize();
      expect(svc.stopCalls, 1);
      expect(svc.running, isFalse);
      expect(
        logs.any((l) => l.source == 'RECOVERY' && l.message.contains('WinTUN')),
        isTrue,
      );

      // Simulate another orphan appearing while UI state is still disconnected;
      // prepareForAppExit() calls disconnect(forceCheckService: true).
      svc.running = true;
      await orch.disconnect(forceCheckService: true);
      expect(svc.stopCalls, 2);
      expect(svc.running, isFalse);
      await orch.dispose();
    });

    test('connect() passes tunInterface + preCoreReadyPort and recovers on legacy service WinTUN collision', () async {
      final tempDir = await Directory.systemTemp.createTemp('tros_orch_wintun_');
      try {
        final coresDir = Directory(p.join(tempDir.path, 'cores'))..createSync();
        final runtimeDir = Directory(p.join(tempDir.path, 'runtime'))..createSync();
        File(p.join(coresDir.path, 'xray.exe')).writeAsStringSync('stub');
        File(p.join(coresDir.path, 'sing-box.exe')).writeAsStringSync('stub');

        final svc = _FakeWindowsServiceClient(
          running: false,
          version: '1.1.0', // legacy service -> exercises orchestrator-side retry guard too
          failFirstTunWithAlreadyExists: true,
        );
        final logs = <LogEntry>[];
        VpnRuntimeState latestState = const VpnRuntimeState();
        final orch = CoreOrchestrator(
          onStateChanged: (s) => latestState = s,
          onLog: logs.add,
          runner: _FakeCoreRunner(),
          serviceClient: svc,
          customCoresDir: coresDir.path,
          customRuntimeRootDir: runtimeDir.path,
          enableSystemProxy: false,
          winTunSettleDelay: const Duration(milliseconds: 15),
        );

        final profile = UriProfileParser.parseSingle(
          'vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443'
          '?type=tcp&security=reality&pbk=3f3c8e7a1b2c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9&sid=ab12&sni=example.com&fp=chrome&flow=xtls-rprx-vision'
          '#Test-Reality',
        )!;

        // The fake service owns no real sockets. Probe ephemeral loopback
        // ports so a running desktop client cannot mask the WinTUN retry.
        final host = Zone.current;
        await IOOverrides.runZoned(
          () => orch.connect(
            profile: profile,
            settings: const AppSettings(connectionMode: ConnectionMode.tun),
            rules: const [],
          ),
          serverSocketBind: (address, port, {backlog = 0, v6Only = false, shared = false}) =>
              host.run(() => ServerSocket.bind(InternetAddress.loopbackIPv4, 0)),
        );

        expect(svc.startCalls, 2, reason: 'Attempt 1 hit WinTUN object-exists -> auto-retried');
        expect(svc.lastTunInterface, 'tros-tun');
        expect(svc.lastPreCoreReadyPort, greaterThan(0));
        expect(latestState.phase, VpnPhase.connected);
        expect(
          logs.any((l) => l.message.contains('повторная попытка запуска')),
          isTrue,
        );

        await orch.disconnect();
        expect(svc.running, isFalse);
        await orch.dispose();
      } finally {
        if (tempDir.existsSync()) {
          await tempDir.delete(recursive: true);
        }
      }
    });
  });

  group('Package 1 Hardening: Clash API Auth/CORS & Atomic Storage', () {
    test('ClashApiAuth generates unique 256-bit hex secrets and builders emit secret + strict CORS', () {
      final s1 = ClashApiAuth.generateSecret();
      final s2 = ClashApiAuth.generateSecret();
      expect(s1.length, 64);
      expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(s1), isTrue);
      expect(s1, isNot(s2));
      expect(ClashApiAuth.bearerHeader(s1), 'Bearer $s1');
      expect(ClashApiAuth.bearerHeader(null), isNull);
      expect(ClashApiAuth.bearerHeader(''), isNull);

      final profile = ServerProfile(
        id: 'sec-node',
        name: 'Sec Test',
        protocol: VpnProtocol.vless,
        address: '198.51.100.10',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        security: SecurityType.tls,
        sni: 'example.com',
        createdAt: DateTime(2026),
      );
      const settings = AppSettings(connectionMode: ConnectionMode.manual);

      // 1. sing-box main builder
      final sbCfg = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: profile,
              settings: settings,
              rules: const [],
              controlPort: 16756,
              clashApiSecret: s1,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final sbClash =
          (sbCfg['experimental'] as Map<String, dynamic>)['clash_api']
              as Map<String, dynamic>;
      expect(sbClash['external_controller'], '127.0.0.1:16756');
      expect(sbClash['secret'], s1);
      expect(sbClash['access_control_allow_origin'], ['http://127.0.0.1']);
      expect(sbClash['access_control_allow_private_network'], isFalse);

      // 2. sing-box TUN pre-core builder
      final preCfg = jsonDecode(
        SingBoxTunPreCoreBuilder.build(
          xraySocksPort: 20898,
          settings: const AppSettings(connectionMode: ConnectionMode.tun),
          rules: const [],
          ruleSets: const RuleSetPaths(),
          preCoreControlPort: 19094,
          clashApiSecret: s1,
        ),
      ) as Map<String, dynamic>;
      final preClash =
          (preCfg['experimental'] as Map<String, dynamic>)['clash_api']
              as Map<String, dynamic>;
      expect(preClash['external_controller'], '127.0.0.1:19094');
      expect(preClash['secret'], s1);
      expect(preClash['access_control_allow_origin'], ['http://127.0.0.1']);
      expect(preClash['access_control_allow_private_network'], isFalse);

      // 3. Mihomo builder
      final mhYaml = const MihomoConfigBuilder()
          .build(
            profile: profile,
            settings: settings,
            rules: const [],
            controlPort: 16756,
            clashApiSecret: s1,
          )
          .configContent;
      expect(mhYaml, contains('external-controller: 127.0.0.1:16756'));
      expect(mhYaml, contains('secret: "$s1"'));
      expect(mhYaml, contains('external-controller-cors:'));
      expect(mhYaml, contains('  allow-private-network: false'));
      expect(mhYaml, contains('  allow-origins: []'));
    });

    test('Clash API clients return 401 without secret and 200 with secret (HTTP + WebSocket)', () async {
      final secret = ClashApiAuth.generateSecret();
      var unauthorizedCount = 0;
      var authorizedCount = 0;
      String? wsTokenSeen;
      String? wsAuthSeen;
      String selectedProxy = 'as_n_0';

      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((req) async {
        final auth = req.headers.value(HttpHeaders.authorizationHeader);
        final tokenQuery = req.uri.queryParameters['token'];

        if (req.uri.path == '/traffic' && WebSocketTransformer.isUpgradeRequest(req)) {
          if (auth != 'Bearer $secret' && tokenQuery != secret) {
            unauthorizedCount++;
            req.response.statusCode = HttpStatus.unauthorized;
            await req.response.close();
            return;
          }
          authorizedCount++;
          wsTokenSeen = tokenQuery;
          wsAuthSeen = auth;
          final ws = await WebSocketTransformer.upgrade(req);
          ws.add(jsonEncode({'down': 1234, 'up': 567}));
          await Future<void>.delayed(const Duration(milliseconds: 200));
          await ws.close();
          return;
        }

        if (auth != 'Bearer $secret') {
          unauthorizedCount++;
          req.response.statusCode = HttpStatus.unauthorized;
          req.response.headers.contentType = ContentType.json;
          req.response.write(jsonEncode({'message': 'Unauthorized'}));
          await req.response.close();
          return;
        }

        authorizedCount++;
        if (req.uri.path == '/proxies/tros-auto' && req.method == 'GET') {
          req.response.statusCode = HttpStatus.ok;
          req.response.headers.contentType = ContentType.json;
          req.response.write(jsonEncode({'now': selectedProxy}));
          await req.response.close();
          return;
        }
        if (req.uri.path == '/proxies/tros-auto' && req.method == 'PUT') {
          final body = await utf8.decoder.bind(req).join();
          final map = jsonDecode(body) as Map<String, dynamic>;
          selectedProxy = map['name']?.toString() ?? selectedProxy;
          req.response.statusCode = HttpStatus.noContent;
          await req.response.close();
          return;
        }
        if (req.uri.path.endsWith('/delay') && req.method == 'GET') {
          req.response.statusCode = HttpStatus.ok;
          req.response.headers.contentType = ContentType.json;
          req.response.write(jsonEncode({'delay': 31}));
          await req.response.close();
          return;
        }
        if (req.uri.path == '/connections' && req.method == 'DELETE') {
          req.response.statusCode = HttpStatus.noContent;
          await req.response.close();
          return;
        }
        if (req.uri.path == '/connections' && req.method == 'GET') {
          req.response.statusCode = HttpStatus.ok;
          req.response.headers.contentType = ContentType.json;
          req.response.write(jsonEncode({'connections': const []}));
          await req.response.close();
          return;
        }
        req.response.statusCode = HttpStatus.notFound;
        await req.response.close();
      });

      final telemetry = CoreTelemetryClient();
      try {
        // Direct HTTP verification: 401 without secret, 200 with secret.
        final rawClient = HttpClient()..findProxy = (_) => 'DIRECT';
        try {
          final unauthReq = await rawClient.getUrl(
            Uri.parse('http://127.0.0.1:${server.port}/proxies/tros-auto'),
          );
          final unauthResp = await unauthReq.close();
          await unauthResp.drain<void>();
          expect(unauthResp.statusCode, HttpStatus.unauthorized);

          final authReq = await rawClient.getUrl(
            Uri.parse('http://127.0.0.1:${server.port}/proxies/tros-auto'),
          );
          authReq.headers.set(HttpHeaders.authorizationHeader, 'Bearer $secret');
          final authResp = await authReq.close();
          await authResp.drain<void>();
          expect(authResp.statusCode, HttpStatus.ok);
        } finally {
          rawClient.close(force: true);
        }

        // ClashProxyApi without secret -> rejected (401).
        expect(
          await ClashProxyApi.getSelectedProxy(
            port: server.port,
            groupName: 'tros-auto',
          ),
          isNull,
        );
        expect(
          await ClashProxyApi.selectProxy(
            port: server.port,
            groupName: 'tros-auto',
            proxyName: 'as_n_1',
          ),
          isFalse,
        );
        expect(
          await ClashProxyApi.measureProxyDelay(
            port: server.port,
            proxyTag: 'as_n_0',
            testUrl: AppSettings.defaultConnectionTestUrl,
          ),
          -1,
        );
        expect(
          await telemetry.closeAllClashConnections(server.port),
          isFalse,
        );

        // ClashProxyApi with valid secret -> succeeds (200/204).
        expect(
          await ClashProxyApi.getSelectedProxy(
            port: server.port,
            groupName: 'tros-auto',
            secret: secret,
          ),
          'as_n_0',
        );
        expect(
          await ClashProxyApi.selectProxy(
            port: server.port,
            groupName: 'tros-auto',
            proxyName: 'as_n_1',
            secret: secret,
          ),
          isTrue,
        );
        expect(
          await ClashProxyApi.getSelectedProxy(
            port: server.port,
            groupName: 'tros-auto',
            secret: secret,
          ),
          'as_n_1',
        );
        expect(
          await ClashProxyApi.measureProxyDelay(
            port: server.port,
            proxyTag: 'as_n_1',
            testUrl: AppSettings.defaultConnectionTestUrl,
            secret: secret,
          ),
          31,
        );
        expect(
          await telemetry.closeAllClashConnections(server.port, secret: secret),
          isTrue,
        );

        // RealDelayService active Clash API path: fails without secret, passes with secret.
        final probeNode = ServerProfile(
          id: 'p-clash-auth',
          name: 'Auth Node',
          protocol: VpnProtocol.vless,
          address: '198.51.100.77',
          port: 443,
          uuidOrPassword: '11111111-2222-3333-4444-555555555555',
          security: SecurityType.tls,
          createdAt: DateTime(2026),
        );
        final unauthDelay = await RealDelayService.measure(
          profile: probeNode,
          settings: const AppSettings(),
          installedBinaries: const {},
          activeContext: ActiveVpnProbeContext(
            activeProfileId: probeNode.id,
            activeCore: VpnCoreType.mihomo,
            activeMode: ConnectionMode.tun,
            clashControlPort: server.port,
            activeClashProxyTag: 'as_n_1',
          ),
        );
        expect(unauthDelay.latencyMs, -1);

        final authDelay = await RealDelayService.measure(
          profile: probeNode,
          settings: const AppSettings(),
          installedBinaries: const {},
          activeContext: ActiveVpnProbeContext(
            activeProfileId: probeNode.id,
            activeCore: VpnCoreType.mihomo,
            activeMode: ConnectionMode.tun,
            clashControlPort: server.port,
            clashApiSecret: secret,
            activeClashProxyTag: 'as_n_1',
          ),
        );
        expect(authDelay.latencyMs, 31);

        // CoreTelemetryClient WebSocket `/traffic` sends BOTH ?token=<secret> and Authorization: Bearer <secret>.
        final sampleCompleter = Completer<(int, int)>();
        await telemetry.start(
          coreType: VpnCoreType.singBox,
          controlPort: server.port,
          clashApiSecret: secret,
          onSample: (down, up) {
            if (!sampleCompleter.isCompleted) {
              sampleCompleter.complete((down, up));
            }
          },
        );
        final sample =
            await sampleCompleter.future.timeout(const Duration(seconds: 3));
        expect(sample, (1234, 567));
        expect(wsTokenSeen, secret);
        expect(wsAuthSeen, 'Bearer $secret');
        expect(unauthorizedCount, greaterThanOrEqualTo(5));
        expect(authorizedCount, greaterThanOrEqualTo(7));
      } finally {
        await telemetry.dispose();
        await server.close(force: true);
      }
    });

    test('AtomicFileWriter replaces existing files atomically & TrosStorage serializes concurrent saveProfiles()', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      SharedPreferences.setMockInitialValues({});
      final tempDir = await Directory.systemTemp.createTemp('tros_atomic_test_');
      try {
        // 1. Direct AtomicFileWriter create + overwrite with MoveFileExW on Windows.
        final singlePath = p.join(tempDir.path, 'sample.json');
        await AtomicFileWriter.writeString(singlePath, '{"v":1}');
        expect(await File(singlePath).readAsString(), '{"v":1}');
        await AtomicFileWriter.writeString(singlePath, '{"v":2,"ok":true}');
        expect(await File(singlePath).readAsString(), '{"v":2,"ok":true}');

        // 2. Concurrent parallel TrosStorage.saveProfiles() calls must never race or corrupt JSON.
        final storage = TrosStorage(customStoreDir: tempDir.path);
        const totalWrites = 25;
        await Future.wait(
          List.generate(totalWrites, (i) {
            final prof = ServerProfile(
              id: 'p-$i',
              name: 'Node #$i',
              protocol: VpnProtocol.vless,
              address: '198.51.100.${(i % 200) + 1}',
              port: 443,
              uuidOrPassword: '11111111-2222-3333-4444-555555555555',
              security: SecurityType.tls,
              createdAt: DateTime(2026),
            );
            return storage.saveProfiles([prof]);
          }),
        );

        final loaded = await storage.loadProfiles();
        expect(loaded, hasLength(1));
        expect(loaded.first.id, 'p-${totalWrites - 1}');

        // No orphaned temporary files left in store directory.
        final leftovers = tempDir
            .listSync()
            .whereType<File>()
            .where((f) => f.path.endsWith('.tmp'))
            .toList();
        expect(leftovers, isEmpty);
      } finally {
        if (tempDir.existsSync()) {
          await tempDir.delete(recursive: true);
        }
      }
    });
  });

  group('Package 2: Clean DNS, Sniffer, Bootstrap & Direct LAN access in global mode', () {
    final hostNode = ServerProfile(
      id: 'pkg2-node',
      name: 'Pkg2 Hostname Node',
      protocol: VpnProtocol.vless,
      address: 'hub.example.com',
      port: 443,
      uuidOrPassword: '11111111-2222-3333-4444-555555555555',
      flow: 'xtls-rprx-vision',
      security: SecurityType.reality,
      sni: 'www.microsoft.com',
      publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      shortId: '01020304',
      createdAt: DateTime(2026),
    );

    test('Mihomo closes DNS leak (respect-rules + #PROXY/#DIRECT), adds sniffer, tcp://any:53 & fake-ip-range6', () {
      const builder = MihomoConfigBuilder();
      final builtIn = RoutingRule.defaultBuiltInRules();

      // 1. TUN + IPv6 enabled + FakeIP + normal Rule mode
      final mhIpv6 = builder.build(
        profile: hostNode,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.fakeIp,
          remoteDns: 'tcp://1.1.1.1',
          directDns: '77.88.8.8',
          bootstrapDns: '8.8.8.8',
          ipv6Mode: Ipv6Mode.preferIpv4,
        ),
        rules: builtIn,
        controlPort: 16756,
      ).configContent;

      expect(mhIpv6, contains('  respect-rules: true'));
      expect(mhIpv6, contains('  fake-ip-range: 198.18.0.1/16'));
      expect(mhIpv6, contains('  fake-ip-range6: fdfe:dcba:9876::1/64'));
      expect(mhIpv6, contains('  default-nameserver:\n    - "8.8.8.8"'));
      expect(mhIpv6, contains('  proxy-server-nameserver:\n    - "77.88.8.8"'));
      expect(mhIpv6, contains('  direct-nameserver:\n    - "77.88.8.8"'));
      expect(mhIpv6, contains('  nameserver:\n    - "tcp://1.1.1.1:53#PROXY"'));
      expect(mhIpv6, contains('"+.ru": "77.88.8.8#DIRECT"'));
      expect(mhIpv6, contains('sniffer:'));
      expect(mhIpv6, contains('  enable: true'));
      expect(mhIpv6, contains('  force-dns-mapping: true'));
      expect(mhIpv6, contains('  parse-pure-ip: true'));
      expect(mhIpv6, contains('    HTTP:'));
      expect(mhIpv6, contains('    TLS:'));
      expect(mhIpv6, contains('    QUIC:'));
      expect(mhIpv6, contains('  dns-hijack:\n    - any:53\n    - tcp://any:53'));

      // 2. IPv6 disabled omits fake-ip-range6; DoH3 chains #PROXY&h3=true cleanly
      final mhH3 = builder.build(
        profile: hostNode,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          dnsMode: DnsMode.fakeIp,
          remoteDns: 'h3://1.1.1.1/dns-query',
          directDns: '77.88.8.8',
          ipv6Mode: Ipv6Mode.disable,
        ),
        rules: builtIn,
        controlPort: 16756,
      ).configContent;
      expect(mhH3, isNot(contains('fake-ip-range6:')));
      expect(
        mhH3,
        contains('  nameserver:\n    - "https://1.1.1.1/dns-query#PROXY&h3=true"'),
      );

      // 3. Include Split Tunneling (defaultDirect == true): default nameserver is #DIRECT,
      //    included domain uses #PROXY so tunnel DNS never leaks to ISP.
      final mhInclude = builder.build(
        profile: hostNode,
        settings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          siteSplitMode: SplitTunnelMode.include,
          siteSplitEntries: ['openai.com'],
          remoteDns: 'https://1.1.1.1/dns-query',
          directDns: '77.88.8.8',
        ),
        rules: builtIn,
        controlPort: 16756,
      ).configContent;
      expect(mhInclude, contains('  nameserver:\n    - "77.88.8.8#DIRECT"'));
      expect(
        mhInclude,
        contains('"+.openai.com": "https://1.1.1.1/dns-query#PROXY"'),
      );
      expect(mhInclude, contains('  - MATCH,DIRECT'));
    });

    test('Xray tags dns-internal, prevents TUN hostname deadlock & handles directDnsIp == remoteDnsIp', () {
      const builder = XrayConfigBuilder();
      final builtIn = RoutingRule.defaultBuiltInRules();

      // 1. TUN mode (isTunBacked == true) with server hostname & UDP directDns
      final xrTun = jsonDecode(
        builder.build(
          profile: hostNode,
          settings: const AppSettings(
            connectionMode: ConnectionMode.tun,
            directDns: '77.88.8.8',
          ),
          rules: builtIn,
          controlPort: 19091,
        ).configContent,
      ) as Map<String, dynamic>;
      final tunDns = xrTun['dns'] as Map<String, dynamic>;
      final tunRules =
          (xrTun['routing']['rules'] as List).cast<Map<String, dynamic>>();
      expect(tunDns['tag'], 'dns-internal');
      expect((tunDns['servers'] as List).first, '77.88.8.8');
      final dnsDirectIdx = tunRules.indexWhere(
        (r) =>
            (r['inboundTag'] as List?)?.contains('dns-internal') == true &&
            r['outboundTag'] == 'direct',
      );
      final socksProxyIdx = tunRules.indexWhere(
        (r) =>
            (r['inboundTag'] as List?)?.contains('socks-in') == true &&
            r['outboundTag'] == 'proxy',
      );
      expect(dnsDirectIdx, greaterThan(0));
      expect(dnsDirectIdx, lessThan(socksProxyIdx));

      // 2. System Proxy mode when directDnsIp != remoteDnsIp
      final xrSys = jsonDecode(
        builder.build(
          profile: hostNode,
          settings: const AppSettings(
            connectionMode: ConnectionMode.systemProxy,
            remoteDns: 'tcp://1.1.1.1',
            directDns: '77.88.8.8',
          ),
          rules: builtIn,
          controlPort: 19091,
        ).configContent,
      ) as Map<String, dynamic>;
      final sysDns = xrSys['dns'] as Map<String, dynamic>;
      final sysRules =
          (xrSys['routing']['rules'] as List).cast<Map<String, dynamic>>();
      expect(sysDns['tag'], 'dns-internal');
      final idxDirectIp = sysRules.indexWhere(
        (r) =>
            (r['inboundTag'] as List?)?.contains('dns-internal') == true &&
            (r['ip'] as List?)?.contains('77.88.8.8') == true &&
            r['outboundTag'] == 'direct',
      );
      final idxRemoteFallback = sysRules.indexWhere(
        (r) =>
            (r['inboundTag'] as List?)?.contains('dns-internal') == true &&
            r['ip'] == null &&
            r['outboundTag'] == 'proxy',
      );
      expect(idxDirectIp, greaterThan(0));
      expect(idxRemoteFallback, greaterThan(idxDirectIp));

      // 3. System Proxy mode when directDnsIp == remoteDnsIp (both 1.1.1.1):
      //    directDns switches to tcp+local://1.1.1.1:53 (bypasses router) and
      //    dns-internal routes remoteDns to proxy without leaking 1.1.1.1 direct!
      final xrSameIp = jsonDecode(
        builder.build(
          profile: hostNode,
          settings: const AppSettings(
            connectionMode: ConnectionMode.systemProxy,
            remoteDns: 'tcp://1.1.1.1',
            directDns: '1.1.1.1',
          ),
          rules: builtIn,
          controlPort: 19091,
        ).configContent,
      ) as Map<String, dynamic>;
      final sameServers = (xrSameIp['dns']['servers'] as List);
      final sameRules =
          (xrSameIp['routing']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        sameServers.any(
          (s) => s is Map && s['address'] == 'tcp+local://1.1.1.1:53',
        ),
        isTrue,
      );
      expect(
        sameRules.any(
          (r) =>
              (r['inboundTag'] as List?)?.contains('dns-internal') == true &&
              r['outboundTag'] == 'direct',
        ),
        isFalse,
      );
      expect(
        sameRules.any(
          (r) =>
              (r['inboundTag'] as List?)?.contains('dns-internal') == true &&
              r['outboundTag'] == 'proxy',
        ),
        isTrue,
      );
    });

    test('sing-box uses IP dns_bootstrap (AppSettings.bootstrapDns) & syncs drag-and-drop dns.rules with route.rules', () {
      const builder = SingBoxConfigBuilder();
      final builtIn = RoutingRule.defaultBuiltInRules();
      final lanRule = builtIn.firstWhere((r) => r.builtInKey == BuiltInRuleKeys.lan);
      final ruRule = builtIn.firstWhere((r) => r.builtInKey == BuiltInRuleKeys.ru);
      final adsRule = builtIn
          .firstWhere((r) => r.builtInKey == BuiltInRuleKeys.ads)
          .copyWith(enabled: true);

      // Drag custom PROXY rule ABOVE direct regional routes, plus BLOCK domain & remote ruleSetUrl!
      final orderedRules = <RoutingRule>[
        lanRule,
        const RoutingRule(
          id: 'r-proxy-ru',
          matchType: RuleMatchType.domainSuffix,
          pattern: 'rutracker.ru',
          action: RoutingAction.proxy,
        ),
        const RoutingRule(
          id: 'r-rs-proxy',
          matchType: RuleMatchType.ruleSetUrl,
          pattern: 'https://example.com/custom-proxy.srs',
          action: RoutingAction.proxy,
        ),
        ruRule,
        adsRule,
        const RoutingRule(
          id: 'r-block-custom',
          matchType: RuleMatchType.domainSuffix,
          pattern: 'tracker.evil.test',
          action: RoutingAction.block,
        ),
      ];

      final sbCfg = jsonDecode(
        builder.build(
          profile: hostNode,
          settings: const AppSettings(
            connectionMode: ConnectionMode.tun,
            dnsMode: DnsMode.fakeIp,
            remoteDns: 'https://dns.adguard-dns.com/dns-query',
            directDns: 'https://common.dot.dns.yandex.net/dns-query',
            bootstrapDns: '1.1.1.1',
          ),
          rules: orderedRules,
          ruleSets: const RuleSetPaths(
            geositeRuSrs: r'C:\rulesets\geosite-category-ru.srs',
            geositeAdsSrs: r'C:\rulesets\geosite-category-ads-all.srs',
          ),
          controlPort: 16756,
        ).configContent,
      ) as Map<String, dynamic>;

      final dnsServers =
          (sbCfg['dns']['servers'] as List).cast<Map<String, dynamic>>();
      final dnsRules =
          (sbCfg['dns']['rules'] as List).cast<Map<String, dynamic>>();
      final routeRuleSets =
          (sbCfg['route']['rule_set'] as List).cast<Map<String, dynamic>>();

      // 1. IP-based dns_bootstrap from AppSettings.bootstrapDns (no type: local)
      final boot = dnsServers.firstWhere((s) => s['tag'] == 'dns_bootstrap');
      expect(boot['type'], 'udp');
      expect(boot['server'], '1.1.1.1');

      // 2. Custom PROXY rule (`rutracker.ru`) MUST appear BEFORE RU (`geosite-ru`/`.ru`) in dns.rules
      final idxRutrackerFakeIp = dnsRules.indexWhere(
        (r) =>
            (r['domain_suffix'] as List?)?.contains('rutracker.ru') == true &&
            r['server'] == 'dns_fakeip',
      );
      final idxRutrackerRemote = dnsRules.indexWhere(
        (r) =>
            (r['domain_suffix'] as List?)?.contains('rutracker.ru') == true &&
            r['server'] == 'dns_remote',
      );
      final idxUserRs = dnsRules.indexWhere(
        (r) =>
            (r['rule_set'] as List?)?.contains('rs_user_0') == true &&
            r['server'] == 'dns_remote',
      );
      final idxRuDirect = dnsRules.indexWhere(
        (r) =>
            (r['rule_set'] as List?)?.contains('geosite-ru') == true &&
            r['server'] == 'dns_direct',
      );
      final idxAdsBlock = dnsRules.indexWhere(
        (r) =>
            (r['rule_set'] as List?)?.contains('geosite-ads') == true &&
            r['action'] == 'predefined' &&
            r['rcode'] == 'NXDOMAIN',
      );
      final idxCustomBlock = dnsRules.indexWhere(
        (r) =>
            (r['domain_suffix'] as List?)?.contains('tracker.evil.test') == true &&
            r['action'] == 'predefined' &&
            r['rcode'] == 'NXDOMAIN',
      );

      expect(idxRutrackerFakeIp, greaterThan(0));
      expect(idxRutrackerRemote, greaterThan(idxRutrackerFakeIp));
      expect(idxUserRs, greaterThan(idxRutrackerRemote));
      expect(idxRuDirect, greaterThan(idxUserRs));
      expect(idxAdsBlock, greaterThan(idxRuDirect));
      expect(idxCustomBlock, greaterThan(idxAdsBlock));

      // User rule_set tag in dns.rules matches route.rule_set definition
      expect(routeRuleSets.any((rs) => rs['tag'] == 'rs_user_0'), isTrue);
    });

    test('RoutingMode.global preserves direct LAN access in Xray and Mihomo when built-in LAN rule is enabled', () {
      final rulesLanOn = RoutingRule.defaultBuiltInRules();
      final rulesLanOff = rulesLanOn
          .map(
            (r) => r.builtInKey == BuiltInRuleKeys.lan
                ? r.copyWith(enabled: false)
                : r,
          )
          .toList();
      const globalSettings = AppSettings(
        connectionMode: ConnectionMode.systemProxy,
        routingMode: RoutingMode.global,
      );

      // 1. Xray Global + LAN ON vs OFF
      final xrOn = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: hostNode,
              settings: globalSettings,
              rules: rulesLanOn,
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final xrOnRules =
          (xrOn['routing']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        xrOnRules.any(
          (r) =>
              r['outboundTag'] == 'direct' &&
              (r['ip'] as List?)?.contains('192.168.0.0/16') == true &&
              (r['ip'] as List?)?.contains('10.0.0.0/8') == true &&
              (r['ip'] as List?)?.contains('172.16.0.0/12') == true,
        ),
        isTrue,
      );

      final xrOff = jsonDecode(
        const XrayConfigBuilder()
            .build(
              profile: hostNode,
              settings: globalSettings.copyWith(bypassLan: false),
              rules: rulesLanOff,
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final xrOffRules =
          (xrOff['routing']['rules'] as List).cast<Map<String, dynamic>>();
      expect(
        xrOffRules.any(
          (r) =>
              r['outboundTag'] == 'direct' &&
              (r['ip'] as List?)?.contains('192.168.0.0/16') == true,
        ),
        isFalse,
      );

      // 2. Mihomo Global + LAN ON vs OFF
      final mhOn = const MihomoConfigBuilder()
          .build(
            profile: hostNode,
            settings: globalSettings,
            rules: rulesLanOn,
            controlPort: 16756,
          )
          .configContent;
      expect(mhOn, contains('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve'));
      expect(mhOn, contains('IP-CIDR,10.0.0.0/8,DIRECT,no-resolve'));
      expect(mhOn, contains('IP-CIDR,172.16.0.0/12,DIRECT,no-resolve'));
      expect(mhOn, contains('MATCH,PROXY'));

      final mhOff = const MihomoConfigBuilder()
          .build(
            profile: hostNode,
            settings: globalSettings.copyWith(bypassLan: false),
            rules: rulesLanOff,
            controlPort: 16756,
          )
          .configContent;
      expect(mhOff, isNot(contains('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve')));
      expect(mhOff, contains('MATCH,PROXY'));
    });
  });

  group('Package 3: P0.1 Trust Boundary & P1 Reliability Fixes', () {
    test('P0.1: CoreOrchestrator.isPathTrustedForService rejects AppData/Temp and accepts ProgramData\\tros\\cores', () {
      expect(
        CoreOrchestrator.isPathTrustedForService(
          r'C:\Users\Alice\AppData\Roaming\com.tros\tros\cores\sing-box.exe',
          VpnCoreType.singBox,
        ),
        isFalse,
      );
      expect(
        CoreOrchestrator.isPathTrustedForService(
          r'C:\Users\Alice\AppData\Local\Temp\sing-box.exe',
          VpnCoreType.singBox,
        ),
        isFalse,
      );
      expect(
        CoreOrchestrator.isPathTrustedForService(
          p.join(CoreOrchestrator.trustedServiceCoresDirectory(), 'sing-box.exe'),
          VpnCoreType.singBox,
        ),
        isTrue,
      );
      expect(
        TrosServiceStatus.isServiceVersionAtLeast('1.4.0', 1, 4, 0),
        isTrue,
      );
      expect(
        TrosServiceStatus.isServiceVersionAtLeast('1.3.0', 1, 4, 0),
        isFalse,
      );
      expect(
        TrosServiceStatus.isServiceVersionAtLeast('1.3.0', 1, 3, 0),
        isTrue,
      );
    });

    test('P1.4 & P1.13: LeakCheckService parses UTF-8 PowerShell firewall JSON, HTTPS DNS leak JSON & detects hasDnsLeak', () {
      expect(
        LeakCheckService.parseFirewallProfilesJson(
          '[{"Name":"Domain","Enabled":true,"DefaultOutboundAction":2},'
          '{"Name":"Private","Enabled":true,"DefaultOutboundAction":4}]',
        ),
        isTrue,
      );
      expect(
        LeakCheckService.parseFirewallProfilesJson(
          '{"Name":"Public","Enabled":true,"DefaultOutboundAction":"Block"}',
        ),
        isTrue,
      );
      expect(
        LeakCheckService.parseFirewallProfilesJson(
          '[{"Name":"Domain","Enabled":true,"DefaultOutboundAction":2}]',
        ),
        isFalse,
      );

      final parsedDns = LeakCheckService.parseBashWsDnsLeakResponse(const [
        {'ip': '203.0.113.5', 'country': 'DE', 'country_name': 'Germany', 'asn': 'Hetzner', 'type': 'ip'},
        {'ip': '172.68.10.1', 'country': 'NL', 'country_name': 'Netherlands', 'asn': 'Cloudflare Inc', 'type': 'dns'},
      ]);
      expect(parsedDns, isNotNull);
      expect(parsedDns!.dnsIp, '172.68.10.1');
      expect(parsedDns.countryCode, 'NL');
      expect(parsedDns.asn, 'Cloudflare Inc');

      final fw = FirewallCheckSnapshot(
        serviceReachable: true,
        serviceKillSwitchActive: false,
        osOutboundBlocked: false,
        trosRulesDetected: false,
        checkedAt: DateTime(2026),
      );
      final vpnExitDe = ExternalIpInfo(
        ip: '203.0.113.5',
        viaProxy: true,
        country: 'Germany',
        countryCode: 'DE',
        isp: 'Hetzner',
        checkedAt: DateTime(2026),
      );

      // Anycast Cloudflare resolver in NL while the exit node is DE -> NOT a leak!
      final cleanReport = LeakCheckReport(
        checkedAt: DateTime(2026),
        vpnConnected: true,
        ipv4: vpnExitDe,
        dns: parsedDns,
        firewall: fw,
        effectiveTunMode: true,
        effectiveStrictRoute: true,
        effectiveBypassRu: false,
        killSwitchEnabled: false,
        ipv6Policy: Ipv6Mode.disable,
      );
      expect(cleanReport.hasDnsLeak, isFalse);

      // Residential/ISP DNS resolver in RU while the exit node is DE -> LEAK detected!
      final leakReport = LeakCheckReport(
        checkedAt: DateTime(2026),
        vpnConnected: true,
        ipv4: vpnExitDe,
        dns: const DnsLeakInfo(
          dnsIp: '203.0.113.116',
          dnsGeo: 'Russia - Rostelecom',
          countryCode: 'RU',
          asn: 'PJSC Rostelecom',
        ),
        firewall: fw,
        effectiveTunMode: true,
        effectiveStrictRoute: true,
        effectiveBypassRu: false,
        killSwitchEnabled: false,
        ipv6Policy: Ipv6Mode.disable,
      );
      expect(leakReport.hasDnsLeak, isTrue);

      // HTTPS IP check parsers
      final whois = IpCheckService.parseIpWhois({
        'success': true,
        'ip': '198.51.100.42',
        'country': 'Finland',
        'country_code': 'FI',
        'city': 'Helsinki',
        'connection': {'isp': 'Hetzner Online GmbH'},
      }, viaProxy: true);
      expect(whois?.ip, '198.51.100.42');
      expect(whois?.countryCode, 'FI');
      expect(whois?.isp, 'Hetzner Online GmbH');

      final ipsb = IpCheckService.parseIpSb({
        'ip': '198.51.100.43',
        'country': 'Germany',
        'country_code': 'DE',
        'city': 'Frankfurt',
        'isp': 'OVH',
      }, viaProxy: true);
      expect(ipsb?.ip, '198.51.100.43');
      expect(ipsb?.countryCode, 'DE');
    });

    test('P1.5: CoreDownloaderService validates GitHub SHA-256 digest & computes streaming file SHA-256', () async {
      expect(
        CoreDownloaderService.parseGithubAssetDigest(
          'sha256:07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
        ),
        CoreDownloaderService.wintunZipSha256,
      );
      expect(CoreDownloaderService.parseGithubAssetDigest('md5:1234'), isNull);

      final tmp = await Directory.systemTemp.createTemp('tros_sha_test_');
      try {
        final f = File(p.join(tmp.path, 'empty.bin'));
        await f.writeAsBytes(const <int>[]);
        final hash = await CoreDownloaderService.computeFileSha256(f.path);
        // SHA-256 of empty bytes
        expect(
          hash,
          'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        );
      } finally {
        await tmp.delete(recursive: true);
      }
    });

    test('P1.7: CoreOrchestrator keeps control port without drifting on same-core switch', () async {
      final prevOverrides = HttpOverrides.current;
      HttpOverrides.global = null;
      final tempDir = await Directory.systemTemp.createTemp('tros_p17_port_');
      ServerSocket? heldControlSock;
      try {
        final coresDir = Directory(p.join(tempDir.path, 'cores'))..createSync();
        final runtimeDir = Directory(p.join(tempDir.path, 'runtime'))..createSync();
        File(p.join(coresDir.path, 'sing-box.exe')).writeAsStringSync('stub');

        // Find two non-adjacent free ports for mixedPort and clashApiPort.
        final s1 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final mixedPort = s1.port;
        var clashPort = 0;
        final heldTemp = <ServerSocket>[s1];
        for (var i = 0; i < 8; i++) {
          final s = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          heldTemp.add(s);
          if (s.port != mixedPort &&
              s.port != mixedPort + 1 &&
              s.port != InboundsHelper.defaultLanSharingPort &&
              s.port != InboundsHelper.defaultDirectPort) {
            clashPort = s.port;
            break;
          }
        }
        for (final s in heldTemp) {
          await s.close();
        }
        expect(clashPort, greaterThan(0));

        final logs = <LogEntry>[];
        final runner = _FakeCoreRunner(listenPortForCore: (_) => mixedPort);
        final orch = CoreOrchestrator(
          onStateChanged: (_) {},
          onLog: logs.add,
          runner: runner,
          customCoresDir: coresDir.path,
          customRuntimeRootDir: runtimeDir.path,
          enableSystemProxy: false,
        );

        final p1 = UriProfileParser.parseSingle(
          'vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?type=tcp&security=tls&sni=a.example.com#Node1',
        )!;
        final p2 = UriProfileParser.parseSingle(
          'vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?type=tcp&security=tls&sni=b.example.com#Node2',
        )!;
        final settings = AppSettings(
          connectionMode: ConnectionMode.manual,
          mixedPort: mixedPort,
          clashApiPort: clashPort,
        );

        await orch.connect(profile: p1, settings: settings, rules: const []);
        expect(orch.state.phase, VpnPhase.connected);
        expect(orch.activeControlPort, clashPort);

        // Simulate our currently running core holding `clashPort` when switching to p2,
        // and releasing it as soon as `_runner.stop()` is invoked!
        heldControlSock = await ServerSocket.bind(InternetAddress.loopbackIPv4, clashPort);
        runner.onStop = () async {
          await heldControlSock?.close();
          heldControlSock = null;
        };

        await orch.connect(profile: p2, settings: settings, rules: const []);
        expect(orch.state.phase, VpnPhase.connected);
        expect(
          orch.activeControlPort,
          clashPort,
          reason: 'Same-core switch must reuse our own control port without drifting!',
        );
        expect(
          logs.any((l) => l.message.contains('занят другим процессом')),
          isFalse,
        );
        await orch.dispose();
      } finally {
        HttpOverrides.global = prevOverrides;
        await heldControlSock?.close();
        if (tempDir.existsSync()) await tempDir.delete(recursive: true);
      }
    });

    test('P1.10: CoreOrchestrator.detectRawHttpProxyPort parses Mihomo YAML, sing-box JSON, and Xray JSON', () {
      expect(
        CoreOrchestrator.detectRawHttpProxyPort(
          'mixed-port: 7890\nmode: rule\n',
          VpnCoreType.mihomo,
        ),
        7890,
      );
      expect(
        CoreOrchestrator.detectRawHttpProxyPort(
          jsonEncode({
            'inbounds': [
              {'type': 'socks', 'listen_port': 1080},
              {'type': 'mixed', 'listen_port': 2080},
            ],
          }),
          VpnCoreType.singBox,
        ),
        2080,
      );
      expect(
        CoreOrchestrator.detectRawHttpProxyPort(
          jsonEncode({
            'inbounds': [
              {'protocol': 'socks', 'port': 10808},
              {'protocol': 'http', 'port': 10809},
            ],
          }),
          VpnCoreType.xray,
        ),
        10809,
      );
    });

    test('P1.12: XrayGrpcStatsClient deduplicates 2-hop/3-hop Xray chain traffic without double-counting', () {
      Uint8List buildGrpcStatsResponse(Map<String, int> stats) {
        final msg = BytesBuilder();
        void writeVarint(BytesBuilder b, int v) {
          var val = v;
          while (val >= 0x80) {
            b.addByte((val & 0x7F) | 0x80);
            val >>= 7;
          }
          b.addByte(val);
        }

        for (final entry in stats.entries) {
          final sub = BytesBuilder();
          final nameBytes = utf8.encode(entry.key);
          sub.addByte(0x0A);
          writeVarint(sub, nameBytes.length);
          sub.add(nameBytes);
          sub.addByte(0x10);
          writeVarint(sub, entry.value);
          final subBytes = sub.takeBytes();
          msg.addByte(0x0A);
          writeVarint(msg, subBytes.length);
          msg.add(subBytes);
        }
        final payload = msg.takeBytes();
        final frame = Uint8List(5 + payload.length);
        frame[0] = 0;
        frame[1] = (payload.length >> 24) & 0xFF;
        frame[2] = (payload.length >> 16) & 0xFF;
        frame[3] = (payload.length >> 8) & 0xFF;
        frame[4] = payload.length & 0xFF;
        frame.setRange(5, 5 + payload.length, payload);
        return frame;
      }

      // 3-hop chain: same 1000 down / 500 up bytes pass through chain-entry, proxy, AND chain-exit,
      // plus 200 down / 100 up on direct. Real total = 1200 down / 600 up (NOT 3200 / 1600!).
      final grpcBytes = buildGrpcStatsResponse({
        'outbound>>>chain-entry>>>traffic>>>downlink': 1000,
        'outbound>>>chain-entry>>>traffic>>>uplink': 500,
        'outbound>>>proxy-detour-0>>>traffic>>>downlink': 1000,
        'outbound>>>proxy-detour-0>>>traffic>>>uplink': 500,
        'outbound>>>proxy>>>traffic>>>downlink': 1000,
        'outbound>>>proxy>>>traffic>>>uplink': 500,
        'outbound>>>chain-exit>>>traffic>>>downlink': 1000,
        'outbound>>>chain-exit>>>traffic>>>uplink': 500,
        'outbound>>>direct>>>traffic>>>downlink': 200,
        'outbound>>>direct>>>traffic>>>uplink': 100,
      });

      final autoDedup = XrayGrpcStatsClient.parseQueryStatsResponse(grpcBytes);
      expect(autoDedup.downBytes, 1200);
      expect(autoDedup.upBytes, 600);

      final explicitFilter = XrayGrpcStatsClient.parseQueryStatsResponse(
        grpcBytes,
        allowedOutboundTags: const {'chain-exit', 'direct'},
      );
      expect(explicitFilter.downBytes, 1200);
      expect(explicitFilter.upBytes, 600);
    });

    test('P1.13: DnsProbeService tunnels TCP probes via HTTP CONNECT and sends real RFC 9000 QUIC VN probes', () async {
      // 1. Live QUIC Version Negotiation probe succeeds on mock QUIC server & fails on closed port!
      final udpServer = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      final udpSub = udpServer.listen((event) {
        if (event != RawSocketEvent.read) return;
        final dg = udpServer.receive();
        if (dg == null || dg.data.length < 23) return;
        final dcidLen = dg.data[5];
        final dcid = dg.data.sublist(6, 6 + dcidLen);
        final scidLenPos = 6 + dcidLen;
        final scidLen = dg.data[scidLenPos];
        final scid = dg.data.sublist(scidLenPos + 1, scidLenPos + 1 + scidLen);
        // Reply with RFC 9000 §17.2.1 Version Negotiation packet
        final reply = BytesBuilder()
          ..addByte(0x80)
          ..add([0, 0, 0, 0]) // Version = 0
          ..addByte(scid.length)
          ..add(scid)
          ..addByte(dcid.length)
          ..add(dcid)
          ..add([0, 0, 0, 1]); // Supported version: QUIC v1
        udpServer.send(reply.takeBytes(), dg.address, dg.port);
      });

      try {
        final okRes = await DnsProbeService.probe(
          'quic://127.0.0.1:${udpServer.port}',
          timeout: const Duration(seconds: 2),
        );
        expect(okRes.ok, isTrue);
        expect(okRes.latencyMs, isNotNull);
        expect(okRes.resolvedIp, '127.0.0.1');
      } finally {
        await udpSub.cancel();
        udpServer.close();
      }

      // Unreachable/silent UDP port must NOT return fake 0ms OK!
      final silentUdp = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      try {
        final failRes = await DnsProbeService.probe(
          'quic://127.0.0.1:${silentUdp.port}',
          timeout: const Duration(milliseconds: 250),
        );
        expect(failRes.ok, isFalse);
      } finally {
        silentUdp.close();
      }

      // 2. TCP DNS probe through local HTTP CONNECT proxy sends CONNECT request with Basic auth!
      String? capturedConnectLine;
      String? capturedAuthHeader;
      final proxyServer = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final proxySub = proxyServer.listen((client) {
        final buf = <int>[];
        var tunnelOpen = false;
        client.listen((chunk) {
          buf.addAll(chunk);
          if (!tunnelOpen) {
            final text = ascii.decode(buf, allowInvalid: true);
            final sep = text.indexOf('\r\n\r\n');
            if (sep >= 0) {
              final headLines = text.substring(0, sep).split('\r\n');
              capturedConnectLine = headLines.first;
              capturedAuthHeader = headLines
                  .where((l) => l.toLowerCase().startsWith('proxy-authorization:'))
                  .firstOrNull;
              buf.removeRange(0, sep + 4);
              tunnelOpen = true;
              client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            }
          }
          if (tunnelOpen && buf.length >= 14) {
            final qLen = (buf[0] << 8) | buf[1];
            if (buf.length >= 2 + qLen) {
              final txHi = buf[2];
              final txLo = buf[3];
              // Minimal valid RFC 1035 A-record reply (93.184.216.34)
              final ans = Uint8List.fromList([
                txHi, txLo, 0x81, 0x80,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x07, ...utf8.encode('example'), 0x03, ...utf8.encode('com'), 0x00,
                0x00, 0x01, 0x00, 0x01,
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C,
                0x00, 0x04, 93, 184, 216, 34,
              ]);
              final framed = Uint8List(2 + ans.length);
              framed[0] = (ans.length >> 8) & 0xFF;
              framed[1] = ans.length & 0xFF;
              framed.setRange(2, framed.length, ans);
              client.add(framed);
              unawaited(client.close());
            }
          }
        });
      });

      try {
        final tcpViaProxy = await DnsProbeService.probe(
          'tcp://1.1.1.1:53',
          localProxyPort: proxyServer.port,
          proxyUsername: 'tros',
          proxyPassword: 'pw',
          timeout: const Duration(seconds: 2),
        );
        expect(tcpViaProxy.ok, isTrue);
        expect(tcpViaProxy.viaProxy, isTrue);
        expect(tcpViaProxy.resolvedIp, '93.184.216.34');
        expect(capturedConnectLine, 'CONNECT 1.1.1.1:53 HTTP/1.1');
        expect(capturedAuthHeader, contains('Basic '));
      } finally {
        await proxySub.cancel();
        await proxyServer.close();
      }
    });

    test('P1.15: SubscriptionService preserves zero usage (upload=0; download=0) & RuleSetService discovers Xray geo assets in rulesets dir', () async {
      final prevOverrides = HttpOverrides.current;
      HttpOverrides.global = null;
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((req) {
        req.response.headers.set(
          'subscription-userinfo',
          'upload=0; download=0; total=107374182400; expire=1900000000',
        );
        req.response.write(
          'vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?type=tcp&security=tls&sni=example.com#ZeroUsageNode\n',
        );
        unawaited(req.response.close());
      });

      try {
        final sub = Subscription(
          id: 'sub-zero',
          name: 'Zero Sub',
          url: 'http://127.0.0.1:${server.port}/sub',
          usedBytes: 5000000, // Previously used bytes before billing reset!
          totalBytes: 107374182400,
        );
        final res = await SubscriptionService().fetch(sub);
        expect(res.subscription.usedBytes, 0);
        expect(res.subscription.totalBytes, 107374182400);
      } finally {
        HttpOverrides.global = prevOverrides;
        await server.close(force: true);
      }

      // RuleSetService discovers geoip.dat / geosite.dat in rulesets directory too.
      final tmp = await Directory.systemTemp.createTemp('tros_rs_xray_');
      try {
        File(p.join(tmp.path, 'geoip.dat')).writeAsBytesSync(const [1, 2, 3]);
        File(p.join(tmp.path, 'geosite.dat')).writeAsBytesSync(const [4, 5, 6]);
        final found = await RuleSetService().discover(customRuleSetsDir: tmp.path);
        expect(found.hasXrayGeoAssets, isTrue);
        expect(found.xrayAssetDir, tmp.path);
      } finally {
        await tmp.delete(recursive: true);
      }
    });
  });

  group('Package 4 — Pure-Dart Unzip, YAML/INI Hardening, DPAPI Secrets & Redaction (P0.7–P0.10)', () {
    test('P0.7: SafeZipExtractor extracts STORE & DEFLATE archives cleanly and blocks Zip-Slip, symlinks & bad CRC', () async {
      final tmp = await Directory.systemTemp.createTemp('tros_p07_zip_');
      try {
        final extractOk = Directory(p.join(tmp.path, 'ok'));
        final storePayload = utf8.encode('MZ-fake-sing-box-binary-payload');
        final deflatePayload = utf8.encode(
          List.filled(64, 'wintun-amd64-verified-stream-').join(),
        );

        final goodZip = _buildTestZipBytes([
          _TestZipEntry(
            name: 'sing-box-1.14/sing-box.exe',
            data: storePayload,
            deflate: false,
          ),
          _TestZipEntry(
            name: 'wintun/bin/amd64/wintun.dll',
            data: deflatePayload,
            deflate: true,
          ),
        ]);

        final zipFile = File(p.join(tmp.path, 'good.zip'));
        await zipFile.writeAsBytes(goodZip, flush: true);

        final extracted = await SafeZipExtractor.extractZipFile(
          zipPath: zipFile.path,
          destinationDir: extractOk.path,
        );
        expect(extracted.length, 2);
        expect(
          File(p.join(extractOk.path, 'sing-box-1.14', 'sing-box.exe'))
              .readAsBytesSync(),
          storePayload,
        );
        expect(
          File(p.join(extractOk.path, 'wintun', 'bin', 'amd64', 'wintun.dll'))
              .readAsBytesSync(),
          deflatePayload,
        );

        // Zip-Slip canonical path checks reject traversal, absolute paths, drive prefixes, UNC & NUL.
        for (final evilPath in const [
          '../escape.exe',
          'sub/../../escape.exe',
          r'sub\..\..\escape.exe',
          '/etc/passwd',
          r'\Windows\System32\evil.dll',
          r'C:\evil.exe',
          r'\\server\share\evil.exe',
          'good\x00evil.exe',
        ]) {
          expect(
            () => SafeZipExtractor.resolveSafeEntryPath(
              destinationDir: extractOk.path,
              entryName: evilPath,
            ),
            throwsFormatException,
            reason: 'Expected Zip-Slip rejection for "$evilPath"',
          );

          final evilDir = Directory(p.join(tmp.path, 'evil_out'));
          final evilZip = _buildTestZipBytes([
            _TestZipEntry(name: evilPath, data: utf8.encode('pwned')),
          ]);
          await expectLater(
            SafeZipExtractor.extractZipBytes(
              bytes: evilZip,
              destinationDir: evilDir.path,
            ),
            throwsFormatException,
            reason: 'Archive with "$evilPath" must fail extraction',
          );
          expect(
            File(p.join(tmp.path, 'escape.exe')).existsSync(),
            isFalse,
          );
        }

        // UNIX symbolic link entries encoded in external attributes must be rejected.
        final symlinkZip = _buildTestZipBytes([
          _TestZipEntry(
            name: 'link-out',
            data: utf8.encode('/etc/passwd'),
            unixSymlink: true,
          ),
        ]);
        await expectLater(
          SafeZipExtractor.extractZipBytes(
            bytes: symlinkZip,
            destinationDir: p.join(tmp.path, 'sym_out'),
          ),
          throwsFormatException,
        );

        // Corrupted CRC-32 must be rejected.
        final badCrcZip = _buildTestZipBytes([
          _TestZipEntry(
            name: 'xray.exe',
            data: utf8.encode('MZcorrupted'),
            corruptCrc: true,
          ),
        ]);
        await expectLater(
          SafeZipExtractor.extractZipBytes(
            bytes: badCrcZip,
            destinationDir: p.join(tmp.path, 'crc_out'),
          ),
          throwsFormatException,
        );

        // CoreDownloaderService sidecar checksum parser (.dgst, GNU, BSD, single-hash).
        const hashA =
            '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
        const hashB =
            'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';
        expect(
          CoreDownloaderService.parseChecksumText(
            'MD5= 0000\nSHA1= 1111\nSHA2-256= $hashA\n',
            'Xray-windows-64.zip',
          ),
          hashA,
        );
        expect(
          CoreDownloaderService.parseChecksumText(
            '$hashB  other.zip\n$hashA  *sing-box-1.14.0-windows-amd64.zip\n',
            'sing-box-1.14.0-windows-amd64.zip',
          ),
          hashA,
        );
        expect(
          CoreDownloaderService.parseChecksumText(
            'SHA256 (mihomo-windows-amd64.zip) = $hashB\n',
            'mihomo-windows-amd64.zip',
          ),
          hashB,
        );
        expect(
          CoreDownloaderService.parseChecksumText(
            '$hashA\n',
            'any.zip',
          ),
          hashA,
        );
      } finally {
        await tmp.delete(recursive: true);
      }
    });

    test('P0.8: MihomoConfigBuilder prevents YAML injection in smux.protocol, WS headers, profile fields & rules', () {
      final maliciousProfile = ServerProfile(
        id: 'yaml-inj-1',
        name: 'Evil"\n  - name: injected\n    type: direct',
        protocol: VpnProtocol.vless,
        address: 'hub.example.com\nexternal-controller: 0.0.0.0:9090',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555\nmode: direct',
        transport: TransportType.ws,
        security: SecurityType.tls,
        sni: 'cdn.example.com"\nexternal-controller: 0.0.0.0:9090',
        host: 'ws.example.com\r\ntun:\n  enable: false',
        path: '/ws\u2028external-controller: 0.0.0.0:9090',
        extraParams: const {
          'multiplex': {
            'enabled': true,
            'protocol': 'h2mux\n    type: direct\nexternal-controller: 0.0.0.0:9090',
            'max_connections': 4,
          },
          'headers': {
            'Host': 'safe.example.com\nexternal-controller: 0.0.0.0:9090',
            'X-Custom': 'val"quoted\\slash',
            'X-Inject\nexternal-controller: 0.0.0.0:9090': 'pwn',
            'Bad:Colon': 'drop-me',
          },
        },
        createdAt: DateTime(2026),
      );

      final yaml = const MihomoConfigBuilder()
          .build(
            profile: maliciousProfile,
            settings: const AppSettings(muxEnabled: true),
            rules: const [
              RoutingRule(
                id: 'r-yaml-inj',
                matchType: RuleMatchType.domainKeyword,
                pattern: 'evil: value #comment\n  - MATCH,DIRECT',
                action: RoutingAction.proxy,
              ),
            ],
            controlPort: 16756,
          )
          .configContent;

      final lines = yaml.split('\n').map((l) => l.trimRight()).toList();
      // Top-level external-controller must appear ONLY once and stay bound to 127.0.0.1.
      final extCtrlLines = lines
          .where((l) => l.trimLeft().startsWith('external-controller:'))
          .toList();
      expect(extCtrlLines, ['external-controller: 127.0.0.1:16756']);

      // Only one top-level `mode:` line (`mode: rule`), never injected `mode: direct`.
      final modeLines = lines.where((l) => l.startsWith('mode:')).toList();
      expect(modeLines, ['mode: rule']);

      // smux.protocol strictly falls back to allowlisted `"h2mux"`.
      expect(yaml, contains('      protocol: "h2mux"'));
      expect(
        lines.where((l) => l.trimLeft().startsWith('type: direct')),
        isEmpty,
      );

      // Valid WS header keys are quoted with yamlStr; malicious CR/LF & colon keys are dropped.
      expect(yaml, contains('        "Host": "safe.example.comexternal-controller: 0.0.0.0:9090"'));
      expect(yaml, contains(r'        "X-Custom": "val\"quoted\\slash"'));
      expect(yaml, isNot(contains('X-Inject')));
      expect(yaml, isNot(contains('Bad:Colon')));

      // Custom rule with YAML metacharacters (`: `, `#`, `\n`) is safely quoted.
      expect(
        yaml,
        contains('  - "DOMAIN-KEYWORD,evil: value #comment,PROXY"'),
      );
      expect(
        lines.where((l) => l.trim() == '- MATCH,DIRECT' || l.trim() == '- "MATCH,DIRECT"'),
        isEmpty,
      );
    });

    test('P0.8: AmneziaWgConfigBuilder sanitizes INI fields and strips PreUp/PostUp/SaveConfig/Table directives', () {
      // 1. Raw AmneziaWG config with dangerous RCE directives, bare \r, and unknown section.
      const maliciousRawConf = '[Interface]\n'
          'PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
          'Address = 10.8.0.2/32\n'
          'DNS = 1.1.1.1\n'
          'PreUp = powershell -c calc.exe\n'
          'PostUp = cmd /c whoami\r'
          'PreDown = net user hacker P@ss /add\n'
          'PostDown = reg add HKLM\\Evil\n'
          'SaveConfig = true\n'
          'Table = off\n'
          'Jc = 5\n'
          '[EvilSection]\n'
          'Run = evil.exe\n'
          '[Peer]\n'
          'PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n'
          'Endpoint = 198.51.100.10:51820\n'
          'AllowedIPs = 0.0.0.0/0\n';

      final rawProfile = ServerProfile(
        id: 'awg-raw-inj',
        name: 'AWG Raw',
        protocol: VpnProtocol.raw,
        rawCoreType: VpnCoreType.amneziaWg,
        rawConfig: maliciousRawConf,
        address: '',
        port: 0,
        createdAt: DateTime(2026),
      );
      final builtRaw = const AmneziaWgConfigBuilder().build(
        profile: rawProfile,
        settings: const AppSettings(),
        rules: const [],
        controlPort: 19093,
      );
      final rawLower = builtRaw.configContent.toLowerCase();
      for (final forbidden in const [
        'preup',
        'postup',
        'predown',
        'postdown',
        'saveconfig',
        'table',
        'evilsection',
        'calc.exe',
        'whoami',
      ]) {
        expect(rawLower, isNot(contains(forbidden)));
      }
      expect(builtRaw.configContent, contains('Jc = 5'));
      expect(builtRaw.configContent, contains('Endpoint = 198.51.100.10:51820'));
      expect(builtRaw.warnings, isNotEmpty);

      // 2. Structured profile with newline / directive injection in every field.
      final injectedProfile = ServerProfile(
        id: 'awg-struct-inj',
        name: 'AWG Struct',
        protocol: VpnProtocol.amneziaWg,
        address: '198.51.100.20\nPostUp = calc.exe',
        port: 51820,
        uuidOrPassword: 'PRIVKEY123=\r\nPreUp = cmd /c pwn',
        publicKey: 'PUBKEY456=\n[Peer]\nPublicKey = EVIL',
        extraParams: const {
          'address': '10.8.0.5/32\nSaveConfig = true',
          'dns': '1.1.1.1\nTable = off',
          'allowedIps': '0.0.0.0/0\nPostDown = evil.bat',
          'presharedKey': 'PSK789=\nPreDown = evil',
          'Jc': '4\nPostUp = evil',
          'H1': 'not-a-number',
          'H2': '1000-2000',
          'I1': '<b 0xc700000001>\nPostUp = evil',
        },
        createdAt: DateTime(2026),
      );
      final builtStruct = const AmneziaWgConfigBuilder().build(
        profile: injectedProfile,
        settings: const AppSettings(),
        rules: const [],
        controlPort: 19093,
      );
      final structLower = builtStruct.configContent.toLowerCase();
      for (final forbidden in const [
        'preup',
        'postup',
        'predown',
        'postdown',
        'saveconfig',
        'table',
        'calc.exe',
        'evil',
      ]) {
        expect(structLower, isNot(contains(forbidden)));
      }
      expect(builtStruct.configContent, contains('PrivateKey = PRIVKEY123='));
      expect(builtStruct.configContent, contains('PublicKey = PUBKEY456='));
      expect(builtStruct.configContent, contains('PresharedKey = PSK789='));
      expect(builtStruct.configContent, contains('Endpoint = 198.51.100.20:51820'));
      expect(builtStruct.configContent, contains('Jc = 4'));
      expect(builtStruct.configContent, contains('H2 = 1000-2000'));
      expect(builtStruct.configContent, isNot(contains('H1 =')));
      expect(builtStruct.configContent, contains('I1 = <b 0xc700000001>'));
      // Exactly one [Interface] and one [Peer] section.
      expect(
        RegExp(r'^\[Peer\]$', multiLine: true)
            .allMatches(builtStruct.configContent)
            .length,
        1,
      );
      expect(builtStruct.warnings, isNotEmpty);
    });

    test('P0.9: Win32 DPAPI encrypts device_key.json & warp_account.json on disk and migrates legacy plaintext', () async {
      final tmp = await Directory.systemTemp.createTemp('tros_p09_dpapi_');
      try {
        if (WindowsDpapi.isSupported) {
          final plain = Uint8List.fromList(utf8.encode('top-secret-dpapi-test'));
          final sealed = WindowsDpapi.protect(plain, entropy: 'test-entropy');
          expect(sealed, isNot(equals(plain)));
          final opened = WindowsDpapi.unprotect(sealed, entropy: 'test-entropy');
          expect(utf8.decode(opened), 'top-secret-dpapi-test');
          // Wrong entropy must fail decryption.
          expect(
            () => WindowsDpapi.unprotect(sealed, entropy: 'wrong-entropy'),
            throwsFormatException,
          );
        }

        // 1. DeviceIdentityService stores encrypted envelope (no plaintext privateKey on disk).
        final kpDir = p.join(tmp.path, 'kp');
        final kp = await DeviceIdentityService.loadOrCreateKeyPair(
          customStoreDir: kpDir,
        );
        final kpRaw = await File(p.join(kpDir, 'device_key.json')).readAsString();
        if (WindowsDpapi.isSupported) {
          expect(kpRaw, contains(WindowsDpapi.envelopeFormat));
          expect(kpRaw, isNot(contains(kp.privateKeyB64)));
        }
        final kpReloaded = await DeviceIdentityService.loadOrCreateKeyPair(
          customStoreDir: kpDir,
        );
        expect(kpReloaded.publicKeyB64, kp.publicKeyB64);
        expect(kpReloaded.privateKeyB64, kp.privateKeyB64);

        // Transparent migration from legacy plaintext device_key.json.
        final legacyKpDir = p.join(tmp.path, 'legacy_kp');
        await Directory(legacyKpDir).create(recursive: true);
        final legacyPair = await DeviceIdentityService.generateKeyPair();
        final legacyKpFile = File(p.join(legacyKpDir, 'device_key.json'));
        await legacyKpFile.writeAsString(
          jsonEncode({
            'publicKey': legacyPair.publicKeyB64,
            'privateKey': legacyPair.privateKeyB64,
          }),
        );
        final migratedKp = await DeviceIdentityService.loadOrCreateKeyPair(
          customStoreDir: legacyKpDir,
        );
        expect(migratedKp.privateKeyB64, legacyPair.privateKeyB64);
        if (WindowsDpapi.isSupported) {
          final afterMig = await legacyKpFile.readAsString();
          expect(afterMig, contains(WindowsDpapi.envelopeFormat));
          expect(afterMig, isNot(contains(legacyPair.privateKeyB64)));
        }

        // 2. WarpService stores encrypted envelope (no plaintext privateKey/accessToken on disk).
        final warpDir = p.join(tmp.path, 'warp');
        final acc = WarpAccount(
          accountId: 'warp-acc-1',
          accessToken: 'super-secret-warp-token-999',
          privateKey: 'WARP_PRIVATE_KEY_SUPER_SECRET_BASE64==',
          publicKey: 'WARP_PUBLIC_KEY_BASE64==',
          peerPublicKey: WarpAccount.defaultPeerPublicKey,
          ipv4: '172.16.0.2/32',
          ipv6: '2606:4700:110::2/128',
          reserved: const [1, 2, 3],
          endpoint: WarpAccount.defaultEndpoint,
          licenseKey: 'WARP-PLUS-SECRET-KEY',
          registeredAt: DateTime(2026),
        );
        await WarpService.saveAccount(acc, customStoreDir: warpDir);
        final warpRaw =
            await File(p.join(warpDir, 'warp_account.json')).readAsString();
        if (WindowsDpapi.isSupported) {
          expect(warpRaw, contains(WindowsDpapi.envelopeFormat));
          expect(warpRaw, isNot(contains(acc.privateKey)));
          expect(warpRaw, isNot(contains(acc.accessToken)));
          expect(warpRaw, isNot(contains(acc.licenseKey)));
        }
        final warpLoaded = await WarpService.loadAccount(customStoreDir: warpDir);
        expect(warpLoaded, isNotNull);
        expect(warpLoaded!.privateKey, acc.privateKey);
        expect(warpLoaded.accessToken, acc.accessToken);
        expect(warpLoaded.licenseKey, acc.licenseKey);

        // Transparent migration from legacy plaintext warp_account.json.
        final legacyWarpDir = p.join(tmp.path, 'legacy_warp');
        await Directory(legacyWarpDir).create(recursive: true);
        final legacyWarpFile = File(p.join(legacyWarpDir, 'warp_account.json'));
        await legacyWarpFile.writeAsString(jsonEncode(acc.toJson()));
        final migratedWarp =
            await WarpService.loadAccount(customStoreDir: legacyWarpDir);
        expect(migratedWarp, isNotNull);
        expect(migratedWarp!.privateKey, acc.privateKey);
        if (WindowsDpapi.isSupported) {
          final afterWarpMig = await legacyWarpFile.readAsString();
          expect(afterWarpMig, contains(WindowsDpapi.envelopeFormat));
          expect(afterWarpMig, isNot(contains(acc.privateKey)));
        }
      } finally {
        await tmp.delete(recursive: true);
      }
    });

    test('P0.9: Static tros-share-key password is eliminated and strong passwords auto-generate on LAN/auth enable', () {
      const emptyDefaults = AppSettings();
      expect(emptyDefaults.effectiveProxyPassword, isNotEmpty);
      expect(emptyDefaults.effectiveProxyPassword, isNot('tros-share-key'));
      expect(emptyDefaults.effectiveProxyPassword.length, greaterThanOrEqualTo(12));

      // Legacy hardcoded password must also be rejected and replaced.
      const legacyWeak = AppSettings(proxyPassword: 'tros-share-key');
      expect(legacyWeak.effectiveProxyPassword, isNot('tros-share-key'));

      // Enabling LAN sharing or local auth via copyWith immediately generates a random password.
      final lanOn = emptyDefaults.copyWith(lanSharingEnabled: true);
      expect(lanOn.proxyPassword, isNotEmpty);
      expect(lanOn.proxyPassword, isNot('tros-share-key'));
      expect(lanOn.proxyPassword.length, greaterThanOrEqualTo(12));

      final authOn = emptyDefaults.copyWith(requireLocalProxyAuth: true);
      expect(authOn.proxyPassword, isNotEmpty);
      expect(authOn.proxyPassword, isNot('tros-share-key'));

      // Loading from JSON with lanSharingEnabled/allowLan and missing or legacy password upgrades automatically.
      final fromJsonLan = AppSettings.fromJson(const {
        'lanSharingEnabled': true,
        'proxyPassword': 'tros-share-key',
      });
      expect(fromJsonLan.proxyPassword, isNotEmpty);
      expect(fromJsonLan.proxyPassword, isNot('tros-share-key'));

      // Explicit strong custom password is preserved verbatim.
      final custom = emptyDefaults.copyWith(
        lanSharingEnabled: true,
        proxyPassword: 'UserChosenStrong99',
      );
      expect(custom.proxyPassword, 'UserChosenStrong99');
      expect(custom.effectiveProxyPassword, 'UserChosenStrong99');
    });

    test('P0.10: CoreOrchestrator.previewConfig masks sensitive extraParams & nested detourChain on protected profiles', () {
      final orchestrator = CoreOrchestrator(
        onStateChanged: (_) {},
        onLog: (_) {},
        enableSystemProxy: false, // Never change the host proxy on test teardown.
      );
      addTearDown(orchestrator.dispose);

      // 1. Protected TUIC profile with extraParams['password'] & custom secret key.
      final protectedTuic = ServerProfile(
        id: 'prot-tuic',
        name: 'Protected TUIC',
        protocol: VpnProtocol.tuic,
        address: 'secret-tuic.example.org',
        port: 8443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        sni: 'tuic-sni.secret.org',
        isProtected: true,
        extraParams: const {
          'password': 'TUIC_SUPER_SECRET_PASSWORD',
          'congestionControl': 'bbr',
          'customSecretToken': 'LEAK_CHECK_TOKEN_XYZ',
        },
        createdAt: DateTime(2026),
      );
      final tuicPreview = orchestrator.previewConfig(
        profile: protectedTuic,
        settings: const AppSettings(),
        rules: const [],
        overrideCore: VpnCoreType.singBox,
      );
      expect(tuicPreview.configContent, isNot(contains('TUIC_SUPER_SECRET_PASSWORD')));
      expect(tuicPreview.configContent, isNot(contains('secret-tuic.example.org')));
      expect(tuicPreview.configContent, isNot(contains('tuic-sni.secret.org')));
      expect(tuicPreview.configContent, isNot(contains('LEAK_CHECK_TOKEN_XYZ')));

      // 2. Protected Hysteria2 profile with obfsPassword.
      final protectedHy2 = ServerProfile(
        id: 'prot-hy2',
        name: 'Protected HY2',
        protocol: VpnProtocol.hysteria2,
        address: 'hy2.secret.net',
        port: 443,
        uuidOrPassword: 'HY2_MAIN_SECRET',
        isProtected: true,
        extraParams: const {
          'obfs': 'salamander',
          'obfsPassword': 'HY2_OBFS_SECRET_999',
        },
        createdAt: DateTime(2026),
      );
      final hy2Preview = orchestrator.previewConfig(
        profile: protectedHy2,
        settings: const AppSettings(),
        rules: const [],
        overrideCore: VpnCoreType.mihomo,
      );
      expect(hy2Preview.configContent, isNot(contains('HY2_MAIN_SECRET')));
      expect(hy2Preview.configContent, isNot(contains('HY2_OBFS_SECRET_999')));
      expect(hy2Preview.configContent, isNot(contains('hy2.secret.net')));

      // 3. Protected VLESS-WS profile with secret headers & nested detourChain hop.
      final innerDetour = ServerProfile(
        id: 'hop-1',
        name: 'Secret Entry Hop',
        protocol: VpnProtocol.vless,
        address: 'entry-secret.internal.net',
        port: 443,
        uuidOrPassword: '99999999-8888-7777-6666-555555555555',
        sni: 'entry-sni.secret.net',
        createdAt: DateTime(2026),
      );
      final protectedWs = ServerProfile(
        id: 'prot-ws',
        name: 'Protected WS',
        protocol: VpnProtocol.vless,
        address: 'ws-exit.secret.net',
        port: 443,
        uuidOrPassword: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        transport: TransportType.ws,
        security: SecurityType.tls,
        sni: 'ws-sni.secret.net',
        spiderX: '/secret-spider',
        isProtected: true,
        extraParams: {
          'headers': const {
            'Authorization': 'Bearer SUPER_SECRET_WS_TOKEN',
            'Host': 'hidden-ws-host.secret.net',
          },
          'detourChain': [innerDetour.toJson()],
        },
        createdAt: DateTime(2026),
      );
      final wsPreview = orchestrator.previewConfig(
        profile: protectedWs,
        settings: const AppSettings(),
        rules: const [],
        overrideCore: VpnCoreType.mihomo,
      );
      expect(wsPreview.configContent, isNot(contains('SUPER_SECRET_WS_TOKEN')));
      expect(wsPreview.configContent, isNot(contains('hidden-ws-host.secret.net')));
      expect(wsPreview.configContent, isNot(contains('entry-secret.internal.net')));
      expect(wsPreview.configContent, isNot(contains('99999999-8888-7777-6666-555555555555')));

      // 4. Protected SSH & WireGuard/AWG extraParams (privateKey, presharedKey, H1/I1).
      final protectedSsh = ServerProfile(
        id: 'prot-ssh',
        name: 'Protected SSH',
        protocol: VpnProtocol.ssh,
        address: 'ssh.secret.net',
        port: 22,
        uuidOrPassword: 'SSH_PASS_SECRET',
        isProtected: true,
        extraParams: const {
          'username': 'secret_admin',
          'privateKey': '-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----',
          'privateKeyPassphrase': 'KEY_PASSPHRASE_SECRET',
          'privateKeyPath': r'C:\Users\Alice\.ssh\id_ed25519',
          'hostKey': ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5SECRET'],
        },
        createdAt: DateTime(2026),
      );
      final sshPreview = orchestrator.previewConfig(
        profile: protectedSsh,
        settings: const AppSettings(),
        rules: const [],
        overrideCore: VpnCoreType.singBox,
      );
      expect(sshPreview.configContent, isNot(contains('secret_admin')));
      expect(sshPreview.configContent, isNot(contains('SECRET_KEY_BODY')));
      expect(sshPreview.configContent, isNot(contains('KEY_PASSPHRASE_SECRET')));
      expect(sshPreview.configContent, isNot(contains('id_ed25519')));
      expect(sshPreview.configContent, isNot(contains('AAAAC3NzaC1lZDI1NTE5SECRET')));

      final protectedAwg = ServerProfile(
        id: 'prot-awg',
        name: 'Protected AWG',
        protocol: VpnProtocol.amneziaWg,
        address: '203.0.113.77',
        port: 51820,
        uuidOrPassword: 'AWG_PRIV_SECRET=',
        publicKey: 'AWG_PUB_SECRET=',
        isProtected: true,
        extraParams: const {
          'presharedKey': 'AWG_PSK_SECRET=',
          'H1': '987654321',
          'I1': '<b 0xdeadbeef1337>',
        },
        createdAt: DateTime(2026),
      );
      final awgPreview = orchestrator.previewConfig(
        profile: protectedAwg,
        settings: const AppSettings(),
        rules: const [],
        overrideCore: VpnCoreType.amneziaWg,
      );
      expect(awgPreview.configContent, isNot(contains('AWG_PRIV_SECRET')));
      expect(awgPreview.configContent, isNot(contains('AWG_PUB_SECRET')));
      expect(awgPreview.configContent, isNot(contains('AWG_PSK_SECRET')));
      expect(awgPreview.configContent, isNot(contains('987654321')));
      expect(awgPreview.configContent, isNot(contains('0xdeadbeef1337')));
    });

    test('P0.10: DiagnosticReportSanitizer redacts UUIDs, Bearer tokens, private keys, IPs, URLs & domains while preserving diagnostics', () {
      const sampleLog = '''
[13:45:12] [INFO] [ORCHESTRATOR] Запуск sing-box.exe (v1.14.0) на 127.0.0.1:16756 в C:\\ProgramData\\tros\\cores\\sing-box.exe
[13:45:13] [INFO] [CORE] ws://127.0.0.1:16756/traffic?token=deadbeef0123456789abcdef
[13:45:14] [INFO] [AUTH] Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.supersecret
[13:45:15] [INFO] [SVC] X-Tros-Token: abcdef01234567890123456789abcdef X-Hwid: 00112233445566778899aabbccddeeff
[13:45:16] [INFO] [XRAY] dial tcp 203.0.113.45:443 uuid=550e8400-e29b-41d4-a716-446655440000 sni=hub.private-host.org
[13:45:17] [INFO] [SING-BOX] outbound connection to secret-bank.example.com:443 via [2001:db8::42]:443
[13:45:18] [INFO] [SUB] GET https://sub.example.org/api/v1/secretToken123
[13:45:19] [INFO] [IMPORT] vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.9:443?pbk=SECRET_PBK#MyNode
[13:45:20] [INFO] [KEY] privateKey="SUPER_SECRET_KEY_VALUE" path=C:\\Users\\Alice\\AppData\\Roaming\\tros\\config.json
[13:45:21] [INFO] [PEM] -----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC
-----END PRIVATE KEY-----
[13:45:22] [INFO] [ENC] tros-enc:v1:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789
''';

      final sanitized = DiagnosticReportSanitizer.sanitize(sampleLog);

      // Diagnostic context must stay intact.
      expect(sanitized, contains('[13:45:12] [INFO] [ORCHESTRATOR]'));
      expect(sanitized, contains('sing-box.exe (v1.14.0)'));
      expect(sanitized, contains('127.0.0.1:16756'));
      expect(sanitized, contains(r'C:\ProgramData\tros\cores\sing-box.exe'));
      expect(sanitized, contains('ws://127.0.0.1:16756/traffic?token=[REDACTED]'));
      expect(sanitized, isNot(contains('[REDACTED]]')));

      // Every secret, credential, IP, username, URL, and external domain must be redacted.
      for (final secret in const [
        'deadbeef0123456789abcdef',
        'eyJhbGciOiJIUzI1NiJ9',
        'abcdef01234567890123456789abcdef',
        '00112233445566778899aabbccddeeff',
        '203.0.113.45',
        '550e8400-e29b-41d4-a716-446655440000',
        'hub.private-host.org',
        'secret-bank.example.com',
        '2001:db8::42',
        'sub.example.org',
        'secretToken123',
        '198.51.100.9',
        'SECRET_PBK',
        'SUPER_SECRET_KEY_VALUE',
        'Alice',
        'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC',
        'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
      ]) {
        expect(
          sanitized,
          isNot(contains(secret)),
          reason: 'Expected secret "$secret" to be redacted from diagnostics',
        );
      }
      expect(sanitized, contains('[REDACTED_PRIVATE_KEY]'));
      expect(sanitized, contains('[REDACTED_IP]'));
      expect(sanitized, contains('[REDACTED_DOMAIN]:443'));
      expect(sanitized, contains(r'C:\Users\[REDACTED_USER]\AppData'));
    });
  });

  group('Package 5 — Native WFP Kill Switch (P0.3) Dart client integration', () {
    test('TrosServiceStatus parses v1.5.0 WFP Kill Switch metadata and version gate', () {
      expect(WindowsServiceClient.expectedServiceVersion, '1.5.1');
      expect(CoreOrchestrator.expectedServiceVersion, '1.5.1');

      final st150 = TrosServiceStatus.fromJson(const {
        'running': true,
        'elevated': true,
        'killSwitch': true,
        'killSwitchBackend': 'wfp',
        'killSwitchFilters': 24,
        'coreType': 'sing-box',
        'version': '1.5.0',
      });
      expect(st150.reachable, isTrue);
      expect(st150.killSwitch, isTrue);
      expect(st150.killSwitchBackend, 'wfp');
      expect(st150.killSwitchFilters, 24);
      expect(st150.supportsCoreInstall, isTrue);
      expect(st150.supportsWfpKillSwitch, isTrue);

      final st140 = TrosServiceStatus.fromJson(const {
        'running': false,
        'elevated': true,
        'killSwitch': false,
        'version': '1.4.0',
      });
      expect(st140.supportsCoreInstall, isTrue);
      expect(st140.supportsWfpKillSwitch, isFalse);
      expect(st140.killSwitchBackend, isEmpty);
      expect(st140.killSwitchFilters, 0);
    });

    test('CoreOrchestrator.extractKillSwitchEndpoints covers single, IPv6, chain, pool and raw AWG', () {
      final now = DateTime(2026);
      final singleV4 = ServerProfile(
        id: 'v4',
        name: 'V4',
        protocol: VpnProtocol.vless,
        address: '198.51.100.10',
        port: 443,
        uuidOrPassword: 'u',
        createdAt: now,
      );
      expect(
        CoreOrchestrator.extractKillSwitchEndpoints(
          profile: singleV4,
          core: VpnCoreType.singBox,
        ),
        ['198.51.100.10:443'],
      );

      final singleV6 = ServerProfile(
        id: 'v6',
        name: 'V6',
        protocol: VpnProtocol.vless,
        address: '2001:db8::42',
        port: 8443,
        uuidOrPassword: 'u',
        createdAt: now,
      );
      expect(
        CoreOrchestrator.extractKillSwitchEndpoints(
          profile: singleV6,
          core: VpnCoreType.xray,
        ),
        ['[2001:db8::42]:8443'],
      );

      final loopback = ServerProfile(
        id: 'lo',
        name: 'LO',
        protocol: VpnProtocol.vless,
        address: '127.0.0.1',
        port: 443,
        uuidOrPassword: 'u',
        createdAt: now,
      );
      expect(
        CoreOrchestrator.extractKillSwitchEndpoints(
          profile: loopback,
          core: VpnCoreType.singBox,
        ),
        isEmpty,
      );

      // Chain: egress goes to entryHop, NOT exitHop.
      final entryHop = ServerProfile(
        id: 'entry',
        name: 'Entry',
        protocol: VpnProtocol.vless,
        address: '203.0.113.1',
        port: 443,
        uuidOrPassword: 'u',
        createdAt: now,
      );
      final exitHop = ServerProfile(
        id: 'exit',
        name: 'Exit',
        protocol: VpnProtocol.vless,
        address: '203.0.113.2',
        port: 443,
        uuidOrPassword: 'u',
        createdAt: now,
      );
      expect(
        CoreOrchestrator.extractKillSwitchEndpoints(
          profile: singleV4,
          core: VpnCoreType.singBox,
          chain: ChainContext(entryHop: entryHop, exitHop: exitHop),
        ),
        ['203.0.113.1:443'],
      );

      // Multi-node Auto Select pool: includes all candidate endpoints.
      final pool = AutoSelectPool(
        candidates: [entryHop, exitHop],
        initialProfileId: entryHop.id,
        goal: AutoSelectGoal.fastest,
        effectiveGoal: AutoSelectGoal.fastest,
        resolvedCore: VpnCoreType.singBox,
      );
      expect(
        CoreOrchestrator.extractKillSwitchEndpoints(
          profile: entryHop,
          core: VpnCoreType.singBox,
          pool: pool,
        ),
        ['203.0.113.1:443', '203.0.113.2:443'],
      );

      // Raw AmneziaWG config parses Endpoint = host:port.
      final rawAwg = ServerProfile(
        id: 'awg',
        name: 'AWG',
        protocol: VpnProtocol.raw,
        address: '',
        port: 0,
        uuidOrPassword: '',
        rawConfig: '[Interface]\nPrivateKey = AAAA\n[Peer]\nPublicKey = BBBB\nEndpoint = 198.51.100.55:51820\n',
        createdAt: now,
      );
      expect(
        CoreOrchestrator.extractKillSwitchEndpoints(
          profile: rawAwg,
          core: VpnCoreType.amneziaWg,
        ),
        ['198.51.100.55:51820'],
      );
    });

    test('WindowsServiceClient.setKillSwitch sends extended WFP fields and parses response', () async {
      final prevHttpOverrides = HttpOverrides.current;
      HttpOverrides.global = null;
      try {
        final tmpDir = await Directory.systemTemp.createTemp('tros_ks_client_');
        final tokenFile = File(p.join(tmpDir.path, 'service.token'));
        await tokenFile.writeAsString('test-wfp-token');

        Map<String, dynamic>? capturedBody;
        String? capturedToken;
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        server.listen((req) async {
          if (req.uri.path == '/killswitch') {
            capturedToken = req.headers.value('X-Tros-Token');
            final raw = await utf8.decoder.bind(req).join();
            capturedBody = jsonDecode(raw) as Map<String, dynamic>;
            req.response
              ..statusCode = HttpStatus.ok
              ..headers.contentType = ContentType.json
              ..write(jsonEncode({
                'running': true,
                'elevated': true,
                'killSwitch': true,
                'killSwitchBackend': 'wfp',
                'killSwitchFilters': 18,
                'version': '1.5.0',
              }));
            await req.response.close();
            return;
          }
          if (req.uri.path == '/killswitch/status') {
            req.response
              ..statusCode = HttpStatus.ok
              ..headers.contentType = ContentType.json
              ..write(jsonEncode({
                'enabled': true,
                'backend': 'wfp',
                'filterCount': 18,
                'allowLan': false,
              }));
            await req.response.close();
            return;
          }
          req.response.statusCode = HttpStatus.notFound;
          await req.response.close();
        });

        final client = WindowsServiceClient(
          port: server.port,
          tokenFilePath: tokenFile.path,
        );
        try {
          final st = await client.setKillSwitch(
            enabled: true,
            allowLan: false,
            corePaths: const [r'C:\ProgramData\tros\cores\sing-box.exe'],
            tunInterface: 'tros-tun',
            tunInterfaceLuid: 123456789,
            serverEndpoints: const ['198.51.100.55:51820'],
            bootstrapDns: const ['77.88.8.8'],
          );
          expect(capturedToken, 'test-wfp-token');
          expect(capturedBody?['enabled'], isTrue);
          expect(capturedBody?['allowLan'], isFalse);
          expect(capturedBody?['tunInterface'], 'tros-tun');
          expect(capturedBody?['tunInterfaceLuid'], 123456789);
          expect(capturedBody?['serverEndpoints'], ['198.51.100.55:51820']);
          expect(capturedBody?['bootstrapDns'], ['77.88.8.8']);
          expect(st.killSwitch, isTrue);
          expect(st.killSwitchBackend, 'wfp');
          expect(st.killSwitchFilters, 18);
          expect(st.supportsWfpKillSwitch, isTrue);

          final ksStatus = await client.getKillSwitchStatus();
          expect(ksStatus?['backend'], 'wfp');
          expect(ksStatus?['filterCount'], 18);
        } finally {
          client.dispose();
          await server.close(force: true);
          await tmpDir.delete(recursive: true);
        }
      } finally {
        HttpOverrides.global = prevHttpOverrides;
      }
    });
  });

  group('Package 6: Core/Parser Bugs (P2.3, P2.4, P2.5, P2.8) & UI Fixes (P3.3)', () {
    test('P2.3: XrayConfigBuilder formats echConfigList as <domain>+<resolver> without +local', () {
      final domainNode = ServerProfile(
        id: 'ech-domain',
        name: 'ECH Domain',
        protocol: VpnProtocol.vless,
        address: '198.51.100.10',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        transport: TransportType.ws,
        security: SecurityType.tls,
        sni: 'cdn.example.com',
        createdAt: DateTime(2026),
      );
      final ipOnlyNode = ServerProfile(
        id: 'ech-ip',
        name: 'ECH IP',
        protocol: VpnProtocol.vless,
        address: '198.51.100.10',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        transport: TransportType.tcp,
        security: SecurityType.tls,
        sni: '',
        createdAt: DateTime(2026),
      );
      final customQueryDomainNode = domainNode.copyWith(
        extraParams: const {'echQueryDomain': 'cloudflare-ech.com'},
      );

      String buildEch(ServerProfile p, String directDns) {
        final cfg = jsonDecode(
          const XrayConfigBuilder()
              .build(
                profile: p,
                settings: AppSettings(
                  tlsEchEnabled: true,
                  directDns: directDns,
                ),
                rules: const [],
                controlPort: 19091,
              )
              .configContent,
        ) as Map<String, dynamic>;
        final out = (cfg['outbounds'] as List).first as Map<String, dynamic>;
        return out['streamSettings']['tlsSettings']['echConfigList'] as String;
      }

      expect(
        buildEch(domainNode, 'https://1.1.1.1/dns-query'),
        'cdn.example.com+https://1.1.1.1/dns-query',
      );
      expect(
        buildEch(domainNode, '77.88.8.8'),
        'cdn.example.com+udp://77.88.8.8',
      );
      expect(
        buildEch(domainNode, 'tcp://8.8.8.8'),
        'cdn.example.com+tcp://8.8.8.8:53',
      );
      expect(
        buildEch(ipOnlyNode, 'https://1.1.1.1/dns-query'),
        'cloudflare-ech.com+https://1.1.1.1/dns-query',
      );
      expect(
        buildEch(customQueryDomainNode, 'https://1.1.1.1/dns-query'),
        'cloudflare-ech.com+https://1.1.1.1/dns-query',
      );
      expect(
        buildEch(ipOnlyNode, 'local'),
        'cloudflare-ech.com+https://1.1.1.1/dns-query',
      );
      // Never contains +local inside the scheme.
      expect(
        buildEch(domainNode, 'https://1.1.1.1/dns-query').contains('+local'),
        isFalse,
      );
    });

    test('P2.4: Hysteria2 mport normalizes to sing-box serverPorts (with :) and omits server_port', () {
      const link =
          'hy2://secret@hel.example.net:8443?sni=hel.example.net&mport=20000-30000,40000:45000,50000#HY2%20Hop';
      final parsed = UriProfileParser.parseSingle(link);
      expect(parsed, isNotNull);
      expect(parsed!.protocol, VpnProtocol.hysteria2);
      expect(
        parsed.extraParams['serverPorts'],
        ['20000:30000', '40000:45000', '50000:50000'],
      );
      expect(parsed.extraParams.containsKey('mport'), isFalse);

      // Round-trip through serializer emits mport with '-' and reparses cleanly.
      final serialized = UriProfileSerializer.serialize(parsed);
      expect(serialized, isNotNull);
      expect(serialized!, contains('mport=20000-30000'));
      final reparsed = UriProfileParser.parseSingle(serialized);
      expect(
        reparsed?.extraParams['serverPorts'],
        ['20000:30000', '40000:45000', '50000:50000'],
      );

      // sing-box outbound must emit server_ports (start:end) and NOT server_port.
      final cfg = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: parsed,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final proxy = (cfg['outbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((o) => o['tag'] == 'proxy');
      expect(
        proxy['server_ports'],
        ['20000:30000', '40000:45000', '50000:50000'],
      );
      expect(proxy.containsKey('server_port'), isFalse);

      // Legacy saved profiles that still carry extraParams['mport'] also work.
      final legacy = parsed.copyWith(
        extraParams: const {'mport': '30000-31000'},
      );
      final legacyCfg = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: legacy,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final legacyProxy = (legacyCfg['outbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((o) => o['tag'] == 'proxy');
      expect(legacyProxy['server_ports'], ['30000:31000']);
      expect(legacyProxy.containsKey('server_port'), isFalse);

      // Without serverPorts/mport, single server_port is still emitted.
      final singlePort = parsed.copyWith(extraParams: const {});
      final singleCfg = jsonDecode(
        const SingBoxConfigBuilder()
            .build(
              profile: singlePort,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 19091,
            )
            .configContent,
      ) as Map<String, dynamic>;
      final singleProxy = (singleCfg['outbounds'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((o) => o['tag'] == 'proxy');
      expect(singleProxy['server_port'], 8443);
      expect(singleProxy.containsKey('server_ports'), isFalse);
    });

    test('P2.5: SingBoxConfigBuilder disables tls.engine="windows" when disableSni is true', () {
      final baseProfile = ServerProfile(
        id: 'sys-tls-1',
        name: 'System TLS',
        protocol: VpnProtocol.vless,
        address: 'nl.example.net',
        port: 443,
        uuidOrPassword: '11111111-2222-3333-4444-555555555555',
        transport: TransportType.tcp,
        security: SecurityType.tls,
        sni: 'nl.example.net',
        fingerprint: '',
        createdAt: DateTime(2026),
      );
      final disableSniProfile = baseProfile.copyWith(
        extraParams: const {'disableSni': true},
      );

      Map<String, dynamic> buildTls(ServerProfile prof) {
        final cfg = jsonDecode(
          const SingBoxConfigBuilder()
              .build(
                profile: prof,
                settings: const AppSettings(useSystemTls: true),
                rules: const [],
                controlPort: 19091,
              )
              .configContent,
        ) as Map<String, dynamic>;
        final proxy = (cfg['outbounds'] as List)
            .cast<Map<String, dynamic>>()
            .firstWhere((o) => o['tag'] == 'proxy');
        return proxy['tls'] as Map<String, dynamic>;
      }

      final normalTls = buildTls(baseProfile);
      final noSniTls = buildTls(disableSniProfile);

      if (Platform.isWindows) {
        expect(normalTls['engine'], 'windows');
      }
      expect(noSniTls['disable_sni'], isTrue);
      expect(noSniTls.containsKey('engine'), isFalse);
    });

    test('P2.8: URI round-trip for ssh://, socks5://, http://, https:// and SS SIP003 ?plugin=', () {
      final profiles = [
        ServerProfile(
          id: 'ssh-1',
          name: 'SSH Jump',
          protocol: VpnProtocol.ssh,
          address: '198.51.100.20',
          port: 2222,
          uuidOrPassword: 'p@ss:word',
          extraParams: const {'username': 'ubuntu'},
          createdAt: DateTime(2026),
        ),
        ServerProfile(
          id: 'socks-1',
          name: 'SOCKS Auth',
          protocol: VpnProtocol.socks,
          address: '198.51.100.21',
          port: 1080,
          uuidOrPassword: 's3cr3t',
          extraParams: const {'username': 'alice', 'socksVersion': '5'},
          createdAt: DateTime(2026),
        ),
        ServerProfile(
          id: 'socks-2',
          name: 'SOCKS Open',
          protocol: VpnProtocol.socks,
          address: '198.51.100.22',
          port: 1081,
          createdAt: DateTime(2026),
        ),
        ServerProfile(
          id: 'http-1',
          name: 'HTTP Proxy',
          protocol: VpnProtocol.http,
          address: 'proxy.example.net',
          port: 8080,
          uuidOrPassword: 'hpass',
          path: '/tunnel',
          security: SecurityType.none,
          extraParams: const {'username': 'bob'},
          createdAt: DateTime(2026),
        ),
        ServerProfile(
          id: 'https-1',
          name: 'HTTPS Proxy',
          protocol: VpnProtocol.http,
          address: 'tls-proxy.example.net',
          port: 8443,
          security: SecurityType.tls,
          createdAt: DateTime(2026),
        ),
      ];

      for (final orig in profiles) {
        final uri = UriProfileSerializer.serialize(orig);
        expect(uri, isNotNull, reason: 'Failed to serialize ${orig.name}');
        final parsed = UriProfileParser.parseSingle(uri!);
        expect(parsed, isNotNull, reason: 'Failed to parse $uri');
        expect(parsed!.protocol, orig.protocol);
        expect(parsed.name, orig.name);
        expect(parsed.address, orig.address);
        expect(parsed.port, orig.port);
        expect(parsed.uuidOrPassword, orig.uuidOrPassword);
        expect(parsed.path, orig.path);
        expect(parsed.security, orig.security);
        expect(
          parsed.extraParams['username'],
          orig.extraParams['username'],
        );
      }

      // Base64 batch containing ssh/socks5/http links also parses via parseBatch.
      final batchRaw = [
        'ssh://root:pw@198.51.100.1:22#S1',
        'socks5://u:p@198.51.100.2:1080#S2',
        'http://198.51.100.3:3128#S3',
      ].join('\n');
      final fromB64 = UriProfileParser.parseBatch(
        base64Encode(utf8.encode(batchRaw)),
      );
      expect(fromB64.length, 3);
      expect(fromB64.map((e) => e.protocol).toList(), [
        VpnProtocol.ssh,
        VpnProtocol.socks,
        VpnProtocol.http,
      ]);

      // SIP003 Shadowsocks ?plugin= (both /?plugin= and ?plugin= forms).
      final userB64 = base64Encode(utf8.encode('aes-256-gcm:my-ss-pass'));
      final sip003Link =
          'ss://$userB64@ss.example.net:8388/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example.net&uot=1#SS%20SIP003';
      final ss = UriProfileParser.parseSingle(sip003Link);
      expect(ss, isNotNull);
      expect(ss!.protocol, VpnProtocol.shadowsocks);
      expect(ss.address, 'ss.example.net');
      expect(ss.port, 8388);
      expect(ss.ssMethod, 'aes-256-gcm');
      expect(ss.uuidOrPassword, 'my-ss-pass');
      expect(ss.extraParams['plugin'], 'v2ray-plugin');
      expect(
        ss.extraParams['pluginOpts'],
        'mode=websocket;host=cdn.example.net',
      );
      expect(ss.extraParams['udpOverTcp'], isTrue);

      final ssSerialized = UriProfileSerializer.serialize(ss)!;
      final ssReparsed = UriProfileParser.parseSingle(ssSerialized)!;
      expect(ssReparsed.extraParams['plugin'], 'v2ray-plugin');
      expect(
        ssReparsed.extraParams['pluginOpts'],
        'mode=websocket;host=cdn.example.net',
      );
      expect(ssReparsed.extraParams['udpOverTcp'], isTrue);
    });

    test('P2.8: AWG JSON import preserves zero Jc/S1/S2 and AmneziaWgConfigBuilder strips ::/0 when ipv6Mode==disable', () {
      const awgJson = '''
      {
        "endpoints": [
          {
            "type": "wireguard",
            "tag": "AWG-Zero-Params",
            "address": ["10.8.0.2/32", "fd00::2/128"],
            "private_key": "PRIVKEY123=",
            "peers": [
              {
                "address": "198.51.100.90",
                "port": 51820,
                "public_key": "PUBKEY123=",
                "allowed_ips": ["0.0.0.0/0", "::/0"]
              }
            ],
            "amnezia": {
              "jc": 0,
              "jmin": 0,
              "jmax": 0,
              "s1": 0,
              "s2": 0,
              "h1": 111111,
              "h2": 222222,
              "h3": 333333,
              "h4": 444444
            }
          }
        ]
      }
      ''';
      final imported = UriProfileParser.parseBatch(awgJson);
      expect(imported.length, 1);
      final awg = imported.single;
      expect(awg.protocol, VpnProtocol.amneziaWg);
      expect(awg.extraParams['Jc'], '0');
      expect(awg.extraParams['Jmin'], '0');
      expect(awg.extraParams['Jmax'], '0');
      expect(awg.extraParams['S1'], '0');
      expect(awg.extraParams['S2'], '0');
      expect(awg.extraParams['H1'], '111111');
      expect(awg.extraParams['allowedIps'], '0.0.0.0/0, ::/0');

      // When ipv6Mode == disable, ::/0 MUST be stripped from AllowedIPs.
      final builtNoV6 = const AmneziaWgConfigBuilder().build(
        profile: awg,
        settings: const AppSettings(ipv6Mode: Ipv6Mode.disable),
        rules: const [],
        controlPort: 19091,
      );
      expect(builtNoV6.configContent, contains('AllowedIPs = 0.0.0.0/0\n'));
      expect(builtNoV6.configContent, isNot(contains('::/0')));
      expect(builtNoV6.configContent, contains('Jc = 0'));
      expect(builtNoV6.configContent, contains('S1 = 0'));
      expect(builtNoV6.configContent, contains('S2 = 0'));

      // When ipv6Mode == enable, ::/0 is preserved.
      final builtWithV6 = const AmneziaWgConfigBuilder().build(
        profile: awg,
        settings: const AppSettings(ipv6Mode: Ipv6Mode.enable),
        rules: const [],
        controlPort: 19091,
      );
      expect(
        builtWithV6.configContent,
        contains('AllowedIPs = 0.0.0.0/0, ::/0\n'),
      );
    });
  });
}

class _TestZipEntry {
  const _TestZipEntry({
    required this.name,
    required this.data,
    this.deflate = false,
    this.unixSymlink = false,
    this.corruptCrc = false,
  });

  final String name;
  final List<int> data;
  final bool deflate;
  final bool unixSymlink;
  final bool corruptCrc;
}

Uint8List _buildTestZipBytes(List<_TestZipEntry> entries) {
  final body = BytesBuilder(copy: false);
  final centralDir = BytesBuilder(copy: false);

  void writeU16(BytesBuilder b, int v) {
    b.addByte(v & 0xFF);
    b.addByte((v >> 8) & 0xFF);
  }

  void writeU32(BytesBuilder b, int v) {
    b.addByte(v & 0xFF);
    b.addByte((v >> 8) & 0xFF);
    b.addByte((v >> 16) & 0xFF);
    b.addByte((v >> 24) & 0xFF);
  }

  for (final e in entries) {
    final localOffset = body.length;
    final nameBytes = utf8.encode(e.name);
    final rawData = Uint8List.fromList(e.data);
    final crc = SafeZipExtractor.computeCrc32(rawData) ^ (e.corruptCrc ? 0x1 : 0);
    final method = e.deflate ? 8 : 0;
    final payload = e.deflate
        ? Uint8List.fromList(ZLibEncoder(raw: true).convert(rawData))
        : rawData;

    // Local File Header
    writeU32(body, 0x04034b50);
    writeU16(body, 20); // version needed
    writeU16(body, 0x0800); // UTF-8
    writeU16(body, method);
    writeU16(body, 0); // mod time
    writeU16(body, 0); // mod date
    writeU32(body, crc);
    writeU32(body, payload.length);
    writeU32(body, rawData.length);
    writeU16(body, nameBytes.length);
    writeU16(body, 0); // extra len
    body.add(nameBytes);
    body.add(payload);

    // Central Directory File Header
    writeU32(centralDir, 0x02014b50);
    writeU16(centralDir, e.unixSymlink ? (3 << 8) | 20 : 20);
    writeU16(centralDir, 20);
    writeU16(centralDir, 0x0800);
    writeU16(centralDir, method);
    writeU16(centralDir, 0);
    writeU16(centralDir, 0);
    writeU32(centralDir, crc);
    writeU32(centralDir, payload.length);
    writeU32(centralDir, rawData.length);
    writeU16(centralDir, nameBytes.length);
    writeU16(centralDir, 0);
    writeU16(centralDir, 0);
    writeU16(centralDir, 0); // disk start
    writeU16(centralDir, 0); // internal attr
    writeU32(centralDir, e.unixSymlink ? (0xA1FF << 16) : 0);
    writeU32(centralDir, localOffset);
    centralDir.add(nameBytes);
  }

  final cdOffset = body.length;
  final cdBytes = centralDir.toBytes();
  body.add(cdBytes);

  // End of Central Directory Record
  writeU32(body, 0x06054b50);
  writeU16(body, 0); // disk
  writeU16(body, 0); // cd start disk
  writeU16(body, entries.length);
  writeU16(body, entries.length);
  writeU32(body, cdBytes.length);
  writeU32(body, cdOffset);
  writeU16(body, 0); // comment len

  return body.toBytes();
}

class _FakeWindowsServiceClient extends WindowsServiceClient {
  _FakeWindowsServiceClient({
    required this.running,
    required this.version,
    this.failFirstTunWithAlreadyExists = false,
  });

  bool running;
  final String version;
  final bool failFirstTunWithAlreadyExists;

  int startCalls = 0;
  int stopCalls = 0;
  int _seq = 10;
  String? lastTunInterface;
  int lastPreCoreReadyPort = 0;
  final List<ServiceLogRecord> _bufferedLogs = [];
  String _lastError = '';

  @override
  Future<TrosServiceStatus> checkHealth() async {
    return TrosServiceStatus(
      reachable: true,
      running: running,
      elevated: true,
      coreType: running ? 'xray' : '',
      pids: running ? const [9001, 9002] : const [],
      version: version,
      lastError: _lastError,
    );
  }

  @override
  Future<TrosServiceStatus> startCore({
    required String coreType,
    required String binaryPath,
    required List<String> args,
    required String workingDir,
    Map<String, String>? env,
    int readyPort = 0,
    String? preCoreBinary,
    List<String>? preCoreArgs,
    String? preCoreDir,
    int preCoreReadyPort = 0,
    String? tunInterface,
    String? awgTunnelName,
    String? awgConfigPath,
  }) async {
    startCalls++;
    lastTunInterface = tunInterface;
    lastPreCoreReadyPort = preCoreReadyPort;
    _lastError = '';

    if (failFirstTunWithAlreadyExists && startCalls == 1) {
      running = false;
      _seq++;
      _bufferedLogs.add(
        ServiceLogRecord(
          seq: _seq,
          source: 'TUN-PRECORE',
          message:
              'FATAL[0000] start service: start inbound: start inbound/tun[tun-in]: configure tun interface: set ipv4 address: The object already exists.',
        ),
      );
      _lastError = 'Процесс TUN-PRECORE (PID=9002) аварийно завершился: exit status 1';
      return TrosServiceStatus(
        reachable: true,
        running: true,
        elevated: true,
        coreType: coreType,
        pids: const [9001, 9002],
        version: version,
      );
    }

    running = true;
    _seq++;
    _bufferedLogs.add(
      ServiceLogRecord(
        seq: _seq,
        source: 'SERVICE',
        message: 'Запущен TUN-PRECORE PID=9002',
      ),
    );
    return TrosServiceStatus(
      reachable: true,
      running: true,
      elevated: true,
      coreType: coreType,
      pids: const [9001, 9002],
      version: version,
    );
  }

  @override
  Future<TrosServiceStatus> stopCore() async {
    stopCalls++;
    running = false;
    return TrosServiceStatus(
      reachable: true,
      running: false,
      elevated: true,
      version: version,
    );
  }

  @override
  Future<ServicePollResult> pollLogsAndStatus(int seq) async {
    final matching = _bufferedLogs.where((r) => r.seq > seq).toList();
    return ServicePollResult(
      logs: matching,
      status: await checkHealth(),
    );
  }
}

class _FakeCoreRunner implements CoreProcessRunner {
  _FakeCoreRunner({
    this.failValidateCores = const {},
    this.failStartCores = const {},
    this.listenPortForCore,
  });

  final Set<VpnCoreType> failValidateCores;
  final Set<VpnCoreType> failStartCores;
  final int Function(VpnCoreType core)? listenPortForCore;
  Future<void> Function()? onStop;

  final List<VpnCoreType> validateOrder = [];
  final List<VpnCoreType> startOrder = [];

  final _stdout = StreamController<String>.broadcast();
  final _stderr = StreamController<String>.broadcast();
  final _exit = StreamController<int>.broadcast();

  bool _running = false;
  int? _pid;
  ServerSocket? _fakeListener;

  @override
  bool get isRunning => _running;

  @override
  int? get pid => _pid;

  @override
  Stream<String> get stdoutLines => _stdout.stream;

  @override
  Stream<String> get stderrLines => _stderr.stream;

  @override
  Stream<int> get exitCodes => _exit.stream;

  @override
  Future<CoreValidationResult> validateConfig({
    required CoreRuntimePaths paths,
    required String configFilePath,
  }) async {
    validateOrder.add(paths.coreType);
    if (failValidateCores.contains(paths.coreType)) {
      return CoreValidationResult(
        valid: false,
        output: 'simulated validation failure for ${paths.coreType.badge}',
      );
    }
    return const CoreValidationResult(valid: true, output: 'ok');
  }

  @override
  Future<String?> queryVersion({
    required VpnCoreType coreType,
    required String binaryPath,
  }) async =>
      'fake-1.0.0';

  @override
  Future<CoreStartResult> start({required CoreRuntimePaths paths}) async {
    startOrder.add(paths.coreType);
    if (failStartCores.contains(paths.coreType)) {
      throw StateError('simulated start failure for ${paths.coreType.badge}');
    }
    final port = listenPortForCore?.call(paths.coreType);
    if (port != null) {
      _fakeListener = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
    }
    _running = true;
    _pid = 4242;
    return CoreStartResult(
      pid: 4242,
      commandLine: '${paths.coreType.id} run',
    );
  }

  @override
  Future<void> stop() async {
    _running = false;
    _pid = null;
    await _fakeListener?.close();
    _fakeListener = null;
    if (onStop != null) {
      await onStop!();
    }
  }

  @override
  Future<void> dispose() async {
    await stop();
    await _stdout.close();
    await _stderr.close();
    await _exit.close();
  }
}
