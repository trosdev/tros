import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart'
    show MaterialApp, Scaffold, TextField;
import 'package:tros/app/l10n.dart';
import 'package:tros/presentation/features/routing/route_preview_dialog.dart';
import 'package:tros/presentation/features/settings/native_tun_dialog.dart';
import 'package:tros/presentation/theme/tros_theme.dart';
import 'package:path/path.dart' as p;
import 'package:tros/app/providers.dart';
import 'package:tros/app/windows_setup.dart';
import 'package:tros/data/services/core_downloader_service.dart';
import 'package:tros/data/services/dns_probe_service.dart';
import 'package:tros/data/services/ruleset_service.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/auto_select_config.dart';
import 'package:tros/domain/models/chain_config.dart';
import 'package:tros/domain/models/xray_route_preview.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/domain/models/core_selection_engine.dart';
import 'package:tros/domain/models/routing_rule.dart';
import 'package:tros/domain/models/server_profile.dart';
import 'package:tros/domain/models/vpn_core_type.dart';
import 'package:tros/domain/models/vpn_protocol.dart';
import 'package:tros/domain/models/xray_tun_plan.dart';
import 'package:tros/engine/builders/mihomo_config_builder.dart';
import 'package:tros/engine/builders/singbox_config_builder.dart';
import 'package:tros/engine/builders/singbox_tun_precore_builder.dart';
import 'package:tros/engine/builders/xray_config_builder.dart';
import 'package:tros/engine/contracts/core_adapter.dart';
import 'package:tros/engine/orchestrator/core_orchestrator.dart';
import 'package:tros/engine/platform/windows/windows_core_runner.dart';
import 'package:tros/engine/platform/windows/windows_service_client.dart';
import 'package:tros/domain/models/native_tun_options.dart';
import 'package:tros/engine/platform/windows/xray_tun_probe.dart';
import 'package:tros/engine/telemetry/core_telemetry_client.dart';

// No real subscriptions, credentials, adapters or installed services.
final _profile = ServerProfile(
  id: 'fixture',
  name: 'Test',
  address: '203.0.113.42',
  port: 443,
  protocol: VpnProtocol.vless,
  security: SecurityType.reality,
  flow: 'xtls-rprx-vision',
  sni: 'example.org',
  shortId: '0123456789abcdef',
  uuidOrPassword: '00000000-0000-4000-8000-000000000001',
  publicKey: base64Url
      .encode(List.generate(32, (i) => i + 1))
      .replaceAll('=', ''),
  createdAt: DateTime.utc(2026),
);

const _native = AppSettings(
  connectionMode: ConnectionMode.tun,
  routingMode: RoutingMode.global,
  dnsMode: DnsMode.remote,
  xrayTunMode: XrayTunMode.native,
  autoSelectManualOverride: true,
);
const _banner =
    'Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e (go windows/amd64)';
const _service = TrosServiceStatus(
  reachable: true,
  elevated: true,
  version: '1.6.1',
);
const _xray = CoreBinaryStatus(
  coreType: VpnCoreType.xray,
  expectedFileName: 'xray.exe',
  resolvedPath: 'xray.exe',
  versionText: _banner,
);
const _sing = CoreBinaryStatus(
  coreType: VpnCoreType.singBox,
  expectedFileName: 'sing-box.exe',
  resolvedPath: 'sing-box.exe',
  versionText: 'sing-box 1.14',
);

XrayTunPlan _plan(
  AppSettings s, {
  ServerProfile? profile,
  bool installed = true,
  bool pool = false,
  List<RoutingRule> rules = const [],
}) => XrayTunPlan.resolve(
  core: VpnCoreType.xray,
  profile: profile ?? _profile,
  settings: s.effectiveForCore,
  rules: s.effectiveRulesForCore(rules),
  hasChainOrPool: pool,
  nativeInstalled: installed,
);

String _config(AppSettings settings, {String? version = _banner}) =>
    XrayConfigBuilder(versionText: version)
        .build(
          profile: _profile,
          settings: settings,
          rules: RoutingRule.defaultBuiltInRules(bypassLan: settings.bypassLan),
          controlPort: 19091,
        )
        .configContent;

void main() {
  test('paired TUN runs isolate the engine path from other changes', () {
    int? key(ServerProfile p, AppSettings s, [String version = _banner]) =>
        CoreOrchestrator.comparisonFingerprint(p, s, const [], version);
    final first = key(_profile, _native);
    expect(first, isNotNull);
    expect(
      key(
        _profile.copyWith(latencyMs: 200),
        _native.copyWith(xrayTunMode: XrayTunMode.compatible),
      ),
      first,
    );
    expect(key(_profile.copyWith(port: 8443), _native), isNot(first));
    expect(key(_profile, _native, 'different version'), isNot(first));
    expect(key(_profile, _native.copyWith(killSwitch: true)), isNot(first));
  });

  TestWidgetsFlutterBinding.ensureInitialized();
  test('old, malformed and future settings keep compatible TUN. Mode survives round trip', () {
    for (final value in [null, 1, 'direct', {}, false, 'unknown']) {
      expect(
        AppSettings.fromJson({'xrayTunMode': value}).xrayTunMode,
        XrayTunMode.compatible,
      );
    }
    for (final mode in XrayTunMode.values) {
      expect(
        AppSettings.fromJson(_native.copyWith(xrayTunMode: mode).toJson())
            .xrayTunMode,
        mode,
      );
    }
  });

  test(
    'only stable Xray calendar versions with the required Windows options pass',
    () {
      for (final banner in [
        null,
        '',
        '26.12.22',
        'Xray 26.11.9',
        'Xray 26.12.21',
        'Xray 26.13.1',
        'Xray 27.2.29',
        'Xray 26.12.22-rc1',
        'sing-box 27.1.1',
      ]) {
        expect(XrayTunPlan.supportedVersion(banner), isFalse, reason: banner);
      }
      for (final banner in [_banner, 'Xray v27.1.1', 'Xray 28.2.29']) {
        expect(XrayTunPlan.supportedVersion(banner), isTrue);
      }
      for (final v in [
        '',
        '1.5.1',
        '1.6.0',
        '1.6',
        '1.6.invalid',
        '2.broken',
      ]) {
        expect(
          TrosServiceStatus(
            elevated: true,
            reachable: true,
            version: v,
          ).supportsNativeXrayTun,
          isFalse,
        );
      }
    },
  );

  test('native requests Xray even on a machine with just sing-box', () {
    final selection = CoreSelectionEngine.resolve(
      profile: _profile,
      settings: _native,
      rules: const [],
      installedCores: const {VpnCoreType.singBox},
    );
    expect(selection.primaryCore, VpnCoreType.xray);
    expect(selection.fallbackCore, isNull);
    final app = TrosAppState(
      settings: _native,
      profiles: [_profile],
      serviceRegistered: true,
      serviceStatus: _service,
      coreBinaries: const [_sing],
    );
    expect(app.setupPlan.ready, isFalse);
    expect(app.setupPlan.automatic, {SetupPart.service, SetupPart.xray});
    expect(app.copyWith(coreBinaries: const [_xray]).setupPlan.ready, isTrue);
    expect(
      app
          .copyWith(
            coreBinaries: const [_xray],
            serviceStatus: const TrosServiceStatus(
              reachable: true,
              elevated: true,
              version: '1.5.1',
            ),
          )
          .setupPlan
          .ready,
      isFalse,
    );
    expect(
      app
          .copyWith(
            coreBinaries: const [_xray],
            settings: _native.copyWith(xrayTunMode: XrayTunMode.compatible),
          )
          .setupPlan
          .requiredParts,
      contains(SetupPart.singBox),
    );
  });

  test('unsupported settings never open a component download loop or mark setup complete', () {
    final blocked = TrosAppState(
      initialized: true,
      settings: _native.copyWith(remoteDns: 'local'),
      profiles: [_profile],
      setupGate: SetupGate.skipped,
    );
    expect(blocked.setupPlan.ready, isFalse);
    expect(blocked.setupPlan.xrayBlocked, isTrue);
    expect(blocked.setupPlan.needsSetup, isFalse);
    expect(blocked.setupPending, isFalse);
    expect(blocked.selectedXrayPlan!.reason, contains('DNS'));
    final needsInstall = blocked.copyWith(settings: _native);
    expect(needsInstall.setupPlan.needsSetup, isTrue);
    expect(needsInstall.setupPending, isTrue);
    expect(needsInstall.connectionAllowed, isFalse);
    final protected = _profile.toProtectedShell(encryptedBlob: 'fixture');
    expect(
      needsInstall.copyWith(profiles: [protected]).setupPlan.nativeXray,
      isTrue,
    );
    expect(_plan(_native.copyWith(killSwitch: true)).native, isTrue);
  });

  test(
    'an absent, corrupt or oversized Wintun cannot qualify as installed',
    () async {
      final dir = await Directory.systemTemp.createTemp('tros-verify-wintun-');
      addTearDown(() => dir.delete(recursive: true));
      final exe = p.join(dir.path, 'xray.exe');
      final dll = File(p.join(dir.path, 'wintun.dll'));
      expect(await CoreDownloaderService.hasNativeWintun(exe), isFalse);
      await dll.writeAsString('MZ test fixture');
      expect(await CoreDownloaderService.hasNativeWintun(exe), isFalse);
      await dll.writeAsBytes(Uint8List((4 << 20) + 1));
      expect(await CoreDownloaderService.hasNativeWintun(exe), isFalse);
    },
  );

  test('native never redirects a different protocol or non-TUN session', () {
    final hy2 = _profile.copyWith(
      protocol: VpnProtocol.hysteria2,
      security: SecurityType.tls,
      flow: '',
    );
    expect(
      CoreSelectionEngine.resolve(
        profile: hy2,
        settings: _native,
        rules: const [],
      ).primaryCore,
      VpnCoreType.singBox,
    );
    for (final mode in [ConnectionMode.manual, ConnectionMode.systemProxy]) {
      final config = jsonDecode(
        _config(_native.copyWith(connectionMode: mode)),
      );
      expect((config['inbounds'] as List).map((i) => i['tag']), [
        'socks-in',
        'http-in',
        'api-in',
      ]);
    }
  });

  test(
    'Auto decides before launch. Explicit native refuses incompatible settings',
    () {
      final auto = _native.copyWith(xrayTunMode: XrayTunMode.auto);
      expect(_plan(auto).native, isTrue);
      expect(_plan(auto, installed: false).bridge, isTrue);
      expect(_plan(_native, installed: false).native, isTrue);
      for (final setting in [
        _native.copyWith(routingMode: RoutingMode.direct),
        _native.copyWith(keepLocalProxyInTun: true, mixedPort: 65535),
        _native.copyWith(lanSharingEnabled: true),
        _native.copyWith(
          routingMode: RoutingMode.rule,
          directPortEnabled: true,
        ),
        _native.copyWith(tunMtu: 1279),
        _native.copyWith(tunMtu: 9001),
        _native.copyWith(strictRoute: false),
        for (final dns in [
          'local',
          'https://',
          'https://example.org/dns-query',
          '127.0.0.1',
          'udp://1.1.1.1:5353',
          'tls://1.1.1.1',
          'tcp://[::1]',
          'dhcp://auto',
        ])
          _native.copyWith(remoteDns: dns),
      ]) {
        expect(
          _plan(setting).blocked,
          isTrue,
          reason: setting.toJson().toString(),
        );
        final compatible = _plan(
          setting.copyWith(xrayTunMode: XrayTunMode.auto),
        );
        if (['https://', 'dhcp://auto', 'local'].contains(setting.remoteDns)) {
          expect(compatible.blocked, isTrue, reason: setting.remoteDns);
        } else {
          expect(compatible.bridge, isTrue, reason: setting.remoteDns);
        }
        expect(compatible.reason, isNotEmpty);
        expect(() => _config(setting), throwsUnsupportedError);
      }
      expect(_plan(_native, pool: true).blocked, isTrue);
      expect(
        _plan(
          _native,
          rules: RoutingRule.defaultBuiltInRules(blockAds: true),
        ).native,
        isTrue,
      );
      for (final p in [
        _profile.copyWith(transport: TransportType.xhttp),
        _profile.copyWith(
          protocol: VpnProtocol.raw,
          rawConfig: '{}',
          rawCoreType: VpnCoreType.xray,
        ),
        _profile.copyWith(
          extraParams: {
            'detourChain': [{}],
          },
        ),
        for (final host in [
          'localhost',
          'test.example',
          '127.0.0.1',
          '172.29.254.2',
          '10.1.0.1',
          '192.168.10.1',
          '::1',
          '169.254.0.1',
          '224.1.2.3',
          '0.0.0.0',
          '::ffff:127.0.0.1',
          '100.64.0.1',
        ])
          _profile.copyWith(address: host),
      ]) {
        expect(_plan(_native, profile: p).blocked, isTrue);
        final autoPlan = _plan(auto, profile: p);
        if (p.protocol == VpnProtocol.raw) {
          expect(autoPlan.blocked, isTrue);
        } else {
          expect(autoPlan.bridge, isTrue);
        }
      }
    },
  );

  test('native has one TUN, loopback stats and no SOCKS, Clash or direct DNS bootstrap', () {
    final cfg = jsonDecode(_config(_native));
    final inputs = cfg['inbounds'] as List;
    expect(inputs.map((i) => i['protocol']), ['tun', 'dokodemo-door']);
    expect(inputs.first.containsKey('port'), isFalse);
    expect(inputs.last['listen'], '127.0.0.1');
    expect(inputs.last['port'], 19091);
    final tun = inputs.first['settings'];
    expect(tun['name'], 'tros-xray');
    expect(tun['gateway'], ['172.29.254.1/30']);
    expect(tun['dns'], ['172.29.254.2']);
    expect(tun['autoSystemRoutingTable'], ['0.0.0.0/0']);
    expect(tun['autoOutboundsInterface'], 'auto');
    expect(
      tun['autoSystemWfpBlockLeak'],
      containsAll(['dns', 'misconfigtun', 'allexceptlan']),
    );
    expect(cfg['dns']['servers'], ['tcp://1.1.1.1:53']);
    expect(cfg['dns']['queryStrategy'], 'UseIPv4');
    final rules = cfg['routing']['rules'] as List;
    expect(rules[1]['inboundTag'], ['dns-internal']);
    expect(rules[1]['outboundTag'], 'proxy');
    expect(rules[2]['outboundTag'], 'dns-out');
    expect(rules.last['outboundTag'], 'proxy');
    expect(
      cfg['outbounds'][0]['streamSettings']['realitySettings']['publicKey'],
      _profile.publicKey,
    );
    expect(cfg['outbounds'][0]['settings']['flow'], 'xtls-rprx-vision-udp443');
    final bridge = jsonDecode(
      _config(_native.copyWith(xrayTunMode: XrayTunMode.compatible)),
    );
    expect(bridge['inbounds'][0]['protocol'], 'socks');
    expect(bridge['outbounds'][0], cfg['outbounds'][0]);
    final strict = jsonDecode(
      _config(
        _native.copyWith(
          bypassLan: false,
          tunMtu: 1400,
          blockQuicMode: BlockQuicMode.always,
        ),
      ),
    );
    expect(strict['inbounds'][0]['settings']['mtu'], 1400);
    expect(
      strict['inbounds'][0]['settings']['autoSystemWfpBlockLeak'],
      contains('all'),
    );
    expect(
      (strict['outbounds'] as List).map((i) => i['tag']),
      isNot(contains('direct')),
    );
    expect(strict['outbounds'][0]['settings']['flow'], 'xtls-rprx-vision');
    expect(
      strict['routing']['rules'],
      contains(
        equals({
          'type': 'field',
          'network': 'udp',
          'port': '443',
          'outboundTag': 'block',
        }),
      ),
    );
  });

  test('UDP probe rejects another source, private answers, spoofed IDs, truncation and wrong questions', () {
    final query = DnsProbeService.buildARecordQuery('example.org', txId: 1234);
    final answer =
        Uint8List.fromList([
            ...query,
            192,
            12,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            25,
            0,
            4,
            1,
            1,
            1,
            1,
          ])
          ..[2] = 0x81
          ..[3] = 0x80
          ..[7] = 1;
    String? parse(
      Uint8List data, {
      String from = XrayTunPlan.dnsAddress,
      int port = 53,
    }) => XrayTunProbe.parseReply(
      query,
      Datagram(data, InternetAddress(from), port),
    );
    expect(parse(answer), '1.1.1.1');
    expect(parse(answer, from: '1.1.1.1'), isNull);
    for (final second in [18, 19, 20]) {
      final fake = Uint8List.fromList(answer)
        ..[answer.length - 4] = 198
        ..[answer.length - 3] = second;
      if (second != 20) expect(parse(fake), isNull);
      final fromBridge = XrayTunProbe.parseReply(
        query,
        Datagram(fake, InternetAddress('172.19.0.2'), 53),
        resolver: '172.19.0.2',
        allowSynthetic: true,
      );
      expect(fromBridge, '198.$second.1.1');
    }
    expect(parse(answer, port: 54), isNull);
    for (var i = 0; i < answer.length; i++) {
      expect(parse(answer.sublist(0, i)), isNull);
    }
    for (final (index, value) in [
      (0, 0xff),
      (2, 0x83),
      (3, 0x83),
      (13, 1),
      (answer.length - 4, 10),
    ]) {
      expect(parse(Uint8List.fromList(answer)..[index] = value), isNull);
    }
    expect(
      XrayTunProbe.target('https://example.org:9443/a?secret=a').toString(),
      'https://example.org:9443',
    );
    expect(XrayTunProbe.target('http://127.0.0.1').host, 'www.gstatic.com');
  });

  final rules = [
    ...RoutingRule.defaultBuiltInRules(blockAds: true),
    const RoutingRule(
      id: 'app',
      matchType: RuleMatchType.processName,
      pattern: 'Discord.exe',
      action: RoutingAction.block,
    ),
    const RoutingRule(
      id: 'direct',
      matchType: RuleMatchType.domainSuffix,
      pattern: 'private.example',
      action: RoutingAction.direct,
    ),
    const RoutingRule(
      id: 'cidr',
      matchType: RuleMatchType.ipCidr,
      pattern: '203.0.113.8',
      action: RoutingAction.block,
    ),
  ];
  final byRules = _native.copyWith(
    routingMode: RoutingMode.rule,
    splitTunnelMode: SplitTunnelMode.include,
    splitTunnelApps: [r'C:\Games\Example.exe'],
    siteSplitMode: SplitTunnelMode.exclude,
    siteSplitEntries: ['https://example.net/test', '198.51.100.0/24'],
    blockQuicMode: BlockQuicMode.always,
    ipv6Mode: Ipv6Mode.enable,
    dnsMode: DnsMode.fakeIp,
  );
  String buildPolicy(AppSettings s) => const XrayConfigBuilder()
      .build(profile: _profile, settings: s, rules: rules, controlPort: 19091)
      .configContent;

  test(
    'native rules maintain priority and real probe DNS with dual-stack FakeDNS',
    () {
      final json = jsonDecode(buildPolicy(byRules));
      final entries = json['routing']['rules'] as List;
      int index(String field, String value) => entries.indexWhere(
        (r) => r[field] is List && (r[field] as List).contains(value),
      );
      final app = index('process', 'C:/Games/Example.exe');
      expect(index('process', 'example'), -1);
      expect(index('process', 'Example'), -1);
      expect(index('process', 'Discord'), greaterThanOrEqualTo(0));
      expect(app, greaterThan(index('protocol', 'quic')));
      expect(entries[app]['outboundTag'], 'proxy');
      expect(index('domain', 'domain:example.net'), greaterThan(app));
      expect(index('ip', '198.51.100.0/24'), greaterThan(app));
      expect(entries[index('process', 'discord')]['outboundTag'], 'block');
      expect(entries[index('ip', '203.0.113.8/32')]['outboundTag'], 'block');
      expect(entries.last['outboundTag'], 'direct');
      expect(json['fakedns'], hasLength(2));
      expect(json['inbounds'][0]['settings']['autoSystemRoutingTable'], [
        '0.0.0.0/0',
        '::/0',
      ]);
      expect(
        json['dns']['servers'][0]['domains'],
        contains('full:www.gstatic.com'),
      );
      expect(json['dns']['disableFallbackIfMatch'], isTrue);
      expect(json['dns']['servers'].last, 'fakedns');
      expect(
        json['inbounds'][0]['sniffing']['destOverride'],
        contains('fakedns'),
      );
    },
  );

  testWidgets(
    'Native dialogs keep validation local and clear stale routing results',
    (t) async {
      await t.pumpWidget(
        MaterialApp(
          theme: TrosTheme.build(TrosThemePreference.paperWhite),
          home: TrosL10nScope(
            language: AppLanguage.ru,
            reduceAnimations: true,
            child: const Scaffold(body: NativeTunDialog(settings: _native)),
          ),
        ),
      );
      await t.enterText(find.byType(TextField).first, 'http://example.org');
      await t.tap(find.text('Сохранить'));
      await t.pumpAndSettle();
      expect(find.textContaining('https://example.org или'), findsOneWidget);
      expect(t.takeException(), isNull);
      var calls = 0;
      await t.pumpWidget(
        MaterialApp(
          theme: TrosTheme.build(TrosThemePreference.paperWhite),
          home: TrosL10nScope(
            language: AppLanguage.en,
            reduceAnimations: true,
            child: Scaffold(
              body: RoutePreviewDialog(
                buildPreview: () {
                  calls++;
                  return _config(_native);
                },
              ),
            ),
          ),
        ),
      );
      await t.enterText(find.byType(TextField).first, '203.0.113.1');
      expect(calls, 0);
      await t.tap(find.text('Check'));
      await t.pumpAndSettle();
      expect(calls, 1);
      expect(find.textContaining('Through the server'), findsOneWidget);
      await t.enterText(find.byType(TextField).first, '127.0.0.1');
      await t.pump();
      expect(find.textContaining('Through the server'), findsNothing);
      expect(t.takeException(), isNull);
    },
  );

  test('Native only inspects traffic required by effective rules and preserves Vision', () {
    for (final (mode, quic, expected) in [
      (DnsMode.remote, BlockQuicMode.never, null),
      (DnsMode.fakeIp, BlockQuicMode.never, true),
      (DnsMode.fakeIp, BlockQuicMode.always, false),
      (DnsMode.remote, BlockQuicMode.always, false),
    ]) {
      final cfg = jsonDecode(
        _config(
          _native.copyWith(
            dnsMode: mode,
            blockQuicMode: quic,
            muxEnabled: true,
          ),
        ),
      );
      final sniff = cfg['inbounds'].first['sniffing'];
      if (expected == null) {
        expect(sniff, isNull);
      } else {
        expect(sniff['metadataOnly'] == true, expected);
        expect((sniff['destOverride'] as List).contains('quic'), !expected);
        expect(sniff['routeOnly'], mode != DnsMode.fakeIp);
      }
      final out = cfg['outbounds'].first['settings'];
      expect(out['multiplex'], isNull);
      expect(
        out['flow'],
        quic == BlockQuicMode.always
            ? 'xtls-rprx-vision'
            : 'xtls-rprx-vision-udp443',
      );
    }
  });

  const advanced = NativeTunOptions(
    backupDns: 'tcp://9.9.9.9',
    timeoutMs: 1200,
    parallelDns: true,
    realDomains: ['voice.example'],
    pins: {'node.example': '203.0.113.32'},
  );
  final proxySettings = byRules.copyWith(
    nativeTun: advanced,
    remoteDns: '1.1.1.1',
    keepLocalProxyInTun: true,
    requireLocalProxyAuth: true,
    proxyPassword: 'local-fixture',
    mixedPort: 19095,
  );
  final pinned = _profile.copyWith(address: 'node.example', sni: '');
  final chain = ChainContext(
    entryHop: _profile.copyWith(id: 'entry', address: '203.0.113.19'),
    exitHop: _profile.copyWith(id: 'exit', address: '203.0.113.20'),
  );
  final chained = _native.copyWith(
    chainEntryMode: ChainHopMode.profile,
    chainEntryProfileId: 'entry',
    chainExitMode: ChainHopMode.profile,
    chainExitProfileId: 'exit',
  );
  String buildExtra(ServerProfile profile, {ChainContext? hops}) =>
      const XrayConfigBuilder()
          .build(
            profile: profile,
            settings: hops == null ? proxySettings : chained,
            rules: const [],
            chain: hops,
            controlPort: 19091,
          )
          .configContent;

  test('Native DNS failover, pins and loopback ports survive serialization without bootstrap', () {
    final s = AppSettings.fromJson(
      jsonDecode(jsonEncode(proxySettings.toJson())),
    );
    expect(s.nativeTun.toJson(), advanced.toJson());
    final config = jsonDecode(buildExtra(pinned));
    final upstreams = config['dns']['servers'] as List;
    expect(config['dns']['enableParallelQuery'], true);
    expect(upstreams.last, 'fakedns');
    expect(upstreams.length, 3);
    for (final item in upstreams.take(2)) {
      expect(item['timeoutMs'], 1200);
      expect(
        item['domains'],
        containsAll(['domain:voice.example', 'full:www.cloudflare.com']),
      );
      expect(item['skipFallback'], true);
      expect(item['address'], isNot(contains('local')));
    }
    final out = config['outbounds'].first;
    expect(out['settings']['address'], '203.0.113.32');
    expect(
      out['streamSettings']['realitySettings']['serverName'],
      'node.example',
    );
    final inputs = config['inbounds'] as List;
    expect(inputs.map((i) => i['tag']), [
      'tun-in',
      'socks-in',
      'http-in',
      'api-in',
    ]);
    expect(inputs[1]['port'], 19095);
    expect(inputs[2]['port'], 19096);
    expect(
      inputs[1]['settings']['accounts'],
      inputs[2]['settings']['accounts'],
    );
    expect(inputs.skip(1).every((i) => i['listen'] == '127.0.0.1'), true);
    for (final bad in [
      const NativeTunOptions(backupDns: 'udp://1.1.1.1:53'),
      const NativeTunOptions(backupDns: 'local'),
      const NativeTunOptions(backupDns: 'http://8.8.8.8'),
      const NativeTunOptions(timeoutMs: 499),
      const NativeTunOptions(timeoutMs: 5001),
      const NativeTunOptions(parallelDns: true),
      const NativeTunOptions(pins: {'node.example': '127.0.0.1'}),
      const NativeTunOptions(backupProbe: 'https://me:password@example.org'),
      const NativeTunOptions(realDomains: ['*.example.org']),
    ]) {
      expect(
        _plan(s.copyWith(nativeTun: bad)).blocked,
        true,
        reason: bad.toJson().toString(),
      );
    }
    expect(
      _plan(s, profile: pinned.copyWith(transport: TransportType.grpc)).blocked,
      true,
    );
    expect(
      _plan(
        s,
        profile: pinned.copyWith(
          transport: TransportType.xhttp,
          flow: '',
          extraParams: {
            'xhttpExtra': {'downloadSettings': {}},
          },
        ),
      ).blocked,
      true,
    );
    expect(
      () => buildPolicy(s.copyWith(mixedPort: 19090)),
      throwsUnsupportedError,
    );
  });

  test(
    'Native chains keep all hops, reject loops, WARP and incomplete requests',
    () {
      final config = jsonDecode(buildExtra(_profile, hops: chain));
      final out = {for (final e in config['outbounds']) e['tag']: e};
      expect(
        out['chain-exit']['streamSettings']['sockopt']['dialerProxy'],
        'proxy',
      );
      expect(
        out['proxy']['streamSettings']['sockopt']['dialerProxy'],
        'chain-entry',
      );
      expect(config['routing']['rules'].last['outboundTag'], 'chain-exit');
      for (final bad in [
        const ChainContext(),
        ChainContext(entryHop: chain.entryHop),
        ChainContext(entryHop: chain.entryHop, exitHop: _profile),
        ChainContext(
          entryHop: chain.entryHop,
          exitHop: chain.entryHop!.copyWith(id: 'exit'),
        ),
        ChainContext(
          entryHop: chain.entryHop,
          exitHop: chain.exitHop!.copyWith(id: 'stale'),
        ),
      ]) {
        expect(XrayTunPlan.supportsChain(_profile, chained, bad), false);
      }
      expect(
        XrayTunPlan.supportsChain(
          _profile,
          chained.copyWith(chainExitMode: ChainHopMode.warp),
          chain,
        ),
        false,
      );
      expect(
        XrayTunPlan.supportsChain(
          _profile,
          chained.copyWith(routingMode: RoutingMode.strict),
          chain,
        ),
        false,
      );
    },
  );

  test('Native snapshot selects only compatible measured nodes and honours manual choices', () {
    final settings = _native.copyWith(
      autoSelectManualOverride: false,
      autoSelectGoal: AutoSelectGoal.fastest,
    );
    final pool = AutoSelectPoolResolver.resolve(
      anchorProfile: _profile,
      allProfiles: [
        _profile.copyWith(latencyMs: 45),
        _profile.copyWith(
          id: 'bad',
          address: 'unresolved.example',
          latencyMs: 1,
        ),
        _profile.copyWith(id: 'best', address: '203.0.113.87', latencyMs: 12),
      ],
      settings: settings,
      installedCores: const {VpnCoreType.xray},
    );
    expect(
      AutoSelectPoolResolver.nativeInitial(_profile, settings, pool)?.id,
      'best',
    );
    expect(
      AutoSelectPoolResolver.nativeInitial(_profile, _native, pool),
      isNull,
    );
    expect(
      AutoSelectPoolResolver.nativeInitial(
        _profile,
        settings.copyWith(routingMode: RoutingMode.strict),
        pool,
      ),
      isNull,
    );
  });

  test('Route preview honors order, paths, DNS, IPv4 and IPv6, never guesses unknown matches', () {
    final config = buildPolicy(
      byRules.copyWith(splitTunnelApps: [r'C:\Games\Example.exe', 'C:/Apps/']),
    );
    XrayRoutePreview? preview(
      String target, {
      String app = 'Other.exe',
      String protocol = 'tcp',
      int port = 443,
      String ip = '',
    }) => XrayRoutePreview.evaluate(
      config,
      destination: target,
      application: app,
      protocol: protocol,
      port: port,
      address: ip,
    );
    expect(
      preview('192.0.2.1', app: r'C:\Games\Example.exe')!.outbound,
      'proxy',
    );
    expect(
      preview('192.0.2.1', app: 'D:/Games/Example.exe')!.outbound,
      'direct',
    );
    expect(
      preview('192.0.2.1', app: 'C:/Apps/Sub/Client.exe')!.outbound,
      'proxy',
    );
    expect(
      preview(
        '192.0.2.1',
        app: 'D:/Games/Example.exe',
        protocol: 'quic',
      )!.outbound,
      'block',
    );
    expect(
      preview('203.0.113.8', app: 'C:/Apps2/Other.exe')!.outbound,
      'block',
    );
    expect(preview('example.net', app: 'D:/Other.exe')!.outbound, 'direct');
    expect(preview('192.0.2.1', app: '')!.unknown, 'process');
    expect(
      preview('192.0.2.1', protocol: 'udp', port: 53)!.outbound,
      'dns-out',
    );
    expect(preview('192.0.2.1', port: 65536), isNull);
    expect(preview('https://example.net'), isNull);
    final v6 = buildPolicy(
      byRules.copyWith(
        splitTunnelMode: SplitTunnelMode.disabled,
        siteSplitMode: SplitTunnelMode.include,
        siteSplitEntries: ['2001:db8:40::/42'],
      ),
    );
    expect(
      XrayRoutePreview.evaluate(
        v6,
        destination: '2001:db8:40::7',
        protocol: 'tcp',
        port: 80,
      )!.outbound,
      'proxy',
    );
    expect(
      XrayRoutePreview.evaluate(
        v6,
        destination: 'example.org',
        protocol: 'tcp',
        port: 80,
      )!.unknown,
      'ip',
    );
    for (final invalid in [
      'C:/Apps/../Other.exe',
      'C:/Apps/*.exe',
      'Apps/Other.exe',
      'C:/',
    ]) {
      expect(RoutingRule.processPattern(invalid), isEmpty);
    }
  });

  test('strict privacy suspends even malformed built-in direct exceptions and survives restart', () {
    final strict = byRules.copyWith(
      routingMode: RoutingMode.strict,
      connectionMode: ConnectionMode.systemProxy,
      killSwitch: false,
      killSwitchAllowLan: true,
      killSwitchFirewallBlock: false,
      lanSharingEnabled: true,
      directPortEnabled: true,
    );
    final restored = AppSettings.fromJson(strict.toJson());
    expect(restored.killSwitch && restored.killSwitchFirewallBlock, isTrue);
    expect(restored.killSwitchAllowLan, isFalse);
    expect(restored.siteSplitEntries, byRules.siteSplitEntries);
    final config = buildPolicy(restored);
    for (final needle in [
      '"direct"',
      'freedom',
      'microsoft.com',
      'domain:ru',
      'private.example',
      'domain:example.net',
      'localhost',
      '+local',
      'fakedns',
      'allexceptlan',
    ]) {
      expect(config, isNot(contains(needle)), reason: needle);
    }
    expect(config, contains('doubleclick.net'));
    expect(config, contains('203.0.113.8/32'));
    expect(jsonDecode(config)['routing']['rules'].last['outboundTag'], 'proxy');
    expect(
      _plan(strict.copyWith(xrayTunMode: XrayTunMode.auto), pool: true).blocked,
      isTrue,
    );
    expect(_plan(strict.copyWith(remoteDns: 'local')).blocked, isTrue);
    expect(_plan(strict.copyWith(ipv6Mode: Ipv6Mode.ipv6Only)).blocked, isTrue);
    expect(_plan(byRules.copyWith(resolveDestination: true)).blocked, isTrue);
    expect(
      _plan(
        byRules,
        rules: [
          const RoutingRule(
            id: 'no',
            matchType: RuleMatchType.ipCidr,
            pattern: '10.0.0.0/33',
            action: RoutingAction.direct,
          ),
        ],
      ).blocked,
      isTrue,
    );
  });

  test(
    'All traffic keeps the same blocks across both TUN engines and the bridge',
    () {
      final s = byRules.copyWith(
        routingMode: RoutingMode.global,
        dnsMode: DnsMode.remote,
      );
      final sing = const SingBoxConfigBuilder()
          .build(
            profile: _profile,
            settings: s,
            rules: rules,
            controlPort: 19091,
          )
          .configContent;
      String bridge(AppSettings settings) => SingBoxTunPreCoreBuilder.build(
        xraySocksPort: 19092,
        preCoreControlPort: 19093,
        settings: settings,
        rules: rules,
        ruleSets: const RuleSetPaths(),
      );
      final compatible = bridge(s);
      final clash = const MihomoConfigBuilder()
          .build(
            profile: _profile,
            settings: s,
            rules: rules,
            controlPort: 19091,
          )
          .configContent;
      for (final config in [sing, compatible]) {
        final json = jsonDecode(config);
        expect(json['route']['final'], config == sing ? 'proxy' : 'xray-socks');
        expect(json['dns']['final'], 'dns_remote');
        expect(config.contains('xray.exe'), config == compatible);
        expect(config, isNot(contains('mihomo.exe')));
      }
      expect(clash, contains('MATCH,PROXY'));
      expect(clash, isNot(contains('      - DIRECT')));
      expect(clash, isNot(contains('xray.exe')));
      final native = buildPolicy(s);
      for (final config in [
        native,
        buildPolicy(byRules.copyWith(routingMode: RoutingMode.global)),
      ]) {
        expect(config, isNot(contains('domain:ru')));
        expect(config, contains('192.168.0.0/16'));
        final parsed = jsonDecode(config);
        expect(parsed['routing']['rules'].last['outboundTag'], 'proxy');
        final outputs = (parsed['outbounds'] as List).map((out) => out['tag']);
        expect(outputs, contains('block'));
        for (final rule in parsed['routing']['rules']) {
          if (rule['outboundTag'] != 'api') {
            expect(outputs, contains(rule['outboundTag']));
          }
        }
      }
      for (final config in [
        sing,
        compatible,
        clash.split('rules:\n').last,
        native,
      ]) {
        for (final excluded in [
          'microsoft.com',
          'private.example',
          'example.net',
          '198.51.100.0',
          'example.exe',
        ]) {
          expect(config.toLowerCase(), isNot(contains(excluded)));
        }
        for (final block in [
          config == native ? '"discord"' : 'discord.exe',
          '203.0.113.8',
          'doubleclick.net',
        ]) {
          expect(config.toLowerCase(), contains(block));
        }
      }
      expect(
        () => bridge(s.copyWith(routingMode: RoutingMode.strict)),
        throwsUnsupportedError,
      );
    },
  );

  test('driver and DNS incompatibilities are reported before attempting to connect', () {
    String? reason(
      VpnCoreType core,
      AppSettings settings, {
      Map<String, dynamic> extra = const {},
    }) => XrayTunPlan.resolve(
      core: core,
      profile: core == VpnCoreType.amneziaWg
          ? _profile.copyWith(
              protocol: VpnProtocol.amneziaWg,
              extraParams: extra,
            )
          : _profile,
      settings: settings,
      rules: const [],
      hasChainOrPool: false,
      nativeInstalled: true,
    ).reason;
    for (final core in [
      VpnCoreType.singBox,
      VpnCoreType.xray,
      VpnCoreType.mihomo,
    ]) {
      for (final dns in ['local', 'dhcp://auto', 'https://']) {
        expect(reason(core, _native.copyWith(remoteDns: dns)), isNotNull);
      }
    }
    const driver = VpnCoreType.amneziaWg;
    final s = _native.copyWith(remoteDns: '1.1.1.1');
    expect(reason(driver, s), isNull);
    expect(
      reason(driver, s, extra: {'allowedIps': '10.0.0.0/8'}),
      contains('AllowedIPs'),
    );
    expect(
      reason(
        driver,
        s.copyWith(ipv6Mode: Ipv6Mode.enable),
        extra: {'allowedIps': '0.0.0.0/0'},
      ),
      contains('AllowedIPs'),
    );
    expect(
      reason(driver, s.copyWith(remoteDns: 'https://1.1.1.1/dns-query')),
      isNotNull,
    );
    expect(reason(driver, s.copyWith(dnsMode: DnsMode.fakeIp)), isNotNull);
    expect(reason(driver, s.copyWith(lanSharingEnabled: true)), isNotNull);
  });

  // Optional syntax check only. Never starts the driver, server or a real tunnel.
  final binary = Platform.environment['TROS_TEST_XRAY_EXE'];
  test(
    'official Xray validates all native DNS variants with run -test',
    () async {
      final dir = await Directory.systemTemp.createTemp('tros-xray-validate-');
      addTearDown(() => dir.delete(recursive: true));
      final file = File(p.join(dir.path, 'candidate.json'));
      for (final extra in [
        buildExtra(pinned),
        buildExtra(
          pinned.copyWith(
            flow: '',
            transport: TransportType.grpc,
            serviceName: 'test',
          ),
        ),
        buildExtra(
          pinned.copyWith(
            flow: '',
            transport: TransportType.xhttp,
            path: '/test',
          ),
        ),
        buildExtra(_profile, hops: chain),
        _config(_native.copyWith(dnsMode: DnsMode.fakeIp)),
      ]) {
        await file.writeAsString(extra);
        final result = await Process.run(binary!, [
          'run',
          '-test',
          '-c',
          file.path,
        ], workingDirectory: dir.path).timeout(const Duration(seconds: 10));
        expect(
          result.exitCode,
          0,
          reason: '${result.stderr}\n${result.stdout}',
        );
      }
      for (final settings in [
        byRules,
        byRules.copyWith(routingMode: RoutingMode.strict),
        byRules.copyWith(dnsMode: DnsMode.remote, resolveDestination: true),
        byRules.copyWith(ipv6Mode: Ipv6Mode.disable),
      ]) {
        await file.writeAsString(buildPolicy(settings));
        final result = await Process.run(binary!, [
          'run',
          '-test',
          '-c',
          file.path,
        ], workingDirectory: dir.path).timeout(const Duration(seconds: 10));
        expect(
          result.exitCode,
          0,
          reason: '${result.stderr}\n${result.stdout}',
        );
      }
      for (final dns in [
        'tcp://1.1.1.1',
        'https://1.1.1.1/dns-query',
        '9.9.9.9',
      ]) {
        for (final lan in [true, false]) {
          await file.writeAsString(
            _config(
              _native.copyWith(
                remoteDns: dns,
                bypassLan: lan,
                blockQuicMode: lan ? BlockQuicMode.never : BlockQuicMode.always,
              ),
            ),
          );
          final result = await Process.run(binary!, [
            'run',
            '-test',
            '-c',
            file.path,
          ], workingDirectory: dir.path).timeout(const Duration(seconds: 10));
          expect(
            result.exitCode,
            0,
            reason: '${result.stderr}\n${result.stdout}',
          );
        }
      }
    },
    skip: binary == null,
  );

  for (final (name, version) in [
    ('TROS_TEST_XRAY_EXE', _banner),
    ('TROS_TEST_XRAY_LEGACY', 'Xray 26.11.9'),
  ]) {
    final path = Platform.environment[name];
    test('Xray $version accepts compatible and local proxy sessions', () async {
      final dir = await Directory.systemTemp.createTemp('tros-xray-compat-');
      addTearDown(() => dir.delete(recursive: true));
      final file = File(p.join(dir.path, 'candidate.json'));
      for (final mode in ConnectionMode.values) {
        final settings = _native.copyWith(
          xrayTunMode: XrayTunMode.compatible,
          connectionMode: mode,
        );
        await file.writeAsString(_config(settings, version: version));
        final result = await Process.run(path!, [
          'run',
          '-test',
          '-c',
          file.path,
        ], workingDirectory: dir.path).timeout(const Duration(seconds: 10));
        expect(
          result.exitCode,
          0,
          reason: '${result.stderr}\n${result.stdout}',
        );
      }
    }, skip: path == null);
  }
  // Upgrading Xray to run native TUN must not break existing protocols.
  test('modern Xray accepts the other generated proxy outbounds', () async {
    final dir = await Directory.systemTemp.createTemp('tros-xray-proxy-');
    addTearDown(() => dir.delete(recursive: true));
    final file = File(p.join(dir.path, 'candidate.json'));
    final failures = <String>[];
    for (final protocol in [
      VpnProtocol.vless,
      VpnProtocol.vmess,
      VpnProtocol.trojan,
      VpnProtocol.shadowsocks,
      VpnProtocol.http,
      VpnProtocol.socks,
    ]) {
      final config = const XrayConfigBuilder(versionText: _banner).build(
        settings: const AppSettings(muxEnabled: true),
        profile: _profile.copyWith(
          protocol: protocol,
          flow: '',
          encryption: protocol == VpnProtocol.vmess ? 'auto' : 'none',
          security: switch (protocol) {
            VpnProtocol.vless ||
            VpnProtocol.vmess ||
            VpnProtocol.trojan => SecurityType.tls,
            _ => SecurityType.none,
          },
          address: protocol == VpnProtocol.socks || protocol == VpnProtocol.http
              ? '127.0.0.1'
              : _profile.address,
          ssMethod: 'aes-256-gcm',
          extraParams: {'username': 'fixture'},
        ),
        rules: const [],
        controlPort: 19091,
      );
      await file.writeAsString(config.configContent);
      final result = await Process.run(binary!, [
        'run',
        '-test',
        '-c',
        file.path,
      ], workingDirectory: dir.path).timeout(const Duration(seconds: 10));
      if (result.exitCode != 0) {
        failures.add('$protocol ${result.stderr}\n${result.stdout}');
      }
    }
    expect(failures, isEmpty);
  }, skip: binary == null);
  _lifecycleTests();
}

class _Runner extends WindowsCoreRunner {
  bool valid = true;
  bool timeout = false;
  final checkedPorts = <int>{};
  int? busyPort;
  Future<bool> isPortFree(int port) async {
    checkedPorts.add(port);
    return busyPort != port;
  }

  String banner = _banner;
  final validated = <VpnCoreType>[];
  @override
  Future<String?> queryVersion({
    required VpnCoreType coreType,
    required String binaryPath,
  }) async => banner;

  @override
  Future<CoreValidationResult> validateConfig({
    required CoreRuntimePaths paths,
    required String configFilePath,
  }) async {
    validated.add(paths.coreType);
    if (timeout) throw TimeoutException('validation');
    return CoreValidationResult(
      valid: valid,
      output: valid ? '' : 'bad candidate',
    );
  }

  @override
  Future<CoreStartResult> start({required CoreRuntimePaths paths}) =>
      throw StateError('user-space process launch forbidden');
}

class _Stats extends CoreTelemetryClient {
  VpnCoreType? started;
  TelemetryCallback? sample;
  int? port;
  @override
  Future<void> start({
    required VpnCoreType coreType,
    required int controlPort,
    String? clashApiSecret,
    Set<String>? xrayOutboundTags,
    WindowsServiceClient? serviceClient,
    required TelemetryCallback onSample,
    ConnectionsCallback? onConnections,
  }) async {
    started = coreType;
    sample = onSample;
    port = controlPort;
  }

  @override
  Future<bool> closeAllClashConnections(int controlPort, {String? secret}) =>
      throw StateError('unexpected Clash call');
}

class _Service extends WindowsServiceClient {
  _Service() : super(port: 0);
  int starts = 0, stops = 0;
  bool running = false, badReply = false, ks = false;
  bool lostReply = false;
  bool protected = false, strict = false, loseProof = false;
  bool unreachable = false;
  String session = '', token = '';
  String? requestedStop;
  int guardedStops = 0;
  int pid = 42;
  String version = '1.6.1';
  int epoch = 0;
  String recoverableSession = '';
  int? control;
  String? preCore;
  String? tunName;
  int? prePort;
  TrosServiceStatus get status => TrosServiceStatus(
    reachable: true,
    elevated: true,
    version: version,
    networkEpoch: epoch,
    recoverableSession: recoverableSession,
    running: running,
    killSwitch: ks,
    killSwitchBackend: ks ? 'wfp' : '',
    killSwitchFilters: ks ? 11 : 0,
    protectionVerified: running && protected && !loseProof,
    strictPrivacy: running && strict,
    nativeXrayTun: running && preCore == null && !badReply,
    nativeSession: running ? session : '',
    runToken: running ? token : '',
    coreType: running ? 'xray' : '',
    pids: running ? [pid, if (preCore != null) pid + 1] : const [],
  );
  @override
  Future<TrosServiceStatus> checkHealth() async =>
      unreachable ? const TrosServiceStatus() : status;
  @override
  Future<ServicePollResult> pollLogsAndStatus(int seq) async =>
      ServicePollResult(logs: const [], status: status);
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
    String? nativeSession,
    String? runToken,
    bool strictPrivacy = false,
    bool requireKillSwitch = false,
    String? awgTunnelName,
    String? awgConfigPath,
  }) async {
    ++starts;
    if (coreType != 'xray' || running) {
      throw StateError('unexpected core/overlap');
    }
    protected = requireKillSwitch;
    strict = strictPrivacy;
    control = readyPort;
    preCore = preCoreBinary;
    tunName = tunInterface;
    prePort = preCoreReadyPort;
    running = true;
    session = nativeSession ?? '';
    token = runToken ?? '';
    if (lostReply) throw TimeoutException('response lost');
    return status;
  }

  @override
  Future<TrosServiceStatus> stopNativeXray(String id, int? expectedPid) async {
    guardedStops++;
    if (unreachable) throw TimeoutException('service offline');
    if (session != id || (expectedPid != null && expectedPid != pid)) {
      return status;
    }
    return stopCore();
  }

  @override
  Future<TrosServiceStatus> stopCore({String? runToken}) async {
    requestedStop = runToken;
    if (runToken != null && runToken != token) return status;
    running = false;
    ++stops;
    return status;
  }
}

class _Harness extends CoreOrchestrator {
  _Harness(
    this.dir,
    _Service service,
    _Runner runner,
    _Stats stats,
    Future<void> Function(String) probe,
    List<VpnRuntimeState> changes, {
    Duration interval = const Duration(milliseconds: 25),
  }) : super(
         onStateChanged: changes.add,
         onLog: (_) {},
         serviceClient: service,
         runner: runner,
         telemetry: stats,
         tunProbe: (url, _) => probe(url),
         strictProbeInterval: interval,
         recoveryDelays: const [
           Duration(milliseconds: 100),
           Duration(milliseconds: 20),
           Duration(milliseconds: 20),
         ],
         isPortFree: runner.isPortFree,
         enableSystemProxy: false,
         customCoresDir: dir.path,
         customRuntimeRootDir: dir.path,
         customRuleSetsDir: dir.path,
         winTunSettleDelay: Duration.zero,
       );
  final Directory dir;
  bool includeSing = false;
  @override
  Future<List<CoreBinaryStatus>> detectBinaries({
    bool forceRefresh = false,
  }) async => [
    for (final b in [_xray, if (includeSing) _sing])
      CoreBinaryStatus(
        coreType: b.coreType,
        expectedFileName: b.expectedFileName,
        resolvedPath: p.join(dir.path, b.expectedFileName),
        versionText: b.versionText,
      ),
  ];
  Future<void> run([AppSettings s = _native]) =>
      connect(profile: _profile, settings: s, rules: const []);
}

void _lifecycleTests() {
  group('isolated orchestrator', () {
    late Directory temp;
    late _Harness engine;
    late _Runner runner;
    late _Service service;
    late _Stats stats;
    late List<VpnRuntimeState> changes;
    late Future<void> Function() verify;
    late List<String> probed;
    setUp(() async {
      temp = await Directory.systemTemp.createTemp('tros-tun-simulation-');
      for (final file in ['xray.exe', 'wintun.dll']) {
        await File(p.join(temp.path, file)).create();
      }
      runner = _Runner();
      service = _Service();
      stats = _Stats();
      changes = [];
      verify = () async {};
      probed = [];
      engine = _Harness(temp, service, runner, stats, (target) {
        probed.add(target);
        return verify();
      }, changes);
    });
    tearDown(() async {
      await engine.dispose();
      await temp.delete(recursive: true);
    });

    test(
      'strict privacy requires WFP proof twice and denies silent fallback',
      () async {
        final strict = _native.copyWith(routingMode: RoutingMode.strict);
        engine.includeSing = true;
        await engine.run(strict);
        expect(service.starts, 0);
        expect(engine.state.phase, VpnPhase.error);
        service.ks = true;
        verify = () async {
          service.loseProof = true;
        };
        await engine.run(strict);
        expect(service.starts, 1);
        expect(service.guardedStops, 1);
        expect(service.running, isFalse);
        expect(service.ks, isTrue);
        expect(changes.any((s) => s.phase == VpnPhase.connected), isFalse);
      },
    );

    test('a legacy global proxy preference cannot claim all traffic', () async {
      for (final mode in [ConnectionMode.manual, ConnectionMode.systemProxy]) {
        await engine.run(_native.copyWith(connectionMode: mode));
        expect(engine.state.phase, VpnPhase.error);
        expect(engine.state.errorMessage, contains('TUN'));
        expect(service.starts, 0);
      }
    });

    test(
      'loss of WFP proof after a successful probe releases only our session',
      () async {
        service.ks = true;
        await engine.run(
          _native.copyWith(
            routingMode: RoutingMode.strict,
            dnsMode: DnsMode.fakeIp,
          ),
        );
        expect(engine.state.phase, VpnPhase.connected);
        expect(engine.state.activeDnsMode, DnsMode.remote);
        expect(engine.state.activeRoutingMode, RoutingMode.strict);
        service.loseProof = true;
        for (int i = 0; i < 80 && engine.state.phase.isActive; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        expect(engine.state.phase, VpnPhase.error);
        expect(engine.state.errorMessage, contains('Kill Switch'));
        expect(engine.state.activeDnsMode, isNull);
        expect(service.guardedStops, 1);
        expect(service.running, isFalse);
        expect(service.ks, isTrue);
      },
    );

    test(
      'an unresponsive remote is stopped after two failures with WFP retained',
      () async {
        service.ks = true;
        var probes = 0;
        verify = () async {
          if (++probes > 1) throw const SocketException('DNS unavailable');
        };
        await engine.run(
          _native.copyWith(
            routingMode: RoutingMode.strict,
            nativeTun: const NativeTunOptions(recovery: false, backupProbe: ''),
          ),
        );
        expect(engine.state.phase, VpnPhase.connected);
        expect(service.strict, isTrue);
        expect(service.preCore, isNull);
        for (
          var i = 0;
          i < 80 && engine.state.phase == VpnPhase.connected;
          i++
        ) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect(probes, 3);
        expect(service.starts, 1);
        expect(service.guardedStops, 1);
        expect(service.ks, isTrue);
        expect(engine.state.phase, VpnPhase.error);
      },
    );

    Future<void> waitFor(bool Function() condition) async {
      final clock = Stopwatch()..start();
      while (!condition() && clock.elapsed < const Duration(seconds: 4)) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      expect(condition(), true, reason: changes.map((s) => s.phase).join(', '));
    }

    test('network events trigger a bound check without restarting a healthy tunnel', () async {
      await engine.dispose();
      runner = _Runner();
      stats = _Stats();
      service = _Service();
      engine = _Harness(
        temp,
        service,
        runner,
        stats,
        (target) async {
          probed.add(target);
        },
        changes,
        interval: const Duration(minutes: 10),
      );
      service.version = '1.7.0';
      await engine.run();
      final session = service.session;
      service.epoch += 10;
      await waitFor(() => probed.length == 2);
      expect(service.session, session);
      expect(service.starts, 1);
      expect(service.stops, 0);
      expect(engine.state.phase, VpnPhase.connected);
    });

    test('service-reported core exit rechecks ownership then recovers without a bridge', () async {
      service.ks = true;
      await engine.run(_native.copyWith(routingMode: RoutingMode.strict));
      service.recoverableSession = service.session;
      service.running = false;
      await waitFor(
        () => service.starts == 2 && engine.state.phase == VpnPhase.connected,
      );
      expect(service.strict && service.ks && service.protected, true);
      expect(service.preCore, isNull);
      expect(service.guardedStops, 1);
    });

    test(
      'backup TLS is lazy and succeeds independently of the primary target',
      () async {
        var calls = 0;
        verify = () async {
          if (++calls == 1) throw const SocketException('primary unavailable');
        };
        await engine.run(
          _native.copyWith(nativeTun: const NativeTunOptions(recovery: false)),
        );
        expect(engine.state.phase, VpnPhase.connected);
        expect(calls, 2);
        expect(probed, [
          _native.connectionTestUrl,
          const NativeTunOptions().backupProbe,
        ]);
        await engine.disconnect();
        calls = 0;
        verify = () async {
          calls++;
        };
        await engine.run();
        expect(calls, 1);
      },
    );

    test(
      'an idle or restarted service is not proof of our core crashing',
      () async {
        await engine.run();
        service.recoverableSession = 'other';
        service.running = false;
        await waitFor(() => engine.state.phase == VpnPhase.error);
        expect(service.starts, 1);
        expect(changes.any((s) => s.phase == VpnPhase.recovering), isFalse);
      },
    );

    test(
      'briefly successful probes cannot cause endless recovery cycles',
      () async {
        final seen = <String>{};
        verify = () async {
          if (!seen.add(service.session)) {
            throw const SocketException('flapping');
          }
        };
        await engine.run(
          _native.copyWith(nativeTun: const NativeTunOptions(backupProbe: '')),
        );
        await waitFor(() => engine.state.phase == VpnPhase.error);
        expect(service.starts, 4);
        expect(service.running, isFalse);
        verify = () async {};
        await engine.run();
        expect(engine.state.phase, VpnPhase.connected);
        expect(service.starts, 5);
      },
    );

    test('recovery reuses the same server and TUN and checks fresh WFP before Connected', () async {
      service.ks = true;
      var count = 0;
      verify = () async {
        if ([2, 3, 4].contains(++count)) throw const SocketException('offline');
      };
      await engine.run(
        _native.copyWith(
          routingMode: RoutingMode.strict,
          nativeTun: const NativeTunOptions(backupProbe: ''),
        ),
      );
      final old = service.session;
      await waitFor(
        () => service.starts == 3 && engine.state.phase == VpnPhase.connected,
      );
      expect(service.preCore, isNull);
      expect(service.guardedStops, 2);
      expect(service.session, isNot(old));
      expect(service.strict && service.ks && service.protected, true);
      expect(engine.state.activeProfileId, _profile.id);
      expect(changes.any((s) => s.phase == VpnPhase.recovering), true);
      expect(changes.any((s) => s.phase == VpnPhase.error), false);
    });

    for (final scenario in [
      'cancel',
      'lost filters',
      'foreign session',
      'persistent failure',
    ]) {
      test(
        'recovery stops on $scenario without killing another session',
        () async {
          service.ks = true;
          await engine.run(
            _native.copyWith(
              routingMode: RoutingMode.strict,
              nativeTun: const NativeTunOptions(backupProbe: ''),
            ),
          );
          verify = () async => throw const SocketException('temporary outage');
          await waitFor(
            () => engine.state.phase == VpnPhase.recovering && !service.running,
          );
          if (scenario == 'cancel') {
            await engine.disconnect();
            await Future<void>.delayed(const Duration(milliseconds: 140));
            expect(engine.state.phase, VpnPhase.disconnected);
          } else {
            if (scenario == 'lost filters') service.ks = false;
            if (scenario == 'foreign session') {
              service.session = 'another-run';
              service.running = true;
            }
            await waitFor(() => engine.state.phase == VpnPhase.error);
          }
          expect(service.starts, scenario == 'persistent failure' ? 4 : 1);
          expect(service.running, scenario == 'foreign session');
          expect(service.guardedStops, service.starts);
          expect(service.preCore, isNull);
        },
      );
    }

    test('native proxy ports are validated together and gated by service capability', () async {
      final s = _native.copyWith(
        keepLocalProxyInTun: true,
        mixedPort: 19077,
        requireLocalProxyAuth: true,
      );
      await engine.run(s);
      expect(service.starts, 0);
      service.version = '1.7.0';
      await engine.run(s);
      expect(engine.state.phase, VpnPhase.connected);
      expect(runner.checkedPorts, containsAll([19077, 19078, service.control]));
      expect(engine.activeProbeContext!.socksProxyPort, 19077);
      expect(engine.activeProbeContext!.httpProxyPort, 19078);
      expect(service.preCore, isNull);
    });

    test('native protected server switch keeps WFP and invalid candidate keeps old session', () async {
      service.ks = true;
      final strict = _native.copyWith(routingMode: RoutingMode.strict);
      await engine.run(strict);
      expect(engine.state.phase, VpnPhase.connected);
      final before = service.session;
      await engine.run(strict.copyWith(globalCore: VpnCoreType.singBox));
      expect(engine.state.phase, VpnPhase.connected);
      expect(service.session, before);
      expect(service.stops, 0);
      await engine.connect(
        profile: _profile.copyWith(address: '192.0.2.100'),
        settings: strict,
        rules: const [],
      );
      expect(service.session, isNot(before));
      expect(service.ks, isTrue);
      expect(service.protected, isTrue);
      expect(service.strict, isTrue);
      expect(service.starts, 2);
    });

    test('without sing-box only StatsService is opened and handshake gates Connected', () async {
      final probeStarted = Completer<void>();
      final ready = Completer<void>();
      verify = () {
        probeStarted.complete();
        return ready.future;
      };
      final connected = engine.run();
      await probeStarted.future.timeout(const Duration(seconds: 3));
      expect(engine.state.phase, VpnPhase.connecting);
      expect(stats.started, isNull);
      expect(service.preCore, isNull);
      expect(service.prePort, 0);
      expect(service.tunName, 'tros-xray');
      expect(runner.checkedPorts, {service.control});
      expect(runner.validated, [VpnCoreType.xray]);
      final file = File(engine.state.activeConfigPath!);
      final cfg = jsonDecode(await file.readAsString());
      expect(cfg['inbounds'].last['port'], service.control);
      expect(
        File(p.join(file.parent.path, 'tun_precore.json')).existsSync(),
        isFalse,
      );
      ready.complete();
      await connected;
      expect(engine.state.phase, VpnPhase.connected);
      expect(engine.state.nativeXrayTun, isTrue);
      expect(engine.activeProbeContext!.socksProxyPort, isNull);
      expect(engine.activeProbeContext!.clashControlPort, isNull);
      expect(await engine.closeAllActiveConnections(), isFalse);
      expect(stats.started, VpnCoreType.xray);
      expect(stats.port, service.control);
      await Future.wait([engine.disconnect(), engine.disconnect()]);
      expect(service.stops, 1);
      expect(engine.state.nativeXrayTun, isFalse);
      expect(engine.state.phase, VpnPhase.disconnected);
    });
    test('disconnect while probing never emits Connected or waits for the full timeout', () async {
      final started = Completer<void>();
      final late = Completer<void>();
      verify = () {
        started.complete();
        return late.future;
      };
      final connecting = engine.run();
      await started.future.timeout(const Duration(seconds: 3));
      await Future.wait([connecting, engine.disconnect(), engine.disconnect()])
          .timeout(const Duration(seconds: 2));
      expect(service.guardedStops, 1);
      expect(service.running, isFalse);
      expect(changes.any((s) => s.phase == VpnPhase.connected), isFalse);
      expect(engine.state.phase, VpnPhase.disconnected);
      verify = () async {};
      await engine.run();
      late.completeError(TimeoutException('old response'));
      await Future<void>.delayed(Duration.zero);
      expect(engine.state.phase, VpnPhase.connected);
      expect(service.stops, 1);
    });

    test('unsupported settings and bad preflight preserve an existing live session', () async {
      await engine.run();
      final old = engine.state.activePid;
      await engine.run(_native.copyWith(keepLocalProxyInTun: true));
      expect(engine.state.errorMessage, isNotEmpty);
      runner.valid = false;
      await engine.run();
      expect(engine.state.errorMessage, contains('bad candidate'));
      runner.timeout = true;
      await engine.run();
      expect(engine.state.errorMessage, isNotEmpty);
      expect(engine.state.phase, VpnPhase.connected);
      expect(engine.state.activePid, old);
      expect(service.starts, 1);
      expect(service.stops, 0);
    });
    for (final scenario in [
      'stale binary',
      'old service',
      'missing DLL',
      'WFP active',
      'timeout',
      'wrong session',
      'PID changed',
      'session replaced with same PID',
      'start response lost',
      'early exit',
    ]) {
      test(
        '$scenario cannot report connected or silently switch core',
        () async {
          engine.includeSing = true;
          switch (scenario) {
            case 'stale binary':
              runner.banner = 'Xray 26.11.9';
            case 'old service':
              service.version = '1.5.1';
            case 'missing DLL':
              await File(p.join(temp.path, 'wintun.dll')).delete();
            case 'WFP active':
              service.ks = true;
            case 'timeout':
              verify = () async => throw TimeoutException('DNS');
            case 'wrong session':
              service.badReply = true;
            case 'PID changed':
              verify = () async {
                service.pid++;
              };
            case 'session replaced with same PID':
              verify = () async {
                service.session = 'other';
              };
            case 'start response lost':
              service.lostReply = true;
            case 'early exit':
              verify = () async {
                service.running = false;
              };
          }
          await engine.run();
          expect(changes.any((s) => s.phase == VpnPhase.connected), isFalse);
          expect(engine.state.phase, VpnPhase.error);
          expect(engine.state.errorMessage, isNotEmpty);
          expect(service.starts, lessThanOrEqualTo(1));
          final replaced =
              scenario == 'PID changed' ||
              scenario == 'session replaced with same PID';
          expect(service.running, replaced);
          if (replaced) expect(service.stops, 0);
          if (service.starts > 0) expect(service.guardedStops, 1);
          expect(stats.started, isNull);
          expect(runner.validated, isNot(contains(VpnCoreType.singBox)));
        },
      );
    }

    test('a live pool cannot override an explicit native request in preview or launch', () async {
      final pool = AutoSelectPool(
        goal: AutoSelectGoal.spread,
        effectiveGoal: AutoSelectGoal.spread,
        resolvedCore: VpnCoreType.mihomo,
        candidates: [
          _profile,
          _profile.copyWith(id: 'another'),
        ],
        initialProfileId: 'another',
      );
      final preview = engine.previewConfig(
        profile: _profile,
        settings: _native,
        rules: const [],
        autoSelectPool: pool,
      );
      expect(preview.coreType, VpnCoreType.xray);
      expect(preview.fileExtension, 'txt');
      await engine.connect(
        profile: _profile,
        settings: _native,
        rules: const [],
        autoSelectPool: pool,
      );
      expect(engine.state.phase, VpnPhase.error);
      expect(service.starts, 0);
      expect(runner.validated, isEmpty);
    });

    test(
      'unconfirmed disconnect keeps ownership until a guarded retry succeeds',
      () async {
        await engine.run();
        service.unreachable = true;
        await engine.disconnect();
        expect(engine.state.phase, VpnPhase.error);
        expect(engine.state.errorMessage, contains('остановку'));
        expect(service.running, isTrue);
        expect(service.guardedStops, 2);
        await engine.run();
        expect(service.starts, 1);
        expect(engine.state.phase, VpnPhase.error);
        service.unreachable = false;
        await engine.disconnect();
        expect(service.stops, 1);
        expect(service.guardedStops, 5);
        expect(engine.state.phase, VpnPhase.disconnected);
      },
    );

    test(
      'polling detects a replacement even if Windows reuses the process ID',
      () async {
        await engine.run();
        expect(engine.state.phase, VpnPhase.connected);
        service.session = 'other';
        for (int i = 0; i < 80 && engine.state.phase.isActive; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        expect(engine.state.phase, VpnPhase.error);
        expect(engine.state.activePid, isNull);
        expect(service.running, isTrue);
        expect(service.stops, 0);
        expect(service.guardedStops, 1);
      },
    );

    test(
      'native ignores occupied bridge ports and moves a busy stats listener',
      () async {
        runner.busyPort = 19091;
        await engine.run();
        expect(engine.state.phase, VpnPhase.connected);
        expect(runner.checkedPorts, {19091, 19092});
        expect(service.control, 19092);
        expect(stats.port, 19092);
      },
    );

    test('cold native and bridge runs match, counters cover only their own session', () async {
      await File(p.join(temp.path, 'sing-box.exe')).create();
      engine.includeSing = true;
      service.version = '1.6.2';
      await engine.run();
      final native = engine.state.engineSession;
      expect(native?.managedTun, isTrue);
      expect(native?.hostMetrics, isTrue);
      expect(service.token, isEmpty);
      expect(service.session, isNotEmpty);
      expect(native?.comparisonKey, isNotNull);
      expect(engine.state.activeMode, ConnectionMode.tun);
      expect(engine.state.activeRoutingMode, RoutingMode.global);
      expect(engine.state.activePid, isNotNull);
      for (var i = 0; i < 40; ++i) {
        stats.sample!(const TrafficInterval(11, 3, 22, 6));
      }
      expect(engine.state.totalDownBytes, 880);
      expect(engine.state.totalUpBytes, 240);
      expect(engine.state.speedHistory.length, 36);
      expect(engine.state.speedHistory.last.downBytesPerSec, 11);
      await engine.disconnect();
      await engine.run(_native.copyWith(xrayTunMode: XrayTunMode.compatible));
      expect(engine.state.engineSession?.comparisonKey, native!.comparisonKey);
      expect(engine.state.supportsLiveConnections, isTrue);
      expect(engine.state.totalUpBytes, 0);
      expect(engine.state.speedHistory, isEmpty);
      expect(engine.state.engineSession?.hostMetrics, isTrue);
      final previous = service.token;
      expect(previous, isNotEmpty);
      expect(service.session, isEmpty);
      // A replacement may reuse both the PID and the core type.
      service.token = 'new-owner';
      await engine.disconnect();
      expect(service.requestedStop, previous);
      expect(service.running, isTrue);
      expect(service.stops, 1);
    });

    test('Auto uses a single Xray when eligible, restores an explicit bridge on demand', () async {
      await File(p.join(temp.path, 'sing-box.exe')).create();
      engine.includeSing = true;
      await engine.run(_native.copyWith(xrayTunMode: XrayTunMode.auto));
      expect(engine.state.nativeXrayTun, isTrue);
      await engine.run(_native.copyWith(xrayTunMode: XrayTunMode.compatible));
      expect(service.starts, 2, reason: engine.state.errorMessage);
      expect(service.stops, 1);
      expect(service.preCore, endsWith('sing-box.exe'));
      expect(service.tunName, 'tros-tun');
      expect(runner.checkedPorts, containsAll([19094, service.control]));
      expect(engine.state.nativeXrayTun, isFalse);
      expect(engine.activeProbeContext!.socksProxyPort, service.control);
      expect(stats.started, VpnCoreType.singBox);
      expect(stats.port, service.prePort);
    });
  }, skip: !Platform.isWindows);
}
