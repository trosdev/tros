import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:tros/data/services/auto_select_service.dart';
import 'package:tros/data/services/real_delay_service.dart';
import 'package:tros/data/services/ruleset_service.dart';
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
import 'package:tros/domain/models/tls_tricks_config.dart';
import 'package:tros/domain/models/vpn_core_type.dart';
import 'package:tros/domain/models/vpn_protocol.dart';
import 'package:tros/domain/parsers/uri_profile_parser.dart';
import 'package:tros/engine/builders/mihomo_config_builder.dart';
import 'package:tros/engine/builders/singbox_config_builder.dart';
import 'package:tros/engine/builders/singbox_tun_precore_builder.dart';
import 'package:tros/engine/builders/xray_config_builder.dart';
import 'package:tros/engine/orchestrator/core_orchestrator.dart';
import 'package:tros/engine/platform/windows/windows_dns_cache.dart';
import 'package:tros/engine/platform/windows/windows_job_object.dart';
import 'package:tros/engine/platform/windows/windows_process_list.dart';
import 'package:tros/engine/platform/windows/windows_registry_ffi.dart';
import 'package:tros/engine/platform/windows/windows_service_client.dart';
import 'package:tros/engine/telemetry/xray_grpc_stats_client.dart';

String _resolveLiveCoresDir() {
  final appData = Platform.environment['APPDATA'];
  if (appData != null) {
    final canonical = p.join(appData, 'com.tros', 'tros', 'cores');
    if (File(p.join(canonical, 'sing-box.exe')).existsSync()) {
      return canonical;
    }
  }
  return p.join(Directory.current.path, 'native', 'cores');
}

String _resolveLiveRuleSetsDir() {
  final appData = Platform.environment['APPDATA'];
  if (appData != null) {
    final canonical = p.join(appData, 'com.tros', 'tros', 'rulesets');
    if (File(p.join(canonical, 'geoip-ru.srs')).existsSync()) {
      return canonical;
    }
  }
  return p.join(Directory.current.path, 'native', 'rulesets');
}

void main() {
  final coresDir = _resolveLiveCoresDir();
  final ruleSetsDir = _resolveLiveRuleSetsDir();
  final hasLiveBinaries = Platform.isWindows &&
      File(p.join(coresDir, 'sing-box.exe')).existsSync() &&
      File(p.join(coresDir, 'xray.exe')).existsSync();

  group('Live Windows Multi-Core Integration', () {
    test('WindowsRegistryFfi reads, writes, and deletes HKCU values with 0 reg.exe spawns', () {
      if (!Platform.isWindows) return;
      const testSubKey = r'Software\tros_selftest_ffi';
      expect(WindowsRegistryFfi.writeDword(testSubKey, 'TestDword', 42), isTrue);
      expect(WindowsRegistryFfi.readDword(testSubKey, 'TestDword'), 42);
      expect(WindowsRegistryFfi.valueExists(testSubKey, 'TestDword'), isTrue);

      expect(
        WindowsRegistryFfi.writeString(testSubKey, 'TestStr', '127.0.0.1:20808'),
        isTrue,
      );
      expect(
        WindowsRegistryFfi.readString(testSubKey, 'TestStr'),
        '127.0.0.1:20808',
      );

      expect(WindowsRegistryFfi.deleteValue(testSubKey, 'TestDword'), isTrue);
      expect(WindowsRegistryFfi.deleteValue(testSubKey, 'TestStr'), isTrue);
      expect(WindowsRegistryFfi.valueExists(testSubKey, 'TestDword'), isFalse);
    });

    test('WindowsJobObject creates native job and terminates child cleanly', () async {
      if (!Platform.isWindows) return;
      final job = WindowsJobObject.create();
      expect(job, isNotNull);
      expect(job!.isOpen, isTrue);

      final proc = await Process.start('ping', ['-n', '30', '127.0.0.1']);
      final attached = job.assignPid(proc.pid);
      expect(attached, isTrue);

      job.terminateAndClose();
      expect(job.isOpen, isFalse);

      final code = await proc.exitCode.timeout(const Duration(seconds: 3));
      expect(code, isNotNull);
    });

    test('Native sing-box WireGuard endpoint config passes live sing-box check', () async {
      if (!hasLiveBinaries) return;
      final tempDir = await Directory.systemTemp.createTemp('tros_wg_sb_');
      try {
        final wgProfile = ServerProfile(
          id: 'wg-sb',
          name: 'WG sing-box',
          protocol: VpnProtocol.wireguard,
          address: '198.51.100.55',
          port: 51820,
          uuidOrPassword: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          publicKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
          transport: TransportType.udp,
          security: SecurityType.none,
          createdAt: DateTime(2026),
        );
        final built = const SingBoxConfigBuilder().build(
          profile: wgProfile,
          settings: const AppSettings(connectionMode: ConnectionMode.manual),
          rules: const [],
          controlPort: 24990,
        );
        final cfg = File(p.join(tempDir.path, 'wg.json'));
        await cfg.writeAsString(built.configContent, flush: true);
        final res = await Process.run(
          p.join(coresDir, 'sing-box.exe'),
          ['check', '-c', cfg.path],
        );
        expect(res.exitCode, 0, reason: 'WireGuard sing-box check failed: ${res.stderr}');
      } finally {
        if (tempDir.existsSync()) await tempDir.delete(recursive: true);
      }
    });

    test('3-hop Chain (Entry VLESS -> Main VLESS -> Exit WARP) passes live sing-box, Xray, and Mihomo config checks', () async {
      if (!hasLiveBinaries) return;
      final tempDir = await Directory.systemTemp.createTemp('tros_chain_check_');
      try {
        final now = DateTime(2026);
        final entry = ServerProfile(
          id: 'e1',
          name: 'Entry VLESS',
          protocol: VpnProtocol.vless,
          address: '198.51.100.10',
          port: 443,
          uuidOrPassword: '11111111-1111-1111-1111-111111111111',
          transport: TransportType.tcp,
          security: SecurityType.tls,
          sni: 'entry.example.com',
          createdAt: now,
        );
        final mainProf = ServerProfile(
          id: 'm1',
          name: 'Main VLESS',
          protocol: VpnProtocol.vless,
          address: '198.51.100.20',
          port: 443,
          uuidOrPassword: '22222222-2222-2222-2222-222222222222',
          transport: TransportType.tcp,
          security: SecurityType.tls,
          sni: 'main.example.com',
          createdAt: now,
        );
        const warp = WarpAccount(
          accountId: 'test',
          accessToken: 'tok',
          privateKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          publicKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
          reserved: [12, 34, 56],
          endpoint: '162.159.192.1:2408',
        );
        final chain = ChainContext(
          entryHop: entry,
          exitHop: warp.toServerProfile(),
        );
        const settings = AppSettings(
          connectionMode: ConnectionMode.manual,
          mixedPort: 24899,
        );

        // 1. Live sing-box check
        final sbBuilt = const SingBoxConfigBuilder().build(
          profile: mainProf,
          settings: settings,
          rules: const [],
          controlPort: 24991,
          chain: chain,
        );
        final sbFile = File(p.join(tempDir.path, 'sb_chain.json'));
        await sbFile.writeAsString(sbBuilt.configContent, flush: true);
        final sbRes = await Process.run(
          p.join(coresDir, 'sing-box.exe'),
          ['check', '-c', sbFile.path],
        );
        expect(sbRes.exitCode, 0, reason: 'sing-box 3-hop chain failed: ${sbRes.stderr}');

        // 2. Live Xray-core run -test
        final xrBuilt = const XrayConfigBuilder().build(
          profile: mainProf,
          settings: settings,
          rules: const [],
          controlPort: 24992,
          chain: chain,
        );
        final xrFile = File(p.join(tempDir.path, 'xr_chain.json'));
        await xrFile.writeAsString(xrBuilt.configContent, flush: true);
        final xrRes = await Process.run(
          p.join(coresDir, 'xray.exe'),
          ['run', '-test', '-c', xrFile.path],
        );
        expect(xrRes.exitCode, 0, reason: 'Xray 3-hop chain failed: ${xrRes.stdout}\n${xrRes.stderr}');

        // 3. Live Mihomo -t (if installed)
        final mihomoExe = p.join(coresDir, 'mihomo.exe');
        if (File(mihomoExe).existsSync()) {
          final mhBuilt = const MihomoConfigBuilder().build(
            profile: mainProf,
            settings: settings,
            rules: const [],
            controlPort: 24993,
            chain: chain,
          );
          final mhFile = File(p.join(tempDir.path, 'mh_chain.yaml'));
          await mhFile.writeAsString(mhBuilt.configContent, flush: true);
          final mhRes = await Process.run(
            mihomoExe,
            ['-t', '-d', tempDir.path, '-f', mhFile.path],
          );
          expect(mhRes.exitCode, 0, reason: 'Mihomo 3-hop chain failed: ${mhRes.stdout}\n${mhRes.stderr}');
        }
      } finally {
        if (tempDir.existsSync()) await tempDir.delete(recursive: true);
      }
    });

    test(
      'Real sing-box <-> Xray (with live gRPC telemetry!) <-> Mihomo switch & batch URL-test',
      () async {
        if (!hasLiveBinaries) return;

        final tempRuntime = await Directory.systemTemp.createTemp('tros_live_test_');
        final logs = <LogEntry>[];
        VpnRuntimeState latestState = const VpnRuntimeState();

        final orchestrator = CoreOrchestrator(
          customCoresDir: coresDir,
          customRuntimeRootDir: tempRuntime.path,
          customRuleSetsDir: ruleSetsDir,
          enableSystemProxy: false,
          onStateChanged: (s) => latestState = s,
          onLog: logs.add,
        );

        try {
          final binaries = await orchestrator.detectBinaries(forceRefresh: true);
          final sb = binaries.firstWhere((b) => b.coreType == VpnCoreType.singBox);
          final xr = binaries.firstWhere((b) => b.coreType == VpnCoreType.xray);
          expect(sb.isInstalled, isTrue);
          expect(xr.isInstalled, isTrue);

          final ruleSets = await orchestrator.refreshRuleSetPaths(
            xrayBinaryPath: xr.resolvedPath,
          );
          expect(ruleSets.installedSrsCount, 3);
          expect(ruleSets.hasXrayGeoAssets, isTrue);

          const settings = AppSettings(
            connectionMode: ConnectionMode.manual,
            mixedPort: 24808,
            bypassLan: true,
            bypassRu: true,
            blockAds: true,
            tlsFragmentEnabled: false,
          );

          const rules = [
            RoutingRule(
              id: 'r1',
              matchType: RuleMatchType.domainSuffix,
              pattern: 'example.org',
              action: RoutingAction.direct,
            ),
          ];

          const validRealityPubKey = 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8';

          final singBoxProfile = ServerProfile(
            id: 'live-sb-vless',
            name: 'Live SB VLESS TLS',
            protocol: VpnProtocol.vless,
            address: '198.51.100.10',
            port: 443,
            uuidOrPassword: '11111111-2222-3333-4444-555555555555',
            transport: TransportType.tcp,
            security: SecurityType.tls,
            sni: 'cdn.example.com',
            fingerprint: 'chrome',
            preferredCore: VpnCoreType.auto,
            createdAt: DateTime(2026),
          );

          final xrayProfile = ServerProfile(
            id: 'live-xr-xhttp',
            name: 'Live Xray XHTTP',
            protocol: VpnProtocol.vless,
            address: '198.51.100.20',
            port: 443,
            uuidOrPassword: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
            transport: TransportType.xhttp,
            security: SecurityType.reality,
            sni: 'cdn.cloudflare.net',
            fingerprint: 'firefox',
            publicKey: validRealityPubKey,
            shortId: 'f001',
            path: '/xhttp-test',
            preferredCore: VpnCoreType.auto,
            createdAt: DateTime(2026),
          );

          final brokenRawProfile = ServerProfile(
            id: 'live-broken-raw',
            name: 'Broken Raw',
            protocol: VpnProtocol.raw,
            address: 'raw',
            port: 0,
            preferredCore: VpnCoreType.singBox,
            rawCoreType: VpnCoreType.singBox,
            rawConfig: '{ "invalid_json_key_no_close": ',
            createdAt: DateTime(2026),
          );

          final hy2Profile = ServerProfile(
            id: 'live-sb-hy2',
            name: 'Live SB Hysteria2',
            protocol: VpnProtocol.hysteria2,
            address: '198.51.100.30',
            port: 8443,
            uuidOrPassword: 'hy2-test-password',
            transport: TransportType.quic,
            security: SecurityType.tls,
            sni: 'hel.example.net',
            preferredCore: VpnCoreType.auto,
            createdAt: DateTime(2026),
          );

          // 1. Connect real sing-box
          await orchestrator.connect(
            profile: singBoxProfile,
            settings: settings,
            rules: rules,
          );
          expect(latestState.phase, VpnPhase.connected);
          expect(latestState.activeCore, VpnCoreType.singBox);
          final sbPid = latestState.activePid!;

          // 2. Switch to real Xray-core & verify persistent pure-Dart HTTP/2 gRPC telemetry!
          await orchestrator.connect(
            profile: xrayProfile,
            settings: settings,
            rules: rules,
          );
          expect(latestState.phase, VpnPhase.connected);
          expect(latestState.activeCore, VpnCoreType.xray);
          final xrPid = latestState.activePid!;
          expect(xrPid, isNot(sbPid));

          final grpc = XrayGrpcStatsClient(port: 19091);
          try {
            final s1 = await grpc.queryOutboundTraffic();
            final s2 = await grpc.queryOutboundTraffic();
            expect(s1, isNotNull, reason: 'Xray gRPC 1st query failed');
            expect(s2, isNotNull, reason: 'Xray gRPC 2nd query on persistent h2c failed');
            expect(s1!.downBytes, greaterThanOrEqualTo(0));
            expect(s2!.upBytes, greaterThanOrEqualTo(0));
          } finally {
            await grpc.close();
          }

          // 3. Broken Raw config rejected without dropping running Xray
          await orchestrator.connect(
            profile: brokenRawProfile,
            settings: settings,
            rules: rules,
          );
          expect(latestState.phase, VpnPhase.connected);
          expect(latestState.activeCore, VpnCoreType.xray);
          expect(latestState.activePid, xrPid);
          expect(latestState.errorMessage, isNotNull);

          // 4. Switch to Mihomo via deep-Settings debug override
          await orchestrator.connect(
            profile: singBoxProfile,
            settings: settings.copyWith(globalCore: VpnCoreType.mihomo),
            rules: rules,
          );
          expect(latestState.phase, VpnPhase.connected);
          expect(latestState.activeCore, VpnCoreType.mihomo);

          // 5. Switch to sing-box Hysteria2
          await orchestrator.connect(
            profile: hy2Profile,
            settings: settings,
            rules: rules,
          );
          expect(latestState.phase, VpnPhase.connected);
          expect(latestState.activeCore, VpnCoreType.singBox);

          // 6. Clean disconnect — port released
          await orchestrator.disconnect();
          expect(latestState.phase, VpnPhase.disconnected);
          final checkBind = await ServerSocket.bind(InternetAddress.loopbackIPv4, 24808);
          await checkBind.close();

          // 7. Batch URL-test via single ephemeral sing-box Clash API process
          final batchRes = await RealDelayService.measureBatch(
            profiles: [singBoxProfile, hy2Profile],
            settings: settings,
            installedBinaries: {
              VpnCoreType.singBox: sb.resolvedPath!,
            },
            timeout: const Duration(milliseconds: 900),
          );
          expect(batchRes.keys, containsAll(['live-sb-vless', 'live-sb-hy2']));
        } finally {
          await orchestrator.dispose();
          if (tempRuntime.existsSync()) {
            await tempRuntime.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 60)),
    );

    test(
      'Hardened Go tros-service.exe v1.1.0: allowlist blocks cmd.exe, detects crashes & validates TUN pre-core',
      () async {
        final serviceExe = p.join(coresDir, 'tros-service.exe');
        final singBoxExe = p.join(coresDir, 'sing-box.exe');
        if (!Platform.isWindows ||
            !File(serviceExe).existsSync() ||
            !File(singBoxExe).existsSync()) {
          return;
        }

        final tempDir = await Directory.systemTemp.createTemp('tros_svc_test_');
        final tokenPath = p.join(tempDir.path, 'service.token');
        const ipcPort = 24899;

        // 1. Validate Xray TUN pre-core config (with custom process rule + ads + RU) live!
        final preCoreJson = SingBoxTunPreCoreBuilder.build(
          xraySocksPort: 24808,
          settings: const AppSettings(
            connectionMode: ConnectionMode.tun,
            blockAds: true,
            bypassRu: true,
            ipv6Mode: Ipv6Mode.enable,
          ),
          rules: const [
            RoutingRule(
              id: 'proc1',
              matchType: RuleMatchType.processName,
              pattern: 'steam.exe',
              action: RoutingAction.direct,
            ),
          ],
          ruleSets: await CoreOrchestrator(
            customCoresDir: coresDir,
            customRuleSetsDir: ruleSetsDir,
            enableSystemProxy: false,
            onStateChanged: (_) {},
            onLog: (_) {},
          ).refreshRuleSetPaths(),
          preCoreControlPort: 19094,
        );
        final preCoreFile = File(p.join(tempDir.path, 'precore.json'));
        await preCoreFile.writeAsString(preCoreJson, flush: true);
        final checkRes = await Process.run(
          singBoxExe,
          ['check', '-c', preCoreFile.path],
        );
        expect(
          checkRes.exitCode,
          0,
          reason: 'Xray TUN pre-core config failed sing-box check: ${checkRes.stderr}',
        );

        // 2. Launch hardened Go tros-service.exe v1.1.0
        final svcProc = await Process.start(
          serviceExe,
          ['--port', '$ipcPort', '--token-file', tokenPath, 'run'],
        );
        final client = WindowsServiceClient(
          port: ipcPort,
          tokenFilePath: tokenPath,
        );

        try {
          TrosServiceStatus health = const TrosServiceStatus();
          for (var i = 0; i < 20; i++) {
            health = await client.checkHealth();
            if (health.reachable) break;
            await Future<void>.delayed(const Duration(milliseconds: 150));
          }
          expect(health.reachable, isTrue);
          expect(health.version, isNotEmpty);
          expect(health.running, isFalse);

          // Unauthorized token rejected!
          final badClient = WindowsServiceClient(
            port: ipcPort,
            tokenFilePath: p.join(tempDir.path, 'missing.token'),
          );
          await expectLater(badClient.stopCore(), throwsStateError);
          badClient.dispose();

          // SECURITY CHECK: Arbitrary binary execution (cmd.exe) MUST be rejected (403 forbidden)!
          await expectLater(
            client.startCore(
              coreType: 'sing-box',
              binaryPath: r'C:\Windows\System32\cmd.exe',
              args: ['/c', 'whoami'],
              workingDir: tempDir.path,
            ),
            throwsA(
              isA<StateError>().having(
                (e) => e.message,
                'message',
                contains('forbidden'),
              ),
            ),
          );

          // SECURITY CHECK: Illegal flags on real sing-box.exe MUST be rejected!
          await expectLater(
            client.startCore(
              coreType: 'sing-box',
              binaryPath: singBoxExe,
              args: ['version'],
              workingDir: tempDir.path,
            ),
            throwsStateError,
          );

          // Authorized start of valid minimal sing-box config
          final minimalCfg = p.join(tempDir.path, 'sb_min.json');
          await File(minimalCfg).writeAsString('''
{
  "inbounds": [{"type": "mixed", "tag": "m", "listen": "127.0.0.1", "listen_port": 24822}],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
''');
          final started = await client.startCore(
            coreType: 'sing-box',
            binaryPath: singBoxExe,
            args: ['run', '-c', minimalCfg],
            workingDir: tempDir.path,
            readyPort: 24822,
          );
          expect(started.running, isTrue);
          expect(started.pids.length, 1);

          // Verify crash sync: kill child process externally -> pollLogsAndStatus reports running=false!
          Process.killPid(started.pids.first);
          ServicePollResult? afterCrash;
          for (var i = 0; i < 15; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 120));
            afterCrash = await client.pollLogsAndStatus(0);
            if (afterCrash.status != null && !afterCrash.status!.running) break;
          }
          expect(afterCrash?.status?.running, isFalse);
          expect(afterCrash?.status?.lastError, isNotEmpty);

          // Verify AWG transfer endpoint responds cleanly when AWG is idle
          final awgStats = await client.fetchAwgTransfer();
          expect(awgStats, isNotNull);
          expect(awgStats!.active, isFalse);
        } finally {
          client.dispose();
          svcProc.kill(ProcessSignal.sigterm);
          try {
            await svcProc.exitCode.timeout(const Duration(seconds: 2));
          } catch (_) {
            svcProc.kill(ProcessSignal.sigkill);
          }
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 30)),
    );

    test(
      'LIVE multi-node Auto Select: sing-box check (+ Chain), Mihomo Spread (-t + Chain), and live zero-drop Clash API node switch',
      () async {
        if (!hasLiveBinaries) return;

        final tempDir = await Directory.systemTemp.createTemp('tros_as_live_');
        final now = DateTime(2026);
        const validWgPriv = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='; // dummy test key
        const validWgPub = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';

        final n1 = ServerProfile(
          id: 'as-n1',
          name: 'FI Node 1',
          subscriptionId: 'sub-1',
          protocol: VpnProtocol.vless,
          address: '198.51.100.11',
          port: 443,
          uuidOrPassword: '11111111-1111-1111-1111-111111111111',
          transport: TransportType.tcp,
          security: SecurityType.tls,
          sni: 'n1.example.com',
          createdAt: now,
        );
        final n2 = ServerProfile(
          id: 'as-n2',
          name: 'DE Node 2',
          subscriptionId: 'sub-1',
          protocol: VpnProtocol.vless,
          address: '198.51.100.12',
          port: 443,
          uuidOrPassword: '22222222-2222-2222-2222-222222222222',
          transport: TransportType.tcp,
          security: SecurityType.tls,
          sni: 'n2.example.com',
          createdAt: now,
        );
        final n3 = ServerProfile(
          id: 'as-n3',
          name: 'NL Node 3',
          subscriptionId: 'sub-1',
          protocol: VpnProtocol.trojan,
          address: '198.51.100.13',
          port: 443,
          uuidOrPassword: 'trojan-secret-pass',
          transport: TransportType.tcp,
          security: SecurityType.tls,
          sni: 'n3.example.com',
          createdAt: now,
        );
        final entryBridge = ServerProfile(
          id: 'as-entry',
          name: 'Entry Relay',
          protocol: VpnProtocol.vless,
          address: '198.51.100.50',
          port: 443,
          uuidOrPassword: '33333333-3333-3333-3333-333333333333',
          transport: TransportType.tcp,
          security: SecurityType.tls,
          sni: 'entry.example.com',
          createdAt: now,
        );
        final exitWarp = const WarpAccount(
          accountId: 'warp-as',
          accessToken: 'tok',
          privateKey: validWgPriv,
          publicKey: validWgPub,
          peerPublicKey: validWgPub,
          ipv4: '172.16.0.2',
          ipv6: '2606:4700:110::2',
          reserved: [10, 20, 30],
        ).toServerProfile();
        final chain = ChainContext(entryHop: entryBridge, exitHop: exitWarp);

        final sbPool = AutoSelectPool(
          goal: AutoSelectGoal.mostStable,
          effectiveGoal: AutoSelectGoal.mostStable,
          resolvedCore: VpnCoreType.singBox,
          candidates: [n1, n2, n3],
          initialProfileId: n1.id,
        );
        final mhSpreadPool = AutoSelectPool(
          goal: AutoSelectGoal.spread,
          effectiveGoal: AutoSelectGoal.spread,
          resolvedCore: VpnCoreType.mihomo,
          candidates: [n1, n2, n3],
          initialProfileId: n1.id,
          spreadMemberIds: [n1.id, n2.id, n3.id],
          autoSwitchedToMihomo: true,
        );

        VpnRuntimeState latest = const VpnRuntimeState();
        final orchestrator = CoreOrchestrator(
          customCoresDir: coresDir,
          customRuntimeRootDir: tempDir.path,
          customRuleSetsDir: ruleSetsDir,
          enableSystemProxy: false,
          onStateChanged: (s) => latest = s,
          onLog: (_) {},
        );

        try {
          // 1. Validate real sing-box multi-node selector + 3-hop Chain (Entry + WARP Exit)
          final sbCfg = const SingBoxConfigBuilder().build(
            profile: n1,
            settings: const AppSettings(connectionMode: ConnectionMode.manual),
            rules: const [],
            controlPort: 24911,
            chain: chain,
            autoSelectPool: sbPool,
          );
          final sbFile = File(p.join(tempDir.path, 'sb_as_chain.json'));
          await sbFile.writeAsString(sbCfg.configContent);
          final sbCheck = await Process.run(
            p.join(coresDir, 'sing-box.exe'),
            ['check', '-c', sbFile.path],
            workingDirectory: tempDir.path,
          );
          expect(
            sbCheck.exitCode,
            0,
            reason: 'sing-box multi-node+chain check failed: ${sbCheck.stderr}',
          );

          // 2. Validate real Mihomo Spread (load-balance consistent-hashing + AUTO-POOL + Chain)
          final mhExe = p.join(coresDir, 'mihomo.exe');
          if (File(mhExe).existsSync()) {
            final mhCfg = const MihomoConfigBuilder().build(
              profile: n1,
              settings: const AppSettings(
                connectionMode: ConnectionMode.manual,
                autoSelectGoal: AutoSelectGoal.spread,
              ),
              rules: const [],
              controlPort: 24912,
              chain: chain,
              autoSelectPool: mhSpreadPool,
            );
            final mhFile = File(p.join(tempDir.path, 'mh_spread_chain.yaml'));
            await mhFile.writeAsString(mhCfg.configContent);
            final mhCheck = await Process.run(
              mhExe,
              ['-t', '-f', mhFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              mhCheck.exitCode,
              0,
              reason:
                  'Mihomo Spread+chain -t failed: ${mhCheck.stdout}\n${mhCheck.stderr}',
            );
          }

          // 3. LIVE ZERO-DROP CLASH API SWITCH on real running sing-box!
          await orchestrator.connect(
            profile: n1,
            settings: const AppSettings(
              connectionMode: ConnectionMode.manual,
              mixedPort: 24838,
              clashApiPort: 24938,
            ),
            rules: const [],
            autoSelectPool: sbPool,
          );
          expect(latest.phase, VpnPhase.connected);
          expect(latest.isLivePoolActive, isTrue);
          expect(latest.activeProfileId, n1.id);
          final pidBefore = latest.activePid!;
          final ctrlPort = orchestrator.activeControlPort;
          final apiSecret = orchestrator.activeClashApiSecret;
          expect(apiSecret, isNotNull);
          expect(apiSecret!.length, 64);

          // Real sing-box Clash API MUST reject unauthenticated requests (401)
          // and accept requests with Authorization: Bearer <secret> (200).
          final rawHttp = HttpClient()..findProxy = (_) => 'DIRECT';
          try {
            final unauthReq = await rawHttp.getUrl(
              Uri.parse('http://127.0.0.1:$ctrlPort/proxies'),
            );
            final unauthResp = await unauthReq.close();
            await unauthResp.drain<void>();
            expect(unauthResp.statusCode, HttpStatus.unauthorized);

            final authReq = await rawHttp.getUrl(
              Uri.parse('http://127.0.0.1:$ctrlPort/proxies'),
            );
            authReq.headers.set(
              HttpHeaders.authorizationHeader,
              'Bearer $apiSecret',
            );
            final authResp = await authReq.close();
            await authResp.drain<void>();
            expect(authResp.statusCode, HttpStatus.ok);
          } finally {
            rawHttp.close(force: true);
          }

          // Verify initial Clash API selector is on as_n_0
          final nowBefore = await ClashProxyApi.getSelectedProxy(
            port: ctrlPort,
            groupName: AutoSelectPool.singBoxSelectorTag,
            secret: apiSecret,
          );
          expect(nowBefore, 'as_n_0');

          // Live switch to n2 WITHOUT restarting sing-box!
          final switched = await orchestrator.switchLivePoolNode(
            profileId: n2.id,
            latencyMs: 37,
            jitterMs: 3,
          );
          expect(switched, isTrue);
          expect(latest.activeProfileId, n2.id);
          expect(latest.activeLatencyMs, 37);
          expect(latest.activeJitterMs, 3);
          expect(latest.activePid, pidBefore); // EXACT SAME PID — zero drop!

          final nowAfter = await ClashProxyApi.getSelectedProxy(
            port: ctrlPort,
            groupName: AutoSelectPool.singBoxSelectorTag,
            secret: apiSecret,
          );
          expect(nowAfter, 'as_n_1');

          await orchestrator.disconnect();
          expect(latest.phase, VpnPhase.disconnected);
          expect(orchestrator.activeClashApiSecret, isNull);
        } finally {
          await orchestrator.dispose();
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 35)),
    );

    test(
      'LIVE Routing parity + Inverted DNS + Block QUIC + Resolve destination + Win32 process list',
      () async {
        // 1. Live Win32 CreateToolhelp32Snapshot FFI test on Windows
        final running = WindowsProcessList.listRunningApps();
        expect(running, isNotEmpty);
        expect(running.every((e) => e == e.toLowerCase() && e.endsWith('.exe')), isTrue);
        expect(running.contains('svchost.exe'), isFalse);

        if (!hasLiveBinaries) return;

        final tempDir = await Directory.systemTemp.createTemp('tros_rt_live_');
        final now = DateTime(2026);
        final node = ServerProfile(
          id: 'rt-live',
          name: 'FI Node',
          protocol: VpnProtocol.vless,
          address: '198.51.100.25',
          port: 443,
          uuidOrPassword: '11111111-2222-3333-4444-555555555555',
          transport: TransportType.tcp,
          security: SecurityType.tls,
          sni: 'fi.example.com',
          createdAt: now,
        );
        const settings = AppSettings(
          connectionMode: ConnectionMode.tun,
          resolveDestination: true,
          blockQuicMode: BlockQuicMode.always,
          siteSplitMode: SplitTunnelMode.include,
          siteSplitEntries: ['youtube.com', 'discord.gg', '198.51.100.77'],
          splitTunnelMode: SplitTunnelMode.include,
          splitTunnelApps: ['discord.exe', 'chrome.exe'],
        );
        final rules = [
          ...RoutingRule.defaultBuiltInRules(blockAds: true),
          RoutingRule(
            id: 'custom-rs',
            name: 'Custom',
            matchType: RuleMatchType.domainSuffix,
            patterns: const ['openai.com', 'chatgpt.com'],
            action: RoutingAction.proxy,
          ),
        ];

        try {
          // Validate sing-box 1.14 (action: resolve, protocol: quic reject, process_name DNS, inverted dns_direct)
          final sbCfg = const SingBoxConfigBuilder().build(
            profile: node,
            settings: settings,
            rules: rules,
            controlPort: 24951,
          );
          final sbFile = File(p.join(tempDir.path, 'sb_routing.json'));
          await sbFile.writeAsString(sbCfg.configContent);
          final sbCheck = await Process.run(
            p.join(coresDir, 'sing-box.exe'),
            ['check', '-c', sbFile.path],
            workingDirectory: tempDir.path,
          );
          expect(
            sbCheck.exitCode,
            0,
            reason: 'sing-box routing check failed: ${sbCheck.stderr}',
          );

          // Validate Xray-core 26 (IPIfNonMatch, QUIC block, inverted directDns default)
          final xrCfg = const XrayConfigBuilder().build(
            profile: node,
            settings: settings,
            rules: rules,
            controlPort: 24952,
          );
          final xrFile = File(p.join(tempDir.path, 'xr_routing.json'));
          await xrFile.writeAsString(xrCfg.configContent);
          final xrCheck = await Process.run(
            p.join(coresDir, 'xray.exe'),
            ['run', '-test', '-c', xrFile.path],
            workingDirectory: tempDir.path,
          );
          expect(
            xrCheck.exitCode,
            0,
            reason: 'Xray routing -test failed: ${xrCheck.stdout}\n${xrCheck.stderr}',
          );

          // Validate Mihomo v1.19 (nameserver-policy, UDP/443 QUIC REJECT, PROCESS-NAME, MATCH,DIRECT)
          final mhExe = p.join(coresDir, 'mihomo.exe');
          if (File(mhExe).existsSync()) {
            final mhCfg = const MihomoConfigBuilder().build(
              profile: node,
              settings: settings,
              rules: rules,
              controlPort: 24953,
            );
            final mhFile = File(p.join(tempDir.path, 'mh_routing.yaml'));
            await mhFile.writeAsString(mhCfg.configContent);
            final mhCheck = await Process.run(
              mhExe,
              ['-t', '-f', mhFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              mhCheck.exitCode,
              0,
              reason:
                  'Mihomo routing -t failed: ${mhCheck.stdout}\n${mhCheck.stderr}',
            );
          }
        } finally {
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 30)),
    );

    test(
      'LIVE DNS validation: sing-box 1.14 (optimistic+cache_file+DoQ/DoH/DHCP+FakeIP exceptions), Xray 26, Mihomo 1.19 & Win32 DNS cache flush',
      () async {
        final coresDir = _resolveLiveCoresDir();
        if (!File(p.join(coresDir, 'sing-box.exe')).existsSync() ||
            !File(p.join(coresDir, 'xray.exe')).existsSync()) {
          return;
        }

        // Verify Win32 DnsFlushResolverCache FFI runs cleanly without crashing.
        expect(WindowsDnsCache.flushSystemDnsCache(), isTrue);

        final tempDir = await Directory.systemTemp.createTemp('tros_dns_live_');
        final node = ServerProfile(
          id: 'dns-live-node',
          name: 'DNS Live Node',
          protocol: VpnProtocol.vless,
          address: 'hub.example.com',
          port: 443,
          uuidOrPassword: '11111111-2222-3333-4444-555555555555',
          security: SecurityType.reality,
          sni: 'www.microsoft.com',
          publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          shortId: '01020304',
          createdAt: DateTime.utc(2026, 12, 13),
        );
        final rules = RoutingRule.defaultBuiltInRules();

        const scenarios = <AppSettings>[
          // New production default: TUN + FakeIP + tcp://1.1.1.1 + ipv6Mode=disable (AAAA drop) + MTU 1500 + route_exclude_address
          AppSettings(
            connectionMode: ConnectionMode.tun,
          ),
          // FakeIP OFF + udp://1.1.1.1 + ipv6Mode=disable (non-FakeIP LAN/NTP exceptions + AAAA drop)
          AppSettings(
            connectionMode: ConnectionMode.tun,
            dnsMode: DnsMode.remote,
            remoteDns: 'udp://1.1.1.1',
            directDns: '77.88.8.8',
            ipv6Mode: Ipv6Mode.disable,
          ),
          // Default Hiddify/tros TUN + FakeIP + Yandex 77.88.8.8 + Cloudflare DoH
          AppSettings(
            connectionMode: ConnectionMode.tun,
            dnsMode: DnsMode.fakeIp,
            remoteDns: 'https://1.1.1.1/dns-query',
            remoteDnsDomainStrategy: DnsDomainStrategy.preferIpv4,
            directDns: '77.88.8.8',
            directDnsDomainStrategy: DnsDomainStrategy.preferIpv4,
            ipv6Mode: Ipv6Mode.preferIpv4,
          ),
          // Hostname-based DoQ + Yandex DoH (auto local bootstrap) + separate strategies
          AppSettings(
            connectionMode: ConnectionMode.tun,
            dnsMode: DnsMode.fakeIp,
            remoteDns: 'quic://dns.adguard-dns.com',
            remoteDnsDomainStrategy: DnsDomainStrategy.preferIpv6,
            directDns: 'https://common.dot.dns.yandex.net/dns-query',
            directDnsDomainStrategy: DnsDomainStrategy.ipv4Only,
            ipv6Mode: Ipv6Mode.enable,
          ),
          // HTTP/3 DoH + DHCP direct + Kill Switch strict FakeIP exceptions
          AppSettings(
            connectionMode: ConnectionMode.tun,
            dnsMode: DnsMode.fakeIp,
            remoteDns: 'h3://1.1.1.1/dns-query',
            remoteDnsDomainStrategy: DnsDomainStrategy.ipv4Only,
            directDns: 'dhcp://auto',
            directDnsDomainStrategy: DnsDomainStrategy.auto,
            killSwitch: true,
          ),
          // Package 2: Global mode + direct LAN access + directDnsIp == remoteDnsIp (1.1.1.1) + custom IP bootstrapDns
          AppSettings(
            connectionMode: ConnectionMode.systemProxy,
            routingMode: RoutingMode.global,
            remoteDns: 'tcp://1.1.1.1',
            directDns: '1.1.1.1',
            bootstrapDns: '1.1.1.1',
          ),
        ];

        // Also include custom drag-and-drop PROXY-above-RU + BLOCK + remote ruleSetUrl
        // so live sing-box check validates synchronized dns.rules & route.rules!
        final pkg2OrderedRules = <RoutingRule>[
          ...rules.where((r) => r.builtInKey == BuiltInRuleKeys.lan),
          const RoutingRule(
            id: 'live-proxy-above-ru',
            matchType: RuleMatchType.domainSuffix,
            pattern: 'rutracker.ru',
            action: RoutingAction.proxy,
          ),
          const RoutingRule(
            id: 'live-rs-url',
            matchType: RuleMatchType.ruleSetUrl,
            pattern: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs',
            action: RoutingAction.proxy,
          ),
          ...rules.where((r) => r.builtInKey != BuiltInRuleKeys.lan).map(
                (r) => r.builtInKey == BuiltInRuleKeys.ads
                    ? r.copyWith(enabled: true)
                    : r,
              ),
          const RoutingRule(
            id: 'live-block-custom',
            matchType: RuleMatchType.domainSuffix,
            pattern: 'ads.example.invalid',
            action: RoutingAction.block,
          ),
        ];

        try {
          for (var i = 0; i < scenarios.length; i++) {
            final s = scenarios[i].effectiveForCore;
            final r = scenarios[i].effectiveRulesForCore(
              i == 3 ? pkg2OrderedRules : rules,
            );

            // 1. sing-box 1.14 check
            final sbCfg = const SingBoxConfigBuilder().build(
              profile: node,
              settings: s,
              rules: r,
              controlPort: 24960 + i,
            );
            final sbFile = File(p.join(tempDir.path, 'sb_dns_$i.json'));
            await sbFile.writeAsString(sbCfg.configContent);
            final sbCheck = await Process.run(
              p.join(coresDir, 'sing-box.exe'),
              ['check', '-c', sbFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              sbCheck.exitCode,
              0,
              reason:
                  'sing-box DNS scenario $i check failed: ${sbCheck.stdout}\n${sbCheck.stderr}',
            );

            // 2. sing-box TUN pre-core (Xray TUN front-end)
            final preJson = SingBoxTunPreCoreBuilder.build(
              xraySocksPort: 20808,
              settings: s,
              rules: r,
              ruleSets: const RuleSetPaths(),
              preCoreControlPort: 24970 + i,
            );
            final preFile = File(p.join(tempDir.path, 'sb_pre_$i.json'));
            await preFile.writeAsString(preJson);
            final preCheck = await Process.run(
              p.join(coresDir, 'sing-box.exe'),
              ['check', '-c', preFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              preCheck.exitCode,
              0,
              reason:
                  'sing-box pre-core DNS scenario $i failed: ${preCheck.stdout}\n${preCheck.stderr}',
            );

            // 3. Xray-core 26 -test
            final xrCfg = const XrayConfigBuilder().build(
              profile: node,
              settings: s,
              rules: r,
              controlPort: 24980 + i,
            );
            final xrFile = File(p.join(tempDir.path, 'xr_dns_$i.json'));
            await xrFile.writeAsString(xrCfg.configContent);
            final xrCheck = await Process.run(
              p.join(coresDir, 'xray.exe'),
              ['run', '-test', '-c', xrFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              xrCheck.exitCode,
              0,
              reason:
                  'Xray DNS scenario $i -test failed: ${xrCheck.stdout}\n${xrCheck.stderr}',
            );

            // 4. Mihomo v1.19 -t
            final mhExe = p.join(coresDir, 'mihomo.exe');
            if (File(mhExe).existsSync()) {
              final mhCfg = const MihomoConfigBuilder().build(
                profile: node,
                settings: s,
                rules: r,
                controlPort: 24990 + i,
              );
              final mhFile = File(p.join(tempDir.path, 'mh_dns_$i.yaml'));
              await mhFile.writeAsString(mhCfg.configContent);
              final mhCheck = await Process.run(
                mhExe,
                ['-t', '-f', mhFile.path],
                workingDirectory: tempDir.path,
              );
              expect(
                mhCheck.exitCode,
                0,
                reason:
                    'Mihomo DNS scenario $i -t failed: ${mhCheck.stdout}\n${mhCheck.stderr}',
              );
            }
          }
        } finally {
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 40)),
    );

    test(
      'LIVE Inbounds validation: sing-box 1.14, Xray 26 (auth+LAN+direct+TUN bridge), Mihomo 1.19 (listeners+proxy:DIRECT) & live port check',
      () async {
        final coresDir = _resolveLiveCoresDir();
        if (!File(p.join(coresDir, 'sing-box.exe')).existsSync() ||
            !File(p.join(coresDir, 'xray.exe')).existsSync()) {
          return;
        }

        // Verify live socket availability check works cleanly on an ephemeral port.
        final probeSock = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final busyPort = probeSock.port;
        try {
          expect(await InboundsHelper.checkPortAvailability(busyPort), isFalse);
        } finally {
          await probeSock.close();
        }
        expect(await InboundsHelper.checkPortAvailability(busyPort), isTrue);

        // Verify local LAN IP detector runs cleanly without throwing.
        final lanIps = await InboundsHelper.detectLocalLanIps();
        expect(lanIps, isA<List<LocalLanAddress>>());

        final tempDir = await Directory.systemTemp.createTemp('tros_inb_live_');
        final node = ServerProfile(
          id: 'inb-live-node',
          name: 'Inbounds Live Node',
          protocol: VpnProtocol.vless,
          address: 'hub.example.com',
          port: 443,
          uuidOrPassword: '11111111-2222-3333-4444-555555555555',
          security: SecurityType.reality,
          sni: 'www.microsoft.com',
          publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          shortId: '01020304',
          createdAt: DateTime.utc(2026, 12, 13),
        );
        final rules = RoutingRule.defaultBuiltInRules();

        const scenarios = <AppSettings>[
          // 1. Pure TUN (no local mixed-in, strict_route, gVisor stack)
          AppSettings(
            connectionMode: ConnectionMode.tun,
            strictRoute: true,
            tunStack: TunStack.gvisor,
            tunMtu: 1500,
            keepLocalProxyInTun: false,
            lanSharingEnabled: false,
            directPortEnabled: false,
          ),
          // 2. TUN + keepLocalProxyInTun + password + Secure LAN sharing + direct port
          AppSettings(
            connectionMode: ConnectionMode.tun,
            strictRoute: true,
            tunStack: TunStack.mixed,
            tunMtu: 9000,
            keepLocalProxyInTun: true,
            requireLocalProxyAuth: true,
            lanSharingEnabled: true,
            lanSharingPort: 12338,
            proxyPassword: 'LiveTestPass88',
            directPortEnabled: true,
            directPort: 12337,
          ),
          // 3. System Proxy + local auth + LAN sharing + direct port
          AppSettings(
            connectionMode: ConnectionMode.systemProxy,
            requireLocalProxyAuth: true,
            lanSharingEnabled: true,
            lanSharingPort: 12338,
            proxyPassword: 'LiveTestPass88',
            directPortEnabled: true,
            directPort: 12337,
          ),
        ];

        try {
          for (var i = 0; i < scenarios.length; i++) {
            final s = scenarios[i].effectiveForCore;
            final r = scenarios[i].effectiveRulesForCore(rules);

            // sing-box 1.14 check
            final sbCfg = const SingBoxConfigBuilder().build(
              profile: node,
              settings: s,
              rules: r,
              controlPort: 24910 + i,
            );
            final sbFile = File(p.join(tempDir.path, 'sb_inb_$i.json'));
            await sbFile.writeAsString(sbCfg.configContent);
            final sbCheck = await Process.run(
              p.join(coresDir, 'sing-box.exe'),
              ['check', '-c', sbFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              sbCheck.exitCode,
              0,
              reason:
                  'sing-box inbounds scenario $i failed: ${sbCheck.stdout}\n${sbCheck.stderr}',
            );

            // sing-box TUN pre-core check
            if (s.connectionMode == ConnectionMode.tun) {
              final preJson = SingBoxTunPreCoreBuilder.build(
                xraySocksPort: InboundsHelper.xrayTunBridgePort(s),
                settings: s,
                rules: r,
                ruleSets: const RuleSetPaths(),
                preCoreControlPort: 24920 + i,
              );
              final preFile = File(p.join(tempDir.path, 'sb_pre_inb_$i.json'));
              await preFile.writeAsString(preJson);
              final preCheck = await Process.run(
                p.join(coresDir, 'sing-box.exe'),
                ['check', '-c', preFile.path],
                workingDirectory: tempDir.path,
              );
              expect(
                preCheck.exitCode,
                0,
                reason:
                    'sing-box pre-core inbounds scenario $i failed: ${preCheck.stdout}\n${preCheck.stderr}',
              );
            }

            // Xray-core 26 -test (verifies accounts/auth, lan-http-in, lan-socks-in, direct-in, TUN bridge!)
            final xrCfg = const XrayConfigBuilder().build(
              profile: node,
              settings: s,
              rules: r,
              controlPort: 24930 + i,
            );
            final xrFile = File(p.join(tempDir.path, 'xr_inb_$i.json'));
            await xrFile.writeAsString(xrCfg.configContent);
            final xrCheck = await Process.run(
              p.join(coresDir, 'xray.exe'),
              ['run', '-test', '-c', xrFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              xrCheck.exitCode,
              0,
              reason:
                  'Xray inbounds scenario $i failed: ${xrCheck.stdout}\n${xrCheck.stderr}',
            );

            // Mihomo v1.19 -t (verifies pure TUN without listeners AND listeners with users + proxy: DIRECT!)
            final mhExe = p.join(coresDir, 'mihomo.exe');
            if (File(mhExe).existsSync()) {
              final mhCfg = const MihomoConfigBuilder().build(
                profile: node,
                settings: s,
                rules: r,
                controlPort: 24940 + i,
              );
              final mhFile = File(p.join(tempDir.path, 'mh_inb_$i.yaml'));
              await mhFile.writeAsString(mhCfg.configContent);
              final mhCheck = await Process.run(
                mhExe,
                ['-t', '-f', mhFile.path],
                workingDirectory: tempDir.path,
              );
              expect(
                mhCheck.exitCode,
                0,
                reason:
                    'Mihomo inbounds scenario $i failed: ${mhCheck.stdout}\n${mhCheck.stderr}',
              );
            }
          }
        } finally {
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 40)),
    );

    test(
      'TLS tricks configs validate live against sing-box 1.14, Xray 26 (zero deprecation warnings!), and Mihomo 1.19',
      () async {
        if (!hasLiveBinaries) return;

        final tempDir = await Directory.systemTemp.createTemp('tros_tlstricks_live_');
        final tlsNode = ServerProfile(
          id: 'live-tls-vless',
          name: 'Live TLS VLESS',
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
          id: 'live-reality-vless',
          name: 'Live REALITY VLESS',
          protocol: VpnProtocol.vless,
          address: '198.51.100.88',
          port: 443,
          uuidOrPassword: '11111111-2222-3333-4444-555555555555',
          flow: 'xtls-rprx-vision',
          transport: TransportType.tcp,
          security: SecurityType.reality,
          sni: 'www.microsoft.com',
          publicKey: 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8',
          shortId: 'a1b2c3d4',
          fingerprint: 'chrome',
          createdAt: DateTime(2026),
        );
        final hy2Node = ServerProfile(
          id: 'live-hy2',
          name: 'Live Hy2',
          protocol: VpnProtocol.hysteria2,
          address: '198.51.100.99',
          port: 8443,
          uuidOrPassword: 'secret',
          transport: TransportType.quic,
          security: SecurityType.tls,
          sni: 'hy2.example.net',
          createdAt: DateTime(2026),
        );

        const fullTricks = AppSettings(
          connectionMode: ConnectionMode.systemProxy,
          useSystemTls: true,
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

        final hy2MportNode = UriProfileParser.parseSingle(
          'hy2://secret@hel.example.net:8443?sni=hel.example.net&mport=20000-30000,40000:45000,50000#HY2-Mport',
        )!;
        final disableSniNode = tlsNode.copyWith(
          extraParams: const {'disableSni': true},
        );

        try {
          // 1. sing-box 1.14: TLS (fragment+record_fragment+ECH+mixed SNI+h2mux) + REALITY + Hysteria2 ECH/mport + disableSni
          for (final entry in [
            ('sb_tls', tlsNode, fullTricks),
            (
              'sb_reality',
              realityNode,
              fullTricks.copyWith(singBoxFragmentMode: SingBoxFragmentMode.record),
            ),
            ('sb_hy2', hy2Node, fullTricks),
            ('sb_hy2_mport', hy2MportNode, const AppSettings()),
            (
              'sb_disable_sni',
              disableSniNode,
              const AppSettings(useSystemTls: true),
            ),
          ]) {
            final built = const SingBoxConfigBuilder().build(
              profile: entry.$2,
              settings: entry.$3,
              rules: const [],
              controlPort: 24960,
            );
            final f = File(p.join(tempDir.path, '${entry.$1}.json'));
            await f.writeAsString(built.configContent);
            final res = await Process.run(
              p.join(coresDir, 'sing-box.exe'),
              ['check', '-c', f.path],
              workingDirectory: tempDir.path,
            );
            expect(
              res.exitCode,
              0,
              reason: 'sing-box ${entry.$1} failed: ${res.stdout}\n${res.stderr}',
            );
          }

          // 2. Xray 26: TLS (finalmask.tcp + ECH + mixed SNI + mux) + Chained REALITY (zero deprecation!)
          for (final entry in [
            ('xr_tls', tlsNode, null as ChainContext?),
            ('xr_chain', realityNode, ChainContext(entryHop: tlsNode)),
          ]) {
            final built = const XrayConfigBuilder().build(
              profile: entry.$2,
              settings: fullTricks,
              rules: const [],
              controlPort: 24961,
              chain: entry.$3,
            );
            final f = File(p.join(tempDir.path, '${entry.$1}.json'));
            await f.writeAsString(built.configContent);
            final res = await Process.run(
              p.join(coresDir, 'xray.exe'),
              ['run', '-test', '-c', f.path],
              workingDirectory: tempDir.path,
            );
            final combined = '${res.stdout}\n${res.stderr}';
            expect(res.exitCode, 0, reason: 'Xray ${entry.$1} failed: $combined');
            expect(
              combined.toLowerCase(),
              isNot(contains('deprecated')),
              reason: 'Xray ${entry.$1} emitted deprecation warning: $combined',
            );
          }

          // 3. Mihomo v1.19: TLS (mixed SNI + ech-opts + smux padding) + REALITY Vision (no smux/ech)
          final mhExe = p.join(coresDir, 'mihomo.exe');
          if (File(mhExe).existsSync()) {
            for (final entry in [('mh_tls', tlsNode), ('mh_reality', realityNode)]) {
              final built = const MihomoConfigBuilder().build(
                profile: entry.$2,
                settings: fullTricks,
                rules: const [],
                controlPort: 24962,
              );
              final f = File(p.join(tempDir.path, '${entry.$1}.yaml'));
              await f.writeAsString(built.configContent);
              final res = await Process.run(
                mhExe,
                ['-t', '-f', f.path],
                workingDirectory: tempDir.path,
              );
              expect(
                res.exitCode,
                0,
                reason: 'Mihomo ${entry.$1} failed: ${res.stdout}\n${res.stderr}',
              );
            }
          }

          // 4. Xray TUN mode (behind sing-box pre-core) with Include Split validates live with ZERO deprecations!
          final xrExe = p.join(coresDir, 'xray.exe');
          final sbExe = p.join(coresDir, 'sing-box.exe');
          if (File(xrExe).existsSync() && File(sbExe).existsSync()) {
            const tunInclude = AppSettings(
              connectionMode: ConnectionMode.tun,
              routingMode: RoutingMode.rule,
              splitTunnelMode: SplitTunnelMode.include,
              splitTunnelApps: ['discord.exe'],
              dnsMode: DnsMode.fakeIp,
              tlsFragmentEnabled: true,
            );
            final xrTunBuilt = const XrayConfigBuilder().build(
              profile: tlsNode,
              settings: tunInclude,
              rules: RoutingRule.defaultBuiltInRules(),
              controlPort: 24963,
            );
            final xrTunFile = File(p.join(tempDir.path, 'xr_tun_include.json'));
            await xrTunFile.writeAsString(xrTunBuilt.configContent);
            final xrTunRes = await Process.run(
              xrExe,
              ['run', '-test', '-c', xrTunFile.path],
              workingDirectory: tempDir.path,
              environment: {'XRAY_LOCATION_ASSET': coresDir},
            );
            final xrCombined = '${xrTunRes.stdout}\n${xrTunRes.stderr}';
            expect(xrTunRes.exitCode, 0, reason: 'Xray TUN include failed: $xrCombined');
            expect(
              xrCombined.toLowerCase(),
              isNot(contains('deprecated')),
              reason: 'Xray TUN include emitted deprecation: $xrCombined',
            );

            final sbPreFile = File(p.join(tempDir.path, 'sb_precore_include.json'));
            await sbPreFile.writeAsString(
              SingBoxTunPreCoreBuilder.build(
                xraySocksPort: InboundsHelper.xrayTunBridgePort(tunInclude),
                settings: tunInclude,
                rules: RoutingRule.defaultBuiltInRules(),
                ruleSets: const RuleSetPaths(),
                preCoreControlPort: 24964,
              ),
            );
            final sbPreRes = await Process.run(
              sbExe,
              ['check', '-c', sbPreFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              sbPreRes.exitCode,
              0,
              reason: 'sing-box TUN pre-core failed: ${sbPreRes.stdout}\n${sbPreRes.stderr}',
            );
          }

          // 5. Auto-detected Clash/Mihomo YAML validates live via mihomo -t!
          if (File(mhExe).existsSync()) {
            const rawClashYaml = '''
# Live YAML Test
mixed-port: 24965
mode: rule
proxies:
  - name: "TestNode"
    type: vless
    server: 198.51.100.77
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: cdn.example.com
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - TestNode
rules:
  - MATCH,PROXY
''';
            final imported = UriProfileParser.parseBatch(rawClashYaml);
            expect(imported.length, 1);
            expect(imported.first.rawCoreType, VpnCoreType.mihomo);
            final mhRawBuilt = const MihomoConfigBuilder().build(
              profile: imported.first,
              settings: const AppSettings(),
              rules: const [],
              controlPort: 24966,
            );
            final yamlFile = File(p.join(tempDir.path, 'auto_clash.yaml'));
            await yamlFile.writeAsString(mhRawBuilt.configContent);
            final mhRawRes = await Process.run(
              mhExe,
              ['-t', '-f', yamlFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              mhRawRes.exitCode,
              0,
              reason: 'Mihomo raw YAML failed: ${mhRawRes.stdout}\n${mhRawRes.stderr}',
            );
          }
        } finally {
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 40)),
    );

    test(
      'LIVE Hiddify JSON round-trip: real Hiddify full export (VLESS+REALITY+tls_fragment, WS+early_data+brutal, H2, Hy2, TUIC, SSH, SOCKS, HTTP, WARP, detour) passes live xray.exe & sing-box.exe validation',
      () async {
        final coresDir = _resolveLiveCoresDir();
        final sbExe = p.join(coresDir, 'sing-box.exe');
        final xrExe = p.join(coresDir, 'xray.exe');
        if (!File(sbExe).existsSync() || !File(xrExe).existsSync()) {
          return;
        }

        const hiddifyExport = '''
        // Full real-world Hiddify JSON export with inbounds, groups, TLS tricks, detour & WARP
        {
          "inbounds": [
            { "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true }
          ],
          "outbounds": [
            {
              "type": "selector",
              "tag": "select",
              "outbounds": ["Helsinki Reality", "Frankfurt WS Brutal", "Amsterdam H2", "Stockholm Hy2", "Tokyo TUIC", "SSH Tunnel", "SOCKS5 Hop", "HTTP TLS", "Detour Exit"],
              "default": "Helsinki Reality"
            },
            {
              "type": "vless",
              "tag": "Helsinki Reality",
              "server": "198.51.100.192",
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
                  "short_id": "a1b2",
                  "key_share": "auto"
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
              "tag": "Frankfurt WS Brutal",
              "server": "198.51.100.193",
              "server_port": 443,
              "uuid": "22222222-2222-3333-4444-555555555555",
              "tls": {
                "enabled": true,
                "server_name": "ws.example.com",
                "utls": { "enabled": true, "fingerprint": "firefox" },
                "tls_tricks": { "mixedcase_sni": true }
              },
              "transport": {
                "type": "ws",
                "path": "/ws",
                "headers": { "Host": "ws.example.com", "X-Hiddify": "1" },
                "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol"
              },
              "multiplex": {
                "enabled": true,
                "protocol": "h2mux",
                "max_connections": 4,
                "min_streams": 4,
                "padding": true,
                "brutal": { "enabled": true, "up_mbps": 50, "down_mbps": 100 }
              }
            },
            {
              "type": "vless",
              "tag": "Amsterdam H2",
              "server": "198.51.100.194",
              "server_port": 443,
              "uuid": "33333333-2222-3333-4444-555555555555",
              "tls": { "enabled": true, "server_name": "h2.example.com" },
              "transport": {
                "type": "http",
                "host": ["h2.example.com"],
                "path": "/h2",
                "method": "PUT",
                "headers": { "X-Custom": "ok" }
              }
            },
            {
              "type": "hysteria2",
              "tag": "Stockholm Hy2",
              "server": "198.51.100.195",
              "server_port": 443,
              "server_ports": ["20000:30000"],
              "hop_interval": "30s",
              "up_mbps": 50,
              "down_mbps": 200,
              "password": "secret",
              "obfs": { "type": "salamander", "password": "obfs" },
              "tls": { "enabled": true, "server_name": "hy2.example.com" }
            },
            {
              "type": "tuic",
              "tag": "Tokyo TUIC",
              "server": "198.51.100.196",
              "server_port": 8443,
              "uuid": "44444444-2222-3333-4444-555555555555",
              "password": "pw",
              "congestion_control": "bbr",
              "udp_relay_mode": "native",
              "zero_rtt_handshake": true,
              "heartbeat": "10s",
              "tls": { "enabled": true, "server_name": "tuic.example.com", "alpn": ["h3"] }
            },
            {
              "type": "ssh",
              "tag": "SSH Tunnel",
              "server": "198.51.100.197",
              "server_port": 22,
              "user": "net",
              "password": "pw",
              "client_version": "SSH-2.0-OpenSSH_9.0"
            },
            {
              "type": "socks",
              "tag": "SOCKS5 Hop",
              "server": "198.51.100.198",
              "server_port": 1080,
              "version": "5",
              "username": "u",
              "password": "p",
              "udp_over_tcp": true
            },
            {
              "type": "http",
              "tag": "HTTP TLS",
              "server": "198.51.100.199",
              "server_port": 8443,
              "username": "u",
              "password": "p",
              "path": "/proxy",
              "headers": { "X-Auth": "1" },
              "tls": { "enabled": true, "server_name": "proxy.example.com" }
            },
            {
              "type": "trojan",
              "tag": "Detour Exit",
              "server": "198.51.100.200",
              "server_port": 443,
              "password": "tpw",
              "detour": "SOCKS5 Hop",
              "tls": { "enabled": true, "server_name": "exit.example.com" }
            },
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" },
            { "type": "dns", "tag": "dns-out" }
          ],
          "endpoints": [
            {
              "type": "wireguard",
              "tag": "WARP EP",
              "address": ["172.16.0.2/32", "2606:4700:110::2/128"],
              "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              "mtu": 1280,
              "detour": "SOCKS5 Hop",
              "peers": [
                {
                  "address": "162.159.192.1",
                  "port": 2408,
                  "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                  "allowed_ips": ["0.0.0.0/0", "::/0"],
                  "persistent_keepalive_interval": 25,
                  "reserved": [12, 34, 56]
                }
              ]
            }
          ],
          "route": { "final": "select" }
        }
        ''';

        final inspection = UriProfileParser.inspectRawConfig(hiddifyExport);
        expect(inspection.isConvertibleJson, isTrue);
        expect(inspection.parsedProfiles.length, 10);

        final tempDir = await Directory.systemTemp.createTemp('tros_hiddify_live_');
        final rules = RoutingRule.defaultBuiltInRules();
        const tunSettings = AppSettings(connectionMode: ConnectionMode.tun);
        const installed = {
          VpnCoreType.singBox,
          VpnCoreType.xray,
          VpnCoreType.mihomo,
        };

        try {
          for (var i = 0; i < inspection.parsedProfiles.length; i++) {
            // Round-trip through JSON persistence just like TrosStorage does!
            final prof = ServerProfile.fromJson(
              inspection.parsedProfiles[i].toJson(),
            );
            final resolution = CoreSelectionEngine.resolve(
              profile: prof,
              settings: tunSettings,
              installedCores: installed,
            );
            expect(resolution.isCompatible, isTrue, reason: 'Failed for ${prof.name}');

            // Validate on sing-box (primary OR fallback — every profile here is sing-box compatible!)
            final sbBuilt = const SingBoxConfigBuilder().build(
              profile: prof,
              settings: tunSettings,
              rules: rules,
              controlPort: 25100 + i,
            );
            final sbFile = File(p.join(tempDir.path, 'sb_hiddify_$i.json'));
            await sbFile.writeAsString(sbBuilt.configContent);
            final sbRes = await Process.run(
              sbExe,
              ['check', '-c', sbFile.path],
              workingDirectory: tempDir.path,
            );
            expect(
              sbRes.exitCode,
              0,
              reason:
                  'sing-box check failed for Hiddify profile "${prof.name}": ${sbRes.stdout}\n${sbRes.stderr}',
            );

            // Validate on Xray-core whenever Xray supports this profile (including VLESS+REALITY, WS, SOCKS, HTTP, Detour)
            final xrayCompat = CoreCapabilities.check(
              core: VpnCoreType.xray,
              protocol: prof.protocol,
              transport: prof.transport,
              security: prof.security,
            ).supported &&
                prof.detourChainProfiles.every(
                  (d) => CoreCapabilities.check(
                    core: VpnCoreType.xray,
                    protocol: d.protocol,
                    transport: d.transport,
                    security: d.security,
                    isChainHop: true,
                  ).supported,
                );
            if (xrayCompat) {
              final xrBuilt = const XrayConfigBuilder().build(
                profile: prof,
                settings: tunSettings,
                rules: rules,
                controlPort: 25200 + i,
              );
              final xrFile = File(p.join(tempDir.path, 'xr_hiddify_$i.json'));
              await xrFile.writeAsString(xrBuilt.configContent);
              final xrRes = await Process.run(
                xrExe,
                ['run', '-test', '-c', xrFile.path],
                workingDirectory: tempDir.path,
              );
              expect(
                xrRes.exitCode,
                0,
                reason:
                    'xray -test failed for Hiddify profile "${prof.name}": ${xrRes.stdout}\n${xrRes.stderr}',
              );
            }
          }
        } finally {
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 60)),
    );

    test(
      'LIVE RealDelayService launches xray.exe on conflict-free ports and completes real HTTP proxy probe + captures failure diagnostics',
      () async {
        final coresDir = _resolveLiveCoresDir();
        final xrExe = p.join(coresDir, 'xray.exe');
        if (!File(xrExe).existsSync()) return;

        // 1. Spin up a local HTTP 204 target AND a minimal loopback SOCKS5 relay
        //    so RealDelayService.measure() runs a real xray.exe process end-to-end
        //    (Dart HttpClient -> xray http-in -> xray socks outbound -> relay -> HTTP 204)
        //    even when user settings enable requireLocalProxyAuth/lanSharing/directPort!
        final httpTarget = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        var hitCount = 0;
        httpTarget.listen((req) {
          hitCount++;
          req.response.statusCode = 204;
          unawaited(req.response.close());
        });

        final socksRelay = await _startLoopbackSocks5Relay();
        try {
          final xraySocksProfile = ServerProfile(
            id: 'live-xray-delay-ok',
            name: 'Local Xray Relay Probe',
            protocol: VpnProtocol.socks,
            address: '127.0.0.1',
            port: socksRelay.port,
            createdAt: DateTime(2026),
          );

          final probeSettings = AppSettings(
            globalCore: VpnCoreType.xray,
            connectionMode: ConnectionMode.tun,
            connectionTestUrl: 'http://127.0.0.1:${httpTarget.port}/generate_204',
            requireLocalProxyAuth: true,
            lanSharingEnabled: true,
            directPortEnabled: true,
            siteSplitMode: SplitTunnelMode.include,
            siteSplitEntries: const ['example.org'],
          );

          final okResult = await RealDelayService.measure(
            profile: xraySocksProfile,
            settings: probeSettings,
            installedBinaries: {VpnCoreType.xray: xrExe},
            timeout: const Duration(seconds: 6),
          );
          expect(
            okResult.isRealProxyTest,
            isTrue,
            reason: 'Expected real Xray proxy test, got error=${okResult.errorDetail}',
          );
          expect(okResult.testedCore, VpnCoreType.xray);
          expect(okResult.method, DelayMeasureMethod.coldCore);
          expect(okResult.reusedKeepAlive, isTrue);
          expect(okResult.req1Ms, greaterThan(0));
          expect(okResult.req2Ms, okResult.latencyMs);
          expect(
            okResult.latencyMs,
            greaterThan(0),
            reason: 'Xray URL-test failed: ${okResult.errorDetail}',
          );
          expect(okResult.errorDetail, isNull);
          // Warm-up + 2nd keep-alive request hits HTTP 204 endpoint twice.
          expect(hitCount, greaterThanOrEqualTo(2));

          // 1b. Active tunnel fast-path: connect a real CoreOrchestrator on Xray
          //     and probe the active profile via orchestrator.activeProbeContext
          //     WITHOUT spawning a temporary xray.exe!
          final activeTempDir = await Directory.systemTemp.createTemp('tros_active_ping_');
          final activeOrch = CoreOrchestrator(
            customCoresDir: coresDir,
            customRuntimeRootDir: activeTempDir.path,
            enableSystemProxy: false,
            onStateChanged: (_) {},
            onLog: (_) {},
          );
          try {
            int activePort = 25808;
            for (var attempt = 0; attempt < 10; attempt++) {
              ServerSocket? s1;
              ServerSocket? s2;
              try {
                s1 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
                s2 = await ServerSocket.bind(InternetAddress.loopbackIPv4, s1.port + 1);
                activePort = s1.port;
                await s2.close();
                await s1.close();
                break;
              } catch (_) {
                await s2?.close();
                await s1?.close();
              }
            }
            final activeSettings = AppSettings(
              globalCore: VpnCoreType.xray,
              connectionMode: ConnectionMode.manual,
              mixedPort: activePort,
              connectionTestUrl: 'http://127.0.0.1:${httpTarget.port}/generate_204',
            );
            await activeOrch.connect(
              profile: xraySocksProfile,
              settings: activeSettings,
              rules: const [],
            );
            expect(activeOrch.state.phase, VpnPhase.connected);
            final ctx = activeOrch.activeProbeContext;
            expect(ctx, isNotNull);
            expect(ctx!.socksProxyPort, activePort);

            final hitsBefore = hitCount;
            final activeRes = await RealDelayService.measure(
              profile: xraySocksProfile,
              settings: activeSettings,
              installedBinaries: const {}, // proves NO temporary core was spawned!
              activeContext: ctx,
              timeout: const Duration(seconds: 5),
            );
            expect(activeRes.method, DelayMeasureMethod.activeProxy);
            expect(activeRes.testedCore, VpnCoreType.xray);
            expect(activeRes.reusedKeepAlive, isTrue);
            expect(activeRes.req1Ms, greaterThan(0));
            expect(activeRes.req2Ms, activeRes.latencyMs);
            expect(
              activeRes.latencyMs,
              greaterThan(0),
              reason: 'Active Xray proxy ping failed: ${activeRes.errorDetail}',
            );
            expect(hitCount - hitsBefore, 2);
          } finally {
            await activeOrch.dispose();
            if (activeTempDir.existsSync()) {
              await activeTempDir.delete(recursive: true);
            }
          }

          // 2. Negative probe against an unreachable local port (VLESS+REALITY
          //    auto-routed to Xray): xray.exe must start cleanly (no port bind
          //    collision!) and return a non-empty diagnostic errorDetail.
          final closedSock = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          final deadPort = closedSock.port;
          await closedSock.close();

          final deadRealityProfile = ServerProfile(
            id: 'live-xray-delay-dead',
            name: 'Dead Local Reality',
            protocol: VpnProtocol.vless,
            address: '127.0.0.1',
            port: deadPort,
            uuidOrPassword: '11111111-2222-3333-4444-555555555555',
            flow: 'xtls-rprx-vision',
            security: SecurityType.reality,
            sni: 'fi.example.net',
            publicKey: 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8',
            shortId: 'a1b2',
            createdAt: DateTime(2026),
          );

          final deadResult = await RealDelayService.measure(
            profile: deadRealityProfile,
            settings: AppSettings(
              connectionTestUrl: 'http://127.0.0.1:${httpTarget.port}/generate_204',
            ),
            installedBinaries: {VpnCoreType.xray: xrExe},
            timeout: const Duration(seconds: 3),
          );
          expect(deadResult.isRealProxyTest, isTrue);
          expect(deadResult.testedCore, VpnCoreType.xray);
          expect(deadResult.latencyMs, -1);
          expect(deadResult.errorDetail, isNotNull);
          expect(deadResult.errorDetail, isNotEmpty);
          expect(
            deadResult.errorDetail!.toLowerCase(),
            isNot(contains('only one usage of each socket address')),
            reason: 'Port collision bug regressed: ${deadResult.errorDetail}',
          );
        } finally {
          await socksRelay.close();
          await httpTarget.close(force: true);
        }
      },
      timeout: const Timeout(Duration(seconds: 30)),
    );

    test(
      'LIVE tros-service.exe v1.2.0 clears buffered logs on Stop/Start so new sessions never see stale logs',
      () async {
        final builtSvc = p.join(
          Directory.current.path,
          'native',
          'cores',
          'tros-service.exe',
        );
        if (!File(builtSvc).existsSync()) return;

        final tempDir = await Directory.systemTemp.createTemp('tros_svc_log_');
        final freeSock = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final svcPort = freeSock.port;
        await freeSock.close();
        final tokenPath = p.join(tempDir.path, 'service.token');

        final svcProc = await Process.start(
          builtSvc,
          ['-port', '$svcPort', '-token-file', tokenPath, 'run'],
          workingDirectory: tempDir.path,
        );
        final client = WindowsServiceClient(
          port: svcPort,
          tokenFilePath: tokenPath,
        );
        try {
          var healthy = const TrosServiceStatus();
          for (var i = 0; i < 25; i++) {
            healthy = await client.checkHealth();
            if (healthy.reachable) break;
            await Future<void>.delayed(const Duration(milliseconds: 120));
          }
          expect(healthy.reachable, isTrue);
          expect(healthy.version, WindowsServiceClient.expectedServiceVersion);

          // Initial boot log is present before Stop().
          final initial = await client.pollLogsAndStatus(0);
          expect(initial.logs, isNotEmpty);

          // Stop() must clear buffered logs cleanly while keeping service alive.
          await client.stopCore();
          final afterStop = await client.pollLogsAndStatus(0);
          expect(
            afterStop.logs,
            isEmpty,
            reason: 'Expected Stop() to clear service log buffer, got ${afterStop.logs.length} items',
          );

          // P0.1 LIVE security check: user-writable %APPDATA% core binary MUST be rejected (403 forbidden)!
          final appData = Platform.environment['APPDATA'];
          if (appData != null) {
            final appDataSb = p.join(appData, 'com.tros', 'tros', 'cores', 'sing-box.exe');
            if (File(appDataSb).existsSync()) {
              final dummyCfg = p.join(tempDir.path, 'min.json');
              await File(dummyCfg).writeAsString('{"inbounds":[],"outbounds":[]}');
              await expectLater(
                client.startCore(
                  coreType: 'sing-box',
                  binaryPath: appDataSb,
                  args: ['run', '-c', dummyCfg],
                  workingDir: tempDir.path,
                ),
                throwsA(
                  isA<StateError>().having(
                    (e) => e.message,
                    'message',
                    contains('forbidden'),
                  ),
                ),
              );
            }
          }

          // P0.1 LIVE security check: /core/install rejects untrusted coreType with 403 forbidden!
          await expectLater(
            client.installCore('cmd.exe'),
            throwsA(
              isA<StateError>().having(
                (e) => e.message,
                'message',
                contains('forbidden'),
              ),
            ),
          );
        } finally {
          client.dispose();
          svcProc.kill();
          await Future<void>.delayed(const Duration(milliseconds: 200));
          if (tempDir.existsSync()) {
            await tempDir.delete(recursive: true);
          }
        }
      },
      timeout: const Timeout(Duration(seconds: 20)),
    );

    test(
      'LIVE quiet & debug logging configs validate cleanly on xray.exe, sing-box.exe, and mihomo.exe',
      () async {
        if (!hasLiveBinaries) return;
        final tempDir = await Directory.systemTemp.createTemp('tros_log_live_');
        try {
          final prof = ServerProfile(
            id: 'live-log-prof',
            name: 'Live Log Profile',
            protocol: VpnProtocol.vless,
            address: '198.51.100.44',
            port: 443,
            uuidOrPassword: '11111111-2222-3333-4444-555555555555',
            flow: 'xtls-rprx-vision',
            security: SecurityType.reality,
            sni: 'www.example.com',
            publicKey: 'AiQc9TuwXn5NYP9cPQ_LXeJpnqh9q4H5v0v824DMym8',
            shortId: 'a1b2',
            createdAt: DateTime(2026),
          );
          final mihomoExe = p.join(coresDir, 'mihomo.exe');
          for (final verbose in [false, true]) {
            final label = verbose ? 'debug' : 'quiet';
            final settings = AppSettings(
              connectionMode: ConnectionMode.manual,
              verboseCoreLogs: verbose,
            );

            final xrFile = File(p.join(tempDir.path, 'xr_$label.json'));
            await xrFile.writeAsString(
              const XrayConfigBuilder()
                  .build(profile: prof, settings: settings, rules: const [], controlPort: 24981)
                  .configContent,
              flush: true,
            );
            final xrRes = await Process.run(
              p.join(coresDir, 'xray.exe'),
              ['run', '-test', '-c', xrFile.path],
            );
            expect(xrRes.exitCode, 0, reason: 'Xray $label failed: ${xrRes.stdout}\n${xrRes.stderr}');

            final sbFile = File(p.join(tempDir.path, 'sb_$label.json'));
            await sbFile.writeAsString(
              const SingBoxConfigBuilder()
                  .build(profile: prof, settings: settings, rules: const [], controlPort: 24982)
                  .configContent,
              flush: true,
            );
            final sbRes = await Process.run(
              p.join(coresDir, 'sing-box.exe'),
              ['check', '-c', sbFile.path],
            );
            expect(sbRes.exitCode, 0, reason: 'sing-box $label failed: ${sbRes.stderr}');

            final preFile = File(p.join(tempDir.path, 'pre_$label.json'));
            await preFile.writeAsString(
              SingBoxTunPreCoreBuilder.build(
                xraySocksPort: 20898,
                settings: settings.copyWith(connectionMode: ConnectionMode.tun),
                rules: const [],
                ruleSets: const RuleSetPaths(),
                preCoreControlPort: 19094,
              ),
              flush: true,
            );
            final preRes = await Process.run(
              p.join(coresDir, 'sing-box.exe'),
              ['check', '-c', preFile.path],
            );
            expect(preRes.exitCode, 0, reason: 'pre-core $label failed: ${preRes.stderr}');

            if (File(mihomoExe).existsSync()) {
              final mhFile = File(p.join(tempDir.path, 'mh_$label.yaml'));
              await mhFile.writeAsString(
                const MihomoConfigBuilder()
                    .build(profile: prof, settings: settings, rules: const [], controlPort: 24983)
                    .configContent,
                flush: true,
              );
              final mhRes = await Process.run(
                mihomoExe,
                ['-t', '-d', tempDir.path, '-f', mhFile.path],
              );
              expect(mhRes.exitCode, 0, reason: 'Mihomo $label failed: ${mhRes.stdout}\n${mhRes.stderr}');
            }
          }
        } finally {
          if (tempDir.existsSync()) await tempDir.delete(recursive: true);
        }
      },
      timeout: const Timeout(Duration(seconds: 30)),
    );
  });
}

/// Minimal RFC 1928 SOCKS5 TCP CONNECT relay bound to loopback for live
/// offline `RealDelayService` end-to-end testing with `xray.exe`.
Future<ServerSocket> _startLoopbackSocks5Relay() async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((client) {
    unawaited(_handleSocks5Client(client));
  });
  return server;
}

Future<void> _handleSocks5Client(Socket client) async {
  Socket? upstream;
  try {
    final buf = <int>[];
    final iter = StreamIterator<Uint8List>(client);

    Future<bool> readAtLeast(int n) async {
      while (buf.length < n) {
        if (!await iter.moveNext()) return false;
        buf.addAll(iter.current);
      }
      return true;
    }

    if (!await readAtLeast(2) || buf[0] != 5) return;
    final nMethods = buf[1];
    if (!await readAtLeast(2 + nMethods)) return;
    buf.removeRange(0, 2 + nMethods);
    client.add(const [5, 0]);
    await client.flush();

    if (!await readAtLeast(4) || buf[0] != 5 || buf[1] != 1) return;
    final atyp = buf[3];
    String host;
    int headerLen;
    if (atyp == 1) {
      if (!await readAtLeast(10)) return;
      host = '${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}';
      headerLen = 10;
    } else if (atyp == 3) {
      if (!await readAtLeast(5)) return;
      final dLen = buf[4];
      if (!await readAtLeast(7 + dLen)) return;
      host = String.fromCharCodes(buf.sublist(5, 5 + dLen));
      headerLen = 7 + dLen;
    } else {
      return;
    }
    final port = (buf[headerLen - 2] << 8) | buf[headerLen - 1];
    final leftover = buf.sublist(headerLen);

    upstream = await Socket.connect(host, port, timeout: const Duration(seconds: 3));
    client.add(const [5, 0, 0, 1, 127, 0, 0, 1, 0, 0]);
    await client.flush();
    if (leftover.isNotEmpty) {
      upstream.add(leftover);
    }

    final downDone = upstream.listen(
      client.add,
      onError: (_) {},
      onDone: () => client.destroy(),
    ).asFuture<void>();

    while (await iter.moveNext()) {
      upstream.add(iter.current);
    }
    await upstream.flush();
    await upstream.close();
    await downDone;
  } catch (_) {
    client.destroy();
    upstream?.destroy();
  }
}
