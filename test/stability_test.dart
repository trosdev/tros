import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/app/l10n.dart';
import 'package:tros/app/network_diagnostics_provider.dart';
import 'package:tros/app/providers.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/domain/models/network_diagnostics.dart';
import 'package:tros/domain/models/routing_rule.dart';
import 'package:tros/domain/models/vpn_core_type.dart';
import 'package:tros/engine/platform/windows/windows_tray_service.dart';
import 'package:tros/engine/telemetry/core_telemetry_client.dart';
import 'package:tros/engine/telemetry/network_diagnostics_service.dart';
import 'package:tros/engine/telemetry/xray_grpc_stats_client.dart';
import 'package:tros/presentation/features/logs/logs_screen.dart';
import 'package:tros/presentation/theme/tros_theme.dart';

DiagnosticSetup _setup({
  bool native = true,
  int? key = 123456789,
  int? echo,
  bool full = true,
  NetworkWorkload workload = NetworkWorkload.idle,
  int minutes = 5,
}) => DiagnosticSetup(
  core: VpnCoreType.xray,
  native: native,
  minutes: minutes,
  workload: workload,
  connectMs: 944,
  key: key,
  echoKey: echo,
  fullTunnel: full,
);

NetworkReport _report(
  DiagnosticSetup setup, {
  SessionEnd end = SessionEnd.elapsed,
}) => NetworkReport(
  setup,
  List.generate(
    150,
    (i) => NetworkPoint(
      second: i * 2,
      path: 30 + i % 9 + (i % 62 == 14 ? 40 : 0),
      gateway: 2,
      server: 20,
      cpu: 1.8,
      systemCpu: 21,
      memory: 72 << 20,
      sent: 100,
      retrans: 1,
    ),
  ),
  300,
  end: end,
  peakDown: 1212000,
  peakUp: 100000,
);

const _runtime = VpnRuntimeState(
  phase: VpnPhase.connected,
  activeCore: VpnCoreType.xray,
  activeMode: ConnectionMode.tun,
  activePid: 56,
  activeProfileId: 'private',
  activeRoutingMode: RoutingMode.global,
  nativeXrayTun: true,
  downBytesPerSec: 1050,
  engineSession: EngineSession(
    connectMs: 944,
    selection: 'VLESS + REALITY',
    selectionEn: 'VLESS + REALITY',
    managedTun: true,
    hostMetrics: true,
    comparisonKey: 123456789,
  ),
);

class _Controller extends TrosController {
  @override
  TrosAppState build() =>
      const TrosAppState(initialized: true, runtime: _runtime);

  @override
  String? get diagnosticTestUrl => 'https://example.org/private';
}

class _CountersOnly extends _Controller {
  int calls = 0;
  @override
  TrosAppState build() => TrosAppState(
    initialized: true,
    runtime: _runtime.copyWith(
      activeCore: VpnCoreType.mihomo,
      nativeXrayTun: false,
      engineSession: const EngineSession(
        connectMs: 200,
        hostMetrics: true,
        selection: 'Mihomo',
        selectionEn: 'Mihomo',
      ),
    ),
  );
  @override
  Future<Map<String, dynamic>?> readNetworkMetrics() async {
    calls++;
    return {'workingSet': 100};
  }

  void change(VpnRuntimeState r) => state = state.copyWith(runtime: r);
}

class _Reports extends NetworkDiagnostics {
  @override
  DiagnosticState build() => DiagnosticState(
    current: _report(_setup()),
    previous: _report(_setup(native: false)),
  );
}

void main() {
  test('diagnostics stay idle until requested and stop on profile change or failure', () async {
    final ctrl = _CountersOnly();
    final container = ProviderContainer(
      overrides: [trosProvider.overrideWith(() => ctrl)],
    );
    addTearDown(container.dispose);
    final sampler = container.read(diagnosticsProvider.notifier);
    final runtime = container.read(trosProvider).runtime;
    sampler.start(7, NetworkWorkload.voice);
    sampler.start(
      5,
      NetworkWorkload.voice,
      echo: EchoEndpoint.parse('1.1.1.1:1024'),
    );
    expect(ctrl.calls, 0);
    sampler.start(5, NetworkWorkload.voice);
    sampler.start(5, NetworkWorkload.voice);
    await Future<void>.delayed(Duration.zero);
    expect(ctrl.calls, 1);
    ctrl.change(runtime.copyWith(downBytesPerSec: 123));
    expect(container.read(diagnosticsProvider).running, isTrue);
    ctrl.change(runtime.copyWith(activeProfileId: 'other'));
    final report = container.read(diagnosticsProvider).current!;
    expect(report.end, SessionEnd.changed);
    expect(report.peakDown, 123);
    expect(report.points.single.memory, 100);
    expect(report.points.single.path, isNull);
    sampler.start(15, NetworkWorkload.gaming);
    ctrl.change(
      runtime.copyWith(
        activeProfileId: 'other',
        activeSpreadProfileIds: ['other', 'backup'],
      ),
    );
    expect(
      container.read(diagnosticsProvider).current?.end,
      SessionEnd.changed,
    );
    sampler.start(15, NetworkWorkload.gaming);
    ctrl.change(runtime.copyWith(phase: VpnPhase.error));
    await Future<void>.delayed(Duration.zero);
    expect(container.read(diagnosticsProvider).current?.end, SessionEnd.failed);
    sampler.clear();
    expect(container.read(diagnosticsProvider).current, isNull);
  });

  test('rates use monotonic elapsed time, dropped polls do not lose bytes', () {
    final meter = TrafficMeter();
    expect(meter.read(125, 25, 500000)!.downRate, 250);
    expect(meter.read(222, 81, 500000), isNull);
    expect(meter.read(-1, 0, 1000000), isNull);
    final interval = meter.read(625, 125, 3000000)!;
    expect(
      [
        interval.downloaded,
        interval.uploaded,
        interval.downRate,
        interval.upRate,
      ],
      [500, 100, 200, 40],
    );
    expect(meter.read(1, 2, 4000000)!.downloaded, 0);
    expect(meter.read(3, 10, 5000000)!.upRate, 8);
    final baseline = TrafficMeter(includeInitial: false);
    expect(baseline.read(10000, 20000, 24000), isNull);
    expect(baseline.read(10010, 20030, 1024000)!.uploaded, 30);
  });

  test('tray and diagnostic availability reflect actual session only', () {
    final text = WindowsTrayService.tooltip(_runtime, 'on');
    expect(text, contains('↓'));
    expect(text, contains('Σ'));
    expect(text, isNot(contains('private')));
    expect(WindowsTrayService.tooltip(const VpnRuntimeState(), 'off'), 'off');
    expect(NetworkDiagnostics.supported(_runtime), isTrue);
    expect(NetworkDiagnostics.supported(const VpnRuntimeState()), isFalse);
    expect(_runtime.supportsLiveConnections, isFalse);
    expect(
      _runtime.copyWith(nativeXrayTun: false).supportsLiveConnections,
      isTrue,
    );
    expect(
      _runtime.copyWith(downBytesPerSec: 3).sessionKey,
      _runtime.sessionKey,
    );
    expect(
      _runtime.copyWith(activePid: 4).sessionKey,
      isNot(_runtime.sessionKey),
    );
    expect(
      _runtime.copyWith(activeProfileId: 'b').sessionKey,
      isNot(_runtime.sessionKey),
    );
  });

  test('nearest rank p95/p99 and jitter exclude missing replies and gaps', () {
    expect(Latencies([null, 12]).p95, isNull);
    expect(Latencies(List.filled(99, 2)).p99, isNull);
    final series = Latencies([null, for (int i = 100; i >= 1; i--) i]);
    expect([series.median, series.p95, series.p99], [50, 95, 99]);
    final r = NetworkReport(_setup(), const [
      NetworkPoint(
        second: 0,
        path: 10,
        echo: EchoReading.received(10),
        sent: 10,
        retrans: 1,
      ),
      NetworkPoint(
        second: 2,
        path: 12,
        echo: EchoReading.timeout(),
        sent: 90,
        retrans: 1,
      ),
      NetworkPoint(second: 4, failed: true),
      NetworkPoint(second: 6, path: 50),
      NetworkPoint(second: 12, path: 100),
    ], 12);
    expect(r.jitter, 2);
    expect(r.failures, 1);
    expect(r.echoPercent, 50);
    expect(r.retransPercent, 2);
    expect(r.finding, NetworkFinding.insufficient);
  });

  test(
    'counter resets, unobserved echo and malformed fields are not zeroes',
    () {
      const first = HostCounters(
        system: 500,
        idle: 100,
        core: 10,
        sent: 90,
        retrans: 1,
      );
      const second = HostCounters(
        system: 600,
        idle: 160,
        core: 14,
        sent: 100,
        retrans: 3,
      );
      final good = NetworkPoint.delta(2, first, second);
      expect(
        [good.systemCpu, good.cpu, good.sent, good.retrans],
        [40, 4, 10, 2],
      );
      final reset = NetworkPoint.delta(4, second, first);
      expect(reset.sent, isNull);
      expect(reset.systemCpu, isNull);
      expect(NetworkReport(_setup(), [reset], 4).echoPercent, isNull);
      expect(HostCounters.fromJson({'serverMs': -1}).server, isNull);
      expect(HostCounters.fromJson({'gatewayMs': '3'}).gateway, isNull);
    },
  );

  test('a lone spike never assigns blame and a repeated correlation can be identified', () {
    NetworkFinding diagnose(
      int count, {
      int? gateway,
      int? server,
      double? cpu,
    }) => NetworkReport(
      _setup(),
      List.generate(
        30,
        (i) => NetworkPoint(
          second: 2 * i,
          path: i < count ? 290 : 30,
          systemCpu: i < count ? cpu : 5,
          gateway: i < count ? gateway : 2,
          server: i < count ? server : 20,
        ),
      ),
      60,
    ).finding;
    expect(diagnose(1, gateway: 140), NetworkFinding.quiet);
    expect(diagnose(4, gateway: 140), NetworkFinding.gateway);
    expect(diagnose(4, server: 120), NetworkFinding.server);
    expect(diagnose(4, cpu: 98), NetworkFinding.computer);
    expect(diagnose(4), NetworkFinding.unstable);
    expect(diagnose(4, server: 20, gateway: 2), NetworkFinding.path);
  });

  test('comparison rejects changes, stops, gaps and missing replies', () {
    final a = _report(_setup(native: false));
    final b = _report(_setup());
    expect(a.pairsWith(b), isTrue);
    expect(b.pairsWith(a), isTrue);
    for (final other in [
      _setup(native: false),
      _setup(key: null),
      _setup(key: 14),
      _setup(full: false),
      _setup(echo: 123),
      _setup(minutes: 15),
      _setup(workload: NetworkWorkload.voice),
    ]) {
      expect(a.pairsWith(_report(other)), isFalse);
    }
    expect(a.pairsWith(_report(_setup(), end: SessionEnd.changed)), isFalse);
    expect(
      a.pairsWith(
        NetworkReport(
          _setup(),
          List.filled(150, const NetworkPoint(second: 2, failed: true)),
          300,
          end: SessionEnd.elapsed,
        ),
      ),
      isFalse,
    );
    final exported = jsonEncode(a.export());
    for (final sensitive in [
      '123456789',
      'address',
      'profile',
      'peer',
      'private',
      'http',
      'pid',
    ]) {
      expect(exported, isNot(contains(sensitive)));
    }
  });

  test('echo accepts only explicit public IPv4 plus high decimal port', () {
    for (final input in [
      'localhost:1024',
      '127.0.0.1:8000',
      '10.1.1.1:1111',
      '1.1.1.1:0x1000',
      '1.1.1.1:53',
      '1.1.1.1:65536',
      '::1:1024',
      'example.org:5555',
    ]) {
      expect(EchoEndpoint.parse(input), isNull, reason: input);
    }
    expect(EchoEndpoint.parse('1.1.1.1:65535')?.port, 65535);
  });

  test('reused echo ignores old nonces, ignores incorrect replies and cancels without a loss', () async {
    final addr = InternetAddress.loopbackIPv4;
    final socket = await RawDatagramSocket.bind(addr, 0);
    addTearDown(socket.close);
    final client = EchoSocket(addr, addr, socket.port);
    addTearDown(client.close);
    final ports = <int>{};
    Datagram? first;
    final pending = Completer<void>();
    var count = 0;
    socket.writeEventsEnabled = false;
    socket.listen((event) {
      final d = socket.receive();
      if (d == null) return;
      count++;
      ports.add(d.port);
      first ??= d;
      if (count == 3) {
        pending.complete();
        return;
      }
      socket.send([1, 2, 3], d.address, d.port);
      socket.send(first!.data, d.address, d.port);
    });
    final cancel = Completer<void>();
    final one = await client.probe(cancel.future);
    expect(one?.ms, greaterThan(0));
    final two = await client.probe(
      cancel.future,
      timeout: const Duration(milliseconds: 120),
    );
    expect(two, isNotNull);
    expect(two!.ms, isNull);
    final three = client.probe(cancel.future);
    await pending.future.timeout(const Duration(seconds: 2));
    cancel.complete();
    expect(await three, isNull);
    expect(ports, hasLength(1));
    expect(client.ready, isFalse);
  });

  test(
    'independent UDP series, loss streaks, Wi-Fi correlation and TCP tail',
    () {
      NetworkReport report(bool wifi) => NetworkReport(
        _setup(echo: 12),
        List.generate(120, (i) {
          final bad = i >= 80 && i <= 84;
          return NetworkPoint(
            second: i * 2,
            path: 30,
            gateway: bad && wifi ? 70 : 2,
            dns: 1,
            tls: 25,
            connect: 4,
            wifi: WifiSample(bad && wifi ? 40 : 95),
            echo: EchoReading.received(10 + i % 2),
            reused: bad
                ? const EchoReading.timeout()
                : EchoReading.received(18 + i % 3),
            socketMs: [10, 11, 12],
            socketMax: i == 103 ? 2344 : 14,
            systemCpu: i == 4 ? 92 : 15,
          );
        }),
        240,
      );
      final r = report(false);
      expect(r.finding, NetworkFinding.udp);
      expect(
        NetworkReport(
          _setup(echo: 12),
          List.filled(15, const NetworkPoint(second: 1, path: 12)),
          30,
        ).finding,
        NetworkFinding.insufficient,
      );
      expect(report(true).finding, NetworkFinding.wifi);
      expect(r.streak(true), 5);
      expect(r.streak(false), 0);
      expect([r.echoCount, r.echoMisses, r.newJitter], [240, 5, 1]);
      expect(r.reusedJitter, inInclusiveRange(1, 2));
      expect(r.peakSystemCpu, 92);
      expect(r.sockets.p99, 12);
      expect(r.worstSocket?.second, 206);
      expect(r.export()['worstSocketMs'], 2344);
      expect(r.tls.p95, 25);
      final host = HostCounters.fromJson({
        'socketMs': [-1, 0, 45, 99999, 'private'],
        'wifi': {
          'quality': 87,
          'rssi': -57,
          'phy': 10,
          'ssid': 'private',
          'band': 'private',
        },
      });
      expect(host.socketMs, [0, 45]);
      expect(host.wifi?.standard, 'Wi-Fi 6');
      expect(jsonEncode(host.wifi?.export()), isNot(contains('private')));
      expect(WifiSample.parse({'quality': 120}), isNull);
    },
  );

  test('in-flight check cannot overlap or update after cancellation', () async {
    int calls = 0;
    bool cancelled = false;
    final seen = <NetworkReport>[];
    final run = DiagnosticRun(
      setup: _setup(),
      onUpdate: seen.add,
      sample: (cancel) async {
        calls++;
        await cancel;
        cancelled = true;
        return const DiagnosticResult(host: HostCounters(), path: 1);
      },
    );
    final work = run.tick();
    await run.tick();
    run.stop(SessionEnd.changed);
    await work;
    run.stop(SessionEnd.stopped);
    expect(cancelled, isTrue);
    expect(calls, 1);
    expect(seen.single.end, SessionEnd.changed);
    expect(seen.single.points, isEmpty);
  });

  test(
    'fixed durations, failed samples, sleep interruption and session peaks',
    () async {
      for (final minutes in [5, 15, 30]) {
        int second = 0;
        late NetworkReport latest;
        final run = DiagnosticRun(
          setup: _setup(minutes: minutes),
          onUpdate: (r) => latest = r,
          elapsed: () => Duration(seconds: second),
          sample: (_) async {
            if (second == 2) throw const SocketException('unavailable');
            return const DiagnosticResult(host: HostCounters(), path: 20);
          },
        );
        run.observeSpeed(120, 25);
        run.observeSpeed(5, 200);
        for (; second <= minutes * 60; second += 2) {
          await run.tick();
        }
        expect(latest.end, SessionEnd.elapsed);
        expect(latest.points.length, minutes * 30);
        expect(latest.failures, 1);
        expect(latest.complete, isTrue);
        expect([latest.peakDown, latest.peakUp], [120, 200]);
      }
      late NetworkReport result;
      await DiagnosticRun(
        setup: _setup(),
        elapsed: () => const Duration(seconds: 45),
        onUpdate: (r) => result = r,
        sample: (_) async => throw StateError('unexpected probe'),
      ).tick();
      expect(result.end, SessionEnd.suspended);
      expect(result.points, isEmpty);
    },
  );

  for (final language in [AppLanguage.ru, AppLanguage.en]) {
    testWidgets('diagnostic tab with paired results, ${language.name}', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(const Size(920, 660));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final ru = language == AppLanguage.ru;
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            trosProvider.overrideWith(_Controller.new),
            diagnosticsProvider.overrideWith(_Reports.new),
          ],
          child: MaterialApp(
            theme: TrosTheme.build(
              ru
                  ? TrosThemePreference.inkBlack
                  : TrosThemePreference.paperWhite,
            ),
            home: TrosL10nScope(
              language: language,
              reduceAnimations: true,
              child: const Scaffold(body: LogsScreen()),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.text(ru ? 'Диагностика сети' : 'Network diagnostics'),
      );
      await tester.pumpAndSettle();
      expect(
        find.text(ru ? 'Начать диагностику' : 'Start diagnostics'),
        findsOneWidget,
      );
      expect(find.textContaining('p99  '), findsOneWidget);
      expect(tester.takeException(), isNull);
      await tester.drag(find.byType(ListView), const Offset(0, -490));
      await tester.pumpAndSettle();
      expect(
        find.text(ru ? 'Сравнение замеров' : 'Matched sessions'),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });
  }
  final xray = Platform.environment['TROS_TEST_XRAY_EXE'];
  test(
    'real Xray: repeated gRPC polls keep cumulative loopback byte counters',
    () async {
      final loop = InternetAddress.loopbackIPv4;
      final echo = await ServerSocket.bind(loop, 0);
      addTearDown(echo.close);
      echo.listen((s) {
        s.listen(s.add, onError: (Object _) => s.destroy(), onDone: s.destroy);
      });
      final api = await ServerSocket.bind(loop, 0);
      final inbound = await ServerSocket.bind(loop, 0);
      final apiPort = api.port, dataPort = inbound.port;
      final scratch = await Directory.systemTemp.createTemp('tros-stats-');
      addTearDown(() => scratch.delete(recursive: true));
      final config = File('${scratch.path}/loopback.json');
      await config.writeAsString(
        jsonEncode({
          'log': {'loglevel': 'none'},
          'stats': <String, dynamic>{},
          'api': {
            'tag': 'api',
            'services': ['StatsService'],
          },
          'policy': {
            'system': {
              'statsOutboundUplink': true,
              'statsOutboundDownlink': true,
            },
          },
          'inbounds': [
            for (final control in [true, false])
              {
                'tag': control ? 'api-in' : 'traffic-in',
                'listen': loop.address,
                'port': control ? apiPort : dataPort,
                'protocol': 'dokodemo-door',
                'settings': {
                  'address': loop.address,
                  'port': echo.port,
                  'network': 'tcp',
                },
              },
          ],
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'freedom',
              'settings': <String, dynamic>{},
            },
          ],
          'routing': {
            'rules': [
              {
                'type': 'field',
                'inboundTag': ['api-in'],
                'outboundTag': 'api',
              },
            ],
          },
        }),
      );
      await api.close();
      await inbound.close();
      final process = await Process.start(xray!, [
        'run',
        '-c',
        config.path,
      ], workingDirectory: scratch.path);
      final stderr = process.stderr.transform(utf8.decoder).join();
      final stdout = process.stdout.transform(utf8.decoder).join();
      addTearDown(() async {
        process.kill();
        await process.exitCode;
      });
      final client = XrayGrpcStatsClient(port: apiPort);
      addTearDown(client.close);
      Socket? socket;
      for (int i = 0; i < 60 && socket == null; i++) {
        try {
          socket = await Socket.connect(
            loop,
            dataPort,
            timeout: const Duration(milliseconds: 200),
          );
        } on SocketException {
          await Future<void>.delayed(const Duration(milliseconds: 60));
        }
      }
      if (socket == null) {
        process.kill();
        fail('Loopback Xray failed: ${await stderr} ${await stdout}');
      }
      addTearDown(socket.destroy);
      const size = 32768;
      socket.add(List.filled(size, 65));
      await socket.flush();
      var count = 0;
      await socket
          .firstWhere((bytes) => (count += bytes.length) >= size)
          .timeout(const Duration(seconds: 4));
      XrayTrafficSample? sample;
      for (int i = 0; i < 10; i++) {
        sample = await client.queryOutboundTraffic(
          reset: false,
          allowedOutboundTags: {'proxy'},
        );
        if ((sample?.downBytes ?? 0) >= size) break;
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
      expect(sample?.upBytes, size);
      expect(sample?.downBytes, size);
      final reader = XrayGrpcStatsClient(port: apiPort);
      addTearDown(reader.close);
      final concurrent = await Future.wait([
        reader.queryOutboundTraffic(allowedOutboundTags: {'proxy'}),
        reader.queryOutboundTraffic(allowedOutboundTags: {'unrelated'}),
      ]);
      for (final item in [
        (concurrent.first, size),
        (concurrent.last, 0),
        (
          await client.queryOutboundTraffic(allowedOutboundTags: {'proxy'}),
          size,
        ),
      ]) {
        expect((item.$1?.upBytes, item.$1?.downBytes), (item.$2, item.$2));
      }
    },
    skip: xray == null,
  );
}
