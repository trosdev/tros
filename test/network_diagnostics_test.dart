import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/app/l10n.dart';
import 'package:tros/app/providers.dart';
import 'package:tros/data/services/ip_check_service.dart';
import 'package:tros/data/services/leak_check_service.dart';
import 'package:tros/domain/models/active_connection.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/domain/models/routing_rule.dart';
import 'package:tros/domain/models/vpn_core_type.dart';
import 'package:tros/engine/telemetry/core_telemetry_client.dart';
import 'package:tros/presentation/features/settings/leak_check_dialog.dart';
import 'package:tros/presentation/theme/tros_theme.dart';

const _settings = AppSettings(connectionMode: ConnectionMode.tun);
const _runtime = VpnRuntimeState(
  phase: VpnPhase.connected,
  activeProfileId: 'manual',
  activeMode: ConnectionMode.tun,
  activeCore: VpnCoreType.xray,
);

class _Probes extends IpCheckService {
  _Probes({super.localHttpProxyPort, this.ipv6, this.resolvers = const []});

  final Object? ipv6;
  final List<Object> resolvers;
  final requests = <Uri>[];

  @override
  Future<Object?> fetchJson(
    String url, {
    Duration timeout = const Duration(seconds: 7),
    bool probeOnly = false,
  }) async {
    final uri = Uri.parse(url);
    requests.add(uri);
    if (probeOnly) return null;
    switch (uri.host) {
      case 'api6.ipify.org':
        if (ipv6 is Exception) throw ipv6!;
        return ipv6;
      case 'ipwho.is':
        return {'ip': '2001:db8::1'};
      case 'api.ip.sb':
        return {'ip': '192.0.2.3', 'country_code': 'SE'};
      case 'bash.ws':
        return resolvers;
      default:
        if (uri.host.endsWith('.ipleak.net')) return {'ip': 'invalid'};
        throw StateError('Unexpected endpoint');
    }
  }
}

Future<LeakCheckReport> _report(
  _Probes session, {
  bool connected = true,
  AppSettings settings = _settings,
}) => LeakCheckService.runLeakTest(
  session: session,
  settings: settings,
  rules: RoutingRule.defaultBuiltInRules(),
  vpnConnected: connected,
  firewallCheck: Future.value(
    FirewallCheckSnapshot(
      serviceReachable: true,
      serviceKillSwitchActive: true,
      osOutboundBlocked: false,
      trosRulesDetected: false,
      checkedAt: DateTime(2026),
    ),
  ),
);

const _dns = [
  {'type': 'ip', 'ip': '192.0.2.3'},
  {'type': 'dns', 'ip': 'not:an:ip'},
  {'type': 'dns', 'ip': '192.0.2.6', 'country': 'NL', 'asn': 'Cloudflare'},
  {'type': 'dns', 'ip': '2001:0db8::7', 'country': 'DE', 'asn': 'Example ISP'},
  {'type': 'dns', 'ip': '2001:db8:0:0:0:0:0:7', 'country': 'DE'},
];

/// Count HTTP requests without opening sockets. The traffic stream has
/// its own reconnect loop and must continue while the list is hidden.
class _CountingHttp extends Fake implements HttpClient {
  int lists = 0;
  int streams = 0;

  @override
  set connectionTimeout(Duration? value) {}
  @override
  set idleTimeout(Duration value) {}
  @override
  set findProxy(String Function(Uri)? f) {}
  @override
  void close({bool force = false}) {}

  @override
  Future<HttpClientRequest> getUrl(Uri url) => openUrl('GET', url);

  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async {
    if (url.path == '/connections') lists++;
    if (url.path == '/traffic') streams++;
    throw const HttpException('Offline test');
  }
}

class _PendingHttp extends _CountingHttp {
  final pending = Completer<HttpClientRequest>();
  int attempts = 0;
  bool aborted = false;

  @override
  Future<HttpClientRequest> getUrl(Uri url) {
    attempts++;
    return pending.future;
  }

  @override
  void close({bool force = false}) {
    if (force && !pending.isCompleted) {
      aborted = true;
      pending.completeError(const HttpException('Closed'));
    }
  }
}

void main() {
  test('Closing a diagnostic aborts HTTP and stops fallback requests', () async {
    final http = _PendingHttp();
    await HttpOverrides.runZoned(() async {
      final session = IpCheckService();
      final result = expectLater(session.check(), throwsA(isA<HttpException>()));
      expect(http.attempts, 1);
      session.close();
      await result;
      expect(http.aborted, isTrue);
      expect(http.attempts, 1);
    }, createHttpClient: (_) => http);
  });

  test(
    'IPv4 ignores IPv6 answers and does not infer a proxy from TUN',
    () async {
      final report = await _report(_Probes(ipv6: TimeoutException('test')));
      expect(report.ipv4?.ip, '192.0.2.3');
      expect(report.ipv4?.viaProxy, isFalse);
      expect(report.ipv6Error, ProbeFailure.timeout);
      expect(report.ipv6Address, isNull);
      expect(report.dnsError, ProbeFailure.invalidResponse);
      expect(report.effectiveBypassRu, isTrue);
      expect(report.effectiveBypassMicrosoft, isTrue);
      expect(report.firewall.isBlockingActive, isTrue);
      expect(
        IpCheckService.parseIpWhois({'ip': 'Unknown'}, viaProxy: false),
        isNull,
      );
    },
  );

  test(
    'IPv6 needs a real IPv6 response, distinguishes proxy from system',
    () async {
      for (final invalid in [null, 'bogus:ip', '192.0.2.5', '']) {
        final result = await _report(_Probes(ipv6: {'ip': invalid}));
        expect(result.ipv6Address, isNull);
        expect(result.ipv6Error, ProbeFailure.invalidResponse);
      }
      const observed = {'ip': '2001:db8::5'};
      expect((await _report(_Probes(ipv6: observed))).hasIpv6Leak, isTrue);
      expect(
        (await _report(_Probes(ipv6: observed), connected: false)).hasIpv6Leak,
        isFalse,
      );
      final proxy = await _report(
        _Probes(ipv6: observed, localHttpProxyPort: 10809),
        settings: _settings.copyWith(
          connectionMode: ConnectionMode.systemProxy,
        ),
      );
      expect(proxy.hasIpv6Leak, isFalse);
      expect(proxy.ipv4?.viaProxy, isTrue);
      expect(proxy.ipv6Address, observed['ip']);
      final enabled = await _report(
        _Probes(ipv6: observed),
        settings: _settings.copyWith(ipv6Mode: Ipv6Mode.enable),
      );
      expect(enabled.hasIpv6Leak, isFalse);
    },
  );

  test(
    'Only a secondary resolver warrants review, no duplicates or invalid rows',
    () async {
      final report = await _report(_Probes(resolvers: _dns));
      expect(report.dns!.resolvers, ['192.0.2.6', '2001:db8::7']);
      expect(report.dns!.servers.map(report.resolverNeedsReview), [
        false,
        true,
      ]);
      expect(report.hasDnsLeak, isTrue);
      final inactive = await _report(
        _Probes(resolvers: _dns),
        connected: false,
      );
      expect(inactive.hasDnsLeak, isFalse);
      for (final settings in [
        _settings.copyWith(killSwitch: true),
        _settings.copyWith(routingMode: RoutingMode.global),
      ]) {
        final locked = await _report(_Probes(), settings: settings);
        expect(locked.effectiveBypassRu, isFalse);
        expect(locked.effectiveBypassMicrosoft, isFalse);
      }
    },
  );

  test(
    'Telemetry keeps the IP, reconnect and profile switch clear it',
    () async {
      final report = await _report(_Probes());
      final state = TrosAppState(
        runtime: _runtime,
        externalIp: report.ipv4,
        isCheckingIp: true,
      );
      expect(
        state.copyWith(runtime: _runtime.copyWith(upBytesPerSec: 8)).externalIp,
        same(report.ipv4),
      );
      for (final next in [
        _runtime.copyWith(phase: VpnPhase.disconnecting),
        _runtime.copyWith(activeProfileId: 'other'),
        _runtime.copyWith(connectedAt: DateTime(2026)),
        _runtime.copyWith(activeMode: ConnectionMode.systemProxy),
      ]) {
        final updated = state.copyWith(runtime: next);
        expect(updated.externalIp, isNull);
        expect(updated.isCheckingIp, isFalse);
      }
      final session = IpCheckService()..close();
      await expectLater(
        session.fetchJson('https://example.invalid'),
        throwsA(isA<HttpException>()),
      );
      final fake = _Probes()..close();
      await expectLater(fake.check(), throwsA(isA<Exception>()));
      expect(fake.requests, isEmpty);
    },
  );

  test('Missing connection metadata cannot generate a proxy route', () {
    final unknown = ActiveConnection.fromClashJson({});
    expect(unknown.outbound, '—');
    expect(unknown.network, '—');
    expect(unknown.rule, '—');
    expect(
      ActiveConnection.fromClashJson({
        'chains': ['xray-socks'],
      }).outbound,
      'xray-socks',
    );
  });

  testWidgets('Only poll connections while requested and visible', (
    tester,
  ) async {
    final http = _CountingHttp();
    await HttpOverrides.runZoned(() async {
      final telemetry = CoreTelemetryClient(connectionsVisible: false);
      await telemetry.start(
        coreType: VpnCoreType
            .singBox, // telemetry API of the existing Xray TUN bridge
        controlPort: 19094,
        onSample: (_, _) {},
        onConnections: (_) {},
      );
      await tester.pump(const Duration(seconds: 6));
      expect(http.lists, 0);
      expect(http.streams, greaterThan(0));
      telemetry.setConnectionsVisible(true);
      await tester.pump();
      expect(http.lists, 1);
      await tester.pump(const Duration(seconds: 2));
      expect(http.lists, 2);
      telemetry.setUiVisible(false);
      await tester.pump(const Duration(seconds: 8));
      expect(http.lists, 2);
      telemetry.setUiVisible(true);
      await tester.pump();
      expect(http.lists, 3);
      telemetry.setConnectionsVisible(false);
      await tester.pump(const Duration(seconds: 6));
      expect(http.lists, 3);
      await telemetry.dispose();
      await tester.pump(const Duration(seconds: 6));
    }, createHttpClient: (_) => http);
  });

  for (final lang in [AppLanguage.ru, AppLanguage.en]) {
    testWidgets(
      'Report shows all DNS results, no false safe label, retry and stale session ($lang)',
      (tester) async {
        tester.view.physicalSize = const Size(540, 450);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.reset);
        final str = TrosStrings(lang);
        final report = await _report(
          _Probes(resolvers: _dns, ipv6: TimeoutException('test')),
        );
        var attempts = 0;
        Widget view(Record key) => MaterialApp(
          theme: TrosTheme.build(
            str.isEn
                ? TrosThemePreference.paperWhite
                : TrosThemePreference.inkBlack,
          ),
          home: Scaffold(
            body: LeakCheckDialog(
              str: str,
              sessionKey: key,
              runCheck: () async {
                if (++attempts == 1) throw const HttpException('offline');
                return report;
              },
              cancelCheck: () {},
            ),
          ),
        );
        await tester.pumpWidget(view(_runtime.sessionKey));
        await tester.pumpAndSettle();
        expect(find.text(str.leakRetry), findsOneWidget);
        await tester.tap(find.text(str.leakRecheck));
        await tester.pumpAndSettle();
        expect(find.text(str.leakRouteSystem), findsOneWidget);
        expect(find.text(str.leakTimeout), findsOneWidget);
        expect(find.text(str.leakIpv6Unknown), findsOneWidget);
        expect(find.text('SAFE'), findsNothing);
        expect(find.text('192.0.2.6'), findsOneWidget);
        expect(find.text('2001:db8::7'), findsOneWidget);
        expect(find.text(str.leakDnsMismatch), findsOneWidget);
        await tester.pumpWidget(view(const VpnRuntimeState().sessionKey));
        await tester.pumpAndSettle();
        expect(find.text('192.0.2.6'), findsNothing);
        expect(find.text(str.leakRetry), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  }
}
