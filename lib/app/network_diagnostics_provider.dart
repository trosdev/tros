import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../domain/models/app_settings.dart';
import '../domain/models/connection_state.dart';
import '../domain/models/network_diagnostics.dart';
import '../domain/models/routing_rule.dart';
import '../engine/telemetry/network_diagnostics_service.dart';
import 'providers.dart';

final diagnosticsProvider =
    NotifierProvider<NetworkDiagnostics, DiagnosticState>(
      NetworkDiagnostics.new,
    );

class DiagnosticState {
  const DiagnosticState({this.current, this.previous});
  final NetworkReport? current, previous;
  bool get running => current?.running == true;
  bool get paired => previous != null && current?.pairsWith(previous!) == true;
}

/// The log tab can close and the app can be minimized without ending a run.
/// There are no timers or data collection until Start is pressed.
class NetworkDiagnostics extends Notifier<DiagnosticState> {
  DiagnosticRun? _run;
  Record? _session;
  @override
  DiagnosticState build() {
    ref.onDispose(() => _run?.stop(SessionEnd.stopped, notify: false));
    ref.listen(trosProvider.select((s) => s.runtime), (_, next) {
      final run = _run;
      if (run == null) return;
      if (next.sessionKey != _session) {
        run.stop(
          next.phase == VpnPhase.error ? SessionEnd.failed : SessionEnd.changed,
        );
        return;
      }
      run.observeSpeed(next.downBytesPerSec, next.upBytesPerSec);
    });
    return const DiagnosticState();
  }

  static bool supported(VpnRuntimeState r) =>
      r.phase.isActive &&
      r.activeCore != null &&
      r.activeMode == ConnectionMode.tun &&
      r.activePid != null &&
      (r.engineSession?.managedTun == true ||
          r.engineSession?.hostMetrics == true);

  void start(int minutes, NetworkWorkload workload, {EchoEndpoint? echo}) {
    final runtime = ref.read(trosProvider).runtime;
    if (_run != null ||
        !supported(runtime) ||
        !const [5, 15, 30].contains(minutes)) {
      return;
    }
    final session = runtime.engineSession!;
    final routing = runtime.activeRoutingMode;
    final full = routing == RoutingMode.global || routing == RoutingMode.strict;
    if (echo != null && (!session.managedTun || !full)) return;
    final ctrl = ref.read(trosProvider.notifier);
    final testUrl = ctrl.diagnosticTestUrl;
    if (testUrl == null) return;
    final setup = DiagnosticSetup(
      core: runtime.activeCore!,
      native: runtime.nativeXrayTun,
      minutes: minutes,
      workload: workload,
      managed: session.managedTun,
      fullTunnel: full,
      gateway: session.allowGateway,
      connectMs: session.connectMs,
      key: session.comparisonKey,
      echoKey: echo == null
          ? null
          : Object.hash(echo.address.address, echo.port),
    );
    final last = state.current;
    final previous = last != null && last.complete && last.setup.key != null
        ? last
        : state.previous;
    _session = runtime.sessionKey;
    final sampler = NetworkSampler(
      setup: setup,
      getCounters: session.hostMetrics
          ? ctrl.readNetworkMetrics
          : () async => null,
      testUrl: testUrl,
      echo: echo,
    );
    _run = DiagnosticRun(
      setup: setup,
      sample: sampler.sample,
      onStop: sampler.close,
      onUpdate: (report) {
        if (!ref.mounted) return;
        if (!report.running) {
          _run = null;
          _session = null;
        }
        state = DiagnosticState(current: report, previous: previous);
      },
    );
    _run!.start();
  }

  void stop() => _run?.stop(SessionEnd.stopped);

  void clear() {
    if (_run == null) state = const DiagnosticState();
  }
}
