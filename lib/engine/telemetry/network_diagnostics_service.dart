import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show listEquals;

import '../../domain/models/network_diagnostics.dart';
import '../../domain/models/xray_tun_plan.dart';
import '../platform/windows/xray_tun_probe.dart';

class EchoEndpoint {
  EchoEndpoint._(this.address, this.port);
  final InternetAddress address;
  final int port;
  static EchoEndpoint? parse(String input) {
    final parts = input.trim().split(':');
    if (parts.length != 2 ||
        !XrayTunPlan.publicV4(parts.first) ||
        !RegExp(r'^[1-9][0-9]{3,4}$').hasMatch(parts.last)) {
      return null;
    }
    final port = int.tryParse(parts.last);
    if (port == null || port < 1024 || port > 65535) return null;
    return EchoEndpoint._(InternetAddress(parts.first), port);
  }

  /// Optional user-owned UDP echo responder. A timeout counts only once
  /// send succeeded. A local bind error or cancellation is never packet loss.
  Future<bool?> test(bool native, Future<void> cancel) async {
    final socket = await RawDatagramSocket.bind(
      InternetAddress(native ? XrayTunPlan.address : '172.19.0.1'),
      0,
      reuseAddress: false,
    );
    unawaited(cancel.then((_) => socket.close()));
    try {
      socket.writeEventsEnabled = false;
      final random = Random.secure();
      final payload = Uint8List.fromList(
        List.generate(24, (_) => random.nextInt(256)),
      );
      if (socket.send(payload, address, port) != payload.length) return null;
      await socket
          .where((evt) => evt == RawSocketEvent.read)
          .map((_) => socket.receive())
          .firstWhere(
            (d) =>
                d != null &&
                d.address.address == address.address &&
                d.port == port &&
                listEquals(payload, d.data),
          )
          .timeout(const Duration(milliseconds: 1500));
      return true;
    } on TimeoutException {
      return false;
    } finally {
      socket.close();
    }
  }
}

typedef DiagnosticSample =
    Future<({HostCounters host, int? path, bool? echo, bool failed})> Function(
      Future<void> cancel,
    );

DiagnosticSample sampleNetwork({
  required DiagnosticSetup setup,
  required Future<Map<String, dynamic>?> Function() getCounters,
  required String testUrl,
  EchoEndpoint? echo,
}) {
  return (cancel) async {
    HostCounters host = const HostCounters();
    bool failed = false;
    int? path;
    bool? echoed;
    Future<void> readHost() async {
      try {
        host = HostCounters.fromJson(await getCounters());
      } catch (_) {}
    }

    Future<void> probe() async {
      final clock = Stopwatch()..start();
      try {
        await XrayTunProbe.checkPath(testUrl, cancel, native: setup.native);
        path = max(1, clock.elapsedMilliseconds);
      } catch (_) {
        failed = true;
      }
    }

    Future<void> testEcho() async {
      try {
        echoed = await echo?.test(setup.native, cancel);
      } catch (_) {}
    }

    await Future.wait([
      readHost(),
      if (setup.managed) probe(),
      if (setup.managed && setup.fullTunnel && echo != null) testEcho(),
    ]);
    return (host: host, path: path, echo: echoed, failed: failed);
  };
}

/// A bounded, user-started measurement. One in-flight sample at a time.
/// The same session continues in the tray and is destroyed on a switch.
class DiagnosticRun {
  DiagnosticRun({
    required this.setup,
    required this.sample,
    required this.onUpdate,
    Duration Function()? elapsed,
  }) : _externalClock = elapsed;
  final DiagnosticSetup setup;
  final DiagnosticSample sample;
  final void Function(NetworkReport report) onUpdate;
  final Duration Function()? _externalClock;
  final _watch = Stopwatch();
  final _points = <NetworkPoint>[];
  Duration get elapsed => _externalClock?.call() ?? _watch.elapsed;
  Timer? _timer;
  Completer<void>? _pending;
  HostCounters? _previous;
  int _peakDown = 0, _peakUp = 0, _lastSecond = 0;
  bool _ended = false;

  void observeSpeed(int down, int up) {
    if (_ended) return;
    _peakDown = max(_peakDown, down);
    _peakUp = max(_peakUp, up);
  }

  void start() {
    if (_ended || _watch.isRunning) return;
    _watch.start();
    _timer = Timer.periodic(
      const Duration(seconds: 2),
      (_) => unawaited(tick()),
    );
    _emit();
    unawaited(tick());
  }

  Future<void> tick() async {
    if (_ended) return;
    final second = elapsed.inSeconds;
    if (second - _lastSecond > 12) {
      stop(SessionEnd.suspended);
      return;
    }
    _lastSecond = second;
    if (second >= setup.minutes * 60) {
      stop(SessionEnd.elapsed);
      return;
    }
    if (_pending != null) return;
    final cancel = Completer<void>();
    _pending = cancel;
    try {
      final result = await sample(cancel.future)
          .timeout(const Duration(seconds: 9));
      if (_ended) return;
      if (elapsed.inSeconds - second > 12) {
        stop(SessionEnd.suspended);
        return;
      }
      _points.add(
        NetworkPoint.delta(
          second,
          _previous,
          result.host,
          path: result.path,
          failed: result.failed,
          echo: result.echo,
        ),
      );
      _previous = result.host;
    } catch (_) {
      if (!_ended) {
        _points.add(NetworkPoint(second: second, failed: setup.managed));
        _previous = null;
      }
    } finally {
      if (!cancel.isCompleted) cancel.complete();
      _pending = null;
    }
    if (!_ended) _emit();
  }

  void _emit([SessionEnd? end]) => onUpdate(
    NetworkReport(
      setup,
      List.unmodifiable(_points),
      elapsed.inSeconds,
      end: end,
      peakDown: _peakDown,
      peakUp: _peakUp,
    ),
  );
  void stop(SessionEnd end, {bool notify = true}) {
    if (_ended) return;
    _ended = true;
    _watch.stop();
    _timer?.cancel();
    final pending = _pending;
    if (pending != null && !pending.isCompleted) pending.complete();
    if (notify) _emit(end);
  }
}
