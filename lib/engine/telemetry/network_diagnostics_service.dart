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
}

/// One reader per socket. Late replies have to match both the peer and
/// a fresh nonce. Never retain cancellation callbacks between samples.
class EchoSocket {
  EchoSocket(this.source, this.address, this.port);
  final InternetAddress source, address;
  final int port;
  RawDatagramSocket? _socket;
  Completer<EchoReading?>? _pending;
  bool _closed = false;
  bool get ready => _socket != null;
  void close() {
    _closed = true;
    _reset();
  }

  void _reset() {
    final s = _socket;
    _socket = null;
    s?.close();
    if (_pending?.isCompleted == false) _pending!.complete(null);
  }

  Uint8List? _nonce;
  final _watch = Stopwatch();
  Future<EchoReading?> probe(
    Future<void> cancel, {
    Duration timeout = const Duration(milliseconds: 1500),
  }) async {
    if (_closed || _pending != null) return null;
    final result = Completer<EchoReading?>();
    _pending = result;
    unawaited(
      cancel.then((_) {
        if (_pending == result) _reset();
      }),
    );
    try {
      if (_socket == null) {
        final s = await RawDatagramSocket.bind(source, 0, reuseAddress: false);
        if (_closed || result.isCompleted) {
          s.close();
          return null;
        }
        _socket = s;
        s.writeEventsEnabled = false;
        s.listen(
          (event) {
            if (s != _socket || event != RawSocketEvent.read) return;
            final reply = s.receive();
            if (reply != null &&
                _pending?.isCompleted == false &&
                reply.port == port &&
                reply.address.address == address.address &&
                listEquals(_nonce, reply.data)) {
              _pending!.complete(
                EchoReading.received(max(1, _watch.elapsedMilliseconds)),
              );
            }
          },
          onError: (Object _) {
            if (s == _socket) _reset();
          },
          onDone: () {
            if (s == _socket) _reset();
          },
        );
      }
      final rng = Random.secure();
      final bytes = Uint8List.fromList(
        List.generate(24, (_) => rng.nextInt(256)),
      );
      _nonce = bytes;
      _watch
        ..reset()
        ..start();
      if (_socket!.send(bytes, address, port) != bytes.length) {
        _reset();
        return null;
      }
      return await result.future.timeout(
        timeout,
        onTimeout: () => const EchoReading.timeout(),
      );
    } on SocketException {
      _reset();
      return null;
    } finally {
      _watch.stop();
      _pending = null;
      _nonce = null;
    }
  }
}

class DiagnosticResult {
  const DiagnosticResult({
    required this.host,
    this.path,
    this.echo,
    this.reused,
    this.failed = false,
    this.dns,
    this.tls,
    this.connect,
  });
  final HostCounters host;
  final int? path, dns, tls, connect;
  final EchoReading? echo, reused;
  final bool failed;
}

typedef DiagnosticSample = Future<DiagnosticResult> Function(
  Future<void> cancel,
);

class NetworkSampler {
  NetworkSampler({
    required this.setup,
    required this.getCounters,
    required this.testUrl,
    this.echo,
  });
  final DiagnosticSetup setup;
  final Future<Map<String, dynamic>?> Function() getCounters;
  final String testUrl;
  final EchoEndpoint? echo;
  EchoSocket? _persistent;
  bool _closed = false;
  void close() {
    _closed = true;
    _persistent?.close();
  }

  Future<DiagnosticResult> sample(Future<void> cancel) async {
    HostCounters host = const HostCounters();
    bool failed = false;
    int? path, dns, tls, connect;
    EchoReading? fresh, reused;
    Future<void> readHost() async {
      try {
        host = HostCounters.fromJson(await getCounters());
      } catch (_) {}
    }

    Future<void> probe() async {
      final clock = Stopwatch()..start();
      try {
        await XrayTunProbe.checkPath(
          testUrl,
          cancel,
          native: setup.native,
          onDns: (ms) => dns = ms,
          onConnect: (ms) => connect = ms,
          onTls: (ms) => tls = ms,
        );
        path = max(1, clock.elapsedMilliseconds);
      } catch (_) {
        failed = true;
      }
    }

    Future<void> testEcho(EchoEndpoint endpoint) async {
      if (_closed) return;
      EchoSocket open() => EchoSocket(
        InternetAddress(setup.native ? XrayTunPlan.address : '172.19.0.1'),
        endpoint.address,
        endpoint.port,
      );
      final warm = _persistent ??= open();
      // The first datagram opens the flow. Only classify subsequent sends
      // from that same socket as reused. No traffic outside the TUN binding.
      if (!warm.ready) {
        fresh = await warm.probe(cancel);
        return;
      }
      final one = open();
      try {
        final results = await Future.wait([
          one.probe(cancel),
          warm.probe(cancel),
        ]);
        fresh = results[0];
        reused = results[1];
      } finally {
        one.close();
      }
    }

    await Future.wait([
      readHost(),
      if (setup.managed) probe(),
      if (setup.managed && setup.fullTunnel && echo != null) testEcho(echo!),
    ]);
    return DiagnosticResult(
      host: host,
      path: path,
      echo: fresh,
      reused: reused,
      failed: failed,
      dns: dns,
      connect: connect,
      tls: tls,
    );
  }
}

/// A bounded, user-started measurement. One in-flight sample at a time.
/// The same session continues in the tray and is destroyed on a switch.
class DiagnosticRun {
  DiagnosticRun({
    required this.setup,
    required this.sample,
    required this.onUpdate,
    this.onStop,
    Duration Function()? elapsed,
  }) : _externalClock = elapsed;
  final DiagnosticSetup setup;
  final DiagnosticSample sample;
  final void Function()? onStop;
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
          reused: result.reused,
          dns: result.dns,
          connect: result.connect,
          tls: result.tls,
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
    onStop?.call();
    if (notify) _emit(end);
  }
}
