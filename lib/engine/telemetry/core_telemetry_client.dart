import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../../domain/models/active_connection.dart';
import '../../domain/models/vpn_core_type.dart';
import '../contracts/clash_api_auth.dart';
import '../platform/windows/windows_service_client.dart';
import 'xray_grpc_stats_client.dart';

typedef TelemetryCallback = void Function(TrafficInterval sample);

/// Rates feed the graph. Only byte deltas are added to the session totals.
class TrafficInterval {
  const TrafficInterval(this.downRate, this.upRate, this.downloaded, this.uploaded);
  final int downRate, upRate, downloaded, uploaded;
}

/// Monotonic time avoids false spikes after a missed poll, sleep or clock change.
class TrafficMeter {
  TrafficMeter({this.includeInitial = true});
  final bool includeInitial;
  int? _down, _up;
  int _lastUs = 0;

  TrafficInterval? read(int down, int up, int elapsedUs) {
    if (elapsedUs <= _lastUs || down < 0 || up < 0) return null;
    final initial = _down == null;
    final reset = !initial && (down < _down! || up < _up!);
    final d = down - (_down ?? 0);
    final u = up - (_up ?? 0);
    final us = elapsedUs - _lastUs;
    _lastUs = elapsedUs;
    _down = down;
    _up = up;
    if (initial && !includeInitial) return null;
    // A counter reset has no known start time. Never bill a negative delta.
    if (reset) return const TrafficInterval(0, 0, 0, 0);
    int rate(int bytes) => (bytes * Duration.microsecondsPerSecond / us).round();
    return TrafficInterval(rate(d), rate(u), d, u);
  }
}
typedef ConnectionsCallback = void Function(List<ActiveConnection> connections);

/// Zero-process-spawn live traffic & active connections telemetry client:
/// - sing-box / Mihomo / Xray TUN pre-core:
///   * Persistent WebSocket `ws://127.0.0.1:<port>/traffic`
///   * Reused keep-alive `HttpClient` for `GET /connections` (paused when hidden in tray)
/// - Xray-core (Native TUN or local proxy):
///   * Persistent HTTP/2 gRPC `XrayGrpcStatsClient` (`StatsService.QueryStats`, 0 spawns!)
/// - AmneziaWG:
///   * Live `awg show <tunnel> transfer` delta via `tros-service` `/awg/transfer`
class CoreTelemetryClient {
  CoreTelemetryClient({this._connectionsVisible = true});

  WebSocket? _ws;
  StreamSubscription<dynamic>? _wsSub;
  HttpClient? _wsHttpClient;
  Timer? _wsReconnectTimer;
  int _sessionGen = 0;
  XrayGrpcStatsClient? _xrayGrpc;
  HttpClient? _httpClient;
  Timer? _pollTimer;
  Timer? _connTimer;
  Future<void> Function()? _refreshConnections;
  bool _connectionsVisible;
  bool _stopped = false;
  bool _pollInFlight = false;
  bool _connPollInFlight = false;
  bool _uiVisible = true;


  HttpClient _http() {
    return _httpClient ??= (HttpClient()
      ..connectionTimeout = const Duration(seconds: 2)
      ..idleTimeout = const Duration(seconds: 15)
      ..findProxy = (_) => 'DIRECT');
  }

  HttpClient _wsHttp() {
    return _wsHttpClient ??= (HttpClient()
      ..connectionTimeout = const Duration(seconds: 2)
      ..findProxy = (_) => 'DIRECT');
  }

  /// Pauses non-essential polling (like `/connections` JSON decoding) when
  /// the window is minimized to tray so idle CPU drops to ~0%.
  void setUiVisible(bool visible) {
    if (visible == _uiVisible) return;
    _uiVisible = visible;
    _syncConnectionPolling();
  }

  /// Demand for /connections is separate from the lightweight /traffic
  /// stream, which must keep accumulating counters even in the tray.
  void setConnectionsVisible(bool visible) {
    if (visible == _connectionsVisible) return;
    _connectionsVisible = visible;
    _syncConnectionPolling();
  }

  void _syncConnectionPolling() {
    _connTimer?.cancel();
    _connTimer = null;
    final poll = _refreshConnections;
    if (_stopped || !_uiVisible || !_connectionsVisible || poll == null) return;
    _connTimer = Timer.periodic(
      const Duration(seconds: 2),
      (_) => unawaited(poll()),
    );
    unawaited(poll());
  }

  Future<void> start({
    required VpnCoreType coreType,
    required int controlPort,
    String? clashApiSecret,
    Set<String>? xrayOutboundTags,
    WindowsServiceClient? serviceClient,
    required TelemetryCallback onSample,
    ConnectionsCallback? onConnections,
  }) async {
    final gen = _sessionGen + 1;
    await stop();
    if (_sessionGen != gen) return;
    _stopped = false;
    _pollInFlight = false;

    if (coreType == VpnCoreType.singBox || coreType == VpnCoreType.mihomo) {
      unawaited(
        _connectClashTrafficWs(
          controlPort,
          onSample,
          generation: gen,
          secret: clashApiSecret,
        ),
      );
      if (onConnections != null) {
        _startClashConnectionsPolling(
          controlPort,
          onConnections,
          secret: clashApiSecret,
        );
      }
    } else if (coreType == VpnCoreType.xray) {
      _startXrayGrpcPolling(
        controlPort,
        onSample,
        allowedOutboundTags: xrayOutboundTags,
      );
      onConnections?.call(const []);
    } else if (coreType == VpnCoreType.amneziaWg && serviceClient != null) {
      _startAwgTransferPolling(serviceClient, onSample);
      onConnections?.call(const []);
    }
  }

  Future<void> _connectClashTrafficWs(
    int controlPort,
    TelemetryCallback onSample, {
    required int generation,
    String? secret,
    int backoffMs = 400,
  }) async {
    final bearer = ClashApiAuth.bearerHeader(secret);
    final uri = bearer != null
        ? 'ws://127.0.0.1:$controlPort/traffic?token=${Uri.encodeQueryComponent(secret!)}'
        : 'ws://127.0.0.1:$controlPort/traffic';
    final wsHeaders = bearer != null
        ? <String, dynamic>{HttpHeaders.authorizationHeader: bearer}
        : null;

    var delayMs = backoffMs;
    while (!_stopped && _sessionGen == generation) {
      try {
        final ws = await WebSocket.connect(
          uri,
          headers: wsHeaders,
          customClient: _wsHttp(),
        ).timeout(const Duration(seconds: 2));
        if (_stopped || _sessionGen != generation) {
          await ws.close();
          return;
        }
        _ws = ws;
        void scheduleReconnect() {
          if (_stopped || _sessionGen != generation) return;
          _ws = null;
          _wsSub = null;
          _wsReconnectTimer?.cancel();
          _wsReconnectTimer = Timer(const Duration(milliseconds: 500), () {
            if (_stopped || _sessionGen != generation) return;
            unawaited(
              _connectClashTrafficWs(
                controlPort,
                onSample,
                generation: generation,
                secret: secret,
                backoffMs: 500,
              ),
            );
          });
        }

        _wsSub = ws.listen(
          (event) {
            if (_stopped || _sessionGen != generation || event is! String) {
              return;
            }
            try {
              final map = jsonDecode(event) as Map<String, dynamic>;
              final down = (map['down'] as num?)?.toInt() ?? 0;
              final up = (map['up'] as num?)?.toInt() ?? 0;
              // Clash reports the byte counts of each one-second interval.
              if (down >= 0 && up >= 0) onSample(TrafficInterval(down, up, down, up));
            } catch (_) {}
          },
          onError: (_) => scheduleReconnect(),
          onDone: scheduleReconnect,
          cancelOnError: true,
        );
        return;
      } catch (_) {
        if (_stopped || _sessionGen != generation) return;
        await Future<void>.delayed(Duration(milliseconds: delayMs));
        delayMs = (delayMs * 2).clamp(400, 5000);
      }
    }
  }

  void _startClashConnectionsPolling(
    int controlPort,
    ConnectionsCallback onConnections, {
    String? secret,
  }) {
    final bearer = ClashApiAuth.bearerHeader(secret);
    final generation = _sessionGen;
    bool current() => !_stopped && _sessionGen == generation && _connTimer != null;
    _refreshConnections = () async {
      if (!current() || _connPollInFlight) return;
      _connPollInFlight = true;
      try {
        final req = await _http()
            .getUrl(Uri.parse('http://127.0.0.1:$controlPort/connections'))
            .timeout(const Duration(seconds: 2));
        if (!current()) {
          req.abort();
          return;
        }
        if (bearer != null) {
          req.headers.set(HttpHeaders.authorizationHeader, bearer);
        }
        final resp = await req.close().timeout(const Duration(seconds: 2));
        if (!current() || resp.statusCode != 200) {
          await resp.drain<void>().timeout(const Duration(seconds: 2));
          return;
        }
        final body = await resp
            .timeout(const Duration(seconds: 2))
            .transform(utf8.decoder)
            .join();
        if (!current()) return;
        final map = jsonDecode(body) as Map<String, dynamic>;
        final rawList = map['connections'] as List<dynamic>? ?? const [];
        final parsed = rawList
            .whereType<Map<String, dynamic>>()
            .map(ActiveConnection.fromClashJson)
            .toList();
        onConnections(parsed);
      } catch (_) {
      } finally {
        if (_sessionGen == generation) _connPollInFlight = false;
      }
    };
    _syncConnectionPolling();
  }

  Future<bool> closeAllClashConnections(
    int controlPort, {
    String? secret,
  }) async {
    try {
      final req = await _http()
          .deleteUrl(Uri.parse('http://127.0.0.1:$controlPort/connections'))
          .timeout(const Duration(seconds: 2));
      final bearer = ClashApiAuth.bearerHeader(secret);
      if (bearer != null) {
        req.headers.set(HttpHeaders.authorizationHeader, bearer);
      }
      final resp = await req.close().timeout(const Duration(seconds: 2));
      await resp.drain<void>();
      return resp.statusCode >= 200 && resp.statusCode < 300;
    } catch (_) {
      return false;
    }
  }

  void _startXrayGrpcPolling(
    int controlPort,
    TelemetryCallback onSample, {
    Set<String>? allowedOutboundTags,
  }) {
    final grpc = XrayGrpcStatsClient(port: controlPort);
    _xrayGrpc = grpc;
    _pollTotals(onSample, () async {
      final result = await grpc.queryOutboundTraffic(
        reset: false,
        allowedOutboundTags: allowedOutboundTags,
      );
      return result == null ? null : (result.downBytes, result.upBytes);
    });
  }

  void _startAwgTransferPolling(
    WindowsServiceClient serviceClient,
    TelemetryCallback onSample,
  ) {
    _pollTotals(onSample, () async {
      final stats = await serviceClient.fetchAwgTransfer();
      return stats == null || !stats.active ? null : (stats.rxBytes, stats.txBytes);
    }, includeInitial: false);
  }

  void _pollTotals(TelemetryCallback onSample, Future<(int, int)?> Function() getTotals,
      {bool includeInitial = true}) {
    final generation = _sessionGen;
    final meter = TrafficMeter(includeInitial: includeInitial);
    final watch = Stopwatch()..start();
    bool current() => !_stopped && _sessionGen == generation;
    _pollTimer = Timer.periodic(const Duration(seconds: 1), (_) async {
      if (!current() || _pollInFlight) return;
      _pollInFlight = true;
      (int, int)? totals;
      try {
        totals = await getTotals();
      } catch (_) {
        // Keep the previous baseline until a complete sample is available.
      } finally {
        if (current()) _pollInFlight = false;
      }
      if (!current() || totals == null) return;
      final sample = meter.read(totals.$1, totals.$2, watch.elapsedMicroseconds);
      if (sample != null) onSample(sample);
    });
  }

  Future<void> stop() async {
    _stopped = true;
    _sessionGen++;
    _wsReconnectTimer?.cancel();
    _wsReconnectTimer = null;
    _pollTimer?.cancel();
    _pollTimer = null;
    _refreshConnections = null;
    _connPollInFlight = false;
    _connTimer?.cancel();
    _connTimer = null;
    // Another start may already own the fields after the first await.
    final sub = _wsSub;
    final socket = _ws;
    final grpc = _xrayGrpc;
    _wsSub = null;
    _ws = null;
    _xrayGrpc = null;
    await grpc?.close();
    try {
      await sub?.cancel();
      await socket?.close().timeout(const Duration(seconds: 2));
    } catch (_) {}
  }

  Future<void> dispose() async {
    await stop();
    _httpClient?.close(force: true);
    _httpClient = null;
    _wsHttpClient?.close(force: true);
    _wsHttpClient = null;
  }
}
