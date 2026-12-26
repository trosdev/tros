import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../../domain/models/active_connection.dart';
import '../../domain/models/vpn_core_type.dart';
import '../contracts/clash_api_auth.dart';
import '../platform/windows/windows_service_client.dart';
import 'xray_grpc_stats_client.dart';

typedef TelemetryCallback = void Function(int downBytesPerSec, int upBytesPerSec);
typedef ConnectionsCallback = void Function(List<ActiveConnection> connections);

/// Zero-process-spawn live traffic & active connections telemetry client:
/// - sing-box / Mihomo / Xray TUN pre-core:
///   * Persistent WebSocket `ws://127.0.0.1:<port>/traffic`
///   * Reused keep-alive `HttpClient` for `GET /connections` (paused when hidden in tray)
/// - Xray-core (System Proxy):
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
  int _lastAwgRx = -1;
  int _lastAwgTx = -1;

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
    await stop();
    _stopped = false;
    final gen = ++_sessionGen;
    _lastAwgRx = -1;
    _lastAwgTx = -1;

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
              onSample(down, up);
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
    _pollTimer = Timer.periodic(const Duration(seconds: 1), (_) async {
      if (_stopped || _pollInFlight) return;
      _pollInFlight = true;
      try {
        final sample = await grpc.queryOutboundTraffic(
          pattern: 'outbound>>>',
          reset: true,
          allowedOutboundTags: allowedOutboundTags,
        );
        if (_stopped) return;
        if (sample != null) {
          onSample(sample.downBytes, sample.upBytes);
        }
      } catch (_) {
      } finally {
        _pollInFlight = false;
      }
    });
  }

  void _startAwgTransferPolling(
    WindowsServiceClient serviceClient,
    TelemetryCallback onSample,
  ) {
    _pollTimer = Timer.periodic(const Duration(seconds: 1), (_) async {
      if (_stopped || _pollInFlight) return;
      _pollInFlight = true;
      try {
        final stats = await serviceClient.fetchAwgTransfer();
        if (_stopped || stats == null || !stats.active) return;
        if (_lastAwgRx >= 0 && _lastAwgTx >= 0) {
          final dDown = (stats.rxBytes - _lastAwgRx).clamp(0, 1 << 50);
          final dUp = (stats.txBytes - _lastAwgTx).clamp(0, 1 << 50);
          onSample(dDown, dUp);
        }
        _lastAwgRx = stats.rxBytes;
        _lastAwgTx = stats.txBytes;
      } catch (_) {
      } finally {
        _pollInFlight = false;
      }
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
    await _wsSub?.cancel();
    _wsSub = null;
    try {
      await _ws?.close();
    } catch (_) {}
    _ws = null;
    await _xrayGrpc?.close();
    _xrayGrpc = null;
  }

  Future<void> dispose() async {
    await stop();
    _httpClient?.close(force: true);
    _httpClient = null;
    _wsHttpClient?.close(force: true);
    _wsHttpClient = null;
  }
}
