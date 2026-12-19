import 'dart:io';

/// Measures real TCP handshake latency to a profile's server endpoint.
class LatencyService {
  const LatencyService._();

  static Future<int> measureTcp({
    required String host,
    required int port,
    Duration timeout = const Duration(seconds: 3),
  }) async {
    if (host.isEmpty || port <= 0) return -1;
    final sw = Stopwatch()..start();
    try {
      final socket = await Socket.connect(host, port, timeout: timeout);
      sw.stop();
      socket.destroy();
      return sw.elapsedMilliseconds;
    } catch (_) {
      return -1;
    }
  }
}
