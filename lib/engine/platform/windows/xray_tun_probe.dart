import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import '../../../data/services/dns_probe_service.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/xray_tun_plan.dart';

/// The service first checks Windows' route table. Here the unelevated app
/// verifies the UDP DNS path and a full authenticated TLS handshake. No
/// system proxy, fallback resolver, redirects or user credentials are used.
class XrayTunProbe {
  static Uri target(String configured) {
    final uri = Uri.tryParse(configured);
    if (uri != null &&
        uri.scheme == 'https' &&
        uri.userInfo.isEmpty &&
        uri.host.isNotEmpty &&
        uri.host.length <= 253 &&
        uri.port > 0 &&
        uri.port <= 65535 &&
        InternetAddress.tryParse(uri.host) == null &&
        uri.host.contains('.') &&
        uri.host
            .split('.')
            .every((s) => RegExp(r'^[a-z0-9-]{1,63}$').hasMatch(s))) {
      return Uri(scheme: 'https', host: uri.host, port: uri.port);
    }
    // The existing default is a plaintext HTTP/204 URL. Use only its host.
    return Uri.https(Uri.parse(AppSettings.defaultConnectionTestUrl).host, '/');
  }

  static String? parseReply(
    Uint8List query,
    Datagram reply, {
    String resolver = XrayTunPlan.dnsAddress,
    bool allowSynthetic = false,
  }) {
    if (reply.address.address != resolver ||
        reply.port != 53 ||
        query.length < 17 ||
        reply.data.length < query.length) {
      return null;
    }
    final packet = reply.data;
    if (packet[2] & 0x7a != 0 || packet[4] != 0 || packet[5] != 1) return null;
    for (var i = 12; i < query.length; i++) {
      if (query[i] != packet[i]) return null;
    }
    final result = DnsProbeService.parseARecordResponse(
      packet,
      expectedTxId: (query[0] << 8) | query[1],
    );
    final ip = result.firstIpv4;
    return result.valid &&
            result.rcode == 0 &&
            ip != null &&
            (XrayTunPlan.publicV4(ip) ||
                (allowSynthetic &&
                    (ip.startsWith('198.18.') || ip.startsWith('198.19.'))))
        ? ip
        : null;
  }

  static Future<String> _resolve(
    InternetAddress source,
    String host,
    String resolver,
    Future<void> cancelled,
  ) async {
    final query = DnsProbeService.buildARecordQuery(host);
    final socket = await RawDatagramSocket.bind(source, 0, reuseAddress: false);
    unawaited(cancelled.then((_) => socket.close()));
    try {
      socket.writeEventsEnabled = false;
      final sent = socket.send(query, InternetAddress(resolver), 53);
      if (sent != query.length) throw const SocketException('Xray TUN DNS');
      return await socket
          .where((e) => e == RawSocketEvent.read)
          .map((_) => socket.receive())
          .map(
            (d) => d == null
                ? null
                : parseReply(
                    query,
                    d,
                    resolver: resolver,
                    allowSynthetic: resolver != XrayTunPlan.dnsAddress,
                  ),
          )
          .where((ip) => ip != null)
          .cast<String>()
          .first
          .timeout(const Duration(seconds: 4));
    } finally {
      socket.close();
    }
  }

  static Future<void> verify(String configured, Future<void> cancelled) =>
      checkPath(configured, cancelled, native: true);

  /// Both modes use the same test host, source-bound DNS and authenticated
  /// TLS handshake. A synthetic address is valid only on the sing-box TUN.
  static Future<void> checkPath(
    String configured,
    Future<void> cancelled, {
    required bool native,
    void Function(int ms)? onDns,
    void Function(int ms)? onConnect,
    void Function(int ms)? onTls,
  }) async {
    bool stopped = false;
    unawaited(
      cancelled.then((_) {
        stopped = true;
      }),
    );
    final uri = target(configured);
    final source = InternetAddress(native ? XrayTunPlan.address : '172.19.0.1');
    final resolver = native ? XrayTunPlan.dnsAddress : '172.19.0.2';
    final stage = Stopwatch()..start();
    final ip = await _resolve(source, uri.host, resolver, cancelled);
    if (stopped) return;
    onDns?.call(stage.elapsedMilliseconds);
    stage.reset();
    final socket = await RawSocket.connect(
      InternetAddress(ip),
      uri.port,
      sourceAddress: source,
      timeout: const Duration(seconds: 1),
    );
    try {
      if (stopped) return;
      onConnect?.call(stage.elapsedMilliseconds);
      unawaited(cancelled.then((_) => socket.close()));
      stage.reset();
      final tls = await RawSecureSocket.secure(
        socket,
        host: uri.host,
      ).timeout(const Duration(seconds: 3));
      if (!stopped) onTls?.call(stage.elapsedMilliseconds);
      unawaited(tls.close());
    } finally {
      unawaited(socket.close());
    }
  }
}
