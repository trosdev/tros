import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../../domain/models/dns_config.dart';

class DnsProbeResult {
  const DnsProbeResult({
    required this.ok,
    this.latencyMs,
    this.resolvedIp,
    this.viaProxy = false,
    this.messageRu,
    this.messageEn,
  });

  final bool ok;
  final int? latencyMs;
  final String? resolvedIp;
  final bool viaProxy;
  final String? messageRu;
  final String? messageEn;

  String message(bool isEn) => (isEn ? messageEn : messageRu) ?? '';
}

/// Real RFC 1035 DNS wire-protocol prober for validating reachability & latency
/// of DoH (`https://`), DoT (`tls://`), TCP (`tcp://`), UDP (`udp://` / IP),
/// HTTP/3 (`h3://` via HTTPS reachability), `local`, and `dhcp://auto`.
class DnsProbeService {
  const DnsProbeService._();

  static final _rng = Random.secure();
  static const _probeDomain = 'example.com';

  /// Builds a valid RFC 1035 Type-A IN query packet with [txId] for [domain].
  static Uint8List buildARecordQuery(String domain, {int? txId}) {
    final id = (txId ?? _rng.nextInt(0xFFFF)) & 0xFFFF;
    final bytes = BytesBuilder(copy: false);
    // Header (12 bytes): ID, Flags=0x0100 (RD=1), QDCOUNT=1, AN/NS/AR=0
    bytes.add([
      (id >> 8) & 0xFF,
      id & 0xFF,
      0x01,
      0x00,
      0x00,
      0x01,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
    ]);
    for (final label in domain.split('.')) {
      final encoded = utf8.encode(label);
      bytes.addByte(encoded.length);
      bytes.add(encoded);
    }
    bytes.addByte(0x00); // root label
    // QTYPE = A (1), QCLASS = IN (1)
    bytes.add([0x00, 0x01, 0x00, 0x01]);
    return bytes.toBytes();
  }

  /// Validates an RFC 1035 response header and extracts the first IPv4 A record
  /// if present (handles DNS name compression pointers).
  static ({bool valid, int rcode, String? firstIpv4}) parseARecordResponse(
    Uint8List packet, {
    required int expectedTxId,
  }) {
    if (packet.length < 12) {
      return (valid: false, rcode: -1, firstIpv4: null);
    }
    final txId = (packet[0] << 8) | packet[1];
    if (txId != (expectedTxId & 0xFFFF)) {
      return (valid: false, rcode: -1, firstIpv4: null);
    }
    final isResponse = (packet[2] & 0x80) != 0;
    if (!isResponse) {
      return (valid: false, rcode: -1, firstIpv4: null);
    }
    final rcode = packet[3] & 0x0F;
    final qdCount = (packet[4] << 8) | packet[5];
    final anCount = (packet[6] << 8) | packet[7];

    var offset = 12;
    int skipName(int pos) {
      var i = pos;
      var hops = 0;
      while (i < packet.length && hops < 64) {
        final len = packet[i];
        if (len == 0) return i + 1;
        if ((len & 0xC0) == 0xC0) return i + 2;
        i += 1 + len;
        hops++;
      }
      return packet.length;
    }

    for (var q = 0; q < qdCount; q++) {
      offset = skipName(offset) + 4;
      if (offset > packet.length) {
        return (valid: true, rcode: rcode, firstIpv4: null);
      }
    }

    String? firstIpv4;
    for (var a = 0; a < anCount; a++) {
      offset = skipName(offset);
      if (offset + 10 > packet.length) break;
      final type = (packet[offset] << 8) | packet[offset + 1];
      final rdLen = (packet[offset + 8] << 8) | packet[offset + 9];
      offset += 10;
      if (offset + rdLen > packet.length) break;
      if (type == 1 && rdLen == 4 && firstIpv4 == null) {
        firstIpv4 =
            '${packet[offset]}.${packet[offset + 1]}.${packet[offset + 2]}.${packet[offset + 3]}';
      }
      offset += rdLen;
    }

    return (valid: true, rcode: rcode, firstIpv4: firstIpv4);
  }

  /// Sends a live DNS probe to [rawAddress] and measures latency.
  /// When [localProxyPort] is provided (for testing remote DNS while the tunnel is
  /// connected), DoH probes are sent through `127.0.0.1:<localProxyPort>`.
  static Future<DnsProbeResult> probe(
    String rawAddress, {
    int? localProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    Duration timeout = const Duration(seconds: 4),
  }) async {
    final validation = DnsConfigCatalog.validate(rawAddress);
    if (!validation.valid || validation.parsed == null) {
      return DnsProbeResult(
        ok: false,
        messageRu: validation.errorRu ?? 'Некорректный адрес DNS.',
        messageEn: validation.errorEn ?? 'Invalid DNS address.',
      );
    }

    final parsed = validation.parsed!;
    try {
      switch (parsed.scheme) {
        case DnsScheme.local:
        case DnsScheme.dhcp:
          return await _probeSystem(parsed.scheme, timeout);
        case DnsScheme.https:
          return await _probeDoH(
            parsed,
            localProxyPort: localProxyPort,
            proxyUsername: proxyUsername,
            proxyPassword: proxyPassword,
            timeout: timeout,
          );
        case DnsScheme.h3:
          return await _probeDoH(
            parsed,
            localProxyPort: localProxyPort,
            proxyUsername: proxyUsername,
            proxyPassword: proxyPassword,
            timeout: timeout,
            isH3Check: true,
          );
        case DnsScheme.tls:
          return await _probeDoT(
            parsed,
            localProxyPort: localProxyPort,
            proxyUsername: proxyUsername,
            proxyPassword: proxyPassword,
            timeout: timeout,
          );
        case DnsScheme.tcp:
          return await _probeTcp(
            parsed,
            localProxyPort: localProxyPort,
            proxyUsername: proxyUsername,
            proxyPassword: proxyPassword,
            timeout: timeout,
          );
        case DnsScheme.udp:
          if (localProxyPort != null && localProxyPort > 0) {
            return await _probeTcp(
              parsed,
              localProxyPort: localProxyPort,
              proxyUsername: proxyUsername,
              proxyPassword: proxyPassword,
              timeout: timeout,
              viaTcpFallbackForUdp: true,
            );
          }
          return await _probeUdp(parsed, timeout: timeout);
        case DnsScheme.quic:
          return await _probeQuicReachability(
            parsed,
            localProxyPort: localProxyPort,
            timeout: timeout,
          );
      }
    } on TimeoutException {
      return const DnsProbeResult(
        ok: false,
        messageRu: 'Таймаут — сервер не ответил (возможно, заблокирован провайдером).',
        messageEn: 'Timed out — server did not respond (possibly blocked by ISP).',
      );
    } on HandshakeException catch (e) {
      return DnsProbeResult(
        ok: false,
        messageRu: 'Ошибка TLS-соединения: ${e.message}',
        messageEn: 'TLS handshake failed: ${e.message}',
      );
    } on SocketException catch (e) {
      return DnsProbeResult(
        ok: false,
        messageRu: 'Нет связи с сервером: ${e.message}',
        messageEn: 'Connection failed: ${e.message}',
      );
    } catch (e) {
      return DnsProbeResult(
        ok: false,
        messageRu: 'Ошибка проверки: $e',
        messageEn: 'Probe failed: $e',
      );
    }
  }

  static Future<DnsProbeResult> _probeSystem(
    DnsScheme scheme,
    Duration timeout,
  ) async {
    final sw = Stopwatch()..start();
    final addrs = await InternetAddress.lookup(_probeDomain).timeout(timeout);
    sw.stop();
    if (addrs.isEmpty) {
      return const DnsProbeResult(
        ok: false,
        messageRu: 'Системный DNS не вернул IP-адрес.',
        messageEn: 'System DNS returned no IP address.',
      );
    }
    final ip = addrs.first.address;
    final labelRu = scheme == DnsScheme.dhcp ? 'DHCP / системный' : 'Системный DNS';
    final labelEn = scheme == DnsScheme.dhcp ? 'DHCP / system' : 'System DNS';
    return DnsProbeResult(
      ok: true,
      latencyMs: sw.elapsedMilliseconds,
      resolvedIp: ip,
      messageRu: '$labelRu работает · ${sw.elapsedMilliseconds} мс ($ip)',
      messageEn: '$labelEn reachable · ${sw.elapsedMilliseconds} ms ($ip)',
    );
  }

  static Future<DnsProbeResult> _probeDoH(
    ParsedDnsAddress parsed, {
    int? localProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    required Duration timeout,
    bool isH3Check = false,
  }) async {
    final txId = _rng.nextInt(0xFFFF);
    final query = buildARecordQuery(_probeDomain, txId: txId);
    final portSuffix = parsed.hasExplicitPort ? ':${parsed.port}' : '';
    final hostPart =
        parsed.host.contains(':') ? '[${parsed.host}]' : parsed.host;
    final uri = Uri.parse('https://$hostPart$portSuffix${parsed.path}');

    final client = HttpClient()..connectionTimeout = timeout;
    final viaProxy = localProxyPort != null && localProxyPort > 0;
    client.findProxy = viaProxy
        ? (_) => 'PROXY 127.0.0.1:$localProxyPort'
        : (_) => 'DIRECT';
    if (viaProxy &&
        proxyUsername != null &&
        proxyUsername.isNotEmpty &&
        proxyPassword != null) {
      client.addProxyCredentials(
        '127.0.0.1',
        localProxyPort,
        '',
        HttpClientBasicCredentials(proxyUsername, proxyPassword),
      );
    }

    try {
      final sw = Stopwatch()..start();
      final req = await client.postUrl(uri).timeout(timeout);
      req.headers.set(HttpHeaders.contentTypeHeader, 'application/dns-message');
      req.headers.set(HttpHeaders.acceptHeader, 'application/dns-message');
      req.contentLength = query.length;
      req.add(query);

      final resp = await req.close().timeout(timeout);
      final chunks = await resp.fold<List<int>>(
        <int>[],
        (acc, data) => acc..addAll(data),
      ).timeout(timeout);
      sw.stop();

      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        return DnsProbeResult(
          ok: false,
          viaProxy: viaProxy,
          messageRu: 'Сервер вернул HTTP ${resp.statusCode}.',
          messageEn: 'Server returned HTTP ${resp.statusCode}.',
        );
      }

      final parsedResp = parseARecordResponse(
        Uint8List.fromList(chunks),
        expectedTxId: txId,
      );
      if (!parsedResp.valid || parsedResp.rcode != 0) {
        return DnsProbeResult(
          ok: false,
          viaProxy: viaProxy,
          messageRu: 'Ответ не является корректным DNS-пакетом (RCODE ${parsedResp.rcode}).',
          messageEn: 'Response is not a valid DNS message (RCODE ${parsedResp.rcode}).',
        );
      }

      final ipStr = parsedResp.firstIpv4 != null ? ' (${parsedResp.firstIpv4})' : '';
      final modeRu = viaProxy ? 'через прокси' : 'напрямую';
      final modeEn = viaProxy ? 'via proxy' : 'direct';
      final h3NoteRu = isH3Check ? ' · проверено по HTTPS' : '';
      final h3NoteEn = isH3Check ? ' · verified via HTTPS' : '';

      return DnsProbeResult(
        ok: true,
        latencyMs: sw.elapsedMilliseconds,
        resolvedIp: parsedResp.firstIpv4,
        viaProxy: viaProxy,
        messageRu:
            'Доступен ($modeRu) · ${sw.elapsedMilliseconds} мс$ipStr$h3NoteRu',
        messageEn:
            'Reachable ($modeEn) · ${sw.elapsedMilliseconds} ms$ipStr$h3NoteEn',
      );
    } finally {
      client.close(force: true);
    }
  }

  /// Opens a raw TCP tunnel through `127.0.0.1:<localProxyPort>` using HTTP CONNECT
  /// (with optional Basic proxy auth) so TCP/DoT DNS probes stay inside the tunnel.
  /// Reads the HTTP response header byte-by-byte via `RawSocket` so zero payload
  /// bytes after `\r\n\r\n` are over-read and the single `StreamSubscription` can
  /// be seamlessly handed off to TCP DNS framing or `RawSecureSocket.secure`.
  static Future<({RawSocket socket, StreamSubscription<RawSocketEvent> sub})>
      _openRawTcpViaHttpConnect({
    required String targetHost,
    required int targetPort,
    required int localProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    required Duration timeout,
  }) async {
    final socket = await RawSocket.connect(
      InternetAddress.loopbackIPv4,
      localProxyPort,
      timeout: timeout,
    );
    StreamSubscription<RawSocketEvent>? sub;
    try {
      final hostHeader =
          targetHost.contains(':') ? '[$targetHost]' : targetHost;
      final reqBuf = StringBuffer()
        ..write('CONNECT $hostHeader:$targetPort HTTP/1.1\r\n')
        ..write('Host: $hostHeader:$targetPort\r\n');
      if (proxyUsername != null &&
          proxyUsername.isNotEmpty &&
          proxyPassword != null) {
        final token = base64Encode(utf8.encode('$proxyUsername:$proxyPassword'));
        reqBuf.write('Proxy-Authorization: Basic $token\r\n');
      }
      reqBuf.write('\r\n');

      final reqBytes = ascii.encode(reqBuf.toString());
      var written = 0;
      while (written < reqBytes.length) {
        final n = socket.write(reqBytes, written, reqBytes.length - written);
        if (n <= 0) break;
        written += n;
      }

      final headerDone = Completer<String>();
      final raw = <int>[];
      sub = socket.listen(
        (event) {
          if (event == RawSocketEvent.read) {
            while (!headerDone.isCompleted) {
              final one = socket.read(1);
              if (one == null || one.isEmpty) break;
              raw.add(one[0]);
              final len = raw.length;
              if (len >= 4 &&
                  raw[len - 4] == 13 &&
                  raw[len - 3] == 10 &&
                  raw[len - 2] == 13 &&
                  raw[len - 1] == 10) {
                headerDone.complete(ascii.decode(raw, allowInvalid: true));
                sub?.pause();
                break;
              }
              if (len > 16384) {
                headerDone.completeError(
                  const SocketException('HTTP CONNECT header too large'),
                );
                break;
              }
            }
          } else if (event == RawSocketEvent.readClosed ||
              event == RawSocketEvent.closed) {
            if (!headerDone.isCompleted) {
              headerDone.completeError(
                const SocketException('Proxy closed connection during CONNECT'),
              );
            }
          }
        },
        onError: (Object err) {
          if (!headerDone.isCompleted) headerDone.completeError(err);
        },
        onDone: () {
          if (!headerDone.isCompleted) {
            headerDone.completeError(
              const SocketException('Proxy closed connection during CONNECT'),
            );
          }
        },
      );

      final responseHead = await headerDone.future.timeout(timeout);
      final firstLine = responseHead.split('\r\n').first;
      final statusMatch =
          RegExp(r'^HTTP/\d\.\d\s+(\d{3})').firstMatch(firstLine);
      final statusCode = int.tryParse(statusMatch?.group(1) ?? '') ?? 0;
      if (statusCode < 200 || statusCode >= 300) {
        throw SocketException('HTTP CONNECT proxy returned $firstLine');
      }
      return (socket: socket, sub: sub);
    } catch (_) {
      await sub?.cancel();
      socket.close();
      rethrow;
    }
  }

  static Future<DnsProbeResult> _exchangeRawTcpFramedDns(
    RawSocket socket,
    StreamSubscription<RawSocketEvent>? existingSub,
    Uint8List query,
    int txId,
    Stopwatch sw,
    Duration timeout, {
    bool viaProxy = false,
    String extraNoteRu = '',
    String extraNoteEn = '',
  }) async {
    final framed = Uint8List(query.length + 2);
    framed[0] = (query.length >> 8) & 0xFF;
    framed[1] = query.length & 0xFF;
    framed.setRange(2, framed.length, query);

    var writeOffset = 0;
    void flushWrite() {
      while (writeOffset < framed.length) {
        final n = socket.write(framed, writeOffset, framed.length - writeOffset);
        if (n <= 0) break;
        writeOffset += n;
      }
    }

    final completer = Completer<Uint8List>();
    final buffer = <int>[];
    int? expectedLen;

    void handleEvent(RawSocketEvent event) {
      if (event == RawSocketEvent.write) {
        flushWrite();
      } else if (event == RawSocketEvent.read) {
        while (true) {
          final chunk = socket.read();
          if (chunk == null || chunk.isEmpty) break;
          buffer.addAll(chunk);
        }
        if (expectedLen == null && buffer.length >= 2) {
          expectedLen = (buffer[0] << 8) | buffer[1];
        }
        if (expectedLen != null && buffer.length >= expectedLen! + 2) {
          if (!completer.isCompleted) {
            completer.complete(
              Uint8List.fromList(buffer.sublist(2, 2 + expectedLen!)),
            );
          }
        }
      } else if (event == RawSocketEvent.readClosed ||
          event == RawSocketEvent.closed) {
        if (!completer.isCompleted) {
          completer.completeError(
            const SocketException('Connection closed before DNS reply'),
          );
        }
      }
    }

    void handleError(Object err) {
      if (!completer.isCompleted) completer.completeError(err);
    }

    void handleDone() {
      if (!completer.isCompleted) {
        completer.completeError(
          const SocketException('Connection closed before DNS reply'),
        );
      }
    }

    late final StreamSubscription<RawSocketEvent> sub;
    if (existingSub != null) {
      sub = existingSub;
      sub.onData(handleEvent);
      sub.onError(handleError);
      sub.onDone(handleDone);
      sub.resume();
    } else {
      sub = socket.listen(
        handleEvent,
        onError: handleError,
        onDone: handleDone,
      );
    }

    flushWrite();
    if (writeOffset < framed.length) {
      socket.writeEventsEnabled = true;
    }

    try {
      final reply = await completer.future.timeout(timeout);
      sw.stop();
      final parsedResp = parseARecordResponse(reply, expectedTxId: txId);
      if (!parsedResp.valid || parsedResp.rcode != 0) {
        return DnsProbeResult(
          ok: false,
          viaProxy: viaProxy,
          messageRu: 'Некорректный DNS-ответ (RCODE ${parsedResp.rcode}).',
          messageEn: 'Invalid DNS reply (RCODE ${parsedResp.rcode}).',
        );
      }
      final ipStr =
          parsedResp.firstIpv4 != null ? ' (${parsedResp.firstIpv4})' : '';
      final modeRu = viaProxy ? 'через прокси' : 'напрямую';
      final modeEn = viaProxy ? 'via proxy' : 'direct';
      return DnsProbeResult(
        ok: true,
        latencyMs: sw.elapsedMilliseconds,
        resolvedIp: parsedResp.firstIpv4,
        viaProxy: viaProxy,
        messageRu:
            'Доступен ($modeRu) · ${sw.elapsedMilliseconds} мс$ipStr$extraNoteRu',
        messageEn:
            'Reachable ($modeEn) · ${sw.elapsedMilliseconds} ms$ipStr$extraNoteEn',
      );
    } finally {
      await sub.cancel();
    }
  }

  static Future<DnsProbeResult> _probeDoT(
    ParsedDnsAddress parsed, {
    int? localProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    required Duration timeout,
  }) async {
    final txId = _rng.nextInt(0xFFFF);
    final query = buildARecordQuery(_probeDomain, txId: txId);
    final targetPort = parsed.port ?? 853;
    final viaProxy = localProxyPort != null && localProxyPort > 0;
    final sw = Stopwatch()..start();
    if (viaProxy) {
      final tunneled = await _openRawTcpViaHttpConnect(
        targetHost: parsed.host,
        targetPort: targetPort,
        localProxyPort: localProxyPort,
        proxyUsername: proxyUsername,
        proxyPassword: proxyPassword,
        timeout: timeout,
      );
      RawSecureSocket? secureSocket;
      try {
        secureSocket = await RawSecureSocket.secure(
          tunneled.socket,
          subscription: tunneled.sub,
          host: parsed.host,
        ).timeout(timeout);
        return await _exchangeRawTcpFramedDns(
          secureSocket,
          null,
          query,
          txId,
          sw,
          timeout,
          viaProxy: true,
        );
      } finally {
        if (secureSocket != null) {
          secureSocket.close();
        } else {
          await tunneled.sub.cancel();
          tunneled.socket.close();
        }
      }
    }

    final socket = await SecureSocket.connect(
      parsed.host,
      targetPort,
      timeout: timeout,
    );
    try {
      return await _exchangeTcpFramedDns(
        socket,
        query,
        txId,
        sw,
        timeout,
        viaProxy: false,
      );
    } finally {
      socket.destroy();
    }
  }

  static Future<DnsProbeResult> _probeTcp(
    ParsedDnsAddress parsed, {
    int? localProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    required Duration timeout,
    bool viaTcpFallbackForUdp = false,
  }) async {
    final txId = _rng.nextInt(0xFFFF);
    final query = buildARecordQuery(_probeDomain, txId: txId);
    final targetPort = parsed.port ?? 53;
    final viaProxy = localProxyPort != null && localProxyPort > 0;
    final sw = Stopwatch()..start();
    if (viaProxy) {
      final tunneled = await _openRawTcpViaHttpConnect(
        targetHost: parsed.host,
        targetPort: targetPort,
        localProxyPort: localProxyPort,
        proxyUsername: proxyUsername,
        proxyPassword: proxyPassword,
        timeout: timeout,
      );
      try {
        return await _exchangeRawTcpFramedDns(
          tunneled.socket,
          tunneled.sub,
          query,
          txId,
          sw,
          timeout,
          viaProxy: true,
          extraNoteRu: viaTcpFallbackForUdp ? ' · TCP через прокси' : '',
          extraNoteEn: viaTcpFallbackForUdp ? ' · TCP via proxy' : '',
        );
      } finally {
        tunneled.socket.close();
      }
    }

    final socket = await Socket.connect(
      parsed.host,
      targetPort,
      timeout: timeout,
    );
    try {
      return await _exchangeTcpFramedDns(
        socket,
        query,
        txId,
        sw,
        timeout,
        viaProxy: false,
      );
    } finally {
      socket.destroy();
    }
  }

  static Future<DnsProbeResult> _exchangeTcpFramedDns(
    Socket socket,
    Uint8List query,
    int txId,
    Stopwatch sw,
    Duration timeout, {
    bool viaProxy = false,
    String extraNoteRu = '',
    String extraNoteEn = '',
  }) async {
    final framed = Uint8List(query.length + 2);
    framed[0] = (query.length >> 8) & 0xFF;
    framed[1] = query.length & 0xFF;
    framed.setRange(2, framed.length, query);
    socket.add(framed);
    await socket.flush();

    final completer = Completer<Uint8List>();
    final buffer = <int>[];
    int? expectedLen;
    late final StreamSubscription<Uint8List> sub;
    sub = socket.listen(
      (chunk) {
        buffer.addAll(chunk);
        if (expectedLen == null && buffer.length >= 2) {
          expectedLen = (buffer[0] << 8) | buffer[1];
        }
        if (expectedLen != null && buffer.length >= expectedLen! + 2) {
          if (!completer.isCompleted) {
            completer.complete(
              Uint8List.fromList(buffer.sublist(2, 2 + expectedLen!)),
            );
          }
          unawaited(sub.cancel());
        }
      },
      onError: (Object err) {
        if (!completer.isCompleted) completer.completeError(err);
      },
      onDone: () {
        if (!completer.isCompleted) {
          completer.completeError(
            const SocketException('Connection closed before DNS reply'),
          );
        }
      },
    );

    final reply = await completer.future.timeout(timeout);
    sw.stop();
    final parsedResp = parseARecordResponse(reply, expectedTxId: txId);
    if (!parsedResp.valid || parsedResp.rcode != 0) {
      return DnsProbeResult(
        ok: false,
        viaProxy: viaProxy,
        messageRu: 'Некорректный DNS-ответ (RCODE ${parsedResp.rcode}).',
        messageEn: 'Invalid DNS reply (RCODE ${parsedResp.rcode}).',
      );
    }
    final ipStr = parsedResp.firstIpv4 != null ? ' (${parsedResp.firstIpv4})' : '';
    final modeRu = viaProxy ? 'через прокси' : 'напрямую';
    final modeEn = viaProxy ? 'via proxy' : 'direct';
    return DnsProbeResult(
      ok: true,
      latencyMs: sw.elapsedMilliseconds,
      resolvedIp: parsedResp.firstIpv4,
      viaProxy: viaProxy,
      messageRu:
          'Доступен ($modeRu) · ${sw.elapsedMilliseconds} мс$ipStr$extraNoteRu',
      messageEn:
          'Reachable ($modeEn) · ${sw.elapsedMilliseconds} ms$ipStr$extraNoteEn',
    );
  }

  static Future<DnsProbeResult> _probeUdp(
    ParsedDnsAddress parsed, {
    required Duration timeout,
  }) async {
    final targetIp = parsed.isIpLiteral
        ? InternetAddress(parsed.host)
        : (await InternetAddress.lookup(parsed.host).timeout(timeout)).first;
    final txId = _rng.nextInt(0xFFFF);
    final query = buildARecordQuery(_probeDomain, txId: txId);

    final bindAddr = targetIp.type == InternetAddressType.IPv6
        ? InternetAddress.anyIPv6
        : InternetAddress.anyIPv4;
    final sock = await RawDatagramSocket.bind(bindAddr, 0);
    final completer = Completer<Uint8List>();
    late final StreamSubscription<RawSocketEvent> sub;

    try {
      final sw = Stopwatch()..start();
      sub = sock.listen(
        (event) {
          if (event != RawSocketEvent.read) return;
          final dg = sock.receive();
          if (dg == null || dg.data.length < 12) return;
          final id = (dg.data[0] << 8) | dg.data[1];
          if (id == (txId & 0xFFFF) && !completer.isCompleted) {
            completer.complete(Uint8List.fromList(dg.data));
          }
        },
        onError: (Object err) {
          if (!completer.isCompleted) completer.completeError(err);
        },
      );

      sock.send(query, targetIp, parsed.port ?? 53);
      final reply = await completer.future.timeout(timeout);
      sw.stop();

      final parsedResp = parseARecordResponse(reply, expectedTxId: txId);
      if (!parsedResp.valid || parsedResp.rcode != 0) {
        return DnsProbeResult(
          ok: false,
          messageRu: 'Некорректный UDP DNS-ответ (RCODE ${parsedResp.rcode}).',
          messageEn: 'Invalid UDP DNS reply (RCODE ${parsedResp.rcode}).',
        );
      }
      final ipStr =
          parsedResp.firstIpv4 != null ? ' (${parsedResp.firstIpv4})' : '';
      return DnsProbeResult(
        ok: true,
        latencyMs: sw.elapsedMilliseconds,
        resolvedIp: parsedResp.firstIpv4,
        messageRu: 'Доступен · ${sw.elapsedMilliseconds} мс$ipStr',
        messageEn: 'Reachable · ${sw.elapsedMilliseconds} ms$ipStr',
      );
    } finally {
      await sub.cancel();
      sock.close();
    }
  }

  /// Builds a 1200-byte RFC 9000 §6 / §17.2.1 QUIC grease-version Initial packet
  /// that forces any live QUIC/DoQ server to immediately return a Version Negotiation
  /// response echoing back [scid] and [dcid].
  static Uint8List buildQuicVersionNegotiationProbe({
    required Uint8List dcid,
    required Uint8List scid,
  }) {
    final pkt = Uint8List(1200);
    pkt[0] = 0xC0; // Long header (0x80) | Fixed bit (0x40) | Initial (0x00)
    // Reserved grease version 0x0A0A0A0A per RFC 9000 §15 -> guaranteed VN reply.
    pkt[1] = 0x0A;
    pkt[2] = 0x0A;
    pkt[3] = 0x0A;
    pkt[4] = 0x0A;
    pkt[5] = dcid.length;
    pkt.setRange(6, 6 + dcid.length, dcid);
    final scidLenPos = 6 + dcid.length;
    pkt[scidLenPos] = scid.length;
    pkt.setRange(scidLenPos + 1, scidLenPos + 1 + scid.length, scid);
    return pkt;
  }

  /// Validates an RFC 9000 §17.2.1 QUIC Version Negotiation reply packet.
  static bool isValidQuicVersionNegotiationReply(
    Uint8List packet, {
    required Uint8List expectedDcid,
    required Uint8List expectedScid,
  }) {
    // Min size: 1 (flags) + 4 (version=0) + 1 (dcidLen) + scid + 1 (scidLen) + dcid + 4 (1 version)
    final minLen = 7 + expectedScid.length + expectedDcid.length + 4;
    if (packet.length < minLen) return false;
    if ((packet[0] & 0x80) == 0) return false; // Must be Long Header
    if (packet[1] != 0 || packet[2] != 0 || packet[3] != 0 || packet[4] != 0) {
      return false; // Version Negotiation uses version 0x00000000
    }
    final replyDcidLen = packet[5];
    if (replyDcidLen != expectedScid.length) return false;
    for (var i = 0; i < replyDcidLen; i++) {
      if (packet[6 + i] != expectedScid[i]) return false;
    }
    final scidLenPos = 6 + replyDcidLen;
    final replyScidLen = packet[scidLenPos];
    if (replyScidLen != expectedDcid.length) return false;
    for (var i = 0; i < replyScidLen; i++) {
      if (packet[scidLenPos + 1 + i] != expectedDcid[i]) return false;
    }
    return true;
  }

  /// Sends a real RFC 9000 QUIC Version Negotiation probe over UDP to verify
  /// live DoQ server reachability and RTT (never returns a fake 0ms OK offline).
  static Future<DnsProbeResult> _probeQuicReachability(
    ParsedDnsAddress parsed, {
    int? localProxyPort,
    required Duration timeout,
  }) async {
    if (localProxyPort != null && localProxyPort > 0) {
      return const DnsProbeResult(
        ok: false,
        viaProxy: true,
        messageRu:
            'Прямая проверка QUIC (DoQ) через HTTP-прокси недоступна — транспорт проверит ядро при подключении.',
        messageEn:
            'Direct QUIC (DoQ) probe over HTTP proxy is unavailable — verified by the core on connect.',
      );
    }

    final targetIp = parsed.isIpLiteral
        ? InternetAddress(parsed.host)
        : (await InternetAddress.lookup(parsed.host).timeout(timeout)).first;

    final dcid = Uint8List.fromList(List.generate(8, (_) => _rng.nextInt(256)));
    final scid = Uint8List.fromList(List.generate(8, (_) => _rng.nextInt(256)));
    final probePacket = buildQuicVersionNegotiationProbe(
      dcid: dcid,
      scid: scid,
    );

    final bindAddr = targetIp.type == InternetAddressType.IPv6
        ? InternetAddress.anyIPv6
        : InternetAddress.anyIPv4;
    final sock = await RawDatagramSocket.bind(bindAddr, 0);
    final completer = Completer<Uint8List>();
    late final StreamSubscription<RawSocketEvent> sub;

    try {
      final sw = Stopwatch()..start();
      sub = sock.listen(
        (event) {
          if (event != RawSocketEvent.read) return;
          final dg = sock.receive();
          if (dg == null) return;
          final data = Uint8List.fromList(dg.data);
          if (isValidQuicVersionNegotiationReply(
                data,
                expectedDcid: dcid,
                expectedScid: scid,
              ) &&
              !completer.isCompleted) {
            completer.complete(data);
          }
        },
        onError: (Object err) {
          if (!completer.isCompleted) completer.completeError(err);
        },
      );

      sock.send(probePacket, targetIp, parsed.port ?? 853);
      await completer.future.timeout(timeout);
      sw.stop();

      return DnsProbeResult(
        ok: true,
        latencyMs: sw.elapsedMilliseconds,
        resolvedIp: targetIp.address,
        messageRu:
            'QUIC (DoQ) доступен · ${sw.elapsedMilliseconds} мс (${targetIp.address})',
        messageEn:
            'QUIC (DoQ) reachable · ${sw.elapsedMilliseconds} ms (${targetIp.address})',
      );
    } finally {
      await sub.cancel();
      sock.close();
    }
  }
}
