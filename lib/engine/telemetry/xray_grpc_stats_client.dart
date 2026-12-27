import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

class XrayTrafficSample {
  const XrayTrafficSample({required this.downBytes, required this.upBytes});

  final int downBytes;
  final int upBytes;
}

/// Zero-dependency persistent HTTP/2 (h2c) gRPC client for Xray-core's
/// `StatsService.QueryStats` API (`127.0.0.1:<port>`).
///
/// Eliminates the 1 Hz `xray.exe api statsquery` process-spawn storm:
/// holds a single loopback TCP+HTTP/2 socket and sends ~50-byte unary gRPC
/// frames with automatic flow-control window replenishment and reconnection.
class XrayGrpcStatsClient {
  XrayGrpcStatsClient({required this.port});

  final int port;

  Socket? _socket;
  Future<bool>? _connecting;
  StreamSubscription<Uint8List>? _sub;
  final BytesBuilder _rxBuf = BytesBuilder(copy: false);
  final Map<int, _PendingStream> _pending = {};
  int _nextStreamId = 1;
  bool _closed = false;

  static final Uint8List _clientPreface = Uint8List.fromList(
    utf8.encode('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'),
  );
  static final Uint8List _emptySettingsFrame =
      Uint8List.fromList([0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
  static final Uint8List _settingsAckFrame =
      Uint8List.fromList([0, 0, 0, 0x04, 0x01, 0, 0, 0, 0]);

  Future<bool> _ensureConnected() async {
    if (_closed) return false;
    if (_socket != null) return true;
    return _connecting ??= _connect().whenComplete(() => _connecting = null);
  }

  Future<bool> _connect() async {
    try {
      final sock = await Socket.connect(
        InternetAddress.loopbackIPv4,
        port,
        timeout: const Duration(seconds: 2),
      );
      if (_closed) {
        sock.destroy();
        return false;
      }
      sock.setOption(SocketOption.tcpNoDelay, true);
      _socket = sock;
      _nextStreamId = 1;
      _rxBuf.clear();

      // Send HTTP/2 connection preface + empty SETTINGS frame.
      sock.add(_clientPreface);
      sock.add(_emptySettingsFrame);

      void dropCurrent() {
        if (identical(_socket, sock)) _dropConnection();
      }
      _sub = sock.listen(
        (chunk) {
          if (identical(_socket, sock)) _onBytes(chunk);
        },
        onError: (_) => dropCurrent(),
        onDone: dropCurrent,
        cancelOnError: true,
      );
      return true;
    } catch (_) {
      _dropConnection();
      return false;
    }
  }

  /// Queries cumulative/delta outbound traffic counters via gRPC `QueryStats`.
  /// When [allowedOutboundTags] is provided, sums only those egress outbound tags;
  /// otherwise automatically deduplicates multi-hop Xray chain tags (`chain-entry`,
  /// `*-detour-*`, and intermediate `proxy` when `chain-exit` is present) so
  /// 2-hop / 3-hop chains never double/triple-count traffic.
  Future<XrayTrafficSample?> queryOutboundTraffic({
    String pattern = 'outbound>>>',
    bool reset = false,
    Set<String>? allowedOutboundTags,
    Duration timeout = const Duration(seconds: 2),
  }) async {
    if (_closed) return null;
    if (_nextStreamId > 0x7FFFFF00) {
      _dropConnection();
    }
    if (!await _ensureConnected()) return null;

    final sock = _socket;
    if (sock == null) return null;

    final streamId = _nextStreamId;
    _nextStreamId += 2;

    final completer = Completer<Uint8List>();
    _pending[streamId] = _PendingStream(completer);

    try {
      final headerBlock = _encodeGrpcHeaders(
        path: '/xray.app.stats.command.StatsService/QueryStats',
        authority: '127.0.0.1:$port',
      );
      final grpcBody = _encodeQueryStatsRequest(pattern: pattern, reset: reset);

      // Frame 1: HEADERS (type=0x01, flags=END_HEADERS 0x04)
      sock.add(_buildFrame(0x01, 0x04, streamId, headerBlock));
      // Frame 2: DATA (type=0x00, flags=END_STREAM 0x01)
      sock.add(_buildFrame(0x00, 0x01, streamId, grpcBody));

      final rawData = await completer.future.timeout(timeout);
      // A trailers-only error or partial message is not a counter reset.
      if (rawData.length < 5 || rawData[0] != 0 ||
          ByteData.sublistView(rawData).getUint32(1) != rawData.length - 5) {
        return null;
      }
      return parseQueryStatsResponse(
        rawData,
        allowedOutboundTags: allowedOutboundTags,
      );
    } catch (_) {
      if (identical(_socket, sock)) {
        _pending.remove(streamId);
        _dropConnection();
      }
      return null;
    }
  }

  void _onBytes(Uint8List chunk) {
    _rxBuf.add(chunk);
    var data = _rxBuf.takeBytes();
    var offset = 0;

    while (data.length - offset >= 9) {
      final len =
          (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2];
      if (len > 1 << 20) {
        _dropConnection();
        return;
      }
      if (data.length - offset < 9 + len) break;

      final type = data[offset + 3];
      final flags = data[offset + 4];
      final streamId = ((data[offset + 5] & 0x7F) << 24) |
          (data[offset + 6] << 16) |
          (data[offset + 7] << 8) |
          data[offset + 8];
      final payloadStart = offset + 9;
      final payloadEnd = payloadStart + len;
      offset = payloadEnd;

      _handleFrame(
        type: type,
        flags: flags,
        streamId: streamId,
        payload: Uint8List.sublistView(data, payloadStart, payloadEnd),
      );
    }

    if (offset < data.length) {
      _rxBuf.add(Uint8List.sublistView(data, offset));
    }
  }

  void _handleFrame({
    required int type,
    required int flags,
    required int streamId,
    required Uint8List payload,
  }) {
    final sock = _socket;
    switch (type) {
      case 0x04: // SETTINGS
        if ((flags & 0x01) == 0 && sock != null) {
          sock.add(_settingsAckFrame);
        }
      case 0x06: // PING
        if ((flags & 0x01) == 0 && payload.length == 8 && sock != null) {
          sock.add(_buildFrame(0x06, 0x01, 0, payload));
        }
      case 0x00: // DATA
        var body = payload;
        if ((flags & 0x08) != 0 && payload.isNotEmpty) {
          final padLen = payload[0];
          final end = payload.length - padLen;
          if (end >= 1) {
            body = Uint8List.sublistView(payload, 1, end);
          }
        }
        final st = _pending[streamId];
        if (st != null && body.isNotEmpty) {
          if (st.data.length + body.length > 1 << 20) {
            _dropConnection();
            return;
          }
          st.data.add(body);
        }
        // Replenish connection flow-control window always, and stream window
        // ONLY when END_STREAM (0x01) is NOT set (RFC 9113 §6.9).
        final isEndStream = (flags & 0x01) != 0;
        if (payload.isNotEmpty && sock != null) {
          final inc = _uint32Be(payload.length);
          sock.add(_buildFrame(0x08, 0x00, 0, inc));
          if (streamId > 0 && !isEndStream) {
            sock.add(_buildFrame(0x08, 0x00, streamId, inc));
          }
        }
        if (isEndStream) {
          _completeStream(streamId);
        }
      case 0x01: // HEADERS (response headers or trailing gRPC status)
        if ((flags & 0x01) != 0) {
          _completeStream(streamId);
        }
      case 0x03: // RST_STREAM
        final st = _pending.remove(streamId);
        if (st != null && !st.completer.isCompleted) {
          st.completer.completeError(StateError('HTTP/2 RST_STREAM'));
        }
      case 0x07: // GOAWAY
        _dropConnection();
      default:
        break;
    }
  }

  void _completeStream(int streamId) {
    final st = _pending.remove(streamId);
    if (st != null && !st.completer.isCompleted) {
      st.completer.complete(st.data.takeBytes());
    }
  }

  void _dropConnection() {
    _sub?.cancel();
    _sub = null;
    try {
      _socket?.destroy();
    } catch (_) {}
    _socket = null;
    _rxBuf.clear();

    if (_pending.isNotEmpty) {
      final copy = List<_PendingStream>.from(_pending.values);
      _pending.clear();
      for (final st in copy) {
        if (!st.completer.isCompleted) {
          st.completer.completeError(StateError('HTTP/2 connection closed'));
        }
      }
    }
  }

  Future<void> close() async {
    _closed = true;
    _dropConnection();
  }

  static Uint8List _buildFrame(
    int type,
    int flags,
    int streamId,
    Uint8List payload,
  ) {
    final len = payload.length;
    final out = Uint8List(9 + len);
    out[0] = (len >> 16) & 0xFF;
    out[1] = (len >> 8) & 0xFF;
    out[2] = len & 0xFF;
    out[3] = type & 0xFF;
    out[4] = flags & 0xFF;
    out[5] = (streamId >> 24) & 0x7F;
    out[6] = (streamId >> 16) & 0xFF;
    out[7] = (streamId >> 8) & 0xFF;
    out[8] = streamId & 0xFF;
    out.setRange(9, 9 + len, payload);
    return out;
  }

  static Uint8List _uint32Be(int v) => Uint8List.fromList([
        (v >> 24) & 0xFF,
        (v >> 16) & 0xFF,
        (v >> 8) & 0xFF,
        v & 0xFF,
      ]);

  /// Encodes minimal RFC 7541 HPACK headers (static indices + literal without indexing).
  static Uint8List _encodeGrpcHeaders({
    required String path,
    required String authority,
  }) {
    final b = BytesBuilder(copy: false);
    // :method = POST (static table index 3 -> 0x83)
    b.addByte(0x83);
    // :scheme = http (static table index 6 -> 0x86)
    b.addByte(0x86);
    // :path (literal without indexing, static name index 4 -> 0x04)
    b.addByte(0x04);
    _writeHpackString(b, path);
    // :authority (literal without indexing, static name index 1 -> 0x01)
    b.addByte(0x01);
    _writeHpackString(b, authority);
    // content-type: application/grpc
    b.addByte(0x00);
    _writeHpackString(b, 'content-type');
    _writeHpackString(b, 'application/grpc');
    // te: trailers (required by gRPC spec)
    b.addByte(0x00);
    _writeHpackString(b, 'te');
    _writeHpackString(b, 'trailers');
    return b.takeBytes();
  }

  static void _writeHpackString(BytesBuilder b, String s) {
    final bytes = utf8.encode(s);
    // 7-bit prefix integer with H=0 (raw UTF-8, no Huffman).
    if (bytes.length < 127) {
      b.addByte(bytes.length);
    } else {
      b.addByte(127);
      var rem = bytes.length - 127;
      while (rem >= 128) {
        b.addByte((rem & 0x7F) | 0x80);
        rem >>= 7;
      }
      b.addByte(rem);
    }
    b.add(bytes);
  }

  /// Encodes a gRPC length-prefixed `QueryStatsRequest` protobuf payload.
  static Uint8List _encodeQueryStatsRequest({
    required String pattern,
    required bool reset,
  }) {
    final proto = BytesBuilder(copy: false);
    if (pattern.isNotEmpty) {
      final pBytes = utf8.encode(pattern);
      proto.addByte(0x0A); // field 1 (string)
      _writeVarint(proto, pBytes.length);
      proto.add(pBytes);
    }
    if (reset) {
      proto.addByte(0x10); // field 2 (bool)
      proto.addByte(0x01);
    }
    final payload = proto.takeBytes();
    final frame = Uint8List(5 + payload.length);
    frame[0] = 0x00; // uncompressed
    frame[1] = (payload.length >> 24) & 0xFF;
    frame[2] = (payload.length >> 16) & 0xFF;
    frame[3] = (payload.length >> 8) & 0xFF;
    frame[4] = payload.length & 0xFF;
    frame.setRange(5, 5 + payload.length, payload);
    return frame;
  }

  static void _writeVarint(BytesBuilder b, int v) {
    var val = v;
    while (val >= 0x80) {
      b.addByte((val & 0x7F) | 0x80);
      val >>= 7;
    }
    b.addByte(val);
  }

  /// Decodes gRPC length-prefixed `QueryStatsResponse` protobuf and accurately
  /// aggregates outbound traffic without double-counting multi-hop chains.
  static XrayTrafficSample parseQueryStatsResponse(
    Uint8List grpcData, {
    Set<String>? allowedOutboundTags,
  }) {
    if (grpcData.length < 5) {
      return const XrayTrafficSample(downBytes: 0, upBytes: 0);
    }
    final msgLen = (grpcData[1] << 24) |
        (grpcData[2] << 16) |
        (grpcData[3] << 8) |
        grpcData[4];
    final start = 5;
    final end = (start + msgLen).clamp(start, grpcData.length);

    final upByTag = <String, int>{};
    final downByTag = <String, int>{};
    var pos = start;

    while (pos < end) {
      final tagRes = _readVarint(grpcData, pos, end);
      if (tagRes == null) break;
      final tag = tagRes.$1;
      pos = tagRes.$2;
      final fieldNum = tag >> 3;
      final wireType = tag & 0x07;

      if (fieldNum == 1 && wireType == 2) {
        final lenRes = _readVarint(grpcData, pos, end);
        if (lenRes == null) break;
        final subLen = lenRes.$1;
        pos = lenRes.$2;
        final subEnd = (pos + subLen).clamp(pos, end);
        final stat = _parseStatMessage(grpcData, pos, subEnd);
        pos = subEnd;
        final name = stat.$1;
        final value = stat.$2;
        final outboundTag = _extractOutboundTag(name);
        if (name.endsWith('>>>uplink')) {
          upByTag[outboundTag] = (upByTag[outboundTag] ?? 0) + value;
        } else if (name.endsWith('>>>downlink')) {
          downByTag[outboundTag] = (downByTag[outboundTag] ?? 0) + value;
        }
      } else {
        pos = _skipWireField(grpcData, pos, end, wireType);
      }
    }

    final allTags = <String>{...upByTag.keys, ...downByTag.keys};
    final hasChainExit = allTags.contains('chain-exit');

    bool includeTag(String tag) {
      if (allowedOutboundTags != null) {
        return allowedOutboundTags.contains(tag);
      }
      if (tag == 'chain-entry' ||
          tag == 'api' ||
          tag == 'block' ||
          tag == 'fragment-direct' ||
          tag.contains('-detour-')) {
        return false;
      }
      if (hasChainExit && tag == 'proxy') {
        return false;
      }
      return true;
    }

    var up = 0;
    var down = 0;
    for (final tag in allTags) {
      if (!includeTag(tag)) continue;
      up += upByTag[tag] ?? 0;
      down += downByTag[tag] ?? 0;
    }
    return XrayTrafficSample(downBytes: down, upBytes: up);
  }

  static String _extractOutboundTag(String statName) {
    // Format: `outbound>>><tag>>>>traffic>>>uplink|downlink`
    const prefix = 'outbound>>>';
    if (!statName.startsWith(prefix)) return statName;
    final rest = statName.substring(prefix.length);
    final idx = rest.indexOf('>>>');
    return idx >= 0 ? rest.substring(0, idx) : rest;
  }

  static (String, int) _parseStatMessage(Uint8List buf, int start, int end) {
    var name = '';
    var value = 0;
    var pos = start;
    while (pos < end) {
      final tagRes = _readVarint(buf, pos, end);
      if (tagRes == null) break;
      final tag = tagRes.$1;
      pos = tagRes.$2;
      final fieldNum = tag >> 3;
      final wireType = tag & 0x07;
      if (fieldNum == 1 && wireType == 2) {
        final lenRes = _readVarint(buf, pos, end);
        if (lenRes == null) break;
        final sLen = lenRes.$1;
        pos = lenRes.$2;
        final sEnd = (pos + sLen).clamp(pos, end);
        name = utf8.decode(Uint8List.sublistView(buf, pos, sEnd), allowMalformed: true);
        pos = sEnd;
      } else if (fieldNum == 2 && wireType == 0) {
        final valRes = _readVarint(buf, pos, end);
        if (valRes == null) break;
        value = valRes.$1;
        pos = valRes.$2;
      } else {
        pos = _skipWireField(buf, pos, end, wireType);
      }
    }
    return (name, value);
  }

  static (int, int)? _readVarint(Uint8List buf, int pos, int end) {
    var result = 0;
    var shift = 0;
    var p = pos;
    while (p < end && shift < 64) {
      final byte = buf[p++];
      result |= (byte & 0x7F) << shift;
      if ((byte & 0x80) == 0) return (result, p);
      shift += 7;
    }
    return null;
  }

  static int _skipWireField(Uint8List buf, int pos, int end, int wireType) {
    switch (wireType) {
      case 0: // varint
        final r = _readVarint(buf, pos, end);
        return r?.$2 ?? end;
      case 1: // 64-bit
        return (pos + 8).clamp(pos, end);
      case 2: // length-delimited
        final r = _readVarint(buf, pos, end);
        if (r == null) return end;
        return (r.$2 + r.$1).clamp(pos, end);
      case 5: // 32-bit
        return (pos + 4).clamp(pos, end);
      default:
        return end;
    }
  }
}

class _PendingStream {
  _PendingStream(this.completer);

  final Completer<Uint8List> completer;
  final BytesBuilder data = BytesBuilder(copy: false);
}
