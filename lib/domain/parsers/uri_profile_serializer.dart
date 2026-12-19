import 'dart:convert';

import '../models/server_profile.dart';
import '../models/vpn_protocol.dart';
import 'wireguard_parser.dart';

/// Serializes a canonical [ServerProfile] back into a standard share URI
/// (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `wg://`, `awg://`).
class UriProfileSerializer {
  const UriProfileSerializer._();

  static String? serialize(ServerProfile p) {
    switch (p.protocol) {
      case VpnProtocol.vless:
        return _serializeVless(p);
      case VpnProtocol.vmess:
        return _serializeVmess(p);
      case VpnProtocol.trojan:
        return _serializeTrojan(p);
      case VpnProtocol.shadowsocks:
        return _serializeShadowsocks(p);
      case VpnProtocol.hysteria2:
        return _serializeHysteria2(p);
      case VpnProtocol.tuic:
        return _serializeTuic(p);
      case VpnProtocol.wireguard:
      case VpnProtocol.amneziaWg:
        return _serializeWireGuard(p);
      case VpnProtocol.ssh:
        return _serializeSsh(p);
      case VpnProtocol.socks:
        return _serializeSocks(p);
      case VpnProtocol.http:
        return _serializeHttp(p);
      case VpnProtocol.raw:
        return p.rawConfig;
    }
  }

  static String _serializeVless(ServerProfile p) {
    final extraRaw = p.extraParams['xhttpExtra'];
    String? extraStr;
    if (extraRaw is Map<String, dynamic> && extraRaw.isNotEmpty) {
      extraStr = jsonEncode(extraRaw);
    } else if (extraRaw is String && extraRaw.trim().isNotEmpty) {
      extraStr = extraRaw.trim();
    }

    final q = <String, String>{
      'encryption': p.encryption.isEmpty ? 'none' : p.encryption,
      'type': p.transport.id,
      if (p.security == SecurityType.tls || p.security == SecurityType.reality)
        'security': p.security.id,
      if (p.flow.isNotEmpty) 'flow': p.flow,
      if (p.sni.isNotEmpty) 'sni': p.sni,
      if (p.fingerprint.isNotEmpty) 'fp': p.fingerprint,
      if (p.alpn.isNotEmpty) 'alpn': p.alpn.join(','),
      if (p.allowInsecure) 'allowInsecure': '1',
      if (p.security == SecurityType.reality && p.publicKey.isNotEmpty)
        'pbk': p.publicKey,
      if (p.security == SecurityType.reality && p.shortId.isNotEmpty)
        'sid': p.shortId,
      if (p.spiderX.isNotEmpty) 'spx': p.spiderX,
      if (p.path.isNotEmpty) 'path': p.path,
      if (p.host.isNotEmpty) 'host': p.host,
      if (p.serviceName.isNotEmpty) 'serviceName': p.serviceName,
      if (p.transport == TransportType.xhttp && p.xhttpMode.isNotEmpty)
        'mode': p.xhttpMode,
      'extra': ?extraStr,
    };

    return Uri(
      scheme: 'vless',
      userInfo: p.uuidOrPassword,
      host: p.address,
      port: p.port,
      queryParameters: q,
      fragment: p.name,
    ).toString();
  }

  static String _serializeVmess(ServerProfile p) {
    final map = <String, dynamic>{
      'v': '2',
      'ps': p.name,
      'add': p.address,
      'port': '${p.port}',
      'id': p.uuidOrPassword,
      'aid': '${(p.extraParams['alterId'] as num?)?.toInt() ?? 0}',
      'scy': p.encryption.isEmpty ? 'auto' : p.encryption,
      'net': p.transport.id,
      'type': 'none',
      'host': p.host,
      'path': p.transport == TransportType.grpc ? p.serviceName : p.path,
      'tls': p.security == SecurityType.tls ? 'tls' : '',
      'sni': p.sni,
      'fp': p.fingerprint,
      if (p.alpn.isNotEmpty) 'alpn': p.alpn.join(','),
    };
    return 'vmess://${base64Encode(utf8.encode(jsonEncode(map)))}';
  }

  static String _serializeTrojan(ServerProfile p) {
    final q = <String, String>{
      'type': p.transport.id,
      'security': p.security.id,
      if (p.sni.isNotEmpty) 'sni': p.sni,
      if (p.fingerprint.isNotEmpty) 'fp': p.fingerprint,
      if (p.alpn.isNotEmpty) 'alpn': p.alpn.join(','),
      if (p.allowInsecure) 'allowInsecure': '1',
      if (p.security == SecurityType.reality && p.publicKey.isNotEmpty)
        'pbk': p.publicKey,
      if (p.security == SecurityType.reality && p.shortId.isNotEmpty)
        'sid': p.shortId,
      if (p.path.isNotEmpty) 'path': p.path,
      if (p.host.isNotEmpty) 'host': p.host,
      if (p.serviceName.isNotEmpty) 'serviceName': p.serviceName,
    };
    return Uri(
      scheme: 'trojan',
      userInfo: p.uuidOrPassword,
      host: p.address,
      port: p.port,
      queryParameters: q,
      fragment: p.name,
    ).toString();
  }

  static String _serializeShadowsocks(ServerProfile p) {
    final userInfo = base64Encode(
      utf8.encode('${p.ssMethod}:${p.uuidOrPassword}'),
    );
    final hostPart = p.address.contains(':') ? '[${p.address}]' : p.address;
    final remark = Uri.encodeComponent(p.name);
    final plugin = p.extraParams['plugin']?.toString().trim() ?? '';
    final pluginOpts = p.extraParams['pluginOpts']?.toString().trim() ?? '';
    final uot = p.extraParams['udpOverTcp'] == true;
    final qParts = <String>[];
    if (plugin.isNotEmpty) {
      final pluginVal =
          pluginOpts.isNotEmpty ? '$plugin;$pluginOpts' : plugin;
      qParts.add('plugin=${Uri.encodeQueryComponent(pluginVal)}');
    }
    if (uot) {
      qParts.add('uot=1');
    }
    final query = qParts.isEmpty ? '' : '/?${qParts.join('&')}';
    return 'ss://$userInfo@$hostPart:${p.port}$query#$remark';
  }

  static String _serializeHysteria2(ServerProfile p) {
    final rawPorts = p.extraParams['serverPorts'] ?? p.extraParams['mport'];
    final mport = rawPorts is List
        ? rawPorts
            .map((e) => e.toString().trim().replaceAll(':', '-'))
            .where((e) => e.isNotEmpty)
            .join(',')
        : (rawPorts?.toString().trim().replaceAll(':', '-') ?? '');
    final q = <String, String>{
      if (p.sni.isNotEmpty) 'sni': p.sni,
      if (p.alpn.isNotEmpty) 'alpn': p.alpn.join(','),
      if (p.allowInsecure) 'insecure': '1',
      if (p.extraParams['obfs'] != null) 'obfs': p.extraParams['obfs'].toString(),
      if (p.extraParams['obfsPassword'] != null)
        'obfs-password': p.extraParams['obfsPassword'].toString(),
      if (mport.isNotEmpty) 'mport': mport,
      if (p.extraParams['upMbps'] != null)
        'upmbps': p.extraParams['upMbps'].toString(),
      if (p.extraParams['downMbps'] != null)
        'downmbps': p.extraParams['downMbps'].toString(),
    };
    return Uri(
      scheme: 'hy2',
      userInfo: p.uuidOrPassword,
      host: p.address,
      port: p.port,
      queryParameters: q.isEmpty ? null : q,
      fragment: p.name,
    ).toString();
  }

  static String _serializeTuic(ServerProfile p) {
    final pass = p.extraParams['password']?.toString() ?? '';
    final q = <String, String>{
      if (p.sni.isNotEmpty) 'sni': p.sni,
      if (p.alpn.isNotEmpty) 'alpn': p.alpn.join(','),
      if (p.allowInsecure) 'allow_insecure': '1',
      'congestion_control':
          p.extraParams['congestionControl']?.toString() ?? 'bbr',
      'udp_relay_mode': p.extraParams['udpRelayMode']?.toString() ?? 'native',
    };
    return Uri(
      scheme: 'tuic',
      userInfo: '${p.uuidOrPassword}:$pass',
      host: p.address,
      port: p.port,
      queryParameters: q,
      fragment: p.name,
    ).toString();
  }

  static String _serializeWireGuard(ServerProfile p) {
    final extra = p.extraParams;
    final scheme = p.protocol == VpnProtocol.amneziaWg ? 'awg' : 'wg';
    final q = <String, String>{
      if (p.publicKey.isNotEmpty) 'publicKey': p.publicKey,
      if (extra['address'] != null) 'address': extra['address'].toString(),
      if (extra['dns'] != null) 'dns': extra['dns'].toString(),
      if (extra['mtu'] != null) 'mtu': extra['mtu'].toString(),
      if (extra['allowedIps'] != null)
        'allowedIps': extra['allowedIps'].toString(),
      if (extra['persistentKeepalive'] != null)
        'keepalive': extra['persistentKeepalive'].toString(),
      if (extra['presharedKey'] != null &&
          extra['presharedKey'].toString().isNotEmpty)
        'psk': extra['presharedKey'].toString(),
    };
    for (final key in WireGuardParser.awgObfuscationKeys) {
      final val = extra[key]?.toString();
      if (val != null && val.isNotEmpty) {
        q[key] = val;
      }
    }
    return Uri(
      scheme: scheme,
      userInfo: p.uuidOrPassword,
      host: p.address,
      port: p.port,
      queryParameters: q.isEmpty ? null : q,
      fragment: p.name,
    ).toString();
  }

  static String _encodeUserInfo(String user, String password) {
    if (user.isEmpty && password.isEmpty) return '';
    final encUser = Uri.encodeComponent(user);
    if (password.isEmpty) return encUser;
    return '$encUser:${Uri.encodeComponent(password)}';
  }

  static String _serializeSsh(ServerProfile p) {
    final user = p.extraParams['username']?.toString() ?? 'root';
    final userInfo = _encodeUserInfo(user, p.uuidOrPassword);
    return Uri(
      scheme: 'ssh',
      userInfo: userInfo.isEmpty ? null : userInfo,
      host: p.address,
      port: p.port,
      fragment: p.name,
    ).toString();
  }

  static String _serializeSocks(ServerProfile p) {
    final user = p.extraParams['username']?.toString() ?? '';
    final userInfo =
        user.isNotEmpty ? _encodeUserInfo(user, p.uuidOrPassword) : '';
    return Uri(
      scheme: 'socks5',
      userInfo: userInfo.isEmpty ? null : userInfo,
      host: p.address,
      port: p.port,
      fragment: p.name,
    ).toString();
  }

  static String _serializeHttp(ServerProfile p) {
    final user = p.extraParams['username']?.toString() ?? '';
    final userInfo =
        user.isNotEmpty ? _encodeUserInfo(user, p.uuidOrPassword) : '';
    return Uri(
      scheme: p.security == SecurityType.tls ? 'https' : 'http',
      userInfo: userInfo.isEmpty ? null : userInfo,
      host: p.address,
      port: p.port,
      path: p.path.isEmpty ? null : p.path,
      fragment: p.name,
    ).toString();
  }
}
