import 'package:uuid/uuid.dart';

import '../models/server_profile.dart';
import '../models/vpn_core_type.dart';
import '../models/vpn_protocol.dart';

/// Parses WireGuard and AmneziaWG (1.0 & 2.0) INI `.conf` blocks and `wg://` URIs
/// into canonical [ServerProfile] objects.
class WireGuardParser {
  const WireGuardParser._();

  static const _uuid = Uuid();

  static const awgObfuscationKeys = [
    'Jc', 'Jmin', 'Jmax',
    'S1', 'S2', 'S3', 'S4',
    'H1', 'H2', 'H3', 'H4',
    'I1', 'I2', 'I3', 'I4', 'I5',
  ];

  static bool looksLikeIniConfig(String input) {
    return input.contains('[Interface]') && input.contains('[Peer]');
  }

  static ServerProfile? parseIni(
    String content, {
    String? name,
    String? subscriptionId,
  }) {
    if (!looksLikeIniConfig(content)) return null;

    final iface = <String, String>{};
    final peer = <String, String>{};
    var section = '';

    for (final rawLine in content.split(RegExp(r'\r?\n'))) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) continue;
      if (line.startsWith('[') && line.endsWith(']')) {
        section = line.substring(1, line.length - 1).trim().toLowerCase();
        continue;
      }
      final eq = line.indexOf('=');
      if (eq <= 0) continue;
      final key = line.substring(0, eq).trim();
      final val = line.substring(eq + 1).trim();
      if (section == 'interface') {
        iface[key] = val;
      } else if (section == 'peer') {
        peer[key] = val;
      }
    }

    final privateKey = _getCI(iface, 'PrivateKey') ?? '';
    final publicKey = _getCI(peer, 'PublicKey') ?? '';
    final endpoint = _getCI(peer, 'Endpoint') ?? '';
    if (privateKey.isEmpty || publicKey.isEmpty || endpoint.isEmpty) {
      return null;
    }

    final ep = _splitEndpoint(endpoint);
    if (ep == null) return null;

    final extra = <String, dynamic>{
      'address': _getCI(iface, 'Address') ?? '10.8.0.2/32',
      'dns': _getCI(iface, 'DNS') ?? '1.1.1.1',
      'mtu': int.tryParse(_getCI(iface, 'MTU') ?? '') ?? 1280,
      'allowedIps': _getCI(peer, 'AllowedIPs') ?? '0.0.0.0/0, ::/0',
      'persistentKeepalive':
          int.tryParse(_getCI(peer, 'PersistentKeepalive') ?? '') ?? 25,
      if (_getCI(peer, 'PresharedKey') != null)
        'presharedKey': _getCI(peer, 'PresharedKey'),
    };

    var hasAwgParams = false;
    for (final key in awgObfuscationKeys) {
      final v = _getCI(iface, key);
      if (v != null && v.isNotEmpty) {
        extra[key] = v;
        hasAwgParams = true;
      }
    }

    final protocol = hasAwgParams ? VpnProtocol.amneziaWg : VpnProtocol.wireguard;
    return ServerProfile(
      id: _uuid.v4(),
      name: (name != null && name.trim().isNotEmpty)
          ? name.trim()
          : '${hasAwgParams ? 'AWG' : 'WG'} · ${ep.$1}',
      subscriptionId: subscriptionId,
      protocol: protocol,
      address: ep.$1,
      port: ep.$2,
      uuidOrPassword: privateKey,
      publicKey: publicKey,
      transport: TransportType.udp,
      security: SecurityType.none,
      extraParams: extra,
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static ServerProfile? parseUri(String link, {String? subscriptionId}) {
    if (!link.startsWith('wg://') && !link.startsWith('awg://')) return null;
    final normalized = link.startsWith('awg://')
        ? 'wg://${link.substring(6)}'
        : link;
    final uri = Uri.tryParse(normalized);
    if (uri == null || uri.host.isEmpty) return null;

    final q = uri.queryParameters;
    final extra = <String, dynamic>{
      'address': q['address'] ?? '10.8.0.2/32',
      'dns': q['dns'] ?? '1.1.1.1',
      'mtu': int.tryParse(q['mtu'] ?? '') ?? 1280,
      'allowedIps': q['allowedIps'] ?? '0.0.0.0/0, ::/0',
      'persistentKeepalive': int.tryParse(q['keepalive'] ?? '') ?? 25,
      if (q['psk'] != null) 'presharedKey': q['psk'],
    };

    var hasAwg = link.startsWith('awg://');
    for (final key in awgObfuscationKeys) {
      final val = q[key] ?? q[key.toLowerCase()];
      if (val != null && val.isNotEmpty) {
        extra[key] = val;
        hasAwg = true;
      }
    }

    final remark = uri.fragment.isNotEmpty
        ? Uri.decodeComponent(uri.fragment)
        : '${hasAwg ? 'AWG' : 'WG'} · ${uri.host}';

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: hasAwg ? VpnProtocol.amneziaWg : VpnProtocol.wireguard,
      address: uri.host,
      port: uri.hasPort ? uri.port : 51820,
      uuidOrPassword: Uri.decodeComponent(uri.userInfo),
      publicKey: q['publicKey'] ?? q['pbk'] ?? '',
      transport: TransportType.udp,
      security: SecurityType.none,
      extraParams: extra,
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static String? _getCI(Map<String, String> map, String key) {
    final lower = key.toLowerCase();
    for (final e in map.entries) {
      if (e.key.toLowerCase() == lower) return e.value;
    }
    return null;
  }

  static (String, int)? _splitEndpoint(String ep) {
    if (ep.startsWith('[')) {
      final end = ep.indexOf(']');
      if (end < 0) return null;
      final host = ep.substring(1, end);
      final rest = ep.substring(end + 1);
      final port = int.tryParse(rest.startsWith(':') ? rest.substring(1) : rest);
      if (port == null) return null;
      return (host, port);
    }
    final colon = ep.lastIndexOf(':');
    if (colon < 0) return null;
    final host = ep.substring(0, colon);
    final port = int.tryParse(ep.substring(colon + 1));
    if (host.isEmpty || port == null) return null;
    return (host, port);
  }
}
