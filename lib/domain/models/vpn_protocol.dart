enum VpnProtocol {
  vless('vless', 'VLESS'),
  vmess('vmess', 'VMess'),
  trojan('trojan', 'Trojan'),
  shadowsocks('shadowsocks', 'Shadowsocks'),
  hysteria2('hysteria2', 'Hysteria2'),
  tuic('tuic', 'TUIC'),
  wireguard('wireguard', 'WireGuard'),
  amneziaWg('amneziawg', 'AmneziaWG'),
  ssh('ssh', 'SSH'),
  socks('socks', 'SOCKS'),
  http('http', 'HTTP'),
  raw('raw', 'RAW');

  const VpnProtocol(this.id, this.label);

  final String id;
  final String label;

  static VpnProtocol fromId(String? id) {
    final normalized = id?.toLowerCase().trim();
    if (normalized == 'socks5' || normalized == 'socks4' || normalized == 'socks4a') {
      return VpnProtocol.socks;
    }
    if (normalized == 'https') return VpnProtocol.http;
    return VpnProtocol.values.firstWhere(
      (p) => p.id == normalized,
      orElse: () => VpnProtocol.vless,
    );
  }
}

enum TransportType {
  tcp('tcp', 'TCP'),
  ws('ws', 'WebSocket'),
  grpc('grpc', 'gRPC'),
  http('http', 'HTTP'),
  xhttp('xhttp', 'XHTTP'),
  httpUpgrade('httpupgrade', 'HTTPUpgrade'),
  quic('quic', 'QUIC'),
  udp('udp', 'UDP');

  const TransportType(this.id, this.label);

  final String id;
  final String label;

  static TransportType fromId(String? id) {
    final normalized = id?.toLowerCase();
    if (normalized == 'splithttp') return TransportType.xhttp;
    if (normalized == 'h2' || normalized == 'http2') return TransportType.http;
    if (normalized == 'raw' || normalized == 'none' || normalized == null) {
      return TransportType.tcp;
    }
    return TransportType.values.firstWhere(
      (t) => t.id == normalized,
      orElse: () => TransportType.tcp,
    );
  }
}

enum SecurityType {
  none('none', 'NONE'),
  tls('tls', 'TLS'),
  reality('reality', 'REALITY'),
  vlessEncryption('vless_encryption', 'VLESS-ENC');

  const SecurityType(this.id, this.label);

  final String id;
  final String label;

  static SecurityType fromId(String? id) {
    final normalized = id?.toLowerCase();
    return SecurityType.values.firstWhere(
      (s) => s.id == normalized,
      orElse: () => SecurityType.none,
    );
  }
}
