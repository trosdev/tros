/// Represents a live network connection tracked by the active routing engine
/// (e.g. sing-box / Mihomo Clash API `/connections`).
class ActiveConnection {
  const ActiveConnection({
    required this.id,
    required this.host,
    required this.destinationIp,
    required this.destinationPort,
    required this.network,
    required this.outbound,
    required this.rule,
    this.processName = '',
    this.uploadBytes = 0,
    this.downloadBytes = 0,
    this.startedAt,
  });

  final String id;
  final String host;
  final String destinationIp;
  final String destinationPort;
  final String network;
  final String outbound;
  final String rule;
  final String processName;
  final int uploadBytes;
  final int downloadBytes;
  final DateTime? startedAt;

  String get displayTarget {
    final target = host.isNotEmpty ? host : destinationIp;
    return destinationPort.isNotEmpty ? '$target:$destinationPort' : target;
  }

  factory ActiveConnection.fromClashJson(Map<String, dynamic> json) {
    final meta = (json['metadata'] as Map<String, dynamic>?) ?? const {};
    final chains = json['chains'];
    final outbound = chains is List && chains.isNotEmpty && chains.first is String
        ? (chains.first as String).trim()
        : '';
    final network = meta['network']?.toString().trim() ?? '';
    final ruleStr = [
      if ((json['rule'] ?? '').toString().isNotEmpty) json['rule'].toString(),
      if ((json['rulePayload'] ?? '').toString().isNotEmpty)
        json['rulePayload'].toString(),
    ].join(':');

    return ActiveConnection(
      id: json['id']?.toString() ?? '',
      host: meta['host']?.toString() ?? '',
      destinationIp: meta['destinationIP']?.toString() ?? '',
      destinationPort: meta['destinationPort']?.toString() ?? '',
      network: network.isEmpty ? '—' : network.toUpperCase(),
      outbound: outbound.isEmpty ? '—' : outbound,
      rule: ruleStr.isEmpty ? '—' : ruleStr,
      processName: meta['process']?.toString() ??
          meta['processPath']?.toString() ??
          '',
      uploadBytes: (json['upload'] as num?)?.toInt() ?? 0,
      downloadBytes: (json['download'] as num?)?.toInt() ?? 0,
      startedAt: DateTime.tryParse(json['start']?.toString() ?? ''),
    );
  }
}
