class Subscription {
  const Subscription({
    required this.id,
    required this.name,
    required this.url,
    this.userAgent = '',
    this.autoUpdateHours = 24,
    this.usedBytes,
    this.totalBytes,
    this.expiresAt,
    this.lastUpdatedAt,
    this.nodeCount = 0,
  });

  final String id;
  final String name;
  final String url;
  final String userAgent;
  final int autoUpdateHours;
  final int? usedBytes;
  final int? totalBytes;
  final DateTime? expiresAt;
  final DateTime? lastUpdatedAt;
  final int nodeCount;

  Subscription copyWith({
    String? id,
    String? name,
    String? url,
    String? userAgent,
    int? autoUpdateHours,
    int? usedBytes,
    int? totalBytes,
    DateTime? expiresAt,
    DateTime? lastUpdatedAt,
    int? nodeCount,
  }) {
    return Subscription(
      id: id ?? this.id,
      name: name ?? this.name,
      url: url ?? this.url,
      userAgent: userAgent ?? this.userAgent,
      autoUpdateHours: autoUpdateHours ?? this.autoUpdateHours,
      usedBytes: usedBytes ?? this.usedBytes,
      totalBytes: totalBytes ?? this.totalBytes,
      expiresAt: expiresAt ?? this.expiresAt,
      lastUpdatedAt: lastUpdatedAt ?? this.lastUpdatedAt,
      nodeCount: nodeCount ?? this.nodeCount,
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'url': url,
        'userAgent': userAgent,
        'autoUpdateHours': autoUpdateHours,
        'usedBytes': usedBytes,
        'totalBytes': totalBytes,
        'expiresAt': expiresAt?.toIso8601String(),
        'lastUpdatedAt': lastUpdatedAt?.toIso8601String(),
        'nodeCount': nodeCount,
      };

  factory Subscription.fromJson(Map<String, dynamic> json) {
    final rawUa = (json['userAgent'] as String? ?? '').trim();
    // Migrate legacy default User-Agent to empty so global Device info setting applies.
    final normalizedUa = rawUa == 'tros/1.0 (sing-box; xray)' ? '' : rawUa;
    return Subscription(
      id: json['id'] as String? ?? '',
      name: json['name'] as String? ?? 'Subscription',
      url: json['url'] as String? ?? '',
      userAgent: normalizedUa,
      autoUpdateHours: (json['autoUpdateHours'] as num?)?.toInt() ?? 24,
      usedBytes: (json['usedBytes'] as num?)?.toInt(),
      totalBytes: (json['totalBytes'] as num?)?.toInt(),
      expiresAt: DateTime.tryParse(json['expiresAt'] as String? ?? ''),
      lastUpdatedAt: DateTime.tryParse(json['lastUpdatedAt'] as String? ?? ''),
      nodeCount: (json['nodeCount'] as num?)?.toInt() ?? 0,
    );
  }
}
