enum RoutingMode {
  rule('rule', 'Умная', 'Локальные сайты напрямую, остальной трафик через туннель'),
  global('global', 'Весь трафик', 'Весь интернет-трафик через туннель'),
  strict('strict', 'Строгая приватность', 'Только через защищённый туннель'),
  direct('direct', 'Напрямую', 'Без проксирования');

  const RoutingMode(this.id, this.badge, this.description);

  final String id;
  final String badge;
  final String description;

  static RoutingMode fromId(String? id) {
    return RoutingMode.values.firstWhere(
      (m) => m.id == id,
      orElse: () => RoutingMode.rule,
    );
  }
}

enum RoutingAction {
  proxy('proxy', 'Прокси'),
  direct('direct', 'Напрямую'),
  block('block', 'Блокировать');

  const RoutingAction(this.id, this.badge);

  final String id;
  final String badge;

  static RoutingAction fromId(String? id) {
    return RoutingAction.values.firstWhere(
      (a) => a.id == id,
      orElse: () => RoutingAction.proxy,
    );
  }
}

enum RuleMatchType {
  domainSuffix('domain_suffix', 'Домен'),
  domainKeyword('domain_keyword', 'Ключевое слово'),
  ipCidr('ip_cidr', 'IP / CIDR'),
  processName('process_name', 'Процесс (.exe)'),
  ruleSetUrl('rule_set_url', 'URL набора правил (.srs)');

  const RuleMatchType(this.id, this.label);

  final String id;
  final String label;

  static RuleMatchType fromId(String? id) {
    return RuleMatchType.values.firstWhere(
      (t) => t.id == id,
      orElse: () => RuleMatchType.domainSuffix,
    );
  }
}

/// Stable identifiers for built-in lockable preset rules shown in Routing.
class BuiltInRuleKeys {
  const BuiltInRuleKeys._();

  static const lan = 'builtin_lan';
  static const ru = 'builtin_ru';
  static const microsoft = 'builtin_microsoft';
  static const ads = 'builtin_ads';

  static const all = [lan, ru, microsoft, ads];

  /// 12 standard private / link-local / multicast CIDRs (matches Hiddify LAN rule).
  static const lanCidrs = <String>[
    '10.0.0.0/8',
    '100.64.0.0/10',
    '127.0.0.0/8',
    '169.254.0.0/16',
    '172.16.0.0/12',
    '192.0.0.0/24',
    '192.168.0.0/16',
    '224.0.0.0/4',
    '::1/128',
    'fc00::/7',
    'fe80::/10',
    'ff00::/8',
  ];

  /// 12 core Microsoft / Windows Update / Office / Xbox suffixes (matches Hiddify).
  static const microsoftDomainSuffixes = <String>[
    'microsoft.com',
    'windowsupdate.com',
    'update.microsoft.com',
    'windows.com',
    'live.com',
    'office.com',
    'office365.com',
    'microsoftonline.com',
    'msftconnecttest.com',
    'msftncsi.com',
    'xboxlive.com',
    'msedge.net',
  ];

  /// Russian TLD suffixes complementing binary `geosite-category-ru.srs` & `geoip-ru.srs`.
  static const ruDomainSuffixes = <String>[
    '.ru',
    '.su',
    '.rf',
    '.рф',
    '.xn--p1ai',
  ];

  /// Fallback ad & tracker domains when local `geosite-category-ads-all.srs` is absent.
  static const basicAdDomains = <String>[
    'doubleclick.net',
    'googlesyndication.com',
    'googleadservices.com',
    'adservice.google.com',
    'mc.yandex.ru',
    'an.yandex.ru',
    'ads.vk.com',
    'app-measurement.com',
    'pagead2.googlesyndication.com',
    'adnxs.com',
  ];
}

/// One-click site preset packs for AmneziaVPN-style Site Split Tunneling.
class SplitSitePreset {
  const SplitSitePreset({
    required this.id,
    required this.labelRu,
    required this.labelEn,
    required this.entries,
  });

  final String id;
  final String labelRu;
  final String labelEn;
  final List<String> entries;

  static const all = <SplitSitePreset>[
    SplitSitePreset(
      id: 'youtube',
      labelRu: 'YouTube',
      labelEn: 'YouTube',
      entries: [
        'youtube.com',
        'youtu.be',
        'googlevideo.com',
        'ytimg.com',
        'ggpht.com',
        'youtubei.googleapis.com',
      ],
    ),
    SplitSitePreset(
      id: 'discord',
      labelRu: 'Discord',
      labelEn: 'Discord',
      entries: [
        'discord.com',
        'discord.gg',
        'discordapp.com',
        'discordapp.net',
        'discord.media',
        'discordstatus.com',
      ],
    ),
    SplitSitePreset(
      id: 'instagram',
      labelRu: 'Instagram / Meta',
      labelEn: 'Instagram / Meta',
      entries: [
        'instagram.com',
        'cdninstagram.com',
        'facebook.com',
        'fbcdn.net',
        'threads.net',
        'meta.com',
      ],
    ),
    SplitSitePreset(
      id: 'openai',
      labelRu: 'ChatGPT / OpenAI',
      labelEn: 'ChatGPT / OpenAI',
      entries: [
        'openai.com',
        'chatgpt.com',
        'oaistatic.com',
        'oaiusercontent.com',
        'auth0.openai.com',
      ],
    ),
    SplitSitePreset(
      id: 'ru_banks',
      labelRu: 'Банки РФ и Госуслуги',
      labelEn: 'RU Banks & Gosuslugi',
      entries: [
        'gosuslugi.ru',
        'sberbank.ru',
        'online.sberbank.ru',
        'tbank.ru',
        'tinkoff.ru',
        'vtb.ru',
        'alfabank.ru',
        'nalog.gov.ru',
        'ozon.ru',
        'wildberries.ru',
      ],
    ),
  ];
}

class RoutingRule {
  const RoutingRule({
    required this.id,
    required this.matchType,
    String pattern = '',
    List<String>? patterns,
    required this.action,
    this.enabled = true,
    this.name = '',
    this.note = '',
    this.builtInKey,
  }) : _pattern = pattern, // ignore: prefer_initializing_formals
        _patterns = patterns; // ignore: prefer_initializing_formals

  final String id;
  final RuleMatchType matchType;
  final String _pattern;
  final List<String>? _patterns;
  final RoutingAction action;
  final bool enabled;
  final String name;
  final String note;
  final String? builtInKey;

  bool get isBuiltIn => builtInKey != null && builtInKey!.isNotEmpty;

  /// Primary pattern (kept for backwards compatibility with single-pattern rules).
  String get pattern {
    final list = effectivePatterns;
    return list.isEmpty ? _pattern : list.first;
  }

  /// All trimmed, non-empty patterns attached to this rule.
  List<String> get effectivePatterns {
    if (_patterns != null && _patterns.isNotEmpty) {
      return _patterns
          .map((e) => e.trim())
          .where((e) => e.isNotEmpty)
          .toList();
    }
    final single = _pattern.trim();
    if (single.isEmpty) return const [];
    if (single.contains('\n') || single.contains(',')) {
      return single
          .split(RegExp(r'[\n,;]+'))
          .map((e) => e.trim())
          .where((e) => e.isNotEmpty)
          .toList();
    }
    return [single];
  }

  /// Human-readable title displayed in the Routing list.
  String get displayName {
    if (name.trim().isNotEmpty) return name.trim();
    if (note.trim().isNotEmpty) return note.trim();
    return pattern;
  }

  /// Default built-in lockable rules (ordered top-to-bottom).
  static List<RoutingRule> defaultBuiltInRules({
    bool bypassLan = true,
    bool bypassRu = true,
    bool bypassMicrosoft = true,
    bool blockAds = false,
  }) {
    return [
      RoutingRule(
        id: BuiltInRuleKeys.lan,
        builtInKey: BuiltInRuleKeys.lan,
        name: 'Локальная сеть напрямую',
        matchType: RuleMatchType.ipCidr,
        patterns: BuiltInRuleKeys.lanCidrs,
        action: RoutingAction.direct,
        enabled: bypassLan,
      ),
      RoutingRule(
        id: BuiltInRuleKeys.ru,
        builtInKey: BuiltInRuleKeys.ru,
        name: 'Сайты РФ и банки',
        matchType: RuleMatchType.domainSuffix,
        patterns: BuiltInRuleKeys.ruDomainSuffixes,
        action: RoutingAction.direct,
        enabled: bypassRu,
      ),
      RoutingRule(
        id: BuiltInRuleKeys.microsoft,
        builtInKey: BuiltInRuleKeys.microsoft,
        name: 'Службы Microsoft',
        matchType: RuleMatchType.domainSuffix,
        patterns: BuiltInRuleKeys.microsoftDomainSuffixes,
        action: RoutingAction.direct,
        enabled: bypassMicrosoft,
      ),
      RoutingRule(
        id: BuiltInRuleKeys.ads,
        builtInKey: BuiltInRuleKeys.ads,
        name: 'Блокировка рекламы и вирусов',
        matchType: RuleMatchType.domainSuffix,
        patterns: BuiltInRuleKeys.basicAdDomains,
        action: RoutingAction.block,
        enabled: blockAds,
      ),
    ];
  }

  /// Migrates legacy `rules.json` lists so the 4 built-in preset rules are
  /// always present and initially synced with legacy `bypassLan`/`bypassRu`/`blockAds`.
  static List<RoutingRule> ensureBuiltInRules(
    List<RoutingRule> loaded, {
    required bool bypassLan,
    required bool bypassRu,
    required bool blockAds,
  }) {
    final existingKeys = loaded
        .map((r) => r.builtInKey)
        .whereType<String>()
        .toSet();
    final defaults = defaultBuiltInRules(
      bypassLan: bypassLan,
      bypassRu: bypassRu,
      blockAds: blockAds,
    );
    final missing =
        defaults.where((d) => !existingKeys.contains(d.builtInKey)).toList();
    if (missing.isEmpty) return loaded;
    return [...missing, ...loaded];
  }

  /// Returns true when [raw] looks like an IPv4/IPv6 address or CIDR subnet.
  static bool isIpOrCidr(String raw) {
    final v = raw.trim();
    if (v.isEmpty) return false;
    final ipv4Re = RegExp(
      r'^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?$',
    );
    if (ipv4Re.hasMatch(v)) return true;
    // IPv6 literal or IPv6 CIDR (contains ':' and only hex/colon/slash)
    if (v.contains(':') && RegExp(r'^[0-9a-fA-F:]+(?:/\d{1,3})?$').hasMatch(v)) {
      return true;
    }
    return false;
  }

  /// Ensures bare IPv4/IPv6 addresses get `/32` or `/128` for CIDR matchers.
  static String normalizeIpCidr(String raw) {
    final v = raw.trim();
    if (v.contains('/')) return v;
    return v.contains(':') ? '$v/128' : '$v/32';
  }

  /// Normalizes a user-typed site/URL/IP entry into a clean domain or IP/CIDR.
  static String normalizeSiteEntry(String raw) {
    var v = raw.trim();
    if (v.isEmpty) return '';
    if (isIpOrCidr(v)) return v;
    if (v.contains('://')) {
      final parsed = Uri.tryParse(v);
      if (parsed != null && parsed.host.isNotEmpty) {
        v = parsed.host;
      }
    } else {
      // Strip path, query, fragment, and optional port from bare host strings.
      v = v.split(RegExp(r'[/\?#]')).first;
      if (!v.contains('::') && v.contains(':')) {
        v = v.split(':').first;
      }
    }
    v = v.trim().toLowerCase();
    while (v.startsWith('*.')) {
      v = v.substring(2);
    }
    while (v.startsWith('.')) {
      v = v.substring(1);
    }
    return v;
  }

  /// Normalizes a Windows app/process entry to a clean case-insensitive
  /// basename (`discord.exe`, NEVER a brittle full path).
  static String normalizeProcessName(String raw) => processBasename(raw).toLowerCase();

  /// Preserve the spelling the Windows picker returned. Xray process rules
  /// use case-sensitive basenames, unlike our case-insensitive duplicate key.
  static String processBasename(String raw) {
    var v = raw.trim();
    if (v.isEmpty) return '';
    if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) {
      v = v.substring(1, v.length - 1).trim();
    }
    // Extract basename if user pasted or browsed a full path.
    final lastSlash = v.lastIndexOf(RegExp(r'[/\\]'));
    if (lastSlash >= 0 && lastSlash + 1 < v.length) {
      v = v.substring(lastSlash + 1);
    }
    return v.trim();
  }

  /// Absolute paths are a separate Native TUN match type. Do not truncate
  /// a folder or a full path to its basename on save, export or reconnect.
  static bool isProcessPath(String value) =>
      value.contains('/') || value.contains('\\') || value.contains(':');

  static String processPattern(String raw) {
    var v = raw.trim();
    if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
      v = v.substring(1, v.length - 1);
    }
    if (!isProcessPath(v)) return processBasename(v);
    v = v.replaceAll('\\', '/');
    if (!RegExp(r'^[a-zA-Z]:/').hasMatch(v) ||
        !(v.endsWith('/') || v.toLowerCase().endsWith('.exe'))) {
      return '';
    }
    final parts = v.substring(3).split('/');
    if (parts.last.isEmpty) parts.removeLast();
    if (parts.isEmpty || parts.any((part) => part.isEmpty ||
        RegExp(r'[<>:"|?*\x00-\x1f]|[. ]$').hasMatch(part))) {
      return '';
    }
    return v[0].toUpperCase() + v.substring(1);
  }

  RoutingRule copyWith({
    String? id,
    RuleMatchType? matchType,
    String? pattern,
    List<String>? patterns,
    RoutingAction? action,
    bool? enabled,
    String? name,
    String? note,
    String? builtInKey,
  }) {
    final nextPatterns = patterns ??
        (pattern != null ? [pattern] : _patterns);
    return RoutingRule(
      id: id ?? this.id,
      matchType: matchType ?? this.matchType,
      pattern: pattern ?? _pattern,
      patterns: nextPatterns,
      action: action ?? this.action,
      enabled: enabled ?? this.enabled,
      name: name ?? this.name,
      note: note ?? this.note,
      builtInKey: builtInKey ?? this.builtInKey,
    );
  }

  Map<String, dynamic> toJson() {
    final list = effectivePatterns;
    return {
      'id': id,
      'matchType': matchType.id,
      'pattern': list.isEmpty ? _pattern : list.first,
      if (list.length > 1) 'patterns': list,
      'action': action.id,
      'enabled': enabled,
      if (name.isNotEmpty) 'name': name,
      'note': note,
      if (builtInKey != null) 'builtInKey': builtInKey,
    };
  }

  factory RoutingRule.fromJson(Map<String, dynamic> json) {
    final rawList = (json['patterns'] as List<dynamic>?)
        ?.map((e) => e.toString().trim())
        .where((e) => e.isNotEmpty)
        .toList();
    final single = (json['pattern'] as String? ?? '').trim();
    return RoutingRule(
      id: json['id'] as String? ?? '',
      matchType: RuleMatchType.fromId(json['matchType'] as String?),
      pattern: single,
      patterns: rawList != null && rawList.isNotEmpty ? rawList : null,
      action: RoutingAction.fromId(json['action'] as String?),
      enabled: json['enabled'] as bool? ?? true,
      name: (json['name'] as String? ?? '').trim(),
      note: (json['note'] as String? ?? '').trim(),
      builtInKey: json['builtInKey'] as String?,
    );
  }
}
