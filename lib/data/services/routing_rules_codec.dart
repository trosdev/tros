import 'dart:convert';

import 'package:uuid/uuid.dart';

import '../../domain/models/routing_rule.dart';

class RoutingRulesImportResult {
  const RoutingRulesImportResult({
    required this.rules,
    required this.formatLabel,
    this.amneziaSites = const [],
  });

  final List<RoutingRule> rules;
  final String formatLabel;
  final List<String> amneziaSites;
}

/// Multi-format routing rules & AmneziaVPN site-list codec:
/// - Native `tros` rules JSON (`{"version": 1, "rules": [...]}`)
/// - Hiddify / `sing-box` route rules JSON (`{"route": {"rules": [...], "rule_set": [...]}}`)
/// - Hiddify deep link (`hiddify:///settings/routing-options?routeRule=<base64>`)
/// - AmneziaVPN split-tunneling site list JSON (`[{"hostname": "...", "ip": ""}]`)
class RoutingRulesCodec {
  const RoutingRulesCodec._();

  static const _uuid = Uuid();

  /// Exports [rules] to a clean, human-readable JSON string.
  static String exportRulesJson(List<RoutingRule> rules) {
    final payload = <String, dynamic>{
      'version': 1,
      'format': 'tros-routing-rules',
      'exportedAt': DateTime.now().toUtc().toIso8601String(),
      'rules': rules.map((r) => r.toJson()).toList(),
    };
    return const JsonEncoder.withIndent('  ').convert(payload);
  }

  /// Exports Site Split Tunneling entries in exact AmneziaVPN `.json` format:
  /// `[{"hostname": "youtube.com", "ip": ""}, ...]`.
  static String exportAmneziaSiteListJson(List<String> entries) {
    final list = entries
        .map(RoutingRule.normalizeSiteEntry)
        .where((e) => e.isNotEmpty)
        .toSet()
        .map((entry) => {'hostname': entry, 'ip': ''})
        .toList();
    return const JsonEncoder.withIndent('  ').convert(list);
  }

  /// Imports site split-tunneling entries from:
  /// 1. AmneziaVPN JSON array: `[{"hostname": "youtube.com", "ip": ""}, ...]`
  /// 2. JSON array of strings: `["youtube.com", "192.168.1.0/24"]`
  /// 3. Plain newline/comma-separated text (`youtube.com\ndiscord.gg`)
  static List<String> importAmneziaSiteList(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return const [];

    final out = <String>{};
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      try {
        final decoded = jsonDecode(trimmed);
        if (decoded is List) {
          for (final item in decoded) {
            if (item is String) {
              final norm = RoutingRule.normalizeSiteEntry(item);
              if (norm.isNotEmpty) out.add(norm);
            } else if (item is Map<String, dynamic>) {
              final host = (item['hostname'] ?? item['domain'] ?? '')
                  .toString()
                  .trim();
              final ip = (item['ip'] ?? '').toString().trim();
              final normHost = RoutingRule.normalizeSiteEntry(host);
              if (normHost.isNotEmpty) {
                out.add(normHost);
              } else if (ip.isNotEmpty && RoutingRule.isIpOrCidr(ip)) {
                out.add(ip);
              }
            }
          }
          if (out.isNotEmpty) return out.toList();
        } else if (decoded is Map<String, dynamic>) {
          final sites = decoded['sites'] ?? decoded['entries'];
          if (sites is List) {
            for (final item in sites) {
              final norm = RoutingRule.normalizeSiteEntry(item.toString());
              if (norm.isNotEmpty) out.add(norm);
            }
            if (out.isNotEmpty) return out.toList();
          }
        }
      } catch (_) {
        // Fall through to plain-text parsing below.
      }
    }

    for (final token in trimmed.split(RegExp(r'[\r\n,;]+'))) {
      final line = token.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith('//')) {
        continue;
      }
      final norm = RoutingRule.normalizeSiteEntry(line);
      if (norm.isNotEmpty) out.add(norm);
    }
    return out.toList();
  }

  /// Parses routing rules from clipboard text or `.json` file content.
  /// Throws [FormatException] when no valid rules are recognized.
  static RoutingRulesImportResult importRules(String raw) {
    var input = raw.trim();
    if (input.isEmpty) {
      throw const FormatException('Пустой текст правил.');
    }

    // 1. Hiddify deep link: hiddify:///settings/routing-options?routeRule=<b64>
    if (input.startsWith('hiddify://')) {
      final uri = Uri.tryParse(input);
      final encoded = uri?.queryParameters['routeRule'] ??
          uri?.queryParameters['rules'];
      if (encoded == null || encoded.isEmpty) {
        throw const FormatException(
          'Ссылка hiddify:// не содержит параметра routeRule.',
        );
      }
      final padded = base64Url.normalize(encoded.trim());
      input = utf8.decode(base64Url.decode(padded));
    }

    final dynamic decoded;
    try {
      decoded = jsonDecode(input);
    } catch (e) {
      throw FormatException('Неверный формат JSON: $e');
    }

    // 2. Native tros format: {"version": 1, "rules": [...]}
    if (decoded is Map<String, dynamic> && decoded['rules'] is List) {
      final rawList = decoded['rules'] as List<dynamic>;
      final parsed = _parseTrosOrSingBoxList(
        rawList,
        ruleSetUrlsByTag: _extractRuleSetUrls(decoded['rule_set']),
      );
      if (parsed.isNotEmpty) {
        return RoutingRulesImportResult(
          rules: parsed,
          formatLabel: 'tros / JSON',
        );
      }
    }

    // 3. Full sing-box / Hiddify config: {"route": {"rules": [...], "rule_set": [...]}}
    if (decoded is Map<String, dynamic> && decoded['route'] is Map) {
      final route = decoded['route'] as Map<String, dynamic>;
      final rawList = route['rules'] as List<dynamic>? ?? const [];
      final parsed = _parseTrosOrSingBoxList(
        rawList,
        ruleSetUrlsByTag: _extractRuleSetUrls(route['rule_set']),
      );
      if (parsed.isNotEmpty) {
        return RoutingRulesImportResult(
          rules: parsed,
          formatLabel: 'sing-box / Hiddify',
        );
      }
    }

    // 4. Bare JSON array: could be AmneziaVPN site list, tros rules, or sing-box rules
    if (decoded is List) {
      final maps = decoded.whereType<Map<String, dynamic>>().toList();
      if (maps.isNotEmpty &&
          maps.every((m) => m.containsKey('hostname') || m.containsKey('ip')) &&
          !maps.any((m) => m.containsKey('matchType') || m.containsKey('outbound'))) {
        final sites = importAmneziaSiteList(input);
        if (sites.isNotEmpty) {
          final domains = sites.where((s) => !RoutingRule.isIpOrCidr(s)).toList();
          final ips = sites.where(RoutingRule.isIpOrCidr).toList();
          final rules = <RoutingRule>[
            if (domains.isNotEmpty)
              RoutingRule(
                id: _uuid.v4(),
                name: 'Импорт AmneziaVPN (домены)',
                matchType: RuleMatchType.domainSuffix,
                patterns: domains,
                action: RoutingAction.proxy,
              ),
            if (ips.isNotEmpty)
              RoutingRule(
                id: _uuid.v4(),
                name: 'Импорт AmneziaVPN (IP)',
                matchType: RuleMatchType.ipCidr,
                patterns: ips,
                action: RoutingAction.proxy,
              ),
          ];
          return RoutingRulesImportResult(
            rules: rules,
            formatLabel: 'AmneziaVPN',
            amneziaSites: sites,
          );
        }
      }

      final parsed = _parseTrosOrSingBoxList(decoded);
      if (parsed.isNotEmpty) {
        return RoutingRulesImportResult(
          rules: parsed,
          formatLabel: 'JSON',
        );
      }
    }

    throw const FormatException(
      'Не найдены правила маршрутизации (поддерживаются JSON tros, sing-box/Hiddify и AmneziaVPN).',
    );
  }

  static Map<String, String> _extractRuleSetUrls(dynamic rawRuleSets) {
    final map = <String, String>{};
    if (rawRuleSets is! List) return map;
    for (final item in rawRuleSets.whereType<Map<String, dynamic>>()) {
      final tag = (item['tag'] as String? ?? '').trim();
      final url = (item['url'] as String? ?? '').trim();
      if (tag.isNotEmpty && url.isNotEmpty) {
        map[tag] = url;
      }
    }
    return map;
  }

  static List<RoutingRule> _parseTrosOrSingBoxList(
    List<dynamic> list, {
    Map<String, String> ruleSetUrlsByTag = const {},
  }) {
    final out = <RoutingRule>[];
    for (final item in list.whereType<Map<String, dynamic>>()) {
      // Native tros RoutingRule shape
      if (item.containsKey('matchType')) {
        final parsed = RoutingRule.fromJson(item);
        if (parsed.effectivePatterns.isNotEmpty || parsed.isBuiltIn) {
          out.add(
            parsed.id.isEmpty ? parsed.copyWith(id: _uuid.v4()) : parsed,
          );
        }
        continue;
      }

      // sing-box / Hiddify rule shape
      final actionRaw = (item['action'] as String? ?? '').toLowerCase();
      final outboundRaw = (item['outbound'] as String? ?? '').toLowerCase();
      if (actionRaw == 'sniff' ||
          actionRaw == 'hijack-dns' ||
          actionRaw == 'resolve') {
        continue;
      }

      final RoutingAction action;
      if (actionRaw == 'reject' ||
          outboundRaw == 'block' ||
          outboundRaw == 'reject') {
        action = RoutingAction.block;
      } else if (outboundRaw == 'direct' || outboundRaw == 'bypass') {
        action = RoutingAction.direct;
      } else {
        action = RoutingAction.proxy;
      }

      final ruleName = (item['name'] as String? ?? '').trim();
      final enabled = item['enabled'] as bool? ?? true;

      List<String> strList(dynamic v) {
        if (v is List) {
          return v
              .map((e) => e.toString().trim())
              .where((e) => e.isNotEmpty)
              .toList();
        }
        if (v is String && v.trim().isNotEmpty) return [v.trim()];
        return const [];
      }

      final suffixes = [
        ...strList(item['domain_suffix']),
        ...strList(item['domain']),
      ];
      if (suffixes.isNotEmpty) {
        out.add(
          RoutingRule(
            id: _uuid.v4(),
            name: ruleName.isNotEmpty ? ruleName : suffixes.first,
            matchType: RuleMatchType.domainSuffix,
            patterns: suffixes,
            action: action,
            enabled: enabled,
          ),
        );
      }

      final keywords = strList(item['domain_keyword']);
      if (keywords.isNotEmpty) {
        out.add(
          RoutingRule(
            id: _uuid.v4(),
            name: ruleName.isNotEmpty ? ruleName : keywords.first,
            matchType: RuleMatchType.domainKeyword,
            patterns: keywords,
            action: action,
            enabled: enabled,
          ),
        );
      }

      final cidrs = strList(item['ip_cidr']);
      if (cidrs.isNotEmpty) {
        out.add(
          RoutingRule(
            id: _uuid.v4(),
            name: ruleName.isNotEmpty ? ruleName : cidrs.first,
            matchType: RuleMatchType.ipCidr,
            patterns: cidrs,
            action: action,
            enabled: enabled,
          ),
        );
      }

      final procs = strList(item['process_name'])
          .map(RoutingRule.normalizeProcessName)
          .where((e) => e.isNotEmpty)
          .toList();
      if (procs.isNotEmpty) {
        out.add(
          RoutingRule(
            id: _uuid.v4(),
            name: ruleName.isNotEmpty ? ruleName : procs.first,
            matchType: RuleMatchType.processName,
            patterns: procs,
            action: action,
            enabled: enabled,
          ),
        );
      }

      final rsTags = strList(item['rule_set']);
      final rsUrls = <String>[
        ...strList(item['rule_set_url']),
        for (final tag in rsTags)
          if (tag.startsWith('http://') || tag.startsWith('https://'))
            tag
          else if (ruleSetUrlsByTag.containsKey(tag))
            ruleSetUrlsByTag[tag]!,
      ];
      if (rsUrls.isNotEmpty) {
        out.add(
          RoutingRule(
            id: _uuid.v4(),
            name: ruleName.isNotEmpty
                ? ruleName
                : (rsTags.isNotEmpty ? rsTags.first : 'Набор правил'),
            matchType: RuleMatchType.ruleSetUrl,
            patterns: rsUrls,
            action: action,
            enabled: enabled,
          ),
        );
      }
    }
    return out;
  }
}
