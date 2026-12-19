import 'dart:convert';

import 'package:uuid/uuid.dart';

import '../models/server_profile.dart';
import '../models/vpn_core_type.dart';
import '../models/vpn_protocol.dart';
import 'wireguard_parser.dart';

/// Zero-I/O inspection summary for the Raw Config dialog & smart JSON importer.
class RawConfigInspection {
  const RawConfigInspection({
    this.detectedCore,
    this.hasInbounds = false,
    this.parsedProfiles = const [],
  });

  final VpnCoreType? detectedCore;
  final bool hasInbounds;
  final List<ServerProfile> parsedProfiles;

  /// True when pasted JSON contains valid sing-box/Hiddify/Xray proxy nodes
  /// (whether a full config with `inbounds`/`route`/`dns` OR partial outbounds).
  /// Importing them as standard [ServerProfile]s ensures tros manages TUN,
  /// ports, DNS, and core auto-selection cleanly instead of spawning an
  /// isolated Raw profile.
  bool get isConvertibleJson =>
      (detectedCore == VpnCoreType.singBox ||
          detectedCore == VpnCoreType.xray) &&
      parsedProfiles.isNotEmpty;

  /// True when convertible JSON also lacks `inbounds` (partial/outbound-only export).
  bool get isInboundlessConvertibleJson => isConvertibleJson && !hasInbounds;
}

/// Parses single share links or multi-line/base64 subscription payloads
/// into canonical [ServerProfile] models.
class UriProfileParser {
  UriProfileParser._();

  static const _uuid = Uuid();

  static List<ServerProfile> parseBatch(
    String rawInput, {
    String? subscriptionId,
  }) {
    final trimmed = rawInput.trim();
    if (trimmed.isEmpty) return const [];

    // Direct WireGuard / AmneziaWG INI `.conf` paste support.
    if (WireGuardParser.looksLikeIniConfig(trimmed)) {
      final wg = WireGuardParser.parseIni(trimmed, subscriptionId: subscriptionId);
      return wg != null ? [wg] : const [];
    }

    // Direct Clash / Mihomo YAML profile support (`proxies:` + `proxy-groups:` / `rules:` / etc.).
    if (looksLikeClashYaml(trimmed)) {
      return [parseClashYaml(trimmed, subscriptionId: subscriptionId)];
    }

    // Direct sing-box / Xray JSON (or JSONC with comments, object or array) support.
    if (_looksLikeJsonPayload(trimmed)) {
      final fromJson = parseJsonConfig(trimmed, subscriptionId: subscriptionId);
      if (fromJson.isNotEmpty) return fromJson;
    }

    String content = trimmed;
    if (!_looksLikeLinkList(content)) {
      final decoded = _tryDecodeBase64(content);
      if (decoded != null) {
        final decTrimmed = decoded.trim();
        if (_looksLikeJsonPayload(decTrimmed)) {
          final fromJson = parseJsonConfig(
            decTrimmed,
            subscriptionId: subscriptionId,
          );
          if (fromJson.isNotEmpty) return fromJson;
        }
        if (WireGuardParser.looksLikeIniConfig(decTrimmed)) {
          final wg = WireGuardParser.parseIni(
            decTrimmed,
            subscriptionId: subscriptionId,
          );
          return wg != null ? [wg] : const [];
        }
        if (looksLikeClashYaml(decTrimmed)) {
          return [parseClashYaml(decTrimmed, subscriptionId: subscriptionId)];
        }
        if (_looksLikeLinkList(decoded)) {
          content = decoded;
        }
      }
    }

    final results = <ServerProfile>[];
    final lines = const LineSplitter().convert(content);
    for (final line in lines) {
      final candidate = line.trim();
      if (candidate.isEmpty) continue;
      final profile = parseSingle(candidate, subscriptionId: subscriptionId);
      if (profile != null) {
        results.add(profile);
      }
    }
    return results;
  }

  /// Returns true when [input] looks like a Clash / Mihomo YAML profile
  /// (`proxies:` plus at least one standard Clash top-level section).
  static bool looksLikeClashYaml(String input) {
    final trimmed = input.trim();
    if (trimmed.isEmpty ||
        trimmed.startsWith('{') ||
        WireGuardParser.looksLikeIniConfig(trimmed)) {
      return false;
    }

    var hasProxies = false;
    var hasSecondaryClashKey = false;
    const secondaryKeys = {
      'proxy-groups',
      'rules',
      'mixed-port',
      'port',
      'socks-port',
      'redir-port',
      'tproxy-port',
      'mode',
      'dns',
      'tun',
      'proxy-providers',
      'rule-providers',
    };

    for (final rawLine in const LineSplitter().convert(trimmed)) {
      if (rawLine.isEmpty) continue;
      // Only match unindented top-level YAML keys.
      if (rawLine.startsWith(' ') || rawLine.startsWith('\t')) continue;
      final line = rawLine.trimRight();
      if (line.isEmpty || line.startsWith('#') || line.startsWith('---')) {
        continue;
      }
      final colon = line.indexOf(':');
      if (colon <= 0) continue;
      final key = line.substring(0, colon).trim().toLowerCase();
      if (key == 'proxies' || key == 'proxy-providers') {
        hasProxies = true;
      } else if (secondaryKeys.contains(key)) {
        hasSecondaryClashKey = true;
      }
      if (hasProxies && hasSecondaryClashKey) return true;
    }
    return false;
  }

  /// Wraps a Clash / Mihomo YAML document into an isolated Mihomo Raw profile.
  static ServerProfile parseClashYaml(
    String rawYaml, {
    String? subscriptionId,
    String? name,
  }) {
    String? commentTitle;
    for (final rawLine in const LineSplitter().convert(rawYaml).take(8)) {
      final line = rawLine.trim();
      if (line.startsWith('#')) {
        final text = line.replaceFirst(RegExp(r'^#+\s*'), '').trim();
        if (text.length >= 2 &&
            text.length <= 64 &&
            !text.toLowerCase().startsWith('http')) {
          commentTitle = text;
          break;
        }
      } else if (line.isNotEmpty) {
        break;
      }
    }

    final resolvedName = (name != null && name.trim().isNotEmpty)
        ? name.trim()
        : (commentTitle ?? 'Clash / Mihomo YAML');

    return ServerProfile(
      id: _uuid.v4(),
      name: resolvedName,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.raw,
      address: 'clash-yaml',
      port: 0,
      preferredCore: VpnCoreType.mihomo,
      rawCoreType: VpnCoreType.mihomo,
      rawConfig: rawYaml.trim(),
      countryCode: _guessCountryCode(resolvedName),
      createdAt: DateTime.now(),
    );
  }

  /// Strips `//` and `/* ... */` JSONC comments plus trailing commas outside
  /// string literals so exported sing-box / Xray / Hiddify JSON snippets parse cleanly.
  static String stripJsonComments(String input) {
    final buf = StringBuffer();
    var inString = false;
    var escaped = false;
    var i = 0;
    while (i < input.length) {
      final ch = input[i];
      if (inString) {
        buf.write(ch);
        if (escaped) {
          escaped = false;
        } else if (ch == '\\') {
          escaped = true;
        } else if (ch == '"') {
          inString = false;
        }
        i++;
        continue;
      }

      if (ch == '"') {
        inString = true;
        buf.write(ch);
        i++;
        continue;
      }

      if (ch == '/' && i + 1 < input.length) {
        final next = input[i + 1];
        if (next == '/') {
          i += 2;
          while (i < input.length && input[i] != '\n') {
            i++;
          }
          continue;
        }
        if (next == '*') {
          i += 2;
          while (i + 1 < input.length &&
              !(input[i] == '*' && input[i + 1] == '/')) {
            i++;
          }
          i = (i + 2 <= input.length) ? i + 2 : input.length;
          continue;
        }
      }

      buf.write(ch);
      i++;
    }

    // Remove trailing commas before `}` or `]` outside quoted strings.
    final noComments = buf.toString();
    final cleaned = StringBuffer();
    inString = false;
    escaped = false;
    for (var j = 0; j < noComments.length; j++) {
      final ch = noComments[j];
      if (inString) {
        cleaned.write(ch);
        if (escaped) {
          escaped = false;
        } else if (ch == '\\') {
          escaped = true;
        } else if (ch == '"') {
          inString = false;
        }
        continue;
      }
      if (ch == '"') {
        inString = true;
        cleaned.write(ch);
        continue;
      }
      if (ch == ',') {
        var k = j + 1;
        while (k < noComments.length &&
            (noComments[k] == ' ' ||
                noComments[k] == '\t' ||
                noComments[k] == '\r' ||
                noComments[k] == '\n')) {
          k++;
        }
        if (k < noComments.length &&
            (noComments[k] == '}' || noComments[k] == ']')) {
          continue;
        }
      }
      cleaned.write(ch);
    }
    return cleaned.toString().trim();
  }

  static bool _looksLikeJsonPayload(String trimmed) {
    return trimmed.startsWith('{') ||
        trimmed.startsWith('[') ||
        trimmed.startsWith('//') ||
        trimmed.startsWith('/*');
  }

  static Object? _tryDecodeJson(String rawInput) {
    final trimmed = rawInput.trim();
    if (!_looksLikeJsonPayload(trimmed)) return null;
    final clean = stripJsonComments(trimmed);
    if (!((clean.startsWith('{') && clean.endsWith('}')) ||
        (clean.startsWith('[') && clean.endsWith(']')))) {
      return null;
    }
    try {
      return jsonDecode(clean);
    } catch (_) {
      return null;
    }
  }

  static VpnCoreType? _detectCoreFromDecodedJson(
    Object decoded,
    String rawText,
  ) {
    if (decoded is List) {
      for (final item in decoded) {
        if (item is! Map) continue;
        final map = Map<String, dynamic>.from(item);
        if (map.containsKey('protocol') &&
            (map.containsKey('settings') ||
                map.containsKey('streamSettings'))) {
          return VpnCoreType.xray;
        }
        if (map.containsKey('type') &&
            (map.containsKey('server') || map.containsKey('private_key'))) {
          return VpnCoreType.singBox;
        }
      }
      return null;
    }
    if (decoded is Map<String, dynamic>) {
      final hasXrayMarkers = decoded.containsKey('routing') ||
          decoded.containsKey('policy') ||
          rawText.contains('"streamSettings"') ||
          rawText.contains('"vnext"') ||
          (decoded.containsKey('protocol') &&
              (decoded.containsKey('settings') ||
                  decoded.containsKey('streamSettings')));
      if (hasXrayMarkers) return VpnCoreType.xray;
      if (decoded.containsKey('inbounds') ||
          decoded.containsKey('outbounds') ||
          decoded.containsKey('route') ||
          decoded.containsKey('endpoints') ||
          (decoded.containsKey('type') &&
              (decoded.containsKey('server') ||
                  decoded.containsKey('private_key')))) {
        return VpnCoreType.singBox;
      }
    }
    return null;
  }

  /// Best-effort format detector for the Raw Config dialog (zero I/O).
  static VpnCoreType? detectRawCoreType(String rawInput) {
    final trimmed = rawInput.trim();
    if (trimmed.isEmpty) return null;
    if (WireGuardParser.looksLikeIniConfig(trimmed)) {
      return VpnCoreType.amneziaWg;
    }
    if (looksLikeClashYaml(trimmed)) {
      return VpnCoreType.mihomo;
    }
    final decoded = _tryDecodeJson(trimmed);
    if (decoded != null) {
      return _detectCoreFromDecodedJson(decoded, trimmed);
    }
    return null;
  }

  /// Inspects raw pasted content to detect target core, whether JSON has
  /// working `inbounds`, and any standard [ServerProfile]s extractable from it.
  static RawConfigInspection inspectRawConfig(
    String rawInput, {
    String? subscriptionId,
  }) {
    final trimmed = rawInput.trim();
    if (trimmed.isEmpty) return const RawConfigInspection();
    if (WireGuardParser.looksLikeIniConfig(trimmed)) {
      return const RawConfigInspection(detectedCore: VpnCoreType.amneziaWg);
    }
    if (looksLikeClashYaml(trimmed)) {
      return const RawConfigInspection(detectedCore: VpnCoreType.mihomo);
    }
    final decoded = _tryDecodeJson(trimmed);
    if (decoded == null) return const RawConfigInspection();

    final detectedCore = _detectCoreFromDecodedJson(decoded, trimmed);
    final hasInbounds = decoded is Map<String, dynamic> &&
        decoded['inbounds'] is List &&
        (decoded['inbounds'] as List).isNotEmpty;
    final profiles = _parseDecodedJson(decoded, subscriptionId: subscriptionId);

    return RawConfigInspection(
      detectedCore: detectedCore,
      hasInbounds: hasInbounds,
      parsedProfiles: profiles,
    );
  }

  /// Parses a `sing-box` or `Xray` JSON/JSONC configuration (`outbounds`,
  /// `endpoints`, single outbound object, or JSON array of outbounds) or a
  /// native `tros_profile_v1` JSON wrapper into canonical [ServerProfile]s.
  static List<ServerProfile> parseJsonConfig(
    String rawJson, {
    String? subscriptionId,
  }) {
    final decoded = _tryDecodeJson(rawJson);
    if (decoded == null) return const [];
    return _parseDecodedJson(decoded, subscriptionId: subscriptionId);
  }

  static List<ServerProfile> _parseDecodedJson(
    Object decoded, {
    String? subscriptionId,
  }) {
    if (decoded is Map<String, dynamic>) {
      return parseSingBoxJsonMap(decoded, subscriptionId: subscriptionId);
    }
    if (decoded is List) {
      return _extractProfilesFromItems(
        decoded,
        subscriptionId: subscriptionId,
      );
    }
    return const [];
  }

  static const _serviceOutboundTypes = {
    'direct',
    'block',
    'dns',
    'dns-out',
    'selector',
    'urltest',
    'bypass',
    'freedom',
    'blackhole',
    'loopback',
  };

  static const _serviceDetourTags = {
    'direct',
    'block',
    'dns',
    'dns-out',
    'bypass',
  };

  static String? _extractRawDetourTag(Map<String, dynamic> map) {
    final directDetour = (map['detour'] ?? '').toString().trim();
    if (directDetour.isNotEmpty) return directDetour;
    final stream = map['streamSettings'];
    if (stream is Map) {
      final sockopt = stream['sockopt'];
      if (sockopt is Map) {
        final dp = (sockopt['dialerProxy'] ?? '').toString().trim();
        if (dp.isNotEmpty) return dp;
      }
    }
    return null;
  }

  static ServerProfile? _parseSingleOutboundMap(
    Map<String, dynamic> map, {
    String? subscriptionId,
  }) {
    if (map.containsKey('type')) {
      final parsed = _parseSingBoxOutbound(map, subscriptionId: subscriptionId);
      if (parsed != null) return parsed;
    }
    if (map.containsKey('protocol')) {
      final parsed = _parseXrayOutbound(map, subscriptionId: subscriptionId);
      if (parsed != null) return parsed;
    }
    return null;
  }

  /// Parses a list of outbound/endpoint JSON objects, resolving intra-config
  /// `detour` / `dialerProxy` references into embedded `detourChain` hops and
  /// ordering primary group targets first.
  static List<ServerProfile> _extractProfilesFromItems(
    List<dynamic> rawItems, {
    String? subscriptionId,
    String? routeFinalTag,
  }) {
    final parsedEntries =
        <({String tag, String? detourTag, ServerProfile profile})>[];
    final groupMembers = <String, List<String>>{};
    final groupDefaults = <String, String>{};

    for (final item in rawItems) {
      if (item is! Map) continue;
      final map = Map<String, dynamic>.from(item);
      final sbType = (map['type'] ?? '').toString().toLowerCase().trim();
      final tag = (map['tag'] ?? '').toString().trim();

      if (sbType == 'selector' || sbType == 'urltest') {
        if (tag.isNotEmpty && map['outbounds'] is List) {
          groupMembers[tag] = (map['outbounds'] as List)
              .map((e) => e.toString().trim())
              .where((e) => e.isNotEmpty)
              .toList();
          final def = (map['default'] ?? '').toString().trim();
          if (def.isNotEmpty) groupDefaults[tag] = def;
        }
        continue;
      }

      ServerProfile? parsed;
      if (sbType == 'wireguard') {
        parsed = _parseSingBoxEndpoint(map, subscriptionId: subscriptionId);
      } else {
        parsed = _parseSingleOutboundMap(map, subscriptionId: subscriptionId);
      }
      if (parsed != null) {
        final detour = _extractRawDetourTag(map);
        final effectiveDetour = (detour != null &&
                detour.isNotEmpty &&
                !_serviceDetourTags.contains(detour.toLowerCase()))
            ? detour
            : null;
        parsedEntries.add((
          tag: tag.isNotEmpty ? tag : parsed.name,
          detourTag: effectiveDetour,
          profile: parsed,
        ));
      }
    }

    if (parsedEntries.isEmpty) return const [];

    final byTag = <String, ({String tag, String? detourTag, ServerProfile profile})>{};
    for (final e in parsedEntries) {
      if (e.tag.isNotEmpty) byTag.putIfAbsent(e.tag, () => e);
    }

    // Track which tags are directly referenced by selector/urltest groups.
    final directGroupReferenced = <String>{};
    for (final members in groupMembers.values) {
      for (final m in members) {
        if (byTag.containsKey(m)) directGroupReferenced.add(m);
      }
    }

    // Resolve the primary node tag from `route.final` -> `selector`/`urltest` chain.
    String? primaryTag;
    if (routeFinalTag != null && routeFinalTag.isNotEmpty) {
      var cursor = routeFinalTag;
      final seenGroups = <String>{};
      while (seenGroups.add(cursor)) {
        if (byTag.containsKey(cursor)) {
          primaryTag = cursor;
          break;
        }
        final def = groupDefaults[cursor];
        if (def != null && def.isNotEmpty) {
          cursor = def;
          continue;
        }
        final members = groupMembers[cursor];
        if (members != null) {
          final firstReal = members.firstWhere(
            (m) => byTag.containsKey(m) || groupMembers.containsKey(m),
            orElse: () => '',
          );
          if (firstReal.isNotEmpty) {
            cursor = firstReal;
            continue;
          }
        }
        break;
      }
    }

    // Attach resolved non-cyclic `detourChain` (immediate hop first, ISP-facing last).
    final usedAsDetourOnly = <String>{};
    final resolvedProfiles = <({String tag, ServerProfile profile})>[];

    for (final entry in parsedEntries) {
      var prof = entry.profile;
      final firstDetour = entry.detourTag;
      if (firstDetour != null && byTag.containsKey(firstDetour)) {
        final chainJson = <Map<String, dynamic>>[];
        final visited = <String>{entry.tag};
        String? nextTag = firstDetour;
        while (nextTag != null &&
            nextTag.isNotEmpty &&
            chainJson.length < 4 &&
            visited.add(nextTag)) {
          final hop = byTag[nextTag];
          if (hop == null) break;
          usedAsDetourOnly.add(hop.tag);
          // Strip nested detourChain on individual hops to keep JSON flat & clean.
          final hopCleanExtra = Map<String, dynamic>.from(hop.profile.extraParams)
            ..remove('detourChain');
          chainJson.add(hop.profile.copyWith(extraParams: hopCleanExtra).toJson());
          nextTag = hop.detourTag;
        }
        if (chainJson.isNotEmpty) {
          final nextExtra = Map<String, dynamic>.from(prof.extraParams)
            ..['detourTag'] = firstDetour
            ..['detourChain'] = chainJson;
          prof = prof.copyWith(extraParams: nextExtra);
        }
      } else if (firstDetour != null) {
        final nextExtra = Map<String, dynamic>.from(prof.extraParams)
          ..['detourTag'] = firstDetour;
        prof = prof.copyWith(extraParams: nextExtra);
      }
      resolvedProfiles.add((tag: entry.tag, profile: prof));
    }

    // Order results: primary target first, then normal nodes, then relay-only hops last.
    final ordered = <ServerProfile>[];
    final addedIdx = <int>{};
    if (primaryTag != null) {
      for (var i = 0; i < resolvedProfiles.length; i++) {
        if (resolvedProfiles[i].tag == primaryTag && addedIdx.add(i)) {
          ordered.add(resolvedProfiles[i].profile);
        }
      }
    }
    for (var i = 0; i < resolvedProfiles.length; i++) {
      final tag = resolvedProfiles[i].tag;
      final isRelayOnly =
          usedAsDetourOnly.contains(tag) && !directGroupReferenced.contains(tag);
      if (!isRelayOnly && addedIdx.add(i)) {
        ordered.add(resolvedProfiles[i].profile);
      }
    }
    for (var i = 0; i < resolvedProfiles.length; i++) {
      if (addedIdx.add(i)) {
        ordered.add(resolvedProfiles[i].profile);
      }
    }
    return ordered;
  }

  /// Parses an already-decoded JSON map (useful after field-level decryption).
  /// Supports full Hiddify / sing-box / Xray configs (with `inbounds`, `route`,
  /// `dns`, `outbounds`, `endpoints`) as well as partial/single outbound snippets.
  static List<ServerProfile> parseSingBoxJsonMap(
    Map<String, dynamic> map, {
    String? subscriptionId,
  }) {
    // Native single protected/portable tros profile wrapper.
    final nativeProfile = map['tros_profile_v1'];
    if (nativeProfile is Map<String, dynamic>) {
      final parsed = ServerProfile.fromJson(nativeProfile).copyWith(
        id: _uuid.v4(),
        subscriptionId: subscriptionId,
        createdAt: DateTime.now(),
      );
      return [parsed];
    }

    final combinedItems = <dynamic>[];
    final outbounds = map['outbounds'];
    if (outbounds is List) {
      combinedItems.addAll(outbounds);
    }
    final endpoints = map['endpoints'];
    if (endpoints is List) {
      combinedItems.addAll(endpoints);
    }

    String? routeFinal;
    final routeMap = map['route'];
    if (routeMap is Map && routeMap['final'] != null) {
      routeFinal = routeMap['final'].toString().trim();
    }

    if (combinedItems.isNotEmpty) {
      final results = _extractProfilesFromItems(
        combinedItems,
        subscriptionId: subscriptionId,
        routeFinalTag: routeFinal,
      );
      if (results.isNotEmpty) return results;
    }

    // Standalone single outbound/endpoint object pasted directly without wrapper.
    if (map.containsKey('type') || map.containsKey('protocol')) {
      final single = _parseSingleOutboundMap(
        map,
        subscriptionId: subscriptionId,
      );
      if (single != null) return [single];
    }

    return const [];
  }

  /// Extracts a normalized `Map<String, String>` of HTTP/WebSocket headers.
  static Map<String, String> _parseHeadersMap(dynamic rawHeaders) {
    final result = <String, String>{};
    if (rawHeaders is! Map) return result;
    for (final entry in rawHeaders.entries) {
      final k = entry.key.toString().trim();
      if (k.isEmpty) continue;
      final v = entry.value;
      if (v is List) {
        final joined = v.map((e) => e.toString().trim()).where((e) => e.isNotEmpty).join(', ');
        if (joined.isNotEmpty) result[k] = joined;
      } else if (v != null) {
        final str = v.toString();
        if (str.isNotEmpty) result[k] = str;
      }
    }
    return result;
  }

  /// Extracts a sing-box `multiplex` block (including `brutal`, `padding`,
  /// `max_connections`, `min_streams`, `max_streams`) without losing fields.
  static Map<String, dynamic>? _parseMultiplexMap(dynamic rawMux) {
    if (rawMux is! Map) return null;
    final m = Map<String, dynamic>.from(rawMux);
    final out = <String, dynamic>{};
    if (m['enabled'] is bool) out['enabled'] = m['enabled'];
    if (m['protocol'] != null && m['protocol'].toString().trim().isNotEmpty) {
      out['protocol'] = m['protocol'].toString().trim();
    }
    if (m['max_connections'] is num) {
      out['max_connections'] = (m['max_connections'] as num).toInt();
    }
    if (m['min_streams'] is num) {
      out['min_streams'] = (m['min_streams'] as num).toInt();
    }
    if (m['max_streams'] is num) {
      out['max_streams'] = (m['max_streams'] as num).toInt();
    }
    if (m['padding'] is bool) out['padding'] = m['padding'];
    if (m['brutal'] is Map) {
      final b = Map<String, dynamic>.from(m['brutal'] as Map);
      final brutal = <String, dynamic>{};
      if (b['enabled'] is bool) brutal['enabled'] = b['enabled'];
      if (b['up_mbps'] is num) brutal['up_mbps'] = (b['up_mbps'] as num).toInt();
      if (b['down_mbps'] is num) {
        brutal['down_mbps'] = (b['down_mbps'] as num).toInt();
      }
      if (brutal.isNotEmpty) out['brutal'] = brutal;
    }
    return out.isEmpty ? null : out;
  }

  /// Extracts Hiddify & sing-box TLS tricks (`tls_fragment`, `tls_record_fragment`,
  /// `tls.fragment`, `tls.record_fragment`, `tls.tls_tricks.mixedcase_sni`,
  /// `tls.tls_tricks.padding_size`, `mixed_sni_case`, `padding`) into a canonical map.
  static Map<String, dynamic>? _parseHiddifyTlsTricks(
    Map<String, dynamic> ob,
    Map<String, dynamic>? tlsMap,
  ) {
    final tricks = <String, dynamic>{};

    // 1. Hiddify `tls_fragment` (can live on outbound root OR inside `tls`).
    final rawFrag = ob['tls_fragment'] ?? tlsMap?['tls_fragment'];
    if (rawFrag is Map) {
      final f = Map<String, dynamic>.from(rawFrag);
      if (f['enabled'] == true) {
        tricks['fragmentEnabled'] = true;
      }
      final method = (f['method'] ?? f['packets'] ?? '').toString().trim();
      if (method.isNotEmpty) {
        tricks['fragmentPackets'] = method.toLowerCase();
      }
      if (f['size'] != null && f['size'].toString().trim().isNotEmpty) {
        tricks['fragmentLength'] = f['size'].toString().trim();
      }
      if (f['sleep'] != null && f['sleep'].toString().trim().isNotEmpty) {
        tricks['fragmentInterval'] = f['sleep'].toString().trim();
      }
    } else if (rawFrag == true) {
      tricks['fragmentEnabled'] = true;
    }

    // 2. Native sing-box `tls.fragment`, `tls.fragment_fallback_delay`, `tls.record_fragment`
    //    and Hiddify `tls_record_fragment`.
    if (tlsMap?['fragment'] == true) {
      tricks['fragmentEnabled'] = true;
    }
    final fallbackDelay =
        (tlsMap?['fragment_fallback_delay'] ?? '').toString().trim();
    if (fallbackDelay.isNotEmpty && !tricks.containsKey('fragmentInterval')) {
      final msMatch = RegExp(r'^(\d+)ms$').firstMatch(fallbackDelay);
      tricks['fragmentInterval'] =
          msMatch != null ? msMatch.group(1)! : fallbackDelay;
    }
    final rawRecFrag =
        ob['tls_record_fragment'] ?? tlsMap?['tls_record_fragment'] ?? tlsMap?['record_fragment'];
    if (rawRecFrag == true ||
        (rawRecFrag is Map && rawRecFrag['enabled'] == true)) {
      tricks['fragmentEnabled'] = true;
      tricks['recordFragment'] = true;
    }

    // 3. Hiddify `tls.tls_tricks` (`mixedcase_sni`, `padding_size`, `padding_mode`)
    //    and flat aliases (`mixed_sni_case`, `mixedcase_sni`, `padding_size`, `padding`).
    final rawTricks = tlsMap?['tls_tricks'] ?? ob['tls_tricks'];
    final tricksMap =
        rawTricks is Map ? Map<String, dynamic>.from(rawTricks) : null;

    if (tricksMap?['mixedcase_sni'] == true ||
        tricksMap?['mixed_sni_case'] == true ||
        tlsMap?['mixedcase_sni'] == true ||
        tlsMap?['mixed_sni_case'] == true ||
        ob['mixed_sni_case'] == true) {
      tricks['mixedSniCase'] = true;
    }

    final rawPad = tricksMap?['padding_size'] ??
        tricksMap?['padding'] ??
        tlsMap?['padding_size'] ??
        tlsMap?['padding'] ??
        ob['padding_size'];
    if (rawPad != null &&
        rawPad != false &&
        rawPad.toString().trim().isNotEmpty &&
        rawPad.toString().trim() != '0') {
      tricks['paddingSize'] = rawPad.toString().trim();
    }
    final padMode = (tricksMap?['padding_mode'] ?? '').toString().trim();
    if (padMode.isNotEmpty) {
      tricks['paddingMode'] = padMode;
    }

    return tricks.isEmpty ? null : tricks;
  }

  /// Decodes a WireGuard / Cloudflare WARP 3-byte `reserved` field from either
  /// a JSON integer array `[12, 34, 56]` or a Base64 client_id string.
  static List<int>? _parseWgReserved(dynamic raw) {
    if (raw is List && raw.length == 3) {
      return raw.map((e) => (e as num).toInt().clamp(0, 255)).toList();
    }
    if (raw is String && raw.trim().isNotEmpty) {
      try {
        final bytes = base64Decode(base64.normalize(raw.trim()));
        if (bytes.length >= 3) {
          return [bytes[0], bytes[1], bytes[2]];
        }
      } catch (_) {}
    }
    return null;
  }

  static ServerProfile? _parseSingBoxOutbound(
    Map<String, dynamic> ob, {
    String? subscriptionId,
  }) {
    final type = (ob['type'] ?? '').toString().toLowerCase().trim();
    if (type.isEmpty || _serviceOutboundTypes.contains(type)) {
      return null;
    }

    if (type == 'wireguard') {
      return _parseSingBoxEndpoint(ob, subscriptionId: subscriptionId);
    }

    final server = (ob['server'] ?? '').toString().trim();
    if (server.isEmpty) return null;
    final defaultPort = switch (type) {
      'ssh' => 22,
      'socks' => 1080,
      'http' => (ob['tls'] is Map && (ob['tls'] as Map)['enabled'] == true) ? 443 : 80,
      _ => 443,
    };
    final port = (ob['server_port'] as num?)?.toInt() ?? defaultPort;

    final tag = (ob['tag'] ?? '').toString().trim();
    final name = tag.isNotEmpty ? tag : '$server:$port';

    final tlsMap = ob['tls'] is Map
        ? Map<String, dynamic>.from(ob['tls'] as Map)
        : null;
    final tlsEnabled = tlsMap?['enabled'] == true;
    final realityMap = tlsMap?['reality'] is Map
        ? Map<String, dynamic>.from(tlsMap!['reality'] as Map)
        : null;
    final realityEnabled = realityMap?['enabled'] == true;
    final utlsMap = tlsMap?['utls'] is Map
        ? Map<String, dynamic>.from(tlsMap!['utls'] as Map)
        : null;
    final echMap = tlsMap?['ech'] is Map
        ? Map<String, dynamic>.from(tlsMap!['ech'] as Map)
        : null;

    final sni = (tlsMap?['server_name'] ?? '').toString().trim();
    final allowInsecure = tlsMap?['insecure'] == true;
    final utlsDisabled = utlsMap != null && utlsMap['enabled'] == false;
    final fingerprint =
        utlsDisabled ? '' : (utlsMap?['fingerprint'] ?? '').toString().trim();
    final alpn = tlsMap?['alpn'] is List
        ? (tlsMap!['alpn'] as List)
            .map((e) => e.toString().trim())
            .where((e) => e.isNotEmpty)
            .toList()
        : const <String>[];
    final publicKey = (realityMap?['public_key'] ?? '').toString().trim();
    final shortId = (realityMap?['short_id'] ?? '').toString().trim();
    final spiderX = (realityMap?['spider_x'] ?? '').toString().trim();
    final realityKeyShare = (realityMap?['key_share'] ?? '').toString().trim();

    final SecurityType security;
    if (realityEnabled || publicKey.isNotEmpty) {
      security = SecurityType.reality;
    } else if (tlsEnabled) {
      security = SecurityType.tls;
    } else {
      security = SecurityType.none;
    }

    final transportMap = ob['transport'] is Map
        ? Map<String, dynamic>.from(ob['transport'] as Map)
        : null;
    final tTypeRaw = (transportMap?['type'] ?? '').toString().toLowerCase().trim();
    final TransportType transport = switch (tTypeRaw) {
      'ws' => TransportType.ws,
      'grpc' => TransportType.grpc,
      'http' || 'h2' || 'http2' => TransportType.http,
      'httpupgrade' => TransportType.httpUpgrade,
      'xhttp' || 'splithttp' => TransportType.xhttp,
      'quic' => TransportType.quic,
      _ => TransportType.tcp,
    };

    final path = (transportMap?['path'] ?? '').toString();
    final serviceName = (transportMap?['service_name'] ?? '').toString();
    final xhttpMode = (transportMap?['mode'] ?? 'auto').toString().trim();
    final transportHeaders = _parseHeadersMap(transportMap?['headers']);

    String host = '';
    for (final entry in transportHeaders.entries) {
      if (entry.key.toLowerCase() == 'host') {
        host = entry.value;
        break;
      }
    }
    List<String> httpHosts = const [];
    if (transportMap?['host'] != null) {
      final h = transportMap!['host'];
      if (h is List) {
        httpHosts = h
            .map((e) => e.toString().trim())
            .where((e) => e.isNotEmpty)
            .toList();
        if (host.isEmpty && httpHosts.isNotEmpty) {
          host = httpHosts.first;
        }
      } else {
        final hs = h.toString().trim();
        if (hs.isNotEmpty) {
          httpHosts = [hs];
          if (host.isEmpty) host = hs;
        }
      }
    }

    // Shared extraParams preserved across protocols (zero silent field drops!).
    final commonExtra = <String, dynamic>{};
    if (utlsDisabled) commonExtra['utlsDisabled'] = true;
    if (realityKeyShare.isNotEmpty) {
      commonExtra['realityKeyShare'] = realityKeyShare;
    }
    if (tlsMap?['disable_sni'] == true) commonExtra['disableSni'] = true;
    if (tlsMap?['min_version'] != null) {
      commonExtra['tlsMinVersion'] = tlsMap!['min_version'].toString();
    }
    if (tlsMap?['max_version'] != null) {
      commonExtra['tlsMaxVersion'] = tlsMap!['max_version'].toString();
    }
    if (echMap != null && echMap['enabled'] == true) {
      commonExtra['ech'] = echMap;
    }
    final tlsTricks = _parseHiddifyTlsTricks(ob, tlsMap);
    if (tlsTricks != null) commonExtra['tlsTricks'] = tlsTricks;

    final muxMap = _parseMultiplexMap(ob['multiplex']);
    if (muxMap != null) commonExtra['multiplex'] = muxMap;

    if (ob['network'] != null && ob['network'].toString().trim().isNotEmpty) {
      commonExtra['network'] = ob['network'].toString().trim();
    }

    // Transport-specific extra fields (headers, WS early data, gRPC timeouts, HTTP method/hosts).
    if (transportHeaders.isNotEmpty) {
      commonExtra['headers'] = transportHeaders;
    }
    if (transport == TransportType.ws && transportMap != null) {
      final maxEd = (transportMap['max_early_data'] as num?)?.toInt();
      if (maxEd != null && maxEd > 0) {
        commonExtra['maxEarlyData'] = maxEd;
      }
      final edHeader =
          (transportMap['early_data_header_name'] ?? '').toString().trim();
      if (edHeader.isNotEmpty) {
        commonExtra['earlyDataHeaderName'] = edHeader;
      }
    } else if (transport == TransportType.grpc && transportMap != null) {
      final idle = (transportMap['idle_timeout'] ?? '').toString().trim();
      final ping = (transportMap['ping_timeout'] ?? '').toString().trim();
      if (idle.isNotEmpty) commonExtra['grpcIdleTimeout'] = idle;
      if (ping.isNotEmpty) commonExtra['grpcPingTimeout'] = ping;
      if (transportMap['permit_without_stream'] == true) {
        commonExtra['grpcPermitWithoutStream'] = true;
      }
    } else if (transport == TransportType.http && transportMap != null) {
      if (httpHosts.isNotEmpty) commonExtra['httpHosts'] = httpHosts;
      final method = (transportMap['method'] ?? '').toString().trim();
      if (method.isNotEmpty) commonExtra['httpMethod'] = method;
      final idle = (transportMap['idle_timeout'] ?? '').toString().trim();
      final ping = (transportMap['ping_timeout'] ?? '').toString().trim();
      if (idle.isNotEmpty) commonExtra['httpIdleTimeout'] = idle;
      if (ping.isNotEmpty) commonExtra['httpPingTimeout'] = ping;
    } else if (transport == TransportType.xhttp && transportMap != null) {
      final xhExtra = transportMap['extra'];
      if (xhExtra is Map && xhExtra.isNotEmpty) {
        commonExtra['xhttpExtra'] = Map<String, dynamic>.from(xhExtra);
      }
    }

    switch (type) {
      case 'vless':
        final uuid = (ob['uuid'] ?? '').toString().trim();
        if (uuid.isEmpty) return null;
        final encryption = (ob['encryption'] ?? 'none').toString().trim();
        final vlessSec = (security == SecurityType.none &&
                encryption.isNotEmpty &&
                encryption != 'none')
            ? SecurityType.vlessEncryption
            : security;
        final vlessExtra = Map<String, dynamic>.from(commonExtra);
        if (ob.containsKey('packet_encoding')) {
          final rawPe = (ob['packet_encoding'] ?? '').toString().trim();
          vlessExtra['packetEncoding'] = rawPe.isEmpty ? 'none' : rawPe;
        }
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.vless,
          address: server,
          port: port,
          uuidOrPassword: uuid,
          encryption: encryption.isEmpty ? 'none' : encryption,
          flow: (ob['flow'] ?? '').toString().trim(),
          transport: transport,
          security: vlessSec,
          sni: sni,
          fingerprint: fingerprint,
          alpn: alpn,
          allowInsecure: allowInsecure,
          publicKey: publicKey,
          shortId: shortId,
          spiderX: spiderX,
          path: path,
          host: host,
          serviceName: serviceName,
          xhttpMode: xhttpMode.isEmpty ? 'auto' : xhttpMode,
          extraParams: vlessExtra,
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'vmess':
        final uuid = (ob['uuid'] ?? '').toString().trim();
        if (uuid.isEmpty) return null;
        final vmessExtra = Map<String, dynamic>.from(commonExtra);
        if (ob['alter_id'] is num) {
          vmessExtra['alterId'] = (ob['alter_id'] as num).toInt();
        }
        if (ob['global_padding'] is bool) {
          vmessExtra['globalPadding'] = ob['global_padding'];
        }
        if (ob['authenticated_length'] is bool) {
          vmessExtra['authenticatedLength'] = ob['authenticated_length'];
        }
        if (ob.containsKey('packet_encoding')) {
          final rawPe = (ob['packet_encoding'] ?? '').toString().trim();
          vmessExtra['packetEncoding'] = rawPe.isEmpty ? 'none' : rawPe;
        }
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.vmess,
          address: server,
          port: port,
          uuidOrPassword: uuid,
          encryption: (ob['security'] ?? 'auto').toString().trim(),
          transport: transport,
          security: security,
          sni: sni,
          fingerprint: fingerprint,
          alpn: alpn,
          allowInsecure: allowInsecure,
          path: path,
          host: host,
          serviceName: serviceName,
          extraParams: vmessExtra,
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'trojan':
        final password = (ob['password'] ?? '').toString().trim();
        if (password.isEmpty) return null;
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.trojan,
          address: server,
          port: port,
          uuidOrPassword: password,
          transport: transport,
          security: security == SecurityType.none ? SecurityType.tls : security,
          sni: sni.isNotEmpty ? sni : server,
          fingerprint: fingerprint,
          alpn: alpn,
          allowInsecure: allowInsecure,
          publicKey: publicKey,
          shortId: shortId,
          spiderX: spiderX,
          path: path,
          host: host,
          serviceName: serviceName,
          extraParams: commonExtra,
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'shadowsocks':
        final method = (ob['method'] ?? '').toString().trim();
        final password = (ob['password'] ?? '').toString();
        if (method.isEmpty) return null;
        final ssExtra = Map<String, dynamic>.from(commonExtra);
        if (ob['plugin'] != null && ob['plugin'].toString().trim().isNotEmpty) {
          ssExtra['plugin'] = ob['plugin'].toString().trim();
        }
        if (ob['plugin_opts'] != null &&
            ob['plugin_opts'].toString().trim().isNotEmpty) {
          ssExtra['pluginOpts'] = ob['plugin_opts'].toString().trim();
        }
        if (ob['udp_over_tcp'] != null) {
          ssExtra['udpOverTcp'] = ob['udp_over_tcp'];
        }
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.shadowsocks,
          address: server,
          port: port,
          uuidOrPassword: password,
          ssMethod: method,
          transport: TransportType.tcp,
          security: SecurityType.none,
          extraParams: ssExtra,
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'hysteria2':
        final password = (ob['password'] ?? '').toString();
        final obfsMap = ob['obfs'] is Map
            ? Map<String, dynamic>.from(ob['obfs'] as Map)
            : null;
        final extra = Map<String, dynamic>.from(commonExtra);
        if (obfsMap != null) {
          if (obfsMap['type'] != null) extra['obfs'] = obfsMap['type'].toString();
          if (obfsMap['password'] != null) {
            extra['obfsPassword'] = obfsMap['password'].toString();
          }
        }
        if (ob['up_mbps'] is num) extra['upMbps'] = (ob['up_mbps'] as num).toInt();
        if (ob['down_mbps'] is num) {
          extra['downMbps'] = (ob['down_mbps'] as num).toInt();
        }
        if (ob['server_ports'] != null) {
          final ports = normalizeHysteria2ServerPorts(ob['server_ports']);
          if (ports.isNotEmpty) extra['serverPorts'] = ports;
        }
        if (ob['hop_interval'] != null &&
            ob['hop_interval'].toString().trim().isNotEmpty) {
          extra['hopInterval'] = ob['hop_interval'].toString().trim();
        }
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.hysteria2,
          address: server,
          port: port,
          uuidOrPassword: password,
          transport: TransportType.quic,
          security: SecurityType.tls,
          sni: sni.isNotEmpty ? sni : server,
          alpn: alpn,
          allowInsecure: allowInsecure,
          extraParams: extra,
          countryCode: _guessCountryCode(name),
          preferredCore: VpnCoreType.auto,
          createdAt: DateTime.now(),
        );

      case 'tuic':
        final uuid = (ob['uuid'] ?? '').toString().trim();
        if (uuid.isEmpty) return null;
        final tuicExtra = Map<String, dynamic>.from(commonExtra)
          ..['password'] = (ob['password'] ?? '').toString()
          ..['congestionControl'] =
              (ob['congestion_control'] ?? 'bbr').toString()
          ..['udpRelayMode'] = (ob['udp_relay_mode'] ?? 'native').toString();
        if (ob['zero_rtt_handshake'] is bool) {
          tuicExtra['zeroRttHandshake'] = ob['zero_rtt_handshake'];
        }
        if (ob['heartbeat'] != null &&
            ob['heartbeat'].toString().trim().isNotEmpty) {
          tuicExtra['heartbeat'] = ob['heartbeat'].toString().trim();
        }
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.tuic,
          address: server,
          port: port,
          uuidOrPassword: uuid,
          transport: TransportType.quic,
          security: SecurityType.tls,
          sni: sni.isNotEmpty ? sni : server,
          alpn: alpn,
          allowInsecure: allowInsecure,
          extraParams: tuicExtra,
          countryCode: _guessCountryCode(name),
          preferredCore: VpnCoreType.auto,
          createdAt: DateTime.now(),
        );

      case 'ssh':
        final sshExtra = Map<String, dynamic>.from(commonExtra);
        final user = (ob['user'] ?? '').toString().trim();
        if (user.isNotEmpty) sshExtra['username'] = user;
        final privKey = (ob['private_key'] ?? '').toString();
        if (privKey.trim().isNotEmpty) sshExtra['privateKey'] = privKey;
        final privKeyPath = (ob['private_key_path'] ?? '').toString().trim();
        if (privKeyPath.isNotEmpty) sshExtra['privateKeyPath'] = privKeyPath;
        final passPhrase = (ob['private_key_passphrase'] ?? '').toString();
        if (passPhrase.isNotEmpty) sshExtra['privateKeyPassphrase'] = passPhrase;
        if (ob['host_key'] is List) {
          final hk = (ob['host_key'] as List)
              .map((e) => e.toString().trim())
              .where((e) => e.isNotEmpty)
              .toList();
          if (hk.isNotEmpty) sshExtra['hostKey'] = hk;
        }
        if (ob['host_key_algorithms'] is List) {
          final hka = (ob['host_key_algorithms'] as List)
              .map((e) => e.toString().trim())
              .where((e) => e.isNotEmpty)
              .toList();
          if (hka.isNotEmpty) sshExtra['hostKeyAlgorithms'] = hka;
        }
        final clientVer = (ob['client_version'] ?? '').toString().trim();
        if (clientVer.isNotEmpty) sshExtra['clientVersion'] = clientVer;
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.ssh,
          address: server,
          port: port,
          uuidOrPassword: (ob['password'] ?? '').toString(),
          transport: TransportType.tcp,
          security: SecurityType.none,
          extraParams: sshExtra,
          countryCode: _guessCountryCode(name),
          preferredCore: VpnCoreType.auto,
          createdAt: DateTime.now(),
        );

      case 'socks':
      case 'socks5':
      case 'socks4':
        final socksExtra = Map<String, dynamic>.from(commonExtra);
        final ver = (ob['version'] ?? (type == 'socks4' ? '4' : '5'))
            .toString()
            .trim();
        if (ver.isNotEmpty) socksExtra['socksVersion'] = ver;
        final user = (ob['username'] ?? '').toString();
        if (user.isNotEmpty) socksExtra['username'] = user;
        if (ob['udp_over_tcp'] != null) {
          socksExtra['udpOverTcp'] = ob['udp_over_tcp'];
        }
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.socks,
          address: server,
          port: port,
          uuidOrPassword: (ob['password'] ?? '').toString(),
          transport: TransportType.tcp,
          security: SecurityType.none,
          extraParams: socksExtra,
          countryCode: _guessCountryCode(name),
          preferredCore: VpnCoreType.auto,
          createdAt: DateTime.now(),
        );

      case 'http':
      case 'https':
        final httpExtra = Map<String, dynamic>.from(commonExtra);
        final user = (ob['username'] ?? '').toString();
        if (user.isNotEmpty) httpExtra['username'] = user;
        final obHeaders = _parseHeadersMap(ob['headers']);
        if (obHeaders.isNotEmpty) {
          httpExtra['headers'] = obHeaders;
        }
        final httpPath = (ob['path'] ?? '').toString();
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.http,
          address: server,
          port: port,
          uuidOrPassword: (ob['password'] ?? '').toString(),
          transport: TransportType.tcp,
          security: (type == 'https' && security == SecurityType.none)
              ? SecurityType.tls
              : security,
          sni: sni,
          fingerprint: fingerprint,
          alpn: alpn,
          allowInsecure: allowInsecure,
          path: httpPath,
          extraParams: httpExtra,
          countryCode: _guessCountryCode(name),
          preferredCore: VpnCoreType.auto,
          createdAt: DateTime.now(),
        );

      default:
        return null;
    }
  }

  /// Parses an Xray-core JSON outbound (`protocol` + `settings` + `streamSettings`)
  /// into a canonical [ServerProfile].
  static ServerProfile? _parseXrayOutbound(
    Map<String, dynamic> ob, {
    String? subscriptionId,
  }) {
    final protocol = (ob['protocol'] ?? '').toString().toLowerCase().trim();
    if (protocol.isEmpty ||
        protocol == 'freedom' ||
        protocol == 'blackhole' ||
        protocol == 'dns' ||
        protocol == 'loopback' ||
        protocol == 'direct' ||
        protocol == 'block') {
      return null;
    }

    final settings = ob['settings'] is Map
        ? Map<String, dynamic>.from(ob['settings'] as Map)
        : const <String, dynamic>{};
    final stream = ob['streamSettings'] is Map
        ? Map<String, dynamic>.from(ob['streamSettings'] as Map)
        : const <String, dynamic>{};

    final tag = (ob['tag'] ?? '').toString().trim();

    if (protocol == 'wireguard') {
      final secretKey = (settings['secretKey'] ?? '').toString().trim();
      final peers = settings['peers'];
      if (secretKey.isEmpty || peers is! List || peers.isEmpty || peers.first is! Map) {
        return null;
      }
      final firstPeer = Map<String, dynamic>.from(peers.first as Map);
      final peerPub = (firstPeer['publicKey'] ?? '').toString().trim();
      final endpoint = (firstPeer['endpoint'] ?? '').toString().trim();
      final hp = _splitHostPort(endpoint);
      if (peerPub.isEmpty || hp == null) return null;
      final localAddrs = settings['address'] is List
          ? (settings['address'] as List).map((e) => e.toString()).join(', ')
          : (settings['address'] ?? '10.8.0.2/32').toString();
      final name = tag.isNotEmpty ? tag : 'WG · ${hp.$1}';
      final psk = (firstPeer['preSharedKey'] ?? '').toString().trim();
      final reserved = settings['reserved'] is List
          ? settings['reserved'] as List<dynamic>
          : null;
      return ServerProfile(
        id: _uuid.v4(),
        name: name,
        subscriptionId: subscriptionId,
        protocol: VpnProtocol.wireguard,
        address: hp.$1,
        port: hp.$2,
        uuidOrPassword: secretKey,
        publicKey: peerPub,
        transport: TransportType.udp,
        security: SecurityType.none,
        extraParams: {
          'address': localAddrs.isEmpty ? '10.8.0.2/32' : localAddrs,
          'mtu': (settings['mtu'] as num?)?.toInt() ?? 1280,
          'allowedIps': '0.0.0.0/0, ::/0',
          'persistentKeepalive': (firstPeer['keepAlive'] as num?)?.toInt() ?? 25,
          if (psk.isNotEmpty) 'presharedKey': psk,
          if (reserved != null && reserved.isNotEmpty) 'reserved': reserved,
        },
        countryCode: _guessCountryCode(name),
        preferredCore: VpnCoreType.auto,
        createdAt: DateTime.now(),
      );
    }

    final netRaw = (stream['network'] ?? 'raw').toString().toLowerCase().trim();
    final TransportType transport = switch (netRaw) {
      'ws' => TransportType.ws,
      'grpc' => TransportType.grpc,
      'xhttp' || 'splithttp' => TransportType.xhttp,
      'httpupgrade' => TransportType.httpUpgrade,
      'quic' => TransportType.quic,
      _ => TransportType.tcp,
    };

    final secRaw = (stream['security'] ?? 'none').toString().toLowerCase().trim();
    final tlsMap = stream['tlsSettings'] is Map
        ? Map<String, dynamic>.from(stream['tlsSettings'] as Map)
        : null;
    final realityMap = stream['realitySettings'] is Map
        ? Map<String, dynamic>.from(stream['realitySettings'] as Map)
        : null;

    SecurityType security;
    String sni = '';
    String fingerprint = '';
    List<String> alpn = const [];
    bool allowInsecure = false;
    String publicKey = '';
    String shortId = '';
    String spiderX = '';

    if (secRaw == 'reality' ||
        (realityMap != null && (realityMap['publicKey'] ?? '').toString().isNotEmpty)) {
      security = SecurityType.reality;
      sni = (realityMap?['serverName'] ?? '').toString().trim();
      fingerprint = (realityMap?['fingerprint'] ?? '').toString().trim();
      publicKey = (realityMap?['publicKey'] ?? '').toString().trim();
      shortId = (realityMap?['shortId'] ?? '').toString().trim();
      spiderX = (realityMap?['spiderX'] ?? '').toString().trim();
    } else if (secRaw == 'tls' || tlsMap != null) {
      security = SecurityType.tls;
      sni = (tlsMap?['serverName'] ?? '').toString().trim();
      fingerprint = (tlsMap?['fingerprint'] ?? '').toString().trim();
      allowInsecure = tlsMap?['allowInsecure'] == true;
      alpn = tlsMap?['alpn'] is List
          ? (tlsMap!['alpn'] as List)
              .map((e) => e.toString().trim())
              .where((e) => e.isNotEmpty)
              .toList()
          : const [];
    } else {
      security = SecurityType.none;
    }

    String path = '';
    String host = '';
    String serviceName = '';
    String xhttpMode = 'auto';
    Map<String, dynamic>? xhttpExtra;

    if (transport == TransportType.ws && stream['wsSettings'] is Map) {
      final ws = Map<String, dynamic>.from(stream['wsSettings'] as Map);
      path = (ws['path'] ?? '').toString();
      host = (ws['host'] ?? '').toString();
      if (host.isEmpty && ws['headers'] is Map) {
        for (final e in (ws['headers'] as Map).entries) {
          if (e.key.toString().toLowerCase() == 'host') {
            host = e.value.toString();
            break;
          }
        }
      }
    } else if (transport == TransportType.grpc && stream['grpcSettings'] is Map) {
      final grpc = Map<String, dynamic>.from(stream['grpcSettings'] as Map);
      serviceName = (grpc['serviceName'] ?? '').toString();
    } else if (transport == TransportType.httpUpgrade &&
        stream['httpupgradeSettings'] is Map) {
      final hu = Map<String, dynamic>.from(stream['httpupgradeSettings'] as Map);
      path = (hu['path'] ?? '').toString();
      host = (hu['host'] ?? '').toString();
    } else if (transport == TransportType.xhttp) {
      final rawXh = stream['xhttpSettings'] ?? stream['splithttpSettings'];
      if (rawXh is Map) {
        final xh = Map<String, dynamic>.from(rawXh);
        path = (xh['path'] ?? '').toString();
        host = (xh['host'] ?? '').toString();
        xhttpMode = (xh['mode'] ?? 'auto').toString().trim();
        if (xh['extra'] is Map) {
          xhttpExtra = Map<String, dynamic>.from(xh['extra'] as Map);
        }
      }
    }

    switch (protocol) {
      case 'vless':
        final vnext = settings['vnext'];
        if (vnext is! List || vnext.isEmpty || vnext.first is! Map) return null;
        final node = Map<String, dynamic>.from(vnext.first as Map);
        final address = (node['address'] ?? '').toString().trim();
        final port = (node['port'] as num?)?.toInt() ?? 443;
        final users = node['users'];
        if (address.isEmpty || users is! List || users.isEmpty || users.first is! Map) {
          return null;
        }
        final user = Map<String, dynamic>.from(users.first as Map);
        final uuid = (user['id'] ?? '').toString().trim();
        if (uuid.isEmpty) return null;
        final encryption = (user['encryption'] ?? 'none').toString().trim();
        final vlessSec = (security == SecurityType.none &&
                encryption.isNotEmpty &&
                encryption != 'none')
            ? SecurityType.vlessEncryption
            : security;
        final name = tag.isNotEmpty ? tag : '$address:$port';
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.vless,
          address: address,
          port: port,
          uuidOrPassword: uuid,
          encryption: encryption.isEmpty ? 'none' : encryption,
          flow: (user['flow'] ?? '').toString().trim(),
          transport: transport,
          security: vlessSec,
          sni: sni,
          fingerprint: fingerprint,
          alpn: alpn,
          allowInsecure: allowInsecure,
          publicKey: publicKey,
          shortId: shortId,
          spiderX: spiderX,
          path: path,
          host: host,
          serviceName: serviceName,
          xhttpMode: xhttpMode.isEmpty ? 'auto' : xhttpMode,
          extraParams: {
            if (xhttpExtra != null && xhttpExtra.isNotEmpty)
              'xhttpExtra': xhttpExtra,
          },
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'vmess':
        final vnext = settings['vnext'];
        if (vnext is! List || vnext.isEmpty || vnext.first is! Map) return null;
        final node = Map<String, dynamic>.from(vnext.first as Map);
        final address = (node['address'] ?? '').toString().trim();
        final port = (node['port'] as num?)?.toInt() ?? 443;
        final users = node['users'];
        if (address.isEmpty || users is! List || users.isEmpty || users.first is! Map) {
          return null;
        }
        final user = Map<String, dynamic>.from(users.first as Map);
        final uuid = (user['id'] ?? '').toString().trim();
        if (uuid.isEmpty) return null;
        final name = tag.isNotEmpty ? tag : '$address:$port';
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.vmess,
          address: address,
          port: port,
          uuidOrPassword: uuid,
          encryption: (user['security'] ?? 'auto').toString().trim(),
          transport: transport,
          security: security,
          sni: sni,
          fingerprint: fingerprint,
          alpn: alpn,
          allowInsecure: allowInsecure,
          path: path,
          host: host,
          serviceName: serviceName,
          extraParams: {
            'alterId': (user['alterId'] as num?)?.toInt() ?? 0,
          },
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'trojan':
        final servers = settings['servers'];
        if (servers is! List || servers.isEmpty || servers.first is! Map) {
          return null;
        }
        final srv = Map<String, dynamic>.from(servers.first as Map);
        final address = (srv['address'] ?? '').toString().trim();
        final port = (srv['port'] as num?)?.toInt() ?? 443;
        final password = (srv['password'] ?? '').toString().trim();
        if (address.isEmpty || password.isEmpty) return null;
        final name = tag.isNotEmpty ? tag : '$address:$port';
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.trojan,
          address: address,
          port: port,
          uuidOrPassword: password,
          transport: transport,
          security: security == SecurityType.none ? SecurityType.tls : security,
          sni: sni.isNotEmpty ? sni : address,
          fingerprint: fingerprint,
          alpn: alpn,
          allowInsecure: allowInsecure,
          publicKey: publicKey,
          shortId: shortId,
          path: path,
          host: host,
          serviceName: serviceName,
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'shadowsocks':
        final servers = settings['servers'];
        if (servers is! List || servers.isEmpty || servers.first is! Map) {
          return null;
        }
        final srv = Map<String, dynamic>.from(servers.first as Map);
        final address = (srv['address'] ?? '').toString().trim();
        final port = (srv['port'] as num?)?.toInt() ?? 8388;
        final method = (srv['method'] ?? '').toString().trim();
        final password = (srv['password'] ?? '').toString();
        if (address.isEmpty || method.isEmpty) return null;
        final name = tag.isNotEmpty ? tag : '$address:$port';
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol: VpnProtocol.shadowsocks,
          address: address,
          port: port,
          uuidOrPassword: password,
          ssMethod: method,
          transport: TransportType.tcp,
          security: SecurityType.none,
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      case 'socks':
      case 'http':
        final servers = settings['servers'];
        if (servers is! List || servers.isEmpty || servers.first is! Map) {
          return null;
        }
        final srv = Map<String, dynamic>.from(servers.first as Map);
        final address = (srv['address'] ?? '').toString().trim();
        final port = (srv['port'] as num?)?.toInt() ??
            (protocol == 'socks' ? 1080 : 8080);
        if (address.isEmpty) return null;
        String username = '';
        String password = '';
        final users = srv['users'];
        if (users is List && users.isNotEmpty && users.first is Map) {
          final u = Map<String, dynamic>.from(users.first as Map);
          username = (u['user'] ?? '').toString();
          password = (u['pass'] ?? '').toString();
        }
        final name = tag.isNotEmpty ? tag : '$address:$port';
        return ServerProfile(
          id: _uuid.v4(),
          name: name,
          subscriptionId: subscriptionId,
          protocol:
              protocol == 'socks' ? VpnProtocol.socks : VpnProtocol.http,
          address: address,
          port: port,
          uuidOrPassword: password,
          transport: TransportType.tcp,
          security: protocol == 'http' ? security : SecurityType.none,
          sni: sni,
          extraParams: {
            if (username.isNotEmpty) 'username': username,
            if (protocol == 'socks') 'socksVersion': '5',
          },
          countryCode: _guessCountryCode(name),
          createdAt: DateTime.now(),
        );

      default:
        return null;
    }
  }

  static const _longAwgKeyAliases = <String, String>{
    'junk_packet_count': 'Jc',
    'junk_packet_min_size': 'Jmin',
    'junk_packet_max_size': 'Jmax',
    'init_packet_junk_size': 'S1',
    'response_packet_junk_size': 'S2',
    'cookie_reply_packet_junk_size': 'S3',
    'transport_packet_junk_size': 'S4',
    'init_packet_magic_header': 'H1',
    'init_magic_byte': 'H1',
    'response_packet_magic_header': 'H2',
    'response_magic_byte': 'H2',
    'underload_packet_magic_header': 'H3',
    'transport_packet_magic_header': 'H4',
  };

  static ServerProfile? _parseSingBoxEndpoint(
    Map<String, dynamic> ep, {
    String? subscriptionId,
  }) {
    final type = (ep['type'] ?? '').toString().toLowerCase().trim();
    if (type != 'wireguard') return null;

    final privateKey = (ep['private_key'] ?? '').toString().trim();
    if (privateKey.isEmpty) return null;

    String server = (ep['server'] ?? '').toString().trim();
    int port = (ep['server_port'] as num?)?.toInt() ?? 51820;
    String peerPublicKey = (ep['peer_public_key'] ?? '').toString().trim();
    String? psk = (ep['pre_shared_key'] as String?)?.trim();
    List<int>? reserved = _parseWgReserved(ep['reserved']);
    String allowedIps = '0.0.0.0/0, ::/0';
    int keepalive =
        (ep['persistent_keepalive_interval'] as num?)?.toInt() ?? 25;

    final normalizedPeers = <Map<String, dynamic>>[];
    final peers = ep['peers'];
    if (peers is List && peers.isNotEmpty) {
      for (final rawPeer in peers) {
        if (rawPeer is! Map) continue;
        final pm = Map<String, dynamic>.from(rawPeer);
        final pAddr = (pm['address'] ?? pm['server'] ?? '').toString().trim();
        final pPort = (pm['port'] as num?)?.toInt() ??
            (pm['server_port'] as num?)?.toInt() ??
            51820;
        final pPub = (pm['public_key'] ?? '').toString().trim();
        if (pAddr.isEmpty || pPub.isEmpty) continue;
        final pPsk = (pm['pre_shared_key'] ?? '').toString().trim();
        final pRes = _parseWgReserved(pm['reserved']);
        final pAllowed = pm['allowed_ips'] is List
            ? (pm['allowed_ips'] as List)
                .map((e) => e.toString().trim())
                .where((e) => e.isNotEmpty)
                .toList()
            : const ['0.0.0.0/0', '::/0'];
        final pKeep = (pm['persistent_keepalive_interval'] as num?)?.toInt() ??
            (pm['persistent_keepalive'] as num?)?.toInt() ??
            25;

        normalizedPeers.add({
          'address': pAddr,
          'port': pPort,
          'public_key': pPub,
          if (pPsk.isNotEmpty) 'pre_shared_key': pPsk,
          'allowed_ips': pAllowed.isEmpty ? const ['0.0.0.0/0', '::/0'] : pAllowed,
          if (pKeep > 0) 'persistent_keepalive_interval': pKeep,
          'reserved': ?pRes,
        });
      }

      if (normalizedPeers.isNotEmpty) {
        final first = normalizedPeers.first;
        if (server.isEmpty) server = first['address'] as String;
        if (ep['server_port'] == null) port = first['port'] as int;
        if (peerPublicKey.isEmpty) peerPublicKey = first['public_key'] as String;
        psk ??= first['pre_shared_key'] as String?;
        reserved ??= (first['reserved'] as List?)?.cast<int>();
        allowedIps = (first['allowed_ips'] as List).join(', ');
        if (first['persistent_keepalive_interval'] is int) {
          keepalive = first['persistent_keepalive_interval'] as int;
        }
      }
    }

    if (server.isEmpty || peerPublicKey.isEmpty) return null;

    final tag = (ep['tag'] ?? '').toString().trim();
    final name = tag.isNotEmpty ? tag : 'WG · $server';

    String parseAddrList(dynamic raw) {
      if (raw is List) {
        return raw.map((e) => e.toString().trim()).where((e) => e.isNotEmpty).join(', ');
      }
      if (raw is String && raw.trim().isNotEmpty) return raw.trim();
      return '';
    }

    final localAddrs = parseAddrList(ep['address']).isNotEmpty
        ? parseAddrList(ep['address'])
        : (parseAddrList(ep['local_address']).isNotEmpty
            ? parseAddrList(ep['local_address'])
            : '10.8.0.2/32');

    final extra = <String, dynamic>{
      'address': localAddrs,
      'mtu': (ep['mtu'] as num?)?.toInt() ?? 1280,
      'allowedIps': allowedIps.isEmpty ? '0.0.0.0/0, ::/0' : allowedIps,
      'persistentKeepalive': keepalive,
      if (psk != null && psk.isNotEmpty) 'presharedKey': psk,
      if (reserved != null && reserved.isNotEmpty) 'reserved': reserved,
      if (normalizedPeers.length > 1) 'peers': normalizedPeers,
    };

    // Parse AmneziaWG obfuscation from `amnezia`, `awg`, or root object
    // (supports both short keys `jc`/`Jc`/`h1` and long hiddify keys `junk_packet_count`).
    var hasAwg = false;
    final awgSources = <Map<String, dynamic>>[
      if (ep['amnezia'] is Map) Map<String, dynamic>.from(ep['amnezia'] as Map),
      if (ep['awg'] is Map) Map<String, dynamic>.from(ep['awg'] as Map),
      ep,
    ];
    for (final src in awgSources) {
      for (final key in WireGuardParser.awgObfuscationKeys) {
        if (extra.containsKey(key)) continue;
        final v = src[key] ?? src[key.toLowerCase()];
        if (v != null && v.toString().trim().isNotEmpty) {
          extra[key] = v.toString().trim();
          hasAwg = true;
        }
      }
      for (final entry in _longAwgKeyAliases.entries) {
        if (extra.containsKey(entry.value)) continue;
        final v = src[entry.key];
        if (v != null && v.toString().trim().isNotEmpty) {
          extra[entry.value] = v.toString().trim();
          hasAwg = true;
        }
      }
    }

    // Preserve Hiddify WireGuard / WARP `noise` / `fake_packets*` settings.
    final wgNoise = <String, dynamic>{};
    if (ep['noise'] is Map) {
      wgNoise.addAll(Map<String, dynamic>.from(ep['noise'] as Map));
    }
    for (final nk in const [
      'fake_packets',
      'fake_packets_size',
      'fake_packets_delay',
      'fake_packets_mode',
    ]) {
      if (ep[nk] != null && ep[nk].toString().trim().isNotEmpty) {
        wgNoise[nk] = ep[nk];
      }
    }
    if (wgNoise.isNotEmpty) {
      extra['wgNoise'] = wgNoise;
    }

    return ServerProfile(
      id: _uuid.v4(),
      name: name,
      subscriptionId: subscriptionId,
      protocol: hasAwg ? VpnProtocol.amneziaWg : VpnProtocol.wireguard,
      address: server,
      port: port,
      uuidOrPassword: privateKey,
      publicKey: peerPublicKey,
      transport: TransportType.udp,
      security: SecurityType.none,
      extraParams: extra,
      countryCode: _guessCountryCode(name),
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static ServerProfile? parseSingle(
    String rawLine, {
    String? subscriptionId,
  }) {
    final line = rawLine.trim();
    final lower = line.toLowerCase();
    if (lower.startsWith('vless://')) {
      return _parseVless(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('vmess://')) {
      return _parseVmess(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('trojan://')) {
      return _parseTrojan(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('ss://')) {
      return _parseShadowsocks(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('hy2://') || lower.startsWith('hysteria2://')) {
      return _parseHysteria2(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('tuic://')) {
      return _parseTuic(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('wg://') || lower.startsWith('awg://')) {
      return WireGuardParser.parseUri(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('ssh://')) {
      return _parseSsh(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('socks5://') ||
        lower.startsWith('socks4://') ||
        lower.startsWith('socks://')) {
      return _parseSocks(line, subscriptionId: subscriptionId);
    }
    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      return _parseHttp(line, subscriptionId: subscriptionId);
    }
    return null;
  }

  static ServerProfile? _parseVless(String link, {String? subscriptionId}) {
    final uri = Uri.tryParse(link);
    if (uri == null || uri.host.isEmpty) return null;

    final q = uri.queryParameters;
    final encryption = q['encryption'] ?? 'none';
    final secParam = (q['security'] ?? 'none').toLowerCase();
    SecurityType security;
    if (secParam == 'reality') {
      security = SecurityType.reality;
    } else if (secParam == 'tls') {
      security = SecurityType.tls;
    } else if (encryption != 'none' && encryption.isNotEmpty) {
      security = SecurityType.vlessEncryption;
    } else {
      security = SecurityType.none;
    }

    final transport = TransportType.fromId(q['type']);
    final remark = _decodeFragment(uri.fragment, fallback: '${uri.host}:${uri.port}');
    final alpnRaw = q['alpn'] ?? '';
    final extraRaw = q['extra'];
    final extraParams = <String, dynamic>{};
    if (extraRaw != null && extraRaw.trim().isNotEmpty) {
      try {
        final decoded = jsonDecode(extraRaw);
        extraParams['xhttpExtra'] = decoded is Map<String, dynamic> ? decoded : extraRaw;
      } catch (_) {
        extraParams['xhttpExtra'] = extraRaw;
      }
    }

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.vless,
      address: uri.host,
      port: uri.hasPort ? uri.port : 443,
      uuidOrPassword: Uri.decodeComponent(uri.userInfo),
      encryption: encryption,
      flow: q['flow'] ?? '',
      transport: transport,
      security: security,
      sni: q['sni'] ?? q['peer'] ?? '',
      // Leave empty when unspecified so global `settings.utlsFingerprint` takes effect!
      fingerprint: q['fp'] ?? '',
      alpn: alpnRaw.isEmpty
          ? const []
          : alpnRaw.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).toList(),
      allowInsecure: _isTruthyFlag(q['allowInsecure']) || _isTruthyFlag(q['insecure']),
      publicKey: q['pbk'] ?? '',
      shortId: q['sid'] ?? '',
      spiderX: q['spx'] ?? '',
      path: q['path'] ?? '',
      host: q['host'] ?? '',
      serviceName: q['serviceName'] ?? '',
      xhttpMode: q['mode'] ?? 'auto',
      extraParams: extraParams,
      countryCode: _guessCountryCode(remark),
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static ServerProfile? _parseVmess(String link, {String? subscriptionId}) {
    final payload = link.substring('vmess://'.length).trim();
    final decoded = _tryDecodeBase64(payload);
    if (decoded == null) return null;

    try {
      final map = jsonDecode(decoded) as Map<String, dynamic>;
      final host = (map['add'] ?? '').toString().trim();
      if (host.isEmpty) return null;
      final port = int.tryParse((map['port'] ?? '443').toString()) ?? 443;
      final remark = (map['ps'] ?? '$host:$port').toString().trim();
      final tlsRaw = (map['tls'] ?? '').toString().toLowerCase();
      final alpnRaw = (map['alpn'] ?? '').toString();

      return ServerProfile(
        id: _uuid.v4(),
        name: remark.isEmpty ? '$host:$port' : remark,
        subscriptionId: subscriptionId,
        protocol: VpnProtocol.vmess,
        address: host,
        port: port,
        uuidOrPassword: (map['id'] ?? '').toString(),
        encryption: (map['scy'] ?? 'auto').toString(),
        transport: TransportType.fromId((map['net'] ?? 'tcp').toString()),
        security: tlsRaw == 'tls' ? SecurityType.tls : SecurityType.none,
        sni: (map['sni'] ?? map['host'] ?? '').toString(),
        fingerprint: (map['fp'] ?? '').toString(),
        alpn: alpnRaw.isEmpty
            ? const []
            : alpnRaw.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).toList(),
        path: (map['path'] ?? '').toString(),
        host: (map['host'] ?? '').toString(),
        serviceName: (map['path'] ?? '').toString(),
        countryCode: _guessCountryCode(remark),
        extraParams: {
          'alterId': int.tryParse((map['aid'] ?? '0').toString()) ?? 0,
        },
        createdAt: DateTime.now(),
      );
    } catch (_) {
      return null;
    }
  }

  static ServerProfile? _parseTrojan(String link, {String? subscriptionId}) {
    final uri = Uri.tryParse(link);
    if (uri == null || uri.host.isEmpty) return null;

    final q = uri.queryParameters;
    final remark = _decodeFragment(uri.fragment, fallback: '${uri.host}:${uri.port}');
    final sec = (q['security'] ?? 'tls').toLowerCase();
    final alpnRaw = q['alpn'] ?? '';

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.trojan,
      address: uri.host,
      port: uri.hasPort ? uri.port : 443,
      uuidOrPassword: Uri.decodeComponent(uri.userInfo),
      transport: TransportType.fromId(q['type']),
      security: sec == 'reality'
          ? SecurityType.reality
          : (sec == 'none' ? SecurityType.none : SecurityType.tls),
      sni: q['sni'] ?? uri.host,
      fingerprint: q['fp'] ?? '',
      alpn: alpnRaw.isEmpty
          ? const []
          : alpnRaw.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).toList(),
      allowInsecure: _isTruthyFlag(q['allowInsecure']) || _isTruthyFlag(q['insecure']),
      publicKey: q['pbk'] ?? '',
      shortId: q['sid'] ?? '',
      path: q['path'] ?? '',
      host: q['host'] ?? '',
      serviceName: q['serviceName'] ?? '',
      countryCode: _guessCountryCode(remark),
      createdAt: DateTime.now(),
    );
  }

  static ServerProfile? _parseShadowsocks(String link, {String? subscriptionId}) {
    try {
      final withoutScheme = link.substring('ss://'.length);
      final hashIndex = withoutScheme.indexOf('#');
      final fragment =
          hashIndex >= 0 ? withoutScheme.substring(hashIndex + 1) : '';
      var body =
          hashIndex >= 0 ? withoutScheme.substring(0, hashIndex) : withoutScheme;

      final qIndex = body.indexOf('?');
      var queryPart = '';
      if (qIndex >= 0) {
        queryPart = body.substring(qIndex + 1);
        body = body.substring(0, qIndex);
      }
      if (body.endsWith('/')) {
        body = body.substring(0, body.length - 1);
      }

      final extraParams = <String, dynamic>{};
      if (queryPart.isNotEmpty) {
        final q = Uri.splitQueryString(queryPart);
        final rawPlugin = (q['plugin'] ?? '').trim();
        if (rawPlugin.isNotEmpty) {
          final semi = rawPlugin.indexOf(';');
          if (semi >= 0) {
            final pluginName = rawPlugin.substring(0, semi).trim();
            final pluginOpts = rawPlugin.substring(semi + 1).trim();
            if (pluginName.isNotEmpty) {
              extraParams['plugin'] = pluginName;
              if (pluginOpts.isNotEmpty) {
                extraParams['pluginOpts'] = pluginOpts;
              }
            }
          } else {
            extraParams['plugin'] = rawPlugin;
          }
        }
        if (_isTruthyFlag(q['uot'])) {
          extraParams['udpOverTcp'] = true;
        }
      }

      String method;
      String password;
      String host;
      int port;

      if (body.contains('@')) {
        final at = body.lastIndexOf('@');
        final userPart = body.substring(0, at);
        final hostPort = body.substring(at + 1);
        final decodedUser =
            userPart.contains(':') ? Uri.decodeComponent(userPart) : (_tryDecodeBase64(userPart) ?? userPart);
        final sep = decodedUser.indexOf(':');
        if (sep < 0) return null;
        method = decodedUser.substring(0, sep);
        password = decodedUser.substring(sep + 1);
        final hp = _splitHostPort(hostPort);
        if (hp == null) return null;
        host = hp.$1;
        port = hp.$2;
      } else {
        final decoded = _tryDecodeBase64(body);
        if (decoded == null || !decoded.contains('@')) return null;
        final at = decoded.lastIndexOf('@');
        final userPart = decoded.substring(0, at);
        final hostPort = decoded.substring(at + 1);
        final sep = userPart.indexOf(':');
        if (sep < 0) return null;
        method = userPart.substring(0, sep);
        password = userPart.substring(sep + 1);
        final hp = _splitHostPort(hostPort);
        if (hp == null) return null;
        host = hp.$1;
        port = hp.$2;
      }

      final remark = _decodeFragment(fragment, fallback: '$host:$port');
      return ServerProfile(
        id: _uuid.v4(),
        name: remark,
        subscriptionId: subscriptionId,
        protocol: VpnProtocol.shadowsocks,
        address: host,
        port: port,
        uuidOrPassword: password,
        ssMethod: method,
        extraParams: extraParams,
        countryCode: _guessCountryCode(remark),
        createdAt: DateTime.now(),
      );
    } catch (_) {
      return null;
    }
  }

  static ServerProfile? _parseHysteria2(String link, {String? subscriptionId}) {
    final normalized = link.startsWith('hy2://')
        ? 'hysteria2://${link.substring(6)}'
        : link;
    final uri = Uri.tryParse(normalized);
    if (uri == null || uri.host.isEmpty) return null;

    final q = uri.queryParameters;
    final remark = _decodeFragment(uri.fragment, fallback: '${uri.host}:${uri.port}');
    final alpnRaw = q['alpn'] ?? '';
    final upMbps = int.tryParse(q['upmbps'] ?? q['up'] ?? '');
    final downMbps = int.tryParse(q['downmbps'] ?? q['down'] ?? '');
    final serverPorts = normalizeHysteria2ServerPorts(q['mport']);

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.hysteria2,
      address: uri.host,
      port: uri.hasPort ? uri.port : 443,
      uuidOrPassword: Uri.decodeComponent(uri.userInfo),
      transport: TransportType.quic,
      security: SecurityType.tls,
      sni: q['sni'] ?? uri.host,
      alpn: alpnRaw.isEmpty
          ? const []
          : alpnRaw.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).toList(),
      allowInsecure: _isTruthyFlag(q['allowInsecure']) || _isTruthyFlag(q['insecure']),
      extraParams: {
        if (q['obfs'] != null) 'obfs': q['obfs'],
        if (q['obfs-password'] != null) 'obfsPassword': q['obfs-password'],
        if (serverPorts.isNotEmpty) 'serverPorts': serverPorts,
        'upMbps': ?upMbps,
        'downMbps': ?downMbps,
      },
      countryCode: _guessCountryCode(remark),
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static ServerProfile? _parseTuic(String link, {String? subscriptionId}) {
    final uri = Uri.tryParse(link);
    if (uri == null || uri.host.isEmpty) return null;

    final q = uri.queryParameters;
    final remark = _decodeFragment(uri.fragment, fallback: '${uri.host}:${uri.port}');
    final userParts = Uri.decodeComponent(uri.userInfo).split(':');
    final alpnRaw = q['alpn'] ?? '';

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.tuic,
      address: uri.host,
      port: uri.hasPort ? uri.port : 443,
      uuidOrPassword: userParts.isNotEmpty ? userParts.first : '',
      transport: TransportType.quic,
      security: SecurityType.tls,
      sni: q['sni'] ?? uri.host,
      alpn: alpnRaw.isEmpty
          ? const []
          : alpnRaw.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).toList(),
      allowInsecure: _isTruthyFlag(q['allow_insecure']) || _isTruthyFlag(q['allowInsecure']) || _isTruthyFlag(q['insecure']),
      extraParams: {
        'password': userParts.length > 1 ? userParts.sublist(1).join(':') : '',
        'congestionControl': q['congestion_control'] ?? 'bbr',
        'udpRelayMode': q['udp_relay_mode'] ?? 'native',
      },
      countryCode: _guessCountryCode(remark),
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  /// Normalizes Hysteria2 `mport` / `server_ports` values into canonical
  /// sing-box `server_ports` range format (`"start:end"`), splitting
  /// comma-separated strings, converting `-` ranges to `:`, and turning bare
  /// single ports (`"443"`) into `"443:443"`.
  static List<String> normalizeHysteria2ServerPorts(dynamic raw) {
    if (raw == null) return const [];
    final tokens = <String>[];
    if (raw is List) {
      for (final item in raw) {
        tokens.addAll(item.toString().split(','));
      }
    } else {
      tokens.addAll(raw.toString().split(','));
    }
    final out = <String>[];
    final singlePortRe = RegExp(r'^\d+$');
    for (final token in tokens) {
      var cleaned = token.trim().replaceAll('-', ':');
      if (cleaned.isEmpty) continue;
      if (singlePortRe.hasMatch(cleaned)) {
        cleaned = '$cleaned:$cleaned';
      }
      out.add(cleaned);
    }
    return out;
  }

  static (String, String) _splitUserInfo(String rawUserInfo) {
    if (rawUserInfo.isEmpty) return ('', '');
    final sep = rawUserInfo.indexOf(':');
    if (sep < 0) return (Uri.decodeComponent(rawUserInfo), '');
    return (
      Uri.decodeComponent(rawUserInfo.substring(0, sep)),
      Uri.decodeComponent(rawUserInfo.substring(sep + 1)),
    );
  }

  static ServerProfile? _parseSsh(String link, {String? subscriptionId}) {
    if (link.contains(RegExp(r'\s'))) return null;
    final uri = Uri.tryParse(link);
    if (uri == null || uri.host.isEmpty) return null;

    final port = uri.hasPort ? uri.port : 22;
    final (user, password) = _splitUserInfo(uri.userInfo);
    final remark = _decodeFragment(uri.fragment, fallback: '${uri.host}:$port');

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.ssh,
      address: uri.host,
      port: port,
      uuidOrPassword: password,
      transport: TransportType.tcp,
      security: SecurityType.none,
      extraParams: {
        if (user.isNotEmpty) 'username': user,
      },
      countryCode: _guessCountryCode(remark),
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static ServerProfile? _parseSocks(String link, {String? subscriptionId}) {
    if (link.contains(RegExp(r'\s'))) return null;
    final uri = Uri.tryParse(link);
    if (uri == null || uri.host.isEmpty) return null;

    final scheme = uri.scheme.toLowerCase();
    final port = uri.hasPort ? uri.port : 1080;
    final socksVersion = scheme == 'socks4' ? '4' : '5';

    String user;
    String password;
    if (scheme == 'socks' &&
        uri.userInfo.isNotEmpty &&
        !uri.userInfo.contains(':')) {
      final decodedB64 = _tryDecodeBase64(uri.userInfo);
      if (decodedB64 != null &&
          decodedB64.contains(':') &&
          !decodedB64.contains('\uFFFD')) {
        final sep = decodedB64.indexOf(':');
        user = decodedB64.substring(0, sep);
        password = decodedB64.substring(sep + 1);
      } else {
        (user, password) = _splitUserInfo(uri.userInfo);
      }
    } else {
      (user, password) = _splitUserInfo(uri.userInfo);
    }

    final remark = _decodeFragment(uri.fragment, fallback: '${uri.host}:$port');

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.socks,
      address: uri.host,
      port: port,
      uuidOrPassword: password,
      transport: TransportType.tcp,
      security: SecurityType.none,
      extraParams: {
        'socksVersion': socksVersion,
        if (user.isNotEmpty) 'username': user,
      },
      countryCode: _guessCountryCode(remark),
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static ServerProfile? _parseHttp(String link, {String? subscriptionId}) {
    if (link.contains(RegExp(r'\s'))) return null;
    final uri = Uri.tryParse(link);
    if (uri == null || uri.host.isEmpty) return null;

    final isHttps = uri.scheme.toLowerCase() == 'https';
    final port = uri.hasPort ? uri.port : (isHttps ? 443 : 80);
    final (user, password) = _splitUserInfo(uri.userInfo);
    final q = uri.queryParameters;
    final remark = _decodeFragment(uri.fragment, fallback: '${uri.host}:$port');

    return ServerProfile(
      id: _uuid.v4(),
      name: remark,
      subscriptionId: subscriptionId,
      protocol: VpnProtocol.http,
      address: uri.host,
      port: port,
      uuidOrPassword: password,
      transport: TransportType.tcp,
      security: isHttps ? SecurityType.tls : SecurityType.none,
      sni: isHttps ? (q['sni'] ?? uri.host) : '',
      allowInsecure:
          _isTruthyFlag(q['allowInsecure']) || _isTruthyFlag(q['insecure']),
      path: uri.path,
      extraParams: {
        if (user.isNotEmpty) 'username': user,
      },
      countryCode: _guessCountryCode(remark),
      preferredCore: VpnCoreType.auto,
      createdAt: DateTime.now(),
    );
  }

  static bool _looksLikeLinkList(String text) {
    final lower = text.toLowerCase();
    if (lower.contains('vless://') ||
        lower.contains('vmess://') ||
        lower.contains('trojan://') ||
        lower.contains('ss://') ||
        lower.contains('hy2://') ||
        lower.contains('hysteria2://') ||
        lower.contains('tuic://') ||
        lower.contains('wg://') ||
        lower.contains('awg://') ||
        lower.contains('ssh://') ||
        lower.contains('socks5://') ||
        lower.contains('socks4://') ||
        lower.contains('socks://')) {
      return true;
    }
    for (final rawLine in const LineSplitter().convert(text)) {
      final line = rawLine.trim();
      if (line.isEmpty) continue;
      final lineLower = line.toLowerCase();
      if ((lineLower.startsWith('http://') ||
              lineLower.startsWith('https://')) &&
          !line.contains(RegExp(r'\s'))) {
        return true;
      }
    }
    return false;
  }

  static String? _tryDecodeBase64(String input) {
    try {
      final clean = input.replaceAll(RegExp(r'\s+'), '');
      final normalized = base64.normalize(clean.replaceAll('-', '+').replaceAll('_', '/'));
      return utf8.decode(base64Decode(normalized), allowMalformed: true);
    } catch (_) {
      return null;
    }
  }

  static String _decodeFragment(String fragment, {required String fallback}) {
    if (fragment.isEmpty) return fallback;
    try {
      final decoded = Uri.decodeComponent(fragment).trim();
      return decoded.isEmpty ? fallback : decoded;
    } catch (_) {
      return fragment;
    }
  }

  static (String, int)? _splitHostPort(String hostPort) {
    if (hostPort.startsWith('[')) {
      final close = hostPort.indexOf(']');
      if (close < 0) return null;
      final host = hostPort.substring(1, close);
      final rest = hostPort.substring(close + 1);
      final port = int.tryParse(rest.startsWith(':') ? rest.substring(1) : rest);
      if (port == null) return null;
      return (host, port);
    }
    final colon = hostPort.lastIndexOf(':');
    if (colon < 0) return null;
    final host = hostPort.substring(0, colon);
    final port = int.tryParse(hostPort.substring(colon + 1));
    if (host.isEmpty || port == null) return null;
    return (host, port);
  }

  static bool _isTruthyFlag(String? v) {
    if (v == null) return false;
    final lower = v.trim().toLowerCase();
    return lower == '1' || lower == 'true';
  }

  static String _guessCountryCode(String remark) {
    // 1. Detect Unicode regional indicator flag emojis (e.g. 🇫🇮 -> FI, 🇩🇪 -> DE).
    final runes = remark.runes.toList();
    for (var i = 0; i < runes.length - 1; i++) {
      final a = runes[i];
      final b = runes[i + 1];
      if (a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF) {
        final c1 = String.fromCharCode(0x41 + (a - 0x1F1E6));
        final c2 = String.fromCharCode(0x41 + (b - 0x1F1E6));
        final code = '$c1$c2';
        return code == 'GB' ? 'UK' : code;
      }
    }

    // 2. Detect explicit 2-letter ISO code tokens.
    final upper = remark.toUpperCase();
    for (final code in const [
      'NL', 'DE', 'FI', 'US', 'UK', 'GB', 'FR', 'SE', 'CH', 'JP', 'SG', 'TR',
      'PL', 'EE', 'LV', 'LT', 'CZ', 'AT', 'CA', 'KR', 'HK', 'RU', 'KZ', 'UA',
    ]) {
      if (RegExp('(^|[^A-Z])$code([^A-Z]|\$)').hasMatch(upper)) {
        return code == 'GB' ? 'UK' : code;
      }
    }

    // 3. Detect common city and country names in profile remarks.
    final lower = remark.toLowerCase();
    const hints = <String, String>{
      'helsinki': 'FI',
      'finland': 'FI',
      'turku': 'FI',
      'frankfurt': 'DE',
      'germany': 'DE',
      'berlin': 'DE',
      'amsterdam': 'NL',
      'netherlands': 'NL',
      'holland': 'NL',
      'stockholm': 'SE',
      'sweden': 'SE',
      'london': 'UK',
      'paris': 'FR',
      'france': 'FR',
      'warsaw': 'PL',
      'poland': 'PL',
      'vienna': 'AT',
      'zurich': 'CH',
      'tallinn': 'EE',
      'riga': 'LV',
      'istanbul': 'TR',
      'turkey': 'TR',
      'tokyo': 'JP',
      'singapore': 'SG',
      'new york': 'US',
      'dallas': 'US',
      'miami': 'US',
      'los angeles': 'US',
      'moscow': 'RU',
    };
    for (final entry in hints.entries) {
      if (lower.contains(entry.key)) return entry.value;
    }

    return '';
  }
}
