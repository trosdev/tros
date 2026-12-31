import 'dart:convert';
import 'dart:io';

import 'native_tun_options.dart';
import 'routing_rule.dart';

/// Offline evaluation of the ordered fields emitted by XrayConfigBuilder.
/// Never call the writable RoutingService, resolve a hostname or retain a
/// generated config. An unknown earlier result always wins over a later hit.
class XrayRoutePreview {
  const XrayRoutePreview._(
    this.number,
    this.outbound,
    this.match,
    this.unknown,
  );
  final int number;
  final String? outbound;
  final String? match;
  final String? unknown;

  static XrayRoutePreview? evaluate(
    String config, {
    required String destination,
    required int port,
    required String protocol,
    String application = '',
    String address = '',
  }) {
    if (port < 1 ||
        port > 65535 ||
        !const ['tcp', 'udp', 'quic'].contains(protocol)) {
      return null;
    }
    final target = destination.trim().toLowerCase().replaceFirst(
      RegExp(r'\.$'),
      '',
    );
    final literal = InternetAddress.tryParse(target);
    final ip = literal ?? InternetAddress.tryParse(address.trim());
    if (target.contains('%') ||
        (literal == null && !NativeTunOptions.hostname(target)) ||
        (address.trim().isNotEmpty &&
            (literal != null || ip == null || address.contains('%')))) {
      return null;
    }
    final process = RoutingRule.processPattern(application);
    if (application.trim().isNotEmpty && process.isEmpty) return null;
    final root = jsonDecode(config);
    if (root is! Map ||
        root['inbounds'] is! List ||
        !(root['inbounds'] as List).any(
          (v) => v['protocol'] == 'tun' && v['tag'] == 'tun-in',
        )) {
      return null;
    }
    final rules = root['routing']['rules'] as List;
    for (final (i, value) in rules.indexed) {
      final r = value as Map;
      final inbound = r['inboundTag'] as List?;
      if (inbound != null && !inbound.contains('tun-in')) continue;
      if (r['network'] != null &&
          !r['network']
              .split(',')
              .contains(protocol == 'tcp' ? 'tcp' : 'udp')) {
        continue;
      }
      if (r['port'] != null && r['port'].toString() != port.toString()) {
        continue;
      }
      if (r['protocol'] != null &&
          !(r['protocol'] as List).contains(protocol)) {
        continue;
      }
      String? match;
      String? unknown;
      if (r.keys.any(
        (key) => !const {
          'type',
          'inboundTag',
          'outboundTag',
          'network',
          'port',
          'protocol',
          'ip',
          'domain',
          'process',
        }.contains(key),
      )) {
        unknown = 'rule';
      }
      if (r['process'] != null) {
        final full = RoutingRule.isProcessPath(process);
        final name = RoutingRule.processBasename(process)
            .replaceFirst(RegExp(r'\.exe$', caseSensitive: false), '');
        for (final item in (r['process'] as List).cast<String>()) {
          if (process.isEmpty || !full && item.contains('/')) {
            unknown = 'process';
          } else if (item.endsWith('/')
              ? process.startsWith(item)
              : item.contains('/')
              ? process == item
              : name == item) {
            match = item;
            if (unknown == 'process') unknown = null;
            break;
          }
        }
        if (match == null && unknown == null) continue;
      }
      if (r['domain'] != null) {
        if (literal != null) continue;
        for (final item in (r['domain'] as List).cast<String>()) {
          final token = item.substring(item.indexOf(':') + 1).toLowerCase();
          final hit = switch (item.split(':').first) {
            'domain' => target == token || target.endsWith('.$token'),
            'full' => target == token,
            'keyword' => target.contains(token),
            _ => item.contains(':') ? null : target.contains(token),
          };
          if (hit == null) unknown = 'geo';
          if (hit == true) {
            match = item;
            if (unknown == 'geo') unknown = null;
            break;
          }
        }
        if (match == null && unknown == null) continue;
      }
      if (r['ip'] != null) {
        for (final item in (r['ip'] as List).cast<String>()) {
          if (ip == null) {
            unknown = 'ip';
          } else if (item.startsWith('geoip:')) {
            unknown = 'geo';
          } else if (_inPrefix(ip, item)) {
            match = item;
            if (unknown == 'geo') unknown = null;
            break;
          }
        }
        if (match == null && unknown == null) continue;
      }
      return XrayRoutePreview._(
        i + 1,
        unknown == null ? r['outboundTag'] as String? : null,
        match ?? (r['protocol'] as List?)?.firstOrNull ?? r['port']?.toString(),
        unknown,
      );
    }
    return null;
  }

  static bool _inPrefix(InternetAddress ip, String prefix) {
    final parts = prefix.split('/');
    final bytes = InternetAddress.tryParse(parts.first)?.rawAddress;
    if (bytes == null || bytes.length != ip.rawAddress.length) return false;
    var remaining = parts.length == 1
        ? bytes.length * 8
        : int.parse(parts.last);
    for (var i = 0; i < bytes.length && remaining > 0; i++, remaining -= 8) {
      final shift = remaining >= 8 ? 0 : 8 - remaining;
      if ((ip.rawAddress[i] >> shift) != (bytes[i] >> shift)) return false;
    }
    return true;
  }
}
