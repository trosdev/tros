import 'dart:io';

import 'dns_config.dart';

/// Native-only preferences. No automatic system resolver bootstrap. Pins are
/// local and keyed by the exact server name, never by SNI or a wildcard.
class NativeTunOptions {
  const NativeTunOptions({
    this.backupDns = '',
    this.parallelDns = false,
    this.timeoutMs = 0,
    this.realDomains = const [],
    this.pins = const {},
    this.recovery = true,
    this.backupProbe = 'https://www.cloudflare.com',
  });

  final String backupDns;
  final bool parallelDns;
  final int timeoutMs;
  final List<String> realDomains;
  final Map<String, String> pins;
  final bool recovery;
  final String backupProbe;

  static bool hostname(String name) =>
      name.length <= 253 &&
      name.contains('.') &&
      InternetAddress.tryParse(name) == null &&
      RegExp(r'[a-zA-Z]').hasMatch(name.split('.').last) &&
      name
          .split('.')
          .every(
            (s) =>
                RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$')
                    .hasMatch(s),
          );

  static bool publicV4(String host) {
    final ip = InternetAddress.tryParse(host);
    if (ip == null ||
        ip.type != InternetAddressType.IPv4 ||
        ip.address != host) {
      return false;
    }
    final bytes = ip.rawAddress;
    final a = bytes[0], b = bytes[1];
    return a != 0 &&
        a != 10 &&
        a != 127 &&
        a < 224 &&
        !(a == 100 && b >= 64 && b < 128) &&
        !(a == 169 && b == 254) &&
        !(a == 172 && b >= 16 && b <= 31) &&
        !(a == 192 && (b == 168 || (b == 0 && bytes[2] == 0))) &&
        !(a == 198 && (b == 18 || b == 19));
  }

  String? serverIp(String address) {
    if (publicV4(address)) return address;
    if (!hostname(address)) return null;
    final pin = pins[address.toLowerCase()];
    return pin != null && publicV4(pin) ? pin : null;
  }

  static bool sameResolver(String first, String second) {
    final a = DnsConfigCatalog.parse(first);
    final b = DnsConfigCatalog.parse(second);
    if (a == null || b == null || a.host != b.host || a.scheme != b.scheme) {
      return false;
    }
    final port = a.scheme == DnsScheme.https ? 443 : 53;
    return (a.port ?? port) == (b.port ?? port) && a.path == b.path;
  }

  static bool resolver(String value) {
    final dns = DnsConfigCatalog.parse(value);
    return dns != null &&
        publicV4(dns.host) &&
        (dns.scheme == DnsScheme.https ||
            dns.scheme == DnsScheme.tcp ||
            dns.scheme == DnsScheme.udp && (dns.port ?? 53) == 53);
  }

  bool get valid {
    final check = Uri.tryParse(backupProbe);
    return (!parallelDns || backupDns.isNotEmpty) &&
        (backupDns.isEmpty || resolver(backupDns)) &&
        (timeoutMs == 0 || timeoutMs >= 500 && timeoutMs <= 5000) &&
        realDomains.length <= 128 &&
        realDomains.every(hostname) &&
        pins.length <= 128 &&
        pins.entries.every((e) => hostname(e.key) && publicV4(e.value)) &&
        (backupProbe.isEmpty ||
            check != null &&
                check.scheme == 'https' &&
                hostname(check.host) &&
                check.userInfo.isEmpty &&
                check.port > 0 &&
                check.port <= 65535 &&
                !check.hasQuery &&
                !check.hasFragment &&
                (check.path == '' || check.path == '/'));
  }

  Map<String, dynamic> toJson() => {
    'backupDns': backupDns,
    'parallelDns': parallelDns,
    'timeoutMs': timeoutMs,
    'realDomains': realDomains,
    'pins': pins,
    'recovery': recovery,
    'backupProbe': backupProbe,
  };

  factory NativeTunOptions.fromJson(Object? raw) {
    if (raw is! Map) return const NativeTunOptions();
    final list = raw['realDomains'];
    final pins = raw['pins'];
    return NativeTunOptions(
      backupDns: raw['backupDns']?.toString().trim() ?? '',
      parallelDns: raw['parallelDns'] == true,
      timeoutMs: int.tryParse(raw['timeoutMs'].toString()) ?? 0,
      recovery: raw['recovery'] != false,
      backupProbe:
          raw['backupProbe']?.toString().trim() ??
          const NativeTunOptions().backupProbe,
      realDomains: list is List ? list.whereType<String>().toList() : const [],
      pins: pins is Map
          ? {
              for (final e in pins.entries)
                e.key.toString().toLowerCase(): e.value.toString(),
            }
          : const {},
    );
  }
}
