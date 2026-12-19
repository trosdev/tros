import 'dart:convert';
import 'dart:io';

class ExternalIpInfo {
  const ExternalIpInfo({
    required this.ip,
    required this.viaProxy,
    this.country = '',
    this.countryCode = '',
    this.city = '',
    this.isp = '',
    required this.checkedAt,
  });

  final String ip;
  final bool viaProxy;
  final String country;
  final String countryCode;
  final String city;
  final String isp;
  final DateTime checkedAt;

  String get locationLabel {
    final parts = [
      if (countryCode.isNotEmpty) countryCode,
      if (city.isNotEmpty) city else if (country.isNotEmpty) country,
    ];
    return parts.join(' · ');
  }
}

/// Checks current external IP and geolocation directly (or over WinTUN) OR
/// through the active local HTTP proxy so the user can verify tunnel egress.
class IpCheckService {
  const IpCheckService._();

  static ExternalIpInfo? parseIpWhois(
    Map<String, dynamic> map, {
    required bool viaProxy,
  }) {
    if (map['success'] == false) return null;
    final ip = map['ip']?.toString().trim() ?? '';
    if (ip.isEmpty) return null;
    final conn = map['connection'];
    final isp = conn is Map
        ? (conn['isp']?.toString().trim() ?? conn['org']?.toString().trim() ?? '')
        : '';
    return ExternalIpInfo(
      ip: ip,
      viaProxy: viaProxy,
      country: map['country']?.toString() ?? '',
      countryCode: map['country_code']?.toString().toUpperCase() ?? '',
      city: map['city']?.toString() ?? '',
      isp: isp,
      checkedAt: DateTime.now(),
    );
  }

  static ExternalIpInfo? parseIpSb(
    Map<String, dynamic> map, {
    required bool viaProxy,
  }) {
    final ip = map['ip']?.toString().trim() ?? '';
    if (ip.isEmpty) return null;
    return ExternalIpInfo(
      ip: ip,
      viaProxy: viaProxy,
      country: map['country']?.toString() ?? '',
      countryCode: map['country_code']?.toString().toUpperCase() ?? '',
      city: map['city']?.toString() ?? '',
      isp: map['isp']?.toString() ??
          map['organization']?.toString() ??
          map['asn_organization']?.toString() ??
          '',
      checkedAt: DateTime.now(),
    );
  }

  static ExternalIpInfo? parseIpLeak(
    Map<String, dynamic> map, {
    required bool viaProxy,
  }) {
    final ip = map['ip']?.toString().trim() ?? '';
    if (ip.isEmpty) return null;
    return ExternalIpInfo(
      ip: ip,
      viaProxy: viaProxy,
      country: map['country_name']?.toString() ?? '',
      countryCode: map['country_code']?.toString().toUpperCase() ?? '',
      city: map['city_name']?.toString() ?? '',
      isp: map['isp_name']?.toString() ?? '',
      checkedAt: DateTime.now(),
    );
  }

  static Future<ExternalIpInfo> check({
    int? localHttpProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    bool assumeViaTunnel = false,
  }) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 7);
    final useProxy = localHttpProxyPort != null && localHttpProxyPort > 0;
    if (useProxy) {
      client.findProxy = (_) => 'PROXY 127.0.0.1:$localHttpProxyPort';
      if (proxyUsername != null &&
          proxyUsername.isNotEmpty &&
          proxyPassword != null) {
        client.addProxyCredentials(
          '127.0.0.1',
          localHttpProxyPort,
          '',
          HttpClientBasicCredentials(proxyUsername, proxyPassword),
        );
      }
    } else {
      client.findProxy = (_) => 'DIRECT';
    }
    final viaTunnel = useProxy || assumeViaTunnel;

    Future<Map<String, dynamic>?> fetchJson(String url) async {
      final req = await client
          .getUrl(Uri.parse(url))
          .timeout(const Duration(seconds: 7));
      req.headers.set(HttpHeaders.userAgentHeader, 'tros/1.0');
      final resp = await req.close().timeout(const Duration(seconds: 7));
      if (resp.statusCode != 200) {
        await resp.drain<void>();
        return null;
      }
      final body = await resp.transform(utf8.decoder).join();
      final decoded = jsonDecode(body);
      return decoded is Map<String, dynamic> ? decoded : null;
    }

    try {
      // HTTPS-only cascade (no plaintext http://ip-api.com):
      // 1. ipwho.is
      try {
        final map = await fetchJson('https://ipwho.is/');
        if (map != null) {
          final info = parseIpWhois(map, viaProxy: viaTunnel);
          if (info != null) return info;
        }
      } catch (_) {}

      // 2. api.ip.sb/geoip
      try {
        final map = await fetchJson('https://api.ip.sb/geoip');
        if (map != null) {
          final info = parseIpSb(map, viaProxy: viaTunnel);
          if (info != null) return info;
        }
      } catch (_) {}

      // 3. ipv4.ipleak.net/json/
      try {
        final map = await fetchJson('https://ipv4.ipleak.net/json/');
        if (map != null) {
          final info = parseIpLeak(map, viaProxy: viaTunnel);
          if (info != null) return info;
        }
      } catch (_) {}

      // 4. Fallback: api.ipify.org
      final map = await fetchJson('https://api.ipify.org?format=json');
      return ExternalIpInfo(
        ip: map?['ip']?.toString() ?? 'Unknown',
        viaProxy: viaTunnel,
        checkedAt: DateTime.now(),
      );
    } finally {
      client.close(force: true);
    }
  }
}
