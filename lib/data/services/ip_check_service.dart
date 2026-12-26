import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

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

  /// Only describes an explicit local HTTP proxy, never the upstream route.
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

/// One manual diagnostic. Closing it cancels in-flight requests and prevents
/// retries from leaving on the next network after disconnect or a core switch.
class IpCheckService {
  IpCheckService({
    int? localHttpProxyPort,
    String? proxyUsername,
    String? proxyPassword,
  }) : _port = localHttpProxyPort,
       _username = proxyUsername,
       _password = proxyPassword;

  final int? _port;
  final String? _username;
  final String? _password;
  final _pending = <HttpClient>{};
  bool _closed = false;

  bool get isClosed => _closed;
  bool get viaProxy => (_port ?? 0) > 0;

  void close() {
    _closed = true;
    for (final client in _pending) {
      client.close(force: true);
    }
    _pending.clear();
  }

  /// Bound the whole exchange, including a stalled response body. Each
  /// request has its own client so one timeout can't abort the other probes.
  Future<Object?> fetchJson(
    String url, {
    Duration timeout = const Duration(seconds: 7),
    bool probeOnly = false,
  }) async {
    if (_closed) throw const HttpException('Diagnostic closed');
    final client = HttpClient()..connectionTimeout = timeout;
    _pending.add(client);
    try {
      if (viaProxy) {
        client.findProxy = (_) => 'PROXY 127.0.0.1:$_port';
        if (_username != null && _username.isNotEmpty && _password != null) {
          client.addProxyCredentials(
            '127.0.0.1',
            _port!,
            '',
            HttpClientBasicCredentials(_username, _password),
          );
        }
      } else {
        client.findProxy = (_) => 'DIRECT';
      }
      Future<Object?> request() async {
        final req = await client.getUrl(Uri.parse(url));
        req.followRedirects = false;
        final resp = await req.close();
        if (probeOnly) return null;
        if (resp.statusCode != HttpStatus.ok) {
          throw HttpException('HTTP ${resp.statusCode}');
        }
        final bytes = BytesBuilder(copy: false);
        await for (final chunk in resp) {
          if (bytes.length + chunk.length > 256 * 1024) {
            throw const FormatException('Diagnostic response too large');
          }
          bytes.add(chunk);
        }
        return jsonDecode(utf8.decode(bytes.takeBytes()));
      }

      return await request().timeout(timeout);
    } finally {
      if (_pending.remove(client)) client.close(force: true);
    }
  }

  static String? parseAddress(Object? value, {InternetAddressType? family}) {
    if (value is! String || value.contains('%')) return null;
    final address = InternetAddress.tryParse(value.trim());
    if (address == null || (family != null && address.type != family)) {
      return null;
    }
    // Alternate spellings of the same IPv6 resolver count only once.
    return InternetAddress.fromRawAddress(address.rawAddress).address;
  }

  static ExternalIpInfo? parseIpWhois(
    Map<String, dynamic> map, {
    required bool viaProxy,
  }) {
    if (map['success'] == false) return null;
    final ip = parseAddress(map['ip']);
    if (ip == null) return null;
    final conn = map['connection'];
    final isp = conn is Map
        ? (conn['isp']?.toString().trim() ??
              conn['org']?.toString().trim() ??
              '')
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
    final ip = parseAddress(map['ip']);
    if (ip == null) return null;
    return ExternalIpInfo(
      ip: ip,
      viaProxy: viaProxy,
      country: map['country']?.toString() ?? '',
      countryCode: map['country_code']?.toString().toUpperCase() ?? '',
      city: map['city']?.toString() ?? '',
      isp:
          map['isp']?.toString() ??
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
    final ip = parseAddress(map['ip']);
    if (ip == null) return null;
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

  Future<ExternalIpInfo> check({bool ipv4Only = false}) async {
    Exception lastError = const FormatException('No valid external IP');
    for (final (url, parse) in [
      ('https://ipwho.is/', parseIpWhois),
      ('https://api.ip.sb/geoip', parseIpSb),
      ('https://ipv4.ipleak.net/json/', parseIpLeak),
      ('https://api.ipify.org?format=json', parseIpLeak),
    ]) {
      if (_closed) break;
      try {
        final map = await fetchJson(url);
        if (map is! Map<String, dynamic>) continue;
        final info = parse(map, viaProxy: viaProxy);
        if (info == null) continue;
        if (ipv4Only &&
            InternetAddress.tryParse(info.ip)?.type !=
                InternetAddressType.IPv4) {
          continue;
        }
        return info;
      } on Exception catch (error) {
        lastError = error;
        // Try the next provider only while the original session is active.
      }
    }
    throw lastError;
  }
}
