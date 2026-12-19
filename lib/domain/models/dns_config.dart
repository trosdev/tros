import 'vpn_core_type.dart';

/// Hiddify 6.0-compatible domain resolution strategy (independently configurable
/// for Remote DNS and Direct / Outbound Server Resolver).
enum DnsDomainStrategy {
  auto('auto', 'Авто'),
  preferIpv4('prefer_ipv4', 'Предпочитать IPv4'),
  preferIpv6('prefer_ipv6', 'Предпочитать IPv6'),
  ipv4Only('ipv4_only', 'Только IPv4'),
  ipv6Only('ipv6_only', 'Только IPv6');

  const DnsDomainStrategy(this.id, this.label);

  final String id;
  final String label;

  static DnsDomainStrategy fromId(String? id) {
    return DnsDomainStrategy.values.firstWhere(
      (s) => s.id == id,
      orElse: () => DnsDomainStrategy.preferIpv4,
    );
  }
}

/// Supported DNS transport schemes across sing-box 1.14, Mihomo 1.19, Xray 26.
enum DnsScheme {
  https('https', 'DoH'),
  h3('h3', 'DoH3'),
  tls('tls', 'DoT'),
  quic('quic', 'DoQ'),
  tcp('tcp', 'TCP'),
  udp('udp', 'UDP'),
  dhcp('dhcp', 'DHCP'),
  local('local', 'Local');

  const DnsScheme(this.id, this.badge);

  final String id;
  final String badge;
}

/// Parsed & normalized representation of a DNS upstream address.
class ParsedDnsAddress {
  const ParsedDnsAddress({
    required this.scheme,
    required this.host,
    required this.port,
    required this.hasExplicitPort,
    required this.path,
    required this.isIpLiteral,
    required this.normalized,
  });

  final DnsScheme scheme;
  final String host;
  final int? port;
  final bool hasExplicitPort;
  final String path;
  final bool isIpLiteral;
  final String normalized;

  /// True when the DNS server itself is addressed by hostname (rather than IP)
  /// and therefore needs an automatic local/IP bootstrap resolver.
  bool get needsBootstrapResolver =>
      scheme != DnsScheme.local &&
      scheme != DnsScheme.dhcp &&
      host.isNotEmpty &&
      !isIpLiteral;
}

class DnsValidationResult {
  const DnsValidationResult({
    required this.valid,
    this.parsed,
    this.errorRu,
    this.errorEn,
    this.warningRu,
    this.warningEn,
  });

  final bool valid;
  final ParsedDnsAddress? parsed;
  final String? errorRu;
  final String? errorEn;
  final String? warningRu;
  final String? warningEn;

  String? error(bool isEn) => isEn ? errorEn : errorRu;
  String? warning(bool isEn) => isEn ? warningEn : warningRu;
}

class DnsPreset {
  const DnsPreset({
    required this.address,
    required this.labelRu,
    required this.labelEn,
    required this.badge,
  });

  final String address;
  final String labelRu;
  final String labelEn;
  final String badge;

  String label(bool isEn) => isEn ? labelEn : labelRu;
}

/// Curated presets + automatic FakeIP exceptions + parser/validator.
class DnsConfigCatalog {
  const DnsConfigCatalog._();

  static const defaultRemoteDns = 'tcp://1.1.1.1';
  static const defaultDirectDns = '77.88.8.8';

  /// Legacy DoH default superseded by `tcp://1.1.1.1` to prevent nested
  /// TLS-over-TLS handshake avalanches inside an already encrypted tunnel.
  static const legacyDefaultRemoteDns = 'https://1.1.1.1/dns-query';

  /// Legacy broken Yandex typo shipped in earlier builds (`77.88.88.8` -> `77.88.8.8`).
  static const legacyTypoDirectDns = '77.88.88.8';

  /// Curated presets for Remote DNS (queried inside the tunnel).
  static const List<DnsPreset> remotePresets = [
    DnsPreset(
      address: 'tcp://1.1.1.1',
      labelRu: 'Cloudflare (быстрый)',
      labelEn: 'Cloudflare (fast)',
      badge: 'TCP',
    ),
    DnsPreset(
      address: 'udp://1.1.1.1',
      labelRu: 'Cloudflare',
      labelEn: 'Cloudflare',
      badge: 'UDP',
    ),
    DnsPreset(
      address: 'https://1.1.1.1/dns-query',
      labelRu: 'Cloudflare',
      labelEn: 'Cloudflare',
      badge: 'DoH',
    ),
    DnsPreset(
      address: 'https://8.8.8.8/dns-query',
      labelRu: 'Google',
      labelEn: 'Google',
      badge: 'DoH',
    ),
    DnsPreset(
      address: 'https://9.9.9.9/dns-query',
      labelRu: 'Quad9',
      labelEn: 'Quad9',
      badge: 'DoH',
    ),
    DnsPreset(
      address: 'https://dns.adguard-dns.com/dns-query',
      labelRu: 'AdGuard (без рекламы)',
      labelEn: 'AdGuard (AdBlock)',
      badge: 'DoH',
    ),
    DnsPreset(
      address: 'tls://1.1.1.1',
      labelRu: 'Cloudflare',
      labelEn: 'Cloudflare',
      badge: 'DoT',
    ),
    DnsPreset(
      address: 'quic://dns.adguard-dns.com',
      labelRu: 'AdGuard',
      labelEn: 'AdGuard',
      badge: 'DoQ',
    ),
  ];

  /// Curated presets for Outbound Server Resolver (direct, outside the tunnel).
  static const List<DnsPreset> directPresets = [
    DnsPreset(
      address: '77.88.8.8',
      labelRu: 'Яндекс',
      labelEn: 'Yandex',
      badge: 'UDP',
    ),
    DnsPreset(
      address: 'https://common.dot.dns.yandex.net/dns-query',
      labelRu: 'Яндекс',
      labelEn: 'Yandex',
      badge: 'DoH',
    ),
    DnsPreset(
      address: 'local',
      labelRu: 'Системный',
      labelEn: 'System',
      badge: 'OS',
    ),
    DnsPreset(
      address: 'dhcp://auto',
      labelRu: 'DHCP (роутер)',
      labelEn: 'DHCP (router)',
      badge: 'DHCP',
    ),
    DnsPreset(
      address: 'https://1.1.1.1/dns-query',
      labelRu: 'Cloudflare',
      labelEn: 'Cloudflare',
      badge: 'DoH',
    ),
    DnsPreset(
      address: '8.8.8.8',
      labelRu: 'Google',
      labelEn: 'Google',
      badge: 'UDP',
    ),
  ];

  /// Local/LAN domain suffixes that need real IP addresses so routers, NAS,
  /// mDNS devices, and localhost never receive synthetic 198.18.x.x IPs.
  static const List<String> fakeIpLanBypassSuffixes = [
    '.lan',
    '.local',
    '.localhost',
    '.localdomain',
    '.home.arpa',
  ];

  /// Windows NCSI connectivity checks & NTP time sync domains that break
  /// network status indicator ("No internet") or clock sync under FakeIP.
  static const List<String> fakeIpSystemBypassSuffixes = [
    'msftconnecttest.com',
    'msftncsi.com',
    'time.windows.com',
    'pool.ntp.org',
    'time.apple.com',
    'time.cloudflare.com',
  ];

  /// STUN servers used by Discord voice, WebRTC, and multiplayer games.
  /// Resolve through remote DNS inside the tunnel without FakeIP so UDP NAT
  /// traversal receives real STUN IPs without leaking DNS to the ISP.
  static const List<String> fakeIpStunBypassDomains = [
    'stun.l.google.com',
    'stun1.l.google.com',
    'stun2.l.google.com',
    'stun3.l.google.com',
    'stun4.l.google.com',
    'stun.cloudflare.com',
    'stun.stunprotocol.org',
  ];

  /// Mihomo wildcard `fake-ip-filter` entries covering LAN, Windows NCSI,
  /// NTP, and STUN automatically under the hood.
  static const List<String> mihomoFakeIpFilter = [
    '*.lan',
    '*.local',
    '*.localhost',
    '*.localdomain',
    '*.home.arpa',
    'localhost',
    'msftconnecttest.com',
    '*.msftconnecttest.com',
    'msftncsi.com',
    '*.msftncsi.com',
    'time.windows.com',
    '+.pool.ntp.org',
    'time.*.com',
    'ntp.*.com',
    'stun.*.*',
    'stun.*.*.*',
  ];

  static bool isIpv4Literal(String host) {
    final parts = host.split('.');
    if (parts.length != 4) return false;
    for (final part in parts) {
      if (part.isEmpty || part.length > 3) return false;
      final n = int.tryParse(part);
      if (n == null || n < 0 || n > 255) return false;
      if (part.length > 1 && part.startsWith('0')) return false;
    }
    return true;
  }

  static bool isIpv6Literal(String host) {
    final cleaned = host.startsWith('[') && host.endsWith(']')
        ? host.substring(1, host.length - 1)
        : host;
    if (!cleaned.contains(':')) return false;
    return RegExp(r'^[0-9a-fA-F:]+$').hasMatch(cleaned) &&
        !cleaned.contains(':::');
  }

  static bool isIpLiteral(String host) =>
      isIpv4Literal(host) || isIpv6Literal(host);

  static bool _isValidHostname(String host) {
    if (host.isEmpty || host.length > 253) return false;
    if (host.startsWith('.') || host.endsWith('.') || host.contains('..')) {
      return false;
    }
    // Disallow numeric-only dotted strings that failed IPv4 bounds (e.g. 999.1.1.1).
    if (RegExp(r'^[0-9.]+$').hasMatch(host)) return false;
    final labels = host.split('.');
    final labelRe = RegExp(r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$');
    for (final label in labels) {
      if (!labelRe.hasMatch(label)) return false;
    }
    return true;
  }

  /// Parses a DNS upstream address into a structured [ParsedDnsAddress],
  /// or returns null if malformed.
  static ParsedDnsAddress? parse(String raw) {
    final res = validate(raw);
    return res.valid ? res.parsed : null;
  }

  /// Extracts a plain IPv4/IPv6 address if present in the DNS address (used by
  /// native AmneziaWG which only accepts plain IPs in `DNS = ...`).
  static String? extractPlainIp(String raw) {
    final parsed = parse(raw);
    if (parsed != null && parsed.isIpLiteral && parsed.host.isNotEmpty) {
      return parsed.host;
    }
    return null;
  }

  /// Validates a user-entered DNS server address and produces core/security hints.
  static DnsValidationResult validate(
    String raw, {
    bool isRemote = false,
    VpnCoreType? activeCore,
  }) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      return const DnsValidationResult(
        valid: false,
        errorRu: 'Введите адрес DNS-сервера.',
        errorEn: 'Enter a DNS server address.',
      );
    }
    if (RegExp(r'\s').hasMatch(trimmed)) {
      return const DnsValidationResult(
        valid: false,
        errorRu: 'Адрес DNS не должен содержать пробелы.',
        errorEn: 'DNS address must not contain spaces.',
      );
    }

    final lower = trimmed.toLowerCase();

    if (lower == 'fakeip' || lower == 'fake-ip') {
      return const DnsValidationResult(
        valid: false,
        errorRu: 'Для FakeIP используйте переключатель «Включить поддельный DNS».',
        errorEn: 'Use the "Enable fake DNS" toggle instead of typing fakeip.',
      );
    }

    if (lower == 'local' || lower == 'system' || lower == 'localhost') {
      final parsed = const ParsedDnsAddress(
        scheme: DnsScheme.local,
        host: '',
        port: null,
        hasExplicitPort: false,
        path: '',
        isIpLiteral: false,
        normalized: 'local',
      );
      return DnsValidationResult(
        valid: true,
        parsed: parsed,
        warningRu: isRemote
            ? 'Системный DNS работает вне туннеля. Для удалённого DNS рекомендуется DoH или DoT.'
            : null,
        warningEn: isRemote
            ? 'System DNS runs outside the tunnel. Use DoH or DoT for remote DNS.'
            : null,
      );
    }

    if (lower.startsWith('dhcp://')) {
      final iface = trimmed.substring(7).trim();
      if (iface.isEmpty) {
        return const DnsValidationResult(
          valid: false,
          errorRu: 'Укажите dhcp://auto или имя сетевого интерфейса.',
          errorEn: 'Specify dhcp://auto or a network interface name.',
        );
      }
      final parsed = ParsedDnsAddress(
        scheme: DnsScheme.dhcp,
        host: iface,
        port: null,
        hasExplicitPort: false,
        path: '',
        isIpLiteral: false,
        normalized: 'dhcp://$iface',
      );
      String? warnRu;
      String? warnEn;
      if (isRemote) {
        warnRu =
            'DHCP DNS работает локально и не защищён туннелем — для удалённого DNS лучше DoH/DoT.';
        warnEn =
            'DHCP DNS resolves locally outside the tunnel — DoH/DoT is recommended for Remote DNS.';
      } else if (activeCore == VpnCoreType.xray) {
        warnRu =
            'В Xray (System Proxy) dhcp://auto автоматически заменяется на системный DNS (в TUN работает нативно).';
        warnEn =
            'In Xray System Proxy mode, dhcp://auto falls back to system DNS (native in TUN mode).';
      } else if (activeCore == VpnCoreType.amneziaWg) {
        warnRu =
            'Нативный AmneziaWG принимает только IP-адрес DNS — будет использован запасной 1.1.1.1.';
        warnEn =
            'Native AmneziaWG requires a plain IP address — fallback 1.1.1.1 will be used.';
      }
      return DnsValidationResult(
        valid: true,
        parsed: parsed,
        warningRu: warnRu,
        warningEn: warnEn,
      );
    }

    if (lower.startsWith('http://')) {
      return const DnsValidationResult(
        valid: false,
        errorRu: 'Для DoH требуется защищённый протокол https:// (не http://).',
        errorEn: 'DoH requires encrypted https:// (plain http:// is not supported).',
      );
    }

    final schemeMatch = RegExp(r'^([a-zA-Z][a-zA-Z0-9+.-]*)://(.*)$')
        .firstMatch(trimmed);

    DnsScheme scheme;
    String remainder;
    if (schemeMatch != null) {
      final rawScheme = schemeMatch.group(1)!.toLowerCase();
      remainder = schemeMatch.group(2)!;
      switch (rawScheme) {
        case 'https':
          scheme = DnsScheme.https;
        case 'h3':
          scheme = DnsScheme.h3;
        case 'tls':
          scheme = DnsScheme.tls;
        case 'quic':
          scheme = DnsScheme.quic;
        case 'tcp':
          scheme = DnsScheme.tcp;
        case 'udp':
          scheme = DnsScheme.udp;
        default:
          return DnsValidationResult(
            valid: false,
            errorRu:
                'Неподдерживаемая схема «$rawScheme://». Используйте https://, tls://, quic://, h3://, tcp://, udp://, dhcp://auto или local.',
            errorEn:
                'Unsupported scheme "$rawScheme://". Use https://, tls://, quic://, h3://, tcp://, udp://, dhcp://auto, or local.',
          );
      }
    } else {
      scheme = DnsScheme.udp;
      remainder = trimmed;
    }

    if (remainder.isEmpty) {
      return const DnsValidationResult(
        valid: false,
        errorRu: 'Не указан хост или IP DNS-сервера.',
        errorEn: 'Missing DNS server host or IP.',
      );
    }

    // Parse authority + optional path using Uri for URL schemes or manual host:port for plain IP/host.
    String host;
    int? explicitPort;
    String path = '';

    if (schemeMatch != null) {
      final uri = Uri.tryParse(trimmed);
      if (uri == null || uri.host.isEmpty) {
        return const DnsValidationResult(
          valid: false,
          errorRu: 'Некорректный URL DNS-сервера.',
          errorEn: 'Invalid DNS server URL.',
        );
      }
      host = uri.host;
      if (uri.hasPort) {
        if (uri.port < 1 || uri.port > 65535) {
          return const DnsValidationResult(
            valid: false,
            errorRu: 'Порт DNS должен быть от 1 до 65535.',
            errorEn: 'DNS port must be between 1 and 65535.',
          );
        }
        explicitPort = uri.port;
      }
      path = uri.path;
      if ((scheme == DnsScheme.https || scheme == DnsScheme.h3) &&
          path.isEmpty) {
        path = '/dns-query';
      }
    } else {
      // Bare IPv6 (`2606:4700:4700::1111`), `[2606::1111]:53`, IPv4 `77.88.8.8`, or `77.88.8.8:5353`.
      if (remainder.startsWith('[')) {
        final close = remainder.indexOf(']');
        if (close <= 1) {
          return const DnsValidationResult(
            valid: false,
            errorRu: 'Некорректный IPv6-адрес.',
            errorEn: 'Invalid IPv6 address.',
          );
        }
        host = remainder.substring(1, close);
        final rest = remainder.substring(close + 1);
        if (rest.isNotEmpty) {
          if (!rest.startsWith(':')) {
            return const DnsValidationResult(
              valid: false,
              errorRu: 'Некорректный суффикс после IPv6-адреса.',
              errorEn: 'Invalid suffix after IPv6 address.',
            );
          }
          final p = int.tryParse(rest.substring(1));
          if (p == null || p < 1 || p > 65535) {
            return const DnsValidationResult(
              valid: false,
              errorRu: 'Порт DNS должен быть от 1 до 65535.',
              errorEn: 'DNS port must be between 1 and 65535.',
            );
          }
          explicitPort = p;
        }
      } else if (isIpv6Literal(remainder)) {
        host = remainder;
      } else if (remainder.contains(':')) {
        final idx = remainder.lastIndexOf(':');
        host = remainder.substring(0, idx);
        final p = int.tryParse(remainder.substring(idx + 1));
        if (p == null || p < 1 || p > 65535) {
          return const DnsValidationResult(
            valid: false,
            errorRu: 'Порт DNS должен быть от 1 до 65535.',
            errorEn: 'DNS port must be between 1 and 65535.',
          );
        }
        explicitPort = p;
      } else {
        host = remainder;
      }
    }

    final ipLit = isIpLiteral(host);
    if (!ipLit && !_isValidHostname(host)) {
      return DnsValidationResult(
        valid: false,
        errorRu: 'Некорректный адрес хоста «$host».',
        errorEn: 'Invalid DNS host "$host".',
      );
    }

    final defaultPort = switch (scheme) {
      DnsScheme.https || DnsScheme.h3 => 443,
      DnsScheme.tls || DnsScheme.quic => 853,
      DnsScheme.tcp || DnsScheme.udp => 53,
      DnsScheme.dhcp || DnsScheme.local => null,
    };

    final parsed = ParsedDnsAddress(
      scheme: scheme,
      host: host,
      port: explicitPort ?? defaultPort,
      hasExplicitPort: explicitPort != null,
      path: path,
      isIpLiteral: ipLit,
      normalized: trimmed,
    );

    String? warnRu;
    String? warnEn;
    if (activeCore == VpnCoreType.amneziaWg && !ipLit) {
      warnRu =
          'Нативный AmneziaWG поддерживает только IP-адрес DNS — доменный URL будет заменён на 1.1.1.1.';
      warnEn =
          'Native AmneziaWG only supports plain IP DNS — hostname URL will fall back to 1.1.1.1.';
    } else if (activeCore == VpnCoreType.amneziaWg &&
        scheme != DnsScheme.udp) {
      warnRu =
          'Нативный AmneziaWG использует обычный DNS по IP ($host) без ${scheme.badge}.';
      warnEn =
          'Native AmneziaWG uses plain IP DNS ($host) without ${scheme.badge}.';
    } else if (activeCore == VpnCoreType.xray &&
        (scheme == DnsScheme.tls || scheme == DnsScheme.h3)) {
      warnRu =
          'В Xray (System Proxy) ${scheme.badge} автоматически конвертируется в DoH/UDP (в TUN через sing-box работает нативно).';
      warnEn =
          'In Xray System Proxy mode, ${scheme.badge} is adapted automatically (native in TUN via sing-box).';
    } else if (!isRemote &&
        (host == '1.1.1.1' || host == '1.0.0.1' || host == 'cloudflare-dns.com')) {
      warnRu =
          'На некоторых провайдерах РФ Cloudflare напрямую может резаться ТСПУ — проверьте кнопкой «Проверить».';
      warnEn =
          'Some ISPs throttle direct Cloudflare access — verify with the "Test" button.';
    }

    return DnsValidationResult(
      valid: true,
      parsed: parsed,
      warningRu: warnRu,
      warningEn: warnEn,
    );
  }
}
