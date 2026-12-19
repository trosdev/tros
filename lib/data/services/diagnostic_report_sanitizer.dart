import 'dart:io';

/// Redacts sensitive credentials, tokens, keys, personal paths, server IPs,
/// and visited/server domains from diagnostic log reports before clipboard
/// export so verbose core logs never leak user secrets.
class DiagnosticReportSanitizer {
  const DiagnosticReportSanitizer._();

  static final RegExp _pemPrivateKeyRe = RegExp(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----',
    caseSensitive: false,
  );

  static final RegExp _trosEncBlobRe = RegExp(
    r'tros-enc:v\d+:[A-Za-z0-9_-]+',
    caseSensitive: false,
  );

  static final RegExp _vpnShareUriRe = RegExp(
    r'''\b(vless|vmess|trojan|ss|hysteria2|hy2|tuic|wg|awg|ssh|anytls)://[^\s"'<>]+''',
    caseSensitive: false,
  );

  static final RegExp _authBearerBasicRe = RegExp(
    r'\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}',
    caseSensitive: false,
  );

  static final RegExp _sensitiveHeaderRe = RegExp(
    r'\b((?:Proxy-)?Authorization|X-Tros-Token|X-Hwid)\s*[:=]\s*([^\r\n;,]+)',
    caseSensitive: false,
  );

  static final RegExp _urlUserInfoRe = RegExp(
    r'\b(https?|wss?|socks5h?|socks4a?)://([^:\s/@]+):([^@\s/]+)@',
    caseSensitive: false,
  );

  static final RegExp _querySecretRe = RegExp(
    r'''([?&](?:token|secret|password|pass|key|auth|pbk|sid|uuid|license|hwid)=)([^&\s"'<>]+)''',
    caseSensitive: false,
  );

  static final RegExp _httpUrlRe = RegExp(
    r'''\b(https?|wss?)://([a-zA-Z0-9._:-]+)(/[^\s"'<>]*)?''',
    caseSensitive: false,
  );

  static final RegExp _sensitiveKvRe = RegExp(
    r'''(["']?\b(?:password|pass|secret|token|accessToken|access_token|privateKey|private_key|presharedKey|preshared_key|pre_shared_key|obfsPassword|obfs_password|licenseKey|license_key|publicKey|public_key|shortId|short_id|deviceHwid|hwid|uuid)\b["']?\s*[:=]\s*["']?)([^"'\s,;}\[\]]+)(["']?)''',
    caseSensitive: false,
  );

  static final RegExp _uuidRe = RegExp(
    r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b',
  );

  static final RegExp _windowsUserDirRe = RegExp(
    r'([A-Za-z]:\\Users\\)([^\\/\s"<>]+)',
    caseSensitive: false,
  );

  static final RegExp _ipv6CandidateRe = RegExp(
    r'(?:\[)?((?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4})(?:\])?',
  );

  static final RegExp _ipv4Re = RegExp(
    r'(?<![vV\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])',
  );

  static final RegExp _domainWithPortRe = RegExp(
    r'\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+):(\d{1,5})\b',
  );

  static final RegExp _contextualDomainRe = RegExp(
    r'''(\b(?:sni|host|server|serverName|domain|lookup|query|resolving)\s*(?:[:=]\s*["']?|\s+))([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)''',
    caseSensitive: false,
  );

  static const Set<String> _safeFileExtensions = {
    'exe',
    'dll',
    'json',
    'yaml',
    'yml',
    'conf',
    'dat',
    'srs',
    'db',
    'log',
    'txt',
    'zip',
    'tmp',
    'bak',
    'token',
    'state',
    'dart',
    'go',
    'cpp',
  };

  /// Redacts all detected secrets, keys, tokens, UUIDs, non-local IPs, user
  /// directory names, and external URLs/domains from [input].
  static String sanitize(String input) {
    if (input.isEmpty) return input;
    var out = input;

    out = out.replaceAll(_pemPrivateKeyRe, '[REDACTED_PRIVATE_KEY]');
    out = out.replaceAll(_trosEncBlobRe, 'tros-enc:v1:[REDACTED]');
    out = out.replaceAllMapped(
      _vpnShareUriRe,
      (m) => '${m.group(1)}://[REDACTED_URI]',
    );

    out = out.replaceAllMapped(_sensitiveHeaderRe, (m) {
      final val = m.group(2)!.trim();
      if (val.startsWith('[REDACTED')) return m.group(0)!;
      return '${m.group(1)}: [REDACTED]';
    });
    out = out.replaceAllMapped(
      _authBearerBasicRe,
      (m) => '${m.group(1)} [REDACTED]',
    );

    out = out.replaceAllMapped(
      _urlUserInfoRe,
      (m) => '${m.group(1)}://[REDACTED]@',
    );
    out = out.replaceAllMapped(_querySecretRe, (m) {
      final val = m.group(2)!;
      if (val.startsWith('[REDACTED')) return m.group(0)!;
      return '${m.group(1)}[REDACTED]';
    });
    out = out.replaceAllMapped(_httpUrlRe, (m) {
      final scheme = m.group(1)!;
      final hostPort = m.group(2)!;
      final hostOnly = hostPort.split(':').first.toLowerCase();
      if (hostOnly == '127.0.0.1' ||
          hostOnly == 'localhost' ||
          hostOnly == '[::1]') {
        return m.group(0)!;
      }
      return '$scheme://[REDACTED_URL]';
    });

    out = out.replaceAllMapped(_sensitiveKvRe, (m) {
      final val = m.group(2)!;
      if (val.startsWith('[REDACTED')) return m.group(0)!;
      return '${m.group(1)}[REDACTED]${m.group(3)}';
    });
    out = out.replaceAll(_uuidRe, '[REDACTED_UUID]');
    out = out.replaceAllMapped(
      _windowsUserDirRe,
      (m) => '${m.group(1)}[REDACTED_USER]',
    );

    out = out.replaceAllMapped(_ipv6CandidateRe, (m) {
      final raw = m.group(1)!;
      final parsed = InternetAddress.tryParse(raw);
      if (parsed == null || parsed.type != InternetAddressType.IPv6) {
        return m.group(0)!;
      }
      final low = raw.toLowerCase();
      if (low == '::1' ||
          low == '::' ||
          low.startsWith('fdfe:dcba:9876:')) {
        return m.group(0)!;
      }
      return '[REDACTED_IP]';
    });

    out = out.replaceAllMapped(_ipv4Re, (m) {
      final a = int.parse(m.group(1)!);
      final b = int.parse(m.group(2)!);
      final c = int.parse(m.group(3)!);
      final d = int.parse(m.group(4)!);
      if (a > 255 || b > 255 || c > 255 || d > 255) {
        return m.group(0)!;
      }
      if (_isDiagnosticSafeIpv4(a, b, c, d)) {
        return m.group(0)!;
      }
      return '[REDACTED_IP]';
    });

    out = out.replaceAllMapped(_domainWithPortRe, (m) {
      final host = m.group(1)!;
      final port = m.group(2)!;
      if (_isExemptDomainToken(host)) return m.group(0)!;
      return '[REDACTED_DOMAIN]:$port';
    });

    out = out.replaceAllMapped(_contextualDomainRe, (m) {
      final prefix = m.group(1)!;
      final host = m.group(2)!;
      if (_isExemptDomainToken(host)) return m.group(0)!;
      return '$prefix[REDACTED_DOMAIN]';
    });

    return out;
  }

  static bool _isDiagnosticSafeIpv4(int a, int b, int c, int d) {
    // Loopback (127.0.0.0/8)
    if (a == 127) return true;
    // Unspecified (0.0.0.0) & broadcast (255.255.255.255)
    if (a == 0 && b == 0 && c == 0 && d == 0) return true;
    if (a == 255 && b == 255 && c == 255 && d == 255) return true;
    // tros virtual TUN subnet (172.19.0.0/24)
    if (a == 172 && b == 19 && c == 0) return true;
    // RFC 2544 FakeIP pool (198.18.0.0/15)
    if (a == 198 && (b == 18 || b == 19)) return true;
    return false;
  }

  static bool _isExemptDomainToken(String token) {
    final low = token.toLowerCase();
    if (low == 'localhost' || low.endsWith('.local')) return true;
    final lastDot = low.lastIndexOf('.');
    if (lastDot < 0) return true;
    final tld = low.substring(lastDot + 1);
    if (_safeFileExtensions.contains(tld)) return true;
    // Numeric-only TLD cannot be a real DNS domain (e.g., version numbers).
    if (RegExp(r'^\d+$').hasMatch(tld)) return true;
    return false;
  }
}
