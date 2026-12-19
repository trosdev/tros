import '../../data/services/ruleset_service.dart';
import '../../domain/models/app_settings.dart';
import '../../domain/models/auto_select_config.dart';
import '../../domain/models/chain_config.dart';
import '../../domain/models/dns_config.dart';
import '../../domain/models/routing_rule.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/models/vpn_protocol.dart';
import '../../domain/parsers/wireguard_parser.dart';
import '../contracts/core_adapter.dart';

/// Generates isolated WireGuard / AmneziaWG (1.0 & 2.0) INI `.conf` files
/// for `amneziawg.exe /installtunnelservice`.
class AmneziaWgConfigBuilder implements CoreConfigBuilder {
  const AmneziaWgConfigBuilder();

  /// Dangerous WireGuard / AmneziaWG INI directives that can trigger shell
  /// execution or arbitrary routing table tampering as SYSTEM.
  static const Set<String> dangerousDirectives = {
    'preup',
    'postup',
    'predown',
    'postdown',
    'saveconfig',
    'table',
  };

  static const Set<String> _numericOrRangeAwgKeys = {
    'Jc',
    'Jmin',
    'Jmax',
    'S1',
    'S2',
    'S3',
    'S4',
    'H1',
    'H2',
    'H3',
    'H4',
  };

  static final RegExp _lineBreakRe = RegExp(r'[\r\n\u0085\u2028\u2029]');
  static final RegExp _controlCharsRe = RegExp(r'[\x00-\x1F\x7F]');
  static final RegExp _nonNewlineControlRe =
      RegExp(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]');
  static final RegExp _validIniKeyRe = RegExp(r'^[A-Za-z][A-Za-z0-9_-]*$');
  static final RegExp _numericOrRangeRe = RegExp(r'^[0-9]+(?:-[0-9]+)?$');

  /// Sanitizes a single INI value so it can NEVER break out of its line or
  /// inject a new directive / `[Section]` header.
  ///
  /// Drops everything from the first line break (`\r`, `\n`, NEL, LS, PS)
  /// onward and removes NUL / ASCII control characters.
  static String sanitizeIniValue(
    String raw, {
    bool stripWhitespace = false,
  }) {
    final firstLine = raw.split(_lineBreakRe).first;
    var clean = firstLine.replaceAll(_controlCharsRe, '').trim();
    if (stripWhitespace) {
      clean = clean.replaceAll(RegExp(r'\s+'), '');
    }
    return clean;
  }

  /// Sanitizes a raw WireGuard / AmneziaWG INI `.conf`:
  /// - normalizes all line break variants (`\r\n`, `\r`, `\u0085`, `\u2028`, `\u2029`);
  /// - allows only `[Interface]` and `[Peer]` sections;
  /// - strips all dangerous directives (`PreUp`, `PostUp`, `PreDown`, `PostDown`,
  ///   `SaveConfig`, `Table`) and malformed lines.
  static String sanitizeRawIni(
    String raw, {
    List<String>? removedDirectives,
  }) {
    final normalized = raw
        .replaceAll(_nonNewlineControlRe, '')
        .replaceAll('\r\n', '\n')
        .replaceAll(_lineBreakRe, '\n');

    final out = <String>[];
    String? activeSection;

    for (final rawLine in normalized.split('\n')) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#') || line.startsWith(';')) {
        out.add(line);
        continue;
      }

      if (line.startsWith('[') && line.endsWith(']')) {
        final secName = line.substring(1, line.length - 1).trim();
        final secLower = secName.toLowerCase();
        if (secLower == 'interface') {
          activeSection = 'Interface';
          out.add('[Interface]');
        } else if (secLower == 'peer') {
          activeSection = 'Peer';
          out.add('[Peer]');
        } else {
          activeSection = null;
          removedDirectives?.add('[$secName]');
        }
        continue;
      }

      if (activeSection == null) {
        continue;
      }

      final eq = line.indexOf('=');
      if (eq <= 0) {
        continue;
      }
      final key = line.substring(0, eq).trim();
      final keyLower = key.toLowerCase();
      if (!_validIniKeyRe.hasMatch(key) ||
          dangerousDirectives.contains(keyLower)) {
        removedDirectives?.add(key.isEmpty ? '<malformed>' : key);
        continue;
      }
      final val = sanitizeIniValue(line.substring(eq + 1));
      out.add('$key = $val');
    }

    return '${out.join('\n')}\n';
  }

  /// Strips IPv6 CIDRs (such as `::/0`) from WireGuard / AmneziaWG `AllowedIPs`
  /// when `settings.ipv6Mode == Ipv6Mode.disable` so IPv6 routes are never
  /// installed against the user's IPv6 policy.
  static String _applyIpv6PolicyToAllowedIps(
    String allowedIps,
    Ipv6Mode ipv6Mode,
  ) {
    if (ipv6Mode != Ipv6Mode.disable) return allowedIps;
    final ipv4Only = allowedIps
        .split(',')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty && !e.contains(':'))
        .toList();
    return ipv4Only.isNotEmpty ? ipv4Only.join(', ') : '0.0.0.0/0';
  }

  @override
  VpnCoreType get coreType => VpnCoreType.amneziaWg;

  @override
  ConfigBuildResult build({
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    required int controlPort,
    String? clashApiSecret,
    RuleSetPaths ruleSets = const RuleSetPaths(),
    ChainContext? chain,
    AutoSelectPool? autoSelectPool,
  }) {
    final warnings = <String>[];
    if (chain != null && chain.isNotEmpty) {
      warnings.add(
        'Нативный драйвер AmneziaWG не поддерживает цепочки прокси — слои цепи пропущены.',
      );
    }
    if (autoSelectPool != null && autoSelectPool.isMultiNode) {
      warnings.add(
        'Нативный драйвер AmneziaWG работает с одним туннелем — автовыбор пула пропущен.',
      );
    }
    if (profile.protocol == VpnProtocol.raw && profile.rawConfig != null) {
      final removed = <String>[];
      final sanitized = sanitizeRawIni(
        profile.rawConfig!,
        removedDirectives: removed,
      );
      if (removed.isNotEmpty) {
        warnings.add(
          'Из raw-конфига AmneziaWG удалены запрещённые директивы: ${removed.toSet().join(', ')}.',
        );
      }
      return ConfigBuildResult(
        coreType: VpnCoreType.amneziaWg,
        configContent: sanitized,
        fileExtension: 'conf',
        warnings: warnings,
      );
    }

    var sanitizedAnyField = false;
    String cleanField(String raw, {bool stripWhitespace = false}) {
      final cleaned = sanitizeIniValue(raw, stripWhitespace: stripWhitespace);
      if (_lineBreakRe.hasMatch(raw) || _controlCharsRe.hasMatch(raw)) {
        sanitizedAnyField = true;
      }
      return cleaned;
    }

    final extra = profile.extraParams;
    final rawAddress = extra['address']?.toString() ?? '10.8.0.2/32';
    final cleanAddress = cleanField(rawAddress);
    final address = cleanAddress.isNotEmpty ? cleanAddress : '10.8.0.2/32';

    final profileDnsRaw = extra['dns']?.toString();
    final profileDns =
        profileDnsRaw != null ? cleanField(profileDnsRaw) : '';
    String dns;
    if (profileDns.isNotEmpty) {
      dns = profileDns;
    } else {
      final extractedRemote = DnsConfigCatalog.extractPlainIp(settings.remoteDns);
      final extractedDirect = DnsConfigCatalog.extractPlainIp(settings.directDns);
      dns = cleanField(extractedRemote ?? extractedDirect ?? '1.1.1.1');
      if (dns.isEmpty) dns = '1.1.1.1';
      final parsedRemote = DnsConfigCatalog.parse(settings.remoteDns);
      if (parsedRemote != null &&
          (parsedRemote.scheme != DnsScheme.udp || !parsedRemote.isIpLiteral)) {
        warnings.add(
          'Нативный драйвер AmneziaWG принимает только обычный IP DNS — используется $dns.',
        );
      }
    }
    if (settings.enableFakeDns) {
      warnings.add(
        'Нативный драйвер AmneziaWG не поддерживает FakeIP — используется обычный DNS ($dns).',
      );
    }
    if (settings.lanSharingEnabled ||
        settings.directPortEnabled ||
        (settings.localProxyEnabled && settings.keepLocalProxyInTun)) {
      warnings.add(
        'Нативный драйвер AmneziaWG не открывает локальные прокси-порты (LAN sharing / direct / mixed).',
      );
    }
    if (settings.tlsFragmentEnabled ||
        settings.tlsMixedSniCase ||
        settings.tlsEchEnabled) {
      warnings.add(
        'AmneziaWG работает через собственный драйвер. Настройки «Хитрости TLS» к нему не применяются.',
      );
    }
    final mtu = ((extra['mtu'] as num?)?.toInt() ?? 1280).clamp(576, 65535);
    final defaultAllowedIps = settings.ipv6Mode == Ipv6Mode.disable
        ? '0.0.0.0/0'
        : (settings.ipv6Mode == Ipv6Mode.ipv6Only
            ? '::/0'
            : '0.0.0.0/0, ::/0');
    final rawAllowedIps = extra['allowedIps']?.toString() ?? defaultAllowedIps;
    final cleanAllowedIps = cleanField(rawAllowedIps);
    var allowedIps = _applyIpv6PolicyToAllowedIps(
      cleanAllowedIps.isNotEmpty ? cleanAllowedIps : defaultAllowedIps,
      settings.ipv6Mode,
    );
    if (settings.splitTunnelMode != SplitTunnelMode.disabled &&
        settings.splitTunnelApps.isNotEmpty) {
      warnings.add(
        'Нативный драйвер AmneziaWG не поддерживает туннелирование по приложениям (.exe) — используйте sing-box, Mihomo или Xray TUN.',
      );
    }
    if (settings.siteSplitMode == SplitTunnelMode.include &&
        settings.siteSplitEntries.isNotEmpty) {
      final ipList = <String>[];
      var skippedDomains = 0;
      for (final raw in settings.siteSplitEntries) {
        final norm = RoutingRule.normalizeSiteEntry(raw);
        if (norm.isEmpty) continue;
        if (RoutingRule.isIpOrCidr(norm)) {
          final cleanCidr = cleanField(RoutingRule.normalizeIpCidr(norm));
          if (cleanCidr.isEmpty) continue;
          if (settings.ipv6Mode == Ipv6Mode.disable &&
              cleanCidr.contains(':')) {
            continue;
          }
          ipList.add(cleanCidr);
        } else {
          skippedDomains++;
        }
      }
      if (ipList.isNotEmpty) {
        allowedIps = ipList.join(', ');
      }
      if (skippedDomains > 0) {
        warnings.add(
          'AmneziaWG поддерживает раздельное туннелирование только по IP/CIDR: пропущено $skippedDomains доменов.',
        );
      }
    } else if (settings.siteSplitMode == SplitTunnelMode.exclude &&
        settings.siteSplitEntries.isNotEmpty) {
      warnings.add(
        'Режим исключения сайтов не поддерживается нативным AmneziaWG — используйте sing-box, Mihomo или Xray TUN.',
      );
    }
    final keepalive =
        ((extra['persistentKeepalive'] as num?)?.toInt() ?? 25).clamp(0, 65535);
    final privateKey =
        cleanField(profile.uuidOrPassword, stripWhitespace: true);
    final publicKey = cleanField(profile.publicKey, stripWhitespace: true);
    final psk = cleanField(
      extra['presharedKey']?.toString() ?? '',
      stripWhitespace: true,
    );
    final endpointHost = cleanField(profile.address, stripWhitespace: true);
    final endpointPort = profile.port.clamp(1, 65535);

    final buf = StringBuffer();
    buf.writeln('[Interface]');
    buf.writeln('PrivateKey = $privateKey');
    buf.writeln('Address = $address');
    buf.writeln('DNS = $dns');
    buf.writeln('MTU = $mtu');

    // Emit every AmneziaWG 1.0 / 2.0 obfuscation parameter present on the profile.
    for (final key in WireGuardParser.awgObfuscationKeys) {
      final rawVal = extra[key]?.toString();
      if (rawVal == null || rawVal.isEmpty) continue;
      final cleanVal = cleanField(rawVal);
      if (cleanVal.isEmpty) continue;
      if (_numericOrRangeAwgKeys.contains(key) &&
          !_numericOrRangeRe.hasMatch(cleanVal)) {
        sanitizedAnyField = true;
        continue;
      }
      buf.writeln('$key = $cleanVal');
    }

    buf.writeln();
    buf.writeln('[Peer]');
    buf.writeln('PublicKey = $publicKey');
    if (psk.isNotEmpty) {
      buf.writeln('PresharedKey = $psk');
    }
    final hostPart = endpointHost.contains(':') &&
            !(endpointHost.startsWith('[') && endpointHost.endsWith(']'))
        ? '[$endpointHost]'
        : endpointHost;
    buf.writeln('Endpoint = $hostPart:$endpointPort');
    buf.writeln('AllowedIPs = $allowedIps');
    if (keepalive > 0) {
      buf.writeln('PersistentKeepalive = $keepalive');
    }

    if (sanitizedAnyField) {
      warnings.add(
        'В полях профиля AmneziaWG обнаружены и отфильтрованы запрещённые управляющие символы / переносы строк.',
      );
    }

    return ConfigBuildResult(
      coreType: VpnCoreType.amneziaWg,
      configContent: buf.toString(),
      fileExtension: 'conf',
      warnings: warnings,
    );
  }
}
