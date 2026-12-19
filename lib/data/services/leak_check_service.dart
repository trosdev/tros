import 'dart:convert';
import 'dart:io';
import 'dart:math';

import '../../domain/models/app_settings.dart';
import '../../engine/platform/windows/windows_service_client.dart';
import 'ip_check_service.dart';

class FirewallCheckSnapshot {
  const FirewallCheckSnapshot({
    required this.serviceReachable,
    required this.serviceKillSwitchActive,
    required this.osOutboundBlocked,
    required this.trosRulesDetected,
    this.serviceVersion = '',
    required this.checkedAt,
  });

  final bool serviceReachable;
  final bool serviceKillSwitchActive;
  final bool osOutboundBlocked;
  final bool trosRulesDetected;
  final String serviceVersion;
  final DateTime checkedAt;

  bool get isBlockingActive =>
      (serviceReachable && serviceKillSwitchActive) ||
      (osOutboundBlocked && trosRulesDetected);
}

class DnsLeakInfo {
  const DnsLeakInfo({
    required this.dnsIp,
    this.dnsGeo = '',
    this.ednsIp = '',
    this.ednsGeo = '',
    this.countryCode = '',
    this.asn = '',
    this.resolvers = const [],
  });

  final String dnsIp;
  final String dnsGeo;
  final String ednsIp;
  final String ednsGeo;
  final String countryCode;
  final String asn;
  final List<String> resolvers;
}

class LeakCheckReport {
  const LeakCheckReport({
    required this.checkedAt,
    required this.vpnConnected,
    this.ipv4,
    this.ipv4Error,
    this.ipv6Address,
    this.ipv6Blocked = true,
    this.dns,
    this.dnsError,
    required this.firewall,
    required this.effectiveTunMode,
    required this.effectiveStrictRoute,
    required this.effectiveBypassRu,
    required this.killSwitchEnabled,
    required this.ipv6Policy,
    this.baselineCountryCode,
  });

  final DateTime checkedAt;
  final bool vpnConnected;
  final ExternalIpInfo? ipv4;
  final String? ipv4Error;
  final String? ipv6Address;
  final bool ipv6Blocked;
  final DnsLeakInfo? dns;
  final String? dnsError;
  final FirewallCheckSnapshot firewall;
  final bool effectiveTunMode;
  final bool effectiveStrictRoute;
  final bool effectiveBypassRu;
  final bool killSwitchEnabled;
  final Ipv6Mode ipv6Policy;
  final String? baselineCountryCode;

  /// Heuristic warning: when the tunnel is active, IPv6 is set to disable, yet an
  /// IPv6 address was still reachable externally.
  bool get hasIpv6Leak =>
      vpnConnected &&
      ipv6Policy == Ipv6Mode.disable &&
      ipv6Address != null &&
      ipv6Address!.isNotEmpty;

  static const _publicAnycastResolverKeywords = <String>[
    'cloudflare',
    'google',
    'quad9',
    'opendns',
    'cisco',
    'adguard',
    'nextdns',
    'controld',
    'mullvad',
    'cleanbrowsing',
    'woodynet',
    'pch',
  ];

  /// Heuristic DNS leak detector comparing the detected DNS resolver's country /
  /// ASN / EDNS subnet against the exit IPv4 and optional pre-connection baseline.
  /// Allows legitimate global Anycast DoH/DoT resolvers (Cloudflare, Google,
  /// Quad9, AdGuard, NextDNS, etc.) whose PoP may sit in a neighboring country.
  bool get hasDnsLeak {
    if (!vpnConnected || dns == null || ipv4 == null) return false;
    final info = dns!;
    if (info.dnsIp.isEmpty) return false;

    final vpnCc = ipv4!.countryCode.trim().toUpperCase();
    final dnsCc = info.countryCode.trim().toUpperCase();
    final resolverMeta = '${info.asn} ${info.dnsGeo}'.toLowerCase();
    final isPublicAnycast = _publicAnycastResolverKeywords.any(
      resolverMeta.contains,
    );

    // 1. EDNS Client Subnet leak: EDNS IP differs from the exit IP and geo differs.
    if (info.ednsIp.isNotEmpty &&
        ipv4!.ip.isNotEmpty &&
        !info.ednsIp.startsWith(ipv4!.ip.split('.').take(3).join('.'))) {
      final ednsGeoLow = info.ednsGeo.toLowerCase();
      final vpnCountryLow = ipv4!.country.toLowerCase();
      if (ednsGeoLow.isNotEmpty &&
          vpnCountryLow.isNotEmpty &&
          !ednsGeoLow.contains(vpnCountryLow)) {
        return true;
      }
    }

    // 2. Resolver matches the original local country while the exit is elsewhere.
    final baseCc = baselineCountryCode?.trim().toUpperCase() ?? '';
    if (baseCc.isNotEmpty &&
        vpnCc.isNotEmpty &&
        dnsCc.isNotEmpty &&
        vpnCc != baseCc &&
        dnsCc == baseCc) {
      return true;
    }

    // 3. Non-Anycast (ISP) DNS resolver resides in a different country than the exit node.
    if (!isPublicAnycast &&
        vpnCc.isNotEmpty &&
        dnsCc.isNotEmpty &&
        dnsCc != vpnCc) {
      return true;
    }

    return false;
  }
}

/// Real Windows Firewall state inspector + built-in IPv4 / IPv6 / DNS leak test.
class LeakCheckService {
  const LeakCheckService._();

  /// Parses locale-independent UTF-8 JSON output from PowerShell
  /// `Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultOutboundAction | ConvertTo-Json -Compress`.
  /// In Windows NetSecurity, `DefaultOutboundAction == 4` or `"Block"` means outbound is blocked.
  static bool parseFirewallProfilesJson(String rawJson) {
    final trimmed = rawJson.trim();
    if (trimmed.isEmpty) return false;
    try {
      final decoded = jsonDecode(trimmed);
      final items = decoded is List
          ? decoded.whereType<Map<String, dynamic>>()
          : (decoded is Map<String, dynamic>
              ? <Map<String, dynamic>>[decoded]
              : const Iterable<Map<String, dynamic>>.empty());
      for (final item in items) {
        final action = item['DefaultOutboundAction'];
        if (action is num && action.toInt() == 4) return true;
        if (action is String && action.trim().toLowerCase() == 'block') {
          return true;
        }
      }
    } catch (_) {}
    return false;
  }

  /// Parses `netsh advfirewall show allprofiles` output (legacy fallback) to
  /// check whether outbound traffic is currently set to `BlockOutbound`.
  static bool parseNetshOutboundBlocked(String output) {
    final lower = output.toLowerCase();
    return lower.contains('blockoutbound') ||
        lower.contains('блокировать исходящие');
  }

  /// Parses legacy `edns.ip-api.com/json` response.
  static DnsLeakInfo? parseEdnsResponse(Map<String, dynamic> map) {
    final dns = map['dns'];
    if (dns is! Map) return null;
    final dnsIp = (dns['ip'] ?? '').toString().trim();
    if (dnsIp.isEmpty) return null;
    final dnsGeo = (dns['geo'] ?? '').toString().trim();
    final edns = map['edns'];
    String ednsIp = '';
    String ednsGeo = '';
    if (edns is Map) {
      ednsIp = (edns['ip'] ?? '').toString().trim();
      ednsGeo = (edns['geo'] ?? '').toString().trim();
    }
    return DnsLeakInfo(
      dnsIp: dnsIp,
      dnsGeo: dnsGeo,
      ednsIp: ednsIp,
      ednsGeo: ednsGeo,
    );
  }

  /// Parses HTTPS `https://bash.ws/dnsleak/test/<id>?json` response array.
  static DnsLeakInfo? parseBashWsDnsLeakResponse(List<dynamic> list) {
    final dnsEntries = list
        .whereType<Map<String, dynamic>>()
        .where((e) => (e['type']?.toString().toLowerCase() ?? '') == 'dns')
        .toList();
    if (dnsEntries.isEmpty) return null;
    final primary = dnsEntries.first;
    final ip = (primary['ip'] ?? '').toString().trim();
    if (ip.isEmpty) return null;
    final cc = (primary['country'] ?? '').toString().trim().toUpperCase();
    final countryName = (primary['country_name'] ?? '').toString().trim();
    final asn = (primary['asn'] ?? '').toString().trim();
    final geo = [
      if (countryName.isNotEmpty) countryName else if (cc.isNotEmpty) cc,
      if (asn.isNotEmpty) asn,
    ].join(' - ');
    final allIps = dnsEntries
        .map((e) => (e['ip'] ?? '').toString().trim())
        .where((s) => s.isNotEmpty)
        .toSet()
        .toList();
    return DnsLeakInfo(
      dnsIp: ip,
      dnsGeo: geo,
      countryCode: cc,
      asn: asn,
      resolvers: allIps,
    );
  }

  /// Inspects both `TrosVpnService /health` AND actual Windows Firewall state
  /// using locale-independent UTF-8 PowerShell NetSecurity cmdlets (avoiding
  /// Russian Windows CP866 mojibake from `netsh.exe`).
  static Future<FirewallCheckSnapshot> checkFirewallStatus({
    required TrosServiceStatus serviceStatus,
  }) async {
    var osBlocked = false;
    var rulesFound = false;

    if (Platform.isWindows) {
      var usedPowerShell = false;
      try {
        final psRes = await Process.run(
          'powershell',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            r'[Console]::OutputEncoding = [Text.Encoding]::UTF8; '
                r'$p = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultOutboundAction); '
                r'$r = @(Get-NetFirewallRule -DisplayName "tros-ks-allow-loopback-v4" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName); '
                r'@{ profiles = $p; hasRule = ($r.Count -gt 0) } | ConvertTo-Json -Depth 3 -Compress',
          ],
          stdoutEncoding: utf8,
        ).timeout(const Duration(seconds: 6));

        if (psRes.exitCode == 0) {
          final out = psRes.stdout.toString().trim();
          if (out.isNotEmpty) {
            final decoded = jsonDecode(out);
            if (decoded is Map<String, dynamic>) {
              final profiles = decoded['profiles'];
              if (profiles != null) {
                osBlocked = parseFirewallProfilesJson(jsonEncode(profiles));
              }
              rulesFound = decoded['hasRule'] == true;
              usedPowerShell = true;
            }
          }
        }
      } catch (_) {}

      if (!usedPowerShell) {
        try {
          final profRes = await Process.run(
            'netsh',
            ['advfirewall', 'show', 'allprofiles'],
          ).timeout(const Duration(seconds: 4));
          if (profRes.exitCode == 0) {
            osBlocked = parseNetshOutboundBlocked(profRes.stdout.toString());
          }
        } catch (_) {}

        try {
          final ruleRes = await Process.run(
            'netsh',
            [
              'advfirewall',
              'firewall',
              'show',
              'rule',
              'name=tros-ks-allow-loopback-v4',
            ],
          ).timeout(const Duration(seconds: 4));
          rulesFound = ruleRes.exitCode == 0 &&
              ruleRes.stdout.toString().toLowerCase().contains('tros-ks-allow');
        } catch (_) {}
      }
    }

    return FirewallCheckSnapshot(
      serviceReachable: serviceStatus.reachable,
      serviceKillSwitchActive: serviceStatus.killSwitch,
      osOutboundBlocked: osBlocked,
      trosRulesDetected: rulesFound,
      serviceVersion: serviceStatus.version,
      checkedAt: DateTime.now(),
    );
  }

  /// Runs a complete leak diagnostic: IPv4 + IPv6 + real DNS resolver
  /// (`<rand>.edns.ip-api.com/json`) + local Firewall/TUN/Routing audit.
  static Future<LeakCheckReport> runLeakTest({
    required AppSettings settings,
    required TrosServiceStatus serviceStatus,
    required bool vpnConnected,
    int? localHttpProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    bool assumeViaTunnel = false,
  }) async {
    final eff = settings.effectiveForCore;

    final ipv4Future = _checkIpv4(
      localHttpProxyPort: localHttpProxyPort,
      proxyUsername: proxyUsername,
      proxyPassword: proxyPassword,
      assumeViaTunnel: assumeViaTunnel,
    );
    final ipv6Future = _checkIpv6(
      localHttpProxyPort: localHttpProxyPort,
      proxyUsername: proxyUsername,
      proxyPassword: proxyPassword,
    );
    final dnsFuture = _checkDnsLeak(
      localHttpProxyPort: localHttpProxyPort,
      proxyUsername: proxyUsername,
      proxyPassword: proxyPassword,
    );
    final fwFuture = checkFirewallStatus(serviceStatus: serviceStatus);

    final ipv4Res = await ipv4Future;
    final ipv6Addr = await ipv6Future;
    final dnsRes = await dnsFuture;
    final fw = await fwFuture;

    return LeakCheckReport(
      checkedAt: DateTime.now(),
      vpnConnected: vpnConnected,
      ipv4: ipv4Res.$1,
      ipv4Error: ipv4Res.$2,
      ipv6Address: ipv6Addr,
      ipv6Blocked: ipv6Addr == null || ipv6Addr.isEmpty,
      dns: dnsRes.$1,
      dnsError: dnsRes.$2,
      firewall: fw,
      effectiveTunMode: eff.connectionMode == ConnectionMode.tun,
      effectiveStrictRoute: eff.strictRoute,
      effectiveBypassRu: eff.bypassRu,
      killSwitchEnabled: settings.killSwitch,
      ipv6Policy: settings.ipv6Mode,
    );
  }

  static Future<(ExternalIpInfo?, String?)> _checkIpv4({
    int? localHttpProxyPort,
    String? proxyUsername,
    String? proxyPassword,
    required bool assumeViaTunnel,
  }) async {
    try {
      final info = await IpCheckService.check(
        localHttpProxyPort: localHttpProxyPort,
        proxyUsername: proxyUsername,
        proxyPassword: proxyPassword,
        assumeViaTunnel: assumeViaTunnel,
      );
      return (info, null);
    } catch (e) {
      return (null, e.toString());
    }
  }

  static Future<String?> _checkIpv6({
    int? localHttpProxyPort,
    String? proxyUsername,
    String? proxyPassword,
  }) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 4);
    if (localHttpProxyPort != null && localHttpProxyPort > 0) {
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
    try {
      final req = await client
          .getUrl(Uri.parse('https://api6.ipify.org?format=json'))
          .timeout(const Duration(seconds: 4));
      final resp = await req.close().timeout(const Duration(seconds: 4));
      if (resp.statusCode != 200) {
        await resp.drain<void>();
        return null;
      }
      final body = await resp.transform(utf8.decoder).join();
      final map = jsonDecode(body) as Map<String, dynamic>;
      final ip = map['ip']?.toString().trim() ?? '';
      return ip.contains(':') ? ip : null;
    } catch (_) {
      return null;
    } finally {
      client.close(force: true);
    }
  }

  static Future<(DnsLeakInfo?, String?)> _checkDnsLeak({
    int? localHttpProxyPort,
    String? proxyUsername,
    String? proxyPassword,
  }) async {
    final rng = Random.secure();
    final leakId = 1000000 + rng.nextInt(8999999);
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 6);
    if (localHttpProxyPort != null && localHttpProxyPort > 0) {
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
    try {
      // Primary (HTTPS-only): bash.ws DNS leak test API.
      // Step 1: trigger 3 unique subdomain DNS resolutions through the same proxy/tunnel.
      await Future.wait(
        List.generate(3, (i) async {
          try {
            final req = await client
                .getUrl(Uri.parse('https://${i + 1}.$leakId.bash.ws'))
                .timeout(const Duration(seconds: 3));
            final resp = await req.close().timeout(const Duration(seconds: 3));
            await resp.drain<void>();
          } catch (_) {
            // Even a TLS/HTTP refusal still registers the authoritative DNS query!
          }
        }),
      );

      // Step 2: fetch JSON resolver results over HTTPS.
      try {
        final req = await client
            .getUrl(Uri.parse('https://bash.ws/dnsleak/test/$leakId?json'))
            .timeout(const Duration(seconds: 7));
        final resp = await req.close().timeout(const Duration(seconds: 7));
        if (resp.statusCode == 200) {
          final body = await resp.transform(utf8.decoder).join();
          final decoded = jsonDecode(body);
          if (decoded is List) {
            final info = parseBashWsDnsLeakResponse(decoded);
            if (info != null) return (info, null);
          }
        } else {
          await resp.drain<void>();
        }
      } catch (_) {}

      // Secondary (HTTPS-only): ipleak.net session DNS detection.
      final sessionHex = List<int>.generate(20, (_) => rng.nextInt(256))
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join();
      final req = await client
          .getUrl(Uri.parse('https://$sessionHex-lb.ipleak.net/dnsdetection/'))
          .timeout(const Duration(seconds: 7));
      final resp = await req.close().timeout(const Duration(seconds: 7));
      if (resp.statusCode != 200) {
        await resp.drain<void>();
        return (null, 'HTTP ${resp.statusCode}');
      }
      final body = await resp.transform(utf8.decoder).join();
      final decoded = jsonDecode(body);
      if (decoded is Map<String, dynamic>) {
        final ip = (decoded['ip'] ?? '').toString().trim();
        if (ip.isNotEmpty) {
          final cc = (decoded['country_code'] ?? '').toString().trim().toUpperCase();
          final cn = (decoded['country_name'] ?? '').toString().trim();
          final isp = (decoded['isp_name'] ?? '').toString().trim();
          return (
            DnsLeakInfo(
              dnsIp: ip,
              dnsGeo: [if (cn.isNotEmpty) cn else cc, if (isp.isNotEmpty) isp]
                  .where((s) => s.isNotEmpty)
                  .join(' - '),
              countryCode: cc,
              asn: isp,
              resolvers: [ip],
            ),
            null,
          );
        }
      }
      return (null, 'Invalid response');
    } catch (e) {
      return (null, e.toString());
    } finally {
      client.close(force: true);
    }
  }
}
