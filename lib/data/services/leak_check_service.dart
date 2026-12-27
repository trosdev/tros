import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import '../../domain/models/app_settings.dart';
import '../../domain/models/routing_rule.dart';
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

enum ProbeFailure { timeout, invalidResponse, unavailable }

class DnsResolver {
  const DnsResolver({
    required this.ip,
    this.geo = '',
    this.countryCode = '',
    this.asn = '',
  });

  final String ip;
  final String geo;
  final String countryCode;
  final String asn;
}

class DnsLeakInfo {
  const DnsLeakInfo({
    required this.dnsIp,
    this.dnsGeo = '',
    this.ednsIp = '',
    this.ednsGeo = '',
    this.countryCode = '',
    this.asn = '',
    this.additionalResolvers = const [],
  });

  final String dnsIp;
  final String dnsGeo;
  final String ednsIp;
  final String ednsGeo;
  final String countryCode;
  final String asn;
  final List<DnsResolver> additionalResolvers;

  Iterable<DnsResolver> get servers sync* {
    yield DnsResolver(
      ip: dnsIp,
      geo: dnsGeo,
      countryCode: countryCode,
      asn: asn,
    );
    yield* additionalResolvers;
  }

  List<String> get resolvers => [for (final server in servers) server.ip];
}

class LeakCheckReport {
  const LeakCheckReport({
    required this.checkedAt,
    required this.vpnConnected,
    this.ipv4,
    this.ipv4Error,
    this.ipv6Address,
    this.ipv6Error,
    this.usedLocalProxy = false,
    this.dns,
    this.dnsError,
    required this.firewall,
    required this.effectiveTunMode,
    required this.effectiveStrictRoute,
    required this.effectiveBypassRu,
    this.effectiveBypassMicrosoft = false,
    this.defaultDirect = false,
    required this.killSwitchEnabled,
    required this.ipv6Policy,
    this.baselineCountryCode,
  });

  final DateTime checkedAt;
  final bool vpnConnected;
  final ExternalIpInfo? ipv4;
  final ProbeFailure? ipv4Error;
  final String? ipv6Address;
  final ProbeFailure? ipv6Error;
  final bool usedLocalProxy;
  final DnsLeakInfo? dns;
  final ProbeFailure? dnsError;
  final FirewallCheckSnapshot firewall;
  final bool effectiveTunMode;
  final bool effectiveStrictRoute;
  final bool effectiveBypassRu;
  final bool effectiveBypassMicrosoft;
  final bool defaultDirect;
  final bool killSwitchEnabled;
  final Ipv6Mode ipv6Policy;
  final String? baselineCountryCode;

  // A proxy can reach IPv6 on its own. Its address doesn't show whether
  // Windows sent any IPv6 traffic outside the tunnel.
  bool get hasIpv6Leak =>
      vpnConnected &&
      !usedLocalProxy &&
      ipv6Policy == Ipv6Mode.disable &&
      ipv6Address != null;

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

  /// These are review hints, never proof that a query bypassed the tunnel.
  bool resolverNeedsReview(DnsResolver resolver) {
    if (!vpnConnected || ipv4 == null) return false;
    final exit = ipv4!.countryCode.trim().toUpperCase();
    final country = resolver.countryCode.trim().toUpperCase();
    if (exit.length != 2 || country.length != 2 || country == exit) {
      return false;
    }
    if (country == baselineCountryCode?.trim().toUpperCase()) return true;
    final meta = '${resolver.asn} ${resolver.geo}'.toLowerCase();
    return !_publicAnycastResolverKeywords.any(meta.contains);
  }

  bool get ednsNeedsReview {
    final info = dns;
    final exit = ipv4;
    if (!vpnConnected || info == null || exit == null) return false;
    final country = exit.country.trim().toLowerCase();
    final geo = info.ednsGeo.trim().toLowerCase();
    final subnet = IpCheckService.parseAddress(
      info.ednsIp.split('/').first,
      family: InternetAddressType.IPv4,
    );
    return subnet != null &&
        country.isNotEmpty &&
        geo.isNotEmpty &&
        !geo.contains(country) &&
        !subnet.startsWith('${exit.ip.split('.').take(3).join('.')}.');
  }

  bool get hasDnsLeak =>
      ednsNeedsReview || (dns?.servers.any(resolverNeedsReview) ?? false);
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
    final dnsIp = IpCheckService.parseAddress(dns['ip']);
    if (dnsIp == null) return null;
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

  static String? parseIpv6Response(Object? value) => value is Map
      ? IpCheckService.parseAddress(
          value['ip'],
          family: InternetAddressType.IPv6,
        )
      : null;

  /// Keep resolver metadata together. A valid first result says nothing
  /// about subsequent resolvers used during the same test.
  static DnsLeakInfo? parseBashWsDnsLeakResponse(List<dynamic> list) {
    final servers = <String, DnsResolver>{};
    for (final entry in list.whereType<Map>()) {
      if (entry['type']?.toString().trim().toLowerCase() != 'dns') continue;
      final ip = IpCheckService.parseAddress(entry['ip']);
      if (ip == null) continue;
      final cc = (entry['country'] ?? '').toString().trim().toUpperCase();
      final country = (entry['country_name'] ?? '').toString().trim();
      final asn = (entry['asn'] ?? '').toString().trim();
      final existing = servers[ip];
      if (existing != null && (existing.countryCode.isNotEmpty || cc.isEmpty)) {
        continue;
      }
      servers[ip] = DnsResolver(
        ip: ip,
        geo: [
          if (country.isNotEmpty) country else if (cc.isNotEmpty) cc,
          if (asn.isNotEmpty) asn,
        ].join(' · '),
        countryCode: cc,
        asn: asn,
      );
    }
    if (servers.isEmpty) return null;
    final primary = servers.values.first;
    return DnsLeakInfo(
      dnsIp: primary.ip,
      dnsGeo: primary.geo,
      countryCode: primary.countryCode,
      asn: primary.asn,
      additionalResolvers: List.unmodifiable(servers.values.skip(1)),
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
        final psRes = await Process.run('powershell', [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          r'[Console]::OutputEncoding = [Text.Encoding]::UTF8; '
              r'$p = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultOutboundAction); '
              r'$r = @(Get-NetFirewallRule -DisplayName "tros-ks-allow-loopback-v4" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName); '
              r'@{ profiles = $p; hasRule = ($r.Count -gt 0) } | ConvertTo-Json -Depth 3 -Compress',
        ], stdoutEncoding: utf8).timeout(const Duration(seconds: 6));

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
          final profRes = await Process.run('netsh', [
            'advfirewall',
            'show',
            'allprofiles',
          ]).timeout(const Duration(seconds: 4));
          if (profRes.exitCode == 0) {
            osBlocked = parseNetshOutboundBlocked(profRes.stdout.toString());
          }
        } catch (_) {}

        try {
          final ruleRes = await Process.run('netsh', [
            'advfirewall',
            'firewall',
            'show',
            'rule',
            'name=tros-ks-allow-loopback-v4',
          ]).timeout(const Duration(seconds: 4));
          rulesFound =
              ruleRes.exitCode == 0 &&
              ruleRes.stdout.toString().toLowerCase().contains('tros-ks-allow');
        } catch (_) {}
      }
    }

    return FirewallCheckSnapshot(
      serviceReachable: serviceStatus.reachable,
      serviceKillSwitchActive: serviceStatus.hasWfpFilters,
      osOutboundBlocked: osBlocked,
      trosRulesDetected: rulesFound,
      serviceVersion: serviceStatus.version,
      checkedAt: DateTime.now(),
    );
  }

  static Future<LeakCheckReport> runLeakTest({
    required IpCheckService session,
    required AppSettings settings,
    required Future<FirewallCheckSnapshot> firewallCheck,
    required bool vpnConnected,
    required List<RoutingRule> rules,
  }) async {
    final eff = settings.effectiveForCore;
    final ruleMode = eff.routingMode == RoutingMode.rule && !eff.killSwitch;
    bool usesDirectRule(String key, {bool fallback = false}) {
      if (!ruleMode) return false;
      final rule = rules.where((r) => r.builtInKey == key).firstOrNull;
      return rule?.enabled ?? fallback;
    }

    final (ipv4, ipv6, dns, firewall) = await (
      _probe(() => session.check(ipv4Only: true)),
      _probe(
        () async => parseIpv6Response(
          await session.fetchJson(
            'https://api6.ipify.org?format=json',
            timeout: const Duration(seconds: 4),
          ),
        ),
      ),
      _probe(() => _checkDnsLeak(session)),
      firewallCheck,
    ).wait;

    return LeakCheckReport(
      checkedAt: DateTime.now(),
      vpnConnected: vpnConnected,
      ipv4: ipv4.$1,
      ipv4Error: ipv4.$2,
      ipv6Address: ipv6.$1,
      ipv6Error: ipv6.$2,
      usedLocalProxy: session.viaProxy,
      dns: dns.$1,
      dnsError: dns.$2,
      firewall: firewall,
      effectiveTunMode: eff.connectionMode == ConnectionMode.tun,
      effectiveStrictRoute: eff.strictRoute,
      effectiveBypassRu: usesDirectRule(
        BuiltInRuleKeys.ru,
        fallback: eff.bypassRu,
      ),
      effectiveBypassMicrosoft: usesDirectRule(BuiltInRuleKeys.microsoft),
      defaultDirect:
          eff.routingMode == RoutingMode.direct ||
          (ruleMode && eff.hasIncludeSplitTunnel),
      killSwitchEnabled: settings.killSwitch,
      ipv6Policy: eff.ipv6Mode,
    );
  }

  static Future<(T?, ProbeFailure?)> _probe<T>(
    Future<T?> Function() run,
  ) async {
    try {
      final result = await run();
      return (result, result == null ? ProbeFailure.invalidResponse : null);
    } on TimeoutException {
      return (null, ProbeFailure.timeout);
    } on FormatException {
      return (null, ProbeFailure.invalidResponse);
    } on Exception {
      return (null, ProbeFailure.unavailable);
    }
  }

  static Future<DnsLeakInfo?> _checkDnsLeak(IpCheckService session) async {
    final rng = Random.secure();
    final leakId = 1000000 + rng.nextInt(8999999);
    await Future.wait(
      List.generate(3, (i) async {
        try {
          await session.fetchJson(
            'https://${i + 1}.$leakId.bash.ws',
            timeout: const Duration(seconds: 3),
            probeOnly: true,
          );
        } on Exception {
          // A DNS lookup can still register when TLS or HTTP fails.
        }
      }),
    );
    if (session.isClosed) return null;
    try {
      final decoded = await session.fetchJson(
        'https://bash.ws/dnsleak/test/$leakId?json',
      );
      if (decoded is List) {
        final info = parseBashWsDnsLeakResponse(decoded);
        if (info != null) return info;
      }
    } on Exception {
      // The fallback must use the same route as the initial queries.
    }
    if (session.isClosed) return null;
    final sessionHex = List<int>.generate(
      20,
      (_) => rng.nextInt(256),
    ).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    final decoded = await session.fetchJson(
      'https://$sessionHex-lb.ipleak.net/dnsdetection/',
    );
    if (decoded is! Map) return null;
    return parseBashWsDnsLeakResponse([
      {
        'type': 'dns',
        'ip': decoded['ip'],
        'country': decoded['country_code'],
        'country_name': decoded['country_name'],
        'asn': decoded['isp_name'],
      },
    ]);
  }
}
