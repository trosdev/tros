import 'dart:math' as math;

import 'vpn_core_type.dart';

enum NetworkWorkload { idle, download, voice, gaming }

enum SessionEnd { elapsed, stopped, changed, failed, suspended }

enum NetworkFinding {
  insufficient,
  wifi,
  udp,
  computer,
  gateway,
  server,
  path,
  unstable,
  quiet,
}

/// A paired test requires the same managed connection, duration, workload and
/// optional echo endpoint. None of the identifiers are included in export.
class DiagnosticSetup {
  const DiagnosticSetup({
    required this.core,
    required this.native,
    required this.minutes,
    required this.workload,
    required this.connectMs,
    this.key,
    this.echoKey,
    this.managed = true,
    this.gateway = true,
    this.fullTunnel = true,
  });
  final VpnCoreType core;
  final bool native, managed, gateway, fullTunnel;
  final int minutes, connectMs;
  final NetworkWorkload workload;
  final int? key, echoKey;
  bool matches(DiagnosticSetup other) =>
      managed &&
      other.managed &&
      fullTunnel &&
      other.fullTunnel &&
      key != null &&
      key == other.key &&
      core == VpnCoreType.xray &&
      core == other.core &&
      native != other.native &&
      minutes == other.minutes &&
      workload == other.workload &&
      echoKey == other.echoKey;
}

class WifiSample {
  const WifiSample(
    this.quality, {
    this.phy,
    this.rx,
    this.tx,
    this.rssi,
    this.band,
    this.width,
  });
  final int quality;
  final int? phy, rx, tx, rssi, width;
  final String? band;

  static WifiSample? parse(Object? data) {
    if (data is! Map) return null;
    int? valid(String key, int lo, int hi) {
      final n = data[key];
      return n is int && n >= lo && n <= hi ? n : null;
    }

    final quality = valid('quality', 0, 100);
    if (quality == null) return null;
    return WifiSample(
      quality,
      phy: valid('phy', 1, 11),
      rx: valid('rxKbps', 1, 100000000),
      tx: valid('txKbps', 1, 100000000),
      rssi: valid('rssi', -127, -1),
      band: const ['2.4', '5', '6'].contains(data['band'])
          ? data['band'] as String
          : null,
      width: valid('widthMHz', 1, 320),
    );
  }

  String get standard => switch (phy) {
    7 => 'Wi-Fi 4',
    8 => 'Wi-Fi 5',
    10 => band == '6' ? 'Wi-Fi 6E' : 'Wi-Fi 6',
    11 => 'Wi-Fi 7',
    _ => 'Wi-Fi',
  };
  Map<String, Object?> export() => {
    'quality': quality,
    'phy': phy,
    'rxKbps': rx,
    'txKbps': tx,
    'rssi': rssi,
    'band': band,
    'widthMHz': width,
  };
}

/// Missing observation = not sent. A timeout only follows a successful send.
class EchoReading {
  const EchoReading.received(int latency) : ms = latency;
  const EchoReading.timeout() : ms = null;
  final int? ms;
}

class HostCounters {
  const HostCounters({
    this.system,
    this.idle,
    this.core,
    this.memory,
    this.sent,
    this.retrans,
    this.gateway,
    this.server,
    this.socketMs = const [],
    this.socketMax,
    this.wifi,
  });
  final List<int> socketMs;
  final int? socketMax;
  final WifiSample? wifi;
  final int? system, idle, core, memory, sent, retrans, gateway, server;
  factory HostCounters.fromJson(Map<String, dynamic>? m) {
    int? counter(String key) {
      final value = m?[key];
      return value is int && value >= 0 ? value : null;
    }

    final sockets = m?['socketMs'];
    final high = counter('socketMaxMs');
    return HostCounters(
      socketMs: sockets is List
          ? sockets
                .take(64)
                .whereType<int>()
                .where((n) => n >= 0 && n < 60000)
                .toList()
          : const [],
      socketMax: high != null && high < 60000 ? high : null,
      wifi: WifiSample.parse(m?['wifi']),
      system: counter('systemTicks'),
      idle: counter('idleTicks'),
      core: counter('coreTicks'),
      memory: counter('workingSet'),
      sent: counter('tcpOut'),
      retrans: counter('tcpRetrans'),
      gateway: counter('gatewayMs'),
      server: counter('serverMs'),
    );
  }
}

class NetworkPoint {
  const NetworkPoint({
    required this.second,
    this.gateway,
    this.server,
    this.path,
    this.failed = false,
    this.cpu,
    this.systemCpu,
    this.memory,
    this.sent,
    this.retrans,
    this.echo,
    this.reused,
    this.dns,
    this.connect,
    this.tls,
    this.socketMs = const [],
    this.socketMax,
    this.wifi,
  });
  final int second;
  final int? gateway, server, path, memory, sent, retrans;
  final bool failed;
  // Null indicates unavailable or disabled, never a successful echo.
  final EchoReading? echo, reused;
  final List<int> socketMs;
  final int? socketMax, dns, connect, tls;
  final WifiSample? wifi;
  bool get udpDrop =>
      (echo != null && echo!.ms == null) ||
      (reused != null && reused!.ms == null);
  final double? cpu, systemCpu;

  factory NetworkPoint.delta(
    int second,
    HostCounters? old,
    HostCounters current, {
    int? path,
    bool failed = false,
    EchoReading? echo,
    EchoReading? reused,
    int? dns,
    int? connect,
    int? tls,
  }) {
    int? diff(int? prev, int? next) =>
        prev != null && next != null && next >= prev ? next - prev : null;
    final total = diff(old?.system, current.system);
    double? usage(int? ticks) =>
        total == null || total == 0 || ticks == null || ticks > total
        ? null
        : 100 * ticks / total;
    final idle = usage(diff(old?.idle, current.idle));
    final sent = diff(old?.sent, current.sent);
    final retrans = diff(old?.retrans, current.retrans);
    final valid = sent != null && retrans != null && sent > 0;
    return NetworkPoint(
      second: second,
      gateway: current.gateway,
      server: current.server,
      socketMs: current.socketMs,
      socketMax: current.socketMax,
      wifi: current.wifi,
      dns: dns,
      connect: connect,
      tls: tls,
      reused: reused,
      path: path,
      failed: failed,
      echo: echo,
      cpu: usage(diff(old?.core, current.core)),
      systemCpu: idle == null ? null : 100 - idle,
      memory: current.memory,
      sent: valid ? sent : null,
      retrans: valid ? retrans : null,
    );
  }
}

/// Nearest-rank percentiles. Gaps never turn into zero-delay responses.
class Latencies {
  Latencies(Iterable<int?> samples)
    : sorted = samples.whereType<int>().toList()..sort();
  final List<int> sorted;
  int? _rank(int p) =>
      sorted.isEmpty ? null : sorted[(sorted.length * p / 100).ceil() - 1];
  int? get median => _rank(50);
  int? get p95 => sorted.length < 20 ? null : _rank(95);
  int? get p99 => sorted.length < 100 ? null : _rank(99);
  int? get peak => sorted.lastOrNull;
  Map<String, int?> export() => {
    'p50': median,
    'p95': p95,
    'p99': p99,
    'max': peak,
  };
}

class NetworkReport {
  NetworkReport(
    this.setup,
    this.points,
    this.elapsed, {
    this.end,
    this.peakDown = 0,
    this.peakUp = 0,
  });
  final DiagnosticSetup setup;
  final List<NetworkPoint> points;
  final int elapsed, peakDown, peakUp;
  final SessionEnd? end;
  bool get running => end == null;
  late final path = Latencies(points.map((p) => p.path));
  late final gateway = Latencies(points.map((p) => p.gateway));
  late final server = Latencies(points.map((p) => p.server));
  late final failures = points.where((p) => p.failed).length;
  late final dns = Latencies(points.map((p) => p.dns));
  late final connect = Latencies(points.map((p) => p.connect));
  late final tls = Latencies(points.map((p) => p.tls));
  late final sockets = Latencies(points.expand((p) => p.socketMs));
  late final worstSocket = points
      .where((p) => p.socketMax != null || p.socketMs.isNotEmpty)
      .fold<NetworkPoint?>(
        null,
        (worst, p) =>
            worst == null || socketPeak(p)! > socketPeak(worst)! ? p : worst,
      );
  static int? socketPeak(NetworkPoint p) =>
      p.socketMax ?? (p.socketMs.isEmpty ? null : p.socketMs.reduce(math.max));
  late final signal = Latencies(points.map((p) => p.wifi?.quality));
  late final echoNew = Latencies(points.map((p) => p.echo?.ms));
  late final echoReused = Latencies(points.map((p) => p.reused?.ms));
  late final newCount = points.where((p) => p.echo != null).length;
  late final reusedCount = points.where((p) => p.reused != null).length;
  late final echoCount = newCount + reusedCount;
  late final echoMisses =
      echoCount - echoNew.sorted.length - echoReused.sorted.length;
  int streak(bool reused) {
    int count = 0, longest = 0;
    NetworkPoint? previous;
    for (final p in points) {
      final e = reused ? p.reused : p.echo;
      if (previous != null && p.second - previous.second > 4) count = 0;
      count = e != null && e.ms == null ? count + 1 : 0;
      longest = math.max(count, longest);
      previous = p;
    }
    return longest;
  }

  late final sent = points.fold<int>(0, (n, p) => n + (p.sent ?? 0));
  late final retrans = points.fold<int>(0, (n, p) => n + (p.retrans ?? 0));
  double? get retransPercent => sent == 0 ? null : 100 * retrans / sent;
  double? get echoPercent =>
      echoCount == 0 ? null : 100 * echoMisses / echoCount;
  static double? _avg(Iterable<num?> values) {
    double sum = 0;
    int count = 0;
    for (final n in values.whereType<num>()) {
      sum += n;
      count++;
    }
    return count > 0 ? sum / count : null;
  }

  late final avgCpu = _avg(points.map((p) => p.cpu));
  late final avgSystemCpu = _avg(points.map((p) => p.systemCpu));
  late final avgRamMiB = _avg(
    points.map((p) => p.memory == null ? null : p.memory! / 1048576),
  );
  late final jitter = _avg(_variations((p) => p.path));
  late final newJitter = _avg(_variations((p) => p.echo?.ms));
  late final reusedJitter = _avg(_variations((p) => p.reused?.ms));
  late final peakCpu = _peak((p) => p.cpu);
  late final peakSystemCpu = _peak((p) => p.systemCpu);
  late final peakRam = _peak(
    (p) => p.memory == null ? null : p.memory! / 1048576,
  );
  double? _peak(double? Function(NetworkPoint) sample) => points
      .map(sample)
      .whereType<double>()
      .fold<double?>(null, (m, v) => m == null ? v : math.max(m, v));
  Iterable<int> _variations(int? Function(NetworkPoint) sample) sync* {
    for (var i = 1; i < points.length; i++) {
      final a = points[i - 1], b = points[i];
      final first = sample(a), second = sample(b);
      if (first != null &&
          second != null &&
          b.second > a.second &&
          b.second - a.second <= 4) {
        yield (second - first).abs();
      }
    }
  }

  /// Require repeated, coincident outliers. This identifies correlations,
  /// never a provider or a geographic source of a problem.
  NetworkFinding get finding {
    if (points.length < 10) return NetworkFinding.insufficient;
    if (path.sorted.length < 10) {
      if (echoMisses >= 3) return NetworkFinding.udp;
      return failures >= 3
          ? NetworkFinding.unstable
          : NetworkFinding.insufficient;
    }
    bool spike(int? value, int? baseline, int floor) =>
        value != null &&
        baseline != null &&
        value >= baseline + math.max(floor, baseline);
    final bad = points
        .where(
          (p) =>
              p.failed ||
              p.udpDrop ||
              spike(p.path, path.median, 60) ||
              spike(p.reused?.ms, echoReused.median, 60) ||
              spike(p.echo?.ms, echoNew.median, 60),
        )
        .toList();
    if (bad.length < 3) {
      if (setup.echoKey != null && echoCount == 0) {
        return NetworkFinding.insufficient;
      }
      return echoMisses > 0 ? NetworkFinding.udp : NetworkFinding.quiet;
    }
    bool often(bool Function(NetworkPoint) f) =>
        bad.where(f).length >= math.max(3, (bad.length / 2).ceil());
    if (often((p) => (p.systemCpu ?? 0) >= 90)) return NetworkFinding.computer;
    if (signal.sorted.length >= 10 &&
        often(
          (p) =>
              p.wifi != null &&
              p.wifi!.quality <= signal.median! - 15 &&
              spike(p.gateway, gateway.median, 15),
        )) {
      return NetworkFinding.wifi;
    }
    if (often((p) => spike(p.gateway, gateway.median, 15))) {
      return NetworkFinding.gateway;
    }
    if (often((p) => spike(p.server, server.median, 30))) {
      return NetworkFinding.server;
    }
    if (often(
      (p) =>
          p.udpDrop ||
          spike(p.reused?.ms, echoReused.median, 60) ||
          spike(p.echo?.ms, echoNew.median, 60),
    )) {
      return NetworkFinding.udp;
    }
    if (often(
      (p) =>
          p.gateway != null &&
          p.server != null &&
          !spike(p.gateway, gateway.median, 15) &&
          !spike(p.server, server.median, 30),
    )) {
      return NetworkFinding.path;
    }
    return NetworkFinding.unstable;
  }

  bool get complete =>
      end == SessionEnd.elapsed &&
      elapsed >= setup.minutes * 60 &&
      points.length >= setup.minutes * 20 &&
      path.sorted.length >= 20;
  bool pairsWith(NetworkReport other) =>
      complete && other.complete && setup.matches(other.setup);

  // Strict allowlist. No URLs, IPs, tags, process names, credentials or absolute times.
  Map<String, Object?> export() => {
    'core': setup.core.id,
    'nativeTun': setup.native,
    'workload': setup.workload.name,
    'end': end?.name ?? 'running',
    'elapsedSeconds': elapsed,
    'connectMs': setup.connectMs,
    'samples': points.length,
    'pathSuccesses': path.sorted.length,
    'pathFailures': failures,
    'latencyMs': {
      'dns': dns.export(),
      'connect': connect.export(),
      'tls': tls.export(),
      'gateway': gateway.export(),
      'server': server.export(),
      'socket': sockets.export(),
      'newUdp': echoNew.export(),
      'reusedUdp': echoReused.export(),
    },
    'worstSocketMs': worstSocket == null ? null : socketPeak(worstSocket!),
    'worstSocketSecond': worstSocket?.second,
    'newUdpJitterMs': newJitter,
    'reusedUdpJitterMs': reusedJitter,
    'newUdpLossStreak': streak(false),
    'reusedUdpLossStreak': streak(true),
    'peakCoreCpuPercent': peakCpu,
    'peakSystemCpuPercent': peakSystemCpu,
    'peakRamMiB': peakRam,
    'dnsTlsMedianMs': path.median,
    'dnsTlsP95Ms': path.p95,
    'dnsTlsP99Ms': path.p99,
    'jitterMs': jitter,
    'gatewayMedianMs': gateway.median,
    'serverMedianMs': server.median,
    'hostTcpOut': sent,
    'hostTcpRetrans': retrans,
    'hostTcpRetransPercent': retransPercent,
    'echoAttempts': echoCount,
    'echoMisses': echoMisses,
    'echoLossPercent': echoPercent,
    'coreCpuPercent': avgCpu,
    'hostCpuPercent': avgSystemCpu,
    'coreRamMiB': avgRamMiB,
    'peakDownloadBytesPerSec': peakDown,
    'peakUploadBytesPerSec': peakUp,
    'series': [
      for (final p in points)
        {
          'second': p.second,
          'gatewayMs': p.gateway,
          'serverMs': p.server,
          'dnsTlsMs': p.path,
          'probeFailed': p.failed,
          'dnsMs': p.dns,
          'tcpConnectMs': p.connect,
          'tlsMs': p.tls,
          'echo': p.echo == null ? null : p.echo!.ms != null,
          'newUdpMs': p.echo?.ms,
          'reusedEcho': p.reused == null ? null : p.reused!.ms != null,
          'reusedUdpMs': p.reused?.ms,
          'wifi': p.wifi?.export(),
          'socketMs': p.socketMs,
          'socketMaxMs': p.socketMax,
          'cpu': p.cpu,
          'hostCpu': p.systemCpu,
          'workingSet': p.memory,
          'tcpOut': p.sent,
          'tcpRetrans': p.retrans,
        },
    ],
  };
}
