import 'dart:math' as math;

import 'vpn_core_type.dart';

enum NetworkWorkload { idle, download, voice, gaming }

enum SessionEnd { elapsed, stopped, changed, failed, suspended }

enum NetworkFinding {
  insufficient,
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
  });
  final int? system, idle, core, memory, sent, retrans, gateway, server;
  factory HostCounters.fromJson(Map<String, dynamic>? m) {
    int? counter(String key) {
      final value = m?[key];
      return value is int && value >= 0 ? value : null;
    }

    return HostCounters(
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
  });
  final int second;
  final int? gateway, server, path, memory, sent, retrans;
  final bool failed;
  // Null indicates unavailable or disabled, never a successful echo.
  final bool? echo;
  final double? cpu, systemCpu;

  factory NetworkPoint.delta(
    int second,
    HostCounters? old,
    HostCounters current, {
    int? path,
    bool failed = false,
    bool? echo,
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
  late final echoCount = points.where((p) => p.echo != null).length;
  late final echoMisses = points.where((p) => p.echo == false).length;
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
  late final jitter = _avg(_variations());
  Iterable<int> _variations() sync* {
    for (var i = 1; i < points.length; i++) {
      final a = points[i - 1], b = points[i];
      if (a.path != null &&
          b.path != null &&
          b.second > a.second &&
          b.second - a.second <= 4) {
        yield (b.path! - a.path!).abs();
      }
    }
  }

  /// Require repeated, coincident outliers. This identifies correlations,
  /// never a provider or a geographic source of a problem.
  NetworkFinding get finding {
    if (points.length < 10) return NetworkFinding.insufficient;
    if (path.sorted.length < 10) {
      return failures >= 3
          ? NetworkFinding.unstable
          : NetworkFinding.insufficient;
    }
    bool spike(int? value, int? baseline, int floor) =>
        value != null &&
        baseline != null &&
        value >= baseline + math.max(floor, baseline);
    final bad = points
        .where((p) => p.failed || spike(p.path, path.median, 60))
        .toList();
    if (bad.length < 3) return NetworkFinding.quiet;
    bool often(bool Function(NetworkPoint) f) =>
        bad.where(f).length >= math.max(3, (bad.length / 2).ceil());
    if (often((p) => (p.systemCpu ?? 0) >= 90)) return NetworkFinding.computer;
    if (often((p) => spike(p.gateway, gateway.median, 15))) {
      return NetworkFinding.gateway;
    }
    if (often((p) => spike(p.server, server.median, 30))) {
      return NetworkFinding.server;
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
          'echo': p.echo,
          'cpu': p.cpu,
          'hostCpu': p.systemCpu,
          'workingSet': p.memory,
          'tcpOut': p.sent,
          'tcpRetrans': p.retrans,
        },
    ],
  };
}
