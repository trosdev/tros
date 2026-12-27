import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import '../../domain/models/app_settings.dart';
import '../../domain/models/core_selection_engine.dart';
import '../../domain/models/routing_rule.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/models/vpn_protocol.dart';
import '../../engine/builders/mihomo_config_builder.dart';
import '../../engine/builders/singbox_config_builder.dart';
import '../../engine/builders/xray_config_builder.dart';
import '../../engine/contracts/core_adapter.dart';
import '../../engine/platform/windows/windows_core_runner.dart';
import 'real_delay_service.dart';

/// Lifecycle phase of the live active-tunnel speed test shown on the Dashboard.
enum ActiveSpeedTestPhase {
  idle,
  downloading,
  uploading,
  completed,
  failed,
}

/// Snapshot of the Dashboard active-tunnel speed test.
class ActiveSpeedTestState {
  const ActiveSpeedTestState({
    this.phase = ActiveSpeedTestPhase.idle,
    this.profileId,
    this.downloadMbps,
    this.uploadMbps,
    this.error,
  });

  final ActiveSpeedTestPhase phase;
  final String? profileId;
  final double? downloadMbps;
  final double? uploadMbps;
  final String? error;

  bool get isRunning =>
      phase == ActiveSpeedTestPhase.downloading ||
      phase == ActiveSpeedTestPhase.uploading;

  bool get hasResult =>
      phase == ActiveSpeedTestPhase.completed &&
      (downloadMbps != null || uploadMbps != null);

  ActiveSpeedTestState copyWith({
    ActiveSpeedTestPhase? phase,
    String? profileId,
    double? downloadMbps,
    double? uploadMbps,
    String? error,
  }) {
    return ActiveSpeedTestState(
      phase: phase ?? this.phase,
      profileId: profileId ?? this.profileId,
      downloadMbps: downloadMbps ?? this.downloadMbps,
      uploadMbps: uploadMbps ?? this.uploadMbps,
      error: error ?? this.error,
    );
  }
}

/// Cooperative cancellation token that immediately aborts active HTTP streams.
class SpeedTestCancelToken {
  bool _cancelled = false;
  final List<void Function()> _listeners = [];

  bool get isCancelled => _cancelled;

  void addListener(void Function() listener) {
    if (_cancelled) {
      try {
        listener();
      } catch (_) {}
      return;
    }
    _listeners.add(listener);
  }

  void removeListener(void Function() listener) {
    _listeners.remove(listener);
  }

  void cancel() {
    if (_cancelled) return;
    _cancelled = true;
    final copy = List<void Function()>.from(_listeners);
    _listeners.clear();
    for (final fn in copy) {
      try {
        fn();
      } catch (_) {}
    }
  }
}

class ActiveTunnelSpeedResult {
  const ActiveTunnelSpeedResult({
    this.downloadMbps,
    this.uploadMbps,
    this.downloadedBytes = 0,
    this.uploadedBytes = 0,
    this.cancelled = false,
    this.routeLabel = 'active tun',
    this.downloadError,
    this.uploadError,
    this.usedDownloadFallback = false,
    this.error,
  });

  final double? downloadMbps;
  final double? uploadMbps;
  final int downloadedBytes;
  final int uploadedBytes;
  final bool cancelled;
  final String routeLabel;
  final String? downloadError;
  final String? uploadError;
  final bool usedDownloadFallback;
  final String? error;
}

class NodeSpeedResult {
  const NodeSpeedResult({
    required this.profileId,
    this.downloadMbps,
    this.uploadMbps,
  });

  final String profileId;
  final double? downloadMbps;
  final double? uploadMbps;
}

/// Real end-to-end throughput speed test (Download / Upload / Both).
///
/// Supports two modes:
/// 1. **Active tunnel fast-path (`measureActiveTunnel`)**: routes 2–4 parallel
///    HTTP streams directly through the already-active tunnel (WinTUN or
///    active local HTTP proxy — zero temporary core processes), with strict
///    dual limits (data volume AND per-phase wall-clock duration) and live
///    progress callbacks.
/// 2. **Offline batch mode (`runBatch` / `measureSingle`)**: spawns an isolated
///    ephemeral core on free loopback ports to benchmark multiple nodes.
class SpeedTestService {
  const SpeedTestService._();

  static const _downloadHost = 'https://speed.cloudflare.com/__down';
  static const _uploadHost = 'https://speed.cloudflare.com/__up';
  static const _cloudflareReferer = 'https://speed.cloudflare.com/';
  static const _cloudflareOrigin = 'https://speed.cloudflare.com';
  static const _browserUserAgent =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';

  static const _defaultFallbackDownloadHosts = <String>[
    'https://proof.ovh.net/files/10Mb.dat',
    'https://cachefly.cachefly.net/10mb.test',
  ];

  static const defaultParallelStreams = 4;
  static const defaultMaxDownloadDuration = Duration(seconds: 7);
  static const defaultMaxUploadDuration = Duration(milliseconds: 5500);

  /// Cloudflare `/__down` enforces a 10 MiB (`10,485,760` bytes) WAF cap per
  /// single request when stricter browser checks trigger (returning HTTP 403).
  /// Capping each keep-alive GET chunk to 8 MiB guarantees 200 OK across
  /// 25 / 50 / 100 MB presets while saturating 200+ Mbps pipes cleanly.
  static const maxSingleDownloadRequestBytes = 8 * 1024 * 1024;
  static const _maxUploadChunkBytes = 2 * 1024 * 1024;
  static const _initialUploadChunkBytes = 128 * 1024;
  static const _warmupUploadBytes = 1024;

  static Uint8List? _sharedUploadBuffer;

  static Uint8List _getUploadBuffer() {
    final existing = _sharedUploadBuffer;
    if (existing != null) return existing;
    final buf = Uint8List(_maxUploadChunkBytes);
    for (var i = 0; i < buf.length; i++) {
      buf[i] = (i * 31 + 17) & 0xFF;
    }
    _sharedUploadBuffer = buf;
    return buf;
  }

  /// Measures Download and/or Upload throughput directly through the currently
  /// active tunnel without spawning any temporary core binary.
  ///
  /// Enforces BOTH a byte-volume cap ([sizeMb]) and strict wall-clock caps
  /// ([maxDownloadDuration] / [maxUploadDuration]) so slow servers never stall
  /// and fast 200+ Mbps channels saturate cleanly across [parallelStreams].
  static Future<ActiveTunnelSpeedResult> measureActiveTunnel({
    required int sizeMb,
    SpeedTestDirection direction = SpeedTestDirection.both,
    ActiveVpnProbeContext? activeContext,
    SpeedTestCancelToken? cancelToken,
    int parallelStreams = defaultParallelStreams,
    Duration maxDownloadDuration = defaultMaxDownloadDuration,
    Duration maxUploadDuration = defaultMaxUploadDuration,
    Uri? downloadBaseUri,
    List<Uri>? fallbackDownloadUris,
    Uri? uploadUri,
    void Function(
      ActiveSpeedTestPhase phase,
      double? downloadMbps,
      double? uploadMbps,
    )? onProgress,
  }) async {
    final useHttpProxy = activeContext != null &&
        (!activeContext.isTunActive || activeContext.isDefaultDirect) &&
        activeContext.httpProxyPort != null;
    final proxyPort = useHttpProxy ? activeContext.httpProxyPort : null;
    final proxyUser = useHttpProxy ? activeContext.proxyUsername : null;
    final proxyPass = useHttpProxy ? activeContext.proxyPassword : null;
    final routeLabel =
        proxyPort != null ? 'active proxy :$proxyPort' : 'active tun';

    final dlUri = downloadBaseUri ?? Uri.parse(_downloadHost);
    final dlFallbacks = fallbackDownloadUris ??
        (downloadBaseUri == null
            ? _defaultFallbackDownloadHosts.map(Uri.parse).toList()
            : const <Uri>[]);
    final ulUri = uploadUri ?? Uri.parse(_uploadHost);
    final totalBytes = sizeMb.clamp(1, 200) * 1024 * 1024;
    final streams = parallelStreams.clamp(1, 6);

    double? downMbps;
    double? upMbps;
    var downBytes = 0;
    var upBytes = 0;
    String? downError;
    String? upError;
    var usedDownloadFallback = false;

    final runDown = direction == SpeedTestDirection.download ||
        direction == SpeedTestDirection.both;
    final runUp = direction == SpeedTestDirection.upload ||
        direction == SpeedTestDirection.both;

    if (runDown) {
      if (cancelToken?.isCancelled ?? false) {
        return ActiveTunnelSpeedResult(
          cancelled: true,
          routeLabel: routeLabel,
        );
      }
      onProgress?.call(ActiveSpeedTestPhase.downloading, null, null);
      final dlPhaseSw = Stopwatch()..start();
      final primaryFirstByteTimeout = dlFallbacks.isNotEmpty &&
              maxDownloadDuration.inMilliseconds >= 1600
          ? Duration(
              milliseconds: math.min(
                3200,
                maxDownloadDuration.inMilliseconds ~/ 2,
              ),
            )
          : null;
      var dl = await _measureDownloadMultiStream(
        baseUri: dlUri,
        appendBytesQuery: true,
        totalBytes: totalBytes,
        parallelStreams: streams,
        maxDuration: maxDownloadDuration,
        firstByteTimeout: primaryFirstByteTimeout,
        proxyPort: proxyPort,
        proxyUsername: proxyUser,
        proxyPassword: proxyPass,
        cancelToken: cancelToken,
        onLiveMbps: (mbps) {
          onProgress?.call(ActiveSpeedTestPhase.downloading, mbps, null);
        },
      );
      downMbps = dl.mbps;
      downBytes = dl.bytes;
      downError = dl.error;

      // Automatic fallback to high-bandwidth static HTTPS CDNs if Cloudflare
      // /__down returns 403/429/5xx or drops with zero data.
      if (downMbps == null &&
          !(cancelToken?.isCancelled ?? false) &&
          dlFallbacks.isNotEmpty) {
        for (final fbUri in dlFallbacks) {
          if (cancelToken?.isCancelled ?? false) break;
          final remainingMs =
              maxDownloadDuration.inMilliseconds - dlPhaseSw.elapsedMilliseconds;
          if (remainingMs < 800) break;
          final fbBudget = Duration(
            milliseconds: math.min(remainingMs, maxDownloadDuration.inMilliseconds),
          );
          final fb = await _measureDownloadMultiStream(
            baseUri: fbUri,
            appendBytesQuery: false,
            totalBytes: totalBytes,
            parallelStreams: streams,
            maxDuration: fbBudget,
            proxyPort: proxyPort,
            proxyUsername: proxyUser,
            proxyPassword: proxyPass,
            cancelToken: cancelToken,
            onLiveMbps: (mbps) {
              onProgress?.call(ActiveSpeedTestPhase.downloading, mbps, null);
            },
          );
          if (fb.mbps != null) {
            downMbps = fb.mbps;
            downBytes = fb.bytes;
            downError = null;
            usedDownloadFallback = true;
            break;
          }
          if (fb.error != null) {
            downError = downError != null
                ? '$downError; ${fbUri.host}: ${fb.error}'
                : '${fbUri.host}: ${fb.error}';
          }
        }
      }
      dlPhaseSw.stop();

      if (cancelToken?.isCancelled ?? false) {
        return ActiveTunnelSpeedResult(
          downloadMbps: downMbps,
          downloadedBytes: downBytes,
          cancelled: true,
          routeLabel: routeLabel,
        );
      }
    }

    if (runUp) {
      if (cancelToken?.isCancelled ?? false) {
        return ActiveTunnelSpeedResult(
          downloadMbps: downMbps,
          downloadedBytes: downBytes,
          cancelled: true,
          routeLabel: routeLabel,
          downloadError: downError,
          usedDownloadFallback: usedDownloadFallback,
        );
      }
      onProgress?.call(ActiveSpeedTestPhase.uploading, downMbps, null);
      final ul = await _measureUploadMultiStream(
        uploadUri: ulUri,
        totalBytes: totalBytes,
        parallelStreams: streams,
        maxDuration: maxUploadDuration,
        proxyPort: proxyPort,
        proxyUsername: proxyUser,
        proxyPassword: proxyPass,
        cancelToken: cancelToken,
        onLiveMbps: (mbps) {
          onProgress?.call(ActiveSpeedTestPhase.uploading, downMbps, mbps);
        },
      );
      upMbps = ul.mbps;
      upBytes = ul.bytes;
      upError = ul.error;
    }

    final combinedError = <String>[
      if (downError != null && downError.isNotEmpty) '↓ $downError',
      if (upError != null && upError.isNotEmpty) '↑ $upError',
    ].join('; ');

    return ActiveTunnelSpeedResult(
      downloadMbps: downMbps,
      uploadMbps: upMbps,
      downloadedBytes: downBytes,
      uploadedBytes: upBytes,
      cancelled: cancelToken?.isCancelled ?? false,
      routeLabel: routeLabel,
      downloadError: downError,
      uploadError: upError,
      usedDownloadFallback: usedDownloadFallback,
      error: (downMbps == null && upMbps == null && combinedError.isNotEmpty)
          ? combinedError
          : null,
    );
  }

  /// Picks candidates sorted by lowest positive latency (capped by [maxNodes] if > 0).
  static List<ServerProfile> selectCandidates(
    List<ServerProfile> profiles, {
    required int maxNodes,
  }) {
    final sorted = List<ServerProfile>.from(profiles)
      ..sort((a, b) {
        final la = (a.latencyMs != null && a.latencyMs! > 0)
            ? a.latencyMs!
            : 999999;
        final lb = (b.latencyMs != null && b.latencyMs! > 0)
            ? b.latencyMs!
            : 999999;
        return la.compareTo(lb);
      });
    if (maxNodes > 0 && sorted.length > maxNodes) {
      return sorted.sublist(0, maxNodes);
    }
    return sorted;
  }

  static Future<Map<String, NodeSpeedResult>> runBatch({
    required List<ServerProfile> profiles,
    required AppSettings settings,
    required Map<VpnCoreType, String> installedBinaries,
    void Function(NodeSpeedResult result, int completed, int total)? onProgress,
    bool Function()? isCancelled,
  }) async {
    final candidates = selectCandidates(
      profiles,
      maxNodes: settings.speedTestMaxNodes,
    );
    final results = <String, NodeSpeedResult>{};
    if (candidates.isEmpty || !Platform.isWindows) return results;

    for (var i = 0; i < candidates.length; i++) {
      if (isCancelled?.call() ?? false) break;
      final prof = candidates[i];
      final res = await measureSingle(
        profile: prof,
        settings: settings,
        installedBinaries: installedBinaries,
      );
      results[prof.id] = res;
      onProgress?.call(res, i + 1, candidates.length);
    }
    return results;
  }

  static Future<NodeSpeedResult> measureSingle({
    required ServerProfile profile,
    required AppSettings settings,
    required Map<VpnCoreType, String> installedBinaries,
    Duration maxDownloadDuration = defaultMaxDownloadDuration,
    Duration maxUploadDuration = defaultMaxUploadDuration,
  }) async {
    final resolvedCore = CoreSelectionEngine.resolve(
      profile: profile,
      settings: settings.copyWith(connectionMode: ConnectionMode.manual),
      installedCores: installedBinaries.keys.toSet(),
    ).primaryCore;
    final binaryPath = installedBinaries[resolvedCore];
    if (binaryPath == null ||
        !File(binaryPath).existsSync() ||
        !Platform.isWindows ||
        profile.protocol == VpnProtocol.raw ||
        (resolvedCore != VpnCoreType.singBox &&
            resolvedCore != VpnCoreType.xray &&
            resolvedCore != VpnCoreType.mihomo)) {
      return NodeSpeedResult(profileId: profile.id);
    }

    final ports = await _allocateFreePortTriple();
    if (ports == null) return NodeSpeedResult(profileId: profile.id);
    final basePort = ports.basePort;
    final controlPort = ports.controlPort;

    final tempDir = await Directory.systemTemp.createTemp('tros_speedtest_');
    final runner = WindowsCoreRunner();
    try {
      final testSettings = settings.copyWith(
        connectionMode: ConnectionMode.manual,
        mixedPort: basePort,
        localProxyEnabled: true,
        requireLocalProxyAuth: false,
        lanSharingEnabled: false,
        allowLan: false,
        directPortEnabled: false,
        routingMode: RoutingMode.global,
        bypassLan: false,
        bypassRu: false,
        blockAds: false,
        resolveDestination: false,
        blockQuicMode: BlockQuicMode.never,
        siteSplitMode: SplitTunnelMode.disabled,
        splitTunnelMode: SplitTunnelMode.disabled,
        killSwitch: false,
        dnsMode: DnsMode.remote,
      );

      final CoreConfigBuilder builder = switch (resolvedCore) {
        VpnCoreType.xray => XrayConfigBuilder(
          versionText: await runner.queryVersion(coreType: resolvedCore, binaryPath: binaryPath),
        ),
        VpnCoreType.mihomo => const MihomoConfigBuilder(),
        _ => const SingBoxConfigBuilder(),
      };

      final built = builder.build(
        profile: profile,
        settings: testSettings,
        rules: const [],
        controlPort: controlPort,
      );

      final ext = resolvedCore == VpnCoreType.mihomo ? 'yaml' : 'json';
      final configPath = p.join(tempDir.path, 'speedtest.$ext');
      await File(configPath).writeAsString(built.configContent, flush: true);

      final paths = CoreRuntimePaths(
        coreType: resolvedCore,
        workingDir: tempDir,
        configFilePath: configPath,
        candidateConfigPath: configPath,
        controlPort: controlPort,
        binaryPath: binaryPath,
        memoryLimitEnabled: settings.memoryLimitEnabled,
      );

      await runner.start(paths: paths);
      final httpPort =
          resolvedCore == VpnCoreType.xray ? basePort + 1 : basePort;
      final ready = await _waitForLocalPort(httpPort, runner);
      if (!ready) return NodeSpeedResult(profileId: profile.id);

      final totalBytes = settings.speedTestSizeMb.clamp(1, 200) * 1024 * 1024;
      double? downMbps;
      double? upMbps;

      if (settings.speedTestDirection == SpeedTestDirection.download ||
          settings.speedTestDirection == SpeedTestDirection.both) {
        final dl = await _measureDownloadMultiStream(
          baseUri: Uri.parse(_downloadHost),
          appendBytesQuery: true,
          totalBytes: totalBytes,
          parallelStreams: defaultParallelStreams,
          maxDuration: maxDownloadDuration,
          proxyPort: httpPort,
        );
        downMbps = dl.mbps;
        if (downMbps == null) {
          for (final fbHost in _defaultFallbackDownloadHosts) {
            final fb = await _measureDownloadMultiStream(
              baseUri: Uri.parse(fbHost),
              appendBytesQuery: false,
              totalBytes: totalBytes,
              parallelStreams: defaultParallelStreams,
              maxDuration: maxDownloadDuration,
              proxyPort: httpPort,
            );
            if (fb.mbps != null) {
              downMbps = fb.mbps;
              break;
            }
          }
        }
      }

      if (settings.speedTestDirection == SpeedTestDirection.upload ||
          settings.speedTestDirection == SpeedTestDirection.both) {
        final ul = await _measureUploadMultiStream(
          uploadUri: Uri.parse(_uploadHost),
          totalBytes: totalBytes,
          parallelStreams: defaultParallelStreams,
          maxDuration: maxUploadDuration,
          proxyPort: httpPort,
        );
        upMbps = ul.mbps;
      }

      return NodeSpeedResult(
        profileId: profile.id,
        downloadMbps: downMbps,
        uploadMbps: upMbps,
      );
    } catch (_) {
      return NodeSpeedResult(profileId: profile.id);
    } finally {
      await runner.dispose();
      try {
        if (tempDir.existsSync()) {
          await tempDir.delete(recursive: true);
        }
      } catch (_) {}
    }
  }

  static HttpClient _buildHttpClient({
    required int maxConnectionsPerHost,
    int? proxyPort,
    String? proxyUsername,
    String? proxyPassword,
  }) {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 5)
      ..idleTimeout = const Duration(seconds: 10)
      ..maxConnectionsPerHost = maxConnectionsPerHost
      ..autoUncompress = false
      ..userAgent = _browserUserAgent;

    if (proxyPort != null) {
      client.findProxy = (_) => 'PROXY 127.0.0.1:$proxyPort';
      if (proxyUsername != null &&
          proxyUsername.isNotEmpty &&
          proxyPassword != null) {
        client.addProxyCredentials(
          '127.0.0.1',
          proxyPort,
          '',
          HttpClientBasicCredentials(proxyUsername, proxyPassword),
        );
      }
    } else {
      // Ignore the Windows system proxy so WinTUN captures traffic cleanly.
      client.findProxy = (_) => 'DIRECT';
    }
    return client;
  }

  static void _applySpeedTestHeaders(
    HttpClientRequest req,
    Uri targetUri, {
    bool isPost = false,
  }) {
    req.headers.set(HttpHeaders.userAgentHeader, _browserUserAgent);
    req.headers.set(HttpHeaders.acceptHeader, '*/*');
    req.headers.set(HttpHeaders.acceptEncodingHeader, 'identity');
    req.headers.set(HttpHeaders.cacheControlHeader, 'no-cache');
    req.headers.set(HttpHeaders.connectionHeader, 'keep-alive');
    if (targetUri.host.toLowerCase() == 'speed.cloudflare.com') {
      req.headers.set(HttpHeaders.refererHeader, _cloudflareReferer);
      if (isPost) {
        req.headers.set('Origin', _cloudflareOrigin);
      }
    }
  }

  static String _shortError(Object error) {
    final s = error.toString().replaceAll(RegExp(r'\s+'), ' ').trim();
    if (s.length <= 120) return s;
    return '${s.substring(0, 117)}...';
  }

  static Future<({double? mbps, int bytes, String? error})>
      _measureDownloadMultiStream({
    required Uri baseUri,
    required bool appendBytesQuery,
    required int totalBytes,
    required int parallelStreams,
    required Duration maxDuration,
    Duration? firstByteTimeout,
    int? proxyPort,
    String? proxyUsername,
    String? proxyPassword,
    SpeedTestCancelToken? cancelToken,
    void Function(double mbps)? onLiveMbps,
  }) async {
    final client = _buildHttpClient(
      maxConnectionsPerHost: parallelStreams + 2,
      proxyPort: proxyPort,
      proxyUsername: proxyUsername,
      proxyPassword: proxyPassword,
    );

    var stopped = false;
    var receivedBytes = 0;
    String? firstError;
    final sw = Stopwatch();

    void abortClient() {
      if (stopped) return;
      stopped = true;
      try {
        client.close(force: true);
      } catch (_) {}
    }

    cancelToken?.addListener(abortClient);
    final deadlineTimer = Timer(maxDuration, abortClient);
    Timer? firstByteTimer;
    if (firstByteTimeout != null && firstByteTimeout < maxDuration) {
      firstByteTimer = Timer(firstByteTimeout, () {
        if (!stopped && receivedBytes == 0) {
          firstError ??= 'timeout waiting for first byte';
          abortClient();
        }
      });
    }
    final progressTimer = onLiveMbps == null
        ? null
        : Timer.periodic(const Duration(milliseconds: 160), (_) {
            if (stopped || !sw.isRunning || receivedBytes <= 0) return;
            final us = sw.elapsedMicroseconds;
            if (us < 60000) return;
            onLiveMbps((receivedBytes * 8.0) / us);
          });

    final perChunkCap = math.min(
      maxSingleDownloadRequestBytes,
      math.max(256 * 1024, (totalBytes / parallelStreams).ceil()),
    );

    Future<void> runWorker(int idx) async {
      try {
        while (!stopped &&
            !(cancelToken?.isCancelled ?? false) &&
            receivedBytes < totalBytes) {
          final Uri uri;
          if (appendBytesQuery) {
            // Keep all parallel streams saturated right up to totalBytes
            // (avoiding single-stream tail drag); abortClient() halts all
            // streams the instant aggregate receivedBytes hits totalBytes.
            final chunkRequestBytes = math.min(
              perChunkCap,
              math.max(256 * 1024, totalBytes - receivedBytes),
            );
            uri = baseUri.replace(
              queryParameters: <String, String>{
                ...baseUri.queryParameters,
                'bytes': '$chunkRequestBytes',
              },
            );
          } else {
            uri = baseUri;
          }

          final req = await client.getUrl(uri);
          _applySpeedTestHeaders(req, uri, isPost: false);
          final resp = await req.close();
          if (resp.statusCode < 200 || resp.statusCode >= 300) {
            firstError ??= 'HTTP ${resp.statusCode}';
            await resp.drain<void>();
            return;
          }
          await for (final chunk in resp) {
            if (stopped || (cancelToken?.isCancelled ?? false)) break;
            if (!sw.isRunning) {
              sw.start();
              firstByteTimer?.cancel();
            }
            receivedBytes += chunk.length;
            if (receivedBytes >= totalBytes) {
              abortClient();
              break;
            }
          }
        }
      } catch (e) {
        if (!stopped && !(cancelToken?.isCancelled ?? false)) {
          firstError ??= _shortError(e);
        }
      }
    }

    try {
      await Future.wait(List.generate(parallelStreams, runWorker));
    } finally {
      firstByteTimer?.cancel();
      progressTimer?.cancel();
      deadlineTimer.cancel();
      cancelToken?.removeListener(abortClient);
      sw.stop();
      abortClient();
    }

    if (cancelToken?.isCancelled ?? false) {
      return (mbps: null, bytes: receivedBytes, error: null);
    }
    if (receivedBytes <= 0 || sw.elapsedMicroseconds <= 0) {
      return (mbps: null, bytes: 0, error: firstError ?? 'no download data');
    }
    final elapsedUs = math.max(sw.elapsedMicroseconds, 1000);
    final mbps = (receivedBytes * 8.0) / elapsedUs;
    onLiveMbps?.call(mbps);
    return (mbps: mbps, bytes: receivedBytes, error: null);
  }

  static Future<({double? mbps, int bytes, String? error})>
      _measureUploadMultiStream({
    required Uri uploadUri,
    required int totalBytes,
    required int parallelStreams,
    required Duration maxDuration,
    int? proxyPort,
    String? proxyUsername,
    String? proxyPassword,
    SpeedTestCancelToken? cancelToken,
    void Function(double mbps)? onLiveMbps,
  }) async {
    final client = _buildHttpClient(
      maxConnectionsPerHost: parallelStreams + 2,
      proxyPort: proxyPort,
      proxyUsername: proxyUsername,
      proxyPassword: proxyPassword,
    );
    final payloadBuf = _getUploadBuffer();

    var stopped = false;
    var confirmedBytes = 0;
    String? firstError;
    final sw = Stopwatch();

    void abortClient() {
      if (stopped) return;
      stopped = true;
      try {
        client.close(force: true);
      } catch (_) {}
    }

    cancelToken?.addListener(abortClient);
    final deadlineTimer = Timer(maxDuration, abortClient);
    final progressTimer = onLiveMbps == null
        ? null
        : Timer.periodic(const Duration(milliseconds: 160), (_) {
            if (stopped || !sw.isRunning || confirmedBytes <= 0) return;
            final us = sw.elapsedMicroseconds;
            if (us < 60000) return;
            onLiveMbps((confirmedBytes * 8.0) / us);
          });

    Future<bool> postChunk(int byteCount) async {
      final req = await client.postUrl(uploadUri);
      _applySpeedTestHeaders(req, uploadUri, isPost: true);
      req.headers.set(HttpHeaders.contentTypeHeader, 'application/octet-stream');
      req.contentLength = byteCount;
      req.add(Uint8List.sublistView(payloadBuf, 0, byteCount));
      final resp = await req.close();
      await resp.drain<void>();
      if (resp.statusCode < 200 || resp.statusCode >= 400) {
        firstError ??= 'HTTP ${resp.statusCode}';
        return false;
      }
      return true;
    }

    Future<void> runWorker(int idx) async {
      try {
        if (stopped || (cancelToken?.isCancelled ?? false)) return;
        // Tiny 1 KB warm-up opens the keep-alive TLS socket so initial
        // handshake latency does not distort upload throughput.
        final warmed = await postChunk(_warmupUploadBytes);
        if (!warmed || stopped || (cancelToken?.isCancelled ?? false)) return;

        var chunkSize = math.min(_initialUploadChunkBytes, totalBytes);
        while (!stopped &&
            !(cancelToken?.isCancelled ?? false) &&
            confirmedBytes < totalBytes) {
          final remaining = totalBytes - confirmedBytes;
          if (remaining <= 0) break;
          final toSend = math.min(chunkSize, remaining);

          if (!sw.isRunning) sw.start();
          final chunkSw = Stopwatch()..start();
          final ok = await postChunk(toSend);
          chunkSw.stop();
          if (!ok || stopped || (cancelToken?.isCancelled ?? false)) break;

          confirmedBytes += toSend;
          if (confirmedBytes >= totalBytes) {
            abortClient();
            break;
          }

          // Adapt chunk size upward on fast links to saturate 200+ Mbps pipes
          // while staying small on slow links so partial runs complete cleanly.
          if (chunkSw.elapsedMilliseconds < 150 &&
              chunkSize < _maxUploadChunkBytes) {
            chunkSize = math.min(chunkSize * 4, _maxUploadChunkBytes);
          } else if (chunkSw.elapsedMilliseconds < 400 &&
              chunkSize < _maxUploadChunkBytes) {
            chunkSize = math.min(chunkSize * 2, _maxUploadChunkBytes);
          }
        }
      } catch (e) {
        if (!stopped && !(cancelToken?.isCancelled ?? false)) {
          firstError ??= _shortError(e);
        }
      }
    }

    try {
      await Future.wait(List.generate(parallelStreams, runWorker));
    } finally {
      progressTimer?.cancel();
      deadlineTimer.cancel();
      cancelToken?.removeListener(abortClient);
      sw.stop();
      abortClient();
    }

    if (cancelToken?.isCancelled ?? false) {
      return (mbps: null, bytes: confirmedBytes, error: null);
    }
    if (confirmedBytes <= 0 || sw.elapsedMicroseconds <= 0) {
      return (mbps: null, bytes: 0, error: firstError ?? 'no upload data');
    }
    final elapsedUs = math.max(sw.elapsedMicroseconds, 1000);
    final mbps = (confirmedBytes * 8.0) / elapsedUs;
    onLiveMbps?.call(mbps);
    return (mbps: mbps, bytes: confirmedBytes, error: null);
  }

  static Future<bool> _waitForLocalPort(int port, CoreProcessRunner runner) async {
    for (var i = 0; i < 25; i++) {
      if (!runner.isRunning) return false;
      try {
        final s = await Socket.connect(
          InternetAddress.loopbackIPv4,
          port,
          timeout: const Duration(milliseconds: 150),
        );
        s.destroy();
        return true;
      } catch (_) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
    }
    return false;
  }

  static Future<({int basePort, int controlPort})?> _allocateFreePortTriple() async {
    for (var attempt = 0; attempt < 20; attempt++) {
      ServerSocket? s1;
      ServerSocket? s2;
      ServerSocket? s3;
      try {
        s1 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final p1 = s1.port;
        if (p1 >= 65534) {
          await s1.close();
          continue;
        }
        s2 = await ServerSocket.bind(InternetAddress.loopbackIPv4, p1 + 1);
        s3 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final ctrl = s3.port;
        await s3.close();
        await s2.close();
        await s1.close();
        if (ctrl == p1 || ctrl == p1 + 1) continue;
        return (basePort: p1, controlPort: ctrl);
      } catch (_) {
        await s3?.close();
        await s2?.close();
        await s1?.close();
      }
    }
    return null;
  }
}
