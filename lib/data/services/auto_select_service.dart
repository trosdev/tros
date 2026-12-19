import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../../domain/models/app_settings.dart';
import '../../domain/models/auto_select_config.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../engine/contracts/clash_api_auth.dart';
import 'real_delay_service.dart';

/// Direct loopback HTTP client for Clash API proxy control & delay probing
/// supported natively by both `sing-box` and `Mihomo`.
class ClashProxyApi {
  const ClashProxyApi._();

  static HttpClient _newClient(Duration timeout) {
    return HttpClient()
      ..connectionTimeout = timeout
      ..findProxy = (_) => 'DIRECT';
  }

  /// Measures real end-to-end URL-test latency through an already-running
  /// outbound [proxyTag] via `GET /proxies/<tag>/delay`.
  /// Returns latency in milliseconds (`> 0`), or `-1` on failure/timeout.
  static Future<int> measureProxyDelay({
    required int port,
    required String proxyTag,
    required String testUrl,
    String? secret,
    Duration timeout = const Duration(seconds: 4),
  }) async {
    final client = _newClient(timeout);
    try {
      final encodedTag = Uri.encodeComponent(proxyTag);
      final encodedUrl = Uri.encodeQueryComponent(testUrl);
      final uri = Uri.parse(
        'http://127.0.0.1:$port/proxies/$encodedTag/delay'
        '?url=$encodedUrl&timeout=${timeout.inMilliseconds}',
      );
      final req = await client.getUrl(uri).timeout(timeout);
      final bearer = ClashApiAuth.bearerHeader(secret);
      if (bearer != null) {
        req.headers.set(HttpHeaders.authorizationHeader, bearer);
      }
      final resp =
          await req.close().timeout(timeout + const Duration(milliseconds: 500));
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode == 200) {
        final decoded = jsonDecode(body);
        if (decoded is Map<String, dynamic>) {
          final delay = (decoded['delay'] as num?)?.toInt() ?? -1;
          return delay > 0 ? delay : -1;
        }
      }
      return -1;
    } catch (_) {
      return -1;
    } finally {
      client.close(force: true);
    }
  }

  /// Switches the active member of Clash API selector [groupName] to
  /// [proxyName] in ~1ms without restarting the core or dropping TUN.
  static Future<bool> selectProxy({
    required int port,
    required String groupName,
    required String proxyName,
    String? secret,
    Duration timeout = const Duration(seconds: 2),
  }) async {
    final client = _newClient(timeout);
    try {
      final encodedGroup = Uri.encodeComponent(groupName);
      final uri = Uri.parse('http://127.0.0.1:$port/proxies/$encodedGroup');
      final req = await client.putUrl(uri).timeout(timeout);
      final bearer = ClashApiAuth.bearerHeader(secret);
      if (bearer != null) {
        req.headers.set(HttpHeaders.authorizationHeader, bearer);
      }
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode({'name': proxyName}));
      final resp = await req.close().timeout(timeout);
      await resp.drain<void>();
      return resp.statusCode >= 200 && resp.statusCode < 300;
    } catch (_) {
      return false;
    } finally {
      client.close(force: true);
    }
  }

  /// Queries the currently selected member name of selector [groupName].
  static Future<String?> getSelectedProxy({
    required int port,
    required String groupName,
    String? secret,
    Duration timeout = const Duration(seconds: 2),
  }) async {
    final client = _newClient(timeout);
    try {
      final encodedGroup = Uri.encodeComponent(groupName);
      final uri = Uri.parse('http://127.0.0.1:$port/proxies/$encodedGroup');
      final req = await client.getUrl(uri).timeout(timeout);
      final bearer = ClashApiAuth.bearerHeader(secret);
      if (bearer != null) {
        req.headers.set(HttpHeaders.authorizationHeader, bearer);
      }
      final resp = await req.close().timeout(timeout);
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode == 200) {
        final decoded = jsonDecode(body);
        if (decoded is Map<String, dynamic>) {
          return decoded['now'] as String?;
        }
      }
      return null;
    } catch (_) {
      return null;
    } finally {
      client.close(force: true);
    }
  }
}

/// Live probing orchestrator supporting single-probe latency checks and
/// multi-probe jitter measurements (for Gaming & Streaming goals).
class AutoSelectService {
  const AutoSelectService._();

  static String _resolveTestUrl(AppSettings settings) {
    final custom = settings.connectionTestUrl.trim();
    return custom.isNotEmpty ? custom : AppSettings.defaultConnectionTestUrl;
  }

  /// Probes one node [probeCount] consecutive times through the running core's
  /// Clash API and aggregates latency, jitter, and packet-loss percentage.
  static Future<NodeHealthMetrics> probeSingleLive({
    required int controlPort,
    String? clashApiSecret,
    required String profileId,
    required String proxyTag,
    required String testUrl,
    required int probeCount,
    Duration timeout = const Duration(seconds: 4),
    Duration interProbeDelay = const Duration(milliseconds: 90),
    Future<int> Function(String tag)? probeOverride,
  }) async {
    final count = probeCount.clamp(1, 5);
    final samples = <int>[];
    var consecutiveFails = 0;

    for (var i = 0; i < count; i++) {
      if (i > 0 && interProbeDelay > Duration.zero) {
        await Future<void>.delayed(interProbeDelay);
      }
      final ms = probeOverride != null
          ? await probeOverride(proxyTag)
          : await ClashProxyApi.measureProxyDelay(
              port: controlPort,
              proxyTag: proxyTag,
              testUrl: testUrl,
              secret: clashApiSecret,
              timeout: timeout,
            );
      samples.add(ms);
      if (ms <= 0) {
        consecutiveFails++;
        // Fail fast on dead servers when doing multi-probe jitter checks
        // instead of stalling for 4 consecutive timeouts.
        if (count > 1 && consecutiveFails >= 2 && samples.every((s) => s <= 0)) {
          break;
        }
      } else {
        consecutiveFails = 0;
      }
    }

    return NodeHealthMetrics.fromProbeSamples(profileId, samples);
  }

  /// Probes all relevant candidates in [pool] through the live Clash API.
  ///
  /// Optimizations:
  /// - `Most stable` (non-initial round): checks the currently active node
  ///   first; if healthy, skips probing the rest of the pool to save bandwidth.
  /// - `First working`: probes in strict list-order chunks of 3 and stops as
  ///   soon as the earliest working server is confirmed.
  /// - `Gaming` / `Streaming`: runs 3–4 consecutive probes per node to measure
  ///   real ping jitter.
  static Future<Map<String, NodeHealthMetrics>> probePoolLive({
    required AutoSelectPool pool,
    required int controlPort,
    String? clashApiSecret,
    required AppSettings settings,
    required String? currentProfileId,
    required bool isInitialRound,
    Duration timeout = const Duration(seconds: 4),
    Duration interProbeDelay = const Duration(milliseconds: 90),
    Future<int> Function(String tag)? probeOverride,
  }) async {
    final testUrl = _resolveTestUrl(settings);
    final goal = pool.effectiveGoal;
    final results = <String, NodeHealthMetrics>{};

    // Fast path for Most Stable on periodic checks: keep current node if healthy.
    if (goal == AutoSelectGoal.mostStable &&
        !isInitialRound &&
        currentProfileId != null) {
      final curTag = pool.tagForProfileId(currentProfileId);
      if (curTag != null) {
        var curM = await probeSingleLive(
          controlPort: controlPort,
          clashApiSecret: clashApiSecret,
          profileId: currentProfileId,
          proxyTag: curTag,
          testUrl: testUrl,
          probeCount: 1,
          timeout: timeout,
          interProbeDelay: interProbeDelay,
          probeOverride: probeOverride,
        );
        if (!curM.isAlive) {
          // Confirm real drop with one quick retry before failing over.
          await Future<void>.delayed(const Duration(milliseconds: 450));
          curM = await probeSingleLive(
            controlPort: controlPort,
            clashApiSecret: clashApiSecret,
            profileId: currentProfileId,
            proxyTag: curTag,
            testUrl: testUrl,
            probeCount: 1,
            timeout: timeout,
            interProbeDelay: interProbeDelay,
            probeOverride: probeOverride,
          );
        }
        results[currentProfileId] = curM;
        if (curM.isAlive) {
          return results;
        }
      }
    }

    // Fast path for First Working: probe sequentially in chunks of 3.
    if (goal == AutoSelectGoal.firstWorking) {
      const chunkSize = 3;
      for (var start = 0; start < pool.candidates.length; start += chunkSize) {
        final end = (start + chunkSize).clamp(0, pool.candidates.length);
        final chunkIndices = List.generate(end - start, (k) => start + k);
        await Future.wait(
          chunkIndices.map((idx) async {
            final cand = pool.candidates[idx];
            final tag = AutoSelectPool.nodeTagForIndex(idx);
            results[cand.id] = await probeSingleLive(
              controlPort: controlPort,
              clashApiSecret: clashApiSecret,
              profileId: cand.id,
              proxyTag: tag,
              testUrl: testUrl,
              probeCount: 1,
              timeout: timeout,
              interProbeDelay: interProbeDelay,
              probeOverride: probeOverride,
            );
          }),
        );
        // Stop probing lower-priority nodes once an earlier one is alive.
        var foundAlive = false;
        for (final idx in chunkIndices) {
          if (results[pool.candidates[idx].id]?.isAlive == true) {
            foundAlive = true;
            break;
          }
        }
        if (foundAlive) return results;
      }
      return results;
    }

    // Full pool probe (Fastest, Spread, Gaming, Streaming, or initial Most Stable).
    final maxConcurrent = goal.measuresJitter ? 4 : 6;
    var cursor = 0;
    Future<void> worker() async {
      while (true) {
        final idx = cursor++;
        if (idx >= pool.candidates.length) return;
        final cand = pool.candidates[idx];
        if (results.containsKey(cand.id)) continue;
        final tag = AutoSelectPool.nodeTagForIndex(idx);
        results[cand.id] = await probeSingleLive(
          controlPort: controlPort,
          clashApiSecret: clashApiSecret,
          profileId: cand.id,
          proxyTag: tag,
          testUrl: testUrl,
          probeCount: goal.probeCount,
          timeout: timeout,
          interProbeDelay: interProbeDelay,
          probeOverride: probeOverride,
        );
      }
    }

    await Future.wait(List.generate(maxConcurrent, (_) => worker()));
    return results;
  }

  /// Fallback batch prober for cores without Clash API (e.g. forced Xray-core).
  static Future<Map<String, NodeHealthMetrics>> probePoolOffline({
    required AutoSelectPool pool,
    required AppSettings settings,
    required Map<VpnCoreType, String> installedBinaries,
    ActiveVpnProbeContext? activeContext,
    bool bypassActiveTun = false,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final rounds = pool.effectiveGoal.probeCount.clamp(1, 3);
    final samplesById = <String, List<int>>{
      for (final c in pool.candidates) c.id: <int>[],
    };

    for (var r = 0; r < rounds; r++) {
      if (r > 0) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
      final batch = await RealDelayService.measureBatch(
        profiles: pool.candidates,
        settings: settings,
        installedBinaries: installedBinaries,
        activeContext: activeContext,
        bypassActiveTun: bypassActiveTun,
        timeout: timeout,
      );
      for (final c in pool.candidates) {
        samplesById[c.id]!.add(batch[c.id] ?? -1);
      }
    }

    return {
      for (final entry in samplesById.entries)
        entry.key: NodeHealthMetrics.fromProbeSamples(entry.key, entry.value),
    };
  }
}
