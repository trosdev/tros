import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import '../../domain/models/app_settings.dart';
import '../../domain/models/core_selection_engine.dart';
import '../../domain/models/dns_config.dart';
import '../../domain/models/inbounds_config.dart';
import '../../domain/models/routing_rule.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/models/vpn_protocol.dart';
import '../../engine/builders/mihomo_config_builder.dart';
import '../../engine/builders/singbox_config_builder.dart';
import '../../engine/builders/xray_config_builder.dart';
import '../../engine/contracts/clash_api_auth.dart';
import '../../engine/contracts/core_adapter.dart';
import '../../engine/platform/windows/windows_core_runner.dart';
import 'latency_service.dart';

/// How a URL-test measurement was executed (logged verbatim in `URL-TEST`).
enum DelayMeasureMethod {
  activeProxy('active proxy'),
  activeClashApi('active proxy / clash_api'),
  activeTunnelDirect('active proxy / tun'),
  coldCore('cold core'),
  tcpFallback('tcp fallback');

  const DelayMeasureMethod(this.logLabel);

  final String logLabel;
}

/// Snapshot of the active routing engine's live ports and Clash API tags
/// so URL-test can measure the active node (and live pool siblings) directly
/// without spawning temporary binaries, and route probes for other nodes outside TUN.
class ActiveVpnProbeContext {
  const ActiveVpnProbeContext({
    required this.activeProfileId,
    required this.activeCore,
    required this.activeMode,
    this.isRawProfile = false,
    this.isDefaultDirect = false,
    this.clashControlPort,
    this.clashApiSecret,
    this.activeClashProxyTag,
    this.poolTagByProfileId = const {},
    this.socksProxyPort,
    this.httpProxyPort,
    this.proxyUsername,
    this.proxyPassword,
  });

  final String activeProfileId;
  final VpnCoreType activeCore;
  final ConnectionMode activeMode;
  final bool isRawProfile;
  final bool isDefaultDirect;
  final int? clashControlPort;
  final String? clashApiSecret;
  final String? activeClashProxyTag;
  final Map<String, String> poolTagByProfileId;
  final int? socksProxyPort;
  final int? httpProxyPort;
  final String? proxyUsername;
  final String? proxyPassword;

  bool get isTunActive =>
      activeMode == ConnectionMode.tun || activeCore == VpnCoreType.amneziaWg;

  String? poolTagForProfile(String profileId) => poolTagByProfileId[profileId];
}

class DelayTestResult {
  const DelayTestResult({
    required this.latencyMs,
    required this.isRealProxyTest,
    this.testedCore,
    this.method = DelayMeasureMethod.coldCore,
    this.req1Ms,
    this.req2Ms,
    this.reusedKeepAlive,
    this.errorDetail,
  });

  final int latencyMs;
  final bool isRealProxyTest;
  final VpnCoreType? testedCore;
  final DelayMeasureMethod method;
  final int? req1Ms;
  final int? req2Ms;
  final bool? reusedKeepAlive;
  final String? errorDetail;

  String get methodLabel => method.logLabel;

  /// Compact diagnostic summary of Unified Delay keep-alive timings for logs,
  /// e.g. `req1=82ms, req2=28ms, keepAlive=true`.
  String get timingLogDetail {
    if (req1Ms != null) {
      final r2 = req2Ms != null ? '${req2Ms}ms' : '—';
      final ka = reusedKeepAlive == true ? 'true' : 'false';
      return 'req1=${req1Ms}ms, req2=$r2, keepAlive=$ka';
    }
    if (method == DelayMeasureMethod.activeClashApi &&
        testedCore == VpnCoreType.mihomo) {
      return 'unified-delay';
    }
    return '';
  }
}

/// High-speed real end-to-end URL-test (`generate_204`) latency service.
///
/// Key properties:
/// - **Active tunnel fast-path:** when connected and probing the active
///   node (or any node inside a live `sing-box`/`Mihomo` Clash API pool),
///   measures directly through the already-running SOCKS5/HTTP proxy or
///   Clash API without spawning temporary binaries.
/// - **Realistic warm RTT (unified-delay style):** runs a lightweight HTTP 204
///   warm-up request followed by a timed 2nd request over the same keep-alive
///   tunnel stream (excluding process startup & cold handshake inflation).
/// - **Zero TUN double-hop:** when probing inactive nodes while TUN is active,
///   binds temporary cores' outermost proxy outbounds to the physical NIC so
///   probes never loop back into the active TUN adapter.
class RealDelayService {
  const RealDelayService._();

  static String _resolveTestUrl(AppSettings settings) {
    final custom = settings.connectionTestUrl.trim();
    return custom.isNotEmpty ? custom : AppSettings.defaultConnectionTestUrl;
  }

  /// Measures a full list of profiles with minimal process spawns.
  static Future<Map<String, int>> measureBatch({
    required List<ServerProfile> profiles,
    required AppSettings settings,
    required Map<VpnCoreType, String> installedBinaries,
    ActiveVpnProbeContext? activeContext,
    bool bypassActiveTun = false,
    String? bypassInterfaceOverride,
    void Function(String profileId, int latencyMs)? onProgress,
    void Function(String profileId, DelayTestResult result)? onDetail,
    void Function(String profileId, String reason)? onError,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final results = <String, int>{};
    if (profiles.isEmpty) return results;

    void report(String id, int ms, {DelayTestResult? detail}) {
      results[id] = ms;
      onProgress?.call(id, ms);
      if (detail != null) onDetail?.call(id, detail);
    }

    final effectiveBypassTun =
        bypassActiveTun || (activeContext?.isTunActive ?? false);
    final physIface = effectiveBypassTun
        ? (bypassInterfaceOverride ??
            await InboundsHelper.detectPrimaryPhysicalInterface())
        : null;

    final sbBin = installedBinaries[VpnCoreType.singBox];
    final xrayBin = installedBinaries[VpnCoreType.xray];
    final mihomoBin = installedBinaries[VpnCoreType.mihomo];
    final hasSb =
        Platform.isWindows && sbBin != null && File(sbBin).existsSync();
    final hasXray =
        Platform.isWindows && xrayBin != null && File(xrayBin).existsSync();
    final hasMihomo =
        Platform.isWindows && mihomoBin != null && File(mihomoBin).existsSync();

    final activeFastPath = <ServerProfile>[];
    final singBoxBatch = <ServerProfile>[];
    final mihomoBatch = <ServerProfile>[];
    final individual = <ServerProfile>[];

    for (final prof in profiles) {
      final isActiveNode = activeContext != null &&
          (prof.id == activeContext.activeProfileId ||
              (activeContext.clashControlPort != null &&
                  activeContext.poolTagForProfile(prof.id) != null));
      if (isActiveNode) {
        activeFastPath.add(prof);
        continue;
      }
      if (prof.protocol == VpnProtocol.raw) {
        individual.add(prof);
        continue;
      }
      final resolved = CoreSelectionEngine.resolve(
        profile: prof,
        settings: settings.copyWith(connectionMode: ConnectionMode.manual),
        installedCores: installedBinaries.keys.toSet(),
      ).primaryCore;
      if (resolved == VpnCoreType.mihomo && hasMihomo) {
        mihomoBatch.add(prof);
      } else if (resolved == VpnCoreType.xray && hasXray) {
        individual.add(prof);
      } else if (hasSb &&
          CoreCapabilities.check(
            core: VpnCoreType.singBox,
            protocol: prof.protocol,
            transport: prof.transport,
            security: prof.security,
          ).supported) {
        singBoxBatch.add(prof);
      } else {
        individual.add(prof);
      }
    }

    final tasks = <Future<void>>[];

    if (activeFastPath.isNotEmpty) {
      tasks.add(() async {
        for (final prof in activeFastPath) {
          final r = await measure(
            profile: prof,
            settings: settings,
            installedBinaries: installedBinaries,
            activeContext: activeContext,
            bypassActiveTun: effectiveBypassTun,
            bypassInterfaceOverride: physIface,
            timeout: timeout,
          );
          report(prof.id, r.latencyMs, detail: r);
          if (r.latencyMs <= 0 &&
              r.errorDetail != null &&
              r.errorDetail!.isNotEmpty) {
            onError?.call(prof.id, r.errorDetail!);
          }
        }
      }());
    }

    if (singBoxBatch.isNotEmpty && hasSb) {
      tasks.add(
        _runSingBoxBatch(
          profiles: singBoxBatch,
          settings: settings,
          binaryPath: sbBin,
          bindInterface: physIface,
          timeout: timeout,
          onResult: (id, ms) => report(
            id,
            ms,
            detail: DelayTestResult(
              latencyMs: ms,
              isRealProxyTest: true,
              testedCore: VpnCoreType.singBox,
              method: DelayMeasureMethod.coldCore,
            ),
          ),
          onError: onError,
        ),
      );
    }

    if (mihomoBatch.isNotEmpty && hasMihomo) {
      tasks.add(
        _runMihomoBatch(
          profiles: mihomoBatch,
          settings: settings,
          binaryPath: mihomoBin,
          bindInterface: physIface,
          timeout: timeout,
          onResult: (id, ms) => report(
            id,
            ms,
            detail: DelayTestResult(
              latencyMs: ms,
              isRealProxyTest: true,
              testedCore: VpnCoreType.mihomo,
              method: DelayMeasureMethod.coldCore,
            ),
          ),
          onError: onError,
        ),
      );
    }

    if (individual.isNotEmpty) {
      tasks.add(() async {
        const maxConcurrent = 3;
        var cursor = 0;
        Future<void> worker() async {
          while (true) {
            final idx = cursor++;
            if (idx >= individual.length) return;
            final item = individual[idx];
            final r = await measure(
              profile: item,
              settings: settings,
              installedBinaries: installedBinaries,
              bypassActiveTun: effectiveBypassTun,
              bypassInterfaceOverride: physIface,
              timeout: timeout,
            );
            report(item.id, r.latencyMs, detail: r);
            if (r.latencyMs <= 0 &&
                r.errorDetail != null &&
                r.errorDetail!.isNotEmpty) {
              onError?.call(item.id, r.errorDetail!);
            }
          }
        }

        await Future.wait(List.generate(maxConcurrent, (_) => worker()));
      }());
    }

    await Future.wait(tasks);
    return results;
  }

  static Future<void> _runSingBoxBatch({
    required List<ServerProfile> profiles,
    required AppSettings settings,
    required String binaryPath,
    String? bindInterface,
    required Duration timeout,
    required void Function(String profileId, int latencyMs) onResult,
    void Function(String profileId, String reason)? onError,
  }) async {
    final controlPort = await _allocateSingleFreePort();
    if (controlPort == null) {
      for (final prof in profiles) {
        onResult(prof.id, -1);
        onError?.call(prof.id, 'Не удалось выделить локальный порт для SING-BOX.');
      }
      return;
    }

    final endpoints = <Map<String, dynamic>>[];
    final outbounds = <Map<String, dynamic>>[];
    final tagToProfile = <String, ServerProfile>{};
    final warnings = <String>[];

    for (var i = 0; i < profiles.length; i++) {
      final prof = profiles[i];
      final tag = 'n_$i';
      try {
        String? effectiveDetour;
        final embedded = prof.detourChainProfiles;
        for (var j = embedded.length - 1; j >= 0; j--) {
          final hopTag = '${tag}_d_$j';
          final sub = embedded[j];
          final hopBindIf = effectiveDetour == null ? bindInterface : null;
          if (sub.protocol == VpnProtocol.wireguard) {
            endpoints.add(
              SingBoxConfigBuilder.buildWireGuardEndpoint(
                sub,
                tag: hopTag,
                detour: effectiveDetour,
                bindInterface: hopBindIf,
              ),
            );
          } else {
            outbounds.add(
              SingBoxConfigBuilder.buildProxyOutbound(
                sub,
                settings,
                warnings,
                tag: hopTag,
                detour: effectiveDetour,
                bindInterface: hopBindIf,
              ),
            );
          }
          effectiveDetour = hopTag;
        }
        final mainBindIf = effectiveDetour == null ? bindInterface : null;
        if (prof.protocol == VpnProtocol.wireguard) {
          endpoints.add(
            SingBoxConfigBuilder.buildWireGuardEndpoint(
              prof,
              tag: tag,
              detour: effectiveDetour,
              bindInterface: mainBindIf,
            ),
          );
        } else {
          outbounds.add(
            SingBoxConfigBuilder.buildProxyOutbound(
              prof,
              settings,
              warnings,
              tag: tag,
              detour: effectiveDetour,
              bindInterface: mainBindIf,
            ),
          );
        }
        tagToProfile[tag] = prof;
      } catch (e) {
        onResult(prof.id, -1);
        onError?.call(prof.id, 'Ошибка сборки конфига SING-BOX: $e');
      }
    }

    if (tagToProfile.isEmpty) return;

    final allTags = tagToProfile.keys.toList();
    outbounds.add({
      'type': 'selector',
      'tag': 'select',
      'outbounds': allTags,
    });
    outbounds.add({'type': 'direct', 'tag': 'direct'});

    final directParsed = DnsConfigCatalog.parse(settings.directDns);
    final needsBootstrap = directParsed?.needsBootstrapResolver ?? false;
    final outboundResolver =
        SingBoxSharedBuilder.outboundDomainResolver(settings);

    final batchSecret = ClashApiAuth.generateSecret();
    final config = <String, dynamic>{
      'log': {'level': 'error'},
      'certificate': {'store': settings.trustedCertStore.id},
      'dns': {
        'servers': [
          SingBoxSharedBuilder.parseTypedDnsServer(
            tag: 'dns_direct',
            address: settings.directDns.isEmpty
                ? DnsConfigCatalog.defaultDirectDns
                : settings.directDns,
            domainResolver: needsBootstrap ? 'dns_bootstrap' : null,
          ),
          if (needsBootstrap)
            {
              'tag': 'dns_bootstrap',
              'type': 'local',
            },
        ],
        'final': 'dns_direct',
      },
      if (endpoints.isNotEmpty) 'endpoints': endpoints,
      'inbounds': const <Map<String, dynamic>>[],
      'outbounds': outbounds,
      'route': {
        'final': 'direct',
        'default_domain_resolver': outboundResolver,
      },
      'experimental': {
        'clash_api': {
          'external_controller': '127.0.0.1:$controlPort',
          'secret': batchSecret,
          'access_control_allow_origin': const ['http://127.0.0.1'],
          'access_control_allow_private_network': false,
        },
      },
    };

    await _runClashApiBatchProcess(
      coreType: VpnCoreType.singBox,
      binaryPath: binaryPath,
      configFileName: 'batch_urltest.json',
      configContent: jsonEncode(config),
      controlPort: controlPort,
      clashApiSecret: batchSecret,
      tagToProfile: tagToProfile,
      testUrl: _resolveTestUrl(settings),
      memoryLimitEnabled: settings.memoryLimitEnabled,
      timeout: timeout,
      onResult: onResult,
      onError: onError,
    );
  }

  static Future<void> _runMihomoBatch({
    required List<ServerProfile> profiles,
    required AppSettings settings,
    required String binaryPath,
    String? bindInterface,
    required Duration timeout,
    required void Function(String profileId, int latencyMs) onResult,
    void Function(String profileId, String reason)? onError,
  }) async {
    final controlPort = await _allocateSingleFreePort();
    if (controlPort == null) {
      for (final prof in profiles) {
        onResult(prof.id, -1);
        onError?.call(prof.id, 'Не удалось выделить локальный порт для MIHOMO.');
      }
      return;
    }

    final tagToProfile = <String, ServerProfile>{};
    final proxiesBuf = StringBuffer();
    final warnings = <String>[];

    for (var i = 0; i < profiles.length; i++) {
      final prof = profiles[i];
      final tag = 'n_$i';
      try {
        final itemBuf = StringBuffer();
        MihomoConfigBuilder.writeProxyEntry(
          itemBuf,
          prof,
          settings,
          warnings,
          name: tag,
          bindInterface: bindInterface,
        );
        proxiesBuf.write(itemBuf.toString());
        tagToProfile[tag] = prof;
      } catch (e) {
        onResult(prof.id, -1);
        onError?.call(prof.id, 'Ошибка сборки конфига MIHOMO: $e');
      }
    }

    if (tagToProfile.isEmpty) return;

    final batchSecret = ClashApiAuth.generateSecret();
    final buf = StringBuffer()
      ..writeln('mode: rule')
      ..writeln('log-level: error')
      ..writeln('external-controller: 127.0.0.1:$controlPort')
      ..writeln('secret: ${MihomoConfigBuilder.yamlStr(batchSecret)}')
      ..writeln('external-controller-cors:')
      ..writeln('  allow-private-network: false')
      ..writeln('  allow-origins: []')
      ..writeln('find-process-mode: off')
      ..writeln('unified-delay: true')
      ..writeln('proxies:')
      ..write(proxiesBuf.toString())
      ..writeln('rules:')
      ..writeln('  - MATCH,DIRECT');

    await _runClashApiBatchProcess(
      coreType: VpnCoreType.mihomo,
      binaryPath: binaryPath,
      configFileName: 'batch_urltest.yaml',
      configContent: buf.toString(),
      controlPort: controlPort,
      clashApiSecret: batchSecret,
      tagToProfile: tagToProfile,
      testUrl: _resolveTestUrl(settings),
      memoryLimitEnabled: settings.memoryLimitEnabled,
      timeout: timeout,
      onResult: onResult,
      onError: onError,
    );
  }

  static Future<void> _runClashApiBatchProcess({
    required VpnCoreType coreType,
    required String binaryPath,
    required String configFileName,
    required String configContent,
    required int controlPort,
    String? clashApiSecret,
    required Map<String, ServerProfile> tagToProfile,
    required String testUrl,
    required bool memoryLimitEnabled,
    required Duration timeout,
    required void Function(String profileId, int latencyMs) onResult,
    void Function(String profileId, String reason)? onError,
  }) async {
    final tempDir = await Directory.systemTemp.createTemp('tros_batch_delay_');
    final runner = WindowsCoreRunner();
    final logLines = <String>[];
    int? earlyExitCode;
    final outSub = runner.stdoutLines.listen((line) => _recordLog(logLines, line));
    final errSub = runner.stderrLines.listen((line) => _recordLog(logLines, line));
    final exitSub = runner.exitCodes.listen((code) => earlyExitCode ??= code);
    final client = HttpClient()
      ..connectionTimeout = timeout
      ..findProxy = (_) => 'DIRECT';
    try {
      final configPath = p.join(tempDir.path, configFileName);
      await File(configPath).writeAsString(configContent, flush: true);

      final paths = CoreRuntimePaths(
        coreType: coreType,
        workingDir: tempDir,
        configFilePath: configPath,
        candidateConfigPath: configPath,
        controlPort: controlPort,
        binaryPath: binaryPath,
        memoryLimitEnabled: memoryLimitEnabled,
      );

      await runner.start(paths: paths);
      final ready = await _waitForLocalPort(controlPort, runner);
      if (!ready) {
        await Future<void>.delayed(const Duration(milliseconds: 80));
        final hint = _pickDiagnosticLine(logLines);
        final exitSuffix = earlyExitCode != null ? ' (exit=$earlyExitCode)' : '';
        final reason =
            '${coreType.badge} не открыл Clash API :$controlPort$exitSuffix'
            '${hint != null ? ': $hint' : ''}';
        for (final prof in tagToProfile.values) {
          onResult(prof.id, -1);
          onError?.call(prof.id, reason);
        }
        return;
      }

      // Query up to 8 proxies concurrently through the single Clash API server!
      final entries = tagToProfile.entries.toList();
      final timeoutMs = timeout.inMilliseconds;
      final encodedUrl = Uri.encodeQueryComponent(testUrl);
      const maxConcurrent = 8;
      var cursor = 0;

      Future<void> worker() async {
        while (true) {
          final idx = cursor++;
          if (idx >= entries.length) return;
          final entry = entries[idx];
          // Mihomo already has `unified-delay: true`; for sing-box do a warm-up
          // follow-up probe when the first probe succeeds quickly.
          final probe = coreType == VpnCoreType.singBox
              ? await _queryClashProxyDelayWithWarmup(
                  client: client,
                  controlPort: controlPort,
                  clashApiSecret: clashApiSecret,
                  tag: entry.key,
                  encodedUrl: encodedUrl,
                  timeoutMs: timeoutMs,
                  timeout: timeout + const Duration(seconds: 1),
                )
              : await _queryClashProxyDelay(
                  client: client,
                  controlPort: controlPort,
                  clashApiSecret: clashApiSecret,
                  tag: entry.key,
                  encodedUrl: encodedUrl,
                  timeoutMs: timeoutMs,
                  timeout: timeout + const Duration(seconds: 1),
                );
          onResult(entry.value.id, probe.delay);
          if (probe.delay <= 0 && probe.error != null) {
            onError?.call(entry.value.id, '${coreType.badge}: ${probe.error}');
          }
        }
      }

      await Future.wait(List.generate(maxConcurrent, (_) => worker()));
    } catch (e) {
      final hint = _pickDiagnosticLine(logLines);
      final reason = '${coreType.badge}: $e${hint != null ? ' ($hint)' : ''}';
      for (final prof in tagToProfile.values) {
        onResult(prof.id, -1);
        onError?.call(prof.id, reason);
      }
    } finally {
      client.close(force: true);
      await outSub.cancel();
      await errSub.cancel();
      await exitSub.cancel();
      await runner.dispose();
      try {
        if (tempDir.existsSync()) {
          await tempDir.delete(recursive: true);
        }
      } catch (_) {}
    }
  }

  static Future<({int delay, String? error})> _queryClashProxyDelayWithWarmup({
    required HttpClient client,
    required int controlPort,
    String? clashApiSecret,
    required String tag,
    required String encodedUrl,
    required int timeoutMs,
    required Duration timeout,
  }) async {
    final first = await _queryClashProxyDelay(
      client: client,
      controlPort: controlPort,
      clashApiSecret: clashApiSecret,
      tag: tag,
      encodedUrl: encodedUrl,
      timeoutMs: timeoutMs,
      timeout: timeout,
    );
    if (first.delay <= 0 || first.delay > 1500) return first;
    final second = await _queryClashProxyDelay(
      client: client,
      controlPort: controlPort,
      clashApiSecret: clashApiSecret,
      tag: tag,
      encodedUrl: encodedUrl,
      timeoutMs: timeoutMs,
      timeout: timeout,
    );
    if (second.delay > 0) {
      final best = second.delay < first.delay ? second.delay : first.delay;
      return (delay: best, error: null);
    }
    return first;
  }

  static Future<({int delay, String? error})> _queryClashProxyDelay({
    required HttpClient client,
    required int controlPort,
    String? clashApiSecret,
    required String tag,
    required String encodedUrl,
    required int timeoutMs,
    required Duration timeout,
  }) async {
    try {
      final uri = Uri.parse(
        'http://127.0.0.1:$controlPort/proxies/${Uri.encodeComponent(tag)}/delay?timeout=$timeoutMs&url=$encodedUrl',
      );
      final req = await client.getUrl(uri).timeout(timeout);
      final bearer = ClashApiAuth.bearerHeader(clashApiSecret);
      if (bearer != null) {
        req.headers.set(HttpHeaders.authorizationHeader, bearer);
      }
      final resp = await req.close().timeout(timeout);
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode != 200) {
        String detail = 'HTTP ${resp.statusCode}';
        try {
          final errMap = jsonDecode(body);
          if (errMap is Map && errMap['message'] != null) {
            detail = errMap['message'].toString();
          }
        } catch (_) {}
        return (delay: -1, error: detail);
      }
      final map = jsonDecode(body) as Map<String, dynamic>;
      final delay = (map['delay'] as num?)?.toInt() ?? -1;
      if (delay > 0) return (delay: delay, error: null);
      return (delay: -1, error: 'пустой ответ delay=$delay');
    } on TimeoutException {
      return (delay: -1, error: 'таймаут ${timeoutMs}ms');
    } catch (e) {
      return (delay: -1, error: _formatException(e));
    }
  }

  /// Single-profile real URL-test:
  /// 1. If connected and [profile] is the active node (or in a live
  ///    Clash API pool), probes directly through the already-running core
  ///    without spawning temporary binaries.
  /// 2. Otherwise spawns a single ephemeral core (binding its outermost proxy
  ///    outbound to the physical NIC when TUN is active) and measures warm
  ///    2nd-request RTT over a keep-alive HTTP 204 connection.
  static Future<DelayTestResult> measure({
    required ServerProfile profile,
    required AppSettings settings,
    required Map<VpnCoreType, String> installedBinaries,
    ActiveVpnProbeContext? activeContext,
    bool bypassActiveTun = false,
    String? bypassInterfaceOverride,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final testUrl = _resolveTestUrl(settings);

    // 1. Active tunnel fast-path: zero temporary binary spawns!
    if (activeContext != null) {
      if (profile.id == activeContext.activeProfileId) {
        final activeResult = await _measureThroughActiveVpn(
          ctx: activeContext,
          testUrl: testUrl,
          timeout: timeout,
        );
        if (activeResult != null) return activeResult;
      } else if (activeContext.clashControlPort != null &&
          activeContext.poolTagForProfile(profile.id) != null) {
        final poolTag = activeContext.poolTagForProfile(profile.id)!;
        return _measureViaLiveClashTag(
          core: activeContext.activeCore,
          controlPort: activeContext.clashControlPort!,
          clashApiSecret: activeContext.clashApiSecret,
          tag: poolTag,
          testUrl: testUrl,
          timeout: timeout,
        );
      }
    }

    // 2. Cold temporary core measurement (with warm-up + 2nd-request RTT).
    final resolvedCore = CoreSelectionEngine.resolve(
      profile: profile,
      settings: settings.copyWith(connectionMode: ConnectionMode.manual),
      installedCores: installedBinaries.keys.toSet(),
    ).primaryCore;
    final binaryPath = installedBinaries[resolvedCore];

    if (binaryPath == null ||
        !File(binaryPath).existsSync() ||
        !Platform.isWindows ||
        (resolvedCore != VpnCoreType.singBox &&
            resolvedCore != VpnCoreType.xray &&
            resolvedCore != VpnCoreType.mihomo)) {
      if (profile.protocol == VpnProtocol.raw) {
        return DelayTestResult(
          latencyMs: -1,
          isRealProxyTest: false,
          testedCore: resolvedCore,
          method: DelayMeasureMethod.tcpFallback,
          errorDetail: 'Бинарник ${resolvedCore.badge} не найден или Raw-профиль.',
        );
      }
      final tcp = await LatencyService.measureTcp(
        host: profile.address,
        port: profile.port,
        timeout: const Duration(seconds: 3),
      );
      return DelayTestResult(
        latencyMs: tcp,
        isRealProxyTest: false,
        testedCore: resolvedCore,
        method: DelayMeasureMethod.tcpFallback,
        errorDetail: tcp <= 0
            ? 'TCP handshake к ${profile.address}:${profile.port} не ответил'
            : null,
      );
    }

    final effectiveBypassTun =
        bypassActiveTun || (activeContext?.isTunActive ?? false);
    final physIface = effectiveBypassTun
        ? (bypassInterfaceOverride ??
            await InboundsHelper.detectPrimaryPhysicalInterface())
        : null;

    final ports = await _allocateFreePortTriple();
    if (ports == null) {
      return DelayTestResult(
        latencyMs: -1,
        isRealProxyTest: true,
        testedCore: resolvedCore,
        method: DelayMeasureMethod.coldCore,
        errorDetail: 'Не удалось выделить 3 свободных локальных порта.',
      );
    }
    final basePort = ports.basePort;
    final controlPort = ports.controlPort;

    final tempDir = await Directory.systemTemp.createTemp('tros_urltest_');
    final runner = WindowsCoreRunner();
    final logLines = <String>[];
    int? earlyExitCode;
    final outSub = runner.stdoutLines.listen((line) => _recordLog(logLines, line));
    final errSub = runner.stderrLines.listen((line) => _recordLog(logLines, line));
    final exitSub = runner.exitCodes.listen((code) => earlyExitCode ??= code);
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

      final ephemeralClashSecret = ClashApiAuth.generateSecret();
      final ConfigBuildResult built = switch (resolvedCore) {
        VpnCoreType.xray => XrayConfigBuilder(
          versionText: await runner.queryVersion(coreType: resolvedCore, binaryPath: binaryPath),
        ).build(
            profile: profile,
            settings: testSettings,
            rules: const [],
            controlPort: controlPort,
            outboundBindInterface: physIface,
          ),
        VpnCoreType.mihomo => const MihomoConfigBuilder().build(
            profile: profile,
            settings: testSettings,
            rules: const [],
            controlPort: controlPort,
            clashApiSecret: ephemeralClashSecret,
            outboundBindInterface: physIface,
          ),
        _ => const SingBoxConfigBuilder().build(
            profile: profile,
            settings: testSettings,
            rules: const [],
            controlPort: controlPort,
            clashApiSecret: ephemeralClashSecret,
            outboundBindInterface: physIface,
          ),
      };

      final ext = resolvedCore == VpnCoreType.mihomo ? 'yaml' : 'json';
      final configPath = p.join(tempDir.path, 'urltest.$ext');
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

      final socksPort = basePort;

      // Binary startup & port readiness happen BEFORE any RTT timer starts.
      final ready = await _waitForLocalPort(socksPort, runner);
      if (!ready) {
        await Future<void>.delayed(const Duration(milliseconds: 80));
        final hint = _pickDiagnosticLine(logLines);
        final exitSuffix = earlyExitCode != null ? ' (exit=$earlyExitCode)' : '';
        return DelayTestResult(
          latencyMs: -1,
          isRealProxyTest: true,
          testedCore: resolvedCore,
          method: DelayMeasureMethod.coldCore,
          errorDetail:
              '${resolvedCore.badge} не открыл порт :$socksPort$exitSuffix'
              '${hint != null ? ': $hint' : ''}',
        );
      }

      // Measure pure Unified Delay RTT via warm-up + 2nd HTTP/1.1 keep-alive
      // request on the exact same SOCKS5 tunnel socket (supports both HTTP & HTTPS).
      final probe = await _probeSocks5WarmRtt(
        socksPort: socksPort,
        url: testUrl,
        timeout: timeout,
      );
      if (probe.latencyMs > 0) {
        return DelayTestResult(
          latencyMs: probe.latencyMs,
          isRealProxyTest: true,
          testedCore: resolvedCore,
          method: DelayMeasureMethod.coldCore,
          req1Ms: probe.req1Ms,
          req2Ms: probe.req2Ms,
          reusedKeepAlive: probe.reusedKeepAlive,
        );
      }
      await Future<void>.delayed(const Duration(milliseconds: 60));
      final coreHint = _pickDiagnosticLine(logLines);
      final parts = <String>[
        if (probe.error != null) probe.error!,
        if (coreHint != null) '${resolvedCore.badge}: $coreHint',
      ];
      return DelayTestResult(
        latencyMs: -1,
        isRealProxyTest: true,
        testedCore: resolvedCore,
        method: DelayMeasureMethod.coldCore,
        errorDetail: parts.isEmpty ? 'нет ответа от $testUrl' : parts.join(' | '),
      );
    } catch (e) {
      await Future<void>.delayed(const Duration(milliseconds: 60));
      final coreHint = _pickDiagnosticLine(logLines);
      return DelayTestResult(
        latencyMs: -1,
        isRealProxyTest: true,
        testedCore: resolvedCore,
        method: DelayMeasureMethod.coldCore,
        errorDetail:
            '${_formatException(e)}${coreHint != null ? ' | ${resolvedCore.badge}: $coreHint' : ''}',
      );
    } finally {
      await outSub.cancel();
      await errSub.cancel();
      await exitSub.cancel();
      await runner.dispose();
      try {
        if (tempDir.existsSync()) {
          await tempDir.delete(recursive: true);
        }
      } catch (_) {}
    }
  }

  static Future<DelayTestResult?> _measureThroughActiveVpn({
    required ActiveVpnProbeContext ctx,
    required String testUrl,
    required Duration timeout,
  }) async {
    final uri = Uri.tryParse(testUrl);
    final scheme = uri?.scheme.toLowerCase();
    final isHttpLike = scheme == 'http' || scheme == 'https';

    // 1. Mihomo: native Clash API already runs with `unified-delay: true`.
    if (ctx.activeCore == VpnCoreType.mihomo &&
        ctx.clashControlPort != null &&
        ctx.activeClashProxyTag != null) {
      return _measureViaLiveClashTag(
        core: ctx.activeCore,
        controlPort: ctx.clashControlPort!,
        clashApiSecret: ctx.clashApiSecret,
        tag: ctx.activeClashProxyTag!,
        testUrl: testUrl,
        timeout: timeout,
      );
    }

    // 2. Xray & sing-box: prefer live local SOCKS5 port for BOTH HTTP & HTTPS
    //    (gives exact Unified Delay 2nd-request RTT on one keep-alive socket).
    if (isHttpLike && ctx.socksProxyPort != null) {
      final probe = await _probeSocks5WarmRtt(
        socksPort: ctx.socksProxyPort!,
        username: ctx.proxyUsername,
        password: ctx.proxyPassword,
        url: testUrl,
        timeout: timeout,
      );
      if (probe.latencyMs > 0) {
        return DelayTestResult(
          latencyMs: probe.latencyMs,
          isRealProxyTest: true,
          testedCore: ctx.activeCore,
          method: DelayMeasureMethod.activeProxy,
          req1Ms: probe.req1Ms,
          req2Ms: probe.req2Ms,
          reusedKeepAlive: probe.reusedKeepAlive,
        );
      }
      // If active sing-box local port failed, fall back to its Clash API below.
      if (ctx.activeCore != VpnCoreType.singBox ||
          ctx.clashControlPort == null ||
          ctx.activeClashProxyTag == null) {
        return DelayTestResult(
          latencyMs: -1,
          isRealProxyTest: true,
          testedCore: ctx.activeCore,
          method: DelayMeasureMethod.activeProxy,
          errorDetail: probe.error ??
              'нет ответа через локальный SOCKS5 :${ctx.socksProxyPort}',
        );
      }
    }

    // 3. HTTP-only local proxy fallback (e.g. Raw profiles with HTTP inbound).
    if (isHttpLike && ctx.httpProxyPort != null) {
      final probe = await _probeHttpProxyWarmRtt(
        proxyPort: ctx.httpProxyPort!,
        username: ctx.proxyUsername,
        password: ctx.proxyPassword,
        url: testUrl,
        timeout: timeout,
      );
      if (probe.latencyMs > 0 ||
          ctx.clashControlPort == null ||
          ctx.activeClashProxyTag == null) {
        return DelayTestResult(
          latencyMs: probe.latencyMs,
          isRealProxyTest: true,
          testedCore: ctx.activeCore,
          method: DelayMeasureMethod.activeProxy,
          req1Ms: probe.req1Ms,
          req2Ms: probe.req2Ms,
          reusedKeepAlive: probe.reusedKeepAlive,
          errorDetail: probe.latencyMs > 0 ? null : probe.error,
        );
      }
    }

    // 4. sing-box default TUN (mixedPort closed, normal proxy-default routing):
    //    probe directly through WinTUN with true single-socket Unified Delay
    //    (vanilla sing-box 1.14 Clash API lacks unified_delay), falling back
    //    to Clash API if direct TUN fails or host is loopback/.ru.
    if (ctx.activeCore == VpnCoreType.singBox &&
        ctx.isTunActive &&
        !ctx.isDefaultDirect &&
        !ctx.isRawProfile &&
        uri != null &&
        isHttpLike &&
        !InboundsHelper.isLoopbackHost(uri.host) &&
        !uri.host.toLowerCase().endsWith('.ru') &&
        !uri.host.toLowerCase().endsWith('.rf') &&
        !uri.host.toLowerCase().endsWith('.xn--p1ai')) {
      final probe = await _probeDirectWarmRtt(
        url: testUrl,
        timeout: timeout,
      );
      if (probe.latencyMs > 0) {
        return DelayTestResult(
          latencyMs: probe.latencyMs,
          isRealProxyTest: true,
          testedCore: ctx.activeCore,
          method: DelayMeasureMethod.activeTunnelDirect,
          req1Ms: probe.req1Ms,
          req2Ms: probe.req2Ms,
          reusedKeepAlive: probe.reusedKeepAlive,
        );
      }
    }

    // 5. Active Clash API (sing-box fallback / direct-default TUN / pool tag).
    if (ctx.clashControlPort != null && ctx.activeClashProxyTag != null) {
      return _measureViaLiveClashTag(
        core: ctx.activeCore,
        controlPort: ctx.clashControlPort!,
        clashApiSecret: ctx.clashApiSecret,
        tag: ctx.activeClashProxyTag!,
        testUrl: testUrl,
        timeout: timeout,
      );
    }

    // 6. Active TUN without local proxy / Clash API (native Xray, AmneziaWG or Raw TUN):
    //    probe directly through the active WinTUN interface with warm-up RTT.
    if (ctx.isTunActive) {
      final probe = await _probeDirectWarmRtt(
        url: testUrl,
        timeout: timeout,
      );
      return DelayTestResult(
        latencyMs: probe.latencyMs,
        isRealProxyTest: true,
        testedCore: ctx.activeCore,
        method: DelayMeasureMethod.activeTunnelDirect,
        req1Ms: probe.req1Ms,
        req2Ms: probe.req2Ms,
        reusedKeepAlive: probe.reusedKeepAlive,
        errorDetail: probe.latencyMs > 0 ? null : probe.error,
      );
    }

    return null;
  }

  static Future<DelayTestResult> _measureViaLiveClashTag({
    required VpnCoreType core,
    required int controlPort,
    String? clashApiSecret,
    required String tag,
    required String testUrl,
    required Duration timeout,
  }) async {
    final client = HttpClient()
      ..connectionTimeout = timeout
      ..findProxy = (_) => 'DIRECT';
    try {
      final encodedUrl = Uri.encodeQueryComponent(testUrl);
      final probe = core == VpnCoreType.mihomo
          ? await _queryClashProxyDelay(
              client: client,
              controlPort: controlPort,
              clashApiSecret: clashApiSecret,
              tag: tag,
              encodedUrl: encodedUrl,
              timeoutMs: timeout.inMilliseconds,
              timeout: timeout + const Duration(seconds: 1),
            )
          : await _queryClashProxyDelayWithWarmup(
              client: client,
              controlPort: controlPort,
              clashApiSecret: clashApiSecret,
              tag: tag,
              encodedUrl: encodedUrl,
              timeoutMs: timeout.inMilliseconds,
              timeout: timeout + const Duration(seconds: 1),
            );
      return DelayTestResult(
        latencyMs: probe.delay,
        isRealProxyTest: true,
        testedCore: core,
        method: DelayMeasureMethod.activeClashApi,
        errorDetail: probe.delay > 0 ? null : probe.error,
      );
    } finally {
      client.close(force: true);
    }
  }

  /// Connects through a local SOCKS5 proxy (`127.0.0.1:socksPort`, optional
  /// RFC 1929 username/password), upgrades to TLS via [RawSecureSocket.secure]
  /// when `https://`, sends a warm-up HTTP/1.1 keep-alive request to establish
  /// the remote tunnel + edge TCP/TLS stream, and times a 2nd lightweight
  /// request over that exact same open socket (true Unified Delay).
  static Future<_WarmProbeResult> _probeSocks5WarmRtt({
    required int socksPort,
    String? username,
    String? password,
    required String url,
    required Duration timeout,
  }) async {
    final uri = Uri.tryParse(url);
    final scheme = uri?.scheme.toLowerCase();
    if (uri == null ||
        uri.host.isEmpty ||
        (scheme != 'http' && scheme != 'https')) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'Некорректный URL: $url',
      );
    }
    final isHttps = scheme == 'https';
    final targetPort = uri.hasPort ? uri.port : (isHttps ? 443 : 80);
    final requestPath = uri.path.isEmpty
        ? '/'
        : (uri.hasQuery ? '${uri.path}?${uri.query}' : uri.path);
    final hostHeader = uri.hasPort ? '${uri.host}:${uri.port}' : uri.host;

    RawSocket? sock;
    _RawSocketReader? reader;
    try {
      sock = await RawSocket.connect(
        InternetAddress.loopbackIPv4,
        socksPort,
        timeout: timeout,
      );
      try {
        sock.setOption(SocketOption.tcpNoDelay, true);
      } catch (_) {}
      reader = _RawSocketReader(sock);

      // 1. SOCKS5 greeting (RFC 1928 + optional RFC 1929 user/pass).
      final hasAuth = username != null &&
          username.isNotEmpty &&
          password != null &&
          password.isNotEmpty;
      await reader.writeAll(
        hasAuth ? const [5, 2, 0, 2] : const [5, 1, 0],
        timeout,
      );

      if (!await reader.readAtLeast(2, timeout) || reader.buf[0] != 5) {
        return (
          latencyMs: -1,
          req1Ms: null,
          req2Ms: null,
          reusedKeepAlive: false,
          error: 'Некорректный ответ SOCKS5 :$socksPort',
        );
      }
      final chosenMethod = reader.buf[1];
      reader.buf.removeRange(0, 2);

      if (chosenMethod == 2) {
        if (!hasAuth) {
          return (
            latencyMs: -1,
            req1Ms: null,
            req2Ms: null,
            reusedKeepAlive: false,
            error: 'SOCKS5 :$socksPort требует авторизацию',
          );
        }
        final uBytes = utf8.encode(username);
        final pBytes = utf8.encode(password);
        await reader.writeAll(
          [1, uBytes.length, ...uBytes, pBytes.length, ...pBytes],
          timeout,
        );
        if (!await reader.readAtLeast(2, timeout) || reader.buf[1] != 0) {
          return (
            latencyMs: -1,
            req1Ms: null,
            req2Ms: null,
            reusedKeepAlive: false,
            error: 'Ошибка авторизации SOCKS5 :$socksPort',
          );
        }
        reader.buf.removeRange(0, 2);
      } else if (chosenMethod != 0) {
        return (
          latencyMs: -1,
          req1Ms: null,
          req2Ms: null,
          reusedKeepAlive: false,
          error: 'SOCKS5 :$socksPort отклонил метод авторизации ($chosenMethod)',
        );
      }

      // 2. SOCKS5 CONNECT (ATYP=IPv4 / IPv6 / Domain so proxy resolves DNS remotely).
      final addrPayload = <int>[];
      final parsedIp = InternetAddress.tryParse(uri.host);
      if (parsedIp != null && parsedIp.type == InternetAddressType.IPv4) {
        addrPayload
          ..add(1)
          ..addAll(parsedIp.rawAddress);
      } else if (parsedIp != null && parsedIp.type == InternetAddressType.IPv6) {
        addrPayload
          ..add(4)
          ..addAll(parsedIp.rawAddress);
      } else {
        final hostBytes = utf8.encode(uri.host);
        if (hostBytes.length > 255) {
          return (
            latencyMs: -1,
            req1Ms: null,
            req2Ms: null,
            reusedKeepAlive: false,
            error: 'Слишком длинный хост: ${uri.host}',
          );
        }
        addrPayload
          ..add(3)
          ..add(hostBytes.length)
          ..addAll(hostBytes);
      }
      await reader.writeAll(
        [
          5,
          1,
          0,
          ...addrPayload,
          (targetPort >> 8) & 0xff,
          targetPort & 0xff,
        ],
        timeout,
      );

      if (!await reader.readAtLeast(4, timeout) || reader.buf[0] != 5) {
        return (
          latencyMs: -1,
          req1Ms: null,
          req2Ms: null,
          reusedKeepAlive: false,
          error: 'Сбой SOCKS5 CONNECT к ${uri.host}:$targetPort',
        );
      }
      final rep = reader.buf[1];
      if (rep != 0) {
        return (
          latencyMs: -1,
          req1Ms: null,
          req2Ms: null,
          reusedKeepAlive: false,
          error: 'SOCKS5 CONNECT отклонён (code=$rep) к ${uri.host}:$targetPort',
        );
      }
      final atyp = reader.buf[3];
      final replyLen = switch (atyp) {
        1 => 10,
        4 => 22,
        3 => (await reader.readAtLeast(5, timeout)) ? 7 + reader.buf[4] : -1,
        _ => -1,
      };
      if (replyLen < 0 || !await reader.readAtLeast(replyLen, timeout)) {
        return (
          latencyMs: -1,
          req1Ms: null,
          req2Ms: null,
          reusedKeepAlive: false,
          error: 'Неполный ответ SOCKS5 CONNECT',
        );
      }
      reader.buf.removeRange(0, replyLen);

      // Optional in-place TLS upgrade for HTTPS URLs while keeping the exact
      // same underlying SOCKS5 TCP tunnel stream.
      if (isHttps) {
        final tls = await RawSecureSocket.secure(
          sock,
          subscription: reader.detachSubscription(),
          host: uri.host,
        ).timeout(timeout);
        sock = tls;
        reader = _RawSocketReader(tls);
      }

      // 3. Warm-up Request #1 + Timed Request #2 on the exact same open socket.
      return await _measureHttp11KeepAliveOnRawSocket(
        reader: reader,
        requestTarget: requestPath,
        hostHeader: hostHeader,
        url: url,
        timeout: timeout,
      );
    } on TimeoutException {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'таймаут ${timeout.inMilliseconds}ms ($url)',
      );
    } catch (e) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: _formatException(e),
      );
    } finally {
      await reader?.close();
      sock?.close();
    }
  }

  /// Direct TCP/TLS warm-up + 2nd-request RTT probe (used for AmneziaWG / Raw
  /// TUN / sing-box default TUN where OS traffic already routes natively through
  /// the active tunnel).
  static Future<_WarmProbeResult> _probeDirectWarmRtt({
    required String url,
    required Duration timeout,
  }) async {
    final uri = Uri.tryParse(url);
    final scheme = uri?.scheme.toLowerCase();
    if (uri == null ||
        uri.host.isEmpty ||
        (scheme != 'http' && scheme != 'https')) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'Некорректный URL: $url',
      );
    }
    final isHttps = scheme == 'https';
    final targetPort = uri.hasPort ? uri.port : (isHttps ? 443 : 80);
    final requestPath = uri.path.isEmpty
        ? '/'
        : (uri.hasQuery ? '${uri.path}?${uri.query}' : uri.path);
    final hostHeader = uri.hasPort ? '${uri.host}:${uri.port}' : uri.host;

    RawSocket? sock;
    _RawSocketReader? reader;
    try {
      sock = await RawSocket.connect(uri.host, targetPort, timeout: timeout);
      try {
        sock.setOption(SocketOption.tcpNoDelay, true);
      } catch (_) {}
      if (isHttps) {
        final tls = await RawSecureSocket.secure(
          sock,
          host: uri.host,
        ).timeout(timeout);
        sock = tls;
      }
      reader = _RawSocketReader(sock);

      return await _measureHttp11KeepAliveOnRawSocket(
        reader: reader,
        requestTarget: requestPath,
        hostHeader: hostHeader,
        url: url,
        timeout: timeout,
      );
    } on TimeoutException {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'таймаут ${timeout.inMilliseconds}ms ($url)',
      );
    } catch (e) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: _formatException(e),
      );
    } finally {
      await reader?.close();
      sock?.close();
    }
  }

  /// HTTP proxy probe with true single-socket Unified Delay (`CONNECT` + TLS
  /// upgrade for `https://`, or persistent absolute-URI HTTP/1.1 for `http://`).
  static Future<_WarmProbeResult> _probeHttpProxyWarmRtt({
    required int proxyPort,
    String? username,
    String? password,
    required String url,
    required Duration timeout,
  }) async {
    final uri = Uri.tryParse(url);
    final scheme = uri?.scheme.toLowerCase();
    if (uri == null ||
        uri.host.isEmpty ||
        (scheme != 'http' && scheme != 'https')) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'Некорректный URL: $url',
      );
    }
    final isHttps = scheme == 'https';
    final targetPort = uri.hasPort ? uri.port : (isHttps ? 443 : 80);
    final requestPath = uri.path.isEmpty
        ? '/'
        : (uri.hasQuery ? '${uri.path}?${uri.query}' : uri.path);
    final hostHeader = uri.hasPort ? '${uri.host}:${uri.port}' : uri.host;
    final hasAuth = username != null &&
        username.isNotEmpty &&
        password != null &&
        password.isNotEmpty;
    final authHeader = hasAuth
        ? 'Proxy-Authorization: Basic ${base64Encode(utf8.encode('$username:$password'))}\r\n'
        : '';

    RawSocket? sock;
    _RawSocketReader? reader;
    try {
      sock = await RawSocket.connect(
        InternetAddress.loopbackIPv4,
        proxyPort,
        timeout: timeout,
      );
      try {
        sock.setOption(SocketOption.tcpNoDelay, true);
      } catch (_) {}
      reader = _RawSocketReader(sock);

      if (isHttps) {
        final authority = '${uri.host}:$targetPort';
        final connectReq = utf8.encode(
          'CONNECT $authority HTTP/1.1\r\n'
          'Host: $authority\r\n'
          '$authHeader'
          'Proxy-Connection: keep-alive\r\n'
          '\r\n',
        );
        await reader.writeAll(connectReq, timeout);
        final connectHdr = await reader.readHttpHeaders(timeout);
        if (connectHdr == null) {
          return (
            latencyMs: -1,
            req1Ms: null,
            req2Ms: null,
            reusedKeepAlive: false,
            error: 'HTTP CONNECT закрыт прокси :$proxyPort',
          );
        }
        final parsed = _parseHttpHeaders(connectHdr);
        if (parsed == null || parsed.statusCode < 200 || parsed.statusCode >= 300) {
          return (
            latencyMs: -1,
            req1Ms: null,
            req2Ms: null,
            reusedKeepAlive: false,
            error: 'HTTP CONNECT отклонён (${parsed?.statusCode ?? 'invalid'})',
          );
        }
        final tls = await RawSecureSocket.secure(
          sock,
          subscription: reader.detachSubscription(),
          host: uri.host,
        ).timeout(timeout);
        sock = tls;
        reader = _RawSocketReader(tls);
        return await _measureHttp11KeepAliveOnRawSocket(
          reader: reader,
          requestTarget: requestPath,
          hostHeader: hostHeader,
          url: url,
          timeout: timeout,
        );
      }

      return await _measureHttp11KeepAliveOnRawSocket(
        reader: reader,
        requestTarget: url,
        hostHeader: hostHeader,
        extraHeaders: '${authHeader}Proxy-Connection: keep-alive\r\n',
        url: url,
        timeout: timeout,
      );
    } on TimeoutException {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'таймаут ${timeout.inMilliseconds}ms ($url)',
      );
    } catch (e) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: _formatException(e),
      );
    } finally {
      await reader?.close();
      sock?.close();
    }
  }

  static ({int statusCode, Map<String, String> headers})? _parseHttpHeaders(
    String raw,
  ) {
    final lines = raw.split('\r\n');
    if (lines.isEmpty) return null;
    final m = RegExp(r'^HTTP/\d\.\d\s+(\d{3})').firstMatch(lines.first.trim());
    if (m == null) return null;
    final code = int.tryParse(m.group(1)!) ?? 0;
    final map = <String, String>{};
    for (var i = 1; i < lines.length; i++) {
      final colon = lines[i].indexOf(':');
      if (colon <= 0) continue;
      final k = lines[i].substring(0, colon).trim().toLowerCase();
      final v = lines[i].substring(colon + 1).trim();
      map[k] = v;
    }
    return (statusCode: code, headers: map);
  }

  /// Executes true Unified Delay over a single open socket:
  /// 1. Sends warm-up HTTP/1.1 `Connection: keep-alive` GET #1, reads headers,
  ///    and drains any body cleanly per RFC 9112.
  /// 2. Immediately sends pre-encoded HTTP/1.1 `Connection: keep-alive` GET #2
  ///    over that exact same open socket — starting the stopwatch strictly
  ///    before write and stopping strictly when response #2 headers arrive.
  /// 3. Never silently disguises a fallback: returns explicit `req1Ms`,
  ///    `req2Ms`, and `reusedKeepAlive` so logs transparently show real RTT.
  static Future<_WarmProbeResult> _measureHttp11KeepAliveOnRawSocket({
    required _RawSocketReader reader,
    required String requestTarget,
    required String hostHeader,
    String extraHeaders = '',
    required String url,
    required Duration timeout,
  }) async {
    final reqBytes = Uint8List.fromList(
      utf8.encode(
        'GET $requestTarget HTTP/1.1\r\n'
        'Host: $hostHeader\r\n'
        'Connection: keep-alive\r\n'
        '$extraHeaders'
        'User-Agent: tros\r\n'
        '\r\n',
      ),
    );

    // Request #1: Warm-up (establishes proxy handshake + remote edge TCP/TLS).
    final sw1 = Stopwatch()..start();
    await reader.writeAll(reqBytes, timeout);
    final rawHdr1 = await reader.readHttpHeaders(timeout);
    sw1.stop();
    if (rawHdr1 == null) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'Соединение закрыто до получения HTTP-заголовка ($url)',
      );
    }
    final parsed1 = _parseHttpHeaders(rawHdr1);
    if (parsed1 == null) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'Некорректный HTTP-ответ от $url',
      );
    }
    if (parsed1.statusCode < 200 || parsed1.statusCode >= 400) {
      return (
        latencyMs: -1,
        req1Ms: null,
        req2Ms: null,
        reusedKeepAlive: false,
        error: 'HTTP ${parsed1.statusCode} от $url',
      );
    }
    final req1Ms = sw1.elapsedMilliseconds.clamp(1, 60000);

    // Drain any 1st-response body cleanly per RFC 9112 before sending Request #2.
    final connHdr = (parsed1.headers['connection'] ?? '').toLowerCase();
    final proxyConnHdr =
        (parsed1.headers['proxy-connection'] ?? '').toLowerCase();
    var canReuse =
        !connHdr.contains('close') && !proxyConnHdr.contains('close');
    if (canReuse) {
      final sc = parsed1.statusCode;
      if (sc == 204 || sc == 304 || (sc >= 100 && sc < 200)) {
        // RFC 9110: 204/304/1xx responses never carry a body.
      } else if (parsed1.headers.containsKey('content-length')) {
        final len = int.tryParse(parsed1.headers['content-length']!) ?? -1;
        if (len < 0 || len > 65536) {
          canReuse = false;
        } else if (len > 0) {
          final ok = await reader.readAtLeast(len, timeout);
          if (ok) {
            reader.buf.removeRange(0, len);
          } else {
            canReuse = false;
          }
        }
      } else if ((parsed1.headers['transfer-encoding'] ?? '')
          .toLowerCase()
          .contains('chunked')) {
        canReuse = await reader.drainChunkedBody(timeout);
      } else {
        canReuse = false;
      }
    }

    if (!canReuse) {
      return (
        latencyMs: req1Ms,
        req1Ms: req1Ms,
        req2Ms: null,
        reusedKeepAlive: false,
        error: null,
      );
    }

    // Request #2: Pure Unified Delay RTT on the exact same open keep-alive socket.
    final warmTimeout = timeout < const Duration(seconds: 3)
        ? timeout
        : const Duration(seconds: 3);
    try {
      final sw2 = Stopwatch()..start();
      await reader.writeAll(reqBytes, warmTimeout);
      final rawHdr2 = await reader.readHttpHeaders(warmTimeout);
      sw2.stop();
      if (rawHdr2 != null) {
        final parsed2 = _parseHttpHeaders(rawHdr2);
        if (parsed2 != null &&
            parsed2.statusCode >= 200 &&
            parsed2.statusCode < 400) {
          final req2Ms = sw2.elapsedMilliseconds.clamp(1, 60000);
          return (
            latencyMs: req2Ms,
            req1Ms: req1Ms,
            req2Ms: req2Ms,
            reusedKeepAlive: true,
            error: null,
          );
        }
      }
    } catch (_) {
      // Server/proxy closed keep-alive early; surface transparently via reusedKeepAlive=false.
    }
    return (
      latencyMs: req1Ms,
      req1Ms: req1Ms,
      req2Ms: null,
      reusedKeepAlive: false,
      error: null,
    );
  }

  static void _recordLog(List<String> lines, String line) {
    final trimmed = line.trim();
    if (trimmed.isEmpty) return;
    lines.add(trimmed);
    if (lines.length > 30) lines.removeAt(0);
  }

  static String? _pickDiagnosticLine(List<String> lines) {
    if (lines.isEmpty) return null;
    for (var i = lines.length - 1; i >= 0; i--) {
      final lower = lines[i].toLowerCase();
      if (lower.contains('failed') ||
          lower.contains('fatal') ||
          lower.contains('error') ||
          lower.contains('invalid') ||
          lower.contains('rejected') ||
          lower.contains('timeout') ||
          lower.contains('refused') ||
          lower.contains('bind:')) {
        return lines[i];
      }
    }
    return lines.last;
  }

  static String _formatException(Object e) {
    if (e is SocketException) {
      final osMsg = e.osError?.message ?? '';
      return osMsg.isNotEmpty ? '${e.message} ($osMsg)' : e.message;
    }
    return e.toString();
  }

  static Future<bool> _waitForLocalPort(int port, CoreProcessRunner runner) async {
    for (var i = 0; i < 35; i++) {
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

  /// Atomically reserves three distinct free loopback ports while all sockets
  /// remain bound: `(basePort, basePort + 1)` for Xray `socks-in` + `http-in`,
  /// and a strictly distinct `controlPort` for `api-in` / Clash API.
  ///
  /// Keeping `s1` and `s2` open while binding `s3` prevents Windows' ephemeral
  /// port allocator from returning `basePort + 1` as `controlPort`.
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

  static Future<int?> _allocateSingleFreePort() async {
    try {
      final s = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port = s.port;
      await s.close();
      return port;
    } catch (_) {
      return null;
    }
  }
}

typedef _WarmProbeResult = ({
  int latencyMs,
  int? req1Ms,
  int? req2Ms,
  bool reusedKeepAlive,
  String? error,
});

/// Single-socket buffered reader/writer over [RawSocket] / [RawSecureSocket]
/// supporting in-place TLS upgrades (`RawSecureSocket.secure`) without closing
/// or detaching the underlying socket stream.
class _RawSocketReader {
  _RawSocketReader(this.socket) {
    _sub = socket.listen(
      (event) {
        if (event == RawSocketEvent.read) {
          final data = socket.read();
          if (data != null && data.isNotEmpty) {
            buf.addAll(data);
            _wakeRead();
          }
        } else if (event == RawSocketEvent.write) {
          _wakeWrite();
        } else if (event == RawSocketEvent.readClosed ||
            event == RawSocketEvent.closed) {
          _closed = true;
          _wakeRead();
          _wakeWrite();
        }
      },
      onError: (Object e) {
        _error = e;
        _closed = true;
        _wakeRead();
        _wakeWrite();
      },
      onDone: () {
        _closed = true;
        _wakeRead();
        _wakeWrite();
      },
    );
  }

  final RawSocket socket;
  final List<int> buf = <int>[];
  late final StreamSubscription<RawSocketEvent> _sub;
  Completer<void>? _readWaiter;
  Completer<void>? _writeWaiter;
  bool _closed = false;
  bool _detached = false;
  Object? _error;

  void _wakeRead() {
    final w = _readWaiter;
    if (w != null && !w.isCompleted) {
      _readWaiter = null;
      w.complete();
    }
  }

  void _wakeWrite() {
    final w = _writeWaiter;
    if (w != null && !w.isCompleted) {
      _writeWaiter = null;
      w.complete();
    }
  }

  Future<bool> _waitForData(Duration stepTimeout) async {
    if (_error != null) throw _error!;
    final avail = socket.available();
    if (avail > 0) {
      final data = socket.read();
      if (data != null && data.isNotEmpty) {
        buf.addAll(data);
        return true;
      }
    }
    if (_closed) return false;
    final c = Completer<void>();
    _readWaiter = c;
    await c.future.timeout(stepTimeout);
    if (_error != null) throw _error!;
    return buf.isNotEmpty || !_closed;
  }

  Future<void> writeAll(List<int> bytes, Duration timeout) async {
    final deadline = DateTime.now().add(timeout);
    var offset = 0;
    while (offset < bytes.length) {
      if (_error != null) throw _error!;
      if (_closed) {
        throw const SocketException('Socket closed while writing');
      }
      final written = socket.write(bytes, offset, bytes.length - offset);
      if (written > 0) {
        offset += written;
        continue;
      }
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) {
        throw TimeoutException('Socket write timeout', timeout);
      }
      final c = Completer<void>();
      _writeWaiter = c;
      socket.writeEventsEnabled = true;
      await c.future.timeout(remaining);
    }
  }

  Future<bool> readAtLeast(int n, Duration stepTimeout) async {
    final deadline = DateTime.now().add(stepTimeout);
    while (buf.length < n) {
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) {
        throw TimeoutException('Socket read timeout', stepTimeout);
      }
      final before = buf.length;
      if (!await _waitForData(remaining)) return false;
      if (buf.length == before && _closed) return false;
    }
    return true;
  }

  Future<String?> readHttpHeaders(Duration stepTimeout) async {
    final deadline = DateTime.now().add(stepTimeout);
    while (true) {
      for (var i = 0; i <= buf.length - 4; i++) {
        if (buf[i] == 13 &&
            buf[i + 1] == 10 &&
            buf[i + 2] == 13 &&
            buf[i + 3] == 10) {
          final headerText =
              utf8.decode(buf.sublist(0, i), allowMalformed: true);
          buf.removeRange(0, i + 4);
          return headerText;
        }
      }
      if (buf.length > 32768) return null;
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) {
        throw TimeoutException('HTTP header timeout', stepTimeout);
      }
      final before = buf.length;
      if (!await _waitForData(remaining)) return null;
      if (buf.length == before && _closed) return null;
    }
  }

  Future<bool> drainChunkedBody(Duration stepTimeout) async {
    final deadline = DateTime.now().add(stepTimeout);
    var total = 0;
    while (true) {
      var crlfIdx = -1;
      while (crlfIdx < 0) {
        for (var i = 0; i <= buf.length - 2; i++) {
          if (buf[i] == 13 && buf[i + 1] == 10) {
            crlfIdx = i;
            break;
          }
        }
        if (crlfIdx >= 0) break;
        if (buf.length > 4096) return false;
        final remaining = deadline.difference(DateTime.now());
        if (remaining <= Duration.zero) return false;
        final before = buf.length;
        if (!await _waitForData(remaining)) return false;
        if (buf.length == before && _closed) return false;
      }
      final sizeLine = utf8
          .decode(buf.sublist(0, crlfIdx), allowMalformed: true)
          .split(';')
          .first
          .trim();
      buf.removeRange(0, crlfIdx + 2);
      final chunkSize = int.tryParse(sizeLine, radix: 16);
      if (chunkSize == null || chunkSize < 0) return false;
      if (chunkSize == 0) {
        final remaining = deadline.difference(DateTime.now());
        if (remaining <= Duration.zero) return false;
        if (!await readAtLeast(2, remaining)) return false;
        if (buf[0] == 13 && buf[1] == 10) {
          buf.removeRange(0, 2);
          return true;
        }
        final trailers = await readHttpHeaders(remaining);
        return trailers != null;
      }
      total += chunkSize;
      if (total > 65536) return false;
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) return false;
      if (!await readAtLeast(chunkSize + 2, remaining)) return false;
      buf.removeRange(0, chunkSize + 2);
    }
  }

  StreamSubscription<RawSocketEvent> detachSubscription() {
    _detached = true;
    return _sub;
  }

  Future<void> close() async {
    if (_detached) return;
    try {
      await _sub.cancel();
    } catch (_) {}
  }
}
