import 'app_settings.dart';
import 'chain_config.dart';
import 'core_selection_engine.dart';
import 'routing_rule.dart';
import 'server_profile.dart';
import 'vpn_core_type.dart';
import 'vpn_protocol.dart';
import 'xray_tun_plan.dart';

/// Hiddify 6.0 goal-based automatic server selection strategies.
enum AutoSelectGoal {
  fastest('fastest', defaultIntervalMinutes: 5, probeCount: 1),
  mostStable('most_stable', defaultIntervalMinutes: 10, probeCount: 1),
  spread('spread', defaultIntervalMinutes: 10, probeCount: 1),
  firstWorking('first_working', defaultIntervalMinutes: 10, probeCount: 1),
  gaming('gaming', defaultIntervalMinutes: 1, probeCount: 4),
  streaming('streaming', defaultIntervalMinutes: 10, probeCount: 3);

  const AutoSelectGoal(
    this.id, {
    required this.defaultIntervalMinutes,
    required this.probeCount,
  });

  final String id;
  final int defaultIntervalMinutes;
  final int probeCount;

  bool get measuresJitter => probeCount > 1;

  static AutoSelectGoal fromId(String? id) {
    return AutoSelectGoal.values.firstWhere(
      (g) => g.id == id,
      orElse: () => AutoSelectGoal.mostStable,
    );
  }
}

/// Live latency + jitter measurement snapshot for one server candidate.
class NodeHealthMetrics {
  const NodeHealthMetrics({
    required this.profileId,
    required this.latencyMs,
    this.jitterMs,
    this.lossPercent = 0,
    required this.testedAt,
  });

  final String profileId;
  final int latencyMs;
  final int? jitterMs;
  final int lossPercent;
  final DateTime testedAt;

  bool get isAlive => latencyMs > 0;

  /// Composite quality score (lower is better) tailored to [goal].
  double scoreFor(AutoSelectGoal goal) {
    if (!isAlive) return double.infinity;
    return switch (goal) {
      AutoSelectGoal.gaming =>
        latencyMs + (jitterMs ?? 0) * 2.5 + lossPercent * 8.0,
      AutoSelectGoal.streaming =>
        latencyMs + (jitterMs ?? 0) * 2.0 + lossPercent * 10.0,
      AutoSelectGoal.fastest ||
      AutoSelectGoal.mostStable ||
      AutoSelectGoal.spread ||
      AutoSelectGoal.firstWorking =>
        latencyMs.toDouble(),
    };
  }

  /// Builds health metrics from one or more sequential RTT samples (in ms;
  /// `<= 0` means failed/timed-out probe).
  static NodeHealthMetrics fromProbeSamples(
    String profileId,
    List<int> samples, {
    DateTime? now,
  }) {
    final ts = now ?? DateTime.now();
    if (samples.isEmpty) {
      return NodeHealthMetrics(
        profileId: profileId,
        latencyMs: -1,
        lossPercent: 100,
        testedAt: ts,
      );
    }

    final valid = samples.where((s) => s > 0).toList();
    if (valid.isEmpty) {
      return NodeHealthMetrics(
        profileId: profileId,
        latencyMs: -1,
        lossPercent: 100,
        testedAt: ts,
      );
    }

    final avg = (valid.reduce((a, b) => a + b) / valid.length).round();
    int? jitter;
    if (valid.length >= 2) {
      var diffSum = 0;
      for (var i = 1; i < valid.length; i++) {
        diffSum += (valid[i] - valid[i - 1]).abs();
      }
      jitter = (diffSum / (valid.length - 1)).round();
    } else if (samples.length > 1) {
      jitter = 0;
    }

    final loss = samples.length > 1
        ? (((samples.length - valid.length) / samples.length) * 100).round()
        : 0;

    return NodeHealthMetrics(
      profileId: profileId,
      latencyMs: avg,
      jitterMs: jitter,
      lossPercent: loss.clamp(0, 100),
      testedAt: ts,
    );
  }
}

/// Resolved candidate pool passed to multi-node core builders & orchestrator.
class AutoSelectPool {
  const AutoSelectPool({
    required this.goal,
    required this.effectiveGoal,
    required this.resolvedCore,
    this.fallbackCore,
    required this.candidates,
    required this.initialProfileId,
    this.spreadMemberIds = const [],
    this.autoSwitchedToMihomo = false,
    this.warning,
  });

  static const singBoxSelectorTag = 'select';
  static const mihomoSelectorTag = 'AUTO-POOL';
  static const mihomoSpreadGroupTag = 'tros-spread';

  final AutoSelectGoal goal;
  final AutoSelectGoal effectiveGoal;
  final VpnCoreType resolvedCore;
  final VpnCoreType? fallbackCore;
  final List<ServerProfile> candidates;
  final String initialProfileId;
  final List<String> spreadMemberIds;
  final bool autoSwitchedToMihomo;
  final String? warning;

  bool get isMultiNode => candidates.length >= 2;
  bool get usesSpreadGroup =>
      effectiveGoal == AutoSelectGoal.spread &&
      resolvedCore == VpnCoreType.mihomo &&
      spreadMemberIds.length >= 2;

  static String nodeTagForIndex(int index) => 'as_n_$index';

  String? tagForProfileId(String profileId) {
    for (var i = 0; i < candidates.length; i++) {
      if (candidates[i].id == profileId) return nodeTagForIndex(i);
    }
    return null;
  }

  ServerProfile? profileForTag(String tag) {
    if (!tag.startsWith('as_n_')) return null;
    final idx = int.tryParse(tag.substring(5));
    if (idx == null || idx < 0 || idx >= candidates.length) return null;
    return candidates[idx];
  }

  bool containsProfile(String profileId) =>
      candidates.any((p) => p.id == profileId);

  AutoSelectPool copyWith({
    AutoSelectGoal? goal,
    AutoSelectGoal? effectiveGoal,
    VpnCoreType? resolvedCore,
    VpnCoreType? fallbackCore,
    bool clearFallbackCore = false,
    List<ServerProfile>? candidates,
    String? initialProfileId,
    List<String>? spreadMemberIds,
    bool? autoSwitchedToMihomo,
    String? warning,
  }) {
    return AutoSelectPool(
      goal: goal ?? this.goal,
      effectiveGoal: effectiveGoal ?? this.effectiveGoal,
      resolvedCore: resolvedCore ?? this.resolvedCore,
      fallbackCore: clearFallbackCore ? null : (fallbackCore ?? this.fallbackCore),
      candidates: candidates ?? this.candidates,
      initialProfileId: initialProfileId ?? this.initialProfileId,
      spreadMemberIds: spreadMemberIds ?? this.spreadMemberIds,
      autoSwitchedToMihomo: autoSwitchedToMihomo ?? this.autoSwitchedToMihomo,
      warning: warning ?? this.warning,
    );
  }
}

/// Output of one deterministic Auto Select evaluation pass.
class AutoSelectDecision {
  const AutoSelectDecision({
    required this.winnerProfileId,
    required this.shouldSwitch,
    this.spreadTopIds = const [],
    this.spreadSetChanged = false,
    this.winnerMetrics,
    this.reason = '',
  });

  final String? winnerProfileId;
  final bool shouldSwitch;
  final List<String> spreadTopIds;
  final bool spreadSetChanged;
  final NodeHealthMetrics? winnerMetrics;
  final String reason;
}

/// Pure, deterministic pool resolver implementing:
/// - Scope Option A: active subscription's nodes (or standalone manual nodes
///   when the anchor profile has no subscription).
/// - Chain loop exclusion (never includes Entry/Exit Chain hops in the pool).
/// - Spread Option A: auto-selects Mihomo when `globalCore == auto` and Mihomo
///   is installed with >= 2 compatible nodes; honestly falls back to Most Stable
///   with a warning when the user explicitly locked sing-box/Xray.
class AutoSelectPoolResolver {
  const AutoSelectPoolResolver._();

  /// Native TUN selects once from saved measurements. No direct probes,
  /// live balancing or in-session changes of the protected endpoint.
  static ServerProfile? nativeInitial(
    ServerProfile anchor, AppSettings settings, AutoSelectPool? pool,
  ) {
    if (pool == null || !pool.isMultiNode || pool.goal == AutoSelectGoal.spread ||
        pool.resolvedCore != VpnCoreType.xray || settings.strictPrivacy ||
        settings.autoSelectManualOverride || settings.hasChainEnabled ||
        !XrayTunPlan.explicitlyRequested(anchor, settings)) {
      return null;
    }
    return pool.candidates.where((p) => p.id == pool.initialProfileId &&
        XrayTunPlan.supportsNode(p, settings)).firstOrNull;
  }

  static const int maxSpreadMembers = 3;

  static AutoSelectPool? resolve({
    required ServerProfile anchorProfile,
    required List<ServerProfile> allProfiles,
    required AppSettings settings,
    List<RoutingRule> rules = const [],
    required Set<VpnCoreType> installedCores,
    ChainContext? chain,
    WarpAccount? warpAccount,
    List<String>? preferredSpreadIds,
  }) {
    // Manual pin or single raw/AmneziaWG profile -> no multi-node auto pool.
    if (settings.autoSelectManualOverride) return null;
    if (anchorProfile.protocol == VpnProtocol.raw ||
        anchorProfile.protocol == VpnProtocol.amneziaWg) {
      return null;
    }

    // 1. Scope Option A: current subscription, or manual profiles if standalone.
    final subId = anchorProfile.subscriptionId;
    final scoped = subId != null && subId.isNotEmpty
        ? allProfiles.where((p) => p.subscriptionId == subId).toList()
        : allProfiles
            .where(
              (p) => p.subscriptionId == null || p.subscriptionId!.isEmpty,
            )
            .toList();

    // 2. Exclude Chain hops (loop guard) and non-mergeable protocols (Raw/AWG).
    final excludedIds = <String>{
      if (settings.chainEntryMode == ChainHopMode.profile &&
          settings.chainEntryProfileId != null)
        settings.chainEntryProfileId!,
      if (settings.chainExitMode == ChainHopMode.profile &&
          settings.chainExitProfileId != null)
        settings.chainExitProfileId!,
    };

    final eligible = scoped
        .where(
          (p) =>
              p.protocol != VpnProtocol.raw &&
              p.protocol != VpnProtocol.amneziaWg &&
              !excludedIds.contains(p.id),
        )
        .toList();

    if (eligible.length < 2) return null;

    // 3. Determine core + effective goal through the unified CoreSelectionEngine.
    bool isCompatible(ServerProfile p, VpnCoreType core) {
      return CoreCapabilities.check(
        core: core,
        protocol: p.protocol,
        transport: p.transport,
        security: p.security,
        rawCoreType: p.rawCoreType,
      ).supported;
    }

    final effectiveChain = chain ??
        ChainResolver.resolveForCoreSelection(
          mainProfile: anchorProfile,
          settings: settings,
          allProfiles: allProfiles,
          warpAccount: warpAccount,
        );

    final mihomoCandidates =
        eligible.where((p) => isCompatible(p, VpnCoreType.mihomo)).toList();

    final resolution = CoreSelectionEngine.resolve(
      profile: anchorProfile,
      settings: settings,
      rules: rules,
      chain: effectiveChain,
      installedCores: installedCores,
      multiNodeAutoSelect: true,
      hasSpreadCandidatesForMihomo: mihomoCandidates.length >= 2,
    );

    final goal = settings.autoSelectGoal;
    var effectiveGoal = goal;
    final resolvedCore = resolution.primaryCore;
    final autoSwitchedToMihomo = resolution.autoSwitchedToMihomo;
    String? warning = resolution.warning;

    if (goal == AutoSelectGoal.spread && resolvedCore != VpnCoreType.mihomo) {
      effectiveGoal = AutoSelectGoal.mostStable;
      if (resolution.downgradedSpreadForDpi) {
        // Keep TLS fragmentation priority explanation from CoreSelectionEngine.
      } else if (settings.globalCore.isConcrete &&
          settings.globalCore != VpnCoreType.mihomo) {
        warning =
            'Ванильный ${resolvedCore.displayName} не поддерживает consistent-hashing для «Распределения» — используется «Самый стабильный». Переключите ядро на «Авто» в разделе отладки «Движок и ядра» для честного распределения.';
      } else if (!installedCores.contains(VpnCoreType.mihomo)) {
        warning =
            'Режим «Распределение» требует ядро Mihomo (consistent-hashing). Скачайте Mihomo в разделе «Движок и ядра» — пока используется «Самый стабильный».';
      } else if (mihomoCandidates.length < 2) {
        warning =
            'Менее 2 узлов совместимы с Mihomo для «Распределения» — используется «Самый стабильный».';
      }
    } else if (goal == AutoSelectGoal.spread &&
        resolvedCore == VpnCoreType.mihomo &&
        mihomoCandidates.length < 2) {
      effectiveGoal = AutoSelectGoal.mostStable;
      warning =
          'Менее 2 узлов совместимы с Mihomo для «Распределения» — используется «Самый стабильный».';
    }

    final native = XrayTunPlan.explicitlyRequested(anchorProfile, settings) &&
        resolvedCore == VpnCoreType.xray && goal != AutoSelectGoal.spread &&
        !settings.hasChainEnabled && !settings.strictPrivacy;
    final candidates = eligible.where((p) => isCompatible(p, resolvedCore) &&
        (!native || XrayTunPlan.supportsNode(p, settings))).toList();
    if (candidates.length < 2) return null;

    // 4. Pick initial active node.
    final initial = _pickInitialProfile(
      candidates: candidates,
      anchorProfile: anchorProfile,
      goal: effectiveGoal,
    );

    // 5. Pick initial Spread top-3 members (for Mihomo load-balance).
    List<String> spreadIds = const [];
    if (effectiveGoal == AutoSelectGoal.spread &&
        resolvedCore == VpnCoreType.mihomo) {
      final validPreferred = (preferredSpreadIds ?? const <String>[])
          .where((id) => candidates.any((c) => c.id == id))
          .take(maxSpreadMembers)
          .toList();
      if (validPreferred.length >= 2) {
        spreadIds = validPreferred;
      } else {
        spreadIds = _pickInitialSpreadMembers(candidates);
      }
    }

    return AutoSelectPool(
      goal: goal,
      effectiveGoal: effectiveGoal,
      resolvedCore: resolvedCore,
      fallbackCore: resolution.fallbackCore,
      candidates: candidates,
      initialProfileId: initial.id,
      spreadMemberIds: spreadIds,
      autoSwitchedToMihomo: autoSwitchedToMihomo,
      warning: warning,
    );
  }

  static ServerProfile _pickInitialProfile({
    required List<ServerProfile> candidates,
    required ServerProfile anchorProfile,
    required AutoSelectGoal goal,
  }) {
    if (goal == AutoSelectGoal.firstWorking) {
      final firstAlive = candidates
          .where((p) => p.latencyMs == null || p.latencyMs! > 0)
          .firstOrNull;
      return firstAlive ?? candidates.first;
    }

    final withPing =
        candidates.where((p) => p.latencyMs != null && p.latencyMs! > 0).toList()
          ..sort((a, b) => a.latencyMs!.compareTo(b.latencyMs!));
    if (withPing.isNotEmpty) return withPing.first;

    return candidates.where((p) => p.id == anchorProfile.id).firstOrNull ??
        candidates.first;
  }

  static List<String> _pickInitialSpreadMembers(List<ServerProfile> candidates) {
    final withPing =
        candidates.where((p) => p.latencyMs != null && p.latencyMs! > 0).toList()
          ..sort((a, b) => a.latencyMs!.compareTo(b.latencyMs!));

    if (withPing.length >= 2) {
      final bestMs = withPing.first.latencyMs!;
      final withinRatio =
          withPing.where((p) => p.latencyMs! <= bestMs * 2).take(maxSpreadMembers).toList();
      if (withinRatio.length >= 2) {
        return withinRatio.map((p) => p.id).toList();
      }
      return withPing.take(maxSpreadMembers).map((p) => p.id).toList();
    }

    return candidates.take(maxSpreadMembers).map((p) => p.id).toList();
  }
}

/// Pure, deterministic evaluation engine implementing all 6 Hiddify 6.0 goals.
class AutoSelectEvaluator {
  const AutoSelectEvaluator._();

  static const int maxSpreadMembers = 3;
  static const double spreadAcceptableRatio = 2.0;

  static AutoSelectDecision evaluate({
    required AutoSelectGoal goal,
    required List<ServerProfile> orderedCandidates,
    required Map<String, NodeHealthMetrics> metricsById,
    required String? currentProfileId,
    List<String> currentSpreadIds = const [],
    int currentConsecutiveFailures = 0,
  }) {
    final alive = <ServerProfile>[];
    for (final p in orderedCandidates) {
      final m = metricsById[p.id];
      if (m != null && m.isAlive) alive.add(p);
    }

    if (alive.isEmpty) {
      return AutoSelectDecision(
        winnerProfileId: currentProfileId,
        shouldSwitch: false,
        spreadTopIds: currentSpreadIds,
        reason: 'Ни один сервер в пуле не ответил на проверку.',
      );
    }

    final currentMetrics =
        currentProfileId != null ? metricsById[currentProfileId] : null;
    final currentInPool =
        currentProfileId != null && orderedCandidates.any((p) => p.id == currentProfileId);
    final currentAlive =
        currentInPool && currentMetrics != null && currentMetrics.isAlive;

    switch (goal) {
      case AutoSelectGoal.firstWorking:
        // Strict list order: first working candidate wins.
        final first = alive.first;
        final m = metricsById[first.id]!;
        final changed = first.id != currentProfileId;
        return AutoSelectDecision(
          winnerProfileId: first.id,
          shouldSwitch: changed,
          winnerMetrics: m,
          reason: changed
              ? 'Первый рабочий по списку: ${first.name} (${m.latencyMs} мс).'
              : 'Остаёмся на первом рабочем: ${first.name} (${m.latencyMs} мс).',
        );

      case AutoSelectGoal.mostStable:
        // Stay on current node until it actually fails (2 consecutive misses
        // or no longer alive in this round).
        if (currentAlive && currentConsecutiveFailures < 2) {
          return AutoSelectDecision(
            winnerProfileId: currentProfileId,
            shouldSwitch: false,
            winnerMetrics: currentMetrics,
            reason:
                'Текущий узел стабилен (${currentMetrics.latencyMs} мс) — остаёмся на нём.',
          );
        }
        alive.sort(
          (a, b) => metricsById[a.id]!.latencyMs.compareTo(
                metricsById[b.id]!.latencyMs,
              ),
        );
        final best = alive.first;
        final m = metricsById[best.id]!;
        return AutoSelectDecision(
          winnerProfileId: best.id,
          shouldSwitch: best.id != currentProfileId,
          winnerMetrics: m,
          reason: currentProfileId == null
              ? 'Стартовый быстрый узел: ${best.name} (${m.latencyMs} мс).'
              : 'Текущий узел перестал отвечать — переходим на ${best.name} (${m.latencyMs} мс).',
        );

      case AutoSelectGoal.fastest:
        alive.sort(
          (a, b) => metricsById[a.id]!.latencyMs.compareTo(
                metricsById[b.id]!.latencyMs,
              ),
        );
        final best = alive.first;
        final bestM = metricsById[best.id]!;
        if (!currentAlive || best.id == currentProfileId) {
          return AutoSelectDecision(
            winnerProfileId: best.id,
            shouldSwitch: best.id != currentProfileId,
            winnerMetrics: bestM,
            reason: 'Самый быстрый узел: ${best.name} (${bestM.latencyMs} мс).',
          );
        }
        // Hysteresis: switch only when candidate is clearly faster
        // (at least max(50ms, 25% of current latency)).
        final curMs = currentMetrics.latencyMs;
        final threshold = (curMs * 0.25).round().clamp(50, 10000);
        if (curMs - bestM.latencyMs >= threshold) {
          return AutoSelectDecision(
            winnerProfileId: best.id,
            shouldSwitch: true,
            winnerMetrics: bestM,
            reason:
                '${best.name} (${bestM.latencyMs} мс) заметно быстрее текущего ($curMs мс).',
          );
        }
        return AutoSelectDecision(
          winnerProfileId: currentProfileId,
          shouldSwitch: false,
          winnerMetrics: currentMetrics,
          reason:
              'Разница в пределах порога (${bestM.latencyMs} vs $curMs мс) — остаёмся.',
        );

      case AutoSelectGoal.gaming:
      case AutoSelectGoal.streaming:
        alive.sort(
          (a, b) => metricsById[a.id]!.scoreFor(goal).compareTo(
                metricsById[b.id]!.scoreFor(goal),
              ),
        );
        final best = alive.first;
        final bestM = metricsById[best.id]!;
        if (!currentAlive || best.id == currentProfileId) {
          return AutoSelectDecision(
            winnerProfileId: best.id,
            shouldSwitch: best.id != currentProfileId,
            winnerMetrics: bestM,
            reason:
                '${best.name}: ${bestM.latencyMs} мс ± ${bestM.jitterMs ?? 0} мс.',
          );
        }
        final curScore = currentMetrics.scoreFor(goal);
        final bestScore = bestM.scoreFor(goal);
        final minDelta = goal == AutoSelectGoal.gaming ? 25.0 : 100.0;
        final ratio = goal == AutoSelectGoal.gaming ? 0.20 : 0.40;
        final threshold =
            (curScore * ratio) > minDelta ? (curScore * ratio) : minDelta;
        if (curScore - bestScore >= threshold) {
          return AutoSelectDecision(
            winnerProfileId: best.id,
            shouldSwitch: true,
            winnerMetrics: bestM,
            reason:
                'Узел ${best.name} ровнее (${bestM.latencyMs} ± ${bestM.jitterMs ?? 0} мс vs ${currentMetrics.latencyMs} ± ${currentMetrics.jitterMs ?? 0} мс).',
          );
        }
        return AutoSelectDecision(
          winnerProfileId: currentProfileId,
          shouldSwitch: false,
          winnerMetrics: currentMetrics,
          reason:
              'Текущий узел держит ровный пинг (${currentMetrics.latencyMs} ± ${currentMetrics.jitterMs ?? 0} мс).',
        );

      case AutoSelectGoal.spread:
        alive.sort(
          (a, b) => metricsById[a.id]!.latencyMs.compareTo(
                metricsById[b.id]!.latencyMs,
              ),
        );
        final minMs = metricsById[alive.first.id]!.latencyMs;
        final maxAcceptable = (minMs * spreadAcceptableRatio).round();
        var top = alive
            .where((p) => metricsById[p.id]!.latencyMs <= maxAcceptable)
            .take(maxSpreadMembers)
            .toList();
        if (top.length < 2 && alive.length >= 2) {
          top = alive.take(maxSpreadMembers).toList();
        }
        final topIds = top.map((p) => p.id).toList();

        // Only consider the spread set changed when the set of member IDs
        // actually differs (Hiddify 6.0 stability improvement: avoids
        // interrupting sticky hashes when order fluctuates slightly).
        final oldSet = currentSpreadIds.toSet();
        final newSet = topIds.toSet();
        final setChanged = oldSet.length != newSet.length ||
            !oldSet.containsAll(newSet);
        final primary = top.first;
        final primaryM = metricsById[primary.id]!;

        return AutoSelectDecision(
          winnerProfileId: primary.id,
          shouldSwitch: setChanged || primary.id != currentProfileId,
          spreadTopIds: topIds,
          spreadSetChanged: setChanged,
          winnerMetrics: primaryM,
          reason:
              'Распределение по ${topIds.length} узлам (лучший: ${primary.name}, ${primaryM.latencyMs} мс).',
        );
    }
  }
}
