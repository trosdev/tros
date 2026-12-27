import 'app_settings.dart';
import 'auto_select_config.dart';
import 'chain_config.dart';
import 'routing_rule.dart';
import 'server_profile.dart';
import 'tls_tricks_config.dart';
import 'vpn_core_type.dart';
import 'vpn_protocol.dart';
import 'xray_tun_plan.dart';

/// Deterministic, zero-I/O result of automatic core selection.
class CoreResolution {
  const CoreResolution({
    required this.primaryCore,
    this.fallbackCore,
    required this.reason,
    this.warning,
    this.incompatibilityError,
    this.isDebugOverride = false,
    this.downgradedSpreadForDpi = false,
    this.autoSwitchedToMihomo = false,
  });

  /// Primary core selected by the deterministic priority matrix.
  final VpnCoreType primaryCore;

  /// At-most-one silent fallback core (`sing-box ↔ Xray`, `Mihomo → sing-box`,
  /// or `AmneziaWG → sing-box` for plain WireGuard). Always `null` for Raw
  /// profiles and explicit Debug Overrides.
  final VpnCoreType? fallbackCore;

  /// Human-readable explanation for orchestrator logs.
  final String reason;

  /// Non-fatal informational notice (e.g. Spread rolled back due to TLS fragmentation).
  final String? warning;

  /// Fatal deterministic conflict detected before spawning any process
  /// (e.g. Chain combining XHTTP with Hysteria2).
  final String? incompatibilityError;

  /// True when the explicit deep-Settings debug override (`globalCore`) won.
  final bool isDebugOverride;

  /// True when TLS fragmentation / XHTTP took priority over Auto-select Spread.
  final bool downgradedSpreadForDpi;

  /// True when Auto-select Spread automatically selected Mihomo.
  final bool autoSwitchedToMihomo;

  bool get isCompatible => incompatibilityError == null;
}

/// Pure, O(1), zero-CPU/battery deterministic core selector used uniformly across
/// CoreOrchestrator, AutoSelectPoolResolver, UI screens, Config Preview, and testers.
///
/// Priority matrix (Auto mode):
///   1. Raw profile (`VpnProtocol.raw`) → bound `rawCoreType` (no fallback)
///   2. Explicit deep-Settings debug override (`globalCore != auto`) → honored if compatible
///   3. AmneziaWG (obfuscated) → `AmneziaWG`; plain WireGuard → `AmneziaWG` if installed
///      and no incompatible features (Chain / System Proxy / Split / FakeIP / proxy ports),
///      otherwise `sing-box`
///   4. Clash/Mihomo YAML profiles (handled via Raw `mihomo`) → `Mihomo`
///   5. Xray-only protocols/transports (`xhttp`/`splithttp`, `vlessEncryption`) on main
///      or any Chain hop → `Xray`
///   6. QUIC / Hysteria2 / TUIC on main or any Chain hop → `sing-box` (or `Mihomo` for Spread)
///   7. Enabled TLS Fragmentation on outer TCP+TLS/REALITY hop:
///      - with Spread → `Xray` (TLS fragmentation priority; Spread downgrades to Most stable)
///      - with VLESS + REALITY → `Xray` (native `xtls/reality` + `finalmask.tcp`)
///      - with regular multi-node Auto-select (non-REALITY) → `sing-box` (native fragment + Clash API)
///      - with single profile → `Xray` (`finalmask.tcp` exact packets/length/delay)
///   8. Multi-node Auto-select Spread (without TLS fragmentation) → `Mihomo`
///   9. VLESS + REALITY (on main or any Chain hop) → `Xray` (native `xtls/reality` +
///      `refraction-networking/utls`, fallback `sing-box`), avoiding vanilla
///      sing-box 1.14 post-quantum `X25519MLKEM768` ClientHello issues under TSPU
///  10. Everything else (VLESS+TLS, Trojan, VMess, Shadowsocks) → `sing-box`
class CoreSelectionEngine {
  const CoreSelectionEngine._();

  static CoreResolution resolve({
    required ServerProfile profile,
    required AppSettings settings,
    List<RoutingRule> rules = const [],
    ChainContext? chain,
    Set<VpnCoreType>? installedCores,
    bool multiNodeAutoSelect = false,
    bool hasSpreadCandidatesForMihomo = true,
  }) {
    final eff = settings.effectiveForCore;
    final effRules = rules.isEmpty ? const <RoutingRule>[] : settings.effectiveRulesForCore(rules);
    final entryHop = chain?.entryHop;
    final exitHop = chain?.exitHop;

    final allHops = <(ServerProfile hop, bool isChain)>[
      (profile, false),
      for (final d in profile.detourChainProfiles) (d, true),
      if (entryHop != null) ...[
        (entryHop, true),
        for (final d in entryHop.detourChainProfiles) (d, true),
      ],
      if (exitHop != null) ...[
        (exitHop, true),
        for (final d in exitHop.detourChainProfiles) (d, true),
      ],
    ];

    bool coreSupportsAll(VpnCoreType core) {
      for (final (hop, isChain) in allHops) {
        final compat = CoreCapabilities.check(
          core: core,
          protocol: hop.protocol,
          transport: hop.transport,
          security: hop.security,
          rawCoreType: hop.rawCoreType,
          isChainHop: isChain,
        );
        if (!compat.supported) return false;
      }
      return true;
    }

    bool coreAvailable(VpnCoreType core) {
      return installedCores == null || installedCores.contains(core);
    }

    // 1. Raw profile is strictly bound to its target core (including Clash/Mihomo YAML).
    if (profile.protocol == VpnProtocol.raw) {
      final raw = profile.rawCoreType;
      if (raw == null || !raw.isConcrete) {
        return const CoreResolution(
          primaryCore: VpnCoreType.singBox,
          reason: 'Raw-профиль без указанного ядра',
          incompatibilityError: 'Для Raw-профиля не указано целевое ядро.',
        );
      }
      return CoreResolution(
        primaryCore: raw,
        fallbackCore: null,
        reason: raw == VpnCoreType.mihomo
            ? 'Clash/Mihomo YAML-профиль → Mihomo'
            : 'Raw-конфиг привязан к ${raw.displayName}',
      );
    }

    // A native VLESS/REALITY request must surface a missing Xray in setup,
    // even when sing-box is the only installed core or a pool prefers it.
    if (XrayTunPlan.explicitlyRequested(profile, settings)) {
      return CoreResolution(
        primaryCore: VpnCoreType.xray,
        isDebugOverride: settings.globalCore == VpnCoreType.xray,
        reason: 'Xray Native TUN',
      );
    }

    // 2. Deep-Settings debug override (`globalCore != auto`).
    String? debugBypassWarning;
    if (settings.globalCore.isConcrete) {
      if (coreSupportsAll(settings.globalCore)) {
        return CoreResolution(
          primaryCore: settings.globalCore,
          fallbackCore: null,
          isDebugOverride: true,
          reason:
              'Отладочный выбор ядра: ${settings.globalCore.displayName}',
        );
      }
      debugBypassWarning =
          'Отладочное ядро ${settings.globalCore.displayName} несовместимо с этим профилем или цепью — применён автовыбор.';
    }

    // 3. AmneziaWG (with obfuscation) & plain WireGuard (Variant A).
    if (profile.protocol == VpnProtocol.amneziaWg) {
      return CoreResolution(
        primaryCore: VpnCoreType.amneziaWg,
        fallbackCore: null,
        warning: debugBypassWarning,
        reason: 'Для параметров профиля выбрано ядро AmneziaWG',
      );
    }

    if (profile.protocol == VpnProtocol.wireguard) {
      final hasChain = (chain != null && chain.isNotEmpty) ||
          settings.hasChainEnabled ||
          profile.hasDetourChain;
      final hasAppSplit = eff.routingMode == RoutingMode.rule &&
          eff.splitTunnelMode != SplitTunnelMode.disabled &&
          eff.splitTunnelApps.isNotEmpty;
      final hasSiteSplit = eff.routingMode == RoutingMode.rule &&
          eff.siteSplitMode != SplitTunnelMode.disabled &&
          eff.siteSplitEntries.isNotEmpty;
      final hasProxyPorts = eff.lanSharingEnabled ||
          eff.isDirectPortActive ||
          (eff.localProxyEnabled && eff.keepLocalProxyInTun);

      // P1.14: Native AmneziaWG tunnel service cannot execute domain/IP routing
      // rules (bypassRu, blockAds, custom rules, or direct mode). When any
      // routing rule is active, route plain WireGuard to sing-box so rules work.
      var ruRuleActive = eff.bypassRu;
      var adsRuleActive = eff.blockAds;
      var hasCustomRoutingRules = false;
      if (effRules.isNotEmpty) {
        final ruRule = effRules
            .where((r) => r.builtInKey == BuiltInRuleKeys.ru)
            .firstOrNull;
        if (ruRule != null) ruRuleActive = ruRule.enabled;
        final adsRule = effRules
            .where((r) => r.builtInKey == BuiltInRuleKeys.ads)
            .firstOrNull;
        if (adsRule != null) adsRuleActive = adsRule.enabled;
        hasCustomRoutingRules = effRules.any(
          (r) =>
              r.enabled &&
              r.builtInKey != BuiltInRuleKeys.lan &&
              r.builtInKey != BuiltInRuleKeys.ru &&
              r.builtInKey != BuiltInRuleKeys.ads,
        );
      }
      final needsRoutingEngine = eff.routingMode == RoutingMode.direct ||
          (eff.routingMode == RoutingMode.rule &&
              (ruRuleActive || adsRuleActive || hasCustomRoutingRules));

      final awgInstalled = coreAvailable(VpnCoreType.amneziaWg);

      if (awgInstalled &&
          !hasChain &&
          eff.connectionMode == ConnectionMode.tun &&
          !hasAppSplit &&
          !hasSiteSplit &&
          !needsRoutingEngine &&
          !eff.enableFakeDns &&
          !hasProxyPorts) {
        return CoreResolution(
          primaryCore: VpnCoreType.amneziaWg,
          fallbackCore:
              coreSupportsAll(VpnCoreType.singBox) ? VpnCoreType.singBox : null,
          warning: debugBypassWarning,
          reason: 'WireGuard (чистый TUN) → AmneziaWG',
        );
      }

      // WireGuard + Routing rules / Chain / System Proxy / Split / FakeIP or missing amneziawg.exe -> sing-box.
      // Guard against incompatible XHTTP chain hop with WireGuard main profile.
      if (!coreSupportsAll(VpnCoreType.singBox)) {
        return const CoreResolution(
          primaryCore: VpnCoreType.singBox,
          reason: 'Конфликт WireGuard с XHTTP в цепи',
          incompatibilityError:
              'Несовместимая цепь: основной профиль WireGuard требует sing-box, а узел в цепи использует XHTTP / VLESS Encryption (только Xray-core).',
        );
      }

      final wgReason = !awgInstalled
          ? 'WireGuard → sing-box (ядро AmneziaWG не установлено)'
          : needsRoutingEngine
              ? 'WireGuard → sing-box (активны правила маршрутизации: РФ/реклама/пользовательские)'
              : 'WireGuard → sing-box (активна Цепь / System Proxy / Split / FakeIP)';
      return CoreResolution(
        primaryCore: VpnCoreType.singBox,
        fallbackCore: null,
        warning: debugBypassWarning,
        reason: wgReason,
      );
    }

    // 4. Hard protocol/transport constraints across main profile + Chain hops.
    final needsXrayHard = allHops.any(
      (e) =>
          e.$1.transport == TransportType.xhttp ||
          e.$1.security == SecurityType.vlessEncryption,
    );
    final needsNonXrayHard = allHops.any(
      (e) =>
          e.$1.protocol == VpnProtocol.hysteria2 ||
          e.$1.protocol == VpnProtocol.tuic ||
          e.$1.protocol == VpnProtocol.ssh ||
          e.$1.transport == TransportType.quic ||
          e.$1.transport == TransportType.http,
    );

    if (needsXrayHard && needsNonXrayHard) {
      return const CoreResolution(
        primaryCore: VpnCoreType.singBox,
        reason: 'Конфликт протоколов в цепи',
        incompatibilityError:
            'Несовместимая цепь: XHTTP / VLESS Encryption поддерживается только в Xray-core, а Hysteria2 / TUIC / SSH / QUIC / HTTP — только в sing-box. Выберите совместимые узлы в разделе «Цепь».',
      );
    }

    final isAutoPool = multiNodeAutoSelect && !settings.autoSelectManualOverride;
    final isSpreadRequested =
        isAutoPool && settings.autoSelectGoal == AutoSelectGoal.spread;

    if (needsXrayHard) {
      final spreadWarn = isSpreadRequested
          ? 'Узел XHTTP / VLESS Encryption требует Xray-core — режим «Распределение» временно переведён в «Самый стабильный».'
          : debugBypassWarning;
      return CoreResolution(
        primaryCore: VpnCoreType.xray,
        fallbackCore: null,
        warning: spreadWarn,
        downgradedSpreadForDpi: isSpreadRequested,
        reason: 'XHTTP / VLESS Encryption → Xray-core',
      );
    }

    // Outer hop talking directly to the ISP determines whether TCP+TLS
    // fragmentation actually has an effect on the wire.
    final outerHop = entryHop != null
        ? (entryHop.detourChainProfiles.isNotEmpty
            ? entryHop.detourChainProfiles.last
            : entryHop)
        : (profile.detourChainProfiles.isNotEmpty
            ? profile.detourChainProfiles.last
            : profile);
    final wantsFragment =
        eff.tlsFragmentEnabled || outerHop.hasProfileTlsFragment;
    final outerTcpTlsFragmentable = wantsFragment &&
        TlsTricksHelper.isTcpTlsFragmentable(
          protocol: outerHop.protocol,
          transport: outerHop.transport,
          security: outerHop.security,
        );
    final hasVlessReality = allHops.any(
      (e) =>
          e.$1.protocol == VpnProtocol.vless &&
          e.$1.security == SecurityType.reality,
    );

    if (needsNonXrayHard) {
      // Hysteria2 / TUIC / QUIC cannot run on Xray, but Mihomo supports Hy2/TUIC for Spread.
      if (isSpreadRequested &&
          !outerTcpTlsFragmentable &&
          coreAvailable(VpnCoreType.mihomo) &&
          coreSupportsAll(VpnCoreType.mihomo) &&
          hasSpreadCandidatesForMihomo) {
        return CoreResolution(
          primaryCore: VpnCoreType.mihomo,
          fallbackCore:
              coreSupportsAll(VpnCoreType.singBox) ? VpnCoreType.singBox : null,
          warning: debugBypassWarning,
          autoSwitchedToMihomo: true,
          reason: 'Auto-select «Распределение» → Mihomo',
        );
      }
      return CoreResolution(
        primaryCore: VpnCoreType.singBox,
        fallbackCore: null,
        warning: debugBypassWarning,
        reason: '${profile.protocol.label} / QUIC → sing-box',
      );
    }

    // 5. TLS fragmentation and automatic node selection.
    //    - Fragmentation + Spread -> TLS fragmentation priority: Xray (Spread rolls back to Most stable)
    //    - Fragmentation + VLESS+REALITY -> Xray (native xtls/reality + finalmask.tcp)
    //    - Fragmentation + regular multi-node Auto-select (non-REALITY) -> sing-box (native fragment + Clash API)
    //    - Fragmentation + single profile -> Xray (exact finalmask.tcp)
    if (outerTcpTlsFragmentable) {
      if (isSpreadRequested &&
          coreAvailable(VpnCoreType.xray) &&
          coreSupportsAll(VpnCoreType.xray)) {
        return CoreResolution(
          primaryCore: VpnCoreType.xray,
          fallbackCore:
              coreSupportsAll(VpnCoreType.singBox) ? VpnCoreType.singBox : null,
          warning:
              'Для фрагментации TLS выбран Xray-core. Вместо «Распределения» временно включён режим «Самый стабильный».',
          downgradedSpreadForDpi: true,
          reason:
              'Фрагментация TLS приоритетнее «Распределения» → Xray-core (finalmask.tcp)',
        );
      }
      if (hasVlessReality &&
          coreAvailable(VpnCoreType.xray) &&
          coreSupportsAll(VpnCoreType.xray)) {
        return CoreResolution(
          primaryCore: VpnCoreType.xray,
          fallbackCore:
              coreSupportsAll(VpnCoreType.singBox) ? VpnCoreType.singBox : null,
          warning: debugBypassWarning,
          reason:
              'VLESS + REALITY + фрагментация TLS → Xray-core (нативный xtls/reality + finalmask.tcp)',
        );
      }
      if (isAutoPool && coreSupportsAll(VpnCoreType.singBox)) {
        return CoreResolution(
          primaryCore: VpnCoreType.singBox,
          fallbackCore:
              coreSupportsAll(VpnCoreType.xray) ? VpnCoreType.xray : null,
          warning: debugBypassWarning,
          reason:
              'Фрагментация TLS + мульти-узловой Auto-select → sing-box (нативная фрагментация + Clash API)',
        );
      }
      if (coreAvailable(VpnCoreType.xray) &&
          coreSupportsAll(VpnCoreType.xray)) {
        return CoreResolution(
          primaryCore: VpnCoreType.xray,
          fallbackCore:
              coreSupportsAll(VpnCoreType.singBox) ? VpnCoreType.singBox : null,
          warning: debugBypassWarning,
          reason: 'Точная фрагментация TLS (finalmask.tcp) → Xray-core',
        );
      }
    }

    // 6. Auto-select Spread without TLS fragmentation -> Mihomo (consistent-hashing).
    if (isSpreadRequested &&
        coreAvailable(VpnCoreType.mihomo) &&
        coreSupportsAll(VpnCoreType.mihomo) &&
        hasSpreadCandidatesForMihomo) {
      return CoreResolution(
        primaryCore: VpnCoreType.mihomo,
        fallbackCore:
            coreSupportsAll(VpnCoreType.singBox) ? VpnCoreType.singBox : null,
        warning: debugBypassWarning,
        autoSwitchedToMihomo: true,
        reason: 'Auto-select «Распределение» (consistent-hashing) → Mihomo',
      );
    }

    // 7. VLESS + REALITY -> prioritize Xray-core (native xtls/reality +
    //    refraction-networking/utls) with 1x silent fallback to sing-box.
    //    Avoids vanilla sing-box 1.14 post-quantum X25519MLKEM768 ClientHello
    //    stalls / TSPU rate-limiting on Russian ISPs.
    if (hasVlessReality &&
        coreAvailable(VpnCoreType.xray) &&
        coreSupportsAll(VpnCoreType.xray)) {
      return CoreResolution(
        primaryCore: VpnCoreType.xray,
        fallbackCore:
            coreSupportsAll(VpnCoreType.singBox) ? VpnCoreType.singBox : null,
        warning: debugBypassWarning,
        reason: 'VLESS + REALITY → Xray-core (нативный xtls/reality)',
      );
    }

    // 8. Default universal core (VLESS+TLS, Trojan, VMess, Shadowsocks) -> sing-box
    //    with silent 1x fallback to Xray when compatible.
    return CoreResolution(
      primaryCore: VpnCoreType.singBox,
      fallbackCore:
          coreSupportsAll(VpnCoreType.xray) ? VpnCoreType.xray : null,
      warning: debugBypassWarning,
      reason: 'Универсальный профиль (${profile.protocol.label}) → sing-box',
    );
  }
}
