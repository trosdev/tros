import 'vpn_protocol.dart';

/// Routing engines supported by tros.
enum VpnCoreType {
  auto('auto', 'AUTO', 'Автовыбор ядра'),
  singBox('sing-box', 'SING-BOX', 'Универсальное ядро (v1.12+)'),
  xray('xray', 'XRAY-CORE', 'XTLS / Reality / XHTTP (v25+)'),
  amneziaWg('amneziawg', 'AMNEZIAWG', 'Обфусцированный WireGuard'),
  mihomo('mihomo', 'MIHOMO', 'Clash.Meta YAML-маршрутизация');

  const VpnCoreType(this.id, this.badge, this.description);

  final String id;
  final String badge;
  final String description;

  bool get isConcrete => this != VpnCoreType.auto;

  String get displayName => switch (this) {
        VpnCoreType.auto => 'Авто',
        VpnCoreType.singBox => 'sing-box',
        VpnCoreType.xray => 'Xray',
        VpnCoreType.amneziaWg => 'AmneziaWG',
        VpnCoreType.mihomo => 'Mihomo',
      };

  static VpnCoreType fromId(String? id) {
    return VpnCoreType.values.firstWhere(
      (c) => c.id == id,
      orElse: () => VpnCoreType.auto,
    );
  }
}

/// Core compatibility report for a given profile.
class CoreCompatibility {
  const CoreCompatibility({
    required this.supported,
    this.reason,
  });

  final bool supported;
  final String? reason;

  static const ok = CoreCompatibility(supported: true);
}

/// Strict capability matrix so an incompatible profile is NEVER sent
/// to the wrong core or silently mangled into a direct leak.
class CoreCapabilities {
  const CoreCapabilities._();

  static CoreCompatibility check({
    required VpnCoreType core,
    required VpnProtocol protocol,
    required TransportType transport,
    required SecurityType security,
    VpnCoreType? rawCoreType,
    bool isChainHop = false,
  }) {
    if (core == VpnCoreType.auto) {
      return CoreCompatibility.ok;
    }

    if (protocol == VpnProtocol.raw) {
      if (rawCoreType == null) {
        return const CoreCompatibility(
          supported: false,
          reason: 'Для Raw-профиля не указано целевое ядро.',
        );
      }
      if (rawCoreType != core) {
        return CoreCompatibility(
          supported: false,
          reason:
              'Raw-конфиг привязан к ${rawCoreType.badge} и изолирован от ${core.badge}.',
        );
      }
      return CoreCompatibility.ok;
    }

    switch (core) {
      case VpnCoreType.singBox:
        if (transport == TransportType.xhttp) {
          return const CoreCompatibility(
            supported: false,
            reason: 'Транспорт XHTTP требует Xray-core.',
          );
        }
        if (security == SecurityType.vlessEncryption) {
          return const CoreCompatibility(
            supported: false,
            reason: 'Нативное VLESS Encryption требует Xray-core v25+.',
          );
        }
        if (protocol == VpnProtocol.amneziaWg) {
          return const CoreCompatibility(
            supported: false,
            reason: 'AmneziaWG требует ядро AmneziaWG.',
          );
        }
        return CoreCompatibility.ok;

      case VpnCoreType.xray:
        if (protocol == VpnProtocol.hysteria2 ||
            protocol == VpnProtocol.tuic ||
            protocol == VpnProtocol.amneziaWg ||
            protocol == VpnProtocol.ssh ||
            (!isChainHop && protocol == VpnProtocol.wireguard)) {
          return CoreCompatibility(
            supported: false,
            reason:
                'Протокол ${protocol.label} не поддерживается Xray-core — используйте sing-box или AmneziaWG.',
          );
        }
        if (transport == TransportType.quic ||
            transport == TransportType.http) {
          return CoreCompatibility(
            supported: false,
            reason:
                'Транспорт ${transport.label} не поддерживается Xray v25/v26 — используйте sing-box.',
          );
        }
        return CoreCompatibility.ok;

      case VpnCoreType.amneziaWg:
        if (protocol == VpnProtocol.amneziaWg ||
            protocol == VpnProtocol.wireguard) {
          return CoreCompatibility.ok;
        }
        return const CoreCompatibility(
          supported: false,
          reason: 'Ядро AmneziaWG работает только с WireGuard / AmneziaWG.',
        );

      case VpnCoreType.mihomo:
        if (transport == TransportType.xhttp) {
          return const CoreCompatibility(
            supported: false,
            reason: 'Транспорт XHTTP требует Xray-core.',
          );
        }
        if (transport == TransportType.httpUpgrade) {
          return const CoreCompatibility(
            supported: false,
            reason: 'HTTPUpgrade в tros используйте через sing-box или Xray-core.',
          );
        }
        if (security == SecurityType.vlessEncryption) {
          return const CoreCompatibility(
            supported: false,
            reason: 'Нативное VLESS Encryption требует Xray-core v25+.',
          );
        }
        if (protocol == VpnProtocol.amneziaWg ||
            protocol == VpnProtocol.ssh ||
            (!isChainHop && protocol == VpnProtocol.wireguard)) {
          return CoreCompatibility(
            supported: false,
            reason:
                'Протокол ${protocol.label} в tros используйте через AmneziaWG или sing-box.',
          );
        }
        return CoreCompatibility.ok;

      case VpnCoreType.auto:
        return CoreCompatibility.ok;
    }
  }

  /// Resolves the concrete core to run for a profile given preferred settings.
  ///
  /// For full context-aware resolution (including Chain hops, TUN/System Proxy,
  /// Split Tunnel, FakeIP, installed binaries, and Auto-select pool), use
  /// `CoreSelectionEngine.resolve(...)`.
  static VpnCoreType resolve({
    required VpnProtocol protocol,
    required TransportType transport,
    required SecurityType security,
    VpnCoreType? profilePreferredCore,
    VpnCoreType globalPreferredCore = VpnCoreType.auto,
    VpnCoreType? rawCoreType,
    bool preferXrayForTlsFragment = false,
  }) {
    if (protocol == VpnProtocol.raw &&
        rawCoreType != null &&
        rawCoreType.isConcrete) {
      return rawCoreType;
    }

    // 1. Honor global debug override if compatible.
    if (globalPreferredCore.isConcrete) {
      final compat = check(
        core: globalPreferredCore,
        protocol: protocol,
        transport: transport,
        security: security,
        rawCoreType: rawCoreType,
      );
      if (compat.supported) return globalPreferredCore;
    }

    // 2. Smart automatic selection by protocol & transport capabilities.
    if (protocol == VpnProtocol.amneziaWg) return VpnCoreType.amneziaWg;
    if (protocol == VpnProtocol.wireguard) return VpnCoreType.singBox;
    if (transport == TransportType.xhttp ||
        security == SecurityType.vlessEncryption) {
      return VpnCoreType.xray;
    }
    if (protocol == VpnProtocol.hysteria2 ||
        protocol == VpnProtocol.tuic ||
        protocol == VpnProtocol.ssh ||
        transport == TransportType.http ||
        transport == TransportType.quic) {
      return VpnCoreType.singBox;
    }
    // Prioritize Xray-core for VLESS + REALITY (native xtls/reality +
    // refraction-networking/utls instead of vanilla sing-box 1.14 post-quantum uTLS).
    if (protocol == VpnProtocol.vless && security == SecurityType.reality) {
      return VpnCoreType.xray;
    }
    // When TLS fragmentation is enabled in Auto core mode (single profile),
    // prefer Xray-core for TCP+TLS/REALITY protocols so `finalmask.tcp`
    // executes exact packets/length/delay.
    if (preferXrayForTlsFragment &&
        (protocol == VpnProtocol.vless ||
            protocol == VpnProtocol.vmess ||
            protocol == VpnProtocol.trojan) &&
        (security == SecurityType.tls || security == SecurityType.reality) &&
        transport != TransportType.quic &&
        transport != TransportType.udp) {
      return VpnCoreType.xray;
    }
    // Default universal core for VLESS/VMess/Trojan/SS.
    return VpnCoreType.singBox;
  }
}
