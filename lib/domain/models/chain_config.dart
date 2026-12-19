import 'app_settings.dart';
import 'server_profile.dart';
import 'vpn_core_type.dart';
import 'vpn_protocol.dart';

/// Mode for an individual entry or exit node.
enum ChainHopMode {
  disabled('disabled', 'Отключить'),
  warp('warp', 'Cloudflare WARP'),
  profile('profile', 'Другой профиль');

  const ChainHopMode(this.id, this.label);

  final String id;
  final String label;

  static ChainHopMode fromId(String? id) {
    return ChainHopMode.values.firstWhere(
      (m) => m.id == id,
      orElse: () => ChainHopMode.disabled,
    );
  }
}

/// Persisted Cloudflare WARP WireGuard credentials (auto-registered via Cloudflare API).
class WarpAccount {
  const WarpAccount({
    required this.accountId,
    required this.accessToken,
    required this.privateKey,
    required this.publicKey,
    this.peerPublicKey = defaultPeerPublicKey,
    this.ipv4 = '172.16.0.2/32',
    this.ipv6 = '2606:4700:110::2/128',
    this.reserved = const [0, 0, 0],
    this.endpoint = defaultEndpoint,
    this.licenseKey = '',
    this.mtu = 1280,
    this.registeredAt,
  });

  static const defaultPeerPublicKey =
      'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
  static const defaultEndpoint = 'engage.cloudflareclient.com:2408';

  final String accountId;
  final String accessToken;
  final String privateKey;
  final String publicKey;
  final String peerPublicKey;
  final String ipv4;
  final String ipv6;
  final List<int> reserved;
  final String endpoint;
  final String licenseKey;
  final int mtu;
  final DateTime? registeredAt;

  bool get isValid =>
      privateKey.trim().isNotEmpty &&
      peerPublicKey.trim().isNotEmpty &&
      ipv4.trim().isNotEmpty;

  /// Parses an `host:port` (or `[ipv6]:port`) endpoint string.
  static (String host, int port) parseEndpoint(String raw) {
    final trimmed = raw.trim().isEmpty ? defaultEndpoint : raw.trim();
    if (trimmed.startsWith('[')) {
      final close = trimmed.indexOf(']');
      if (close > 1) {
        final host = trimmed.substring(1, close);
        final rest = trimmed.substring(close + 1);
        final port =
            int.tryParse(rest.startsWith(':') ? rest.substring(1) : rest) ??
                2408;
        return (host, port.clamp(1, 65535));
      }
    }
    final colon = trimmed.lastIndexOf(':');
    if (colon > 0 && trimmed.indexOf(':') == colon) {
      final host = trimmed.substring(0, colon).trim();
      final port = int.tryParse(trimmed.substring(colon + 1).trim()) ?? 2408;
      if (host.isNotEmpty) return (host, port.clamp(1, 65535));
    }
    return (trimmed, 2408);
  }

  /// Converts this WARP account into a canonical WireGuard [ServerProfile]
  /// with Cloudflare's 3-byte `reserved` client_id so sing-box, Xray, and
  /// Mihomo builders handle WARP natively without special-case hacks.
  ServerProfile toServerProfile({
    String? customEndpoint,
    int? customMtu,
  }) {
    final effectiveEndpoint =
        (customEndpoint != null && customEndpoint.trim().isNotEmpty)
            ? customEndpoint.trim()
            : endpoint;
    final (host, port) = parseEndpoint(effectiveEndpoint);
    final v4 = ipv4.contains('/') ? ipv4 : '$ipv4/32';
    final v6 = ipv6.isEmpty
        ? ''
        : (ipv6.contains('/') ? ipv6 : '$ipv6/128');
    final localAddrs = v6.isEmpty ? v4 : '$v4, $v6';

    return ServerProfile(
      id: '__tros_warp__',
      name: 'Cloudflare WARP',
      protocol: VpnProtocol.wireguard,
      address: host,
      port: port,
      uuidOrPassword: privateKey,
      publicKey: peerPublicKey,
      transport: TransportType.udp,
      security: SecurityType.none,
      extraParams: {
        'address': localAddrs,
        'mtu': customMtu ?? mtu,
        'allowedIps': '0.0.0.0/0, ::/0',
        'persistentKeepalive': 25,
        'reserved': reserved.length == 3 ? reserved : const [0, 0, 0],
        'isWarp': true,
      },
      preferredCore: VpnCoreType.auto,
      createdAt: registeredAt ?? DateTime(2026),
    );
  }

  /// Lightweight placeholder WireGuard profile used strictly for synchronous,
  /// zero-I/O core-capability resolution before first-time WARP registration.
  static ServerProfile placeholderProfile() => ServerProfile(
        id: '__tros_warp__',
        name: 'Cloudflare WARP',
        protocol: VpnProtocol.wireguard,
        address: 'engage.cloudflareclient.com',
        port: 2408,
        transport: TransportType.udp,
        security: SecurityType.none,
        createdAt: DateTime(2026),
      );

  WarpAccount copyWith({
    String? accountId,
    String? accessToken,
    String? privateKey,
    String? publicKey,
    String? peerPublicKey,
    String? ipv4,
    String? ipv6,
    List<int>? reserved,
    String? endpoint,
    String? licenseKey,
    int? mtu,
    DateTime? registeredAt,
  }) {
    return WarpAccount(
      accountId: accountId ?? this.accountId,
      accessToken: accessToken ?? this.accessToken,
      privateKey: privateKey ?? this.privateKey,
      publicKey: publicKey ?? this.publicKey,
      peerPublicKey: peerPublicKey ?? this.peerPublicKey,
      ipv4: ipv4 ?? this.ipv4,
      ipv6: ipv6 ?? this.ipv6,
      reserved: reserved ?? this.reserved,
      endpoint: endpoint ?? this.endpoint,
      licenseKey: licenseKey ?? this.licenseKey,
      mtu: mtu ?? this.mtu,
      registeredAt: registeredAt ?? this.registeredAt,
    );
  }

  Map<String, dynamic> toJson() => {
        'accountId': accountId,
        'accessToken': accessToken,
        'privateKey': privateKey,
        'publicKey': publicKey,
        'peerPublicKey': peerPublicKey,
        'ipv4': ipv4,
        'ipv6': ipv6,
        'reserved': reserved,
        'endpoint': endpoint,
        'licenseKey': licenseKey,
        'mtu': mtu,
        'registeredAt': registeredAt?.toIso8601String(),
      };

  factory WarpAccount.fromJson(Map<String, dynamic> json) {
    final rawReserved = (json['reserved'] as List<dynamic>?)
            ?.map((e) => (e as num).toInt().clamp(0, 255))
            .toList() ??
        const [0, 0, 0];
    return WarpAccount(
      accountId: json['accountId'] as String? ?? '',
      accessToken: json['accessToken'] as String? ?? '',
      privateKey: json['privateKey'] as String? ?? '',
      publicKey: json['publicKey'] as String? ?? '',
      peerPublicKey:
          (json['peerPublicKey'] as String?)?.trim().isNotEmpty == true
              ? (json['peerPublicKey'] as String).trim()
              : defaultPeerPublicKey,
      ipv4: (json['ipv4'] as String?)?.trim().isNotEmpty == true
          ? (json['ipv4'] as String).trim()
          : '172.16.0.2/32',
      ipv6: (json['ipv6'] as String?)?.trim() ?? '2606:4700:110::2/128',
      reserved: rawReserved.length == 3 ? rawReserved : const [0, 0, 0],
      endpoint: (json['endpoint'] as String?)?.trim().isNotEmpty == true
          ? (json['endpoint'] as String).trim()
          : defaultEndpoint,
      licenseKey: (json['licenseKey'] as String?)?.trim() ?? '',
      mtu: ((json['mtu'] as num?)?.toInt() ?? 1280).clamp(1200, 1500),
      registeredAt: DateTime.tryParse(json['registeredAt'] as String? ?? ''),
    );
  }
}

/// Resolved runtime hops passed to core config builders.
///
/// Traffic path:
///   App -> [exitHop] (detour -> main) -> [main] (detour -> entryHop) -> [entryHop] -> Internet
///
/// Final external IP belongs to [exitHop] when present, otherwise to main profile.
class ChainContext {
  const ChainContext({
    this.entryHop,
    this.exitHop,
  });

  /// Entry node reached directly from the local network.
  /// The main profile connects *through* [entryHop].
  final ServerProfile? entryHop;

  /// The exit node is reached through the main profile.
  /// Websites see the IP address of [exitHop].
  final ServerProfile? exitHop;

  bool get hasEntry => entryHop != null;
  bool get hasExit => exitHop != null;
  bool get isEmpty => entryHop == null && exitHop == null;
  bool get isNotEmpty => !isEmpty;
}

/// Centralized loop-safe resolver for 2-hop and 3-hop Chain configurations.
/// Shared by UI pickers, config preview, and CoreOrchestrator connect.
class ChainResolver {
  const ChainResolver._();

  static bool isChainableProfile(ServerProfile p) =>
      p.protocol != VpnProtocol.raw && p.protocol != VpnProtocol.amneziaWg;

  static List<ServerProfile> eligibleProfilesForExit({
    required List<ServerProfile> allProfiles,
    required String? mainProfileId,
    required ChainHopMode entryMode,
    required String? entryProfileId,
  }) {
    final blockedEntryId =
        entryMode == ChainHopMode.profile ? entryProfileId : null;
    return allProfiles.where((p) {
      if (!isChainableProfile(p)) return false;
      if (mainProfileId != null && p.id == mainProfileId) return false;
      if (blockedEntryId != null && p.id == blockedEntryId) return false;
      return true;
    }).toList();
  }

  static List<ServerProfile> eligibleProfilesForEntry({
    required List<ServerProfile> allProfiles,
    required String? mainProfileId,
    required ChainHopMode exitMode,
    required String? exitProfileId,
  }) {
    final blockedExitId =
        exitMode == ChainHopMode.profile ? exitProfileId : null;
    return allProfiles.where((p) {
      if (!isChainableProfile(p)) return false;
      if (mainProfileId != null && p.id == mainProfileId) return false;
      if (blockedExitId != null && p.id == blockedExitId) return false;
      return true;
    }).toList();
  }

  static ({ChainContext chain, List<String> warnings}) resolve({
    required ServerProfile mainProfile,
    required AppSettings settings,
    required List<ServerProfile> allProfiles,
    WarpAccount? warpAccount,
  }) {
    if (!settings.hasChainEnabled) {
      return (chain: const ChainContext(), warnings: const []);
    }

    final warnings = <String>[];
    ServerProfile? entryHop;
    ServerProfile? exitHop;

    // 1. Resolve the entry node.
    switch (settings.chainEntryMode) {
      case ChainHopMode.disabled:
        break;
      case ChainHopMode.warp:
        if (warpAccount != null && warpAccount.isValid) {
          entryHop = warpAccount.toServerProfile(
            customEndpoint: settings.warpEndpoint,
          );
        } else {
          warnings.add(
            'Входной слой Cloudflare WARP не зарегистрирован и пропущен.',
          );
        }
      case ChainHopMode.profile:
        final id = settings.chainEntryProfileId;
        if (id == null || id.isEmpty) {
          warnings.add('Входной профиль цепи не выбран.');
        } else if (id == mainProfile.id) {
          warnings.add(
            'Защита от зацикливания: входной узел совпадает с основным профилем и пропущен.',
          );
        } else {
          final found = allProfiles.where((p) => p.id == id).firstOrNull;
          if (found == null) {
            warnings.add('Выбранный входной профиль цепи не найден.');
          } else if (!isChainableProfile(found)) {
            warnings.add(
              'Профиль «${found.name}» (${found.protocol.label}) нельзя использовать в цепи.',
            );
          } else {
            entryHop = found;
          }
        }
    }

    // 2. Resolve the exit node.
    switch (settings.chainExitMode) {
      case ChainHopMode.disabled:
        break;
      case ChainHopMode.warp:
        if (settings.chainEntryMode == ChainHopMode.warp && entryHop != null) {
          warnings.add(
            'Защита от коллизии: WARP уже используется на входе — выходной WARP пропущен.',
          );
        } else if (warpAccount != null && warpAccount.isValid) {
          exitHop = warpAccount.toServerProfile(
            customEndpoint: settings.warpEndpoint,
          );
        } else {
          warnings.add(
            'Выходной слой Cloudflare WARP не зарегистрирован и пропущен.',
          );
        }
      case ChainHopMode.profile:
        final id = settings.chainExitProfileId;
        if (id == null || id.isEmpty) {
          warnings.add('Выходной профиль цепи не выбран.');
        } else if (id == mainProfile.id) {
          warnings.add(
            'Защита от зацикливания: выходной узел совпадает с основным профилем и пропущен.',
          );
        } else if (entryHop != null && entryHop.id == id) {
          warnings.add(
            'Защита от зацикливания: выходной узел совпадает с входным и пропущен.',
          );
        } else {
          final found = allProfiles.where((p) => p.id == id).firstOrNull;
          if (found == null) {
            warnings.add('Выбранный выходной профиль цепи не найден.');
          } else if (!isChainableProfile(found)) {
            warnings.add(
              'Профиль «${found.name}» (${found.protocol.label}) нельзя использовать в цепи.',
            );
          } else {
            exitHop = found;
          }
        }
    }

    return (
      chain: ChainContext(entryHop: entryHop, exitHop: exitHop),
      warnings: warnings,
    );
  }

  /// Synchronous, zero-I/O preview of the active Chain hops for deterministic
  /// core selection (substitutes a lightweight WireGuard placeholder when WARP
  /// is selected but hasn't been registered yet).
  static ChainContext resolveForCoreSelection({
    required ServerProfile mainProfile,
    required AppSettings settings,
    required List<ServerProfile> allProfiles,
    WarpAccount? warpAccount,
  }) {
    if (!settings.hasChainEnabled) return const ChainContext();
    final effectiveWarp = (warpAccount != null && warpAccount.isValid)
        ? warpAccount
        : const WarpAccount(
            accountId: '__placeholder__',
            accessToken: '',
            privateKey: 'placeholder',
            publicKey: 'placeholder',
          );
    return resolve(
      mainProfile: mainProfile,
      settings: settings,
      allProfiles: allProfiles,
      warpAccount: effectiveWarp,
    ).chain;
  }
}
