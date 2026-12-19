import 'app_settings.dart';
import 'chain_config.dart';
import 'core_selection_engine.dart';
import 'vpn_core_type.dart';
import 'vpn_protocol.dart';

/// Canonical, core-agnostic representation of a server profile.
/// Each core's ConfigBuilder compiles this model into an isolated runtime
/// configuration so switching cores never mutates or corrupts user profiles.
class ServerProfile {
  const ServerProfile({
    required this.id,
    required this.name,
    required this.protocol,
    required this.address,
    required this.port,
    this.subscriptionId,
    this.uuidOrPassword = '',
    this.encryption = 'none',
    this.flow = '',
    this.transport = TransportType.tcp,
    this.security = SecurityType.none,
    this.sni = '',
    this.fingerprint = 'chrome',
    this.alpn = const [],
    this.allowInsecure = false,
    this.publicKey = '',
    this.shortId = '',
    this.spiderX = '',
    this.path = '',
    this.host = '',
    this.serviceName = '',
    this.xhttpMode = 'auto',
    this.ssMethod = '2022-blake3-aes-128-gcm',
    this.extraParams = const {},
    this.preferredCore = VpnCoreType.auto,
    this.rawCoreType,
    this.rawConfig,
    this.countryCode = '',
    this.latencyMs,
    this.downloadMbps,
    this.uploadMbps,
    this.isProtected = false,
    this.encryptedBlob,
    this.isDemo = false,
    required this.createdAt,
  });

  final String id;
  final String name;
  final String? subscriptionId;
  final VpnProtocol protocol;
  final String address;
  final int port;
  final String uuidOrPassword;
  final String encryption;
  final String flow;
  final TransportType transport;
  final SecurityType security;
  final String sni;
  final String fingerprint;
  final List<String> alpn;
  final bool allowInsecure;
  final String publicKey;
  final String shortId;
  final String spiderX;
  final String path;
  final String host;
  final String serviceName;
  final String xhttpMode;
  final String ssMethod;
  final Map<String, dynamic> extraParams;
  final VpnCoreType preferredCore;
  final VpnCoreType? rawCoreType;
  final String? rawConfig;
  final String countryCode;
  final int? latencyMs;
  final double? downloadMbps;
  final double? uploadMbps;
  final bool isProtected;
  final String? encryptedBlob;
  final bool isDemo;
  final DateTime createdAt;

  String get techSummary {
    if (protocol == VpnProtocol.raw) {
      return 'RAW · ${rawCoreType?.badge ?? 'UNKNOWN'}';
    }
    final parts = <String>[protocol.label];
    if (transport != TransportType.tcp &&
        protocol != VpnProtocol.hysteria2 &&
        protocol != VpnProtocol.tuic &&
        protocol != VpnProtocol.wireguard &&
        protocol != VpnProtocol.amneziaWg &&
        protocol != VpnProtocol.ssh &&
        protocol != VpnProtocol.socks &&
        protocol != VpnProtocol.http) {
      parts.add(transport.label);
    }
    if (security != SecurityType.none) {
      parts.add(security.label);
    }
    if (hasDetourChain) {
      parts.add('Chain(${detourChainProfiles.length + 1})');
    }
    return parts.join(' · ');
  }

  /// Per-profile TLS tricks imported from Hiddify / sing-box JSON
  /// (`tls_fragment`, `tls_record_fragment`, `tls_tricks.mixedcase_sni`, `padding_size`).
  Map<String, dynamic>? get profileTlsTricks {
    final raw = extraParams['tlsTricks'];
    return raw is Map ? Map<String, dynamic>.from(raw) : null;
  }

  bool get hasProfileTlsFragment =>
      profileTlsTricks?['fragmentEnabled'] == true;

  bool get hasProfileRecordFragment =>
      profileTlsTricks?['recordFragment'] == true;

  bool get hasProfileMixedSniCase =>
      profileTlsTricks?['mixedSniCase'] == true;

  /// True when imported JSON explicitly set `tls.utls.enabled == false`.
  bool get utlsExplicitlyDisabled => extraParams['utlsDisabled'] == true;

  /// Per-profile sing-box `multiplex` block (including `brutal`, `padding`,
  /// `max_connections`, `min_streams`, `max_streams`).
  Map<String, dynamic>? get profileMultiplex {
    final raw = extraParams['multiplex'];
    return raw is Map ? Map<String, dynamic>.from(raw) : null;
  }

  /// Optional Hiddify REALITY `key_share` preference (`auto`, `x25519`, etc.).
  String get realityKeyShare =>
      extraParams['realityKeyShare']?.toString().trim() ?? '';

  /// Embedded `detour` chain hops resolved from a multi-outbound Hiddify /
  /// sing-box JSON import, ordered from immediate parent hop (index 0) outward
  /// to the outermost ISP-facing hop (last).
  List<ServerProfile> get detourChainProfiles {
    final raw = extraParams['detourChain'];
    if (raw is! List || raw.isEmpty) return const [];
    final list = <ServerProfile>[];
    for (final item in raw) {
      if (item is Map) {
        try {
          list.add(ServerProfile.fromJson(Map<String, dynamic>.from(item)));
        } catch (_) {}
      }
    }
    return list;
  }

  bool get hasDetourChain {
    final raw = extraParams['detourChain'];
    return raw is List && raw.isNotEmpty;
  }

  VpnCoreType resolveCore(
    VpnCoreType globalCore, {
    bool tlsFragmentEnabled = false,
  }) {
    return CoreCapabilities.resolve(
      protocol: protocol,
      transport: transport,
      security: security,
      globalPreferredCore: globalCore,
      rawCoreType: rawCoreType,
      preferXrayForTlsFragment: tlsFragmentEnabled,
    );
  }

  /// Full deterministic context-aware resolution via [CoreSelectionEngine].
  CoreResolution resolveCoreWith({
    required AppSettings settings,
    ChainContext? chain,
    Set<VpnCoreType>? installedCores,
    bool multiNodeAutoSelect = false,
  }) {
    return CoreSelectionEngine.resolve(
      profile: this,
      settings: settings,
      chain: chain,
      installedCores: installedCores,
      multiNodeAutoSelect: multiNodeAutoSelect,
    );
  }

  /// Returns a UI-safe shell of this profile with sensitive server credentials
  /// stripped and replaced by [encryptedBlob] (`tros-enc:v1:...`).
  ServerProfile toProtectedShell({required String encryptedBlob}) {
    return ServerProfile(
      id: id,
      name: name,
      subscriptionId: subscriptionId,
      protocol: protocol,
      address: '',
      port: 0,
      uuidOrPassword: '',
      encryption: encryption == 'none' ? 'none' : 'protected',
      flow: flow,
      transport: transport,
      security: security,
      sni: '',
      fingerprint: fingerprint,
      alpn: alpn,
      allowInsecure: allowInsecure,
      publicKey: '',
      shortId: '',
      spiderX: '',
      path: '',
      host: '',
      serviceName: '',
      xhttpMode: xhttpMode,
      ssMethod: ssMethod,
      extraParams: const {},
      preferredCore: preferredCore,
      rawCoreType: rawCoreType,
      rawConfig: null,
      countryCode: countryCode,
      latencyMs: latencyMs,
      downloadMbps: downloadMbps,
      uploadMbps: uploadMbps,
      isProtected: true,
      encryptedBlob: encryptedBlob,
      isDemo: isDemo,
      createdAt: createdAt,
    );
  }

  ServerProfile copyWith({
    String? id,
    String? name,
    String? subscriptionId,
    VpnProtocol? protocol,
    String? address,
    int? port,
    String? uuidOrPassword,
    String? encryption,
    String? flow,
    TransportType? transport,
    SecurityType? security,
    String? sni,
    String? fingerprint,
    List<String>? alpn,
    bool? allowInsecure,
    String? publicKey,
    String? shortId,
    String? spiderX,
    String? path,
    String? host,
    String? serviceName,
    String? xhttpMode,
    String? ssMethod,
    Map<String, dynamic>? extraParams,
    VpnCoreType? preferredCore,
    VpnCoreType? rawCoreType,
    String? rawConfig,
    String? countryCode,
    int? latencyMs,
    bool clearLatency = false,
    double? downloadMbps,
    double? uploadMbps,
    bool clearSpeed = false,
    bool? isProtected,
    String? encryptedBlob,
    bool clearEncryptedBlob = false,
    bool? isDemo,
    DateTime? createdAt,
  }) {
    return ServerProfile(
      id: id ?? this.id,
      name: name ?? this.name,
      subscriptionId: subscriptionId ?? this.subscriptionId,
      protocol: protocol ?? this.protocol,
      address: address ?? this.address,
      port: port ?? this.port,
      uuidOrPassword: uuidOrPassword ?? this.uuidOrPassword,
      encryption: encryption ?? this.encryption,
      flow: flow ?? this.flow,
      transport: transport ?? this.transport,
      security: security ?? this.security,
      sni: sni ?? this.sni,
      fingerprint: fingerprint ?? this.fingerprint,
      alpn: alpn ?? this.alpn,
      allowInsecure: allowInsecure ?? this.allowInsecure,
      publicKey: publicKey ?? this.publicKey,
      shortId: shortId ?? this.shortId,
      spiderX: spiderX ?? this.spiderX,
      path: path ?? this.path,
      host: host ?? this.host,
      serviceName: serviceName ?? this.serviceName,
      xhttpMode: xhttpMode ?? this.xhttpMode,
      ssMethod: ssMethod ?? this.ssMethod,
      extraParams: extraParams ?? this.extraParams,
      preferredCore: preferredCore ?? this.preferredCore,
      rawCoreType: rawCoreType ?? this.rawCoreType,
      rawConfig: rawConfig ?? this.rawConfig,
      countryCode: countryCode ?? this.countryCode,
      latencyMs: clearLatency ? null : (latencyMs ?? this.latencyMs),
      downloadMbps: clearSpeed ? null : (downloadMbps ?? this.downloadMbps),
      uploadMbps: clearSpeed ? null : (uploadMbps ?? this.uploadMbps),
      isProtected: isProtected ?? this.isProtected,
      encryptedBlob: clearEncryptedBlob
          ? null
          : (encryptedBlob ?? this.encryptedBlob),
      isDemo: isDemo ?? this.isDemo,
      createdAt: createdAt ?? this.createdAt,
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'subscriptionId': subscriptionId,
        'protocol': protocol.id,
        'address': address,
        'port': port,
        'uuidOrPassword': uuidOrPassword,
        'encryption': encryption,
        'flow': flow,
        'transport': transport.id,
        'security': security.id,
        'sni': sni,
        'fingerprint': fingerprint,
        'alpn': alpn,
        'allowInsecure': allowInsecure,
        'publicKey': publicKey,
        'shortId': shortId,
        'spiderX': spiderX,
        'path': path,
        'host': host,
        'serviceName': serviceName,
        'xhttpMode': xhttpMode,
        'ssMethod': ssMethod,
        'extraParams': extraParams,
        'preferredCore': preferredCore.id,
        'rawCoreType': rawCoreType?.id,
        'rawConfig': rawConfig,
        'countryCode': countryCode,
        'latencyMs': latencyMs,
        'downloadMbps': downloadMbps,
        'uploadMbps': uploadMbps,
        'isProtected': isProtected,
        'encryptedBlob': encryptedBlob,
        'isDemo': isDemo,
        'createdAt': createdAt.toIso8601String(),
      };

  factory ServerProfile.fromJson(Map<String, dynamic> json) {
    return ServerProfile(
      id: json['id'] as String? ?? '',
      name: json['name'] as String? ?? 'Unnamed',
      subscriptionId: json['subscriptionId'] as String?,
      protocol: VpnProtocol.fromId(json['protocol'] as String?),
      address: json['address'] as String? ?? '',
      port: (json['port'] as num?)?.toInt() ?? 443,
      uuidOrPassword: json['uuidOrPassword'] as String? ?? '',
      encryption: json['encryption'] as String? ?? 'none',
      flow: json['flow'] as String? ?? '',
      transport: TransportType.fromId(json['transport'] as String?),
      security: SecurityType.fromId(json['security'] as String?),
      sni: json['sni'] as String? ?? '',
      fingerprint: json['fingerprint'] as String? ?? 'chrome',
      alpn: (json['alpn'] as List<dynamic>?)
              ?.map((e) => e.toString())
              .toList() ??
          const [],
      allowInsecure: json['allowInsecure'] as bool? ?? false,
      publicKey: json['publicKey'] as String? ?? '',
      shortId: json['shortId'] as String? ?? '',
      spiderX: json['spiderX'] as String? ?? '',
      path: json['path'] as String? ?? '',
      host: json['host'] as String? ?? '',
      serviceName: json['serviceName'] as String? ?? '',
      xhttpMode: json['xhttpMode'] as String? ?? 'auto',
      ssMethod: json['ssMethod'] as String? ?? '2022-blake3-aes-128-gcm',
      extraParams: (json['extraParams'] as Map<String, dynamic>?) ?? const {},
      preferredCore: VpnCoreType.fromId(json['preferredCore'] as String?),
      rawCoreType: json['rawCoreType'] != null
          ? VpnCoreType.fromId(json['rawCoreType'] as String?)
          : null,
      rawConfig: json['rawConfig'] as String?,
      countryCode: json['countryCode'] as String? ?? '',
      latencyMs: (json['latencyMs'] as num?)?.toInt(),
      downloadMbps: (json['downloadMbps'] as num?)?.toDouble(),
      uploadMbps: (json['uploadMbps'] as num?)?.toDouble(),
      isProtected: json['isProtected'] as bool? ?? false,
      encryptedBlob: json['encryptedBlob'] as String?,
      isDemo: json['isDemo'] as bool? ?? false,
      createdAt: DateTime.tryParse(json['createdAt'] as String? ?? '') ??
          DateTime.now(),
    );
  }
}
