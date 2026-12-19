import 'dart:math';

import 'app_settings.dart';
import 'chain_config.dart';
import 'core_selection_engine.dart';
import 'server_profile.dart';
import 'vpn_core_type.dart';
import 'vpn_protocol.dart';

/// Fragmentation packet selector matching Hiddify 6.0 ("Пакеты фрагментации").
enum TlsFragmentPackets {
  tlsHello('tlshello', 'TLS Hello'),
  p1_1('1-1', '1-1'),
  p1_2('1-2', '1-2'),
  p1_3('1-3', '1-3'),
  p1_4('1-4', '1-4'),
  p1_5('1-5', '1-5');

  const TlsFragmentPackets(this.id, this.label);

  final String id;
  final String label;

  static TlsFragmentPackets fromId(String? id) {
    final norm = id?.trim().toLowerCase();
    return TlsFragmentPackets.values.firstWhere(
      (p) => p.id == norm,
      orElse: () => TlsFragmentPackets.tlsHello,
    );
  }
}

/// Native TLS fragmentation strategy for vanilla sing-box 1.14+.
enum SingBoxFragmentMode {
  record('record'),
  tcp('tcp'),
  both('both');

  const SingBoxFragmentMode(this.id);

  final String id;

  static SingBoxFragmentMode fromId(String? id) {
    return SingBoxFragmentMode.values.firstWhere(
      (m) => m.id == id,
      orElse: () => SingBoxFragmentMode.record,
    );
  }
}

/// TLS fragmentation preset.
class TlsFragmentPreset {
  const TlsFragmentPreset({
    required this.id,
    required this.nameRu,
    required this.nameEn,
    required this.packets,
    required this.length,
    required this.interval,
    required this.singBoxMode,
  });

  final String id;
  final String nameRu;
  final String nameEn;
  final TlsFragmentPackets packets;
  final String length;
  final String interval;
  final SingBoxFragmentMode singBoxMode;

  String label({required bool isEn}) => isEn ? nameEn : nameRu;
}

/// Validation result for `min-max` (or single integer) numeric ranges.
class TlsRangeValidation {
  const TlsRangeValidation.ok(this.normalized)
      : isValid = true,
        error = null;

  const TlsRangeValidation.err(this.error)
      : isValid = false,
        normalized = '';

  final bool isValid;
  final String normalized;
  final String? error;
}

/// Shared helpers, defaults, presets, validators, and honest core-compatibility
/// reporting for the "TLS tricks" section.
class TlsTricksHelper {
  const TlsTricksHelper._();

  static const defaultFragmentPackets = TlsFragmentPackets.tlsHello;
  static const defaultFragmentLength = '10-30';
  static const defaultFragmentInterval = '2-8';
  static const defaultSingBoxFragmentMode = SingBoxFragmentMode.record;
  static const defaultUtlsFingerprint = 'chrome';

  static const int minFragmentLength = 1;
  static const int maxFragmentLength = 1500;
  static const int minFragmentInterval = 0;
  static const int maxFragmentInterval = 2000;

  static const List<String> utlsFingerprints = [
    'chrome',
    'firefox',
    'safari',
    'ios',
    'android',
    'edge',
    'random',
    'randomized',
  ];

  static const List<TlsFragmentPreset> presets = [
    TlsFragmentPreset(
      id: 'hiddify_default',
      nameRu: 'Hiddify стандарт',
      nameEn: 'Hiddify default',
      packets: TlsFragmentPackets.tlsHello,
      length: '10-30',
      interval: '2-8',
      singBoxMode: SingBoxFragmentMode.record,
    ),
    TlsFragmentPreset(
      id: 'aggressive_dpi',
      nameRu: 'Первые 3 пакета',
      nameEn: 'First 3 packets',
      packets: TlsFragmentPackets.p1_3,
      length: '10-20',
      interval: '5-15',
      singBoxMode: SingBoxFragmentMode.both,
    ),
    TlsFragmentPreset(
      id: 'fast',
      nameRu: 'Быстрый',
      nameEn: 'Fast',
      packets: TlsFragmentPackets.tlsHello,
      length: '50-100',
      interval: '1-3',
      singBoxMode: SingBoxFragmentMode.record,
    ),
  ];

  static final RegExp _ipv4Re = RegExp(
    r'^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$',
  );

  static bool isIpLiteral(String host) {
    final trimmed = host.trim();
    if (trimmed.isEmpty) return false;
    if (trimmed.contains(':')) return true; // IPv6 literal
    return _ipv4Re.hasMatch(trimmed);
  }

  /// Whether a TCP-based TLS/REALITY outbound supports TLS fragmentation.
  static bool isTcpTlsFragmentable({
    required VpnProtocol protocol,
    required TransportType transport,
    required SecurityType security,
  }) {
    if (protocol != VpnProtocol.vless &&
        protocol != VpnProtocol.vmess &&
        protocol != VpnProtocol.trojan) {
      return false;
    }
    if (security != SecurityType.tls && security != SecurityType.reality) {
      return false;
    }
    return transport == TransportType.tcp ||
        transport == TransportType.ws ||
        transport == TransportType.grpc ||
        transport == TransportType.http ||
        transport == TransportType.httpUpgrade ||
        transport == TransportType.xhttp;
  }

  /// Validates a `min-max` (or single integer `N`) range string.
  static TlsRangeValidation validateRange(
    String raw, {
    required int minAllowed,
    required int maxAllowed,
    required bool isEn,
  }) {
    final cleaned = raw.trim().replaceAll(RegExp(r'\s+'), '');
    if (cleaned.isEmpty) {
      return TlsRangeValidation.err(
        isEn ? 'Enter a number or min-max range' : 'Укажите число или диапазон min-max',
      );
    }

    final parts = cleaned.split('-');
    if (parts.length > 2 || parts.any((p) => p.isEmpty)) {
      return TlsRangeValidation.err(
        isEn
            ? 'Format: single number or min-max (e.g. 10-30)'
            : 'Формат: число или min-max (например 10-30)',
      );
    }

    final a = int.tryParse(parts[0]);
    final b = parts.length == 2 ? int.tryParse(parts[1]) : a;
    if (a == null || b == null) {
      return TlsRangeValidation.err(
        isEn ? 'Digits only (e.g. 10-30)' : 'Допустимы только цифры (например 10-30)',
      );
    }

    if (a > b) {
      return TlsRangeValidation.err(
        isEn
            ? 'Minimum ($a) cannot exceed maximum ($b)'
            : 'Минимум ($a) не может быть больше максимума ($b)',
      );
    }

    if (a < minAllowed || b > maxAllowed) {
      return TlsRangeValidation.err(
        isEn
            ? 'Allowed range: $minAllowed–$maxAllowed'
            : 'Допустимый диапазон: $minAllowed–$maxAllowed',
      );
    }

    return TlsRangeValidation.ok(parts.length == 2 ? '$a-$b' : '$a');
  }

  /// Sanitizes persisted range strings before emitting into core configs.
  static String sanitizeRange(
    String raw, {
    required String fallback,
    required int minAllowed,
    required int maxAllowed,
  }) {
    final res = validateRange(
      raw,
      minAllowed: minAllowed,
      maxAllowed: maxAllowed,
      isEn: true,
    );
    return res.isValid ? res.normalized : fallback;
  }

  /// Derives a clean `fragment_fallback_delay` duration string (e.g. `8ms`)
  /// for vanilla sing-box from the configured interval range.
  static String singBoxFallbackDelay(String intervalRange) {
    final clean = sanitizeRange(
      intervalRange,
      fallback: defaultFragmentInterval,
      minAllowed: minFragmentInterval,
      maxAllowed: maxFragmentInterval,
    );
    final parts = clean.split('-');
    final upper = int.tryParse(parts.last) ?? 8;
    final clamped = upper.clamp(5, 1000);
    return '${clamped}ms';
  }

  /// Randomizes ASCII letter casing of a domain SNI (e.g. `example.com` ->
  /// `ExAmPlE.cOm`). Returns IP literals and empty strings unchanged.
  /// Guarantees mixed case (at least one uppercase and one lowercase letter)
  /// whenever at least 2 ASCII letters are present.
  static String randomizeSniCase(String sni, {Random? random}) {
    final trimmed = sni.trim();
    if (trimmed.isEmpty || isIpLiteral(trimmed)) return trimmed;

    final rng = random ?? Random.secure();
    final chars = trimmed.split('');
    final letterIndices = <int>[];
    var upperCount = 0;
    var lowerCount = 0;

    for (var i = 0; i < chars.length; i++) {
      final code = chars[i].codeUnitAt(0);
      final isAsciiLetter =
          (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
      if (!isAsciiLetter) continue;
      letterIndices.add(i);
      if (rng.nextBool()) {
        chars[i] = chars[i].toUpperCase();
        upperCount++;
      } else {
        chars[i] = chars[i].toLowerCase();
        lowerCount++;
      }
    }

    if (letterIndices.length >= 2) {
      if (upperCount == 0) {
        final idx = letterIndices[rng.nextInt(letterIndices.length)];
        chars[idx] = chars[idx].toUpperCase();
      } else if (lowerCount == 0) {
        final idx = letterIndices[rng.nextInt(letterIndices.length)];
        chars[idx] = chars[idx].toLowerCase();
      }
    }

    return chars.join();
  }

  /// Returns a single concise, honest compatibility summary line for the
  /// currently selected profile + resolved core, or `null` when all TLS tricks
  /// and Mux are disabled.
  static String? buildCompatibilityLine(
    ServerProfile? profile,
    AppSettings settings, {
    required bool isEn,
    ChainContext? chain,
    Set<VpnCoreType>? installedCores,
    bool multiNodeAutoSelect = false,
  }) {
    final anyActive = settings.tlsFragmentEnabled ||
        settings.tlsMixedSniCase ||
        settings.tlsEchEnabled ||
        settings.muxEnabled;
    if (!anyActive) return null;

    if (profile == null) {
      return isEn
          ? 'No active profile selected — TLS tricks will apply when you connect.'
          : 'Нет выбранного профиля — настройки применятся при подключении.';
    }

    final resolution = CoreSelectionEngine.resolve(
      profile: profile,
      settings: settings,
      chain: chain,
      installedCores: installedCores,
      multiNodeAutoSelect: multiNodeAutoSelect,
    );
    final core = resolution.primaryCore;

    if (core == VpnCoreType.amneziaWg ||
        profile.protocol == VpnProtocol.wireguard ||
        profile.protocol == VpnProtocol.amneziaWg) {
      return isEn
          ? '${core.displayName} · ${profile.protocol.label}: TLS tricks do not apply to WireGuard tunnels.'
          : '${core.displayName} · ${profile.protocol.label}: хитрости TLS не применяются к WireGuard-туннелю.';
    }

    if (profile.protocol == VpnProtocol.raw) {
      return isEn
          ? '${core.displayName} · Raw config: custom TLS tricks are skipped for raw configs.'
          : '${core.displayName} · Raw-конфиг: ручные конфиги не изменяются.';
    }

    final activeParts = <String>[];
    final skippedParts = <String>[];

    final isPlainTls = profile.security == SecurityType.tls ||
        profile.protocol == VpnProtocol.hysteria2 ||
        profile.protocol == VpnProtocol.tuic;
    final isReality = profile.security == SecurityType.reality;
    final canTcpFrag = isTcpTlsFragmentable(
      protocol: profile.protocol,
      transport: profile.transport,
      security: profile.security,
    );

    if (settings.tlsFragmentEnabled) {
      if (core == VpnCoreType.mihomo) {
        skippedParts.add(
          isEn
              ? 'fragmentation unsupported in Mihomo'
              : 'фрагментация не поддерживается в Mihomo',
        );
      } else if (!canTcpFrag) {
        skippedParts.add(
          isEn
              ? 'fragmentation skipped for ${profile.protocol.label}/${profile.transport.label}'
              : 'фрагментация пропущена для ${profile.protocol.label}/${profile.transport.label}',
        );
      } else if (core == VpnCoreType.xray) {
        activeParts.add(
          isEn
              ? 'finalmask (${settings.tlsFragmentPackets.label}, ${settings.tlsFragmentLength} B)'
              : 'finalmask (${settings.tlsFragmentPackets.label}, ${settings.tlsFragmentLength} Б)',
        );
      } else {
        final modeStr = switch (settings.singBoxFragmentMode) {
          SingBoxFragmentMode.record => isEn ? 'TLS records' : 'TLS-записи',
          SingBoxFragmentMode.tcp => isEn ? 'TCP segments' : 'TCP-сегменты',
          SingBoxFragmentMode.both => isEn ? 'TLS+TCP' : 'TLS+TCP',
        };
        activeParts.add(
          isEn ? 'native fragment ($modeStr)' : 'нативная фрагментация ($modeStr)',
        );
      }
    }

    if (settings.tlsMixedSniCase) {
      final effectiveSni =
          profile.sni.isNotEmpty ? profile.sni : profile.address;
      if (isPlainTls && !isIpLiteral(effectiveSni)) {
        activeParts.add(isEn ? 'mixed SNI' : 'смешанный SNI');
      } else if (isReality) {
        skippedParts.add(
          isEn ? 'mixed SNI skipped for REALITY' : 'смешанный SNI пропущен для REALITY',
        );
      } else {
        skippedParts.add(
          isEn ? 'mixed SNI requires a TLS domain' : 'смешанный SNI требует домен TLS',
        );
      }
    }

    if (settings.tlsEchEnabled) {
      if (isPlainTls) {
        activeParts.add('ECH');
      } else if (isReality) {
        skippedParts.add(
          isEn ? 'ECH skipped for REALITY' : 'ECH пропущен для REALITY',
        );
      } else {
        skippedParts.add(
          isEn ? 'ECH requires TLS' : 'ECH требует TLS',
        );
      }
    }

    if (settings.muxEnabled) {
      if (profile.flow.isNotEmpty) {
        skippedParts.add(
          isEn ? 'Mux skipped for Vision flow' : 'Mux пропущен для Vision flow',
        );
      } else if (profile.protocol == VpnProtocol.hysteria2 ||
          profile.protocol == VpnProtocol.tuic) {
        skippedParts.add(
          isEn ? 'Mux skipped for QUIC' : 'Mux пропущен для QUIC',
        );
      } else {
        activeParts.add(
          core == VpnCoreType.mihomo ? 'smux + padding' : 'Mux + padding',
        );
      }
    }

    final header = '${core.displayName} · ${profile.techSummary}';
    final segments = <String>[];
    if (activeParts.isNotEmpty) {
      segments.add(
        '${isEn ? 'active' : 'активно'}: ${activeParts.join(', ')}',
      );
    }
    if (skippedParts.isNotEmpty) {
      segments.add(skippedParts.join('; '));
    }
    return '$header — ${segments.join(' · ')}';
  }
}
