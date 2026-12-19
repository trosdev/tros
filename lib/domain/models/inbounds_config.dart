import 'dart:io';
import 'dart:math';

import 'app_settings.dart';

enum InboundPortKind {
  mixed,
  lanSharing,
  direct,
}

class PortValidationResult {
  const PortValidationResult({
    required this.valid,
    this.port,
    this.errorRu,
    this.errorEn,
    this.warningRu,
    this.warningEn,
  });

  final bool valid;
  final int? port;
  final String? errorRu;
  final String? errorEn;
  final String? warningRu;
  final String? warningEn;

  String? error(bool isEn) => isEn ? errorEn : errorRu;
  String? warning(bool isEn) => isEn ? warningEn : warningRu;
}

class LocalLanAddress {
  const LocalLanAddress({
    required this.interfaceName,
    required this.ip,
  });

  final String interfaceName;
  final String ip;
}

/// Inbound port defaults, conflict validator, live socket availability checker,
/// secure proxy password generator, and local Wi-Fi/LAN IP detector.
class InboundsHelper {
  const InboundsHelper._();

  static const int defaultMixedPort = 20808;
  static const int defaultLanSharingPort = 12338;
  static const int defaultDirectPort = 12337;
  static const String defaultProxyUsername = 'tros';

  /// Reserved internal service/pre-core ports that user inbounds must avoid.
  static const int _serviceIpcPort = 20899;
  static const int _preCoreControlPort = 19094;

  static const String _passwordAlphabet =
      'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';

  static final Random _rng = Random.secure();

  /// Generates a readable, cryptographically random password (12 chars,
  /// ~69 bits of entropy, excluding visually ambiguous `0/O/1/l/I`).
  static String generateProxyPassword({int length = 12}) {
    final buf = StringBuffer();
    for (var i = 0; i < length; i++) {
      buf.write(_passwordAlphabet[_rng.nextInt(_passwordAlphabet.length)]);
    }
    return buf.toString();
  }

  /// Picks a deterministic, non-colliding internal loopback SOCKS5 bridge port
  /// used ONLY between `sing-box` TUN pre-core and `Xray-core` in TUN mode so
  /// user-facing `mixedPort` stays genuinely closed when `keepLocalProxyInTun` is off.
  static int xrayTunBridgePort(AppSettings s) {
    final busy = <int>{
      s.mixedPort,
      s.mixedPort + 1,
      s.lanSharingPort,
      s.lanSharingPort + 1,
      s.directPort,
      s.clashApiPort,
      _serviceIpcPort,
      _preCoreControlPort,
      19091,
    };
    for (var candidate = 20898; candidate < 21100; candidate++) {
      if (!busy.contains(candidate)) return candidate;
    }
    return 20950;
  }

  /// Validates an inbound port number against range and conflicts with all other
  /// configured tros ports (`mixed`, `lanSharing`, `direct`, `clashApi`, IPC).
  static PortValidationResult validatePort({
    required String raw,
    required InboundPortKind kind,
    required AppSettings settings,
  }) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      return const PortValidationResult(
        valid: false,
        errorRu: 'Введите номер порта (1024–65000).',
        errorEn: 'Enter a port number (1024–65000).',
      );
    }
    final port = int.tryParse(trimmed);
    if (port == null || port < 1024 || port > 65000) {
      return const PortValidationResult(
        valid: false,
        errorRu: 'Порт должен быть числом от 1024 до 65000.',
        errorEn: 'Port must be a number between 1024 and 65000.',
      );
    }

    if (port == _serviceIpcPort || port == _preCoreControlPort) {
      return PortValidationResult(
        valid: false,
        errorRu: 'Порт $port зарезервирован для фонового сервиса tros.',
        errorEn: 'Port $port is reserved for the tros background service.',
      );
    }

    if (port == settings.clashApiPort) {
      return PortValidationResult(
        valid: false,
        errorRu: 'Конфликт с портом Clash API (${settings.clashApiPort}).',
        errorEn: 'Conflicts with Clash API port (${settings.clashApiPort}).',
      );
    }

    if (kind != InboundPortKind.mixed) {
      if (port == settings.mixedPort) {
        return PortValidationResult(
          valid: false,
          errorRu: 'Конфликт с локальным портом прокси (${settings.mixedPort}).',
          errorEn: 'Conflicts with local proxy port (${settings.mixedPort}).',
        );
      }
      if (port == settings.mixedPort + 1) {
        return PortValidationResult(
          valid: false,
          errorRu:
              'Порт ${settings.mixedPort + 1} занят HTTP-прокси Xray (mixedPort + 1).',
          errorEn:
              'Port ${settings.mixedPort + 1} is reserved by Xray HTTP proxy (mixedPort + 1).',
        );
      }
    } else {
      // Editing mixedPort: also check that mixedPort+1 doesn't collide with other ports.
      if (port + 1 == settings.clashApiPort) {
        return PortValidationResult(
          valid: false,
          errorRu:
              'Порт ${port + 1} (HTTP для Xray) конфликтует с Clash API (${settings.clashApiPort}).',
          errorEn:
              'Port ${port + 1} (Xray HTTP) conflicts with Clash API (${settings.clashApiPort}).',
        );
      }
      if (port + 1 == settings.lanSharingPort) {
        return PortValidationResult(
          valid: false,
          errorRu:
              'Порт ${port + 1} (HTTP для Xray) конфликтует с портом общего доступа (${settings.lanSharingPort}).',
          errorEn:
              'Port ${port + 1} (Xray HTTP) conflicts with LAN sharing port (${settings.lanSharingPort}).',
        );
      }
      if (port + 1 == settings.directPort) {
        return PortValidationResult(
          valid: false,
          errorRu:
              'Порт ${port + 1} (HTTP для Xray) конфликтует с портом direct (${settings.directPort}).',
          errorEn:
              'Port ${port + 1} (Xray HTTP) conflicts with direct port (${settings.directPort}).',
        );
      }
    }

    if (kind != InboundPortKind.lanSharing && port == settings.lanSharingPort) {
      return PortValidationResult(
        valid: false,
        errorRu:
            'Конфликт с портом общего доступа (${settings.lanSharingPort}).',
        errorEn:
            'Conflicts with LAN sharing port (${settings.lanSharingPort}).',
      );
    }

    if (kind != InboundPortKind.direct && port == settings.directPort) {
      return PortValidationResult(
        valid: false,
        errorRu: 'Конфликт с локальным портом direct (${settings.directPort}).',
        errorEn: 'Conflicts with local direct port (${settings.directPort}).',
      );
    }

    return PortValidationResult(valid: true, port: port);
  }

  /// Checks right now whether [port] can be bound cleanly on this machine.
  static Future<bool> checkPortAvailability(
    int port, {
    bool allInterfaces = false,
  }) async {
    try {
      final socket = await ServerSocket.bind(
        allInterfaces ? InternetAddress.anyIPv4 : InternetAddress.loopbackIPv4,
        port,
        shared: false,
      );
      await socket.close();
      return true;
    } catch (_) {
      return false;
    }
  }

  static const _virtualAdapterKeywords = [
    'tros-tun',
    'sing-tun',
    'wintun',
    'utun',
    'hiddify',
    'clash',
    'mihomo',
    'nekobox',
    'vethernet',
    'hyper-v',
    'wsl',
    'docker',
    'vmware',
    'virtualbox',
    'vbox',
    'tailscale',
    'zerotier',
    'radmin',
    'hamachi',
    'wireguard',
    'amnezia',
    'npcap',
    'loopback',
    'teredo',
    'isatap',
  ];

  static final RegExp _genericTunNameRe = RegExp(r'^tun\d+$');

  /// Returns true when [host] refers to a local loopback address (`127.x.x.x`,
  /// `::1`, or `localhost`), where binding outbound sockets to a physical NIC
  /// would break loopback routing.
  static bool isLoopbackHost(String host) {
    final lower = host.trim().toLowerCase();
    if (lower.isEmpty || lower == 'localhost' || lower == '::1') return true;
    final parsed = InternetAddress.tryParse(lower);
    if (parsed != null && parsed.isLoopback) return true;
    return lower.startsWith('127.');
  }

  /// Returns the name of the primary physical Wi-Fi / Ethernet network
  /// interface (excluding WinTUN, WireGuard, Hyper-V, etc.), or `null` when
  /// unavailable. Used to bind temporary URL-test cores directly to the
  /// physical NIC so probes never double-hop through an active TUN adapter.
  static Future<String?> detectPrimaryPhysicalInterface() async {
    final ips = await detectLocalLanIps();
    return ips.isNotEmpty ? ips.first.interfaceName : null;
  }

  /// Detects active non-virtual local LAN IPv4 addresses on this machine,
  /// ranked with `192.168.*` / Wi-Fi / Ethernet first for LAN sharing.
  static Future<List<LocalLanAddress>> detectLocalLanIps() async {
    try {
      final interfaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLoopback: false,
        includeLinkLocal: false,
      );
      final found = <LocalLanAddress>[];
      final seenIps = <String>{};

      for (final iface in interfaces) {
        final nameLower = iface.name.toLowerCase().trim();
        if (_genericTunNameRe.hasMatch(nameLower) ||
            _virtualAdapterKeywords.any(nameLower.contains)) {
          continue;
        }
        for (final addr in iface.addresses) {
          final ip = addr.address;
          if (ip.startsWith('127.') ||
              ip.startsWith('169.254.') ||
              ip.startsWith('172.19.0.') ||
              ip.startsWith('198.18.') ||
              ip.startsWith('198.19.')) {
            continue;
          }
          if (seenIps.add(ip)) {
            found.add(LocalLanAddress(interfaceName: iface.name, ip: ip));
          }
        }
      }

      int priority(LocalLanAddress a) {
        final lower = a.interfaceName.toLowerCase();
        var score = 0;
        if (a.ip.startsWith('192.168.')) {
          score += 30;
        } else if (a.ip.startsWith('10.')) {
          score += 20;
        } else if (a.ip.startsWith('172.')) {
          score += 10;
        }
        if (lower.contains('wi-fi') ||
            lower.contains('wifi') ||
            lower.contains('wlan') ||
            lower.contains('беспровод')) {
          score += 15;
        } else if (lower.contains('ethernet') || lower.contains('lan')) {
          score += 12;
        }
        return score;
      }

      found.sort((a, b) => priority(b).compareTo(priority(a)));
      return found;
    } catch (_) {
      return const [];
    }
  }

  static String buildHttpProxyUrl({
    required String host,
    required int port,
    required String password,
    String username = defaultProxyUsername,
  }) {
    final u = Uri.encodeComponent(username);
    final p = Uri.encodeComponent(password);
    return 'http://$u:$p@$host:$port';
  }

  static String buildSocks5ProxyUrl({
    required String host,
    required int port,
    required String password,
    String username = defaultProxyUsername,
  }) {
    final u = Uri.encodeComponent(username);
    final p = Uri.encodeComponent(password);
    return 'socks5://$u:$p@$host:$port';
  }
}
