import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:dio/dio.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../../domain/models/chain_config.dart';
import '../storage/atomic_file_writer.dart';
import '../storage/windows_dpapi.dart';

/// Handles transparent free Cloudflare WARP account registration, optional
/// WARP+ license binding, and atomic local credential storage in
/// `<AppSupport>/store/warp_account.json`.
class WarpService {
  WarpService._();

  static const _regEndpoints = [
    'https://api.cloudflareclient.com/v0a2158/reg',
    'https://api.cloudflareclient.com/v0a4005/reg',
    'https://api.cloudflareclient.com/v0a884/reg',
  ];

  static const String _dpapiScope = 'warp_account';
  static final X25519 _x25519 = X25519();
  static WarpAccount? _cached;

  /// Decodes Cloudflare's base64 `client_id` into the mandatory 3-byte
  /// WireGuard `reserved` array used for ECMP routing.
  static List<int> decodeClientIdReserved(String? clientIdB64) {
    if (clientIdB64 == null || clientIdB64.trim().isEmpty) {
      return const [0, 0, 0];
    }
    try {
      final bytes = base64Decode(base64.normalize(clientIdB64.trim()));
      if (bytes.length >= 3) {
        return [bytes[0], bytes[1], bytes[2]];
      }
    } catch (_) {}
    return const [0, 0, 0];
  }

  /// Parses Cloudflare's `/reg` JSON response into a [WarpAccount].
  static WarpAccount parseRegistrationResponse(
    Map<String, dynamic> body, {
    required String privateKeyB64,
    required String publicKeyB64,
    String? customEndpoint,
  }) {
    final accountId = (body['id'] ?? '').toString().trim();
    final token = (body['token'] ?? '').toString().trim();
    final config = body['config'] is Map
        ? Map<String, dynamic>.from(body['config'] as Map)
        : const <String, dynamic>{};

    final reserved = decodeClientIdReserved(config['client_id']?.toString());

    String ipv4 = '172.16.0.2/32';
    String ipv6 = '2606:4700:110::2/128';
    final iface = config['interface'];
    if (iface is Map && iface['addresses'] is Map) {
      final addrs = iface['addresses'] as Map;
      final v4Raw = (addrs['v4'] ?? '').toString().trim();
      final v6Raw = (addrs['v6'] ?? '').toString().trim();
      if (v4Raw.isNotEmpty) ipv4 = v4Raw.contains('/') ? v4Raw : '$v4Raw/32';
      if (v6Raw.isNotEmpty) ipv6 = v6Raw.contains('/') ? v6Raw : '$v6Raw/128';
    }

    String peerPub = WarpAccount.defaultPeerPublicKey;
    String endpoint = WarpAccount.defaultEndpoint;
    final peers = config['peers'];
    if (peers is List && peers.isNotEmpty && peers.first is Map) {
      final peer = peers.first as Map;
      final pk = (peer['public_key'] ?? '').toString().trim();
      if (pk.isNotEmpty) peerPub = pk;
      final ep = peer['endpoint'];
      if (ep is Map) {
        final host = (ep['host'] ?? '').toString().trim();
        if (host.isNotEmpty) endpoint = host;
      }
    }

    final effectiveEndpoint =
        (customEndpoint != null && customEndpoint.trim().isNotEmpty)
            ? customEndpoint.trim()
            : endpoint;

    return WarpAccount(
      accountId: accountId,
      accessToken: token,
      privateKey: privateKeyB64,
      publicKey: publicKeyB64,
      peerPublicKey: peerPub,
      ipv4: ipv4,
      ipv6: ipv6,
      reserved: reserved,
      endpoint: effectiveEndpoint,
      registeredAt: DateTime.now(),
    );
  }

  static Future<WarpAccount?> loadAccount({String? customStoreDir}) async {
    if (customStoreDir == null && _cached != null && _cached!.isValid) {
      return _cached;
    }
    final file = await _accountFile(customStoreDir: customStoreDir);
    if (!file.existsSync()) return null;
    try {
      final rawContent = await file.readAsString();
      final unsealed = WindowsDpapi.unprotectEnvelopeOrLegacy(
        rawContent,
        scope: _dpapiScope,
      );
      final map = jsonDecode(unsealed.plaintext) as Map<String, dynamic>;
      final account = WarpAccount.fromJson(map);
      if (!account.isValid) return null;
      if (unsealed.wasPlaintext && WindowsDpapi.isSupported) {
        try {
          await saveAccount(account, customStoreDir: customStoreDir);
        } catch (_) {}
      } else if (customStoreDir == null) {
        _cached = account;
      }
      return account;
    } catch (_) {
      return null;
    }
  }

  static Future<void> saveAccount(
    WarpAccount account, {
    String? customStoreDir,
  }) async {
    final file = await _accountFile(customStoreDir: customStoreDir);
    final protectedContent = WindowsDpapi.protectUtf8ToEnvelope(
      jsonEncode(account.toJson()),
      scope: _dpapiScope,
    );
    await AtomicFileWriter.writeString(file.path, protectedContent);
    if (customStoreDir == null) _cached = account;
  }

  static Future<void> deleteAccount({String? customStoreDir}) async {
    if (customStoreDir == null) _cached = null;
    final file = await _accountFile(customStoreDir: customStoreDir);
    if (file.existsSync()) {
      await file.delete();
    }
  }

  /// Ensures a valid WARP account exists locally, transparently registering a
  /// fresh free account via Cloudflare API if needed.
  static Future<WarpAccount> ensureRegistered({
    Dio? dio,
    String? customStoreDir,
    String? customEndpoint,
  }) async {
    final existing = await loadAccount(customStoreDir: customStoreDir);
    if (existing != null && existing.isValid) {
      return existing;
    }
    return registerFreeAccount(
      dio: dio,
      customStoreDir: customStoreDir,
      customEndpoint: customEndpoint,
    );
  }

  /// Registers a brand new free Cloudflare WARP WireGuard account.
  static Future<WarpAccount> registerFreeAccount({
    Dio? dio,
    String? customStoreDir,
    String? customEndpoint,
  }) async {
    final kp = await _x25519.newKeyPair();
    final pub = await kp.extractPublicKey();
    final privBytes = await kp.extractPrivateKeyBytes();
    final privateKeyB64 = base64Encode(privBytes);
    final publicKeyB64 = base64Encode(pub.bytes);

    final client = dio ??
        Dio(
          BaseOptions(
            connectTimeout: const Duration(seconds: 12),
            receiveTimeout: const Duration(seconds: 15),
          ),
        );

    final tos = '${DateTime.now().toUtc().toIso8601String().split('.').first}Z';
    final payload = {
      'key': publicKeyB64,
      'install_id': '',
      'fcm_token': '',
      'tos': tos,
      'type': 'Android',
      'locale': 'en_US',
    };

    Object? lastError;
    for (final url in _regEndpoints) {
      try {
        final response = await client.post<dynamic>(
          url,
          data: jsonEncode(payload),
          options: Options(
            headers: const {
              'User-Agent': 'okhttp/3.12.1',
              'CF-Client-Version': 'a-6.11-2223',
              'Content-Type': 'application/json; charset=UTF-8',
            },
          ),
        );

        final data = response.data is String
            ? jsonDecode(response.data as String)
            : response.data;
        if (data is Map<String, dynamic>) {
          final account = parseRegistrationResponse(
            data,
            privateKeyB64: privateKeyB64,
            publicKeyB64: publicKeyB64,
            customEndpoint: customEndpoint,
          );
          if (account.isValid) {
            await saveAccount(account, customStoreDir: customStoreDir);
            return account;
          }
        }
      } catch (e) {
        lastError = e;
      }
    }

    throw StateError(
      'Не удалось зарегистрировать бесплатный аккаунт Cloudflare WARP '
      '(проверьте доступ к api.cloudflareclient.com): $lastError',
    );
  }

  /// Binds an optional WARP+ license key to an existing registered account.
  static Future<WarpAccount> applyLicenseKey({
    required WarpAccount account,
    required String licenseKey,
    Dio? dio,
    String? customStoreDir,
  }) async {
    final trimmed = licenseKey.trim();
    if (trimmed.isEmpty) {
      final cleared = account.copyWith(licenseKey: '');
      await saveAccount(cleared, customStoreDir: customStoreDir);
      return cleared;
    }

    if (account.accountId.isEmpty || account.accessToken.isEmpty) {
      throw StateError('Сначала зарегистрируйте аккаунт WARP.');
    }

    final client = dio ??
        Dio(
          BaseOptions(
            connectTimeout: const Duration(seconds: 12),
            receiveTimeout: const Duration(seconds: 15),
          ),
        );

    final url =
        'https://api.cloudflareclient.com/v0a2158/reg/${account.accountId}/account';
    await client.put<dynamic>(
      url,
      data: jsonEncode({'license': trimmed}),
      options: Options(
        headers: {
          'Authorization': 'Bearer ${account.accessToken}',
          'User-Agent': 'okhttp/3.12.1',
          'CF-Client-Version': 'a-6.11-2223',
          'Content-Type': 'application/json; charset=UTF-8',
        },
      ),
    );

    final updated = account.copyWith(licenseKey: trimmed);
    await saveAccount(updated, customStoreDir: customStoreDir);
    return updated;
  }

  /// Overrides in-memory cached WARP account for tests.
  static void setTestAccount(WarpAccount? account) {
    _cached = account;
  }

  static Future<File> _accountFile({String? customStoreDir}) async {
    final String dirPath;
    if (customStoreDir != null) {
      dirPath = customStoreDir;
    } else {
      final support = await getApplicationSupportDirectory();
      dirPath = p.join(support.path, 'store');
    }
    final dir = Directory(dirPath);
    if (!dir.existsSync()) {
      await dir.create(recursive: true);
    }
    return File(p.join(dir.path, 'warp_account.json'));
  }
}
