import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../../domain/models/app_settings.dart';
import '../storage/atomic_file_writer.dart';
import '../storage/windows_dpapi.dart';

class DeviceKeyPairData {
  const DeviceKeyPairData({
    required this.publicKeyB64,
    required this.privateKeyB64,
  });

  final String publicKeyB64;
  final String privateKeyB64;
}

/// Manages device identity (HWID generation, per-provider HMAC-SHA256
/// derivation, OS headers) and X25519 + ChaCha20-Poly1305 config encryption
/// for protected `tros` profiles.
class DeviceIdentityService {
  DeviceIdentityService._();

  static const String encryptedPrefix = 'tros-enc:v1:';
  static const int _formatVersion = 1;
  static const int _keyBytesLen = 32;
  static const int _nonceBytesLen = 12;
  static const int _macBytesLen = 16;

  static final X25519 _x25519 = X25519();
  static final Chacha20 _aead = Chacha20.poly1305Aead();
  static final Hmac _hmacSha256 = Hmac.sha256();
  static final Hkdf _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);

  static const String _dpapiScope = 'device_key';

  static String? _cachedPrivateKeyB64;
  static String? _cachedPublicKeyB64;

  /// Generates a cryptographically random 128-bit (32 hex chars) HWID.
  /// Never tied to real hardware serials so users can rotate or customize it.
  static String generateRandomHwid() {
    final rng = Random.secure();
    final bytes = List<int>.generate(16, (_) => rng.nextInt(256));
    return _bytesToHex(bytes);
  }

  /// Derives a deterministic, unlinkable per-provider HWID via HMAC-SHA256
  /// scoped to the subscription host. When [perProvider] is false, returns the
  /// master [masterHwid] verbatim.
  static Future<String> deriveProviderHwid({
    required String masterHwid,
    required String subscriptionUrl,
    required bool perProvider,
  }) async {
    final trimmed = masterHwid.trim();
    if (trimmed.isEmpty) return '';
    if (!perProvider) return trimmed;

    final uri = Uri.tryParse(subscriptionUrl.trim());
    final scope = (uri != null && uri.host.trim().isNotEmpty)
        ? uri.host.trim().toLowerCase()
        : subscriptionUrl.trim().toLowerCase();

    final mac = await _hmacSha256.calculateMac(
      utf8.encode('tros-hwid-v1:$scope'),
      secretKey: SecretKey(utf8.encode(trimmed)),
    );
    // 16 bytes (128-bit) -> 32 lowercase hex chars.
    return _bytesToHex(mac.bytes.sublist(0, 16));
  }

  /// Builds HTTP headers for subscription fetch/refresh requests honoring
  /// Device info settings (User-Agent, HWID toggle, per-provider isolation).
  static Future<Map<String, String>> buildSubscriptionHeaders({
    required AppSettings settings,
    required String subscriptionUrl,
    String? userAgentOverride,
  }) async {
    final ua = (userAgentOverride != null && userAgentOverride.trim().isNotEmpty)
        ? userAgentOverride.trim()
        : settings.effectiveSubscriptionUserAgent;

    final headers = <String, String>{
      'User-Agent': ua,
      'Accept': '*/*',
    };

    if (settings.sendDeviceHwid && settings.deviceHwid.trim().isNotEmpty) {
      final hwid = await deriveProviderHwid(
        masterHwid: settings.deviceHwid,
        subscriptionUrl: subscriptionUrl,
        perProvider: settings.perProviderHwid,
      );
      if (hwid.isNotEmpty) {
        headers['x-hwid'] = hwid;
        headers['x-device-os'] = currentDeviceOs();
        headers['x-ver-os'] = currentDeviceOsVersion();
        headers['x-device-model'] = currentDeviceModel();
      }
    }

    return headers;
  }

  static String currentDeviceOs() {
    if (Platform.isWindows) return 'Windows';
    if (Platform.isMacOS) return 'macOS';
    if (Platform.isLinux) return 'Linux';
    if (Platform.isAndroid) return 'Android';
    if (Platform.isIOS) return 'iOS';
    return Platform.operatingSystem;
  }

  static String currentDeviceOsVersion() {
    final raw = Platform.operatingSystemVersion;
    final match = RegExp(r'\d+\.\d+(?:\.\d+)?').firstMatch(raw);
    if (match != null) return match.group(0)!;
    return raw.trim().isEmpty ? '1.0' : raw.trim();
  }

  static String currentDeviceModel() {
    if (Platform.isWindows) return 'Windows Desktop';
    if (Platform.isMacOS) return 'macOS Desktop';
    if (Platform.isLinux) return 'Linux Desktop';
    if (Platform.isAndroid) return 'Android';
    if (Platform.isIOS) return 'iOS';
    return Platform.operatingSystem;
  }

  /// Generates a fresh X25519 keypair encoded as unpadded base64url (43 chars).
  static Future<DeviceKeyPairData> generateKeyPair() async {
    final kp = await _x25519.newKeyPair();
    final pub = await kp.extractPublicKey();
    final privBytes = await kp.extractPrivateKeyBytes();
    return DeviceKeyPairData(
      publicKeyB64: _b64UrlNoPadEncode(pub.bytes),
      privateKeyB64: _b64UrlNoPadEncode(privBytes),
    );
  }

  /// Ensures a persistent X25519 keypair exists on disk in
  /// `<AppSupport>/store/device_key.json` and returns it.
  static Future<DeviceKeyPairData> loadOrCreateKeyPair({
    String? customStoreDir,
  }) async {
    if (customStoreDir == null &&
        _cachedPublicKeyB64 != null &&
        _cachedPrivateKeyB64 != null) {
      return DeviceKeyPairData(
        publicKeyB64: _cachedPublicKeyB64!,
        privateKeyB64: _cachedPrivateKeyB64!,
      );
    }

    final file = await _keyFile(customStoreDir: customStoreDir);
    if (file.existsSync()) {
      try {
        final rawContent = await file.readAsString();
        final unsealed = WindowsDpapi.unprotectEnvelopeOrLegacy(
          rawContent,
          scope: _dpapiScope,
        );
        final map = jsonDecode(unsealed.plaintext) as Map<String, dynamic>;
        final pub = (map['publicKey'] as String? ?? '').trim();
        final priv = (map['privateKey'] as String? ?? '').trim();
        if (isValidPublicKey(pub) && _decodeKeyBytes(priv) != null) {
          final pair = DeviceKeyPairData(
            publicKeyB64: pub,
            privateKeyB64: priv,
          );
          if (unsealed.wasPlaintext && WindowsDpapi.isSupported) {
            try {
              await _saveKeyPair(pair, customStoreDir: customStoreDir);
            } catch (_) {}
          } else if (customStoreDir == null) {
            _cachedPublicKeyB64 = pub;
            _cachedPrivateKeyB64 = priv;
          }
          return pair;
        }
      } catch (_) {}
    }

    final generated = await generateKeyPair();
    await _saveKeyPair(generated, customStoreDir: customStoreDir);
    return generated;
  }

  /// Regenerates and persists a brand new X25519 keypair.
  static Future<DeviceKeyPairData> regenerateKeyPair({
    String? customStoreDir,
  }) async {
    final generated = await generateKeyPair();
    await _saveKeyPair(generated, customStoreDir: customStoreDir);
    return generated;
  }

  static Future<String?> loadPrivateKey({String? customStoreDir}) async {
    if (customStoreDir == null && _cachedPrivateKeyB64 != null) {
      return _cachedPrivateKeyB64;
    }
    final kp = await loadOrCreateKeyPair(customStoreDir: customStoreDir);
    return kp.privateKeyB64;
  }

  /// Overrides in-memory keypair for unit/widget tests without touching disk.
  static void setTestKeyPair(DeviceKeyPairData? pair) {
    _cachedPublicKeyB64 = pair?.publicKeyB64;
    _cachedPrivateKeyB64 = pair?.privateKeyB64;
  }

  static bool isValidPublicKey(String raw) {
    final bytes = _decodeKeyBytes(raw);
    return bytes != null && bytes.length == _keyBytesLen;
  }

  static bool isEncryptedConfig(String raw) {
    return raw.trim().startsWith(encryptedPrefix);
  }

  /// Seals [plaintext] for [recipientPublicKeyB64] using ephemeral X25519 ECDH
  /// + HKDF-SHA256 + ChaCha20-Poly1305 AEAD.
  /// Output format: `tros-enc:v1:<base64url(version|ephPub32|nonce12|mac16|ct)>`.
  static Future<String> encryptConfig({
    required String plaintext,
    required String recipientPublicKeyB64,
  }) async {
    final recipientPubBytes = _decodeKeyBytes(recipientPublicKeyB64);
    if (recipientPubBytes == null || recipientPubBytes.length != _keyBytesLen) {
      throw const FormatException('Invalid X25519 public key (expected 32 bytes).');
    }

    final recipientPub = SimplePublicKey(
      recipientPubBytes,
      type: KeyPairType.x25519,
    );
    final ephemeralKeyPair = await _x25519.newKeyPair();
    final ephemeralPub = await ephemeralKeyPair.extractPublicKey();

    final sharedSecret = await _x25519.sharedSecretKey(
      keyPair: ephemeralKeyPair,
      remotePublicKey: recipientPub,
    );
    final symKey = await _deriveSymmetricKey(
      sharedSecret: sharedSecret,
      ephemeralPubBytes: ephemeralPub.bytes,
      recipientPubBytes: recipientPubBytes,
    );

    final rng = Random.secure();
    final nonce = List<int>.generate(_nonceBytesLen, (_) => rng.nextInt(256));
    final secretBox = await _aead.encrypt(
      utf8.encode(plaintext),
      secretKey: symKey,
      nonce: nonce,
      aad: utf8.encode(encryptedPrefix),
    );

    final out = BytesBuilder(copy: false)
      ..addByte(_formatVersion)
      ..add(ephemeralPub.bytes)
      ..add(nonce)
      ..add(secretBox.mac.bytes)
      ..add(secretBox.cipherText);

    return '$encryptedPrefix${_b64UrlNoPadEncode(out.toBytes())}';
  }

  /// Opens a `tros-enc:v1:...` sealed config using this device's X25519
  /// [privateKeyB64].
  static Future<String> decryptConfig({
    required String encryptedText,
    required String privateKeyB64,
  }) async {
    final trimmed = encryptedText.trim();
    if (!trimmed.startsWith(encryptedPrefix)) {
      throw const FormatException('Not a tros-enc:v1 payload.');
    }

    final privBytes = _decodeKeyBytes(privateKeyB64);
    if (privBytes == null || privBytes.length != _keyBytesLen) {
      throw const FormatException('Invalid local X25519 private key.');
    }

    final payload = _decodeB64(trimmed.substring(encryptedPrefix.length));
    const headerLen = 1 + _keyBytesLen + _nonceBytesLen + _macBytesLen;
    if (payload == null || payload.length < headerLen) {
      throw const FormatException('Corrupted encrypted config payload.');
    }
    if (payload[0] != _formatVersion) {
      throw FormatException('Unsupported encrypted config version: ${payload[0]}.');
    }

    final ephPubBytes = payload.sublist(1, 1 + _keyBytesLen);
    final nonce = payload.sublist(
      1 + _keyBytesLen,
      1 + _keyBytesLen + _nonceBytesLen,
    );
    final macBytes = payload.sublist(
      1 + _keyBytesLen + _nonceBytesLen,
      headerLen,
    );
    final cipherText = payload.sublist(headerLen);

    final localKeyPair = await _x25519.newKeyPairFromSeed(privBytes);
    final localPub = await localKeyPair.extractPublicKey();
    final sharedSecret = await _x25519.sharedSecretKey(
      keyPair: localKeyPair,
      remotePublicKey: SimplePublicKey(ephPubBytes, type: KeyPairType.x25519),
    );
    final symKey = await _deriveSymmetricKey(
      sharedSecret: sharedSecret,
      ephemeralPubBytes: ephPubBytes,
      recipientPubBytes: localPub.bytes,
    );

    try {
      final clearBytes = await _aead.decrypt(
        SecretBox(cipherText, nonce: nonce, mac: Mac(macBytes)),
        secretKey: symKey,
        aad: utf8.encode(encryptedPrefix),
      );
      return utf8.decode(clearBytes);
    } catch (_) {
      throw const FormatException(
        'Не удалось расшифровать конфиг: неверный ключ устройства или повреждённые данные.',
      );
    }
  }

  /// Recursively decrypts any `tros-enc:v1:...` string values inside a parsed
  /// JSON object/list (field-by-field encryption like Hiddify confenc).
  /// Returns `(decryptedNode, foundAnyEncryptedField)`.
  static Future<(dynamic, bool)> decryptJsonFields(
    dynamic node, {
    required String privateKeyB64,
  }) async {
    if (node is String && isEncryptedConfig(node)) {
      final clear = await decryptConfig(
        encryptedText: node,
        privateKeyB64: privateKeyB64,
      );
      return (clear, true);
    }
    if (node is List) {
      var any = false;
      final out = <dynamic>[];
      for (final item in node) {
        final (dec, hit) = await decryptJsonFields(
          item,
          privateKeyB64: privateKeyB64,
        );
        if (hit) any = true;
        out.add(dec);
      }
      return (out, any);
    }
    if (node is Map) {
      var any = false;
      final out = <String, dynamic>{};
      for (final entry in node.entries) {
        final (dec, hit) = await decryptJsonFields(
          entry.value,
          privateKeyB64: privateKeyB64,
        );
        if (hit) any = true;
        out[entry.key.toString()] = dec;
      }
      return (out, any);
    }
    return (node, false);
  }

  static Future<SecretKey> _deriveSymmetricKey({
    required SecretKey sharedSecret,
    required List<int> ephemeralPubBytes,
    required List<int> recipientPubBytes,
  }) {
    final salt = <int>[...ephemeralPubBytes, ...recipientPubBytes];
    return _hkdf.deriveKey(
      secretKey: sharedSecret,
      nonce: salt,
      info: utf8.encode('tros-confenc-v1'),
    );
  }

  static Future<File> _keyFile({String? customStoreDir}) async {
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
    return File(p.join(dir.path, 'device_key.json'));
  }

  static Future<void> _saveKeyPair(
    DeviceKeyPairData pair, {
    String? customStoreDir,
  }) async {
    final file = await _keyFile(customStoreDir: customStoreDir);
    final payloadJson = jsonEncode({
      'publicKey': pair.publicKeyB64,
      'privateKey': pair.privateKeyB64,
    });
    final protectedContent = WindowsDpapi.protectUtf8ToEnvelope(
      payloadJson,
      scope: _dpapiScope,
    );
    await AtomicFileWriter.writeString(file.path, protectedContent);
    if (customStoreDir == null) {
      _cachedPublicKeyB64 = pair.publicKeyB64;
      _cachedPrivateKeyB64 = pair.privateKeyB64;
    }
  }

  static String _bytesToHex(List<int> bytes) {
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  static String _b64UrlNoPadEncode(List<int> bytes) {
    return base64Url.encode(bytes).replaceAll('=', '');
  }

  static List<int>? _decodeKeyBytes(String raw) {
    final bytes = _decodeB64(raw.trim());
    if (bytes == null || bytes.length != _keyBytesLen) return null;
    return bytes;
  }

  static List<int>? _decodeB64(String raw) {
    final compact = raw.replaceAll(RegExp(r'\s+'), '');
    if (compact.isEmpty) return null;
    try {
      return base64Url.decode(base64Url.normalize(compact));
    } catch (_) {
      try {
        return base64.decode(base64.normalize(compact));
      } catch (_) {
        return null;
      }
    }
  }
}
