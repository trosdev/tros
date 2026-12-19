import 'dart:convert';

import '../../domain/models/server_profile.dart';
import '../../domain/parsers/uri_profile_parser.dart';
import 'device_identity_service.dart';

/// Handles sealing/unsealing `tros-enc:v1:...` encrypted profiles and
/// field-encrypted JSON configurations using the local device X25519 keypair.
class ProtectedProfileCodec {
  ProtectedProfileCodec._();

  /// Encrypts a canonical [ServerProfile] for [recipientPublicKeyB64].
  /// The resulting `tros-enc:v1:...` string can be shared or imported into
  /// any `tros` client owning the corresponding private key.
  static Future<String> encryptProfile(
    ServerProfile profile, {
    required String recipientPublicKeyB64,
  }) async {
    final clean = profile.copyWith(
      isProtected: false,
      clearEncryptedBlob: true,
      clearLatency: true,
      clearSpeed: true,
    );
    final payload = jsonEncode({'tros_profile_v1': clean.toJson()});
    return DeviceIdentityService.encryptConfig(
      plaintext: payload,
      recipientPublicKeyB64: recipientPublicKeyB64,
    );
  }

  /// Decrypts a protected [ServerProfile] into a transient plaintext profile
  /// suitable for passing to core config builders in memory.
  /// Returns [profile] unchanged if it is not protected.
  static Future<ServerProfile> resolveForRuntime(
    ServerProfile profile, {
    String? privateKeyB64,
  }) async {
    if (!profile.isProtected) return profile;
    final blob = profile.encryptedBlob;
    if (blob == null || blob.trim().isEmpty) {
      throw StateError(
        'Защищённый профиль «${profile.name}» повреждён (нет зашифрованных данных).',
      );
    }

    final priv = privateKeyB64 ?? await DeviceIdentityService.loadPrivateKey();
    if (priv == null || priv.isEmpty) {
      throw StateError('Локальный приватный ключ устройства не найден.');
    }

    final clearText = await DeviceIdentityService.decryptConfig(
      encryptedText: blob,
      privateKeyB64: priv,
    );
    final parsed = UriProfileParser.parseBatch(
      clearText,
      subscriptionId: profile.subscriptionId,
    );
    if (parsed.isEmpty) {
      throw const FormatException(
        'Не удалось разобрать расшифрованный конфиг профиля.',
      );
    }

    // Preserve local UI identity & user's preferredCore / measurements.
    return parsed.first.copyWith(
      id: profile.id,
      name: profile.name,
      subscriptionId: profile.subscriptionId,
      preferredCore: profile.preferredCore,
      latencyMs: profile.latencyMs,
      downloadMbps: profile.downloadMbps,
      uploadMbps: profile.uploadMbps,
      isProtected: false,
      clearEncryptedBlob: true,
    );
  }

  /// Parses raw text (URI links, Base64, WireGuard INI, sing-box JSON,
  /// whole-payload `tros-enc:v1:...`, or field-encrypted JSON containing
  /// `"tros-enc:v1:..."` strings).
  ///
  /// Any profiles originating from encrypted data are returned as UI-safe
  /// protected shells (`isProtected: true`, plaintext credentials stripped).
  static Future<List<ServerProfile>> parseBatchAsync(
    String rawInput, {
    String? subscriptionId,
    String? privateKeyB64,
    String? localPublicKeyB64,
  }) async {
    final trimmed = rawInput.trim();
    if (trimmed.isEmpty) return const [];

    // 1. Whole-payload or line-by-line `tros-enc:v1:...`
    final lines = const LineSplitter()
        .convert(trimmed)
        .map((l) => l.trim())
        .where((l) => l.isNotEmpty)
        .toList();
    if (lines.isNotEmpty &&
        lines.every(DeviceIdentityService.isEncryptedConfig)) {
      final kp = (privateKeyB64 != null && localPublicKeyB64 != null)
          ? DeviceKeyPairData(
              publicKeyB64: localPublicKeyB64,
              privateKeyB64: privateKeyB64,
            )
          : await DeviceIdentityService.loadOrCreateKeyPair();

      final results = <ServerProfile>[];
      for (final encLine in lines) {
        final clear = await DeviceIdentityService.decryptConfig(
          encryptedText: encLine,
          privateKeyB64: kp.privateKeyB64,
        );
        final parsed = UriProfileParser.parseBatch(
          clear,
          subscriptionId: subscriptionId,
        );
        if (parsed.length == 1) {
          results.add(parsed.first.toProtectedShell(encryptedBlob: encLine));
        } else {
          for (final profile in parsed) {
            final sealed = await encryptProfile(
              profile,
              recipientPublicKeyB64: kp.publicKeyB64,
            );
            results.add(profile.toProtectedShell(encryptedBlob: sealed));
          }
        }
      }
      return results;
    }

    // 2. JSON object with field-level `"tros-enc:v1:..."` values
    if (trimmed.contains(DeviceIdentityService.encryptedPrefix)) {
      final cleanJson = UriProfileParser.stripJsonComments(trimmed);
      if (cleanJson.startsWith('{') && cleanJson.endsWith('}')) {
        final decoded = jsonDecode(cleanJson);
        if (decoded is Map<String, dynamic>) {
          final kp = (privateKeyB64 != null && localPublicKeyB64 != null)
              ? DeviceKeyPairData(
                  publicKeyB64: localPublicKeyB64,
                  privateKeyB64: privateKeyB64,
                )
              : await DeviceIdentityService.loadOrCreateKeyPair();

          final (decryptedObj, hadEncryptedFields) =
              await DeviceIdentityService.decryptJsonFields(
            decoded,
            privateKeyB64: kp.privateKeyB64,
          );
          if (decryptedObj is Map<String, dynamic>) {
            final parsed = UriProfileParser.parseSingBoxJsonMap(
              decryptedObj,
              subscriptionId: subscriptionId,
            );
            if (!hadEncryptedFields) return parsed;
            final protectedList = <ServerProfile>[];
            for (final profile in parsed) {
              final sealed = await encryptProfile(
                profile,
                recipientPublicKeyB64: kp.publicKeyB64,
              );
              protectedList.add(profile.toProtectedShell(encryptedBlob: sealed));
            }
            return protectedList;
          }
        }
      }
    }

    // 3. Standard plaintext parsing (URI list, Base64, WireGuard INI, sing-box JSON)
    return UriProfileParser.parseBatch(
      trimmed,
      subscriptionId: subscriptionId,
    );
  }
}
