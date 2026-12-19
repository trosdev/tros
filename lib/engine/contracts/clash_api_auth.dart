import 'dart:math';

/// Cryptographic secret generator and auth helpers for local Clash API sessions.
class ClashApiAuth {
  const ClashApiAuth._();

  /// Generates a cryptographically secure 256-bit (64 lowercase hex chars)
  /// per-session secret for local Clash API authentication.
  /// Kept strictly in memory for the lifetime of a core session.
  static String generateSecret() {
    final rng = Random.secure();
    final sb = StringBuffer();
    for (var i = 0; i < 32; i++) {
      sb.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  /// Formats the HTTP `Authorization` header value for a non-empty [secret].
  static String? bearerHeader(String? secret) {
    if (secret == null || secret.isEmpty) return null;
    return 'Bearer $secret';
  }
}
