import 'dart:convert';

import 'package:dio/dio.dart';

import '../../domain/models/app_settings.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/subscription.dart';
import 'device_identity_service.dart';
import 'protected_profile_codec.dart';

class SubscriptionFetchResult {
  const SubscriptionFetchResult({
    required this.subscription,
    required this.profiles,
  });

  final Subscription subscription;
  final List<ServerProfile> profiles;
}

class SubscriptionService {
  SubscriptionService({Dio? dio})
      : _dio = dio ??
            Dio(
              BaseOptions(
                connectTimeout: const Duration(seconds: 12),
                receiveTimeout: const Duration(seconds: 20),
                responseType: ResponseType.plain,
              ),
            );

  final Dio _dio;

  /// Parses `profile-title` header supporting both plain UTF-8 and Hiddify /
  /// Remnawave standard `base64:<encoded>` values.
  static String? parseProfileTitleHeader(String? raw) {
    if (raw == null) return null;
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return null;

    if (trimmed.toLowerCase().startsWith('base64:')) {
      final b64 = trimmed.substring('base64:'.length).trim();
      if (b64.isEmpty) return null;
      try {
        final normalized =
            base64.normalize(b64.replaceAll('-', '+').replaceAll('_', '/'));
        final decoded = utf8.decode(base64Decode(normalized)).trim();
        return decoded.isEmpty ? null : decoded;
      } catch (_) {
        return null;
      }
    }

    try {
      final decoded = Uri.decodeComponent(trimmed).trim();
      return decoded.isEmpty ? trimmed : decoded;
    } catch (_) {
      return trimmed;
    }
  }

  /// Parses `profile-update-interval` header (integer hours, clamped 1..168).
  static int? parseUpdateIntervalHeader(String? raw) {
    if (raw == null) return null;
    final hours = int.tryParse(raw.trim());
    if (hours == null || hours <= 0) return null;
    return hours.clamp(1, 168);
  }

  Future<SubscriptionFetchResult> fetch(
    Subscription subscription, {
    AppSettings settings = const AppSettings(),
    bool preferServerTitle = false,
  }) async {
    final headers = await DeviceIdentityService.buildSubscriptionHeaders(
      settings: settings,
      subscriptionUrl: subscription.url,
      userAgentOverride: subscription.userAgent,
    );

    final response = await _dio.get<String>(
      subscription.url,
      options: Options(headers: headers),
    );

    final body = response.data ?? '';
    final profiles = await ProtectedProfileCodec.parseBatchAsync(
      body,
      subscriptionId: subscription.id,
    );

    final userInfoHeader = response.headers.value('subscription-userinfo');
    int? usedBytes;
    int? totalBytes;
    DateTime? expiresAt;

    if (userInfoHeader != null && userInfoHeader.isNotEmpty) {
      int upload = 0;
      int download = 0;
      var hasUsageInfo = false;
      for (final part in userInfoHeader.split(';')) {
        final kv = part.trim().split('=');
        if (kv.length != 2) continue;
        final k = kv[0].trim().toLowerCase();
        final v = int.tryParse(kv[1].trim());
        if (v == null) continue;
        if (k == 'upload' && v >= 0) {
          upload = v;
          hasUsageInfo = true;
        }
        if (k == 'download' && v >= 0) {
          download = v;
          hasUsageInfo = true;
        }
        if (k == 'total' && v >= 0) totalBytes = v;
        if (k == 'expire' && v > 0) {
          expiresAt = DateTime.fromMillisecondsSinceEpoch(v * 1000);
        }
      }
      if (hasUsageInfo) {
        usedBytes = upload + download;
      }
    }

    final serverTitle = parseProfileTitleHeader(
      response.headers.value('profile-title'),
    );
    final serverIntervalHours = parseUpdateIntervalHeader(
      response.headers.value('profile-update-interval'),
    );

    final nextName = (preferServerTitle && serverTitle != null)
        ? serverTitle
        : subscription.name;

    // Give a single Clash/Mihomo YAML subscription profile the subscription name
    // instead of the generic fallback title.
    final namedProfiles = profiles.length == 1 &&
            profiles.first.address == 'clash-yaml' &&
            profiles.first.name == 'Clash / Mihomo YAML' &&
            nextName.trim().isNotEmpty
        ? [profiles.first.copyWith(name: nextName.trim())]
        : profiles;

    final updated = subscription.copyWith(
      name: nextName,
      autoUpdateHours: serverIntervalHours ?? subscription.autoUpdateHours,
      usedBytes: usedBytes ?? subscription.usedBytes,
      totalBytes: totalBytes ?? subscription.totalBytes,
      expiresAt: expiresAt ?? subscription.expiresAt,
      lastUpdatedAt: DateTime.now(),
      nodeCount: namedProfiles.length,
    );

    return SubscriptionFetchResult(
      subscription: updated,
      profiles: namedProfiles,
    );
  }
}
