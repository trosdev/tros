import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:pub_semver/pub_semver.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'core_downloader_service.dart';

enum UpdateIssue {
  network, rateLimit, invalidRelease, missingKey, integrity, storage,
  busy, holdToStop, elevated, cancelled, installFailed, shutdownFailed,
}

class UpdateFailure implements Exception {
  const UpdateFailure(this.issue, [this.retryAt]);

  final UpdateIssue issue;
  final DateTime? retryAt;
}

// pub_semver orders build identifiers. SemVer 2.0 excludes them from precedence.
Version? updateVersion(String raw) {
  final text = raw.startsWith('v') ? raw.substring(1) : raw;
  if (text.length > 100 ||
      !RegExp(
        r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)'
        r'(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?'
        r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$',
      ).hasMatch(text)) {
    return null;
  }
  final core = text.split('+').first;
  final dash = core.indexOf('-');
  if (dash >= 0 && core.substring(dash + 1).split('.').any(
        (id) => RegExp(r'^0\d+$').hasMatch(id),
      )) {
    return null;
  }
  try {
    return Version.parse(core);
  } on FormatException {
    return null;
  }
}

class UpdateOffer {
  const UpdateOffer._(this.tag, this.version, this.size);

  final String tag;
  final Version version;
  final int size;

  static const maxBytes = 256 * 1024 * 1024;
  static const _repo = 'trosdev/tros';
  static String installerName(String tag) => 'tros-$tag-windows-x64-setup.exe';
  String get filename => installerName(tag);

  // Metadata cannot supply a URL, a filesystem path or command-line arguments.
  Uri get releasePage => Uri.https('github.com', '/$_repo/releases/tag/$tag');
  Uri asset(String suffix) => Uri.https(
    'github.com', '/$_repo/releases/download/$tag/$filename$suffix',
  );

  static UpdateOffer? parse(Map<String, dynamic> data, Version current) {
    final tag = data['tag'];
    final size = data['size'];
    if (tag is! String || !tag.startsWith('v') ||
        size is! int || size <= 0 || size > maxBytes) {
      return null;
    }
    final version = updateVersion(tag);
    if (version == null || version <= current ||
        (!current.isPreRelease && version.isPreRelease)) {
      return null;
    }
    return UpdateOffer._(tag, version, size);
  }

  Map<String, Object> toJson() => {'tag': tag, 'size': size};
}

// A static update.json needs only its URI and a decoder for its metadata.
// Scheduling, conditional requests, signing policy and installation stay shared.
abstract interface class UpdateSource {
  Uri get feed;
  UpdateOffer? select(Object? data, Version current);
}

class GitHubUpdateSource implements UpdateSource {
  const GitHubUpdateSource();

  @override
  Uri get feed => Uri.https('api.github.com', '/repos/${UpdateOffer._repo}/releases',
      {'per_page': '100'});

  @override
  UpdateOffer? select(Object? data, Version current) {
    if (data is! List) throw const UpdateFailure(UpdateIssue.invalidRelease);
    UpdateOffer? best;
    for (final entry in data) {
      if (entry is! Map<String, dynamic> || entry['draft'] != false ||
          (!current.isPreRelease && entry['prerelease'] != false)) {
        continue;
      }
      final tag = entry['tag_name'];
      final assets = entry['assets'];
      if (tag is! String || assets is! List) continue;
      final name = UpdateOffer.installerName(tag);
      final matches = assets.whereType<Map<String, dynamic>>().where(
        (asset) => asset['state'] == 'uploaded' && asset['name'] == name,
      );
      if (matches.length != 1) continue;
      final candidate = UpdateOffer.parse({
        'tag': tag, 'size': matches.single['size'],
      }, current);
      if (candidate == null) continue;
      // Do not announce a release until both verification assets are present.
      if (!['.sig', '.sha256'].every((suffix) => assets.any(
            (a) => a is Map && a['state'] == 'uploaded' &&
                a['name'] == '$name$suffix',
          ))) {
        continue;
      }
      if (best == null || candidate.version > best.version) best = candidate;
    }
    return best;
  }
}

class VerifiedSetup {
  const VerifiedSetup(this.offer, this.file, this.sha256, this.signature);
  final UpdateOffer offer;
  final File file;
  final String sha256;
  final List<int> signature;
}

class AppUpdateService {
  AppUpdateService(String installed, {this.source = const GitHubUpdateSource()})
      : _publicKey = const String.fromEnvironment('TROS_UPDATE_PUBLIC_KEY'),
        current = updateVersion(installed) ??
            (throw const UpdateFailure(UpdateIssue.invalidRelease));

  @visibleForTesting
  AppUpdateService.forTesting(this.current, this._publicKey)
      : source = const GitHubUpdateSource();

  final Version current;
  final UpdateSource source;
  final String _publicKey;
  static const _cacheKey = 'tros.update.metadata.v1';
  static const _floorKey = 'tros.update.verified.v1';

  final _client = HttpClient()
    ..userAgent = 'tros-windows-x64'
    ..connectionTimeout = const Duration(seconds: 12)
    ..idleTimeout = const Duration(seconds: 10);

  void close() => _client.close(force: true);

  Future<HttpClientResponse> _get(Uri url, {String? etag}) async {
    for (var hop = 0; hop <= 4; hop++) {
      if (url.scheme != 'https' || url.port != 443 || url.userInfo.isNotEmpty ||
          !{source.feed.host, 'github.com', 'release-assets.githubusercontent.com',
            'objects.githubusercontent.com', 'github-releases.githubusercontent.com'}
              .contains(url.host)) {
        throw const UpdateFailure(UpdateIssue.invalidRelease);
      }
      final req = await _client.getUrl(url).timeout(const Duration(seconds: 15));
      req.followRedirects = false;
      if (url == source.feed) {
        req.headers.set('Accept', 'application/json');
        if (etag != null) req.headers.set('If-None-Match', etag);
      }
      final res = await req.close().timeout(const Duration(seconds: 20),
          onTimeout: () {
        req.abort();
        throw const UpdateFailure(UpdateIssue.network);
      });
      if (res.statusCode == 200 || (res.statusCode == 304 && etag != null)) {
        return res;
      }
      final location = res.headers.value('location');
      await res.listen(null).cancel();
      if (res.isRedirect && location != null) {
        url = url.resolve(location);
        continue;
      }
      if (res.statusCode == 403 || res.statusCode == 429) {
        final now = DateTime.now();
        var retry = now.add(const Duration(hours: 1));
        final seconds = int.tryParse(res.headers.value('retry-after') ?? '');
        final reset = int.tryParse(res.headers.value('x-ratelimit-reset') ?? '');
        if (seconds != null && seconds > 0) {
          retry = now.add(Duration(seconds: seconds));
        }
        if (reset != null && res.headers.value('x-ratelimit-remaining') == '0') {
          final until = DateTime.fromMillisecondsSinceEpoch(reset * 1000);
          if (until.isAfter(retry)) retry = until;
        }
        throw UpdateFailure(UpdateIssue.rateLimit, retry);
      }
      throw const UpdateFailure(UpdateIssue.network);
    }
    throw const UpdateFailure(UpdateIssue.invalidRelease);
  }

  Future<Uint8List> _small(HttpClientResponse res, int limit) async {
    final bytes = BytesBuilder(copy: false);
    await for (final chunk in res.timeout(const Duration(seconds: 15))) {
      if (bytes.length + chunk.length > limit) {
        throw const UpdateFailure(UpdateIssue.invalidRelease);
      }
      bytes.add(chunk);
    }
    return bytes.takeBytes();
  }

  Map<String, dynamic>? _cache(SharedPreferences prefs) {
    try {
      final data = jsonDecode(prefs.getString(_cacheKey) ?? 'null');
      if (data is Map<String, dynamic> &&
          data['feed'] == source.feed.toString() &&
          data['installed'] == current.toString()) {
        final etag = data['etag'];
        if (etag != null && (etag is! String || etag.contains(RegExp(r'[\r\n]')))) {
          return null;
        }
        return data;
      }
    } on FormatException {
      // Ignore a truncated cache and request a full response.
    }
    return null;
  }

  bool _allowed(SharedPreferences prefs, UpdateOffer offer) {
    final floor = updateVersion(prefs.getString(_floorKey) ?? '');
    final version = updateVersion(offer.tag);
    return version != null && version == offer.version && version > current &&
        (current.isPreRelease || !version.isPreRelease) &&
        (floor == null || version >= floor);
  }

  UpdateOffer? cached(SharedPreferences prefs) {
    final data = _cache(prefs)?['offer'];
    if (data is! Map<String, dynamic>) return null;
    final offer = UpdateOffer.parse(data, current);
    return offer != null && _allowed(prefs, offer) ? offer : null;
  }

  // Release lists can contain megabytes of notes and unrelated assets.
  static Future<UpdateOffer?> _decodeFeed(
    Uint8List body, UpdateSource source, Version current,
  ) => Isolate.run(() => source.select(jsonDecode(utf8.decode(body)), current));

  Future<UpdateOffer?> check(SharedPreferences prefs) async {
    final meta = _cache(prefs);
    final res = await _get(source.feed, etag: meta?['etag'] as String?);
    if (res.statusCode == 304) {
      await res.drain<void>();
      return cached(prefs);
    }
    final body = await _small(res, 6 * 1024 * 1024);
    final offer = await _decodeFeed(body, source, current);
    if (offer != null && !_allowed(prefs, offer)) {
      throw const UpdateFailure(UpdateIssue.integrity);
    }
    // One record ensures an ETag never gets paired with another response.
    await prefs.setString(_cacheKey, jsonEncode({
      'feed': source.feed.toString(),
      'installed': current.toString(),
      'etag': res.headers.value('etag'),
      'offer': offer?.toJson(),
    }));
    return offer;
  }

  Future<void> _verifySignature(
    UpdateOffer offer, String hash, List<int> signature,
  ) async {
    if (_publicKey.isEmpty) throw const UpdateFailure(UpdateIssue.missingKey);
    final key = base64Decode(_publicKey);
    if (key.length != 32 || signature.length != 64) {
      throw const UpdateFailure(UpdateIssue.integrity);
    }
    // Exactly the same UTF-8 bytes (including the final LF) as release.yml.
    final message = utf8.encode(
      'tros-update-v1\n${offer.tag}\n${offer.filename}\n$hash\n',
    );
    final valid = await Ed25519().verify(message, signature: Signature(
      signature,
      publicKey: SimplePublicKey(key, type: KeyPairType.ed25519),
    ));
    if (!valid) throw const UpdateFailure(UpdateIssue.integrity);
  }

  Future<void> verify(SharedPreferences prefs, VerifiedSetup setup) async {
    if (!_allowed(prefs, setup.offer) ||
        await setup.file.length() != setup.offer.size) {
      throw const UpdateFailure(UpdateIssue.integrity);
    }
    final hash = await _fileHash(setup.file.path);
    if (hash != setup.sha256) throw const UpdateFailure(UpdateIssue.integrity);
    await _verifySignature(setup.offer, hash, setup.signature);
  }

  // Keep the HttpClient and the preferences store out of the isolate closure.
  static Future<String> _fileHash(String path) =>
      Isolate.run(() => CoreDownloaderService.computeFileSha256(path));

  Future<VerifiedSetup> download(SharedPreferences prefs, UpdateOffer offer,
      File destination, void Function(int) progress) async {
    if (!_allowed(prefs, offer)) throw const UpdateFailure(UpdateIssue.integrity);
    final checksum = ascii.decode(await _small(
        await _get(offer.asset('.sha256')), 512)).trim();
    final hash = checksum.split(' ').first;
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(hash) ||
        checksum != '$hash  ${offer.filename}') {
      throw const UpdateFailure(UpdateIssue.integrity);
    }
    final signature = await _small(await _get(offer.asset('.sig')), 64);
    await _verifySignature(offer, hash, signature);
    // A signed newer identity remains the floor even after a broken transfer.
    if (!await prefs.setString(_floorKey, offer.tag)) {
      throw const UpdateFailure(UpdateIssue.storage);
    }

    final setup = VerifiedSetup(offer, destination, hash, signature);
    final out = await destination.open(mode: FileMode.writeOnly);
    try {
      final res = await _get(offer.asset(''));
      var received = 0;
      var last = -1;
      await for (final chunk in res.timeout(const Duration(seconds: 30))) {
        received += chunk.length;
        if (received > offer.size) throw const UpdateFailure(UpdateIssue.integrity);
        await out.writeFrom(chunk);
        final percent = received * 100 ~/ offer.size;
        if (percent != last) progress(last = percent);
      }
    } finally {
      await out.close();
    }
    await verify(prefs, setup);
    return setup;
  }
}
