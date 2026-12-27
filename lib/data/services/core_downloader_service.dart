import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:dio/dio.dart';
import 'package:path/path.dart' as p;

import '../../domain/models/vpn_core_type.dart';
import '../storage/atomic_file_writer.dart';
import '../storage/safe_zip_extractor.dart';

class CoreDownloadResult {
  const CoreDownloadResult({
    required this.coreType,
    required this.versionTag,
    required this.installedPath,
  });

  final VpnCoreType coreType;
  final String versionTag;
  final String installedPath;
}

/// On-demand official GitHub Releases core binary downloader/updater for Windows.
/// Downloads only the requested core archive to a temporary folder, extracts the
/// exact executable (+ geoip/geosite for Xray) into the canonical `cores/` folder,
/// and immediately deletes all temporary archives so zero junk accumulates on disk.
class CoreDownloaderService {
  static const wintunDownloadUrl =
      'https://www.wintun.net/builds/wintun-0.14.1.zip';
  static const wintunZipSha256 =
      '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51';
  // amd64 DLL inside the pinned ZIP. The privileged service independently
  // verifies the path, ACL and digest again just before starting Xray.
  static const wintunAmd64Sha256 =
      'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce';

  static Future<bool> hasNativeWintun(String binaryPath) async {
    final dll = File(p.join(p.dirname(binaryPath), 'wintun.dll'));
    try {
      if (await FileSystemEntity.type(dll.path, followLinks: false) !=
          FileSystemEntityType.file || await dll.length() > (4 << 20)) {
        return false;
      }
      return await computeFileSha256(dll.path) == wintunAmd64Sha256;
    } on FileSystemException {
      return false;
    }
  }

  CoreDownloaderService({Dio? dio})
      : _dio = dio ??
            Dio(
              BaseOptions(
                connectTimeout: const Duration(seconds: 10),
                receiveTimeout: const Duration(seconds: 15),
                headers: const {
                  'Accept': 'application/vnd.github+json',
                  'User-Agent': 'tros/1.0',
                },
              ),
            );

  final Dio _dio;

  /// Computes lowercase SHA-256 hex digest of [filePath] streaming chunk-by-chunk.
  static Future<String> computeFileSha256(String filePath) async {
    final sink = Sha256().newHashSink();
    await for (final chunk in File(filePath).openRead()) {
      sink.add(chunk);
    }
    sink.close();
    final hash = await sink.hash();
    return hash.bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
  }

  /// Extracts a 64-hex SHA-256 string from GitHub Releases `digest` (`sha256:...`).
  static String? parseGithubAssetDigest(Object? rawDigest) {
    final s = rawDigest?.toString().trim() ?? '';
    if (!s.toLowerCase().startsWith('sha256:')) return null;
    final hex = s.substring('sha256:'.length).trim().toLowerCase();
    if (hex.length == 64 && RegExp(r'^[0-9a-f]{64}$').hasMatch(hex)) {
      return hex;
    }
    return null;
  }

  static final RegExp _sha256HexRe = RegExp(r'^[0-9a-fA-F]{64}$');
  static final RegExp _dgstSha256Re = RegExp(
    r'SHA2-?256\s*=\s*([0-9a-fA-F]{64})',
    caseSensitive: false,
  );
  static final RegExp _bsdSha256Re = RegExp(
    r'^SHA256\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64})$',
    caseSensitive: false,
  );

  /// Parses SHA-256 digest text from official sidecar checksum files:
  /// - Xray `.dgst`: `SHA2-256= <64-hex>`
  /// - GNU `sha256sum` / `checksums.txt`: `<64-hex>  <filename>`
  /// - BSD `SHA256 (<filename>) = <64-hex>`
  /// - Single-line `<64-hex>`
  static String? parseChecksumText(String text, String targetFileName) {
    final targetLower = targetFileName.trim().toLowerCase();
    final lines = text.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n');

    // Format A: Xray `.dgst` (`SHA2-256= <hex>`)
    for (final raw in lines) {
      final m = _dgstSha256Re.firstMatch(raw.trim());
      if (m != null) {
        return m.group(1)!.toLowerCase();
      }
    }

    // Format B: BSD `SHA256 (file) = <hex>`
    for (final raw in lines) {
      final m = _bsdSha256Re.firstMatch(raw.trim());
      if (m != null) {
        final name = p.basename(m.group(1)!.trim()).toLowerCase();
        if (name == targetLower) {
          return m.group(2)!.toLowerCase();
        }
      }
    }

    // Format C: GNU `<hex> [*]<filename>`
    String? loneHash;
    var nonEmptyLines = 0;
    for (final raw in lines) {
      final line = raw.trim();
      if (line.isEmpty || line.startsWith('#')) continue;
      nonEmptyLines++;
      final parts = line.split(RegExp(r'\s+'));
      if (parts.isEmpty || !_sha256HexRe.hasMatch(parts[0])) continue;
      if (parts.length == 1) {
        loneHash = parts[0].toLowerCase();
        continue;
      }
      final rawName = parts.sublist(1).join(' ').replaceFirst(RegExp(r'^\*'), '');
      if (p.basename(rawName).toLowerCase() == targetLower) {
        return parts[0].toLowerCase();
      }
    }

    if (nonEmptyLines == 1 && loneHash != null) {
      return loneHash;
    }
    return null;
  }

  Future<String?> _resolveExpectedAssetSha256(
    List<Map<String, dynamic>> assets,
    Map<String, dynamic> matched,
    CancelToken? cancelToken,
  ) async {
    final direct = parseGithubAssetDigest(matched['digest']);
    if (direct != null) return direct;

    final assetName = matched['name']?.toString() ?? '';
    if (assetName.isEmpty) return null;

    final sidecarNames = [
      '$assetName.dgst',
      '$assetName.sha256sum',
      '$assetName.sha256',
      'checksums.txt',
      'SHA256SUMS',
    ];
    for (final candidate in sidecarNames) {
      final sidecar = assets
          .where((a) =>
              (a['name']?.toString() ?? '').toLowerCase() ==
              candidate.toLowerCase())
          .firstOrNull;
      final url = sidecar?['browser_download_url']?.toString() ?? '';
      if (url.isEmpty) continue;
      try {
        final resp = await _dio.get<String>(
          url,
          cancelToken: cancelToken,
          options: Options(responseType: ResponseType.plain),
        );
        final body = resp.data ?? '';
        final parsed = parseChecksumText(body, assetName);
        if (parsed != null) return parsed;
      } on DioException catch (error) {
        if (CancelToken.isCancel(error)) rethrow;
      }
    }
    return null;
  }

  static Future<void> _verifyPeHeader(File file, String label) async {
    final raf = await file.open();
    try {
      final header = await raf.read(2);
      if (header.length < 2 || header[0] != 0x4D || header[1] != 0x5A) {
        throw StateError('Файл $label не является валидным Windows PE-бинарником.');
      }
    } finally {
      await raf.close();
    }
  }

  Future<CoreDownloadResult> downloadLatest({
    required VpnCoreType coreType,
    required String targetCoresDir,
    CancelToken? cancelToken,
    void Function(String status)? onStatus,
  }) async {
    if (!Platform.isWindows) {
      throw UnsupportedError('Загрузка бинарников поддерживается только на Windows.');
    }

    final (repo, assetMatcher, exeName, extraFiles) = switch (coreType) {
      VpnCoreType.singBox => (
          'SagerNet/sing-box',
          (String name) =>
              name.endsWith('-windows-amd64.zip') && !name.contains('legacy'),
          'sing-box.exe',
          const <String>[],
        ),
      VpnCoreType.xray => (
          'XTLS/Xray-core',
          (String name) => name.toLowerCase() == 'xray-windows-64.zip',
          'xray.exe',
          const ['geoip.dat', 'geosite.dat'],
        ),
      VpnCoreType.mihomo => (
          'MetaCubeX/mihomo',
          (String name) =>
              name.startsWith('mihomo-windows-amd64-v') &&
              name.endsWith('.zip') &&
              !name.contains('compatible') &&
              !name.contains('go120') &&
              !name.contains('v1-') &&
              !name.contains('v2-') &&
              !name.contains('v3-'),
          'mihomo.exe',
          const <String>[],
        ),
      VpnCoreType.amneziaWg || VpnCoreType.auto => throw UnsupportedError(
          'Установите AmneziaWG официальным установщиком Windows — tros подхватит его автоматически.',
        ),
    };

    onStatus?.call('Проверка последнего релиза $repo...');
    final releaseResp = await _dio.get<Map<String, dynamic>>(
      'https://api.github.com/repos/$repo/releases/latest',
      cancelToken: cancelToken,
    );
    final data = releaseResp.data ?? const <String, dynamic>{};
    final tag = data['tag_name']?.toString() ?? 'latest';
    final assets = (data['assets'] as List<dynamic>? ?? const [])
        .whereType<Map<String, dynamic>>()
        .toList();

    Map<String, dynamic>? matched = assets
        .where((a) => assetMatcher(a['name']?.toString() ?? ''))
        .firstOrNull;

    // Fallback matcher for Mihomo naming variations (e.g., mihomo-windows-amd64-v1.19.x.zip).
    if (matched == null && coreType == VpnCoreType.mihomo) {
      matched = assets
          .where((a) {
            final n = (a['name']?.toString() ?? '').toLowerCase();
            return n.contains('windows-amd64') &&
                n.endsWith('.zip') &&
                !n.contains('compatible');
          })
          .firstOrNull;
    }

    if (matched == null) {
      throw StateError('Не найден Windows amd64 архив в релизе $repo ($tag).');
    }

    final downloadUrl = matched['browser_download_url']?.toString() ?? '';
    final assetName = matched['name']?.toString() ?? 'core.zip';
    if (downloadUrl.isEmpty) {
      throw StateError('Пустая ссылка загрузки для $assetName.');
    }

    final tempDir = await Directory.systemTemp.createTemp('tros_core_dl_');
    try {
      final zipPath = p.join(tempDir.path, assetName);
      final extractDir = p.join(tempDir.path, 'extracted');

      onStatus?.call('Скачивание $assetName ($tag)...');
      await _dio.download(downloadUrl, zipPath, cancelToken: cancelToken);

      final expectedSha256 = await _resolveExpectedAssetSha256(assets, matched, cancelToken);
      if (expectedSha256 != null) {
        onStatus?.call('Проверка SHA-256 для $assetName...');
        final actualSha256 = await computeFileSha256(zipPath);
        if (actualSha256 != expectedSha256) {
          throw StateError(
            'Контрольная сумма SHA-256 архива $assetName не совпала (получено $actualSha256, ожидалось $expectedSha256).',
          );
        }
      }

      onStatus?.call('Распаковка $exeName...');
      await SafeZipExtractor.extractZipFile(
        zipPath: zipPath,
        destinationDir: extractDir,
      );

      final targetDir = Directory(targetCoresDir);
      if (!targetDir.existsSync()) {
        await targetDir.create(recursive: true);
      }

      final allExtracted = Directory(extractDir)
          .listSync(recursive: true)
          .whereType<File>()
          .toList();

      File? foundExe;
      for (final f in allExtracted) {
        final base = p.basename(f.path).toLowerCase();
        if (base == exeName ||
            (coreType == VpnCoreType.mihomo &&
                base.startsWith('mihomo') &&
                base.endsWith('.exe'))) {
          foundExe = f;
          break;
        }
      }
      if (foundExe == null) {
        throw StateError('В архиве $assetName не найден $exeName.');
      }
      await _verifyPeHeader(foundExe, exeName);
      if (cancelToken?.isCancelled == true) throw cancelToken!.cancelError!;

      final destExe = p.join(targetDir.path, exeName);
      await _atomicReplaceFile(foundExe, destExe);

      for (final extra in extraFiles) {
        final foundExtra = allExtracted
            .where((f) => p.basename(f.path).toLowerCase() == extra)
            .firstOrNull;
        if (foundExtra != null) {
          await _atomicReplaceFile(foundExtra, p.join(targetDir.path, extra));
        }
      }

      // P1.5: Mihomo does not embed wintun.dll — deliver official SHA-256-verified
      // amd64 wintun.dll alongside mihomo.exe so Mihomo TUN works on clean Windows.
      if (coreType == VpnCoreType.mihomo) {
        final wintunTarget = p.join(targetDir.path, 'wintun.dll');
        if (!File(wintunTarget).existsSync()) {
          try {
            await ensureWintunDll(
              targetCoresDir: targetDir.path,
              cancelToken: cancelToken,
              onStatus: onStatus,
            );
          } catch (e) {
            if (cancelToken?.isCancelled == true) rethrow;
            onStatus?.call(
              'Предупреждение: не удалось загрузить wintun.dll для Mihomo TUN ($e).',
            );
          }
        }
      }

      return CoreDownloadResult(
        coreType: coreType,
        versionTag: tag,
        installedPath: destExe,
      );
    } finally {
      // Strictly clean up downloaded archive & temp extraction folder.
      try {
        if (tempDir.existsSync()) {
          await tempDir.delete(recursive: true);
        }
      } catch (_) {}
    }
  }

  /// Downloads official signed `wintun-0.14.1.zip`, verifies its pinned SHA-256
  /// digest, and atomically installs `wintun/bin/amd64/wintun.dll` into [targetCoresDir].
  Future<String> ensureWintunDll({
    required String targetCoresDir,
    CancelToken? cancelToken,
    void Function(String status)? onStatus,
  }) async {
    if (!Platform.isWindows) {
      throw UnsupportedError('wintun.dll поддерживается только на Windows.');
    }
    final destDll = p.join(targetCoresDir, 'wintun.dll');
    if (File(destDll).existsSync()) return destDll;

    final tempDir = await Directory.systemTemp.createTemp('tros_wintun_dl_');
    try {
      final zipPath = p.join(tempDir.path, 'wintun-0.14.1.zip');
      final extractDir = p.join(tempDir.path, 'extracted');

      onStatus?.call('Скачивание официального wintun.dll (0.14.1) для Mihomo TUN...');
      await _dio.download(wintunDownloadUrl, zipPath, cancelToken: cancelToken);

      final actualSha256 = await computeFileSha256(zipPath);
      if (actualSha256 != wintunZipSha256) {
        throw StateError(
          'SHA-256 архива wintun-0.14.1.zip не совпал (получено $actualSha256, ожидалось $wintunZipSha256).',
        );
      }

      await SafeZipExtractor.extractZipFile(
        zipPath: zipPath,
        destinationDir: extractDir,
      );

      final dllFile = Directory(extractDir)
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) {
            final norm = f.path.replaceAll('\\', '/').toLowerCase();
            return norm.endsWith('/bin/amd64/wintun.dll');
          })
          .firstOrNull;
      if (dllFile == null) {
        throw StateError('В архиве wintun-0.14.1.zip не найден bin/amd64/wintun.dll.');
      }
      await _verifyPeHeader(dllFile, 'wintun.dll');
      if (cancelToken?.isCancelled == true) throw cancelToken!.cancelError!;

      final targetDir = Directory(targetCoresDir);
      if (!targetDir.existsSync()) {
        await targetDir.create(recursive: true);
      }
      await _atomicReplaceFile(dllFile, destDll);
      return destDll;
    } finally {
      try {
        if (tempDir.existsSync()) {
          await tempDir.delete(recursive: true);
        }
      } catch (_) {}
    }
  }

  Future<void> _atomicReplaceFile(File source, String destPath) async {
    final tmpDest = AtomicFileWriter.tempPathFor(destPath, suffix: 'new');
    try {
      await source.copy(tmpDest);
      await AtomicFileWriter.replaceFile(tmpDest, destPath);
    } catch (_) {
      try {
        final f = File(tmpDest);
        if (f.existsSync()) {
          await f.delete();
        }
      } catch (_) {}
      rethrow;
    }
  }
}
