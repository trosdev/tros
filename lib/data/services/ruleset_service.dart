import 'dart:io';

import 'package:dio/dio.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../storage/atomic_file_writer.dart';

class RuleSetPaths {
  const RuleSetPaths({
    this.geoipRuSrs,
    this.geositeRuSrs,
    this.geositeAdsSrs,
    this.hasXrayGeoAssets = false,
    this.xrayAssetDir,
  });

  final String? geoipRuSrs;
  final String? geositeRuSrs;
  final String? geositeAdsSrs;
  final bool hasXrayGeoAssets;
  final String? xrayAssetDir;

  bool get hasAnySingBoxRuleSet =>
      geoipRuSrs != null || geositeRuSrs != null || geositeAdsSrs != null;

  int get installedSrsCount =>
      (geoipRuSrs != null ? 1 : 0) +
      (geositeRuSrs != null ? 1 : 0) +
      (geositeAdsSrs != null ? 1 : 0);
}

/// Manages local binary `.srs` rule-sets (for sing-box) and official
/// `geoip.dat` / `geosite.dat` assets (for Xray-core).
class RuleSetService {
  RuleSetService({Dio? dio})
      : _dio = dio ??
            Dio(
              BaseOptions(
                connectTimeout: const Duration(seconds: 15),
                receiveTimeout: const Duration(seconds: 60),
              ),
            );

  static const _sources = <String, String>{
    'geoip-ru.srs':
        'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs',
    'geosite-category-ru.srs':
        'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs',
    'geosite-category-ads-all.srs':
        'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs',
  };

  static const _xrayGeoSources = <String, String>{
    'geoip.dat':
        'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat',
    'geosite.dat':
        'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat',
  };

  final Dio _dio;

  Future<String> getRuleSetsDirectory() async {
    final support = await getApplicationSupportDirectory();
    final dir = Directory(p.join(support.path, 'rulesets'));
    if (!dir.existsSync()) {
      await dir.create(recursive: true);
    }
    return dir.path;
  }

  Future<RuleSetPaths> discover({
    String? customRuleSetsDir,
    String? xrayBinaryPath,
  }) async {
    final dirs = <String>[
      ?customRuleSetsDir,
    ];
    try {
      final support = await getApplicationSupportDirectory();
      dirs.add(p.join(support.path, 'rulesets'));
    } catch (_) {}

    final exeDir = File(Platform.resolvedExecutable).parent.path;
    dirs.add(p.join(exeDir, 'rulesets'));
    dirs.add(p.join(Directory.current.path, 'native', 'rulesets'));

    String? findFile(String name) {
      for (final dir in dirs) {
        final full = p.join(dir, name);
        if (File(full).existsSync()) return full;
      }
      return null;
    }

    // Discover Xray geoip.dat / geosite.dat across both rulesets/ and Xray's
    // binary directory, preferring whichever directory has the freshest pair.
    final xrayAssetCandidates = <String>[
      ...dirs,
      if (xrayBinaryPath != null) p.dirname(xrayBinaryPath),
    ];
    String? bestXrayAssetDir;
    DateTime? bestXrayMtime;
    for (final dir in xrayAssetCandidates) {
      final geoip = File(p.join(dir, 'geoip.dat'));
      final geosite = File(p.join(dir, 'geosite.dat'));
      if (!geoip.existsSync() || !geosite.existsSync()) continue;
      try {
        final mtime = geoip.statSync().modified;
        if (bestXrayAssetDir == null ||
            bestXrayMtime == null ||
            mtime.isAfter(bestXrayMtime)) {
          bestXrayAssetDir = dir;
          bestXrayMtime = mtime;
        }
      } catch (_) {
        bestXrayAssetDir ??= dir;
      }
    }

    return RuleSetPaths(
      geoipRuSrs: findFile('geoip-ru.srs'),
      geositeRuSrs: findFile('geosite-category-ru.srs'),
      geositeAdsSrs: findFile('geosite-category-ads-all.srs'),
      hasXrayGeoAssets: bestXrayAssetDir != null,
      xrayAssetDir: bestXrayAssetDir,
    );
  }

  /// Downloads/updates both sing-box `.srs` rule-sets AND Xray-core
  /// `geoip.dat` / `geosite.dat` assets atomically.
  Future<RuleSetPaths> updateRuleSets({
    String? xrayBinaryPath,
    String? customRuleSetsDir,
    Future<bool> Function()? updateTrustedXrayGeo,
  }) async {
    final dirPath = customRuleSetsDir ?? await getRuleSetsDirectory();
    if (!Directory(dirPath).existsSync()) {
      await Directory(dirPath).create(recursive: true);
    }

    Future<void> downloadAtomically(String url, String target) async {
      final tmp = AtomicFileWriter.tempPathFor(target);
      try {
        await _dio.download(url, tmp);
        await AtomicFileWriter.replaceFile(tmp, target);
      } catch (_) {
        try {
          final tmpFile = File(tmp);
          if (tmpFile.existsSync()) {
            await tmpFile.delete();
          }
        } catch (_) {}
        rethrow;
      }
    }

    // 1. Update sing-box binary `.srs` files.
    for (final entry in _sources.entries) {
      await downloadAtomically(entry.value, p.join(dirPath, entry.key));
    }

    // 2. P1.15: Also update Xray `geoip.dat` and `geosite.dat`.
    //    If TrosVpnService is managing C:\ProgramData\tros\cores, prefer updating
    //    the trusted directory via service; otherwise download directly into
    //    rulesets/ (and mirror into writable xrayDir if present).
    var updatedViaService = false;
    if (updateTrustedXrayGeo != null) {
      updatedViaService = await updateTrustedXrayGeo();
    }
    if (!updatedViaService) {
      for (final entry in _xrayGeoSources.entries) {
        final targetInRulesets = p.join(dirPath, entry.key);
        await downloadAtomically(entry.value, targetInRulesets);
        if (xrayBinaryPath != null) {
          final xrayDir = p.dirname(xrayBinaryPath);
          if (p.normalize(xrayDir).toLowerCase() !=
              p.normalize(dirPath).toLowerCase()) {
            try {
              final mirrorTarget = p.join(xrayDir, entry.key);
              final tmpMirror = AtomicFileWriter.tempPathFor(mirrorTarget);
              await File(targetInRulesets).copy(tmpMirror);
              await AtomicFileWriter.replaceFile(tmpMirror, mirrorTarget);
            } catch (_) {
              // Admin-protected cores dir (ProgramData\tros\cores) is read-only
              // for non-admin users; XRAY_LOCATION_ASSET will use rulesets/ copy.
            }
          }
        }
      }
    }

    return discover(
      customRuleSetsDir: customRuleSetsDir,
      xrayBinaryPath: xrayBinaryPath,
    );
  }
}
