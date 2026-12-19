import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

/// Privacy-first local crash report logger (zero network telemetry).
/// Writes uncaught Flutter & Dart errors to `<AppSupport>/logs/crash.log`
/// only when the user enables local crash reporting in General settings.
///
/// Enforces strict size-bounded rotation (`maxTotalBytes` ≈ 2 MiB across
/// active `crash.log` + single rotated backup `crash.log.1`).
class LocalCrashLogger {
  LocalCrashLogger._();

  /// Active segment threshold (~1 MiB); with 1 rotated backup `.1`, total
  /// on-disk footprint stays strictly bounded around ~2 MiB.
  static const int maxSegmentBytes = 1024 * 1024;
  static const int maxTotalBytes = maxSegmentBytes * 2;
  static bool enabled = false;
  static String? _cachedLogPath;

  static Future<String> resolveLogPath() async {
    if (_cachedLogPath != null) return _cachedLogPath!;
    final support = await getApplicationSupportDirectory();
    final dir = Directory(p.join(support.path, 'logs'));
    if (!dir.existsSync()) {
      await dir.create(recursive: true);
    }
    _cachedLogPath = p.join(dir.path, 'crash.log');
    return _cachedLogPath!;
  }

  /// Rotates [file] into `<path>.1` when its size reaches [segmentLimitBytes],
  /// keeping at most 2 segments (`<= 2 * segmentLimitBytes`, ~2 MiB default).
  static Future<void> rotateIfNeeded(
    File file, {
    int segmentLimitBytes = maxSegmentBytes,
  }) async {
    if (!file.existsSync()) return;
    final len = await file.length();
    if (len < segmentLimitBytes) return;
    final rotated = File('${file.path}.1');
    if (rotated.existsSync()) {
      await rotated.delete();
    }
    await file.rename(rotated.path);
  }

  static Future<void> recordError(
    String source,
    Object error, [
    StackTrace? stack,
    String? pathOverride,
  ]) async {
    if (!enabled) return;
    try {
      final path = pathOverride ?? await resolveLogPath();
      final file = File(path);
      if (!file.parent.existsSync()) {
        await file.parent.create(recursive: true);
      }
      await rotateIfNeeded(file);
      final ts = DateTime.now().toIso8601String();
      final buf = StringBuffer()..writeln('[$ts] [$source] $error');
      if (stack != null) {
        buf.writeln(stack);
      }
      buf.writeln('---');
      await file.writeAsString(
        buf.toString(),
        mode: FileMode.append,
        flush: true,
      );
    } catch (_) {
      // Never throw from crash logger.
    }
  }
}
