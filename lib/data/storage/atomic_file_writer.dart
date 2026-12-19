import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _MoveFileExWNative = Int32 Function(
  Pointer<Utf16> lpExistingFileName,
  Pointer<Utf16> lpNewFileName,
  Uint32 dwFlags,
);
typedef _MoveFileExWDart = int Function(
  Pointer<Utf16> lpExistingFileName,
  Pointer<Utf16> lpNewFileName,
  int dwFlags,
);

typedef _GetLastErrorNative = Uint32 Function();
typedef _GetLastErrorDart = int Function();

/// Crash-safe atomic file replacement utility.
///
/// - On Windows: uses Win32 `MoveFileExW` with
///   `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` so the destination
///   file is NEVER deleted prior to replacement and changes are flushed
///   atomically on the filesystem.
/// - On non-Windows (POSIX): uses `File.rename`, which performs an atomic
///   in-place replacement (`rename(2)`) without prior deletion.
class AtomicFileWriter {
  const AtomicFileWriter._();

  static const int _moveFileReplaceExisting = 0x00000001;
  static const int _moveFileWriteThrough = 0x00000008;
  static const int _atomicFlags =
      _moveFileReplaceExisting | _moveFileWriteThrough;

  static const int _errorAccessDenied = 5;
  static const int _errorSharingViolation = 32;
  static const int _errorLockViolation = 33;

  static DynamicLibrary? _kernel32;
  static _MoveFileExWDart? _moveFileExW;
  static _GetLastErrorDart? _getLastError;
  static int _tempCounter = 0;

  static void _ensureWin32Loaded() {
    if (_kernel32 != null) return;
    final lib = DynamicLibrary.open('kernel32.dll');
    _kernel32 = lib;
    _moveFileExW = lib.lookupFunction<_MoveFileExWNative, _MoveFileExWDart>(
      'MoveFileExW',
    );
    _getLastError = lib.lookupFunction<_GetLastErrorNative, _GetLastErrorDart>(
      'GetLastError',
    );
  }

  /// Generates a unique temporary file path in the exact same directory as
  /// [targetPath] so same-volume atomic replacement is guaranteed.
  static String tempPathFor(String targetPath, {String suffix = 'tmp'}) {
    _tempCounter = (_tempCounter + 1) & 0x7fffffff;
    final stamp = DateTime.now().microsecondsSinceEpoch;
    return '$targetPath.$pid.$stamp.$_tempCounter.$suffix';
  }

  /// Writes [content] to a unique sibling temp file (`flush: true`) and
  /// atomically replaces [targetPath]. On failure, removes the temp file and
  /// leaves any existing [targetPath] untouched.
  static Future<void> writeString(String targetPath, String content) async {
    final parent = File(targetPath).parent;
    if (!parent.existsSync()) {
      await parent.create(recursive: true);
    }
    final tmpPath = tempPathFor(targetPath);
    final tmpFile = File(tmpPath);
    try {
      await tmpFile.writeAsString(content, flush: true);
      await replaceFile(tmpPath, targetPath);
    } catch (_) {
      try {
        if (tmpFile.existsSync()) {
          await tmpFile.delete();
        }
      } catch (_) {}
      rethrow;
    }
  }

  /// Atomically replaces [targetPath] with [tempPath] without deleting
  /// [targetPath] first.
  static Future<void> replaceFile(String tempPath, String targetPath) async {
    if (!Platform.isWindows) {
      await File(tempPath).rename(targetPath);
      return;
    }

    _ensureWin32Loaded();
    final srcPtr = tempPath.toNativeUtf16();
    final dstPtr = targetPath.toNativeUtf16();
    try {
      const retryDelaysMs = [25, 60, 120, 200, 350];
      var lastError = 0;
      for (var attempt = 0; attempt <= retryDelaysMs.length; attempt++) {
        final ok = _moveFileExW!(srcPtr, dstPtr, _atomicFlags);
        if (ok != 0) {
          return;
        }
        lastError = _getLastError!();
        final transient = lastError == _errorSharingViolation ||
            lastError == _errorAccessDenied ||
            lastError == _errorLockViolation;
        if (!transient || attempt == retryDelaysMs.length) {
          throw FileSystemException(
            'MoveFileExW atomic replace failed',
            targetPath,
            OSError('Win32 error $lastError', lastError),
          );
        }
        await Future<void>.delayed(
          Duration(milliseconds: retryDelaysMs[attempt]),
        );
      }
    } finally {
      calloc.free(srcPtr);
      calloc.free(dstPtr);
    }
  }
}
