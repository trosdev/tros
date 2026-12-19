import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

/// Pure-Dart PKWARE ZIP extractor with zero external shell calls (`powershell`)
/// and strict Zip-Slip, symlink, CRC-32, and Zip-Bomb protections.
///
/// Uses `dart:io`'s native `ZLibDecoder(raw: true)` for RFC 1951 DEFLATE and
/// reads authoritative entry metadata from the ZIP Central Directory (with
/// ZIP64 support).
class SafeZipExtractor {
  const SafeZipExtractor._();

  static const int _sigLocalFileHeader = 0x04034b50;
  static const int _sigCentralDirHeader = 0x02014b50;
  static const int _sigEndOfCentralDir = 0x06054b50;
  static const int _sigZip64EndOfCentralDir = 0x06064b50;
  static const int _sigZip64EndOfCentralDirLocator = 0x07064b50;

  static const int _methodStore = 0;
  static const int _methodDeflate = 8;

  static const int _flagEncrypted = 0x0001;
  static const int _flagUtf8Name = 0x0800;

  static const int _zip64ExtraHeaderId = 0x0001;

  /// Hard safety caps to prevent Zip-Bomb memory/disk exhaustion.
  static const int maxEntryCount = 2048;
  static const int maxEntryUncompressedBytes = 256 * 1024 * 1024; // 256 MiB
  static const int maxTotalUncompressedBytes = 512 * 1024 * 1024; // 512 MiB

  static final RegExp _windowsDrivePrefixRe = RegExp(r'^[a-zA-Z]:');
  static final RegExp _controlCharRe = RegExp(r'[\x00-\x1F\x7F]');

  static final Uint32List _crc32Table = _buildCrc32Table();

  static Uint32List _buildCrc32Table() {
    final table = Uint32List(256);
    for (var i = 0; i < 256; i++) {
      var c = i;
      for (var k = 0; k < 8; k++) {
        c = (c & 1) != 0 ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[i] = c;
    }
    return table;
  }

  /// Computes standard IEEE 802.3 CRC-32 over [data].
  static int computeCrc32(List<int> data) {
    var crc = 0xFFFFFFFF;
    for (var i = 0; i < data.length; i++) {
      crc = _crc32Table[(crc ^ data[i]) & 0xFF] ^ (crc >>> 8);
    }
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
  }

  /// Validates [entryName] against Zip-Slip path traversal, drive/UNC prefixes,
  /// NUL/control characters, and returns the canonical target path guaranteed
  /// to reside inside [destinationDir].
  ///
  /// Throws [FormatException] if the path attempts to escape [destinationDir].
  static String resolveSafeEntryPath({
    required String destinationDir,
    required String entryName,
    bool allowDirectoryRoot = false,
  }) {
    if (entryName.isEmpty) {
      throw const FormatException('Zip-Slip rejected: empty archive entry name.');
    }
    if (_controlCharRe.hasMatch(entryName)) {
      throw FormatException(
        'Zip-Slip rejected: control character in entry "$entryName".',
      );
    }
    if (entryName.startsWith('/') ||
        entryName.startsWith(r'\') ||
        entryName.startsWith('//') ||
        entryName.startsWith(r'\\') ||
        _windowsDrivePrefixRe.hasMatch(entryName)) {
      throw FormatException(
        'Zip-Slip rejected: absolute or drive-qualified entry "$entryName".',
      );
    }

    final isDir = entryName.endsWith('/') || entryName.endsWith(r'\');
    final normalizedSlashes = entryName.replaceAll(r'\', '/');
    final rawSegments = normalizedSlashes.split('/');
    final cleanSegments = <String>[];

    for (final seg in rawSegments) {
      if (seg.isEmpty) continue;
      if (seg == '..') {
        throw FormatException(
          'Zip-Slip rejected: parent traversal ".." in entry "$entryName".',
        );
      }
      if (seg == '.') continue;
      if (_windowsDrivePrefixRe.hasMatch(seg) || seg.contains(':')) {
        throw FormatException(
          'Zip-Slip rejected: illegal colon/drive segment "$seg" in "$entryName".',
        );
      }
      cleanSegments.add(seg);
    }

    final canonRoot = p.canonicalize(destinationDir);
    if (cleanSegments.isEmpty) {
      if (isDir && allowDirectoryRoot) return canonRoot;
      throw FormatException(
        'Zip-Slip rejected: entry "$entryName" resolves to destination root.',
      );
    }

    final candidate = p.canonicalize(p.joinAll([canonRoot, ...cleanSegments]));

    final rootNorm = Platform.isWindows ? canonRoot.toLowerCase() : canonRoot;
    final candNorm = Platform.isWindows ? candidate.toLowerCase() : candidate;
    final rootPrefix = rootNorm.endsWith(Platform.pathSeparator)
        ? rootNorm
        : '$rootNorm${Platform.pathSeparator}';

    final strictlyInside =
        candNorm.startsWith(rootPrefix) && p.isWithin(canonRoot, candidate);
    if (!strictlyInside) {
      throw FormatException(
        'Zip-Slip rejected: canonical path "$candidate" escapes "$canonRoot".',
      );
    }
    return candidate;
  }

  /// Extracts a ZIP archive at [zipPath] into [destinationDir] in pure Dart
  /// without spawning any external process.
  ///
  /// Returns the list of extracted file paths. Every entry in the archive is
  /// validated for Zip-Slip and symlink safety even when [entryFilter] skips it.
  static Future<List<String>> extractZipFile({
    required String zipPath,
    required String destinationDir,
    bool Function(String entryName)? entryFilter,
  }) async {
    final bytes = await File(zipPath).readAsBytes();
    return extractZipBytes(
      bytes: bytes,
      destinationDir: destinationDir,
      entryFilter: entryFilter,
    );
  }

  /// Extracts raw PKWARE ZIP [bytes] into [destinationDir] in pure Dart.
  static Future<List<String>> extractZipBytes({
    required Uint8List bytes,
    required String destinationDir,
    bool Function(String entryName)? entryFilter,
  }) async {
    if (bytes.length < 22) {
      throw const FormatException('Invalid ZIP archive: file too small.');
    }

    final bd = ByteData.sublistView(bytes);
    final eocdOffset = _findEocdOffset(bytes, bd);
    if (eocdOffset < 0) {
      throw const FormatException(
        'Invalid ZIP archive: End of Central Directory record not found.',
      );
    }

    final diskNo = bd.getUint16(eocdOffset + 4, Endian.little);
    final cdDiskNo = bd.getUint16(eocdOffset + 6, Endian.little);
    if (diskNo != 0 || cdDiskNo != 0) {
      throw const FormatException('Multi-disk ZIP archives are not supported.');
    }

    var entryCount = bd.getUint16(eocdOffset + 10, Endian.little);
    var cdSize = bd.getUint32(eocdOffset + 12, Endian.little);
    var cdOffset = bd.getUint32(eocdOffset + 16, Endian.little);

    // Optional ZIP64 EOCD Locator immediately preceding standard EOCD.
    if (eocdOffset >= 20 &&
        bd.getUint32(eocdOffset - 20, Endian.little) ==
            _sigZip64EndOfCentralDirLocator) {
      final zip64EocdOffset = bd.getUint64(eocdOffset - 12, Endian.little);
      if (zip64EocdOffset < 0 || zip64EocdOffset + 56 > bytes.length) {
        throw const FormatException('Corrupted ZIP64 EOCD offset.');
      }
      if (bd.getUint32(zip64EocdOffset, Endian.little) !=
          _sigZip64EndOfCentralDir) {
        throw const FormatException('Invalid ZIP64 EOCD signature.');
      }
      if (entryCount == 0xFFFF) {
        entryCount = bd.getUint64(zip64EocdOffset + 32, Endian.little);
      }
      if (cdSize == 0xFFFFFFFF) {
        cdSize = bd.getUint64(zip64EocdOffset + 40, Endian.little);
      }
      if (cdOffset == 0xFFFFFFFF) {
        cdOffset = bd.getUint64(zip64EocdOffset + 48, Endian.little);
      }
    }

    if (entryCount < 0 || entryCount > maxEntryCount) {
      throw FormatException(
        'ZIP entry count ($entryCount) exceeds safety limit ($maxEntryCount).',
      );
    }
    if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > bytes.length) {
      throw const FormatException(
        'Corrupted ZIP archive: Central Directory out of bounds.',
      );
    }

    final destRootDir = Directory(destinationDir);
    if (!destRootDir.existsSync()) {
      await destRootDir.create(recursive: true);
    }

    final extractedFiles = <String>[];
    var totalUncompressed = 0;
    var cursor = cdOffset;
    final cdEnd = cdOffset + cdSize;

    for (var i = 0; i < entryCount; i++) {
      if (cursor + 46 > cdEnd || cursor + 46 > bytes.length) {
        throw const FormatException(
          'Corrupted ZIP archive: truncated Central Directory header.',
        );
      }
      final sig = bd.getUint32(cursor, Endian.little);
      if (sig != _sigCentralDirHeader) {
        throw FormatException(
          'Corrupted ZIP archive: unexpected Central Directory signature 0x${sig.toRadixString(16)}.',
        );
      }

      final versionMadeBy = bd.getUint16(cursor + 4, Endian.little);
      final flags = bd.getUint16(cursor + 8, Endian.little);
      final method = bd.getUint16(cursor + 10, Endian.little);
      final expectedCrc32 = bd.getUint32(cursor + 16, Endian.little);
      var compSize = bd.getUint32(cursor + 20, Endian.little);
      var uncompSize = bd.getUint32(cursor + 24, Endian.little);
      final nameLen = bd.getUint16(cursor + 28, Endian.little);
      final extraLen = bd.getUint16(cursor + 30, Endian.little);
      final commentLen = bd.getUint16(cursor + 32, Endian.little);
      final extAttr = bd.getUint32(cursor + 38, Endian.little);
      var localHeaderOffset = bd.getUint32(cursor + 42, Endian.little);

      final nameStart = cursor + 46;
      final extraStart = nameStart + nameLen;
      final nextCursor = extraStart + extraLen + commentLen;
      if (nextCursor > cdEnd || nextCursor > bytes.length) {
        throw const FormatException(
          'Corrupted ZIP archive: entry metadata exceeds Central Directory.',
        );
      }

      if ((flags & _flagEncrypted) != 0) {
        throw const FormatException('Encrypted ZIP entries are not supported.');
      }

      final nameBytes = Uint8List.sublistView(bytes, nameStart, extraStart);
      final entryName = _decodeEntryName(nameBytes, (flags & _flagUtf8Name) != 0);

      // Parse ZIP64 extra field if any 32-bit field is saturated.
      if (uncompSize == 0xFFFFFFFF ||
          compSize == 0xFFFFFFFF ||
          localHeaderOffset == 0xFFFFFFFF) {
        final z64 = _parseZip64Extra(
          bytes: bytes,
          bd: bd,
          extraStart: extraStart,
          extraLen: extraLen,
          needUncomp: uncompSize == 0xFFFFFFFF,
          needComp: compSize == 0xFFFFFFFF,
          needOffset: localHeaderOffset == 0xFFFFFFFF,
        );
        if (z64.uncompSize != null) uncompSize = z64.uncompSize!;
        if (z64.compSize != null) compSize = z64.compSize!;
        if (z64.localHeaderOffset != null) {
          localHeaderOffset = z64.localHeaderOffset!;
        }
      }

      cursor = nextCursor;

      // Reject UNIX symbolic links encoded in external file attributes.
      final hostOs = (versionMadeBy >> 8) & 0xFF;
      final unixFileType = (extAttr >> 16) & 0xF000;
      if (hostOs == 3 && unixFileType == 0xA000) {
        throw FormatException(
          'Zip-Slip rejected: symbolic link entry "$entryName" is forbidden.',
        );
      }

      final isDirectory = entryName.endsWith('/') || entryName.endsWith(r'\');

      // ALWAYS validate canonical path containment for every entry before filter.
      final safeTargetPath = resolveSafeEntryPath(
        destinationDir: destinationDir,
        entryName: entryName,
        allowDirectoryRoot: isDirectory,
      );

      if (isDirectory) {
        if (entryFilter == null || entryFilter(entryName)) {
          await Directory(safeTargetPath).create(recursive: true);
        }
        continue;
      }

      if (entryFilter != null && !entryFilter(entryName)) {
        continue;
      }

      if (uncompSize < 0 || uncompSize > maxEntryUncompressedBytes) {
        throw FormatException(
          'ZIP entry "$entryName" size ($uncompSize bytes) exceeds safety limit.',
        );
      }
      if (totalUncompressed + uncompSize > maxTotalUncompressedBytes) {
        throw const FormatException(
          'ZIP archive exceeds maximum total uncompressed size limit.',
        );
      }

      // Locate payload via Local File Header.
      if (localHeaderOffset < 0 || localHeaderOffset + 30 > bytes.length) {
        throw FormatException(
          'Corrupted ZIP archive: invalid local header offset for "$entryName".',
        );
      }
      if (bd.getUint32(localHeaderOffset, Endian.little) !=
          _sigLocalFileHeader) {
        throw FormatException(
          'Corrupted ZIP archive: invalid local file header signature for "$entryName".',
        );
      }
      final localNameLen = bd.getUint16(localHeaderOffset + 26, Endian.little);
      final localExtraLen = bd.getUint16(localHeaderOffset + 28, Endian.little);
      final dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
      final dataEnd = dataStart + compSize;
      if (dataStart < 0 || dataEnd < dataStart || dataEnd > bytes.length) {
        throw FormatException(
          'Corrupted ZIP archive: compressed data out of bounds for "$entryName".',
        );
      }

      final compressedSlice = Uint8List.sublistView(bytes, dataStart, dataEnd);
      final Uint8List decompressed;
      switch (method) {
        case _methodStore:
          if (compSize != uncompSize) {
            throw FormatException(
              'Corrupted ZIP STORE entry "$entryName": size mismatch.',
            );
          }
          decompressed = compressedSlice;
        case _methodDeflate:
          final decoded = ZLibDecoder(raw: true).convert(compressedSlice);
          decompressed =
              decoded is Uint8List ? decoded : Uint8List.fromList(decoded);
        default:
          throw FormatException(
            'Unsupported ZIP compression method ($method) for "$entryName".',
          );
      }

      if (decompressed.length != uncompSize) {
        throw FormatException(
          'ZIP entry "$entryName" decompressed size mismatch '
          '(got ${decompressed.length}, header declared $uncompSize).',
        );
      }
      if (decompressed.length > maxEntryUncompressedBytes ||
          totalUncompressed + decompressed.length > maxTotalUncompressedBytes) {
        throw const FormatException(
          'ZIP archive exceeded decompressed safety limit.',
        );
      }
      final actualCrc = computeCrc32(decompressed);
      if (actualCrc != expectedCrc32) {
        throw FormatException(
          'ZIP CRC-32 mismatch for "$entryName" '
          '(got 0x${actualCrc.toRadixString(16)}, expected 0x${expectedCrc32.toRadixString(16)}).',
        );
      }

      totalUncompressed += decompressed.length;

      final outFile = File(safeTargetPath);
      final parentDir = outFile.parent;
      if (!parentDir.existsSync()) {
        await parentDir.create(recursive: true);
      }
      await outFile.writeAsBytes(decompressed, flush: true);
      extractedFiles.add(safeTargetPath);
    }

    return extractedFiles;
  }

  static int _findEocdOffset(Uint8List bytes, ByteData bd) {
    const minEocdSize = 22;
    const maxCommentLen = 0xFFFF;
    final start = bytes.length - minEocdSize;
    final minPos =
        bytes.length > (minEocdSize + maxCommentLen)
            ? bytes.length - minEocdSize - maxCommentLen
            : 0;
    for (var pos = start; pos >= minPos; pos--) {
      if (bd.getUint32(pos, Endian.little) == _sigEndOfCentralDir) {
        final commentLen = bd.getUint16(pos + 20, Endian.little);
        if (pos + minEocdSize + commentLen == bytes.length) {
          return pos;
        }
      }
    }
    return -1;
  }

  static String _decodeEntryName(Uint8List nameBytes, bool isUtf8) {
    if (isUtf8) {
      return utf8.decode(nameBytes, allowMalformed: false);
    }
    try {
      return utf8.decode(nameBytes, allowMalformed: false);
    } catch (_) {
      return latin1.decode(nameBytes);
    }
  }

  static ({int? uncompSize, int? compSize, int? localHeaderOffset})
      _parseZip64Extra({
    required Uint8List bytes,
    required ByteData bd,
    required int extraStart,
    required int extraLen,
    required bool needUncomp,
    required bool needComp,
    required bool needOffset,
  }) {
    var pos = extraStart;
    final end = extraStart + extraLen;
    while (pos + 4 <= end) {
      final headerId = bd.getUint16(pos, Endian.little);
      final dataSize = bd.getUint16(pos + 2, Endian.little);
      pos += 4;
      if (pos + dataSize > end) break;
      if (headerId == _zip64ExtraHeaderId) {
        var fPos = pos;
        int? uncomp;
        int? comp;
        int? offset;
        if (needUncomp && fPos + 8 <= pos + dataSize) {
          uncomp = bd.getUint64(fPos, Endian.little);
          fPos += 8;
        }
        if (needComp && fPos + 8 <= pos + dataSize) {
          comp = bd.getUint64(fPos, Endian.little);
          fPos += 8;
        }
        if (needOffset && fPos + 8 <= pos + dataSize) {
          offset = bd.getUint64(fPos, Endian.little);
          fPos += 8;
        }
        return (uncompSize: uncomp, compSize: comp, localHeaderOffset: offset);
      }
      pos += dataSize;
    }
    return (uncompSize: null, compSize: null, localHeaderOffset: null);
  }
}
