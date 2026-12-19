import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

final class _OpenFileNameW extends Struct {
  @Uint32()
  external int lStructSize;
  @IntPtr()
  external int hwndOwner;
  @IntPtr()
  external int hInstance;
  external Pointer<Uint16> lpstrFilter;
  external Pointer<Uint16> lpstrCustomFilter;
  @Uint32()
  external int nMaxCustFilter;
  @Uint32()
  external int nFilterIndex;
  external Pointer<Uint16> lpstrFile;
  @Uint32()
  external int nMaxFile;
  external Pointer<Uint16> lpstrFileTitle;
  @Uint32()
  external int nMaxFileTitle;
  external Pointer<Utf16> lpstrInitialDir;
  external Pointer<Utf16> lpstrTitle;
  @Uint32()
  external int flags;
  @Uint16()
  external int nFileOffset;
  @Uint16()
  external int nFileExtension;
  external Pointer<Utf16> lpstrDefExt;
  @IntPtr()
  external int lCustData;
  @IntPtr()
  external int lpfnHook;
  external Pointer<Utf16> lpTemplateName;
  external Pointer<Void> pvReserved;
  @Uint32()
  external int dwReserved;
  @Uint32()
  external int flagsEx;
}

typedef _GetOpenSaveFileNameWNative = Int32 Function(
  Pointer<_OpenFileNameW> lpofn,
);
typedef _GetOpenSaveFileNameWDart = int Function(
  Pointer<_OpenFileNameW> lpofn,
);

/// Native Windows Explorer Open / Save file dialogs via `comdlg32.dll` FFI.
/// Executed in a background isolate so the Flutter UI stays responsive, with
/// `OFN_NOCHANGEDIR` so the working directory is never mutated.
class WindowsFileDialog {
  const WindowsFileDialog._();

  static const int _ofnOverwritePrompt = 0x00000002;
  static const int _ofnNoChangeDir = 0x00000008;
  static const int _ofnPathMustExist = 0x00000800;
  static const int _ofnFileMustExist = 0x00001000;
  static const int _ofnExplorer = 0x00080000;
  static const int _maxPathChars = 4096;

  static Future<String?> pickOpenFile({
    required String title,
    required List<(String label, String pattern)> filters,
  }) async {
    if (!Platform.isWindows) return null;
    final flatFilters = <String>[
      for (final (label, pattern) in filters) ...[label, pattern],
    ];
    return Isolate.run(
      () => _invokeDialog(
        isSave: false,
        title: title,
        flatFilters: flatFilters,
        defaultFileName: '',
        defaultExt: '',
      ),
    );
  }

  static Future<String?> pickSaveFile({
    required String title,
    required List<(String label, String pattern)> filters,
    String defaultFileName = 'tros_rules.json',
    String defaultExt = 'json',
  }) async {
    if (!Platform.isWindows) return null;
    final flatFilters = <String>[
      for (final (label, pattern) in filters) ...[label, pattern],
    ];
    return Isolate.run(
      () => _invokeDialog(
        isSave: true,
        title: title,
        flatFilters: flatFilters,
        defaultFileName: defaultFileName,
        defaultExt: defaultExt,
      ),
    );
  }

  static String? _invokeDialog({
    required bool isSave,
    required String title,
    required List<String> flatFilters,
    required String defaultFileName,
    required String defaultExt,
  }) {
    final comdlg = DynamicLibrary.open('comdlg32.dll');
    final fn = comdlg.lookupFunction<_GetOpenSaveFileNameWNative,
        _GetOpenSaveFileNameWDart>(
      isSave ? 'GetSaveFileNameW' : 'GetOpenFileNameW',
    );

    final ofn = calloc<_OpenFileNameW>();
    final fileBuf = calloc<Uint16>(_maxPathChars);
    final titlePtr = title.toNativeUtf16();
    final defExtPtr =
        defaultExt.isNotEmpty ? defaultExt.toNativeUtf16() : nullptr;

    // Build double-null-terminated UTF-16 filter buffer.
    final filterUnits = <int>[];
    for (final part in flatFilters) {
      filterUnits.addAll(part.codeUnits);
      filterUnits.add(0);
    }
    filterUnits.add(0);
    if (filterUnits.length < 2) filterUnits.add(0);
    final filterBuf = calloc<Uint16>(filterUnits.length);
    for (var i = 0; i < filterUnits.length; i++) {
      filterBuf[i] = filterUnits[i];
    }

    // Pre-populate default file name if provided.
    if (defaultFileName.isNotEmpty) {
      final units = defaultFileName.codeUnits;
      final limit = units.length.clamp(0, _maxPathChars - 1);
      for (var i = 0; i < limit; i++) {
        fileBuf[i] = units[i];
      }
      fileBuf[limit] = 0;
    }

    try {
      ofn.ref
        ..lStructSize = sizeOf<_OpenFileNameW>()
        ..hwndOwner = 0
        ..lpstrFilter = filterBuf
        ..nFilterIndex = 1
        ..lpstrFile = fileBuf
        ..nMaxFile = _maxPathChars
        ..lpstrTitle = titlePtr
        ..lpstrDefExt = defExtPtr
        ..flags = _ofnExplorer |
            _ofnNoChangeDir |
            (isSave
                ? (_ofnOverwritePrompt | _ofnPathMustExist)
                : (_ofnPathMustExist | _ofnFileMustExist));

      final ok = fn(ofn);
      if (ok == 0) return null;

      final result = fileBuf.cast<Utf16>().toDartString().trim();
      return result.isEmpty ? null : result;
    } finally {
      calloc.free(filterBuf);
      if (defExtPtr != nullptr) calloc.free(defExtPtr);
      calloc.free(titlePtr);
      calloc.free(fileBuf);
      calloc.free(ofn);
    }
  }
}
