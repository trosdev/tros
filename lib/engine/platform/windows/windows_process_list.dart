import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

final class _ProcessEntry32W extends Struct {
  @Uint32()
  external int dwSize;
  @Uint32()
  external int cntUsage;
  @Uint32()
  external int th32ProcessID;
  @IntPtr()
  external int th32DefaultHeapID;
  @Uint32()
  external int th32ModuleID;
  @Uint32()
  external int cntThreads;
  @Uint32()
  external int th32ParentProcessID;
  @Int32()
  external int pcPriClassBase;
  @Uint32()
  external int dwFlags;
  @Array<Uint16>(260)
  external Array<Uint16> szExeFile;
}

typedef _CreateToolhelp32SnapshotNative = IntPtr Function(
  Uint32 dwFlags,
  Uint32 th32ProcessID,
);
typedef _CreateToolhelp32SnapshotDart = int Function(
  int dwFlags,
  int th32ProcessID,
);

typedef _Process32FirstNextWNative = Int32 Function(
  IntPtr hSnapshot,
  Pointer<_ProcessEntry32W> lppe,
);
typedef _Process32FirstNextWDart = int Function(
  int hSnapshot,
  Pointer<_ProcessEntry32W> lppe,
);

typedef _CloseHandleNative = Int32 Function(IntPtr hObject);
typedef _CloseHandleDart = int Function(int hObject);

/// Zero-process-spawn running Windows application enumerator using direct
/// Win32 `CreateToolhelp32Snapshot` FFI (`kernel32.dll`).
/// Deduplicate case-insensitively while retaining the spelling for Xray.
class WindowsProcessList {
  const WindowsProcessList._();

  static const int _th32csSnapProcess = 0x00000002;
  static const int _invalidHandleValue = -1;

  /// Routing engines & low-level OS noise hidden from the app picker.
  static const Set<String> _hiddenNoise = {
    'system',
    'registry',
    'memory compression',
    'smss.exe',
    'csrss.exe',
    'wininit.exe',
    'services.exe',
    'lsass.exe',
    'svchost.exe',
    'fontdrvhost.exe',
    'winlogon.exe',
    'dwm.exe',
    'conhost.exe',
    'sihost.exe',
    'taskhostw.exe',
    'ctfmon.exe',
    'runtimebroker.exe',
    'dllhost.exe',
    'wudfhost.exe',
    'searchindexer.exe',
    'spoolsv.exe',
    'audiodg.exe',
    'msmpeng.exe',
    'securityhealthservice.exe',
    'tros.exe',
    'tros-service.exe',
    'sing-box.exe',
    'xray.exe',
    'mihomo.exe',
    'amneziawg.exe',
  };

  static List<String> listRunningApps({bool includeSystemNoise = false}) {
    if (!Platform.isWindows) return const [];

    final kernel32 = DynamicLibrary.open('kernel32.dll');
    final createSnapshot = kernel32.lookupFunction<
        _CreateToolhelp32SnapshotNative, _CreateToolhelp32SnapshotDart>(
      'CreateToolhelp32Snapshot',
    );
    final process32First = kernel32
        .lookupFunction<_Process32FirstNextWNative, _Process32FirstNextWDart>(
      'Process32FirstW',
    );
    final process32Next = kernel32
        .lookupFunction<_Process32FirstNextWNative, _Process32FirstNextWDart>(
      'Process32NextW',
    );
    final closeHandle =
        kernel32.lookupFunction<_CloseHandleNative, _CloseHandleDart>(
      'CloseHandle',
    );

    final snapshot = createSnapshot(_th32csSnapProcess, 0);
    if (snapshot == _invalidHandleValue || snapshot == 0) {
      return const [];
    }

    final entry = calloc<_ProcessEntry32W>();
    final names = <String, String>{};
    try {
      entry.ref.dwSize = sizeOf<_ProcessEntry32W>();
      if (process32First(snapshot, entry) != 0) {
        do {
          final exe = _readFixedUtf16(entry.ref.szExeFile, 260).trim();
          final lower = exe.toLowerCase();
          if (lower.endsWith('.exe') &&
              (includeSystemNoise || !_hiddenNoise.contains(lower))) {
            names.putIfAbsent(lower, () => exe);
          }
        } while (process32Next(snapshot, entry) != 0);
      }
    } finally {
      calloc.free(entry);
      closeHandle(snapshot);
    }

    final sorted = names.keys.toList()..sort();
    return sorted.map((key) => names[key]!).toList();
  }

  static String _readFixedUtf16(Array<Uint16> arr, int maxLen) {
    final units = <int>[];
    for (var i = 0; i < maxLen; i++) {
      final cu = arr[i];
      if (cu == 0) break;
      units.add(cu);
    }
    return String.fromCharCodes(units);
  }
}
