import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _CreateJobObjectNative = IntPtr Function(
  Pointer<Void> lpJobAttributes,
  Pointer<Utf16> lpName,
);
typedef _CreateJobObjectDart = int Function(
  Pointer<Void> lpJobAttributes,
  Pointer<Utf16> lpName,
);

typedef _SetInfoJobNative = Int32 Function(
  IntPtr hJob,
  Uint32 jobObjectInfoClass,
  Pointer<Void> lpJobObjectInfo,
  Uint32 cbJobObjectInfoLength,
);
typedef _SetInfoJobDart = int Function(
  int hJob,
  int jobObjectInfoClass,
  Pointer<Void> lpJobObjectInfo,
  int cbJobObjectInfoLength,
);

typedef _OpenProcessNative = IntPtr Function(
  Uint32 dwDesiredAccess,
  Int32 bInheritHandle,
  Uint32 dwProcessId,
);
typedef _OpenProcessDart = int Function(
  int dwDesiredAccess,
  int bInheritHandle,
  int dwProcessId,
);

typedef _AssignProcessNative = Int32 Function(
  IntPtr hJob,
  IntPtr hProcess,
);
typedef _AssignProcessDart = int Function(
  int hJob,
  int hProcess,
);

typedef _TerminateJobNative = Int32 Function(
  IntPtr hJob,
  Uint32 uExitCode,
);
typedef _TerminateJobDart = int Function(
  int hJob,
  int uExitCode,
);

typedef _CloseHandleNative = Int32 Function(IntPtr hObject);
typedef _CloseHandleDart = int Function(int hObject);

/// Native Windows Job Object wrapper using kernel32.dll via dart:ffi.
/// Configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so the OS itself
/// guarantees zero orphan sing-box.exe / xray.exe processes even if tros.exe
/// crashes or is killed via Task Manager.
class WindowsJobObject {
  WindowsJobObject._(this._handle);

  static const _jobObjectExtendedLimitInformation = 9;
  static const _jobObjectLimitKillOnJobClose = 0x00002000;
  static const _processTerminate = 0x0001;
  static const _processSetQuota = 0x0100;

  static DynamicLibrary? _kernel32;
  static _CreateJobObjectDart? _createJobObject;
  static _SetInfoJobDart? _setInfoJob;
  static _OpenProcessDart? _openProcess;
  static _AssignProcessDart? _assignProcess;
  static _TerminateJobDart? _terminateJob;
  static _CloseHandleDart? _closeHandle;

  int _handle;

  bool get isOpen => _handle != 0;

  static void _ensureLoaded() {
    if (_kernel32 != null) return;
    final lib = DynamicLibrary.open('kernel32.dll');
    _kernel32 = lib;
    _createJobObject = lib.lookupFunction<_CreateJobObjectNative, _CreateJobObjectDart>(
      'CreateJobObjectW',
    );
    _setInfoJob = lib.lookupFunction<_SetInfoJobNative, _SetInfoJobDart>(
      'SetInformationJobObject',
    );
    _openProcess = lib.lookupFunction<_OpenProcessNative, _OpenProcessDart>(
      'OpenProcess',
    );
    _assignProcess = lib.lookupFunction<_AssignProcessNative, _AssignProcessDart>(
      'AssignProcessToJobObject',
    );
    _terminateJob = lib.lookupFunction<_TerminateJobNative, _TerminateJobDart>(
      'TerminateJobObject',
    );
    _closeHandle = lib.lookupFunction<_CloseHandleNative, _CloseHandleDart>(
      'CloseHandle',
    );
  }

  /// Creates a new Job Object configured with KILL_ON_JOB_CLOSE.
  static WindowsJobObject? create() {
    if (!Platform.isWindows) return null;
    try {
      _ensureLoaded();
      final handle = _createJobObject!(nullptr, nullptr);
      if (handle == 0) return null;

      // JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes on x64, 112 bytes on x86.
      // BasicLimitInformation.LimitFlags is a DWORD at byte offset 16 on both architectures.
      final structSize = sizeOf<IntPtr>() == 8 ? 144 : 112;
      final buffer = calloc<Uint8>(structSize);
      try {
        (buffer + 16).cast<Uint32>().value = _jobObjectLimitKillOnJobClose;
        final ok = _setInfoJob!(
          handle,
          _jobObjectExtendedLimitInformation,
          buffer.cast<Void>(),
          structSize,
        );
        if (ok == 0) {
          _closeHandle!(handle);
          return null;
        }
      } finally {
        calloc.free(buffer);
      }

      return WindowsJobObject._(handle);
    } catch (_) {
      return null;
    }
  }

  /// Assigns an existing child process [pid] to this Job Object.
  bool assignPid(int pid) {
    if (!Platform.isWindows || _handle == 0 || pid <= 0) return false;
    try {
      _ensureLoaded();
      final hProc = _openProcess!(
        _processSetQuota | _processTerminate,
        0,
        pid,
      );
      if (hProc == 0) return false;
      try {
        final assigned = _assignProcess!(_handle, hProc);
        return assigned != 0;
      } finally {
        _closeHandle!(hProc);
      }
    } catch (_) {
      return false;
    }
  }

  /// Atomically terminates every process in this job tree and closes the handle.
  void terminateAndClose() {
    if (!Platform.isWindows || _handle == 0) return;
    final h = _handle;
    _handle = 0;
    try {
      _ensureLoaded();
      _terminateJob!(h, 0);
      _closeHandle!(h);
    } catch (_) {}
  }

  void close() {
    if (!Platform.isWindows || _handle == 0) return;
    final h = _handle;
    _handle = 0;
    try {
      _ensureLoaded();
      _closeHandle!(h);
    } catch (_) {}
  }
}
