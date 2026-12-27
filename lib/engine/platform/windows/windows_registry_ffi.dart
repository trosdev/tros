import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _RegOpenKeyExWNative = Int32 Function(
  IntPtr hKey,
  Pointer<Utf16> lpSubKey,
  Uint32 ulOptions,
  Uint32 samDesired,
  Pointer<IntPtr> phkResult,
);
typedef _RegOpenKeyExWDart = int Function(
  int hKey,
  Pointer<Utf16> lpSubKey,
  int ulOptions,
  int samDesired,
  Pointer<IntPtr> phkResult,
);

typedef _RegCreateKeyExWNative = Int32 Function(
  IntPtr hKey,
  Pointer<Utf16> lpSubKey,
  Uint32 reserved,
  Pointer<Utf16> lpClass,
  Uint32 dwOptions,
  Uint32 samDesired,
  Pointer<Void> lpSecurityAttributes,
  Pointer<IntPtr> phkResult,
  Pointer<Uint32> lpdwDisposition,
);
typedef _RegCreateKeyExWDart = int Function(
  int hKey,
  Pointer<Utf16> lpSubKey,
  int reserved,
  Pointer<Utf16> lpClass,
  int dwOptions,
  int samDesired,
  Pointer<Void> lpSecurityAttributes,
  Pointer<IntPtr> phkResult,
  Pointer<Uint32> lpdwDisposition,
);

typedef _RegQueryValueExWNative = Int32 Function(
  IntPtr hKey,
  Pointer<Utf16> lpValueName,
  Pointer<Uint32> lpReserved,
  Pointer<Uint32> lpType,
  Pointer<Uint8> lpData,
  Pointer<Uint32> lpcbData,
);
typedef _RegQueryValueExWDart = int Function(
  int hKey,
  Pointer<Utf16> lpValueName,
  Pointer<Uint32> lpReserved,
  Pointer<Uint32> lpType,
  Pointer<Uint8> lpData,
  Pointer<Uint32> lpcbData,
);

typedef _RegSetValueExWNative = Int32 Function(
  IntPtr hKey,
  Pointer<Utf16> lpValueName,
  Uint32 reserved,
  Uint32 dwType,
  Pointer<Uint8> lpData,
  Uint32 cbData,
);
typedef _RegSetValueExWDart = int Function(
  int hKey,
  Pointer<Utf16> lpValueName,
  int reserved,
  int dwType,
  Pointer<Uint8> lpData,
  int cbData,
);

typedef _RegDeleteValueWNative = Int32 Function(
  IntPtr hKey,
  Pointer<Utf16> lpValueName,
);
typedef _RegDeleteValueWDart = int Function(
  int hKey,
  Pointer<Utf16> lpValueName,
);

typedef _RegCloseKeyNative = Int32 Function(IntPtr hKey);
typedef _RegCloseKeyDart = int Function(int hKey);

/// Zero-process-spawn Windows Registry client via direct `advapi32.dll` FFI.
/// Defaults to HKCU. An explicit root also supports reads from HKLM and
/// private application hives without redirecting the process-wide registry.
class WindowsRegistryFfi {
  const WindowsRegistryFfi._();

  // Win32 HKEY_CURRENT_USER = (HKEY)(ULONG_PTR)((LONG)0x80000001) = -2147483647.
  static const int hkeyCurrentUser = -2147483647;
  static const int hkeyLocalMachine = -2147483646;

  static const int _errorSuccess = 0;
  static const int _keyQueryValue = 0x0001;
  static const int _keySetValue = 0x0002;
  static const int _regSz = 1;
  static const int _regExpandSz = 2;
  static const int _regDword = 4;

  static DynamicLibrary? _advapi32;
  static _RegOpenKeyExWDart? _regOpenKeyExW;
  static _RegCreateKeyExWDart? _regCreateKeyExW;
  static _RegQueryValueExWDart? _regQueryValueExW;
  static _RegSetValueExWDart? _regSetValueExW;
  static _RegDeleteValueWDart? _regDeleteValueW;
  static _RegCloseKeyDart? _regCloseKey;

  static void _ensureLoaded() {
    if (_advapi32 != null) return;
    final lib = DynamicLibrary.open('advapi32.dll');
    _advapi32 = lib;
    _regOpenKeyExW =
        lib.lookupFunction<_RegOpenKeyExWNative, _RegOpenKeyExWDart>('RegOpenKeyExW');
    _regCreateKeyExW =
        lib.lookupFunction<_RegCreateKeyExWNative, _RegCreateKeyExWDart>('RegCreateKeyExW');
    _regQueryValueExW =
        lib.lookupFunction<_RegQueryValueExWNative, _RegQueryValueExWDart>('RegQueryValueExW');
    _regSetValueExW =
        lib.lookupFunction<_RegSetValueExWNative, _RegSetValueExWDart>('RegSetValueExW');
    _regDeleteValueW =
        lib.lookupFunction<_RegDeleteValueWNative, _RegDeleteValueWDart>('RegDeleteValueW');
    _regCloseKey =
        lib.lookupFunction<_RegCloseKeyNative, _RegCloseKeyDart>('RegCloseKey');
  }

  static bool valueExists(String subKey, String valueName, {int root = hkeyCurrentUser}) {
    if (!Platform.isWindows) return false;
    _ensureLoaded();
    final subKeyPtr = subKey.toNativeUtf16();
    final valNamePtr = valueName.toNativeUtf16();
    final hKeyOut = calloc<IntPtr>();
    final dataLen = calloc<Uint32>();
    try {
      final openRes = _regOpenKeyExW!(
        root,
        subKeyPtr,
        0,
        _keyQueryValue,
        hKeyOut,
      );
      if (openRes != _errorSuccess) return false;
      final hKey = hKeyOut.value;
      try {
        final qRes = _regQueryValueExW!(
          hKey,
          valNamePtr,
          nullptr,
          nullptr,
          nullptr,
          dataLen,
        );
        return qRes == _errorSuccess;
      } finally {
        _regCloseKey!(hKey);
      }
    } finally {
      calloc.free(subKeyPtr);
      calloc.free(valNamePtr);
      calloc.free(hKeyOut);
      calloc.free(dataLen);
    }
  }

  static int? readDword(String subKey, String valueName, {int root = hkeyCurrentUser}) {
    if (!Platform.isWindows) return null;
    _ensureLoaded();
    final subKeyPtr = subKey.toNativeUtf16();
    final valNamePtr = valueName.toNativeUtf16();
    final hKeyOut = calloc<IntPtr>();
    final typeOut = calloc<Uint32>();
    final dataOut = calloc<Uint32>();
    final dataLen = calloc<Uint32>()..value = 4;
    try {
      final openRes = _regOpenKeyExW!(
        root,
        subKeyPtr,
        0,
        _keyQueryValue,
        hKeyOut,
      );
      if (openRes != _errorSuccess) return null;
      final hKey = hKeyOut.value;
      try {
        final qRes = _regQueryValueExW!(
          hKey,
          valNamePtr,
          nullptr,
          typeOut,
          dataOut.cast<Uint8>(),
          dataLen,
        );
        if (qRes != _errorSuccess || typeOut.value != _regDword) return null;
        return dataOut.value;
      } finally {
        _regCloseKey!(hKey);
      }
    } finally {
      calloc.free(subKeyPtr);
      calloc.free(valNamePtr);
      calloc.free(hKeyOut);
      calloc.free(typeOut);
      calloc.free(dataOut);
      calloc.free(dataLen);
    }
  }

  static String? readString(
    String subKey,
    String valueName, {
    int root = hkeyCurrentUser,
  }) {
    if (!Platform.isWindows) return null;
    _ensureLoaded();
    final subKeyPtr = subKey.toNativeUtf16();
    final valNamePtr = valueName.toNativeUtf16();
    final hKeyOut = calloc<IntPtr>();
    final typeOut = calloc<Uint32>();
    final dataLen = calloc<Uint32>();
    try {
      final openRes = _regOpenKeyExW!(
        root,
        subKeyPtr,
        0,
        _keyQueryValue,
        hKeyOut,
      );
      if (openRes != _errorSuccess) return null;
      final hKey = hKeyOut.value;
      try {
        // First query gets byte size.
        final probeRes = _regQueryValueExW!(
          hKey,
          valNamePtr,
          nullptr,
          typeOut,
          nullptr,
          dataLen,
        );
        if (probeRes != _errorSuccess) return null;
        if (typeOut.value != _regSz && typeOut.value != _regExpandSz) {
          return null;
        }
        final byteCount = dataLen.value;
        if (byteCount == 0) return '';

        final buf = calloc<Uint8>(byteCount + 2);
        try {
          dataLen.value = byteCount;
          final readRes = _regQueryValueExW!(
            hKey,
            valNamePtr,
            nullptr,
            typeOut,
            buf,
            dataLen,
          );
          if (readRes != _errorSuccess) return null;
          return buf.cast<Utf16>().toDartString();
        } finally {
          calloc.free(buf);
        }
      } finally {
        _regCloseKey!(hKey);
      }
    } finally {
      calloc.free(subKeyPtr);
      calloc.free(valNamePtr);
      calloc.free(hKeyOut);
      calloc.free(typeOut);
      calloc.free(dataLen);
    }
  }

  static bool writeDword(String subKey, String valueName, int value, {int root = hkeyCurrentUser}) {
    if (!Platform.isWindows) return false;
    _ensureLoaded();
    final subKeyPtr = subKey.toNativeUtf16();
    final valNamePtr = valueName.toNativeUtf16();
    final hKeyOut = calloc<IntPtr>();
    final dataPtr = calloc<Uint32>()..value = value;
    try {
      final openRes = _regCreateKeyExW!(
        root,
        subKeyPtr,
        0,
        nullptr,
        0,
        _keySetValue,
        nullptr,
        hKeyOut,
        nullptr,
      );
      if (openRes != _errorSuccess) return false;
      final hKey = hKeyOut.value;
      try {
        final setRes = _regSetValueExW!(
          hKey,
          valNamePtr,
          0,
          _regDword,
          dataPtr.cast<Uint8>(),
          4,
        );
        return setRes == _errorSuccess;
      } finally {
        _regCloseKey!(hKey);
      }
    } finally {
      calloc.free(subKeyPtr);
      calloc.free(valNamePtr);
      calloc.free(hKeyOut);
      calloc.free(dataPtr);
    }
  }

  static bool writeString(String subKey, String valueName, String value, {int root = hkeyCurrentUser}) {
    if (!Platform.isWindows) return false;
    _ensureLoaded();
    final subKeyPtr = subKey.toNativeUtf16();
    final valNamePtr = valueName.toNativeUtf16();
    final valuePtr = value.toNativeUtf16();
    final hKeyOut = calloc<IntPtr>();
    try {
      final openRes = _regCreateKeyExW!(
        root,
        subKeyPtr,
        0,
        nullptr,
        0,
        _keySetValue,
        nullptr,
        hKeyOut,
        nullptr,
      );
      if (openRes != _errorSuccess) return false;
      final hKey = hKeyOut.value;
      try {
        // UTF-16LE byte count including null terminator.
        final cbData = (value.length + 1) * 2;
        final setRes = _regSetValueExW!(
          hKey,
          valNamePtr,
          0,
          _regSz,
          valuePtr.cast<Uint8>(),
          cbData,
        );
        return setRes == _errorSuccess;
      } finally {
        _regCloseKey!(hKey);
      }
    } finally {
      calloc.free(subKeyPtr);
      calloc.free(valNamePtr);
      calloc.free(valuePtr);
      calloc.free(hKeyOut);
    }
  }

  static bool deleteValue(String subKey, String valueName, {int root = hkeyCurrentUser}) {
    if (!Platform.isWindows) return false;
    _ensureLoaded();
    final subKeyPtr = subKey.toNativeUtf16();
    final valNamePtr = valueName.toNativeUtf16();
    final hKeyOut = calloc<IntPtr>();
    try {
      final openRes = _regOpenKeyExW!(
        root,
        subKeyPtr,
        0,
        _keySetValue,
        hKeyOut,
      );
      if (openRes != _errorSuccess) return false;
      final hKey = hKeyOut.value;
      try {
        return _regDeleteValueW!(hKey, valNamePtr) == _errorSuccess;
      } finally {
        _regCloseKey!(hKey);
      }
    } finally {
      calloc.free(subKeyPtr);
      calloc.free(valNamePtr);
      calloc.free(hKeyOut);
    }
  }
}
