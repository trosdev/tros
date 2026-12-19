import 'dart:io';

import 'windows_registry_ffi.dart';

/// Manages Windows user-level auto-start via `HKCU\...\Run` using direct
/// `advapi32.dll` FFI (no UAC, zero `reg.exe` process spawns).
class WindowsAutostart {
  const WindowsAutostart._();

  static const _subKey = r'Software\Microsoft\Windows\CurrentVersion\Run';
  static const _valueName = 'tros';

  static Future<bool> isEnabled() async {
    if (!Platform.isWindows) return false;
    return WindowsRegistryFfi.valueExists(_subKey, _valueName);
  }

  static Future<void> setEnabled(
    bool enabled, {
    bool minimized = false,
  }) async {
    if (!Platform.isWindows) return;
    if (enabled) {
      final exe = Platform.resolvedExecutable;
      final cmd = minimized ? '"$exe" --minimized' : '"$exe"';
      WindowsRegistryFfi.writeString(_subKey, _valueName, cmd);
    } else {
      WindowsRegistryFfi.deleteValue(_subKey, _valueName);
    }
  }
}
