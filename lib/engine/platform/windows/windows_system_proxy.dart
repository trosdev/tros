import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'windows_registry_ffi.dart';

final class _InternetPerConnOptionValue extends Union {
  @Uint32()
  external int dwValue;

  external Pointer<Utf16> pszValue;
}

final class _InternetPerConnOptionW extends Struct {
  @Uint32()
  external int dwOption;

  external _InternetPerConnOptionValue value;
}

final class _InternetPerConnOptionListW extends Struct {
  @Uint32()
  external int dwSize;

  external Pointer<Utf16> pszConnection;

  @Uint32()
  external int dwOptionCount;

  @Uint32()
  external int dwOptionError;

  external Pointer<_InternetPerConnOptionW> pOptions;
}

typedef _InternetSetOptionWNative = Int32 Function(
  Pointer<Void> hInternet,
  Uint32 dwOption,
  Pointer<Void> lpBuffer,
  Uint32 dwBufferLength,
);
typedef _InternetSetOptionWDart = int Function(
  Pointer<Void> hInternet,
  int dwOption,
  Pointer<Void> lpBuffer,
  int dwBufferLength,
);

/// Safe, zero-spawn Windows System Proxy manager (`HKCU\...\Internet Settings`):
/// 1. Direct `advapi32.dll` FFI registry access (< 1 ms, zero `reg.exe` processes).
/// 2. Snapshot save/restore of user's pre-existing proxy/PAC settings.
/// 3. Instant WinAPI notification via `wininet.dll` `InternetSetOptionW`
///    so browsers and apps pick up proxy changes immediately.
class WindowsSystemProxy {
  const WindowsSystemProxy._();

  static const _subKey =
      r'Software\Microsoft\Windows\CurrentVersion\Internet Settings';
  static const _trosStateSubKey = r'Software\tros';
  static const _activeProxyFlagValue = 'ActiveSystemProxy';
  static const _activeProxyServerValue = 'ActiveSystemProxyServer';
  static const _bypassList =
      'localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;'
      '172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;'
      '172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>';
  static const _snapshotPrefKey = 'tros_win_proxy_snapshot_v1';

  static const _internetOptionRefresh = 37;
  static const _internetOptionSettingsChanged = 39;
  static const _internetOptionPerConnectionOption = 75;

  static const _internetPerConnFlags = 1;
  static const _internetPerConnProxyServer = 2;
  static const _internetPerConnProxyBypass = 3;
  static const _internetPerConnAutoConfigUrl = 4;

  static const _proxyTypeDirect = 0x00000001;
  static const _proxyTypeProxy = 0x00000002;
  static const _proxyTypeAutoProxyUrl = 0x00000004;

  static DynamicLibrary? _wininet;
  static _InternetSetOptionWDart? _internetSetOption;

  static void _ensureWinInetLoaded() {
    _wininet ??= DynamicLibrary.open('wininet.dll');
    _internetSetOption ??= _wininet!
        .lookupFunction<_InternetSetOptionWNative, _InternetSetOptionWDart>(
      'InternetSetOptionW',
    );
  }

  /// Syncs proxy configuration via `InternetSetOptionW(INTERNET_OPTION_PER_CONNECTION_OPTION)`
  /// so Windows updates BOTH registry values AND binary `Connections\DefaultConnectionSettings`
  /// for WinINet, Chromium/Edge, and Windows Settings UI.
  static void _applyPerConnectionOptions({
    required int flags,
    required String proxyServer,
    required String proxyBypass,
    String? autoConfigUrl,
  }) {
    if (!Platform.isWindows) return;
    final allocatedStrings = <Pointer<Utf16>>[];
    Pointer<_InternetPerConnOptionW>? optionsPtr;
    Pointer<_InternetPerConnOptionListW>? listPtr;
    try {
      _ensureWinInetLoaded();
      final count = autoConfigUrl != null ? 4 : 3;
      optionsPtr = calloc<_InternetPerConnOptionW>(count);
      listPtr = calloc<_InternetPerConnOptionListW>();

      Pointer<Utf16> allocStr(String s) {
        final ptr = s.toNativeUtf16();
        allocatedStrings.add(ptr);
        return ptr;
      }

      optionsPtr[0].dwOption = _internetPerConnFlags;
      optionsPtr[0].value.dwValue = flags;

      optionsPtr[1].dwOption = _internetPerConnProxyServer;
      optionsPtr[1].value.pszValue = allocStr(proxyServer);

      optionsPtr[2].dwOption = _internetPerConnProxyBypass;
      optionsPtr[2].value.pszValue = allocStr(proxyBypass);

      if (autoConfigUrl != null) {
        optionsPtr[3].dwOption = _internetPerConnAutoConfigUrl;
        optionsPtr[3].value.pszValue = allocStr(autoConfigUrl);
      }

      listPtr.ref.dwSize = sizeOf<_InternetPerConnOptionListW>();
      listPtr.ref.pszConnection = nullptr; // Default LAN connection
      listPtr.ref.dwOptionCount = count;
      listPtr.ref.dwOptionError = 0;
      listPtr.ref.pOptions = optionsPtr;

      _internetSetOption!(
        nullptr,
        _internetOptionPerConnectionOption,
        listPtr.cast<Void>(),
        sizeOf<_InternetPerConnOptionListW>(),
      );
    } catch (_) {
    } finally {
      for (final ptr in allocatedStrings) {
        calloc.free(ptr);
      }
      if (optionsPtr != null) calloc.free(optionsPtr);
      if (listPtr != null) calloc.free(listPtr);
    }
  }

  static void _notifyWinInet() {
    if (!Platform.isWindows) return;
    try {
      _ensureWinInetLoaded();
      _internetSetOption!(nullptr, _internetOptionSettingsChanged, nullptr, 0);
      _internetSetOption!(nullptr, _internetOptionRefresh, nullptr, 0);
    } catch (_) {}
  }

  /// Saves the user's original registry values once before tros modifies them.
  static Future<void> _saveSnapshotIfNeeded() async {
    final prefs = await SharedPreferences.getInstance();
    if (prefs.containsKey(_snapshotPrefKey)) return;

    final enable = WindowsRegistryFfi.readDword(_subKey, 'ProxyEnable');
    final server = WindowsRegistryFfi.readString(_subKey, 'ProxyServer');
    final override = WindowsRegistryFfi.readString(_subKey, 'ProxyOverride');
    final pac = WindowsRegistryFfi.readString(_subKey, 'AutoConfigURL');

    final snapshot = {
      'ProxyEnable': (enable ?? 0).toString(),
      'ProxyServer': server,
      'ProxyOverride': override,
      'AutoConfigURL': pac,
    };
    await prefs.setString(_snapshotPrefKey, jsonEncode(snapshot));
  }

  static Future<void> enable({required int httpPort}) async {
    if (!Platform.isWindows) return;

    await _saveSnapshotIfNeeded();

    final proxyServer = '127.0.0.1:$httpPort';
    _applyPerConnectionOptions(
      flags: _proxyTypeDirect | _proxyTypeProxy,
      proxyServer: proxyServer,
      proxyBypass: _bypassList,
      autoConfigUrl: '',
    );
    WindowsRegistryFfi.writeDword(_subKey, 'ProxyEnable', 1);
    WindowsRegistryFfi.writeString(_subKey, 'ProxyServer', proxyServer);
    WindowsRegistryFfi.writeString(_subKey, 'ProxyOverride', _bypassList);
    // Temporarily remove PAC AutoConfigURL if present (restored on disable).
    WindowsRegistryFfi.deleteValue(_subKey, 'AutoConfigURL');

    // Record ownership marker so the native Win32 runner can synchronously
    // clear our proxy on Windows shutdown/reboot (WM_ENDSESSION) without ever
    // touching proxies configured by other apps.
    WindowsRegistryFfi.writeDword(_trosStateSubKey, _activeProxyFlagValue, 1);
    WindowsRegistryFfi.writeString(
      _trosStateSubKey,
      _activeProxyServerValue,
      proxyServer,
    );

    _notifyWinInet();
  }

  /// Restores user's saved original proxy settings (or cleanly disables proxy).
  static Future<void> disable() async {
    if (!Platform.isWindows) return;

    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_snapshotPrefKey);

    if (raw != null && raw.isNotEmpty) {
      try {
        final map = jsonDecode(raw) as Map<String, dynamic>;
        final origEnable = map['ProxyEnable']?.toString() ?? '0';
        final origServer = map['ProxyServer']?.toString();
        final origOverride = map['ProxyOverride']?.toString();
        final origPac = map['AutoConfigURL']?.toString();

        // Guard: never restore a leftover tros 127.0.0.1 proxy as enabled.
        final safeEnable = (origEnable == '1' &&
                origServer != null &&
                !origServer.startsWith('127.0.0.1:'))
            ? 1
            : 0;
        final hasPac = origPac != null && origPac.isNotEmpty;
        final restoredFlags = _proxyTypeDirect |
            (safeEnable == 1 ? _proxyTypeProxy : 0) |
            (hasPac ? _proxyTypeAutoProxyUrl : 0);

        _applyPerConnectionOptions(
          flags: restoredFlags,
          proxyServer: (safeEnable == 1 && origServer != null) ? origServer : '',
          proxyBypass: origOverride ?? '',
          autoConfigUrl: origPac ?? '',
        );

        WindowsRegistryFfi.writeDword(_subKey, 'ProxyEnable', safeEnable);

        if (origServer != null && origServer.isNotEmpty) {
          WindowsRegistryFfi.writeString(_subKey, 'ProxyServer', origServer);
        } else {
          WindowsRegistryFfi.deleteValue(_subKey, 'ProxyServer');
        }

        if (origOverride != null && origOverride.isNotEmpty) {
          WindowsRegistryFfi.writeString(_subKey, 'ProxyOverride', origOverride);
        } else {
          // P1.11: Remove ProxyOverride cleanly if user had none before tros.
          WindowsRegistryFfi.deleteValue(_subKey, 'ProxyOverride');
        }

        if (hasPac) {
          WindowsRegistryFfi.writeString(_subKey, 'AutoConfigURL', origPac);
        } else {
          WindowsRegistryFfi.deleteValue(_subKey, 'AutoConfigURL');
        }
      } catch (_) {
        _applyPerConnectionOptions(
          flags: _proxyTypeDirect,
          proxyServer: '',
          proxyBypass: '',
        );
        WindowsRegistryFfi.writeDword(_subKey, 'ProxyEnable', 0);
      }
      await prefs.remove(_snapshotPrefKey);
    } else {
      _applyPerConnectionOptions(
        flags: _proxyTypeDirect,
        proxyServer: '',
        proxyBypass: '',
      );
      WindowsRegistryFfi.writeDword(_subKey, 'ProxyEnable', 0);
    }

    WindowsRegistryFfi.writeDword(_trosStateSubKey, _activeProxyFlagValue, 0);
    WindowsRegistryFfi.deleteValue(_trosStateSubKey, _activeProxyServerValue);

    _notifyWinInet();
  }
}
