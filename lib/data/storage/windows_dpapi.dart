import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

final class _DataBlob extends Struct {
  @Uint32()
  external int cbData;

  external Pointer<Uint8> pbData;
}

typedef _CryptProtectDataNative = Int32 Function(
  Pointer<_DataBlob> pDataIn,
  Pointer<Utf16> szDataDescr,
  Pointer<_DataBlob> pOptionalEntropy,
  Pointer<Void> pvReserved,
  Pointer<Void> pPromptStruct,
  Uint32 dwFlags,
  Pointer<_DataBlob> pDataOut,
);
typedef _CryptProtectDataDart = int Function(
  Pointer<_DataBlob> pDataIn,
  Pointer<Utf16> szDataDescr,
  Pointer<_DataBlob> pOptionalEntropy,
  Pointer<Void> pvReserved,
  Pointer<Void> pPromptStruct,
  int dwFlags,
  Pointer<_DataBlob> pDataOut,
);

typedef _CryptUnprotectDataNative = Int32 Function(
  Pointer<_DataBlob> pDataIn,
  Pointer<Pointer<Utf16>> ppszDataDescr,
  Pointer<_DataBlob> pOptionalEntropy,
  Pointer<Void> pvReserved,
  Pointer<Void> pPromptStruct,
  Uint32 dwFlags,
  Pointer<_DataBlob> pDataOut,
);
typedef _CryptUnprotectDataDart = int Function(
  Pointer<_DataBlob> pDataIn,
  Pointer<Pointer<Utf16>> ppszDataDescr,
  Pointer<_DataBlob> pOptionalEntropy,
  Pointer<Void> pvReserved,
  Pointer<Void> pPromptStruct,
  int dwFlags,
  Pointer<_DataBlob> pDataOut,
);

typedef _LocalFreeNative = Pointer<Void> Function(Pointer<Void> hMem);
typedef _LocalFreeDart = Pointer<Void> Function(Pointer<Void> hMem);

typedef _GetLastErrorNative = Uint32 Function();
typedef _GetLastErrorDart = int Function();

/// Lightweight Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`) wrapper
/// using `crypt32.dll` via Dart FFI (zero external dependencies).
///
/// Encrypts sensitive local secrets (`device_key.json`, `warp_account.json`)
/// bound to the current Windows user account + per-file entropy so plaintext
/// private keys and access tokens are never left exposed on disk in `%APPDATA%`.
class WindowsDpapi {
  const WindowsDpapi._();

  static const String envelopeFormat = 'tros-dpapi-v1';
  static const int _cryptProtectUiForbidden = 0x01;

  static DynamicLibrary? _crypt32;
  static _CryptProtectDataDart? _cryptProtectData;
  static _CryptUnprotectDataDart? _cryptUnprotectData;
  static _LocalFreeDart? _localFree;
  static _GetLastErrorDart? _getLastError;

  static bool get isSupported => Platform.isWindows;

  static void _ensureLoaded() {
    if (_crypt32 != null) return;
    final crypt = DynamicLibrary.open('crypt32.dll');
    final kernel = DynamicLibrary.open('kernel32.dll');
    _crypt32 = crypt;
    _cryptProtectData = crypt
        .lookupFunction<_CryptProtectDataNative, _CryptProtectDataDart>(
      'CryptProtectData',
    );
    _cryptUnprotectData = crypt
        .lookupFunction<_CryptUnprotectDataNative, _CryptUnprotectDataDart>(
      'CryptUnprotectData',
    );
    _localFree = kernel.lookupFunction<_LocalFreeNative, _LocalFreeDart>(
      'LocalFree',
    );
    _getLastError =
        kernel.lookupFunction<_GetLastErrorNative, _GetLastErrorDart>(
      'GetLastError',
    );
  }

  /// Encrypts [plaintext] for the current Windows user using Win32 DPAPI.
  static Uint8List protect(Uint8List plaintext, {String? entropy}) {
    if (!Platform.isWindows) {
      throw UnsupportedError('Win32 DPAPI is only available on Windows.');
    }
    _ensureLoaded();

    final inBufLen = plaintext.isEmpty ? 1 : plaintext.length;
    final inBuf = calloc<Uint8>(inBufLen);
    final inBlob = calloc<_DataBlob>();
    final outBlob = calloc<_DataBlob>();
    Pointer<Uint8> entropyBuf = nullptr;
    Pointer<_DataBlob> entropyBlob = nullptr;

    try {
      if (plaintext.isNotEmpty) {
        inBuf.asTypedList(plaintext.length).setAll(0, plaintext);
      }
      inBlob.ref.cbData = plaintext.length;
      inBlob.ref.pbData = inBuf;

      if (entropy != null && entropy.isNotEmpty) {
        final entBytes = utf8.encode(entropy);
        entropyBuf = calloc<Uint8>(entBytes.length);
        entropyBuf.asTypedList(entBytes.length).setAll(0, entBytes);
        entropyBlob = calloc<_DataBlob>();
        entropyBlob.ref.cbData = entBytes.length;
        entropyBlob.ref.pbData = entropyBuf;
      }

      final ok = _cryptProtectData!(
        inBlob,
        nullptr,
        entropyBlob,
        nullptr,
        nullptr,
        _cryptProtectUiForbidden,
        outBlob,
      );
      if (ok == 0) {
        final err = _getLastError!();
        throw FileSystemException(
          'Win32 CryptProtectData failed',
          '',
          OSError('Win32 error $err', err),
        );
      }

      final len = outBlob.ref.cbData;
      final outPtr = outBlob.ref.pbData;
      if (outPtr == nullptr || len <= 0) {
        throw const FormatException('CryptProtectData returned empty output.');
      }
      final result = Uint8List.fromList(outPtr.asTypedList(len));
      return result;
    } finally {
      if (plaintext.isNotEmpty) {
        inBuf.asTypedList(plaintext.length).fillRange(0, plaintext.length, 0);
      }
      calloc.free(inBuf);
      calloc.free(inBlob);
      if (entropyBuf != nullptr) calloc.free(entropyBuf);
      if (entropyBlob != nullptr) calloc.free(entropyBlob);
      if (outBlob.ref.pbData != nullptr) {
        _localFree!(outBlob.ref.pbData.cast<Void>());
      }
      calloc.free(outBlob);
    }
  }

  /// Decrypts a Win32 DPAPI [ciphertext] blob previously sealed with [protect].
  static Uint8List unprotect(Uint8List ciphertext, {String? entropy}) {
    if (!Platform.isWindows) {
      throw UnsupportedError('Win32 DPAPI is only available on Windows.');
    }
    if (ciphertext.isEmpty) {
      throw const FormatException('Empty DPAPI ciphertext.');
    }
    _ensureLoaded();

    final inBuf = calloc<Uint8>(ciphertext.length);
    final inBlob = calloc<_DataBlob>();
    final outBlob = calloc<_DataBlob>();
    Pointer<Uint8> entropyBuf = nullptr;
    Pointer<_DataBlob> entropyBlob = nullptr;

    try {
      inBuf.asTypedList(ciphertext.length).setAll(0, ciphertext);
      inBlob.ref.cbData = ciphertext.length;
      inBlob.ref.pbData = inBuf;

      if (entropy != null && entropy.isNotEmpty) {
        final entBytes = utf8.encode(entropy);
        entropyBuf = calloc<Uint8>(entBytes.length);
        entropyBuf.asTypedList(entBytes.length).setAll(0, entBytes);
        entropyBlob = calloc<_DataBlob>();
        entropyBlob.ref.cbData = entBytes.length;
        entropyBlob.ref.pbData = entropyBuf;
      }

      final ok = _cryptUnprotectData!(
        inBlob,
        nullptr,
        entropyBlob,
        nullptr,
        nullptr,
        _cryptProtectUiForbidden,
        outBlob,
      );
      if (ok == 0) {
        final err = _getLastError!();
        throw FormatException(
          'Win32 CryptUnprotectData failed (Win32 error $err).',
        );
      }

      final len = outBlob.ref.cbData;
      final outPtr = outBlob.ref.pbData;
      if (outPtr == nullptr) {
        throw const FormatException('CryptUnprotectData returned null buffer.');
      }
      final outView = outPtr.asTypedList(len);
      final result = Uint8List.fromList(outView);
      if (len > 0) {
        outView.fillRange(0, len, 0);
      }
      return result;
    } finally {
      calloc.free(inBuf);
      calloc.free(inBlob);
      if (entropyBuf != nullptr) calloc.free(entropyBuf);
      if (entropyBlob != nullptr) calloc.free(entropyBlob);
      if (outBlob.ref.pbData != nullptr) {
        _localFree!(outBlob.ref.pbData.cast<Void>());
      }
      calloc.free(outBlob);
    }
  }

  /// Seals [plaintextJson] into a DPAPI JSON envelope on Windows (or returns
  /// [plaintextJson] unchanged on non-Windows platforms).
  static String protectUtf8ToEnvelope(
    String plaintextJson, {
    required String scope,
  }) {
    if (!isSupported) return plaintextJson;
    final sealed = protect(
      Uint8List.fromList(utf8.encode(plaintextJson)),
      entropy: _entropyForScope(scope),
    );
    return jsonEncode({
      'format': envelopeFormat,
      'scope': scope,
      'data': base64Encode(sealed),
    });
  }

  /// Unseals a `tros-dpapi-v1` JSON envelope or passes through legacy plaintext
  /// JSON with `wasPlaintext == true` so callers can transparently migrate it.
  static ({String plaintext, bool wasPlaintext}) unprotectEnvelopeOrLegacy(
    String rawContent, {
    required String scope,
  }) {
    final decoded = jsonDecode(rawContent);
    if (decoded is Map && decoded['format'] == envelopeFormat) {
      final b64 = decoded['data']?.toString().trim() ?? '';
      if (b64.isEmpty) {
        throw const FormatException('DPAPI envelope is missing ciphertext data.');
      }
      final cipherBytes = base64Decode(b64);
      final clearBytes = unprotect(
        cipherBytes,
        entropy: _entropyForScope(scope),
      );
      return (plaintext: utf8.decode(clearBytes), wasPlaintext: false);
    }
    return (plaintext: rawContent, wasPlaintext: true);
  }

  static String _entropyForScope(String scope) => 'tros-dpapi-v1:$scope';
}
