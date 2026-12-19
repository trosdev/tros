import 'dart:ffi';
import 'dart:io';

typedef _DnsFlushResolverCacheNative = Int32 Function();
typedef _DnsFlushResolverCacheDart = int Function();

/// Zero-subprocess Windows DNS resolver cache flusher backed by
/// Win32 `DnsFlushResolverCache()` in `dnsapi.dll` (no console flash, no UAC).
class WindowsDnsCache {
  const WindowsDnsCache._();

  /// Flushes the Windows DNS Client service resolver cache.
  /// Returns `true` when Win32 reports success.
  static bool flushSystemDnsCache() {
    if (!Platform.isWindows) return false;
    try {
      final dnsapi = DynamicLibrary.open('dnsapi.dll');
      final flush = dnsapi.lookupFunction<_DnsFlushResolverCacheNative,
          _DnsFlushResolverCacheDart>('DnsFlushResolverCache');
      return flush() != 0;
    } catch (_) {
      return false;
    }
  }
}
