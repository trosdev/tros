import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import 'windows_registry_ffi.dart';

class TrosServiceStatus {
  const TrosServiceStatus({
    this.reachable = false,
    this.running = false,
    this.nativeXrayTun = false,
    this.networkEpoch = 0,
    this.recoverableSession = '',
    this.nativeSession = '',
    this.runToken = '',
    this.elevated = false,
    this.killSwitch = false,
    this.killSwitchBackend = '',
    this.killSwitchFilters = 0,
    this.protectionVerified = false,
    this.strictPrivacy = false,
    this.coreType = '',
    this.pids = const [],
    this.awgTunnel = '',
    this.version = '',
    this.lastError = '',
  });

  final bool reachable;
  final bool running;
  final bool nativeXrayTun;
  final int networkEpoch;
  final String recoverableSession;
  bool get supportsNativePorts => supportsNativeXrayTun && isServiceVersionAtLeast(version, 1, 7, 0);
  final String nativeSession;
  final String runToken;
  final bool elevated;
  final bool killSwitch;
  final String killSwitchBackend;
  final int killSwitchFilters;
  final bool protectionVerified;
  final bool strictPrivacy;
  bool get hasWfpFilters => reachable && elevated && killSwitch &&
      killSwitchBackend == 'wfp' && killSwitchFilters > 0;
  final String coreType;
  final List<int> pids;
  final String awgTunnel;
  final String version;
  final String lastError;

  bool get supportsCoreInstall => isServiceVersionAtLeast(version, 1, 4, 0);
  bool get supportsWfpKillSwitch => isServiceVersionAtLeast(version, 1, 5, 0);
  bool get supportsOwnedRuns =>
      supportsNativeXrayTun && isServiceVersionAtLeast(version, 1, 6, 2);
  bool get supportsNetworkMetrics => supportsOwnedRuns;
  bool get supportsNativeXrayTun =>
      reachable && elevated && RegExp(r'^\d+\.\d+\.\d+$').hasMatch(version) &&
      isServiceVersionAtLeast(version, 1, 6, 1);

  bool matchesNativeSession(String session, int? pid, {bool protection = false, bool strict = false}) =>
      supportsNativeXrayTun && nativeXrayTun && running && strict == strictPrivacy &&
      (protection ? hasWfpFilters && protectionVerified : !killSwitch && !strict) &&
      coreType == 'xray' && session.isNotEmpty && nativeSession == session &&
      pid != null && pid > 0 && pids.length == 1 && pids.single == pid;

  static bool isServiceVersionAtLeast(
    String version,
    int minMajor,
    int minMinor,
    int minPatch,
  ) {
    final parts = version.trim().split('.');
    if (parts.length < 2) return false;
    final major = int.tryParse(parts[0]) ?? 0;
    final minor = int.tryParse(parts[1]) ?? 0;
    final patch = parts.length >= 3 ? (int.tryParse(parts[2]) ?? 0) : 0;
    if (major != minMajor) return major > minMajor;
    if (minor != minMinor) return minor > minMinor;
    return patch >= minPatch;
  }

  factory TrosServiceStatus.fromJson(Map<String, dynamic> json) {
    return TrosServiceStatus(
      reachable: true,
      running: json['running'] as bool? ?? false,
      nativeXrayTun: json['nativeXrayTun'] == true,
      networkEpoch: (json['networkEpoch'] as num?)?.toInt() ?? 0,
      recoverableSession: json['recoverableSession']?.toString() ?? '',
      nativeSession: json['nativeSession']?.toString() ?? '',
      runToken: json['runToken']?.toString() ?? '',
      elevated: json['elevated'] as bool? ?? false,
      killSwitch: json['killSwitch'] as bool? ?? false,
      protectionVerified: json['protectionVerified'] == true,
      strictPrivacy: json['strictPrivacy'] == true,
      killSwitchBackend: json['killSwitchBackend']?.toString() ?? '',
      killSwitchFilters: (json['killSwitchFilters'] as num?)?.toInt() ?? 0,
      coreType: json['coreType']?.toString() ?? '',
      pids: (json['pids'] as List<dynamic>?)
              ?.map((e) => (e as num).toInt())
              .toList() ??
          const [],
      awgTunnel: json['awgTunnel']?.toString() ?? '',
      version: json['version']?.toString() ?? '',
      lastError: json['lastError']?.toString() ?? '',
    );
  }
}

class ServiceLogRecord {
  const ServiceLogRecord({
    required this.seq,
    required this.source,
    required this.message,
  });

  final int seq;
  final String source;
  final String message;

  factory ServiceLogRecord.fromJson(Map<String, dynamic> json) {
    return ServiceLogRecord(
      seq: (json['seq'] as num?)?.toInt() ?? 0,
      source: json['source']?.toString() ?? 'SERVICE',
      message: json['message']?.toString() ?? '',
    );
  }
}

class ServicePollResult {
  const ServicePollResult({
    required this.logs,
    this.status,
  });

  final List<ServiceLogRecord> logs;
  final TrosServiceStatus? status;
}

class AwgTransferCounter {
  const AwgTransferCounter({
    required this.active,
    required this.rxBytes,
    required this.txBytes,
  });

  final bool active;
  final int rxBytes;
  final int txBytes;
}

class TrosServiceInstallResult {
  const TrosServiceInstallResult({
    required this.coreType,
    required this.versionTag,
    required this.installedPath,
    this.sha256 = '',
    this.wintunPath = '',
  });

  final String coreType;
  final String versionTag;
  final String installedPath;
  final String sha256;
  final String wintunPath;

  factory TrosServiceInstallResult.fromJson(Map<String, dynamic> json) {
    return TrosServiceInstallResult(
      coreType: json['coreType']?.toString() ?? '',
      versionTag: json['versionTag']?.toString() ?? '',
      installedPath: json['installedPath']?.toString() ?? '',
      sha256: json['sha256']?.toString() ?? '',
      wintunPath: json['wintunPath']?.toString() ?? '',
    );
  }
}

/// Authenticated loopback HTTP/JSON IPC client for `tros-service.exe`.
/// Reuses a persistent keep-alive `HttpClient` to minimize socket churn.
class WindowsServiceClient {
  static const expectedServiceVersion = '1.7.0';

  WindowsServiceClient({
    this.port = 20899,
    String? tokenFilePath,
  }) : tokenFilePath = tokenFilePath ?? _defaultTokenPath();

  final int port;
  final String tokenFilePath;

  HttpClient? _client;
  String? _cachedToken;
  DateTime? _cachedTokenMtime;

  static HttpClient _newClient() => HttpClient()
      ..connectionTimeout = const Duration(seconds: 3)
      ..idleTimeout = const Duration(seconds: 15)
      ..findProxy = (_) => 'DIRECT';

  HttpClient _http() => _client ??= _newClient();

  static String _defaultTokenPath() {
    final pd = Platform.environment['ProgramData'] ?? r'C:\ProgramData';
    return '$pd\\tros\\service.token';
  }

  String _readToken() {
    final f = File(tokenFilePath);
    if (!f.existsSync()) return '';
    try {
      final stat = f.statSync();
      if (_cachedToken != null && _cachedTokenMtime == stat.modified) {
        return _cachedToken!;
      }
      _cachedToken = f.readAsStringSync().trim();
      _cachedTokenMtime = stat.modified;
      return _cachedToken!;
    } catch (_) {
      return '';
    }
  }

  Future<Map<String, dynamic>?> readNetworkMetrics(
    int pid, (String, int)? peer, {required bool allowGateway, required String session}
  ) async {
    try {
      final token = _readToken();
      if (token.isEmpty) return null;
      final req = await _http()
          .postUrl(Uri.parse('http://127.0.0.1:$port/diagnostics/sample'))
          .timeout(const Duration(seconds: 1));
      req.followRedirects = false;
      req.headers.set('X-Tros-Token', token);
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode({
        'pid': pid, 'gateway': allowGateway, 'session': session,
        'wireless': true,
        if (peer != null) 'peer': peer.$1,
        if (peer != null) 'port': peer.$2,
      }));
      final response = await req.close().timeout(const Duration(seconds: 2));
      final body = await response.transform(utf8.decoder).join().timeout(const Duration(seconds: 1));
      if (response.statusCode != 200) return null;
      return jsonDecode(body) as Map<String, dynamic>;
    } catch (_) {
      return null;
    }
  }

  Future<Map<String, dynamic>?> _get(String path, {bool authenticated = true}) async {
    const limit = Duration(seconds: 2);
    final token = authenticated ? _readToken() : null;
    if (token != null && token.isEmpty) return null;
    final req = await _http().getUrl(Uri.parse('http://127.0.0.1:$port$path')).timeout(limit);
    req.followRedirects = false;
    if (token != null) req.headers.set('X-Tros-Token', token);
    final resp = await req.close().timeout(limit);
    if (resp.statusCode != HttpStatus.ok) {
      await resp.drain<void>().timeout(limit);
      return null;
    }
    final body = await resp.transform(utf8.decoder).join().timeout(limit);
    return jsonDecode(body) as Map<String, dynamic>;
  }

  Future<TrosServiceStatus> checkHealth() async {
    if (!Platform.isWindows) return const TrosServiceStatus();
    try {
      final json = await _get('/health', authenticated: false);
      if (json == null || json['running'] is! bool || json['version'] is! String ||
          json['elevated'] is! bool) {
        return const TrosServiceStatus();
      }
      return TrosServiceStatus.fromJson(json);
    } catch (_) {
      return const TrosServiceStatus();
    }
  }

  Future<TrosServiceStatus> startCore({
    required String coreType,
    required String binaryPath,
    required List<String> args,
    required String workingDir,
    Map<String, String>? env,
    int readyPort = 0,
    String? preCoreBinary,
    List<String>? preCoreArgs,
    String? preCoreDir,
    int preCoreReadyPort = 0,
    String? tunInterface,
    String? nativeSession,
    String? runToken,
    bool strictPrivacy = false,
    bool requireKillSwitch = false,
    String? awgTunnelName,
    String? awgConfigPath,
  }) async {
    final payload = <String, dynamic>{
      'coreType': coreType,
      'binaryPath': binaryPath,
      'args': args,
      'workingDir': workingDir,
      if (env != null && env.isNotEmpty) 'env': env,
      if (readyPort > 0) 'readyPort': readyPort,
      'preCoreBinary': ?preCoreBinary,
      'preCoreArgs': ?preCoreArgs,
      'preCoreDir': ?preCoreDir,
      if (preCoreReadyPort > 0) 'preCoreReadyPort': preCoreReadyPort,
      'tunInterface': ?tunInterface,
      'nativeSession': ?nativeSession,
      'runToken': ?runToken,
      if (strictPrivacy) 'strictPrivacy': true,
      if (requireKillSwitch) 'requireKillSwitch': true,
      'awgTunnelName': ?awgTunnelName,
      'awgConfigPath': ?awgConfigPath,
    };

    final json = await _post(
      '/core/start',
      payload,
      timeout: const Duration(seconds: 18),
    );
    return TrosServiceStatus.fromJson(json);
  }

  Future<TrosServiceStatus> stopCore({String? runToken}) async {
    final json = await _post('/core/stop', {'runToken': ?runToken});
    return TrosServiceStatus.fromJson(json);
  }

  Future<TrosServiceStatus> stopNativeXray(String session, int? pid) async {
    final json = await _post('/core/stop-native-xray', {
      'nativeSession': session,
      'pid': ?pid,
    });
    return TrosServiceStatus.fromJson(json);
  }

  /// Requests `tros-service.exe` (running as SYSTEM) to download and verify an
  /// official upstream core (`sing-box`, `xray`, `mihomo`, `wintun`, `xray-geo`)
  /// into admin-protected `C:\ProgramData\tros\cores` without any UAC prompt.
  Future<TrosServiceInstallResult> installCore(
    String coreType, {
    Future<void>? cancelled,
    Duration timeout = const Duration(seconds: 95),
  }) async {
    // Closing just this socket cancels r.Context() in the service, including
    // an older service. Never interrupt control or Kill Switch requests.
    final client = _newClient();
    try {
      final json = await Future.any<Map<String, dynamic>>([
        _post('/core/install', {'coreType': coreType},
            client: client, timeout: timeout),
        if (cancelled != null)
          cancelled.then((_) => throw const HttpException('Install cancelled')),
      ]).timeout(timeout);
      return TrosServiceInstallResult.fromJson(json);
    } finally {
      client.close(force: true);
    }
  }

  Future<TrosServiceStatus> setKillSwitch({
    required bool enabled,
    required bool allowLan,
    List<String> bootstrapDns = const [],
  }) async {
    final json = await _post('/killswitch', {
      'enabled': enabled,
      'allowLan': allowLan,
      if (bootstrapDns.isNotEmpty) 'bootstrapDns': bootstrapDns,
    });
    return TrosServiceStatus.fromJson(json);
  }

  /// Fetches incremental logs AND live service status (crash detection) in 1 request.
  Future<ServicePollResult> pollLogsAndStatus(int seq) async {
    try {
      final map = await _get('/logs?since=$seq');
      if (map == null) return const ServicePollResult(logs: []);
      final list = map['logs'] as List<dynamic>? ?? const [];
      final logs = list
          .whereType<Map<String, dynamic>>()
          .map(ServiceLogRecord.fromJson)
          .toList();
      final rawStatus = map['status'];
      final status = rawStatus is Map<String, dynamic>
          ? TrosServiceStatus.fromJson(rawStatus)
          : null;
      return ServicePollResult(logs: logs, status: status);
    } catch (_) {
      return const ServicePollResult(logs: []);
    }
  }

  Future<AwgTransferCounter?> fetchAwgTransfer() async {
    try {
      final map = await _get('/awg/transfer');
      if (map == null || map['unavailable'] == true) return null;
      return AwgTransferCounter(
        active: map['active'] as bool? ?? false,
        rxBytes: (map['rxBytes'] as num?)?.toInt() ?? 0,
        txBytes: (map['txBytes'] as num?)?.toInt() ?? 0,
      );
    } catch (_) {
      return null;
    }
  }

  static bool registeredAt(String trustedPath) {
    if (!Platform.isWindows) return false;
    final image = WindowsRegistryFfi.readString(
      r'SYSTEM\CurrentControlSet\Services\TrosVpnService',
      'ImagePath',
      root: WindowsRegistryFfi.hkeyLocalMachine,
    );
    if (image == null || !File(trustedPath).existsSync()) return false;
    return p.windows.equals(image.trim().replaceAll('"', ''), trustedPath);
  }

  /// Never elevate a command found on PATH. The service itself stages its
  /// binary in ProgramData. Starting an existing service needs no reinstall.
  static Future<bool> installServiceWithUac(
    String serviceExePath, {
    bool startOnly = false,
  }) async {
    if (!Platform.isWindows) return false;
    final system = p.join(Platform.environment['SystemRoot']!, 'System32');
    final file = startOnly ? p.join(system, 'sc.exe') : serviceExePath;
    if (!File(file).existsSync()) return false;
    final arguments = startOnly ? 'start TrosVpnService' : 'install';
    final res = await Process.run(
      p.join(system, 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      [
        '-NoProfile', '-NonInteractive', '-Command',
        // Process.Start preserves Win32Exception.NativeErrorCode even on
        // localized Windows. Start-Process can turn it into a text-only error.
        r'try { $s = New-Object System.Diagnostics.ProcessStartInfo; '
            r'$s.FileName = $env:TROS_SERVICE_COMMAND; $s.Arguments = $env:TROS_SERVICE_ARGS; '
            r"$s.UseShellExecute = $true; $s.Verb = 'runas'; $s.WindowStyle = 'Hidden'; "
            r'$p = [System.Diagnostics.Process]::Start($s); '
            r'if (!$p.WaitForExit(60000)) { exit 1460 }; exit $p.ExitCode } '
            r'catch { $e = $_.Exception; while ($null -ne $e) { '
            r'if ($e.NativeErrorCode -in 5,1223 -or ($e.HResult -band 65535) -in 5,1223) { exit 1223 }; '
            r'$e = $e.InnerException }; exit 1 }',
      ],
      environment: {'TROS_SERVICE_COMMAND': file, 'TROS_SERVICE_ARGS': arguments},
    ).timeout(const Duration(minutes: 2));
    if (res.exitCode == 1223 || res.exitCode == 5) {
      throw ProcessException(file, [arguments], 'Elevation declined', 1223);
    }
    return res.exitCode == 0 || (startOnly && res.exitCode == 1056);
  }

  /// Triggers a single UAC prompt to stop and remove TrosVpnService cleanly.
  static Future<bool> uninstallServiceWithUac(String serviceExePath) async {
    if (!Platform.isWindows || !File(serviceExePath).existsSync()) return false;
    final escaped = serviceExePath.replaceAll("'", "''");
    final res = await Process.run('powershell', [
      '-NoProfile',
      '-Command',
      "\$p = Start-Process -FilePath '$escaped' -ArgumentList 'uninstall' -Verb RunAs -Wait -PassThru; "
          'if (\$null -eq \$p) { exit 1 }; exit \$p.ExitCode',
    ]);
    return res.exitCode == 0;
  }

  Future<Map<String, dynamic>> _post(
    String path,
    Map<String, dynamic> body, {
    Duration timeout = const Duration(seconds: 10),
    HttpClient? client,
  }) async {
    final req = await (client ?? _http())
        .postUrl(Uri.parse('http://127.0.0.1:$port$path'))
        .timeout(timeout);
    req.followRedirects = false;
    req.headers.set('Content-Type', 'application/json');
    req.headers.set('X-Tros-Token', _readToken());
    req.write(jsonEncode(body));
    final resp = await req.close().timeout(timeout);
    final text = await resp.transform(utf8.decoder).join().timeout(timeout);
    if (path == '/core/install' && resp.statusCode == HttpStatus.gatewayTimeout) {
      throw TimeoutException('Core download timed out');
    }
    final decoded = text.isEmpty
        ? <String, dynamic>{}
        : (jsonDecode(text) as Map<String, dynamic>);
    if (resp.statusCode >= 400) {
      throw StateError(
        decoded['error']?.toString() ?? 'HTTP ${resp.statusCode}',
      );
    }
    return decoded;
  }

  void dispose() {
    _client?.close(force: true);
    _client = null;
  }
}
