import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:path/path.dart' as p;

import '../../../domain/models/vpn_core_type.dart';
import '../../contracts/core_adapter.dart';
import 'windows_job_object.dart';

typedef _GenerateConsoleCtrlEventNative = Int32 Function(
  Uint32 dwCtrlEvent,
  Uint32 dwProcessGroupId,
);
typedef _GenerateConsoleCtrlEventDart = int Function(
  int dwCtrlEvent,
  int dwProcessGroupId,
);

/// Isolated Windows process runner for routing engine binaries.
/// - Runs each core inside its own isolated runtime directory.
/// - Attaches each core process to a native Windows Job Object
///   (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) so zero zombie processes can survive.
/// - Supports pre-flight native config validation (sing-box check / xray -test).
/// - Sets XRAY_LOCATION_ASSET so Xray always resolves geoip.dat & geosite.dat.
class WindowsCoreRunner implements CoreProcessRunner {
  static final _ansiEscapeRe = RegExp(r'\x1B\[[0-9;]*[A-Za-z]');
  static const _ctrlBreakEvent = 1;
  static DynamicLibrary? _kernel32;
  static _GenerateConsoleCtrlEventDart? _generateConsoleCtrlEvent;

  static String _stripAnsi(String input) => input.replaceAll(_ansiEscapeRe, '');

  static bool _sendCtrlBreak(int pid) {
    if (!Platform.isWindows || pid <= 0) return false;
    try {
      _kernel32 ??= DynamicLibrary.open('kernel32.dll');
      _generateConsoleCtrlEvent ??= _kernel32!.lookupFunction<
          _GenerateConsoleCtrlEventNative,
          _GenerateConsoleCtrlEventDart>('GenerateConsoleCtrlEvent');
      return _generateConsoleCtrlEvent!(_ctrlBreakEvent, pid) != 0;
    } catch (_) {
      return false;
    }
  }

  Process? _process;
  WindowsJobObject? _job;
  final _stdoutController = StreamController<String>.broadcast();
  final _stderrController = StreamController<String>.broadcast();
  final _exitController = StreamController<int>.broadcast();

  StreamSubscription<String>? _stdoutSub;
  StreamSubscription<String>? _stderrSub;

  @override
  bool get isRunning => _process != null;

  @override
  int? get pid => _process?.pid;

  @override
  Stream<String> get stdoutLines => _stdoutController.stream;

  @override
  Stream<String> get stderrLines => _stderrController.stream;

  @override
  Stream<int> get exitCodes => _exitController.stream;

  @override
  Future<CoreValidationResult> validateConfig({
    required CoreRuntimePaths paths,
    required String configFilePath,
  }) async {
    final binary = paths.binaryPath;
    if (binary == null || !File(binary).existsSync()) {
      return const CoreValidationResult(
        valid: false,
        output: 'Бинарник ядра не найден.',
      );
    }

    final args = switch (paths.coreType) {
      VpnCoreType.singBox => ['check', '-c', configFilePath],
      VpnCoreType.xray => ['run', '-test', '-c', configFilePath],
      VpnCoreType.mihomo => ['-t', '-f', configFilePath],
      VpnCoreType.amneziaWg || VpnCoreType.auto => null,
    };
    if (args == null) {
      return const CoreValidationResult(valid: true, output: '');
    }

    final env = _buildEnv(
      paths.coreType,
      binary,
      xrayAssetDir: paths.xrayAssetDir,
    );
    final res = await Process.run(
      binary,
      args,
      workingDirectory: paths.workingDir.path,
      environment: env,
    ).timeout(const Duration(seconds: 10));

    final combined = [
      _stripAnsi(res.stdout.toString()).trim(),
      _stripAnsi(res.stderr.toString()).trim(),
    ].where((s) => s.isNotEmpty).join('\n');

    return CoreValidationResult(
      valid: res.exitCode == 0,
      output: combined,
    );
  }

  @override
  Future<String?> queryVersion({
    required VpnCoreType coreType,
    required String binaryPath,
  }) async {
    if (!File(binaryPath).existsSync()) return null;
    try {
      final args = switch (coreType) {
        VpnCoreType.singBox => ['version'],
        VpnCoreType.xray => ['version'],
        VpnCoreType.mihomo => ['-v'],
        VpnCoreType.amneziaWg => ['--version'],
        VpnCoreType.auto => ['version'],
      };
      final res = await Process.run(binaryPath, args)
          .timeout(const Duration(seconds: 4));
      if (res.exitCode != 0) return null;
      final firstLine = res.stdout
          .toString()
          .split(RegExp(r'\r?\n'))
          .map((l) => l.trim())
          .firstWhere((l) => l.isNotEmpty, orElse: () => '');
      return firstLine.isEmpty ? null : firstLine;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<CoreStartResult> start({
    required CoreRuntimePaths paths,
  }) async {
    if (_process != null) {
      await stop();
    }
    final binary = paths.binaryPath;
    if (binary == null || !File(binary).existsSync()) {
      throw StateError(
        'Бинарник ядра ${paths.coreType.badge} не найден по пути: ${binary ?? 'N/A'}',
      );
    }

    final args = _buildArgs(paths.coreType, paths.configFilePath);
    final env = _buildEnv(
      paths.coreType,
      binary,
      memoryLimitEnabled: paths.memoryLimitEnabled,
      xrayAssetDir: paths.xrayAssetDir,
    );

    final job = WindowsJobObject.create();
    final proc = await Process.start(
      binary,
      args,
      workingDirectory: paths.workingDir.path,
      environment: env,
      runInShell: false,
    );

    final attachedToJob = job?.assignPid(proc.pid) ?? false;
    _job = attachedToJob ? job : null;
    if (!attachedToJob) {
      job?.close();
    }
    _process = proc;

    _stdoutSub = proc.stdout
        .transform(const Utf8Decoder(allowMalformed: true))
        .transform(const LineSplitter())
        .map(_stripAnsi)
        .listen(_stdoutController.add);

    _stderrSub = proc.stderr
        .transform(const Utf8Decoder(allowMalformed: true))
        .transform(const LineSplitter())
        .map(_stripAnsi)
        .listen(_stderrController.add);

    unawaited(
      proc.exitCode.then((code) {
        if (_process?.pid == proc.pid) {
          _process = null;
          _job?.close();
          _job = null;
        }
        if (!_exitController.isClosed) {
          _exitController.add(code);
        }
      }),
    );

    return CoreStartResult(
      pid: proc.pid,
      commandLine: '$binary ${args.join(' ')}',
      attachedToJobObject: attachedToJob,
    );
  }

  Map<String, String> _buildEnv(
    VpnCoreType coreType,
    String binaryPath, {
    bool memoryLimitEnabled = false,
    String? xrayAssetDir,
  }) {
    final binaryDir = p.dirname(binaryPath);
    final effectiveAssetDir =
        (xrayAssetDir != null && Directory(xrayAssetDir).existsSync())
            ? xrayAssetDir
            : binaryDir;
    final isGoCore = coreType == VpnCoreType.singBox ||
        coreType == VpnCoreType.xray ||
        coreType == VpnCoreType.mihomo;
    return {
      if (coreType == VpnCoreType.xray) 'XRAY_LOCATION_ASSET': effectiveAssetDir,
      if (coreType == VpnCoreType.xray) 'XRAY_LOCATION_CONFIG': binaryDir,
      if (memoryLimitEnabled && isGoCore) 'GOMEMLIMIT': '100MiB',
      if (memoryLimitEnabled && isGoCore) 'GOGC': '50',
    };
  }

  List<String> _buildArgs(VpnCoreType core, String configPath) {
    switch (core) {
      case VpnCoreType.singBox:
        return ['run', '-c', configPath];
      case VpnCoreType.xray:
        return ['run', '-c', configPath];
      case VpnCoreType.mihomo:
        return ['-f', configPath];
      case VpnCoreType.amneziaWg:
        return [configPath];
      case VpnCoreType.auto:
        return ['run', '-c', configPath];
    }
  }

  @override
  Future<void> stop() async {
    final proc = _process;
    final job = _job;
    _process = null;
    _job = null;

    await _stdoutSub?.cancel();
    await _stderrSub?.cancel();
    _stdoutSub = null;
    _stderrSub = null;

    if (proc == null) {
      job?.terminateAndClose();
      return;
    }

    final procPid = proc.pid;

    // P1.8: Close stdin and attempt graceful CTRL_BREAK_EVENT first so cores
    // can flush bbolt cache.db and close sockets cleanly before forced termination.
    try {
      await proc.stdin.close();
    } catch (_) {}

    var exitedCleanly = false;
    if (_sendCtrlBreak(procPid)) {
      try {
        await proc.exitCode.timeout(const Duration(milliseconds: 900));
        exitedCleanly = true;
      } catch (_) {
        exitedCleanly = false;
      }
    }

    if (!exitedCleanly) {
      proc.kill(ProcessSignal.sigterm);
      try {
        await proc.exitCode.timeout(const Duration(milliseconds: 1200));
        exitedCleanly = true;
      } catch (_) {
        exitedCleanly = false;
      }
    }

    if (job != null && job.isOpen) {
      if (exitedCleanly) {
        job.close();
      } else {
        job.terminateAndClose();
      }
    } else if (!exitedCleanly) {
      proc.kill(ProcessSignal.sigkill);
      if (Platform.isWindows) {
        await Process.run('taskkill', ['/PID', '$procPid', '/T', '/F']);
      }
    }
  }

  @override
  Future<void> dispose() async {
    await stop();
    await _stdoutController.close();
    await _stderrController.close();
    await _exitController.close();
  }
}
