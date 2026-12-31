import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../../domain/models/computer_info.dart';

typedef ReadHardware = Future<String> Function(String source);

/// Independent, one-shot workers so a blocked WMI provider cannot stall
/// Flutter, hold a service lock or survive a timeout. No subscription inputs.
class ComputerInfoService {
  ComputerInfoService({ReadHardware? read}) : _read = read ?? _run;
  static final local = ComputerInfoService();
  final ReadHardware _read;
  Future<ComputerInfo>? _pending;
  ComputerInfo? _cache;
  ComputerInfo? get cached => _cache;
  bool get loading => _pending != null;

  Future<ComputerInfo> load({bool refresh = false}) {
    if (_pending != null) return _pending!;
    if (!refresh && _cache != null) return Future.value(_cache);
    return _pending = _collect().whenComplete(() => _pending = null);
  }

  static const sources = [
    'base',
    'cpu',
    'graphics',
    'memory',
    'system',
    'network',
    'volumes',
    'storage',
    'audio',
    'battery',
    'smart',
  ];

  Future<ComputerInfo> _collect() async {
    final chunks = List.filled(sources.length, '');
    var index = 0;
    Future<void> worker() async {
      while (index < sources.length) {
        final i = index++;
        try {
          chunks[i] = await _read(sources[i]);
        } on Exception {
          // A denied or unsupported provider leaves only its own rows empty.
        }
      }
    }

    await Future.wait(List.generate(3, (_) => worker()));
    return _cache = ComputerInfo.parse(chunks.join('\n'));
  }

  static Future<String> _run(String source) async {
    if (!Platform.isWindows) return '';
    final exe = File(Platform.resolvedExecutable).parent.uri
        .resolve('data/tros-hardware.exe')
        .toFilePath();
    final process = await Process.start(
      exe,
      [source],
      includeParentEnvironment: false,
      environment: {
        for (final name in [
          'SystemRoot',
          'WINDIR',
          'TEMP',
          'TMP',
          'SystemDrive',
        ])
          name: ?Platform.environment[name],
      },
      workingDirectory: File(exe).parent.path,
    );
    final bytes = <int>[];
    final out = process.stdout.forEach((chunk) {
      if (bytes.length + chunk.length <= 256 * 1024) {
        bytes.addAll(chunk);
      } else {
        process.kill();
      }
    });
    final err = process.stderr.drain<void>();
    final timer = Timer(const Duration(seconds: 4), process.kill);
    try {
      await Future.wait([process.stdin.close(), process.exitCode, out, err])
          .timeout(const Duration(seconds: 5));
    } on TimeoutException {
      process.kill();
      rethrow;
    } finally {
      timer.cancel();
    }
    final text = utf8.decode(bytes, allowMalformed: true);
    return text.substring(0, text.lastIndexOf('\n') + 1);
  }
}
