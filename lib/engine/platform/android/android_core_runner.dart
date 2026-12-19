import 'dart:async';

import '../../../domain/models/vpn_core_type.dart';
import '../../contracts/core_adapter.dart';

/// Placeholder Android bridge implementing the identical [CoreProcessRunner]
/// contract. Will connect to Android VpnService via MethodChannel/EventChannel
/// in the Android porting phase.
class AndroidCoreRunner implements CoreProcessRunner {
  final _stdoutController = StreamController<String>.broadcast();
  final _stderrController = StreamController<String>.broadcast();
  final _exitController = StreamController<int>.broadcast();

  @override
  bool get isRunning => false;

  @override
  int? get pid => null;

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
    return const CoreValidationResult(valid: true, output: '');
  }

  @override
  Future<String?> queryVersion({
    required VpnCoreType coreType,
    required String binaryPath,
  }) async =>
      null;

  @override
  Future<CoreStartResult> start({required CoreRuntimePaths paths}) async {
    throw UnimplementedError(
      'Android VpnService адаптер подключается на этапе портирования Android.',
    );
  }

  @override
  Future<void> stop() async {}

  @override
  Future<void> dispose() async {
    await _stdoutController.close();
    await _stderrController.close();
    await _exitController.close();
  }
}
