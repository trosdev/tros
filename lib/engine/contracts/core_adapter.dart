import 'dart:async';
import 'dart:io';

import '../../data/services/ruleset_service.dart';
import '../../domain/models/app_settings.dart';
import '../../domain/models/auto_select_config.dart';
import '../../domain/models/chain_config.dart';
import '../../domain/models/routing_rule.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/models/xray_tun_plan.dart';

/// Isolated directories and paths for a single core execution.
/// Guarantees sing-box, Xray, AmneziaWG, and Mihomo NEVER touch each other's
/// configs, cache files, or control ports.
class CoreRuntimePaths {
  const CoreRuntimePaths({
    required this.coreType,
    required this.workingDir,
    required this.configFilePath,
    required this.candidateConfigPath,
    required this.controlPort,
    required this.binaryPath,
    this.memoryLimitEnabled = false,
    this.xrayAssetDir,
  });

  final VpnCoreType coreType;
  final Directory workingDir;
  final String configFilePath;
  final String candidateConfigPath;
  final int controlPort;
  final String? binaryPath;
  final bool memoryLimitEnabled;
  final String? xrayAssetDir;

  bool get hasBinary => binaryPath != null && File(binaryPath!).existsSync();
}

class ConfigBuildResult {
  const ConfigBuildResult({
    required this.coreType,
    required this.configContent,
    required this.fileExtension,
    this.warnings = const [],
  });

  final VpnCoreType coreType;
  final String configContent;
  final String fileExtension;
  final List<String> warnings;
}

class CoreBinaryStatus {
  const CoreBinaryStatus({
    required this.coreType,
    required this.expectedFileName,
    this.resolvedPath,
    this.versionText,
    this.readyForService = true,
    this.missingWintun = false,
  });

  final VpnCoreType coreType;
  final String expectedFileName;
  final String? resolvedPath;
  final String? versionText;
  final bool readyForService;
  final bool missingWintun;

  bool get isInstalled => resolvedPath != null;

  bool get readyForNativeXray =>
      coreType == VpnCoreType.xray && isInstalled && readyForService &&
      !missingWintun && XrayTunPlan.supportedVersion(versionText);
}

class CoreValidationResult {
  const CoreValidationResult({
    required this.valid,
    required this.output,
  });

  final bool valid;
  final String output;
}

abstract class CoreConfigBuilder {
  VpnCoreType get coreType;

  ConfigBuildResult build({
    required ServerProfile profile,
    required AppSettings settings,
    required List<RoutingRule> rules,
    required int controlPort,
    String? clashApiSecret,
    RuleSetPaths ruleSets = const RuleSetPaths(),
    ChainContext? chain,
    AutoSelectPool? autoSelectPool,
  });
}

class CoreStartResult {
  const CoreStartResult({
    required this.pid,
    required this.commandLine,
    this.attachedToJobObject = false,
  });

  final int pid;
  final String commandLine;
  final bool attachedToJobObject;
}

/// Platform-abstracted runner:
/// - Windows: launches isolated process attached to Windows Job Object
/// - Android: forwards config to Android VpnService via MethodChannel
abstract class CoreProcessRunner {
  bool get isRunning;
  int? get pid;

  Stream<String> get stdoutLines;
  Stream<String> get stderrLines;
  Stream<int> get exitCodes;

  Future<CoreValidationResult> validateConfig({
    required CoreRuntimePaths paths,
    required String configFilePath,
  });

  Future<String?> queryVersion({
    required VpnCoreType coreType,
    required String binaryPath,
  });

  Future<CoreStartResult> start({
    required CoreRuntimePaths paths,
  });

  Future<void> stop();

  Future<void> dispose();
}
