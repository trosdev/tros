import '../domain/models/core_selection_engine.dart';
import '../domain/models/vpn_core_type.dart';

enum SetupGate { ready, choose, skipped, scanFailed }

enum SetupPart {
  service(null, 'Windows'),
  singBox(VpnCoreType.singBox, 'sing-box'),
  xray(VpnCoreType.xray, 'Xray-core'),
  mihomo(VpnCoreType.mihomo, 'Mihomo'),
  amnezia(VpnCoreType.amneziaWg, 'AmneziaWG');

  const SetupPart(this.engine, this.label);
  final VpnCoreType? engine;
  final String label;

  static SetupPart forEngine(VpnCoreType engine) =>
      values.firstWhere((part) => part.engine == engine);
}

enum SetupIssue {
  permission,
  service,
  missingService,
  download,
  verify,
  external,
  protection,
  busy,
}

class SetupFailure implements Exception {
  const SetupFailure(this.issue, [this.part]);
  factory SetupFailure.service(int code) => SetupFailure(
    code == 1223 || code == 5 ? SetupIssue.permission : SetupIssue.service,
    SetupPart.service,
  );
  final SetupIssue issue;
  final SetupPart? part;
}

/// Derived from the same resolver as the connection screen. A previously
/// chosen manual set is a preference, never evidence of an installation.
class WindowsSetupPlan {
  WindowsSetupPlan({
    required this.installed,
    required this.tun,
    this.resolution,
    this.registered = false,
  });

  final Set<SetupPart> installed;
  final bool tun;
  final bool registered;
  final CoreResolution? resolution;

  Set<SetupPart> dependencies(SetupPart engine) => {
    engine,
    if (tun || engine == SetupPart.amnezia) SetupPart.service,
    if (tun && engine == SetupPart.xray) SetupPart.singBox,
  };

  Set<SetupPart> get requiredParts {
    final selected = resolution;
    if (selected == null || !selected.isCompatible) {
      return {if (tun) SetupPart.service};
    }
    final primary = dependencies(SetupPart.forEngine(selected.primaryCore));
    final fallback = selected.fallbackCore;
    if (fallback != null && !installed.containsAll(primary)) {
      final alternative = dependencies(SetupPart.forEngine(fallback));
      if (installed.containsAll(alternative)) return alternative;
    }
    return primary;
  }

  Set<SetupPart> get automatic => {
    SetupPart.service,
    SetupPart.singBox,
    SetupPart.xray,
    SetupPart.mihomo,
    ...requiredParts,
  };

  Set<SetupPart> expand(Set<SetupPart> choices) => {
    ...requiredParts,
    for (final part in choices) ...dependencies(part),
  };

  bool get ready =>
      installed.containsAll(requiredParts) &&
      installed.any(
        (p) => p.engine != null && installed.containsAll(dependencies(p)),
      );

  bool needsSetup(Set<SetupPart>? previous, {required bool restoring}) {
    if (!ready) return true;
    // Do not interrupt a working session after an update for an optional engine.
    if (restoring) return false;
    return !installed.containsAll(expand(previous ?? automatic));
  }
}

/// Sequential by design. Only one elevation prompt can be outstanding, and
/// the same operation can be retried after a partial installation.
Future<void> installSetupParts({
  required Set<SetupPart> selected,
  required Future<WindowsSetupPlan> Function() scan,
  required Future<void> Function(SetupPart part) install,
}) async {
  var plan = await scan();
  final targets = plan.expand(selected);
  for (final part in SetupPart.values) {
    if (!targets.contains(part) || plan.installed.contains(part)) continue;
    if (part == SetupPart.amnezia) {
      throw const SetupFailure(SetupIssue.external, SetupPart.amnezia);
    }
    await install(part);
    plan = await scan();
    if (!plan.installed.contains(part)) {
      throw SetupFailure(SetupIssue.verify, part);
    }
  }
  if (!plan.ready || !plan.installed.containsAll(targets)) {
    throw const SetupFailure(SetupIssue.verify);
  }
}
