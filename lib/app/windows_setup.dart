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
  timeout,
  cancelled,
  wintun,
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

/// Only current files and the selected profile can require setup.
class WindowsSetupPlan {
  WindowsSetupPlan({
    required this.installed,
    required this.tun,
    this.resolution,
    this.registered = false,
    this.nativeXray = false,
    this.xrayBlocked = false,
  });

  final Set<SetupPart> installed;
  final bool tun;
  final bool registered;
  final bool nativeXray;
  final bool xrayBlocked;
  final CoreResolution? resolution;

  Set<SetupPart> dependencies(SetupPart engine) => {
    engine,
    if (tun || engine == SetupPart.amnezia) SetupPart.service,
    if (tun && engine == SetupPart.xray && !nativeXray && !xrayBlocked)
      SetupPart.singBox,
  };

  Set<SetupPart> get requiredParts {
    final selected = resolution;
    if (selected == null || !selected.isCompatible) {
      return {if (tun) SetupPart.service};
    }
    final primary = dependencies(SetupPart.forEngine(selected.primaryCore));
    if (selected.primaryCore == VpnCoreType.xray) {
      // Changing settings is the only remedy for an incompatible native
      // request. Do not send the user into a download loop.
      if (xrayBlocked) return {};
      if (nativeXray) return primary;
    }
    final fallback = selected.fallbackCore;
    if (fallback != null && !installed.containsAll(primary)) {
      final alternative = dependencies(SetupPart.forEngine(fallback));
      if (installed.containsAll(alternative)) return alternative;
    }
    return primary;
  }

  // On a fresh install cover the common protocols. Once there is a profile,
  // provision just its dependencies. Extra cores stay available in Settings.
  Set<SetupPart> get automatic {
    final required = requiredParts;
    if (required.any((part) => part.engine != null)) return required;
    return {SetupPart.service, SetupPart.singBox, SetupPart.xray};
  }

  Set<SetupPart> expand(Set<SetupPart> choices) => {
    ...requiredParts,
    for (final part in choices) ...dependencies(part),
  };

  // An unsupported setting needs an explanation, not a component download.
  bool get needsSetup => !xrayBlocked && !ready;

  bool get ready =>
      !xrayBlocked && installed.containsAll(requiredParts) &&
      installed.any(
        (p) => p.engine != null && installed.containsAll(dependencies(p)),
      );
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
  // Dependencies first, then any explicitly selected extras. A failed
  // optional download must not strand an otherwise usable profile.
  final required = plan.requiredParts;
  final order = <SetupPart>{
    if (targets.contains(SetupPart.service)) SetupPart.service,
    for (final part in SetupPart.values)
      if (required.contains(part)) part,
    ...SetupPart.values,
  };
  for (final part in order) {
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
