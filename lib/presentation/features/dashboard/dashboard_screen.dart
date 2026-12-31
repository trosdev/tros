import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/auto_select_config.dart';
import '../../../domain/models/chain_config.dart';
import '../../../domain/models/connection_state.dart';
import '../../../domain/models/routing_rule.dart';
import '../../../domain/models/inbounds_config.dart';
import '../../../domain/models/server_profile.dart';
import '../../../domain/models/vpn_core_type.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/add_profile_sheet.dart';
import '../../widgets/config_preview_dialog.dart';
import '../../widgets/mono_components.dart';

enum _DropdownMode { closed, profiles, addActions }

class DashboardScreen extends ConsumerStatefulWidget {
  const DashboardScreen({
    super.key,
    required this.onOpenProfiles,
    required this.onOpenSettings,
    required this.onStartConnection,
    required this.startingConnection,
    required this.onDyeComplete,
  });

  final VoidCallback onOpenProfiles;
  final VoidCallback onOpenSettings;
  final ValueChanged<String> onStartConnection;
  final bool startingConnection;
  final VoidCallback? onDyeComplete;

  @override
  ConsumerState<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends ConsumerState<DashboardScreen>
    with SingleTickerProviderStateMixin {
  final _portal = OverlayPortalController();
  final _selectorFocus = FocusNode();
  _DropdownMode _dropdownMode = _DropdownMode.closed;
  late final AnimationController _dropCtrl;
  bool _closing = false;
  bool _showHoldHint = false;
  Timer? _holdHintTimer;
  bool _manualPingHolding = false;
  Timer? _pingHoldTimer;

  static const _minPingVisualDuration = Duration(milliseconds: 520);

  bool get _isDropdownOpen => _dropdownMode != _DropdownMode.closed;

  void _triggerManualPing({
    required TrosController ctrl,
    required String profileId,
    required bool runAutoSelect,
  }) {
    _pingHoldTimer?.cancel();
    if (!_manualPingHolding) {
      setState(() => _manualPingHolding = true);
    }
    _pingHoldTimer = Timer(_minPingVisualDuration, () {
      if (mounted) {
        setState(() => _manualPingHolding = false);
      }
    });
    if (runAutoSelect) {
      unawaited(ctrl.runAutoSelectNow());
    } else {
      unawaited(ctrl.testSingleLatency(profileId));
    }
  }

  void _triggerHoldHint() {
    _holdHintTimer?.cancel();
    setState(() => _showHoldHint = true);
    _holdHintTimer = Timer(const Duration(milliseconds: 2600), () {
      if (mounted) setState(() => _showHoldHint = false);
    });
  }

  @override
  void initState() {
    super.initState();
    _dropCtrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 200),
      reverseDuration: const Duration(milliseconds: 150),
    );
  }

  @override
  void dispose() {
    _holdHintTimer?.cancel();
    _selectorFocus.dispose();
    _pingHoldTimer?.cancel();
    _dropCtrl.dispose();
    super.dispose();
  }

  bool get _instant =>
      TrosL10nScope.reduceAnimationsOf(context) ||
      FocusManager.instance.highlightMode == FocusHighlightMode.traditional &&
          HardwareKeyboard.instance.logicalKeysPressed.isNotEmpty;

  void _openDropdown(_DropdownMode mode) {
    setState(() {
      _closing = false;
      _dropdownMode = mode;
    });
    _portal.show();
    if (_instant) {
      _dropCtrl.value = 1;
    } else {
      _dropCtrl.animateTo(
        1,
        duration: const Duration(milliseconds: 160),
        curve: TrosTheme.ease,
      );
    }
  }

  void _toggleBarDropdown(bool hasProfiles) {
    if (_isDropdownOpen && !_closing) {
      _closeDropdown();
    } else {
      _openDropdown(
        hasProfiles ? _DropdownMode.profiles : _DropdownMode.addActions,
      );
    }
  }

  void _openAddDropdown() {
    if (_dropdownMode == _DropdownMode.addActions && !_closing) {
      _closeDropdown();
    } else {
      _openDropdown(_DropdownMode.addActions);
    }
  }

  void _closeDropdown() {
    if (!_isDropdownOpen || _closing) return;
    setState(() => _closing = true);
    _dropCtrl
        .animateBack(
          0,
          duration: _instant
              ? Duration.zero
              : const Duration(milliseconds: 125),
          curve: TrosTheme.ease,
        )
        .then((_) {
          if (!mounted || !_closing) return;
          _portal.hide();
          setState(() {
            _dropdownMode = _DropdownMode.closed;
            _closing = false;
          });
        });
  }

  Future<void> _executeAddAction(AddProfileAction action) async {
    _closeDropdown();
    final msg = await runAddProfileAction(context, ref, action);
    if (msg != null && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(msg),
          behavior: SnackBarBehavior.floating,
          duration: const Duration(seconds: 3),
        ),
      );
    }
  }

  void _showStatusAndIpDialog() {
    _closeDropdown();
    showDialog<void>(
      context: context,
      builder: (_) => _ConnectionInspectorDialog(
        onOpenConfig: (profile) => showConfigPreviewDialog(context, profile),
      ),
    );
  }

  void _showQuickSettingsSheet() {
    _closeDropdown();
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      sheetAnimationStyle: _instant
          ? AnimationStyle.noAnimation
          : const AnimationStyle(
              duration: Duration(milliseconds: 220),
              reverseDuration: Duration(milliseconds: 160),
            ),
      backgroundColor: Colors.transparent,
      builder: (_) => const _QuickSettingsSheet(),
    );
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = ref.read(trosProvider.notifier);
    final skipped = ref.watch(
      trosProvider.select((s) => s.setupPending),
    );
    final p = context.mono;
    final str = TrosStrings.of(context);

    // Granular selector: traffic speed ticks and logs NEVER rebuild Home.
    final (
      settings,
      profiles,
      selectedProfile,
      displayProfile,
      runtimePhase,
      activeCore,
      activeMode,
      connectedAt,
      errorMessage,
      filtersActive,
      isTestingLatency,
      isAutoSelectProbing,
      isLivePoolActive,
      activeLatencyMs,
      activeJitterMs,
      activeSpreadIds,
      uiVisible,
    ) = ref.watch(
      trosProvider.select(
        (s) => (
          s.settings,
          s.profiles,
          s.selectedProfile,
          s.activeDisplayProfile,
          s.runtime.phase,
          s.runtime.activeCore,
          s.runtime.activeMode,
          s.runtime.connectedAt,
          s.runtime.errorMessage,
          s.serviceStatus.hasWfpFilters,
          s.isTestingLatency,
          s.runtime.isAutoSelectProbing,
          s.runtime.isLivePoolActive,
          s.runtime.activeLatencyMs,
          s.runtime.activeJitterMs,
          s.runtime.activeSpreadProfileIds,
          s.uiVisible,
        ),
      ),
    );

    final phase =
        widget.startingConnection &&
            (runtimePhase == VpnPhase.disconnected ||
                runtimePhase == VpnPhase.error)
        ? VpnPhase.preparing
        : runtimePhase;
    final shownProfile = displayProfile ?? selectedProfile;
    final isAutoMode =
        profiles.isNotEmpty && !settings.autoSelectManualOverride;
    final livePingMs = phase.isActive
        ? (activeLatencyMs ?? shownProfile?.latencyMs)
        : shownProfile?.latencyMs;
    final liveJitterMs = phase.isActive ? activeJitterMs : null;

    String? formatMetricSuffix(int? ping, int? jitter) {
      if (ping == null || ping <= 0) return null;
      final unit = str.isEn ? 'ms' : 'мс';
      if (jitter != null) return '$ping ± $jitter $unit';
      return '$ping $unit';
    }

    // At minimum width the full measurement is already in the server row.
    final metricSuffix = MediaQuery.sizeOf(context).width < 936
        ? null
        : formatMetricSuffix(livePingMs, liveJitterMs);
    final String barLabel;
    if (shownProfile == null) {
      barLabel = str.noProfilesTapToAdd;
    } else if (isAutoMode) {
      if (phase.isActive && activeSpreadIds.length >= 2) {
        barLabel =
            '${str.asAutoShort} · ${str.asSpreadNodesLabel(activeSpreadIds.length)}'
            '${metricSuffix != null ? ' · $metricSuffix' : ''}';
      } else {
        barLabel =
            '${str.asAutoShort} · ${shownProfile.name}'
            '${metricSuffix != null ? ' · $metricSuffix' : ''}';
      }
    } else {
      barLabel = shownProfile.name;
    }

    final appState = ref.read(trosProvider);
    final resolvedCore =
        activeCore ??
        (shownProfile != null
            ? appState.resolveCoreFor(shownProfile).primaryCore
            : VpnCoreType.auto);

    final isPingChecking =
        isTestingLatency || isAutoSelectProbing || _manualPingHolding;
    final runAutoOnPing = phase.isActive && isAutoMode && isLivePoolActive;

    final showKillSwitchStatus =
        !runtimePhase.isActive &&
        !runtimePhase.isBusy &&
        settings.killSwitch &&
        settings.killSwitchFirewallBlock;
    final locked =
        phase.isActive && settings.killSwitch && settings.killSwitchHoldToStop;
    final mode = activeMode ?? settings.effectiveForCore.connectionMode;

    Widget selector() => OverlayPortal.overlayChildLayoutBuilder(
      controller: _portal,
      overlayChildBuilder: (context, info) {
        final anchor = MatrixUtils.transformRect(
          info.childPaintTransform,
          Offset.zero & info.childSize,
        );
        final window = info.overlaySize;
        final above = anchor.top - 16;
        final below = window.height - anchor.bottom - 16;
        final up = below < 232 && above > below;
        final width = math.min(
          window.width - 24,
          math.max(420.0, anchor.width),
        );
        final origin = up ? Alignment.bottomLeft : Alignment.topLeft;
        return Stack(
          children: [
            Positioned(
              left: anchor.left.clamp(
                12.0,
                math.max(12.0, window.width - width - 12),
              ),
              width: width,
              top: up ? null : anchor.bottom + 4,
              bottom: up ? window.height - anchor.top + 4 : null,
              child: IgnorePointer(
                ignoring: _closing,
                child: CallbackShortcuts(
                  bindings: {
                    const SingleActivator(LogicalKeyboardKey.escape): () {
                      _closeDropdown();
                      _selectorFocus.requestFocus();
                    },
                  },
                  child: FocusScope(
                    autofocus: true,
                    child: Material(
                      type: MaterialType.transparency,
                      child: FadeTransition(
                        opacity: _dropCtrl,
                        child: ScaleTransition(
                          alignment: origin,
                          scale: Tween<double>(
                            begin: _instant ? 1 : .97,
                            end: 1,
                          ).animate(_dropCtrl),
                          child: ConstrainedBox(
                            constraints: BoxConstraints(
                              maxHeight: math.max(0, up ? above : below),
                            ),
                            child: TapRegion(
                              groupId: _portal,
                              child: _AnchoredProfileDropdown(
                                mode: _dropdownMode,
                                profiles: profiles,
                                selectedId: shownProfile?.id,
                                coreResolver: (item) => appState
                                    .resolveCoreFor(
                                      item,
                                      includeAutoSelectPool: false,
                                    )
                                    .primaryCore,
                                autoSelectActive: isAutoMode,
                                autoSelectGoal: settings.autoSelectGoal,
                                activeAutoNodeName: shownProfile?.name,
                                onSelectAuto: () {
                                  _closeDropdown();
                                  ctrl.enableAutoSelect();
                                },
                                onSelectProfile: (id) {
                                  _closeDropdown();
                                  ctrl.selectProfile(id);
                                },
                                onAddAction: _executeAddAction,
                                onSwitchToAdd: () => setState(
                                  () =>
                                      _dropdownMode = _DropdownMode.addActions,
                                ),
                                onSwitchToProfiles: () => setState(
                                  () => _dropdownMode = _DropdownMode.profiles,
                                ),
                                onOpenAllProfiles: () {
                                  _closeDropdown();
                                  widget.onOpenProfiles();
                                },
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        );
      },
      child: TapRegion(
        groupId: _portal,
        onTapOutside: _isDropdownOpen ? (_) => _closeDropdown() : null,
        child: TrosAction(
          focusNode: _selectorFocus,
          onTap: () => _toggleBarDropdown(profiles.isNotEmpty),
          builder: (context, hover) => Container(
            constraints: const BoxConstraints(minHeight: 44),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(
              color: hover ? p.surfaceHover : p.surface,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(
                color: _isDropdownOpen
                    ? p.accentFg
                    : hover
                    ? p.borderStrong
                    : p.border,
              ),
            ),
            child: Row(
              children: [
                Icon(
                  shownProfile == null
                      ? Icons.layers_outlined
                      : isAutoMode
                      ? Icons.alt_route_rounded
                      : Icons.dns_outlined,
                  size: 18,
                  color: p.fgMuted,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Tooltip(
                    message: barLabel,
                    child: Text(
                      barLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14,
                        color: shownProfile == null ? p.fgMuted : p.fg,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Icon(
                  _isDropdownOpen ? Icons.expand_less : Icons.expand_more,
                  size: 18,
                  color: p.fgMuted,
                ),
              ],
            ),
          ),
        ),
      ),
    );

    return LayoutBuilder(
      builder: (context, c) {
        final compact = c.maxWidth < 680;
        final edge = TrosTheme.edge(c.maxWidth);
        final inner = c.maxWidth - edge * 2;
        final status = phase == VpnPhase.switching
            ? (str.isEn ? 'Switching…' : 'Переключение…')
            : phase == VpnPhase.disconnecting
            ? (str.isEn ? 'Disconnecting…' : 'Отключение…')
            : phase == VpnPhase.preparing
            ? (str.isEn ? 'Preparing…' : 'Подготовка…')
            : str.phaseLabel(phase);
        final control = ConnectionControl(
          phase: phase,
          animate: uiVisible,
          hasProfile: selectedProfile != null,
          setupRequired: skipped,
          requireHoldToStop: locked,
          onShortTapBlocked: _triggerHoldHint,
          onDyeComplete: widget.onDyeComplete,
          onTap: () {
            if (_showHoldHint) {
              _holdHintTimer?.cancel();
              setState(() => _showHoldHint = false);
            }
            if (skipped && !phase.isActive) {
              ctrl.openSetup();
            } else if (selectedProfile == null) {
              _openAddDropdown();
            } else if (phase.isActive || phase == VpnPhase.recovering) {
              unawaited(ctrl.toggleConnection());
            } else {
              widget.onStartConnection(selectedProfile.id);
            }
          },
          builder: (command, knot) {
            final size = compact
                ? math.min(236.0, inner)
                : math.min(
                    inner * .455,
                    (c.maxHeight - 152).clamp(216.0, 548.0),
                  );
            final commandRow = Wrap(
              spacing: 16,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                IgnorePointer(
                  ignoring: _isDropdownOpen && !_closing,
                  child: command,
                ),
                TrosAction(
                  onTap: _showQuickSettingsSheet,
                  builder: (context, hover) => Padding(
                    padding: const EdgeInsets.symmetric(vertical: 12),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          str.quickSettings,
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w500,
                            color: hover ? p.accentFg : p.fg,
                          ),
                        ),
                        const SizedBox(width: 4),
                        Icon(
                          Icons.keyboard_arrow_down_rounded,
                          size: 18,
                          color: hover ? p.accentFg : p.fg,
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            );
            final copy = Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Tooltip(
                  message: str.tooltipStatusIp,
                  child: TrosAction(
                    onTap: _showStatusAndIpDialog,
                    builder: (context, hover) => Padding(
                      padding: const EdgeInsets.symmetric(vertical: 8),
                      child: Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              DecoratedBox(
                                decoration: BoxDecoration(
                                  shape: BoxShape.circle,
                                  color: showKillSwitchStatus || phase == VpnPhase.error
                                      ? p.statusRed
                                      : phase.isActive
                                      ? p.statusGreen
                                      : phase.isBusy
                                      ? p.accent
                                      : p.fgSubtle,
                                ),
                                child: const SizedBox.square(dimension: 8),
                              ),
                              const SizedBox(width: 8),
                              Flexible(
                                child: Text(
                                  mode == ConnectionMode.tun
                                      ? 'TUN'
                                      : str.connectionModeLabel(mode),
                                  style: TextStyle(
                                    fontSize: 14,
                                    color: hover ? p.fg : p.fgMuted,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          if (phase.isActive && connectedAt != null)
                            _SessionElapsedText(
                              connectedAt: connectedAt,
                              active: uiVisible,
                            ),
                          Icon(
                            Icons.chevron_right_rounded,
                            size: 16,
                            color: hover ? p.accentFg : p.fgSubtle,
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 4),
                Semantics(
                  liveRegion: true,
                  child: FittedBox(
                    fit: BoxFit.scaleDown,
                    alignment: Alignment.centerLeft,
                    child: Text(
                      status,
                      maxLines: 1,
                      style: TextStyle(
                        fontSize: compact
                            ? 40
                            : (inner * .065).clamp(44.0, 80.0),
                        fontWeight: FontWeight.w500,
                        height: 1.08,
                        letterSpacing: compact ? -1 : -1.6,
                        color: p.fg,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 24),
                selector(),
                const SizedBox(height: 24),
                commandRow,
                if (locked)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Text(
                      str.ksHoldHint,
                      style: TextStyle(
                        fontSize: 13,
                        color: _showHoldHint ? p.accentFg : p.fgMuted,
                      ),
                    ),
                  ),
              ],
            );
            final rope = IgnorePointer(
              ignoring: _isDropdownOpen && !_closing,
              child: SizedBox.square(dimension: size, child: knot),
            );
            if (compact) {
              return Column(children: [copy, const SizedBox(height: 24), rope]);
            }
            return Row(
              children: [
                Expanded(
                  child: Align(
                    alignment: Alignment.centerLeft,
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 544),
                      child: copy,
                    ),
                  ),
                ),
                SizedBox(width: inner * .04),
                Expanded(child: Center(child: rope)),
              ],
            );
          },
        );
        return Padding(
          padding: EdgeInsets.symmetric(horizontal: edge),
          child: Column(
            children: [
              if (skipped)
                _Notice(
                  info: true,
                  text: str.isEn
                      ? 'Finish setup to connect'
                      : 'Подключение доступно после настройки',
                  action: MonoButton(
                    label: str.isEn ? 'Finish setup' : 'Завершить настройку',
                    compact: true,
                    onPressed: ctrl.openSetup,
                  ),
                ),
              if (showKillSwitchStatus)
                _Notice(
                  text: filtersActive
                      ? str.ksHomeBlockedBanner
                      : str.ksHomeUnconfirmed,
                  action: settings.strictPrivacy
                      ? MonoButton(label: str.navSettings, compact: true, onPressed: widget.onOpenSettings)
                      : filtersActive
                      ? MonoButton(
                          label: str.ksTurnOffShort,
                          compact: true,
                          onPressed: () => ctrl.updateSettings(
                            settings.copyWith(killSwitch: false),
                          ),
                        )
                      : MonoButton(
                          label: str.secEngine,
                          compact: true,
                          onPressed: widget.onOpenSettings,
                        ),
                ),
              if (errorMessage != null) _Notice(text: errorMessage),
              Expanded(
                child: Center(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.symmetric(vertical: 16),
                    child: control,
                  ),
                ),
              ),
              if (shownProfile != null)
                _ActiveServerCard(
                  profile: shownProfile,
                  resolvedCore: resolvedCore,
                  connected: phase.isActive,
                  spreadCount: phase.isActive ? activeSpreadIds.length : 0,
                  onTapCard: widget.onOpenProfiles,
                  onOpenEngine: widget.onOpenSettings,
                  ping: _PingPill(
                    latencyMs: livePingMs,
                    jitterMs: liveJitterMs,
                    loading: isPingChecking,
                    onTap: () => _triggerManualPing(
                      ctrl: ctrl,
                      profileId: shownProfile.id,
                      runAutoSelect: runAutoOnPing,
                    ),
                  ),
                )
              else
                _Engines(onOpen: widget.onOpenSettings),
            ],
          ),
        );
      },
    );
  }
}

class _Notice extends StatelessWidget {
  const _Notice({required this.text, this.action, this.info = false});
  final String text;
  final Widget? action;
  final bool info;
  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Container(
      margin: const EdgeInsets.only(top: 8),
      padding: const EdgeInsets.all(8),
      decoration: BoxDecoration(
        color: p.surface,
        border: Border.all(color: p.border),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Row(
        children: [
          Icon(info ? Icons.info_outline_rounded : Icons.error_outline_rounded,
              color: info ? p.fgMuted : p.statusRed, size: 18),
          const SizedBox(width: 8),
          Expanded(
            child: Tooltip(
              message: text,
              child: Text(
                text,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 13, color: p.fg),
              ),
            ),
          ),
          if (action != null) ...[const SizedBox(width: 8), action!],
        ],
      ),
    );
  }
}

class _AnchoredProfileDropdown extends StatelessWidget {
  const _AnchoredProfileDropdown({
    required this.mode,
    required this.profiles,
    required this.selectedId,
    required this.coreResolver,
    required this.autoSelectActive,
    required this.autoSelectGoal,
    this.activeAutoNodeName,
    required this.onSelectAuto,
    required this.onSelectProfile,
    required this.onAddAction,
    required this.onSwitchToAdd,
    required this.onSwitchToProfiles,
    required this.onOpenAllProfiles,
  });

  final _DropdownMode mode;
  final List<ServerProfile> profiles;
  final String? selectedId;
  final VpnCoreType Function(ServerProfile) coreResolver;
  final bool autoSelectActive;
  final AutoSelectGoal autoSelectGoal;
  final String? activeAutoNodeName;
  final VoidCallback onSelectAuto;
  final ValueChanged<String> onSelectProfile;
  final ValueChanged<AddProfileAction> onAddAction;
  final VoidCallback onSwitchToAdd;
  final VoidCallback onSwitchToProfiles;
  final VoidCallback onOpenAllProfiles;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    return Container(
      padding: const EdgeInsets.all(8),
      decoration: BoxDecoration(
        color: p.surface,
        border: Border.all(color: p.border),
        borderRadius: BorderRadius.circular(12),
        boxShadow: p.isDark
            ? null
            : const [
                BoxShadow(
                  color: Color(0x14191a1a),
                  offset: Offset(0, 8),
                  blurRadius: 24,
                ),
              ],
      ),
      child: mode == _DropdownMode.addActions
          ? SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (profiles.isNotEmpty) ...[
                    _DropdownFooterRow(
                      icon: Icons.arrow_back_rounded,
                      label: str.backToProfiles,
                      onTap: onSwitchToProfiles,
                    ),
                    const Divider(height: 8),
                  ],
                  AddProfileActionList(onSelect: onAddAction),
                ],
              ),
            )
          : ListView.builder(
              primary: false,
              shrinkWrap: true,
              padding: EdgeInsets.zero,
              itemCount: profiles.length + 2,
              itemBuilder: (context, index) {
                if (index == 0) {
                  return Column(
                    children: [
                      _DropdownAutoSelectRow(
                        goal: autoSelectGoal,
                        selected: autoSelectActive,
                        poolCount: profiles.length,
                        activeNodeName: activeAutoNodeName,
                        onTap: onSelectAuto,
                      ),
                      const Divider(height: 8),
                    ],
                  );
                }
                if (index == profiles.length + 1) {
                  return Column(
                    children: [
                      const Divider(height: 8),
                      Row(
                        children: [
                          Expanded(
                            child: _DropdownFooterRow(
                              icon: Icons.add_rounded,
                              label: str.addProfile,
                              onTap: onSwitchToAdd,
                            ),
                          ),
                          Expanded(
                            child: _DropdownFooterRow(
                              icon: Icons.format_list_bulleted_rounded,
                              label: str.allProfilesCount(profiles.length),
                              onTap: onOpenAllProfiles,
                            ),
                          ),
                        ],
                      ),
                    ],
                  );
                }
                final item = profiles[index - 1];
                return _DropdownProfileRow(
                  profile: item,
                  coreLabel: coreResolver(item).displayName,
                  selected: !autoSelectActive && item.id == selectedId,
                  autoCurrent: autoSelectActive && item.id == selectedId,
                  onTap: () => onSelectProfile(item.id),
                );
              },
            ),
    );
  }
}

class _DropdownAutoSelectRow extends StatelessWidget {
  const _DropdownAutoSelectRow({
    required this.goal,
    required this.selected,
    required this.poolCount,
    this.activeNodeName,
    required this.onTap,
  });

  final AutoSelectGoal goal;
  final bool selected;
  final int poolCount;
  final String? activeNodeName;
  final VoidCallback onTap;
  IconData _goalIcon(AutoSelectGoal goal) => switch (goal) {
    AutoSelectGoal.fastest => Icons.bolt_rounded,
    AutoSelectGoal.mostStable => Icons.anchor_rounded,
    AutoSelectGoal.spread => Icons.call_split_rounded,
    AutoSelectGoal.firstWorking => Icons.looks_one_rounded,
    AutoSelectGoal.gaming => Icons.sports_esports_rounded,
    AutoSelectGoal.streaming => Icons.live_tv_rounded,
  };

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    return _MenuRow(
      onTap: onTap,
      selected: selected,
      leading: Icon(_goalIcon(goal), size: 18, color: p.fgMuted),
      title: str.asDropdownTitle(goal),
      subtitle: str.asDropdownSub(poolCount, activeNodeName),
    );
  }
}

class _DropdownProfileRow extends StatelessWidget {
  const _DropdownProfileRow({
    required this.profile,
    required this.coreLabel,
    required this.selected,
    this.autoCurrent = false,
    required this.onTap,
  });

  final ServerProfile profile;
  final String coreLabel;
  final bool selected;
  final bool autoCurrent;
  final VoidCallback onTap;
  @override
  Widget build(BuildContext context) {
    final latency = profile.latencyMs;
    final unit = TrosStrings.of(context).isEn ? 'ms' : 'мс';
    return _MenuRow(
      onTap: onTap,
      selected: selected,
      leading: CountryFlagBadge(
        countryCode: profile.countryCode,
        fallbackLabel: profile.protocol.label,
        size: 24,
        connected: autoCurrent,
      ),
      title: profile.name,
      subtitle: '${profile.techSummary} · $coreLabel',
      trailing: latency == null
          ? null
          : latency < 0
          ? '—'
          : '$latency $unit',
    );
  }
}

class _MenuRow extends StatelessWidget {
  const _MenuRow({
    required this.onTap,
    required this.selected,
    required this.leading,
    required this.title,
    required this.subtitle,
    this.trailing,
  });
  final VoidCallback onTap;
  final bool selected;
  final Widget leading;
  final String title;
  final String subtitle;
  final String? trailing;
  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Semantics(
      selected: selected,
      child: TrosAction(
        onTap: onTap,
        builder: (context, hover) => Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          decoration: BoxDecoration(
            color: hover
                ? p.surfaceHover
                : selected
                ? p.surfaceElevated
                : null,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Row(
            children: [
              SizedBox.square(dimension: 24, child: Center(child: leading)),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w500,
                        color: p.fg,
                      ),
                    ),
                    Text(
                      subtitle,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                  ],
                ),
              ),
              if (trailing != null)
                Text(
                  trailing!,
                  style: TrosTheme.monoStyle(context, color: p.fgMuted),
                ),
              if (selected) ...[
                const SizedBox(width: 8),
                Icon(Icons.check_rounded, color: p.accentFg, size: 18),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _DropdownFooterRow extends StatelessWidget {
  const _DropdownFooterRow({
    required this.icon,
    required this.label,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final VoidCallback onTap;
  @override
  Widget build(BuildContext context) => TrosAction(
    onTap: onTap,
    builder: (context, hover) => Container(
      height: 40,
      padding: const EdgeInsets.symmetric(horizontal: 8),
      decoration: BoxDecoration(
        color: hover ? context.mono.surfaceHover : null,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        children: [
          Icon(icon, size: 18, color: context.mono.fgMuted),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(fontSize: 13, color: context.mono.fg),
            ),
          ),
        ],
      ),
    ),
  );
}

class _PingPill extends StatelessWidget {
  const _PingPill({
    required this.latencyMs,
    this.jitterMs,
    required this.loading,
    required this.onTap,
  });

  final int? latencyMs;
  final int? jitterMs;
  final bool loading;
  final VoidCallback onTap;
  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final ms = latencyMs;

    final String text;
    final Color iconColor;
    if (loading) {
      text = str.isEn ? 'Testing…' : 'Идёт проверка…';
      iconColor = p.fgMuted;
    } else if (ms == null) {
      text = str.checkPing;
      iconColor = p.fgMuted;
    } else if (ms < 0) {
      text = str.isEn ? 'No reply' : 'Нет ответа';
      iconColor = p.statusRed;
    } else {
      final unit = str.isEn ? 'ms' : 'мс';
      text = jitterMs != null ? '$ms ± $jitterMs $unit' : '$ms $unit';
      iconColor = ms < 150 ? p.fg : (ms < 350 ? p.statusAmber : p.statusRed);
    }
    return Tooltip(
      message: str.testNodePing,
      child: TrosAction(
        onTap: loading ? null : onTap,
        pressScale: .97,
        builder: (context, hover) => Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          decoration: BoxDecoration(
            color: hover ? p.surfaceHover : null,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.wifi_rounded, size: 18, color: iconColor),
              const SizedBox(width: 8),
              Text(
                text,
                style: TrosTheme.monoStyle(context, size: 13, color: p.fg),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

const _cores = {
  VpnCoreType.singBox: ('sing', 'sing-box'),
  VpnCoreType.xray: ('xray', 'Xray-core'),
  VpnCoreType.mihomo: ('mihomo', 'Mihomo'),
  VpnCoreType.amneziaWg: ('amnezia', 'AmneziaWG'),
};

class _EngineLabel extends StatelessWidget {
  const _EngineLabel(this.core, this.onTap, {this.compact = false});
  final VpnCoreType core;
  final VoidCallback onTap;
  final bool compact;
  @override
  Widget build(BuildContext context) => Tooltip(
    message: TrosStrings.of(context).secEngine,
    child: TrosAction(
      onTap: onTap,
      builder: (context, hover) {
        final p = context.mono;
        final color = hover ? p.accentFg : p.fg;
        final data = _cores[core];
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 8),
          child: FittedBox(
            fit: BoxFit.scaleDown,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (data != null)
                  SvgPicture.asset(
                    'assets/brand/${data.$1}.svg',
                    width: compact ? 20 : 28,
                    height: compact ? 20 : 28,
                    colorFilter: ColorFilter.mode(color, BlendMode.srcIn),
                  ),
                const SizedBox(width: 8),
                Text(
                  data?.$2 ?? TrosStrings.of(context).coreName(core),
                  style: TextStyle(
                    color: color,
                    fontSize: compact ? 16 : 21,
                    fontWeight: FontWeight.w600,
                    letterSpacing: compact ? 0 : -.5,
                  ),
                ),
              ],
            ),
          ),
        );
      },
    ),
  );
}

class _Engines extends StatelessWidget {
  const _Engines({required this.onOpen});
  final VoidCallback onOpen;
  @override
  Widget build(BuildContext context) {
    final compact = MediaQuery.sizeOf(context).width < 680;
    return Container(
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: context.mono.border)),
      ),
      height: compact ? 60 : 88,
      child: Row(
        children: [
          for (final core in _cores.keys) ...[
            if (core != _cores.keys.first)
              const SizedBox(height: 32, child: VerticalDivider(width: 1)),
            Expanded(
              child: Center(
                child: _EngineLabel(core, onOpen, compact: compact),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _ActiveServerCard extends StatelessWidget {
  const _ActiveServerCard({
    required this.profile,
    required this.resolvedCore,
    required this.connected,
    this.spreadCount = 0,
    required this.onTapCard,
    required this.onOpenEngine,
    required this.ping,
  });
  final VoidCallback onOpenEngine;
  final Widget ping;
  final ServerProfile profile;
  final VpnCoreType resolvedCore;
  final bool connected;
  final int spreadCount;
  final VoidCallback onTapCard;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final hostLabel = profile.isProtected
        ? str.protectedConfigLabel
        : maskEndpointHost(profile.address);
    final metaLine = [
      if (spreadCount >= 2) str.asSpreadNodesLabel(spreadCount),
      if (hostLabel.isNotEmpty) hostLabel,
      profile.techSummary,
    ].join('  ·  ');
    final server = TrosAction(
      onTap: onTapCard,
      builder: (context, hover) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Row(
          children: [
            CountryFlagBadge(
              countryCode: profile.countryCode,
              fallbackLabel: profile.protocol.label,
              connected: connected,
              size: 36,
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Tooltip(
                    message: profile.name,
                    child: Text(
                      profile.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontWeight: FontWeight.w500,
                        fontSize: 15,
                        color: hover ? p.accentFg : p.fg,
                      ),
                    ),
                  ),
                  const SizedBox(height: 4),
                  Tooltip(
                    message: metaLine,
                    child: Text(
                      metaLine,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TrosTheme.monoStyle(
                        context,
                        color: p.fgMuted,
                        weight: FontWeight.w400,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            Icon(Icons.chevron_right_rounded, size: 18, color: p.fgMuted),
          ],
        ),
      ),
    );
    final latency = FittedBox(fit: BoxFit.scaleDown, child: ping);
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 16),
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: p.border)),
      ),
      child: LayoutBuilder(
        builder: (context, c) {
          final engine = _EngineLabel(
            resolvedCore,
            onOpenEngine,
            compact: true,
          );
          if (c.maxWidth < 680) {
            return Column(
              children: [
                server,
                Row(
                  children: [
                    engine,
                    const Spacer(),
                    Flexible(flex: 4, child: latency),
                  ],
                ),
              ],
            );
          }
          return Row(
            children: [
              Expanded(child: server),
              const SizedBox(width: 16),
              const SizedBox(height: 32, child: VerticalDivider(width: 1)),
              const SizedBox(width: 16),
              engine,
              const SizedBox(width: 16),
              const SizedBox(height: 32, child: VerticalDivider(width: 1)),
              const SizedBox(width: 16),
              ConstrainedBox(
                constraints: BoxConstraints(maxWidth: c.maxWidth * .43),
                child: latency,
              ),
            ],
          );
        },
      ),
    );
  }
}

class _QuickSettingsSheet extends ConsumerWidget {
  const _QuickSettingsSheet();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final ctrl = ref.read(trosProvider.notifier);
    final (settings, profiles, selectedProfile, isRegisteringWarp) = ref.watch(
      trosProvider.select(
        (s) => (
          s.settings,
          s.profiles,
          s.activeDisplayProfile ?? s.selectedProfile,
          s.isRegisteringWarp,
        ),
      ),
    );

    final effectiveMode = settings.killSwitch
        ? ConnectionMode.tun
        : settings.connectionMode;
    final lanBlockedByKs = settings.killSwitch && !settings.killSwitchAllowLan;

    void toggleKillSwitch(bool value) {
      if (!value && settings.strictPrivacy) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(str.nativeTunKillSwitchHint)),
        );
        return;
      }
      ctrl.updateSettings(settings.copyWith(killSwitch: value));
    }

    final eligibleExit = ChainResolver.eligibleProfilesForExit(
      allProfiles: profiles,
      mainProfileId: selectedProfile?.id,
      entryMode: settings.chainEntryMode,
      entryProfileId: settings.chainEntryProfileId,
    );
    final eligibleEntry = ChainResolver.eligibleProfilesForEntry(
      allProfiles: profiles,
      mainProfileId: selectedProfile?.id,
      exitMode: settings.chainExitMode,
      exitProfileId: settings.chainExitProfileId,
    );

    ServerProfile? findProfile(String? id) {
      if (id == null || id.isEmpty) return null;
      return profiles.where((e) => e.id == id).firstOrNull;
    }

    String hopDisplayLabel(ChainHopMode mode, String? profileId) {
      return switch (mode) {
        ChainHopMode.disabled => str.quickDisabledValue,
        ChainHopMode.warp => 'WARP',
        ChainHopMode.profile =>
          findProfile(profileId)?.name ?? str.quickDisabledValue,
      };
    }

    Future<void> toggleLanSharing(bool enable) async {
      final pwd = settings.proxyPassword.trim().isEmpty
          ? InboundsHelper.generateProxyPassword()
          : settings.proxyPassword;
      await ctrl.updateSettings(
        settings.copyWith(lanSharingEnabled: enable, proxyPassword: pwd),
        reconnectIfActive: true,
      );
    }

    Future<void> copyLanShareUri() async {
      final addrs = await InboundsHelper.detectLocalLanIps();
      final ip = addrs.isNotEmpty ? addrs.first.ip : '127.0.0.1';
      final uri = InboundsHelper.buildHttpProxyUrl(
        host: ip,
        port: settings.lanSharingPort,
        password: settings.effectiveProxyPassword,
      );
      await Clipboard.setData(ClipboardData(text: uri));
      if (!context.mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            '${str.quickLanDetailsCopied}: $ip:${settings.lanSharingPort}',
          ),
          behavior: SnackBarBehavior.floating,
          duration: const Duration(seconds: 2),
        ),
      );
    }

    Future<void> onModePicked(ConnectionMode mode) async {
      if ((settings.killSwitch || settings.routingMode == RoutingMode.global) &&
          mode != ConnectionMode.tun) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(settings.killSwitch ? str.quickKillSwitchLocksVpn : str.allTrafficNeedsTun),
            behavior: SnackBarBehavior.floating,
            duration: const Duration(seconds: 3),
          ),
        );
        return;
      }
      if (mode == settings.connectionMode) return;
      await ctrl.updateSettings(
        settings.copyWith(connectionMode: mode),
        reconnectIfActive: true,
      );
    }

    Future<void> handleChainSelection({
      required bool isExit,
      required ChainHopMode mode,
      String? profileId,
    }) async {
      final err = isExit
          ? await ctrl.setChainExit(mode, profileId: profileId)
          : await ctrl.setChainEntry(mode, profileId: profileId);
      if (err != null && context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(err),
            behavior: SnackBarBehavior.floating,
            duration: const Duration(seconds: 4),
          ),
        );
      }
    }

    final maxSheetHeight = MediaQuery.of(context).size.height * 0.86;
    return Align(
      alignment: Alignment.bottomCenter,
      heightFactor: 1.0,
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: 552, maxHeight: maxSheetHeight),
        child: Container(
          margin: const EdgeInsets.symmetric(horizontal: 16),
          decoration: BoxDecoration(
            color: p.surface,
            borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
            border: Border.all(color: p.border),
          ),
          child: ClipRRect(
            borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  // 1. Top 3-way mode selector (Proxy / System proxy / Tunnel)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(20, 20, 20, 16),
                    child: _QuickModeSegmentedPill(
                      selected: effectiveMode,
                      proxyLabel: str.quickModeProxy,
                      systemProxyLabel: str.quickModeSystemProxy,
                      vpnLabel: str.quickModeVpn,
                      onChanged: onModePicked,
                    ),
                  ),

                  Divider(color: p.border, height: 1, thickness: 1),

                  // 2. Share connection toggle (real LAN sharing on 0.0.0.0:12338 + auth)
                  _QuickSheetInteractiveRow(
                    onTap: () => toggleLanSharing(!settings.lanSharingEnabled),
                    child: Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Text(
                                str.quickShareConnectionTitle,
                                style: TextStyle(
                                  fontSize: 15,
                                  fontWeight: FontWeight.w400,
                                  color: p.fg,
                                ),
                              ),
                              if (settings.lanSharingEnabled) ...[
                                const SizedBox(height: 4),
                                Text(
                                  lanBlockedByKs
                                      ? str.inbLanSharingKillSwitchWarn
                                      : str.quickShareConnectionActiveSub(
                                          settings.lanSharingPort,
                                        ),
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: lanBlockedByKs
                                        ? p.statusAmber
                                        : p.fgMuted,
                                  ),
                                ),
                              ],
                            ],
                          ),
                        ),
                        if (settings.lanSharingEnabled && !lanBlockedByKs) ...[
                          const SizedBox(width: 8),
                          TrosIconButton(
                            icon: Icons.copy_rounded,
                            tooltip: str.copyAction,
                            size: 16,
                            boxSize: 30,
                            onPressed: copyLanShareUri,
                          ),
                        ],
                        const SizedBox(width: 8),
                        MonoSwitch(
                          value: settings.lanSharingEnabled,
                          onChanged: toggleLanSharing,
                        ),
                      ],
                    ),
                  ),

                  // Optional Kill Switch toggle (only when enabled or pinned in Kill switch settings)
                  if (settings.killSwitchShowInQuickSettings ||
                      settings.killSwitch) ...[
                    Divider(color: p.border, height: 1, thickness: 1),
                    _QuickSheetInteractiveRow(
                      onTap: () => toggleKillSwitch(!settings.killSwitch),
                      child: Row(
                        children: [
                          Icon(
                            Icons.gpp_good_rounded,
                            size: 21,
                            color: settings.killSwitch
                                ? p.fg
                                : Color.lerp(p.fgMuted, p.fg, 0.35),
                          ),
                          const SizedBox(width: 16),
                          Expanded(
                            child: Text(
                              str.secKillSwitch,
                              style: TextStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w400,
                                color: p.fg,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          MonoSwitch(
                            value: settings.killSwitch,
                            onChanged: toggleKillSwitch,
                          ),
                        ],
                      ),
                    ),
                  ],

                  Divider(color: p.border, height: 1, thickness: 1),

                  // 3. Exit node
                  _QuickChainDropdownRow(
                    leading: Icon(
                      Icons.shield_rounded,
                      size: 21,
                      color: settings.chainExitMode != ChainHopMode.disabled
                          ? p.fg
                          : Color.lerp(p.fgMuted, p.fg, 0.38),
                    ),
                    title: str.quickExtraSecurityTitle,
                    subtitle: str.quickExtraSecuritySub,
                    valueLabel: hopDisplayLabel(
                      settings.chainExitMode,
                      settings.chainExitProfileId,
                    ),
                    isActive: settings.chainExitMode != ChainHopMode.disabled,
                    loading:
                        isRegisteringWarp &&
                        settings.chainExitMode == ChainHopMode.warp,
                    currentMode: settings.chainExitMode,
                    currentProfileId: settings.chainExitProfileId,
                    eligibleProfiles: eligibleExit,
                    str: str,
                    onSelect: (mode, profileId) => handleChainSelection(
                      isExit: true,
                      mode: mode,
                      profileId: profileId,
                    ),
                  ),

                  Divider(color: p.border, height: 1, thickness: 1),

                  // 4. Entry node
                  _QuickChainDropdownRow(
                    leading: _BypassFilterIcon(
                      size: 21,
                      color: settings.chainEntryMode != ChainHopMode.disabled
                          ? p.fg
                          : Color.lerp(p.fgMuted, p.fg, 0.38)!,
                    ),
                    title: str.quickBypassProxyTitle,
                    subtitle: str.quickBypassProxySub,
                    valueLabel: hopDisplayLabel(
                      settings.chainEntryMode,
                      settings.chainEntryProfileId,
                    ),
                    isActive: settings.chainEntryMode != ChainHopMode.disabled,
                    loading:
                        isRegisteringWarp &&
                        settings.chainEntryMode == ChainHopMode.warp,
                    currentMode: settings.chainEntryMode,
                    currentProfileId: settings.chainEntryProfileId,
                    eligibleProfiles: eligibleEntry,
                    str: str,
                    onSelect: (mode, profileId) => handleChainSelection(
                      isExit: false,
                      mode: mode,
                      profileId: profileId,
                    ),
                  ),

                  const SizedBox(height: 8),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _QuickModeSegmentedPill extends StatelessWidget {
  const _QuickModeSegmentedPill({
    required this.selected,
    required this.proxyLabel,
    required this.systemProxyLabel,
    required this.vpnLabel,
    required this.onChanged,
  });

  final ConnectionMode selected;
  final String proxyLabel;
  final String systemProxyLabel;
  final String vpnLabel;
  final ValueChanged<ConnectionMode> onChanged;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Container(
      height: 56,
      decoration: BoxDecoration(
        color: p.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: p.border, width: 1.0),
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(11),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Expanded(
              child: _QuickModeSegment(
                label: proxyLabel,
                selected: selected == ConnectionMode.manual,
                onTap: () => onChanged(ConnectionMode.manual),
              ),
            ),
            Container(width: 1, color: p.border),
            Expanded(
              child: _QuickModeSegment(
                label: systemProxyLabel,
                selected: selected == ConnectionMode.systemProxy,
                onTap: () => onChanged(ConnectionMode.systemProxy),
              ),
            ),
            Container(width: 1, color: p.border),
            Expanded(
              child: _QuickModeSegment(
                label: vpnLabel,
                selected: selected == ConnectionMode.tun,
                onTap: () => onChanged(ConnectionMode.tun),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _QuickModeSegment extends StatelessWidget {
  const _QuickModeSegment({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: onTap,
      builder: (context, hover) => AnimatedContainer(
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        color: selected
            ? p.inverseBg
            : hover
            ? p.surfaceHover
            : p.surface,
        alignment: Alignment.center,
        padding: const EdgeInsets.symmetric(horizontal: 8),
        child: Text(
          label,
          textAlign: TextAlign.center,
          maxLines: 2,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 14,
            height: 1.18,
            fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
            color: selected ? p.inverseFg : p.fg,
          ),
        ),
      ),
    );
  }
}

class _QuickSheetInteractiveRow extends StatelessWidget {
  const _QuickSheetInteractiveRow({required this.onTap, required this.child});

  final VoidCallback onTap;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: onTap,
      builder: (context, hover) => AnimatedContainer(
        duration: TrosL10nScope.motionDuration(context, 120),
        color: hover ? p.surfaceHover : p.surface,
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
        child: child,
      ),
    );
  }
}

/// Selects an entry or exit node for the active route.
/// opening an anchored popup menu with Off, Cloudflare WARP, and all loop-safe profiles.
class _QuickChainDropdownRow extends StatefulWidget {
  const _QuickChainDropdownRow({
    required this.leading,
    required this.title,
    required this.subtitle,
    required this.valueLabel,
    required this.isActive,
    required this.loading,
    required this.currentMode,
    required this.currentProfileId,
    required this.eligibleProfiles,
    required this.str,
    required this.onSelect,
  });

  final Widget leading;
  final String title;
  final String subtitle;
  final String valueLabel;
  final bool isActive;
  final bool loading;
  final ChainHopMode currentMode;
  final String? currentProfileId;
  final List<ServerProfile> eligibleProfiles;
  final TrosStrings str;
  final Future<void> Function(ChainHopMode mode, String? profileId) onSelect;

  @override
  State<_QuickChainDropdownRow> createState() => _QuickChainDropdownRowState();
}

class _QuickChainDropdownRowState extends State<_QuickChainDropdownRow> {
  final _menuKey = GlobalKey<PopupMenuButtonState<(ChainHopMode, String?)>>();

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = widget.str;

    return TrosAction(
      onTap: () => _menuKey.currentState?.showButtonMenu(),
      builder: (context, hover) => AnimatedContainer(
        duration: TrosL10nScope.motionDuration(context, 120),
        color: hover ? p.surfaceHover : p.surface,
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
        child: Row(
          children: [
            widget.leading,
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    widget.title,
                    style: TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w400,
                      color: p.fg,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    widget.subtitle,
                    style: TextStyle(fontSize: 12, color: p.fgMuted),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 8),
            PopupMenuButton<(ChainHopMode, String?)>(
              key: _menuKey,
              tooltip: widget.title,
              color: p.surfaceElevated,
              onSelected: (choice) => widget.onSelect(choice.$1, choice.$2),
              itemBuilder: (ctx) {
                final items = <PopupMenuEntry<(ChainHopMode, String?)>>[
                  _buildMenuItem(
                    p: p,
                    value: (ChainHopMode.disabled, null),
                    label: str.quickDisabledValue,
                    selected: widget.currentMode == ChainHopMode.disabled,
                  ),
                  _buildMenuItem(
                    p: p,
                    value: (ChainHopMode.warp, null),
                    label: 'Cloudflare WARP',
                    selected: widget.currentMode == ChainHopMode.warp,
                  ),
                ];
                if (widget.eligibleProfiles.isNotEmpty) {
                  items.add(const PopupMenuDivider());
                  for (final prof in widget.eligibleProfiles) {
                    items.add(
                      _buildMenuItem(
                        p: p,
                        value: (ChainHopMode.profile, prof.id),
                        label: prof.name,
                        subtitle: prof.techSummary,
                        selected:
                            widget.currentMode == ChainHopMode.profile &&
                            widget.currentProfileId == prof.id,
                      ),
                    );
                  }
                }
                return items;
              },
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (widget.loading) ...[
                    SizedBox(
                      width: 12,
                      height: 12,
                      child: CircularProgressIndicator(
                        strokeWidth: 1.8,
                        color: p.fgMuted,
                      ),
                    ),
                    const SizedBox(width: 8),
                  ],
                  ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 118),
                    child: Text(
                      widget.valueLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w500,
                        color: widget.isActive
                            ? p.fg
                            : Color.lerp(p.fgMuted, p.fg, 0.72),
                      ),
                    ),
                  ),
                  const SizedBox(width: 4),
                  Icon(
                    Icons.arrow_drop_down_rounded,
                    size: 20,
                    color: widget.isActive
                        ? p.fg
                        : Color.lerp(p.fgMuted, p.fg, 0.55),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  PopupMenuItem<(ChainHopMode, String?)> _buildMenuItem({
    required TrosPalette p,
    required (ChainHopMode, String?) value,
    required String label,
    String? subtitle,
    required bool selected,
  }) {
    return PopupMenuItem<(ChainHopMode, String?)>(
      value: value,
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: selected ? FontWeight.w600 : FontWeight.w400,
                    color: p.fg,
                  ),
                ),
                if (subtitle != null && subtitle.isNotEmpty)
                  Text(
                    subtitle,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 11, color: p.fgMuted),
                  ),
              ],
            ),
          ),
          if (selected) ...[
            const SizedBox(width: 8),
            Icon(Icons.check_rounded, size: 16, color: p.fg),
          ],
        ],
      ),
    );
  }
}

/// Entry node icon used in quick settings.
/// Three dots on the left lead to two right-angle paths.
class _BypassFilterIcon extends StatelessWidget {
  const _BypassFilterIcon({required this.size, required this.color});

  final double size;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return CustomPaint(
      size: Size.square(size),
      painter: _BypassFilterIconPainter(color: color),
    );
  }
}

class _BypassFilterIconPainter extends CustomPainter {
  const _BypassFilterIconPainter({required this.color});

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final s = size.width;
    final stroke = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = s * 0.095
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round
      ..isAntiAlias = true;

    final dot = Paint()
      ..color = color
      ..style = PaintingStyle.fill
      ..isAntiAlias = true;

    // Three horizontal dots on the left (`...`)
    final cy = s * 0.50;
    final r = s * 0.062;
    canvas.drawCircle(Offset(s * 0.14, cy), r, dot);
    canvas.drawCircle(Offset(s * 0.30, cy), r, dot);
    canvas.drawCircle(Offset(s * 0.46, cy), r, dot);

    // Upper right-angle bracket: vertical stem down from top, then right
    final upper = Path()
      ..moveTo(s * 0.62, s * 0.14)
      ..lineTo(s * 0.62, s * 0.38)
      ..lineTo(s * 0.86, s * 0.38);
    canvas.drawPath(upper, stroke);

    // Lower right-angle bracket: right from stem, then down to bottom
    final lower = Path()
      ..moveTo(s * 0.86, s * 0.62)
      ..lineTo(s * 0.62, s * 0.62)
      ..lineTo(s * 0.62, s * 0.86);
    canvas.drawPath(lower, stroke);
  }

  @override
  bool shouldRepaint(covariant _BypassFilterIconPainter oldDelegate) =>
      oldDelegate.color != color;
}

/// Connection details opened from the mode and session-time row.
class _ConnectionInspectorDialog extends ConsumerWidget {
  const _ConnectionInspectorDialog({required this.onOpenConfig});

  final ValueChanged<ServerProfile> onOpenConfig;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final ctrl = ref.read(trosProvider.notifier);
    ref.watch(connectionDetailsProvider);
    final (settings, selectedProfile, runtime, externalIp, isCheckingIp) = ref
        .watch(
          trosProvider.select(
            (s) => (
              s.settings,
              s.selectedProfile,
              s.runtime,
              s.externalIp,
              s.isCheckingIp,
            ),
          ),
        );

    final appState = ref.read(trosProvider);
    final activeCore =
        runtime.activeCore ??
        (selectedProfile != null
            ? appState.resolveCoreFor(selectedProfile).primaryCore
            : VpnCoreType.auto);
    final effectiveMode =
        (runtime.phase != VpnPhase.disconnected && runtime.activeMode != null)
        ? runtime.activeMode!
        : settings.effectiveForCore.connectionMode;
    final portLabel =
        (effectiveMode == ConnectionMode.tun &&
            (activeCore == VpnCoreType.amneziaWg ||
                !settings.effectiveForCore.isLocalProxyActive))
        ? '— (${str.isEn ? 'closed in TUN mode' : 'закрыт в режиме TUN'})'
        : '${settings.mixedPort}';

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      str.connectionStatusTitle,
                      style: Theme.of(context).textTheme.titleMedium
                          ?.copyWith(fontSize: 16),
                    ),
                  ),
                  TrosIconButton(
                    icon: Icons.close_rounded,
                    size: 18,
                    boxSize: 32,
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              _InfoRow(
                label: str.labelStatus,
                value: str.phaseLabel(runtime.phase),
              ),
              _InfoRow(
                label: str.labelMode,
                value: str.connectionModeLabel(effectiveMode),
              ),
              _InfoRow(label: str.labelCore, value: str.coreName(activeCore)),
              if (runtime.phase.isActive && activeCore == VpnCoreType.xray &&
                  effectiveMode == ConnectionMode.tun)
                _InfoRow(label: 'TUN', value: runtime.nativeXrayTun
                    ? 'Xray Native' : 'sing-box → Xray'),
              _InfoRow(label: 'DNS', value: str.dnsModeLabel(
                  runtime.activeDnsMode ?? settings.effectiveForCore.dnsMode)),
              if (runtime.activeRoutingMode != null)
                _InfoRow(label: str.routingModeTitle, value: str.routingModeLabel(runtime.activeRoutingMode!)),
              _InfoRow(label: str.labelPort, value: portLabel),
              _InfoRow(
                label: str.labelConnections,
                value: runtime.supportsLiveConnections ? '${runtime.activeConnections.length}' : '—',
              ),
              if (runtime.activePid != null)
                _InfoRow(label: 'PID', value: '${runtime.activePid}'),
              const SizedBox(height: 12),
              Divider(color: p.border, height: 1),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          str.externalIp,
                          style: TextStyle(fontSize: 12, color: p.fgMuted),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          externalIp == null
                              ? str.externalIpNotChecked
                              : '${externalIp.ip}${externalIp.locationLabel.isNotEmpty ? ' · ${externalIp.locationLabel}' : ''}',
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w500,
                            color: p.fg,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: str.check,
                    icon: Icons.public_rounded,
                    compact: true,
                    loading: isCheckingIp,
                    onPressed: () => ctrl.checkExternalIp(),
                  ),
                ],
              ),
              if (selectedProfile != null) ...[
                const SizedBox(height: 16),
                SizedBox(
                  width: double.infinity,
                  child: MonoButton(
                    label: str.viewNodeConfig,
                    icon: Icons.data_object_rounded,
                    onPressed: () {
                      Navigator.of(context).pop();
                      onOpenConfig(selectedProfile);
                    },
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: [
          Text(label, style: TextStyle(fontSize: 13, color: p.fgMuted)),
          const Spacer(),
          Text(
            value,
            style: TextStyle(
              fontSize: 13,
              fontWeight: FontWeight.w500,
              color: p.fg,
            ),
          ),
        ],
      ),
    );
  }
}

/// Isolated 1-second session timer widget that ONLY ticks when connected & visible.
class _SessionElapsedText extends StatefulWidget {
  const _SessionElapsedText({required this.connectedAt, required this.active});

  final DateTime connectedAt;
  final bool active;

  @override
  State<_SessionElapsedText> createState() => _SessionElapsedTextState();
}

class _SessionElapsedTextState extends State<_SessionElapsedText> {
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _syncTimer();
  }

  @override
  void didUpdateWidget(covariant _SessionElapsedText oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active ||
        oldWidget.connectedAt != widget.connectedAt) {
      _syncTimer();
    }
  }

  void _syncTimer() {
    _timer?.cancel();
    _timer = null;
    if (widget.active) {
      _timer = Timer.periodic(const Duration(seconds: 1), (_) {
        if (mounted) setState(() {});
      });
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final elapsed = DateTime.now().difference(widget.connectedAt);
    return Text(
      '· ${formatDuration(elapsed)}',
      style: TextStyle(
        fontSize: 14,
        fontWeight: FontWeight.w400,
        color: context.mono.fgMuted,
        fontFeatures: const [FontFeature.tabularFigures()],
      ),
    );
  }
}
