import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../app/l10n.dart';
import '../../domain/models/connection_state.dart';
import '../theme/tros_theme.dart';
import 'rope.dart';

export 'rope.dart' show TrosPowerButton;

/// Both hit targets share one gesture owner, including the Kill Switch hold.
/// Only the labeled command is in the tab order.
class ConnectionControl extends StatefulWidget {
  const ConnectionControl({
    super.key,
    required this.phase,
    required this.animate,
    required this.hasProfile,
    this.setupRequired = false,
    required this.requireHoldToStop,
    required this.onShortTapBlocked,
    required this.onTap,
    this.holdLabel,
    this.holdHint,
    this.holdIcon,
    this.onDyeComplete,
    required this.builder,
  });

  final VpnPhase phase;
  final bool animate;
  final bool hasProfile;
  final bool setupRequired;
  final bool requireHoldToStop;
  final VoidCallback onShortTapBlocked;
  final VoidCallback onTap;
  final String? holdLabel;
  final String? holdHint;
  final IconData? holdIcon;
  final VoidCallback? onDyeComplete;
  final Widget Function(Widget action, Widget knot) builder;

  @override
  State<ConnectionControl> createState() => _ConnectionControlState();
}

class _ConnectionControlState extends State<ConnectionControl>
    with SingleTickerProviderStateMixin, WidgetsBindingObserver {
  static const _holdDuration = Duration(milliseconds: 1500);
  late final AnimationController _hold;
  Timer? _holdDeadline;
  Object? _owner;
  Offset _origin = Offset.zero;
  bool _hover = false;
  bool _focus = false;
  bool _keyboard = false;
  // A visible window can receive input before its animation state catches up.
  bool get _enabled => !widget.phase.isBusy || widget.phase == VpnPhase.recovering;
  bool get _locked => widget.phase.isActive && widget.requireHoldToStop;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    // The timer owns the safety threshold independently of frame rate,
    // accessibility animation speed and the next vsync.
    _hold = AnimationController(
      vsync: this,
      duration: _holdDuration,
      animationBehavior: AnimationBehavior.preserve,
    );
  }

  @override
  void didUpdateWidget(ConnectionControl oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.phase != oldWidget.phase ||
        widget.requireHoldToStop != oldWidget.requireHoldToStop ||
        (oldWidget.animate && !widget.animate) ||
        !_enabled) {
      _owner = null;
      _holdDeadline?.cancel();
      _hold.reset();
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) _end(_owner, cancel: true);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _holdDeadline?.cancel();
    _hold.dispose();
    super.dispose();
  }

  void _start(Object id) {
    if (!_enabled || _owner != null) return;
    setState(() {
      _owner = id;
      _keyboard = id is LogicalKeyboardKey;
    });
    if (_locked) {
      _hold.forward(from: 0);
      _holdDeadline = Timer(_holdDuration, () {
        if (!_enabled || !_locked || _owner != id) return;
        setState(() => _owner = null);
        _hold.reset();
        widget.onTap();
      });
    }
  }

  void _end(Object? id, {bool cancel = false}) {
    if (id == null || id != _owner) return;
    setState(() => _owner = null);
    if (_locked) {
      _holdDeadline?.cancel();
      _hold.animateBack(
        0,
        duration: _keyboard || TrosL10nScope.reduceAnimationsOf(context)
            ? Duration.zero
            : const Duration(milliseconds: 160),
        curve: TrosTheme.ease,
      );
      if (!cancel) widget.onShortTapBlocked();
    } else if (!cancel && _enabled) {
      widget.onTap();
    }
  }

  KeyEventResult _key(FocusNode node, KeyEvent e) {
    final key = e.logicalKey;
    if (key == LogicalKeyboardKey.escape && _owner != null) {
      _end(_owner, cancel: true);
      return KeyEventResult.handled;
    }
    if (key != LogicalKeyboardKey.enter &&
        key != LogicalKeyboardKey.space &&
        key != LogicalKeyboardKey.numpadEnter) {
      return KeyEventResult.ignored;
    }
    if (e is KeyDownEvent) _start(key);
    if (e is KeyUpEvent) _end(key);
    return KeyEventResult.handled;
  }

  Widget _target(Widget child) {
    return MouseRegion(
      cursor: _enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
      onEnter: (e) {
        if (e.kind == PointerDeviceKind.mouse) {
          setState(() {
            _hover = true;
            if (_owner == null) _keyboard = false;
          });
        }
      },
      onExit: (e) {
        if (_hover) setState(() => _hover = false);
        _end(e.pointer, cancel: true);
      },
      child: Builder(
        builder: (target) => Listener(
          behavior: HitTestBehavior.opaque,
          onPointerDown: (e) {
            if (e.buttons == kPrimaryButton && _owner == null) {
              _origin = e.position;
              _start(e.pointer);
            }
          },
          onPointerMove: (e) {
            if (e.pointer != _owner) return;
            final box = target.findRenderObject()! as RenderBox;
            if (!(Offset.zero & box.size).contains(e.localPosition) ||
                e.kind == PointerDeviceKind.touch &&
                    (e.position - _origin).distance > kTouchSlop) {
              _end(e.pointer, cancel: true);
            }
          },
          onPointerCancel: (e) => _end(e.pointer, cancel: true),
          onPointerUp: (e) => _end(e.pointer),
          child: child,
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final busy = !_enabled;
    final active = widget.phase.isActive;
    final label = switch (widget.phase) {
      VpnPhase.preparing => str.isEn ? 'Preparing' : 'Подготовка',
      VpnPhase.connecting => str.isEn ? 'Connecting' : 'Соединяем',
      VpnPhase.recovering => str.isEn ? 'Cancel' : 'Отменить',
      VpnPhase.switching => str.isEn ? 'Switching' : 'Смена узла',
      VpnPhase.disconnecting => str.isEn ? 'Disconnecting' : 'Остановка',
      VpnPhase.connected =>
        _locked ? (widget.holdLabel ?? str.holdToStopAction) : str.disconnectAction,
      _ when widget.setupRequired => str.isEn ? 'Set up' : 'Настроить',
      _ when !widget.hasProfile => str.addProfile,
      VpnPhase.error => str.retryAction,
      VpnPhase.disconnected => str.connectAction,
    };
    final reduced =
        TrosL10nScope.reduceAnimationsOf(context) || !widget.animate;
    final highlight = _hover && _enabled;
    final down = _owner != null;
    final feedback = _keyboard || reduced
        ? Duration.zero
        : const Duration(milliseconds: 120);
    final fg = busy ? p.fgMuted : p.inverseFg;
    final bg = busy
        ? p.surfaceElevated
        : Color.lerp(
            p.inverseBg,
            p.bg,
            down
                ? 0.18
                : highlight
                ? 0.1
                : 0,
          )!;
    final command = Semantics(
      button: true,
      enabled: _enabled,
      label: label,
      hint: _locked ? (widget.holdHint ?? str.ksHoldHint) : null,
      onTap: !_enabled
          ? null
          : _locked
          ? widget.onShortTapBlocked
          : widget.onTap,
      child: Focus(
        canRequestFocus: _enabled,
        onKeyEvent: _key,
        onFocusChange: (value) {
          if (!value && _owner is LogicalKeyboardKey) {
            _end(_owner, cancel: true);
          }
          setState(() => _focus = value);
        },
        child: ExcludeSemantics(
          child: _target(
            AnimatedScale(
              duration: feedback,
              scale: down && !_keyboard && !reduced ? 0.97 : 1,
              curve: TrosTheme.ease,
              child: AnimatedContainer(
                duration: feedback,
                curve: TrosTheme.ease,
                clipBehavior: Clip.antiAlias,
                decoration: BoxDecoration(
                  color: bg,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(
                    width: 2,
                    color: _focus ? p.accentFg : Colors.transparent,
                  ),
                ),
                constraints: const BoxConstraints(minHeight: 44, minWidth: 152),
                child: Stack(
                  alignment: Alignment.center,
                  children: [
                    if (_locked)
                      Positioned.fill(
                        child: AnimatedBuilder(
                          animation: _hold,
                          child: ColoredBox(
                            color: p.accent.withValues(alpha: .44),
                          ),
                          builder: (context, child) => Transform.scale(
                            alignment: Alignment.centerLeft,
                            scaleX: _hold.value,
                            scaleY: 1,
                            child: child,
                          ),
                        ),
                      ),
                    Padding(
                      padding: EdgeInsets.symmetric(
                        horizontal: busy ? 8 : 16,
                        vertical: 12,
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          if (busy && !reduced)
                            SizedBox.square(
                              dimension: 16,
                              child: CircularProgressIndicator(
                                color: fg,
                                strokeWidth: 1.6,
                              ),
                            )
                          else
                            Icon(
                              busy
                                  ? Icons.hourglass_empty_rounded
                                  : widget.setupRequired && !active
                                  ? Icons.tune_rounded
                                  : !widget.hasProfile && !active
                                  ? Icons.add
                                  : _locked && widget.holdIcon != null
                                  ? widget.holdIcon
                                  : Icons.power_settings_new_rounded,
                              size: 18,
                              color: fg,
                            ),
                          const SizedBox(width: 8),
                          Flexible(
                            child: Text(
                              label,
                              style: TextStyle(
                                fontSize: 14,
                                fontWeight: FontWeight.w500,
                                color: fg,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
    final knot = Tooltip(
      message: _locked ? (widget.holdHint ?? str.ksHoldHint) : label,
      // Hover still shows the hint. A held press belongs to the command.
      triggerMode: TooltipTriggerMode.manual,
      ignorePointer: true,
      excludeFromSemantics: true,
      child: _target(
        TrosPowerButton(
          phase: widget.phase,
          visible: widget.animate,
          reduce: reduced,
          onDyeComplete: widget.onDyeComplete,
        ),
      ),
    );
    return widget.builder(command, knot);
  }
}
