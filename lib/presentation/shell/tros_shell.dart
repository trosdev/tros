import 'dart:async';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart';

import '../../app/app_updates.dart';
import '../../app/l10n.dart';
import '../../app/providers.dart';
import '../../app/windows_setup.dart';
import '../features/about/about_screen.dart';
import '../features/dashboard/dashboard_screen.dart';
import '../features/logs/logs_screen.dart';
import '../features/profiles/profiles_screen.dart';
import '../features/settings/settings_screen.dart';
import '../features/setup/windows_setup_screen.dart';
import '../theme/tros_theme.dart';
import '../widgets/mono_components.dart';

const _icons = [
  Icons.power_settings_new_rounded,
  Icons.view_list_outlined,
  Icons.tune_rounded,
  Icons.article_outlined,
  Icons.info_outline_rounded,
];

class TrosShell extends ConsumerStatefulWidget {
  const TrosShell({super.key});

  @override
  ConsumerState<TrosShell> createState() => _TrosShellState();
}

class _TrosShellState extends ConsumerState<TrosShell> {
  int _index = 0;
  bool _openEngine = false;
  bool _traffic = true;
  Completer<void>? _starting;

  void _finishDye() {
    final frame = _starting;
    if (frame != null && !frame.isCompleted) frame.complete();
  }

  // Keep the accepted click alive if the user switches tabs during the dye.
  Future<void> _startConnection(String profileId) async {
    if (_starting != null) return;
    final frame = Completer<void>();
    setState(() => _starting = frame);
    try {
      // On Windows, profile validation can stall the UI thread. Wait for the
      // finished frame, with a bound in case the window stops getting vsync.
      await frame.future.timeout(
        const Duration(milliseconds: 520),
        onTimeout: () {},
      );
      if (!mounted) return;
      final current = ref.read(trosProvider);
      if (current.runtime.phase.isBusy ||
          current.runtime.phase.isActive ||
          current.selectedProfile?.id != profileId) {
        return;
      }
      await ref.read(trosProvider.notifier).toggleConnection();
    } finally {
      if (mounted) setState(() => _starting = null);
    }
  }

  @override
  void dispose() {
    _finishDye();
    super.dispose();
  }

  void _selectTab(int nextIndex, {bool engine = false}) {
    if (nextIndex == _index) return;
    _finishDye();
    setState(() {
      _index = nextIndex;
      _openEngine = engine;
    });
  }

  Widget _body() => switch (_index) {
    0 => DashboardScreen(
      onOpenProfiles: () => _selectTab(1),
      onOpenSettings: () => _selectTab(2, engine: true),
      onStartConnection: _startConnection,
      startingConnection: _starting != null,
      onDyeComplete: _starting?.isCompleted == false ? _finishDye : null,
    ),
    1 => const ProfilesScreen(),
    2 => SettingsScreen(openEngine: _openEngine),
    3 => const LogsScreen(),
    _ => AboutScreen(onOpenEngineSettings: () => _selectTab(2, engine: true)),
  };

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final setup = Platform.isWindows && ref.watch(trosProvider.select(
      (s) => !s.initialized || s.setupGate == SetupGate.choose,
    ));
    ref.listen(trosProvider.select((s) => s.setupGate), (old, next) {
      if (old == SetupGate.choose) _selectTab(0);
    });
    final updateAvailable = Platform.isWindows &&
        ref.watch(appUpdatesProvider.select((s) => s.showBadge));
    final desktop = Platform.isWindows || Platform.isLinux || Platform.isMacOS;
    final labels = [
      str.navHome,
      str.navProfiles,
      str.navSettings,
      str.navLogs,
      str.navAbout,
    ];
    return LayoutBuilder(
      builder: (context, c) {
        final compact =
            c.maxWidth < 740 || MediaQuery.textScalerOf(context).scale(14) > 18;
        final edge = TrosTheme.edge(c.maxWidth);
        final full = c.maxWidth >= 940;
        final nav = Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: List.generate(labels.length, (i) {
            final selected = i == _index;
            final item = Semantics(
              selected: selected,
              child: TrosAction(
                onTap: () => _selectTab(i),
                builder: (context, hover) => Container(
                  padding: EdgeInsets.symmetric(horizontal: full ? 12 : 8),
                  alignment: Alignment.center,
                  height: compact ? 52 : 36,
                  child: compact
                      ? Icon(
                          _icons[i],
                          color: selected ? p.accentFg : p.fgMuted,
                          size: 20,
                        )
                      : CustomPaint(
                          foregroundPainter: selected ? _BrushStroke(p.accent) : null,
                          child: Padding(
                            padding: const EdgeInsets.symmetric(vertical: 8),
                            child: Text(
                              labels[i],
                              maxLines: 1,
                              style: TextStyle(
                                fontSize: full ? 14 : 13,
                                fontWeight: FontWeight.w500,
                                color: hover
                                    ? p.accentFg
                                    : selected
                                    ? p.fg
                                    : p.fgMuted,
                                height: 1.4,
                              ),
                            ),
                          ),
                        ),
                ),
              ),
            );
            final tab = i == labels.length - 1 && updateAvailable
                ? Stack(
                    alignment: Alignment.center,
                    children: [
                      item,
                      Positioned(
                        right: compact ? null : 1,
                        top: compact ? 9 : 6,
                        child: IgnorePointer(
                          child: DecoratedBox(
                            decoration: BoxDecoration(color: p.accent, shape: BoxShape.circle),
                            child: const SizedBox.square(dimension: 6),
                          ),
                        ),
                      ),
                    ],
                  )
                : item;
            return compact
                ? Expanded(
                    child: Tooltip(message: labels[i], child: tab),
                  )
                : tab;
          }),
        );
        return Scaffold(
          backgroundColor: p.bg,
          body: SafeArea(
            child: Column(
              children: [
                if (desktop || !compact)
                  SizedBox(
                    height: full ? 68 : 60,
                    child: Stack(
                      children: [
                        if (desktop)
                          Positioned.fill(
                            child: DragToMoveArea(
                              child: const SizedBox.expand(),
                            ),
                          ),
                        Row(
                          children: [
                            SizedBox(width: edge),
                            if (setup)
                              const TrosWordmark()
                            else
                              TrosAction(
                                onTap: () => _selectTab(0),
                                builder: (_, _) => const TrosWordmark(),
                              ),
                            if (!setup && !compact)
                              Expanded(
                                child: Center(
                                  child: FittedBox(
                                    fit: BoxFit.scaleDown,
                                    child: nav,
                                  ),
                                ),
                              )
                            else
                              const Spacer(),
                            if (desktop) ...[
                              SizedBox(width: full ? 16 + (edge - 56) : 4),
                              const _CaptionButtons(),
                            ] else
                              SizedBox(width: edge),
                          ],
                        ),
                      ],
                    ),
                  ),
                if (!setup && _index != 0) Divider(color: p.border),
                Expanded(child: setup ? const WindowsSetupScreen() : _body()),
                if (!setup && c.maxWidth >= 740)
                  _StatusBar(
                    expanded: _traffic,
                    onToggle: () => setState(() => _traffic = !_traffic),
                  ),
              ],
            ),
          ),
          bottomNavigationBar: !setup && compact ? SafeArea(child: nav) : null,
        );
      },
    );
  }
}

// A single tapered mark. The two dry edges stay fine at any label width.
class _BrushStroke extends CustomPainter {
  const _BrushStroke(this.color);
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final paint = Paint()..color = color;
    canvas.save();
    canvas.translate(0, size.height - 2);
    final stroke = Path()
      ..moveTo(-1, .2)
      ..cubicTo(w * .21, -2.4, w * .62, -3.4, w + 1, -2.3)
      ..lineTo(w * .84, -1.3)
      ..lineTo(w + 2, -.5)
      ..quadraticBezierTo(w * .56, -.6, w * .14, 2.2)
      ..lineTo(w * .23, 1)
      ..lineTo(0, 2.3)
      ..close()
      ..moveTo(w * .32, 2.4)
      ..quadraticBezierTo(w * .74, -.1, w, .7)
      ..quadraticBezierTo(w * .67, 1.3, w * .32, 2.4)
      ..moveTo(0, -1)
      ..quadraticBezierTo(w * .12, -3, w * .59, -3.5)
      ..quadraticBezierTo(w * .18, -2.6, 0, -1);
    canvas.drawPath(stroke, paint);
    canvas.restore();
  }

  @override
  bool shouldRepaint(_BrushStroke oldDelegate) => oldDelegate.color != color;
}

class _CaptionButtons extends StatelessWidget {
  const _CaptionButtons();

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      _WindowCaptionButton(
        icon: Icons.remove_rounded,
        iconSize: 17,
        onTap: () => WindowManager.instance.getCurrent()?.minimize(),
      ),
      MaximizeButtonArea(
        child: _WindowCaptionButton(
          icon: Icons.crop_square_rounded,
          iconSize: 14.5,
          onTap: () {
            final w = WindowManager.instance.getCurrent();
            if (w == null) return;
            if (w.isMaximized) {
              w.unmaximize();
            } else {
              w.maximize();
            }
          },
        ),
      ),
      _WindowCaptionButton(
        icon: Icons.close_rounded,
        iconSize: 17,
        isClose: true,
        onTap: () => WindowManager.instance.getCurrent()?.close(),
      ),
    ],
  );
}

class _WindowCaptionButton extends StatefulWidget {
  const _WindowCaptionButton({
    required this.icon,
    required this.onTap,
    this.iconSize = 17,
    this.isClose = false,
  });

  final IconData icon;
  final VoidCallback onTap;
  final double iconSize;
  final bool isClose;

  @override
  State<_WindowCaptionButton> createState() => _WindowCaptionButtonState();
}

class _WindowCaptionButtonState extends State<_WindowCaptionButton> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final hoverBg = widget.isClose ? const Color(0xFFC42B1C) : p.surfaceHover;
    final idleIcon = Color.lerp(p.fgMuted, p.fg, 0.32)!;
    final hoverIcon = widget.isClose ? Colors.white : p.fg;

    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hovered = true),
      onExit: (_) => setState(() => _hovered = false),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: widget.onTap,
        child: AnimatedContainer(
          duration: TrosL10nScope.motionDuration(context, 120),
          curve: TrosTheme.ease,
          width: 40,
          color: _hovered ? hoverBg : Colors.transparent,
          alignment: Alignment.center,
          child: Icon(
            widget.icon,
            size: widget.iconSize,
            color: _hovered ? hoverIcon : idleIcon,
          ),
        ),
      ),
    );
  }
}

class _StatusBar extends StatelessWidget {
  const _StatusBar({required this.expanded, required this.onToggle});

  final bool expanded;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final width = MediaQuery.sizeOf(context).width;
    final edge = TrosTheme.edge(width);
    return Container(
      padding: EdgeInsets.symmetric(horizontal: edge),
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: p.border)),
      ),
      height: 48,
      child: Row(
        children: [
          Expanded(
            child: expanded ? const _TrafficValues() : const SizedBox.shrink(),
          ),
          Tooltip(
            message: expanded ? str.showLess : str.showTraffic,
            child: TrosAction(
              onTap: onToggle,
              builder: (context, hover) => Padding(
                padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 8),
                child: Row(
                  children: [
                    if (!expanded)
                      Text(
                        str.showTraffic,
                        style: TextStyle(fontSize: 12, color: p.fgMuted),
                      ),
                    Icon(
                      expanded
                          ? Icons.keyboard_arrow_down
                          : Icons.keyboard_arrow_up,
                      size: 18,
                      color: hover ? p.fg : p.fgMuted,
                    ),
                  ],
                ),
              ),
            ),
          ),
          const SizedBox(width: 16),
          Text(
            str.versionLabel,
            style: TrosTheme.monoStyle(
              context,
              color: p.fgSubtle,
              weight: FontWeight.w400,
            ),
          ),
        ],
      ),
    );
  }
}

/// Traffic updates don't trigger layout or painting of the current page.
class _TrafficValues extends ConsumerWidget {
  const _TrafficValues();
  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final (upSpeed, downSpeed, totalUp, totalDown) = ref.watch(
      trosProvider.select(
        (s) => (
          s.runtime.upBytesPerSec,
          s.runtime.downBytesPerSec,
          s.runtime.totalUpBytes,
          s.runtime.totalDownBytes,
        ),
      ),
    );

    final str = TrosStrings.of(context);
    final p = context.mono;
    Widget pair(String label, String down, String up) => Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(label, style: TextStyle(fontSize: 12, color: p.fgMuted)),
        const SizedBox(width: 12),
        for (final entry in [
          (Icons.south_rounded, down),
          (Icons.north_rounded, up),
        ]) ...[
          Icon(entry.$1, size: 14, color: p.fgSubtle),
          const SizedBox(width: 4),
          SizedBox(
            width: MediaQuery.textScalerOf(context).scale(92),
            child: Text(
              entry.$2,
              style: TrosTheme.monoStyle(context, weight: FontWeight.w400),
            ),
          ),
        ],
      ],
    );
    return RepaintBoundary(
      child: Align(
        alignment: Alignment.centerLeft,
        child: FittedBox(
          fit: BoxFit.scaleDown,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              pair(
                str.currentTraffic,
                formatSpeed(downSpeed),
                formatSpeed(upSpeed),
              ),
              const SizedBox(width: 20),
              pair(
                str.totalTraffic,
                formatBytes(totalDown),
                formatBytes(totalUp),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
