import 'dart:async';
import 'dart:io';
import 'dart:ui';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart';

import 'app/app_updates.dart';
import 'app/l10n.dart';
import 'app/providers.dart';
import 'app/windows_setup.dart';
import 'data/services/local_crash_logger.dart';
import 'data/storage/tros_storage.dart';
import 'domain/models/app_settings.dart';
import 'engine/platform/windows/windows_autostart.dart';
import 'engine/platform/windows/windows_tray_service.dart';
import 'presentation/shell/tros_shell.dart';
import 'presentation/theme/tros_theme.dart';
import 'presentation/widgets/mono_components.dart';

Future<void> main(List<String> args) async {
  // Setup runs this as the original user even if they skip the GUI launch.
  // Avoid initializing the tunnel, tray, preferences and background jobs.
  if (Platform.isWindows && args.contains('--repair-autostart')) {
    exit(WindowsAutostart.repair() ? 0 : 1);
  }
  WidgetsFlutterBinding.ensureInitialized();

  final initialSettings = await TrosStorage().loadSettings();
  LocalCrashLogger.enabled = initialSettings.localCrashReports;

  final prevFlutterError = FlutterError.onError;
  FlutterError.onError = (details) {
    unawaited(
      LocalCrashLogger.recordError(
        'FLUTTER',
        details.exception,
        details.stack,
      ),
    );
    prevFlutterError?.call(details);
  };
  PlatformDispatcher.instance.onError = (error, stack) {
    unawaited(LocalCrashLogger.recordError('DART', error, stack));
    return false;
  };

  final afterUpdate = Platform.isWindows && args.contains('--after-update');
  final serviceFailed = afterUpdate && args.contains('--service-start-failed');
  final startMinimized = !afterUpdate &&
      (args.contains('--minimized') || initialSettings.startMinimized);
  runApp(ProviderScope(
    overrides: [
      // Older clients omit --resume-session after a manual disconnect.
      // Leave the user's normal auto-connect policy in effect in that case.
      if (afterUpdate)
        resumeAfterUpdateProvider.overrideWithValue(
          !serviceFailed &&
              (args.contains('--resume-session') || initialSettings.autoConnect),
        ),
      if (afterUpdate && args.contains('--update-failed'))
        updateRolledBackProvider.overrideWithValue(true),
    ],
    child: TrosApp(startMinimized: startMinimized),
  ));
}

class TrosApp extends ConsumerStatefulWidget {
  const TrosApp({super.key, this.startMinimized = false});

  final bool startMinimized;

  @override
  ConsumerState<TrosApp> createState() => _TrosAppState();
}

class _TrosAppState extends ConsumerState<TrosApp> with WidgetsBindingObserver {
  final _navigatorKey = GlobalKey<NavigatorState>();
  WindowsTrayService? _tray;
  Window? _window;
  ListenerId? _windowListenerId;
  bool _quitting = false;
  bool _closeDialogOpen = false;
  bool get _installing =>
      Platform.isWindows && ref.read(appUpdatesProvider).installing;

  @override
  void initState() {
    super.initState();
    if (Platform.isWindows || Platform.isLinux || Platform.isMacOS) {
      WidgetsBinding.instance.addObserver(this);
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) unawaited(_configureDesktopWindowAndTray());
      });
    }
  }

  Future<void> _configureDesktopWindowAndTray() async {
    if (Platform.isWindows) {
      _tray = WindowsTrayService(
        onToggleConnect: () async {
          if (_quitting || _installing) return;
          final st = ref.read(trosProvider);
          if (!st.connectionAllowed && !st.runtime.phase.isActive) {
            ref.read(trosProvider.notifier).openSetup();
            _showMainWindow();
            return;
          }
          final holdLocked = st.runtime.phase.isActive &&
              st.settings.killSwitch &&
              st.settings.killSwitchHoldToStop;
          if (holdLocked) {
            _showMainWindow();
            return;
          }
          await ref.read(trosProvider.notifier).toggleConnection();
        },
        onShowWindow: _showMainWindow,
        onQuitRequested: _gracefulQuit,
      )..initialize();
      final initState = ref.read(trosProvider);
      _tray?.updateState(
        initState.runtime,
        holdToStopLocked: initState.runtime.phase.isActive &&
            initState.settings.killSwitch &&
            initState.settings.killSwitchHoldToStop,
      );
    }

    for (var attempt = 0; mounted && attempt < 10; attempt++) {
      try {
        final window = WindowManager.instance.getCurrent();
        if (window != null) {
          _window = window;
          window.title = 'tros';
          window.minimumSize = const Size(820, 580).toNative();
          window.setSize(const Size(980, 680).toNative(), false);
          window.titleBarStyle = TitleBarStyle.hidden;
          window.center();

          _windowListenerId = window.addListener(_onWindowEvent);

          if (widget.startMinimized &&
              ref.read(trosProvider).setupGate == SetupGate.ready) {
            window.hide();
          } else {
            window.focus();
          }
          _syncWindowVisibility();
          return;
        }
      } catch (_) {}
      await Future<void>.delayed(const Duration(milliseconds: 60));
    }
  }

  // A second launch can show the existing HWND directly from main.cpp.
  // Read the current window state even if a queued event arrives late.
  void _syncWindowVisibility() {
    final window = _window;
    if (!mounted || _quitting || window == null) return;
    final visible = window.isVisible && !window.isMinimized;
    ref.read(trosProvider.notifier).setUiVisible(visible);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.detached) _syncWindowVisibility();
  }

  void _showMainWindow() {
    final w = _window ?? WindowManager.instance.getCurrent();
    if (w == null) {
      restoreMainDesktopWindow();
      return;
    }
    try {
      if (w.isMinimized) w.restore();
      w.show();
      w.focus();
    } catch (_) {}
    _syncWindowVisibility();
  }

  void _hideToTray() {
    try {
      (_window ?? WindowManager.instance.getCurrent())?.hide();
    } catch (_) {}
    _syncWindowVisibility();
  }

  void _onWindowEvent(WindowEvent event) {
    if (!mounted || _quitting) return;
    if (event is WindowFocusedEvent ||
        event is WindowRestoredEvent ||
        event is WindowMaximizedEvent ||
        event is WindowMinimizedEvent) {
      _syncWindowVisibility();
      return;
    }
    if (event is! WindowCloseRequestedEvent) return;

    event.request.cancel();
    if (_installing) return;

    final closeAction = ref.read(trosProvider).settings.windowCloseAction;
    if (closeAction == WindowCloseAction.hide &&
        Platform.isWindows &&
        _tray != null) {
      _hideToTray();
    } else if (closeAction == WindowCloseAction.ask &&
        Platform.isWindows &&
        _tray != null) {
      unawaited(_showCloseConfirmDialog());
    } else {
      unawaited(_gracefulQuit());
    }
  }

  Future<void> _showCloseConfirmDialog() async {
    if (_closeDialogOpen) return;
    final ctx = _navigatorKey.currentContext;
    if (ctx == null) {
      _hideToTray();
      return;
    }
    _closeDialogOpen = true;
    var remember = false;
    try {
      final decision = await showDialog<WindowCloseAction>(
        context: ctx,
        builder: (dCtx) {
          final p = dCtx.mono;
          final str = TrosStrings.of(dCtx);
          return StatefulBuilder(
            builder: (dCtx, setLocal) => AlertDialog(
              title: Text(
                str.closeDialogTitle,
                style: TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                  color: p.fg,
                ),
              ),
              content: SizedBox(
                width: 360,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      str.closeDialogBody,
                      style: TextStyle(
                        fontSize: 13,
                        color: p.fgMuted,
                        height: 1.4,
                      ),
                    ),
                    const SizedBox(height: 14),
                    GestureDetector(
                      onTap: () => setLocal(() => remember = !remember),
                      child: Row(
                        children: [
                          Checkbox(
                            value: remember,
                            onChanged: (v) =>
                                setLocal(() => remember = v ?? false),
                          ),
                          Expanded(
                            child: Text(
                              str.closeDialogRemember,
                              style: TextStyle(fontSize: 13, color: p.fg),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
              actions: [
                MonoButton(
                  label: str.cancel,
                  compact: true,
                  onPressed: () => Navigator.of(dCtx).pop(),
                ),
                MonoButton(
                  label: str.closeDialogHide,
                  compact: true,
                  onPressed: () =>
                      Navigator.of(dCtx).pop(WindowCloseAction.hide),
                ),
                MonoButton(
                  label: str.closeDialogExit,
                  primary: true,
                  compact: true,
                  onPressed: () =>
                      Navigator.of(dCtx).pop(WindowCloseAction.exit),
                ),
              ],
            ),
          );
        },
      );

      if (decision == null) return;
      if (remember) {
        final cur = ref.read(trosProvider).settings;
        await ref.read(trosProvider.notifier).updateSettings(
              cur.copyWith(windowCloseAction: decision),
            );
      }
      if (decision == WindowCloseAction.hide) {
        _hideToTray();
      } else {
        unawaited(_gracefulQuit());
      }
    } finally {
      _closeDialogOpen = false;
    }
  }

  Future<void> _gracefulQuit() async {
    if (_quitting || _installing) return;
    if (ref.read(trosProvider).settingUp) {
      _showMainWindow();
      return;
    }
    _quitting = true;
    try {
      await ref
          .read(trosProvider.notifier)
          .prepareForAppExit()
          .timeout(const Duration(seconds: 5));
    } catch (_) {}
    _finishExit();
  }

  void _finishExit() {
    _quitting = true;
    _tray?.dispose();
    _tray = null;
    if (_windowListenerId != null && _window != null) {
      try {
        _window!.removeListener(_windowListenerId!);
      } catch (_) {}
      _windowListenerId = null;
    }
    exit(0);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    if (_windowListenerId != null && _window != null) {
      try {
        _window!.removeListener(_windowListenerId!);
      } catch (_) {}
    }
    _tray?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final installing = Platform.isWindows &&
        ref.watch(appUpdatesProvider.select((s) => s.installing));
    if (Platform.isWindows) {
      // Start minimized only when no setup decision is waiting for the user.
      ref.listen(trosProvider.select((s) => s.setupGate), (_, gate) {
        if (gate == SetupGate.choose || gate == SetupGate.scanFailed) {
          // A hidden window might never get a frame until it is restored.
          scheduleMicrotask(() {
            if (mounted && !_quitting && _window?.isVisible == false) {
              _showMainWindow();
            }
          });
        }
      });
      ref.listen(appUpdatesProvider.select((s) => s.phase), (_, phase) {
        if (phase == UpdatePhase.exiting) _finishExit();
      });
    }
    ref.listen(
      trosProvider.select((s) => (s.runtime.downBytesPerSec,
          s.runtime.upBytesPerSec, s.runtime.totalDownBytes, s.runtime.totalUpBytes)),
      (_, _) {
        final runtime = ref.read(trosProvider).runtime;
        if (runtime.phase.isActive) _tray?.updateTraffic(runtime);
      },
    );
    // Only update native tray icon/menu when connection phase, active core, or
    // Kill Switch Hold-to-Stop lock changes (NOT every second on traffic telemetry).
    ref.listen(
      trosProvider.select(
        (s) => (
          s.runtime.phase,
          s.runtime.activeCore,
          s.settings.killSwitch,
          s.settings.killSwitchHoldToStop,
        ),
      ),
      (_, _) {
        final st = ref.read(trosProvider);
        final holdLocked = st.runtime.phase.isActive &&
            st.settings.killSwitch &&
            st.settings.killSwitchHoldToStop;
        _tray?.updateState(st.runtime, holdToStopLocked: holdLocked);
      },
    );

    final (themePref, language, reduceAnimations) = ref.watch(
      trosProvider.select(
        (state) => (
          state.settings.theme,
          state.settings.language,
          state.settings.reduceAnimations,
        ),
      ),
    );

    final themeMode = switch (themePref) {
      TrosThemePreference.system => ThemeMode.system,
      TrosThemePreference.inkBlack => ThemeMode.dark,
      TrosThemePreference.paperWhite => ThemeMode.light,
    };

    return MaterialApp(
      navigatorKey: _navigatorKey,
      title: 'tros',
      debugShowCheckedModeBanner: false,
      theme: TrosTheme.build(TrosThemePreference.paperWhite),
      darkTheme: TrosTheme.build(TrosThemePreference.inkBlack),
      themeMode: themeMode,
      builder: (context, child) => TrosL10nScope(
        language: language,
        reduceAnimations: reduceAnimations,
        child: AbsorbPointer(
          absorbing: installing,
          child: ExcludeFocus(excluding: installing, child: child ?? const SizedBox.shrink()),
        ),
      ),
      home: const TrosShell(),
    );
  }
}
