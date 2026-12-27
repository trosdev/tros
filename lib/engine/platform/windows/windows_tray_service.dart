import 'dart:async';
import 'dart:io';

import 'package:tray_manager/tray_manager.dart';
import 'package:window_manager/window_manager.dart';

import '../../../domain/models/connection_state.dart';
import '../../../presentation/theme/tros_theme.dart' show formatBytes, formatSpeed;

/// Native Windows System Tray controller using tray_manager 0.9 / nativeapi.
/// Shows live status icon (idle vs active), tooltip, and menu:
/// - Status indicator
/// - Show/Restore window
/// - Connect / Disconnect
/// - Quit (guarantees a clean disconnect before exit)
class WindowsTrayService {
  WindowsTrayService({
    required this.onToggleConnect,
    required this.onShowWindow,
    required this.onQuitRequested,
  });

  final Future<void> Function() onToggleConnect;
  final VoidCallback onShowWindow;
  final Future<void> Function() onQuitRequested;

  TrayIcon? _trayIcon;
  Menu? _menu;
  MenuItem? _statusItem;
  MenuItem? _toggleItem;
  MenuItem? _showItem;
  MenuItem? _quitItem;

  Image? _idleIcon;
  Image? _activeIcon;
  ListenerId? _trayListenerId;
  ListenerId? _showListenerId;
  ListenerId? _toggleListenerId;
  ListenerId? _quitListenerId;
  bool _initialized = false;

  void initialize() {
    if (_initialized || !Platform.isWindows) return;
    try {
      final tray = TrayIcon.createWithIdentifier('com.tros.tray');
      if (tray == null) return;
      _trayIcon = tray;

      _idleIcon = ImageAsset.fromAsset('assets/icons/tros_tray_idle.ico');
      _activeIcon = ImageAsset.fromAsset('assets/icons/tros_tray_active.ico');
      if (_idleIcon != null) {
        tray.icon = _idleIcon;
      }

      tray.setTooltip('tros · Отключено');
      tray.setContextMenuTrigger(ContextMenuTrigger.rightClicked);

      final menu = Menu.create();
      if (menu != null) {
        _menu = menu;
        _statusItem = MenuItem.createWithLabelAndType(
          'tros · Отключено',
          MenuItemType.normal,
        );
        if (_statusItem != null) {
          _statusItem!.isEnabled = false;
          menu.addItem(_statusItem);
        }
        menu.addSeparator();

        // nativeapi emits MenuItemClickedEvent on each MenuItem itself
        // (NOT on the parent Menu). Attach listeners directly to each item.
        _showItem = MenuItem.createWithLabelAndType(
          'Открыть окно',
          MenuItemType.normal,
        );
        if (_showItem != null) {
          _showListenerId = _showItem!.addListener((event) {
            if (event is MenuItemClickedEvent) {
              Timer.run(onShowWindow);
            }
          });
          menu.addItem(_showItem);
        }

        _toggleItem = MenuItem.createWithLabelAndType(
          'Подключить',
          MenuItemType.normal,
        );
        if (_toggleItem != null) {
          _toggleListenerId = _toggleItem!.addListener((event) {
            if (event is MenuItemClickedEvent) {
              Timer.run(() => unawaited(onToggleConnect()));
            }
          });
          menu.addItem(_toggleItem);
        }

        menu.addSeparator();

        _quitItem = MenuItem.createWithLabelAndType(
          'Выход',
          MenuItemType.normal,
        );
        if (_quitItem != null) {
          _quitListenerId = _quitItem!.addListener((event) {
            if (event is MenuItemClickedEvent) {
              // Defer outside the native menu callback so the popup menu
              // closes cleanly before disposing tray resources and exiting.
              Timer.run(() => unawaited(onQuitRequested()));
            }
          });
          menu.addItem(_quitItem);
        }

        tray.setContextMenu(menu);
      }

      _trayListenerId = tray.addListener(_onTrayEvent);
      tray.setVisible(true);
      _initialized = true;
    } catch (_) {}
  }

  String? _lastTooltip;

  static String tooltip(VpnRuntimeState runtime, String status) {
    if (!runtime.phase.isActive) return status;
    final speeds = '↓ ${formatSpeed(runtime.downBytesPerSec)}   ↑ ${formatSpeed(runtime.upBytesPerSec)}';
    final totals = 'Σ  ↓ ${formatBytes(runtime.totalDownBytes)}   ↑ ${formatBytes(runtime.totalUpBytes)}';
    return '$status\n$speeds\n$totals';
  }

  /// Update just the tooltip, never rebuild the native menu on traffic ticks.
  void updateTraffic(VpnRuntimeState runtime, {String? status}) {
    if (!_initialized || _trayIcon == null) return;
    final label = status ?? 'tros · Подключено (${runtime.activeCore?.badge ?? ''})';
    final next = tooltip(runtime, label);
    if (_lastTooltip == next) return;
    try {
      _trayIcon!.setTooltip(next);
      _lastTooltip = next;
    } catch (_) {}
  }

  void updateState(
    VpnRuntimeState runtime, {
    bool holdToStopLocked = false,
  }) {
    if (!_initialized || _trayIcon == null) return;
    try {
      final active = runtime.phase.isActive;
      final coreName = runtime.activeCore?.badge ?? '';
      final statusLine = active
          ? 'tros · Подключено ($coreName)'
          : 'tros · ${runtime.phase.label}';

      updateTraffic(runtime, status: statusLine);
      final targetIcon = active ? (_activeIcon ?? _idleIcon) : _idleIcon;
      if (targetIcon != null) {
        _trayIcon!.icon = targetIcon;
      }

      _statusItem?.label = statusLine;
      _toggleItem?.label = active
          ? (holdToStopLocked ? 'Отключить (удерживайте в окне)' : 'Отключить')
          : 'Подключить';
      _toggleItem?.isEnabled = !runtime.phase.isBusy;
    } catch (_) {}
  }

  void _onTrayEvent(TrayIconEvent event) {
    if (event is TrayIconClickedEvent || event is TrayIconDoubleClickedEvent) {
      onShowWindow();
    }
  }

  void dispose() {
    if (!_initialized) return;
    _initialized = false;
    try {
      if (_trayListenerId != null) {
        _trayIcon?.removeListener(_trayListenerId!);
      }
      if (_showListenerId != null) {
        _showItem?.removeListener(_showListenerId!);
      }
      if (_toggleListenerId != null) {
        _toggleItem?.removeListener(_toggleListenerId!);
      }
      if (_quitListenerId != null) {
        _quitItem?.removeListener(_quitListenerId!);
      }
      _trayIcon?.setVisible(false);
      _trayIcon?.dispose();
      _statusItem?.dispose();
      _showItem?.dispose();
      _toggleItem?.dispose();
      _quitItem?.dispose();
      _menu?.dispose();
      _idleIcon?.dispose();
      _activeIcon?.dispose();
    } catch (_) {}
    _trayListenerId = null;
    _showListenerId = null;
    _toggleListenerId = null;
    _quitListenerId = null;
    _trayIcon = null;
    _statusItem = null;
    _showItem = null;
    _toggleItem = null;
    _quitItem = null;
    _menu = null;
    _idleIcon = null;
    _activeIcon = null;
  }
}

typedef VoidCallback = void Function();

/// Helper to restore and bring the main desktop window to the foreground.
void restoreMainDesktopWindow() {
  try {
    final w = WindowManager.instance.getCurrent();
    if (w == null) return;
    if (w.isMinimized) {
      w.restore();
    }
    w.show();
    w.focus();
  } catch (_) {}
}
