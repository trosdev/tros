import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../app/l10n.dart';
import '../../data/services/speed_test_service.dart';
import '../theme/tros_theme.dart';
import 'mono_components.dart';

/// The result and cancel action stay anchored to the end of the server row.
class SpeedTestPillButton extends StatefulWidget {
  const SpeedTestPillButton({
    super.key,
    required this.connected,
    required this.speedState,
    required this.onTapConnected,
    this.disconnectedHintDuration = const Duration(milliseconds: 2500),
    this.failedDisplayDuration = const Duration(milliseconds: 2800),
  });

  final bool connected;
  final ActiveSpeedTestState speedState;
  final VoidCallback onTapConnected;
  final Duration disconnectedHintDuration;
  final Duration failedDisplayDuration;

  /// Compact Mbps formatter matching `↓ 238 · ↑ 198 Мбит/с` (decimals below 10).
  static String formatMbps(double mbps) {
    if (mbps >= 10) return mbps.round().toString();
    return mbps.toStringAsFixed(1);
  }

  @override
  State<SpeedTestPillButton> createState() => _SpeedTestPillButtonState();
}

class _SpeedTestPillButtonState extends State<SpeedTestPillButton> {
  bool _showDisconnectedHint = false;
  Timer? _hintTimer;
  bool _showFailedBadge = false;
  Timer? _failedTimer;

  @override
  void initState() {
    super.initState();
    if (widget.connected &&
        widget.speedState.phase == ActiveSpeedTestPhase.failed) {
      _armFailedCollapse();
    }
  }

  @override
  void didUpdateWidget(covariant SpeedTestPillButton oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!oldWidget.connected && widget.connected) {
      _hintTimer?.cancel();
      _showDisconnectedHint = false;
    } else if (oldWidget.connected && !widget.connected) {
      _failedTimer?.cancel();
      _showFailedBadge = false;
    }

    if (widget.connected &&
        widget.speedState.phase == ActiveSpeedTestPhase.failed &&
        oldWidget.speedState.phase != ActiveSpeedTestPhase.failed) {
      _armFailedCollapse();
    } else if (widget.speedState.phase != ActiveSpeedTestPhase.failed &&
        _showFailedBadge) {
      _failedTimer?.cancel();
      _showFailedBadge = false;
    }
  }

  void _armFailedCollapse() {
    _failedTimer?.cancel();
    _showFailedBadge = true;
    _failedTimer = Timer(widget.failedDisplayDuration, () {
      if (mounted) {
        setState(() => _showFailedBadge = false);
      }
    });
  }

  void _handleTap() {
    if (!widget.connected) {
      _hintTimer?.cancel();
      setState(() => _showDisconnectedHint = true);
      _hintTimer = Timer(widget.disconnectedHintDuration, () {
        if (mounted) {
          setState(() => _showDisconnectedHint = false);
        }
      });
      return;
    }

    _hintTimer?.cancel();
    _failedTimer?.cancel();
    if (_showDisconnectedHint || _showFailedBadge) {
      setState(() {
        _showDisconnectedHint = false;
        _showFailedBadge = false;
      });
    }
    widget.onTapConnected();
  }

  @override
  void dispose() {
    _hintTimer?.cancel();
    _failedTimer?.cancel();
    super.dispose();
  }

  bool get _isExpanded {
    if (!widget.connected) return _showDisconnectedHint;
    if (widget.speedState.isRunning) return true;
    if (widget.speedState.hasResult) return true;
    if (widget.speedState.phase == ActiveSpeedTestPhase.failed &&
        _showFailedBadge) {
      return true;
    }
    return false;
  }

  String _buildLabel(TrosStrings str) {
    final unit = str.speedUnitMbps;
    final st = widget.speedState;

    if (!widget.connected) {
      return str.speedTestConnectFirst;
    }

    switch (st.phase) {
      case ActiveSpeedTestPhase.downloading:
        final d = st.downloadMbps != null
            ? SpeedTestPillButton.formatMbps(st.downloadMbps!)
            : '…';
        return '↓ $d $unit';
      case ActiveSpeedTestPhase.uploading:
        final u = st.uploadMbps != null
            ? SpeedTestPillButton.formatMbps(st.uploadMbps!)
            : '…';
        if (st.downloadMbps != null) {
          final d = SpeedTestPillButton.formatMbps(st.downloadMbps!);
          return '↓ $d · ↑ $u $unit';
        }
        return '↑ $u $unit';
      case ActiveSpeedTestPhase.completed:
        final parts = <String>[
          if (st.downloadMbps != null)
            '↓ ${SpeedTestPillButton.formatMbps(st.downloadMbps!)}',
          if (st.uploadMbps != null)
            '↑ ${SpeedTestPillButton.formatMbps(st.uploadMbps!)}',
        ];
        if (parts.isEmpty) return '';
        return '${parts.join(' · ')} $unit';
      case ActiveSpeedTestPhase.failed:
        return str.speedTestFailedShort;
      case ActiveSpeedTestPhase.idle:
        return '';
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final expanded = _isExpanded;
    final isRunning = widget.connected && widget.speedState.isRunning;
    final isResult = widget.connected && widget.speedState.hasResult;
    final isFailed =
        widget.connected &&
        widget.speedState.phase == ActiveSpeedTestPhase.failed &&
        _showFailedBadge;

    final tooltip = isRunning
        ? str.speedTestCancelTooltip
        : (isResult ? str.speedTestRetestTooltip : str.speedTestTooltip);

    final iconColor = isFailed ? p.statusAmber : p.fgMuted;
    final labelText = expanded ? _buildLabel(str) : '';
    final labelColor = !widget.connected
        ? p.fgMuted
        : (isFailed ? p.statusAmber : p.fg);

    final Widget inner;
    if (!expanded) {
      inner = SizedBox(
        key: const ValueKey('speed_collapsed'),
        width: 32,
        height: 32,
        child: Center(
          child: Icon(Icons.speed_rounded, size: 18, color: iconColor),
        ),
      );
    } else {
      inner = Padding(
        key: ValueKey(
          'speed_expanded_${widget.connected}_${widget.speedState.phase.name}',
        ),
        padding: const EdgeInsets.symmetric(horizontal: 8),
        child: SizedBox(
          height: 32,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (isRunning)
                SizedBox(
                  width: 13,
                  height: 13,
                  child: CircularProgressIndicator(
                    strokeWidth: 1.7,
                    color: p.fg,
                  ),
                )
              else
                Icon(
                  isFailed ? Icons.error_outline_rounded : Icons.speed_rounded,
                  size: 18,
                  color: isFailed ? p.statusAmber : p.fgMuted,
                ),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  labelText,
                  maxLines: 1,
                  softWrap: false,
                  overflow: TextOverflow.ellipsis,
                  style: TrosTheme.monoStyle(
                    context,
                    size: 12,
                    color: labelColor,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    }

    return Tooltip(
      message: expanded ? labelText : tooltip,
      child: TrosAction(
        onTap: _handleTap,
        pressScale: .97,
        builder: (context, hover) => Container(
          height: 36,
          constraints: const BoxConstraints(minWidth: 36, maxWidth: 260),
          decoration: BoxDecoration(
            color: hover ? p.surfaceHover : p.surfaceElevated,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: hover ? p.borderStrong : p.border),
          ),
          child: inner,
        ),
      ),
    );
  }
}
