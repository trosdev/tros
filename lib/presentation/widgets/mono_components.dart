import 'package:circle_flags/circle_flags.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:material_ui/material_ui.dart';

import '../../app/l10n.dart';
import '../theme/tros_theme.dart';

export 'connection_control.dart';

class TrosBrandIcon extends StatelessWidget {
  const TrosBrandIcon({super.key, this.size = 32});

  final double size;

  @override
  Widget build(BuildContext context) => SvgPicture.asset(
    'assets/brand/mark.svg',
    width: size,
    height: size,
    excludeFromSemantics: true,
  );
}

class TrosWordmark extends StatelessWidget {
  const TrosWordmark({super.key});

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      const TrosBrandIcon(),
      const SizedBox(width: 4),
      Text(
        'tros',
        style: TextStyle(
          color: context.mono.fg,
          fontSize: 26,
          height: 1,
          letterSpacing: -1.3,
          fontWeight: FontWeight.w600,
        ),
      ),
    ],
  );
}

/// One hit area for a desktop command. Keyboard activation never waits for a
/// pointer animation. The outline is painted on top, without moving the label.
class TrosAction extends StatefulWidget {
  const TrosAction({
    super.key,
    required this.onTap,
    required this.builder,
    this.radius = 8,
    this.pressScale = 1,
    this.autofocus = false,
    this.focusNode,
  });
  final VoidCallback? onTap;
  final Widget Function(BuildContext, bool hovered) builder;
  final double radius;
  final double pressScale;
  final bool autofocus;
  final FocusNode? focusNode;

  @override
  State<TrosAction> createState() => _TrosActionState();
}

class _TrosActionState extends State<TrosAction> {
  bool _hovered = false;
  bool _focused = false;
  bool _pressed = false;

  void _press(bool value) {
    if (_pressed != value && widget.pressScale != 1) {
      setState(() => _pressed = value);
    }
  }

  @override
  Widget build(BuildContext context) {
    final enabled = widget.onTap != null;
    final content = widget.builder(context, enabled && _hovered);
    final reduce = TrosL10nScope.reduceAnimationsOf(context);
    return Semantics(
      button: true,
      enabled: enabled,
      child: FocusableActionDetector(
        enabled: enabled,
        focusNode: widget.focusNode,
        autofocus: widget.autofocus,
        mouseCursor: enabled
            ? SystemMouseCursors.click
            : SystemMouseCursors.basic,
        onShowHoverHighlight: (v) => setState(() => _hovered = v),
        onShowFocusHighlight: (v) => setState(() => _focused = v),
        actions: {
          ActivateIntent: CallbackAction<ActivateIntent>(
            onInvoke: (_) {
              widget.onTap?.call();
              return null;
            },
          ),
        },
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onTap,
          onTapDown: enabled ? (_) => _press(true) : null,
          onTapCancel: () => _press(false),
          onTapUp: (_) => _press(false),
          child: DecoratedBox(
            position: DecorationPosition.foreground,
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(widget.radius),
              border: enabled && _focused
                  ? Border.all(color: context.mono.accentFg, width: 2)
                  : null,
            ),
            child: widget.pressScale == 1 || reduce
                ? content
                : AnimatedScale(
                    scale: enabled && _pressed ? widget.pressScale : 1,
                    duration: const Duration(milliseconds: 120),
                    curve: TrosTheme.ease,
                    child: content,
                  ),
          ),
        ),
      ),
    );
  }
}

/// Flat surface container (borderless by default to avoid "cards inside cards").
class MonoCard extends StatelessWidget {
  const MonoCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(16),
    this.borderColor,
    this.backgroundColor,
    this.radius = 12,
    this.onTap,
    this.showBorder = false,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color? borderColor;
  final Color? backgroundColor;
  final double radius;
  final VoidCallback? onTap;
  final bool showBorder;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final box = Container(
      padding: padding,
      decoration: BoxDecoration(
        color: backgroundColor ?? p.surface,
        borderRadius: BorderRadius.circular(radius),
        border: (showBorder || borderColor != null || !p.isDark)
            ? Border.all(color: borderColor ?? p.border)
            : null,
      ),
      child: child,
    );

    if (onTap == null) return box;
    return TrosAction(
      onTap: onTap,
      radius: radius,
      builder: (context, hover) => DecoratedBox(
        position: DecorationPosition.foreground,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(radius),
          border: hover ? Border.all(color: p.borderStrong) : null,
        ),
        child: box,
      ),
    );
  }
}

class MonoBadge extends StatelessWidget {
  const MonoBadge({
    super.key,
    required this.label,
    this.inverted = false,
    this.subtle = false,
    this.icon,
    this.color,
  });

  final String label;
  final bool inverted;
  final bool subtle;
  final IconData? icon;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final bg = inverted
        ? p.navPill
        : (subtle ? Colors.transparent : p.surfaceElevated);
    final fg = color ?? (inverted ? p.fg : (subtle ? p.fgMuted : p.fg));

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(6),
        border: subtle ? Border.all(color: p.border) : null,
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (icon != null) ...[
            Icon(icon, size: 12, color: fg),
            const SizedBox(width: 4),
          ],
          Text(
            label,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w500,
              color: fg,
            ),
          ),
        ],
      ),
    );
  }
}

class MonoButton extends StatelessWidget {
  const MonoButton({
    super.key,
    required this.label,
    required this.onPressed,
    this.primary = false,
    this.icon,
    this.compact = false,
    this.loading = false,
  });

  final String label;
  final VoidCallback? onPressed;
  final bool primary;
  final IconData? icon;
  final bool compact;
  final bool loading;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final disabled = onPressed == null || loading;
    final fg = disabled
        ? p.fgSubtle
        : primary
        ? p.inverseFg
        : p.fg;
    return TrosAction(
      onTap: disabled ? null : onPressed,
      pressScale: .97,
      builder: (context, hover) {
        final bg = primary && !disabled
            ? (hover ? Color.lerp(p.inverseBg, p.bg, .12) : p.inverseBg)
            : (hover ? p.surfaceHover : p.surfaceElevated);
        return AnimatedContainer(
          duration: TrosL10nScope.motionDuration(context, 120),
          curve: TrosTheme.ease,
          constraints: BoxConstraints(minHeight: compact ? 32 : 40),
          padding: EdgeInsets.symmetric(
            horizontal: compact ? 12 : 16,
            vertical: 4,
          ),
          decoration: BoxDecoration(
            color: bg,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: primary ? Colors.transparent : p.border),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              if (loading) ...[
                SizedBox.square(
                  dimension: 16,
                  child: CircularProgressIndicator(strokeWidth: 1.6, color: fg),
                ),
              ] else if (icon != null)
                Icon(icon, size: 18, color: fg),
              if (loading || icon != null) const SizedBox(width: 8),
              Flexible(
                child: Text(
                  label,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: compact ? 13 : 14,
                    fontWeight: FontWeight.w500,
                    color: fg,
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

class MonoSegmentedControl<T> extends StatelessWidget {
  const MonoSegmentedControl({
    super.key,
    required this.values,
    required this.selected,
    required this.labelBuilder,
    required this.onChanged,
  });

  final List<T> values;
  final T selected;
  final String Function(T value) labelBuilder;
  final ValueChanged<T> onChanged;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Container(
      padding: const EdgeInsets.all(4),
      decoration: BoxDecoration(
        color: p.surfaceElevated,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: p.border),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: values.map((v) {
          final isSelected = v == selected;
          return Expanded(
            child: Semantics(
              selected: isSelected,
              child: TrosAction(
                onTap: () => onChanged(v),
                builder: (context, hover) {
                  return Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: isSelected
                          ? p.inverseBg
                          : hover
                          ? p.surfaceHover
                          : Colors.transparent,
                      borderRadius: BorderRadius.circular(8),
                    ),
                    alignment: Alignment.center,
                    child: Text(
                      labelBuilder(v),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w500,
                        color: isSelected ? p.inverseFg : p.fgMuted,
                      ),
                    ),
                  );
                },
              ),
            ),
          );
        }).toList(),
      ),
    );
  }
}

class MonoSectionHeader extends StatelessWidget {
  const MonoSectionHeader({
    super.key,
    required this.title,
    this.subtitle,
    this.trailing,
  });

  final String title;
  final String? subtitle;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.center,
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w500,
                  color: p.fg,
                ),
              ),
              if (subtitle != null) ...[
                const SizedBox(height: 4),
                Text(
                  subtitle!,
                  style: TextStyle(fontSize: 12, color: p.fgMuted),
                ),
              ],
            ],
          ),
        ),
        if (trailing != null) ...[const SizedBox(width: 12), trailing!],
      ],
    );
  }
}

class MonoSwitch extends StatelessWidget {
  const MonoSwitch({super.key, required this.value, required this.onChanged});

  final bool value;
  final ValueChanged<bool>? onChanged;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final reduced = TrosL10nScope.reduceAnimationsOf(context);
    return Semantics(
      toggled: value,
      child: TrosAction(
        radius: 12,
        onTap: onChanged == null ? null : () => onChanged!(!value),
        builder: (context, hover) {
          final track = value
              ? p.accent
              : (p.isDark ? const Color(0xFF858784) : const Color(0xFFA8AAA6));
          return AnimatedContainer(
            duration: TrosL10nScope.motionDuration(context, 160),
            curve: TrosTheme.ease,
            width: 40,
            height: 24,
            padding: const EdgeInsets.all(4),
            decoration: BoxDecoration(
              color: hover ? Color.lerp(track, p.fg, .10) : track,
              borderRadius: BorderRadius.circular(12),
            ),
            alignment: Alignment.centerLeft,
            child: AnimatedSlide(
              duration: reduced
                  ? Duration.zero
                  : const Duration(milliseconds: 160),
              curve: TrosTheme.ease,
              offset: Offset(value ? 1 : 0, 0),
              child: DecoratedBox(
                decoration: BoxDecoration(
                  color: !p.isDark && !value
                      ? p.surface
                      : TrosPalette.inkBlack.bg,
                  shape: BoxShape.circle,
                ),
                child: const SizedBox.square(dimension: 16),
              ),
            ),
          );
        },
      ),
    );
  }
}

class MonoToggleRow extends StatelessWidget {
  const MonoToggleRow({
    super.key,
    required this.title,
    this.description,
    required this.value,
    required this.onChanged,
  });

  final String title;
  final String? description;
  final bool value;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w400,
                    color: p.fg,
                  ),
                ),
                if (description != null) ...[
                  const SizedBox(height: 4),
                  Text(
                    description!,
                    style: TextStyle(fontSize: 12, color: p.fgMuted),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(width: 16),
          MonoSwitch(value: value, onChanged: onChanged),
        ],
      ),
    );
  }
}

/// Quiet native-feeling icon button (subtle background tint on hover, zero zoom).
class TrosIconButton extends StatelessWidget {
  const TrosIconButton({
    super.key,
    required this.icon,
    required this.onPressed,
    this.tooltip,
    this.size = 18,
    this.boxSize = 36,
    this.color,
    this.filled = false,
    this.loading = false,
  });

  final IconData icon;
  final VoidCallback? onPressed;
  final String? tooltip;
  final double size;
  final double boxSize;
  final Color? color;
  final bool filled;
  final bool loading;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final disabled = onPressed == null || loading;
    final btn = TrosAction(
      onTap: disabled ? null : onPressed,
      pressScale: .97,
      builder: (context, hover) => AnimatedContainer(
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        width: boxSize,
        height: boxSize,
        decoration: BoxDecoration(
          color: hover
              ? p.surfaceHover
              : filled
              ? p.surfaceElevated
              : Colors.transparent,
          borderRadius: BorderRadius.circular(8),
        ),
        alignment: Alignment.center,
        child: loading
            ? SizedBox.square(
                dimension: 16,
                child: CircularProgressIndicator(
                  strokeWidth: 1.6,
                  color: color ?? p.fgMuted,
                ),
              )
            : Icon(
                icon,
                size: size,
                color: disabled
                    ? p.fgSubtle
                    : color ?? (hover ? p.fg : p.fgMuted),
              ),
      ),
    );
    return tooltip == null ? btn : Tooltip(message: tooltip!, child: btn);
  }
}

/// Circular vector country flag badge (`circle_flags` SVG) with crisp globe
/// fallback for unknown/unparsed codes and optional connected status checkmark.
class CountryFlagBadge extends StatelessWidget {
  const CountryFlagBadge({
    super.key,
    required this.countryCode,
    this.fallbackLabel = '',
    this.connected = false,
    this.size = 38,
  });

  final String countryCode;
  final String fallbackLabel;
  final bool connected;
  final double size;

  static final Set<String> _supportedCodes = Set<String>.unmodifiable(
    Flag.values.where((c) => c != Flag.XX),
  );

  static const Map<String, String> _aliases = <String, String>{
    'uk': 'gb',
    'el': 'gr',
  };

  /// Normalizes a raw country code (ISO alpha-2, common alias like `UK -> gb`,
  /// or Unicode regional-indicator flag emoji like `🇫🇮 -> fi`) into a
  /// supported lowercase `circle_flags` ISO code, or `null` if unknown.
  static String? normalizeCountryCode(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return null;

    // Detect Unicode regional-indicator flag emoji pairs (e.g. 🇫🇮 -> fi).
    final runes = trimmed.runes.toList();
    if (runes.length >= 2) {
      for (var i = 0; i < runes.length - 1; i++) {
        final a = runes[i];
        final b = runes[i + 1];
        if (a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF) {
          final c1 = String.fromCharCode(0x61 + (a - 0x1F1E6));
          final c2 = String.fromCharCode(0x61 + (b - 0x1F1E6));
          final emojiCode = '$c1$c2';
          final resolved = _aliases[emojiCode] ?? emojiCode;
          return _supportedCodes.contains(resolved) ? resolved : null;
        }
      }
    }

    final lower = trimmed.toLowerCase();
    final mapped = _aliases[lower] ?? lower;
    if (_supportedCodes.contains(mapped)) return mapped;
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final iso = normalizeCountryCode(countryCode);
    final badgeDotSize = (size * 0.37).clamp(11.0, 14.0);

    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        clipBehavior: Clip.none,
        children: [
          if (iso != null)
            Container(
              width: size,
              height: size,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: p.surfaceElevated,
              ),
              foregroundDecoration: BoxDecoration(
                shape: BoxShape.circle,
                border: Border.all(
                  color: p.fg.withValues(alpha: p.isDark ? 0.14 : 0.12),
                  width: 0.75,
                ),
              ),
              child: CircleFlag(
                iso,
                size: size,
                excludeFromSemantics: false,
                semanticsLabel: iso.toUpperCase(),
              ),
            )
          else
            Container(
              width: size,
              height: size,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: p.surfaceElevated,
                border: Border.all(color: p.border, width: 0.75),
              ),
              alignment: Alignment.center,
              child: Icon(
                Icons.public_rounded,
                size: size * 0.52,
                color: p.fgMuted,
              ),
            ),
          if (connected)
            Positioned(
              right: -1,
              top: -1,
              child: Container(
                width: badgeDotSize,
                height: badgeDotSize,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: p.statusGreen,
                  border: Border.all(color: p.surface, width: 2),
                ),
                child: Icon(
                  Icons.check_rounded,
                  size: badgeDotSize * 0.6,
                  color: p.inverseFg,
                ),
              ),
            ),
        ],
      ),
    );
  }
}
