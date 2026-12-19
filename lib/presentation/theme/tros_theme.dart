import 'package:material_ui/material_ui.dart';

import '../../domain/models/app_settings.dart';

/// The same paper, ink and orange used by the desktop site.
class TrosPalette extends ThemeExtension<TrosPalette> {
  const TrosPalette({
    required this.sidebarBg,
    required this.bg,
    required this.surface,
    required this.surfaceElevated,
    required this.surfaceHover,
    required this.navPill,
    required this.border,
    required this.borderStrong,
    required this.fg,
    required this.fgMuted,
    required this.fgSubtle,
    required this.inverseBg,
    required this.inverseFg,
    required this.accent,
    required this.accentFg,
    required this.statusGreen,
    required this.statusRed,
    required this.statusAmber,
    required this.isDark,
  });

  final Color sidebarBg;
  final Color bg;
  final Color surface;
  final Color surfaceElevated;
  final Color surfaceHover;
  final Color navPill;
  final Color border;
  final Color borderStrong;
  final Color fg;
  final Color fgMuted;
  final Color fgSubtle;
  final Color inverseBg;
  final Color inverseFg;
  final Color accent;
  final Color accentFg;
  final Color statusGreen;
  final Color statusRed;
  final Color statusAmber;
  final bool isDark;

  static const inkBlack = TrosPalette(
    sidebarBg: Color(0xFF161717),
    bg: Color(0xFF191A1A),
    surface: Color(0xFF212222),
    surfaceElevated: Color(0xFF292A2A),
    surfaceHover: Color(0xFF343534),
    navPill: Color(0xFF303130),
    border: Color(0xFF373838),
    borderStrong: Color(0xFF565856),
    fg: Color(0xFFF7F7F5),
    fgMuted: Color(0xFFB4B6B2),
    fgSubtle: Color(0xFF9B9D99),
    inverseBg: Color(0xFFF7F7F5),
    inverseFg: Color(0xFF191A1A),
    accent: Color(0xFFFF602B),
    accentFg: Color(0xFFFF885F),
    statusGreen: Color(0xFF61C58B),
    statusRed: Color(0xFFFF8A80),
    statusAmber: Color(0xFFEAC589),
    isDark: true,
  );

  static const paperWhite = TrosPalette(
    sidebarBg: Color(0xFFF2F2EF),
    bg: Color(0xFFF7F7F5),
    surface: Color(0xFFFEFEFD),
    surfaceElevated: Color(0xFFEFEFEC),
    surfaceHover: Color(0xFFE6E7E4),
    navPill: Color(0xFFE8E9E6),
    border: Color(0xFFE0E1DE),
    borderStrong: Color(0xFFB7B9B5),
    fg: Color(0xFF191A1A),
    fgMuted: Color(0xFF525452),
    fgSubtle: Color(0xFF626460),
    inverseBg: Color(0xFF191A1A),
    inverseFg: Color(0xFFF7F7F5),
    accent: Color(0xFFF44813),
    accentFg: Color(0xFFB6320A),
    statusGreen: Color(0xFF216F46),
    statusRed: Color(0xFFAE3029),
    statusAmber: Color(0xFF875715),
    isDark: false,
  );

  @override
  TrosPalette copyWith({
    Color? sidebarBg,
    Color? bg,
    Color? surface,
    Color? surfaceElevated,
    Color? surfaceHover,
    Color? navPill,
    Color? border,
    Color? borderStrong,
    Color? fg,
    Color? fgMuted,
    Color? fgSubtle,
    Color? inverseBg,
    Color? inverseFg,
    Color? accent,
    Color? accentFg,
    Color? statusGreen,
    Color? statusRed,
    Color? statusAmber,
    bool? isDark,
  }) {
    return TrosPalette(
      sidebarBg: sidebarBg ?? this.sidebarBg,
      bg: bg ?? this.bg,
      surface: surface ?? this.surface,
      surfaceElevated: surfaceElevated ?? this.surfaceElevated,
      surfaceHover: surfaceHover ?? this.surfaceHover,
      navPill: navPill ?? this.navPill,
      border: border ?? this.border,
      borderStrong: borderStrong ?? this.borderStrong,
      fg: fg ?? this.fg,
      fgMuted: fgMuted ?? this.fgMuted,
      fgSubtle: fgSubtle ?? this.fgSubtle,
      inverseBg: inverseBg ?? this.inverseBg,
      inverseFg: inverseFg ?? this.inverseFg,
      accent: accent ?? this.accent,
      accentFg: accentFg ?? this.accentFg,
      statusGreen: statusGreen ?? this.statusGreen,
      statusRed: statusRed ?? this.statusRed,
      statusAmber: statusAmber ?? this.statusAmber,
      isDark: isDark ?? this.isDark,
    );
  }

  @override
  TrosPalette lerp(ThemeExtension<TrosPalette>? other, double t) {
    if (other is! TrosPalette) return this;
    return TrosPalette(
      sidebarBg: Color.lerp(sidebarBg, other.sidebarBg, t)!,
      bg: Color.lerp(bg, other.bg, t)!,
      surface: Color.lerp(surface, other.surface, t)!,
      surfaceElevated: Color.lerp(surfaceElevated, other.surfaceElevated, t)!,
      surfaceHover: Color.lerp(surfaceHover, other.surfaceHover, t)!,
      navPill: Color.lerp(navPill, other.navPill, t)!,
      border: Color.lerp(border, other.border, t)!,
      borderStrong: Color.lerp(borderStrong, other.borderStrong, t)!,
      fg: Color.lerp(fg, other.fg, t)!,
      fgMuted: Color.lerp(fgMuted, other.fgMuted, t)!,
      fgSubtle: Color.lerp(fgSubtle, other.fgSubtle, t)!,
      inverseBg: Color.lerp(inverseBg, other.inverseBg, t)!,
      inverseFg: Color.lerp(inverseFg, other.inverseFg, t)!,
      accent: Color.lerp(accent, other.accent, t)!,
      accentFg: Color.lerp(accentFg, other.accentFg, t)!,
      statusGreen: Color.lerp(statusGreen, other.statusGreen, t)!,
      statusRed: Color.lerp(statusRed, other.statusRed, t)!,
      statusAmber: Color.lerp(statusAmber, other.statusAmber, t)!,
      isDark: t < 0.5 ? isDark : other.isDark,
    );
  }
}

extension TrosPaletteContext on BuildContext {
  TrosPalette get mono =>
      Theme.of(this).extension<TrosPalette>() ?? TrosPalette.inkBlack;
}

class TrosTheme {
  const TrosTheme._();

  static const ease = Cubic(0.23, 1, 0.32, 1);
  static const monoFontFamily = 'Plex';
  static const monoFallback = ['Consolas', 'Inter'];
  static const figures = [FontFeature.tabularFigures()];
  static double edge(double width) => width > 1536
      ? 56 + (width - 1536) / 2
      : width >= 1200
      ? 56
      : width >= 936
      ? 40
      : width >= 740
      ? 32
      : 20;

  static TextStyle monoStyle(
    BuildContext context, {
    double size = 12,
    FontWeight weight = FontWeight.w500,
    Color? color,
    double letterSpacing = 0,
    double? height,
  }) {
    final p = context.mono;
    return TextStyle(
      fontFamily: monoFontFamily,
      fontFamilyFallback: monoFallback,
      fontSize: size,
      fontWeight: weight,
      fontFeatures: figures,
      color: color ?? p.fg,
      letterSpacing: letterSpacing,
      height: height,
    );
  }

  static ThemeData build(TrosThemePreference pref) {
    final p = pref == TrosThemePreference.paperWhite
        ? TrosPalette.paperWhite
        : TrosPalette.inkBlack;
    final brightness = p.isDark ? Brightness.dark : Brightness.light;

    final colorScheme = ColorScheme(
      brightness: brightness,
      primary: p.inverseBg,
      onPrimary: p.inverseFg,
      secondary: p.accentFg,
      onSurfaceVariant: p.fgMuted,
      surfaceTint: Colors.transparent,
      onSecondary: p.bg,
      error: p.statusRed,
      onError: p.inverseFg,
      surface: p.surface,
      onSurface: p.fg,
      outline: p.border,
    );

    return ThemeData(
      useMaterial3: true,
      brightness: brightness,
      scaffoldBackgroundColor: p.bg,
      canvasColor: p.bg,
      dividerColor: p.border,
      colorScheme: colorScheme,
      extensions: [p],
      fontFamily: 'Inter',
      fontFamilyFallback: const ['Segoe UI'],
      textTheme: TextTheme(
        headlineMedium: TextStyle(
          fontSize: 32,
          height: 1.15,
          fontWeight: FontWeight.w500,
          letterSpacing: -0.8,
          color: p.fg,
        ),
        titleLarge: TextStyle(
          fontSize: 22,
          height: 1.25,
          fontWeight: FontWeight.w500,
          letterSpacing: -0.4,
          color: p.fg,
        ),
        titleMedium: TextStyle(
          fontSize: 16,
          fontWeight: FontWeight.w500,
          color: p.fg,
        ),
        bodyLarge: TextStyle(fontSize: 14, color: p.fg),
        bodyMedium: TextStyle(
          fontSize: 14,
          fontWeight: FontWeight.w400,
          color: p.fg,
          fontFeatures: figures,
        ),
        bodySmall: TextStyle(fontSize: 12, color: p.fgMuted),
      ),
      iconTheme: IconThemeData(size: 18, color: p.fgMuted),
      splashFactory: NoSplash.splashFactory,
      highlightColor: Colors.transparent,
      hoverColor: p.surfaceHover,
      focusColor: p.accent.withValues(alpha: .16),
      textSelectionTheme: TextSelectionThemeData(
        cursorColor: p.accentFg,
        selectionColor: p.accent.withValues(alpha: .22),
      ),
      dividerTheme: DividerThemeData(color: p.border, thickness: 1, space: 1),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: p.surfaceElevated,
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 16,
          vertical: 12,
        ),
        hintStyle: TextStyle(color: p.fgSubtle, fontSize: 13),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: BorderSide(color: p.border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: BorderSide(color: p.border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: BorderSide(color: p.accentFg, width: 1.5),
        ),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: p.surface,
        surfaceTintColor: Colors.transparent,
        elevation: p.isDark ? 0 : 4,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: BorderSide(color: p.border),
        ),
      ),
      cardTheme: CardThemeData(
        color: p.surface,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: p.isDark ? BorderSide.none : BorderSide(color: p.border),
        ),
      ),
      popupMenuTheme: PopupMenuThemeData(
        color: p.surface,
        surfaceTintColor: Colors.transparent,
        elevation: p.isDark ? 0 : 3,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(color: p.border),
        ),
      ),
      bottomSheetTheme: BottomSheetThemeData(
        backgroundColor: p.surface,
        surfaceTintColor: Colors.transparent,
        shape: const RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
        ),
      ),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: p.inverseBg,
        contentTextStyle: TextStyle(fontSize: 13, color: p.inverseFg),
      ),
      tooltipTheme: TooltipThemeData(
        waitDuration: const Duration(milliseconds: 400),
        decoration: BoxDecoration(
          color: p.inverseBg,
          borderRadius: BorderRadius.circular(8),
        ),
        textStyle: TextStyle(fontSize: 12, color: p.inverseFg),
      ),
      scrollbarTheme: ScrollbarThemeData(
        thickness: WidgetStateProperty.all(5),
        radius: const Radius.circular(3),
        thumbColor: WidgetStateProperty.all(
          p.borderStrong.withValues(alpha: 0.65),
        ),
      ),
    );
  }
}

String formatBytes(int bytes) {
  if (bytes < 1024) return '${bytes}B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(2)}KiB';
  if (bytes < 1024 * 1024 * 1024) {
    return '${(bytes / (1024 * 1024)).toStringAsFixed(2)}MiB';
  }
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)}GiB';
}

String formatSpeed(int bytesPerSec) {
  if (bytesPerSec < 1024) return '${bytesPerSec}B/s';
  if (bytesPerSec < 1024 * 1024) {
    return '${(bytesPerSec / 1024).toStringAsFixed(2)}KiB/s';
  }
  return '${(bytesPerSec / (1024 * 1024)).toStringAsFixed(2)}MiB/s';
}

String formatDuration(Duration d) {
  final h = d.inHours.toString().padLeft(2, '0');
  final m = (d.inMinutes % 60).toString().padLeft(2, '0');
  final s = (d.inSeconds % 60).toString().padLeft(2, '0');
  return '$h:$m:$s';
}

/// Masks middle octets of IPv4 addresses (e.g. `89.*.*.192`) for clean display
/// on the Home screen server card, leaving hostnames intact.
String maskEndpointHost(String host) {
  final parts = host.split('.');
  if (parts.length == 4 && parts.every((p) => int.tryParse(p) != null)) {
    return '${parts[0]}.*.*.${parts[3]}';
  }
  return host;
}
