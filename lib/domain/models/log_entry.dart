enum LogLevel {
  debug('DBG'),
  info('INF'),
  warn('WRN'),
  error('ERR');

  const LogLevel(this.tag);
  final String tag;
}

class LogEntry {
  const LogEntry({
    required this.timestamp,
    required this.source,
    required this.level,
    required this.message,
    this.repeatCount = 1,
  });

  static const Set<String> coreSources = {
    'SING-BOX',
    'XRAY-CORE',
    'MIHOMO',
    'AMNEZIAWG',
    'CORE',
    'PRE-CORE',
  };

  static final RegExp _leadingCoreTsRe = RegExp(
    r'^(?:'
    r'\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+'
    r'|[+-]\d{4}\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+'
    r'|time="[^"]+"\s+'
    r')',
  );
  static final RegExp _singBoxConnIdRe = RegExp(r'\[\d+\s+\d+m?s\]\s*');
  static final RegExp _multiSpaceRe = RegExp(r'\s+');

  final DateTime timestamp;
  final String source;
  final LogLevel level;
  final String message;
  final int repeatCount;

  bool get isCoreSource => coreSources.contains(source.toUpperCase());

  String get formattedTime {
    final h = timestamp.hour.toString().padLeft(2, '0');
    final m = timestamp.minute.toString().padLeft(2, '0');
    final s = timestamp.second.toString().padLeft(2, '0');
    return '$h:$m:$s';
  }

  /// Message with `(×N)` suffix when consecutive duplicates were collapsed.
  String get displayMessage =>
      repeatCount > 1 ? '$message (×$repeatCount)' : message;

  LogEntry copyWith({
    DateTime? timestamp,
    String? source,
    LogLevel? level,
    String? message,
    int? repeatCount,
  }) {
    return LogEntry(
      timestamp: timestamp ?? this.timestamp,
      source: source ?? this.source,
      level: level ?? this.level,
      message: message ?? this.message,
      repeatCount: repeatCount ?? this.repeatCount,
    );
  }

  /// Produces a stable deduplication key stripping ephemeral core timestamp
  /// prefixes and transient sing-box connection IDs so identical repeated core
  /// warnings collapse cleanly into `(×N)`.
  static String dedupKey(String raw) {
    var s = raw.trim();
    s = s.replaceFirst(_leadingCoreTsRe, '');
    s = s.replaceAll(_singBoxConnIdRe, '');
    s = s.replaceAll(_multiSpaceRe, ' ').trim();
    return s;
  }

  /// Infers log severity from raw core stdout/stderr lines (sing-box, Xray,
  /// Mihomo) so errors/warnings polled from Windows Service or stdout are
  /// properly tagged and match the "Errors" filter.
  static LogLevel inferLevel(String line, {LogLevel fallback = LogLevel.info}) {
    final lower = line.toLowerCase();
    if (lower.contains('level=fatal') ||
        lower.contains('level=error') ||
        lower.contains('[error]') ||
        lower.contains(' fatal ') ||
        lower.startsWith('fatal') ||
        RegExp(r'\bfatal\[').hasMatch(lower) ||
        RegExp(r'\berror\[').hasMatch(lower) ||
        RegExp(r'\berror\b').hasMatch(lower) &&
            !lower.contains('error_count=0')) {
      return LogLevel.error;
    }
    if (lower.contains('level=warning') ||
        lower.contains('level=warn') ||
        lower.contains('[warning]') ||
        lower.contains(' warn ') ||
        lower.startsWith('warn') ||
        RegExp(r'\bwarn\[').hasMatch(lower)) {
      return LogLevel.warn;
    }
    if (lower.contains('level=debug') ||
        lower.contains('[debug]') ||
        RegExp(r'\bdebug\[').hasMatch(lower)) {
      return LogLevel.debug;
    }
    return fallback;
  }
}

/// Bounded in-memory ring buffer with consecutive duplicate collapsing (`×N`).
class LogRingBuffer {
  const LogRingBuffer._();

  static const int defaultMaxEntries = 1500;
  static const Duration defaultDedupWindow = Duration(seconds: 60);

  /// Appends [entry] to [current], collapsing consecutive duplicates (same
  /// source, severity, and normalized message within [dedupWindow]) by
  /// incrementing `repeatCount` and refreshing the timestamp on the last entry,
  /// while enforcing the [maxEntries] ring buffer cap.
  static List<LogEntry> append(
    List<LogEntry> current,
    LogEntry entry, {
    int maxEntries = defaultMaxEntries,
    Duration dedupWindow = defaultDedupWindow,
  }) {
    if (current.isNotEmpty) {
      final last = current.last;
      final delta = entry.timestamp.difference(last.timestamp).abs();
      if (last.source == entry.source &&
          last.level == entry.level &&
          delta <= dedupWindow &&
          LogEntry.dedupKey(last.message) == LogEntry.dedupKey(entry.message)) {
        final updated = List<LogEntry>.of(current);
        updated[updated.length - 1] = last.copyWith(
          timestamp: entry.timestamp,
          repeatCount: last.repeatCount + entry.repeatCount,
        );
        return updated;
      }
    }

    final next = [...current, entry];
    if (next.length > maxEntries) {
      return next.sublist(next.length - maxEntries);
    }
    return next;
  }
}
