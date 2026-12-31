import 'active_connection.dart';
import 'app_settings.dart';
import 'routing_rule.dart';
import 'vpn_core_type.dart';

/// Strict Finite State Machine phases for multi-core transitions.
enum VpnPhase {
  disconnected('DISCONNECTED', 'Отключено'),
  preparing('PREPARING', 'Подготовка конфига'),
  connecting('CONNECTING', 'Подключение'),
  recovering('RECOVERING', 'Восстановление соединения'),
  connected('CONNECTED', 'Подключено'),
  disconnecting('DISCONNECTING', 'Остановка ядра'),
  switching('SWITCHING', 'Изолированное переключение'),
  error('ERROR', 'Ошибка');

  const VpnPhase(this.code, this.label);

  final String code;
  final String label;

  bool get isBusy =>
      this == VpnPhase.preparing ||
      this == VpnPhase.connecting ||
      this == VpnPhase.recovering ||
      this == VpnPhase.disconnecting ||
      this == VpnPhase.switching;

  bool get isActive => this == VpnPhase.connected;
}

class SpeedSample {
  const SpeedSample({required this.downBytesPerSec, required this.upBytesPerSec});

  final int downBytesPerSec;
  final int upBytesPerSec;
}

/// Captured when the actual core becomes ready. Never infer the running
/// topology from settings that might already refer to the next connection.
class EngineSession {
  const EngineSession({
    required this.connectMs,
    required this.selection,
    required this.selectionEn,
    this.bridgeReason,
    this.fallbackFrom,
    this.failure,
    this.comparisonKey,
    this.allowGateway = false,
    this.managedTun = false,
    this.hostMetrics = false,
  });
  final int connectMs;
  final String selection, selectionEn;
  final String? bridgeReason;
  final VpnCoreType? fallbackFrom;
  final StartFailure? failure;
  final int? comparisonKey;
  final bool allowGateway, managedTun, hostMetrics;
}

enum StartFailure { config, missing, port, startup }

class VpnRuntimeState {
  const VpnRuntimeState({
    this.phase = VpnPhase.disconnected,
    this.activeProfileId,
    this.activeCore,
    this.activeMode,
    this.nativeXrayTun = false,
    this.activeDnsMode,
    this.activeRoutingMode,
    this.engineSession,
    this.connectedAt,
    this.activeConfigPath,
    this.activePid,
    this.downBytesPerSec = 0,
    this.upBytesPerSec = 0,
    this.totalDownBytes = 0,
    this.totalUpBytes = 0,
    this.speedHistory = const [],
    this.activeConnections = const [],
    this.activeLatencyMs,
    this.activeJitterMs,
    this.activeSpreadProfileIds = const [],
    this.isAutoSelectProbing = false,
    this.autoSelectNote,
    this.isLivePoolActive = false,
    this.errorMessage,
  });

  final VpnPhase phase;
  final String? activeProfileId;
  final VpnCoreType? activeCore;
  final ConnectionMode? activeMode;
  final bool nativeXrayTun;
  final DnsMode? activeDnsMode;
  final RoutingMode? activeRoutingMode;
  final EngineSession? engineSession;

  bool get supportsLiveConnections => phase.isActive && (
      activeCore == VpnCoreType.singBox || activeCore == VpnCoreType.mihomo ||
      activeCore == VpnCoreType.xray && activeMode == ConnectionMode.tun && !nativeXrayTun);
  final DateTime? connectedAt;
  final String? activeConfigPath;
  final int? activePid;
  final int downBytesPerSec;
  final int upBytesPerSec;
  final int totalDownBytes;
  final int totalUpBytes;
  final List<SpeedSample> speedHistory;
  final List<ActiveConnection> activeConnections;
  final int? activeLatencyMs;
  final int? activeJitterMs;
  final List<String> activeSpreadProfileIds;
  final bool isAutoSelectProbing;
  final String? autoSelectNote;
  final bool isLivePoolActive;
  final String? errorMessage;

  // Traffic counters and latency change without invalidating a network check.
  Record get sessionKey => (
    phase,
    activeProfileId,
    activeSpreadProfileIds.join('\u0000'),
    activeCore,
    activeMode,
    nativeXrayTun,
    connectedAt,
    activePid,
  );

  VpnRuntimeState copyWith({
    VpnPhase? phase,
    String? activeProfileId,
    bool clearProfile = false,
    VpnCoreType? activeCore,
    bool clearCore = false,
    ConnectionMode? activeMode,
    bool? nativeXrayTun,
    DnsMode? activeDnsMode,
    RoutingMode? activeRoutingMode,
    EngineSession? engineSession,
    DateTime? connectedAt,
    bool clearConnectedAt = false,
    String? activeConfigPath,
    bool clearConfigPath = false,
    int? activePid,
    bool clearPid = false,
    int? downBytesPerSec,
    int? upBytesPerSec,
    int? totalDownBytes,
    int? totalUpBytes,
    List<SpeedSample>? speedHistory,
    List<ActiveConnection>? activeConnections,
    int? activeLatencyMs,
    bool clearActiveLatency = false,
    int? activeJitterMs,
    bool clearActiveJitter = false,
    List<String>? activeSpreadProfileIds,
    bool? isAutoSelectProbing,
    String? autoSelectNote,
    bool clearAutoSelectNote = false,
    bool? isLivePoolActive,
    String? errorMessage,
    bool clearError = false,
  }) {
    return VpnRuntimeState(
      phase: phase ?? this.phase,
      activeProfileId:
          clearProfile ? null : (activeProfileId ?? this.activeProfileId),
      activeCore: clearCore ? null : (activeCore ?? this.activeCore),
      activeMode: activeMode ?? this.activeMode,
      nativeXrayTun: !clearCore && (nativeXrayTun ?? this.nativeXrayTun),
      activeDnsMode: clearCore ? null : activeDnsMode ?? this.activeDnsMode,
      engineSession: clearCore || phase == VpnPhase.connecting ? null : engineSession ?? this.engineSession,
      activeRoutingMode: clearCore ? null : activeRoutingMode ?? this.activeRoutingMode,
      connectedAt:
          clearConnectedAt ? null : (connectedAt ?? this.connectedAt),
      activeConfigPath: clearConfigPath
          ? null
          : (activeConfigPath ?? this.activeConfigPath),
      activePid: clearPid ? null : (activePid ?? this.activePid),
      downBytesPerSec: downBytesPerSec ?? this.downBytesPerSec,
      upBytesPerSec: upBytesPerSec ?? this.upBytesPerSec,
      totalDownBytes: totalDownBytes ?? this.totalDownBytes,
      totalUpBytes: totalUpBytes ?? this.totalUpBytes,
      speedHistory: speedHistory ?? this.speedHistory,
      activeConnections: activeConnections ?? this.activeConnections,
      activeLatencyMs: clearActiveLatency
          ? null
          : (activeLatencyMs ?? this.activeLatencyMs),
      activeJitterMs: clearActiveJitter
          ? null
          : (activeJitterMs ?? this.activeJitterMs),
      activeSpreadProfileIds:
          activeSpreadProfileIds ?? this.activeSpreadProfileIds,
      isAutoSelectProbing: isAutoSelectProbing ?? this.isAutoSelectProbing,
      autoSelectNote: clearAutoSelectNote
          ? null
          : (autoSelectNote ?? this.autoSelectNote),
      isLivePoolActive: isLivePoolActive ?? this.isLivePoolActive,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}
