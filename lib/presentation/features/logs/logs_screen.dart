import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../domain/models/active_connection.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/log_entry.dart';
import '../../../domain/models/vpn_core_type.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

import 'network_diagnostics_view.dart';

enum _DiagTab { logs, connections, diagnostics }

enum _LogFilter { all, errors, core, system }

class LogsScreen extends ConsumerStatefulWidget {
  const LogsScreen({super.key});

  @override
  ConsumerState<LogsScreen> createState() => _LogsScreenState();
}

class _LogsScreenState extends ConsumerState<LogsScreen> {
  _DiagTab _tab = _DiagTab.logs;
  _LogFilter _filter = _LogFilter.all;
  bool _toggledWhileConnected = false;

  Future<void> _toggleVerboseLogs({
    required TrosController ctrl,
    required AppSettings settings,
    required bool isConnected,
    required bool nextValue,
  }) async {
    await ctrl.updateSettings(settings.copyWith(verboseCoreLogs: nextValue));
    if (!mounted) return;
    if (isConnected) {
      setState(() => _toggledWhileConnected = true);
      final str = TrosStrings.of(context);
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            content: Text(str.verboseLogsAppliedNextConnect),
            behavior: SnackBarBehavior.floating,
            duration: const Duration(seconds: 3),
          ),
        );
    } else if (_toggledWhileConnected) {
      setState(() => _toggledWhileConnected = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_tab == _DiagTab.connections) ref.watch(connectionDetailsProvider);
    final (logs, runtime, settings) = ref.watch(
      trosProvider.select((s) => (s.logs, s.runtime, s.settings)),
    );
    final ctrl = ref.read(trosProvider.notifier);
    final p = context.mono;
    final str = TrosStrings.of(context);
    final conns = runtime.activeConnections;
    final unavailable =
        runtime.phase.isActive && !runtime.supportsLiveConnections;

    if (!runtime.phase.isActive && _toggledWhileConnected) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _toggledWhileConnected) {
          setState(() => _toggledWhileConnected = false);
        }
      });
    }

    final filtered = _tab != _DiagTab.logs
        ? const <LogEntry>[]
        : logs.where((entry) {
            return switch (_filter) {
              _LogFilter.all => true,
              _LogFilter.errors =>
                entry.level == LogLevel.error || entry.level == LogLevel.warn,
              _LogFilter.core => entry.isCoreSource,
              _LogFilter.system => !entry.isCoreSource,
            };
          }).toList();

    final edge = TrosTheme.edge(MediaQuery.sizeOf(context).width);
    return Padding(
      padding: EdgeInsets.fromLTRB(edge, 24, edge, 24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 16,
            runSpacing: 10,
            children: [
              Text(
                str.navLogs,
                style: Theme.of(context).textTheme.headlineMedium,
              ),
              SizedBox(
                width: 470,
                child: MonoSegmentedControl<_DiagTab>(
                  values: _DiagTab.values,
                  selected: _tab,
                  labelBuilder: (t) => switch (t) {
                    _DiagTab.logs => str.eventsTab(logs.length),
                    _DiagTab.connections =>
                      unavailable
                          ? (str.isEn ? 'Connections' : 'Соединения')
                          : str.connectionsTab(conns.length),
                    _DiagTab.diagnostics =>
                      str.isEn ? 'Network diagnostics' : 'Диагностика сети',
                  },
                  onChanged: (t) => setState(() => _tab = t),
                ),
              ),
              if (_tab == _DiagTab.logs)
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    TrosIconButton(
                      icon: Icons.copy_rounded,
                      tooltip: str.copyLogsTooltip,
                      onPressed: filtered.isEmpty
                          ? null
                          : () {
                              final text = filtered
                                  .map(
                                    (e) =>
                                        '[${e.formattedTime}] [${e.level.tag}] [${e.source}] ${e.displayMessage}',
                                  )
                                  .join('\n');
                              Clipboard.setData(ClipboardData(text: text));
                            },
                    ),
                    const SizedBox(width: 4),
                    TrosIconButton(
                      icon: Icons.delete_sweep_outlined,
                      tooltip: str.clearLogsTooltip,
                      onPressed: logs.isEmpty ? null : () => ctrl.clearLogs(),
                    ),
                  ],
                )
              else if (_tab == _DiagTab.connections && !unavailable)
                MonoButton(
                  label: str.closeAllConnsBtn,
                  icon: Icons.close_rounded,
                  compact: true,
                  onPressed: conns.isEmpty
                      ? null
                      : () => ctrl.closeAllActiveConnections(),
                ),
            ],
          ),
          const SizedBox(height: 20),

          if (_tab == _DiagTab.diagnostics)
            const Expanded(child: NetworkDiagnosticsView())
          else ...[
            Wrap(
              spacing: 16,
              runSpacing: 8,
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Wrap(
                  spacing: 16,
                  runSpacing: 8,
                  children: [
                    _DiagItem(
                      label: str.labelStatus,
                      value: str.phaseLabel(runtime.phase),
                    ),
                    _DiagItem(
                      label: str.labelCore,
                      value: runtime.activeCore != null
                          ? str.coreName(runtime.activeCore!)
                          : '—',
                    ),
                    _DiagItem(
                      label: 'PID',
                      value: runtime.activePid?.toString() ?? '—',
                    ),
                    _DiagItem(
                      label: str.labelConnections,
                      value: unavailable ? '—' : '${conns.length}',
                    ),
                  ],
                ),
                if (_tab == _DiagTab.logs)
                  TrosAction(
                    onTap: () => _toggleVerboseLogs(
                      ctrl: ctrl,
                      settings: settings,
                      isConnected: runtime.phase.isActive,
                      nextValue: !settings.verboseCoreLogs,
                    ),
                    builder: (context, hover) => Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 4,
                      ),
                      decoration: BoxDecoration(
                        color: hover ? p.surfaceHover : null,
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Text(
                            str.verboseLogsTitle,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w500,
                              color: settings.verboseCoreLogs
                                  ? p.fg
                                  : p.fgMuted,
                            ),
                          ),
                          const SizedBox(width: 8),
                          MonoSwitch(
                            value: settings.verboseCoreLogs,
                            onChanged: (v) => _toggleVerboseLogs(
                              ctrl: ctrl,
                              settings: settings,
                              isConnected: runtime.phase.isActive,
                              nextValue: v,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
              ],
            ),
            if (_tab == _DiagTab.logs &&
                runtime.phase.isActive &&
                runtime.engineSession != null)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: EngineExplanation(runtime: runtime),
              ),
            if (_tab == _DiagTab.logs &&
                _toggledWhileConnected &&
                runtime.phase.isActive) ...[
              const SizedBox(height: 8),
              Text(
                str.verboseLogsAppliedNextConnect,
                style: TextStyle(fontSize: 12, color: p.fgMuted),
              ),
            ],
            const SizedBox(height: 12),

            if (_tab == _DiagTab.logs) ...[
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children:
                    [
                      (_LogFilter.all, str.filterAll),
                      (_LogFilter.errors, str.filterErrors),
                      (_LogFilter.core, str.filterCore),
                      (_LogFilter.system, str.filterSystem),
                    ].map((pair) {
                      final filter = pair.$1;
                      final label = pair.$2;
                      final active = _filter == filter;
                      return Semantics(
                        selected: active,
                        child: TrosAction(
                          onTap: () => setState(() => _filter = filter),
                          builder: (context, hover) => Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 12,
                              vertical: 8,
                            ),
                            decoration: BoxDecoration(
                              color: active
                                  ? p.navPill
                                  : hover
                                  ? p.surfaceHover
                                  : Colors.transparent,
                              border: Border.all(
                                color: active ? p.border : Colors.transparent,
                              ),
                              borderRadius: BorderRadius.circular(8),
                            ),
                            child: Text(
                              label,
                              style: TextStyle(
                                fontSize: 13,
                                fontWeight: active
                                    ? FontWeight.w500
                                    : FontWeight.w400,
                                color: active ? p.fg : p.fgMuted,
                              ),
                            ),
                          ),
                        ),
                      );
                    }).toList(),
              ),
              const SizedBox(height: 12),
              Expanded(
                child: Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: p.surface,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: p.border),
                  ),
                  child: filtered.isEmpty
                      ? Center(
                          child: Text(
                            str.noEventsYet,
                            style: TextStyle(fontSize: 13, color: p.fgSubtle),
                          ),
                        )
                      : ListView.builder(
                          reverse: true,
                          itemCount: filtered.length,
                          itemBuilder: (ctx, idx) {
                            final entry = filtered[filtered.length - 1 - idx];
                            final levelColor = switch (entry.level) {
                              LogLevel.error => p.statusRed,
                              LogLevel.warn => p.statusAmber,
                              LogLevel.info => p.fgMuted,
                              LogLevel.debug => p.fgSubtle,
                            };
                            return Padding(
                              padding: const EdgeInsets.only(bottom: 8),
                              child: SelectableText.rich(
                                TextSpan(
                                  style: TrosTheme.monoStyle(
                                    context,
                                    size: 12,
                                    height: 1.45,
                                    color: entry.level == LogLevel.error
                                        ? p.fg
                                        : p.fgMuted,
                                  ),
                                  children: [
                                    TextSpan(
                                      text: '${entry.formattedTime}  ',
                                      style: TextStyle(color: p.fgSubtle),
                                    ),
                                    TextSpan(
                                      text: '[${entry.level.tag}] ',
                                      style: TextStyle(
                                        color: levelColor,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    TextSpan(
                                      text: '${entry.source.padRight(12)} ',
                                      style: TextStyle(
                                        color: p.fg,
                                        fontWeight: FontWeight.w500,
                                      ),
                                    ),
                                    TextSpan(text: entry.message),
                                    if (entry.repeatCount > 1)
                                      TextSpan(
                                        text: ' (×${entry.repeatCount})',
                                        style: TextStyle(
                                          color: entry.level == LogLevel.error
                                              ? p.statusRed
                                              : p.statusAmber,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                  ],
                                ),
                              ),
                            );
                          },
                        ),
                ),
              ),
            ] else if (unavailable)
              Expanded(
                child: Center(
                  child: SizedBox(
                    width: 440,
                    child: Text(
                      runtime.activeCore == VpnCoreType.xray
                          ? str.xrayProxyStatsHint
                          : (str.isEn
                                ? 'This driver only reports aggregate traffic.'
                                : 'Драйвер передаёт только суммарный трафик.'),
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: p.fgMuted,
                        fontSize: 14,
                        height: 1.55,
                      ),
                    ),
                  ),
                ),
              )
            else ...[
              Text(
                str.clashLiveConnsHint,
                style: TextStyle(fontSize: 12, color: p.fgMuted),
              ),
              const SizedBox(height: 12),
              Expanded(
                child: Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: p.surface,
                    borderRadius: BorderRadius.circular(12),
                    border: !p.isDark ? Border.all(color: p.border) : null,
                  ),
                  child: conns.isEmpty
                      ? Center(
                          child: Text(
                            runtime.phase.isActive
                                ? str.noActiveConns
                                : str.connectToSeeConns,
                            style: TextStyle(fontSize: 13, color: p.fgSubtle),
                          ),
                        )
                      : ListView.separated(
                          itemCount: conns.length,
                          separatorBuilder: (_, _) =>
                              Divider(color: p.border, height: 1),
                          itemBuilder: (ctx, i) =>
                              _ConnectionRow(conn: conns[i]),
                        ),
                ),
              ),
            ],
          ],
        ],
      ),
    );
  }
}

class _ConnectionRow extends StatelessWidget {
  const _ConnectionRow({required this.conn});

  final ActiveConnection conn;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final isProxy = conn.outbound.toLowerCase() == 'proxy';
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 8),
      child: Row(
        children: [
          MonoBadge(
            label: conn.outbound.toUpperCase(),
            inverted: isProxy,
            subtle: !isProxy,
          ),
          const SizedBox(width: 8),
          MonoBadge(label: conn.network, subtle: true),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  conn.displayTarget,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TrosTheme.monoStyle(context, size: 12, color: p.fg),
                ),
                Text(
                  [
                    conn.rule,
                    if (conn.processName.isNotEmpty) conn.processName,
                  ].join(' · '),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 12, color: p.fgSubtle),
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
          Text(
            '↓${formatBytes(conn.downloadBytes)}  ↑${formatBytes(conn.uploadBytes)}',
            style: TextStyle(fontSize: 12, color: p.fgMuted),
          ),
        ],
      ),
    );
  }
}

class _DiagItem extends StatelessWidget {
  const _DiagItem({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Text('$label: ', style: TextStyle(fontSize: 12, color: p.fgMuted)),
        Text(
          value,
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w500,
            color: p.fg,
          ),
        ),
      ],
    );
  }
}
