import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/network_diagnostics_provider.dart';
import '../../../app/providers.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/connection_state.dart';
import '../../../domain/models/network_diagnostics.dart';
import '../../../domain/models/routing_rule.dart';
import '../../../domain/models/vpn_core_type.dart';
import '../../../engine/platform/windows/xray_tun_probe.dart';
import '../../../engine/telemetry/network_diagnostics_service.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

class EngineExplanation extends StatelessWidget {
  const EngineExplanation({super.key, required this.runtime});
  final VpnRuntimeState runtime;

  @override
  Widget build(BuildContext context) {
    final session = runtime.engineSession;
    if (session == null) return const SizedBox.shrink();
    final en = TrosStrings.of(context).isEn;
    final why = switch (session.failure) {
      StartFailure.missing =>
        en ? 'missing component' : 'нет нужного компонента',
      StartFailure.config =>
        en ? 'incompatible configuration' : 'конфигурация несовместима',
      StartFailure.port => en ? 'port in use' : 'порт занят',
      StartFailure.startup => en ? 'start failed' : 'ошибка запуска',
      null => '',
    };
    final lines = [
      if (session.fallbackFrom != null)
        (en
            ? 'Fallback to ${runtime.activeCore?.badge}. ${session.fallbackFrom!.badge} · $why'
            : 'Переход на ${runtime.activeCore?.badge}. ${session.fallbackFrom!.badge} · $why')
      else
        en ? session.selectionEn : session.selection,
      if (session.bridgeReason != null) session.bridgeReason!,
    ];
    return Text(
      lines.join(' · '),
      style: TextStyle(fontSize: 13, height: 1.45, color: context.mono.fgMuted),
    );
  }
}

String _workload(NetworkWorkload test, bool en) => switch (test) {
  NetworkWorkload.idle => en ? 'Idle' : 'Простой',
  NetworkWorkload.download => en ? 'Load' : 'Нагрузка',
  NetworkWorkload.voice => en ? 'Voice chat' : 'Голосовой чат',
  NetworkWorkload.gaming => en ? 'Game + stream' : 'Игра и стрим',
};

String _mode(VpnCoreType? core, bool native) => core == VpnCoreType.xray
    ? (native ? 'Native TUN' : 'sing-box + Xray')
    : 'TUN';

String _duration(int seconds) =>
    '${(seconds ~/ 60).toString().padLeft(2, '0')}:${(seconds % 60).toString().padLeft(2, '0')}';
String _unit(num? n, String unit, [int precision = 0]) =>
    n == null ? '—' : '${n.toStringAsFixed(precision)} $unit';

class NetworkDiagnosticsView extends ConsumerStatefulWidget {
  const NetworkDiagnosticsView({super.key});
  @override
  ConsumerState<NetworkDiagnosticsView> createState() =>
      _NetworkDiagnosticsViewState();
}

class _NetworkDiagnosticsViewState
    extends ConsumerState<NetworkDiagnosticsView> {
  int minutes = 5;
  NetworkWorkload workload = NetworkWorkload.idle;
  EchoEndpoint? endpoint;

  Future<void> _configureEcho(bool en) async {
    var input = endpoint == null
        ? ''
        : '${endpoint!.address.address}:${endpoint!.port}';
    bool error = false;
    final result = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, refresh) => AlertDialog(
          title: Text(en ? 'UDP echo test' : 'Проверка UDP'),
          content: SizedBox(
            width: 390,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  en
                      ? 'Use your own UDP Echo server. Every two seconds tros sends 24 random bytes from a new socket and a reused one. Each reply has 1.5 s. Leave empty to turn off.'
                      : 'Укажите свой сервер UDP Echo. Каждые две секунды tros отправляет по 24 случайных байта с нового и повторно используемого порта. На ответ даётся 1,5 с. Оставьте поле пустым, чтобы отключить.',
                ),
                const SizedBox(height: 16),
                TextFormField(
                  initialValue: input,
                  onChanged: (v) => input = v,
                  autofocus: true,
                  maxLength: 21,
                  decoration: InputDecoration(
                    labelText: en
                        ? 'Public IPv4 and port'
                        : 'Публичный IPv4 и порт',
                    hintText: 'IPv4:1024–65535',
                    errorText: error
                        ? (en
                              ? 'Check the IP and port'
                              : 'Проверьте адрес и порт')
                        : null,
                  ),
                ),
              ],
            ),
          ),
          actions: [
            MonoButton(
              label: en ? 'Cancel' : 'Отмена',
              onPressed: () => Navigator.pop(ctx),
            ),
            MonoButton(
              label: en ? 'Apply' : 'Применить',
              primary: true,
              onPressed: () {
                final value = input.trim();
                if (value.isNotEmpty && EchoEndpoint.parse(value) == null) {
                  refresh(() => error = true);
                  return;
                }
                Navigator.pop(ctx, value);
              },
            ),
          ],
        ),
      ),
    );
    if (result != null && mounted) {
      setState(() => endpoint = EchoEndpoint.parse(result));
    }
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(diagnosticsProvider);
    final ctrl = ref.read(diagnosticsProvider.notifier);
    final report = state.current;
    final runtime = ref.watch(trosProvider.select((s) => s.runtime));
    final ready = NetworkDiagnostics.supported(runtime);
    final en = TrosStrings.of(context).isEn;
    final p = context.mono;
    final active = state.running;
    final managed = ready && runtime.engineSession!.managedTun;
    final allowEcho =
        managed &&
        (runtime.activeRoutingMode == RoutingMode.global ||
            runtime.activeRoutingMode == RoutingMode.strict);
    final core = runtime.activeCore;
    final host = managed
        ? XrayTunProbe.target(
            ref.read(trosProvider.notifier).diagnosticTestUrl ?? '',
          ).host
        : '';
    final mode = core == null ? '' : _mode(core, runtime.nativeXrayTun);
    final prompt =
        !ready &&
            runtime.phase.isActive &&
            runtime.activeMode == ConnectionMode.tun
        ? (en
              ? 'No process metrics. Check the engine and update the Windows service to 1.7.0.'
              : 'Недоступны данные процесса. Проверьте ядро и обновите службу Windows до 1.7.0.')
        : !ready
        ? (en
              ? 'Connect in TUN mode to start a test.'
              : 'Подключитесь в режиме TUN, чтобы начать замер.')
        : managed
        ? (en
              ? 'Tests DNS and TLS to $host every 2 s.'
              : 'Проверка DNS и TLS с $host раз в 2 с.')
        : (en
              ? 'Only Windows and engine counters are available for this mode.'
              : 'В этом режиме доступны только счётчики Windows и ядра.');
    return ListView(
      padding: const EdgeInsets.only(bottom: 12),
      children: [
        Wrap(
          spacing: 18,
          runSpacing: 10,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: [
            Text(
              ready
                  ? '${core!.badge}   ·   $mode'
                  : (en ? 'Network diagnostics' : 'Диагностика сети'),
              style: TextStyle(
                fontSize: 20,
                fontWeight: FontWeight.w500,
                color: p.fg,
              ),
            ),
            if (active && report != null)
              Text(
                '${_workload(report.setup.workload, en)}    ${_duration(report.elapsed)} / ${_duration(report.setup.minutes * 60)}',
                style: TrosTheme.monoStyle(context, size: 13, color: p.fgMuted),
              ),
          ],
        ),
        if (ready)
          Padding(
            padding: const EdgeInsets.only(top: 5),
            child: EngineExplanation(runtime: runtime),
          ),
        const SizedBox(height: 16),
        Wrap(
          spacing: 12,
          runSpacing: 12,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            if (!active) ...[
              SizedBox(
                width: 232,
                child: MonoSegmentedControl<int>(
                  values: const [5, 15, 30],
                  selected: minutes,
                  labelBuilder: (n) => en ? '$n min' : '$n мин',
                  onChanged: (v) => setState(() => minutes = v),
                ),
              ),
              PopupMenuButton<NetworkWorkload>(
                initialValue: workload,
                tooltip: en ? 'Workload label' : 'Сценарий замера',
                onSelected: (v) => setState(() => workload = v),
                itemBuilder: (context) => [
                  for (final w in NetworkWorkload.values)
                    PopupMenuItem(value: w, child: Text(_workload(w, en))),
                ],
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 6,
                    vertical: 10,
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(_workload(workload, en)),
                      const SizedBox(width: 6),
                      const Icon(Icons.keyboard_arrow_down_rounded, size: 17),
                    ],
                  ),
                ),
              ),
              if (allowEcho)
                MonoButton(
                  label: endpoint == null
                      ? 'UDP Echo'
                      : (en ? 'UDP Echo on' : 'UDP Echo вкл.'),
                  onPressed: () => _configureEcho(en),
                ),
            ],
            MonoButton(
              primary: true,
              icon: active ? Icons.stop_rounded : Icons.play_arrow_rounded,
              label: active
                  ? (en ? 'Stop' : 'Остановить')
                  : (en ? 'Start diagnostics' : 'Начать диагностику'),
              onPressed: active
                  ? ctrl.stop
                  : ready
                  ? () {
                      ctrl.start(
                        minutes,
                        workload,
                        echo: allowEcho ? endpoint : null,
                      );
                    }
                  : null,
            ),
            if (report != null && !active) ...[
              TrosIconButton(
                icon: Icons.copy_rounded,
                tooltip: en
                    ? 'Copy anonymized report'
                    : 'Скопировать обезличенный отчёт',
                onPressed: () async {
                  final data = state.paired
                      ? {
                          'current': report.export(),
                          'previous': state.previous!.export(),
                        }
                      : report.export();
                  await Clipboard.setData(
                    ClipboardData(text: jsonEncode(data)),
                  );
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(
                        content: Text(
                          en ? 'Report copied' : 'Отчёт скопирован',
                        ),
                        duration: const Duration(seconds: 2),
                      ),
                    );
                  }
                },
              ),
              TrosIconButton(
                icon: Icons.delete_outline_rounded,
                tooltip: en ? 'Clear tests' : 'Очистить замеры',
                onPressed: ctrl.clear,
              ),
            ],
          ],
        ),
        const SizedBox(height: 12),
        Text(
          [
            prompt,
            if (ready && !runtime.engineSession!.hostMetrics)
              en
                  ? 'Update the Windows service to 1.7.0 for all metrics.'
                  : 'Для всех показателей обновите службу Windows до 1.7.0.',
            if (ready && runtime.engineSession!.allowGateway)
              en
                  ? 'Local gateway ping enabled.'
                  : 'Разрешён пинг локального шлюза.',
            if (ready && allowEcho && endpoint != null)
              en ? 'UDP echo enabled.' : 'UDP Echo включён.',
            en
                ? 'Results stay in memory.'
                : 'Результаты остаются в памяти клиента.',
          ].join(' '),
          style: TextStyle(color: p.fgMuted, fontSize: 13, height: 1.45),
        ),
        if (report == null) ...[
          const SizedBox(height: 24),
          Divider(height: 1, color: p.border),
          const SizedBox(height: 20),
          Text(
            en ? 'What the test measures' : 'Что измеряем',
            style: TextStyle(
              color: p.fg,
              fontSize: 16,
              fontWeight: FontWeight.w500,
            ),
          ),
          const SizedBox(height: 10),
          Text(
            en
                ? 'Compare DNS, TCP and TLS timing with router latency, Wi-Fi signal and CPU load. Windows service 1.7.0 adds per-socket timing and Wi-Fi where supported. A dash means no measurement.'
                : 'Сравним время DNS, TCP и TLS с откликом роутера, качеством Wi-Fi и загрузкой ПК. Служба 1.7.0 добавляет замеры отдельных соединений и Wi-Fi, если их поддерживает Windows. Прочерк означает, что замера нет.',
            style: TextStyle(fontSize: 14, color: p.fgMuted, height: 1.5),
          ),
          const SizedBox(height: 18),
          Text(
            en
                ? 'The workload label does not launch apps or generate load. Start your game, voice call or download separately. Switching servers ends the test.'
                : 'Сценарий помечает замер. Игру, звонок или загрузку запустите отдельно. При смене сервера замер завершится.',
            style: TextStyle(fontSize: 14, color: p.fgMuted, height: 1.5),
          ),
          const SizedBox(height: 18),
          _comparisonHint(en),
        ] else ...[
          const SizedBox(height: 18),
          _Result(report: report, en: en),
          if (state.paired)
            _Comparison(a: state.previous!, b: report, en: en)
          else if (!active)
            _comparisonHint(en),
        ],
      ],
    );
  }

  Widget _comparisonHint(bool en) => Text(
    en
        ? 'For an A/B comparison, use All traffic and finish two tests of equal length on the same Xray profile. Disconnect before switching between Compatible and Native. Keep the workload, DNS, MTU and rules unchanged.'
        : 'Для сравнения включите «Весь трафик». Завершите два замера одной длительности на одном профиле Xray. Между замерами отключитесь и смените совместимый TUN на прямой или наоборот. Оставьте тот же сценарий, DNS, MTU и правила.',
    style: TextStyle(fontSize: 13, color: context.mono.fgMuted, height: 1.5),
  );
}

String _finding(NetworkReport report, bool en) {
  switch (report.end) {
    case SessionEnd.failed:
      return en
          ? 'The engine or tunnel stopped. No further samples were taken.'
          : 'Ядро или туннель остановились. Замер завершён.';
    case SessionEnd.changed:
      return en
          ? 'The connection changed. The new session is not mixed into this test.'
          : 'Подключение изменилось. Данные нового сеанса не включены.';
    case SessionEnd.suspended:
      return en
          ? 'Long pause detected. Test stopped.'
          : 'Обнаружена длительная пауза. Замер завершён.';
    default:
      break;
  }
  return switch (report.finding) {
    NetworkFinding.wifi =>
      en
          ? 'Delays coincided with both a drop in Wi-Fi quality and slower router replies.'
          : 'Во время нескольких задержек одновременно ухудшались сигнал Wi-Fi и отклик роутера.',
    NetworkFinding.udp =>
      en
          ? 'UDP replies were late or missing. The echo server can also affect the result.'
          : 'Есть пропуски или задержки UDP. На результат влияет и сам эхо-сервер.',
    NetworkFinding.insufficient =>
      en
          ? 'Insufficient data to locate a delay.'
          : 'Для вывода пока недостаточно данных.',
    NetworkFinding.computer =>
      en
          ? 'Several delays coincided with high CPU usage on this PC.'
          : 'Несколько задержек совпали с высокой загрузкой процессора ПК.',
    NetworkFinding.gateway =>
      en
          ? 'Delays coincided with a slower local gateway. Check the home network.'
          : 'Одновременно выросла задержка до роутера. Проверьте домашнюю сеть.',
    NetworkFinding.server =>
      en
          ? 'Several delays coincided with higher TCP latency to the server.'
          : 'Всплески совпали с ростом задержки TCP до сервера.',
    NetworkFinding.path =>
      en
          ? 'DNS or TLS slowed down while the local and server measurements were stable. The test host can also affect this.'
          : 'DNS или TLS замедлились при стабильном отклике роутера и сервера. Это может зависеть и от проверочного сайта.',
    NetworkFinding.unstable =>
      en
          ? 'Repeated delays or failed checks. There is not enough evidence to identify their source.'
          : 'Проверки несколько раз замедлялись или завершались ошибкой. Данных для определения причины недостаточно.',
    NetworkFinding.quiet =>
      en
          ? 'No repeated spikes in the available measurements.'
          : 'В доступных замерах нет повторяющихся скачков.',
  };
}

class _Result extends StatelessWidget {
  const _Result({required this.report, required this.en});
  final NetworkReport report;
  final bool en;
  @override
  Widget build(BuildContext context) {
    final r = report;
    final p = context.mono;
    final ms = en ? 'ms' : 'мс';
    final last = r.points.lastOrNull;
    final title = r.setup.fullTunnel
        ? (en ? 'Tunnel · DNS + TLS' : 'Туннель · DNS и TLS')
        : (en ? 'Routed DNS + TLS' : 'DNS и TLS по правилам');
    final state = r.running
        ? (en ? 'Running' : 'Идёт замер')
        : r.end == SessionEnd.elapsed
        ? (en ? 'Completed' : 'Завершён')
        : (en ? 'Stopped' : 'Остановлен');
    final desc =
        '${r.setup.core.badge} · ${_mode(r.setup.core, r.setup.native)} · ${_workload(r.setup.workload, en)}';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Divider(height: 1, color: p.border),
        const SizedBox(height: 14),
        if (!r.running)
          Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: Text(
              '$state   ${_duration(r.elapsed)}   ·   $desc',
              style: TextStyle(fontSize: 13, color: p.fgMuted),
            ),
          ),
        if (r.setup.managed) ...[
          Wrap(
            spacing: 18,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            alignment: WrapAlignment.spaceBetween,
            children: [
              Text(
                title,
                style: TextStyle(
                  color: p.fg,
                  fontSize: 15,
                  fontWeight: FontWeight.w500,
                ),
              ),
              Text(
                'p50  ${_unit(r.path.median, ms)}     p95  ${_unit(r.path.p95, ms)}     p99  ${_unit(r.path.p99, ms)}',
                style: TrosTheme.monoStyle(context, size: 13, color: p.fg),
              ),
            ],
          ),
          const SizedBox(height: 8),
          if (r.points.length > 1)
            RepaintBoundary(
              child: SizedBox(
                height: 80,
                child: CustomPaint(
                  painter: _LatencyGraph(
                    r.points,
                    p.accent,
                    p.border,
                    p.statusRed,
                  ),
                ),
              ),
            ),
          Text(
            en
                ? 'Successful checks ${r.path.sorted.length} · failed ${r.failures}. p95 needs 20 replies and p99 needs 100.'
                : 'Ответов ${r.path.sorted.length} · ошибок ${r.failures}. Для p95 нужно 20 ответов, для p99 — 100.',
            style: TextStyle(color: p.fgMuted, fontSize: 12),
          ),
          const SizedBox(height: 12),
        ],
        LayoutBuilder(
          builder: (context, c) {
            final left = Column(
              children: [
                _line(
                  context,
                  en ? 'Home gateway' : 'Домашний роутер',
                  _unit(r.running ? last?.gateway : r.gateway.median, ms),
                ),
                _line(
                  context,
                  en ? 'Server · TCP RTT' : 'Сервер · TCP RTT',
                  _unit(r.running ? last?.server : r.server.median, ms),
                ),
                if (r.setup.managed)
                  _line(
                    context,
                    en ? 'Jitter' : 'Джиттер',
                    _unit(r.jitter, ms, 1),
                  ),
                _line(
                  context,
                  en ? 'TCP retransmits · PC' : 'Повторы TCP · весь ПК',
                  _unit(r.retransPercent, '%', 2),
                ),
                if (r.setup.echoKey != null)
                  _line(
                    context,
                    'UDP Echo',
                    r.echoCount == 0
                        ? '—'
                        : '${_unit(r.echoPercent, '%', 1)}  (${r.echoMisses}/${r.echoCount})',
                  ),
              ],
            );
            final right = Column(
              children: [
                _line(
                  context,
                  en ? 'Connect time' : 'Подключение',
                  _unit(r.setup.connectMs, ms),
                ),
                _line(
                  context,
                  en ? 'CPU · engines' : 'CPU · ядра',
                  _unit(r.running ? last?.cpu : r.avgCpu, '%', 1),
                ),
                _line(
                  context,
                  en ? 'CPU · PC' : 'CPU · весь ПК',
                  _unit(r.running ? last?.systemCpu : r.avgSystemCpu, '%', 1),
                ),
                _line(
                  context,
                  en ? 'RAM · engines' : 'Память · ядра',
                  _unit(
                    r.running
                        ? (last?.memory == null
                              ? null
                              : last!.memory! / 1048576)
                        : r.avgRamMiB,
                    'MiB',
                    1,
                  ),
                ),
              ],
            );
            if (c.maxWidth < 590) return Column(children: [left, right]);
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(child: left),
                const SizedBox(width: 32),
                Expanded(child: right),
              ],
            );
          },
        ),
        const SizedBox(height: 15),
        Text(
          _finding(r, en),
          style: TextStyle(
            fontWeight: FontWeight.w500,
            fontSize: 14,
            color: p.fg,
          ),
        ),
        _TimingDetails(report: r, en: en),
        const SizedBox(height: 8),
        Text(
          en
              ? 'TCP is system-wide. Server RTT uses active IPv4 sockets only. DNS + TLS includes the test host. Missing data is shown as a dash.'
              : 'Повторы TCP учитывают весь ПК. RTT сервера доступен для активных соединений IPv4. На DNS и TLS влияет проверочный сайт. Прочерк означает отсутствие данных.',
          style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.45),
        ),
        const SizedBox(height: 16),
      ],
    );
  }
}

class _TimingDetails extends StatelessWidget {
  const _TimingDetails({required this.report, required this.en});
  final NetworkReport report;
  final bool en;
  @override
  Widget build(BuildContext context) {
    final r = report;
    final wifi = r.running
        ? r.points.lastOrNull?.wifi
        : r.points.reversed
              .map((p) => p.wifi)
              .whereType<WifiSample>()
              .firstOrNull;
    final ms = en ? 'ms' : 'мс';
    final worst = r.worstSocket;
    String latency(int? n) => n?.toString() ?? '—';
    String lost(int total, Latencies replies) =>
        total == 0 ? '—' : '${total - replies.sorted.length}/$total';
    final groups = <String, Latencies>{
      if (r.setup.managed) ...{'DNS': r.dns, 'TCP': r.connect, 'TLS': r.tls},
      if (r.gateway.sorted.isNotEmpty) en ? 'Gateway' : 'Роутер': r.gateway,
      if (r.server.sorted.isNotEmpty) en ? 'Server' : 'Сервер': r.server,
      if (r.sockets.sorted.isNotEmpty)
        en ? 'TCP sockets' : 'TCP-соединения': r.sockets,
      if (r.setup.echoKey != null) ...{
        en ? 'New UDP' : 'Новый UDP': r.echoNew,
        en ? 'Reused UDP' : 'Повторный UDP': r.echoReused,
      },
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const SizedBox(height: 12),
        if (wifi != null) ...[
          _line(
            context,
            wifi.standard,
            [
              '${wifi.quality}%',
              if (wifi.rssi != null) '${wifi.rssi} dBm',
              if (wifi.band != null) '${wifi.band} GHz',
              if (wifi.width != null) '${wifi.width} MHz',
            ].join(' · '),
          ),
          if (wifi.rx != null || wifi.tx != null)
            _line(
              context,
              en ? 'Link ↓ / ↑' : 'Линия ↓ / ↑',
              '${latency(wifi.rx == null ? null : (wifi.rx! / 1000).round())} / ${latency(wifi.tx == null ? null : (wifi.tx! / 1000).round())} ${en ? 'Mbps' : 'Мбит/с'}',
            ),
        ],
        if (r.peakSystemCpu != null || r.peakCpu != null)
          _line(
            context,
            en ? 'Peak CPU · PC / engines' : 'Пик CPU · ПК / ядра',
            '${_unit(r.peakSystemCpu, '%', 1)} / ${_unit(r.peakCpu, '%', 1)}',
          ),
        if (r.peakRam != null)
          _line(
            context,
            en ? 'Peak engine RAM' : 'Пик памяти ядер',
            _unit(r.peakRam, 'MiB', 1),
          ),
        if (worst != null)
          _line(
            context,
            en ? 'Highest TCP RTT' : 'Максимум TCP RTT',
            '${_unit(NetworkReport.socketPeak(worst), ms)} · ${_duration(worst.second)}',
          ),
        if (groups.isNotEmpty) ...[
          const SizedBox(height: 12),
          _line(
            context,
            en ? 'Latency, ms' : 'Задержка, мс',
            'p50 / p95 / p99 / max',
          ),
          for (final entry in groups.entries)
            _line(
              context,
              entry.key,
              [
                entry.value.median,
                entry.value.p95,
                entry.value.p99,
                entry.value.peak,
              ].map(latency).join(' / '),
            ),
        ],
        if (r.setup.echoKey != null) ...[
          _line(
            context,
            en ? 'Jitter · new / reused' : 'Джиттер · новый / повторный',
            '${_unit(r.newJitter, ms, 1)} / ${_unit(r.reusedJitter, ms, 1)}',
          ),
          _line(
            context,
            en ? 'Missed · new / reused' : 'Пропуски · новый / повторный',
            '${lost(r.newCount, r.echoNew)} · ${lost(r.reusedCount, r.echoReused)}',
          ),
          _line(
            context,
            en
                ? 'Longest loss streak · new / reused'
                : 'Пропуски подряд · новый / повторный',
            '${r.newCount == 0 ? '—' : r.streak(false)} / ${r.reusedCount == 0 ? '—' : r.streak(true)}',
          ),
        ],
      ],
    );
  }
}

Widget _line(BuildContext context, String key, String value, [String? other]) {
  final p = context.mono;
  Widget number(String text) => Expanded(
    child: Text(
      text,
      textAlign: TextAlign.right,
      style: TrosTheme.monoStyle(context, size: 13, color: p.fg),
    ),
  );
  return Container(
    padding: const EdgeInsets.symmetric(vertical: 9),
    decoration: BoxDecoration(
      border: Border(bottom: BorderSide(color: p.border, width: 1)),
    ),
    child: Row(
      children: [
        Expanded(
          flex: other == null ? 2 : 1,
          child: Text(key, style: TextStyle(fontSize: 13, color: p.fgMuted)),
        ),
        number(value),
        if (other != null) number(other),
      ],
    ),
  );
}

class _LatencyGraph extends CustomPainter {
  const _LatencyGraph(this.points, this.color, this.grid, this.error);
  final List<NetworkPoint> points;
  final Color color, grid, error;
  @override
  void paint(Canvas canvas, Size size) {
    final pen = Paint()
      ..color = grid
      ..strokeWidth = 1;
    for (final ratio in [.25, .5, .75]) {
      canvas.drawLine(
        Offset(0, size.height * ratio),
        Offset(size.width, size.height * ratio),
        pen,
      );
    }
    final high = points.fold<int>(1, (n, p) => math.max(n, p.path ?? 0));
    final path = Path();
    bool gap = true;
    for (final p in points) {
      final x = p.second * size.width / math.max(1, points.last.second);
      if (p.path == null) {
        gap = true;
        if (p.failed) {
          canvas.drawCircle(Offset(x, size.height - 5), 2, pen..color = error);
        }
        continue;
      }
      final y = size.height - 6 - (size.height - 12) * p.path! / high;
      if (gap) {
        path.moveTo(x, y);
        canvas.drawCircle(Offset(x, y), 1.2, pen..color = color);
      } else {
        path.lineTo(x, y);
      }
      gap = false;
    }
    canvas.drawPath(
      path,
      pen
        ..style = PaintingStyle.stroke
        ..strokeJoin = StrokeJoin.round
        ..color = color
        ..strokeWidth = 1.7,
    );
  }

  @override
  bool shouldRepaint(_LatencyGraph old) =>
      points != old.points ||
      color != old.color ||
      grid != old.grid ||
      error != old.error;
}

class _Comparison extends StatelessWidget {
  const _Comparison({required this.a, required this.b, required this.en});
  final NetworkReport a, b;
  final bool en;
  @override
  Widget build(BuildContext context) {
    final bridge = a.setup.native ? b : a;
    final native = a.setup.native ? a : b;
    final ms = en ? 'ms' : 'мс';
    Widget row(String title, String Function(NetworkReport) value) =>
        _line(context, title, value(bridge), value(native));
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          en ? 'Matched sessions' : 'Сравнение замеров',
          style: const TextStyle(fontWeight: FontWeight.w500, fontSize: 18),
        ),
        _line(
          context,
          _workload(a.setup.workload, en),
          'sing-box + Xray',
          'Native TUN',
        ),
        row(
          en ? 'Connect time' : 'Подключение',
          (r) => _unit(r.setup.connectMs, ms),
        ),
        row('CPU', (r) => _unit(r.avgCpu, '%', 2)),
        row('RAM', (r) => _unit(r.avgRamMiB, 'MiB', 1)),
        row(
          en ? 'Peak ↓ / ↑' : 'Пик ↓ / ↑',
          (r) => '${formatSpeed(r.peakDown)} / ${formatSpeed(r.peakUp)}',
        ),
        row('p50', (r) => _unit(r.path.median, ms)),
        row('p95', (r) => _unit(r.path.p95, ms)),
        row('p99', (r) => _unit(r.path.p99, ms)),
        row(en ? 'Jitter' : 'Джиттер', (r) => _unit(r.jitter, ms, 1)),
        row('UDP Echo', (r) => _unit(r.echoPercent, '%', 2)),
        row(
          en ? 'Failed probes' : 'Ошибки проверок',
          (r) => '${r.failures} / ${r.points.length}',
        ),
      ],
    );
  }
}
