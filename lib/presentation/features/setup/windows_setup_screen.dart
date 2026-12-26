import 'dart:io';
import 'dart:math' as math;

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as path;

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../app/windows_setup.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

class WindowsSetupScreen extends ConsumerStatefulWidget {
  const WindowsSetupScreen({super.key});

  @override
  ConsumerState<WindowsSetupScreen> createState() => _WindowsSetupScreenState();
}

class _WindowsSetupScreenState extends ConsumerState<WindowsSetupScreen> {
  bool _manual = false;
  final _choices = <SetupPart>{};
  Set<SetupPart> _pending = {};
  SetupFailure? _error;
  bool _openingFailed = false;

  Future<void> _run(Set<SetupPart> selected) async {
    final controller = ref.read(trosProvider.notifier);
    if (ref.read(trosProvider).settingUp) return;
    setState(() {
      _error = null;
      _pending = {...selected};
      _openingFailed = false;
    });
    try {
      await controller.setupWindows(_pending);
    } on SetupFailure catch (failure) {
      if (!mounted) return;
      if (failure.issue == SetupIssue.cancelled) {
        if (ref.read(trosProvider).canUseInstalled) controller.skipSetup();
        return;
      }
      setState(() => _error = failure);
    }
  }

  static const _amneziaUrl =
      'https://github.com/amnezia-vpn/amneziawg-windows-client/releases/latest';

  Future<void> _openAmnezia() async {
    try {
      await Process.start(
        path.join(Platform.environment['SystemRoot']!, 'explorer.exe'),
        [_amneziaUrl],
        mode: ProcessStartMode.detached,
      );
    } catch (_) {
      if (mounted) setState(() => _openingFailed = true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final app = ref.watch(trosProvider);
    final en = TrosStrings.of(context).isEn;
    final controller = ref.read(trosProvider.notifier);
    final p = context.mono;
    if (!app.initialized) {
      if (app.setupGate != SetupGate.scanFailed) {
        return const _Checking();
      }
      return _Layout(
        title: en ? 'Check failed' : 'Проверка не удалась',
        detail: en
            ? 'Check access to your tros data folder and try again.'
            : 'Проверьте доступ к папке данных tros и повторите попытку.',
        child: Align(
          alignment: Alignment.centerLeft,
          child: MonoButton(
            label: en ? 'Retry' : 'Повторить',
            primary: true,
            onPressed: controller.retryStartup,
          ),
        ),
      );
    }

    final plan = app.setupPlan;
    final continueLabel = app.canUseInstalled
        ? (en
              ? 'Continue with installed cores'
              : 'Продолжить с установленными ядрами')
        : (en ? 'Continue without setup' : 'Продолжить без настройки');
    if (app.settingUp) {
      final current = app.downloadingCore;
      final name = current == null
          ? null
          : current == SetupPart.mihomo.engine && app.needsWintun
          ? 'wintun.dll'
          : SetupPart.forEngine(current).label;
      final status = app.isManagingService
          ? (en
                ? 'Confirm the Windows administrator prompt.'
                : 'Подтвердите запрос администратора Windows.')
          : name != null
          ? (en ? 'Installing $name…' : 'Устанавливаем $name…')
          : (en ? 'Checking components…' : 'Проверяем компоненты…');
      return _Layout(
        title: en ? 'Setting up tros' : 'Настраиваем tros',
        detail: status,
        child: Column(
          children: [
            for (final part in SetupPart.values)
              if (plan.expand(_pending).contains(part))
                _PartRow(
                  part: part,
                  installed: plan.installed.contains(part),
                  working: part == SetupPart.service
                      ? app.isManagingService
                      : part.engine == current,
                ),
            if (current != null) ...[
              const SizedBox(height: 12),
              _TextAction(
                label: app.canUseInstalled
                    ? continueLabel
                    : (en ? 'Cancel download' : 'Отменить загрузку'),
                onTap: controller.cancelCoreDownload,
              ),
            ],
          ],
        ),
      );
    }

    final failure = _error;
    if (failure != null) {
      final external = failure.issue == SetupIssue.external;
      final (title, detail) = _failureText(failure, en);
      return _Layout(
        title: title,
        detail: app.canUseInstalled
            ? (en
                  ? 'You can connect now. Install the remaining components later in Settings → Engine & cores.'
                  : 'Уже можно подключаться. Остальные компоненты доступны в разделе «Настройки → Движок и ядра».')
            : detail,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (app.canUseInstalled) ...[
              MonoButton(
                label: continueLabel,
                primary: true,
                onPressed: controller.skipSetup,
              ),
              const SizedBox(height: 12),
            ],
            if (external) ...[
              MonoButton(
                label: en ? 'Get AmneziaWG' : 'Скачать AmneziaWG',
                onPressed: _openAmnezia,
                icon: Icons.open_in_new_rounded,
                primary: !app.canUseInstalled,
              ),
              if (_openingFailed) const SelectableText(_amneziaUrl),
              const SizedBox(height: 12),
            ],
            MonoButton(
              label: external
                  ? (en ? 'Check again' : 'Проверить ещё раз')
                  : (en ? 'Retry' : 'Повторить'),
              primary: !external && !app.canUseInstalled,
              onPressed: () => _run(_pending),
            ),
            const SizedBox(height: 8),
            _TextAction(
              label: en ? 'Back' : 'Назад',
              onTap: () => setState(() => _error = null),
            ),
            if (!app.canUseInstalled)
              _TextAction(label: continueLabel, onTap: controller.skipSetup),
          ],
        ),
      );
    }

    if (_manual) {
      final selected = plan.expand(_choices);
      final missing = selected.difference(plan.installed);
      final canProceed =
          plan.ready || selected.any((part) => part.engine != null);
      return _Layout(
        title: en ? 'Choose components' : 'Выберите компоненты',
        detail: en
            ? 'You need at least one compatible core. TUN and Kill Switch require the Windows service.${plan.tun ? ' Xray in TUN mode also needs sing-box.' : ''}'
            : 'Нужно хотя бы одно совместимое ядро. Для TUN и Kill Switch нужна служба Windows.${plan.tun ? ' В режиме TUN для Xray нужен ещё и sing-box.' : ''}',
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            for (final part in SetupPart.values)
              _PartRow(
                part: part,
                installed: plan.installed.contains(part),
                stopped: part == SetupPart.service && plan.registered,
                requiredForMode: plan
                    .expand(_choices.difference({part}))
                    .contains(part),
                selected: selected.contains(part),
                onTap: () => setState(() {
                  if (!_choices.remove(part)) _choices.add(part);
                }),
              ),
            const SizedBox(height: 20),
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                _TextAction(
                  label: en ? 'Back' : 'Назад',
                  onTap: () => setState(() => _manual = false),
                ),
                const SizedBox(width: 16),
                Flexible(
                  child: MonoButton(
                    label: missing.isEmpty
                        ? (en ? 'Continue' : 'Продолжить')
                        : (en ? 'Install' : 'Установить'),
                    primary: true,
                    onPressed: canProceed ? () => _run(selected) : null,
                  ),
                ),
              ],
            ),
          ],
        ),
      );
    }

    final missing = plan.automatic.difference(plan.installed);
    final cores = missing
        .where((part) => part.engine != null && part != SetupPart.amnezia)
        .map((part) => part.label)
        .join(', ');
    final service = missing.contains(SetupPart.service);
    final details = [
      if (cores.isNotEmpty)
        en ? 'Setup will install $cores.' : 'Установим $cores.',
      if (missing.contains(SetupPart.amnezia))
        en
            ? 'AmneziaWG has a separate installer.'
            : 'Для AmneziaWG понадобится отдельный установщик.',
      if (service)
        if (plan.registered)
          en
              ? 'Windows will ask for permission to start the service.'
              : 'Windows запросит права администратора для запуска службы.'
        else
          en
              ? 'Windows will ask for permission to install the background service.'
              : 'Windows запросит права администратора для установки фоновой службы.',
      if (missing.isEmpty)
        en
            ? 'Check your installed components before connecting.'
            : 'Проверьте установленные компоненты перед подключением.',
    ].join(' ');
    return _Layout(
      title: en ? 'Connection setup' : 'Настройка подключения',
      detail: details,
      arrow: true,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _Option(
            primary: true,
            title: en ? 'Automatic setup' : 'Автоматическая настройка',
            hint: en ? 'Recommended' : 'Рекомендуется',
            onTap: () => _run(plan.automatic),
          ),
          const SizedBox(height: 12),
          _Option(
            title: en ? 'Manual setup' : 'Ручная настройка',
            hint: en ? 'Choose cores and services' : 'Выбрать ядра и службу',
            onTap: () => setState(() => _manual = true),
          ),
          const SizedBox(height: 16),
          _TextAction(label: continueLabel, onTap: controller.skipSetup),
          if (!app.canUseInstalled)
            Text(
              en
                  ? 'Connections will be unavailable'
                  : 'Подключение пока будет недоступно',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 13, color: p.fgMuted),
            ),
        ],
      ),
    );
  }
}

(String, String) _failureText(SetupFailure failure, bool en) {
  final name = failure.part?.label ?? 'tros';
  return switch (failure.issue) {
    SetupIssue.permission =>
      en
          ? (
              'Administrator access needed',
              'Choose Retry and click Yes in the Windows prompt to set up the service.',
            )
          : (
              'Нужны права администратора',
              'Нажмите «Повторить» и выберите «Да» в окне Windows, чтобы настроить службу.',
            ),
    SetupIssue.service =>
      en
          ? (
              'Service unavailable',
              'Confirm the Windows administrator prompt and check that the service can start.',
            )
          : (
              'Служба недоступна',
              'Подтвердите запрос администратора и проверьте, что Windows разрешает запуск службы.',
            ),
    SetupIssue.missingService =>
      en
          ? (
              'Service file missing',
              'Restore cores/tros-service.exe from the original tros installer.',
            )
          : (
              'Нет файла службы',
              'Восстановите cores/tros-service.exe из установщика tros.',
            ),
    SetupIssue.timeout =>
      en
          ? (
              '$name download timed out',
              'The server stopped responding. Retry or select a different core in manual setup.',
            )
          : (
              'Время загрузки $name истекло',
              'Сервер не отвечает. Повторите попытку или выберите другое совместимое ядро в ручной настройке.',
            ),
    SetupIssue.download =>
      en
          ? (
              'Could not install $name',
              'Check your network and retry. Installed components will be kept.',
            )
          : (
              'Не удалось установить $name',
              'Проверьте сеть и повторите попытку. Установленные компоненты сохранятся.',
            ),
    SetupIssue.wintun =>
      en
          ? (
              'Could not install wintun.dll',
              'Mihomo is installed. TUN also needs wintun.dll. Retry to download only the missing file.',
            )
          : (
              'Не удалось установить wintun.dll',
              'Mihomo уже установлен. Для режима TUN нужен ещё wintun.dll. Нажмите «Повторить», чтобы скачать только этот файл.',
            ),
    SetupIssue.cancelled =>
      en ? ('Download cancelled', '') : ('Загрузка отменена', ''),
    SetupIssue.external =>
      en
          ? (
              'Install AmneziaWG',
              'Run the official Windows installer, then return here and check again.',
            )
          : (
              'Установите AmneziaWG',
              'Запустите официальный установщик для Windows. Затем вернитесь сюда и повторите проверку.',
            ),
    SetupIssue.protection =>
      en
          ? (
              'Check Kill Switch',
              'The service did not confirm protection. Check the service and retry.',
            )
          : (
              'Проверьте Kill Switch',
              'Служба не подтвердила защиту. Проверьте её состояние и повторите попытку.',
            ),
    SetupIssue.busy =>
      en
          ? ('Another task is running', 'Let it finish, then retry.')
          : (
              'Идёт другая операция',
              'Дождитесь её завершения и повторите попытку.',
            ),
    SetupIssue.verify =>
      en
          ? (
              'Check failed',
              'Could not verify $name. Check your components and retry.',
            )
          : (
              'Сбой проверки',
              'Не удалось проверить $name. Проверьте компоненты и повторите попытку.',
            ),
  };
}

class _Layout extends StatelessWidget {
  const _Layout({
    required this.title,
    required this.detail,
    required this.child,
    this.arrow = false,
  });
  final String title;
  final String detail;
  final Widget child;
  final bool arrow;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return LayoutBuilder(
      builder: (context, c) {
        final edge = TrosTheme.edge(c.maxWidth);
        final width = math.min(1024.0, c.maxWidth - 2 * edge);
        final stacked =
            width < 716 || MediaQuery.textScalerOf(context).scale(14) > 16;
        // Without the arrow, leave room for longer error titles in Russian.
        final gap = width * (arrow ? .14 : .08);
        final headingSize = stacked ? 36.0 : width * (arrow ? .058 : .052);
        final columnWidth = stacked
            ? math.min(480.0, width)
            : (width - gap) / 2;
        final titleStyle = DefaultTextStyle.of(context).style.copyWith(
          color: p.fg,
          fontSize: headingSize,
          fontWeight: FontWeight.w500,
          height: 1.06,
          letterSpacing: -1.6,
        );
        final words = TextPainter(
          text: TextSpan(text: title, style: titleStyle),
          textDirection: Directionality.of(context),
          textScaler: MediaQuery.textScalerOf(context),
        )..layout();
        final longest = words.minIntrinsicWidth;
        words.dispose();
        final heading = Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title,
              style: longest > columnWidth
                  ? titleStyle.copyWith(
                      fontSize: headingSize * (columnWidth - 2) / longest,
                    )
                  : titleStyle,
            ),
            const SizedBox(height: 20),
            Semantics(
              liveRegion: true,
              child: Text(
                detail,
                style: TextStyle(
                  fontSize: width > 860 ? 16 : 15,
                  height: 1.5,
                  color: p.fgMuted,
                ),
              ),
            ),
          ],
        );
        return SingleChildScrollView(
          padding: EdgeInsets.fromLTRB(edge, 24, edge, 48),
          child: ConstrainedBox(
            constraints: BoxConstraints(
              minHeight: math.max(0, c.maxHeight - 72),
            ),
            child: Center(
              child: SizedBox(
                width: stacked ? math.min(480, width) : width,
                child: stacked
                    ? Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [heading, const SizedBox(height: 32), child],
                      )
                    : Row(
                        children: [
                          Expanded(child: heading),
                          SizedBox(
                            width: gap,
                            height: 224,
                            child: arrow
                                ? const CustomPaint(painter: _LoopArrow())
                                : null,
                          ),
                          Expanded(child: child),
                        ],
                      ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class _LoopArrow extends CustomPainter {
  const _LoopArrow();
  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final paint = Paint()
      ..color = const Color(0xFFFF9167)
      ..strokeWidth = 2
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    final line = Path()
      ..moveTo(w * .04, 100)
      ..cubicTo(w * .31, 113, w * .67, 76, w * .43, 61)
      ..cubicTo(w * .22, 48, w * .22, 96, w * .54, 80)
      ..quadraticBezierTo(w * .72, 71, w - 14, 36);
    final metric = line.computeMetrics().first;
    for (double d = 0; d < metric.length; d += 10) {
      canvas.drawPath(metric.extractPath(d, d + 4.5), paint);
    }
    canvas.drawPath(
      Path()
        ..moveTo(w - 26, 39)
        ..lineTo(w - 13, 35)
        ..lineTo(w - 14, 48),
      paint,
    );
  }

  @override
  bool shouldRepaint(_LoopArrow oldDelegate) => false;
}

class _Option extends StatelessWidget {
  const _Option({
    required this.title,
    required this.hint,
    required this.onTap,
    this.primary = false,
  });
  final String title;
  final String hint;
  final VoidCallback onTap;
  final bool primary;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final text = primary ? p.inverseFg : p.fg;
    return TrosAction(
      onTap: onTap,
      pressScale: .985,
      radius: 12,
      builder: (context, hover) => AnimatedContainer(
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
        decoration: BoxDecoration(
          color: primary
              ? Color.lerp(p.inverseBg, p.bg, hover ? .1 : 0)
              : (hover ? p.surfaceHover : p.bg),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: primary ? Colors.transparent : p.border),
        ),
        child: Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: TextStyle(
                      color: text,
                      fontSize: 17,
                      height: 1.3,
                      fontWeight: FontWeight.w500,
                      letterSpacing: -.35,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    hint,
                    style: TextStyle(
                      fontSize: 14,
                      height: 1.4,
                      color: primary
                          ? Color.lerp(text, p.inverseBg, .28)
                          : p.fgMuted,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 8),
            Icon(Icons.arrow_forward_rounded, size: 21, color: text),
          ],
        ),
      ),
    );
  }
}

class _TextAction extends StatelessWidget {
  const _TextAction({required this.label, required this.onTap});
  final String label;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => TrosAction(
    onTap: onTap,
    builder: (context, hover) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Text(
        label,
        textAlign: TextAlign.center,
        style: TextStyle(
          fontWeight: FontWeight.w500,
          fontSize: 15,
          color: hover ? context.mono.accentFg : context.mono.fg,
        ),
      ),
    ),
  );
}

class _PartRow extends StatelessWidget {
  const _PartRow({
    required this.part,
    required this.installed,
    this.requiredForMode = false,
    this.selected = false,
    this.stopped = false,
    this.working = false,
    this.onTap,
  });
  final SetupPart part;
  final bool installed;
  final bool requiredForMode;
  final bool selected;
  final bool stopped;
  final bool working;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final en = TrosStrings.of(context).isEn;
    final p = context.mono;
    final locked = installed || requiredForMode;
    final asset = switch (part) {
      SetupPart.service => null,
      SetupPart.singBox => 'sing',
      SetupPart.xray => 'xray',
      SetupPart.mihomo => 'mihomo',
      SetupPart.amnezia => 'amnezia',
    };
    final hint = switch (part) {
      _ when installed => en ? 'Installed' : 'Установлено',
      _ when working => en ? 'Installing…' : 'Установка…',
      _ when onTap == null => en ? 'Pending' : 'Ожидает',
      _ when requiredForMode => en ? 'Required' : 'Обязательно',
      SetupPart.amnezia => en ? 'Separate installer' : 'Отдельный установщик',
      SetupPart.service =>
        stopped
            ? (en ? 'Stopped' : 'Остановлена')
            : (en ? 'Administrator access' : 'Права администратора'),
      _ => null,
    };
    return Semantics(
      checked: onTap != null ? selected || installed : null,
      child: TrosAction(
        onTap: locked ? null : onTap,
        builder: (context, hover) => Container(
          constraints: const BoxConstraints(minHeight: 60),
          padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 8),
          decoration: BoxDecoration(
            color: hover ? p.surfaceHover : null,
            border: Border(bottom: BorderSide(color: p.border)),
          ),
          child: Row(
            children: [
              if (asset == null)
                Icon(Icons.window_rounded, color: p.fg, size: 20)
              else
                SvgPicture.asset(
                  'assets/brand/$asset.svg',
                  width: 20,
                  height: 20,
                  colorFilter: ColorFilter.mode(p.fg, BlendMode.srcIn),
                ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      asset == null
                          ? (en ? 'Windows service' : 'Служба Windows')
                          : part.label,
                      style: TextStyle(
                        color: p.fg,
                        fontSize: 15,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                    if (hint != null)
                      Text(
                        hint,
                        style: TextStyle(color: p.fgMuted, fontSize: 13),
                      ),
                  ],
                ),
              ),
              if (installed)
                Icon(Icons.check_rounded, color: p.fgMuted, size: 20)
              else if (onTap != null)
                Icon(
                  selected
                      ? Icons.check_box_rounded
                      : Icons.check_box_outline_blank_rounded,
                  color: locked
                      ? p.fgMuted
                      : (selected ? p.accentFg : p.fgMuted),
                  size: 21,
                )
              else if (working && !TrosL10nScope.reduceAnimationsOf(context))
                SizedBox.square(
                  dimension: 16,
                  child: CircularProgressIndicator(
                    strokeWidth: 1.6,
                    color: p.fgMuted,
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

// Keep fast launches quiet. A slow disk or a starting service gets feedback.
class _Checking extends StatefulWidget {
  const _Checking();
  @override
  State<_Checking> createState() => _CheckingState();
}

class _CheckingState extends State<_Checking> {
  late final _delay = Future<void>.delayed(const Duration(milliseconds: 600));

  @override
  Widget build(BuildContext context) => FutureBuilder<void>(
    future: _delay,
    builder: (context, snapshot) =>
        snapshot.connectionState == ConnectionState.done
        ? Center(
            child: Text(
              TrosStrings.of(context).isEn
                  ? 'Checking components…'
                  : 'Проверяем компоненты…',
              style: TextStyle(color: context.mono.fgMuted),
            ),
          )
        : const SizedBox.shrink(),
  );
}
