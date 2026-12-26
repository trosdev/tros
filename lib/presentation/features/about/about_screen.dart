import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/app_updates.dart';
import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../data/services/app_update_service.dart';
import '../../../data/services/diagnostic_report_sanitizer.dart';
import '../../../engine/platform/windows/windows_app_update.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

class AboutScreen extends ConsumerStatefulWidget {
  const AboutScreen({super.key, required this.onOpenEngineSettings});

  final VoidCallback onOpenEngineSettings;

  @override
  ConsumerState<AboutScreen> createState() => _AboutScreenState();
}

class _AboutScreenState extends ConsumerState<AboutScreen> {
  String? _statusMsg;

  void _showStatus(String msg) {
    if (!mounted) return;
    setState(() => _statusMsg = msg);
  }

  Future<void> _copyDiagnostics() async {
    final s = ref.read(trosProvider);
    final installed = s.coreBinaries
        .map(
          (b) =>
              '  - ${b.coreType.badge}: ${b.isInstalled ? (b.versionText ?? 'OK') : 'NOT FOUND'}',
        )
        .join('\n');
    final recentLogs = s.logs.reversed
        .take(25)
        .map((e) {
          final safeMsg = DiagnosticReportSanitizer.sanitize(e.displayMessage);
          return '[${e.formattedTime}] [${e.level.tag}] [${e.source}] $safeMsg';
        })
        .join('\n');
    final report =
        '''
tros v${TrosStrings.appVersion} (${Platform.operatingSystem})
Phase: ${s.runtime.phase.code}
Active Core: ${s.runtime.activeCore?.badge ?? 'IDLE'}
Mode: ${s.settings.connectionMode.id}
Windows Service: ${s.serviceStatus.reachable ? 'RUNNING v${s.serviceStatus.version}' : 'NOT INSTALLED'}
Cores:
$installed

Recent logs:
$recentLogs
''';
    await Clipboard.setData(ClipboardData(text: report));
    if (mounted) {
      _showStatus(TrosStrings.of(context).diagCopiedMsg);
    }
  }

  @override
  Widget build(BuildContext context) {
    final (
      coresDirectory,
      isUpdatingRuleSets,
      coreBinaries,
      serviceStatus,
    ) = ref.watch(
      trosProvider.select(
        (s) => (
          s.coresDirectory,
          s.isUpdatingRuleSets,
          s.coreBinaries,
          s.serviceStatus,
        ),
      ),
    );
    final ctrl = ref.read(trosProvider.notifier);
    final p = context.mono;
    final str = TrosStrings.of(context);
    final installedCount = coreBinaries.where((b) => b.isInstalled).length;

    final edge = TrosTheme.edge(MediaQuery.sizeOf(context).width);
    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: EdgeInsets.fromLTRB(edge, 24, edge, 20),
            child: Text(
              str.navAbout,
              style: Theme.of(context).textTheme.headlineMedium,
            ),
          ),
          Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              const TrosBrandIcon(size: 64),
              const SizedBox(width: 16),
              Flexible(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'tros',
                      style: TextStyle(
                        color: p.fg,
                        fontSize: 32,
                        fontWeight: FontWeight.w600,
                        letterSpacing: -1.2,
                        height: 1.12,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      str.versionLabel,
                      style: TextStyle(
                        fontSize: 13,
                        color: p.fgMuted,
                        fontFeatures: TrosTheme.figures,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          Padding(
            padding: EdgeInsets.fromLTRB(edge, 16, edge, 24),
            child: Column(
              children: [
                if (_statusMsg != null) ...[
                  const SizedBox(height: 20),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: p.surface,
                      borderRadius: BorderRadius.circular(10),
                      border: !p.isDark ? Border.all(color: p.border) : null,
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: Text(
                            _statusMsg!,
                            style: TextStyle(fontSize: 13, color: p.fg),
                          ),
                        ),
                        TrosIconButton(
                          icon: Icons.close_rounded,
                          size: 15,
                          boxSize: 28,
                          onPressed: () => setState(() => _statusMsg = null),
                        ),
                      ],
                    ),
                  ),
                ],

                const SizedBox(height: 8),

                if (Platform.isWindows)
                  const _AppUpdateRow()
                else
                  _AboutActionRow(
                    title: str.checkInstalledCores,
                    subtitle: str.coresFoundSubtitle(
                      installedCount,
                      coreBinaries.length,
                    ),
                    trailingIcon: Icons.sync_rounded,
                    onTap: () async {
                      await ctrl.refreshCoreBinaries();
                      _showStatus(str.coresRefreshedMsg);
                    },
                  ),
                _AboutActionRow(
                  title: str.updateRuleSetsRow,
                  subtitle: str.updateRuleSetsSub,
                  trailingIcon: Icons.download_rounded,
                  loading: isUpdatingRuleSets,
                  onTap: () async {
                    final err = await ctrl.updateRuleSets();
                    _showStatus(
                      err == null
                          ? str.ruleSetsUpdatedMsg
                          : str.ruleSetsErrorMsg(err),
                    );
                  },
                ),
                if (Platform.isWindows && coresDirectory.isNotEmpty)
                  _AboutActionRow(
                    title: str.openCoresFolder,
                    subtitle: coresDirectory,
                    trailingIcon: Icons.folder_outlined,
                    onTap: () {
                      Process.run('explorer', [coresDirectory]);
                    },
                  ),

                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  child: Divider(color: p.border, height: 1),
                ),

                _AboutActionRow(
                  title: str.copyIssueReportRow,
                  subtitle: str.copyIssueReportSub,
                  trailingIcon: Icons.feedback_outlined,
                  onTap: _copyDiagnostics,
                ),
                if (Platform.isWindows)
                  _AboutActionRow(
                    title: str.winBgServiceTitle,
                    subtitle: serviceStatus.reachable
                        ? '${str.aboutWinServiceRunning} · v${serviceStatus.version}'
                        : str.aboutWinServiceMissing,
                    trailingIcon: Icons.open_in_new_rounded,
                    onTap: widget.onOpenEngineSettings,
                  ),
                _AboutActionRow(
                  title: str.supportedEnginesRow,
                  subtitle: 'sing-box · Xray · Mihomo · AmneziaWG',
                  trailingIcon: Icons.memory_rounded,
                  onTap: widget.onOpenEngineSettings,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

enum _Choice { check, download, install, installHeld, openPage }

class _AppUpdateRow extends ConsumerWidget {
  const _AppUpdateRow();

  String _message(UpdateIssue issue, bool en) => switch (issue) {
    UpdateIssue.network => en
        ? 'Cannot reach GitHub. Check your connection and try again.'
        : 'Нет связи с GitHub. Проверьте подключение и повторите попытку.',
    UpdateIssue.rateLimit => en
        ? 'GitHub request limit reached. Try again later.'
        : 'Достигнут лимит запросов GitHub. Повторите попытку позже.',
    UpdateIssue.invalidRelease => en
        ? 'Cannot read the release information.'
        : 'Не удалось прочитать данные о выпуске.',
    UpdateIssue.missingKey => en
        ? 'This build has no update verification key. Use GitHub Releases.'
        : 'В этой сборке нет ключа проверки. Обновитесь через GitHub Releases.',
    UpdateIssue.integrity => en
        ? 'Version, checksum or signature mismatch. Installation blocked.'
        : 'Не совпадает версия, хеш или подпись. Установка заблокирована.',
    UpdateIssue.storage => en
        ? 'Cannot save the installer. Check free disk space.'
        : 'Не удалось сохранить установщик. Проверьте место на диске.',
    UpdateIssue.busy => en
        ? 'The session changed or tros is busy. Check your connection and try again.'
        : 'Сеанс изменился или tros занят. Проверьте подключение и повторите попытку.',
    UpdateIssue.holdToStop => en
        ? 'Hold the install button for 1.5 seconds to confirm disconnection.'
        : 'Удерживайте кнопку установки 1,5 секунды, чтобы подтвердить отключение.',
    UpdateIssue.elevated => en
        ? 'Restart tros without administrator privileges to install.'
        : 'Для установки запустите tros без прав администратора.',
    UpdateIssue.cancelled => en
        ? 'Setup did not start. You can try again.'
        : 'Установка не началась. Можно повторить попытку.',
    UpdateIssue.installFailed => en
        ? 'Installation failed. Check the service and try again.'
        : 'Установка не удалась. Проверьте службу и повторите попытку.',
    UpdateIssue.shutdownFailed => en
        ? 'Cannot confirm shutdown. Check the connection and Kill Switch.'
        : 'Не удалось подтвердить остановку. Проверьте подключение и Kill Switch.',
  };

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final en = TrosStrings.of(context).isEn;
    final s = ref.watch(appUpdatesProvider);
    final offer = s.offer;
    final ready = s.phase == UpdatePhase.ready;
    final title = offer == null
        ? (en ? 'Check for updates' : 'Проверить обновления')
        : 'tros ${offer.tag}';
    final subtitle = s.issue != null ? _message(s.issue!, en) : switch (s.phase) {
      UpdatePhase.checking => en ? 'Checking GitHub…' : 'Проверяем GitHub…',
      UpdatePhase.downloading => s.percent == 100
          ? (en ? 'Verifying installer…' : 'Проверяем установщик…')
          : (en ? 'Downloading · ${s.percent}%' : 'Скачиваем · ${s.percent}%'),
      UpdatePhase.installing || UpdatePhase.exiting => en
          ? 'Waiting for Windows Setup…' : 'Ожидаем установщик Windows…',
      UpdatePhase.ready => en
          ? 'Verified. Install and restart' : 'Подпись проверена. Установить и перезапустить',
      UpdatePhase.idle when offer != null =>
          en ? 'Update available' : 'Доступно обновление',
      UpdatePhase.idle when s.checked =>
          en ? 'You’re up to date' : 'У вас последняя версия',
      UpdatePhase.idle => 'GitHub Releases · Windows x64',
    };
    return _AboutActionRow(
      title: title,
      subtitle: subtitle,
      loading: s.busy,
      trailingIcon: offer == null ? Icons.sync_rounded : Icons.download_rounded,
      onTap: () async {
        final updates = ref.read(appUpdatesProvider.notifier);
        if (offer == null) await updates.check();
        if (!context.mounted) return;
        final next = ref.read(appUpdatesProvider);
        if (next.offer == null || (offer == null && next.issue != null)) return;
        await _showOffer(context, ref, next.offer!, ready: ready);
      },
    );
  }

  Future<void> _showOffer(BuildContext context, WidgetRef ref, UpdateOffer offer,
      {required bool ready}) async {
    final en = TrosStrings.of(context).isEn;
    final portable = !WindowsAppUpdate.installed;
    final app = ref.read(trosProvider);
    final hold = app.runtime.phase.isActive &&
        app.settings.killSwitch && app.settings.killSwitchHoldToStop;
    final size = (offer.size / (1024 * 1024)).toStringAsFixed(1);
    final String body;
    if (portable) {
      body = en
          ? 'Portable copy. Download the ZIP from GitHub, quit tros and extract it to a new folder.'
          : 'Портативная копия. Скачайте ZIP с GitHub, завершите работу tros и распакуйте архив в новую папку.';
    } else if (ready) {
      final warning = app.settings.killSwitch || app.serviceStatus.killSwitch
          ? (en
              ? 'After Windows approval, tros will pause Kill Switch. Traffic may go directly until protection resumes.'
              : 'После подтверждения в Windows tros приостановит Kill Switch. До восстановления защиты трафик может идти напрямую.')
          : (en
              ? 'After Windows approval, tros will restart to install the update. Traffic may go directly during installation.'
              : 'После подтверждения в Windows tros перезапустится для установки обновления. Во время установки трафик может идти напрямую.');
      final restart = app.runtime.phase.isActive || app.settings.autoConnect
          ? (en ? 'After restarting, tros will try to reconnect.'
              : 'После перезапуска tros попробует подключиться снова.')
          : (en ? 'After restarting, connect manually.'
              : 'После перезапуска подключитесь вручную.');
      body = [
        '$warning $restart',
        if (hold) _message(UpdateIssue.holdToStop, en),
      ].join('\n\n');
    } else {
      body = en
          ? 'Download the Windows x64 installer ($size MiB)? We’ll verify its signature and ask before restarting.'
          : 'Скачать установщик для Windows x64 ($size МиБ)? Проверим подпись и запросим подтверждение перед перезапуском.';
    }
    var showHoldHint = false;
    final choice = await showDialog<_Choice>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('tros ${offer.tag}'),
        content: SizedBox(
          width: 410,
          child: SingleChildScrollView(
            child: Text(body, style: TextStyle(color: ctx.mono.fgMuted, height: 1.45)),
          ),
        ),
        actions: [
          MonoButton(
            compact: true,
            label: en ? 'Check again' : 'Проверить ещё раз',
            onPressed: () => Navigator.pop(ctx, _Choice.check),
          ),
          MonoButton(
            compact: true,
            label: en ? 'Later' : 'Позже',
            onPressed: () => Navigator.pop(ctx),
          ),
          if (!portable && ready && hold)
            StatefulBuilder(
              builder: (context, refresh) => ConnectionControl(
                phase: app.runtime.phase,
                animate: true,
                hasProfile: true,
                requireHoldToStop: true,
                holdLabel: showHoldHint
                    ? TrosStrings.of(context).holdToStopAction
                    : (en ? 'Hold to install' : 'Удерживать для установки'),
                holdHint: _message(UpdateIssue.holdToStop, en),
                holdIcon: Icons.download_rounded,
                onShortTapBlocked: () => refresh(() => showHoldHint = true),
                onTap: () {
                  if (ModalRoute.of(ctx)?.isCurrent == true) {
                    Navigator.pop(ctx, _Choice.installHeld);
                  }
                },
                builder: (command, _) => command,
              ),
            )
          else
            MonoButton(
              primary: true,
              compact: true,
              label: portable ? (en ? 'Open GitHub' : 'Открыть GitHub')
                  : ready ? (en ? 'Install and restart' : 'Установить и перезапустить')
                  : (en ? 'Update' : 'Обновить'),
              onPressed: () => Navigator.pop(ctx, portable ? _Choice.openPage
                  : ready ? _Choice.install : _Choice.download),
            ),
        ],
      ),
    );
    if (!context.mounted || choice == null) return;
    final updates = ref.read(appUpdatesProvider.notifier);
    switch (choice) {
      case _Choice.check:
        await updates.check();
      case _Choice.openPage:
        await updates.openRelease(offer);
      case _Choice.download:
        await updates.accept(offer);
        if (!context.mounted) return;
        final current = ref.read(appUpdatesProvider);
        if (current.phase == UpdatePhase.ready && current.offer == offer) {
          await _showOffer(context, ref, offer, ready: true);
        }
      case _Choice.install:
      case _Choice.installHeld:
        await updates.install(
          offer,
          approved: app,
          holdConfirmed: choice == _Choice.installHeld,
        );
    }
  }
}

class _AboutActionRow extends StatelessWidget {
  const _AboutActionRow({
    required this.title,
    this.subtitle,
    required this.trailingIcon,
    required this.onTap,
    this.loading = false,
  });

  final String title;
  final String? subtitle;
  final IconData trailingIcon;
  final VoidCallback onTap;
  final bool loading;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: loading ? null : onTap,
      builder: (context, hover) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
        decoration: BoxDecoration(
          color: hover ? p.surfaceHover : null,
          borderRadius: BorderRadius.circular(8),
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
                      fontSize: 15,
                      fontWeight: FontWeight.w500,
                      color: p.fg,
                    ),
                  ),
                  if (subtitle != null) ...[
                    const SizedBox(height: 4),
                    Text(
                      subtitle!,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontSize: 13, color: p.fgMuted),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(width: 16),
            if (loading)
              SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(
                  strokeWidth: 1.8,
                  color: p.fgMuted,
                ),
              )
            else
              Icon(trailingIcon, size: 18, color: hover ? p.fg : p.fgMuted),
          ],
        ),
      ),
    );
  }
}
