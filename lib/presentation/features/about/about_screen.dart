import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../data/services/diagnostic_report_sanitizer.dart';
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
                    title: str.openWorkDirRow,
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
