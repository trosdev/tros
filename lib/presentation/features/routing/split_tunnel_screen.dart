import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../data/services/routing_rules_codec.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/routing_rule.dart';
import '../../../engine/platform/windows/windows_file_dialog.dart';
import '../../../engine/platform/windows/windows_process_list.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

/// AmneziaVPN-style Split Tunneling screen with two dedicated tabs:
/// 1) Sites (domains + IP/CIDR, one-click presets, AmneziaVPN .json import/export)
/// 2) Apps (case-insensitive Windows `process_name`, running-app picker + .exe browse)
class SplitTunnelScreen extends ConsumerStatefulWidget {
  const SplitTunnelScreen({super.key});

  @override
  ConsumerState<SplitTunnelScreen> createState() => _SplitTunnelScreenState();
}

class _SplitTunnelScreenState extends ConsumerState<SplitTunnelScreen> {
  int _tabIndex = 0; // 0 = Sites, 1 = Apps
  final _siteInputCtrl = TextEditingController();
  final _appInputCtrl = TextEditingController();
  String? _statusBanner;

  @override
  void dispose() {
    _siteInputCtrl.dispose();
    _appInputCtrl.dispose();
    super.dispose();
  }

  void _flash(String message) {
    if (!mounted) return;
    setState(() => _statusBanner = message);
  }

  Future<void> _addTypedSites() async {
    final raw = _siteInputCtrl.text.trim();
    if (raw.isEmpty) return;
    final parts = raw.split(RegExp(r'[\r\n,; ]+'));
    final added = await ref
        .read(trosProvider.notifier)
        .addSiteSplitEntries(parts);
    _siteInputCtrl.clear();
    if (added > 0 && mounted) {
      _flash(TrosStrings.of(context).splitSitesImportedMsg(added));
    }
  }

  Future<void> _addPreset(SplitSitePreset preset) async {
    final added = await ref
        .read(trosProvider.notifier)
        .addSiteSplitEntries(preset.entries);
    if (mounted) {
      final str = TrosStrings.of(context);
      _flash(
        added > 0
            ? str.splitSitesImportedMsg(added)
            : (str.isEn
                  ? 'All domains from this preset are already in the list.'
                  : 'Все домены этого набора уже есть в списке.'),
      );
    }
  }

  Future<void> _importAmneziaFromFile() async {
    final str = TrosStrings.of(context);
    final path = await WindowsFileDialog.pickOpenFile(
      title: str.splitImportAmneziaFile,
      filters: [
        (str.isEn ? 'JSON / Text lists' : 'Списки JSON / TXT', '*.json;*.txt'),
        (str.isEn ? 'All files' : 'Все файлы', '*.*'),
      ],
    );
    if (path == null) return;
    try {
      final raw = await File(path).readAsString();
      final count = await ref
          .read(trosProvider.notifier)
          .importAmneziaSitesFromText(raw);
      if (mounted) {
        _flash(
          count > 0
              ? str.splitSitesImportedMsg(count)
              : str.splitSitesNoValidMsg,
        );
      }
    } catch (e) {
      _flash(e.toString());
    }
  }

  Future<void> _importSitesFromClipboard() async {
    final str = TrosStrings.of(context);
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text?.trim() ?? '';
    if (text.isEmpty) {
      _flash(str.clipboardEmpty);
      return;
    }
    final count = await ref
        .read(trosProvider.notifier)
        .importAmneziaSitesFromText(text);
    if (mounted) {
      _flash(
        count > 0 ? str.splitSitesImportedMsg(count) : str.splitSitesNoValidMsg,
      );
    }
  }

  Future<void> _exportSitesToFile(List<String> entries) async {
    final str = TrosStrings.of(context);
    final path = await WindowsFileDialog.pickSaveFile(
      title: str.splitExportJson,
      defaultFileName: 'tros_sites.json',
      filters: [('JSON (*.json)', '*.json')],
    );
    if (path == null) return;
    try {
      final json = RoutingRulesCodec.exportAmneziaSiteListJson(entries);
      await File(path).writeAsString(json, flush: true);
      if (mounted) {
        _flash(str.routingRulesSavedMsg(path));
      }
    } catch (e) {
      _flash(e.toString());
    }
  }

  Future<void> _addTypedApps() async {
    final raw = _appInputCtrl.text.trim();
    if (raw.isEmpty) return;
    final parts = raw.split(RegExp(r'[\r\n,;]+'));
    if (parts.any((p) => p.trim().isNotEmpty && RoutingRule.processPattern(p).isEmpty)) {
      _flash(TrosStrings.of(context).isEn
          ? 'Use an .exe name, full path or a folder ending in /.'
          : 'Укажите имя .exe, полный путь или папку с / в конце.');
      return;
    }
    await ref.read(trosProvider.notifier).addAppSplitEntries(parts);
    if (mounted) _appInputCtrl.clear();
  }

  Future<void> _browseExeFile() async {
    final str = TrosStrings.of(context);
    final path = await WindowsFileDialog.pickOpenFile(
      title: str.splitBrowseExeBtn,
      filters: [
        (
          str.isEn
              ? 'Windows applications (*.exe)'
              : 'Программы Windows (*.exe)',
          '*.exe',
        ),
        (str.isEn ? 'All files' : 'Все файлы', '*.*'),
      ],
    );
    if (path == null) return;
    if (!mounted) return;
    final native = ref.read(trosProvider).settings.effectiveForCore.xrayTunMode == XrayTunMode.native;
    final norm = native ? RoutingRule.processPattern(path) : RoutingRule.processBasename(path);
    if (norm.isNotEmpty) {
      await ref.read(trosProvider.notifier).addAppSplitEntries([norm]);
    }
  }

  Future<void> _pickFromRunningApps(List<String> alreadyAdded) async {
    final str = TrosStrings.of(context);
    final running = WindowsProcessList.listRunningApps();
    final existingSet = alreadyAdded
        .map(RoutingRule.normalizeProcessName)
        .toSet();
    final selected = <String>{};
    var query = '';

    final confirmed = await showDialog<List<String>>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) {
          final p = ctx.mono;
          final filtered = running.where((exe) {
            if (query.isEmpty) return true;
            return exe.toLowerCase().contains(query.toLowerCase());
          }).toList();

          return Dialog(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 440, maxHeight: 540),
              child: Padding(
                padding: const EdgeInsets.all(20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      str.splitRunningDialogTitle,
                      style: Theme.of(ctx).textTheme.titleMedium
                          ?.copyWith(fontSize: 16),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      onChanged: (v) => setLocal(() => query = v.trim()),
                      style: TrosTheme.monoStyle(ctx, size: 12.5),
                      decoration: InputDecoration(
                        hintText: str.splitRunningSearchHint,
                        prefixIcon: const Icon(Icons.search_rounded, size: 18),
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Flexible(
                      child: filtered.isEmpty
                          ? Padding(
                              padding: const EdgeInsets.symmetric(vertical: 28),
                              child: Center(
                                child: Text(
                                  str.splitRunningEmpty,
                                  style: TextStyle(
                                    fontSize: 13,
                                    color: p.fgMuted,
                                  ),
                                ),
                              ),
                            )
                          : ListView.builder(
                              shrinkWrap: true,
                              itemCount: filtered.length,
                              itemBuilder: (_, idx) {
                                final exe = filtered[idx];
                                final already = existingSet.contains(exe.toLowerCase());
                                final checked =
                                    already || selected.contains(exe);
                                return InkWell(
                                  borderRadius: BorderRadius.circular(8),
                                  onTap: already
                                      ? null
                                      : () => setLocal(() {
                                          if (selected.contains(exe)) {
                                            selected.remove(exe);
                                          } else {
                                            selected.add(exe);
                                          }
                                        }),
                                  child: Padding(
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 8,
                                      vertical: 8,
                                    ),
                                    child: Row(
                                      children: [
                                        Icon(
                                          checked
                                              ? Icons.check_box_rounded
                                              : Icons
                                                    .check_box_outline_blank_rounded,
                                          size: 18,
                                          color: already
                                              ? p.fgSubtle
                                              : (checked ? p.fg : p.fgMuted),
                                        ),
                                        const SizedBox(width: 8),
                                        Expanded(
                                          child: Text(
                                            exe,
                                            style: TrosTheme.monoStyle(
                                              ctx,
                                              size: 12.5,
                                              color: already
                                                  ? p.fgSubtle
                                                  : p.fg,
                                            ),
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                );
                              },
                            ),
                    ),
                    const SizedBox(height: 12),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.end,
                      children: [
                        MonoButton(
                          label: str.cancel,
                          compact: true,
                          onPressed: () => Navigator.of(ctx).pop(),
                        ),
                        const SizedBox(width: 8),
                        MonoButton(
                          label: selected.isEmpty
                              ? str.add
                              : '${str.add} (${selected.length})',
                          primary: true,
                          compact: true,
                          onPressed: selected.isEmpty
                              ? null
                              : () => Navigator.of(ctx).pop(selected.toList()),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          );
        },
      ),
    );

    if (confirmed != null && confirmed.isNotEmpty) {
      await ref.read(trosProvider.notifier).addAppSplitEntries(confirmed);
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = ref.watch(trosProvider.select((st) => st.settings));
    final ctrl = ref.read(trosProvider.notifier);
    final p = context.mono;
    final str = TrosStrings.of(context);

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (s.killSwitch) ...[
            _InfoBanner(
              icon: Icons.shield_rounded,
              color: p.statusAmber,
              text: str.routingKsOverrideBanner,
            ),
            const SizedBox(height: 12),
          ],

          // Top 2-tab switcher: Sites | Apps
          MonoSegmentedControl<int>(
            values: const [0, 1],
            selected: _tabIndex,
            labelBuilder: (idx) => idx == 0
                ? '${str.splitTabSites} (${s.siteSplitEntries.length})'
                : '${str.splitTabApps} (${s.splitTunnelApps.length})',
            onChanged: (idx) => setState(() {
              _tabIndex = idx;
              _statusBanner = null;
            }),
          ),

          if (_statusBanner != null) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: p.surface,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: p.borderStrong),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      _statusBanner!,
                      style: TextStyle(fontSize: 12, color: p.fg),
                    ),
                  ),
                  GestureDetector(
                    onTap: () => setState(() => _statusBanner = null),
                    child: Icon(
                      Icons.close_rounded,
                      size: 15,
                      color: p.fgMuted,
                    ),
                  ),
                ],
              ),
            ),
          ],

          const SizedBox(height: 16),

          if (_tabIndex == 0)
            _buildSitesTab(context, s: s, str: str, ctrl: ctrl)
          else
            _buildAppsTab(context, s: s, str: str, ctrl: ctrl),

          const SizedBox(height: 16),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Text(
              str.splitPriorityFootnote,
              style: TextStyle(fontSize: 12, color: p.fgSubtle, height: 1.4),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSitesTab(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) {
    final p = context.mono;
    final enabled = s.siteSplitMode != SplitTunnelMode.disabled;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // Master toggle
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          decoration: BoxDecoration(
            color: p.surface,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: p.borderStrong),
          ),
          child: Row(
            children: [
              Icon(Icons.language_rounded, size: 20, color: p.fgMuted),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      str.splitSitesToggleTitle,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w500,
                        color: p.fg,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      str.splitSitesToggleSub,
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              MonoSwitch(
                value: enabled,
                onChanged: (v) => ctrl.setSiteSplitMode(
                  v ? SplitTunnelMode.include : SplitTunnelMode.disabled,
                ),
              ),
            ],
          ),
        ),

        if (enabled) ...[
          const SizedBox(height: 12),
          _SplitModeRadioCard(
            title: str.splitSitesIncludeTitle,
            subtitle: str.splitSitesIncludeSub,
            selected: s.siteSplitMode == SplitTunnelMode.include,
            onTap: () => ctrl.setSiteSplitMode(SplitTunnelMode.include),
          ),
          const SizedBox(height: 8),
          _SplitModeRadioCard(
            title: str.splitSitesExcludeTitle,
            subtitle: str.splitSitesExcludeSub,
            selected: s.siteSplitMode == SplitTunnelMode.exclude,
            onTap: () => ctrl.setSiteSplitMode(SplitTunnelMode.exclude),
          ),
          const SizedBox(height: 16),

          // Manual domain / IP input
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _siteInputCtrl,
                  onSubmitted: (_) => _addTypedSites(),
                  style: TrosTheme.monoStyle(context, size: 12.5),
                  decoration: InputDecoration(
                    hintText: str.splitSitesInputHint,
                    isDense: true,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              MonoButton(
                label: str.add,
                primary: true,
                compact: true,
                onPressed: _addTypedSites,
              ),
            ],
          ),

          const SizedBox(height: 16),

          // Quick one-click preset packs
          Text(
            str.splitQuickPresetsTitle,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: p.fgMuted,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: SplitSitePreset.all.map((preset) {
              return _PresetChipButton(
                label: str.isEn ? preset.labelEn : preset.labelRu,
                onTap: () => _addPreset(preset),
              );
            }).toList(),
          ),

          const SizedBox(height: 16),

          // AmneziaVPN .json Import / Export toolbar
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              MonoButton(
                label: str.splitImportAmneziaFile,
                icon: Icons.file_open_outlined,
                compact: true,
                onPressed: _importAmneziaFromFile,
              ),
              MonoButton(
                label: str.splitImportClip,
                icon: Icons.content_paste_rounded,
                compact: true,
                onPressed: _importSitesFromClipboard,
              ),
              if (s.siteSplitEntries.isNotEmpty) ...[
                MonoButton(
                  label: str.splitExportJson,
                  icon: Icons.save_alt_rounded,
                  compact: true,
                  onPressed: () => _exportSitesToFile(s.siteSplitEntries),
                ),
                MonoButton(
                  label: str.splitClearAll,
                  icon: Icons.delete_outline_rounded,
                  compact: true,
                  onPressed: () => ctrl.clearSiteSplitEntries(),
                ),
              ],
            ],
          ),

          const SizedBox(height: 16),
          Divider(color: p.border, height: 1),
          const SizedBox(height: 8),

          if (s.siteSplitEntries.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 16, horizontal: 4),
              child: Text(
                str.splitSitesEmpty,
                style: TextStyle(fontSize: 13, color: p.fgMuted),
              ),
            )
          else
            Column(
              children: s.siteSplitEntries.map((entry) {
                final isIp = RoutingRule.isIpOrCidr(entry);
                return Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    border: Border(bottom: BorderSide(color: p.border)),
                  ),
                  child: Row(
                    children: [
                      Expanded(
                        child: Text(
                          entry,
                          style: TrosTheme.monoStyle(context, size: 12.5),
                        ),
                      ),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: p.surfaceElevated,
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: Text(
                          isIp ? str.splitSiteTypeIp : str.splitSiteTypeDomain,
                          style: TextStyle(fontSize: 11, color: p.fgMuted),
                        ),
                      ),
                      const SizedBox(width: 8),
                      TrosIconButton(
                        icon: Icons.close_rounded,
                        size: 16,
                        boxSize: 28,
                        onPressed: () => ctrl.removeSiteSplitEntry(entry),
                      ),
                    ],
                  ),
                );
              }).toList(),
            ),
        ],
      ],
    );
  }

  Widget _buildAppsTab(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) {
    final p = context.mono;
    final enabled = s.splitTunnelMode != SplitTunnelMode.disabled;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (enabled && s.connectionMode != ConnectionMode.tun) ...[
          _InfoBanner(
            icon: Icons.info_outline_rounded,
            color: p.statusAmber,
            text: str.splitAppsTunRequiredBanner,
            actionLabel: str.splitEnableTunBtn,
            onAction: () => ctrl.updateSettings(
              s.copyWith(connectionMode: ConnectionMode.tun),
              reconnectIfActive: true,
            ),
          ),
          const SizedBox(height: 12),
        ],

        // Master toggle
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          decoration: BoxDecoration(
            color: p.surface,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: p.borderStrong),
          ),
          child: Row(
            children: [
              Icon(Icons.apps_rounded, size: 20, color: p.fgMuted),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      str.splitAppsToggleTitle,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w500,
                        color: p.fg,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      str.splitAppsToggleSub,
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              MonoSwitch(
                value: enabled,
                onChanged: (v) => ctrl.setAppSplitMode(
                  v ? SplitTunnelMode.exclude : SplitTunnelMode.disabled,
                ),
              ),
            ],
          ),
        ),

        if (enabled) ...[
          const SizedBox(height: 12),
          _SplitModeRadioCard(
            title: str.splitAppsIncludeTitle,
            subtitle: str.splitAppsIncludeSub,
            selected: s.splitTunnelMode == SplitTunnelMode.include,
            onTap: () => ctrl.setAppSplitMode(SplitTunnelMode.include),
          ),
          const SizedBox(height: 8),
          _SplitModeRadioCard(
            title: str.splitAppsExcludeTitle,
            subtitle: str.splitAppsExcludeSub,
            selected: s.splitTunnelMode == SplitTunnelMode.exclude,
            onTap: () => ctrl.setAppSplitMode(SplitTunnelMode.exclude),
          ),
          const SizedBox(height: 8),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 4),
            child: Text(
              str.splitAppsProcessNote,
              style: TextStyle(fontSize: 12, color: p.fgSubtle, height: 1.35),
            ),
          ),
          const SizedBox(height: 16),

          // Manual .exe input
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _appInputCtrl,
                  onSubmitted: (_) => _addTypedApps(),
                  style: TrosTheme.monoStyle(context, size: 12.5),
                  decoration: InputDecoration(
                    hintText: ref.watch(trosProvider.select((s) => s.settings.effectiveForCore.xrayTunMode)) ==
                            XrayTunMode.native
                        ? 'Discord.exe, C:/Games/Steam.exe, C:/Games/'
                        : str.splitAppsInputHint,
                    isDense: true,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              MonoButton(
                label: str.add,
                primary: true,
                compact: true,
                onPressed: _addTypedApps,
              ),
            ],
          ),
          const SizedBox(height: 8),

          // Running Windows apps + Browse .exe toolbar
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              if (Platform.isWindows) ...[
                MonoButton(
                  label: str.splitPickRunningBtn,
                  icon: Icons.window_rounded,
                  compact: true,
                  onPressed: () => _pickFromRunningApps(s.splitTunnelApps),
                ),
                MonoButton(
                  label: str.splitBrowseExeBtn,
                  icon: Icons.folder_open_rounded,
                  compact: true,
                  onPressed: _browseExeFile,
                ),
              ],
              if (s.splitTunnelApps.isNotEmpty)
                MonoButton(
                  label: str.splitClearAll,
                  icon: Icons.delete_outline_rounded,
                  compact: true,
                  onPressed: () => ctrl.clearAppSplitEntries(),
                ),
            ],
          ),

          const SizedBox(height: 16),
          Divider(color: p.border, height: 1),
          const SizedBox(height: 8),

          if (s.splitTunnelApps.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 16, horizontal: 4),
              child: Text(
                str.splitAppsEmpty,
                style: TextStyle(fontSize: 13, color: p.fgMuted),
              ),
            )
          else
            Column(
              children: s.splitTunnelApps.map((exe) {
                return Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    border: Border(bottom: BorderSide(color: p.border)),
                  ),
                  child: Row(
                    children: [
                      Icon(Icons.terminal_rounded, size: 16, color: p.fgMuted),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          exe,
                          style: TrosTheme.monoStyle(context, size: 12.5),
                        ),
                      ),
                      TrosIconButton(
                        icon: Icons.close_rounded,
                        size: 16,
                        boxSize: 28,
                        onPressed: () => ctrl.removeAppSplitEntry(exe),
                      ),
                    ],
                  ),
                );
              }).toList(),
            ),
        ],
      ],
    );
  }
}

class _SplitModeRadioCard extends StatelessWidget {
  const _SplitModeRadioCard({
    required this.title,
    required this.subtitle,
    required this.selected,
    required this.onTap,
  });

  final String title;
  final String subtitle;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: onTap,
      builder: (context, hover) => AnimatedContainer(
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        decoration: BoxDecoration(
          color: hover
              ? p.surfaceHover
              : (selected
                    ? p.surfaceElevated.withValues(alpha: 0.72)
                    : p.surface),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(
            color: selected ? p.fg.withValues(alpha: 0.4) : p.border,
          ),
        ),
        child: Row(
          children: [
            SizedBox(
              width: 20,
              height: 20,
              child: Center(
                child: Container(
                  width: 17,
                  height: 17,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    border: Border.all(
                      color: selected
                          ? p.fg
                          : p.fgMuted.withValues(alpha: 0.65),
                      width: selected ? 2.0 : 1.5,
                    ),
                  ),
                  child: selected
                      ? Center(
                          child: Container(
                            width: 7.5,
                            height: 7.5,
                            decoration: BoxDecoration(
                              shape: BoxShape.circle,
                              color: p.fg,
                            ),
                          ),
                        )
                      : null,
                ),
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: TextStyle(
                      fontSize: 14,
                      fontWeight: selected ? FontWeight.w500 : FontWeight.w400,
                      color: p.fg,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    subtitle,
                    style: TextStyle(
                      fontSize: 12,
                      color: p.fgMuted,
                      height: 1.3,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _PresetChipButton extends StatelessWidget {
  const _PresetChipButton({required this.label, required this.onTap});

  final String label;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: onTap,
      builder: (context, hover) => AnimatedContainer(
        duration: TrosL10nScope.motionDuration(context, 120),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        decoration: BoxDecoration(
          color: hover ? p.surfaceHover : p.surfaceElevated,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: p.borderStrong),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.add_rounded, size: 14, color: p.fgMuted),
            const SizedBox(width: 4),
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                color: p.fg,
                fontWeight: FontWeight.w500,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _InfoBanner extends StatelessWidget {
  const _InfoBanner({
    required this.icon,
    required this.color,
    required this.text,
    this.actionLabel,
    this.onAction,
  });

  final IconData icon;
  final Color color;
  final String text;
  final String? actionLabel;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Container(
      padding: const EdgeInsets.fromLTRB(16, 8, 8, 8),
      decoration: BoxDecoration(
        color: p.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Row(
        children: [
          Icon(icon, size: 16, color: color),
          const SizedBox(width: 8),
          Expanded(
            child: Text(text, style: TextStyle(fontSize: 12, color: p.fgMuted)),
          ),
          if (actionLabel != null && onAction != null) ...[
            const SizedBox(width: 8),
            MonoButton(label: actionLabel!, compact: true, onPressed: onAction),
          ],
        ],
      ),
    );
  }
}
