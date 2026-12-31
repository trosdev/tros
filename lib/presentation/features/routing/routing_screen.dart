import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../data/services/ruleset_service.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/routing_rule.dart';
import '../../../engine/platform/windows/windows_file_dialog.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';
import 'route_preview_dialog.dart';

enum RoutingMenuAction {
  importClipboard,
  importFile,
  copyClipboard,
  saveFile,
  updateRuleSets,
  resetDefault,
}

/// Lightweight controller allowing the Settings top header `⋮` menu to trigger
/// Routing screen actions (import/export/reset/update `.srs`) cleanly.
class RoutingHeaderController {
  Future<void> Function(RoutingMenuAction action)? onMenuAction;
}

class RoutingScreen extends ConsumerStatefulWidget {
  const RoutingScreen({
    super.key,
    this.embedded = false,
    this.onOpenAutoSelect,
    this.onOpenSplitTunnel,
    this.headerController,
  });

  final bool embedded;
  final VoidCallback? onOpenAutoSelect;
  final VoidCallback? onOpenSplitTunnel;
  final RoutingHeaderController? headerController;

  @override
  ConsumerState<RoutingScreen> createState() => _RoutingScreenState();
}

class _RoutingScreenState extends ConsumerState<RoutingScreen> {
  String? _statusBanner;

  @override
  void initState() {
    super.initState();
    widget.headerController?.onMenuAction = _handleMenuAction;
  }

  @override
  void didUpdateWidget(covariant RoutingScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.headerController != widget.headerController) {
      if (oldWidget.headerController?.onMenuAction == _handleMenuAction) {
        oldWidget.headerController?.onMenuAction = null;
      }
      widget.headerController?.onMenuAction = _handleMenuAction;
    }
  }

  @override
  void dispose() {
    if (widget.headerController?.onMenuAction == _handleMenuAction) {
      widget.headerController?.onMenuAction = null;
    }
    super.dispose();
  }

  void _flash(String msg) {
    if (!mounted) return;
    setState(() => _statusBanner = msg);
  }

  Future<void> _handleMenuAction(RoutingMenuAction action) async {
    final str = TrosStrings.of(context);
    final ctrl = ref.read(trosProvider.notifier);

    switch (action) {
      case RoutingMenuAction.importClipboard:
        final data = await Clipboard.getData(Clipboard.kTextPlain);
        final raw = data?.text?.trim() ?? '';
        if (raw.isEmpty) {
          _flash(str.clipboardEmpty);
          return;
        }
        try {
          final count = await ctrl.importRoutingRulesFromText(raw);
          _flash(str.routingRulesImportedMsg(count));
        } catch (e) {
          _flash(e.toString());
        }

      case RoutingMenuAction.importFile:
        final path = await WindowsFileDialog.pickOpenFile(
          title: str.routingMenuImportFile,
          filters: [
            ('JSON (*.json)', '*.json'),
            (str.isEn ? 'All files' : 'Все файлы', '*.*'),
          ],
        );
        if (path == null) return;
        try {
          final raw = await File(path).readAsString();
          final count = await ctrl.importRoutingRulesFromText(raw);
          _flash(str.routingRulesImportedMsg(count));
        } catch (e) {
          _flash(e.toString());
        }

      case RoutingMenuAction.copyClipboard:
        final json = ctrl.exportRoutingRulesJson();
        await Clipboard.setData(ClipboardData(text: json));
        _flash(str.routingRulesCopiedMsg);

      case RoutingMenuAction.saveFile:
        final path = await WindowsFileDialog.pickSaveFile(
          title: str.routingMenuSaveFile,
          defaultFileName: 'tros_routing_rules.json',
          filters: [('JSON (*.json)', '*.json')],
        );
        if (path == null) return;
        try {
          final json = ctrl.exportRoutingRulesJson();
          await File(path).writeAsString(json, flush: true);
          _flash(str.routingRulesSavedMsg(path));
        } catch (e) {
          _flash(e.toString());
        }

      case RoutingMenuAction.updateRuleSets:
        final err = await ctrl.updateRuleSets();
        if (mounted) {
          _flash(
            err == null ? str.ruleSetsUpdatedMsg : str.ruleSetsErrorMsg(err),
          );
        }

      case RoutingMenuAction.resetDefault:
        final ok = await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: Text(
              str.routingResetConfirmTitle,
              style: TextStyle(fontSize: 16, color: ctx.mono.fg),
            ),
            content: Text(
              str.routingResetConfirmBody,
              style: TextStyle(fontSize: 13, color: ctx.mono.fgMuted),
            ),
            actions: [
              MonoButton(
                label: str.cancel,
                compact: true,
                onPressed: () => Navigator.of(ctx).pop(false),
              ),
              MonoButton(
                label: str.reset,
                primary: true,
                compact: true,
                onPressed: () => Navigator.of(ctx).pop(true),
              ),
            ],
          ),
        );
        if (ok == true) {
          await ctrl.resetRoutingRulesToDefault();
          _flash(str.routingRulesResetMsg);
        }
    }
  }

  Future<void> _showInfoDialog(String title, String body) {
    final str = TrosStrings.of(context);
    return showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(
          title,
          style: TextStyle(
            fontSize: 16,
            fontWeight: FontWeight.w500,
            color: ctx.mono.fg,
          ),
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Text(
            body,
            style: TextStyle(
              fontSize: 13,
              color: ctx.mono.fgMuted,
              height: 1.45,
            ),
          ),
        ),
        actions: [
          MonoButton(
            label: str.close,
            compact: true,
            onPressed: () => Navigator.of(ctx).pop(),
          ),
        ],
      ),
    );
  }

  Future<void> _changeMode(RoutingMode mode) async {
    final state = ref.read(trosProvider);
    final settings = state.settings;
    if (mode == settings.routingMode) return;
    final str = TrosStrings.of(context);
    if ((mode == RoutingMode.strict || settings.strictPrivacy) &&
        (state.runtime.phase.isActive || state.runtime.phase.isBusy)) {
      _flash(str.isEn ? 'Disconnect first to change strict privacy.'
          : 'Отключите туннель, чтобы изменить строгую приватность.');
      return;
    }
    if (mode == RoutingMode.strict) {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(str.routingModeLabel(mode)),
          content: SizedBox(width: 410, child: Text(str.isEn
              ? 'Use one VLESS + REALITY TCP server with an IPv4 address and native Xray TUN. Remote DNS will replace FakeDNS. Direct routes and LAN access will be suspended.\n\nKill Switch blocks the internet immediately, even when disconnected. It stays on after closing tros and after leaving this mode until you disable it. Windows removes the filters if the service exits.\n\nSites can still use account data and browser location permissions.'
              : 'Нужен один сервер VLESS + REALITY по TCP с IPv4 и прямой Xray TUN. Вместо FakeDNS включится удалённый DNS. Прямые исключения и доступ к LAN приостановятся.\n\nKill Switch сразу закроет доступ в интернет вне туннеля. Он останется включённым после закрытия tros. Для восстановления обычной сети выйдите из режима и отдельно выключите Kill Switch. При остановке службы Windows снимет фильтры.\n\nСайты всё ещё могут узнать местоположение по аккаунту или разрешениям браузера.')),
          actions: [
            MonoButton(label: str.cancel, onPressed: () => Navigator.pop(ctx, false)),
            MonoButton(label: str.isEn ? 'Enable' : 'Включить',
                onPressed: () => Navigator.pop(ctx, true)),
          ],
        ),
      );
      if (!mounted || confirm != true) return;
    }
    final next = ref.read(trosProvider).settings.copyWith(
      routingMode: mode,
      connectionMode: mode == RoutingMode.global ? ConnectionMode.tun : null,
    ).withRequiredProtection;
    final candidate = ref.read(trosProvider).copyWith(settings: next);
    final reason = candidate.selectedXrayPlan?.reason;
    if (mode == RoutingMode.strict && (reason != null || candidate.selectedProfile == null ||
        !candidate.setupPlan.ready)) {
      _flash(reason ?? (str.isEn ? 'Select a compatible profile and install Xray, Wintun and the Windows service first.'
          : 'Сначала выберите совместимый профиль и установите Xray, Wintun и службу Windows.'));
      return;
    }
    await ref.read(trosProvider.notifier).updateSettings(next);
    if (!mounted) return;
    if (ref.read(trosProvider).settings.routingMode != mode) {
      _flash(str.isEn ? 'Could not confirm Kill Switch. Check the Windows service.'
          : 'Не удалось подтвердить Kill Switch. Проверьте службу Windows.');
    } else {
      setState(() => _statusBanner = null);
    }
  }

  Future<void> _showRuleEditorDialog({RoutingRule? existing}) async {
    final str = TrosStrings.of(context);
    final nameCtrl = TextEditingController(text: existing?.name ?? '');
    final patternsCtrl = TextEditingController(
      text: existing != null ? existing.effectivePatterns.join('\n') : '',
    );
    var matchType = existing?.matchType ?? RuleMatchType.domainSuffix;
    var action = existing?.action ?? RoutingAction.direct;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) => Dialog(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    existing == null
                        ? str.newRuleTitle
                        : str.routingEditRuleTitle,
                    style: Theme.of(ctx).textTheme.titleMedium
                        ?.copyWith(fontSize: 16),
                  ),
                  const SizedBox(height: 16),
                  TextField(
                    controller: nameCtrl,
                    decoration: InputDecoration(
                      hintText: str.routingRuleNameLabel,
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 12),
                  MonoSegmentedControl<RoutingAction>(
                    values: RoutingAction.values,
                    selected: action,
                    labelBuilder: str.routingActionLabel,
                    onChanged: (a) => setLocal(() => action = a),
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<RuleMatchType>(
                    initialValue: matchType,
                    isExpanded: true,
                    dropdownColor: ctx.mono.surface,
                    decoration: const InputDecoration(isDense: true),
                    items: RuleMatchType.values
                        .map(
                          (t) => DropdownMenuItem(
                            value: t,
                            child: Text(
                              str.ruleMatchTypeLabel(t),
                              style: TextStyle(
                                fontSize: 13,
                                color: ctx.mono.fg,
                              ),
                            ),
                          ),
                        )
                        .toList(),
                    onChanged: (v) {
                      if (v != null) setLocal(() => matchType = v);
                    },
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: patternsCtrl,
                    minLines: 2,
                    maxLines: 5,
                    style: TrosTheme.monoStyle(ctx, size: 12.5),
                    decoration: InputDecoration(
                      hintText: switch (matchType) {
                        RuleMatchType.domainSuffix =>
                          'example.com\nsub.example.org',
                        RuleMatchType.domainKeyword => 'analytics\ntracker',
                        RuleMatchType.ipCidr => '192.168.1.0/24\n10.0.0.1',
                        RuleMatchType.processName => 'steam.exe\ndiscord.exe',
                        RuleMatchType.ruleSetUrl =>
                          'https://raw.githubusercontent.com/.../ruleset.srs',
                      },
                      helperText: str.routingRulePatternsHint,
                    ),
                  ),
                  const SizedBox(height: 16),
                  Row(
                    children: [
                      if (existing != null && !existing.isBuiltIn)
                        MonoButton(
                          label: str.delete,
                          compact: true,
                          onPressed: () async {
                            await ref
                                .read(trosProvider.notifier)
                                .deleteRoutingRule(existing.id);
                            if (ctx.mounted) Navigator.of(ctx).pop();
                          },
                        ),
                      const Spacer(),
                      MonoButton(
                        label: str.cancel,
                        compact: true,
                        onPressed: () => Navigator.of(ctx).pop(),
                      ),
                      const SizedBox(width: 8),
                      MonoButton(
                        label: existing == null ? str.add : str.save,
                        primary: true,
                        compact: true,
                        onPressed: () async {
                          final rawList = patternsCtrl.text
                              .split(RegExp(r'[\r\n,;]+'))
                              .map((e) => e.trim())
                              .where((e) => e.isNotEmpty)
                              .toList();
                          if (rawList.isEmpty) return;
                          if (matchType == RuleMatchType.processName &&
                              rawList.any((v) => RoutingRule.processPattern(v).isEmpty)) {
                            _flash(str.isEn
                                ? 'Use an .exe name, full path or a folder ending in /.'
                                : 'Укажите имя .exe, полный путь или папку с / в конце.');
                            return;
                          }

                          final ctrl = ref.read(trosProvider.notifier);
                          if (existing == null) {
                            await ctrl.addRoutingRule(
                              name: nameCtrl.text,
                              matchType: matchType,
                              patterns: rawList,
                              action: action,
                            );
                          } else {
                            final normList = rawList
                                .map((e) {
                                  if (matchType == RuleMatchType.processName) {
                                    return RoutingRule.processPattern(e);
                                  }
                                  if (matchType == RuleMatchType.domainSuffix) {
                                    return RoutingRule.normalizeSiteEntry(e);
                                  }
                                  return e;
                                })
                                .where((e) => e.isNotEmpty)
                                .toSet()
                                .toList();
                            if (normList.isEmpty) return;
                            await ctrl.updateRoutingRule(
                              existing.copyWith(
                                name: nameCtrl.text.trim(),
                                matchType: matchType,
                                pattern: normList.first,
                                patterns: normList,
                                action: action,
                              ),
                            );
                          }
                          if (ctx.mounted) Navigator.of(ctx).pop();
                        },
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
    nameCtrl.dispose();
    patternsCtrl.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final (settings, rules, ruleSets, selectedProfile, isUpdatingRuleSets) = ref
        .watch(
          trosProvider.select(
            (s) => (
              s.settings,
              s.rules,
              s.ruleSets,
              s.selectedProfile,
              s.isUpdatingRuleSets,
            ),
          ),
        );
    final ctrl = ref.read(trosProvider.notifier);
    final p = context.mono;
    final str = TrosStrings.of(context);

    final autoSelectSub =
        settings.autoSelectManualOverride && selectedProfile != null
        ? (str.isEn
              ? 'Manual · ${selectedProfile.name}'
              : 'Вручную · ${selectedProfile.name}')
        : str.asGoalTitle(settings.autoSelectGoal);

    final splitSub = str.routingSplitSummary(
      siteMode: settings.siteSplitMode,
      siteCount: settings.siteSplitEntries.length,
      appMode: settings.splitTunnelMode,
      appCount: settings.splitTunnelApps.length,
    );

    final content = Padding(
      padding: const EdgeInsets.symmetric(horizontal: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (!widget.embedded) ...[
            Text(
              str.secRouting,
              style: Theme.of(context).textTheme.headlineMedium,
            ),
            const SizedBox(height: 16),
          ],

          _RoutingDropdownRow<RoutingMode>(
            title: str.routingModeTitle,
            onInfo: () => _showInfoDialog(str.routingModeTitle,
                str.routingModeDesc(settings.routingMode)),
            value: settings.routingMode,
            values: [
              RoutingMode.rule, RoutingMode.global, RoutingMode.strict,
              if (settings.routingMode == RoutingMode.direct) RoutingMode.direct,
            ],
            labelBuilder: str.routingModeLabel,
            onChanged: _changeMode,
          ),
          Divider(color: p.border, height: 1),
          if (selectedProfile != null &&
              ref.watch(trosProvider.select((s) => s.selectedXrayPlan?.native == true)))
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: MonoButton(
                label: str.isEn ? 'Route preview' : 'Проверка маршрута',
                compact: true,
                onPressed: () => showDialog<void>(
                  context: context,
                  builder: (_) => RoutePreviewDialog(
                    buildPreview: () => ctrl.previewConfigFor(selectedProfile).configContent,
                  ),
                ),
              ),
            ),
          if (settings.routingMode == RoutingMode.global && !settings.killSwitch)
            Padding(padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
              child: Text(str.isEn
                  ? 'Direct exceptions are paused. LAN and blocking rules still apply.'
                  : 'Прямые исключения приостановлены. Правила LAN и блокировки остаются в силе.',
                style: TextStyle(fontSize: 12, color: p.fgMuted))),
          if (settings.killSwitch) ...[
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              decoration: BoxDecoration(
                color: p.surface,
                borderRadius: BorderRadius.circular(11),
                border: Border.all(
                  color: p.statusAmber.withValues(alpha: 0.45),
                ),
              ),
              child: Row(
                children: [
                  Icon(Icons.shield_rounded, size: 16, color: p.statusAmber),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      settings.strictPrivacy ? str.routingModeDesc(RoutingMode.strict) : str.routingKsOverrideBanner,
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
          ],

          if (_statusBanner != null || isUpdatingRuleSets) ...[
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: p.surface,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: p.borderStrong),
              ),
              child: Row(
                children: [
                  if (isUpdatingRuleSets) ...[
                    SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(
                        strokeWidth: 1.8,
                        color: p.fgMuted,
                      ),
                    ),
                    const SizedBox(width: 8),
                  ],
                  Expanded(
                    child: Text(
                      isUpdatingRuleSets
                          ? (str.isEn
                                ? 'Updating rule databases (.srs)…'
                                : 'Обновление баз правил (.srs)…')
                          : _statusBanner!,
                      style: TextStyle(fontSize: 12, color: p.fg),
                    ),
                  ),
                  if (!isUpdatingRuleSets)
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
            const SizedBox(height: 8),
          ],

          // 1. Auto select shortcut row (exact Hiddify top row, pure RU/EN)
          _RoutingNavRow(
            title: str.routingAutoSelectRowTitle,
            subtitle: autoSelectSub,
            onTap: widget.onOpenAutoSelect,
          ),
          Divider(color: p.border, height: 1),

          // 2. AmneziaVPN-style Split Tunneling shortcut row with live summary
          _RoutingNavRow(
            title: str.routingSplitRowTitle,
            subtitle: splitSub,
            highlightSub: settings.hasAnySplitTunnel,
            onTap: widget.onOpenSplitTunnel,
          ),
          Divider(color: p.border, height: 1),

          // 3. Resolve destination toggle
          _RoutingToggleRow(
            title: str.resolveDestTitle,
            subtitle: str.resolveDestSub,
            value: settings.resolveDestination,
            onChanged: (v) => ctrl.updateSettings(
              settings.copyWith(resolveDestination: v),
              reconnectIfActive: true,
            ),
          ),
          Divider(color: p.border, height: 1),

          // 4. IPv6 mode selector + info icon
          _RoutingDropdownRow<Ipv6Mode>(
            title: 'IPv6',
            onInfo: () => _showInfoDialog(str.ipv6InfoTitle, str.ipv6InfoBody),
            value: settings.ipv6Mode,
            values: Ipv6Mode.values,
            labelBuilder: str.ipv6ModeLabel,
            onChanged: (v) => ctrl.updateSettings(
              settings.copyWith(ipv6Mode: v),
              reconnectIfActive: true,
            ),
          ),
          Divider(color: p.border, height: 1),

          // 5. Block QUIC selector + info icon
          _RoutingDropdownRow<BlockQuicMode>(
            title: str.blockQuicTitle,
            onInfo: () =>
                _showInfoDialog(str.blockQuicTitle, str.blockQuicInfoBody),
            value: settings.blockQuicMode,
            values: BlockQuicMode.values,
            labelBuilder: str.blockQuicModeLabel,
            onChanged: (v) => ctrl.updateSettings(
              settings.copyWith(blockQuicMode: v),
              reconnectIfActive: true,
            ),
          ),
          Divider(color: p.border, height: 1),

          const SizedBox(height: 16),

          // Rules header + "+ Add rule"
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    str.routingRulesSectionTitle,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                      color: Color.lerp(p.fgMuted, p.fg, 0.45),
                    ),
                  ),
                ),
                MonoButton(
                  label: str.routingAddRuleBtn,
                  icon: Icons.add_rounded,
                  compact: true,
                  onPressed: () => _showRuleEditorDialog(),
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),

          // 6. Reorderable Hiddify-style rules list (4 built-in locked + custom)
          ReorderableListView.builder(
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            buildDefaultDragHandles: false,
            itemCount: rules.length,
            proxyDecorator: (child, index, animation) {
              return Material(
                color: p.surfaceElevated,
                elevation: 4,
                borderRadius: BorderRadius.circular(10),
                child: child,
              );
            },
            onReorderItem: (oldIndex, newIndex) =>
                ctrl.reorderRoutingRules(oldIndex, newIndex),
            itemBuilder: (ctx, idx) {
              final rule = rules[idx];
              return _RoutingRuleTile(
                key: ValueKey(rule.id),
                index: idx,
                rule: rule,
                ruleSets: ruleSets,
                onToggle: (v) => ctrl.toggleRoutingRule(rule.id, v),
                onEdit: rule.isBuiltIn
                    ? null
                    : () => _showRuleEditorDialog(existing: rule),
              );
            },
          ),

          Padding(
            padding: const EdgeInsets.fromLTRB(8, 8, 8, 4),
            child: Text(
              str.routingDragHint,
              style: TextStyle(fontSize: 12, color: p.fgSubtle),
            ),
          ),
        ],
      ),
    );

    if (widget.embedded) return content;

    return SingleChildScrollView(
      padding: const EdgeInsets.fromLTRB(20, 12, 20, 32),
      child: content,
    );
  }
}

class _RoutingNavRow extends StatelessWidget {
  const _RoutingNavRow({
    required this.title,
    required this.subtitle,
    this.highlightSub = false,
    this.onTap,
  });

  final String title;
  final String subtitle;
  final bool highlightSub;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: onTap,
      builder: (context, hover) => TweenAnimationBuilder<double>(
        tween: Tween<double>(end: hover ? 1.0 : 0.0),
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        builder: (context, t, _) {
          return Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
            decoration: BoxDecoration(
              color: p.surfaceHover.withValues(alpha: t * 0.75),
              borderRadius: BorderRadius.circular(10),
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
                          fontSize: 14,
                          fontWeight: FontWeight.w400,
                          color: p.fg,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        subtitle,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          color: highlightSub
                              ? Color.lerp(p.fgMuted, p.fg, 0.55)
                              : p.fgMuted,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                Icon(
                  Icons.chevron_right_rounded,
                  size: 19,
                  color: Color.lerp(p.fgMuted, p.fg, 0.25),
                ),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _RoutingToggleRow extends StatelessWidget {
  const _RoutingToggleRow({
    required this.title,
    required this.subtitle,
    required this.value,
    required this.onChanged,
  });

  final String title;
  final String subtitle;
  final bool value;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: () => onChanged(!value),
      builder: (context, hover) => TweenAnimationBuilder<double>(
        tween: Tween<double>(end: hover ? 1.0 : 0.0),
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        builder: (context, t, _) {
          return Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
            decoration: BoxDecoration(
              color: p.surfaceHover.withValues(alpha: t * 0.75),
              borderRadius: BorderRadius.circular(10),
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
                          fontSize: 14,
                          fontWeight: FontWeight.w400,
                          color: p.fg,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        subtitle,
                        style: TextStyle(
                          fontSize: 12,
                          color: p.fgMuted,
                          height: 1.32,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 16),
                MonoSwitch(value: value, onChanged: onChanged),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _RoutingDropdownRow<T> extends StatelessWidget {
  const _RoutingDropdownRow({
    required this.title,
    required this.onInfo,
    required this.value,
    required this.values,
    required this.labelBuilder,
    required this.onChanged,
  });

  final String title;
  final VoidCallback onInfo;
  final T value;
  final List<T> values;
  final String Function(T) labelBuilder;
  final ValueChanged<T> onChanged;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
      child: Row(
        children: [
          Text(
            title,
            style: TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w400,
              color: p.fg,
            ),
          ),
          const SizedBox(width: 8),
          InkWell(
            borderRadius: BorderRadius.circular(12),
            onTap: onInfo,
            child: Padding(
              padding: const EdgeInsets.all(4),
              child: Icon(
                Icons.info_outline_rounded,
                size: 15,
                color: p.fgMuted,
              ),
            ),
          ),
          const Spacer(),
          PopupMenuButton<T>(
            initialValue: value,
            onSelected: onChanged,
            itemBuilder: (_) => values.map((item) {
              final selected = item == value;
              return PopupMenuItem<T>(
                value: item,
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        labelBuilder(item),
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: selected
                              ? FontWeight.w600
                              : FontWeight.w400,
                          color: p.fg,
                        ),
                      ),
                    ),
                    if (selected) ...[
                      const SizedBox(width: 8),
                      Icon(Icons.check_rounded, size: 16, color: p.fg),
                    ],
                  ],
                ),
              );
            }).toList(),
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(8),
                color: p.surfaceElevated.withValues(alpha: 0.55),
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    labelBuilder(value),
                    style: TextStyle(fontSize: 13, color: p.fg),
                  ),
                  const SizedBox(width: 4),
                  Icon(
                    Icons.arrow_drop_down_rounded,
                    size: 18,
                    color: p.fgMuted,
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _RoutingRuleTile extends StatelessWidget {
  const _RoutingRuleTile({
    super.key,
    required this.index,
    required this.rule,
    required this.ruleSets,
    required this.onToggle,
    this.onEdit,
  });

  final int index;
  final RoutingRule rule;
  final RuleSetPaths ruleSets;
  final ValueChanged<bool> onToggle;
  final VoidCallback? onEdit;

  List<(String label, int count)> _buildChips(TrosStrings str) {
    final r = rule;
    if (r.builtInKey == BuiltInRuleKeys.lan) {
      return [
        (
          str.ruleChipLabel(RuleMatchType.ipCidr),
          BuiltInRuleKeys.lanCidrs.length,
        ),
      ];
    }
    if (r.builtInKey == BuiltInRuleKeys.ru) {
      final srsCount =
          (ruleSets.geositeRuSrs != null ? 1 : 0) +
          (ruleSets.geoipRuSrs != null ? 1 : 0);
      return [
        if (srsCount > 0) (str.routingRuleSetChip, srsCount),
        (
          str.ruleChipLabel(RuleMatchType.domainSuffix),
          BuiltInRuleKeys.ruDomainSuffixes.length,
        ),
      ];
    }
    if (r.builtInKey == BuiltInRuleKeys.microsoft) {
      return [
        (
          str.ruleChipLabel(RuleMatchType.domainSuffix),
          BuiltInRuleKeys.microsoftDomainSuffixes.length,
        ),
      ];
    }
    if (r.builtInKey == BuiltInRuleKeys.ads) {
      if (ruleSets.geositeAdsSrs != null) {
        return [(str.routingRuleSetChip, 1)];
      }
      return [
        (
          str.ruleChipLabel(RuleMatchType.domainSuffix),
          BuiltInRuleKeys.basicAdDomains.length,
        ),
      ];
    }
    return [(str.ruleChipLabel(r.matchType), r.effectivePatterns.length)];
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final r = rule;

    final (actionIcon, actionColor) = switch (r.action) {
      RoutingAction.direct => (Icons.north_east_rounded, p.statusGreen),
      RoutingAction.block => (Icons.block_rounded, p.statusRed),
      RoutingAction.proxy => (
        Icons.bolt_rounded,
        Color.lerp(p.fgMuted, p.fg, 0.7)!,
      ),
    };

    final title = r.isBuiltIn
        ? str.builtInRuleTitle(r.builtInKey, r.displayName)
        : r.displayName;
    final chips = _buildChips(str);

    return TrosAction(
      onTap: onEdit,
      builder: (context, hover) => TweenAnimationBuilder<double>(
        tween: Tween<double>(end: hover ? 1.0 : 0.0),
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        builder: (context, t, _) {
          return Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 12),
            decoration: BoxDecoration(
              color: p.surfaceHover.withValues(alpha: t * 0.7),
              borderRadius: BorderRadius.circular(10),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                ReorderableDragStartListener(
                  index: index,
                  child: MouseRegion(
                    cursor: SystemMouseCursors.grab,
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 8,
                      ),
                      child: Icon(
                        Icons.drag_handle_rounded,
                        size: 18,
                        color: p.fgMuted,
                      ),
                    ),
                  ),
                ),
                if (r.isBuiltIn) ...[
                  Icon(Icons.lock_outline_rounded, size: 14, color: p.fgSubtle),
                  const SizedBox(width: 8),
                ] else
                  const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(actionIcon, size: 12.5, color: actionColor),
                          const SizedBox(width: 4),
                          Text(
                            str.routingActionLabel(r.action),
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w500,
                              color: actionColor,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      Text(
                        title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w400,
                          color: r.enabled ? p.fg : p.fgMuted,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: chips.map((chip) {
                          return Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 4,
                            ),
                            decoration: BoxDecoration(
                              color: p.surfaceElevated,
                              borderRadius: BorderRadius.circular(6),
                            ),
                            child: Text(
                              '${chip.$1} · ${chip.$2}',
                              style: TextStyle(fontSize: 12, color: p.fgMuted),
                            ),
                          );
                        }).toList(),
                      ),
                    ],
                  ),
                ),
                if (!r.isBuiltIn && onEdit != null) ...[
                  const SizedBox(width: 8),
                  TrosIconButton(
                    icon: Icons.edit_outlined,
                    size: 16,
                    boxSize: 30,
                    onPressed: onEdit!,
                  ),
                ],
                const SizedBox(width: 8),
                MonoSwitch(value: r.enabled, onChanged: onToggle),
              ],
            ),
          );
        },
      ),
    );
  }
}
