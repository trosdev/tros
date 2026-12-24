import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../app/windows_setup.dart';
import '../../../data/services/device_identity_service.dart';
import '../../../data/services/dns_probe_service.dart';
import '../../../data/services/leak_check_service.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/auto_select_config.dart';
import '../../../domain/models/chain_config.dart';
import '../../../domain/models/connection_state.dart';
import '../../../domain/models/dns_config.dart';
import '../../../domain/models/inbounds_config.dart';
import '../../../domain/models/server_profile.dart';
import '../../../domain/models/tls_tricks_config.dart';
import '../../../domain/models/vpn_core_type.dart';
import '../../../engine/contracts/core_adapter.dart';
import '../../../engine/platform/windows/windows_autostart.dart';
import '../../../engine/platform/windows/windows_service_client.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';
import '../routing/routing_screen.dart';
import '../routing/split_tunnel_screen.dart';

enum _SettingsSection {
  general,
  deviceInfo,
  chain,
  killSwitch,
  autoSelect,
  routing,
  splitTunnel,
  dns,
  inbounds,
  tlsDpi,
  engine,
}

class SettingsScreen extends ConsumerStatefulWidget {
  const SettingsScreen({super.key, this.openEngine = false});
  final bool openEngine;

  @override
  ConsumerState<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends ConsumerState<SettingsScreen> {
  late _SettingsSection? _activeSection = widget.openEngine
      ? _SettingsSection.engine
      : null;
  _SettingsSection? _returnSection;
  final _routingHeaderCtrl = RoutingHeaderController();
  bool _showProxyPassword = false;

  Future<void> _installService() async {
    final issue = await ref.read(trosProvider.notifier).installWindowsService();
    if (!mounted || issue == null || issue == SetupIssue.busy) return;
    final str = TrosStrings.of(context);
    final message = switch (issue) {
      SetupIssue.permission => str.isEn
          ? 'To install the service, choose Yes in the Windows administrator prompt.'
          : 'Нужны права администратора. Выберите «Да» в окне Windows.',
      SetupIssue.missingService => str.isEn
          ? 'Restore cores/tros-service.exe from the tros installer.'
          : 'Восстановите cores/tros-service.exe из установщика tros.',
      _ => str.isEn ? 'Could not start the Windows service.' : 'Не удалось запустить службу Windows.',
    };
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: Text(message),
      action: SnackBarAction(label: str.retryAction, onPressed: () {
        if (mounted) unawaited(_installService());
      }),
    ));
  }

  String _sectionTitle(TrosStrings str, _SettingsSection sec) => switch (sec) {
    _SettingsSection.general => str.secGeneral,
    _SettingsSection.deviceInfo => str.secDeviceInfo,
    _SettingsSection.chain => str.secChain,
    _SettingsSection.killSwitch => str.secKillSwitch,
    _SettingsSection.autoSelect => str.secAutoSelect,
    _SettingsSection.routing => str.secRouting,
    _SettingsSection.splitTunnel => str.routingSplitRowTitle,
    _SettingsSection.dns => str.secDns,
    _SettingsSection.inbounds => str.secInbounds,
    _SettingsSection.tlsDpi => str.secTlsTricks,
    _SettingsSection.engine => str.secEngine,
  };

  @override
  Widget build(BuildContext context) {
    final (
      s,
      coreBinaries,
      coresDirectory,
      serviceStatus,
      isManagingService,
      downloadingCore,
      isTestingSpeed,
      hasProfiles,
      profiles,
      selectedProfile,
      warpAccount,
      isRegisteringWarp,
      firewallCheck,
      isCheckingFirewall,
    ) = ref.watch(
      trosProvider.select(
        (st) => (
          st.settings,
          st.coreBinaries,
          st.coresDirectory,
          st.serviceStatus,
          st.isManagingService,
          st.downloadingCore,
          st.isTestingSpeed,
          st.profiles.isNotEmpty,
          st.profiles,
          st.selectedProfile,
          st.warpAccount,
          st.isRegisteringWarp,
          st.firewallCheck,
          st.isCheckingFirewall,
        ),
      ),
    );
    final ctrl = ref.read(trosProvider.notifier);
    final p = context.mono;
    final str = TrosStrings.of(context);
    final edge = TrosTheme.edge(MediaQuery.sizeOf(context).width);
    if (_activeSection != null) {
      final section = _activeSection!;
      final isHiddifyList = section != _SettingsSection.engine;
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: EdgeInsets.fromLTRB(edge - 8, 20, edge, 16),
            child: Row(
              children: [
                TrosIconButton(
                  icon: Icons.arrow_back_rounded,
                  tooltip: str.backToSettings,
                  onPressed: () => setState(() {
                    if (_returnSection != null) {
                      _activeSection = _returnSection;
                      _returnSection = null;
                    } else {
                      _activeSection = null;
                    }
                  }),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    _sectionTitle(str, section),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.headlineMedium,
                  ),
                ),
                if (section == _SettingsSection.chain)
                  TrosIconButton(
                    icon: Icons.settings_outlined,
                    tooltip: str.warpSettingsTitle,
                    loading: isRegisteringWarp,
                    onPressed: () => _showWarpSettingsDialog(
                      context: context,
                      s: s,
                      warpAccount: warpAccount,
                      str: str,
                      ctrl: ctrl,
                    ),
                  ),
                if (section == _SettingsSection.routing)
                  PopupMenuButton<RoutingMenuAction>(
                    tooltip: str.more,
                    onSelected: (action) =>
                        _routingHeaderCtrl.onMenuAction?.call(action),
                    itemBuilder: (_) => [
                      PopupMenuItem(
                        value: RoutingMenuAction.importClipboard,
                        child: Text(str.routingMenuImportClip),
                      ),
                      PopupMenuItem(
                        value: RoutingMenuAction.importFile,
                        child: Text(str.routingMenuImportFile),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem(
                        value: RoutingMenuAction.copyClipboard,
                        child: Text(str.routingMenuCopyClip),
                      ),
                      PopupMenuItem(
                        value: RoutingMenuAction.saveFile,
                        child: Text(str.routingMenuSaveFile),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem(
                        value: RoutingMenuAction.updateRuleSets,
                        child: Text(str.routingMenuUpdateSrs),
                      ),
                      PopupMenuItem(
                        value: RoutingMenuAction.resetDefault,
                        child: Text(str.routingMenuReset),
                      ),
                    ],
                    icon: Icon(
                      Icons.more_vert_rounded,
                      size: 20,
                      color: p.fgMuted,
                    ),
                  ),
                if (section == _SettingsSection.dns)
                  PopupMenuButton<String>(
                    tooltip: str.more,
                    onSelected: (action) async {
                      if (action == 'clear_cache') {
                        await ctrl.clearDnsCache();
                        if (!context.mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(str.dnsCacheClearedFeedback),
                            behavior: SnackBarBehavior.floating,
                            duration: const Duration(seconds: 2),
                          ),
                        );
                      } else if (action == 'reset_dns') {
                        await ctrl.resetDnsSettingsToDefault();
                        if (!context.mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(str.dnsResetFeedback),
                            behavior: SnackBarBehavior.floating,
                            duration: const Duration(seconds: 2),
                          ),
                        );
                      }
                    },
                    itemBuilder: (_) => [
                      PopupMenuItem(
                        value: 'clear_cache',
                        child: Text(str.dnsMenuClearCache),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem(
                        value: 'reset_dns',
                        child: Text(str.dnsMenuReset),
                      ),
                    ],
                    icon: Icon(
                      Icons.more_vert_rounded,
                      size: 20,
                      color: p.fgMuted,
                    ),
                  ),
                if (section == _SettingsSection.inbounds)
                  PopupMenuButton<String>(
                    tooltip: str.more,
                    onSelected: (action) async {
                      if (action == 'regen_pass') {
                        await ctrl.regenerateProxyPassword();
                        if (!context.mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(str.inbPassRegenFeedback),
                            behavior: SnackBarBehavior.floating,
                            duration: const Duration(seconds: 2),
                          ),
                        );
                      } else if (action == 'reset_inbounds') {
                        await ctrl.resetInboundsSettingsToDefault();
                        if (!context.mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(str.inbResetFeedback),
                            behavior: SnackBarBehavior.floating,
                            duration: const Duration(seconds: 2),
                          ),
                        );
                      }
                    },
                    itemBuilder: (_) => [
                      PopupMenuItem(
                        value: 'regen_pass',
                        child: Text(str.inbMenuRegenPass),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem(
                        value: 'reset_inbounds',
                        child: Text(str.inbMenuReset),
                      ),
                    ],
                    icon: Icon(
                      Icons.more_vert_rounded,
                      size: 20,
                      color: p.fgMuted,
                    ),
                  ),
                if (section == _SettingsSection.tlsDpi)
                  PopupMenuButton<String>(
                    tooltip: str.more,
                    onSelected: (action) async {
                      if (action == 'reset_tls') {
                        await ctrl.resetTlsTricksToDefault();
                        if (!context.mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(str.tlsResetFeedback),
                            behavior: SnackBarBehavior.floating,
                            duration: const Duration(seconds: 2),
                          ),
                        );
                        return;
                      }
                      final preset = TlsTricksHelper.presets
                          .where((p) => p.id == action)
                          .firstOrNull;
                      if (preset != null) {
                        await ctrl.applyTlsFragmentPreset(preset);
                        if (!context.mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(
                            content: Text(str.tlsPresetAppliedFeedback(preset)),
                            behavior: SnackBarBehavior.floating,
                            duration: const Duration(seconds: 2),
                          ),
                        );
                      }
                    },
                    itemBuilder: (_) => [
                      ...TlsTricksHelper.presets.map(
                        (preset) => PopupMenuItem(
                          value: preset.id,
                          child: Text(str.tlsMenuPreset(preset)),
                        ),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem(
                        value: 'reset_tls',
                        child: Text(str.tlsMenuReset),
                      ),
                    ],
                    icon: Icon(
                      Icons.more_vert_rounded,
                      size: 20,
                      color: p.fgMuted,
                    ),
                  ),
              ],
            ),
          ),
          Expanded(
            child: SingleChildScrollView(
              padding: EdgeInsets.fromLTRB(edge - 12, 0, edge - 12, 12),
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: isHiddifyList ? 1120 : 960,
                ),
                child: switch (section) {
                  _SettingsSection.general => _buildGeneralSection(
                    context,
                    s: s,
                    str: str,
                    ctrl: ctrl,
                    isTestingSpeed: isTestingSpeed,
                    hasProfiles: hasProfiles,
                  ),
                  _SettingsSection.deviceInfo => _buildDeviceInfoSection(
                    context,
                    s: s,
                    str: str,
                    ctrl: ctrl,
                  ),
                  _SettingsSection.chain => _buildChainSection(
                    context,
                    s: s,
                    str: str,
                    ctrl: ctrl,
                    profiles: profiles,
                    selectedProfile: selectedProfile,
                    warpAccount: warpAccount,
                    isRegisteringWarp: isRegisteringWarp,
                  ),
                  _SettingsSection.killSwitch => _buildKillSwitchSection(
                    context,
                    s: s,
                    str: str,
                    serviceStatus: serviceStatus,
                    firewallCheck: firewallCheck,
                    isCheckingFirewall: isCheckingFirewall,
                    isManagingService: isManagingService,
                    ctrl: ctrl,
                  ),
                  _SettingsSection.autoSelect => _buildAutoSelectSection(
                    context,
                    s: s,
                    str: str,
                    selectedProfile: selectedProfile,
                    ctrl: ctrl,
                  ),
                  _SettingsSection.routing => RoutingScreen(
                    embedded: true,
                    headerController: _routingHeaderCtrl,
                    onOpenAutoSelect: () => setState(() {
                      _returnSection = _SettingsSection.routing;
                      _activeSection = _SettingsSection.autoSelect;
                    }),
                    onOpenSplitTunnel: () => setState(() {
                      _returnSection = _SettingsSection.routing;
                      _activeSection = _SettingsSection.splitTunnel;
                    }),
                  ),
                  _SettingsSection.splitTunnel => const SplitTunnelScreen(),
                  _SettingsSection.dns => _buildDnsSection(
                    context,
                    s,
                    str,
                    ctrl,
                  ),
                  _SettingsSection.inbounds => _buildInboundsSection(
                    context,
                    s,
                    str,
                    ctrl,
                  ),
                  _SettingsSection.tlsDpi => _buildTlsDpiSection(
                    context,
                    s: s,
                    str: str,
                    selectedProfile: selectedProfile,
                    ctrl: ctrl,
                  ),
                  _SettingsSection.engine => _buildEngineSection(
                    context,
                    s: s,
                    coreBinaries: coreBinaries,
                    coresDirectory: coresDirectory,
                    serviceStatus: serviceStatus,
                    isManagingService: isManagingService,
                    downloadingCore: downloadingCore,
                    ctrl: ctrl,
                  ),
                },
              ),
            ),
          ),
        ],
      );
    }

    final installedCores = coreBinaries.where((b) => b.isInstalled).length;
    final destinations = [
      _SettingsCategoryTile(
        icon: Icons.layers_outlined,
        title: str.secGeneral,
        subtitle: str.secGeneralSub(s),
        onTap: () => setState(() => _activeSection = _SettingsSection.general),
      ),
      _SettingsCategoryTile(
        icon: Icons.badge_outlined,
        title: str.secDeviceInfo,
        subtitle: str.secDeviceInfoSub,
        onTap: () =>
            setState(() => _activeSection = _SettingsSection.deviceInfo),
      ),
      _SettingsCategoryTile(
        icon: Icons.webhook_rounded,
        title: str.secChain,
        subtitle: str.secChainSub,
        onTap: () => setState(() => _activeSection = _SettingsSection.chain),
      ),
      _SettingsCategoryTile(
        icon: Icons.shield_outlined,
        title: str.secKillSwitch,
        subtitle: str.secKillSwitchSub,
        onTap: () =>
            setState(() => _activeSection = _SettingsSection.killSwitch),
      ),
      _SettingsCategoryTile(
        icon: Icons.alt_route_outlined,
        title: str.secAutoSelect,
        subtitle: s.autoSelectManualOverride
            ? (str.isEn ? 'Manual selection' : 'Выбран вручную')
            : str.asGoalTitle(s.autoSelectGoal),
        onTap: () =>
            setState(() => _activeSection = _SettingsSection.autoSelect),
      ),
      _SettingsCategoryTile(
        icon: Icons.route_rounded,
        title: str.secRouting,
        subtitle: str.isEn
            ? 'Rules, sites and apps'
            : 'Правила, сайты и приложения',
        onTap: () => setState(() => _activeSection = _SettingsSection.routing),
      ),
      _SettingsCategoryTile(
        icon: Icons.dns_outlined,
        title: str.secDns,
        subtitle: str.isEn
            ? 'Resolvers and domain strategy'
            : 'Серверы и разрешение доменов',
        onTap: () => setState(() => _activeSection = _SettingsSection.dns),
      ),
      _SettingsCategoryTile(
        icon: Icons.input_rounded,
        title: str.secInbounds,
        subtitle: str.isEn
            ? 'Local ports and LAN sharing'
            : 'Локальные порты и общий доступ',
        onTap: () => setState(() => _activeSection = _SettingsSection.inbounds),
      ),
      _SettingsCategoryTile(
        icon: Icons.content_cut_rounded,
        title: str.secTlsTricks,
        subtitle: str.isEn ? 'Fragmentation and uTLS' : 'Фрагментация и uTLS',
        onTap: () => setState(() => _activeSection = _SettingsSection.tlsDpi),
      ),
      _SettingsCategoryTile(
        icon: Icons.memory_outlined,
        title: str.secEngine,
        subtitle: str.coresFoundSubtitle(installedCores, coreBinaries.length),
        onTap: () => setState(() => _activeSection = _SettingsSection.engine),
      ),
    ];
    return SingleChildScrollView(
      padding: EdgeInsets.fromLTRB(edge, 24, edge, 28),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Text(
                str.settingsTitle,
                style: Theme.of(context).textTheme.headlineMedium,
              ),
              const Spacer(),
              PopupMenuButton<String>(
                tooltip: str.more,
                onSelected: (v) {
                  if (v == 'engine') {
                    setState(() => _activeSection = _SettingsSection.engine);
                  } else if (v == 'refresh_cores') {
                    ctrl.refreshCoreBinaries();
                  } else if (v == 'open_dir' &&
                      Platform.isWindows &&
                      coresDirectory.isNotEmpty) {
                    Process.run('explorer', [coresDirectory]);
                  }
                },
                itemBuilder: (_) => [
                  PopupMenuItem(
                    value: 'engine',
                    child: Text(
                      '${str.secEngine} ($installedCores/${coreBinaries.length})',
                      style: TextStyle(fontSize: 13, color: p.fg),
                    ),
                  ),
                  PopupMenuItem(
                    value: 'refresh_cores',
                    child: Text(
                      str.checkCoresAndService,
                      style: TextStyle(fontSize: 13, color: p.fg),
                    ),
                  ),
                  if (Platform.isWindows && coresDirectory.isNotEmpty)
                    PopupMenuItem(
                      value: 'open_dir',
                      child: Text(
                        str.openCoresFolder,
                        style: TextStyle(fontSize: 13, color: p.fg),
                      ),
                    ),
                ],
                child: Container(
                  width: 36,
                  height: 36,
                  alignment: Alignment.center,
                  child: Icon(
                    Icons.more_vert_rounded,
                    size: 21,
                    color: Color.lerp(p.fgMuted, p.fg, 0.35),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 24),
          LayoutBuilder(
            builder: (context, c) {
              final columns = c.maxWidth >= 680 ? 2 : 1;
              return Wrap(
                spacing: 24,
                runSpacing: 0,
                children: [
                  for (final tile in destinations)
                    SizedBox(
                      width: (c.maxWidth - (columns - 1) * 24) / columns,
                      child: tile,
                    ),
                ],
              );
            },
          ),
        ],
      ),
    );
  }

  Widget _buildChainSection(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
    required List<ServerProfile> profiles,
    required ServerProfile? selectedProfile,
    required WarpAccount? warpAccount,
    required bool isRegisteringWarp,
  }) {
    final p = context.mono;
    final mainId = selectedProfile?.id;

    final exitProfile = s.chainExitMode == ChainHopMode.profile
        ? profiles.where((e) => e.id == s.chainExitProfileId).firstOrNull
        : null;
    final entryProfile = s.chainEntryMode == ChainHopMode.profile
        ? profiles.where((e) => e.id == s.chainEntryProfileId).firstOrNull
        : null;

    final exitLoopConflict =
        s.chainExitMode == ChainHopMode.profile &&
        mainId != null &&
        s.chainExitProfileId == mainId;
    final entryLoopConflict =
        s.chainEntryMode == ChainHopMode.profile &&
        mainId != null &&
        s.chainEntryProfileId == mainId;

    final exitIsActive =
        (s.chainExitMode == ChainHopMode.warp && !exitLoopConflict) ||
        (s.chainExitMode == ChainHopMode.profile &&
            exitProfile != null &&
            !exitLoopConflict);

    String hopLabel(ChainHopMode mode, ServerProfile? prof) => switch (mode) {
      ChainHopMode.disabled => str.chainOff,
      ChainHopMode.warp => 'WARP',
      ChainHopMode.profile => prof?.name ?? str.chainOff,
    };

    final eligibleExit = ChainResolver.eligibleProfilesForExit(
      allProfiles: profiles,
      mainProfileId: mainId,
      entryMode: s.chainEntryMode,
      entryProfileId: s.chainEntryProfileId,
    );
    final eligibleEntry = ChainResolver.eligibleProfilesForEntry(
      allProfiles: profiles,
      mainProfileId: mainId,
      exitMode: s.chainExitMode,
      exitProfileId: s.chainExitProfileId,
    );

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Stage 1: App (Entry point)
          _ChainStageBlock(
            icon: Icons.laptop_mac_rounded,
            title: str.chainAppTitle,
            description: str.chainAppDesc,
            showArrow: true,
          ),

          // Stage 2: Exit node (sets the public IP when active)
          _ChainStageBlock(
            icon: Icons.shield_rounded,
            title: str.chainExtraSecTitle,
            description: str.chainExtraSecDesc,
            warningText: exitLoopConflict ? str.chainLoopGuardConflict : null,
            showArrow: true,
            highlighted: exitIsActive,
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (exitIsActive) ...[
                  Text(
                    str.chainFinalIpBadge,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: p.statusGreen,
                    ),
                  ),
                  const SizedBox(width: 8),
                ],
                if (s.chainExitMode == ChainHopMode.warp) ...[
                  TrosIconButton(
                    icon: Icons.tune_rounded,
                    tooltip: str.warpSettingsTitle,
                    size: 16,
                    boxSize: 30,
                    loading: isRegisteringWarp,
                    onPressed: () => _showWarpSettingsDialog(
                      context: context,
                      s: s,
                      warpAccount: warpAccount,
                      str: str,
                      ctrl: ctrl,
                    ),
                  ),
                  const SizedBox(width: 4),
                ],
                _ChainHopSelectorPill(
                  label: hopLabel(s.chainExitMode, exitProfile),
                  mode: s.chainExitMode,
                  onTap: () => _showChainHopPickerDialog(
                    context: context,
                    title: str.chainExtraSecTitle,
                    currentMode: s.chainExitMode,
                    currentProfileId: s.chainExitProfileId,
                    warpBlockedByOpposite:
                        s.chainEntryMode == ChainHopMode.warp,
                    eligibleProfiles: eligibleExit,
                    str: str,
                    onSelect: (mode, profileId) async {
                      final err = await ctrl.setChainExit(
                        mode,
                        profileId: profileId,
                      );
                      if (err != null && context.mounted) {
                        _showChainErrorDialog(context, str, err);
                      }
                    },
                  ),
                ),
              ],
            ),
          ),

          // Stage 3: Main profile
          _ChainStageBlock(
            icon: Icons.dns_rounded,
            title: str.chainMainProfileTitle,
            description: selectedProfile?.name ?? str.chainNoMainProfile,
            descriptionBright: selectedProfile != null,
            showArrow: true,
            highlighted: !exitIsActive && selectedProfile != null,
            trailing: !exitIsActive
                ? Padding(
                    padding: const EdgeInsets.only(right: 8),
                    child: Text(
                      str.chainFinalIpBadge,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: p.statusGreen,
                      ),
                    ),
                  )
                : null,
          ),

          // Stage 4: Entry node
          _ChainStageBlock(
            icon: Icons.alt_route_rounded,
            title: str.chainBypassTitle,
            description: str.chainBypassDesc,
            warningText: entryLoopConflict ? str.chainLoopGuardConflict : null,
            showArrow: true,
            highlighted:
                s.chainEntryMode != ChainHopMode.disabled && !entryLoopConflict,
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (s.chainEntryMode == ChainHopMode.warp) ...[
                  TrosIconButton(
                    icon: Icons.tune_rounded,
                    tooltip: str.warpSettingsTitle,
                    size: 16,
                    boxSize: 30,
                    loading: isRegisteringWarp,
                    onPressed: () => _showWarpSettingsDialog(
                      context: context,
                      s: s,
                      warpAccount: warpAccount,
                      str: str,
                      ctrl: ctrl,
                    ),
                  ),
                  const SizedBox(width: 4),
                ],
                _ChainHopSelectorPill(
                  label: hopLabel(s.chainEntryMode, entryProfile),
                  mode: s.chainEntryMode,
                  onTap: () => _showChainHopPickerDialog(
                    context: context,
                    title: str.chainBypassTitle,
                    currentMode: s.chainEntryMode,
                    currentProfileId: s.chainEntryProfileId,
                    warpBlockedByOpposite: s.chainExitMode == ChainHopMode.warp,
                    eligibleProfiles: eligibleEntry,
                    str: str,
                    onSelect: (mode, profileId) async {
                      final err = await ctrl.setChainEntry(
                        mode,
                        profileId: profileId,
                      );
                      if (err != null && context.mounted) {
                        _showChainErrorDialog(context, str, err);
                      }
                    },
                  ),
                ),
              ],
            ),
          ),

          // Stage 5: Internet
          _ChainStageBlock(
            icon: Icons.wifi_rounded,
            title: str.chainFilteringTitle,
            description: str.chainFilteringDesc,
            showArrow: false,
            showTailLine: true,
          ),
        ],
      ),
    );
  }

  Future<void> _showChainHopPickerDialog({
    required BuildContext context,
    required String title,
    required ChainHopMode currentMode,
    required String? currentProfileId,
    required bool warpBlockedByOpposite,
    required List<ServerProfile> eligibleProfiles,
    required TrosStrings str,
    required Future<void> Function(ChainHopMode mode, String? profileId)
    onSelect,
  }) async {
    final picked = await showDialog<(ChainHopMode, String?)>(
      context: context,
      builder: (ctx) {
        final p = ctx.mono;
        return Dialog(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420, maxHeight: 520),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 20, 16, 16),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                    child: Text(
                      title,
                      style: Theme.of(ctx).textTheme.titleMedium
                          ?.copyWith(fontSize: 16),
                    ),
                  ),
                  const SizedBox(height: 12),
                  _ChainMenuOptionTile(
                    icon: Icons.block_rounded,
                    iconColor: p.fgMuted,
                    label: str.chainOff,
                    selected: currentMode == ChainHopMode.disabled,
                    onTap: () =>
                        Navigator.of(ctx).pop((ChainHopMode.disabled, null)),
                  ),
                  const SizedBox(height: 4),
                  _ChainMenuOptionTile(
                    icon: Icons.cloud_rounded,
                    iconColor: const Color(0xFFF38020),
                    label: str.chainWarp,
                    subtitle: warpBlockedByOpposite
                        ? str.chainWarpAlreadyUsed
                        : null,
                    selected: currentMode == ChainHopMode.warp,
                    enabled: !warpBlockedByOpposite,
                    onTap: () =>
                        Navigator.of(ctx).pop((ChainHopMode.warp, null)),
                  ),
                  const SizedBox(height: 8),
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                    child: Text(
                      str.chainOtherProfile,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w500,
                        color: p.fgMuted,
                      ),
                    ),
                  ),
                  const SizedBox(height: 8),
                  if (eligibleProfiles.isEmpty)
                    Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 8,
                      ),
                      child: Text(
                        str.chainNoEligibleProfiles,
                        style: TextStyle(
                          fontSize: 12,
                          color: p.fgSubtle,
                          height: 1.4,
                        ),
                      ),
                    )
                  else
                    Flexible(
                      child: ListView.separated(
                        shrinkWrap: true,
                        itemCount: eligibleProfiles.length,
                        separatorBuilder: (_, _) => const SizedBox(height: 4),
                        itemBuilder: (_, idx) {
                          final prof = eligibleProfiles[idx];
                          final selected =
                              currentMode == ChainHopMode.profile &&
                              currentProfileId == prof.id;
                          return _ChainMenuOptionTile(
                            icon: prof.isProtected
                                ? Icons.lock_outline_rounded
                                : Icons.swap_horiz_rounded,
                            iconColor: p.fgMuted,
                            label: prof.name,
                            subtitle: prof.techSummary,
                            selected: selected,
                            onTap: () =>
                                Navigator.of(ctx)
                                    .pop((ChainHopMode.profile, prof.id)),
                          );
                        },
                      ),
                    ),
                ],
              ),
            ),
          ),
        );
      },
    );

    if (picked != null &&
        (picked.$1 != currentMode || picked.$2 != currentProfileId)) {
      await onSelect(picked.$1, picked.$2);
    }
  }

  Future<void> _showWarpSettingsDialog({
    required BuildContext context,
    required AppSettings s,
    required WarpAccount? warpAccount,
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    final endpointCtrl = TextEditingController(text: s.warpEndpoint);
    final licenseCtrl = TextEditingController(text: s.warpLicenseKey);
    var currentAccount = warpAccount;
    var busy = false;
    String? errorMsg;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) {
          final p = ctx.mono;
          final registered = currentAccount != null && currentAccount!.isValid;
          return Dialog(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 544),
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        const Icon(
                          Icons.cloud_rounded,
                          size: 20,
                          color: Color(0xFFF38020),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            str.warpSettingsTitle,
                            style: Theme.of(ctx).textTheme.titleMedium
                                ?.copyWith(fontSize: 16),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 16),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: p.surfaceElevated,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: p.border),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Container(
                                width: 8,
                                height: 8,
                                decoration: BoxDecoration(
                                  shape: BoxShape.circle,
                                  color: registered
                                      ? p.statusGreen
                                      : p.fgSubtle,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  registered
                                      ? str.warpStatusRegistered
                                      : str.warpStatusNotRegistered,
                                  style: TextStyle(
                                    fontSize: 13,
                                    fontWeight: FontWeight.w500,
                                    color: p.fg,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          if (registered) ...[
                            const SizedBox(height: 8),
                            Text(
                              'IPv4: ${currentAccount!.ipv4}  ·  reserved: ${currentAccount!.reserved}',
                              style: TrosTheme.monoStyle(
                                ctx,
                                size: 11.5,
                                color: p.fgMuted,
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                    const SizedBox(height: 16),
                    Text(
                      str.warpEndpointLabel,
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      controller: endpointCtrl,
                      style: TrosTheme.monoStyle(ctx, size: 12.5),
                      decoration: const InputDecoration(
                        hintText: WarpAccount.defaultEndpoint,
                      ),
                    ),
                    const SizedBox(height: 12),
                    Text(
                      str.warpLicenseLabel,
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      controller: licenseCtrl,
                      style: TrosTheme.monoStyle(ctx, size: 12.5),
                      decoration: InputDecoration(
                        hintText: str.warpLicenseHint,
                      ),
                    ),
                    if (errorMsg != null) ...[
                      const SizedBox(height: 8),
                      Text(
                        errorMsg!,
                        style: TextStyle(fontSize: 12, color: p.statusRed),
                      ),
                    ],
                    const SizedBox(height: 20),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      alignment: WrapAlignment.end,
                      children: [
                        MonoButton(
                          label: registered
                              ? str.warpResetAccount
                              : str.warpRegisterNow,
                          icon: Icons.refresh_rounded,
                          loading: busy,
                          onPressed: busy
                              ? null
                              : () async {
                                  setLocal(() {
                                    busy = true;
                                    errorMsg = null;
                                  });
                                  try {
                                    if (registered) {
                                      final err = await ctrl.resetWarpAccount();
                                      if (err != null) {
                                        if (ctx.mounted) {
                                          setLocal(() {
                                            errorMsg = err;
                                            busy = false;
                                          });
                                        }
                                        return;
                                      }
                                    } else {
                                      await ctrl.ensureWarpRegistered();
                                    }
                                    if (ctx.mounted) {
                                      setLocal(() {
                                        currentAccount = ref
                                            .read(trosProvider)
                                            .warpAccount;
                                        busy = false;
                                      });
                                    }
                                  } catch (e) {
                                    if (ctx.mounted) {
                                      setLocal(() {
                                        errorMsg = e.toString();
                                        busy = false;
                                      });
                                    }
                                  }
                                },
                        ),
                        MonoButton(
                          label: str.cancel,
                          onPressed: busy
                              ? null
                              : () => Navigator.of(ctx).pop(),
                        ),
                        MonoButton(
                          label: str.save,
                          primary: true,
                          loading: busy,
                          onPressed: busy
                              ? null
                              : () async {
                                  setLocal(() {
                                    busy = true;
                                    errorMsg = null;
                                  });
                                  final err = await ctrl.updateWarpSettings(
                                    endpoint: endpointCtrl.text,
                                    licenseKey: licenseCtrl.text,
                                  );
                                  if (err != null) {
                                    if (ctx.mounted) {
                                      setLocal(() {
                                        errorMsg = err;
                                        busy = false;
                                      });
                                    }
                                    return;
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
          );
        },
      ),
    );
    endpointCtrl.dispose();
    licenseCtrl.dispose();
  }

  Future<void> _showChainErrorDialog(
    BuildContext context,
    TrosStrings str,
    String error,
  ) {
    return showDialog<void>(
      context: context,
      builder: (ctx) => Dialog(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  str.warpSettingsTitle,
                  style: Theme.of(ctx).textTheme.titleMedium
                      ?.copyWith(fontSize: 16),
                ),
                const SizedBox(height: 8),
                Text(
                  error,
                  style: TextStyle(
                    fontSize: 13,
                    color: ctx.mono.fgMuted,
                    height: 1.4,
                  ),
                ),
                const SizedBox(height: 16),
                Align(
                  alignment: Alignment.centerRight,
                  child: MonoButton(
                    label: 'OK',
                    primary: true,
                    onPressed: () => Navigator.of(ctx).pop(),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildDeviceInfoSection(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) {
    final hwidDisplay = s.deviceHwid.trim().isEmpty ? '—' : s.deviceHwid;
    final pubKeyDisplay = s.configEncryptionPublicKey.trim().isEmpty
        ? '—'
        : s.configEncryptionPublicKey;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // 1. Subscription user agent
        _SettingRow(
          icon: Icons.badge_rounded,
          title: str.devUserAgentTitle,
          subtitle: str.devUserAgentSub(s),
          onTap: () => _showUserAgentDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
          ),
        ),
        // 2. Send device ID (HWID)
        _SettingRow(
          icon: Icons.devices_rounded,
          title: str.devSendHwidTitle,
          subtitle: str.devSendHwidSub,
          trailing: MonoSwitch(
            value: s.sendDeviceHwid,
            onChanged: (v) =>
                ctrl.updateSettings(s.copyWith(sendDeviceHwid: v)),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(sendDeviceHwid: !s.sendDeviceHwid),
          ),
        ),
        // 3. Per-provider device ID
        _SettingRow(
          icon: Icons.shield_rounded,
          title: str.devPerProviderTitle,
          subtitle: str.devPerProviderSub,
          enabled: s.sendDeviceHwid,
          trailing: MonoSwitch(
            value: s.perProviderHwid,
            onChanged: s.sendDeviceHwid
                ? (v) => ctrl.updateSettings(s.copyWith(perProviderHwid: v))
                : null,
          ),
          onTap: () {
            if (!s.sendDeviceHwid) return;
            ctrl.updateSettings(
              s.copyWith(perProviderHwid: !s.perProviderHwid),
            );
          },
        ),
        // 4. Device ID (HWID)
        _SettingRow(
          icon: Icons.fingerprint_rounded,
          title: str.devHwidTitle,
          valueText: hwidDisplay,
          subtitle: str.devHwidSub(s.perProviderHwid),
          trailing: _CopyInlineButton(
            textToCopy: s.deviceHwid,
            tooltip: str.copyAction,
          ),
          onTap: () =>
              _showHwidDialog(context: context, s: s, str: str, ctrl: ctrl),
        ),
        // 5. Config encryption public key (X25519)
        _SettingRow(
          icon: Icons.key_rounded,
          title: str.devEncPubKeyTitle,
          valueText: pubKeyDisplay,
          subtitle: str.devEncPubKeySub,
          trailing: _CopyInlineButton(
            textToCopy: s.configEncryptionPublicKey,
            tooltip: str.copyAction,
          ),
          onTap: () => _showPublicKeyDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
          ),
        ),
      ],
    );
  }

  Future<void> _showUserAgentDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    final textCtrl = TextEditingController(
      text: s.effectiveSubscriptionUserAgent,
    );
    const presets = <(String, String)>[
      ('Tros', AppSettings.defaultSubscriptionUserAgent),
      ('HiddifyNext', AppSettings.hiddifyUserAgentPreset),
      ('ClashMeta', AppSettings.clashMetaUserAgentPreset),
    ];

    final submitted = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) {
          final p = ctx.mono;
          final currentText = textCtrl.text.trim();
          return Dialog(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: Padding(
                padding: const EdgeInsets.all(20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      str.devUserAgentTitle,
                      style: Theme.of(ctx).textTheme.titleMedium
                          ?.copyWith(fontSize: 16),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      str.devUserAgentDialogHint,
                      style: TextStyle(fontSize: 13, color: p.fgMuted),
                    ),
                    const SizedBox(height: 16),
                    TextField(
                      controller: textCtrl,
                      autofocus: true,
                      style: TrosTheme.monoStyle(ctx, size: 12.5),
                      onChanged: (_) => setLocal(() {}),
                      onSubmitted: (v) => Navigator.of(ctx).pop(v.trim()),
                      decoration: const InputDecoration(
                        hintText: AppSettings.defaultSubscriptionUserAgent,
                      ),
                    ),
                    const SizedBox(height: 16),
                    Text(
                      str.devUserAgentPresetsLabel,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w500,
                        color: p.fgMuted,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        for (final (label, value) in presets)
                          _PresetChip(
                            label: label,
                            selected: currentText == value,
                            onTap: () => setLocal(() {
                              textCtrl.text = value;
                              textCtrl.selection = TextSelection.collapsed(
                                offset: value.length,
                              );
                            }),
                          ),
                      ],
                    ),
                    const SizedBox(height: 20),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      alignment: WrapAlignment.end,
                      children: [
                        MonoButton(
                          label: str.resetDefault,
                          onPressed: () => Navigator.of(ctx).pop(''),
                        ),

                        MonoButton(
                          label: str.cancel,
                          onPressed: () => Navigator.of(ctx).pop(),
                        ),

                        MonoButton(
                          label: str.save,
                          primary: true,
                          onPressed: () =>
                              Navigator.of(ctx).pop(textCtrl.text.trim()),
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
    textCtrl.dispose();
    if (submitted == null) return;
    final stored = submitted == AppSettings.defaultSubscriptionUserAgent
        ? ''
        : submitted;
    await ctrl.updateSettings(s.copyWith(subscriptionUserAgent: stored));
  }

  Future<void> _showHwidDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    final textCtrl = TextEditingController(text: s.deviceHwid);
    final submitted = await showDialog<String>(
      context: context,
      builder: (ctx) {
        final p = ctx.mono;
        return Dialog(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    str.devHwidTitle,
                    style: Theme.of(ctx).textTheme.titleMedium
                        ?.copyWith(fontSize: 16),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    str.devHwidSub(s.perProviderHwid),
                    style: TextStyle(fontSize: 13, color: p.fgMuted),
                  ),
                  const SizedBox(height: 16),
                  TextField(
                    controller: textCtrl,
                    autofocus: true,
                    style: TrosTheme.monoStyle(ctx, size: 13),
                    onSubmitted: (v) => Navigator.of(ctx).pop(v.trim()),
                  ),
                  const SizedBox(height: 20),
                  Row(
                    children: [
                      MonoButton(
                        label: str.devHwidResetBtn,
                        icon: Icons.refresh_rounded,
                        onPressed: () {
                          final fresh =
                              DeviceIdentityService.generateRandomHwid();
                          textCtrl.text = fresh;
                          textCtrl.selection = TextSelection.collapsed(
                            offset: fresh.length,
                          );
                        },
                      ),
                      const Spacer(),
                      MonoButton(
                        label: str.cancel,
                        onPressed: () => Navigator.of(ctx).pop(),
                      ),
                      const SizedBox(width: 8),
                      MonoButton(
                        label: str.save,
                        primary: true,
                        onPressed: () =>
                            Navigator.of(ctx).pop(textCtrl.text.trim()),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
    textCtrl.dispose();
    if (submitted == null) return;
    final nextHwid = submitted.isEmpty
        ? DeviceIdentityService.generateRandomHwid()
        : submitted;
    await ctrl.updateSettings(s.copyWith(deviceHwid: nextHwid));
  }

  Future<void> _showPublicKeyDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    var currentKey = s.configEncryptionPublicKey;
    var copied = false;
    var regenerating = false;

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) {
          final p = ctx.mono;
          return Dialog(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: Padding(
                padding: const EdgeInsets.all(20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      str.devEncPubKeyTitle,
                      style: Theme.of(ctx).textTheme.titleMedium
                          ?.copyWith(fontSize: 16),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      str.devEncPubKeySub,
                      style: TextStyle(fontSize: 13, color: p.fgMuted),
                    ),
                    const SizedBox(height: 16),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 8,
                      ),
                      decoration: BoxDecoration(
                        color: p.surfaceElevated,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: p.border),
                      ),
                      child: SelectableText(
                        currentKey.isEmpty ? '—' : currentKey,
                        style: TrosTheme.monoStyle(
                          ctx,
                          size: 12.5,
                          color: p.fg,
                        ),
                      ),
                    ),
                    const SizedBox(height: 12),
                    Text(
                      str.devEncPubKeyRegenWarn,
                      style: TextStyle(
                        fontSize: 12,
                        color: p.fgMuted,
                        height: 1.35,
                      ),
                    ),
                    const SizedBox(height: 20),
                    SizedBox(
                      width: double.infinity,
                      child: Wrap(
                        alignment: WrapAlignment.spaceBetween,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          MonoButton(
                            label: str.devEncPubKeyRegenBtn,
                            icon: Icons.refresh_rounded,
                            loading: regenerating,
                            onPressed: regenerating
                                ? null
                                : () async {
                                    final confirmed = await showDialog<bool>(
                                      context: ctx,
                                      builder: (confirmCtx) {
                                        final cp = confirmCtx.mono;
                                        return AlertDialog(
                                          title: Text(
                                            str.devEncPubKeyRegenConfirmTitle,
                                            style: TextStyle(
                                              fontSize: 16,
                                              fontWeight: FontWeight.w600,
                                              color: cp.fg,
                                            ),
                                          ),
                                          content: SizedBox(
                                            width: 400,
                                            child: Text(
                                              str.devEncPubKeyRegenWarn,
                                              style: TextStyle(
                                                fontSize: 13,
                                                color: cp.fgMuted,
                                                height: 1.4,
                                              ),
                                            ),
                                          ),
                                          actions: [
                                            MonoButton(
                                              label: str.cancel,
                                              onPressed: () =>
                                                  Navigator.of(confirmCtx)
                                                      .pop(false),
                                            ),
                                            MonoButton(
                                              label: str
                                                  .devEncPubKeyRegenConfirmBtn,
                                              primary: true,
                                              onPressed: () =>
                                                  Navigator.of(confirmCtx)
                                                      .pop(true),
                                            ),
                                          ],
                                        );
                                      },
                                    );
                                    if (confirmed != true || !ctx.mounted) {
                                      return;
                                    }
                                    setLocal(() => regenerating = true);
                                    final fresh = await ctrl
                                        .regenerateConfigEncryptionKey();
                                    if (ctx.mounted) {
                                      setLocal(() {
                                        currentKey = fresh;
                                        copied = false;
                                        regenerating = false;
                                      });
                                    }
                                  },
                          ),
                          MonoButton(
                            label: copied ? str.copiedFeedback : str.copyAction,
                            icon: copied
                                ? Icons.check_rounded
                                : Icons.content_copy_rounded,
                            primary: true,
                            onPressed: currentKey.isEmpty
                                ? null
                                : () async {
                                    await Clipboard.setData(
                                      ClipboardData(text: currentKey),
                                    );
                                    if (ctx.mounted) {
                                      setLocal(() => copied = true);
                                    }
                                  },
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildGeneralSection(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
    required bool isTestingSpeed,
    required bool hasProfiles,
  }) {
    final canManageStartup = !Platform.isWindows || WindowsAutostart.canManage;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // 1. Language
        _SettingRow(
          icon: Icons.translate_rounded,
          title: str.genLanguage,
          subtitle: s.language.label,
          trailing: _LanguageFlagBadge(language: s.language),
          onTap: () => _showChoiceDialog<AppLanguage>(
            context: context,
            title: str.genLanguage,
            values: AppLanguage.values,
            selected: s.language,
            labelBuilder: (l) => l.label,
            onSelected: (l) => ctrl.updateSettings(s.copyWith(language: l)),
          ),
        ),
        // 2. Theme (System / Dark / Light — 3 variants, no pure black)
        _SettingRow(
          icon: Icons.contrast_rounded,
          title: str.genTheme,
          subtitle: str.themeLabel(s.theme),
          onTap: () => _showChoiceDialog<TrosThemePreference>(
            context: context,
            title: str.genTheme,
            values: TrosThemePreference.values,
            selected: s.theme,
            labelBuilder: str.themeLabel,
            onSelected: (t) => ctrl.updateSettings(s.copyWith(theme: t)),
          ),
        ),
        // 3. Local crash reports (zero-network analytics)
        _SettingRow(
          icon: Icons.assessment_rounded,
          title: str.genAnalytics,
          subtitle: str.genAnalyticsSub,
          trailing: MonoSwitch(
            value: s.localCrashReports,
            onChanged: (v) =>
                ctrl.updateSettings(s.copyWith(localCrashReports: v)),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(localCrashReports: !s.localCrashReports),
          ),
        ),
        if (Platform.isWindows)
          _SettingRow(
            icon: Icons.sync_rounded,
            title: str.isEn ? 'Check for updates automatically' : 'Автопроверка обновлений',
            subtitle: str.isEn
                ? 'Check GitHub every 12 hours. Download only on request.'
                : 'Раз в 12 часов на GitHub. Скачивание только по запросу.',
            trailing: MonoSwitch(
              value: s.autoCheckUpdates,
              onChanged: (v) => ctrl.updateSettings(s.copyWith(autoCheckUpdates: v)),
            ),
            onTap: () => ctrl.updateSettings(
              s.copyWith(autoCheckUpdates: !s.autoCheckUpdates),
            ),
          ),
        // 4. Reduce animations
        _SettingRow(
          icon: Icons.animation_rounded,
          title: str.genReduceAnimations,
          subtitle: str.genReduceAnimationsSub,
          trailing: MonoSwitch(
            value: s.reduceAnimations,
            onChanged: (v) =>
                ctrl.updateSettings(s.copyWith(reduceAnimations: v)),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(reduceAnimations: !s.reduceAnimations),
          ),
        ),
        // 5. Window close action (Hide / Exit / Ask)
        _SettingRow(
          icon: Icons.exit_to_app_rounded,
          title: str.genCloseAction,
          subtitle: str.closeActionLabel(s.windowCloseAction),
          onTap: () => _showChoiceDialog<WindowCloseAction>(
            context: context,
            title: str.genCloseAction,
            values: WindowCloseAction.values,
            selected: s.windowCloseAction,
            labelBuilder: str.closeActionLabel,
            onSelected: (a) =>
                ctrl.updateSettings(s.copyWith(windowCloseAction: a)),
          ),
        ),
        // 6. Start at login
        _SettingRow(
          icon: Icons.power_settings_new_rounded,
          title: str.genAutoStart,
          enabled: canManageStartup,
          subtitle: canManageStartup ? null : str.genAutoStartUnavailable,
          trailing: canManageStartup
              ? MonoSwitch(
                  value: s.autoStart,
                  onChanged: (v) => ctrl.updateSettings(s.copyWith(autoStart: v)),
                )
              : null,
          onTap: () => ctrl.updateSettings(s.copyWith(autoStart: !s.autoStart)),
        ),
        _SettingRow(
          icon: Icons.bolt_rounded,
          title: str.genAutoConnect,
          trailing: MonoSwitch(
            value: s.autoConnect,
            onChanged: (v) => ctrl.updateSettings(s.copyWith(autoConnect: v)),
          ),
          onTap: () => ctrl.updateSettings(s.copyWith(autoConnect: !s.autoConnect)),
        ),
        // 7. Start minimized
        _SettingRow(
          icon: Icons.visibility_off_rounded,
          title: str.genStartMinimized,
          trailing: MonoSwitch(
            value: s.startMinimized,
            onChanged: (v) =>
                ctrl.updateSettings(s.copyWith(startMinimized: v)),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(startMinimized: !s.startMinimized),
          ),
        ),
        // 8. Memory limit (GOMEMLIMIT=100MiB + GOGC=50)
        _SettingRow(
          icon: Icons.memory_rounded,
          title: str.genMemoryLimit,
          subtitle: str.genMemoryLimitSub,
          trailing: MonoSwitch(
            value: s.memoryLimitEnabled,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(memoryLimitEnabled: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(memoryLimitEnabled: !s.memoryLimitEnabled),
            reconnectIfActive: true,
          ),
        ),
        // 9. Connection test URL
        _SettingRow(
          icon: Icons.link_rounded,
          title: str.genConnectionTestUrl,
          subtitle: s.connectionTestUrl,
          onTap: () => _showConnectionTestUrlDialog(
            context: context,
            str: str,
            currentUrl: s.connectionTestUrl,
            onSave: (url) =>
                ctrl.updateSettings(s.copyWith(connectionTestUrl: url)),
          ),
        ),
        // 10. Speed test volume (prominent one-click 25 / 50 / 100 MB selector)
        _SettingRow(
          icon: Icons.data_usage_rounded,
          title: str.genSpeedTestVolumeTitle,
          subtitle: str.genSpeedTestVolumeSub,
          trailing: SizedBox(
            width: 234,
            child: MonoSegmentedControl<SpeedTestSizePreset>(
              values: SpeedTestSizePreset.values,
              selected: s.speedTestSizePreset,
              labelBuilder: str.speedTestSizeShortLabel,
              onChanged: (preset) => ctrl.updateSettings(
                s.copyWith(speedTestSizeMb: preset.sizeMb),
              ),
            ),
          ),
          onTap: () {
            final vals = SpeedTestSizePreset.values;
            final next =
                vals[(vals.indexOf(s.speedTestSizePreset) + 1) % vals.length];
            ctrl.updateSettings(s.copyWith(speedTestSizeMb: next.sizeMb));
          },
        ),
        // 11. Speed test configuration + launch
        _SettingRow(
          icon: Icons.speed_rounded,
          title: str.genSpeedTest,
          subtitle: isTestingSpeed
              ? str.speedTestRunning
              : str.speedTestSummary(s),
          trailing: isTestingSpeed
              ? SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    color: context.mono.fgMuted,
                  ),
                )
              : null,
          onTap: () => _showSpeedTestDialog(
            context: context,
            str: str,
            settings: s,
            isTestingSpeed: isTestingSpeed,
            hasProfiles: hasProfiles,
            onSave: (next) => ctrl.updateSettings(next),
            onRunNow: ctrl.runSpeedTest,
          ),
        ),
        // 11. Clash API port
        _SettingRow(
          icon: Icons.hub_rounded,
          title: str.genClashApiPort,
          subtitle: '${s.clashApiPort}',
          onTap: () => _showClashApiPortDialog(
            context: context,
            str: str,
            currentPort: s.clashApiPort,
            onSave: (port) => ctrl.updateSettings(
              s.copyWith(clashApiPort: port),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 12. Use system TLS (Windows SChannel in sing-box 1.14)
        _SettingRow(
          icon: Icons.verified_user_rounded,
          title: str.genSystemTls,
          subtitle: str.genSystemTlsSub,
          trailing: MonoSwitch(
            value: s.useSystemTls,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(useSystemTls: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(useSystemTls: !s.useSystemTls),
            reconnectIfActive: true,
          ),
        ),
        // 13. Trusted root certificates (sing-box certificate.store)
        _SettingRow(
          icon: Icons.admin_panel_settings_outlined,
          title: str.genTrustedCerts,
          subtitle: str.certStoreLabel(s.trustedCertStore),
          onTap: () => _showChoiceDialog<TrustedCertStore>(
            context: context,
            title: str.genTrustedCerts,
            values: TrustedCertStore.values,
            selected: s.trustedCertStore,
            labelBuilder: str.certStoreLabel,
            onSelected: (store) => ctrl.updateSettings(
              s.copyWith(trustedCertStore: store),
              reconnectIfActive: true,
            ),
          ),
        ),
      ],
    );
  }

  Future<void> _showChoiceDialog<T>({
    required BuildContext context,
    required String title,
    required List<T> values,
    required T selected,
    required String Function(T value) labelBuilder,
    required ValueChanged<T> onSelected,
  }) async {
    final picked = await showDialog<T>(
      context: context,
      builder: (ctx) {
        final p = ctx.mono;
        return AlertDialog(
          title: Text(
            title,
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w500,
              color: p.fg,
            ),
          ),
          contentPadding: const EdgeInsets.fromLTRB(12, 12, 12, 16),
          content: SizedBox(
            width: 340,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: values.map((v) {
                final active = v == selected;
                return Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: _DialogOptionTile(
                    label: labelBuilder(v),
                    selected: active,
                    onTap: () => Navigator.of(ctx).pop(v),
                  ),
                );
              }).toList(),
            ),
          ),
        );
      },
    );
    if (picked != null && picked != selected) {
      onSelected(picked);
    }
  }

  Future<void> _showConnectionTestUrlDialog({
    required BuildContext context,
    required TrosStrings str,
    required String currentUrl,
    required ValueChanged<String> onSave,
  }) async {
    final textCtrl = TextEditingController(text: currentUrl);
    const presets = [
      ('Google', 'http://www.gstatic.com/generate_204'),
      ('Android', 'http://connectivitycheck.gstatic.com/generate_204'),
      ('Cloudflare', 'http://cp.cloudflare.com/generate_204'),
      ('Apple', 'http://captive.apple.com/hotspot-detect.html'),
    ];
    final saved = await showDialog<String>(
      context: context,
      builder: (ctx) {
        final p = ctx.mono;
        return AlertDialog(
          title: Text(
            str.genConnectionTestUrl,
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w500,
              color: p.fg,
            ),
          ),
          content: SizedBox(
            width: 420,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                TextField(
                  controller: textCtrl,
                  autofocus: true,
                  style: TrosTheme.monoStyle(ctx, size: 12.5),
                  onSubmitted: (v) => Navigator.of(ctx).pop(v.trim()),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: presets.map((entry) {
                    return MonoButton(
                      label: entry.$1,
                      compact: true,
                      onPressed: () {
                        textCtrl.text = entry.$2;
                      },
                    );
                  }).toList(),
                ),
              ],
            ),
          ),
          actions: [
            MonoButton(
              label: str.resetDefault,
              compact: true,
              onPressed: () =>
                  Navigator.of(ctx).pop(AppSettings.defaultConnectionTestUrl),
            ),
            MonoButton(
              label: str.cancel,
              compact: true,
              onPressed: () => Navigator.of(ctx).pop(),
            ),
            MonoButton(
              label: str.save,
              primary: true,
              compact: true,
              onPressed: () => Navigator.of(ctx).pop(textCtrl.text.trim()),
            ),
          ],
        );
      },
    );
    textCtrl.dispose();
    if (saved != null && saved.isNotEmpty) {
      final uri = Uri.tryParse(saved);
      if (uri != null && (uri.scheme == 'http' || uri.scheme == 'https')) {
        onSave(saved);
      }
    }
  }

  Future<void> _showClashApiPortDialog({
    required BuildContext context,
    required TrosStrings str,
    required int currentPort,
    required ValueChanged<int> onSave,
  }) async {
    final textCtrl = TextEditingController(text: '$currentPort');
    final saved = await showDialog<int>(
      context: context,
      builder: (ctx) {
        final p = ctx.mono;
        String? errorText;
        return StatefulBuilder(
          builder: (ctx, setLocal) => AlertDialog(
            title: Text(
              str.genClashApiPort,
              style: TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w500,
                color: p.fg,
              ),
            ),
            content: SizedBox(
              width: 320,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  TextField(
                    controller: textCtrl,
                    autofocus: true,
                    keyboardType: TextInputType.number,
                    style: TrosTheme.monoStyle(ctx, size: 13),
                    decoration: InputDecoration(
                      hintText: '16756',
                      errorText: errorText,
                    ),
                    onSubmitted: (_) {
                      final parsed = int.tryParse(textCtrl.text.trim());
                      if (parsed == null || parsed < 1024 || parsed > 65535) {
                        setLocal(() => errorText = '1024 – 65535');
                      } else {
                        Navigator.of(ctx).pop(parsed);
                      }
                    },
                  ),
                ],
              ),
            ),
            actions: [
              MonoButton(
                label: str.resetDefault,
                compact: true,
                onPressed: () =>
                    Navigator.of(ctx).pop(AppSettings.defaultClashApiPort),
              ),
              MonoButton(
                label: str.cancel,
                compact: true,
                onPressed: () => Navigator.of(ctx).pop(),
              ),
              MonoButton(
                label: str.save,
                primary: true,
                compact: true,
                onPressed: () {
                  final parsed = int.tryParse(textCtrl.text.trim());
                  if (parsed == null || parsed < 1024 || parsed > 65535) {
                    setLocal(() => errorText = '1024 – 65535');
                  } else {
                    Navigator.of(ctx).pop(parsed);
                  }
                },
              ),
            ],
          ),
        );
      },
    );
    textCtrl.dispose();
    if (saved != null && saved != currentPort) {
      onSave(saved);
    }
  }

  Future<void> _showSpeedTestDialog({
    required BuildContext context,
    required TrosStrings str,
    required AppSettings settings,
    required bool isTestingSpeed,
    required bool hasProfiles,
    required ValueChanged<AppSettings> onSave,
    required VoidCallback onRunNow,
  }) async {
    var dir = settings.speedTestDirection;
    var sizePreset = settings.speedTestSizePreset;
    var maxNodes = settings.speedTestMaxNodes;
    var triggerRun = false;

    const nodeOptions = [5, 10, 20, 0];

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final p = ctx.mono;
        return StatefulBuilder(
          builder: (ctx, setLocal) => AlertDialog(
            title: Text(
              str.genSpeedTest,
              style: TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w500,
                color: p.fg,
              ),
            ),
            content: SizedBox(
              width: 452,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    str.speedTestDataSizeTitle,
                    style: TextStyle(fontSize: 13, color: p.fgMuted),
                  ),
                  const SizedBox(height: 8),
                  MonoSegmentedControl<SpeedTestSizePreset>(
                    values: SpeedTestSizePreset.values,
                    selected: sizePreset,
                    labelBuilder: str.speedTestSizePresetLabel,
                    onChanged: (v) => setLocal(() => sizePreset = v),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    str.speedTestDataSizeHint,
                    style: TextStyle(fontSize: 12, color: p.fgSubtle),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    str.speedTestDirectionTitle,
                    style: TextStyle(fontSize: 13, color: p.fgMuted),
                  ),
                  const SizedBox(height: 8),
                  MonoSegmentedControl<SpeedTestDirection>(
                    values: SpeedTestDirection.values,
                    selected: dir,
                    labelBuilder: str.speedDirectionLabel,
                    onChanged: (v) => setLocal(() => dir = v),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    str.speedTestScopeTitle,
                    style: TextStyle(fontSize: 13, color: p.fgMuted),
                  ),
                  const SizedBox(height: 8),
                  MonoSegmentedControl<int>(
                    values: nodeOptions,
                    selected: nodeOptions.contains(maxNodes) ? maxNodes : 20,
                    labelBuilder: (n) => n == 0 ? str.allNodes : '$n',
                    onChanged: (v) => setLocal(() => maxNodes = v),
                  ),
                ],
              ),
            ),
            actions: [
              if (hasProfiles)
                MonoButton(
                  label: isTestingSpeed
                      ? str.speedTestRunning
                      : str.runSpeedTestNow,
                  icon: Icons.speed_rounded,
                  compact: true,
                  loading: isTestingSpeed,
                  onPressed: isTestingSpeed
                      ? null
                      : () {
                          triggerRun = true;
                          Navigator.of(ctx).pop(true);
                        },
                ),
              MonoButton(
                label: str.cancel,
                compact: true,
                onPressed: () => Navigator.of(ctx).pop(false),
              ),
              MonoButton(
                label: str.save,
                primary: true,
                compact: true,
                onPressed: () => Navigator.of(ctx).pop(true),
              ),
            ],
          ),
        );
      },
    );

    if (confirmed == true) {
      onSave(
        settings.copyWith(
          speedTestDirection: dir,
          speedTestSizeMb: sizePreset.sizeMb,
          speedTestMaxNodes: maxNodes,
        ),
      );
      if (triggerRun) {
        onRunNow();
      }
    }
  }

  Widget _buildInboundsSection(
    BuildContext context,
    AppSettings s,
    TrosStrings str,
    TrosController ctrl,
  ) {
    final p = context.mono;
    final effectiveMode = s.effectiveForCore.connectionMode;
    final isTun = effectiveMode == ConnectionMode.tun;
    final lanBlockedByKs = s.killSwitch && !s.killSwitchAllowLan;

    Widget subHeader(String text) => Padding(
      padding: const EdgeInsets.fromLTRB(12, 20, 12, 4),
      child: Text(
        text,
        style: TextStyle(
          fontSize: 13,
          fontWeight: FontWeight.w600,
          color: Color.lerp(p.fgMuted, p.fg, 0.45),
        ),
      ),
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // 1. Service mode (TUN / System proxy / Proxy only)
        _SettingRow(
          icon: Icons.tune_rounded,
          title: str.inbServiceModeTitle,
          subtitle: s.killSwitch
              ? '${str.inbServiceModeShort(effectiveMode)} · Kill Switch'
              : str.inbServiceModeShort(effectiveMode),
          onTap: () => _showChoiceDialog<ConnectionMode>(
            context: context,
            title: str.inbServiceModeTitle,
            values: const [
              ConnectionMode.tun,
              ConnectionMode.systemProxy,
              ConnectionMode.manual,
            ],
            selected: effectiveMode,
            labelBuilder: str.inbServiceModeShort,
            onSelected: (m) {
              if (s.killSwitch && m != ConnectionMode.tun) {
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(
                      content: Text(str.quickKillSwitchLocksVpn),
                      behavior: SnackBarBehavior.floating,
                      duration: const Duration(seconds: 3),
                    ),
                  );
                }
                return;
              }
              ctrl.updateSettings(
                s.copyWith(connectionMode: m),
                reconnectIfActive: true,
              );
            },
          ),
        ),
        // 2. Strict route
        _SettingRow(
          icon: Icons.alt_route_rounded,
          title: str.inbStrictRouteTitle,
          trailing: MonoSwitch(
            value: s.strictRoute,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(strictRoute: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(strictRoute: !s.strictRoute),
            reconnectIfActive: true,
          ),
        ),
        // 3. TUN implementation (Mixed / System / gVisor)
        _SettingRow(
          icon: Icons.trip_origin_rounded,
          title: str.inbTunImplTitle,
          subtitle: s.tunStack.label,
          onTap: () => _showChoiceDialog<TunStack>(
            context: context,
            title: str.inbTunImplTitle,
            values: const [TunStack.mixed, TunStack.system, TunStack.gvisor],
            selected: s.tunStack,
            labelBuilder: str.inbTunImplDesc,
            onSelected: (st) => ctrl.updateSettings(
              s.copyWith(tunStack: st),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 3b. Compact TUN MTU row (shown only in TUN mode)
        if (isTun)
          _SettingRow(
            icon: Icons.straighten_rounded,
            title: str.inbTunMtuTitle,
            subtitle: str.inbTunMtuSub(s.tunMtu),
            onTap: () =>
                _showTunMtuDialog(context: context, s: s, str: str, ctrl: ctrl),
          ),

        // Section: Local proxy
        subHeader(str.inbSecLocalProxy),

        // 4. Local proxy port (SOCKS5/4, HTTP) + toggle
        _SettingRow(
          icon: Icons.device_hub_rounded,
          title: str.inbMixedPortTitle,
          subtitle: str.inbMixedPortSub(s),
          trailing: MonoSwitch(
            value: isTun ? s.effectiveForCore.isLocalProxyActive : true,
            onChanged: (v) {
              if (!isTun && !v) return;
              ctrl.updateSettings(
                s.copyWith(
                  localProxyEnabled: v,
                  keepLocalProxyInTun: isTun ? v : s.keepLocalProxyInTun,
                ),
                reconnectIfActive: true,
              );
            },
          ),
          onTap: () => _showInboundPortDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
            kind: InboundPortKind.mixed,
          ),
        ),
        // 5. Keep open in TUN mode
        _SettingRow(
          icon: Icons.public_rounded,
          title: str.inbKeepOpenInTunTitle,
          subtitle: str.inbKeepOpenInTunSub,
          trailing: MonoSwitch(
            value: s.keepLocalProxyInTun && s.localProxyEnabled,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(
                keepLocalProxyInTun: v,
                localProxyEnabled: v ? true : s.localProxyEnabled,
              ),
              reconnectIfActive: true,
            ),
          ),
          onTap: () {
            final next = !(s.keepLocalProxyInTun && s.localProxyEnabled);
            ctrl.updateSettings(
              s.copyWith(
                keepLocalProxyInTun: next,
                localProxyEnabled: next ? true : s.localProxyEnabled,
              ),
              reconnectIfActive: true,
            );
          },
        ),
        // 6. Require password on local proxy
        _SettingRow(
          icon: Icons.password_rounded,
          title: str.inbRequirePasswordTitle,
          subtitle: str.inbRequirePasswordSub,
          trailing: MonoSwitch(
            value: s.requireLocalProxyAuth,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(requireLocalProxyAuth: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(requireLocalProxyAuth: !s.requireLocalProxyAuth),
            reconnectIfActive: true,
          ),
        ),

        // Section: Local network sharing
        subHeader(str.inbSecLanSharing),

        // 7. LAN sharing (dedicated 0.0.0.0:12338 with mandatory password)
        _SettingRow(
          icon: Icons.share_rounded,
          title: str.inbLanSharingTitle,
          subtitle: (s.lanSharingEnabled && lanBlockedByKs)
              ? str.inbLanSharingKillSwitchWarn
              : null,
          trailing: MonoSwitch(
            value: s.lanSharingEnabled,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(lanSharingEnabled: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(lanSharingEnabled: !s.lanSharingEnabled),
            reconnectIfActive: true,
          ),
        ),
        // 8. Sharing port
        _SettingRow(
          icon: Icons.lan_rounded,
          title: str.inbLanPortTitle,
          subtitle: '${s.lanSharingPort}',
          onTap: () => _showInboundPortDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
            kind: InboundPortKind.lanSharing,
          ),
        ),
        // 9. Proxy password (masked + eye toggle + dialog)
        _SettingRow(
          icon: Icons.vpn_key_outlined,
          title: str.inbProxyPasswordTitle,
          subtitle: _showProxyPassword
              ? s.effectiveProxyPassword
              : '••••••••••••',
          trailing: TrosIconButton(
            icon: _showProxyPassword
                ? Icons.visibility_off_outlined
                : Icons.visibility_outlined,
            tooltip: str.inbShowPasswordTooltip,
            onPressed: () =>
                setState(() => _showProxyPassword = !_showProxyPassword),
          ),
          onTap: () => _showProxyPasswordDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
          ),
        ),
        // 9b. Connection details helper (visible when LAN sharing is ON)
        if (s.lanSharingEnabled)
          _SettingRow(
            icon: Icons.devices_rounded,
            title: str.inbConnectDeviceTitle,
            subtitle: str.inbConnectDeviceSub,
            trailing: Icon(
              Icons.chevron_right_rounded,
              size: 19,
              color: p.fgMuted,
            ),
            onTap: () =>
                _showLanShareDetailsDialog(context: context, s: s, str: str),
          ),

        // Section: Other ports
        subHeader(str.inbSecOtherPorts),

        // 10. Local port for direct connections
        _SettingRow(
          icon: Icons.call_split_rounded,
          title: str.inbDirectPortTitle,
          subtitle: str.inbDirectPortSub(s),
          trailing: MonoSwitch(
            value: s.directPortEnabled,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(directPortEnabled: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => _showInboundPortDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
            kind: InboundPortKind.direct,
          ),
        ),
      ],
    );
  }

  Future<void> _showInboundPortDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
    required InboundPortKind kind,
  }) async {
    final (title, hint, initialPort, defaultPort, allIfaces) = switch (kind) {
      InboundPortKind.mixed => (
        str.inbMixedPortTitle,
        str.inbMixedPortDialogHint,
        s.mixedPort,
        InboundsHelper.defaultMixedPort,
        false,
      ),
      InboundPortKind.lanSharing => (
        str.inbLanPortTitle,
        str.inbLanPortDialogHint,
        s.lanSharingPort,
        InboundsHelper.defaultLanSharingPort,
        true,
      ),
      InboundPortKind.direct => (
        str.inbDirectPortTitle,
        str.inbDirectPortDialogHint,
        s.directPort,
        InboundsHelper.defaultDirectPort,
        false,
      ),
    };

    final submitted = await showDialog<int>(
      context: context,
      builder: (_) => _InboundPortDialog(
        title: title,
        hint: hint,
        initialPort: initialPort,
        defaultPort: defaultPort,
        kind: kind,
        settings: s,
        allInterfaces: allIfaces,
        str: str,
      ),
    );
    if (submitted == null || submitted == initialPort) return;
    await ctrl.updateSettings(switch (kind) {
      InboundPortKind.mixed => s.copyWith(mixedPort: submitted),
      InboundPortKind.lanSharing => s.copyWith(lanSharingPort: submitted),
      InboundPortKind.direct => s.copyWith(directPort: submitted),
    }, reconnectIfActive: true);
  }

  Future<void> _showProxyPasswordDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    final submitted = await showDialog<String>(
      context: context,
      builder: (_) => _ProxyPasswordDialog(
        initialPassword: s.effectiveProxyPassword,
        str: str,
      ),
    );
    if (submitted == null || submitted == s.effectiveProxyPassword) return;
    await ctrl.updateSettings(
      s.copyWith(proxyPassword: submitted),
      reconnectIfActive: s.lanSharingEnabled || s.requireLocalProxyAuth,
    );
  }

  Future<void> _showTunMtuDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    final submitted = await showDialog<int>(
      context: context,
      builder: (_) => _TunMtuDialog(initialMtu: s.tunMtu, str: str),
    );
    if (submitted == null || submitted == s.tunMtu) return;
    await ctrl.updateSettings(
      s.copyWith(tunMtu: submitted),
      reconnectIfActive: true,
    );
  }

  Future<void> _showLanShareDetailsDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
  }) async {
    final runtime = ref.read(trosProvider).runtime;
    await showDialog<void>(
      context: context,
      builder: (_) => _LanShareDetailsDialog(
        port: s.lanSharingPort,
        password: s.effectiveProxyPassword,
        vpnConnected: runtime.phase.isActive,
        str: str,
      ),
    );
  }

  Widget _buildKillSwitchSection(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required TrosServiceStatus serviceStatus,
    required FirewallCheckSnapshot? firewallCheck,
    required bool isCheckingFirewall,
    required bool isManagingService,
    required TrosController ctrl,
  }) {
    final p = context.mono;
    final fwActive =
        firewallCheck?.isBlockingActive ??
        (serviceStatus.reachable && serviceStatus.killSwitch);
    final serviceReady =
        firewallCheck?.serviceReachable ?? serviceStatus.reachable;

    final String fwStatusText;
    final Color fwStatusColor;
    if (Platform.isWindows && !serviceReady) {
      fwStatusText = str.ksFirewallServiceNeeded;
      fwStatusColor = p.statusAmber;
    } else if (fwActive) {
      fwStatusText = str.ksFirewallActive;
      fwStatusColor = p.statusGreen;
    } else {
      fwStatusText = str.ksFirewallNotActive;
      fwStatusColor = p.fgMuted;
    }

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // 1. Top Hero Toggle Card (exact Hiddify 6.0 Kill switch header)
          _KillSwitchHeroCard(
            enabled: s.killSwitch,
            stateLabel: s.killSwitch ? str.ksStateOn : str.ksStateOff,
            subtitle: s.killSwitch
                ? str.ksHeroSubtitleActive
                : str.ksHeroSubtitle,
            onToggle: (v) => ctrl.updateSettings(s.copyWith(killSwitch: v)),
          ),

          const SizedBox(height: 20),

          // 2. "How it protects you"
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Text(
              str.ksHowItProtects,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: Color.lerp(p.fgMuted, p.fg, 0.45),
              ),
            ),
          ),
          const SizedBox(height: 8),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Column(
              children: [
                _KillSwitchBulletRow(
                  icon: Icons.public_off_rounded,
                  text: str.ksProtectPoint1,
                  accent: s.killSwitch ? p.statusGreen : p.statusRed,
                ),
                _KillSwitchBulletRow(
                  icon: Icons.language_rounded,
                  text: str.ksProtectPoint2,
                  accent: s.killSwitch ? p.statusGreen : p.statusRed,
                ),
                _KillSwitchBulletRow(
                  icon: Icons.wifi_off_rounded,
                  text: str.ksProtectPoint3,
                  accent: s.killSwitch ? p.statusGreen : p.statusRed,
                ),
                _KillSwitchBulletRow(
                  icon: Icons.touch_app_rounded,
                  text: str.ksProtectPoint4,
                  accent: s.killSwitch && s.killSwitchHoldToStop
                      ? p.statusGreen
                      : p.statusRed,
                ),
              ],
            ),
          ),

          const SizedBox(height: 16),

          // 3. "Options"
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8),
            child: Text(
              str.ksOptionsHeader,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: Color.lerp(p.fgMuted, p.fg, 0.45),
              ),
            ),
          ),
          const SizedBox(height: 8),

          // Option 1: Firewall block
          _SettingRow(
            icon: Icons.local_fire_department_rounded,
            title: str.ksFirewallBlockTitle,
            subtitle: str.ksFirewallBlockSub,
            trailing: MonoSwitch(
              value: s.killSwitchFirewallBlock,
              onChanged: (v) =>
                  ctrl.updateSettings(s.copyWith(killSwitchFirewallBlock: v)),
            ),
            onTap: () => ctrl.updateSettings(
              s.copyWith(killSwitchFirewallBlock: !s.killSwitchFirewallBlock),
            ),
          ),

          // Live Firewall status & Check / Install sub-row
          Padding(
            padding: const EdgeInsets.fromLTRB(56, 0, 16, 8),
            child: Row(
              children: [
                Icon(
                  fwActive ? Icons.shield_rounded : Icons.shield_outlined,
                  size: 15,
                  color: fwStatusColor,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    fwStatusText,
                    style: TextStyle(
                      fontSize: 12,
                      color: fwStatusColor,
                      fontWeight: fwActive ? FontWeight.w500 : FontWeight.w400,
                    ),
                  ),
                ),
                if (Platform.isWindows && !serviceReady) ...[
                  MonoButton(
                    label: str.install,
                    compact: true,
                    primary: true,
                    loading: isManagingService,
                    onPressed: _installService,
                  ),
                  const SizedBox(width: 8),
                ],
                MonoButton(
                  label: str.check,
                  compact: true,
                  loading: isCheckingFirewall,
                  onPressed: () => ctrl.checkFirewallStatus(),
                ),
              ],
            ),
          ),

          // Option 2: Allow local network
          _SettingRow(
            icon: Icons.lan_rounded,
            title: str.ksAllowLanTitle,
            subtitle: str.ksAllowLanSub,
            trailing: MonoSwitch(
              value: s.killSwitchAllowLan,
              onChanged: (v) =>
                  ctrl.updateSettings(s.copyWith(killSwitchAllowLan: v)),
            ),
            onTap: () => ctrl.updateSettings(
              s.copyWith(killSwitchAllowLan: !s.killSwitchAllowLan),
            ),
          ),

          // Option 3: Hold to stop
          _SettingRow(
            icon: Icons.touch_app_rounded,
            title: str.ksHoldToStopTitle,
            subtitle: str.ksHoldToStopSub,
            trailing: MonoSwitch(
              value: s.killSwitchHoldToStop,
              onChanged: (v) =>
                  ctrl.updateSettings(s.copyWith(killSwitchHoldToStop: v)),
            ),
            onTap: () => ctrl.updateSettings(
              s.copyWith(killSwitchHoldToStop: !s.killSwitchHoldToStop),
            ),
          ),

          // Option 4: Show in quick settings
          _SettingRow(
            icon: Icons.tune_rounded,
            title: str.ksShowInQuickTitle,
            subtitle: str.ksShowInQuickSub,
            trailing: MonoSwitch(
              value: s.killSwitchShowInQuickSettings,
              onChanged: (v) => ctrl.updateSettings(
                s.copyWith(killSwitchShowInQuickSettings: v),
              ),
            ),
            onTap: () => ctrl.updateSettings(
              s.copyWith(
                killSwitchShowInQuickSettings: !s.killSwitchShowInQuickSettings,
              ),
            ),
          ),

          const SizedBox(height: 8),
          Divider(color: p.border, height: 1),
          const SizedBox(height: 8),

          // 4. Bottom Action Row: Check for leaks
          _SettingRow(
            icon: Icons.radar_rounded,
            title: str.ksCheckLeaksTitle,
            subtitle: str.ksCheckLeaksSub,
            trailing: Icon(
              Icons.chevron_right_rounded,
              size: 20,
              color: Color.lerp(p.fgMuted, p.fg, 0.30),
            ),
            onTap: () => _showLeakCheckDialog(context, str: str, ctrl: ctrl),
          ),
        ],
      ),
    );
  }

  Widget _buildAutoSelectSection(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required ServerProfile? selectedProfile,
    required TrosController ctrl,
  }) {
    final p = context.mono;
    final spreadForcedUnsupported =
        s.autoSelectGoal == AutoSelectGoal.spread &&
        s.globalCore != VpnCoreType.auto &&
        s.globalCore != VpnCoreType.mihomo;

    IconData goalIcon(AutoSelectGoal goal) => switch (goal) {
      AutoSelectGoal.fastest => Icons.bolt_rounded,
      AutoSelectGoal.mostStable => Icons.anchor_rounded,
      AutoSelectGoal.spread => Icons.call_split_rounded,
      AutoSelectGoal.firstWorking => Icons.looks_one_rounded,
      AutoSelectGoal.gaming => Icons.sports_esports_rounded,
      AutoSelectGoal.streaming => Icons.live_tv_rounded,
    };

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (s.autoSelectManualOverride && selectedProfile != null) ...[
            Container(
              padding: const EdgeInsets.fromLTRB(16, 8, 8, 8),
              decoration: BoxDecoration(
                color: p.surface,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: p.borderStrong),
              ),
              child: Row(
                children: [
                  Icon(Icons.push_pin_rounded, size: 16, color: p.fgMuted),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      str.asManualPinnedBanner(selectedProfile.name),
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: str.asResumeAutoBtn,
                    compact: true,
                    onPressed: () => ctrl.enableAutoSelect(),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
          ],

          if (spreadForcedUnsupported) ...[
            Container(
              padding: const EdgeInsets.fromLTRB(16, 8, 8, 8),
              decoration: BoxDecoration(
                color: p.surface,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(
                  color: p.statusAmber.withValues(alpha: 0.45),
                ),
              ),
              child: Row(
                children: [
                  Icon(
                    Icons.info_outline_rounded,
                    size: 16,
                    color: p.statusAmber,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      str.asSpreadCoreWarn(s.globalCore.displayName),
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: str.asSwitchCoreAutoBtn,
                    compact: true,
                    onPressed: () => ctrl.updateSettings(
                      s.copyWith(globalCore: VpnCoreType.auto),
                      reconnectIfActive: true,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
          ],

          // Section header: Goal
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 8),
            child: Text(
              str.asGoalSectionTitle,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: Color.lerp(p.fgMuted, p.fg, 0.45),
              ),
            ),
          ),

          // 6 Hiddify 6.0 Goal radio rows
          for (final goal in AutoSelectGoal.values)
            _AutoSelectGoalRow(
              title: str.asGoalTitle(goal),
              subtitle: str.asGoalSub(goal),
              icon: goalIcon(goal),
              selected: !s.autoSelectManualOverride && s.autoSelectGoal == goal,
              dimmedSelected:
                  s.autoSelectManualOverride && s.autoSelectGoal == goal,
              onTap: () => ctrl.selectAutoSelectGoal(goal),
            ),

          Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 12),
            child: Text(
              str.asManualNote,
              style: TextStyle(fontSize: 12, color: p.fgSubtle, height: 1.35),
            ),
          ),

          Divider(color: p.border, height: 1),
          const SizedBox(height: 8),

          // Test servers every
          _SettingRow(
            icon: Icons.timer_outlined,
            title: str.asTestEveryTitle,
            subtitle: str.asTestEverySub(
              s.autoSelectIntervalMinutes,
              s.autoSelectGoal,
            ),
            onTap: () => _showAutoSelectIntervalDialog(
              context,
              s: s,
              str: str,
              ctrl: ctrl,
            ),
          ),

          Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
            child: Text(
              str.asJitterFootnote,
              style: TextStyle(fontSize: 12, color: p.fgSubtle, height: 1.35),
            ),
          ),
        ],
      ),
    );
  }

  Future<void> _showAutoSelectIntervalDialog(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    const presets = [0, 1, 3, 5, 10, 15, 30, 60];
    final chosen = await showDialog<int>(
      context: context,
      builder: (ctx) {
        final p = ctx.mono;
        return Dialog(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 380),
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    str.asIntervalDialogTitle,
                    style: Theme.of(ctx).textTheme.titleMedium
                        ?.copyWith(fontSize: 16),
                  ),
                  const SizedBox(height: 12),
                  ...presets.map((minutes) {
                    final active = s.autoSelectIntervalMinutes == minutes;
                    final label = minutes == 0
                        ? str.asIntervalDefaultOption(
                            s.autoSelectGoal.defaultIntervalMinutes,
                          )
                        : str.asMinutesNominative(minutes);
                    return InkWell(
                      borderRadius: BorderRadius.circular(8),
                      onTap: () => Navigator.of(ctx).pop(minutes),
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: active
                              ? p.surfaceElevated
                              : p.surfaceElevated.withValues(alpha: 0.0),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Row(
                          children: [
                            Expanded(
                              child: Text(
                                label,
                                style: TextStyle(
                                  fontSize: 14,
                                  fontWeight: active
                                      ? FontWeight.w600
                                      : FontWeight.w400,
                                  color: p.fg,
                                ),
                              ),
                            ),
                            if (active)
                              Icon(Icons.check_rounded, size: 18, color: p.fg),
                          ],
                        ),
                      ),
                    );
                  }),
                ],
              ),
            ),
          ),
        );
      },
    );
    if (chosen != null && chosen != s.autoSelectIntervalMinutes) {
      await ctrl.setAutoSelectInterval(chosen);
    }
  }

  Future<void> _showLeakCheckDialog(
    BuildContext context, {
    required TrosStrings str,
    required TrosController ctrl,
  }) async {
    LeakCheckReport? report;
    var loading = true;
    var started = false;

    Future<void> runTest(
      bool Function() isDialogMounted,
      void Function(void Function()) setLocal,
    ) async {
      if (!isDialogMounted()) return;
      setLocal(() => loading = true);
      final res = await ctrl.runLeakCheck();
      if (isDialogMounted()) {
        setLocal(() {
          report = res;
          loading = false;
        });
      }
    }

    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) {
          if (!started) {
            started = true;
            Future.microtask(() => runTest(() => ctx.mounted, setLocal));
          }
          final p = ctx.mono;
          final r = report;
          return Dialog(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 520),
              child: Padding(
                padding: const EdgeInsets.all(20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(Icons.radar_rounded, size: 20, color: p.fg),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            str.leakDialogTitle,
                            style: Theme.of(ctx).textTheme.titleMedium
                                ?.copyWith(fontSize: 16),
                          ),
                        ),
                        TrosIconButton(
                          icon: Icons.close_rounded,
                          size: 18,
                          boxSize: 30,
                          onPressed: () => Navigator.of(ctx).pop(),
                        ),
                      ],
                    ),
                    const SizedBox(height: 16),
                    if (loading && r == null)
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 28),
                        child: Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: p.fgMuted,
                              ),
                            ),
                            const SizedBox(width: 12),
                            Text(
                              str.leakChecking,
                              style: TextStyle(fontSize: 13, color: p.fgMuted),
                            ),
                          ],
                        ),
                      )
                    else if (r != null) ...[
                      // 1. IPv4
                      _LeakDiagCard(
                        icon: Icons.public_rounded,
                        title: str.leakIpv4Title,
                        value: r.ipv4 != null
                            ? '${r.ipv4!.ip}${r.ipv4!.locationLabel.isNotEmpty ? ' · ${r.ipv4!.locationLabel}' : ''}'
                            : str.leakFailed,
                        detail: r.ipv4?.isp.isNotEmpty == true
                            ? r.ipv4!.isp
                            : (r.ipv4Error ?? ''),
                        badgeLabel: r.ipv4 == null
                            ? (r.firewall.isBlockingActive
                                  ? 'BLOCKED'
                                  : 'OFFLINE')
                            : (r.ipv4!.viaProxy ? 'VIA PROXY' : 'DIRECT'),
                        badgeColor: r.ipv4 == null
                            ? (r.firewall.isBlockingActive
                                  ? p.statusGreen
                                  : p.fgMuted)
                            : (r.ipv4!.viaProxy
                                  ? p.statusGreen
                                  : p.statusAmber),
                      ),
                      const SizedBox(height: 8),
                      // 2. IPv6
                      _LeakDiagCard(
                        icon: Icons.router_rounded,
                        title: str.leakIpv6Title,
                        value: r.ipv6Blocked
                            ? str.leakIpv6Safe
                            : (r.ipv6Address ?? ''),
                        detail: r.hasIpv6Leak ? str.leakIpv6LeakWarn : '',
                        badgeLabel: r.hasIpv6Leak
                            ? 'LEAK'
                            : (r.ipv6Blocked ? 'SAFE' : 'IPV6'),
                        badgeColor: r.hasIpv6Leak
                            ? p.statusRed
                            : (r.ipv6Blocked ? p.statusGreen : p.fgMuted),
                      ),
                      const SizedBox(height: 8),
                      // 3. DNS (edns.ip-api.com)
                      _LeakDiagCard(
                        icon: Icons.dns_rounded,
                        title: str.leakDnsTitle,
                        value: r.dns != null
                            ? '${r.dns!.dnsIp}${r.dns!.dnsGeo.isNotEmpty ? ' · ${r.dns!.dnsGeo}' : ''}'
                            : str.leakFailed,
                        detail: r.dns != null && r.dns!.ednsIp.isNotEmpty
                            ? 'EDNS: ${r.dns!.ednsIp} (${r.dns!.ednsGeo})'
                            : (r.dnsError ?? ''),
                        badgeLabel: r.dns != null ? 'DNS' : 'N/A',
                        badgeColor: r.dns != null ? p.fg : p.fgMuted,
                      ),
                      const SizedBox(height: 8),
                      // 4. Local Protection Audit
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: p.surfaceElevated,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: p.border),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              str.leakAuditTitle,
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w500,
                                color: p.fgMuted,
                              ),
                            ),
                            const SizedBox(height: 8),
                            Wrap(
                              spacing: 8,
                              runSpacing: 8,
                              children: [
                                _AuditChip(
                                  label: r.effectiveTunMode ? 'TUN' : 'Proxy',
                                  ok: r.effectiveTunMode,
                                ),
                                _AuditChip(
                                  label: 'Strict route',
                                  ok: r.effectiveStrictRoute,
                                ),
                                _AuditChip(
                                  label: r.effectiveBypassRu
                                      ? (str.isEn
                                            ? 'Direct regional routes'
                                            : 'Сайты РФ напрямую')
                                      : (str.isEn
                                            ? 'Regional sites via tunnel'
                                            : 'Сайты РФ через туннель'),
                                  ok: !r.effectiveBypassRu,
                                ),
                                _AuditChip(
                                  label: r.firewall.isBlockingActive
                                      ? 'Firewall ON'
                                      : 'Firewall OFF',
                                  ok: r.firewall.isBlockingActive,
                                ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    ],
                    const SizedBox(height: 16),
                    Row(
                      children: [
                        MonoButton(
                          label: str.leakOpenWebRtc,
                          icon: Icons.open_in_new_rounded,
                          compact: true,
                          onPressed: () {
                            if (Platform.isWindows) {
                              Process.run('cmd', [
                                '/c',
                                'start',
                                '',
                                'https://ipleak.net',
                              ]);
                            }
                          },
                        ),
                        const Spacer(),
                        MonoButton(
                          label: str.leakRecheck,
                          icon: Icons.refresh_rounded,
                          compact: true,
                          loading: loading,
                          onPressed: loading
                              ? null
                              : () => runTest(() => ctx.mounted, setLocal),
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
  }

  Widget _buildDnsSection(
    BuildContext context,
    AppSettings s,
    TrosStrings str,
    TrosController ctrl,
  ) {
    final p = context.mono;
    final fakeActiveInSystemProxy =
        s.enableFakeDns && s.connectionMode != ConnectionMode.tun;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // 1. Remote DNS
        _SettingRow(
          icon: Icons.vpn_lock_rounded,
          title: str.dnsRemoteTitle,
          subtitle: s.remoteDns,
          onTap: () => _showDnsAddressDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
            isRemote: true,
          ),
        ),
        // 2. Remote DNS domain strategy
        _SettingRow(
          icon: Icons.swap_horiz_rounded,
          title: str.dnsRemoteStrategyTitle,
          subtitle: str.dnsDomainStrategyLabel(s.remoteDnsDomainStrategy),
          onTap: () => _showChoiceDialog<DnsDomainStrategy>(
            context: context,
            title: str.dnsRemoteStrategyTitle,
            values: DnsDomainStrategy.values,
            selected: s.remoteDnsDomainStrategy,
            labelBuilder: str.dnsDomainStrategyLabel,
            onSelected: (v) => ctrl.updateSettings(
              s.copyWith(remoteDnsDomainStrategy: v),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 3. Enable fake DNS (FakeIP)
        _SettingRow(
          icon: Icons.private_connectivity_rounded,
          title: str.dnsEnableFakeTitle,
          subtitle: fakeActiveInSystemProxy ? str.dnsFakeSystemProxyHint : null,
          trailing: MonoSwitch(
            value: s.enableFakeDns,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(dnsMode: v ? DnsMode.fakeIp : DnsMode.remote),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(
              dnsMode: s.enableFakeDns ? DnsMode.remote : DnsMode.fakeIp,
            ),
            reconnectIfActive: true,
          ),
        ),
        // 4. Outbound server resolver (direct)
        _SettingRow(
          icon: Icons.public_rounded,
          title: str.dnsDirectTitle,
          subtitle: s.directDns,
          onTap: () => _showDnsAddressDialog(
            context: context,
            s: s,
            str: str,
            ctrl: ctrl,
            isRemote: false,
          ),
        ),
        // 5. Outbound domain strategy
        _SettingRow(
          icon: Icons.swap_horiz_rounded,
          title: str.dnsDirectStrategyTitle,
          subtitle: str.dnsDomainStrategyLabel(s.directDnsDomainStrategy),
          onTap: () => _showChoiceDialog<DnsDomainStrategy>(
            context: context,
            title: str.dnsDirectStrategyTitle,
            values: DnsDomainStrategy.values,
            selected: s.directDnsDomainStrategy,
            labelBuilder: str.dnsDomainStrategyLabel,
            onSelected: (v) => ctrl.updateSettings(
              s.copyWith(directDnsDomainStrategy: v),
              reconnectIfActive: true,
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 16, 12, 0),
          child: Text(
            str.dnsFooterNote,
            style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.45),
          ),
        ),
      ],
    );
  }

  Future<void> _showDnsAddressDialog({
    required BuildContext context,
    required AppSettings s,
    required TrosStrings str,
    required TrosController ctrl,
    required bool isRemote,
  }) async {
    final initialValue = isRemote ? s.remoteDns : s.directDns;
    final defaultValue = isRemote
        ? DnsConfigCatalog.defaultRemoteDns
        : DnsConfigCatalog.defaultDirectDns;
    final presets = isRemote
        ? DnsConfigCatalog.remotePresets
        : DnsConfigCatalog.directPresets;
    final title = isRemote ? str.dnsRemoteTitle : str.dnsDirectTitle;
    final hint = isRemote ? str.dnsRemoteDialogHint : str.dnsDirectDialogHint;
    final snap = ref.read(trosProvider);
    final activeCore =
        snap.runtime.activeCore ??
        (snap.selectedProfile != null
            ? snap.resolveCoreFor(snap.selectedProfile!).primaryCore
            : null);

    final submitted = await showDialog<String>(
      context: context,
      builder: (_) => _DnsAddressDialog(
        title: title,
        hint: hint,
        initialValue: initialValue,
        defaultValue: defaultValue,
        presets: presets,
        isRemote: isRemote,
        activeCore: activeCore,
        str: str,
        onProbe: (addr) {
          final appState = ref.read(trosProvider);
          final canUseLocalProxy =
              isRemote &&
              appState.runtime.phase == VpnPhase.connected &&
              appState.runtime.activeCore != VpnCoreType.amneziaWg &&
              appState.runtime.activeMode != ConnectionMode.tun &&
              appState.settings.isLocalProxyActive;
          final proxyPort = canUseLocalProxy
              ? (appState.runtime.activeCore == VpnCoreType.xray
                    ? appState.settings.mixedPort + 1
                    : appState.settings.mixedPort)
              : null;
          return DnsProbeService.probe(
            addr,
            localProxyPort: proxyPort,
            proxyUsername:
                (proxyPort != null && appState.settings.requireLocalProxyAuth)
                ? InboundsHelper.defaultProxyUsername
                : null,
            proxyPassword:
                (proxyPort != null && appState.settings.requireLocalProxyAuth)
                ? appState.settings.effectiveProxyPassword
                : null,
          );
        },
      ),
    );
    if (submitted == null || submitted == initialValue) return;
    await ctrl.updateSettings(
      isRemote
          ? s.copyWith(remoteDns: submitted)
          : s.copyWith(directDns: submitted),
      reconnectIfActive: true,
    );
  }

  Widget _buildEngineSection(
    BuildContext context, {
    required AppSettings s,
    required List<CoreBinaryStatus> coreBinaries,
    required String coresDirectory,
    required TrosServiceStatus serviceStatus,
    required bool isManagingService,
    required VpnCoreType? downloadingCore,
    required TrosController ctrl,
  }) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(child: _SectionLabel(str.defaultCoreTitle)),
            if (Platform.isWindows && coresDirectory.isNotEmpty)
              MonoButton(
                label: str.coresFolderBtn,
                icon: Icons.folder_open_rounded,
                compact: true,
                onPressed: () {
                  Process.run('explorer', [coresDirectory]);
                },
              ),
            const SizedBox(width: 8),
            MonoButton(
              label: str.check,
              icon: Icons.refresh_rounded,
              compact: true,
              onPressed: () => ctrl.refreshCoreBinaries(),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Text(
          str.defaultCoreAutoDesc,
          style: TextStyle(fontSize: 12, color: p.fgMuted),
        ),
        const SizedBox(height: 8),
        MonoSegmentedControl<VpnCoreType>(
          values: const [
            VpnCoreType.auto,
            VpnCoreType.singBox,
            VpnCoreType.xray,
            VpnCoreType.mihomo,
          ],
          selected: s.globalCore == VpnCoreType.amneziaWg
              ? VpnCoreType.auto
              : s.globalCore,
          labelBuilder: str.coreName,
          onChanged: (c) => ctrl.updateSettings(
            s.copyWith(globalCore: c),
            reconnectIfActive: true,
          ),
        ),
        if (s.globalCore.isConcrete) ...[
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: Text(
                  str.debugCoreOverrideWarn,
                  style: TextStyle(fontSize: 12, color: p.fgMuted),
                ),
              ),
              const SizedBox(width: 8),
              MonoButton(
                label: str.resetCoreAutoBtn,
                compact: true,
                onPressed: () => ctrl.updateSettings(
                  s.copyWith(globalCore: VpnCoreType.auto),
                  reconnectIfActive: true,
                ),
              ),
            ],
          ),
        ],
        const SizedBox(height: 16),
        Divider(color: p.border, height: 1),
        const SizedBox(height: 8),
        MonoToggleRow(
          title: str.verboseLogsTitle,
          description: str.verboseLogsSub,
          value: s.verboseCoreLogs,
          onChanged: (v) => ctrl.updateSettings(s.copyWith(verboseCoreLogs: v)),
        ),
        const SizedBox(height: 16),
        Divider(color: p.border, height: 1),
        const SizedBox(height: 20),

        _SectionLabel(str.installedCoresTitle),
        const SizedBox(height: 8),
        ...coreBinaries.asMap().entries.map((entry) {
          final idx = entry.key;
          final bin = entry.value;
          final canDownload =
              Platform.isWindows &&
              (bin.coreType == VpnCoreType.singBox ||
                  bin.coreType == VpnCoreType.xray ||
                  bin.coreType == VpnCoreType.mihomo);
          final isThisDownloading = downloadingCore == bin.coreType;
          return Column(
            children: [
              if (idx > 0) Divider(color: p.border, height: 1),
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 12),
                child: Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Text(
                                str.coreName(bin.coreType),
                                style: TextStyle(
                                  fontSize: 14,
                                  fontWeight: FontWeight.w500,
                                  color: p.fg,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Text(
                                bin.isInstalled
                                    ? str.coreInstalled
                                    : str.coreNotFound,
                                style: TextStyle(
                                  fontSize: 12,
                                  color: bin.isInstalled
                                      ? p.statusGreen
                                      : p.fgSubtle,
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            bin.versionText ?? bin.coreType.description,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 12, color: p.fgMuted),
                          ),
                        ],
                      ),
                    ),
                    if (canDownload) ...[
                      const SizedBox(width: 12),
                      MonoButton(
                        label: bin.isInstalled ? str.refresh : str.download,
                        icon: Icons.download_rounded,
                        compact: true,
                        loading: isThisDownloading,
                        onPressed: downloadingCore != null
                            ? null
                            : () => ctrl.downloadOrUpdateCore(bin.coreType),
                      ),
                    ],
                  ],
                ),
              ),
            ],
          );
        }),

        if (Platform.isWindows) ...[
          const SizedBox(height: 20),
          Divider(color: p.border, height: 1),
          const SizedBox(height: 20),
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Text(
                          str.winBgServiceTitle,
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w500,
                            color: p.fg,
                          ),
                        ),
                        const SizedBox(width: 8),
                        Text(
                          serviceStatus.reachable
                              ? (serviceStatus.version !=
                                        WindowsServiceClient
                                            .expectedServiceVersion
                                    ? '${str.winServiceRunning(serviceStatus.version)} → v${WindowsServiceClient.expectedServiceVersion}'
                                    : str.winServiceRunning(
                                        serviceStatus.version,
                                      ))
                              : str.winServiceNotInstalled,
                          style: TextStyle(
                            fontSize: 12,
                            color: serviceStatus.reachable
                                ? (serviceStatus.version !=
                                          WindowsServiceClient
                                              .expectedServiceVersion
                                      ? p.statusAmber
                                      : p.statusGreen)
                                : p.fgSubtle,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Text(
                      str.winServiceDesc,
                      style: TextStyle(fontSize: 12, color: p.fgMuted),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              MonoButton(
                label: !serviceStatus.reachable
                    ? str.install
                    : (serviceStatus.version !=
                              WindowsServiceClient.expectedServiceVersion
                          ? (str.isEn
                                ? 'Update (v${WindowsServiceClient.expectedServiceVersion})'
                                : 'Обновить (v${WindowsServiceClient.expectedServiceVersion})')
                          : str.reinstall),
                primary:
                    !serviceStatus.reachable ||
                    serviceStatus.version !=
                        WindowsServiceClient.expectedServiceVersion,
                compact: true,
                loading: isManagingService,
                onPressed: _installService,
              ),
              if (serviceStatus.reachable) ...[
                const SizedBox(width: 8),
                TrosIconButton(
                  icon: Icons.delete_outline_rounded,
                  tooltip: str.uninstallServiceTooltip,
                  onPressed: isManagingService
                      ? null
                      : () => ctrl.uninstallWindowsService(),
                ),
              ],
            ],
          ),
        ],
      ],
    );
  }

  Widget _buildTlsDpiSection(
    BuildContext context, {
    required AppSettings s,
    required TrosStrings str,
    required ServerProfile? selectedProfile,
    required TrosController ctrl,
  }) {
    final p = context.mono;
    final fragOn = s.tlsFragmentEnabled;
    final appSnap = ref.read(trosProvider);
    final activeChain = selectedProfile != null
        ? ChainResolver.resolveForCoreSelection(
            mainProfile: selectedProfile,
            settings: s,
            allProfiles: appSnap.profiles,
            warpAccount: appSnap.warpAccount,
          )
        : null;
    final installed = appSnap.coreBinaries.isEmpty
        ? null
        : appSnap.installedCoreSet;
    final autoPool = selectedProfile != null
        ? AutoSelectPoolResolver.resolve(
            anchorProfile: selectedProfile,
            allProfiles: appSnap.profiles,
            settings: s,
            installedCores:
                installed ??
                const {
                  VpnCoreType.singBox,
                  VpnCoreType.xray,
                  VpnCoreType.mihomo,
                  VpnCoreType.amneziaWg,
                },
            chain: activeChain,
            warpAccount: appSnap.warpAccount,
          )
        : null;
    final compatLine = TlsTricksHelper.buildCompatibilityLine(
      selectedProfile,
      s,
      isEn: str.isEn,
      chain: activeChain,
      installedCores: installed,
      multiNodeAutoSelect: autoPool != null && autoPool.isMultiNode,
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // 1. Enable fragmentation
        _SettingRow(
          icon: Icons.content_cut_rounded,
          title: str.tlsEnableFragmentTitle,
          trailing: MonoSwitch(
            value: fragOn,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(tlsFragmentEnabled: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(tlsFragmentEnabled: !fragOn),
            reconnectIfActive: true,
          ),
        ),
        // 2. Fragmentation packets (dimmed when fragmentation is off)
        _SettingRow(
          icon: Icons.layers_outlined,
          title: str.tlsFragmentPacketsTitle,
          subtitle: s.tlsFragmentPackets.label,
          enabled: fragOn,
          onTap: () => _showChoiceDialog<TlsFragmentPackets>(
            context: context,
            title: str.tlsFragmentPacketsTitle,
            values: TlsFragmentPackets.values,
            selected: s.tlsFragmentPackets,
            labelBuilder: (v) => v.label,
            onSelected: (v) => ctrl.updateSettings(
              s.copyWith(tlsFragmentPackets: v),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 3. Fragment size (bytes, dimmed when fragmentation is off)
        _SettingRow(
          icon: Icons.straighten_rounded,
          title: str.tlsFragmentSizeTitle,
          subtitle: s.tlsFragmentLength,
          enabled: fragOn,
          onTap: () => _showTlsRangeDialog(
            context: context,
            title: str.tlsFragmentSizeTitle,
            hint: str.tlsFragmentSizeHint,
            initialValue: s.tlsFragmentLength,
            defaultValue: TlsTricksHelper.defaultFragmentLength,
            minAllowed: TlsTricksHelper.minFragmentLength,
            maxAllowed: TlsTricksHelper.maxFragmentLength,
            quickValues: const ['10-30', '10-20', '50-100', '100-200'],
            str: str,
            onSave: (val) => ctrl.updateSettings(
              s.copyWith(tlsFragmentLength: val),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 4. Fragment delay (ms, dimmed when fragmentation is off)
        _SettingRow(
          icon: Icons.snooze_rounded,
          title: str.tlsFragmentSleepTitle,
          subtitle: s.tlsFragmentInterval,
          enabled: fragOn,
          onTap: () => _showTlsRangeDialog(
            context: context,
            title: str.tlsFragmentSleepTitle,
            hint: str.tlsFragmentSleepHint,
            initialValue: s.tlsFragmentInterval,
            defaultValue: TlsTricksHelper.defaultFragmentInterval,
            minAllowed: TlsTricksHelper.minFragmentInterval,
            maxAllowed: TlsTricksHelper.maxFragmentInterval,
            quickValues: const ['2-8', '5-15', '1-3', '10-20'],
            str: str,
            onSave: (val) => ctrl.updateSettings(
              s.copyWith(tlsFragmentInterval: val),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 5. Native sing-box fragmentation mode (dimmed when fragmentation is off)
        _SettingRow(
          icon: Icons.tune_rounded,
          title: str.tlsSingBoxModeTitle,
          subtitle: str.singBoxFragModeLabel(s.singBoxFragmentMode),
          enabled: fragOn,
          onTap: () => _showChoiceDialog<SingBoxFragmentMode>(
            context: context,
            title: str.tlsSingBoxModeTitle,
            values: SingBoxFragmentMode.values,
            selected: s.singBoxFragmentMode,
            labelBuilder: str.singBoxFragModeLabel,
            onSelected: (v) => ctrl.updateSettings(
              s.copyWith(singBoxFragmentMode: v),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 6. Enable mixed SNI case
        _SettingRow(
          icon: Icons.text_fields_rounded,
          title: str.tlsMixedSniTitle,
          trailing: MonoSwitch(
            value: s.tlsMixedSniCase,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(tlsMixedSniCase: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(tlsMixedSniCase: !s.tlsMixedSniCase),
            reconnectIfActive: true,
          ),
        ),
        // 7. SNI encryption (ECH)
        _SettingRow(
          icon: Icons.enhanced_encryption_outlined,
          title: str.tlsEchTitle,
          trailing: MonoSwitch(
            value: s.tlsEchEnabled,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(tlsEchEnabled: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(tlsEchEnabled: !s.tlsEchEnabled),
            reconnectIfActive: true,
          ),
        ),

        // Additional real TLS/Multiplexing options
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 20, 16, 8),
          child: Text(
            str.tlsSecAdditional,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w500,
              color: p.fgMuted,
              letterSpacing: 0.1,
            ),
          ),
        ),
        // 8. uTLS fingerprint
        _SettingRow(
          icon: Icons.fingerprint_rounded,
          title: str.utlsFingerprintTitle,
          subtitle: str.utlsFingerprintLabel(s.utlsFingerprint),
          onTap: () => _showChoiceDialog<String>(
            context: context,
            title: str.utlsFingerprintTitle,
            values: TlsTricksHelper.utlsFingerprints,
            selected:
                TlsTricksHelper.utlsFingerprints.contains(s.utlsFingerprint)
                ? s.utlsFingerprint
                : TlsTricksHelper.defaultUtlsFingerprint,
            labelBuilder: str.utlsFingerprintLabel,
            onSelected: (v) => ctrl.updateSettings(
              s.copyWith(utlsFingerprint: v),
              reconnectIfActive: true,
            ),
          ),
        ),
        // 9. Multiplexing + padding (h2mux / smux / Xray mux)
        _SettingRow(
          icon: Icons.call_merge_rounded,
          title: str.tlsMuxPaddingTitle,
          subtitle: str.tlsMuxPaddingSub,
          trailing: MonoSwitch(
            value: s.muxEnabled,
            onChanged: (v) => ctrl.updateSettings(
              s.copyWith(muxEnabled: v),
              reconnectIfActive: true,
            ),
          ),
          onTap: () => ctrl.updateSettings(
            s.copyWith(muxEnabled: !s.muxEnabled),
            reconnectIfActive: true,
          ),
        ),

        // Subtle plain-text compatibility note (zero cards, borders, or banners).
        if (compatLine != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
            child: Text(
              compatLine,
              style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.45),
            ),
          ),
      ],
    );
  }

  Future<void> _showTlsRangeDialog({
    required BuildContext context,
    required String title,
    required String hint,
    required String initialValue,
    required String defaultValue,
    required int minAllowed,
    required int maxAllowed,
    required List<String> quickValues,
    required TrosStrings str,
    required ValueChanged<String> onSave,
  }) async {
    final submitted = await showDialog<String>(
      context: context,
      builder: (_) => _TlsRangeDialog(
        title: title,
        hint: hint,
        initialValue: initialValue,
        defaultValue: defaultValue,
        minAllowed: minAllowed,
        maxAllowed: maxAllowed,
        quickValues: quickValues,
        str: str,
      ),
    );
    if (submitted != null && submitted != initialValue) {
      onSave(submitted);
    }
  }
}

class _KillSwitchHeroCard extends StatelessWidget {
  const _KillSwitchHeroCard({
    required this.enabled,
    required this.stateLabel,
    required this.subtitle,
    required this.onToggle,
  });

  final bool enabled;
  final String stateLabel;
  final String subtitle;
  final ValueChanged<bool> onToggle;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: () => onToggle(!enabled),
      builder: (context, hover) => TweenAnimationBuilder<double>(
        tween: Tween<double>(end: hover ? 1.0 : 0.0),
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        builder: (context, t, _) {
          final baseBg = enabled
              ? Color.lerp(p.surfaceElevated, p.statusRed, 0.10)!
              : p.surfaceElevated;
          final bg = Color.lerp(baseBg, p.surfaceHover, 0.35 * t)!;
          final border = enabled
              ? p.statusRed.withValues(alpha: 0.55)
              : Color.lerp(p.border, p.borderStrong, t)!;
          return Container(
            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
            decoration: BoxDecoration(
              color: bg,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: border),
            ),
            child: Row(
              children: [
                Icon(
                  enabled ? Icons.shield_rounded : Icons.shield_outlined,
                  size: 24,
                  color: enabled
                      ? p.statusRed
                      : Color.lerp(p.fgMuted, p.fg, 0.55),
                ),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        stateLabel,
                        style: TextStyle(
                          fontSize: 12,
                          color: enabled ? p.statusRed : p.fgMuted,
                          fontWeight: enabled
                              ? FontWeight.w600
                              : FontWeight.w400,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        subtitle,
                        style: TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w600,
                          color: p.fg,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 16),
                MonoSwitch(value: enabled, onChanged: onToggle),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _KillSwitchBulletRow extends StatelessWidget {
  const _KillSwitchBulletRow({
    required this.icon,
    required this.text,
    required this.accent,
  });

  final IconData icon;
  final String text;
  final Color accent;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 1.5),
            child: Icon(
              icon,
              size: 15.5,
              color: accent.withValues(alpha: 0.85),
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              text,
              style: TextStyle(
                fontSize: 13,
                color: Color.lerp(p.fgMuted, p.fg, 0.35),
                height: 1.38,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _LeakDiagCard extends StatelessWidget {
  const _LeakDiagCard({
    required this.icon,
    required this.title,
    required this.value,
    this.detail = '',
    required this.badgeLabel,
    required this.badgeColor,
  });

  final IconData icon;
  final String title;
  final String value;
  final String detail;
  final String badgeLabel;
  final Color badgeColor;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: p.surfaceElevated,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.border),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Icon(icon, size: 17, color: p.fgMuted),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: TextStyle(fontSize: 12, color: p.fgMuted)),
                const SizedBox(height: 4),
                Text(
                  value,
                  style: TrosTheme.monoStyle(context, size: 12.5, color: p.fg),
                ),
                if (detail.trim().isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(
                    detail,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 12, color: p.fgMuted),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(width: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
            decoration: BoxDecoration(
              color: badgeColor.withValues(alpha: 0.14),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: badgeColor.withValues(alpha: 0.35)),
            ),
            child: Text(
              badgeLabel,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: badgeColor,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _AuditChip extends StatelessWidget {
  const _AuditChip({required this.label, required this.ok});

  final String label;
  final bool ok;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final fg = ok ? p.statusGreen : p.fgMuted;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: fg.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: fg.withValues(alpha: 0.28)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            ok
                ? Icons.check_circle_outline_rounded
                : Icons.info_outline_rounded,
            size: 13,
            color: fg,
          ),
          const SizedBox(width: 4),
          Text(
            label,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w500,
              color: fg,
            ),
          ),
        ],
      ),
    );
  }
}

class _ChainStageBlock extends StatelessWidget {
  const _ChainStageBlock({
    required this.icon,
    required this.title,
    required this.description,
    this.descriptionBright = false,
    this.warningText,
    this.trailing,
    this.showArrow = true,
    this.showTailLine = false,
    this.highlighted = false,
  });

  final IconData icon;
  final String title;
  final String description;
  final bool descriptionBright;
  final String? warningText;
  final Widget? trailing;
  final bool showArrow;
  final bool showTailLine;
  final bool highlighted;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final barBg = highlighted
        ? Color.lerp(p.surfaceElevated, p.surfaceHover, 0.45)!
        : p.surfaceElevated;
    final iconColor = highlighted ? p.fg : Color.lerp(p.fgMuted, p.fg, 0.55)!;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Container(
          constraints: const BoxConstraints(minHeight: 42),
          padding: const EdgeInsets.fromLTRB(12, 4, 8, 4),
          decoration: BoxDecoration(
            color: barBg,
            borderRadius: BorderRadius.circular(21),
            border: highlighted
                ? Border.all(color: p.borderStrong.withValues(alpha: 0.7))
                : null,
          ),
          child: Row(
            children: [
              SizedBox(
                width: 24,
                child: Center(child: Icon(icon, size: 17.5, color: iconColor)),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w500,
                    color: p.fg,
                  ),
                ),
              ),
              if (trailing != null) ...[const SizedBox(width: 12), trailing!],
            ],
          ),
        ),
        IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SizedBox(
                width: 46,
                child: Center(
                  child: showArrow
                      ? _ChainDownArrow(color: p.fgMuted)
                      : (showTailLine
                            ? Container(
                                width: 1.8,
                                margin: const EdgeInsets.symmetric(vertical: 4),
                                color: p.fgMuted.withValues(alpha: 0.55),
                              )
                            : const SizedBox.shrink()),
                ),
              ),
              Expanded(
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(0, 8, 8, 12),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        description,
                        style: TextStyle(
                          fontSize: 12,
                          color: descriptionBright
                              ? Color.lerp(p.fgMuted, p.fg, 0.55)
                              : p.fgMuted,
                          height: 1.38,
                        ),
                      ),
                      if (warningText != null) ...[
                        const SizedBox(height: 4),
                        Text(
                          warningText!,
                          style: TextStyle(
                            fontSize: 12,
                            color: p.statusAmber,
                            height: 1.35,
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _ChainDownArrow extends StatelessWidget {
  const _ChainDownArrow({required this.color});

  final Color color;

  @override
  Widget build(BuildContext context) {
    return CustomPaint(
      size: const Size(14, 34),
      painter: _ChainDownArrowPainter(color: color.withValues(alpha: 0.72)),
    );
  }
}

class _ChainDownArrowPainter extends CustomPainter {
  const _ChainDownArrowPainter({required this.color});

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..color = color
      ..strokeWidth = 1.8
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round
      ..style = PaintingStyle.stroke
      ..isAntiAlias = true;

    final cx = size.width / 2;
    const top = 3.0;
    final bottom = size.height - 4.0;
    canvas.drawLine(Offset(cx, top), Offset(cx, bottom), paint);

    final head = Path()
      ..moveTo(cx - 4.2, bottom - 4.8)
      ..lineTo(cx, bottom)
      ..lineTo(cx + 4.2, bottom - 4.8);
    canvas.drawPath(head, paint);
  }

  @override
  bool shouldRepaint(_ChainDownArrowPainter oldDelegate) =>
      oldDelegate.color != color;
}

class _ChainHopSelectorPill extends StatelessWidget {
  const _ChainHopSelectorPill({
    required this.label,
    required this.mode,
    required this.onTap,
  });

  final String label;
  final ChainHopMode mode;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final active = mode != ChainHopMode.disabled;

    return TrosAction(
      onTap: onTap,
      builder: (context, hover) => TweenAnimationBuilder<double>(
        tween: Tween<double>(end: hover ? 1.0 : 0.0),
        duration: TrosL10nScope.motionDuration(context, 120),
        curve: TrosTheme.ease,
        builder: (context, t, _) {
          final baseBg = active
              ? p.surfaceHover
              : Color.lerp(p.surfaceHover, p.bg, 0.25)!;
          final hoverBg = Color.lerp(baseBg, p.fg.withValues(alpha: 0.22), t)!;
          return Container(
            constraints: const BoxConstraints(maxWidth: 210),
            padding: const EdgeInsets.fromLTRB(12, 8, 8, 8),
            decoration: BoxDecoration(
              color: hoverBg,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (mode == ChainHopMode.warp) ...[
                  const Icon(
                    Icons.cloud_rounded,
                    size: 14,
                    color: Color(0xFFF38020),
                  ),
                  const SizedBox(width: 8),
                ] else if (mode == ChainHopMode.profile) ...[
                  Icon(Icons.swap_horiz_rounded, size: 14, color: p.fg),
                  const SizedBox(width: 8),
                ],
                Flexible(
                  child: Text(
                    label,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w500,
                      color: p.fg,
                    ),
                  ),
                ),
                const SizedBox(width: 4),
                Icon(Icons.arrow_drop_down_rounded, size: 18, color: p.fgMuted),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _ChainMenuOptionTile extends StatelessWidget {
  const _ChainMenuOptionTile({
    required this.icon,
    required this.iconColor,
    required this.label,
    this.subtitle,
    required this.selected,
    this.enabled = true,
    required this.onTap,
  });

  final IconData icon;
  final Color iconColor;
  final String label;
  final String? subtitle;
  final bool selected;
  final bool enabled;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Opacity(
      opacity: enabled ? 1.0 : 0.45,
      child: TrosAction(
        onTap: enabled ? onTap : null,
        builder: (context, hover) => TweenAnimationBuilder<double>(
          tween: Tween<double>(end: (enabled && hover) ? 1.0 : 0.0),
          duration: TrosL10nScope.motionDuration(context, 120),
          curve: TrosTheme.ease,
          builder: (context, t, _) {
            final bg = selected
                ? Color.lerp(p.surfaceElevated, p.surfaceHover, t)!
                : p.surfaceHover.withValues(alpha: t);
            return Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
              decoration: BoxDecoration(
                color: bg,
                borderRadius: BorderRadius.circular(10),
              ),
              child: Row(
                children: [
                  Icon(icon, size: 18, color: iconColor),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          label,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: selected
                                ? FontWeight.w600
                                : FontWeight.w400,
                            color: p.fg,
                          ),
                        ),
                        if (subtitle != null) ...[
                          const SizedBox(height: 4),
                          Text(
                            subtitle!,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 12, color: p.fgMuted),
                          ),
                        ],
                      ],
                    ),
                  ),
                  if (selected)
                    Icon(Icons.check_rounded, size: 17, color: p.fg),
                ],
              ),
            );
          },
        ),
      ),
    );
  }
}

class _SectionLabel extends StatelessWidget {
  const _SectionLabel(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Text(
      text,
      style: TextStyle(
        fontSize: 13,
        fontWeight: FontWeight.w600,
        color: context.mono.fgMuted,
      ),
    );
  }
}

class _InboundPortDialog extends StatefulWidget {
  const _InboundPortDialog({
    required this.title,
    required this.hint,
    required this.initialPort,
    required this.defaultPort,
    required this.kind,
    required this.settings,
    required this.allInterfaces,
    required this.str,
  });

  final String title;
  final String hint;
  final int initialPort;
  final int defaultPort;
  final InboundPortKind kind;
  final AppSettings settings;
  final bool allInterfaces;
  final TrosStrings str;

  @override
  State<_InboundPortDialog> createState() => _InboundPortDialogState();
}

class _InboundPortDialogState extends State<_InboundPortDialog> {
  late final TextEditingController _ctrl;
  bool _checking = false;
  ({bool free, int port})? _checkResult;

  @override
  void initState() {
    super.initState();
    _ctrl = TextEditingController(text: '${widget.initialPort}');
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  Future<void> _checkPort(int port) async {
    if (_checking) return;
    setState(() {
      _checking = true;
      _checkResult = null;
    });
    final free = await InboundsHelper.checkPortAvailability(
      port,
      allInterfaces: widget.allInterfaces,
    );
    if (mounted) {
      setState(() {
        _checking = false;
        _checkResult = (free: free, port: port);
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = widget.str;
    final validation = InboundsHelper.validatePort(
      raw: _ctrl.text,
      kind: widget.kind,
      settings: widget.settings,
    );
    final errText = validation.error(str.isEn);

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 480),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                widget.title,
                style: Theme.of(context).textTheme.titleMedium
                    ?.copyWith(fontSize: 16),
              ),
              const SizedBox(height: 8),
              Text(
                widget.hint,
                style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.38),
              ),
              const SizedBox(height: 16),
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: TextField(
                      controller: _ctrl,
                      autofocus: true,
                      keyboardType: TextInputType.number,
                      style: TrosTheme.monoStyle(context, size: 13.2),
                      onChanged: (_) => setState(() => _checkResult = null),
                      onSubmitted: (_) {
                        if (validation.valid && validation.port != null) {
                          Navigator.of(context).pop(validation.port);
                        }
                      },
                      decoration: InputDecoration(
                        hintText: '${widget.defaultPort}',
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: _checking
                        ? str.inbCheckingPortBtn
                        : str.inbCheckPortBtn,
                    icon: Icons.radar_rounded,
                    loading: _checking,
                    onPressed:
                        (!validation.valid ||
                            validation.port == null ||
                            _checking)
                        ? null
                        : () => _checkPort(validation.port!),
                  ),
                ],
              ),
              if (errText != null) ...[
                const SizedBox(height: 8),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      Icons.error_outline_rounded,
                      size: 15,
                      color: p.statusRed,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        errText,
                        style: TextStyle(
                          fontSize: 12,
                          color: p.statusRed,
                          height: 1.35,
                        ),
                      ),
                    ),
                  ],
                ),
              ],
              if (_checkResult != null) ...[
                const SizedBox(height: 8),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    color: (_checkResult!.free ? p.statusGreen : p.statusAmber)
                        .withValues(alpha: 0.11),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(
                      color:
                          (_checkResult!.free ? p.statusGreen : p.statusAmber)
                              .withValues(alpha: 0.34),
                    ),
                  ),
                  child: Row(
                    children: [
                      Icon(
                        _checkResult!.free
                            ? Icons.check_circle_outline_rounded
                            : Icons.warning_amber_rounded,
                        size: 15.5,
                        color: _checkResult!.free
                            ? p.statusGreen
                            : p.statusAmber,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          _checkResult!.free
                              ? str.inbPortFree(_checkResult!.port)
                              : str.inbPortBusy(_checkResult!.port),
                          style: TextStyle(fontSize: 12, color: p.fg),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              const SizedBox(height: 20),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                alignment: WrapAlignment.end,
                children: [
                  MonoButton(
                    label: str.resetDefault,
                    compact: true,
                    onPressed: () => setState(() {
                      _ctrl.text = '${widget.defaultPort}';
                      _ctrl.selection = TextSelection.collapsed(
                        offset: _ctrl.text.length,
                      );
                      _checkResult = null;
                    }),
                  ),

                  MonoButton(
                    label: str.cancel,
                    compact: true,
                    onPressed: () => Navigator.of(context).pop(),
                  ),

                  MonoButton(
                    label: str.save,
                    compact: true,
                    primary: true,
                    onPressed: (validation.valid && validation.port != null)
                        ? () => Navigator.of(context).pop(validation.port)
                        : null,
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ProxyPasswordDialog extends StatefulWidget {
  const _ProxyPasswordDialog({
    required this.initialPassword,
    required this.str,
  });

  final String initialPassword;
  final TrosStrings str;

  @override
  State<_ProxyPasswordDialog> createState() => _ProxyPasswordDialogState();
}

class _ProxyPasswordDialogState extends State<_ProxyPasswordDialog> {
  late final TextEditingController _ctrl;
  bool _copied = false;

  @override
  void initState() {
    super.initState();
    _ctrl = TextEditingController(text: widget.initialPassword);
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = widget.str;
    final current = _ctrl.text.trim();
    final valid = current.length >= 4 && !RegExp(r'\s').hasMatch(current);

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 480),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                str.inbProxyPasswordTitle,
                style: Theme.of(context).textTheme.titleMedium
                    ?.copyWith(fontSize: 16),
              ),
              const SizedBox(height: 8),
              Text(
                str.inbProxyPasswordDialogHint,
                style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.38),
              ),
              const SizedBox(height: 16),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _ctrl,
                      autofocus: true,
                      style: TrosTheme.monoStyle(context, size: 13.2),
                      onChanged: (_) => setState(() => _copied = false),
                      onSubmitted: (_) {
                        if (valid) Navigator.of(context).pop(current);
                      },
                    ),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: _copied ? str.copiedFeedback : str.copyAction,
                    icon: _copied
                        ? Icons.check_rounded
                        : Icons.content_copy_rounded,
                    compact: true,
                    onPressed: current.isEmpty
                        ? null
                        : () async {
                            await Clipboard.setData(
                              ClipboardData(text: current),
                            );
                            if (mounted) setState(() => _copied = true);
                          },
                  ),
                ],
              ),
              if (!valid) ...[
                const SizedBox(height: 8),
                Text(
                  str.isEn
                      ? 'Password must be at least 4 characters with no spaces.'
                      : 'Пароль должен быть не короче 4 символов и без пробелов.',
                  style: TextStyle(fontSize: 12, color: p.statusRed),
                ),
              ],
              const SizedBox(height: 20),
              Row(
                children: [
                  MonoButton(
                    label: str.inbRegenerateBtn,
                    icon: Icons.refresh_rounded,
                    compact: true,
                    onPressed: () {
                      final fresh = InboundsHelper.generateProxyPassword();
                      setState(() {
                        _ctrl.text = fresh;
                        _ctrl.selection = TextSelection.collapsed(
                          offset: fresh.length,
                        );
                        _copied = false;
                      });
                    },
                  ),
                  const Spacer(),
                  MonoButton(
                    label: str.cancel,
                    compact: true,
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: str.save,
                    compact: true,
                    primary: true,
                    onPressed: valid
                        ? () => Navigator.of(context).pop(current)
                        : null,
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _TunMtuDialog extends StatefulWidget {
  const _TunMtuDialog({required this.initialMtu, required this.str});

  final int initialMtu;
  final TrosStrings str;

  @override
  State<_TunMtuDialog> createState() => _TunMtuDialogState();
}

class _TunMtuDialogState extends State<_TunMtuDialog> {
  late final TextEditingController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = TextEditingController(text: '${widget.initialMtu}');
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = widget.str;
    final parsed = int.tryParse(_ctrl.text.trim());
    final valid = parsed != null && parsed >= 1280 && parsed <= 9000;
    final presets = [
      (
        1500,
        str.isEn
            ? '1500 · Standard (recommended)'
            : '1500 · Стандарт (рекомендуется)',
      ),
      (1400, str.isEn ? '1400 · LTE / PPPoE' : '1400 · LTE / PPPoE'),
      (9000, str.isEn ? '9000 · Jumbo' : '9000 · Jumbo'),
    ];

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                str.inbTunMtuTitle,
                style: Theme.of(context).textTheme.titleMedium
                    ?.copyWith(fontSize: 16),
              ),
              const SizedBox(height: 8),
              Text(
                str.inbTunMtuDialogHint,
                style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.38),
              ),
              const SizedBox(height: 16),
              TextField(
                controller: _ctrl,
                autofocus: true,
                keyboardType: TextInputType.number,
                style: TrosTheme.monoStyle(context, size: 13.2),
                onChanged: (_) => setState(() {}),
                onSubmitted: (_) {
                  if (valid) Navigator.of(context).pop(parsed);
                },
                decoration: const InputDecoration(hintText: '1500'),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final (mtu, label) in presets)
                    _PresetChip(
                      label: label,
                      selected: parsed == mtu,
                      onTap: () => setState(() {
                        _ctrl.text = '$mtu';
                        _ctrl.selection = TextSelection.collapsed(
                          offset: _ctrl.text.length,
                        );
                      }),
                    ),
                ],
              ),
              const SizedBox(height: 20),
              Row(
                children: [
                  const Spacer(),
                  MonoButton(
                    label: str.cancel,
                    compact: true,
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: str.save,
                    compact: true,
                    primary: true,
                    onPressed: valid
                        ? () => Navigator.of(context).pop(parsed)
                        : null,
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _LanShareDetailsDialog extends StatefulWidget {
  const _LanShareDetailsDialog({
    required this.port,
    required this.password,
    required this.vpnConnected,
    required this.str,
  });

  final int port;
  final String password;
  final bool vpnConnected;
  final TrosStrings str;

  @override
  State<_LanShareDetailsDialog> createState() => _LanShareDetailsDialogState();
}

class _LanShareDetailsDialogState extends State<_LanShareDetailsDialog> {
  List<LocalLanAddress>? _ips;
  int _selectedIdx = 0;
  String? _copiedKind;

  @override
  void initState() {
    super.initState();
    _loadIps();
  }

  Future<void> _loadIps() async {
    final ips = await InboundsHelper.detectLocalLanIps();
    if (mounted) {
      setState(() {
        _ips = ips;
        _selectedIdx = 0;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = widget.str;
    final ips = _ips;
    final activeIp = (ips != null && ips.isNotEmpty)
        ? ips[_selectedIdx.clamp(0, ips.length - 1)].ip
        : null;

    Widget kvRow(String label, String value) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: [
          SizedBox(
            width: 96,
            child: Text(
              label,
              style: TextStyle(fontSize: 12, color: p.fgMuted),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: TrosTheme.monoStyle(context, size: 13, color: p.fg),
            ),
          ),
        ],
      ),
    );

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 500),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  str.inbLanDialogTitle,
                  style: Theme.of(context).textTheme.titleMedium
                      ?.copyWith(fontSize: 16),
                ),
                const SizedBox(height: 12),
                if (ips == null)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 16),
                    child: Center(
                      child: SizedBox(
                        width: 20,
                        height: 20,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: p.fg,
                        ),
                      ),
                    ),
                  )
                else if (ips.isEmpty)
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: p.statusAmber.withValues(alpha: 0.10),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: p.statusAmber.withValues(alpha: 0.34),
                      ),
                    ),
                    child: Text(
                      str.inbLanNoIpFound,
                      style: TextStyle(fontSize: 12, color: p.fg),
                    ),
                  )
                else ...[
                  if (ips.length > 1) ...[
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        for (var i = 0; i < ips.length; i++)
                          _PresetChip(
                            label: '${ips[i].interfaceName} · ${ips[i].ip}',
                            selected: i == _selectedIdx,
                            onTap: () => setState(() {
                              _selectedIdx = i;
                              _copiedKind = null;
                            }),
                          ),
                      ],
                    ),
                    const SizedBox(height: 12),
                  ],
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: p.surfaceElevated,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: p.border),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        kvRow(str.inbLanHostLabel, activeIp!),
                        kvRow(str.inbLanPortLabel, '${widget.port}'),
                        kvRow(
                          str.inbLanUsernameLabel,
                          InboundsHelper.defaultProxyUsername,
                        ),
                        kvRow(str.inbLanPassLabel, widget.password),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      MonoButton(
                        label: _copiedKind == 'http'
                            ? str.copiedFeedback
                            : str.inbLanCopyHttp,
                        icon: _copiedKind == 'http'
                            ? Icons.check_rounded
                            : Icons.content_copy_rounded,
                        primary: true,
                        compact: true,
                        onPressed: () async {
                          final url = InboundsHelper.buildHttpProxyUrl(
                            host: activeIp,
                            port: widget.port,
                            password: widget.password,
                          );
                          await Clipboard.setData(ClipboardData(text: url));
                          if (mounted) setState(() => _copiedKind = 'http');
                        },
                      ),
                      MonoButton(
                        label: _copiedKind == 'socks'
                            ? str.copiedFeedback
                            : str.inbLanCopySocks,
                        icon: _copiedKind == 'socks'
                            ? Icons.check_rounded
                            : Icons.content_copy_rounded,
                        compact: true,
                        onPressed: () async {
                          final url = InboundsHelper.buildSocks5ProxyUrl(
                            host: activeIp,
                            port: widget.port,
                            password: widget.password,
                          );
                          await Clipboard.setData(ClipboardData(text: url));
                          if (mounted) setState(() => _copiedKind = 'socks');
                        },
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 16),
                Text(
                  str.inbLanDevicesTip,
                  style: TextStyle(
                    fontSize: 12,
                    color: Color.lerp(p.fgMuted, p.fg, 0.3),
                    height: 1.4,
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  str.inbLanFirewallNote,
                  style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.4),
                ),
                if (!widget.vpnConnected) ...[
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Icon(
                        Icons.info_outline_rounded,
                        size: 15,
                        color: p.statusAmber,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          str.inbLanNotConnectedNote,
                          style: TextStyle(fontSize: 12, color: p.statusAmber),
                        ),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 16),
                Row(
                  children: [
                    const Spacer(),
                    MonoButton(
                      label: str.close,
                      compact: true,
                      onPressed: () => Navigator.of(context).pop(),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _SettingsCategoryTile extends StatelessWidget {
  const _SettingsCategoryTile({
    required this.icon,
    required this.title,
    this.subtitle,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final String? subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return DecoratedBox(
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: p.border)),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: TrosAction(
          onTap: onTap,
          builder: (context, hover) => Container(
            constraints: const BoxConstraints(minHeight: 68),
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
            decoration: BoxDecoration(
              color: hover ? p.surfaceHover : null,
              borderRadius: BorderRadius.circular(8),
            ),
            child: Row(
              children: [
                Icon(icon, size: 18, color: hover ? p.accentFg : p.fgMuted),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        title,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 15,
                          fontWeight: FontWeight.w500,
                          color: p.fg,
                        ),
                      ),
                      if (subtitle != null) ...[
                        const SizedBox(height: 4),
                        Tooltip(
                          message: subtitle!,
                          child: Text(
                            subtitle!,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 13, color: p.fgMuted),
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Icon(
                  Icons.chevron_right_rounded,
                  size: 18,
                  color: hover ? p.fg : p.fgSubtle,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Stateful DNS upstream editor dialog with live RFC 1035 reachability probe,
/// quick presets, syntax/core validator, and safe TextEditingController lifecycle.
class _DnsAddressDialog extends StatefulWidget {
  const _DnsAddressDialog({
    required this.title,
    required this.hint,
    required this.initialValue,
    required this.defaultValue,
    required this.presets,
    required this.isRemote,
    required this.activeCore,
    required this.str,
    required this.onProbe,
  });

  final String title;
  final String hint;
  final String initialValue;
  final String defaultValue;
  final List<DnsPreset> presets;
  final bool isRemote;
  final VpnCoreType? activeCore;
  final TrosStrings str;
  final Future<DnsProbeResult> Function(String address) onProbe;

  @override
  State<_DnsAddressDialog> createState() => _DnsAddressDialogState();
}

class _DnsAddressDialogState extends State<_DnsAddressDialog> {
  late final TextEditingController _textCtrl;
  bool _isProbing = false;
  DnsProbeResult? _probeResult;

  @override
  void initState() {
    super.initState();
    _textCtrl = TextEditingController(text: widget.initialValue);
  }

  @override
  void dispose() {
    _textCtrl.dispose();
    super.dispose();
  }

  Future<void> _runProbe(String currentText) async {
    if (_isProbing) return;
    setState(() {
      _isProbing = true;
      _probeResult = null;
    });
    final res = await widget.onProbe(currentText);
    if (mounted) {
      setState(() {
        _isProbing = false;
        _probeResult = res;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = widget.str;
    final currentText = _textCtrl.text.trim();
    final validation = DnsConfigCatalog.validate(
      currentText,
      isRemote: widget.isRemote,
      activeCore: widget.activeCore,
    );
    final errText = validation.error(str.isEn);
    final warnText = validation.warning(str.isEn);

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 540),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  widget.title,
                  style: Theme.of(context).textTheme.titleMedium
                      ?.copyWith(fontSize: 16),
                ),
                const SizedBox(height: 8),
                Text(
                  widget.hint,
                  style: TextStyle(
                    fontSize: 12,
                    color: p.fgMuted,
                    height: 1.38,
                  ),
                ),
                const SizedBox(height: 16),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _textCtrl,
                        autofocus: true,
                        style: TrosTheme.monoStyle(context, size: 12.8),
                        onChanged: (_) => setState(() {
                          _probeResult = null;
                        }),
                        onSubmitted: (v) {
                          final trimmed = v.trim();
                          final check = DnsConfigCatalog.validate(
                            trimmed,
                            isRemote: widget.isRemote,
                            activeCore: widget.activeCore,
                          );
                          if (check.valid) {
                            Navigator.of(context).pop(trimmed);
                          }
                        },
                        decoration: InputDecoration(
                          hintText: widget.defaultValue,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    MonoButton(
                      label: _isProbing ? str.dnsTestingBtn : str.dnsTestBtn,
                      icon: Icons.bolt_rounded,
                      loading: _isProbing,
                      onPressed: (!validation.valid || _isProbing)
                          ? null
                          : () => _runProbe(currentText),
                    ),
                  ],
                ),
                if (errText != null) ...[
                  const SizedBox(height: 8),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        Icons.error_outline_rounded,
                        size: 15,
                        color: p.statusRed,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          errText,
                          style: TextStyle(
                            fontSize: 12,
                            color: p.statusRed,
                            height: 1.35,
                          ),
                        ),
                      ),
                    ],
                  ),
                ] else if (warnText != null) ...[
                  const SizedBox(height: 8),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        Icons.info_outline_rounded,
                        size: 15,
                        color: p.statusAmber,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          warnText,
                          style: TextStyle(
                            fontSize: 12,
                            color: p.statusAmber,
                            height: 1.35,
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
                if (_probeResult != null) ...[
                  const SizedBox(height: 8),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      color: (_probeResult!.ok ? p.statusGreen : p.statusRed)
                          .withValues(alpha: 0.11),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(
                        color: (_probeResult!.ok ? p.statusGreen : p.statusRed)
                            .withValues(alpha: 0.34),
                      ),
                    ),
                    child: Row(
                      children: [
                        Icon(
                          _probeResult!.ok
                              ? Icons.check_circle_outline_rounded
                              : Icons.warning_amber_rounded,
                          size: 15.5,
                          color: _probeResult!.ok ? p.statusGreen : p.statusRed,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            _probeResult!.message(str.isEn),
                            style: TextStyle(
                              fontSize: 12,
                              color: p.fg,
                              height: 1.3,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
                const SizedBox(height: 16),
                Text(
                  str.dnsPresetsLabel,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w500,
                    color: p.fgMuted,
                  ),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final preset in widget.presets)
                      _PresetChip(
                        label: '${preset.label(str.isEn)} · ${preset.badge}',
                        selected: currentText == preset.address,
                        onTap: () => setState(() {
                          _textCtrl.text = preset.address;
                          _textCtrl.selection = TextSelection.collapsed(
                            offset: preset.address.length,
                          );
                          _probeResult = null;
                        }),
                      ),
                  ],
                ),
                const SizedBox(height: 20),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  alignment: WrapAlignment.end,
                  children: [
                    MonoButton(
                      label: str.resetDefault,
                      compact: true,
                      onPressed: () => setState(() {
                        _textCtrl.text = widget.defaultValue;
                        _textCtrl.selection = TextSelection.collapsed(
                          offset: widget.defaultValue.length,
                        );
                        _probeResult = null;
                      }),
                    ),

                    MonoButton(
                      label: str.cancel,
                      compact: true,
                      onPressed: () => Navigator.of(context).pop(),
                    ),

                    MonoButton(
                      label: str.save,
                      compact: true,
                      primary: true,
                      onPressed: validation.valid
                          ? () => Navigator.of(context).pop(currentText)
                          : null,
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Stateful dialog for editing `min-max` TLS fragmentation length/delay ranges
/// with live validation and quick curated presets.
class _TlsRangeDialog extends StatefulWidget {
  const _TlsRangeDialog({
    required this.title,
    required this.hint,
    required this.initialValue,
    required this.defaultValue,
    required this.minAllowed,
    required this.maxAllowed,
    required this.quickValues,
    required this.str,
  });

  final String title;
  final String hint;
  final String initialValue;
  final String defaultValue;
  final int minAllowed;
  final int maxAllowed;
  final List<String> quickValues;
  final TrosStrings str;

  @override
  State<_TlsRangeDialog> createState() => _TlsRangeDialogState();
}

class _TlsRangeDialogState extends State<_TlsRangeDialog> {
  late final TextEditingController _ctrl;
  late TlsRangeValidation _validation;

  @override
  void initState() {
    super.initState();
    _ctrl = TextEditingController(text: widget.initialValue);
    _validation = _validate(widget.initialValue);
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  TlsRangeValidation _validate(String raw) {
    return TlsTricksHelper.validateRange(
      raw,
      minAllowed: widget.minAllowed,
      maxAllowed: widget.maxAllowed,
      isEn: widget.str.isEn,
    );
  }

  void _onChanged(String val) {
    setState(() => _validation = _validate(val));
  }

  void _submit() {
    final res = _validate(_ctrl.text);
    setState(() => _validation = res);
    if (res.isValid) {
      Navigator.of(context).pop(res.normalized);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = widget.str;

    return AlertDialog(
      title: Text(
        widget.title,
        style: TextStyle(
          fontSize: 16,
          fontWeight: FontWeight.w500,
          color: p.fg,
        ),
      ),
      content: SizedBox(
        width: 420,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              widget.hint,
              style: TextStyle(fontSize: 12, color: p.fgMuted, height: 1.4),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _ctrl,
              autofocus: true,
              style: TrosTheme.monoStyle(context, size: 13),
              decoration: InputDecoration(
                hintText: widget.defaultValue,
                errorText: _validation.isValid ? null : _validation.error,
              ),
              onChanged: _onChanged,
              onSubmitted: (_) => _submit(),
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: widget.quickValues.map((preset) {
                final active = _ctrl.text.trim() == preset;
                return MonoButton(
                  label: preset,
                  compact: true,
                  primary: active,
                  onPressed: () {
                    _ctrl.text = preset;
                    _ctrl.selection = TextSelection.collapsed(
                      offset: preset.length,
                    );
                    _onChanged(preset);
                  },
                );
              }).toList(),
            ),
          ],
        ),
      ),
      actions: [
        MonoButton(
          label: str.reset,
          compact: true,
          onPressed: () {
            _ctrl.text = widget.defaultValue;
            _ctrl.selection = TextSelection.collapsed(
              offset: widget.defaultValue.length,
            );
            _onChanged(widget.defaultValue);
          },
        ),
        MonoButton(
          label: str.cancel,
          compact: true,
          onPressed: () => Navigator.of(context).pop(),
        ),
        MonoButton(
          label: str.save,
          compact: true,
          primary: true,
          onPressed: _validation.isValid ? _submit : null,
        ),
      ],
    );
  }
}

/// Hiddify-style full-width setting row with leading icon, title, optional
/// bright monospace [valueText], optional [subtitle], optional trailing widget
/// (switch / flag / copy icon), and silky hover fill.
class _SettingRow extends StatelessWidget {
  const _SettingRow({
    required this.icon,
    required this.title,
    this.valueText,
    this.subtitle,
    this.trailing,
    this.enabled = true,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final String? valueText;
  final String? subtitle;
  final Widget? trailing;
  final bool enabled;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return Opacity(
      opacity: enabled ? 1 : .52,
      child: TrosAction(
        onTap: enabled ? onTap : null,
        builder: (context, hover) => Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          decoration: BoxDecoration(
            color: hover ? p.surfaceHover : null,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Row(
            children: [
              Icon(icon, size: 18, color: p.fgMuted),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w500,
                        color: p.fg,
                      ),
                    ),
                    if (valueText != null) ...[
                      const SizedBox(height: 4),
                      Text(
                        valueText!,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TrosTheme.monoStyle(
                          context,
                          size: 13,
                          color: p.fgMuted,
                        ),
                      ),
                    ],
                    if (subtitle != null) ...[
                      const SizedBox(height: 4),
                      Text(
                        subtitle!,
                        style: TextStyle(
                          fontSize: 13,
                          color: p.fgMuted,
                          height: 1.4,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              if (trailing != null) ...[const SizedBox(width: 16), trailing!],
            ],
          ),
        ),
      ),
    );
  }
}

class _CopyInlineButton extends StatefulWidget {
  const _CopyInlineButton({required this.textToCopy, required this.tooltip});

  final String textToCopy;
  final String tooltip;

  @override
  State<_CopyInlineButton> createState() => _CopyInlineButtonState();
}

class _CopyInlineButtonState extends State<_CopyInlineButton> {
  bool _copied = false;
  Timer? _resetTimer;

  @override
  void dispose() {
    _resetTimer?.cancel();
    super.dispose();
  }

  Future<void> _copy() async {
    if (widget.textToCopy.trim().isEmpty) return;
    await Clipboard.setData(ClipboardData(text: widget.textToCopy));
    if (!mounted) return;
    _resetTimer?.cancel();
    setState(() => _copied = true);
    _resetTimer = Timer(const Duration(milliseconds: 1600), () {
      if (mounted) setState(() => _copied = false);
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosIconButton(
      icon: _copied ? Icons.check_rounded : Icons.content_copy_rounded,
      tooltip: widget.tooltip,
      color: _copied ? p.statusGreen : null,
      size: 18,
      boxSize: 34,
      onPressed: widget.textToCopy.trim().isEmpty ? null : _copy,
    );
  }
}

class _PresetChip extends StatelessWidget {
  const _PresetChip({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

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
          final bg = selected
              ? Color.lerp(p.surfaceHover, p.fg.withValues(alpha: 0.16), t)!
              : Color.lerp(p.surfaceElevated, p.surfaceHover, t)!;
          final border = selected
              ? p.borderStrong
              : Color.lerp(p.border, p.borderStrong, t)!;
          return Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(
              color: bg,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: border),
            ),
            child: Text(
              label,
              style: TextStyle(
                fontSize: 13,
                fontWeight: selected ? FontWeight.w600 : FontWeight.w400,
                color: selected ? p.fg : Color.lerp(p.fgMuted, p.fg, t),
              ),
            ),
          );
        },
      ),
    );
  }
}

class _DialogOptionTile extends StatelessWidget {
  const _DialogOptionTile({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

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
          final bg = selected
              ? Color.lerp(p.surfaceElevated, p.surfaceHover, t)!
              : p.surfaceHover.withValues(alpha: t);
          return Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
            decoration: BoxDecoration(
              color: bg,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    label,
                    style: TextStyle(
                      fontSize: 14,
                      fontWeight: selected ? FontWeight.w600 : FontWeight.w400,
                      color: p.fg,
                    ),
                  ),
                ),
                if (selected) Icon(Icons.check_rounded, size: 17, color: p.fg),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _AutoSelectGoalRow extends StatelessWidget {
  const _AutoSelectGoalRow({
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.selected,
    this.dimmedSelected = false,
    required this.onTap,
  });

  final String title;
  final String subtitle;
  final IconData icon;
  final bool selected;
  final bool dimmedSelected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final activeColor = p.fg;
    final ringColor = selected
        ? activeColor
        : (dimmedSelected ? p.fgMuted : p.fgMuted.withValues(alpha: 0.65));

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
                // Crisp vector radio ring
                SizedBox(
                  width: 22,
                  height: 22,
                  child: Center(
                    child: AnimatedContainer(
                      duration: TrosL10nScope.motionDuration(context, 120),
                      width: 18,
                      height: 18,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: ringColor,
                          width: selected ? 2.0 : 1.6,
                        ),
                      ),
                      child: selected || dimmedSelected
                          ? Center(
                              child: Container(
                                width: 8,
                                height: 8,
                                decoration: BoxDecoration(
                                  shape: BoxShape.circle,
                                  color: selected
                                      ? activeColor
                                      : p.fgMuted.withValues(alpha: 0.55),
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
                          fontWeight: selected
                              ? FontWeight.w500
                              : FontWeight.w400,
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
                const SizedBox(width: 16),
                Icon(
                  icon,
                  size: 19,
                  color: selected ? p.fg : Color.lerp(p.fgMuted, p.fg, 0.25),
                ),
              ],
            ),
          );
        },
      ),
    );
  }
}

/// Crisp vector-painted flag badge (RU tricolor / UK Union Jack) sized 28x22
/// with subtle rounded frame — renders razor-sharp on Windows.
class _LanguageFlagBadge extends StatelessWidget {
  const _LanguageFlagBadge({required this.language});

  final AppLanguage language;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return ClipRRect(
      borderRadius: BorderRadius.circular(5),
      child: Container(
        width: 28,
        height: 22,
        foregroundDecoration: BoxDecoration(
          border: Border.all(color: p.fg.withValues(alpha: 0.16), width: 0.7),
          borderRadius: BorderRadius.circular(5),
        ),
        child: CustomPaint(
          size: const Size(28, 22),
          painter: language == AppLanguage.ru
              ? const _RuFlagPainter()
              : const _UkFlagPainter(),
        ),
      ),
    );
  }
}

class _RuFlagPainter extends CustomPainter {
  const _RuFlagPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final third = size.height / 3;
    canvas.drawRect(
      Rect.fromLTWH(0, 0, size.width, third + 0.5),
      Paint()..color = const Color(0xFFF6F8FB),
    );
    canvas.drawRect(
      Rect.fromLTWH(0, third, size.width, third + 0.5),
      Paint()..color = const Color(0xFF0039A6),
    );
    canvas.drawRect(
      Rect.fromLTWH(0, third * 2, size.width, size.height - third * 2),
      Paint()..color = const Color(0xFFD52B1E),
    );
  }

  @override
  bool shouldRepaint(_RuFlagPainter oldDelegate) => false;
}

class _UkFlagPainter extends CustomPainter {
  const _UkFlagPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;

    // 1. Royal Navy blue field
    canvas.drawRect(
      Offset.zero & size,
      Paint()..color = const Color(0xFF012169),
    );

    // 2. White diagonal St Andrew's saltire
    final whiteDiag = Paint()
      ..color = const Color(0xFFF6F8FB)
      ..strokeWidth = 4.6
      ..strokeCap = StrokeCap.square
      ..isAntiAlias = true;
    canvas.drawLine(Offset.zero, Offset(w, h), whiteDiag);
    canvas.drawLine(Offset(w, 0), Offset(0, h), whiteDiag);

    // 3. Red diagonal St Patrick's saltire
    final redDiag = Paint()
      ..color = const Color(0xFFC8102E)
      ..strokeWidth = 1.9
      ..strokeCap = StrokeCap.square
      ..isAntiAlias = true;
    canvas.drawLine(Offset.zero, Offset(w, h), redDiag);
    canvas.drawLine(Offset(w, 0), Offset(0, h), redDiag);

    // 4. White upright St George's fimbriation
    final whiteCross = Paint()
      ..color = const Color(0xFFF6F8FB)
      ..strokeWidth = 6.8;
    canvas.drawLine(Offset(0, h / 2), Offset(w, h / 2), whiteCross);
    canvas.drawLine(Offset(w / 2, 0), Offset(w / 2, h), whiteCross);

    // 5. Red upright St George's cross
    final redCross = Paint()
      ..color = const Color(0xFFC8102E)
      ..strokeWidth = 3.8;
    canvas.drawLine(Offset(0, h / 2), Offset(w, h / 2), redCross);
    canvas.drawLine(Offset(w / 2, 0), Offset(w / 2, h), redCross);
  }

  @override
  bool shouldRepaint(_UkFlagPainter oldDelegate) => false;
}
