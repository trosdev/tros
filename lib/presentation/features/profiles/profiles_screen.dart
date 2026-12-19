import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../app/providers.dart';
import '../../../data/services/device_identity_service.dart';
import '../../../domain/models/server_profile.dart';
import '../../../domain/models/subscription.dart';
import '../../../domain/models/vpn_core_type.dart';
import '../../../domain/parsers/uri_profile_serializer.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/add_profile_sheet.dart';
import '../../widgets/config_preview_dialog.dart';
import '../../widgets/mono_components.dart';
import '../../widgets/profile_editor_dialog.dart';

enum _ProfileSort { defaultOrder, name, latency }

class ProfilesScreen extends ConsumerStatefulWidget {
  const ProfilesScreen({super.key});

  @override
  ConsumerState<ProfilesScreen> createState() => _ProfilesScreenState();
}

class _ProfilesScreenState extends ConsumerState<ProfilesScreen> {
  final TextEditingController _searchCtrl = TextEditingController();
  String _query = '';
  bool _showSearch = false;
  _ProfileSort _sort = _ProfileSort.defaultOrder;
  String? _banner;

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _openAddProfile() async {
    final msg = await showAddProfileModal(context, ref);
    if (msg != null && mounted) {
      setState(() => _banner = msg);
    }
  }

  Future<void> _editProfile(ServerProfile profile) async {
    final updated = await showProfileEditorDialog(context, profile);
    if (updated != null) {
      await ref.read(trosProvider.notifier).updateProfile(updated);
      if (mounted) {
        setState(() => _banner = 'Профиль «${updated.name}» сохранён.');
      }
    }
  }

  Future<void> _copyShareUri(ServerProfile profile) async {
    if (profile.isProtected) return;
    final serialized = UriProfileSerializer.serialize(profile);
    if (serialized == null || serialized.isEmpty) {
      setState(
        () => _banner =
            'Экспорт в ссылку не поддерживается для ${profile.protocol.label}.',
      );
      return;
    }
    await Clipboard.setData(ClipboardData(text: serialized));
    if (mounted) {
      setState(() => _banner = 'Ссылка «${profile.name}» скопирована.');
    }
  }

  Future<void> _encryptAndCopyProfile(ServerProfile profile) async {
    if (profile.isProtected) return;
    final str = TrosStrings.of(context);
    final ownPubKey = ref.read(trosProvider).settings.configEncryptionPublicKey;
    final keyCtrl = TextEditingController(text: ownPubKey);
    String? errorMsg;

    final sealed = await showDialog<String>(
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
                      str.encryptProfileTitle,
                      style: Theme.of(ctx).textTheme.titleMedium
                          ?.copyWith(fontSize: 16),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      str.encryptProfileDesc,
                      style: TextStyle(fontSize: 13, color: p.fgMuted),
                    ),
                    const SizedBox(height: 16),
                    TextField(
                      controller: keyCtrl,
                      style: TrosTheme.monoStyle(ctx, size: 12),
                      onChanged: (_) {
                        if (errorMsg != null) setLocal(() => errorMsg = null);
                      },
                    ),
                    if (errorMsg != null) ...[
                      const SizedBox(height: 8),
                      Text(
                        errorMsg!,
                        style: TextStyle(fontSize: 12, color: p.statusRed),
                      ),
                    ],
                    const SizedBox(height: 16),
                    Row(
                      children: [
                        if (ownPubKey.isNotEmpty)
                          MonoButton(
                            label: str.encryptForThisDevice,
                            onPressed: () {
                              keyCtrl.text = ownPubKey;
                              setLocal(() => errorMsg = null);
                            },
                          ),
                        const Spacer(),
                        MonoButton(
                          label: str.cancel,
                          onPressed: () => Navigator.of(ctx).pop(),
                        ),
                        const SizedBox(width: 8),
                        MonoButton(
                          label: str.encryptAndCopyBtn,
                          primary: true,
                          onPressed: () async {
                            final pub = keyCtrl.text.trim();
                            if (!DeviceIdentityService.isValidPublicKey(pub)) {
                              setLocal(() => errorMsg = str.encryptInvalidKey);
                              return;
                            }
                            final out = await ref
                                .read(trosProvider.notifier)
                                .encryptProfileForPublicKey(
                                  profile,
                                  recipientPublicKeyB64: pub,
                                );
                            if (ctx.mounted) Navigator.of(ctx).pop(out);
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
    keyCtrl.dispose();
    if (sealed == null) return;
    await Clipboard.setData(ClipboardData(text: sealed));
    if (mounted) {
      setState(() => _banner = str.encryptedCopiedBanner(profile.name));
    }
  }

  Future<void> _selectFastest() async {
    final fastest = await ref
        .read(trosProvider.notifier)
        .selectFastestProfile();
    if (!mounted) return;
    setState(() {
      _banner = fastest != null
          ? 'Выбран самый быстрый узел: «${fastest.name}» (${fastest.latencyMs} ms).'
          : 'Сначала нажмите проверку задержки (URL-test).';
    });
  }

  @override
  Widget build(BuildContext context) {
    final (
      profiles,
      subscriptions,
      selectedProfileId,
      activeProfileId,
      isConnected,
      settings,
      coreBinaries,
      isTestingLatency,
      isUpdatingSubscription,
    ) = ref.watch(
      trosProvider.select(
        (s) => (
          s.profiles,
          s.subscriptions,
          s.selectedProfile?.id,
          s.runtime.activeProfileId,
          s.runtime.phase.isActive,
          s.settings,
          s.coreBinaries,
          s.isTestingLatency,
          s.isUpdatingSubscription,
        ),
      ),
    );
    // Keep unused variables referenced through live state read below so UI
    // rebuilds whenever settings or installed binaries change.
    final _ = (settings, coreBinaries);
    final appState = ref.read(trosProvider);
    final ctrl = ref.read(trosProvider.notifier);
    final p = context.mono;
    final str = TrosStrings.of(context);

    final filtered = profiles.where((item) {
      if (_query.trim().isEmpty) return true;
      final q = _query.toLowerCase();
      return item.name.toLowerCase().contains(q) ||
          item.address.toLowerCase().contains(q) ||
          item.techSummary.toLowerCase().contains(q);
    }).toList();

    if (_sort == _ProfileSort.name) {
      filtered.sort(
        (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
      );
    } else if (_sort == _ProfileSort.latency) {
      filtered.sort((a, b) {
        final la = (a.latencyMs != null && a.latencyMs! > 0)
            ? a.latencyMs!
            : 999999;
        final lb = (b.latencyMs != null && b.latencyMs! > 0)
            ? b.latencyMs!
            : 999999;
        return la.compareTo(lb);
      });
    }

    final edge = TrosTheme.edge(MediaQuery.sizeOf(context).width);
    final narrow = MediaQuery.sizeOf(context).width < 660;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: EdgeInsets.fromLTRB(edge, 24, edge, 20),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  str.navProfiles,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.headlineMedium,
                ),
              ),
              TrosIconButton(
                icon: _showSearch
                    ? Icons.search_off_rounded
                    : Icons.search_rounded,
                tooltip: str.searchProfilesTooltip,
                onPressed: () {
                  setState(() {
                    _showSearch = !_showSearch;
                    if (!_showSearch) {
                      _searchCtrl.clear();
                      _query = '';
                    }
                  });
                },
              ),
              const SizedBox(width: 4),
              TrosIconButton(
                icon: Icons.sync_rounded,
                tooltip: str.refreshSubsTooltip,
                loading: isUpdatingSubscription,
                onPressed: subscriptions.isEmpty
                    ? null
                    : () => ctrl.refreshAllSubscriptions(),
              ),
              const SizedBox(width: 4),
              TrosIconButton(
                icon: Icons.speed_rounded,
                tooltip: str.pingAllTooltip,
                loading: isTestingLatency,
                onPressed: profiles.isEmpty
                    ? null
                    : () => ctrl.testAllLatencies(),
              ),
              const SizedBox(width: 4),
              PopupMenuButton<String>(
                tooltip: str.sortTooltip,
                onSelected: (value) {
                  if (value == 'fastest') {
                    _selectFastest();
                  } else if (value == 'default') {
                    setState(() => _sort = _ProfileSort.defaultOrder);
                  } else if (value == 'name') {
                    setState(() => _sort = _ProfileSort.name);
                  } else if (value == 'latency') {
                    setState(() => _sort = _ProfileSort.latency);
                  }
                },
                itemBuilder: (ctx) => [
                  PopupMenuItem(
                    value: 'fastest',
                    child: Row(
                      children: [
                        Icon(Icons.bolt_rounded, size: 17, color: p.fg),
                        const SizedBox(width: 8),
                        Text(
                          str.pickFastest,
                          style: TextStyle(color: p.fg, fontSize: 13),
                        ),
                      ],
                    ),
                  ),
                  const PopupMenuDivider(),
                  for (final (id, sort, label) in [
                    ('default', _ProfileSort.defaultOrder, str.sortDefault),
                    ('name', _ProfileSort.name, str.sortByName),
                    ('latency', _ProfileSort.latency, str.sortByLatency),
                  ])
                    PopupMenuItem(
                      value: id,
                      child: Row(
                        children: [
                          SizedBox.square(
                            dimension: 18,
                            child: _sort == sort
                                ? Icon(
                                    Icons.check_rounded,
                                    size: 18,
                                    color: p.accentFg,
                                  )
                                : null,
                          ),
                          const SizedBox(width: 8),
                          Flexible(
                            child: Text(
                              label,
                              style: TextStyle(color: p.fg, fontSize: 13),
                            ),
                          ),
                        ],
                      ),
                    ),
                ],
                child: Container(
                  width: 36,
                  height: 36,
                  alignment: Alignment.center,
                  child: Icon(Icons.sort_rounded, size: 20, color: p.fgMuted),
                ),
              ),
              if (!narrow) ...[
                const SizedBox(width: 16),
                MonoButton(
                  primary: true,
                  label: str.addProfile,
                  icon: Icons.add_rounded,
                  onPressed: _openAddProfile,
                ),
              ],
            ],
          ),
        ),
        if (narrow)
          Padding(
            padding: EdgeInsets.fromLTRB(edge, 0, edge, 12),
            child: MonoButton(
              primary: true,
              label: str.addProfile,
              icon: Icons.add_rounded,
              onPressed: _openAddProfile,
            ),
          ),
        if (_showSearch)
          Padding(
            padding: EdgeInsets.fromLTRB(edge, 0, edge, 12),
            child: TextField(
              controller: _searchCtrl,
              autofocus: true,
              onChanged: (v) => setState(() => _query = v),
              decoration: InputDecoration(
                hintText: str.searchProfilesHint,
                prefixIcon: Icon(
                  Icons.search_rounded,
                  size: 18,
                  color: p.fgMuted,
                ),
                suffixIcon: _query.isNotEmpty
                    ? IconButton(
                        onPressed: () {
                          _searchCtrl.clear();
                          setState(() => _query = '');
                        },
                        icon: Icon(
                          Icons.close_rounded,
                          size: 16,
                          color: p.fgMuted,
                        ),
                      )
                    : null,
              ),
            ),
          ),

        if (_banner != null)
          Padding(
            padding: EdgeInsets.fromLTRB(edge, 0, edge, 12),
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              decoration: BoxDecoration(
                color: p.surfaceElevated,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: p.border),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      _banner!,
                      style: TextStyle(fontSize: 13, color: p.fg),
                    ),
                  ),
                  TrosIconButton(
                    icon: Icons.close_rounded,
                    size: 15,
                    boxSize: 28,
                    onPressed: () => setState(() => _banner = null),
                  ),
                ],
              ),
            ),
          ),

        // Scrollable list of subscriptions (if any) + clean profile cards
        Expanded(
          child: ListView(
            padding: EdgeInsets.fromLTRB(edge, 0, edge, 24),
            children: [
              if (subscriptions.isNotEmpty) ...[
                ...subscriptions.map(
                  (sub) => Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: _SubscriptionStrip(
                      sub: sub,
                      busy: isUpdatingSubscription,
                      onRefresh: () async {
                        final err = await ctrl.refreshSubscription(sub.id);
                        if (mounted) {
                          setState(() {
                            _banner = err == null
                                ? str.subUpdatedBanner(sub.name)
                                : str.subUpdateErrBanner(err);
                          });
                        }
                      },
                      onDelete: () => ctrl.deleteSubscription(sub.id),
                    ),
                  ),
                ),
                const SizedBox(height: 8),
              ],

              if (filtered.isEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: 64),
                  child: Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const TrosBrandIcon(size: 48),
                        const SizedBox(height: 16),
                        Text(
                          profiles.isEmpty
                              ? str.noProfilesYet
                              : str.noProfilesMatched,
                          style: TextStyle(
                            fontSize: 18,
                            fontWeight: FontWeight.w500,
                            color: p.fg,
                          ),
                        ),
                      ],
                    ),
                  ),
                )
              else
                ...filtered.map((item) {
                  final selected = item.id == selectedProfileId;
                  final connectedHere =
                      isConnected && item.id == activeProfileId;
                  final resolvedCore = appState
                      .resolveCoreFor(item, includeAutoSelectPool: false)
                      .primaryCore;
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: _ProfileRow(
                      profile: item,
                      selected: selected,
                      connectedHere: connectedHere,
                      resolvedCore: resolvedCore,
                      onSelect: () => ctrl.selectProfile(item.id),
                      onEdit: () => _editProfile(item),
                      onTestPing: () => ctrl.testSingleLatency(item.id),
                      onCopyUri: () => _copyShareUri(item),
                      onEncrypt: () => _encryptAndCopyProfile(item),
                      onInspect: () => showConfigPreviewDialog(context, item),
                      onDelete: () => ctrl.deleteProfile(item.id),
                    ),
                  );
                }),
            ],
          ),
        ),
      ],
    );
  }
}

class _ProfileRow extends StatelessWidget {
  const _ProfileRow({
    required this.profile,
    required this.selected,
    required this.connectedHere,
    required this.resolvedCore,
    required this.onSelect,
    required this.onEdit,
    required this.onTestPing,
    required this.onCopyUri,
    required this.onEncrypt,
    required this.onInspect,
    required this.onDelete,
  });

  final ServerProfile profile;
  final bool selected;
  final bool connectedHere;
  final VpnCoreType resolvedCore;
  final VoidCallback onSelect;
  final VoidCallback onEdit;
  final VoidCallback onTestPing;
  final VoidCallback onCopyUri;
  final VoidCallback onEncrypt;
  final VoidCallback onInspect;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);

    final subtitleParts = <String>[
      profile.techSummary,
      resolvedCore.displayName,
      if (profile.isProtected)
        str.protectedConfigLabel
      else if (profile.address.isNotEmpty)
        maskEndpointHost(profile.address),
      if (profile.downloadMbps != null)
        '↓ ${profile.downloadMbps!.toStringAsFixed(1)} Mbps',
      if (profile.uploadMbps != null)
        '↑ ${profile.uploadMbps!.toStringAsFixed(1)} Mbps',
    ];

    return Semantics(
      selected: selected,
      child: TrosAction(
        onTap: onSelect,
        radius: 12,
        builder: (context, hover) => Container(
          constraints: const BoxConstraints(minHeight: 68),
          decoration: BoxDecoration(
            color: hover
                ? p.surfaceHover
                : selected
                ? p.surface
                : p.bg,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: selected ? p.borderStrong : p.border),
          ),
          child: IntrinsicHeight(
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (selected)
                  Center(
                    child: Container(
                      width: 3,
                      height: 32,
                      decoration: BoxDecoration(
                        color: p.accent,
                        borderRadius: BorderRadius.circular(2),
                      ),
                    ),
                  )
                else
                  const SizedBox(width: 4),

                // Main profile info
                Expanded(
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 12,
                    ),
                    child: Row(
                      children: [
                        CountryFlagBadge(
                          countryCode: profile.countryCode,
                          fallbackLabel: profile.protocol.label,
                          connected: connectedHere,
                          size: 32,
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            mainAxisAlignment: MainAxisAlignment.center,
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  if (profile.isProtected) ...[
                                    Icon(
                                      Icons.lock_outline_rounded,
                                      size: 14,
                                      color: p.fgMuted,
                                    ),
                                    const SizedBox(width: 8),
                                  ],
                                  Flexible(
                                    child: Text(
                                      profile.name,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 15,
                                        fontWeight: selected
                                            ? FontWeight.w600
                                            : FontWeight.w500,
                                        color: p.fg,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 4),
                              Text(
                                subtitleParts.join(' · '),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TrosTheme.monoStyle(
                                  context,
                                  color: p.fgMuted,
                                  weight: FontWeight.w400,
                                ),
                              ),
                            ],
                          ),
                        ),
                        if (profile.latencyMs != null) ...[
                          const SizedBox(width: 12),
                          Text(
                            profile.latencyMs! < 0
                                ? (str.isEn ? 'Timeout' : 'Таймаут')
                                : '${profile.latencyMs} ${str.isEn ? 'ms' : 'мс'}',
                            style: TrosTheme.monoStyle(
                              context,
                              size: 13,
                              color: profile.latencyMs! < 0
                                  ? p.statusRed
                                  : p.fgMuted,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
                const VerticalDivider(width: 1, indent: 16, endIndent: 16),
                PopupMenuButton<String>(
                  tooltip: TrosStrings.of(context).profileActionsTooltip,
                  onSelected: (action) {
                    switch (action) {
                      case 'edit':
                        onEdit();
                      case 'ping':
                        onTestPing();
                      case 'copy':
                        onCopyUri();
                      case 'encrypt':
                        onEncrypt();
                      case 'config':
                        onInspect();
                      case 'delete':
                        onDelete();
                    }
                  },
                  itemBuilder: (ctx) {
                    final str = TrosStrings.of(ctx);
                    return [
                      if (!profile.isProtected)
                        PopupMenuItem(
                          value: 'edit',
                          child: Row(
                            children: [
                              Icon(Icons.edit_outlined, size: 17, color: p.fg),
                              const SizedBox(width: 8),
                              Text(
                                str.edit,
                                style: TextStyle(color: p.fg, fontSize: 13),
                              ),
                            ],
                          ),
                        ),
                      PopupMenuItem(
                        value: 'ping',
                        child: Row(
                          children: [
                            Icon(Icons.speed_rounded, size: 17, color: p.fg),
                            const SizedBox(width: 8),
                            Text(
                              str.checkPing,
                              style: TextStyle(color: p.fg, fontSize: 13),
                            ),
                          ],
                        ),
                      ),
                      if (!profile.isProtected) ...[
                        PopupMenuItem(
                          value: 'copy',
                          child: Row(
                            children: [
                              Icon(Icons.link_rounded, size: 17, color: p.fg),
                              const SizedBox(width: 8),
                              Text(
                                str.copyLink,
                                style: TextStyle(color: p.fg, fontSize: 13),
                              ),
                            ],
                          ),
                        ),
                        PopupMenuItem(
                          value: 'encrypt',
                          child: Row(
                            children: [
                              Icon(
                                Icons.lock_outline_rounded,
                                size: 17,
                                color: p.fg,
                              ),
                              const SizedBox(width: 8),
                              Text(
                                str.encryptProfileMenu,
                                style: TextStyle(color: p.fg, fontSize: 13),
                              ),
                            ],
                          ),
                        ),
                      ],
                      PopupMenuItem(
                        value: 'config',
                        child: Row(
                          children: [
                            Icon(
                              Icons.data_object_rounded,
                              size: 17,
                              color: p.fg,
                            ),
                            const SizedBox(width: 8),
                            Text(
                              str.viewConfig,
                              style: TextStyle(color: p.fg, fontSize: 13),
                            ),
                          ],
                        ),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem(
                        value: 'delete',
                        child: Row(
                          children: [
                            Icon(
                              Icons.delete_outline_rounded,
                              size: 17,
                              color: p.statusRed,
                            ),
                            const SizedBox(width: 8),
                            Text(
                              str.delete,
                              style: TextStyle(
                                color: p.statusRed,
                                fontSize: 13,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ];
                  },
                  child: Container(
                    width: 48,
                    alignment: Alignment.center,
                    child: Icon(
                      Icons.more_vert_rounded,
                      size: 18,
                      color: p.fgMuted,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _SubscriptionStrip extends StatelessWidget {
  const _SubscriptionStrip({
    required this.sub,
    required this.busy,
    required this.onRefresh,
    required this.onDelete,
  });

  final Subscription sub;
  final bool busy;
  final VoidCallback onRefresh;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final hasTraffic =
        sub.totalBytes != null && sub.totalBytes! > 0 && sub.usedBytes != null;
    final ratio = hasTraffic
        ? (sub.usedBytes! / sub.totalBytes!).clamp(0.0, 1.0)
        : 0.0;

    String? expiryLabel;
    if (sub.expiresAt != null) {
      final days = sub.expiresAt!.difference(DateTime.now()).inDays;
      final d = sub.expiresAt!;
      final dateStr =
          '${d.day.toString().padLeft(2, '0')}.${d.month.toString().padLeft(2, '0')}.${d.year}';
      expiryLabel = days >= 0 ? 'до $dateStr' : 'истекла $dateStr';
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      decoration: BoxDecoration(
        color: p.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: p.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.rss_feed_rounded, size: 17, color: p.fgMuted),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Flexible(
                          child: Text(
                            sub.name,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w600,
                              color: p.fg,
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Text(
                          '${sub.nodeCount} узлов${expiryLabel != null ? ' · $expiryLabel' : ''}',
                          style: TextStyle(fontSize: 12, color: p.fgMuted),
                        ),
                      ],
                    ),
                    if (hasTraffic) ...[
                      const SizedBox(height: 8),
                      Row(
                        children: [
                          Expanded(
                            child: ClipRRect(
                              borderRadius: BorderRadius.circular(3),
                              child: LinearProgressIndicator(
                                value: ratio,
                                minHeight: 4,
                                backgroundColor: p.surfaceElevated,
                                valueColor: AlwaysStoppedAnimation<Color>(
                                  p.fgMuted,
                                ),
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            '${formatBytes(sub.usedBytes!)} / ${formatBytes(sub.totalBytes!)}',
                            style: TextStyle(fontSize: 11, color: p.fgMuted),
                          ),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
              const SizedBox(width: 8),
              TrosIconButton(
                icon: Icons.refresh_rounded,
                size: 17,
                boxSize: 32,
                tooltip: 'Обновить подписку',
                loading: busy,
                onPressed: onRefresh,
              ),
              TrosIconButton(
                icon: Icons.delete_outline_rounded,
                size: 17,
                boxSize: 32,
                tooltip: 'Удалить подписку',
                onPressed: onDelete,
              ),
            ],
          ),
        ],
      ),
    );
  }
}
