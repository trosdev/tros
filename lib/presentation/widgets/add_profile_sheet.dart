import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../app/l10n.dart';
import '../../app/providers.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/parsers/uri_profile_parser.dart';
import '../theme/tros_theme.dart';
import 'mono_components.dart';

enum AddProfileAction { clipboard, subscription, manualLinks, rawConfig }

/// Executes a chosen profile-import action and returns a concise status message.
Future<String?> runAddProfileAction(
  BuildContext context,
  WidgetRef ref,
  AddProfileAction action,
) async {
  final str = TrosStrings.of(context);
  switch (action) {
    case AddProfileAction.clipboard:
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      final text = data?.text ?? '';
      if (text.trim().isEmpty) {
        return str.clipboardEmpty;
      }
      final trimmed = text.trim();
      if ((trimmed.startsWith('http://') || trimmed.startsWith('https://')) &&
          !trimmed.contains('\n')) {
        final messenger = context.mounted
            ? ScaffoldMessenger.maybeOf(context)
            : null;
        messenger?.showSnackBar(
          SnackBar(
            content: Row(
              children: [
                const SizedBox(
                  width: 14,
                  height: 14,
                  child: CircularProgressIndicator(strokeWidth: 2),
                ),
                const SizedBox(width: 8),
                Expanded(child: Text(str.subLoading)),
              ],
            ),
            behavior: SnackBarBehavior.floating,
            duration: const Duration(seconds: 30),
          ),
        );
        final err = await ref
            .read(trosProvider.notifier)
            .addSubscription(name: '', url: trimmed);
        if (context.mounted) {
          ScaffoldMessenger.maybeOf(context)?.hideCurrentSnackBar();
        }
        return err == null ? str.subLoadedFromClipboard : str.subError(err);
      }
      try {
        final count = await ref
            .read(trosProvider.notifier)
            .importFromText(text);
        return count > 0
            ? str.importedProfilesCount(count)
            : str.noSupportedLinksInClipboard;
      } catch (e) {
        return e.toString().replaceFirst('FormatException: ', '');
      }

    case AddProfileAction.subscription:
      return _showSubscriptionDialog(context, ref);

    case AddProfileAction.manualLinks:
      return _showManualLinksDialog(context, ref);

    case AddProfileAction.rawConfig:
      return _showRawConfigDialog(context, ref);
  }
}

/// Clean, flat, borderless list of the 4 import actions — reused both inside
/// Home's inline sliding dropdown and inside Profiles' compact Add menu.
class AddProfileActionList extends StatelessWidget {
  const AddProfileActionList({super.key, required this.onSelect});

  final ValueChanged<AddProfileAction> onSelect;

  @override
  Widget build(BuildContext context) {
    final str = TrosStrings.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        _FlatActionRow(
          icon: Icons.content_paste_rounded,
          label: str.pasteFromClipboard,
          trailingHint: str.linkOrSubHint,
          onTap: () => onSelect(AddProfileAction.clipboard),
        ),
        _FlatActionRow(
          icon: Icons.rss_feed_rounded,
          label: str.addSubscriptionByUrl,
          onTap: () => onSelect(AddProfileAction.subscription),
        ),
        _FlatActionRow(
          icon: Icons.link_rounded,
          label: str.enterLinkManually,
          onTap: () => onSelect(AddProfileAction.manualLinks),
        ),
        _FlatActionRow(
          icon: Icons.code_rounded,
          label: str.rawConfigOption,
          onTap: () => onSelect(AddProfileAction.rawConfig),
        ),
      ],
    );
  }
}

/// Compact native-style Add Profile dialog for the Profiles screen FAB.
/// Zero nested cards, zero icon boxes, zero filler tips.
Future<String?> showAddProfileModal(BuildContext context, WidgetRef ref) async {
  final choice = await showDialog<AddProfileAction>(
    context: context,
    builder: (ctx) {
      final p = ctx.mono;
      return Dialog(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 360),
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(8, 16, 8, 8),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(8, 0, 4, 8),
                  child: Row(
                    children: [
                      Expanded(
                        child: Text(
                          TrosStrings.of(ctx).addProfile,
                          style: TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                            color: p.fg,
                          ),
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
                ),
                Divider(color: p.border, height: 1),
                const SizedBox(height: 8),
                AddProfileActionList(
                  onSelect: (action) => Navigator.of(ctx).pop(action),
                ),
              ],
            ),
          ),
        ),
      );
    },
  );
  if (choice == null || !context.mounted) return null;
  return runAddProfileAction(context, ref, choice);
}

class _FlatActionRow extends StatelessWidget {
  const _FlatActionRow({
    required this.icon,
    required this.label,
    required this.onTap,
    this.trailingHint,
  });

  final IconData icon;
  final String label;
  final String? trailingHint;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    return TrosAction(
      onTap: onTap,
      builder: (context, hover) => Container(
        constraints: const BoxConstraints(minHeight: 44),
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
              child: Text(label, style: TextStyle(fontSize: 14, color: p.fg)),
            ),
            if (trailingHint != null) ...[
              const SizedBox(width: 8),
              Text(
                trailingHint!,
                style: TrosTheme.monoStyle(context, color: p.fgSubtle),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

Future<String?> _showManualLinksDialog(
  BuildContext context,
  WidgetRef ref,
) async {
  final str = TrosStrings.of(context);
  final controller = TextEditingController();
  String? errorMsg;
  final imported = await showDialog<int>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setState) => Dialog(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 500),
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  str.importLinksTitle,
                  style: Theme.of(ctx).textTheme.titleMedium
                      ?.copyWith(fontSize: 20),
                ),
                const SizedBox(height: 4),
                Text(
                  str.importLinksSubtitle,
                  style: TextStyle(fontSize: 13, color: ctx.mono.fgMuted),
                ),
                const SizedBox(height: 16),
                TextField(
                  controller: controller,
                  maxLines: 6,
                  style: TrosTheme.monoStyle(ctx, size: 12),
                  decoration: const InputDecoration(
                    hintText: 'vless://...\nhy2://...\ntros-enc:v1:...',
                  ),
                ),
                if (errorMsg != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    errorMsg!,
                    style: TextStyle(fontSize: 12, color: ctx.mono.statusRed),
                  ),
                ],
                const SizedBox(height: 16),
                Row(
                  mainAxisAlignment: MainAxisAlignment.end,
                  children: [
                    MonoButton(
                      label: str.cancel,
                      onPressed: () => Navigator.of(ctx).pop(0),
                    ),
                    const SizedBox(width: 8),
                    MonoButton(
                      label: str.importAction,
                      primary: true,
                      onPressed: () async {
                        try {
                          final count = await ref
                              .read(trosProvider.notifier)
                              .importFromText(controller.text);
                          if (ctx.mounted) Navigator.of(ctx).pop(count);
                        } catch (e) {
                          if (!ctx.mounted) return;
                          setState(() {
                            errorMsg = e.toString().replaceFirst(
                              'FormatException: ',
                              '',
                            );
                          });
                        }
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
  controller.dispose();
  if (imported != null && imported > 0) {
    return str.addedProfilesCount(imported);
  }
  return null;
}

Future<String?> _showSubscriptionDialog(
  BuildContext context,
  WidgetRef ref,
) async {
  final str = TrosStrings.of(context);
  final nameCtrl = TextEditingController();
  final urlCtrl = TextEditingController();
  var loading = false;
  String? errorMsg;

  final resultMsg = await showDialog<String?>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setLocal) {
        final p = ctx.mono;
        return Dialog(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    str.addSubTitle,
                    style: Theme.of(ctx).textTheme.titleMedium
                        ?.copyWith(fontSize: 20),
                  ),
                  const SizedBox(height: 16),
                  TextField(
                    controller: nameCtrl,
                    enabled: !loading,
                    decoration: InputDecoration(hintText: str.nameOptionalHint),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: urlCtrl,
                    enabled: !loading,
                    style: TrosTheme.monoStyle(ctx, size: 12),
                    decoration: const InputDecoration(
                      hintText: 'https://example.com/sub/...',
                    ),
                  ),
                  if (loading) ...[
                    const SizedBox(height: 12),
                    Row(
                      children: [
                        SizedBox(
                          width: 14,
                          height: 14,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: p.fgMuted,
                          ),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            str.subLoading,
                            style: TextStyle(fontSize: 12, color: p.fgMuted),
                          ),
                        ),
                      ],
                    ),
                  ] else if (errorMsg != null) ...[
                    const SizedBox(height: 8),
                    Text(
                      errorMsg!,
                      style: TextStyle(fontSize: 12, color: p.statusRed),
                    ),
                  ],
                  const SizedBox(height: 16),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.end,
                    children: [
                      MonoButton(
                        label: str.cancel,
                        onPressed: loading
                            ? null
                            : () => Navigator.of(ctx).pop(null),
                      ),
                      const SizedBox(width: 8),
                      MonoButton(
                        label: str.loadAction,
                        primary: true,
                        loading: loading,
                        onPressed: loading
                            ? null
                            : () async {
                                final url = urlCtrl.text.trim();
                                if (url.isEmpty) return;
                                setLocal(() {
                                  loading = true;
                                  errorMsg = null;
                                });
                                final err = await ref
                                    .read(trosProvider.notifier)
                                    .addSubscription(
                                      name: nameCtrl.text,
                                      url: url,
                                    );
                                if (!ctx.mounted) return;
                                if (err == null) {
                                  Navigator.of(ctx).pop(str.subLoadedOk);
                                } else {
                                  setLocal(() {
                                    loading = false;
                                    errorMsg = str.subError(err);
                                  });
                                }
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

  nameCtrl.dispose();
  urlCtrl.dispose();
  return resultMsg;
}

Future<String?> _showRawConfigDialog(
  BuildContext context,
  WidgetRef ref,
) async {
  return showDialog<String>(
    context: context,
    builder: (_) => _RawConfigDialog(ref: ref),
  );
}

class _RawConfigDialog extends StatefulWidget {
  const _RawConfigDialog({required this.ref});

  final WidgetRef ref;

  @override
  State<_RawConfigDialog> createState() => _RawConfigDialogState();
}

class _RawConfigDialogState extends State<_RawConfigDialog> {
  final _nameCtrl = TextEditingController();
  final _rawCtrl = TextEditingController();
  VpnCoreType _targetCore = VpnCoreType.singBox;
  bool _manualOverride = false;
  RawConfigInspection _inspection = const RawConfigInspection();
  bool _importAsStandard = true;

  @override
  void dispose() {
    _nameCtrl.dispose();
    _rawCtrl.dispose();
    super.dispose();
  }

  void _onRawChanged(String value) {
    final nextInspection = UriProfileParser.inspectRawConfig(value);
    final nextCore = (!_manualOverride && nextInspection.detectedCore != null)
        ? nextInspection.detectedCore!
        : _targetCore;
    if (nextCore != _targetCore ||
        nextInspection.isConvertibleJson != _inspection.isConvertibleJson ||
        nextInspection.hasInbounds != _inspection.hasInbounds ||
        nextInspection.parsedProfiles.length !=
            _inspection.parsedProfiles.length) {
      setState(() {
        _targetCore = nextCore;
        _inspection = nextInspection;
      });
    } else {
      _inspection = nextInspection;
    }
  }

  @override
  Widget build(BuildContext context) {
    final str = TrosStrings.of(context);
    final showSmartImport = _inspection.isConvertibleJson;
    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 540),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                str.rawConfigTitle,
                style: Theme.of(context).textTheme.titleMedium
                    ?.copyWith(fontSize: 20),
              ),
              const SizedBox(height: 4),
              Text(
                str.rawConfigSubtitle,
                style: TextStyle(fontSize: 12, color: context.mono.fgMuted),
              ),
              const SizedBox(height: 12),
              Text(
                str.rawConfigFormatTitle,
                style: TextStyle(fontSize: 12, color: context.mono.fgMuted),
              ),
              const SizedBox(height: 8),
              MonoSegmentedControl<VpnCoreType>(
                values: const [
                  VpnCoreType.singBox,
                  VpnCoreType.xray,
                  VpnCoreType.mihomo,
                  VpnCoreType.amneziaWg,
                ],
                selected: _targetCore,
                labelBuilder: (c) => str.coreName(c),
                onChanged: (c) => setState(() {
                  _targetCore = c;
                  _manualOverride = true;
                }),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _nameCtrl,
                decoration: InputDecoration(hintText: str.profileNameHint),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _rawCtrl,
                maxLines: 8,
                onChanged: _onRawChanged,
                style: TrosTheme.monoStyle(context, size: 12),
                decoration: const InputDecoration(
                  hintText: 'JSON (sing-box / Xray), YAML (Clash / Mihomo), INI (WireGuard)',
                ),
              ),
              if (showSmartImport) ...[
                const SizedBox(height: 8),
                InkWell(
                  borderRadius: BorderRadius.circular(8),
                  onTap: () =>
                      setState(() => _importAsStandard = !_importAsStandard),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        SizedBox(
                          width: 22,
                          height: 22,
                          child: Checkbox(
                            value: _importAsStandard,
                            onChanged: (v) =>
                                setState(() => _importAsStandard = v ?? true),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                str.rawImportAsStandardTitle,
                                style: TextStyle(
                                  fontSize: 13,
                                  fontWeight: FontWeight.w500,
                                  color: context.mono.fg,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                str.rawImportAsStandardSub(
                                  _inspection.parsedProfiles.length,
                                  hasInbounds: _inspection.hasInbounds,
                                ),
                                style: TextStyle(
                                  fontSize: 12,
                                  color: context.mono.fgMuted,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 16),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: [
                  MonoButton(
                    label: str.cancel,
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                  const SizedBox(width: 8),
                  MonoButton(
                    label: str.save,
                    primary: true,
                    onPressed: () async {
                      final text = _rawCtrl.text.trim();
                      if (text.isEmpty) return;
                      final latest = UriProfileParser.inspectRawConfig(text);
                      if (latest.isConvertibleJson && _importAsStandard) {
                        final count = await widget.ref
                            .read(trosProvider.notifier)
                            .addParsedProfiles(
                              profiles: latest.parsedProfiles,
                              customName: _nameCtrl.text,
                            );
                        if (context.mounted) {
                          Navigator.of(context)
                              .pop(str.rawImportedStandardFeedback(count));
                        }
                        return;
                      }
                      await widget.ref
                          .read(trosProvider.notifier)
                          .addRawProfile(
                            name: _nameCtrl.text,
                            coreType: _targetCore,
                            rawConfig: _rawCtrl.text,
                          );
                      if (context.mounted) {
                        Navigator.of(context).pop(str.rawProfileSaved);
                      }
                    },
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
