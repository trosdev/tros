import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../app/l10n.dart';
import '../../app/providers.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/vpn_core_type.dart';
import '../theme/tros_theme.dart';
import 'mono_components.dart';

Future<void> showConfigPreviewDialog(
  BuildContext context,
  ServerProfile profile,
) {
  return showDialog<void>(
    context: context,
    builder: (ctx) => _ConfigPreviewDialog(profile: profile),
  );
}

class _ConfigPreviewDialog extends ConsumerStatefulWidget {
  const _ConfigPreviewDialog({required this.profile});

  final ServerProfile profile;

  @override
  ConsumerState<_ConfigPreviewDialog> createState() =>
      _ConfigPreviewDialogState();
}

class _ConfigPreviewDialogState extends ConsumerState<_ConfigPreviewDialog> {
  late VpnCoreType _previewCore;
  bool _copied = false;

  @override
  void initState() {
    super.initState();
    _previewCore = ref
        .read(trosProvider)
        .resolveCoreFor(widget.profile)
        .primaryCore;
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final ctrl = ref.read(trosProvider.notifier);
    final compat = CoreCapabilities.check(
      core: _previewCore,
      protocol: widget.profile.protocol,
      transport: widget.profile.transport,
      security: widget.profile.security,
      rawCoreType: widget.profile.rawCoreType,
    );
    final result = ctrl.previewConfigFor(
      widget.profile,
      overrideCore: _previewCore,
    );

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 740, maxHeight: 620),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          str.isEn ? 'Isolated config' : 'Изолированный конфиг',
                          style: TextStyle(fontSize: 12, color: p.fgMuted),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          widget.profile.name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context).textTheme.titleMedium
                              ?.copyWith(fontSize: 20),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  Text(
                    compat.supported
                        ? (str.isEn ? 'Compatible' : 'Совместимо')
                        : (str.isEn ? 'Incompatible' : 'Несовместимо'),
                    style: TextStyle(
                      fontSize: 13,
                      color: compat.supported ? p.fgMuted : p.statusAmber,
                    ),
                  ),
                  const SizedBox(width: 12),
                  TrosIconButton(
                    onPressed: () => Navigator.of(context).pop(),
                    icon: Icons.close_rounded,
                    tooltip: str.close,
                  ),
                ],
              ),
              const SizedBox(height: 16),
              Row(
                children: [
                  Expanded(
                    child: MonoSegmentedControl<VpnCoreType>(
                      values: const [
                        VpnCoreType.singBox,
                        VpnCoreType.xray,
                        VpnCoreType.mihomo,
                        VpnCoreType.amneziaWg,
                      ],
                      selected: _previewCore.isConcrete
                          ? _previewCore
                          : VpnCoreType.singBox,
                      labelBuilder: (c) => c.displayName,
                      onChanged: (c) => setState(() {
                        _previewCore = c;
                        _copied = false;
                      }),
                    ),
                  ),

                  const SizedBox(width: 12),
                  MonoButton(
                    label: _copied
                        ? (str.isEn ? 'Copied' : 'Скопировано')
                        : (str.isEn ? 'Copy' : 'Копировать'),
                    icon: _copied ? Icons.check_rounded : Icons.copy_rounded,
                    compact: true,
                    onPressed: () async {
                      await Clipboard.setData(
                        ClipboardData(text: result.configContent),
                      );
                      if (!mounted) return;
                      setState(() => _copied = true);
                    },
                  ),
                ],
              ),
              if (widget.profile.isProtected) ...[
                const SizedBox(height: 12),
                MonoCard(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  borderColor: p.borderStrong,
                  backgroundColor: p.surfaceElevated,
                  child: Row(
                    children: [
                      Icon(
                        Icons.lock_outline_rounded,
                        size: 16,
                        color: p.fgMuted,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          str.isEn
                              ? 'Protected config (tros-enc:v1): server address, UUID, and keys are masked.'
                              : 'Защищённый конфиг (tros-enc:v1): сервер, UUID и ключи скрыты в предпросмотре.',
                          style: TextStyle(fontSize: 12, color: p.fg),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              if (!compat.supported && compat.reason != null) ...[
                const SizedBox(height: 12),
                MonoCard(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  borderColor: p.statusAmber.withValues(alpha: 0.55),
                  backgroundColor: p.surfaceElevated,
                  child: Row(
                    children: [
                      Icon(
                        Icons.warning_amber_rounded,
                        size: 16,
                        color: p.statusAmber,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          compat.reason!,
                          style: TextStyle(fontSize: 12, color: p.fg),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              const SizedBox(height: 12),
              Expanded(
                child: Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: p.bg,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: p.border),
                  ),
                  child: SingleChildScrollView(
                    child: SelectableText(
                      result.configContent,
                      style: TrosTheme.monoStyle(
                        context,
                        size: 13,
                        color: p.fg,
                        height: 1.45,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
