import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../../data/services/computer_info_service.dart';
import '../../../domain/models/computer_info.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

class ComputerSection extends StatefulWidget {
  const ComputerSection({super.key, required this.en, this.service});
  final bool en;
  final ComputerInfoService? service;
  @override
  State<ComputerSection> createState() => _ComputerSectionState();
}

class _ComputerSectionState extends State<ComputerSection> {
  late final _service = widget.service ?? ComputerInfoService.local;
  ComputerInfo? _info;
  String? _open;
  bool _busy = false, _copied = false;
  bool get en => widget.en;
  @override
  void initState() {
    super.initState();
    _info = _service.cached;
    if (_info == null || _service.loading) _load();
  }

  Future<void> _load() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _copied = false;
    });
    try {
      final info = await _service.load(refresh: true);
      if (mounted) setState(() => _info = info);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _copy() async {
    final message = _info?.copyText(en) ?? '';
    if (message.isEmpty) return;
    try {
      await Clipboard.setData(ClipboardData(text: message));
      if (mounted) setState(() => _copied = true);
    } on PlatformException {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              en
                  ? 'Could not copy the summary'
                  : 'Не удалось скопировать сводку',
            ),
          ),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final info = _info;
    final parts = info?.parts(en) ?? const <ComputerPart>[];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const SizedBox(height: 16),
        Divider(color: p.border, height: 1),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 20, 12, 12),
          child: Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            runSpacing: 8,
            spacing: 12,
            children: [
              Text(
                en ? 'My computer' : 'Мой компьютер',
                style: TextStyle(
                  color: p.fg,
                  fontSize: 18,
                  fontWeight: FontWeight.w500,
                ),
              ),
              MonoButton(
                compact: true,
                label: en ? 'Refresh' : 'Обновить',
                icon: Icons.refresh_rounded,
                loading: _busy,
                onPressed: _busy ? null : _load,
              ),
            ],
          ),
        ),
        if (info == null || parts.every((e) => e.lines.isEmpty))
          Padding(
            padding: const EdgeInsets.all(12),
            child: Text(
              _busy
                  ? (en
                        ? 'Reading hardware information…'
                        : 'Читаем характеристики…')
                  : en
                  ? 'Windows returned no data. Try refreshing.'
                  : 'Нет данных от Windows. Попробуйте обновить.',
              style: TextStyle(color: p.fgMuted, fontSize: 13),
            ),
          ),
        if (info != null) ...[
          for (final part in parts) _row(part),
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 16, 12, 12),
            child: Wrap(
              spacing: 16,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                MonoButton(
                  compact: true,
                  icon: _copied ? Icons.check_rounded : Icons.copy_rounded,
                  label: _copied
                      ? (en ? 'Copied' : 'Скопировано')
                      : (en
                            ? 'Copy specifications'
                            : 'Скопировать характеристики'),
                  onPressed: _busy || info.copyText(en).isEmpty ? null : _copy,
                ),
                Text(
                  en ? 'Local only. Copies a summary without device IDs.' : 'Только на этом ПК. В буфер попадёт сводка без идентификаторов.',
                  style: TextStyle(color: p.fgMuted, fontSize: 12),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _row(ComputerPart part) {
    final p = context.mono;
    final expandable = part.lines.isNotEmpty;
    final open = expandable && _open == part.id;
    final summary = part.summary.isNotEmpty
        ? part.summary
        : expandable
        ? part.lines.first.$2
        : part.id == 'psu'
        ? (en
              ? 'Hardware does not report specifications'
              : 'Оборудование не сообщает характеристики')
        : en
        ? 'Unavailable'
        : 'Данные недоступны';
    const icons = {
      'cpu': Icons.memory_rounded,
      'gpu': Icons.developer_board_rounded,
      'board': Icons.hub_rounded,
      'ram': Icons.view_week_rounded,
      'storage': Icons.storage_rounded,
      'net': Icons.lan_rounded,
      'display': Icons.desktop_windows_rounded,
      'psu': Icons.power_settings_new_rounded,
      'os': Icons.window_rounded,
      'case': Icons.laptop_mac_rounded,
      'battery': Icons.battery_charging_full_rounded,
      'audio': Icons.volume_up_rounded,
    };
    return Column(
      children: [
        Semantics(
          expanded: expandable ? open : null,
          child: TrosAction(
            onTap: expandable
                ? () => setState(() => _open = open ? null : part.id)
                : null,
            builder: (context, hover) => Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: hover ? p.surfaceHover : null,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Row(
                children: [
                  Icon(
                    icons[part.id],
                    color: open ? p.accent : p.fgMuted,
                    size: 18,
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          part.title,
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w500,
                            color: p.fg,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          summary,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 13,
                            height: 1.4,
                            color: p.fgMuted,
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (expandable)
                    Padding(
                      padding: const EdgeInsets.only(left: 12),
                      child: RotatedBox(
                        quarterTurns: open ? 0 : 3,
                        child: Icon(
                          Icons.keyboard_arrow_down_rounded,
                          color: p.fgMuted,
                          size: 18,
                        ),
                      ),
                    ),
                ],
              ),
            ),
          ),
        ),
        if (open)
          Padding(
            padding: const EdgeInsets.fromLTRB(42, 4, 12, 12),
            child: Column(
              children: [
                for (final (name, value) in part.lines)
                  Container(
                    padding: const EdgeInsets.symmetric(vertical: 8),
                    decoration: BoxDecoration(
                      border: Border(top: BorderSide(color: p.border)),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Expanded(
                          flex: 2,
                          child: Text(
                            name,
                            style: TextStyle(
                              fontSize: 13,
                              height: 1.4,
                              color: p.fgMuted,
                            ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          flex: 3,
                          child: SelectableText(
                            value,
                            textAlign: TextAlign.right,
                            style: TextStyle(
                              fontSize: 13,
                              height: 1.4,
                              color: p.fg,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
          ),
      ],
    );
  }
}
