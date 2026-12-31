import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../domain/models/app_settings.dart';
import '../../../domain/models/native_tun_options.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

class NativeTunDialog extends StatefulWidget {
  const NativeTunDialog({super.key, required this.settings});

  final AppSettings settings;

  @override
  State<NativeTunDialog> createState() => _NativeTunDialogState();
}

class _NativeTunDialogState extends State<NativeTunDialog> {
  late final initial = widget.settings.nativeTun;
  late final backup = TextEditingController(text: initial.backupDns);
  late final timeout = TextEditingController(
    text: initial.timeoutMs == 0 ? '' : initial.timeoutMs.toString(),
  );
  late final probe = TextEditingController(text: initial.backupProbe);
  late final domains = TextEditingController(
    text: initial.realDomains.join(', '),
  );
  late final pins = TextEditingController(
    text: initial.pins.entries.map((e) => '${e.key} = ${e.value}').join('\n'),
  );
  late bool parallel = initial.parallelDns;
  late bool recovery = initial.recovery;
  String? error;

  @override
  void dispose() {
    for (final c in [backup, timeout, probe, domains, pins]) {
      c.dispose();
    }
    super.dispose();
  }

  void _save(bool en) {
    void fail(String ru, String english) =>
        setState(() => error = en ? english : ru);
    final dns = backup.text.trim();
    if (dns.isNotEmpty &&
        (!NativeTunOptions.resolver(dns) ||
            NativeTunOptions.sameResolver(dns, widget.settings.remoteDns))) {
      return fail(
        'Укажите другой DNS по публичному IPv4.',
        'Use another DNS server with a public IPv4.',
      );
    }
    final ms = timeout.text.trim().isEmpty
        ? 0
        : int.tryParse(timeout.text.trim()) ?? -1;
    if (ms != 0 && (ms < 500 || ms > 5000)) {
      return fail(
        'Укажите от 500 до 5000 мс или оставьте поле пустым.',
        'Use 500–5000 ms or leave blank.',
      );
    }
    final map = <String, String>{};
    for (final raw in pins.text.split('\n')) {
      if (raw.trim().isEmpty) continue;
      final parts = raw.split('=').map((v) => v.trim().toLowerCase()).toList();
      if (parts.length != 2 ||
          !NativeTunOptions.hostname(parts.first) ||
          !NativeTunOptions.publicV4(parts.last) ||
          map.containsKey(parts.first) ||
          map.length >= 128) {
        return fail(
          'Каждый домен укажите один раз в формате домен = IPv4. До 128 записей.',
          'Use one hostname = IPv4 per line. Up to 128 unique names.',
        );
      }
      map[parts.first] = parts.last;
    }
    final names = domains.text
        .toLowerCase()
        .split(RegExp(r'[,;\s]+'))
        .where((v) => v.isNotEmpty)
        .toSet()
        .toList();
    if (names.length > 128 || !names.every(NativeTunOptions.hostname)) {
      return fail(
        'Укажите до 128 доменов без схемы и пути.',
        'Use up to 128 domains without a scheme or path.',
      );
    }
    final options = NativeTunOptions(
      backupDns: dns,
      parallelDns: dns.isNotEmpty && parallel,
      timeoutMs: ms,
      realDomains: names,
      pins: map,
      recovery: recovery,
      backupProbe: probe.text.trim(),
    );
    if (!options.valid) {
      return fail(
        'Укажите адрес вида https://example.org или оставьте поле пустым.',
        'Use an address like https://example.org or leave blank.',
      );
    }
    Navigator.pop(context, options);
  }

  @override
  Widget build(BuildContext context) {
    final str = TrosStrings.of(context);
    final en = str.isEn;
    final p = context.mono;
    Widget field(
      TextEditingController c,
      String label,
      String hint, {
      int lines = 1,
    }) => Padding(
      padding: const EdgeInsets.only(top: 14),
      child: TextField(
        controller: c,
        minLines: 1,
        maxLines: lines,
        autocorrect: false,
        enableSuggestions: false,
        decoration: InputDecoration(
          labelText: label,
          hintText: hint,
          isDense: true,
        ),
        onChanged: (_) {
          if (error != null || c == backup) setState(() => error = null);
        },
      ),
    );
    return AlertDialog(
      title: Text(en ? 'Native Xray TUN' : 'Прямой Xray TUN'),
      content: SizedBox(
        width: 470,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              MonoToggleRow(
                title: en
                    ? 'Reconnect automatically'
                    : 'Восстанавливать соединение',
                description: en
                    ? 'Up to three retries on the same server. Enable Kill Switch to block traffic during outages.'
                    : 'До трёх попыток на том же сервере. Чтобы блокировать трафик во время разрыва, включите Kill Switch.',
                value: recovery,
                onChanged: (v) => setState(() => recovery = v),
              ),
              field(
                probe,
                en ? 'Backup HTTPS check' : 'Резервная проверка HTTPS',
                'https://example.org',
              ),
              const SizedBox(height: 6),
              Text(
                en
                    ? 'Only after the primary check fails. Leave blank to disable.'
                    : 'Только при сбое основной проверки. Чтобы отключить, оставьте поле пустым.',
                style: TextStyle(fontSize: 12, color: p.fgMuted),
              ),
              const SizedBox(height: 16),
              Divider(color: p.border, height: 1),
              field(
                backup,
                en ? 'Backup DNS' : 'Резервный DNS',
                'https://1.1.1.1/dns-query',
              ),
              field(
                timeout,
                en ? 'DNS timeout, ms' : 'Тайм-аут DNS, мс',
                en ? 'Automatic' : 'Автоматически',
              ),
              if (backup.text.trim().isNotEmpty)
                MonoToggleRow(
                  title: en
                      ? 'Ask both DNS servers in parallel'
                      : 'Опрашивать оба DNS одновременно',
                  description: en
                      ? 'Both resolvers see the requested domain.'
                      : 'Оба сервера будут видеть запрошенный домен.',
                  value: parallel,
                  onChanged: (v) => setState(() => parallel = v),
                ),
              field(
                domains,
                en ? 'FakeDNS exceptions' : 'Исключения FakeDNS',
                'example.org, example.net',
                lines: 3,
              ),
              field(
                pins,
                en ? 'Server IPv4 pins' : 'Закреплённые IPv4 серверов',
                'vpn.example.org = 203.0.113.1',
                lines: 4,
              ),
              const SizedBox(height: 6),
              Text(
                en
                    ? 'One host per line. Update the IP here if the server moves. Changes apply on the next connection.'
                    : 'Каждый сервер с новой строки. При смене IP обновите его здесь. Изменения вступят в силу при следующем подключении.',
                style: TextStyle(fontSize: 12, color: p.fgMuted),
              ),
              if (error != null)
                Padding(
                  padding: const EdgeInsets.only(top: 10),
                  child: Text(error!, style: TextStyle(color: p.statusRed)),
                ),
            ],
          ),
        ),
      ),
      actions: [
        MonoButton(label: str.cancel, onPressed: () => Navigator.pop(context)),
        MonoButton(
          label: en ? 'Save' : 'Сохранить',
          primary: true,
          onPressed: () => _save(en),
        ),
      ],
    );
  }
}
