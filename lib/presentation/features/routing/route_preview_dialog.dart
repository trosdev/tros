import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../domain/models/xray_route_preview.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

class RoutePreviewDialog extends StatefulWidget {
  const RoutePreviewDialog({super.key, required this.buildPreview});
  final String Function() buildPreview;

  @override
  State<RoutePreviewDialog> createState() => _RoutePreviewDialogState();
}

class _RoutePreviewDialogState extends State<RoutePreviewDialog> {
  String protocol = 'tcp';
  String destination = '';
  String port = '443';
  String ip = '';
  String application = '';
  String? result;

  void _check(bool en) {
    XrayRoutePreview? route;
    try {
      route = XrayRoutePreview.evaluate(
        widget.buildPreview(),
        destination: destination,
        port: int.tryParse(port) ?? 0,
        protocol: protocol,
        application: application,
        address: ip,
      );
    } on FormatException {
      // A blocked profile can return a plain-text warning instead of JSON.
    }
    final r = route;
    if (r == null) {
      setState(
        () => result = en
            ? 'Check the destination, port and Native TUN settings.'
            : 'Проверьте адрес, порт и настройки прямого TUN.',
      );
      return;
    }
    final action = switch (r.unknown ?? r.outbound) {
      'proxy' => en ? 'Through the server' : 'Через сервер',
      'chain-exit' => en ? 'Through the chain' : 'Через цепочку',
      'direct' => en ? 'Direct' : 'Напрямую',
      'block' => en ? 'Blocked' : 'Блокировка',
      'dns-out' => en ? 'Internal DNS' : 'Встроенный DNS',
      'process' =>
        en ? 'Specify the application path' : 'Укажите путь к приложению',
      'ip' => en ? 'Specify the destination IP' : 'Укажите IP назначения',
      'geo' =>
        en
            ? 'Requires the live GeoIP or GeoSite database'
            : 'Нужна проверка по базе GeoIP или GeoSite',
      _ =>
        en
            ? 'Requires an active connection'
            : 'Нужна проверка в работающем туннеле',
    };
    setState(
      () => result =
          '$action · ${en ? "Rule" : "Правило"} №${r.number}${r.match == null ? "" : " · ${r.match}"}',
    );
  }

  @override
  Widget build(BuildContext context) {
    final en = TrosStrings.of(context).isEn;
    Widget field(
      String label,
      String hint,
      ValueChanged<String> change, {
      String initial = '',
    }) => Padding(
      padding: const EdgeInsets.only(top: 14),
      child: TextFormField(
        initialValue: initial,
        onChanged: (v) {
          change(v);
          if (result != null) setState(() => result = null);
        },
        autocorrect: false,
        enableSuggestions: false,
        decoration: InputDecoration(
          labelText: label,
          hintText: hint,
          isDense: true,
        ),
      ),
    );
    return AlertDialog(
      title: Text(en ? 'Route preview' : 'Проверка маршрута'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                en
                    ? 'Local estimate for the next connection. No packets are sent. An IP alone assumes no domain name.'
                    : 'Расчёт по правилам следующего подключения без отправки пакетов. Для IP без домена учитываются только известные данные.',
                style: TextStyle(color: context.mono.fgMuted, fontSize: 13),
              ),
              const SizedBox(height: 14),
              MonoSegmentedControl<String>(
                values: const ['tcp', 'udp', 'quic'],
                selected: protocol,
                labelBuilder: (v) => v.toUpperCase(),
                onChanged: (v) => setState(() {
                  protocol = v;
                  result = null;
                }),
              ),
              Row(
                children: [
                  Expanded(
                    child: field(
                      en ? 'Domain or IP' : 'Домен или IP',
                      'example.org',
                      (v) => destination = v,
                    ),
                  ),
                  const SizedBox(width: 12),
                  SizedBox(
                    width: 84,
                    child: field(
                      en ? 'Port' : 'Порт',
                      '443',
                      (v) => port = v,
                      initial: port,
                    ),
                  ),
                ],
              ),
              field(
                en ? 'IP for domain, optional' : 'IP домена, если известен',
                '203.0.113.1',
                (v) => ip = v,
              ),
              field(
                en ? 'Application, optional' : 'Приложение, если известно',
                'C:/Games/Game.exe',
                (v) => application = v,
              ),
              if (result != null)
                Padding(
                  padding: const EdgeInsets.only(top: 16),
                  child: Text(
                    result!,
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                ),
            ],
          ),
        ),
      ),
      actions: [
        MonoButton(
          label: en ? 'Close' : 'Закрыть',
          onPressed: () => Navigator.pop(context),
        ),
        MonoButton(
          label: en ? 'Check' : 'Проверить',
          primary: true,
          onPressed: () => _check(en),
        ),
      ],
    );
  }
}
