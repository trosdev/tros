import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../../app/l10n.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/vpn_core_type.dart';
import '../../domain/models/vpn_protocol.dart';
import '../../domain/parsers/wireguard_parser.dart';
import '../theme/tros_theme.dart';
import 'mono_components.dart';

Future<ServerProfile?> showProfileEditorDialog(
  BuildContext context,
  ServerProfile profile,
) {
  return showDialog<ServerProfile>(
    context: context,
    builder: (ctx) => _ProfileEditorDialog(profile: profile),
  );
}

class _ProfileEditorDialog extends StatefulWidget {
  const _ProfileEditorDialog({required this.profile});

  final ServerProfile profile;

  @override
  State<_ProfileEditorDialog> createState() => _ProfileEditorDialogState();
}

class _ProfileEditorDialogState extends State<_ProfileEditorDialog> {
  late final TextEditingController _name;
  late final TextEditingController _address;
  late final TextEditingController _port;
  late final TextEditingController _uuid;
  late final TextEditingController _encryption;
  late final TextEditingController _flow;
  late final TextEditingController _sni;
  late final TextEditingController _fp;
  late final TextEditingController _pbk;
  late final TextEditingController _sid;
  late final TextEditingController _path;
  late final TextEditingController _host;
  late final TextEditingController _serviceName;
  late final TextEditingController _ssMethod;
  late final TextEditingController _xhttpExtra;
  late final TextEditingController _rawConfig;

  // WireGuard / AmneziaWG dedicated fields
  late final TextEditingController _wgAddress;
  late final TextEditingController _wgDns;
  late final TextEditingController _wgMtu;
  late final TextEditingController _wgAllowedIps;
  late final TextEditingController _wgPsk;
  late final TextEditingController _wgKeepalive;
  late final Map<String, TextEditingController> _awgCtrls;

  late VpnProtocol _protocol;
  late TransportType _transport;
  late SecurityType _security;
  late VpnCoreType _preferredCore;
  late bool _allowInsecure;
  String? _errorMsg;

  bool get _isWg =>
      _protocol == VpnProtocol.wireguard || _protocol == VpnProtocol.amneziaWg;

  @override
  void initState() {
    super.initState();
    final p = widget.profile;
    final extra = p.extraParams;

    _name = TextEditingController(text: p.name);
    _address = TextEditingController(text: p.address);
    _port = TextEditingController(text: '${p.port}');
    _uuid = TextEditingController(text: p.uuidOrPassword);
    _encryption = TextEditingController(text: p.encryption);
    _flow = TextEditingController(text: p.flow);
    _sni = TextEditingController(text: p.sni);
    _fp = TextEditingController(text: p.fingerprint);
    _pbk = TextEditingController(text: p.publicKey);
    _sid = TextEditingController(text: p.shortId);
    _path = TextEditingController(text: p.path);
    _host = TextEditingController(text: p.host);
    _serviceName = TextEditingController(text: p.serviceName);
    _ssMethod = TextEditingController(text: p.ssMethod);
    final rawExtra = extra['xhttpExtra'];
    _xhttpExtra = TextEditingController(
      text: rawExtra is Map
          ? jsonEncode(rawExtra)
          : (rawExtra?.toString() ?? ''),
    );
    _rawConfig = TextEditingController(text: p.rawConfig ?? '');

    _wgAddress = TextEditingController(
      text: extra['address']?.toString() ?? '10.8.0.2/32',
    );
    _wgDns = TextEditingController(text: extra['dns']?.toString() ?? '1.1.1.1');
    _wgMtu = TextEditingController(text: (extra['mtu'] ?? 1280).toString());
    _wgAllowedIps = TextEditingController(
      text: extra['allowedIps']?.toString() ?? '0.0.0.0/0, ::/0',
    );
    _wgPsk = TextEditingController(
      text: extra['presharedKey']?.toString() ?? '',
    );
    _wgKeepalive = TextEditingController(
      text: (extra['persistentKeepalive'] ?? 25).toString(),
    );
    _awgCtrls = {
      for (final k in WireGuardParser.awgObfuscationKeys)
        k: TextEditingController(text: extra[k]?.toString() ?? ''),
    };

    _protocol = p.protocol;
    _transport = p.transport;
    _security = p.security;
    _preferredCore = p.preferredCore;
    _allowInsecure = p.allowInsecure;
  }

  @override
  void dispose() {
    _name.dispose();
    _address.dispose();
    _port.dispose();
    _uuid.dispose();
    _encryption.dispose();
    _flow.dispose();
    _sni.dispose();
    _fp.dispose();
    _pbk.dispose();
    _sid.dispose();
    _path.dispose();
    _host.dispose();
    _serviceName.dispose();
    _ssMethod.dispose();
    _xhttpExtra.dispose();
    _rawConfig.dispose();
    _wgAddress.dispose();
    _wgDns.dispose();
    _wgMtu.dispose();
    _wgAllowedIps.dispose();
    _wgPsk.dispose();
    _wgKeepalive.dispose();
    for (final c in _awgCtrls.values) {
      c.dispose();
    }
    super.dispose();
  }

  void _save() {
    final en = TrosStrings.of(context).isEn;
    final isRaw = _protocol == VpnProtocol.raw;
    final trimmedAddress = _address.text.trim();
    int resolvedPort;
    if (isRaw) {
      if (_rawConfig.text.trim().isEmpty) {
        setState(
          () => _errorMsg = en
              ? 'Enter the raw configuration.'
              : 'Укажите содержимое Raw-конфига.',
        );
        return;
      }
      resolvedPort = widget.profile.port;
    } else {
      if (trimmedAddress.isEmpty) {
        setState(
          () => _errorMsg = en
              ? 'Enter a server address (IP or domain).'
              : 'Укажите адрес сервера (IP или домен).',
        );
        return;
      }
      final parsedPort = int.tryParse(_port.text.trim());
      if (parsedPort == null || parsedPort < 1 || parsedPort > 65535) {
        setState(
          () => _errorMsg = en
              ? 'Enter a valid port (1–65535).'
              : 'Укажите корректный порт (1–65535).',
        );
        return;
      }
      resolvedPort = parsedPort;
    }

    if (_errorMsg != null) {
      setState(() => _errorMsg = null);
    }

    final nextExtra = Map<String, dynamic>.from(widget.profile.extraParams);

    if (_isWg) {
      nextExtra['address'] = _wgAddress.text.trim();
      nextExtra['dns'] = _wgDns.text.trim();
      nextExtra['mtu'] = int.tryParse(_wgMtu.text.trim()) ?? 1280;
      nextExtra['allowedIps'] = _wgAllowedIps.text.trim();
      nextExtra['persistentKeepalive'] =
          int.tryParse(_wgKeepalive.text.trim()) ?? 25;
      final psk = _wgPsk.text.trim();
      if (psk.isNotEmpty) {
        nextExtra['presharedKey'] = psk;
      } else {
        nextExtra.remove('presharedKey');
      }
      var hasAwg = false;
      for (final entry in _awgCtrls.entries) {
        final v = entry.value.text.trim();
        if (v.isNotEmpty) {
          nextExtra[entry.key] = v;
          hasAwg = true;
        } else {
          nextExtra.remove(entry.key);
        }
      }
      _protocol = hasAwg ? VpnProtocol.amneziaWg : VpnProtocol.wireguard;
    } else if (_transport == TransportType.xhttp) {
      final raw = _xhttpExtra.text.trim();
      if (raw.isEmpty) {
        nextExtra.remove('xhttpExtra');
      } else {
        try {
          nextExtra['xhttpExtra'] = jsonDecode(raw);
        } catch (_) {
          nextExtra['xhttpExtra'] = raw;
        }
      }
    }

    final updated = widget.profile.copyWith(
      name: _name.text.trim().isEmpty ? widget.profile.name : _name.text.trim(),
      protocol: _protocol,
      address: isRaw ? widget.profile.address : trimmedAddress,
      port: resolvedPort,
      uuidOrPassword: _uuid.text.trim(),
      encryption: _encryption.text.trim(),
      flow: _flow.text.trim(),
      transport: _transport,
      security: _security,
      sni: _sni.text.trim(),
      fingerprint: _fp.text.trim(),
      publicKey: _pbk.text.trim(),
      shortId: _sid.text.trim(),
      path: _path.text.trim(),
      host: _host.text.trim(),
      serviceName: _serviceName.text.trim(),
      ssMethod: _ssMethod.text.trim(),
      allowInsecure: _allowInsecure,
      preferredCore: isRaw
          ? (_preferredCore.isConcrete ? _preferredCore : VpnCoreType.singBox)
          : _preferredCore,
      extraParams: nextExtra,
      rawCoreType: isRaw
          ? (_preferredCore.isConcrete ? _preferredCore : VpnCoreType.singBox)
          : widget.profile.rawCoreType,
      rawConfig: isRaw ? _rawConfig.text : widget.profile.rawConfig,
      isDemo: false,
    );
    Navigator.of(context).pop(updated);
  }

  @override
  Widget build(BuildContext context) {
    final p = context.mono;
    final str = TrosStrings.of(context);
    final en = str.isEn;
    final isRaw = _protocol == VpnProtocol.raw;
    const rawCoreChoices = [
      VpnCoreType.singBox,
      VpnCoreType.xray,
      VpnCoreType.mihomo,
      VpnCoreType.amneziaWg,
    ];
    final selectedRawCore = rawCoreChoices.contains(_preferredCore)
        ? _preferredCore
        : VpnCoreType.singBox;

    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 640, maxHeight: 700),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      en
                          ? 'Edit profile · ${_protocol.label}'
                          : 'Редактирование профиля · ${_protocol.label}',
                      style: Theme.of(context).textTheme.titleMedium
                          ?.copyWith(fontSize: 20),
                    ),
                  ),
                  TrosIconButton(
                    onPressed: () => Navigator.of(context).pop(),
                    icon: Icons.close_rounded,
                    tooltip: str.close,
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Expanded(
                child: SingleChildScrollView(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      _field(context, str.profileNameHint, _name),
                      const SizedBox(height: 12),

                      if (isRaw) ...[
                        Text(
                          en
                              ? 'Raw configuration format'
                              : 'Формат Raw-конфига',
                          style: TextStyle(fontSize: 12, color: p.fgMuted),
                        ),
                        const SizedBox(height: 8),
                        MonoSegmentedControl<VpnCoreType>(
                          values: rawCoreChoices,
                          selected: selectedRawCore,
                          labelBuilder: (c) => c.displayName,
                          onChanged: (c) => setState(() => _preferredCore = c),
                        ),
                        const SizedBox(height: 12),
                        _field(
                          context,
                          en
                              ? 'Raw configuration (JSON / YAML / INI)'
                              : 'Raw конфиг (JSON / YAML / INI)',
                          _rawConfig,
                          maxLines: 14,
                          mono: true,
                        ),
                      ] else if (_isWg) ...[
                        Row(
                          children: [
                            Expanded(
                              flex: 3,
                              child: _field(
                                context,
                                en
                                    ? 'Endpoint (IP / domain)'
                                    : 'Endpoint (IP / домен)',
                                _address,
                                mono: true,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: _field(
                                context,
                                en ? 'Port' : 'Порт',
                                _port,
                                mono: true,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        _field(
                          context,
                          en
                              ? 'PrivateKey (interface)'
                              : 'PrivateKey (интерфейс)',
                          _uuid,
                          mono: true,
                        ),
                        const SizedBox(height: 12),
                        _field(
                          context,
                          en
                              ? 'PublicKey (server / peer)'
                              : 'PublicKey (сервер / Peer)',
                          _pbk,
                          mono: true,
                        ),
                        const SizedBox(height: 12),
                        _field(
                          context,
                          en
                              ? 'PresharedKey (optional)'
                              : 'PresharedKey (опционально)',
                          _wgPsk,
                          mono: true,
                        ),
                        const SizedBox(height: 12),
                        Row(
                          children: [
                            Expanded(
                              flex: 2,
                              child: _field(
                                context,
                                'Address (CIDR)',
                                _wgAddress,
                                mono: true,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: _field(context, 'DNS', _wgDns, mono: true),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: _field(context, 'MTU', _wgMtu, mono: true),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        Row(
                          children: [
                            Expanded(
                              flex: 3,
                              child: _field(
                                context,
                                'AllowedIPs',
                                _wgAllowedIps,
                                mono: true,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: _field(
                                context,
                                'Keepalive (s)',
                                _wgKeepalive,
                                mono: true,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 16),
                        Text(
                          en
                              ? 'AmneziaWG parameters (1.0 / 2.0)'
                              : 'Параметры AmneziaWG (1.0 / 2.0)',
                          style: TrosTheme.monoStyle(
                            context,
                            size: 10.5,
                            color: p.fgMuted,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: WireGuardParser.awgObfuscationKeys.map((k) {
                            final wide = k.startsWith('I');
                            return SizedBox(
                              width: wide ? 280 : 134,
                              child: _field(
                                context,
                                k,
                                _awgCtrls[k]!,
                                mono: true,
                              ),
                            );
                          }).toList(),
                        ),
                      ] else ...[
                        Row(
                          children: [
                            Expanded(
                              flex: 3,
                              child: _field(
                                context,
                                en
                                    ? 'Address (IP / domain)'
                                    : 'Адрес (IP / домен)',
                                _address,
                                mono: true,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: _field(
                                context,
                                en ? 'Port' : 'Порт',
                                _port,
                                mono: true,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        _field(
                          context,
                          _protocol == VpnProtocol.vless ||
                                  _protocol == VpnProtocol.vmess
                              ? 'UUID'
                              : en
                              ? 'Password / key'
                              : 'Пароль / Ключ',
                          _uuid,
                          mono: true,
                        ),
                        const SizedBox(height: 12),
                        Row(
                          children: [
                            Expanded(
                              child: _dropdown<TransportType>(
                                context,
                                en ? 'Transport' : 'Транспорт',
                                _transport,
                                TransportType.values,
                                (v) => v.label,
                                (v) => setState(() => _transport = v),
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: _dropdown<SecurityType>(
                                context,
                                en ? 'Security' : 'Безопасность',
                                _security,
                                SecurityType.values,
                                (v) => v.label,
                                (v) => setState(() => _security = v),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        if (_protocol == VpnProtocol.vless) ...[
                          Row(
                            children: [
                              Expanded(
                                child: _field(
                                  context,
                                  'Flow (xtls-rprx-vision)',
                                  _flow,
                                  mono: true,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: _field(
                                  context,
                                  'Encryption',
                                  _encryption,
                                  mono: true,
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 12),
                        ],
                        if (_protocol == VpnProtocol.shadowsocks) ...[
                          _field(
                            context,
                            'Shadowsocks Method',
                            _ssMethod,
                            mono: true,
                          ),
                          const SizedBox(height: 12),
                        ],
                        Row(
                          children: [
                            Expanded(
                              child: _field(
                                context,
                                'SNI / Server Name',
                                _sni,
                                mono: true,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: _field(
                                context,
                                en
                                    ? 'uTLS fingerprint (leave blank for global setting)'
                                    : 'uTLS Fingerprint (пусто = глобальный)',
                                _fp,
                                mono: true,
                              ),
                            ),
                          ],
                        ),
                        if (_security == SecurityType.reality) ...[
                          const SizedBox(height: 12),
                          Row(
                            children: [
                              Expanded(
                                flex: 2,
                                child: _field(
                                  context,
                                  'Reality Public Key (pbk)',
                                  _pbk,
                                  mono: true,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: _field(
                                  context,
                                  'Short ID (sid)',
                                  _sid,
                                  mono: true,
                                ),
                              ),
                            ],
                          ),
                        ],
                        if (_transport == TransportType.ws ||
                            _transport == TransportType.xhttp ||
                            _transport == TransportType.httpUpgrade) ...[
                          const SizedBox(height: 12),
                          Row(
                            children: [
                              Expanded(
                                child: _field(
                                  context,
                                  'Path',
                                  _path,
                                  mono: true,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: _field(
                                  context,
                                  'Host header',
                                  _host,
                                  mono: true,
                                ),
                              ),
                            ],
                          ),
                        ],
                        if (_transport == TransportType.xhttp) ...[
                          const SizedBox(height: 12),
                          _field(
                            context,
                            'XHTTP Extra JSON (XMUX / downloadSettings)',
                            _xhttpExtra,
                            maxLines: 3,
                            mono: true,
                          ),
                        ],
                        if (_transport == TransportType.grpc) ...[
                          const SizedBox(height: 12),
                          _field(
                            context,
                            'gRPC Service Name',
                            _serviceName,
                            mono: true,
                          ),
                        ],
                        const SizedBox(height: 8),
                        MonoToggleRow(
                          title: en
                              ? 'Allow Insecure (ignore TLS certificate)'
                              : 'Allow Insecure (игнорировать TLS-сертификат)',
                          value: _allowInsecure,
                          onChanged: (v) => setState(() => _allowInsecure = v),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
              if (_errorMsg != null) ...[
                const SizedBox(height: 12),
                Text(
                  _errorMsg!,
                  style: TextStyle(fontSize: 12, color: p.statusRed),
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
                  MonoButton(label: str.save, primary: true, onPressed: _save),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _field(
    BuildContext context,
    String label,
    TextEditingController ctrl, {
    int maxLines = 1,
    bool mono = false,
  }) {
    final p = context.mono;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(label, style: TextStyle(fontSize: 13, color: p.fgMuted)),
        const SizedBox(height: 8),
        TextField(
          controller: ctrl,
          maxLines: maxLines,
          style: mono ? TrosTheme.monoStyle(context, size: 12) : null,
        ),
      ],
    );
  }

  Widget _dropdown<T>(
    BuildContext context,
    String label,
    T value,
    List<T> items,
    String Function(T) titleOf,
    ValueChanged<T> onChanged,
  ) {
    final p = context.mono;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(label, style: TextStyle(fontSize: 13, color: p.fgMuted)),
        const SizedBox(height: 8),
        DropdownButtonFormField<T>(
          initialValue: value,
          isExpanded: true,
          dropdownColor: p.surface,
          items: items
              .map(
                (i) => DropdownMenuItem(
                  value: i,
                  child: Text(
                    titleOf(i),
                    style: TextStyle(fontSize: 14, color: p.fg),
                  ),
                ),
              )
              .toList(),
          onChanged: (v) {
            if (v != null) onChanged(v);
          },
        ),
      ],
    );
  }
}
