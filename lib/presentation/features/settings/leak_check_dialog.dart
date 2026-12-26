import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../../../app/l10n.dart';
import '../../../data/services/leak_check_service.dart';
import '../../theme/tros_theme.dart';
import '../../widgets/mono_components.dart';

class LeakCheckDialog extends StatefulWidget {
  const LeakCheckDialog({
    super.key,
    required this.str,
    required this.sessionKey,
    required this.runCheck,
    required this.cancelCheck,
  });

  final TrosStrings str;
  final Record sessionKey;
  final Future<LeakCheckReport?> Function() runCheck;
  final VoidCallback cancelCheck;

  @override
  State<LeakCheckDialog> createState() => _LeakCheckDialogState();
}

class _LeakCheckDialogState extends State<LeakCheckDialog> {
  Future<LeakCheckReport?>? _request;

  @override
  void initState() {
    super.initState();
    _request = widget.runCheck();
  }

  void _retry() {
    final request = widget.runCheck();
    setState(() {
      _request = request;
    });
  }

  @override
  void didUpdateWidget(LeakCheckDialog oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.sessionKey != oldWidget.sessionKey) _request = null;
  }

  @override
  void dispose() {
    widget.cancelCheck();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final str = widget.str;
    final p = context.mono;
    return Dialog(
      child: SizedBox(
        width: 510,
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: FutureBuilder<LeakCheckReport?>(
            future: _request,
            builder: (context, snapshot) {
              final checking =
                  snapshot.connectionState == ConnectionState.waiting;
              final report = _request == null ? null : snapshot.data;
              return Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          str.leakDialogTitle,
                          style: Theme.of(context).textTheme.titleMedium,
                        ),
                      ),
                      TrosIconButton(
                        icon: Icons.close_rounded,
                        tooltip: str.close,
                        boxSize: 32,
                        onPressed: () => Navigator.pop(context),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  Flexible(
                    child: SingleChildScrollView(
                      key: ObjectKey(_request),
                      child: checking || report == null
                          ? Padding(
                              padding: const EdgeInsets.symmetric(vertical: 22),
                              child: Text(
                                checking ? str.leakChecking : str.leakRetry,
                                style: TextStyle(color: p.fgMuted),
                              ),
                            )
                          : _LeakResults(report: report, str: str),
                    ),
                  ),
                  const SizedBox(height: 18),
                  Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      if (Platform.isWindows)
                        MonoButton(
                          label: str.leakOpenWebRtc,
                          icon: Icons.open_in_new_rounded,
                          compact: true,
                          onPressed: () => Process.run('cmd', [
                            '/c',
                            'start',
                            '',
                            'https://ipleak.net',
                          ]),
                        ),
                      MonoButton(
                        label: str.leakRecheck,
                        icon: Icons.refresh_rounded,
                        compact: true,
                        loading: checking,
                        onPressed: checking ? null : _retry,
                      ),
                    ],
                  ),
                ],
              );
            },
          ),
        ),
      ),
    );
  }
}

class _LeakResults extends StatelessWidget {
  const _LeakResults({required this.report, required this.str});

  final LeakCheckReport report;
  final TrosStrings str;

  String _failure(ProbeFailure? failure) => switch (failure) {
    ProbeFailure.timeout => str.leakTimeout,
    ProbeFailure.invalidResponse => str.leakInvalid,
    _ => str.leakFailed,
  };

  @override
  Widget build(BuildContext context) {
    final r = report;
    final p = context.mono;
    final ip = r.ipv4;
    final dns = r.dns;
    final muted = TextStyle(fontSize: 13, height: 1.4, color: p.fgMuted);
    final warning = muted.copyWith(color: p.statusAmber);
    final address = TrosTheme.monoStyle(context, size: 13, color: p.fg);

    Widget heading(String text) => Padding(
      padding: const EdgeInsets.only(top: 14, bottom: 5),
      child: Text(text, style: muted.copyWith(fontWeight: FontWeight.w600)),
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          !r.vpnConnected
              ? str.leakDisconnected
              : r.usedLocalProxy
              ? str.leakRouteProxy
              : str.leakRouteSystem,
          style: muted,
        ),
        heading(str.leakIpv4Title),
        if (ip == null)
          Text(_failure(r.ipv4Error), style: muted)
        else ...[
          SelectableText(ip.ip, style: address),
          if (ip.locationLabel.isNotEmpty || ip.isp.isNotEmpty)
            Text(
              [
                if (ip.locationLabel.isNotEmpty) ip.locationLabel,
                if (ip.isp.isNotEmpty) ip.isp,
              ].join(' · '),
              style: muted,
            ),
        ],
        heading(str.leakIpv6Title),
        if (r.ipv6Address == null) ...[
          Text(_failure(r.ipv6Error), style: muted),
          Text(str.leakIpv6Unknown, style: muted),
        ] else ...[
          SelectableText(r.ipv6Address!, style: address),
          if (r.hasIpv6Leak) Text(str.leakIpv6LeakWarn, style: warning),
        ],
        heading(str.leakDnsTitle),
        if (dns == null)
          Text(_failure(r.dnsError), style: muted)
        else ...[
          for (final (i, server) in dns.servers.indexed) ...[
            if (i > 0) const SizedBox(height: 8),
            SelectableText(
              server.ip,
              style: r.resolverNeedsReview(server)
                  ? address.copyWith(color: p.statusAmber)
                  : address,
            ),
            if (server.geo.isNotEmpty) Text(server.geo, style: muted),
          ],
          if (dns.ednsIp.isNotEmpty)
            Text('EDNS  ${dns.ednsIp} ${dns.ednsGeo}'.trim(), style: muted),
          if (r.hasDnsLeak) ...[
            const SizedBox(height: 6),
            if (dns.servers.any(r.resolverNeedsReview))
              Text(str.leakDnsMismatch, style: warning),
            if (r.ednsNeedsReview) Text(str.leakEdnsMismatch, style: warning),
          ],
        ],
        const SizedBox(height: 16),
        Divider(height: 1, color: p.border),
        heading(str.leakAuditTitle),
        Text(
          [
            if (r.effectiveTunMode)
              'TUN'
            else if (str.isEn)
              'Proxy'
            else
              'Прокси',
            if (r.effectiveTunMode && r.effectiveStrictRoute)
              str.inbStrictRouteTitle,
            if (r.defaultDirect) str.leakDirectDefault,
            if (r.effectiveBypassRu) str.leakDirectRu,
            if (r.effectiveBypassMicrosoft) str.leakDirectMicrosoft,
          ].join(' · '),
          style: muted,
        ),
        const SizedBox(height: 4),
        if (r.firewall.isBlockingActive)
          Text(str.leakBlockingActive, style: muted)
        else if (r.killSwitchEnabled)
          Text(str.leakBlockingUnknown, style: warning)
        else
          Text(str.leakBlockingOff, style: muted),
      ],
    );
  }
}
