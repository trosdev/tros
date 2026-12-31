import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/routing_rule.dart';
import 'package:tros/domain/models/server_profile.dart';
import 'package:tros/domain/models/vpn_protocol.dart';
import 'package:tros/engine/builders/xray_config_builder.dart';

/// Exercise Xray's VLESS datagram path without a Windows adapter, real
/// profile or external peer. Only the generated sniffing policy is copied.
/// This measures loopback forwarding, not Wi-Fi, Vision or driver latency.
void main() {
  final binary = Platform.environment['TROS_TEST_XRAY_EXE'];
  test(
    'Xray UDP echo preserves cold and reused flows under each sniff policy',
    () async {
      const host = '127.0.0.1';
      const id = '00000000-0000-4000-8000-000000000001';
      final loop = InternetAddress.loopbackIPv4;
      final echo = await RawDatagramSocket.bind(loop, 0);
      addTearDown(echo.close);
      echo.listen((event) {
        if (event != RawSocketEvent.read) return;
        final d = echo.receive();
        if (d != null && d.address.isLoopback) echo.send(d.data, loop, d.port);
      });

      final server = await ServerSocket.bind(loop, 0);
      final port = server.port;
      final profile = ServerProfile(
        id: 'loop',
        name: 'loop',
        createdAt: DateTime.utc(2026),
        address: '203.0.113.3',
        port: 443,
        protocol: VpnProtocol.vless,
        security: SecurityType.reality,
        flow: 'xtls-rprx-vision',
        sni: 'example.org',
        uuidOrPassword: id,
        publicKey: base64Url.encode(List.filled(32, 1)).replaceAll('=', ''),
      );
      final listeners = <Map<String, dynamic>>[];
      final reserved = <RawDatagramSocket>[];
      for (final (name, dns, quic) in [
        ('off', DnsMode.remote, BlockQuicMode.never),
        ('metadata', DnsMode.fakeIp, BlockQuicMode.never),
        ('payload', DnsMode.remote, BlockQuicMode.always),
      ]) {
        final result = const XrayConfigBuilder().build(
          profile: profile,
          rules: const [],
          controlPort: 19091,
          settings: AppSettings(
            xrayTunMode: XrayTunMode.native,
            connectionMode: ConnectionMode.tun,
            routingMode: RoutingMode.global,
            dnsMode: dns,
            blockQuicMode: quic,
          ),
        );
        final sniff = jsonDecode(
          result.configContent,
        )['inbounds'].first['sniffing'];
        final socket = await RawDatagramSocket.bind(loop, 0);
        reserved.add(socket);
        listeners.add({
          'tag': name,
          'listen': host,
          'port': socket.port,
          'protocol': 'dokodemo-door',
          'settings': {'address': host, 'port': echo.port, 'network': 'udp'},
          'sniffing': ?sniff,
        });
      }
      final dir = await Directory.systemTemp.createTemp('tros-datagram-');
      addTearDown(() => dir.delete(recursive: true));
      final file = File('${dir.path}/test.json');
      await file.writeAsString(
        jsonEncode({
          'log': {'loglevel': 'warning'},
          'inbounds': [
            ...listeners,
            {
              'tag': 'peer',
              'listen': host,
              'port': port,
              'protocol': 'vless',
              'settings': {
                'decryption': 'none',
                'clients': [
                  {'id': id},
                ],
              },
            },
          ],
          'outbounds': [
            {'tag': 'deny', 'protocol': 'blackhole'},
            {
              'tag': 'loop',
              'protocol': 'vless',
              'settings': {
                'address': host,
                'port': port,
                'id': id,
                'encryption': 'none',
              },
            },
            {
              'tag': 'echo',
              'protocol': 'freedom',
              'settings': {
                'redirect': '$host:${echo.port}',
                'firewall': [
                  {
                    'action': 'allow',
                    'ip': ['127.0.0.1/32'],
                    'network': 'udp',
                    'port': echo.port,
                  },
                  {'action': 'block'},
                ],
              },
            },
          ],
          'routing': {
            'rules': [
              {
                'inboundTag': ['peer'],
                'network': 'udp',
                'ip': ['127.0.0.1/32'],
                'port': echo.port,
                'outboundTag': 'echo',
              },
              {
                'inboundTag': listeners.map((l) => l['tag']).toList(),
                'outboundTag': 'loop',
              },
            ],
          },
          'fakedns': [
            {'ipPool': '198.18.0.0/15', 'poolSize': 256},
          ],
        }),
      );
      for (final s in reserved) {
        s.close();
      }
      await server.close();
      final process = await Process.start(binary!, [
        'run',
        '-c',
        file.path,
      ], workingDirectory: dir.path);
      final output = process.stdout.transform(utf8.decoder).join();
      final errors = process.stderr.transform(utf8.decoder).join();
      addTearDown(() async {
        process.kill();
        await process.exitCode.timeout(const Duration(seconds: 3));
        await Future.wait([output, errors]);
      });
      final exited = process.exitCode.then(
        (_) async => 'Xray exited: ${await output} ${await errors}',
      );
      var ready = false;
      for (var i = 0; i < 60; i++) {
        try {
          final s = await Socket.connect(
            loop,
            port,
            timeout: const Duration(milliseconds: 100),
          );
          s.destroy();
          ready = true;
          break;
        } on SocketException {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      }
      if (!ready) {
        fail(
          await exited.timeout(
            const Duration(seconds: 2),
            onTimeout: () => 'Xray not ready',
          ),
        );
      }

      for (final listener in listeners) {
        final cold = <int>[], warm = <int>[];
        for (var flow = 0; flow < 12; flow++) {
          final client = await RawDatagramSocket.bind(loop, 0);
          final messages = StreamIterator(
            client.where((e) => e == RawSocketEvent.read),
          );
          try {
            for (var seq = 0; seq < 9; seq++) {
              final payload = Uint8List.fromList(
                List.generate(
                  [80, 512, 1232][seq % 3],
                  (i) => (i + seq * 13 + flow * 7) % 256,
                ),
              );
              final timer = Stopwatch()..start();
              expect(
                client.send(payload, loop, listener['port']),
                payload.length,
              );
              expect(
                await messages.moveNext().timeout(const Duration(seconds: 2)),
                isTrue,
              );
              final reply = client.receive()!;
              (seq == 0 ? cold : warm).add(timer.elapsedMicroseconds);
              expect(reply.address.isLoopback, true);
              expect(reply.port, listener['port']);
              expect(reply.data, orderedEquals(payload));
            }
          } finally {
            client.close();
            await messages.cancel();
          }
        }
        cold.sort();
        warm.sort();
        // Timings are diagnostic only. CI schedulers must not decide pass/fail.
        // ignore: avoid_print
        print(
          'UDP loopback ${listener["tag"]} · cold p50 ${cold[5]} µs · warm p50 ${warm[47]} µs · warm p95 ${warm[91]} µs · 108/108',
        );
      }
    },
    skip: binary == null,
    timeout: const Timeout(Duration(seconds: 45)),
  );
}
