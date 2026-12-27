import 'dart:async';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tros/app/app_updates.dart';
import 'package:tros/app/l10n.dart';
import 'package:tros/app/providers.dart';
import 'package:tros/app/windows_setup.dart';
import 'package:tros/data/storage/tros_storage.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/core_selection_engine.dart';
import 'package:tros/domain/models/server_profile.dart';
import 'package:tros/domain/models/vpn_core_type.dart';
import 'package:tros/domain/models/vpn_protocol.dart';
import 'package:tros/engine/contracts/core_adapter.dart';
import 'package:tros/engine/orchestrator/core_orchestrator.dart';
import 'package:tros/engine/platform/windows/windows_service_client.dart';
import 'package:tros/presentation/features/setup/windows_setup_screen.dart';
import 'package:tros/presentation/shell/tros_shell.dart';
import 'package:tros/presentation/theme/tros_theme.dart';
import 'package:tros/presentation/widgets/rope.dart' show TrosPowerButton;

class _Updates extends AppUpdates {
  @override
  UpdateState build() => const UpdateState();
}

class _Controller extends TrosController {
  _Controller({this.reject = false, this.tun = false});

  bool reject;
  final bool tun;
  final attempts = <Set<SetupPart>>[];
  final downloads = <VpnCoreType>[];
  final blocked = Completer<SetupIssue>();
  bool stallMihomo = false;
  bool failMihomo = false;
  final serviceRequests = <bool>[];
  TrosAppState get snapshot => state;

  @override
  TrosAppState build() => TrosAppState(
    initialized: true,
    setupGate: SetupGate.choose,
    settings: AppSettings(
      connectionMode: tun ? ConnectionMode.tun : ConnectionMode.systemProxy,
    ),
  );

  @override
  Future<void> setupWindows(Set<SetupPart> selected) {
    attempts.add({...selected});
    return super.setupWindows(selected);
  }

  @override
  Future<void> refreshCoreBinaries() async {}

  @override
  Future<bool> startSetupService({required bool startOnly}) async {
    serviceRequests.add(startOnly);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    if (reject) {
      reject = false;
      throw const ProcessException(
        'tros-service.exe',
        ['install'],
        'Cancelled',
        1223,
      );
    }
    state = state.copyWith(
      serviceRegistered: true,
      serviceStatus: const TrosServiceStatus(
        reachable: true,
        elevated: true,
        version: '1.5.0',
      ),
    );
    return true;
  }

  @override
  Future<SetupIssue?> downloadOrUpdateCore(
    VpnCoreType coreType, {
    bool refresh = true,
  }) async {
    downloads.add(coreType);
    if (coreType == VpnCoreType.mihomo && failMihomo) {
      return SetupIssue.download;
    }
    if (coreType == VpnCoreType.mihomo && stallMihomo) {
      state = state.copyWith(downloadingCore: coreType);
      final result = await blocked.future;
      state = state.copyWith(clearDownloadingCore: true);
      return result;
    }
    state = state.copyWith(
      coreBinaries: [
        ...state.coreBinaries,
        CoreBinaryStatus(
          coreType: coreType,
          expectedFileName: coreType.id,
          resolvedPath: coreType.id,
          versionText: 'v1',
        ),
      ],
    );
    return null;
  }

  void markStopped() => state = state.copyWith(serviceRegistered: true);
  @override
  void cancelCoreDownload() => blocked.complete(SetupIssue.cancelled);

  void setProfile(VpnCoreType type) => state = state.copyWith(
    profiles: [
      ServerProfile(
        id: 'test',
        name: 'Test',
        address: 'example.com',
        port: 443,
        protocol: VpnProtocol.raw,
        rawCoreType: type,
        createdAt: DateTime(2026),
      ),
    ],
  );
}

Widget _app(_Controller ctrl, {bool english = false, bool dark = false}) =>
    ProviderScope(
      overrides: [
        trosProvider.overrideWith(() => ctrl),
        appUpdatesProvider.overrideWith(_Updates.new),
      ],
      child: MaterialApp(
        debugShowCheckedModeBanner: false,
        theme: TrosTheme.build(
          dark ? TrosThemePreference.inkBlack : TrosThemePreference.paperWhite,
        ),
        builder: (_, child) => TrosL10nScope(
          language: english ? AppLanguage.en : AppLanguage.ru,
          reduceAnimations: true,
          child: child!,
        ),
        home: const TrosShell(),
      ),
    );

Future<void> _display(
  WidgetTester tester,
  _Controller ctrl, {
  bool english = false,
  bool dark = false,
  Size size = const Size(980, 680),
}) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(_app(ctrl, english: english, dark: dark));
  await tester.pump();
}

Future<void> _click(WidgetTester tester, String label) async {
  final target = find.text(label);
  await tester.ensureVisible(target);
  await tester.tap(target);
  await tester.pump();
}

void main() {
  const service = SetupPart.service;
  const sing = SetupPart.singBox;
  const xray = SetupPart.xray;
  const mihomo = SetupPart.mihomo;
  const awg = SetupPart.amnezia;

  test('startup only needs compatible components, never the old bundle', () {
    final fresh = WindowsSetupPlan(installed: {}, tun: true);
    expect(fresh.ready, isFalse);
    expect(fresh.automatic, {service, sing, xray});
    expect(WindowsSetupPlan(installed: {sing}, tun: false).ready, isTrue);
    final existing = WindowsSetupPlan(
      installed: {service, sing, xray},
      tun: true,
      resolution: const CoreResolution(
        primaryCore: VpnCoreType.xray,
        reason: 'XHTTP',
      ),
    );
    expect(existing.ready, isTrue);
    expect(existing.automatic, {service, sing, xray});
    final clash = WindowsSetupPlan(
      installed: existing.installed,
      tun: true,
      resolution: const CoreResolution(
        primaryCore: VpnCoreType.mihomo,
        reason: 'Clash',
      ),
    );
    expect(clash.ready, isFalse);
    expect(clash.automatic, {service, mihomo});
  });

  test('Xray dependencies match the actual path and never spill into proxy mode', () {
    const profile = CoreResolution(primaryCore: VpnCoreType.xray, reason: 'VLESS');
    for (final (tun, native, expected) in [
      (true, false, {service, sing, xray}),
      (true, true, {service, xray}),
      (false, false, {xray}),
    ]) {
      final plan = WindowsSetupPlan(
        installed: {if (tun) service, xray},
        tun: tun,
        nativeXray: native,
        resolution: profile,
      );
      expect(plan.requiredParts, expected);
      expect(plan.automatic, expected);
      expect(plan.ready, native || !tun);
      expect(plan.dependencies(awg), {service, awg});
    }
  });

  test(
    'existing compatible fallback is accepted without requiring AmneziaWG',
    () {
      final plan = WindowsSetupPlan(
        installed: {sing, service},
        tun: true,
        resolution: const CoreResolution(
          primaryCore: VpnCoreType.amneziaWg,
          fallbackCore: VpnCoreType.singBox,
          reason: 'WireGuard',
        ),
      );
      expect(plan.ready, isTrue);
      expect(plan.automatic, isNot(contains(awg)));
    },
  );

  test('Kill Switch checks trusted files and registered elevated service', () {
    const app = TrosAppState(
      settings: AppSettings(killSwitch: true),
      serviceStatus: TrosServiceStatus(
        reachable: true,
        elevated: true,
        version: '1.5.0',
      ),
      coreBinaries: [
        CoreBinaryStatus(
          coreType: VpnCoreType.mihomo,
          expectedFileName: 'mihomo.exe',
          resolvedPath: 'local/mihomo.exe',
          versionText: 'v1',
          readyForService: false,
        ),
        CoreBinaryStatus(
          coreType: VpnCoreType.singBox,
          expectedFileName: 'sing-box.exe',
          resolvedPath: 'sing-box.exe',
        ),
      ],
    );
    expect(app.setupPlan.tun, isTrue);
    expect(app.setupPlan.installed, isEmpty);
    expect(app.copyWith(serviceRegistered: true).setupPlan.installed, isEmpty);
    expect(app.copyWith(
      serviceRegistered: true,
      serviceStatus: const TrosServiceStatus(reachable: true, elevated: true,
          version: WindowsServiceClient.expectedServiceVersion),
    ).setupPlan.installed, {service});
    expect(
      app
          .copyWith(
            serviceRegistered: true,
            serviceStatus: const TrosServiceStatus(),
          )
          .setupPlan
          .installed,
      isEmpty,
    );
  });

  test(
    'UAC refusal stops the sequence, retry resumes without reinstalling',
    () async {
      final installed = <SetupPart>{xray};
      final calls = <SetupPart>[];
      var code = 1223;
      Future<void> run() => installSetupParts(
        selected: {service, sing, xray, mihomo},
        scan: () async =>
            WindowsSetupPlan(installed: {...installed}, tun: true),
        install: (part) async {
          calls.add(part);
          if (code != 0) throw SetupFailure.service(code);
          if (part == mihomo && calls.length == 4) {
            throw const SetupFailure(SetupIssue.download, mihomo);
          }
          installed.add(part);
        },
      );
      expect(SetupFailure.service(5).issue, SetupIssue.permission);
      expect(SetupFailure.service(1).issue, SetupIssue.service);
      await expectLater(
        run(),
        throwsA(
          isA<SetupFailure>().having(
            (e) => e.issue,
            'UAC',
            SetupIssue.permission,
          ),
        ),
      );
      expect(calls, [service]);
      code = 0;
      await expectLater(
        run(),
        throwsA(
          isA<SetupFailure>().having(
            (e) => e.issue,
            'network',
            SetupIssue.download,
          ),
        ),
      );
      await run();
      expect(calls, [service, service, sing, mihomo, mihomo]);
    },
  );

  test(
    'installation must be confirmed by scan and external driver by recheck',
    () async {
      Future<void> run(Set<SetupPart> installed, SetupPart desired) =>
          installSetupParts(
            selected: {desired},
            scan: () async =>
                WindowsSetupPlan(installed: installed, tun: false),
            install: (_) async {},
          );
      await expectLater(
        run({service}, sing),
        throwsA(
          isA<SetupFailure>().having(
            (e) => e.issue,
            'verification',
            SetupIssue.verify,
          ),
        ),
      );
      await expectLater(
        run({service}, awg),
        throwsA(
          isA<SetupFailure>().having(
            (e) => e.issue,
            'external',
            SetupIssue.external,
          ),
        ),
      );
      await run({service, awg}, awg);
    },
  );

  test('the common folder follows detected binaries and ignores the separate AmneziaWG app', () async {
    final cores = CoreOrchestrator(
      onStateChanged: (_) {},
      onLog: (_) {},
      enableSystemProxy: false,
      serviceClient: WindowsServiceClient(port: 0, tokenFilePath: ''),
    );
    addTearDown(cores.dispose);
    final trusted = CoreOrchestrator.trustedServiceCoresDirectory();
    const local = CoreBinaryStatus(
      coreType: VpnCoreType.xray,
      expectedFileName: 'xray.exe',
      resolvedPath: r'C:\UserCores\xray.exe',
    );
    final binary = CoreBinaryStatus(
      coreType: VpnCoreType.mihomo,
      expectedFileName: 'mihomo.exe',
      versionText: 'v1',
      resolvedPath: '$trusted\\mihomo.exe',
      readyForService: false,
      missingWintun: true,
    );
    const external = CoreBinaryStatus(
      coreType: VpnCoreType.amneziaWg,
      expectedFileName: 'amneziawg.exe',
      resolvedPath: r'C:\Program Files\AmneziaWG\amneziawg.exe',
    );
    expect(
      await cores.coresFolder([
        external,
        local,
        binary,
      ], const TrosServiceStatus()),
      trusted,
    );
    expect(
      await cores.coresFolder([external, local], const TrosServiceStatus()),
      r'C:\UserCores',
    );
    final app = TrosAppState(
      settings: const AppSettings(connectionMode: ConnectionMode.tun),
      coreBinaries: [binary],
    );
    expect(app.needsWintunFor(VpnCoreType.mihomo), isTrue);
    expect(app.needsWintunFor(VpnCoreType.xray), isFalse);
    expect(app.setupPlan.installed, isNot(contains(mihomo)));
    expect(
      app
          .copyWith(
            settings: const AppSettings(
              connectionMode: ConnectionMode.systemProxy,
            ),
          )
          .setupPlan
          .installed,
      contains(mihomo),
    );
  }, skip: !Platform.isWindows);

  test('skipping optional components cannot bypass an unconfirmed strict Kill Switch', () {
    const app = TrosAppState(
      initialized: true,
      setupGate: SetupGate.skipped,
      settings: AppSettings(killSwitch: true, killSwitchFirewallBlock: true),
      serviceRegistered: true,
      serviceStatus: TrosServiceStatus(
        reachable: true,
        elevated: true,
        version: WindowsServiceClient.expectedServiceVersion,
      ),
      coreBinaries: [
        CoreBinaryStatus(
          coreType: VpnCoreType.singBox,
          expectedFileName: 'sing-box.exe',
          resolvedPath: 'sing-box.exe',
          versionText: 'v1',
        ),
      ],
    );
    expect(app.setupPlan.ready, isTrue);
    expect(app.connectionAllowed, isFalse);
    expect(app.copyWith(serviceStatus: const TrosServiceStatus(
        reachable: true, elevated: true, version: WindowsServiceClient.expectedServiceVersion,
        killSwitch: true, killSwitchBackend: 'wfp', killSwitchFilters: 0)).connectionAllowed, isFalse);
    expect(
      app
          .copyWith(
            serviceStatus: const TrosServiceStatus(
              reachable: true,
              elevated: true,
              version: WindowsServiceClient.expectedServiceVersion,
              killSwitch: true,
              killSwitchBackend: 'wfp',
              killSwitchFilters: 10,
            ),
          )
          .connectionAllowed,
      isTrue,
    );
  });

  test('an unresponsive install can time out or be cancelled without breaking service IPC', () async {
    final previous = HttpOverrides.current;
    HttpOverrides.global = null;
    addTearDown(() => HttpOverrides.global = previous);
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    final client = WindowsServiceClient(port: server.port, tokenFilePath: '');
    addTearDown(client.dispose);
    final cancel = Completer<void>();
    var installs = 0;
    server.listen((request) async {
      await request.drain<void>();
      if (request.uri.path == '/health') {
        request.response.write(
          '{"running":false,"elevated":true,"version":"1.5.0"}',
        );
        await request.response.close();
      } else if (++installs == 2) {
        cancel.complete();
      } else if (installs == 3) {
        request.response.statusCode = HttpStatus.gatewayTimeout;
        await request.response.close();
      }
    });
    await expectLater(
      client.installCore('mihomo', timeout: const Duration(milliseconds: 400)),
      throwsA(isA<TimeoutException>()),
    );
    await expectLater(
      client.installCore(
        'mihomo',
        cancelled: cancel.future,
        timeout: const Duration(seconds: 3),
      ),
      throwsA(isA<HttpException>()),
    );
    await expectLater(
      client.installCore('mihomo'),
      throwsA(isA<TimeoutException>()),
    );
    expect(installs, 3);
    expect((await client.checkHealth()).reachable, isTrue);
  }, skip: !Platform.isWindows);

  group('Windows shell', () {
    setUp(() => SharedPreferences.setMockInitialValues({}));

    testWidgets(
      'a registered stopped service is started once, not reinstalled',
      (tester) async {
        final ctrl = _Controller(tun: true);
        await _display(tester, ctrl);
        ctrl.markStopped();
        await tester.pump();
        await _click(tester, 'Автоматическая настройка');
        expect(ctrl.snapshot.isManagingService, isTrue);
        ctrl.skipSetup();
        expect(ctrl.snapshot.setupGate, SetupGate.choose);
        await expectLater(
          ctrl.setupWindows({service}),
          throwsA(
            isA<SetupFailure>().having(
              (e) => e.issue,
              'in progress',
              SetupIssue.busy,
            ),
          ),
        );
        await tester.pump(const Duration(milliseconds: 60));
        expect(ctrl.serviceRequests, [true]);
        expect(ctrl.snapshot.setupPlan.ready, isTrue);
        expect(ctrl.snapshot.isManagingService, isFalse);
        expect(ctrl.snapshot.connectionAllowed, isTrue);
        await tester.pumpWidget(const SizedBox.shrink());
      },
    );

    for (final manual in [false, true]) {
      testWidgets(
        'refused UAC can retry with the same selection (manual=$manual)',
        (tester) async {
          final ctrl = _Controller(reject: true, tun: manual);
          await _display(
            tester,
            ctrl,
            dark: manual,
            size: const Size(820, 580),
          );
          expect(find.text('Главная'), findsNothing);
          if (manual) {
            await _click(tester, 'Ручная настройка');
            await _click(tester, 'Xray-core');
            expect(find.text('Обязательно'), findsNWidgets(2));
            await _click(tester, 'Установить');
          } else {
            await _click(tester, 'Автоматическая настройка');
          }
          expect(ctrl.snapshot.settingUp, isTrue);
          expect(ctrl.snapshot.connectionAllowed, isFalse);
          await tester.pump(const Duration(milliseconds: 60));
          expect(find.text('Нужны права администратора'), findsOneWidget);
          expect(ctrl.snapshot.settingUp, isFalse);
          expect(ctrl.snapshot.isManagingService, isFalse);
          expect(ctrl.downloads, isEmpty);
          expect(await TrosStorage().loadSetupComponents(), isNull);
          await _click(tester, 'Повторить');
          await tester.pump(const Duration(milliseconds: 60));
          expect(ctrl.attempts, hasLength(2));
          expect(ctrl.attempts[0], {service, sing, xray});
          expect(ctrl.attempts[1], ctrl.attempts.first);
          expect(ctrl.serviceRequests, [false, false]);
          expect(
            await TrosStorage().loadSetupComponents(),
            unorderedEquals(ctrl.attempts.last.map((part) => part.name)),
          );
          expect(ctrl.snapshot.connectionAllowed, isTrue);
          expect(find.byType(WindowsSetupScreen), findsNothing);
          await tester.pumpWidget(const SizedBox.shrink());
        },
      );
    }
    testWidgets(
      'skip opens UI, command, knot, banner and tray can return to setup',
      (tester) async {
        final ctrl = _Controller();
        await _display(tester, ctrl, english: true, dark: true);
        for (final action in ['Finish setup', 'Set up', 'knot', 'tray']) {
          await _click(tester, 'Continue without setup');
          expect(ctrl.snapshot.connectionAllowed, isFalse);
          if (action == 'tray') {
            await ctrl.toggleConnection();
            await tester.pump();
          } else if (action == 'knot') {
            await tester.tap(find.byType(TrosPowerButton));
            await tester.pump();
          } else {
            await _click(tester, action);
          }
          expect(find.text('Automatic setup'), findsOneWidget);
        }
        expect(ctrl.attempts, isEmpty);
      },
    );

    testWidgets('manual proxy setup installs only the selected engine', (
      tester,
    ) async {
      final ctrl = _Controller();
      await _display(tester, ctrl, english: true);
      await _click(tester, 'Manual setup');
      await _click(tester, 'Continue');
      expect(ctrl.attempts, isEmpty);
      await _click(tester, 'Mihomo');
      await _click(tester, 'Install');
      await tester.pump(const Duration(milliseconds: 60));
      expect(ctrl.attempts.single, {mihomo});
      await tester.pumpWidget(const SizedBox.shrink());
    });

    for (final stall in [true, false]) {
      testWidgets('optional Mihomo cannot block Xray TUN (stall=$stall)', (
        tester,
      ) async {
        final ctrl = _Controller(tun: true)
          ..stallMihomo = stall
          ..failMihomo = !stall;
        await _display(tester, ctrl, size: const Size(820, 580));
        ctrl.setProfile(VpnCoreType.xray);
        await tester.pump();
        await _click(tester, 'Ручная настройка');
        await _click(tester, 'Mihomo');
        await _click(tester, 'Установить');
        await tester.pump(const Duration(milliseconds: 60));
        expect(ctrl.downloads, [
          VpnCoreType.singBox,
          VpnCoreType.xray,
          VpnCoreType.mihomo,
        ]);
        expect(ctrl.snapshot.canUseInstalled, isTrue);
        if (!stall) {
          expect(find.text('Не удалось установить Mihomo'), findsOneWidget);
        }
        await _click(tester, 'Продолжить с установленными ядрами');
        await tester.pump();
        expect(ctrl.snapshot.connectionAllowed, isTrue);
        expect(ctrl.snapshot.downloadingCore, isNull);
        expect(find.text('Подключение доступно после настройки'), findsNothing);
        expect(find.text('Подключить'), findsWidgets);
        await tester.pumpWidget(const SizedBox.shrink());
      });
    }

    testWidgets(
      'a cancelled required download is retryable, never treated as installed',
      (tester) async {
        final ctrl = _Controller(tun: true)..stallMihomo = true;
        await _display(tester, ctrl);
        ctrl.setProfile(VpnCoreType.mihomo);
        await tester.pump();
        await _click(tester, 'Автоматическая настройка');
        await tester.pump(const Duration(milliseconds: 60));
        expect(ctrl.downloads, [VpnCoreType.mihomo]);
        await _click(tester, 'Отменить загрузку');
        await tester.pump();
        expect(ctrl.snapshot.connectionAllowed, isFalse);
        expect(ctrl.snapshot.settingUp, isFalse);
        ctrl.stallMihomo = false;
        await _click(tester, 'Автоматическая настройка');
        await tester.pump();
        expect(ctrl.snapshot.connectionAllowed, isTrue);
        expect(ctrl.serviceRequests, hasLength(1));
        await tester.pumpWidget(const SizedBox.shrink());
      },
    );

    testWidgets(
      'installing via Settings after skipping clears banner without restarting',
      (tester) async {
        final ctrl = _Controller();
        await _display(tester, ctrl);
        ctrl.setProfile(VpnCoreType.mihomo);
        await tester.pump();
        await _click(tester, 'Продолжить без настройки');
        await ctrl.downloadOrUpdateCore(VpnCoreType.xray);
        await tester.pump();
        expect(ctrl.snapshot.connectionAllowed, isFalse);
        expect(
          find.text('Подключение доступно после настройки'),
          findsOneWidget,
        );
        ctrl.setProfile(VpnCoreType.xray);
        await tester.pump();
        expect(ctrl.snapshot.connectionAllowed, isTrue);
        expect(find.text('Подключение доступно после настройки'), findsNothing);
        expect(find.text('Подключить'), findsWidgets);
        await tester.pumpWidget(const SizedBox.shrink());
      },
    );
    testWidgets(
      'large text keeps both setup choices and the back action accessible',
      (tester) async {
        tester.platformDispatcher.textScaleFactorTestValue = 1.6;
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
        await _display(tester, _Controller(), size: const Size(820, 580));
        await _click(tester, 'Ручная настройка');
        await _click(tester, 'Назад');
        expect(find.text('Автоматическая настройка'), findsOneWidget);
        expect(find.text('Продолжить без настройки'), findsOneWidget);
      },
    );
  }, skip: !Platform.isWindows);
}
