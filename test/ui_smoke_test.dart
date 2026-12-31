import 'dart:async';
import 'dart:io';

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/app/l10n.dart';
import 'package:tros/app/providers.dart';
import 'package:tros/domain/models/active_connection.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/chain_config.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/domain/models/routing_rule.dart';
import 'package:tros/domain/models/server_profile.dart';
import 'package:tros/domain/models/vpn_core_type.dart';
import 'package:tros/domain/models/vpn_protocol.dart';
import 'package:tros/engine/platform/windows/windows_service_client.dart';
import 'package:tros/presentation/features/about/about_screen.dart';
import 'package:tros/presentation/features/logs/logs_screen.dart';
import 'package:tros/presentation/features/profiles/profiles_screen.dart';
import 'package:tros/presentation/features/settings/settings_screen.dart';
import 'package:tros/presentation/shell/tros_shell.dart';
import 'package:tros/presentation/theme/tros_theme.dart';
import 'package:tros/presentation/widgets/mono_components.dart';
import 'package:tros/presentation/widgets/profile_editor_dialog.dart';

Finder _aboutVersion({bool english = false}) => find.descendant(
  of: find.byType(AboutScreen),
  matching: find.text(
    TrosStrings.appVersion.replaceFirst('-beta', english ? ' beta' : ' бета'),
  ),
);

class _FakeTrosController extends TrosController {
  @override
  TrosAppState build() {
    final now = DateTime(2026);
    return TrosAppState(
      initialized: true,
      settings: const AppSettings(
        deviceHwid: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
        configEncryptionPublicKey:
            'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      ),
      selectedProfileId: 'p1',
      rules: RoutingRule.defaultBuiltInRules(),
      runtime: VpnRuntimeState(
        phase: VpnPhase.connected,
        activeProfileId: 'p1',
        activeCore: VpnCoreType.singBox,
        connectedAt: DateTime.now(),
        downBytesPerSec: 488,
        upBytesPerSec: 28,
        totalDownBytes: 2491081031,
        totalUpBytes: 213395374,
        activeLatencyMs: 30,
        activeJitterMs: 4,
      ),
      profiles: [
        ServerProfile(
          id: 'p1',
          name: 'Helsinki-Demo1-443-Chrome',
          protocol: VpnProtocol.vless,
          address: '198.51.100.192',
          port: 443,
          transport: TransportType.tcp,
          security: SecurityType.reality,
          countryCode: 'FI',
          latencyMs: 30,
          createdAt: now,
        ),
        ServerProfile(
          id: 'p2',
          name: 'Demo-Hy2-Backup',
          protocol: VpnProtocol.hysteria2,
          address: 'de.example.net',
          port: 8443,
          transport: TransportType.quic,
          security: SecurityType.tls,
          countryCode: 'DE',
          latencyMs: 54,
          preferredCore: VpnCoreType.singBox,
          createdAt: now,
        ),
      ],
    );
  }

  @override
  Future<void> updateSettings(
    AppSettings next, {
    bool reconnectIfActive = false,
  }) async {
    state = state.copyWith(settings: next);
  }

  @override
  Future<String?> setChainExit(ChainHopMode mode, {String? profileId}) async {
    state = state.copyWith(
      settings: state.settings.copyWith(
        chainExitMode: mode,
        chainExitProfileId: mode == ChainHopMode.profile ? profileId : null,
        clearChainExitProfile: mode != ChainHopMode.profile,
      ),
    );
    return null;
  }

  @override
  Future<String?> setChainEntry(ChainHopMode mode, {String? profileId}) async {
    state = state.copyWith(
      settings: state.settings.copyWith(
        chainEntryMode: mode,
        chainEntryProfileId: mode == ChainHopMode.profile ? profileId : null,
        clearChainEntryProfile: mode != ChainHopMode.profile,
      ),
    );
    return null;
  }
}

class _NativeXrayUiController extends _FakeTrosController {
  @override
  TrosAppState build() => super.build().copyWith(
    settings: const AppSettings(
      connectionMode: ConnectionMode.tun,
      routingMode: RoutingMode.global,
      dnsMode: DnsMode.remote,
      autoSelectManualOverride: true,
    ),
    runtime: VpnRuntimeState(
      phase: VpnPhase.connected,
      activeMode: ConnectionMode.tun,
      activeProfileId: 'p1',
      activeCore: VpnCoreType.xray,
      nativeXrayTun: true,
      connectedAt: DateTime.now(),
    ),
  );
}

class _EmptyTrosController extends TrosController {
  @override
  TrosAppState build() => const TrosAppState(initialized: true);
}

class _DelayedConnectController extends _FakeTrosController {
  final ready = Completer<void>();
  int requests = 0;

  @override
  TrosAppState build() =>
      super.build().copyWith(runtime: const VpnRuntimeState());

  @override
  Future<void> toggleConnection() async {
    requests++;
    await ready.future;
  }

  void changeProfile() {
    state = state.copyWith(selectedProfileId: 'p2');
  }

  void report(VpnPhase phase) {
    state = state.copyWith(runtime: VpnRuntimeState(phase: phase));
  }
}

class _KillSwitchBlockedController extends TrosController {
  void confirmFilters() {
    state = state.copyWith(
      serviceStatus: const TrosServiceStatus(
        reachable: true,
        elevated: true,
        killSwitch: true,
        killSwitchBackend: 'wfp',
        killSwitchFilters: 10,
      ),
    );
  }

  @override
  TrosAppState build() => const TrosAppState(
    initialized: true,
    settings: AppSettings(
      killSwitch: true,
      killSwitchFirewallBlock: true,
      killSwitchHoldToStop: true,
    ),
  );
}

class _HoldToStopConnectedController extends TrosController {
  int toggleCalls = 0;

  @override
  TrosAppState build() => TrosAppState(
    initialized: true,
    selectedProfileId: 'p1',
    settings: const AppSettings(
      killSwitch: true,
      killSwitchFirewallBlock: true,
      killSwitchHoldToStop: true,
    ),
    runtime: VpnRuntimeState(
      phase: VpnPhase.connected,
      activeProfileId: 'p1',
      activeCore: VpnCoreType.singBox,
      connectedAt: DateTime.now(),
    ),
    profiles: [
      ServerProfile(
        id: 'p1',
        name: 'FI Node',
        protocol: VpnProtocol.vless,
        address: '198.51.100.1',
        port: 443,
        createdAt: DateTime(2026),
      ),
    ],
  );

  @override
  Future<void> toggleConnection() async {
    toggleCalls++;
  }
}

void main() {
  Future<_DelayedConnectController> openHome(
    WidgetTester tester, {
    bool reduce = false,
    TrosThemePreference theme = TrosThemePreference.inkBlack,
  }) async {
    final controller = _DelayedConnectController();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [trosProvider.overrideWith(() => controller)],
        child: MaterialApp(
          theme: TrosTheme.build(theme),
          home: TrosL10nScope(
            language: AppLanguage.ru,
            reduceAnimations: reduce,
            child: const TrosShell(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    return controller;
  }

  Future<void> frames(WidgetTester tester, int count) async {
    for (var i = 0; i < count; i++) {
      await tester.pump(const Duration(milliseconds: 20));
    }
  }

  testWidgets(
    'the last orange frame precedes validation and repeated clicks are ignored',
    (tester) async {
      final controller = await openHome(tester);
      final knot = find.byType(TrosPowerButton);
      await tester.tap(find.text('Подключить'));
      await tester.pump();
      expect(tester.widget<TrosPowerButton>(knot).phase, VpnPhase.preparing);
      expect(find.text('Подготовка…'), findsOneWidget);
      expect(find.text('Подключено'), findsNothing);
      await frames(tester, 12);
      await tester.tap(knot);
      await frames(tester, 5);
      expect(controller.requests, 0);
      await frames(tester, 2);
      expect(controller.requests, 1);
      await tester.tap(knot);
      await tester.pump(const Duration(milliseconds: 550));
      expect(controller.requests, 1);
      controller.report(VpnPhase.connecting);
      await tester.pump();
      expect(tester.widget<TrosPowerButton>(knot).phase, VpnPhase.connecting);
      controller.report(VpnPhase.connected);
      controller.ready.complete();
      await tester.pumpAndSettle();
      expect(tester.widget<TrosPowerButton>(knot).phase, VpnPhase.connected);
      expect(find.text('Подключено'), findsOneWidget);
    },
  );

  testWidgets(
    'a rejected preflight restores the inactive control without a connection',
    (tester) async {
      final controller = await openHome(
        tester,
        theme: TrosThemePreference.paperWhite,
      );
      final knot = find.byType(TrosPowerButton);
      await tester.tap(knot);
      await tester.pump();
      expect(tester.widget<TrosPowerButton>(knot).phase, VpnPhase.preparing);
      await frames(tester, 19);
      expect(controller.requests, 1);
      controller.report(VpnPhase.error);
      controller.ready.complete();
      await tester.pumpAndSettle();
      expect(tester.widget<TrosPowerButton>(knot).phase, VpnPhase.error);
      expect(find.text('Подключено'), findsNothing);
    },
  );

  testWidgets('reduced motion sends the command on the first frame', (
    tester,
  ) async {
    final controller = await openHome(tester, reduce: true);
    await tester.tap(find.byType(TrosPowerButton));
    await tester.pump();
    expect(controller.requests, 1);
    controller.ready.complete();
    await tester.pumpAndSettle();
  });

  testWidgets('switching tabs during the dye keeps one accepted click', (
    tester,
  ) async {
    final controller = await openHome(tester);
    await tester.tap(find.byType(TrosPowerButton));
    await tester.pump();
    await frames(tester, 3);
    await tester.tap(find.text('Логи'));
    await tester.pump();
    expect(controller.requests, 1);
    await tester.tap(find.text('Главная'));
    await tester.pump();
    await tester.tap(find.byType(TrosPowerButton));
    await tester.pump(const Duration(seconds: 1));
    expect(controller.requests, 1);
    controller.ready.complete();
    await tester.pumpAndSettle();
  });

  testWidgets('paused rendering cannot leave the command pending forever', (
    tester,
  ) async {
    final controller = await openHome(tester);
    await tester.tap(find.byType(TrosPowerButton));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 550));
    expect(controller.requests, 1);
    await frames(tester, 20);
    expect(controller.requests, 1);
    controller.ready.complete();
    await tester.pumpAndSettle();
  });

  for (final switchProfile in [false, true]) {
    testWidgets(
      'a pending click cannot toggle a ${switchProfile ? "new profile" : "tray connection"}',
      (tester) async {
        final controller = await openHome(tester);
        await tester.tap(find.byType(TrosPowerButton));
        await tester.pump();
        await frames(tester, 4);
        if (switchProfile) {
          controller.changeProfile();
        } else {
          controller.report(VpnPhase.connected);
        }
        await tester.pumpAndSettle();
        await tester.pump(const Duration(seconds: 1));
        expect(controller.requests, 0);
      },
    );
  }

  testWidgets(
    'Minimum desktop window keeps the ping and an interruptible profile menu',
    (tester) async {
      tester.view.physicalSize = const Size(820, 580);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(
        ProviderScope(
          overrides: [trosProvider.overrideWith(_FakeTrosController.new)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.paperWhite),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pumpAndSettle();
      final selector = find.text('Авто · Helsinki-Demo1-443-Chrome');
      final alternate = find.text('Demo-Hy2-Backup');
      expect(find.text('30 ± 4 мс'), findsOneWidget);
      await tester.tap(selector);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 45));
      await tester.tap(selector);
      await tester.pump(const Duration(milliseconds: 25));
      await tester.tap(selector);
      await tester.pumpAndSettle();
      expect(alternate, findsOneWidget);
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(alternate, findsNothing);
      await tester.tap(find.text('Быстрые настройки'));
      await tester.pumpAndSettle();
      expect(find.text('Выходной узел'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('Empty Home screen slides out inline add-profile dropdown', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(980, 680);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [trosProvider.overrideWith(_EmptyTrosController.new)],
        child: MaterialApp(
          theme: TrosTheme.build(TrosThemePreference.inkBlack),
          home: const TrosShell(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Ping pill is hidden when no profiles exist
    expect(find.text('Проверить пинг'), findsNothing);
    expect(find.text('Нет профилей — нажмите для добавления'), findsOneWidget);
    expect(find.text(TrosStrings.appVersion.replaceFirst('-beta', ' бета')), findsOneWidget);

    // The primary action opens the same import menu as the empty selector.
    expect(find.byIcon(Icons.add_rounded), findsNothing);
    await tester.tap(find.text('Добавить профиль'));
    await tester.pumpAndSettle();
    expect(find.text('Вставить из буфера обмена'), findsOneWidget);
    expect(find.text('Добавить подписку по URL'), findsOneWidget);

    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Нет профилей — нажмите для добавления'));
    await tester.pumpAndSettle();
    expect(find.text('Вставить из буфера обмена'), findsOneWidget);
  });

  testWidgets(
    'Renders all redesigned tabs, inline dropdown, sub-pages and modals cleanly',
    (tester) async {
      tester.view.physicalSize = const Size(980, 680);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [trosProvider.overrideWith(_FakeTrosController.new)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pump(const Duration(milliseconds: 200));

      // 1. Home screen (connected state with Auto Select bar + bottom server card)
      const autoBarText = 'Авто · Helsinki-Demo1-443-Chrome · 30 ± 4 мс';
      expect(find.text(autoBarText), findsOneWidget);
      expect(find.text('Helsinki-Demo1-443-Chrome'), findsOneWidget);
      expect(find.text('Подключено'), findsOneWidget);
      expect(find.text('30 ± 4 мс'), findsOneWidget);
      expect(find.text('Быстрые настройки'), findsOneWidget);

      // Open inline profile dropdown underneath selector bar
      await tester.tap(find.text(autoBarText));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Автовыбор · Самый стабильный'), findsOneWidget);
      expect(find.text('Demo-Hy2-Backup'), findsOneWidget);
      // Close dropdown by tapping bar again
      await tester.tap(find.text(autoBarText));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 250));

      // Open Quick Settings sheet and verify Hiddify-style layout + real interactions
      await tester.tap(find.text('Быстрые настройки'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text('Прокси'), findsOneWidget);
      expect(find.text('Системный\nпрокси'), findsOneWidget);
      expect(find.text('Туннель'), findsOneWidget);
      expect(find.text('Общий доступ к подключению'), findsOneWidget);
      expect(find.text('Выходной узел'), findsOneWidget);
      expect(find.text('После основного сервера'), findsOneWidget);
      expect(find.text('Входной узел'), findsOneWidget);
      expect(find.text('Перед основным сервером'), findsOneWidget);
      expect(find.text('Выключено'), findsNWidgets(2));
      expect(find.text('Движок (ядро)'), findsNothing);

      // Select tunnel mode & real LAN sharing switch
      await tester.tap(find.text('Туннель'));
      await tester.pump(const Duration(milliseconds: 150));
      await tester.tap(find.text('Общий доступ к подключению'));
      await tester.pump(const Duration(milliseconds: 150));
      expect(find.textContaining('Порт 12338'), findsOneWidget);
      await tester.tap(find.text('Общий доступ к подключению'));
      await tester.pump(const Duration(milliseconds: 150));

      // Open the exit node dropdown & pick eligible profile ('Demo-Hy2-Backup'), then reset to Off
      await tester.tap(find.text('Выходной узел'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text('Cloudflare WARP'), findsOneWidget);
      await tester.tap(find.text('Demo-Hy2-Backup').last);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text('Выключено'), findsOneWidget);
      expect(find.text('Demo-Hy2-Backup'), findsOneWidget);
      await tester.tap(find.text('Выходной узел'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.text('Выключено').last);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text('Выключено'), findsNWidgets(2));

      // Reset mode back to System Proxy and dismiss bottom sheet by tapping barrier
      await tester.tap(find.text('Системный\nпрокси'));
      await tester.pump(const Duration(milliseconds: 150));
      await tester.tapAt(const Offset(20, 20));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));

      // 2. Profiles screen + Add Profile modal
      await tester.tap(find.text('Профили').first);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Добавить профиль'), findsOneWidget);
      expect(find.text('Demo-Hy2-Backup'), findsOneWidget);

      await tester.tap(find.text('Добавить профиль'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.text('Вставить из буфера обмена'), findsOneWidget);
      await tester.tap(find.byIcon(Icons.close_rounded).last);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));

      // 3. Settings screen + all 9 Hiddify-matching sub-pages
      await tester.tap(find.text('Настройки').first);
      await tester.pump(const Duration(milliseconds: 200));

      // Verify all 13 Hiddify General items & dialogs cleanly
      await tester.tap(find.text('Общие'));
      await tester.pump(const Duration(milliseconds: 200));
      for (final label in [
        'Язык',
        'Тема оформления',
        'Включить аналитику',
        'Меньше анимации',
        'При закрытии окна',
        'Запускать при входе в систему',
        'Запускать свернутым',
        'Ограничение памяти',
        'URL для теста соединения',
        'Объём теста скорости',
        'Тест скорости',
        'Порт Clash API',
        'Использовать TLS системы, если доступен',
        'Trusted root certificates',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      // Verify prominent inline 25 / 50 / 100 MB speed test volume pills directly in General
      await tester.ensureVisible(find.text('Объём теста скорости'));
      await tester.pump();
      expect(find.text('25 МБ'), findsOneWidget);
      expect(find.text('50 МБ'), findsOneWidget);
      expect(find.text('100 МБ'), findsOneWidget);
      await tester.tap(find.text('100 МБ'));
      await tester.pump(const Duration(milliseconds: 200));

      // Open Speed test dialog and close
      await tester.tap(find.text('Тест скорости'));
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Объём теста'), findsOneWidget);
      expect(find.text('Быстрый (25 МБ)'), findsOneWidget);
      expect(find.text('Стандарт (50 МБ)'), findsOneWidget);
      expect(find.text('Точный (100 МБ)'), findsOneWidget);
      await tester.tap(find.text('Отмена'));
      await tester.pump(const Duration(milliseconds: 250));

      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Device settings stay above the new expandable hardware section.
      await tester.tap(find.text('Устройство'));
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.text('Устройство'), findsOneWidget);
      for (final label in [
        'User agent подписки',
        'Отправлять ID устройства (HWID)',
        'Свой ID устройства для каждого провайдера',
        'ID устройства (HWID)',
        'Публичный ключ шифрования конфигов',
        if (Platform.isWindows) 'Мой компьютер',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      expect(find.text('a1b2c3d4e5f60718293a4b5c6d7e8f90'), findsOneWidget);
      expect(
        find.text('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'),
        findsOneWidget,
      );

      // Open User-Agent dialog -> verify quick presets (Tros / HiddifyNext / ClashMeta)
      await tester.ensureVisible(find.text('User agent подписки'));
      await tester.pump();
      await tester.tap(find.text('User agent подписки'));
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Tros'), findsOneWidget);
      expect(find.text('HiddifyNext'), findsOneWidget);
      expect(find.text('ClashMeta'), findsOneWidget);
      await tester.tap(find.text('Отмена'));
      await tester.pump(const Duration(milliseconds: 250));

      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Verify Chain (Цепь) visual pipeline, loop-protected profile picker & WARP dialog
      await tester.tap(find.text('Цепь'));
      await tester.pump(const Duration(milliseconds: 200));
      for (final stage in [
        'Приложение',
        'Выходной узел',
        'Основной профиль',
        'Входной узел',
        'Интернет',
        'Конечный IP',
      ]) {
        final f = find.text(stage);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }

      // Open the exit node selector -> verify WARP & cascade profile (excluding main profile)
      await tester.tap(find.text('Отключить').first);
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Cloudflare WARP'), findsOneWidget);
      expect(find.text('Другой профиль (Каскад)'), findsOneWidget);
      expect(find.text('Demo-Hy2-Backup'), findsOneWidget);
      // Main profile Helsinki-Demo1-443-Chrome must NOT appear as a selectable chain option inside dialog
      expect(
        find.text('Helsinki-Demo1-443-Chrome'),
        findsOneWidget,
      ); // only on stage 3 behind barrier
      await tester.tap(find.text('Отключить').last);
      await tester.pump(const Duration(milliseconds: 250));

      // Open WARP settings gear dialog and close
      await tester.tap(find.byIcon(Icons.settings_outlined));
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Настройки Cloudflare WARP'), findsOneWidget);
      await tester.tap(find.text('Отмена'));
      await tester.pump(const Duration(milliseconds: 250));

      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Verify Hiddify 6.0 Kill switch page (hero card, 4 bullets, 4 options, firewall status & leak check)
      await tester.tap(find.text('Kill switch'));
      await tester.pump(const Duration(milliseconds: 200));
      for (final label in [
        'Выключен',
        'Как это защищает',
        'Параметры',
        'Блокировка через брандмауэр',
        'Разрешить локальную сеть',
        'Удерживайте для остановки',
        'Показывать в быстрых настройках',
        'Проверить утечки',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Open Auto select (Hiddify 6.0 parity: 6 goals + interval + footnotes)
      final autoSelectTile = find.text('Автовыбор');
      await tester.ensureVisible(autoSelectTile);
      await tester.pump();
      await tester.tap(autoSelectTile);
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Автовыбор'), findsOneWidget);
      for (final label in [
        'Цель',
        'Самый быстрый',
        'Самый стабильный',
        'Распределение',
        'Первый рабочий',
        'Игры',
        'Стриминг',
        'Проверять серверы каждые',
        '10 минут — по умолчанию для этой цели',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Open Routing (Hiddify 6.0 pure Russian parity + AmneziaVPN Split Tunneling)
      final routingTile = find.text('Маршрутизация');
      await tester.ensureVisible(routingTile);
      await tester.pump();
      await tester.tap(routingTile);
      await tester.pump(const Duration(milliseconds: 250));
      for (final label in [
        'Автовыбор',
        'Раздельное туннелирование',
        'Определять адрес назначения',
        'IPv6',
        'Блокировать QUIC',
        'По подписке',
        'Локальная сеть напрямую',
        'Сайты РФ и банки',
        'Службы Microsoft',
        'Блокировка рекламы и вирусов',
        'Добавить правило',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      // Verify no untranslated English leaks on RU Routing screen
      expect(find.text('Block QUIC'), findsNothing);
      expect(find.text('By subscription'), findsNothing);
      expect(find.textContaining('domain_suffix'), findsNothing);

      // Navigate into AmneziaVPN-style Split Tunneling sub-screen
      final splitRow = find.text('Раздельное туннелирование');
      await tester.ensureVisible(splitRow);
      await tester.pump();
      await tester.tap(splitRow);
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Сайты (0)'), findsOneWidget);
      expect(find.text('Приложения (0)'), findsOneWidget);
      expect(find.text('Раздельное туннелирование сайтов'), findsOneWidget);
      // Switch to Apps tab
      await tester.tap(find.text('Приложения (0)'));
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.text('Раздельное туннелирование приложений'), findsOneWidget);
      // Back returns to Routing, second Back returns to Settings list
      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.text('Блокировать QUIC'), findsOneWidget);
      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Verify Hiddify 6.0 DNS page (5 pure-RU rows, presets + validator dialog, ⋮ cache menu, no IPv6/Bootstrap clutter)
      final dnsFinder = find.text('DNS');
      await tester.ensureVisible(dnsFinder);
      await tester.pump();
      await tester.tap(dnsFinder);
      await tester.pump(const Duration(milliseconds: 200));

      for (final label in [
        'Удалённый DNS',
        'tcp://1.1.1.1',
        'Стратегия домена удалённого DNS',
        'Включить поддельный DNS',
        'Распознаватель исходящего сервера (напрямую)',
        '77.88.8.8',
        'Стратегия исходящего домена',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      expect(find.text('Bootstrap DNS'), findsNothing);
      expect(find.text('Политика IPv6'), findsNothing);

      // Open Remote DNS dialog -> verify quick presets, test button, and live validator
      await tester.tap(find.text('Удалённый DNS'));
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Быстрые пресеты'), findsOneWidget);
      expect(find.text('Проверить'), findsOneWidget);
      expect(find.text('AdGuard (без рекламы) · DoH'), findsOneWidget);
      // Enter invalid http:// scheme -> validator shows error message
      await tester.enterText(
        find.byType(TextField),
        'http://1.1.1.1/dns-query',
      );
      await tester.pump(const Duration(milliseconds: 100));
      expect(
        find.text(
          'Для DoH требуется защищённый протокол https:// (не http://).',
        ),
        findsOneWidget,
      );
      await tester.tap(find.text('Отмена'));
      await tester.pump(const Duration(milliseconds: 250));

      // Open ⋮ menu on DNS page -> verify Clear DNS cache & Reset DNS settings
      await tester.tap(find.byIcon(Icons.more_vert_rounded));
      await tester.pumpAndSettle();
      expect(find.text('Очистить кэш DNS'), findsOneWidget);
      expect(find.text('Сбросить настройки DNS'), findsOneWidget);
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();

      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Verify Hiddify 6.0 Inbounds (Входящие) page: all 10 items, port conflict validator, ⋮ menu
      final inbFinder = find.text('Входящие');
      await tester.ensureVisible(inbFinder);
      await tester.pump();
      await tester.tap(inbFinder);
      await tester.pump(const Duration(milliseconds: 200));

      for (final label in [
        'Режим службы',
        'Строгая маршрутизация',
        'Реализация TUN',
        'Локальный прокси',
        'Порт прокси (SOCKS5/4, HTTP)',
        'Оставлять открытым в режиме TUN',
        'Требовать пароль',
        'Общий доступ в локальной сети',
        'Доступ по локальной сети с паролем',
        'Порт общего доступа',
        'Пароль прокси',
        'Другие порты',
        'Локальный порт direct',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      expect(find.text('Доступ из локальной сети (Allow LAN)'), findsNothing);

      // Open Proxy port dialog -> enter colliding LAN sharing port (12338) -> validator catches conflict!
      final portRow = find.text('Порт прокси (SOCKS5/4, HTTP)');
      await tester.ensureVisible(portRow);
      await tester.pump();
      await tester.tap(portRow);
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Проверить'), findsOneWidget);
      await tester.enterText(find.byType(TextField), '12338');
      await tester.pump(const Duration(milliseconds: 100));
      expect(
        find.text('Конфликт с портом общего доступа (12338).'),
        findsOneWidget,
      );
      await tester.tap(find.text('Отмена'));
      await tester.pump(const Duration(milliseconds: 250));

      // Open ⋮ menu on Inbounds page -> verify Regenerate password & Reset inbound settings
      await tester.tap(find.byIcon(Icons.more_vert_rounded));
      await tester.pumpAndSettle();
      expect(find.text('Перегенерировать пароль прокси'), findsOneWidget);
      expect(find.text('Сбросить настройки входящих'), findsOneWidget);
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();

      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // Verify TLS tricks (Хитрости TLS) — Hiddify 6.0 rows + ECH + sing-box mode + Additional uTLS/Mux
      final tlsCat = find.text('Хитрости TLS');
      await tester.ensureVisible(tlsCat);
      await tester.pump();
      await tester.tap(tlsCat);
      await tester.pump(const Duration(milliseconds: 200));

      for (final label in [
        'Включить фрагментацию',
        'Пакеты фрагментации',
        'Размер фрагмента',
        'Задержка фрагмента',
        'Режим фрагментации sing-box',
        'Включить смешанный регистр SNI',
        'Шифрование SNI (ECH)',
        'Дополнительно',
        'Отпечаток uTLS',
        'Мультиплексирование + padding',
      ]) {
        final f = find.text(label);
        await tester.ensureVisible(f);
        await tester.pump();
        expect(f, findsOneWidget);
      }
      // Removed legacy Sniffing toggle & fake ClientHello padding must not appear
      expect(find.text('Определение доменов (Sniffing)'), findsNothing);
      expect(find.text('Включить padding'), findsNothing);

      // Enable fragmentation -> subtle plain-text compatibility note appears (VLESS+REALITY prioritizes Xray finalmask.tcp)
      final enableFragRow = find.text('Включить фрагментацию');
      await tester.ensureVisible(enableFragRow);
      await tester.pump();
      await tester.tap(enableFragRow);
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.textContaining('finalmask'), findsOneWidget);

      final fragSizeRow = find.text('Размер фрагмента');
      await tester.ensureVisible(fragSizeRow);
      await tester.pump();
      await tester.tap(fragSizeRow);
      await tester.pump(const Duration(milliseconds: 250));
      await tester.enterText(find.byType(TextField), '50-10');
      await tester.pump(const Duration(milliseconds: 100));
      expect(
        find.text('Минимум (50) не может быть больше максимума (10)'),
        findsOneWidget,
      );
      await tester.tap(find.text('Отмена'));
      await tester.pump(const Duration(milliseconds: 250));

      // Open ⋮ menu on TLS tricks -> verify curated presets & Reset
      await tester.tap(find.byIcon(Icons.more_vert_rounded));
      await tester.pumpAndSettle();
      expect(find.text('Пресет: Hiddify стандарт'), findsOneWidget);
      expect(find.text('Пресет: Первые 3 пакета'), findsOneWidget);
      expect(find.text('Пресет: Быстрый'), findsOneWidget);
      expect(find.text('Сбросить настройки TLS'), findsOneWidget);
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();

      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pump(const Duration(milliseconds: 200));

      // 4. Logs screen
      await tester.tap(find.text('Логи').first);
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.text('События (0)'), findsOneWidget);

      // 5. About screen
      await tester.tap(find.text('О программе').first);
      await tester.pump(const Duration(milliseconds: 200));
      expect(_aboutVersion(), findsOneWidget);
      expect(
        find.text(Platform.isWindows ? 'Проверить обновления' : 'Проверить установленные ядра'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'English localization translates Home dropdown and all tabs cleanly',
    (tester) async {
      tester.view.physicalSize = const Size(980, 680);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [trosProvider.overrideWith(_EmptyTrosController.new)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            builder: (context, child) => TrosL10nScope(
              language: AppLanguage.en,
              reduceAnimations: false,
              child: child!,
            ),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Home'), findsOneWidget);
      expect(find.text('No profiles — tap to add'), findsOneWidget);
      await tester.tap(find.text('No profiles — tap to add'));
      await tester.pumpAndSettle();
      expect(find.text('Paste from clipboard'), findsOneWidget);
      expect(find.text('Add subscription by URL'), findsOneWidget);
      expect(find.text('Enter link manually'), findsOneWidget);
      expect(find.text('Raw config (JSON / YAML)'), findsOneWidget);

      await tester.tap(find.text('Profiles').first);
      await tester.pumpAndSettle();
      expect(find.text('No profiles added yet'), findsOneWidget);

      await tester.tap(find.text('Settings').first);
      await tester.pumpAndSettle();
      expect(find.text('Device info'), findsOneWidget);
      expect(find.text('Auto select'), findsOneWidget);

      await tester.tap(find.text('Logs').first);
      await tester.pumpAndSettle();
      expect(find.text('Events (0)'), findsOneWidget);

      await tester.tap(find.text('About').first);
      await tester.pumpAndSettle();
      expect(_aboutVersion(english: true), findsOneWidget);
    },
  );

  testWidgets(
    'Home shows Kill Switch network-blocked banner when disconnected and enforces Hold-to-Stop when connected',
    (tester) async {
      tester.view.physicalSize = const Size(980, 680);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      // The setting alone is not evidence that the filters are active.
      final blocked = _KillSwitchBlockedController();
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            trosProvider.overrideWith(() => blocked),
          ],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Защита Kill Switch не подтверждена. Проверьте службу Windows.'), findsOneWidget);
      expect(find.text('Выключить'), findsNothing);
      blocked.confirmFilters();
      await tester.pump();
      expect(
        find.text('Kill Switch блокирует доступ в интернет вне туннеля'),
        findsOneWidget,
      );
      expect(find.text('Выключить'), findsOneWidget);

      // 2. Connected with Kill Switch + Hold to stop -> short tap does NOT disconnect, shows hint
      final holdCtrl = _HoldToStopConnectedController();
      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('ks-hold'),
          overrides: [trosProvider.overrideWith(() => holdCtrl)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.text('Kill Switch блокирует доступ в интернет вне туннеля'), findsNothing);

      // A short tap on the rope is blocked and shows the 1.5s hold hint.
      await tester.tap(find.byType(TrosPowerButton));
      await tester.pump(const Duration(milliseconds: 250));
      expect(holdCtrl.toggleCalls, 0);
      expect(
        find.text('Удерживайте кнопку 1,5 с для отключения'),
        findsOneWidget,
      );

      // Holding down for >1.5s completes the ring and triggers disconnect!
      final center = tester.getCenter(find.byType(TrosPowerButton));
      final gesture = await tester.startGesture(center);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 1600));
      await gesture.up();
      await tester.pump(const Duration(milliseconds: 100));
      expect(holdCtrl.toggleCalls, 1);
    },
  );

  testWidgets(
    'Home displays Auto select live ping/jitter bar & dropdown Auto row',
    (tester) async {
      tester.view.physicalSize = const Size(980, 680);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('home-auto-select'),
          overrides: [trosProvider.overrideWith(_FakeTrosController.new)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pump(const Duration(milliseconds: 250));

      // Top bar shows Auto + active node + live ping/jitter
      expect(
        find.text('Авто · Helsinki-Demo1-443-Chrome · 30 ± 4 мс'),
        findsOneWidget,
      );
      // The server row also reflects jitter.
      expect(find.text('30 ± 4 мс'), findsOneWidget);

      // Open top dropdown -> top row is Auto select · Most stable
      await tester.tap(
        find.text('Авто · Helsinki-Demo1-443-Chrome · 30 ± 4 мс'),
      );
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Автовыбор · Самый стабильный'), findsOneWidget);
    },
  );

  testWidgets(
    'window controls highlight up to the edge without moving the header',
    (tester) async {
      tester.view.devicePixelRatio = 1.25;
      addTearDown(tester.view.reset);
      final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
      await mouse.addPointer(location: const Offset(200, 200));
      addTearDown(mouse.removePointer);
      const controls = [
        Icons.close_rounded,
        Icons.crop_square_rounded,
        Icons.remove_rounded,
      ];

      for (final (width, height) in [(980.0, 68.0), (820.0, 60.0)]) {
        tester.view.physicalSize = Size(width, 680) * 1.25;
        await openHome(tester);
        final logo = tester.getCenter(find.text('tros'));
        final home = tester.getCenter(find.text('Главная'));
        for (final (index, icon) in controls.indexed) {
          final glyph = find.byIcon(icon);
          final button = find.ancestor(
            of: glyph,
            matching: find.byType(AnimatedContainer),
          );
          final right = width - 40 * index;
          await mouse.moveTo(Offset(right - 1, 1));
          await tester.pumpAndSettle();
          expect(
            tester.getRect(button),
            Rect.fromLTRB(right - 40, 0, right, height),
          );
          expect(tester.getCenter(glyph), Offset(right - 20, height / 2));
          final box = find.descendant(
            of: button,
            matching: find.byType(DecoratedBox),
          );
          final paint =
              tester.widget<DecoratedBox>(box).decoration as BoxDecoration;
          expect(paint.borderRadius, isNull);
          expect(
            paint.color,
            index == 0
                ? const Color(0xFFC42B1C)
                : tester.element(glyph).mono.surfaceHover,
          );
          expect(tester.getCenter(find.text('tros')), logo);
          expect(tester.getCenter(find.text('Главная')), home);
        }
      }
    },
  );

  testWidgets(
    'The mode opens status from Home and the titlebar has only window controls',
    (tester) async {
      tester.view.physicalSize = const Size(980, 680);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('persistent-header-actions'),
          overrides: [trosProvider.overrideWith(_EmptyTrosController.new)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      for (final tab in ['Профили', 'Настройки', 'Логи', 'О программе']) {
        await tester.tap(find.text(tab).first);
        await tester.pumpAndSettle();
        expect(find.byTooltip('Статус, внешний IP и конфиг'), findsNothing);
        expect(find.byTooltip('Добавить профиль'), findsNothing);
      }
      expect(find.text('tros'), findsNWidgets(2));
      expect(_aboutVersion(), findsOneWidget);
      expect(find.text('tros для Windows'), findsNothing);
      expect(find.byType(TrosBrandIcon), findsNWidgets(2));
      await tester.tap(find.text('Главная').first);
      await tester.pumpAndSettle();
      expect(find.byTooltip('Статус, внешний IP и конфиг'), findsOneWidget);
      expect(find.byIcon(Icons.shield_outlined), findsNothing);
      await tester.tap(find.text('Системный прокси'));
      await tester.pumpAndSettle();
      expect(find.text('Состояние соединения'), findsOneWidget);
      await tester.tap(find.byIcon(Icons.close_rounded).last);
      await tester.pumpAndSettle();
      expect(
        find.text('Нет профилей — нажмите для добавления'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'P3.3: ProfileEditorDialog preserves preferredCore, validates address/port, and reverts amneziaWg -> wireguard',
    (tester) async {
      tester.view.physicalSize = const Size(1100, 820);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      ServerProfile? savedResult;

      final xrayNode = ServerProfile(
        id: 'ed-1',
        name: 'Custom Xray',
        protocol: VpnProtocol.vless,
        address: '198.51.100.1',
        port: 443,
        preferredCore: VpnCoreType.xray,
        createdAt: DateTime(2026),
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: TrosTheme.build(TrosThemePreference.inkBlack),
          home: Scaffold(
            body: Builder(
              builder: (ctx) => Center(
                child: ElevatedButton(
                  onPressed: () async {
                    savedResult = await showProfileEditorDialog(ctx, xrayNode);
                  },
                  child: const Text('Open'),
                ),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();

      // Port 0 rejected.
      await tester.enterText(find.widgetWithText(TextField, '443'), '0');
      await tester.tap(find.text('Сохранить'));
      await tester.pumpAndSettle();
      expect(find.textContaining('корректный порт'), findsOneWidget);
      expect(savedResult, isNull);

      // Empty address rejected.
      await tester.enterText(
        find.widgetWithText(TextField, '198.51.100.1'),
        '',
      );
      await tester.enterText(find.widgetWithText(TextField, '0'), '443');
      await tester.tap(find.text('Сохранить'));
      await tester.pumpAndSettle();
      expect(find.textContaining('адрес сервера'), findsOneWidget);
      expect(savedResult, isNull);

      // Valid address saves and preserves preferredCore == xray.
      await tester.enterText(find.byType(TextField).at(1), '198.51.100.2');
      await tester.tap(find.text('Сохранить'));
      await tester.pumpAndSettle();
      expect(savedResult, isNotNull);
      expect(savedResult!.address, '198.51.100.2');
      expect(savedResult!.port, 443);
      expect(savedResult!.preferredCore, VpnCoreType.xray);

      // Clearing all AWG fields reverts amneziaWg -> wireguard.
      savedResult = null;
      final awgNode = ServerProfile(
        id: 'ed-awg',
        name: 'AWG Node',
        protocol: VpnProtocol.amneziaWg,
        address: '198.51.100.55',
        port: 51820,
        uuidOrPassword: 'PRIV=',
        publicKey: 'PUB=',
        extraParams: const {'Jc': '4'},
        preferredCore: VpnCoreType.amneziaWg,
        createdAt: DateTime(2026),
      );

      await tester.pumpWidget(
        MaterialApp(
          key: const ValueKey('awg-editor-test'),
          theme: TrosTheme.build(TrosThemePreference.inkBlack),
          home: Scaffold(
            body: Builder(
              builder: (ctx) => Center(
                child: ElevatedButton(
                  onPressed: () async {
                    savedResult = await showProfileEditorDialog(ctx, awgNode);
                  },
                  child: const Text('OpenAWG'),
                ),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('OpenAWG'));
      await tester.pumpAndSettle();

      final jcField = find.widgetWithText(TextField, '4');
      await tester.ensureVisible(jcField);
      await tester.enterText(jcField, '');
      await tester.tap(find.text('Сохранить'));
      await tester.pumpAndSettle();
      expect(savedResult, isNotNull);
      expect(savedResult!.protocol, VpnProtocol.wireguard);
      expect(savedResult!.extraParams.containsKey('Jc'), isFalse);
      expect(savedResult!.preferredCore, VpnCoreType.amneziaWg);
    },
  );

  testWidgets(
    'P3.3: ProfilesScreen search clear button resets TextEditingController text',
    (tester) async {
      tester.view.physicalSize = const Size(1000, 700);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [trosProvider.overrideWith(_Package6UiTestController.new)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const Scaffold(body: ProfilesScreen()),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byIcon(Icons.search_rounded));
      await tester.pumpAndSettle();

      final searchField = find.byType(TextField);
      await tester.enterText(searchField, 'Helsinki');
      await tester.pumpAndSettle();
      expect(
        tester.widget<TextField>(searchField).controller?.text,
        'Helsinki',
      );

      await tester.tap(find.byIcon(Icons.close_rounded));
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(searchField).controller?.text, isEmpty);
    },
  );

  testWidgets(
    'P3.3: LogsScreen highlights uppercase Mihomo PROXY outbound badge',
    (tester) async {
      tester.view.physicalSize = const Size(1000, 700);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [trosProvider.overrideWith(_Package6UiTestController.new)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const Scaffold(body: LogsScreen()),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.textContaining('Соединения'));
      await tester.pumpAndSettle();

      final proxyBadge = tester.widget<MonoBadge>(
        find.widgetWithText(MonoBadge, 'PROXY'),
      );
      expect(proxyBadge.inverted, isTrue);
      expect(proxyBadge.subtle, isFalse);

      final directBadge = tester.widget<MonoBadge>(
        find.widgetWithText(MonoBadge, 'DIRECT'),
      );
      expect(directBadge.inverted, isFalse);
      expect(directBadge.subtle, isTrue);
    },
  );

  testWidgets('Routing offers three modes and never weakens an active tunnel', (tester) async {
    tester.view.physicalSize = const Size(1020, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(ProviderScope(
      overrides: [trosProvider.overrideWith(_NativeXrayUiController.new)],
      child: MaterialApp(
        theme: TrosTheme.build(TrosThemePreference.inkBlack),
        home: const Scaffold(body: SettingsScreen()),
      ),
    ));
    await tester.pumpAndSettle();
    final routing = find.text('Маршрутизация');
    await tester.ensureVisible(routing);
    await tester.tap(routing);
    await tester.pumpAndSettle();
    final current = find.text('Весь трафик');
    await tester.ensureVisible(current);
    await tester.tap(current);
    await tester.pumpAndSettle();
    expect(find.text('По правилам'), findsOneWidget);
    expect(find.byType(PopupMenuItem<RoutingMode>), findsNWidgets(3));
    await tester.tap(find.text('Строгая приватность'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Отключите туннель'), findsOneWidget);
    expect(current, findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('Xray TUN setting applies to the next session and explains Auto', (tester) async {
    tester.view.physicalSize = const Size(1020, 760);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(ProviderScope(
      overrides: [trosProvider.overrideWith(_NativeXrayUiController.new)],
      child: MaterialApp(
        theme: TrosTheme.build(TrosThemePreference.inkBlack),
        home: const Scaffold(body: SettingsScreen()),
      ),
    ));
    await tester.pumpAndSettle();
    final engine = find.text('Движок и ядра');
    await tester.ensureVisible(engine);
    await tester.tap(engine);
    await tester.pumpAndSettle();
    final control = find.byType(MonoSegmentedControl<XrayTunMode>);
    final container = ProviderScope.containerOf(tester.element(control));
    expect(container.read(trosProvider).settings.xrayTunMode, XrayTunMode.compatible);
    for (final (label, mode) in [
      ('Авто', XrayTunMode.auto),
      ('Прямой', XrayTunMode.native),
      ('Совместимый', XrayTunMode.compatible),
    ]) {
      await tester.tap(find.descendant(of: control, matching: find.text(label)));
      await tester.pumpAndSettle();
      expect(container.read(trosProvider).settings.xrayTunMode, mode);
      expect(container.read(trosProvider).runtime.nativeXrayTun, isTrue);
      expect(find.text('Изменения вступят в силу при следующем подключении.'), findsOneWidget);
      if (mode == XrayTunMode.auto) {
        expect(find.textContaining('Совместимый ·'), findsOneWidget);
      }
      expect(tester.takeException(), isNull);
    }
  }, skip: !Platform.isWindows);

  testWidgets('inspector uses the active native session after a settings change', (tester) async {
    tester.view.physicalSize = const Size(1020, 760);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(ProviderScope(
      overrides: [trosProvider.overrideWith(_NativeXrayUiController.new)],
      child: MaterialApp(
        theme: TrosTheme.build(TrosThemePreference.paperWhite),
        home: const TrosShell(),
      ),
    ));
    await tester.pump(const Duration(milliseconds: 250));
    await tester.tap(find.text('TUN'));
    await tester.pump(const Duration(milliseconds: 250));
    expect(find.text('Xray Native'), findsOneWidget);
    expect(find.text('sing-box → Xray'), findsNothing);
    expect(tester.takeException(), isNull);
  }, skip: !Platform.isWindows);

  testWidgets(
    'P3.3: SettingsScreen syncs TUN local proxy switches, guards Kill Switch mode, and confirms X25519 regen',
    (tester) async {
      tester.view.physicalSize = const Size(1020, 760);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final ctrl = _Package6UiTestController(
        initialSettings: const AppSettings(
          connectionMode: ConnectionMode.tun,
          localProxyEnabled: true,
          keepLocalProxyInTun: false,
          killSwitch: true,
          configEncryptionPublicKey: 'OLD_PUB_KEY_VALUE',
        ),
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [trosProvider.overrideWith(() => ctrl)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const Scaffold(body: SettingsScreen()),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // 1. Inbounds: local proxy switch is OFF in TUN when closed, toggling turns both on.
      final inbTile = find.text('Входящие');
      await tester.ensureVisible(inbTile);
      await tester.tap(inbTile);
      await tester.pumpAndSettle();

      expect(find.textContaining('закрыт в режиме TUN'), findsOneWidget);
      final mixedRow = find
          .ancestor(
            of: find.text('Порт прокси (SOCKS5/4, HTTP)'),
            matching: find.byType(Row),
          )
          .first;
      final mixedSwitch = find.descendant(
        of: mixedRow,
        matching: find.byType(MonoSwitch),
      );
      expect(tester.widget<MonoSwitch>(mixedSwitch).value, isFalse);

      await tester.tap(mixedSwitch);
      await tester.pumpAndSettle();
      expect(ctrl.state.settings.localProxyEnabled, isTrue);
      expect(ctrl.state.settings.keepLocalProxyInTun, isTrue);
      expect(find.textContaining('закрыт в режиме TUN'), findsNothing);

      // 2. Kill Switch blocks switching Service Mode to System Proxy with SnackBar warning.
      await tester.tap(find.text('Режим службы'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Системный прокси'));
      await tester.pumpAndSettle();
      expect(ctrl.state.settings.connectionMode, ConnectionMode.tun);
      expect(
        find.textContaining('Kill Switch требует режима TUN'),
        findsOneWidget,
      );

      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await tester.pumpAndSettle();

      // 3. Device info -> X25519 key regeneration requires confirmation dialog!
      await tester.tap(find.text('Устройство'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Публичный ключ шифрования конфигов'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Создать новую пару ключей'));
      await tester.pumpAndSettle();
      expect(find.text('Перегенерировать ключ шифрования?'), findsOneWidget);

      // Cancel -> key NOT regenerated.
      await tester.tap(find.text('Отмена'));
      await tester.pumpAndSettle();
      expect(ctrl.regenKeyCalls, 0);

      // Confirm -> key regenerated.
      await tester.tap(find.text('Создать новую пару ключей'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Перегенерировать'));
      await tester.pumpAndSettle();
      expect(ctrl.regenKeyCalls, 1);
      expect(find.text('FRESH_X25519_KEY'), findsWidgets);
    },
  );

  testWidgets(
    'P3.3: Connection status dialog shows runtime.activeMode and Subscription dialog shows loading spinner',
    (tester) async {
      tester.view.physicalSize = const Size(1020, 760);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final subCompleter = Completer<String?>();
      final ctrl = _Package6UiTestController(
        initialSettings: const AppSettings(
          connectionMode: ConnectionMode.systemProxy,
          killSwitch: true,
          keepLocalProxyInTun: false,
        ),
        initialRuntime: VpnRuntimeState(
          phase: VpnPhase.connected,
          activeProfileId: 'p1',
          activeCore: VpnCoreType.singBox,
          activeMode: ConnectionMode.tun,
          connectedAt: DateTime(2026),
        ),
        subCompleter: subCompleter,
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [trosProvider.overrideWith(() => ctrl)],
          child: MaterialApp(
            theme: TrosTheme.build(TrosThemePreference.inkBlack),
            home: const TrosShell(),
          ),
        ),
      );
      await tester.pump(const Duration(milliseconds: 250));

      // Open Connection Inspector dialog -> must show TUN (runtime.activeMode), NOT System Proxy!
      expect(find.byIcon(Icons.wifi_rounded), findsOneWidget);
      expect(find.byIcon(Icons.speed_rounded), findsNothing);
      expect(find.byIcon(Icons.network_check_rounded), findsNothing);
      expect(find.byIcon(Icons.verified_user_outlined), findsNothing);
      await tester.tap(find.text('TUN'));
      await tester.pump(const Duration(milliseconds: 250));
      expect(find.text('Состояние соединения'), findsOneWidget);
      expect(find.text('TUN (весь ПК)'), findsOneWidget);
      expect(find.textContaining('закрыт в режиме TUN'), findsOneWidget);
      await tester.tap(find.byIcon(Icons.close_rounded).last);
      await tester.pump(const Duration(milliseconds: 250));

      // Open Add Subscription dialog -> shows loading indicator while request is pending!
      await tester.tap(find.text('Профили').first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Добавить профиль'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      await tester.tap(find.text('Добавить подписку по URL'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));

      await tester.enterText(
        find.byType(TextField).last,
        'https://example.com/sub',
      );
      await tester.tap(find.text('Загрузить'));
      await tester.pump();
      expect(find.text('Загрузка подписки…'), findsOneWidget);

      // Complete with error -> dialog stays open showing error message.
      subCompleter.complete('HTTP 500');
      await tester.pump(const Duration(milliseconds: 200));
      expect(find.textContaining('HTTP 500'), findsOneWidget);
      expect(find.text('Загрузить'), findsOneWidget);
    },
  );
}

class _Package6UiTestController extends TrosController {
  _Package6UiTestController({
    this.initialSettings = const AppSettings(),
    this.initialRuntime,
    this.subCompleter,
  });

  final AppSettings initialSettings;
  final VpnRuntimeState? initialRuntime;
  final Completer<String?>? subCompleter;
  int regenKeyCalls = 0;

  @override
  TrosAppState build() {
    final now = DateTime(2026);
    return TrosAppState(
      initialized: true,
      settings: initialSettings,
      selectedProfileId: 'p1',
      runtime:
          initialRuntime ??
          VpnRuntimeState(
            phase: VpnPhase.connected,
            activeProfileId: 'p1',
            activeCore: VpnCoreType.mihomo,
            activeMode: ConnectionMode.systemProxy,
            connectedAt: now,
            activeConnections: const [
              ActiveConnection(
                id: 'c1',
                host: 'example.com',
                destinationIp: '93.184.216.34',
                destinationPort: '443',
                network: 'tcp',
                rule: 'MATCH',
                outbound: 'PROXY',
                processName: 'chrome.exe',
                downloadBytes: 1024,
                uploadBytes: 512,
              ),
              ActiveConnection(
                id: 'c2',
                host: '192.168.1.1',
                destinationIp: '192.168.1.1',
                destinationPort: '80',
                network: 'tcp',
                rule: 'GEOIP,LAN',
                outbound: 'DIRECT',
                processName: 'chrome.exe',
                downloadBytes: 128,
                uploadBytes: 64,
              ),
            ],
          ),
      profiles: [
        ServerProfile(
          id: 'p1',
          name: 'Helsinki Node',
          protocol: VpnProtocol.vless,
          address: '198.51.100.1',
          port: 443,
          createdAt: now,
        ),
        ServerProfile(
          id: 'p2',
          name: 'Frankfurt Node',
          protocol: VpnProtocol.trojan,
          address: '198.51.100.2',
          port: 443,
          createdAt: now,
        ),
      ],
    );
  }

  @override
  Future<void> updateSettings(
    AppSettings next, {
    bool reconnectIfActive = false,
  }) async {
    state = state.copyWith(settings: next);
  }

  @override
  Future<String> regenerateConfigEncryptionKey() async {
    regenKeyCalls++;
    state = state.copyWith(
      settings: state.settings.copyWith(
        configEncryptionPublicKey: 'FRESH_X25519_KEY',
      ),
    );
    return 'FRESH_X25519_KEY';
  }

  @override
  Future<String?> addSubscription({
    required String name,
    required String url,
  }) async {
    if (subCompleter != null) return subCompleter!.future;
    return null;
  }
}
