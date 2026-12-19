import 'package:circle_flags/circle_flags.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/app/l10n.dart';
import 'package:tros/data/services/speed_test_service.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/presentation/theme/tros_theme.dart';
import 'package:tros/presentation/widgets/mono_components.dart';
import 'package:tros/presentation/widgets/speed_test_pill_button.dart';

Widget _wrapTestApp(Widget child, {AppLanguage lang = AppLanguage.ru}) {
  return MaterialApp(
    theme: TrosTheme.build(TrosThemePreference.inkBlack),
    home: TrosL10nScope(
      language: lang,
      reduceAnimations: false,
      child: Scaffold(
        body: Center(child: SizedBox(width: 520, child: child)),
      ),
    ),
  );
}

void main() {
  group('CountryFlagBadge (vector circle_flags + fallback)', () {
    test('normalizes ISO alpha-2, aliases (UK -> gb), emoji flags, and rejects unknown codes', () {
      expect(CountryFlagBadge.normalizeCountryCode('FI'), 'fi');
      expect(CountryFlagBadge.normalizeCountryCode(' de '), 'de');
      expect(CountryFlagBadge.normalizeCountryCode('US'), 'us');
      expect(CountryFlagBadge.normalizeCountryCode('UK'), 'gb');
      expect(CountryFlagBadge.normalizeCountryCode('uk'), 'gb');
      expect(CountryFlagBadge.normalizeCountryCode('🇫🇮'), 'fi');
      expect(CountryFlagBadge.normalizeCountryCode('🇩🇪'), 'de');

      expect(CountryFlagBadge.normalizeCountryCode(''), isNull);
      expect(CountryFlagBadge.normalizeCountryCode('XX'), isNull);
      expect(CountryFlagBadge.normalizeCountryCode('ZZ'), isNull);
      expect(CountryFlagBadge.normalizeCountryCode('123'), isNull);
      expect(CountryFlagBadge.normalizeCountryCode('unknown'), isNull);
    });

    testWidgets(
      'renders CircleFlag for valid countries and connected checkmark',
      (tester) async {
        await tester.pumpWidget(
          _wrapTestApp(
            const Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                CountryFlagBadge(countryCode: 'FI', connected: true, size: 38),
                CountryFlagBadge(countryCode: 'UK', connected: false, size: 32),
                CountryFlagBadge(
                  countryCode: '🇩🇪',
                  connected: false,
                  size: 22,
                ),
              ],
            ),
          ),
        );
        await tester.pump();

        expect(find.byType(CircleFlag), findsNWidgets(3));
        expect(find.byIcon(Icons.public_rounded), findsNothing);
        expect(find.byIcon(Icons.check_rounded), findsOneWidget);
      },
    );

    testWidgets(
      'renders clean globe fallback when country code is empty or unknown',
      (tester) async {
        await tester.pumpWidget(
          _wrapTestApp(
            const Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                CountryFlagBadge(countryCode: '', fallbackLabel: 'VLESS'),
                CountryFlagBadge(countryCode: 'XX', fallbackLabel: 'TROJAN'),
                CountryFlagBadge(countryCode: '???', fallbackLabel: 'WG'),
              ],
            ),
          ),
        );
        await tester.pump();

        expect(find.byType(CircleFlag), findsNothing);
        expect(find.byIcon(Icons.public_rounded), findsNWidgets(3));
      },
    );
  });

  group('SpeedTestPillButton (expanding pill states & animations)', () {
    testWidgets(
      'disconnected tap expands hint and auto-collapses after ~2.5s',
      (tester) async {
        var connectedTapCount = 0;

        await tester.pumpWidget(
          _wrapTestApp(
            Row(
              children: [
                const Expanded(child: Text('Helsinki-Turku-443')),
                SpeedTestPillButton(
                  connected: false,
                  speedState: const ActiveSpeedTestState(),
                  onTapConnected: () => connectedTapCount++,
                ),
              ],
            ),
          ),
        );

        expect(find.byIcon(Icons.speed_rounded), findsOneWidget);
        expect(find.text('Подключитесь для проверки'), findsNothing);

        await tester.tap(find.byType(SpeedTestPillButton));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 260));

        expect(connectedTapCount, 0);
        expect(find.text('Подключитесь для проверки'), findsOneWidget);

        // Still visible before 2.5s elapses
        await tester.pump(const Duration(milliseconds: 1800));
        expect(find.text('Подключитесь для проверки'), findsOneWidget);

        // Collapses smoothly once 2.5s timer expires
        await tester.pump(const Duration(milliseconds: 800));
        await tester.pump(const Duration(milliseconds: 260));
        expect(find.text('Подключитесь для проверки'), findsNothing);
        expect(find.byIcon(Icons.speed_rounded), findsOneWidget);
      },
    );

    testWidgets('supports English disconnected hint localization', (
      tester,
    ) async {
      await tester.pumpWidget(
        _wrapTestApp(
          SpeedTestPillButton(
            connected: false,
            speedState: const ActiveSpeedTestState(),
            onTapConnected: () {},
          ),
          lang: AppLanguage.en,
        ),
      );

      await tester.tap(find.byType(SpeedTestPillButton));
      await tester.pump(const Duration(milliseconds: 260));
      expect(find.text('Connect to test'), findsOneWidget);

      await tester.pump(const Duration(milliseconds: 2600));
      await tester.pump(const Duration(milliseconds: 260));
      expect(find.text('Connect to test'), findsNothing);
    });

    testWidgets(
      'connected flow shows live progress, keeps compact result, and collapses on disconnect',
      (tester) async {
        var taps = 0;
        var connected = true;
        var speedState = const ActiveSpeedTestState();

        Widget buildHost() => _wrapTestApp(
          Row(
            children: [
              const Expanded(
                child: Text(
                  'Helsinki-Turku-443-Chrome-VeryLongServerName',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const SizedBox(width: 10),
              SpeedTestPillButton(
                connected: connected,
                speedState: speedState,
                onTapConnected: () => taps++,
              ),
              const SizedBox(width: 6),
              const Icon(Icons.chevron_right_rounded, size: 20),
            ],
          ),
        );

        await tester.pumpWidget(buildHost());
        expect(find.byIcon(Icons.speed_rounded), findsOneWidget);

        // 1. Click launches test
        await tester.tap(find.byType(SpeedTestPillButton));
        await tester.pump();
        expect(taps, 1);

        // 2. Live download progress
        speedState = const ActiveSpeedTestState(
          phase: ActiveSpeedTestPhase.downloading,
          downloadMbps: 215.4,
        );
        await tester.pumpWidget(buildHost());
        await tester.pump(const Duration(milliseconds: 260));
        expect(find.byType(CircularProgressIndicator), findsOneWidget);
        expect(find.text('↓ 215 Мбит/с'), findsOneWidget);

        // 3. Live upload progress
        speedState = const ActiveSpeedTestState(
          phase: ActiveSpeedTestPhase.uploading,
          downloadMbps: 238.2,
          uploadMbps: 174.6,
        );
        await tester.pumpWidget(buildHost());
        await tester.pump(const Duration(milliseconds: 100));
        expect(find.byType(CircularProgressIndicator), findsOneWidget);
        expect(find.text('↓ 238 · ↑ 175 Мбит/с'), findsOneWidget);

        // 4. Completed compact result stays visible, clickable to retest
        speedState = const ActiveSpeedTestState(
          phase: ActiveSpeedTestPhase.completed,
          downloadMbps: 238.4,
          uploadMbps: 198.1,
        );
        await tester.pumpWidget(buildHost());
        await tester.pump(const Duration(milliseconds: 260));
        expect(find.byType(CircularProgressIndicator), findsNothing);
        expect(find.text('↓ 238 · ↑ 198 Мбит/с'), findsOneWidget);

        await tester.tap(find.byType(SpeedTestPillButton));
        await tester.pump();
        expect(taps, 2);

        // 5. Disconnect collapses pill cleanly back into icon
        connected = false;
        await tester.pumpWidget(buildHost());
        await tester.pump(const Duration(milliseconds: 260));
        expect(find.text('↓ 238 · ↑ 198 Мбит/с'), findsNothing);
        expect(find.byIcon(Icons.speed_rounded), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );
  });

  group(
    'SpeedTest volume setting & multi-stream active-tunnel measurement',
    () {
      test('AppSettings defaults to Standard (50 MB) and persists 25 / 50 / 100 MB presets with RU/EN l10n', () {
        const defaults = AppSettings();
        expect(defaults.speedTestSizeMb, 50);
        expect(defaults.speedTestSizePreset, SpeedTestSizePreset.standard);

        expect(SpeedTestSizePreset.fromSizeMb(25), SpeedTestSizePreset.fast);
        expect(
          SpeedTestSizePreset.fromSizeMb(50),
          SpeedTestSizePreset.standard,
        );
        expect(
          SpeedTestSizePreset.fromSizeMb(100),
          SpeedTestSizePreset.accurate,
        );

        for (final preset in SpeedTestSizePreset.values) {
          final s = defaults.copyWith(speedTestSizeMb: preset.sizeMb);
          final roundTripped = AppSettings.fromJson(s.toJson());
          expect(roundTripped.speedTestSizeMb, preset.sizeMb);
          expect(roundTripped.speedTestSizePreset, preset);
        }

        const ru = TrosStrings(AppLanguage.ru);
        const en = TrosStrings(AppLanguage.en);
        expect(
          ru.speedTestSizePresetLabel(SpeedTestSizePreset.fast),
          'Быстрый (25 МБ)',
        );
        expect(
          ru.speedTestSizePresetLabel(SpeedTestSizePreset.standard),
          'Стандарт (50 МБ)',
        );
        expect(
          ru.speedTestSizePresetLabel(SpeedTestSizePreset.accurate),
          'Точный (100 МБ)',
        );
        expect(
          en.speedTestSizePresetLabel(SpeedTestSizePreset.fast),
          'Fast (25 MB)',
        );
        expect(
          en.speedTestSizePresetLabel(SpeedTestSizePreset.standard),
          'Standard (50 MB)',
        );
        expect(
          en.speedTestSizePresetLabel(SpeedTestSizePreset.accurate),
          'Accurate (100 MB)',
        );
      });
    },
  );

  group('tros desktop theme', () {
    test('uses the site palette and readable text on both surfaces', () {
      const light = TrosPalette.paperWhite;
      const dark = TrosPalette.inkBlack;
      expect(light.bg, const Color(0xFFF7F7F5));
      expect(light.fg, const Color(0xFF191A1A));
      expect(light.accent, const Color(0xFFF44813));
      expect(dark.fg, light.bg);
      expect(dark.bg, light.fg);
      for (final (pref, palette) in [
        (TrosThemePreference.paperWhite, light),
        (TrosThemePreference.inkBlack, dark),
      ]) {
        final theme = TrosTheme.build(pref);
        expect(theme.scaffoldBackgroundColor, palette.bg);
        expect(theme.canvasColor, palette.bg);
        expect(theme.textTheme.bodyMedium?.fontFamily, 'Inter');
        expect(theme.dialogTheme.backgroundColor, palette.surface);
        expect(theme.dialogTheme.surfaceTintColor, Colors.transparent);
        expect(theme.popupMenuTheme.color, palette.surface);
        expect(theme.popupMenuTheme.surfaceTintColor, Colors.transparent);
        expect(theme.bottomSheetTheme.backgroundColor, palette.surface);
        expect(theme.bottomSheetTheme.surfaceTintColor, Colors.transparent);
        for (final bg in [palette.bg, palette.surface]) {
          for (final text in [
            palette.fg,
            palette.fgMuted,
            palette.fgSubtle,
            palette.accentFg,
          ]) {
            final a = bg.computeLuminance() + 0.05;
            final b = text.computeLuminance() + 0.05;
            expect(
              a > b ? a / b : b / a,
              greaterThanOrEqualTo(4.5),
              reason: 'Insufficient contrast of $text on $bg',
            );
          }
        }
      }
    });

    testWidgets('renders the rope, command and completed speed test on paper', (
      tester,
    ) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: TrosTheme.build(TrosThemePreference.paperWhite),
          home: TrosL10nScope(
            language: AppLanguage.ru,
            reduceAnimations: true,
            child: Scaffold(
              body: Center(
                child: ConnectionControl(
                  phase: VpnPhase.disconnected,
                  animate: true,
                  hasProfile: true,
                  requireHoldToStop: false,
                  onShortTapBlocked: () {},
                  onTap: () {},
                  builder: (action, knot) => Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      SizedBox.square(dimension: 200, child: knot),
                      action,
                      SpeedTestPillButton(
                        connected: true,
                        speedState: const ActiveSpeedTestState(
                          phase: ActiveSpeedTestPhase.completed,
                          downloadMbps: 238.0,
                          uploadMbps: 198.0,
                        ),
                        onTapConnected: () {},
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(TrosPowerButton), findsOneWidget);
      expect(find.text('Подключить'), findsOneWidget);
      expect(find.text('↓ 238 · ↑ 198 Мбит/с'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });
}
