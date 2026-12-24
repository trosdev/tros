import 'dart:ui' as ui;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/presentation/theme/tros_theme.dart';
import 'package:tros/presentation/widgets/rope.dart';

// The desktop renderer can draw textured vertices without applying the paint's
// color filter. Reproduce that path even on the software test rasterizer.
class _UnfilteredCanvas extends TestRecordingCanvas {
  _UnfilteredCanvas(this.canvas);

  final Canvas canvas;

  @override
  void scale(double sx, [double? sy]) => canvas.scale(sx, sy);

  @override
  void drawVertices(ui.Vertices vertices, BlendMode blendMode, Paint paint) {
    canvas.drawVertices(
      vertices,
      blendMode,
      Paint.from(paint)..colorFilter = null,
    );
  }
}

void main() {
  final layers = find.descendant(
    of: find.byType(TrosPowerButton),
    matching: find.byType(CustomPaint),
  );

  Future<CustomPainter> loadedPainter(WidgetTester tester) async {
    // Let Flutter decode the real mesh and texture before counting repaints.
    for (var i = 0; i < 100 && layers.evaluate().isEmpty; i++) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 10)),
      );
      await tester.pump();
    }
    return tester.widget<CustomPaint>(layers.last).painter!;
  }

  Future<void> showRope(
    WidgetTester tester, {
    TrosThemePreference theme = TrosThemePreference.inkBlack,
    bool visible = true,
    bool reduce = false,
    VpnPhase phase = VpnPhase.disconnected,
    VoidCallback? onDyeComplete,
  }) => tester.pumpWidget(
    Theme(
      data: TrosTheme.build(theme),
      child: Directionality(
        textDirection: TextDirection.ltr,
        child: TrosPowerButton(
          phase: phase,
          visible: visible,
          reduce: reduce,
          onDyeComplete: onDyeComplete,
        ),
      ),
    ),
  );

  testWidgets(
    'Windows starts and resumes braid travel in a visible unfocused window',
    (tester) async {
      final lifecycle = tester.binding.handleAppLifecycleStateChanged;
      addTearDown(() => lifecycle(AppLifecycleState.resumed));
      lifecycle(AppLifecycleState.inactive);
      await showRope(tester);
      final painter = await loadedPainter(tester);
      var frames = 0;
      void count() => frames++;
      painter.addListener(count);

      Future<int> movement({int ticks = 10}) async {
        final before = frames;
        for (var i = 0; i < ticks; i++) {
          await tester.pump(const Duration(milliseconds: 16));
        }
        return frames - before;
      }

      expect(await movement(), greaterThan(0), reason: 'startup without focus');
      lifecycle(AppLifecycleState.resumed);
      // Let the acceleration finish before checking steady motion on blur.
      await movement(ticks: 30);
      lifecycle(AppLifecycleState.inactive);
      expect(await movement(), greaterThan(0), reason: 'focus moved elsewhere');
      lifecycle(AppLifecycleState.hidden);
      expect(await movement(), 0, reason: 'minimized');
      lifecycle(AppLifecycleState.inactive);
      expect(
        await movement(),
        greaterThan(0),
        reason: 'restored without focus',
      );

      await showRope(tester, visible: false);
      lifecycle(AppLifecycleState.resumed);
      expect(await movement(), 0, reason: 'tray visibility overrides focus');
      await showRope(tester);
      expect(await movement(), greaterThan(0), reason: 'shown from tray');
      await showRope(tester, reduce: true);
      expect(await movement(), 0, reason: 'reduced motion');
      painter.removeListener(count);
    },
    variant: TargetPlatformVariant.only(TargetPlatform.windows),
  );

  testWidgets('losing Windows focus cannot finish the colour sweep early', (
    tester,
  ) async {
    final lifecycle = tester.binding.handleAppLifecycleStateChanged;
    addTearDown(() => lifecycle(AppLifecycleState.resumed));
    lifecycle(AppLifecycleState.resumed);
    await showRope(tester);
    final painter = await loadedPainter(tester);
    var done = 0;
    await showRope(
      tester,
      phase: VpnPhase.preparing,
      onDyeComplete: () => done++,
    );
    await tester.pump(const Duration(milliseconds: 32));
    lifecycle(AppLifecycleState.inactive);
    expect(done, 0);
    await tester.pumpAndSettle();
    expect(done, 1);
    await showRope(tester, phase: VpnPhase.connected);
    await tester.pumpAndSettle();
    var frames = 0;
    void count() => frames++;
    painter.addListener(count);
    lifecycle(AppLifecycleState.resumed);
    lifecycle(AppLifecycleState.inactive);
    await tester.pump(const Duration(seconds: 1));
    expect(frames, 0, reason: 'connected rope stays still');
    painter.removeListener(count);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets(
    'the rope itself is neutral when off and orange only while connecting or on',
    (tester) async {
      const dark = TrosThemePreference.inkBlack;
      const light = TrosThemePreference.paperWhite;
      const side = 160;

      Future<double> sample(
        TrosThemePreference theme,
        VpnPhase phase, {
        bool orange = false,
      }) async {
        await showRope(tester, theme: theme, phase: phase, reduce: true);
        // Load and decode the real mesh and braid once, then keep the same
        // widget mounted to exercise the cached geometry across state changes.
        final painter = await loadedPainter(tester);
        final recorder = ui.PictureRecorder();
        painter.paint(
          _UnfilteredCanvas(Canvas(recorder)),
          const Size.square(160),
        );
        final picture = recorder.endRecording();
        final bytes = await tester.runAsync(() async {
          final image = await picture.toImage(side, side);
          picture.dispose();
          final data = await image.toByteData(
            format: ui.ImageByteFormat.rawRgba,
          );
          image.dispose();
          return data!.buffer.asUint8List();
        });
        var pixels = 0, red = 0, blue = 0;
        for (var i = 0; i < bytes!.length; i += 4) {
          if (bytes[i + 3] < 250) continue;
          pixels++;
          red += bytes[i];
          blue += bytes[i + 2];
        }
        expect(pixels, greaterThan(side * side / 3));
        expect(
          (red - blue) / pixels,
          orange ? greaterThan(100) : closeTo(0, 1),
          reason: '$theme, $phase',
        );
        return red / pixels;
      }

      final white = await sample(dark, VpnPhase.disconnected);
      final grey = await sample(light, VpnPhase.disconnected);
      expect(white, greaterThan(grey + 15));
      await sample(light, VpnPhase.connecting, orange: true);
      await sample(dark, VpnPhase.connected, orange: true);
      expect(await sample(dark, VpnPhase.disconnected), closeTo(white, 1));
      await sample(dark, VpnPhase.preparing, orange: true);
      expect(await sample(dark, VpnPhase.error), closeTo(white, 1));
    },
  );
}
