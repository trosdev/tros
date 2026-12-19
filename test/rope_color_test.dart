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
  testWidgets(
    'the rope itself is neutral when off and orange only while connecting or on',
    (tester) async {
      const dark = TrosThemePreference.inkBlack;
      const light = TrosThemePreference.paperWhite;
      const side = 160;
      final layers = find.descendant(
        of: find.byType(TrosPowerButton),
        matching: find.byType(CustomPaint),
      );

      Future<double> sample(
        TrosThemePreference theme,
        VpnPhase phase, {
        bool orange = false,
      }) async {
        await tester.pumpWidget(
          Theme(
            data: TrosTheme.build(theme),
            child: Directionality(
              textDirection: TextDirection.ltr,
              child: TrosPowerButton(phase: phase, visible: true, reduce: true),
            ),
          ),
        );
        // Load and decode the real mesh and braid once, then keep the same
        // widget mounted to exercise the cached geometry across state changes.
        for (var i = 0; i < 100 && layers.evaluate().isEmpty; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 10)),
          );
          await tester.pump();
        }
        final painter = tester.widget<CustomPaint>(layers.last).painter!;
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
