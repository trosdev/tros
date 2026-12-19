// Export the actual header widgets, including the SVG weave and Inter wordmark.
// In the project root, before building the app and Go service:
// flutter test tool/build_icons.dart
// go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -ico windows/runner/resources/app_icon.ico -o native/windows_service/icon_windows_amd64.syso
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/presentation/theme/tros_theme.dart';
import 'package:tros/presentation/widgets/mono_components.dart';

const _icons = 'assets/icons';
const _traySizes = [16, 20, 24, 28, 32, 40, 48, 64];

// Each ICONDIR entry points to an independent 32-bit transparent PNG.
Uint8List _ico(Map<int, Uint8List> images) {
  final header = ByteData(6 + images.length * 16)
    ..setUint16(2, 1, Endian.little)
    ..setUint16(4, images.length, Endian.little);
  var offset = header.lengthInBytes;
  var i = 6;
  for (final entry in images.entries) {
    final side = entry.key == 256 ? 0 : entry.key;
    header
      ..setUint8(i, side)
      ..setUint8(i + 1, side)
      ..setUint16(i + 4, 1, Endian.little)
      ..setUint16(i + 6, 32, Endian.little)
      ..setUint32(i + 8, entry.value.length, Endian.little)
      ..setUint32(i + 12, offset, Endian.little);
    offset += entry.value.length;
    i += 16;
  }
  final bytes = BytesBuilder(copy: false)..add(header.buffer.asUint8List());
  images.values.forEach(bytes.add);
  return bytes.takeBytes();
}

Future<Uint8List> _png(ui.Image source, int width, int height) async {
  final recorder = ui.PictureRecorder();
  final canvas = Canvas(recorder);
  canvas.drawImageRect(
    source,
    Rect.fromLTWH(0, 0, source.width.toDouble(), source.height.toDouble()),
    Rect.fromLTWH(0, 0, width.toDouble(), height.toDouble()),
    Paint()..filterQuality = FilterQuality.medium,
  );
  final picture = recorder.endRecording();
  final image = await picture.toImage(width, height);
  picture.dispose();
  final bytes = await image.toByteData(format: ui.ImageByteFormat.png);
  image.dispose();
  return Uint8List.sublistView(bytes!);
}

void main() {
  testWidgets('Export tros application icons', (tester) async {
    await tester.runAsync(() async {
      final font = FontLoader('Inter')
        ..addFont(rootBundle.load('assets/fonts/inter-600.ttf'));
      await font.load();
      const svgLoader = SvgAssetLoader('assets/brand/mark.svg');
      await svg.cache.putIfAbsent(
        svgLoader.cacheKey(null),
        () => svgLoader.loadBytes(null),
      );
    });

    Future<ui.Image> render(Widget widget, double scale) async {
      final key = GlobalKey();
      await tester.pumpWidget(
        Directionality(
          textDirection: TextDirection.ltr,
          child: Theme(
            data: TrosTheme.build(TrosThemePreference.inkBlack),
            child: Center(
              child: RepaintBoundary(key: key, child: widget),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      final boundary =
          key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
      return (await tester.runAsync(
        () => boundary.toImage(pixelRatio: scale),
      ))!;
    }

    const mark = TrosBrandIcon(size: 128);
    final plain = await render(mark, 8);
    final connected = await render(
      Stack(
        children: [
          mark,
          Positioned(
            bottom: 0,
            right: 0,
            child: DecoratedBox(
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: TrosPalette.inkBlack.statusGreen,
                border: Border.all(color: TrosPalette.inkBlack.bg, width: 6),
              ),
              child: const SizedBox.square(dimension: 46),
            ),
          ),
        ],
      ),
      8,
    );
    final logo = await render(
      const SizedBox(
        width: 422,
        height: 180,
        child: FittedBox(
          child: DefaultTextStyle(
            style: TextStyle(fontFamily: 'Inter'),
            child: TrosWordmark(),
          ),
        ),
      ),
      4,
    );

    await tester.runAsync(() async {
      final png = <int, Uint8List>{
        for (final size in [
          ..._traySizes,
          30,
          36,
          44,
          56,
          60,
          72,
          80,
          96,
          128,
          144,
          192,
          256,
          512,
        ])
          size: await _png(plain, size, size),
      };
      final sizes = png.keys.where((s) => s <= 256).toList()..sort();
      File('windows/runner/resources/app_icon.ico')
          .writeAsBytesSync(_ico({for (final s in sizes) s: png[s]!}));
      File('$_icons/tros_tray_idle.ico')
          .writeAsBytesSync(_ico({for (final s in _traySizes) s: png[s]!}));
      File('$_icons/tros_tray_active.ico').writeAsBytesSync(
        _ico({for (final s in _traySizes) s: await _png(connected, s, s)}),
      );
      for (final (suffix, size, width, height) in [
        ('', 512, 422, 180),
        ('_md', 192, 169, 72),
        ('_sm', 48, 113, 48),
      ]) {
        File('$_icons/tros_icon$suffix.png').writeAsBytesSync(png[size]!);
        File('$_icons/tros_logo$suffix.png')
            .writeAsBytesSync(await _png(logo, width, height));
      }
      for (final (density, size) in [
        ('m', 48),
        ('h', 72),
        ('xh', 96),
        ('xxh', 144),
        ('xxxh', 192),
      ]) {
        File('android/app/src/main/res/mipmap-${density}dpi/ic_launcher.png')
            .writeAsBytesSync(png[size]!);
      }
    });
    plain.dispose();
    connected.dispose();
    logo.dispose();
  });
}
