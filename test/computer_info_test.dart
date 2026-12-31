import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/app/l10n.dart';
import 'package:tros/data/services/computer_info_service.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/computer_info.dart';
import 'package:tros/presentation/features/settings/computer_section.dart';
import 'package:tros/presentation/theme/tros_theme.dart';

const inventory =
    'cpu\tName=Ryzen 7\tNumberOfCores=8\tSerialNumber=PRIVATE\tHWID=PRIVATE\n'
    'topology\tL1=524288\tL2=8388608\tFast=4\tEfficient=4\n'
    'dxgi\tProduct=VEN_42\tName=Test RTX\tVideo=17179869184\tSoftware=0\n'
    'video\tProduct=VEN_42\tName=Test RTX\tDriverVersion=123.456\tPCI=05:01.0\n'
    'ram\tManufacturer=Kingston\tDeviceLocator=A2\tCapacity=17179869184\tConfiguredClockSpeed=6000\tSMBIOSMemoryType=34\n'
    'array\tMemoryDevices=2\nempty\tSlot=A1\n'
    'disk\tDeviceId=1\tNumber=0\tModel=NVMe\tSize=1000000000000\tBusType=17\n'
    'drive\tIndex=0\tPCI=06:01.0\tSlot=M.2_1\n'
    'volume\tNumber=0\tDrive=C:\tSize=2000000000\tFree=1000000000\n'
    'health\tDeviceId=1\tWear=7\tTemperature=40\tPowerOnHours=80\n'
    'health\tDeviceId=0\tWear=90\n'
    'board\tProduct=To be filled by O.E.M.\tUUID=PRIVATE\n'
    'adapter\tName=Intel LAN\tSSID=PRIVATE\tMAC=PRIVATE\n'
    'adapter\tName=50:60:AA:BB:03:F2\n'
    'audio\tPlayback=PRIVATE\n'
    'os\tCaption=Windows 11 Pro\tUser=PRIVATE\tHost=PRIVATE\n';

void main() {
  test('inventory joins only confirmed rows, preserves 64-bit VRAM and exports a summary', () {
    final info = ComputerInfo.parse(inventory);
    ComputerPart part(String id) =>
        info.parts(true).firstWhere((p) => p.id == id);
    expect(part('gpu').summary, 'Test RTX · 16 GB');
    expect(part('ram').summary, endsWith('1 module'));
    expect(info.copyText(false), contains('1 накопитель'));
    expect(part('gpu').lines, contains(('Driver', '123.456')));
    expect(part('gpu').lines.any((l) => l.$1 == 'Slot'), isFalse);
    expect(
      part('ram').lines,
      containsAll([('Slots used', '1 / 2'), ('A1', 'Free')]),
    );
    expect(
      part('storage').lines,
      containsAll([
        ('Slot', 'M.2_1'),
        ('Wear', '7 %'),
        ('C:', 'Used 1 GB · Free 1 GB'),
      ]),
    );
    expect(part('board').lines, isEmpty);
    for (final en in [true, false]) {
      final copy = info.copyText(en);
      expect(copy, contains('Windows 11 Pro'));
      for (final token in [
        'PRIVATE',
        '50:60:',
        'DriverVersion',
        'M.2_1',
        'VEN_42',
        'C:',
      ]) {
        expect(copy, isNot(contains(token)));
      }
    }
  });

  test('missing or malformed data never invents slots, capacity or watts', () {
    final info = ComputerInfo.parse(
      'psu\tWatts=32768\narray\tMemoryDevices=4\n'
      'ram\tDeviceLocator=B1\tCapacity=-99\nempty\tSlot=B1\n'
      'disk\tDeviceId=x\tSize=INVALID\nhealth\tDeviceId=x\tTemperature=55\n'
      'cpu\tName=aaaa1111-22ef-0011-2255-1355335ac875\n',
    );
    final parts = info.parts(true);
    expect(parts.firstWhere((p) => p.id == 'psu').lines, isEmpty);
    expect(parts.firstWhere((p) => p.id == 'storage').lines, isEmpty);
    expect(parts.firstWhere((p) => p.id == 'ram').lines, [
      ('Slots used', '1 / 4'),
    ]);
    expect(info.copyText(true), isNot(contains('aaaa')));
  });

  test(
    'one in-flight read, partial failures, memory cache and explicit refresh',
    () async {
      int calls = 0, live = 0, peak = 0;
      final service = ComputerInfoService(
        read: (s) async {
          calls++;
          live++;
          if (live > peak) peak = live;
          await Future<void>.delayed(Duration.zero);
          live--;
          if (s != 'base') throw TimeoutException('no WMI');
          return 'display\tWidth=2560\tHeight=1440\tHz=165';
        },
      );
      expect(calls, 0);
      final first = service.load();
      expect(service.load(refresh: true), same(first));
      final result = await first;
      expect(result.copyText(true), contains('2560 × 1440 · 165 Hz'));
      expect(await service.load(), same(result));
      expect(peak, 3);
      expect(calls, ComputerInfoService.sources.length);
      await service.load(refresh: true);
      expect(calls, 2 * ComputerInfoService.sources.length);
      expect(live, 0);
    },
  );

  for (final en in [false, true]) {
    testWidgets('device section on a narrow window · en=$en', (tester) async {
      tester.view.physicalSize = const Size(424, 580);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final service = ComputerInfoService(
        read: (s) async => s == 'base' ? inventory : '',
      );
      await tester.pumpWidget(
        MaterialApp(
          theme: TrosTheme.build(
            en ? TrosThemePreference.paperWhite : TrosThemePreference.inkBlack,
          ),
          home: TrosL10nScope(
            language: en ? AppLanguage.en : AppLanguage.ru,
            reduceAnimations: true,
            child: Scaffold(
              body: SingleChildScrollView(
                child: ComputerSection(en: en, service: service),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text(en ? 'My computer' : 'Мой компьютер'), findsOneWidget);
      await tester.tap(find.text(en ? 'Memory' : 'Оперативная память'));
      await tester.pumpAndSettle();
      expect(find.text('A1'), findsOneWidget);
      expect(
        find.text(
          en
              ? 'Hardware does not report specifications'
              : 'Оборудование не сообщает характеристики',
        ),
        findsOneWidget,
      );
      await tester.tap(find.text(en ? 'Refresh' : 'Обновить'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    });
  }
}
