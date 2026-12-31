import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:tros/app/l10n.dart';
import 'package:tros/domain/models/app_settings.dart';
import 'package:tros/domain/models/connection_state.dart';
import 'package:tros/presentation/theme/tros_theme.dart';
import 'package:tros/presentation/widgets/connection_control.dart';
import 'package:tros/presentation/widgets/rope.dart'
    show RopeMotion, RopeTravel;

void main() {
  const button = ValueKey('command');
  const knot = ValueKey('rope');
  var taps = 0;
  var blocked = 0;
  setUp(() {
    taps = 0;
    blocked = 0;
  });

  Future<void> show(
    WidgetTester t,
    VpnPhase phase, {
    bool locked = false,
    bool reduce = false,
    bool osReduce = false,
    bool hasProfile = true,
    bool visible = true,
  }) async {
    await t.pumpWidget(
      MaterialApp(
        theme: TrosTheme.build(TrosThemePreference.paperWhite),
        home: MediaQuery(
          data: MediaQueryData(disableAnimations: osReduce),
          child: TrosL10nScope(
            language: AppLanguage.en,
            reduceAnimations: reduce,
            child: Scaffold(
              body: Center(
                child: ConnectionControl(
                  phase: phase,
                  animate: visible,
                  hasProfile: hasProfile,
                  requireHoldToStop: locked,
                  onShortTapBlocked: () => blocked++,
                  onTap: () => taps++,
                  builder: (action, rope) => Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      SizedBox.square(key: knot, dimension: 220, child: rope),
                      KeyedSubtree(key: button, child: action),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  TrosPowerButton rope(WidgetTester t) =>
      t.widget<TrosPowerButton>(find.byType(TrosPowerButton));

  // Pump regular display frames. A single long pump represents a blocked UI
  // thread and is intentionally treated differently by the rope.
  Future<void> play(WidgetTester t, int milliseconds) async {
    for (var left = milliseconds; left > 0; left -= 16) {
      await t.pump(Duration(milliseconds: left.clamp(1, 16)));
    }
  }

  testWidgets('the braid coasts to rest without restarting on connecting', (
    t,
  ) async {
    final travel = RopeTravel(t);
    addTearDown(travel.dispose);
    travel.update(visible: true, phase: VpnPhase.disconnected);
    await t.pumpAndSettle();
    final cruising = travel.value;
    await t.pump(const Duration(milliseconds: 330));
    expect(travel.value - cruising, closeTo(.033, .0001));

    final start = travel.value;
    travel.update(visible: true, phase: VpnPhase.preparing);
    await t.pump();
    expect(travel.value, start);
    final interval = RopeMotion.dyeDuration.inMilliseconds ~/ 8;
    var step = interval * .0001;
    for (var i = 0; i < 8; i++) {
      if (i == 2) travel.update(visible: true, phase: VpnPhase.connecting);
      if (i == 5) travel.update(visible: true, phase: VpnPhase.connected);
      final previous = travel.value;
      await play(t, interval);
      final next = travel.value - previous;
      expect(next, inExclusiveRange(0, step));
      step = next;
    }
    final stopped = travel.value;
    expect(stopped - start, closeTo(.018, .00001));
    expect(step, lessThan(.0002));
    await t.pump(const Duration(seconds: 2));
    expect(travel.value, stopped);
    expect(t.binding.transientCallbackCount, 0);
  });

  testWidgets(
    'a cancelled connection resumes smoothly and hiding stops travel',
    (t) async {
      final travel = RopeTravel(t);
      addTearDown(travel.dispose);
      travel.update(visible: true, phase: VpnPhase.disconnected);
      await t.pumpAndSettle();
      travel.update(visible: true, phase: VpnPhase.connecting);
      await t.pump();
      await play(t, RopeMotion.dyeDuration.inMilliseconds ~/ 2);
      final midway = travel.value;
      travel.update(visible: true, phase: VpnPhase.disconnected);
      await t.pump();
      expect(travel.value, midway);
      await t.pump(const Duration(milliseconds: 20));
      // At halfway through braking, the texture still moves at half speed.
      expect(travel.value - midway, closeTo(.001, .00002));
      final paused = travel.value;
      travel.update(visible: false, phase: VpnPhase.disconnected);
      await t.pump(const Duration(seconds: 3));
      expect(travel.value, paused);
      expect(t.binding.transientCallbackCount, 0);
    },
  );

  testWidgets('every intermediate frame gains colour as the braid slows down', (
    t,
  ) async {
    final motion = RopeMotion(t, VpnPhase.disconnected);
    final travel = RopeTravel(t);
    addTearDown(motion.dispose);
    addTearDown(travel.dispose);
    travel.update(visible: true, phase: VpnPhase.disconnected);
    await t.pumpAndSettle();
    travel.update(visible: true, phase: VpnPhase.preparing);
    motion.transition(VpnPhase.preparing, instant: false);
    await t.pump();
    // Match the source recording at 50 Hz and check the actual 8-bit mix.
    final frames = RopeMotion.dyeDuration.inMilliseconds ~/ 20;
    for (var i = 1; i <= frames; i++) {
      final lastDye = motion.dye;
      final lastOffset = travel.value;
      await t.pump(const Duration(milliseconds: 20));
      final mix = (motion.dye * 256).round();
      expect(mix - (lastDye * 256).round(), inInclusiveRange(1, 22));
      final speed = (travel.value - lastOffset) / .002;
      expect(speed, closeTo(1 - (motion.dye + lastDye) / 2, .002));
      expect(motion.tension, 0);
      if (i == frames ~/ 2) expect(motion.dye, closeTo(.5, .001));
    }
    expect(motion.dye, 1);
    expect(t.binding.transientCallbackCount, 0);
  });

  testWidgets(
    'preparing and connecting only dye the material, connected makes one continuous pull',
    (t) async {
      final motion = RopeMotion(t, VpnPhase.disconnected);
      addTearDown(motion.dispose);
      expect(motion.dye, 0);
      expect(motion.tension, 0);
      motion.transition(VpnPhase.preparing, instant: false);
      await t.pump();
      await play(t, 150);
      final first = motion.dye;
      expect(first, inExclusiveRange(0, 1));
      expect(motion.tension, 0);
      motion.transition(VpnPhase.connecting, instant: false);
      await play(t, 440);
      expect(motion.dye, 1);
      expect(motion.tension, 0);
      await t.pump(const Duration(seconds: 4));
      expect(motion.tension, 0);

      motion.transition(VpnPhase.connected, instant: false);
      await t.pump();
      var previous = 0.0;
      for (var i = 0; i < 18; i++) {
        await t.pump(const Duration(milliseconds: 20));
        expect(motion.tension, greaterThan(previous));
        expect(motion.dye, 1);
        previous = motion.tension;
      }
      await t.pumpAndSettle();
      expect(motion.tension, 1);
      motion.transition(VpnPhase.disconnecting, instant: false);
      await t.pump();
      await play(t, 100);
      expect(motion.tension, inExclusiveRange(0, 1));
      motion.transition(VpnPhase.disconnected, instant: false);
      await t.pumpAndSettle();
      expect(motion.tension, 0);
      expect(motion.dye, 0);
    },
  );

  testWidgets(
    'fast handshakes finish dyeing before the pull and cancellation cannot tighten the knot',
    (t) async {
      final motion = RopeMotion(t, VpnPhase.disconnected);
      addTearDown(motion.dispose);
      motion.transition(VpnPhase.connecting, instant: false);
      await t.pump();
      await play(t, 50);
      motion.transition(VpnPhase.connected, instant: false);
      await t.pump();
      await play(t, 60);
      expect(motion.dye, inExclusiveRange(0, 1));
      expect(motion.tension, 0);
      motion.transition(VpnPhase.error, instant: false);
      await t.pumpAndSettle();
      expect(motion.dye, 0);
      expect(motion.tension, 0);
      motion.transition(VpnPhase.connected, instant: false);
      await t.pumpAndSettle();
      expect(motion.tension, 1);
      motion.transition(VpnPhase.disconnected, instant: true);
      expect(motion.tension, 0);
      expect(motion.dye, 0);
      motion.transition(VpnPhase.connecting, instant: true);
      expect(motion.tension, 0);
      expect(motion.dye, 1);
      motion.transition(VpnPhase.connected, instant: true);
      expect(motion.tension, 1);
    },
  );

  testWidgets(
    'early confirmation preserves the colour curve and missed frames do not skip the pull',
    (t) async {
      final motion = RopeMotion(t, VpnPhase.disconnected);
      final baseline = RopeMotion(t, VpnPhase.disconnected);
      final travel = RopeTravel(t);
      addTearDown(motion.dispose);
      addTearDown(baseline.dispose);
      addTearDown(travel.dispose);
      travel.update(visible: true, phase: VpnPhase.disconnected);
      await t.pumpAndSettle();
      travel.update(visible: true, phase: VpnPhase.preparing);
      motion.transition(VpnPhase.preparing, instant: false);
      baseline.transition(VpnPhase.preparing, instant: false);
      await t.pump();
      await play(t, 64);
      motion.transition(VpnPhase.connected, instant: false);
      await play(t, 176);
      expect(motion.dye, closeTo(baseline.dye, .00001));
      expect(motion.tension, 0);

      final before = motion.dye;
      final offset = travel.value;
      await t.pump(const Duration(milliseconds: 380));
      expect(motion.dye - before, inExclusiveRange(0, .16));
      expect(travel.value - offset, inExclusiveRange(0, .0034));
      expect(motion.tension, 0);
      await play(t, 96);
      expect(motion.dye, 1);
      expect(motion.tension, lessThan(.05));
      await t.pump(const Duration(milliseconds: 450));
      expect(motion.tension, inExclusiveRange(0, .15));
      await play(t, 360);
      expect(motion.tension, 1);
      expect(t.binding.transientCallbackCount, 0);
    },
  );

  testWidgets(
    'both targets allow cancelling recovery and block other busy states',
    (t) async {
      await show(t, VpnPhase.disconnected, hasProfile: false);
      expect(find.text('Add profile'), findsOneWidget);
      await t.tap(find.byKey(knot));
      await show(t, VpnPhase.disconnected);
      expect(find.text('Connect'), findsOneWidget);
      await t.tap(find.byKey(button));
      expect(taps, 2);
      for (final phase in VpnPhase.values.where((p) => p.isBusy && p != VpnPhase.recovering)) {
        await show(t, phase);
        await t.tap(find.byKey(knot));
        await t.tap(find.byKey(button));
        expect(taps, 2);
        expect(rope(t).phase, phase);
      }
      await show(t, VpnPhase.recovering);
      expect(find.text('Cancel'), findsOneWidget);
      await t.tap(find.byKey(knot));
      await t.tap(find.byKey(button));
      expect(taps, 4);
      await show(t, VpnPhase.connected);
      expect(rope(t).phase, VpnPhase.connected);
      expect(find.text('Disconnect'), findsOneWidget);
      await t.tap(find.byKey(knot));
      expect(taps, 5);
      await show(t, VpnPhase.error);
      expect(find.text('Try again'), findsOneWidget);
      await t.pumpAndSettle();
      expect(rope(t).phase, VpnPhase.error);
      expect(t.binding.transientCallbackCount, 0);
    },
  );

  testWidgets('hover keeps the knot fixed, dragging out cancels the command', (
    t,
  ) async {
    await show(t, VpnPhase.disconnected);
    final mouse = await t.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: Offset.zero);
    addTearDown(mouse.removePointer);
    final position = t.getCenter(find.byKey(knot));
    final bounds = t.getRect(find.byKey(knot));
    await mouse.moveTo(position);
    await t.pumpAndSettle();
    expect(t.getRect(find.byKey(knot)), bounds);
    expect(
      find.descendant(
        of: find.byKey(knot),
        matching: find.byType(AnimatedSlide),
      ),
      findsNothing,
    );
    final commandScale = find.descendant(
      of: find.byKey(button),
      matching: find.byType(AnimatedScale),
    );
    await mouse.down(position);
    await t.pump();
    expect(t.widget<AnimatedScale>(commandScale).scale, .97);
    await mouse.moveTo(Offset.zero);
    await mouse.up();
    await t.pumpAndSettle();
    expect(t.widget<AnimatedScale>(commandScale).scale, 1);
    expect(taps, 0);
    expect(t.binding.transientCallbackCount, 0);
  });

  testWidgets(
    'hold is 1500 ms even with reduced motion, earlier release is blocked',
    (t) async {
      await show(t, VpnPhase.connected, locked: true, reduce: true);
      expect(rope(t).reduce, isTrue);
      final short = await t.startGesture(t.getCenter(find.byKey(button)));
      await t.pump();
      await t.pump(const Duration(milliseconds: 1499));
      await short.up();
      expect(taps, 0);
      expect(blocked, 1);
      final full = await t.startGesture(t.getCenter(find.byKey(knot)));
      await t.pump();
      await t.pump(const Duration(milliseconds: 1499));
      expect(taps, 0);
      await t.pump(const Duration(milliseconds: 1));
      expect(taps, 1);
      await full.up();
      await t.pumpAndSettle();
      expect(taps, 1);
      expect(t.binding.transientCallbackCount, 0);
    },
  );

  testWidgets('Enter and Space work and Escape cancels a held key', (t) async {
    await show(t, VpnPhase.disconnected);
    await t.sendKeyEvent(LogicalKeyboardKey.tab);
    await t.pump();
    await t.sendKeyEvent(LogicalKeyboardKey.enter);
    expect(taps, 1);
    await show(t, VpnPhase.connected, locked: true);
    await t.sendKeyDownEvent(LogicalKeyboardKey.space);
    await t.pump();
    await t.pump(const Duration(milliseconds: 500));
    await t.sendKeyEvent(LogicalKeyboardKey.escape);
    await t.sendKeyUpEvent(LogicalKeyboardKey.space);
    await t.pumpAndSettle();
    expect(taps, 1);
    expect(blocked, 0);
    await t.sendKeyDownEvent(LogicalKeyboardKey.space);
    await t.pump();
    await t.pump(const Duration(milliseconds: 1500));
    await t.sendKeyUpEvent(LogicalKeyboardKey.space);
    expect(taps, 2);
  });

  testWidgets(
    'phase changes or hiding the window invalidate a pending gesture',
    (t) async {
      await show(t, VpnPhase.connected, locked: true, osReduce: true);
      expect(rope(t).reduce, isTrue);
      final first = await t.startGesture(t.getCenter(find.byKey(knot)));
      await t.pump();
      await t.pump(const Duration(milliseconds: 800));
      await show(t, VpnPhase.disconnecting, osReduce: true);
      expect(find.byType(CircularProgressIndicator), findsNothing);
      await t.pump(const Duration(seconds: 2));
      await first.up();
      await show(t, VpnPhase.disconnected);
      final second = await t.startGesture(t.getCenter(find.byKey(button)));
      await show(t, VpnPhase.disconnected, visible: false);
      await second.up();
      await t.pumpAndSettle();
      expect(taps, 0);
      expect(blocked, 0);
      expect(t.binding.transientCallbackCount, 0);
    },
  );
}
