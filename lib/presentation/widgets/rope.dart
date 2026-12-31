import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/scheduler.dart' show Ticker;
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../domain/models/connection_state.dart';
import '../theme/tros_theme.dart';

/// Keep short visual transitions smooth after a missed Windows frame. A long
/// scheduling gap should not advance the material by half a second in one draw.
class _RopeTransition {
  _RopeTransition(TickerProvider vsync, this.onFrame) {
    _ticker = vsync.createTicker(_step);
  }

  final ValueChanged<double> onFrame;
  late final Ticker _ticker;
  int _previous = 0;
  int _played = 0;
  late int _duration;
  bool get running => _ticker.isActive;

  void start(Duration duration) {
    stop();
    _duration = duration.inMicroseconds;
    _previous = _played = 0;
    _ticker.start();
  }

  void _step(Duration elapsed) {
    final now = elapsed.inMicroseconds;
    _played += (now - _previous).clamp(0, 33000);
    _previous = now;
    if (_played >= _duration) {
      stop();
      onFrame(1);
    } else {
      onFrame(_played / _duration);
    }
  }

  void stop() => _ticker.stop();
  void dispose() => _ticker.dispose();
}

/// Drive the dye and pull in sequence. An early connection confirmation
/// queues the pull without changing the speed of the ongoing colour sweep.
class RopeMotion extends ChangeNotifier {
  RopeMotion(TickerProvider vsync, VpnPhase phase)
    : _target = _position(phase),
      _value = _position(phase) {
    _track = _RopeTransition(vsync, _step);
  }

  late final _RopeTransition _track;
  double _target;
  double _value;
  double _from = 0;
  double _to = 0;
  double get dye => _value.clamp(0.0, 1.0);
  double get tension => (_value - 1).clamp(0.0, 1.0);
  static const dyeDuration = Duration(milliseconds: 360);
  static const _pullCurve = Cubic(.34, .01, .22, 1);

  static double _position(VpnPhase phase) => switch (phase) {
    VpnPhase.connected => 2,
    VpnPhase.preparing || VpnPhase.connecting || VpnPhase.recovering || VpnPhase.switching => 1,
    VpnPhase.disconnecting || VpnPhase.disconnected || VpnPhase.error => 0,
  };

  void transition(VpnPhase phase, {required bool instant}) {
    final target = phase == VpnPhase.switching && _value == 2
        ? 2.0
        : _position(phase);
    if (!instant && target == _target) return;
    _target = target;
    if (instant) {
      _track.stop();
      _value = target;
      notifyListeners();
      return;
    }
    final next = target == 2 && _value < 1 ? 1.0 : target;
    if (_track.running && _to == next) return;
    _animateTo(next);
  }

  void _animateTo(double next) {
    _from = _value;
    _to = next;
    if (_from == _to) {
      _track.stop();
      return;
    }
    _track.start(switch (next) {
      2 => const Duration(milliseconds: 360),
      1 => dyeDuration,
      _ => Duration(milliseconds: _from > 1 ? 480 : 240),
    });
  }

  void _step(double t) {
    // The dye follows the braid's loss of speed. Reserve the sharper, faster
    // pull curve for the actual change of shape.
    final progress = _to == 1 && _from < 1
        ? _smoothStep(t)
        : _pullCurve.transform(t);
    _value = t == 1 ? _to : _from + (_to - _from) * progress;
    if (t == 1 && _to == 1 && _target == 2) _animateTo(2);
    notifyListeners();
  }

  @override
  void dispose() {
    _track.dispose();
    super.dispose();
  }
}

double _smoothStep(double t) => t * t * (3 - 2 * t);

/// Yarn displacement in turns of the texture. A new command changes velocity
/// from the current speed without resetting the texture or moving the knot.
class RopeTravel extends ValueNotifier<double> {
  RopeTravel(TickerProvider vsync) : super(0) {
    _ramp = _RopeTransition(vsync, _step);
  }

  static const _turnsPerSecond = .1;
  static const _idleStep = Duration(milliseconds: 33);
  static const _startDuration = Duration(milliseconds: 440);
  late final _RopeTransition _ramp;
  Duration get _duration =>
      _target == 0 ? RopeMotion.dyeDuration : _startDuration;
  Timer? _idle;
  double _origin = 0;
  double _speed = 0;
  double _initialSpeed = 0;
  double _target = 0;

  void update({required bool visible, required VpnPhase phase}) {
    final target = phase == VpnPhase.disconnected ? _turnsPerSecond : 0.0;
    if (visible && target == _target) return;
    _idle?.cancel();
    _idle = null;
    _ramp.stop();
    if (!visible) {
      _target = _speed = 0;
      return;
    }
    _origin = value;
    _initialSpeed = _speed;
    _target = target;
    if (_initialSpeed > 0 || _target > 0) _ramp.start(_duration);
  }

  void _step(double t) {
    final seconds = _duration.inMicroseconds / Duration.microsecondsPerSecond;
    final delta = _target - _initialSpeed;
    // Integrate smoothstep analytically. Travel stays continuous and covers
    // the same distance at any refresh rate, even after a dropped frame.
    _speed = _initialSpeed + delta * _smoothStep(t);
    final distance = _initialSpeed * t + delta * t * t * t * (1 - .5 * t);
    value = (_origin + seconds * distance) % 1;
    if (t < 1) return;
    _speed = _target;
    if (_target == 0) return;

    // At cruising speed the braid advances by less than half a pixel per tick.
    // Reserve display-rate updates for acceleration and braking.
    final start = value;
    final increment =
        _turnsPerSecond *
        _idleStep.inMilliseconds /
        Duration.millisecondsPerSecond;
    _idle = Timer.periodic(_idleStep, (timer) {
      value = (start + timer.tick * increment) % 1;
    });
  }

  @override
  void dispose() {
    _idle?.cancel();
    _ramp.dispose();
    super.dispose();
  }
}

/// The pointer changes the command highlight. It never transforms the rope.
class TrosPowerButton extends StatefulWidget {
  const TrosPowerButton({
    super.key,
    required this.phase,
    required this.visible,
    required this.reduce,
    this.onDyeComplete,
  });

  final VpnPhase phase;
  final bool visible;
  final bool reduce;
  final VoidCallback? onDyeComplete;

  @override
  State<TrosPowerButton> createState() => _TrosPowerButtonState();
}

class _TrosPowerButtonState extends State<TrosPowerButton>
    with TickerProviderStateMixin, WidgetsBindingObserver {
  late final RopeMotion _motion;
  late final RopeTravel _travel;
  _RopeSurface? _surface;
  bool _onTop = false;

  // On Windows a visible window can lose focus without being minimized.
  bool get _lifecycleVisible =>
      switch (WidgetsBinding.instance.lifecycleState) {
        null || AppLifecycleState.resumed => true,
        AppLifecycleState.inactive =>
          defaultTargetPlatform == TargetPlatform.windows,
        _ => false,
      };

  @override
  void initState() {
    super.initState();
    _motion = RopeMotion(this, widget.phase);
    _travel = RopeTravel(this);
    WidgetsBinding.instance.addObserver(this);
    _watchDye();
    _load();
  }

  Future<void> _load() async {
    final data = await rootBundle.load('assets/brand/rope.mesh');
    final tile = await rootBundle.load('assets/brand/braid.png');
    final codec = await ui.instantiateImageCodec(Uint8List.sublistView(tile));
    try {
      final image = (await codec.getNextFrame()).image;
      if (!mounted) {
        image.dispose();
        return;
      }
      setState(() => _surface = _RopeSurface(data, image));
      _syncDrift();
    } finally {
      codec.dispose();
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _onTop =
        TickerMode.valuesOf(context).enabled &&
        (ModalRoute.isCurrentOf(context) ?? true);
    _syncDrift();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (!_lifecycleVisible) widget.onDyeComplete?.call();
    _syncDrift();
  }

  void _watchDye() {
    _motion.removeListener(_checkDye);
    if (widget.onDyeComplete == null) return;
    _motion.addListener(_checkDye);
    // A remounted or reduced-motion button may already be fully orange.
    _checkDye();
  }

  void _checkDye() {
    final done = widget.onDyeComplete;
    if (done == null || _motion.dye < 1 || _motion.tension > 0) return;
    _motion.removeListener(_checkDye);
    // A ticker fires before paint. Submit the last orange frame first.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && widget.onDyeComplete == done) done();
    });
  }

  @override
  void didUpdateWidget(TrosPowerButton oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.phase != widget.phase ||
        oldWidget.reduce != widget.reduce ||
        oldWidget.visible != widget.visible) {
      _motion.transition(
        widget.phase,
        instant: widget.reduce || !widget.visible,
      );
      _syncDrift();
    }
    if (oldWidget.onDyeComplete != widget.onDyeComplete) _watchDye();
  }

  void _syncDrift() {
    _travel.update(
      visible:
          widget.visible &&
          !widget.reduce &&
          _onTop &&
          _lifecycleVisible &&
          _surface != null,
      phase: widget.phase,
    );
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _travel.dispose();
    _motion.dispose();
    _surface?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final dark = context.mono.isDark;
    return RepaintBoundary(
      child: AspectRatio(
        aspectRatio: 1,
        child: Stack(
          fit: StackFit.expand,
          clipBehavior: Clip.none,
          children: [
            if (!dark) const CustomPaint(painter: _GroundShadow()),
            if (_surface case final surface?)
              CustomPaint(
                willChange:
                    !widget.reduce && widget.phase != VpnPhase.connected,
                painter: _RopePainter(surface, _motion, _travel, dark),
              )
            else
              const ColoredBox(color: Colors.transparent),
          ],
        ),
      ),
    );
  }
}

class _GroundShadow extends CustomPainter {
  const _GroundShadow();

  @override
  void paint(Canvas canvas, Size size) {
    canvas.save();
    canvas.translate(size.width * .53, size.height * 1.01);
    canvas.scale(size.width * .34, size.height * .052);
    final shade = ui.Gradient.radial(
      Offset.zero,
      1,
      const [Color(0x19191a1a), Color(0x11191a1a), Color(0x00191a1a)],
      const [0, .46, 1],
    );
    canvas.drawCircle(Offset.zero, 1, Paint()..shader = shade);
    canvas.restore();
  }

  @override
  bool shouldRepaint(_GroundShadow oldDelegate) => false;
}

/// Packed projections prepared by tool/bake_rope.cjs. The same yarn coordinates
/// follow the surface between the two poses. Only the short pull needs new
/// positions. Idle travel and colour changes reuse the existing geometry.
class _RopeSurface {
  _RopeSurface(ByteData data, this.braid) {
    final count = data.getUint32(0, Endian.little);
    final indices = data.getUint32(4, Endian.little);
    var offset = data.offsetInBytes + 8;
    Float32List coordinates() {
      final list = Float32List.view(data.buffer, offset, count * 2);
      offset += count * 8;
      return list;
    }

    _base = coordinates();
    _tight = coordinates();
    _baseUv = coordinates();
    _tightUv = coordinates();
    final base = Int32List.view(data.buffer, offset, count);
    final tight = Int32List.view(data.buffer, offset + count * 4, count);
    _ink = Int32List(count);
    _paper = Int32List(count);
    _orange = Int32List(count);
    _locked = Int32List(count);
    for (var i = 0; i < count; i++) {
      final diffuse = (base[i] >> 16) & 255;
      final alpha = base[i] & 0xff000000;
      _ink[i] = alpha | (diffuse * 1.10).round().clamp(0, 255) * 0x010101;
      _paper[i] = alpha | (diffuse * .89).round() * 0x010101;
      _orange[i] = _tint(base[i]);
      _locked[i] = _tint(tight[i]);
    }
    _indices = Uint16List.view(data.buffer, offset + count * 8, indices);
    _xy = Float32List(count * 2);
    _uv = Float32List(count * 2);
    _light = Int32List(count);
  }

  final ui.Image braid;
  late final Float32List _base, _tight, _baseUv, _tightUv, _xy, _uv;
  late final Int32List _ink, _paper, _orange, _locked, _light;
  late final Uint16List _indices;
  ui.Vertices? _mesh;
  double _lastTension = -1;
  int _lastMix = -1;
  bool? _lastDark;

  // Prepare the palette once. The Windows renderer may skip color filters on
  // textured vertices, so both neutral and orange shades live in the mesh.
  static int _tint(int light) {
    final diffuse = (light >> 16) & 255;
    final midtone = (light >> 8) & 255;
    final red = (1.1 * diffuse + .45 * midtone).round().clamp(0, 255);
    return (light & 0xff00ffff) | (red << 16);
  }

  Int32List _blend(Int32List from, Int32List to, int mix) {
    if (mix == 0) return from;
    if (mix == 256) return to;
    // Interpolate red/blue and alpha/green in pairs. No per-frame RGB
    // conversion or floating-point rounding in the vertex loop.
    final a = 256 - mix;
    const rb = 0x00ff00ff;
    const ag = 0xff00ff00;
    for (var i = 0; i < _light.length; i++) {
      final x = from[i];
      final y = to[i];
      _light[i] =
          ((((x & rb) * a + (y & rb) * mix) >> 8) & rb) |
          ((((x & ag) * a + (y & ag) * mix) >> 8) & ag);
    }
    return _light;
  }

  ui.Vertices vertices(RopeMotion motion, bool dark) {
    final t = motion.tension;
    final mix = ((t > 0 ? t : motion.dye) * 256).round();
    if (t == _lastTension && mix == _lastMix && dark == _lastDark) {
      return _mesh!;
    }
    if (t > 0 && t < 1 && t != _lastTension) {
      for (var i = 0; i < _xy.length; i++) {
        _xy[i] = _base[i] + t * (_tight[i] - _base[i]);
        _uv[i] = _baseUv[i] + t * (_tightUv[i] - _baseUv[i]);
      }
    }
    final colors = t > 0
        ? _blend(_orange, _locked, mix)
        : _blend(dark ? _ink : _paper, _orange, mix);
    _mesh?.dispose();
    _lastTension = t;
    _lastMix = mix;
    _lastDark = dark;
    return _mesh = ui.Vertices.raw(
      ui.VertexMode.triangles,
      t == 0
          ? _base
          : t == 1
          ? _tight
          : _xy,
      textureCoordinates: t == 0
          ? _baseUv
          : t == 1
          ? _tightUv
          : _uv,
      colors: colors,
      indices: _indices,
    );
  }

  void dispose() {
    _mesh?.dispose();
    braid.dispose();
  }
}

class _RopePainter extends CustomPainter {
  _RopePainter(this.surface, this.motion, this.offset, this.dark)
    : super(repaint: Listenable.merge([motion, offset]));

  final _RopeSurface surface;
  final RopeMotion motion;
  final ValueNotifier<double> offset;
  final bool dark;

  @override
  void paint(Canvas canvas, Size size) {
    final u = offset.value * surface.braid.width;
    final shader = ui.ImageShader(
      surface.braid,
      TileMode.repeated,
      TileMode.clamp,
      Matrix4.translationValues(u, 0, 0).storage,
      // The mesh blends prefiltered bands using the local strand angle.
      // Only a bilinear sample inside the selected band is needed here.
      filterQuality: FilterQuality.low,
    );
    canvas.save();
    canvas.scale(size.width, size.height);
    canvas.drawVertices(
      surface.vertices(motion, dark),
      BlendMode.modulate,
      Paint()..shader = shader,
    );
    canvas.restore();
    shader.dispose();
  }

  @override
  bool shouldRepaint(_RopePainter old) =>
      old.surface != surface ||
      old.dark != dark ||
      old.motion != motion ||
      old.offset != offset;
}
