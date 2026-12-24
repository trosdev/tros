import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../data/services/app_update_service.dart';
import '../domain/models/app_settings.dart';
import '../engine/platform/windows/windows_app_update.dart';
import 'l10n.dart';
import 'providers.dart';

final appUpdatesProvider = NotifierProvider<AppUpdates, UpdateState>(AppUpdates.new);
final updateRolledBackProvider = Provider<bool>((_) => false);

enum UpdatePhase { idle, checking, downloading, ready, installing, exiting }

class UpdateState {
  const UpdateState({
    this.phase = UpdatePhase.idle,
    this.offer,
    this.issue,
    this.percent = 0,
    this.checked = false,
  });

  final UpdatePhase phase;
  final UpdateOffer? offer;
  final UpdateIssue? issue;
  final int percent;
  final bool checked;

  bool get installing =>
      phase == UpdatePhase.installing || phase == UpdatePhase.exiting;
  bool get busy => installing || phase == UpdatePhase.checking ||
      phase == UpdatePhase.downloading;
  bool get showBadge => offer != null || issue == UpdateIssue.installFailed;
}

class AppUpdates extends Notifier<UpdateState> {
  static const _due = 'tros.update.next.v1';
  static const _limited = 'tros.update.rateLimit.v1';
  final _random = Random();
  late final AppUpdateService _service;
  Timer? _timer;
  Timer? _cleanupTimer;
  Future<void>? _cleanup;
  VerifiedSetup? _setup;

  @override
  UpdateState build() {
    if (updateVersion(TrosStrings.appVersion) == null) {
      return const UpdateState(issue: UpdateIssue.invalidRelease);
    }
    _service = AppUpdateService(TrosStrings.appVersion);
    if (Platform.isWindows) {
      // Give the installer from a successful restart time to release its EXE.
      _cleanupTimer = Timer(const Duration(seconds: 10), () {
        if (!state.busy && _setup == null) _cleanup = WindowsAppUpdate.cleanup();
      });
      ref.listen(
        trosProvider.select((s) => s.initialized && s.settings.autoCheckUpdates),
        (_, enabled) {
          _timer?.cancel();
          if (enabled) unawaited(_restoreSchedule());
        },
        fireImmediately: true,
      );
    }
    ref.onDispose(() {
      _timer?.cancel();
      _cleanupTimer?.cancel();
      _service.close();
    });
    return UpdateState(issue: ref.read(updateRolledBackProvider)
        ? UpdateIssue.installFailed : null);
  }

  bool get _enabled => ref.mounted && ref.read(trosProvider).settings.autoCheckUpdates;

  void _schedule(Duration delay) {
    _timer?.cancel();
    if (!_enabled) return;
    _timer = Timer(delay, () => unawaited(check(manual: false)));
  }

  Future<void> _restoreSchedule() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      if (!_enabled) return;
      if (state.busy) {
        _schedule(const Duration(hours: 1));
        return;
      }
      final cached = _service.cached(prefs);
      if (cached != null && state.offer == null && state.issue == null) {
        state = UpdateState(offer: cached);
      }
      final due = max(prefs.getInt(_due) ?? 0, prefs.getInt(_limited) ?? 0);
      final wait = due - DateTime.now().millisecondsSinceEpoch;
      _schedule(Duration(milliseconds: max(wait, (15 + _random.nextInt(45)) * 1000)));
    } catch (_) {
      _schedule(const Duration(hours: 1));
    }
  }

  UpdateIssue _issue(Object error) => switch (error) {
    UpdateFailure() => error.issue,
    FileSystemException() => UpdateIssue.storage,
    FormatException() => UpdateIssue.invalidRelease,
    _ => UpdateIssue.network,
  };

  Future<void> check({bool manual = true}) async {
    if (!Platform.isWindows || (!manual && !_enabled)) return;
    if (updateVersion(TrosStrings.appVersion) == null) return;
    if (state.busy) {
      if (!manual) _schedule(const Duration(hours: 1));
      return;
    }
    final previous = state;
    state = UpdateState(phase: UpdatePhase.checking, offer: previous.offer);
    var delay = Duration(hours: 1, minutes: _random.nextInt(10));
    SharedPreferences? prefs;
    try {
      prefs = await SharedPreferences.getInstance();
      final until = DateTime.fromMillisecondsSinceEpoch(prefs.getInt(_limited) ?? 0);
      if (until.isAfter(DateTime.now())) {
        throw UpdateFailure(UpdateIssue.rateLimit, until);
      }
      final offer = await _service.check(prefs);
      if (!ref.mounted) return;
      delay = Duration(hours: 12, minutes: _random.nextInt(15));
      final staged = _setup;
      if (staged != null && staged.offer.tag == offer?.tag &&
          staged.offer.size == offer?.size) {
        state = UpdateState(phase: UpdatePhase.ready, offer: staged.offer, checked: true);
      } else {
        _setup = null;
        if (staged != null) unawaited(WindowsAppUpdate.discard(staged.file));
        state = UpdateState(offer: offer, checked: true);
      }
    } catch (error) {
      if (!ref.mounted) return;
      state = manual
          ? UpdateState(phase: previous.phase, offer: previous.offer, issue: _issue(error))
          : previous;
      if (error is UpdateFailure && error.retryAt != null) {
        final retry = error.retryAt!;
        delay = retry.difference(DateTime.now()) + Duration(seconds: 30 + _random.nextInt(240));
        try {
          await prefs?.setInt(_limited, retry.millisecondsSinceEpoch);
        } catch (_) {}
      }
    } finally {
      if (ref.mounted) {
        _schedule(delay);
        try {
          await prefs?.setInt(_due, DateTime.now().add(delay).millisecondsSinceEpoch);
        } catch (_) {}
      }
    }
  }

  Future<void> openRelease(UpdateOffer offer) async {
    if (state.busy || state.offer != offer) return;
    try {
      await WindowsAppUpdate.openRelease(offer);
    } catch (_) {
      if (ref.mounted) state = UpdateState(offer: offer, issue: UpdateIssue.installFailed);
    }
  }

  // This is the only download entry point. Timers never call it.
  Future<void> accept(UpdateOffer offer) async {
    if (state.busy || state.offer != offer || _setup != null) return;
    state = UpdateState(phase: UpdatePhase.downloading, offer: offer);
    File? file;
    try {
      if (!WindowsAppUpdate.installed) throw const UpdateFailure(UpdateIssue.installFailed);
      final prefs = await SharedPreferences.getInstance();
      await _cleanup;
      file = await WindowsAppUpdate.allocate();
      final setup = await _service.download(prefs, offer, file, (percent) {
        if (ref.mounted) {
          state = UpdateState(phase: UpdatePhase.downloading, offer: offer, percent: percent);
        }
      });
      if (!ref.mounted) return;
      _setup = setup;
      state = UpdateState(phase: UpdatePhase.ready, offer: offer);
    } catch (error) {
      if (ref.mounted) state = UpdateState(offer: offer, issue: _issue(error));
    } finally {
      if (file != null && _setup == null) await WindowsAppUpdate.discard(file);
    }
  }

  void _requireIdle(TrosAppState s, TrosAppState approved, bool holdConfirmed) {
    // A tray action or an automatic switch can replace the session while
    // the confirmation dialog or the Windows elevation prompt is open.
    if (!s.initialized || s.settingUp || s.isManagingService || s.downloadingCore != null ||
        s.isUpdatingRuleSets || s.isUpdatingSubscription || s.runtime.phase.isBusy ||
        s.runtime.phase != approved.runtime.phase ||
        s.runtime.connectedAt != approved.runtime.connectedAt ||
        s.runtime.activeProfileId != approved.runtime.activeProfileId ||
        s.selectedProfileId != approved.selectedProfileId) {
      throw const UpdateFailure(UpdateIssue.busy);
    }
    if (s.runtime.phase.isActive && s.settings.killSwitch &&
        s.settings.killSwitchHoldToStop && !holdConfirmed) {
      throw const UpdateFailure(UpdateIssue.holdToStop);
    }
  }

  Future<void> install(
    UpdateOffer offer, {
    required TrosAppState approved,
    required bool holdConfirmed,
  }) async {
    final setup = _setup;
    if (state.busy || setup == null || setup.offer != offer) return;
    final resume = approved.runtime.phase.isActive;
    void confirmSession() =>
        _requireIdle(ref.read(trosProvider), approved, holdConfirmed);
    final controller = ref.read(trosProvider.notifier);
    state = UpdateState(phase: UpdatePhase.installing, offer: offer);
    try {
      confirmSession();
      final prefs = await SharedPreferences.getInstance();
      await WindowsAppUpdate.launch(
        setup: setup,
        resume: resume,
        english: ref.read(trosProvider).settings.language == AppLanguage.en,
        verify: () => _service.verify(prefs, setup),
        shutdown: () async {
          confirmSession();
          try {
            await controller.prepareForUpdate(confirmSession: confirmSession);
          } on UpdateFailure {
            rethrow;
          } catch (_) {
            throw const UpdateFailure(UpdateIssue.shutdownFailed);
          }
        },
      );
      // The root window owns the tray, listeners and final process exit.
      if (ref.mounted) state = const UpdateState(phase: UpdatePhase.exiting);
    } catch (error) {
      if (!ref.mounted) return;
      var issue = error is UpdateFailure ? error.issue : UpdateIssue.installFailed;
      try {
        await controller.recoverFromUpdate(resume: resume);
      } catch (_) {
        issue = UpdateIssue.shutdownFailed;
      }
      if (issue == UpdateIssue.integrity || error is FileSystemException) {
        _setup = null;
        await WindowsAppUpdate.discard(setup.file);
      }
      if (!ref.mounted) return;
      state = UpdateState(offer: offer, issue: issue,
          phase: _setup == null ? UpdatePhase.idle : UpdatePhase.ready);
    }
  }
}
