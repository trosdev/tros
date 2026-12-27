import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:uuid/uuid.dart';

import '../../../data/services/app_update_service.dart';
import 'windows_registry_ffi.dart';

/// The ZIP has no uninstall entry. A copy of an installed directory is also
/// portable unless its actual path matches our machine-wide Inno installation.
class WindowsAppUpdate {
  static const _uninstallKey =
      r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
      r'\{D431B570-98EB-4C55-AC8E-6D72708C5309}_is1';
  static const _uuid = Uuid();

  static String? get registeredDirectory {
    if (!Platform.isWindows) return null;
    final path = WindowsRegistryFfi.readString(
      _uninstallKey, 'InstallLocation', root: WindowsRegistryFfi.hkeyLocalMachine,
    );
    return path == null || path.isEmpty ? null : p.normalize(path);
  }

  static bool get installed {
    if (!Platform.isWindows) return false;
    try {
      final dir = p.dirname(Platform.resolvedExecutable);
      final registered = registeredDirectory;
      return registered != null && p.equals(registered, dir) &&
          File(p.join(dir, 'uninstall', 'unins000.exe')).existsSync();
    } catch (_) {
      return false;
    }
  }

  static Future<void> openRelease(UpdateOffer offer) async {
    await Process.start(
      p.join(Platform.environment['SystemRoot']!, 'explorer.exe'),
      [offer.releasePage.toString()],
      mode: ProcessStartMode.detached,
    );
  }

  static Future<Directory> _folder() async =>
      Directory(p.join((await getTemporaryDirectory()).path, 'tros-updates'));

  static Future<File> allocate() async {
    final folder = await _folder();
    await folder.create(recursive: true);
    if (await FileSystemEntity.type(folder.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw const UpdateFailure(UpdateIssue.storage);
    }
    final dir = await folder.createTemp('setup-');
    return File(p.join(dir.path, 'tros-${_uuid.v4()}.exe')).create(exclusive: true);
  }

  static Future<void> discard(File file) async {
    try {
      await file.delete();
      await file.parent.delete(); // Never recursively delete other files.
    } on FileSystemException {
      // The setup loader can still hold an image handle. Retry on next launch.
    }
  }

  static Future<void> cleanup() async {
    try {
      final folder = await _folder();
      if (await FileSystemEntity.type(folder.path, followLinks: false) !=
          FileSystemEntityType.directory) {
        return;
      }
      final pattern = RegExp(r'^tros-[0-9a-f-]{36}\.exe$');
      await for (final dir in folder.list(followLinks: false)) {
        if (dir is! Directory || !p.basename(dir.path).startsWith('setup-')) continue;
        for (final item in await dir.list(followLinks: false).toList()) {
          if (item is File && pattern.hasMatch(p.basename(item.path))) {
            await discard(item);
          }
        }
      }
    } catch (_) {
      // A stale installer should never prevent the application from starting.
    }
  }

  static final _kernel = DynamicLibrary.open('kernel32.dll');
  static final _isAdmin = DynamicLibrary.open('shell32.dll')
      .lookupFunction<Int32 Function(), int Function()>('IsUserAnAdmin');
  static final _open = _kernel.lookupFunction<
      IntPtr Function(Pointer<Utf16>, Uint32, Uint32, Pointer<Void>, Uint32, Uint32, IntPtr),
      int Function(Pointer<Utf16>, int, int, Pointer<Void>, int, int, int)>('CreateFileW');
  static final _createEvent = _kernel.lookupFunction<
      IntPtr Function(Pointer<Void>, Int32, Int32, Pointer<Utf16>),
      int Function(Pointer<Void>, int, int, Pointer<Utf16>)>('CreateEventW');
  static final _wait = _kernel.lookupFunction<
      Uint32 Function(IntPtr, Uint32), int Function(int, int)>('WaitForSingleObject');
  static final _signal = _kernel.lookupFunction<
      Int32 Function(IntPtr), int Function(int)>('SetEvent');
  static final _reset = _kernel.lookupFunction<
      Int32 Function(IntPtr), int Function(int)>('ResetEvent');
  static final _close = _kernel.lookupFunction<
      Int32 Function(IntPtr), int Function(int)>('CloseHandle');

  static int _event(String name) => using((arena) {
    final handle = _createEvent(nullptr, 1, 0, name.toNativeUtf16(allocator: arena));
    if (handle == 0) throw const UpdateFailure(UpdateIssue.installFailed);
    return handle;
  });

  // Deny writes, deletes and renames across the final hash and Process.start.
  static int _lock(String path, {bool directory = false}) => using((arena) {
    final handle = _open(path.toNativeUtf16(allocator: arena),
        directory ? 0 : 0x80000000, directory ? 3 : 1, nullptr, 3,
        directory ? 0x02000000 : 0x00200000, 0);
    if (handle == -1) throw const UpdateFailure(UpdateIssue.integrity);
    return handle;
  });

  static Future<void> launch({
    required VerifiedSetup setup,
    required Future<void> Function() verify,
    required Future<void> Function() shutdown,
    required bool resume,
    required bool english,
  }) async {
    if (!installed) throw const UpdateFailure(UpdateIssue.installFailed);
    // Inno needs the original, unelevated token to start the new client.
    if (_isAdmin() != 0) throw const UpdateFailure(UpdateIssue.elevated);
    final displayVersion = WindowsRegistryFfi.readString(
      _uninstallKey, 'DisplayVersion', root: WindowsRegistryFfi.hkeyLocalMachine,
    ) ?? '';
    final registered = updateVersion(displayVersion);
    if (registered == null || setup.offer.version <= registered) {
      throw const UpdateFailure(UpdateIssue.integrity);
    }
    final token = _uuid.v4();
    final prefix = 'Local\\TrosUpdate-$token';
    final handles = <int>[];
    try {
      handles.add(_lock(setup.file.parent.path, directory: true));
      handles.add(_lock(setup.file.path));
      if (await FileSystemEntity.type(setup.file.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const UpdateFailure(UpdateIssue.integrity);
      }
      await verify();
      final ready = _event('$prefix-ready');
      handles.add(ready);
      final stopped = _event('$prefix-stopped');
      handles.add(stopped);
      // Let Inno request its own UAC elevation. Do not use the runas verb.
      final child = await Process.start(setup.file.path, [
        '/SP-', '/SILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/NOCANCEL',
        english ? '/LANG=english' : '/LANG=russian',
        '/TROSUPDATE=$token', '/TROSFROM=$displayVersion',
        if (resume) '/TROSRESUME=1',
      ], workingDirectory: setup.file.parent.path);
      unawaited(child.stdout.drain<void>());
      unawaited(child.stderr.drain<void>());
      var finished = false;
      unawaited(child.exitCode.then<void>((_) { finished = true; }));
      final clock = Stopwatch()..start();
      while (_wait(ready, 0) == 258) { // WAIT_TIMEOUT
        if (finished || clock.elapsed > const Duration(minutes: 5)) {
          throw const UpdateFailure(UpdateIssue.cancelled);
        }
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
      if (finished || _wait(ready, 0) != 0) {
        throw const UpdateFailure(UpdateIssue.installFailed);
      }
      // Only a post-UAC PrepareToInstall can reach this point. Setup must
      // observe BOTH this acknowledgement and the old process's mutex release.
      try {
        await shutdown();
        if (finished || _signal(stopped) == 0) {
          throw const UpdateFailure(UpdateIssue.installFailed);
        }
      } catch (_) {
        _reset(ready); // Let Setup abort immediately if teardown failed.
        rethrow;
      }
    } on ProcessException catch (error) {
      throw UpdateFailure(error.errorCode == 1223
          ? UpdateIssue.cancelled : UpdateIssue.installFailed);
    } finally {
      for (final handle in handles.reversed) {
        _close(handle);
      }
    }
  }
}
