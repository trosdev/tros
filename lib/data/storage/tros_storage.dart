import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../../domain/models/app_settings.dart';
import '../../domain/models/dns_config.dart';
import '../../domain/models/routing_rule.dart';
import '../../domain/models/server_profile.dart';
import '../../domain/models/subscription.dart';
import 'atomic_file_writer.dart';

/// Atomic local JSON storage for profiles, subscriptions, and routing rules.
/// Serializes concurrent writes per target file and uses Win32 `MoveFileExW`
/// (`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`) on Windows (atomic
/// `rename(2)` on POSIX) so abrupt power loss or parallel saves never corrupt
/// or lose user configs.
class TrosStorage {
  TrosStorage({this.customStoreDir});

  final String? customStoreDir;

  static final Map<String, Future<void>> _writeQueues = <String, Future<void>>{};

  static const _settingsKey = 'tros_app_settings_v1';
  static const _setupKey = 'tros.windows.components.v1';
  static const _settingsMigrationV2Key = 'tros_settings_migrated_v2';
  static const _settingsMigrationV3Key = 'tros_settings_migrated_v3';
  static const _settingsMigrationV4Key = 'tros_settings_migrated_v4';
  static const _settingsMigrationV5Key = 'tros_settings_migrated_v5';
  static const _selectedProfileKey = 'tros_selected_profile_v1';
  static const _initializedKey = 'tros_store_initialized_v1';

  Future<List<String>?> loadSetupComponents() async =>
      (await SharedPreferences.getInstance()).getStringList(_setupKey);

  Future<void> saveSetupComponents(List<String> names) async {
    final prefs = await SharedPreferences.getInstance();
    if (!await prefs.setStringList(_setupKey, names)) {
      throw StateError('Cannot save component selection');
    }
  }

  Future<Directory> _storeDir() async {
    final String dirPath;
    if (customStoreDir != null) {
      dirPath = customStoreDir!;
    } else {
      final support = await getApplicationSupportDirectory();
      dirPath = p.join(support.path, 'store');
    }
    final dir = Directory(dirPath);
    if (!dir.existsSync()) {
      await dir.create(recursive: true);
    }
    return dir;
  }

  Future<AppSettings> loadSettings() async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_settingsKey);
    if (raw == null || raw.isEmpty) {
      await prefs.setBool(_settingsMigrationV2Key, true);
      await prefs.setBool(_settingsMigrationV3Key, true);
      await prefs.setBool(_settingsMigrationV4Key, true);
      await prefs.setBool(_settingsMigrationV5Key, true);
      return const AppSettings();
    }
    try {
      var settings = AppSettings.fromJson(
        jsonDecode(raw) as Map<String, dynamic>,
      );
      // One-time v2 upgrade for existing users still sitting on the old
      // TUN/DNS defaults that triggered DoH handshake storms & jumbo MTU stalls.
      if (prefs.getBool(_settingsMigrationV2Key) != true) {
        var changed = false;
        if (settings.dnsMode == DnsMode.remote) {
          settings = settings.copyWith(dnsMode: DnsMode.fakeIp);
          changed = true;
        }
        if (settings.remoteDns == DnsConfigCatalog.legacyDefaultRemoteDns) {
          settings = settings.copyWith(
            remoteDns: DnsConfigCatalog.defaultRemoteDns,
          );
          changed = true;
        }
        if (settings.tunMtu == 9000) {
          settings = settings.copyWith(tunMtu: 1500);
          changed = true;
        }
        if (changed) {
          await prefs.setString(_settingsKey, jsonEncode(settings.toJson()));
        }
        await prefs.setBool(_settingsMigrationV2Key, true);
      }
      // One-time v3/v4 upgrade: migrate untouched legacy Apple / Cloudflare
      // test URLs to canonical Google HTTP 204 (`www.gstatic.com/generate_204`)
      // for accurate, low-overhead Unified Delay RTT matching Hiddify/Mihomo.
      if (prefs.getBool(_settingsMigrationV3Key) != true) {
        await prefs.setBool(_settingsMigrationV3Key, true);
      }
      if (prefs.getBool(_settingsMigrationV4Key) != true) {
        if (settings.connectionTestUrl ==
                AppSettings.legacyAppleConnectionTestUrl ||
            settings.connectionTestUrl ==
                AppSettings.legacyCloudflareConnectionTestUrl) {
          settings = settings.copyWith(
            connectionTestUrl: AppSettings.defaultConnectionTestUrl,
          );
          await prefs.setString(_settingsKey, jsonEncode(settings.toJson()));
        }
        await prefs.setBool(_settingsMigrationV4Key, true);
      }
      // One-time v5 upgrade: bump untouched legacy 10 MB speed test default to
      // Standard (50 MB) for realistic 200+ Mbps multi-stream saturation.
      if (prefs.getBool(_settingsMigrationV5Key) != true) {
        if (settings.speedTestSizeMb ==
            AppSettings.legacyDefaultSpeedTestSizeMb) {
          settings = settings.copyWith(
            speedTestSizeMb: AppSettings.defaultSpeedTestSizeMb,
          );
          await prefs.setString(_settingsKey, jsonEncode(settings.toJson()));
        }
        await prefs.setBool(_settingsMigrationV5Key, true);
      }
      return settings;
    } catch (_) {
      return const AppSettings();
    }
  }

  Future<void> saveSettings(AppSettings settings) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_settingsKey, jsonEncode(settings.toJson()));
  }

  Future<String?> loadSelectedProfileId() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_selectedProfileKey);
  }

  Future<void> saveSelectedProfileId(String? id) async {
    final prefs = await SharedPreferences.getInstance();
    if (id == null) {
      await prefs.remove(_selectedProfileKey);
    } else {
      await prefs.setString(_selectedProfileKey, id);
    }
  }

  Future<List<ServerProfile>> loadProfiles() async {
    final prefs = await SharedPreferences.getInstance();
    final dir = await _storeDir();
    final file = File(p.join(dir.path, 'profiles.json'));

    if (!file.existsSync()) {
      await prefs.setBool(_initializedKey, true);
      return const [];
    }

    try {
      final list = jsonDecode(await file.readAsString()) as List<dynamic>;
      return list
          .whereType<Map<String, dynamic>>()
          .map(ServerProfile.fromJson)
          .toList();
    } catch (_) {
      return const [];
    }
  }

  Future<void> saveProfiles(List<ServerProfile> profiles) async {
    final dir = await _storeDir();
    await _atomicWrite(
      p.join(dir.path, 'profiles.json'),
      jsonEncode(profiles.map((e) => e.toJson()).toList()),
    );
  }

  Future<List<Subscription>> loadSubscriptions() async {
    final dir = await _storeDir();
    final file = File(p.join(dir.path, 'subscriptions.json'));
    if (!file.existsSync()) return const [];

    try {
      final list = jsonDecode(await file.readAsString()) as List<dynamic>;
      return list
          .whereType<Map<String, dynamic>>()
          .map(Subscription.fromJson)
          .toList();
    } catch (_) {
      return const [];
    }
  }

  Future<void> saveSubscriptions(List<Subscription> subs) async {
    final dir = await _storeDir();
    await _atomicWrite(
      p.join(dir.path, 'subscriptions.json'),
      jsonEncode(subs.map((e) => e.toJson()).toList()),
    );
  }

  Future<List<RoutingRule>> loadRules() async {
    final dir = await _storeDir();
    final file = File(p.join(dir.path, 'rules.json'));
    if (!file.existsSync()) {
      final defaults = _defaultRules();
      await saveRules(defaults);
      return defaults;
    }

    try {
      final list = jsonDecode(await file.readAsString()) as List<dynamic>;
      return list
          .whereType<Map<String, dynamic>>()
          .map(RoutingRule.fromJson)
          .toList();
    } catch (_) {
      return const [];
    }
  }

  Future<void> saveRules(List<RoutingRule> rules) async {
    final dir = await _storeDir();
    await _atomicWrite(
      p.join(dir.path, 'rules.json'),
      jsonEncode(rules.map((e) => e.toJson()).toList()),
    );
  }

  Future<void> _atomicWrite(String targetPath, String content) {
    return _enqueueFileWrite(
      targetPath,
      () => AtomicFileWriter.writeString(targetPath, content),
    );
  }

  Future<void> _enqueueFileWrite(
    String targetPath,
    Future<void> Function() task,
  ) {
    final key = Platform.isWindows ? targetPath.toLowerCase() : targetPath;
    final prev = _writeQueues[key] ?? Future<void>.value();
    final run = prev.then((_) => task());
    final tail = run.then<void>((_) {}, onError: (_) {});
    _writeQueues[key] = tail;
    tail.whenComplete(() {
      if (identical(_writeQueues[key], tail)) {
        _writeQueues.remove(key);
      }
    });
    return run;
  }

  List<RoutingRule> _defaultRules() => RoutingRule.defaultBuiltInRules();
}
