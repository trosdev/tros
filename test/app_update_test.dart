import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tros/data/services/app_update_service.dart';

void main() {
  const source = GitHubUpdateSource();
  final current = updateVersion('0.2.0-beta+2')!;

  Map<String, dynamic> release(String tag, {bool draft = false, String? name}) {
    final exe = name ?? UpdateOffer.installerName(tag);
    return {
      'tag_name': tag,
      'draft': draft,
      'prerelease': tag.contains('-'),
      'assets': [
        for (final suffix in ['.sig', '.sha256', '', '.zip'])
          {'name': '$exe$suffix', 'state': 'uploaded', 'size': 4},
      ],
    };
  }

  test('SemVer ignores builds, orders prereleases and excludes downgrades', () {
    expect(updateVersion('v0.2.0-beta'), current);
    expect(updateVersion('v0.2.0-beta+99'), current);
    expect(updateVersion('v0.2.0-beta.10')! > updateVersion('v0.2.0-beta.2')!, isTrue);
    expect(updateVersion('v0.2.0')! > current, isTrue);
    expect(updateVersion('v0.2.0-beta.01'), isNull);
    expect(updateVersion('v0.02.0'), isNull);
    expect(source.select([release('v0.2.0-beta+99'), release('v0.1.9')], current), isNull);
    expect(source.select([release('v0.3.0-beta')], updateVersion('0.2.0')!), isNull);
  });

  test('only an uploaded x64 installer with both companions is eligible', () {
    final previous = updateVersion('0.3.0-beta+5')!;
    const tag = 'v0.4.0-beta';
    final exe = UpdateOffer.installerName(tag);
    for (final suffix in ['', '.sha256', '.sig']) {
      final incomplete = release(tag);
      final assets = incomplete['assets'] as List;
      final asset = assets.singleWhere((a) => a['name'] == '$exe$suffix');
      asset['state'] = 'starter';
      expect(source.select([incomplete], previous), isNull, reason: 'Pending $exe$suffix');
      assets.remove(asset);
      expect(source.select([incomplete], previous), isNull, reason: 'Missing $exe$suffix');
    }
    final duplicate = release(tag);
    final assets = duplicate['assets'] as List;
    assets.add(assets.singleWhere((a) => a['name'] == exe));
    expect(source.select([duplicate], previous), isNull);
    final highest = source.select([
      release('v0.3.0-beta'),
      release(tag),
      release('v0.3.9'),
      release('v0.5.0', draft: true),
      release('v0.6.0', name: 'tros-v0.6.0-windows-arm64-setup.exe'),
      release('v0.7.0', name: 'tros-v0.7.0-windows-x64.zip'),
      release('v0.8.0', name: 'tros-v0.8.0-windows-x64-setup.exe.sig'),
    ], previous);
    expect(highest?.filename, 'tros-v0.4.0-beta-windows-x64-setup.exe');
  });

  test('a valid signature cannot authorize another binary, tag or older release', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final dir = await Directory.systemTemp.createTemp('tros-updater-test-');
    final file = File('${dir.path}/fixture.bin');
    addTearDown(() async {
      if (await file.exists()) await file.delete();
      await dir.delete();
    });
    final algorithm = Ed25519();
    final pair = await algorithm.newKeyPair();
    final public = await pair.extractPublicKey();
    final service = AppUpdateService.forTesting(updateVersion('0.3.0-beta+5')!, base64Encode(public.bytes));
    addTearDown(service.close);
    final bytes = [1, 2, 3, 4];
    await file.writeAsBytes(bytes);
    final hash = (await Sha256().hash(bytes)).bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0')).join();

    Future<VerifiedSetup> signed(String tag) async {
      final offer = source.select([release(tag)], updateVersion('0.0.1-beta')!)!;
      final message = ['tros-update-v1', tag, 'tros-$tag-windows-x64-setup.exe', hash, ''];
      final sig = await algorithm.sign(utf8.encode(message.join('\n')), keyPair: pair);
      return VerifiedSetup(offer, file, hash, sig.bytes);
    }

    final denied = throwsA(isA<UpdateFailure>().having(
      (e) => e.issue, 'reason', UpdateIssue.integrity,
    ));
    final valid = await signed('v0.4.0-beta');
    await service.verify(prefs, valid);
    final other = await signed('v0.4.1-beta');
    await expectLater(service.verify(prefs,
        VerifiedSetup(other.offer, file, hash, valid.signature)), denied);
    await expectLater(service.verify(prefs, await signed('v0.1.0')), denied);
    await expectLater(service.verify(prefs, await signed('v0.3.0-beta+99')), denied);
    await file.writeAsBytes([1, 2, 3, 5]);
    await expectLater(service.verify(prefs, valid), denied);
    await file.writeAsBytes(bytes);
    await prefs.setString('tros.update.verified.v1', 'v0.4.1-beta');
    await expectLater(service.verify(prefs, valid), denied);
  });
}
