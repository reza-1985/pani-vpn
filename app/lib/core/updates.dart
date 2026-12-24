import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';

import '../app_info.dart';
import '../app_settings.dart';
import 'android_core.dart';
import 'announcements.dart';
import 'core_api.dart';
import 'core_controller.dart';
import 'models.dart';

/// The release's APKs, one per processor type (scripts/build-android.ps1,
/// .github/workflows/build.yml); others get the universal one.
const _apkAbis = {'arm64-v8a', 'armeabi-v7a', 'x86_64'};

/// Where the Download button goes: the release's file for this copy of the
/// app, which the browser downloads at once (no page to choose from): on a
/// phone the APK for its processor; on Windows the installer for an
/// installed copy (its uninstaller is beside it) and the zip for a portable
/// one; on macOS the disk image; on Linux the archive for the processor.
Future<String> downloadUrl(
  Release release, {
  String? os,
  String? abi,
  bool? installed,
  String? platformVersion,
}) async {
  final system = os ?? Platform.operatingSystem;
  if (release.downloads.isNotEmpty) {
    final String key;
    switch (system) {
      case 'android':
        final cpu = abi ?? await AndroidCore.abi().catchError((Object _) => '');
        key = release.downloads.containsKey(cpu) ? cpu : 'universal';
      case 'windows':
        final dir = File(Platform.resolvedExecutable).parent.path;
        final setup =
            installed ??
            File('$dir${Platform.pathSeparator}unins000.exe').existsSync();
        key = setup ? 'installer-x64' : 'archive-x64';
      case 'macos':
        key = 'installer';
      default:
        key = archiveKey(system, platformVersion ?? Platform.version);
    }
    final asset = release.downloads[key];
    if (asset == null &&
        linuxPackagings.any((kind) => key.startsWith('$kind-')) &&
        release.url.isNotEmpty) {
      // A release without this copy's packaging: its page.
      return release.url;
    }
    if (asset == null) {
      throw const FormatException('No download for this system');
    }
    return latestLink(asset.url);
  }
  if (!release.url.contains('/releases/tag/')) return release.url;
  final String name;
  if (Platform.isAndroid) {
    final abi = await AndroidCore.abi().catchError((Object _) => '');
    name = apkName(abi);
  } else if (Platform.isWindows) {
    final dir = File(Platform.resolvedExecutable).parent.path;
    final installed = File('$dir${Platform.pathSeparator}unins000.exe');
    name = windowsName(installed: installed.existsSync());
  } else if (Platform.isMacOS) {
    name = 'macOS.dmg';
  } else if (Platform.isLinux) {
    name = linuxName(Platform.version);
  } else {
    return release.url;
  }
  return latestLink(releaseFileUrl(release.url, name));
}

/// A GitHub release file's link that keeps working: the newest release's
/// file of the same name (releases/latest/download), with the version taken
/// out of the name (each release carries its files under fixed names too),
/// so a link a user passes on never fetches an old version. Other links
/// stay as they are.
String latestLink(String url) {
  final match = RegExp(
    r'^(https://github\.com/[^/]+/[^/]+/releases)/download/[^/]+/([^/?#]+)$',
  ).firstMatch(url);
  if (match == null) return url;
  final file = match[2]!.replaceFirst(
    RegExp(r'^Pani-VPN-\d+\.\d+\.\d+-'),
    'Pani-VPN-',
  );
  return '${match[1]}/latest/download/$file';
}

/// The APK's name part for processor [abi].
String apkName(String abi) =>
    'Android-${_apkAbis.contains(abi) ? abi : 'universal'}.apk';

/// The Windows file's name part: the installer, or the portable zip.
String windowsName({required bool installed}) =>
    installed ? 'Windows-Setup-x64.exe' : 'Windows-x64.zip';

/// The file `Pani-VPN-[name]` in the release whose page is [releaseUrl]
/// (".../releases/tag/v1.2.3").
String releaseFileUrl(String releaseUrl, String name) =>
    '${releaseUrl.replaceFirst('/releases/tag/', '/releases/download/')}'
    '/Pani-VPN-$name';

/// The APK for processor [abi] in the release whose page is [releaseUrl].
String apkUrl(String releaseUrl, String abi) =>
    releaseFileUrl(releaseUrl, apkName(abi));

/// An Android APK download in the app: how far it got (null while the size
/// is unknown), byte counts when known, and the downloaded file once ready.
class AndroidDownload {
  const AndroidDownload({
    required this.version,
    this.progress,
    this.received = 0,
    this.total = 0,
    this.file,
  });

  /// The release being downloaded, or already downloaded.
  final String version;

  /// 0..1 while downloading, null while the size is unknown.
  final double? progress;

  /// Bytes downloaded so far.
  final int received;

  /// Total bytes expected, or 0 when unknown.
  final int total;

  /// The downloaded APK's path, once the download finished.
  final String? file;

  bool get downloading => file == null;
  bool get ready => file != null;
}

/// Formats a download's percentage (and megabytes when [total] is known) for
/// progress indicators, e.g. `42% (16.8 / 40.0 MB)`.
String formatDownloadProgress(
  double? progress, {
  int received = 0,
  int total = 0,
}) {
  if (progress == null) return '';
  final pct = '${(progress.clamp(0.0, 1.0) * 100).round()}%';
  if (total > 0) {
    final doneMb = (received / (1024 * 1024)).toStringAsFixed(1);
    final totalMb = (total / (1024 * 1024)).toStringAsFixed(1);
    return '$pct ($doneMb / $totalMb MB)';
  }
  return pct;
}

/// Downloads [url] into [file], reporting 0..1 progress (never while the
/// size is unknown); throws when the download fails, leaving no partial
/// file behind. [proxy] is the proxy authority to download through
/// ("127.0.0.1:port"), or null to connect directly.
Future<void> downloadUpdateFile(
  String url,
  File file, {
  void Function(double? progress)? onProgress,
  void Function(int received, int total)? onBytes,
  String? proxy,
}) async {
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 15)
    ..autoUncompress = false
    ..findProxy = (_) => proxy == null ? 'DIRECT' : 'PROXY $proxy; DIRECT';
  try {
    final req = await client.getUrl(Uri.parse(url));
    final res = await req.close();
    if (res.statusCode != HttpStatus.ok) {
      throw HttpException(
        'download failed: HTTP ${res.statusCode}',
        uri: Uri.parse(url),
      );
    }
    final total = res.contentLength > 0
        ? res.contentLength
        : (int.tryParse(res.headers.value(HttpHeaders.contentLengthHeader) ?? '') ??
              -1);
    var received = 0;
    var notified = -1.0;
    var lastNotify = DateTime.fromMillisecondsSinceEpoch(0);
    final sink = file.openWrite();
    try {
      await for (final chunk in res) {
        received += chunk.length;
        sink.add(chunk);
        final now = DateTime.now();
        final shouldNotifyTime = now.difference(lastNotify).inMilliseconds >= 100;
        if (total > 0) {
          final progress = (received / total).clamp(0.0, 1.0);
          if (progress - notified >= 0.005 || shouldNotifyTime || progress >= 1) {
            notified = progress;
            lastNotify = now;
            onProgress?.call(progress);
            onBytes?.call(received, total);
          }
        } else if (shouldNotifyTime) {
          lastNotify = now;
          onBytes?.call(received, 0);
        }
      }
      if (total > 0 && notified < 1) {
        onProgress?.call(1);
        onBytes?.call(received, total);
      }
    } finally {
      await sink.close();
    }
  } catch (_) {
    try {
      if (await file.exists()) await file.delete();
    } on Exception {
      // A partial file is harmless; the next download overwrites it.
    }
    rethrow;
  } finally {
    client.close();
  }
}

/// The local proxy for GitHub requests, on networks that block GitHub: the
/// VPN's own while it runs without a proxy login; null otherwise.
String? updateProxy(CoreStatus? status) {
  final proxy = status?.proxy;
  if (status?.state.phase != Phase.running || proxy == null) return null;
  if (proxy.loginRequired) return null;
  return CoreLocator.listenUri(proxy.listen).authority;
}

/// Looks for a newer release on GitHub daily: the app looks 5 seconds
/// after it starts, and then every hour, whether a day has passed since
/// the last look that worked. What it finds is kept in the settings, so the
/// home page shows it after a restart too; the computer also shows a
/// notification while the window is in the tray. The About page looks at
/// once, whenever asked. Android's daily check uses stable, while
/// About asks for latest without delaying its next daily check.
///
/// The desktop apps (Windows, Linux, macOS) install it themselves (their
/// core: core/internal/update): Update downloads it through the VPN while it
/// runs, and the app closes and opens again as the new version. With
/// automatic updates (on unless turned off), a version found downloads in
/// the background and installs the next time the app starts. When the core
/// cannot install it, and on Android, whose core does not update, the notice
/// opens the download.
abstract final class Updates {
  /// How long a successful look holds.
  static const every = Duration(days: 1);

  /// The newer release, once one was found.
  static final available = ValueNotifier<Release?>(null);
  static final announcements = ValueNotifier<AnnouncementStore?>(null);

  /// The app installs a downloaded version at its start (automatic
  /// updates) and quits in a moment, so it does not connect first.
  static final installingAtStart = ValueNotifier<bool>(false);

  /// Why the app's last request to install failed, when the core could not
  /// say it in its status.
  static final failure = ValueNotifier<String?>(null);

  /// The Android in-app APK download: its progress, and the file once
  /// ready. The desktop cores download themselves; Android's core does not
  /// update itself, so the app downloads the APK here instead.
  static final androidDownload = ValueNotifier<AndroidDownload?>(null);

  /// The notice of what the last update did was closed.
  static final resultSeen = ValueNotifier<bool>(false);

  /// Quits the app (the desktop's Quit), once an install has started.
  static Future<void> Function()? quitApp;

  /// Whether the window is in the tray: the new version starts there too.
  static bool Function() windowHidden = () => false;

  static Timer? _first;
  static Timer? _timer;
  static CoreController? _core;
  static AppSettings? _settings;

  /// The app's arguments that its next start keeps (core/internal/update
  /// AppArgs, and a copy's own --data-dir).
  static List<String> _startArgs = const [];

  /// The version the user asked to install: it installs once downloaded.
  static String? _wanted;

  /// The version the user asked for with Update in this run. Only its
  /// download shows, with its progress or why it failed: one that
  /// automatic updates start downloads unseen, as a browser's does, however
  /// long a slow network makes it take, and tries again later when it
  /// fails ([retryAfter]); the notice says so once it is ready.
  static String? _userAsked;

  /// Whether the user asked for [version] with Update in this run.
  static bool userAsked(String version) => _userAsked == version;

  /// How long a failed automatic download waits before it is tried again
  /// (it goes on where it stopped).
  @visibleForTesting
  static Duration retryAfter = const Duration(hours: 1);

  /// Whether the first status since the start was looked at.
  static bool _started = false;

  /// Active Android APK download future, reused so a manual tap joins an
  /// in-flight background download instead of racing on the same file.
  static Future<String?>? _androidDownloadTask;
  static String? _androidDownloadVersion;

  /// When automatic updates last asked to download each version in this
  /// run, so a failed one waits [retryAfter] before it is asked again.
  static final _downloadsAsked = <String, DateTime>{};

  /// Starts looking. [args] are the app's own (`--autostart`, `--hidden`,
  /// `--data-dir=`), which a new version installed at the start keeps; an
  /// install from the Update button keeps `--data-dir=`.
  static void start(
    CoreController core,
    AppSettings settings, {
    List<String> args = const [],
  }) {
    if (githubRepo.isEmpty || _timer != null) return;
    _core = core;
    _settings = settings;
    announcements.value = AnnouncementStore(settings, version: appVersion);
    _startArgs = [
      for (final a in args)
        if (a == '--autostart' ||
            a == '--hidden' ||
            a == '--show' ||
            a.startsWith('--data-dir='))
          a,
    ];
    // A version found earlier, unless this app is already that one.
    if (newerVersion(settings.updateVersion, appVersion)) {
      available.value = settings.updateDetails.isEmpty
          ? Release(settings.updateVersion, settings.updateUrl)
          : releaseFromJson(settings.updateDetails);
    }
    core.addListener(_onStatus);
    _first = Timer(const Duration(seconds: 5), _due);
    _timer = Timer.periodic(const Duration(hours: 1), (_) => _due());
  }

  /// Forgets everything, for the next test.
  @visibleForTesting
  static void reset() {
    _first?.cancel();
    _timer?.cancel();
    _core?.removeListener(_onStatus);
    _first = _timer = _core = _settings = _wanted = _userAsked = null;
    _androidDownloadTask = null;
    _androidDownloadVersion = null;
    retryAfter = const Duration(hours: 1);
    _started = false;
    _startArgs = const [];
    _downloadsAsked.clear();
    available.value = null;
    announcements.value?.dispose();
    announcements.value = null;
    installingAtStart.value = false;
    failure.value = null;
    androidDownload.value = null;
    resultSeen.value = false;
    quitApp = null;
    windowHidden = () => false;
  }

  /// Follows the core's update: a version downloaded before installs at
  /// the start (automatic updates), the one the user asked for once it is
  /// downloaded, and a version found downloads by itself.
  static void _onStatus() {
    final core = _core, settings = _settings;
    if (core == null || settings == null) return;
    // Android has no core update state (its core does not update itself);
    // the app downloads the APK itself, in the background too.
    if (Platform.isAndroid) {
      _downloadInBackground();
      return;
    }
    final update = core.status?.update;
    if (update == null) return;
    if (!_started) {
      _started = true;
      // Not right after an update that failed (the old version started
      // again): the next start tries again, so a lasting failure is no loop.
      final justFailed = update.last != null && !update.last!.ok;
      // A version downloaded before is not installed when a newer one has
      // been found since (the user skipped 1.0.18, and 1.0.19 is out): it
      // would only be replaced at once by a second update. The newer one
      // downloads instead, below, and installs at the next start.
      final superseded = newerVersion(settings.updateVersion, update.version);
      if (update.ready &&
          !justFailed &&
          !superseded &&
          newerVersion(update.version, appVersion)) {
        installingAtStart.value = true;
        unawaited(
          _install(update.version, _startArgs).then((ok) {
            if (!ok) installingAtStart.value = false;
          }),
        );
        return;
      }
    }
    final wanted = _wanted;
    if (wanted != null && update.version == wanted) {
      if (update.ready) {
        _wanted = null;
        unawaited(_installReady(update));
        return;
      }
      if (update.failed) _wanted = null;
    }
    _downloadInBackground();
  }

  /// With automatic updates, downloads the version found (once per run).
  static void _downloadInBackground() {
    final core = _core, settings = _settings;
    final release = available.value;
    if (core == null || settings == null || release == null) return;
    if (!newerVersion(release.version, appVersion)) return;
    // Android's core cannot download (it does not update itself); the app
    // downloads the APK itself, and the notice offers to install it.
    if (Platform.isAndroid) {
      final now = DateTime.now();
      final asked = _downloadsAsked[release.version];
      if (asked != null && now.difference(asked) < retryAfter) return;
      _downloadsAsked[release.version] = now;
      final existing = androidDownload.value;
      if (existing != null && existing.version == release.version) return;
      unawaited(_downloadAndroidApk(release));
      return;
    }
    final update = core.status?.update;
    if (update == null) return;
    if (update.downloading || update.installing) return;
    if (update.ready && update.version == release.version) return;
    final now = DateTime.now();
    final asked = _downloadsAsked[release.version];
    if (asked != null && now.difference(asked) < retryAfter) return;
    _downloadsAsked[release.version] = now;
    final Map<String, Object?>? source;
    try {
      source = release.installSource();
    } on FormatException {
      // Nothing to download for this system: the notice still offers it.
      return;
    }
    unawaited(
      core.downloadUpdate(release.version, source: source).catchError((
        Object _,
      ) {
        // The core's status says why.
      }),
    );
  }

  /// The Update button: downloads [release] when needed, then installs it;
  /// the app closes and opens again as the new version.
  static Future<void> update(Release release) async {
    final core = _core;
    if (core == null) return;
    failure.value = null;
    // Android's core cannot update itself (update.Supported is false
    // there): the app downloads the APK and opens Android's installer.
    if (Platform.isAndroid) {
      await _updateAndroid(release);
      return;
    }
    final current = core.status?.update;
    if (current != null &&
        current.ready &&
        current.version == release.version) {
      await _installReady(current);
      return;
    }
    _wanted = _userAsked = release.version;
    try {
      await core.downloadUpdate(
        release.version,
        source: release.installSource(),
      );
    } on Exception catch (e) {
      _wanted = null;
      failure.value = '$e';
    }
  }

  /// The Update button on Android: awaits an active download or opens
  /// Android's installer for an APK already downloaded for [release], or
  /// downloads it first.
  static Future<void> _updateAndroid(Release release) async {
    final active = _androidDownloadTask;
    if (active != null && _androidDownloadVersion == release.version) {
      final file = await active;
      if (file == null) return;
      await _installAndroidApk(file);
      return;
    }
    try {
      final file = await _androidApkFile(release.version);
      if (await file.exists()) {
        final size = await file.length().catchError((_) => 0);
        androidDownload.value = AndroidDownload(
          version: release.version,
          progress: 1,
          received: size,
          total: size,
          file: file.path,
        );
        await _installAndroidApk(file.path);
        return;
      }
    } on Exception {
      // No cached APK; download it below.
    }
    final file = await _downloadAndroidApk(release);
    if (file == null) return;
    await _installAndroidApk(file);
  }

  /// The APK file for [version] in the app's cache.
  static Future<File> _androidApkFile(String version) async {
    final dir = await AndroidCore.cacheDir();
    return File(
      '$dir${Platform.pathSeparator}updates${Platform.pathSeparator}'
      'Pani-VPN-$version.apk',
    );
  }

  /// Downloads [release]'s APK into the app's cache and reports its
  /// progress; the file's path, or null when it failed ([failure] says
  /// why). Reuses an active download for the same version.
  static Future<String?> _downloadAndroidApk(Release release) {
    final active = _androidDownloadTask;
    if (active != null && _androidDownloadVersion == release.version) {
      return active;
    }
    _androidDownloadVersion = release.version;
    final task = _runAndroidApkDownload(release);
    _androidDownloadTask = task;
    task.whenComplete(() {
      if (identical(_androidDownloadTask, task)) {
        _androidDownloadTask = null;
        _androidDownloadVersion = null;
      }
    });
    return task;
  }

  static Future<String?> _runAndroidApkDownload(Release release) async {
    final String url;
    try {
      url = await downloadUrl(release);
    } on Exception catch (e) {
      failure.value = '$e';
      return null;
    }
    final File file;
    try {
      file = await _androidApkFile(release.version);
      await file.parent.create(recursive: true);
      // A stale download of another version is not installed any more.
      for (final old in file.parent.listSync()) {
        if (old is File &&
            old.path != file.path &&
            old.path.endsWith('.apk')) {
          await old.delete();
        }
      }
    } on Exception catch (e) {
      failure.value = '$e';
      return null;
    }
    androidDownload.value = AndroidDownload(
      version: release.version,
      progress: null,
    );
    var lastProgress = 0.0;
    try {
      await downloadUpdateFile(
        url,
        file,
        proxy: updateProxy(_core?.status),
        onProgress: (progress) {
          if (progress != null) lastProgress = progress;
        },
        onBytes: (received, total) {
          androidDownload.value = AndroidDownload(
            version: release.version,
            progress: total > 0 ? lastProgress : null,
            received: received,
            total: total,
          );
        },
      );
    } on Exception catch (e) {
      failure.value = '$e';
      androidDownload.value = null;
      return null;
    }
    final size = await file.length().catchError((_) => 0);
    androidDownload.value = AndroidDownload(
      version: release.version,
      progress: 1,
      received: size,
      total: size,
      file: file.path,
    );
    return file.path;
  }

  /// Opens Android's installer for the downloaded APK at [path].
  static Future<void> _installAndroidApk(String path) async {
    try {
      final opened = await AndroidCore.installApk(path);
      if (!opened) {
        failure.value = 'Android installer could not be opened';
      }
    } on Exception catch (e) {
      failure.value = '$e';
    }
  }

  /// Installs the downloaded [update] by the core, the app closing and
  /// opening again.
  static Future<bool> _installReady(UpdateState update) =>
      _install(update.version, _restartArgs());

  /// The arguments of the next start after an install now: in the tray if
  /// the window is there, and with this copy's own data folder.
  static List<String> _restartArgs() => [
    if (windowHidden()) '--hidden',
    for (final a in _startArgs)
      if (a.startsWith('--data-dir=')) a,
  ];

  /// Asks the core to install [version], then quits the app; false when the
  /// core refused (the reason in [failure] or the core's status).
  static Future<bool> _install(String version, List<String> args) async {
    final core = _core;
    if (core == null) return false;
    try {
      await core.installUpdate(version, pid, args);
    } on Exception catch (e) {
      failure.value = '$e';
      return false;
    }
    await quitApp?.call();
    return true;
  }

  static Future<void> _due() async {
    final last = _settings?.updateCheckedAt;
    if (last != null && DateTime.now().difference(last) < every) return;
    try {
      found(
        await checkForUpdate(
          proxy: updateProxy(_core?.status),
          onAnnouncements: receiveAnnouncements,
        ),
      );
    } on Exception {
      // No network, or GitHub not reachable: the next hour tries again.
    }
  }

  /// The result of a look that worked, here or on the About page: a newer
  /// [release], or null when this version is the newest.
  static void found(
    Release? release, {
    UpdateCheck check = UpdateCheck.automatic,
    String? os,
  }) {
    final android = (os ?? Platform.operatingSystem) == 'android';
    final previous = available.value;
    // The next scheduled check can recommend an older release than one
    // already found manually. Keep the newer download across restarts.
    if (android &&
        check == UpdateCheck.automatic &&
        previous != null &&
        newerVersion(previous.version, appVersion) &&
        (release == null || newerVersion(previous.version, release.version))) {
      release = release?.mandatory == true && !previous.mandatory
          ? releaseFromJson({...previous.toJson(), 'mandatory': true})
          : previous;
    }
    available.value = release;
    _settings?.update(
      updateCheckedAt: android && check == UpdateCheck.manual
          ? null
          : DateTime.now(),
      updateVersion: release?.version ?? '',
      updateUrl: release?.url ?? '',
      updateDetails: release?.toJson() ?? const {},
    );
    _downloadInBackground();
  }

  static void receiveAnnouncements(List<Announcement> items) =>
      announcements.value?.receive(items);
}
