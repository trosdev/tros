import 'package:flutter/services.dart' show appBuildName;
import 'package:material_ui/material_ui.dart';

import '../domain/models/app_settings.dart';
import '../domain/models/auto_select_config.dart';
import '../domain/models/connection_state.dart';
import '../domain/models/dns_config.dart';
import '../domain/models/routing_rule.dart';
import '../domain/models/tls_tricks_config.dart';
import '../domain/models/vpn_core_type.dart';

/// Lightweight live RU/EN localization provider (zero codegen overhead,
/// instant runtime switching via [AppSettings.language]).
class TrosL10nScope extends InheritedWidget {
  const TrosL10nScope({
    super.key,
    required this.language,
    required this.reduceAnimations,
    required super.child,
  });

  final AppLanguage language;
  final bool reduceAnimations;

  static TrosL10nScope? maybeOf(BuildContext context) {
    return context.dependOnInheritedWidgetOfExactType<TrosL10nScope>();
  }

  static AppLanguage languageOf(BuildContext context) {
    return maybeOf(context)?.language ?? AppLanguage.ru;
  }

  static bool reduceAnimationsOf(BuildContext context) {
    return (maybeOf(context)?.reduceAnimations ?? false) ||
        MediaQuery.maybeDisableAnimationsOf(context) == true;
  }

  static Duration motionDuration(BuildContext context, int milliseconds) {
    if (reduceAnimationsOf(context)) return Duration.zero;
    return Duration(milliseconds: milliseconds);
  }

  @override
  bool updateShouldNotify(TrosL10nScope oldWidget) =>
      oldWidget.language != language ||
      oldWidget.reduceAnimations != reduceAnimations;
}

class TrosStrings {
  const TrosStrings(this.lang);

  final AppLanguage lang;

  bool get isEn => lang == AppLanguage.en;

  static TrosStrings of(BuildContext context) =>
      TrosStrings(TrosL10nScope.languageOf(context));

  // Navigation
  String get navHome => isEn ? 'Home' : 'Главная';
  String get navProfiles => isEn ? 'Profiles' : 'Профили';
  String get navSettings => isEn ? 'Settings' : 'Настройки';
  String get navLogs => isEn ? 'Logs' : 'Логи';
  String get navAbout => isEn ? 'About' : 'О программе';
  String get showLess => isEn ? 'Show less' : 'Показать меньше';
  String get showTraffic => isEn ? 'Show traffic' : 'Показать трафик';
  String get currentTraffic => isEn ? 'Current traffic' : 'Текущий трафик';
  String get totalTraffic => isEn ? 'Total traffic' : 'Общий трафик';

  // Common buttons & words
  String get cancel => isEn ? 'Cancel' : 'Отмена';
  String get close => isEn ? 'Close' : 'Закрыть';
  String get reset => isEn ? 'Reset' : 'Сбросить';
  String get save => isEn ? 'Save' : 'Сохранить';
  String get add => isEn ? 'Add' : 'Добавить';
  String get delete => isEn ? 'Delete' : 'Удалить';
  String get edit => isEn ? 'Edit' : 'Редактировать';
  String get check => isEn ? 'Check' : 'Проверить';
  String get refresh => isEn ? 'Refresh' : 'Обновить';
  String get download => isEn ? 'Download' : 'Скачать';
  String get install => isEn ? 'Install' : 'Установить';
  String get reinstall => isEn ? 'Reinstall' : 'Переустановить';
  String get more => isEn ? 'More' : 'Дополнительно';
  String get resetDefault => isEn ? 'Default' : 'По умолчанию';
  String get allNodes => isEn ? 'All' : 'Все';

  // Enum translations
  String coreName(VpnCoreType core) => switch (core) {
    VpnCoreType.auto => isEn ? 'Auto' : 'Авто',
    _ => core.displayName,
  };

  String connectionModeLabel(ConnectionMode mode) => switch (mode) {
    ConnectionMode.systemProxy => isEn ? 'System proxy' : 'Системный прокси',
    ConnectionMode.tun => isEn ? 'TUN (full PC)' : 'TUN (весь ПК)',
    ConnectionMode.manual => isEn ? 'Local port' : 'Локальный порт',
  };

  String connectionModeDesc(ConnectionMode mode) => switch (mode) {
    ConnectionMode.systemProxy =>
      isEn
          ? 'Standard mode without administrator privileges'
          : 'Обычный режим без прав администратора',
    ConnectionMode.tun =>
      isEn
          ? 'Captures traffic of all applications and games'
          : 'Перехватывает трафик всех программ и игр',
    ConnectionMode.manual =>
      isEn
          ? 'Local proxy port only, without modifying Windows settings'
          : 'Только прокси-порт без изменений в Windows',
  };

  String routingModeLabel(RoutingMode mode) => switch (mode) {
    RoutingMode.rule => isEn ? 'Rules' : 'По правилам',
    RoutingMode.global => isEn ? 'All traffic' : 'Весь трафик',
    RoutingMode.strict => isEn ? 'Strict privacy' : 'Строгая приватность',
    RoutingMode.direct => isEn ? 'Direct' : 'Напрямую',
  };

  String routingModeDesc(RoutingMode mode) => switch (mode) {
    RoutingMode.rule =>
      isEn
          ? 'Local sites and exceptions connect directly. Other traffic uses the tunnel.'
          : 'Локальные сайты и исключения открываются напрямую, остальной трафик идёт через туннель.',
    RoutingMode.global =>
      isEn
          ? 'Route all internet traffic through the tunnel'
          : 'Весь интернет-трафик идёт через туннель',
    RoutingMode.strict => isEn
        ? 'Native Xray TUN and Kill Switch required. No direct or LAN exceptions. Windows removes the filters if the service exits.'
        : 'Нужны прямой Xray TUN и Kill Switch. Прямые исключения и LAN отключены. При остановке службы Windows снимет фильтры.',
    RoutingMode.direct =>
      isEn
          ? 'Connect directly for network diagnostics'
          : 'Прямое подключение для диагностики сети',
  };

  String routingActionLabel(RoutingAction a) => switch (a) {
    RoutingAction.proxy => isEn ? 'Proxy' : 'Прокси',
    RoutingAction.direct => isEn ? 'Direct' : 'Напрямую',
    RoutingAction.block => isEn ? 'Block' : 'Блокировать',
  };

  String ruleMatchTypeLabel(RuleMatchType t) => switch (t) {
    RuleMatchType.domainSuffix => isEn ? 'Domain (suffix)' : 'Домен (суффикс)',
    RuleMatchType.domainKeyword =>
      isEn ? 'Domain keyword' : 'Ключевое слово домена',
    RuleMatchType.ipCidr => 'IP / CIDR',
    RuleMatchType.processName => isEn ? 'Process (.exe)' : 'Процесс (.exe)',
    RuleMatchType.ruleSetUrl =>
      isEn ? 'Rule set URL (.srs)' : 'URL набора правил (.srs)',
  };

  String ruleChipLabel(RuleMatchType t) => switch (t) {
    RuleMatchType.domainSuffix => isEn ? 'Domains' : 'Домены',
    RuleMatchType.domainKeyword => isEn ? 'Keywords' : 'Ключевые слова',
    RuleMatchType.ipCidr => isEn ? 'Destination IP CIDR' : 'IP CIDR назначения',
    RuleMatchType.processName => isEn ? 'Processes' : 'Процессы',
    RuleMatchType.ruleSetUrl => isEn ? 'Rule set URL' : 'URL набора правил',
  };

  String splitTunnelModeLabel(SplitTunnelMode m) => switch (m) {
    SplitTunnelMode.disabled => isEn ? 'Off' : 'Выкл.',
    SplitTunnelMode.exclude => isEn ? 'Exclude' : 'Исключить',
    SplitTunnelMode.include => isEn ? 'Include only' : 'Только выбранные',
  };

  String dnsModeLabel(DnsMode m) => switch (m) {
    DnsMode.remote => isEn ? 'Remote (DoH)' : 'Удалённый (DoH)',
    DnsMode.fakeIp => isEn ? 'Fake DNS' : 'Поддельный DNS',
  };

  String dnsDomainStrategyLabel(DnsDomainStrategy s) => switch (s) {
    DnsDomainStrategy.auto => isEn ? 'Auto' : 'Авто',
    DnsDomainStrategy.preferIpv4 => isEn ? 'Prefer IPv4' : 'Предпочитать IPv4',
    DnsDomainStrategy.preferIpv6 => isEn ? 'Prefer IPv6' : 'Предпочитать IPv6',
    DnsDomainStrategy.ipv4Only => isEn ? 'IPv4 only' : 'Только IPv4',
    DnsDomainStrategy.ipv6Only => isEn ? 'IPv6 only' : 'Только IPv6',
  };

  String ipv6ModeLabel(Ipv6Mode m) => switch (m) {
    Ipv6Mode.disable => isEn ? 'Off (IPv4 only)' : 'Выкл. (только IPv4)',
    Ipv6Mode.preferIpv4 => isEn ? 'Prefer IPv4' : 'Приоритет IPv4',
    Ipv6Mode.enable => isEn ? 'Prefer IPv6' : 'Приоритет IPv6',
    Ipv6Mode.ipv6Only => isEn ? 'IPv6 only' : 'Только IPv6',
  };

  String blockQuicModeLabel(BlockQuicMode m) => switch (m) {
    BlockQuicMode.bySubscription => isEn ? 'By subscription' : 'По подписке',
    BlockQuicMode.always => isEn ? 'Always' : 'Всегда',
    BlockQuicMode.never => isEn ? 'Never' : 'Никогда',
  };

  String phaseLabel(VpnPhase phase) {
    if (!isEn) return phase.label;
    return switch (phase) {
      VpnPhase.disconnected => 'Disconnected',
      VpnPhase.preparing => 'Preparing…',
      VpnPhase.connecting => 'Connecting…',
      VpnPhase.recovering => 'Reconnecting…',
      VpnPhase.connected => 'Connected',
      VpnPhase.switching => 'Switching…',
      VpnPhase.disconnecting => 'Disconnecting…',
      VpnPhase.error => 'Error',
    };
  }

  // Home screen & dropdown & Quick Settings & Status inspector
  String get connectAction => isEn ? 'Connect' : 'Подключить';
  String get disconnectAction => isEn ? 'Disconnect' : 'Отключить';
  String get retryAction => isEn ? 'Try again' : 'Повторить';
  String get holdToStopAction => isEn ? 'Hold 1.5 s' : 'Удерживать 1,5 с';
  String get traffic => isEn ? 'Traffic' : 'Трафик';
  String get noProfilesTapToAdd => isEn
      ? 'No profiles — tap to add'
      : 'Нет профилей — нажмите для добавления';
  String get quickSettings => isEn ? 'Quick settings' : 'Быстрые настройки';
  String get checkPing => isEn ? 'Check ping' : 'Проверить пинг';
  String get testNodePing => isEn ? 'Test node ping' : 'Проверить пинг узла';
  String get speedUnitMbps => isEn ? 'Mbps' : 'Мбит/с';
  String get speedTestConnectFirst =>
      isEn ? 'Connect to test' : 'Подключитесь для проверки';
  String get speedTestTooltip => isEn
      ? 'Test speed (Download / Upload)'
      : 'Проверить скорость (Загрузка / Выгрузка)';
  String get speedTestCancelTooltip =>
      isEn ? 'Stop speed test' : 'Остановить проверку скорости';
  String get speedTestRetestTooltip =>
      isEn ? 'Run speed test again' : 'Повторить проверку скорости';
  String get speedTestFailedShort => isEn ? 'Test failed' : 'Ошибка проверки';
  String get tooltipStatusIp =>
      isEn ? 'Status, external IP and config' : 'Статус, внешний IP и конфиг';
  String get addProfile => isEn ? 'Add profile' : 'Добавить профиль';
  String allProfilesCount(int n) =>
      isEn ? 'All profiles ($n)' : 'Все профили ($n)';
  String get connectionModeTitle =>
      isEn ? 'Connection mode' : 'Режим подключения';
  String get quickModeProxy => isEn ? 'Proxy' : 'Прокси';
  String get quickModeSystemProxy =>
      isEn ? 'System\nproxy' : 'Системный\nпрокси';
  String get quickModeVpn => isEn ? 'Tunnel' : 'Туннель';
  String get quickShareConnectionTitle =>
      isEn ? 'Share connection' : 'Общий доступ к подключению';
  String quickShareConnectionActiveSub(int port) =>
      isEn ? 'Port $port · auth required' : 'Порт $port · с паролем';
  String get quickExtraSecurityTitle =>
      isEn ? 'Exit node' : 'Выходной узел';
  String get quickExtraSecuritySub =>
      isEn ? 'After the main server' : 'После основного сервера';
  String get quickBypassProxyTitle =>
      isEn ? 'Entry node' : 'Входной узел';
  String get quickBypassProxySub => isEn
      ? 'Before the main server'
      : 'Перед основным сервером';
  String get quickDisabledValue => isEn ? 'Off' : 'Выключено';
  String get allTrafficNeedsTun => isEn
      ? 'All traffic requires TUN. Switch to Rules to use a proxy.'
      : 'Для режима «Весь трафик» нужен TUN. Чтобы включить прокси, выберите «По правилам».';

  String get quickKillSwitchLocksVpn => isEn
      ? 'Kill Switch requires TUN. Turn off Kill Switch to change modes.'
      : 'Kill Switch требует режима TUN. Чтобы сменить режим, отключите Kill Switch.';
  String get quickLanDetailsCopied => isEn
      ? 'LAN proxy address copied to clipboard'
      : 'Адрес прокси для локальной сети скопирован';
  String get quickNoEligibleProfiles => isEn
      ? 'No other compatible profiles available'
      : 'Нет других совместимых профилей';
  String get killSwitchQuickTitle =>
      isEn ? 'Leak protection (Kill Switch)' : 'Защита от утечек (Kill Switch)';
  String get bypassRuShort => isEn
      ? 'Direct Russian sites (.ru / .рф)'
      : 'Сайты РФ напрямую (.ru / .рф)';
  String get blockAdsShort => isEn ? 'Block ads' : 'Блокировка рекламы';
  String get externalIp => isEn ? 'External IP' : 'Внешний IP';
  String get externalIpHint =>
      isEn ? 'Check current exit IP address' : 'Узнать текущий адрес выхода';
  String get externalIpNotChecked => isEn ? 'Not checked' : 'Не проверен';
  String get viaVpnTunnel => isEn ? 'Via tunnel' : 'Через туннель';
  String get directNoVpn =>
      isEn ? 'Direct' : 'Напрямую';
  String get nodeConfig => isEn ? 'Node config' : 'Конфиг узла';
  String get viewNodeConfig =>
      isEn ? 'Inspect node config' : 'Просмотр конфига узла';
  String get allSettings => isEn ? 'All settings' : 'Все настройки';
  String get connectionStatusTitle =>
      isEn ? 'Connection status' : 'Состояние соединения';
  String get labelStatus => isEn ? 'Status' : 'Статус';
  String get labelMode => isEn ? 'Mode' : 'Режим';
  String get labelCore => isEn ? 'Core' : 'Ядро';
  String get labelPort => isEn ? 'Port' : 'Порт';
  String get labelConnections => isEn ? 'Connections' : 'Соединений';

  // Add profile actions & dialogs
  String get pasteFromClipboard =>
      isEn ? 'Paste from clipboard' : 'Вставить из буфера обмена';
  String get linkOrSubHint =>
      isEn ? 'link or subscription' : 'ссылка или подписка';
  String get addSubscriptionByUrl =>
      isEn ? 'Add subscription by URL' : 'Добавить подписку по URL';
  String get enterLinkManually =>
      isEn ? 'Enter link manually' : 'Ввести ссылку вручную';
  String get rawConfigOption =>
      isEn ? 'Raw config (JSON / YAML)' : 'Raw-конфиг (JSON / YAML)';
  String get clipboardEmpty =>
      isEn ? 'Clipboard is empty.' : 'Буфер обмена пуст.';
  String get subLoadedFromClipboard => isEn
      ? 'Subscription imported from clipboard.'
      : 'Подписка из буфера загружена.';
  String subError(String err) =>
      isEn ? 'Subscription error: $err' : 'Ошибка подписки: $err';
  String importedProfilesCount(int n) =>
      isEn ? 'Imported profiles: $n.' : 'Импортировано профилей: $n.';
  String get noSupportedLinksInClipboard => isEn
      ? 'No supported links in clipboard (vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg, sing-box JSON, tros-enc:v1).'
      : 'В буфере нет поддерживаемых ссылок (vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg, sing-box JSON, tros-enc:v1).';
  String get importLinksTitle => isEn ? 'Import links' : 'Импорт ссылок';
  String get importLinksSubtitle => isEn
      ? 'Paste share links, Base64, sing-box JSON, or encrypted tros-enc:v1'
      : 'Вставьте ссылки, Base64, sing-box JSON или зашифрованный tros-enc:v1';
  String get importAction => isEn ? 'Import' : 'Импортировать';
  String addedProfilesCount(int n) =>
      isEn ? 'Profiles added: $n.' : 'Добавлено профилей: $n.';
  String get addSubTitle => isEn ? 'Add subscription' : 'Добавить подписку';
  String get nameOptionalHint =>
      isEn ? 'Name (optional)' : 'Название (необязательно)';
  String get loadAction => isEn ? 'Load' : 'Загрузить';
  String get subLoading =>
      isEn ? 'Loading subscription…' : 'Загрузка подписки…';
  String get subLoadedOk =>
      isEn ? 'Subscription loaded.' : 'Подписка успешно загружена.';
  String get rawConfigTitle => isEn ? 'Raw config' : 'Raw-конфиг';
  String get rawConfigSubtitle => isEn
      ? 'Passed directly to the selected core without modification.'
      : 'Передаётся напрямую в выбранное ядро без изменений.';
  String get profileNameHint => isEn ? 'Profile name' : 'Имя профиля';
  String get rawProfileSaved =>
      isEn ? 'Raw profile saved.' : 'Raw-профиль сохранён.';

  // Profiles screen
  String get searchProfilesTooltip =>
      isEn ? 'Search profiles' : 'Поиск по профилям';
  String get searchProfilesHint => isEn
      ? 'Search by name, host or protocol…'
      : 'Поиск по имени, адресу или протоколу…';
  String get refreshSubsTooltip =>
      isEn ? 'Update subscriptions' : 'Обновить подписки';
  String get pingAllTooltip => isEn
      ? 'Test ping of all nodes (URL-test)'
      : 'Проверить пинг всех узлов (URL-test)';
  String get sortTooltip =>
      isEn ? 'Sort and auto-pick' : 'Сортировка и автовыбор';
  String get pickFastest =>
      isEn ? 'Select fastest node' : 'Выбрать самый быстрый';
  String get sortDefault => isEn ? 'Default order' : 'Порядок по умолчанию';
  String get sortByName => isEn ? 'By name' : 'По имени';
  String get sortByLatency => isEn ? 'By latency (ping)' : 'По задержке (пинг)';
  String get noProfilesYet =>
      isEn ? 'No profiles added yet' : 'Пока нет добавленных профилей';
  String get noProfilesMatched =>
      isEn ? 'No matching profiles found' : 'Ничего не найдено по запросу';
  String get profileActionsTooltip =>
      isEn ? 'Profile actions' : 'Действия с профилем';
  String get copyLink => isEn ? 'Copy link' : 'Копировать ссылку';
  String get viewConfig => isEn ? 'View config' : 'Просмотр конфига';
  String subUpdatedBanner(String name) =>
      isEn ? 'Subscription "$name" updated.' : 'Подписка «$name» обновлена.';
  String subUpdateErrBanner(String err) =>
      isEn ? 'Update failed: $err' : 'Ошибка обновления: $err';

  // Settings main list (Hiddify 1-to-1)
  String get settingsTitle => isEn ? 'Settings' : 'Настройки';
  String get secGeneral => isEn ? 'General' : 'Общие';
  String get secDeviceInfo => isEn ? 'Device info' : 'Устройство';
  String get secDeviceInfoSub => isEn
      ? 'User agent, device ID, key and PC specifications'
      : 'User-Agent, ID, ключ и характеристики ПК';
  String get secChain => isEn ? 'Chain' : 'Цепь';
  String get secChainSub => isEn
      ? 'Entry and exit nodes'
      : 'Входной и выходной узлы';
  String get secKillSwitch => 'Kill switch';
  String get secKillSwitchSub => isEn
      ? 'Block direct traffic if the tunnel drops'
      : 'Блокировать прямой трафик при обрыве туннеля';
  String get secAutoSelect => isEn ? 'Auto select' : 'Автовыбор';
  String get secAutoSelectSub => isEn ? 'Most stable' : 'Самый стабильный';
  String get secRouting => isEn ? 'Routing' : 'Маршрутизация';
  String get secDns => 'DNS';
  String get secInbounds => isEn ? 'Inbounds' : 'Входящие';
  String get secTlsTricks => isEn ? 'TLS tricks' : 'Хитрости TLS';
  String get secEngine => isEn ? 'Engine & cores' : 'Движок и ядра';
  String get backToSettings => isEn ? 'Back to settings' : 'Назад к настройкам';
  String get checkCoresAndService =>
      isEn ? 'Check cores & service' : 'Проверить ядра и сервис';
  String get openCoresFolder =>
      isEn ? 'Open cores folder' : 'Открыть папку ядер';

  // Planned sections descriptions
  String get plannedDeviceInfoDesc => isEn
      ? 'User agent, device ID, and config encryption key. Ready for detailed setup.'
      : 'User agent, device ID и ключ шифрования конфига. Раздел подготовлен к детальной настройке.';
  String get plannedChainDesc => isEn
      ? 'Choose which servers to use before and after the main server.'
      : 'Выберите узлы до и после основного сервера.';
  String get plannedAutoSelectDesc => isEn
      ? 'Automatic selection of the most stable node. Ready for detailed setup.'
      : 'Автоматический выбор наиболее стабильного узла. Раздел подготовлен к детальной настройке.';

  // General settings (all 13 Hiddify items)
  String get genLanguage => isEn ? 'Language' : 'Язык';
  String get genTheme => isEn ? 'Theme' : 'Тема оформления';
  String themeLabel(TrosThemePreference pref) => switch (pref) {
    TrosThemePreference.system => isEn ? 'System' : 'Системная',
    TrosThemePreference.inkBlack => isEn ? 'Dark' : 'Тёмная',
    TrosThemePreference.paperWhite => isEn ? 'Light' : 'Светлая',
  };

  String get genAnalytics => isEn ? 'Enable analytics' : 'Включить аналитику';
  String get genAnalyticsSub => isEn
      ? 'Save local crash reports to the app folder (nothing is sent online)'
      : 'Сохранять локальные отчёты о сбоях в папку приложения (без отправки в сеть)';

  String get genReduceAnimations =>
      isEn ? 'Reduce animations' : 'Меньше анимации';
  String get genReduceAnimationsSub => isEn
      ? 'Reduce motion in the interface and keep the knot still'
      : 'Меньше движения в интерфейсе, узел остаётся неподвижным';

  String get genCloseAction => isEn ? 'On window close' : 'При закрытии окна';
  String closeActionLabel(WindowCloseAction action) => switch (action) {
    WindowCloseAction.hide => isEn ? 'Hide' : 'Скрыть',
    WindowCloseAction.exit => isEn ? 'Exit' : 'Выход',
    WindowCloseAction.ask => isEn ? 'Ask' : 'Спрашивать',
  };

  String get genAutoStart =>
      isEn ? 'Start at login' : 'Запускать при входе в систему';
  String get genAutoStartUnavailable => isEn
      ? 'This copy of tros does not manage Windows startup.'
      : 'Эта копия tros не управляет автозапуском Windows.';
  String get genAutoConnect => isEn
      ? 'Connect when tros starts'
      : 'Подключаться при запуске tros';
  String get genStartMinimized =>
      isEn ? 'Start minimized' : 'Запускать свернутым';

  String get genMemoryLimit => isEn ? 'Memory limit' : 'Ограничение памяти';
  String get genMemoryLimitSub => isEn
      ? 'Enable if you experience out-of-memory errors or frequent app crashes'
      : 'Включите, если Вы сталкиваетесь с ошибками нехватки памяти или частыми сбоями приложения';

  String get genConnectionTestUrl =>
      isEn ? 'Connection test URL' : 'URL для теста соединения';

  String get genSpeedTest => isEn ? 'Speed test' : 'Тест скорости';
  String get genSpeedTestVolumeTitle =>
      isEn ? 'Speed test volume' : 'Объём теста скорости';
  String get genSpeedTestVolumeSub => isEn
      ? 'Data cap for the Home speed test (max 7 s down / 5.5 s up)'
      : 'Объём данных для теста скорости (лимит 7 с / 5.5 с)';
  String secGeneralSub(AppSettings s) => isEn
      ? 'Language, theme, speed test · ${speedTestSizeShortLabel(s.speedTestSizePreset)}'
      : 'Язык, тема, тест скорости · ${speedTestSizeShortLabel(s.speedTestSizePreset)}';
  String speedTestSizeShortLabel(SpeedTestSizePreset preset) =>
      switch (preset) {
        SpeedTestSizePreset.fast => isEn ? '25 MB' : '25 МБ',
        SpeedTestSizePreset.standard => isEn ? '50 MB' : '50 МБ',
        SpeedTestSizePreset.accurate => isEn ? '100 MB' : '100 МБ',
      };
  String speedDirectionLabel(SpeedTestDirection dir) => switch (dir) {
    SpeedTestDirection.download => isEn ? 'Download' : 'Скачивание',
    SpeedTestDirection.upload => isEn ? 'Upload' : 'Отдача',
    SpeedTestDirection.both => isEn ? 'Both' : 'Оба',
  };
  String speedTestSizePresetLabel(SpeedTestSizePreset preset) =>
      switch (preset) {
        SpeedTestSizePreset.fast => isEn ? 'Fast (25 MB)' : 'Быстрый (25 МБ)',
        SpeedTestSizePreset.standard =>
          isEn ? 'Standard (50 MB)' : 'Стандарт (50 МБ)',
        SpeedTestSizePreset.accurate =>
          isEn ? 'Accurate (100 MB)' : 'Точный (100 МБ)',
      };
  String speedTestSummary(AppSettings s) {
    final dir = speedDirectionLabel(s.speedTestDirection);
    final size = speedTestSizePresetLabel(s.speedTestSizePreset);
    final count = s.speedTestMaxNodes == 0
        ? (isEn ? 'All profiles' : 'Все профили')
        : (isEn
              ? '${s.speedTestMaxNodes} fastest'
              : '${s.speedTestMaxNodes} самых быстрых');
    return '$dir · $size · $count';
  }

  String get genClashApiPort => isEn ? 'Clash API port' : 'Порт Clash API';

  String get genSystemTls => isEn
      ? 'Use system TLS when available'
      : 'Использовать TLS системы, если доступен';
  String get genSystemTlsSub => isEn
      ? 'Connections without a TLS fingerprint use macOS, iOS, or Windows TLS when available; otherwise they mimic Chrome.'
      : 'Подключения без отпечатка TLS используют TLS macOS, iOS или Windows, если он прошёл проверку на этом устройстве; иначе они выглядят как Chrome.';

  String get genTrustedCerts => 'Trusted root certificates';
  String certStoreLabel(TrustedCertStore store) => switch (store) {
    TrustedCertStore.chrome => "Chrome's list (recommended)",
    TrustedCertStore.mozilla => "Mozilla's list",
    TrustedCertStore.system =>
      isEn ? 'System trust store' : 'Системное хранилище',
    TrustedCertStore.none => isEn ? 'None (empty)' : 'Пустой список',
  };

  // Speed test dialog
  String get runSpeedTestNow =>
      isEn ? 'Run speed test now' : 'Запустить тест сейчас';
  String get speedTestRunning =>
      isEn ? 'Testing speed…' : 'Идёт тест скорости…';
  String get speedTestDirectionTitle => isEn ? 'Direction' : 'Направление';
  String get speedTestDataSizeTitle => isEn ? 'Test volume' : 'Объём теста';
  String get speedTestDataSizeHint => isEn
      ? 'Used for the Home speed test (auto-capped at 7 s down / 5.5 s up) and batch tests.'
      : 'Используется для теста скорости на Главной (с лимитом до 7 с / 5.5 с) и пакетных проверок.';
  String get speedTestScopeTitle =>
      isEn ? 'Proxies to test' : 'Сколько узлов проверять';

  // Device info section (all 5 Hiddify items + dialogs)
  String get devUserAgentTitle =>
      isEn ? 'Subscription user agent' : 'User agent подписки';
  String devUserAgentSub(AppSettings s) => s.hasCustomSubscriptionUserAgent
      ? s.effectiveSubscriptionUserAgent
      : (isEn
            ? 'Default: ${AppSettings.defaultSubscriptionUserAgent}'
            : 'По умолчанию: ${AppSettings.defaultSubscriptionUserAgent}');
  String get devUserAgentDialogHint => isEn
      ? 'Sent in the HTTP User-Agent header when fetching or updating subscriptions.'
      : 'Отправляется в HTTP-заголовке User-Agent при загрузке и обновлении подписок.';
  String get devUserAgentPresetsLabel =>
      isEn ? 'Quick presets' : 'Быстрые пресеты';

  String get devSendHwidTitle =>
      isEn ? 'Send device ID (HWID)' : 'Отправлять ID устройства (HWID)';
  String get devSendHwidSub => isEn
      ? 'Lets providers count your devices for subscriptions with a device limit'
      : 'Позволяет провайдеру считать ваши устройства для подписок с ограничением числа устройств';

  String get devPerProviderTitle => isEn
      ? 'Per-provider device ID'
      : 'Свой ID устройства для каждого провайдера';
  String get devPerProviderSub => isEn
      ? "Different providers can't tell it's the same device. Turn off to send the ID below as is."
      : 'Разные провайдеры не смогут понять, что это одно устройство. Выключите, чтобы отправлять ID ниже как есть.';

  String get devHwidTitle => isEn ? 'Device ID (HWID)' : 'ID устройства (HWID)';
  String devHwidSub(bool perProvider) => perProvider
      ? (isEn
            ? 'A unique ID is derived from this value for each subscription domain. You can set any value or reset to generate a new random one.'
            : 'Для каждого домена подписки из него создаётся свой ID. Можно задать любое значение или сбросить, чтобы создать новый случайный.')
      : (isEn
            ? 'Sent to subscription providers as is. You can set any value or reset to generate a new random one.'
            : 'Отправляется провайдерам подписок как есть. Можно задать любое значение или сбросить, чтобы создать новый случайный.');
  String get devHwidResetBtn => isEn ? 'Reset random' : 'Сбросить';

  String get devEncPubKeyTitle => isEn
      ? 'Config encryption public key'
      : 'Публичный ключ шифрования конфигов';
  String get devEncPubKeySub => isEn
      ? "This device's X25519 public key. Encrypted tros configs (tros-enc:v1) sealed with this key hide server details and credentials in the UI."
      : 'Публичный ключ X25519 этого устройства. Зашифрованные под него конфиги tros (tros-enc:v1) скрывают сервер и ключи в интерфейсе.';
  String get devEncPubKeyRegenBtn =>
      isEn ? 'Generate new keypair' : 'Создать новую пару ключей';
  String get devEncPubKeyRegenConfirmTitle => isEn
      ? 'Regenerate encryption keypair?'
      : 'Перегенерировать ключ шифрования?';
  String get devEncPubKeyRegenConfirmBtn =>
      isEn ? 'Regenerate' : 'Перегенерировать';
  String get devEncPubKeyRegenWarn => isEn
      ? 'Warning: previously imported encrypted profiles sealed for the old key will stop working until re-encrypted with the new public key.'
      : 'Внимание: ранее импортированные защищённые профили, зашифрованные старым ключом, перестанут подключаться до повторного шифрования новым ключом.';
  String get copyAction => isEn ? 'Copy' : 'Копировать';
  String get copiedFeedback => isEn ? 'Copied' : 'Скопировано';

  // Protected / encrypted profile UX
  String get protectedConfigLabel =>
      isEn ? 'Protected config' : 'Защищённый конфиг';
  String get encryptProfileMenu =>
      isEn ? 'Encrypt config' : 'Зашифровать конфиг';
  String get encryptProfileTitle =>
      isEn ? 'Encrypt profile for tros' : 'Зашифровать конфиг для tros';
  String get encryptProfileDesc => isEn
      ? "Enter the recipient device's X25519 public key (from $settingsTitle → $secDeviceInfo). Server address, UUID and keys will be hidden after import."
      : 'Укажите публичный X25519-ключ устройства получателя ($settingsTitle → $secDeviceInfo). Сервер, UUID и ключи будут скрыты после импорта.';
  String get encryptForThisDevice =>
      isEn ? 'Use this device key' : 'Ключ этого устройства';
  String get encryptInvalidKey =>
      isEn ? 'Invalid X25519 public key' : 'Некорректный X25519 публичный ключ';
  String get encryptAndCopyBtn =>
      isEn ? 'Encrypt & copy' : 'Зашифровать и скопировать';
  String encryptedCopiedBanner(String name) => isEn
      ? 'Encrypted config «$name» copied to clipboard (tros-enc:v1).'
      : 'Зашифрованный конфиг «$name» скопирован в буфер (tros-enc:v1).';
  String get backToProfiles => isEn ? 'Back to profiles' : 'Назад к профилям';

  // Chain (Цепь) section + WARP settings dialog
  String get chainAppTitle => isEn ? 'App' : 'Приложение';
  String get chainAppDesc => isEn
      ? 'The app sends traffic through the selected route.'
      : 'Приложение отправляет трафик по выбранному маршруту.';

  String get chainExtraSecTitle =>
      isEn ? 'Exit node' : 'Выходной узел';
  String get chainExtraSecDesc => isEn
      ? 'Traffic goes from the main server to this node. Websites see the IP address of the exit node.'
      : 'После основного сервера трафик идёт через этот узел. Сайты видят его IP-адрес.';

  String get chainMainProfileTitle =>
      isEn ? 'Main profile' : 'Основной профиль';
  String get chainNoMainProfile =>
      isEn ? 'No profile selected' : 'Профиль не выбран';
  String get chainFinalIpBadge => isEn ? 'Final IP' : 'Конечный IP';

  String get chainBypassTitle =>
      isEn ? 'Entry node' : 'Входной узел';
  String get chainBypassDesc => isEn
      ? 'The client connects to the main server through this node.'
      : 'Клиент подключается к основному серверу через этот узел.';

  String get chainFilteringTitle => isEn ? 'Internet' : 'Интернет';
  String get chainFilteringDesc => isEn
      ? 'Without an exit node, websites see the IP address of the main server.'
      : 'Если выходной узел отключён, сайты видят IP-адрес основного сервера.';

  String get chainOff => isEn ? 'Disable' : 'Отключить';
  String get chainWarp => 'Cloudflare WARP';
  String get chainOtherProfile =>
      isEn ? 'Another profile (Cascade)' : 'Другой профиль (Каскад)';
  String get chainNoEligibleProfiles => isEn
      ? 'Add at least 2 compatible profiles to chain another server (main profile & opposite hop are excluded to prevent loops).'
      : 'Добавьте минимум 2 совместимых профиля для каскада (основной и противоположный узел скрыты для защиты от зацикливания).';
  String get chainWarpAlreadyUsed => isEn
      ? 'Already used on the opposite layer'
      : 'Уже используется на другом слое';
  String get chainPickProfileTitle =>
      isEn ? 'Select profile for chain' : 'Выберите профиль для цепи';
  String get chainLoopGuardConflict => isEn
      ? 'Loop protection: selected hop matches the active main profile and will be skipped.'
      : 'Защита от зацикливания: выбранный узел совпадает с основным профилем и будет пропущен.';

  String get warpSettingsTitle =>
      isEn ? 'Cloudflare WARP settings' : 'Настройки Cloudflare WARP';
  String get warpStatusRegistered =>
      isEn ? 'Free WARP account active' : 'Аккаунт WARP зарегистрирован';
  String get warpStatusNotRegistered => isEn
      ? 'Not registered yet (auto-registers when WARP is enabled)'
      : 'Аккаунт ещё не создан (зарегистрируется автоматически при включении WARP)';
  String get warpRegisterNow =>
      isEn ? 'Register now' : 'Зарегистрировать сейчас';
  String get warpResetAccount => isEn ? 'Reset account' : 'Сбросить аккаунт';
  String get warpEndpointLabel =>
      isEn ? 'WARP endpoint (host:port)' : 'Endpoint WARP (IP/домен:порт)';
  String get warpLicenseLabel =>
      isEn ? 'WARP+ license key (optional)' : 'Ключ WARP+ (необязательно)';
  String get warpLicenseHint => 'xxxxxxxx-xxxxxxxx-xxxxxxxx';
  String get warpRegistering =>
      isEn ? 'Registering WARP…' : 'Регистрация WARP…';

  // Kill Switch (Hiddify 6.0 parity) + Leak Check
  String get ksStateOn => isEn ? 'On' : 'Включён';
  String get ksStateOff => isEn ? 'Off' : 'Выключен';
  String get ksHeroSubtitle => isEn
      ? 'Block direct internet access outside the tunnel'
      : 'Включите, чтобы закрыть прямой доступ в интернет';
  String get ksHeroSubtitleActive => isEn
      ? 'Direct internet access is blocked'
      : 'Прямой доступ в интернет заблокирован';

  String get ksHowItProtects =>
      isEn ? 'How it protects you' : 'Как это защищает';
  String get ksProtectPoint1 => isEn
      ? 'Uses TUN with strict routing to direct traffic through the tunnel.'
      : 'Включает режим TUN со строгой маршрутизацией трафика через туннель.';
  String get ksProtectPoint2 => isEn
      ? 'Regional sites also use the tunnel.'
      : 'Сайты вашего региона тоже открываются через туннель.';
  String get ksProtectPoint3 => isEn
      ? 'Direct internet access stays blocked while the tunnel connects or disconnects and if the routing engine stops unexpectedly.'
      : 'Прямой доступ в интернет остаётся закрытым при подключении, отключении и внезапной остановке ядра.';
  String get ksProtectPoint4 => isEn
      ? 'The connection stops only when you hold the connect button for 1.5 seconds.'
      : 'Отключение срабатывает только при удержании кнопки подключения 1,5 секунды.';

  String get ksOptionsHeader => isEn ? 'Options' : 'Параметры';
  String get ksFirewallBlockTitle =>
      isEn ? 'Firewall block' : 'Блокировка через брандмауэр';
  String get ksFirewallBlockSub => isEn
      ? 'Windows Filtering Platform (WFP) restricts traffic outside the tunnel even if the routing engine stops.'
      : 'Фильтры Windows Filtering Platform (WFP) ограничивают трафик вне туннеля даже при остановке ядра.';
  String get ksFirewallActive =>
      isEn ? 'Firewall: Active' : 'Брандмауэр: Активен';
  String get ksFirewallNotActive =>
      isEn ? 'Firewall: Not active' : 'Брандмауэр: Не активен';
  String get ksFirewallServiceNeeded => isEn
      ? 'Firewall: Windows service required'
      : 'Для фильтрации нужна служба Windows';

  String get ksAllowLanTitle =>
      isEn ? 'Allow local network' : 'Разрешить локальную сеть';
  String get ksAllowLanSub => isEn
      ? 'Printers, a NAS and your router still work while traffic is blocked.'
      : 'Принтеры, NAS и роутер продолжают работать, пока внешний трафик заблокирован.';

  String get ksHoldToStopTitle =>
      isEn ? 'Hold to stop' : 'Удерживайте для остановки';
  String get ksHoldToStopSub => isEn
      ? "A single click on the connection button or tray icon keeps the tunnel open."
      : 'Один щелчок по кнопке подключения или значку в трее не отключает туннель.';

  String get ksShowInQuickTitle =>
      isEn ? 'Show in quick settings' : 'Показывать в быстрых настройках';
  String get ksShowInQuickSub => isEn
      ? "Always shown there while it's on."
      : 'Всегда отображается там, пока Kill switch включён.';

  String get ksCheckLeaksTitle => isEn ? 'Check for leaks' : 'Проверить утечки';
  String get ksCheckLeaksSub => isEn
      ? 'Check external IPs, DNS servers and local protection'
      : 'Внешние IP-адреса, DNS-серверы и локальная защита';

  // Home screen Kill Switch banners & Hold-to-Stop hint
  String get ksHomeBlockedBanner => isEn
      ? 'Kill Switch blocks internet access outside the tunnel'
      : 'Kill Switch блокирует доступ в интернет вне туннеля';
  String get ksHomeUnconfirmed => isEn
      ? 'Kill Switch protection is unconfirmed. Check the Windows service.'
      : 'Защита Kill Switch не подтверждена. Проверьте службу Windows.';
  String get ksTurnOffShort => isEn ? 'Turn off' : 'Выключить';
  String get ksHoldHint => isEn
      ? 'Hold the connect button for 1.5s to disconnect'
      : 'Удерживайте кнопку 1,5 с для отключения';

  // Auto select (Hiddify 6.0 parity)
  String get asGoalSectionTitle => isEn ? 'Goal' : 'Цель';

  String asGoalTitle(AutoSelectGoal goal) => switch (goal) {
    AutoSelectGoal.fastest => isEn ? 'Fastest' : 'Самый быстрый',
    AutoSelectGoal.mostStable => isEn ? 'Most stable' : 'Самый стабильный',
    AutoSelectGoal.spread => isEn ? 'Spread' : 'Распределение',
    AutoSelectGoal.firstWorking => isEn ? 'First working' : 'Первый рабочий',
    AutoSelectGoal.gaming => isEn ? 'Gaming' : 'Игры',
    AutoSelectGoal.streaming => isEn ? 'Streaming' : 'Стриминг',
  };

  String asGoalSub(AutoSelectGoal goal) => switch (goal) {
    AutoSelectGoal.fastest =>
      isEn
          ? 'The server with the lowest ping; moves to one that is clearly faster'
          : 'Сервер с самым низким пингом; переходит на другой, если он заметно быстрее',
    AutoSelectGoal.mostStable =>
      isEn ? 'Starts on a fast server and stays on it until it stops working' : 'Запускается на быстром сервере и остаётся на нём, пока он не перестанет работать',
    AutoSelectGoal.spread =>
      isEn
          ? 'Spreads apps and sites over three good servers; each site keeps its own'
          : 'Распределяет приложения и сайты по трём хорошим серверам; каждый сайт держит свой IP',
    AutoSelectGoal.firstWorking =>
      isEn
          ? "The profile's first server that works, in the profile's order"
          : 'Первый рабочий сервер в порядке списка профиля',
    AutoSelectGoal.gaming =>
      isEn
          ? 'Low and steady ping: servers are also tested for jitter, every minute'
          : 'Низкий и ровный пинг: серверы также проверяются на джиттер каждую минуту',
    AutoSelectGoal.streaming =>
      isEn
          ? 'Fast and steady, rarely changes server: servers are also tested for jitter'
          : 'Быстрый и стабильный, редко меняет сервер: серверы также проверяются на джиттер',
  };

  String get asManualNote => isEn
      ? 'A server you pick by hand on the proxies page is kept until you choose a goal here again.'
      : 'Сервер, выбранный вручную на странице профилей, сохраняется, пока вы снова не выберете цель здесь.';

  String get asTestEveryTitle =>
      isEn ? 'Test servers every' : 'Проверять серверы каждые';

  String asMinutesLabel(int minutes) {
    if (isEn) {
      return minutes == 1 ? '1 minute' : '$minutes minutes';
    }
    final mod100 = minutes % 100;
    final mod10 = minutes % 10;
    if (mod100 >= 11 && mod100 <= 14) return '$minutes минут';
    if (mod10 == 1) return '$minutes минуту';
    if (mod10 >= 2 && mod10 <= 4) return '$minutes минуты';
    return '$minutes минут';
  }

  String asMinutesNominative(int minutes) {
    if (isEn) {
      return minutes == 1 ? '1 minute' : '$minutes minutes';
    }
    final mod100 = minutes % 100;
    final mod10 = minutes % 10;
    if (mod100 >= 11 && mod100 <= 14) return '$minutes минут';
    if (mod10 == 1) return '$minutes минута';
    if (mod10 >= 2 && mod10 <= 4) return '$minutes минуты';
    return '$minutes минут';
  }

  String asTestEverySub(int configuredMinutes, AutoSelectGoal goal) {
    if (configuredMinutes <= 0) {
      final defMin = goal.defaultIntervalMinutes;
      return isEn
          ? '${asMinutesNominative(defMin)}, the default for this goal'
          : '${asMinutesNominative(defMin)} — по умолчанию для этой цели';
    }
    return asMinutesNominative(configuredMinutes);
  }

  String get asJitterFootnote => isEn
      ? "Gaming and streaming also measure each server's jitter, how much its ping swings: a few more requests per test."
      : '«Игры» и «Стриминг» также измеряют джиттер каждого сервера — насколько скачет его пинг: для этого делается несколько дополнительных запросов за тест.';

  String asManualPinnedBanner(String serverName) => isEn
      ? 'Manually pinned: «$serverName». Pick any goal below to resume Auto select.'
      : 'Вручную закреплён сервер «$serverName». Выберите цель ниже, чтобы вернуть автовыбор.';

  String get asResumeAutoBtn => isEn ? 'Resume auto' : 'Вернуть авто';

  String asSpreadCoreWarn(String coreName) => isEn
      ? 'Vanilla $coreName has no consistent-hashing load balancer — using "Most stable". Switch global core to Auto or Mihomo for true Spread.'
      : 'Ванильный $coreName не поддерживает consistent-hashing — используется «Самый стабильный». Переключите ядро на «Авто» или Mihomo для честного распределения.';

  String get asSwitchCoreAutoBtn => isEn ? 'Switch to Auto' : 'На Авто';

  String get asIntervalDialogTitle =>
      isEn ? 'Test servers every' : 'Интервал проверки серверов';

  String asIntervalDefaultOption(int defaultMinutes) => isEn
      ? 'Default for goal (${asMinutesNominative(defaultMinutes)})'
      : 'По умолчанию для цели (${asMinutesNominative(defaultMinutes)})';

  String get asAutoShort => isEn ? 'Auto' : 'Авто';

  String asDropdownTitle(AutoSelectGoal goal) => isEn
      ? 'Auto select · ${asGoalTitle(goal)}'
      : 'Автовыбор · ${asGoalTitle(goal)}';

  String asDropdownSub(int count, String? activeName) {
    if (activeName != null && activeName.isNotEmpty) {
      return isEn
          ? 'Active: $activeName ($count in pool)'
          : 'Активен: $activeName ($count в пуле)';
    }
    return isEn ? '$count servers in pool' : 'Серверов в пуле: $count';
  }

  String asSpreadNodesLabel(int count) =>
      isEn ? 'Spread ($count servers)' : 'Распределение ($count узла)';

  // Built-in Leak Check Dialog
  String get leakDialogTitle =>
      isEn ? 'Connection leak check' : 'Проверка утечек';
  String get leakChecking => isEn
      ? 'Checking IP addresses, DNS and Kill Switch…'
      : 'Проверяем IP-адреса, DNS и Kill Switch…';
  String get leakIpv4Title => isEn ? 'External IPv4' : 'Внешний IPv4';
  String get leakIpv6Title => isEn ? 'External IPv6' : 'Внешний IPv6';
  String get leakIpv6LeakWarn => isEn
      ? 'An IPv6 address was visible despite the IPv4-only setting.'
      : 'Сервис видит IPv6, хотя в настройках выбран только IPv4.';
  String get leakIpv6Unknown => isEn
      ? 'This does not confirm that IPv6 is blocked.'
      : 'Блокировку IPv6 подтвердить не удалось.';
  String get leakDnsTitle => isEn ? 'DNS servers' : 'DNS-серверы';
  String get leakDnsMismatch => isEn
      ? 'The DNS server and external IPv4 appear in different countries. This alone does not prove a leak.'
      : 'Страны DNS-сервера и внешнего IPv4 различаются. Этого недостаточно, чтобы подтвердить утечку.';
  String get leakEdnsMismatch => isEn
      ? 'The EDNS subnet differs from the external IPv4 network.'
      : 'Подсеть EDNS отличается от сети внешнего IPv4.';
  String get leakRouteSystem => isEn
      ? 'The check used system routing. The path through the tunnel is unverified.'
      : 'Запросы прошли по системным маршрутам. Прохождение через туннель не подтверждено.';
  String get leakRouteProxy => isEn
      ? 'This check uses the local proxy. Other apps may take a different route.'
      : 'Проверка через локальный прокси. Другие приложения могут использовать другой маршрут.';
  String get leakDisconnected => isEn
      ? 'tros was disconnected during this check.'
      : 'Во время проверки tros был отключён.';
  String get leakAuditTitle => isEn ? 'Routing settings' : 'Настройки маршрутизации';
  String get leakDirectDefault => isEn ? 'Direct by default' : 'По умолчанию напрямую';
  String get leakDirectRu => isEn ? 'Russian sites go direct' : 'Сайты РФ напрямую';
  String get leakDirectMicrosoft => isEn ? 'Microsoft services go direct' : 'Службы Microsoft напрямую';
  String get leakBlockingActive => isEn ? 'Kill Switch filters active' : 'Фильтры Kill Switch активны';
  String get leakBlockingUnknown => isEn ? 'Kill Switch filters unconfirmed' : 'Работа фильтров Kill Switch не подтверждена';
  String get leakBlockingOff => isEn ? 'Kill Switch off' : 'Kill Switch выключен';
  String get leakOpenWebRtc => isEn ? 'WebRTC on ipleak.net' : 'WebRTC на ipleak.net';
  String get leakRecheck => isEn ? 'Recheck' : 'Повторить';
  String get leakFailed => isEn ? 'No data' : 'Нет данных';
  String get leakTimeout => isEn ? 'Request timed out' : 'Истекло время ожидания';
  String get leakInvalid => isEn ? 'Invalid response' : 'Некорректный ответ';
  String get leakRetry => isEn
      ? 'Check incomplete. Retry once the connection is stable.'
      : 'Проверка прервана. Повторите её, когда соединение будет стабильным.';

  // Inbounds sub-page (Hiddify 6.0 parity + LAN connection helper + port checker)
  String get inbServiceModeTitle => isEn ? 'Service mode' : 'Режим службы';
  String inbServiceModeShort(ConnectionMode mode) => switch (mode) {
    ConnectionMode.tun => 'TUN',
    ConnectionMode.systemProxy => isEn ? 'System proxy' : 'Системный прокси',
    ConnectionMode.manual => isEn ? 'Proxy only' : 'Только прокси',
  };
  String get inbStrictRouteTitle =>
      isEn ? 'Strict route' : 'Строгая маршрутизация';
  String get inbTunImplTitle => isEn ? 'TUN implementation' : 'Реализация TUN';
  String inbTunImplDesc(TunStack stack) => switch (stack) {
    TunStack.mixed =>
      isEn
          ? 'Mixed — System TCP + gVisor UDP (recommended on Windows)'
          : 'Mixed — системный TCP + gVisor UDP (рекомендуется для Windows)',
    TunStack.system =>
      isEn
          ? 'System — native Windows stack (fastest, may drop UDP on some setups)'
          : 'System — нативный стек Windows (максимальная скорость)',
    TunStack.gvisor =>
      isEn
          ? 'gVisor — full user-space stack (best compatibility if packets drop)'
          : 'gVisor — полностью user-space стек (если теряются пакеты)',
  };
  String get inbTunMtuTitle => 'TUN MTU';
  String inbTunMtuSub(int mtu) {
    if (mtu == 1500) {
      return isEn
          ? '1500 · optimal for Windows (recommended)'
          : '1500 · оптимально для Windows (рекомендуется)';
    }
    if (mtu == 1400) {
      return isEn
          ? '1400 · mobile / PPPoE networks'
          : '1400 · мобильная сеть / PPPoE';
    }
    if (mtu == 9000) {
      return isEn ? '9000 · Jumbo frames' : '9000 · Jumbo-фреймы';
    }
    return isEn ? '$mtu bytes' : '$mtu байт';
  }

  String get inbTunMtuDialogHint => isEn
      ? 'Maximum packet size for the virtual TUN adapter (1280–9000). 1500 is recommended on Windows; lowering to 1400 helps if pages stall on LTE or PPPoE.'
      : 'Максимальный размер пакета виртуального TUN-адаптера (1280–9000). Для Windows рекомендуется 1500; снижение до 1400 помогает при зависании сайтов на LTE или PPPoE.';
  String get inbSecLocalProxy => isEn ? 'Local proxy' : 'Локальный прокси';
  String get inbMixedPortTitle =>
      isEn ? 'Proxy port (SOCKS5/4, HTTP)' : 'Порт прокси (SOCKS5/4, HTTP)';
  String inbMixedPortSub(AppSettings s) {
    final eff = s.effectiveForCore;
    if (eff.connectionMode == ConnectionMode.tun && !eff.isLocalProxyActive) {
      return isEn
          ? '${s.mixedPort} · closed in TUN mode'
          : '${s.mixedPort} · закрыт в режиме TUN';
    }
    if (s.requireLocalProxyAuth) {
      return isEn
          ? '${s.mixedPort} · 127.0.0.1 (password)'
          : '${s.mixedPort} · 127.0.0.1 (с паролем)';
    }
    return '${s.mixedPort} · 127.0.0.1';
  }

  String get inbMixedPortDialogHint => isEn
      ? 'Local loopback proxy port (127.0.0.1) for apps that connect via SOCKS5/4 or HTTP. Xray in System Proxy uses port+1 for HTTP.'
      : 'Локальный прокси-порт (127.0.0.1) для программ с поддержкой SOCKS5/4 и HTTP. В режиме Системного прокси Xray использует порт+1 для HTTP.';
  String get inbKeepOpenInTunTitle =>
      isEn ? 'Keep open in TUN mode' : 'Оставлять открытым в режиме TUN';
  String get inbKeepOpenInTunSub => isEn
      ? 'For apps configured to use a local proxy while TUN is active'
      : 'Для приложений, которые используют локальный прокси в режиме TUN';
  String get inbRequirePasswordTitle =>
      isEn ? 'Require password' : 'Требовать пароль';
  String get inbRequirePasswordSub => isEn
      ? 'Some apps, such as browsers, cannot send a SOCKS password'
      : 'Некоторые приложения, например браузеры, не умеют передавать пароль SOCKS';
  String get inbSecLanSharing =>
      isEn ? 'Local network sharing' : 'Общий доступ в локальной сети';
  String get inbLanSharingTitle =>
      isEn ? 'Password-protected LAN access' : 'Доступ по локальной сети с паролем';
  String get inbLanSharingKillSwitchWarn => isEn
      ? 'Kill Switch is active without "Allow local network" — LAN sharing is blocked until LAN is allowed'
      : 'Kill Switch активен без «Разрешить локальную сеть» — общий доступ заблокирован';
  String get inbLanPortTitle => isEn ? 'Sharing port' : 'Порт общего доступа';
  String get inbLanPortDialogHint => isEn
      ? 'A dedicated port (0.0.0.0) lets other devices on your local network use this connection. A password is required.'
      : 'Другие устройства в локальной сети могут использовать это подключение через отдельный порт (0.0.0.0). Для доступа нужен пароль.';
  String get inbProxyPasswordTitle => isEn ? 'Proxy password' : 'Пароль прокси';
  String get inbProxyPasswordDialogHint => isEn
      ? 'Used together with username "tros" for secure LAN sharing and optional local proxy authentication.'
      : 'Используется вместе с логином «tros» для безопасного общего доступа по Wi-Fi и защиты локального прокси.';
  String get inbShowPasswordTooltip =>
      isEn ? 'Show or hide password' : 'Показать или скрыть пароль';
  String get inbRegenerateBtn => isEn ? 'Generate' : 'Новый';
  String get inbConnectDeviceTitle =>
      isEn ? 'Connection details' : 'Данные для подключения';
  String get inbConnectDeviceSub => isEn
      ? 'Local PC IP, credentials, and one-click HTTP / SOCKS5 copy for other devices'
      : 'Локальный IP этого ПК, логин/пароль и копирование HTTP / SOCKS5 для других устройств';
  String get inbSecOtherPorts => isEn ? 'Other ports' : 'Другие порты';
  String get inbDirectPortTitle =>
      isEn ? 'Local direct port' : 'Локальный порт direct';
  String inbDirectPortSub(AppSettings s) {
    if (s.killSwitch && s.directPortEnabled) {
      return isEn
          ? '${s.directPort} · blocked by Kill Switch'
          : '${s.directPort} · заблокирован Kill Switch';
    }
    if (s.directPortEnabled) {
      return isEn
          ? '${s.directPort} · 127.0.0.1 (direct)'
          : '${s.directPort} · 127.0.0.1 (напрямую)';
    }
    return isEn
        ? '${s.directPort} · closed unless enabled'
        : '${s.directPort} · порт закрыт';
  }

  String get inbDirectPortDialogHint => isEn
      ? 'Traffic sent to this local proxy port (127.0.0.1) goes directly to its destination. Kill Switch disables the port automatically.'
      : 'Трафик через этот локальный порт (127.0.0.1) идёт напрямую. При включении Kill Switch порт автоматически закрывается.';
  String get inbMenuRegenPass =>
      isEn ? 'Regenerate proxy password' : 'Перегенерировать пароль прокси';
  String get inbMenuReset =>
      isEn ? 'Reset inbound settings' : 'Сбросить настройки входящих';
  String get inbPassRegenFeedback =>
      isEn ? 'Proxy password regenerated' : 'Пароль прокси обновлён';
  String get inbResetFeedback => isEn
      ? 'Inbound settings restored to defaults'
      : 'Настройки входящих сброшены по умолчанию';
  String get inbCheckPortBtn => isEn ? 'Check' : 'Проверить';
  String get inbCheckingPortBtn => isEn ? 'Checking…' : 'Проверка…';
  String inbPortFree(int port) =>
      isEn ? 'Port $port is available' : 'Порт $port свободен';
  String inbPortBusy(int port) => isEn
      ? 'Port $port is already in use by another app'
      : 'Порт $port занят другой программой на ПК';
  String get inbLanDialogTitle => isEn
      ? 'Connect devices on your local network'
      : 'Подключение устройств в локальной сети';
  String get inbLanUsernameLabel => isEn ? 'Username' : 'Логин';
  String get inbLanHostLabel => isEn ? 'Host (IP)' : 'Адрес (IP)';
  String get inbLanPortLabel => isEn ? 'Port' : 'Порт';
  String get inbLanPassLabel => isEn ? 'Password' : 'Пароль';
  String get inbLanCopyHttp => isEn ? 'Copy HTTP' : 'Копировать HTTP';
  String get inbLanCopySocks => isEn ? 'Copy SOCKS5' : 'Копировать SOCKS5';
  String get inbLanNoIpFound => isEn
      ? 'No active Wi-Fi / Ethernet IPv4 detected. Connect this PC to your local network.'
      : 'Локальный Wi-Fi / Ethernet IPv4 не найден. Подключите ПК к домашней сети.';
  String get inbLanDevicesTip => isEn
      ? 'iPhone / Android / PS5 / Switch / Smart TV: enter this IP, port, username and password in Wi-Fi HTTP proxy settings.'
      : 'iPhone / Android / PS5 / Switch / Smart TV: введите этот IP, порт, логин и пароль в настройках HTTP-прокси Wi-Fi.';
  String get inbLanFirewallNote => isEn
      ? 'If a device cannot connect, allow inbound traffic for tros cores in Windows Defender Firewall (Private network).'
      : 'Если устройство не подключается, разрешите входящий доступ для ядер tros в Брандмауэре Windows (частная сеть).';
  String get inbLanNotConnectedNote => isEn
      ? 'Connect to a server to open the sharing port on your local network.'
      : 'Подключитесь к серверу, чтобы открыть порт общего доступа в локальной сети.';

  // Other settings sub-pages (Kill Switch, Engine, TLS)
  String get enableKillSwitchTitle =>
      isEn ? 'Enable Kill Switch' : 'Включить Kill Switch';
  String get enableKillSwitchDesc => isEn
      ? 'Blocks direct internet access if the tunnel drops and keeps it blocked until the tunnel reconnects'
      : 'При обрыве туннеля блокирует прямой доступ в интернет до восстановления подключения';
  String get winSystemService =>
      isEn ? 'Windows system service' : 'Системный сервис Windows';
  String get winServiceReadyKs => isEn
      ? 'The Windows service is running. Kill Switch is ready.'
      : 'Служба Windows запущена. Kill Switch готов к работе.';
  String get winServiceNeededKs => isEn
      ? 'Install the service once to enable Kill Switch'
      : 'Для работы Kill Switch нужно 1 раз установить сервис';
  String get dnsRemoteTitle => isEn ? 'Remote DNS' : 'Удалённый DNS';
  String get dnsRemoteDialogHint => isEn
      ? 'DNS queries for proxied sites use the tunnel. Supported protocols include https://, tls://, quic://, tcp:// and udp://.'
      : 'DNS-запросы для сайтов, открытых через прокси, идут через туннель. Доступны https://, tls://, quic://, tcp:// и udp://.';
  String get dnsRemoteStrategyTitle =>
      isEn ? 'Remote DNS domain strategy' : 'Стратегия домена удалённого DNS';
  String get dnsEnableFakeTitle =>
      isEn ? 'Enable fake DNS' : 'Включить поддельный DNS';
  String get dnsFakeSystemProxyHint => isEn
      ? 'Active in TUN mode (System Proxy uses Remote DNS)'
      : 'Активен в режиме TUN (в Системном прокси работает Удалённый DNS)';
  String get dnsDirectTitle => isEn
      ? 'Outbound server resolver (direct)'
      : 'Распознаватель исходящего сервера (напрямую)';
  String get dnsDirectDialogHint => isEn
      ? 'Resolves the server address and domains with direct routes outside the tunnel. Supports IP, https://, tls://, quic://, dhcp://auto and local.'
      : 'Вне туннеля определяет IP-адрес сервера и сайтов с прямым маршрутом. Поддерживает IP, https://, tls://, quic://, dhcp://auto и local.';
  String get dnsDirectStrategyTitle =>
      isEn ? 'Outbound domain strategy' : 'Стратегия исходящего домена';
  String get dnsPresetsLabel => isEn ? 'Quick presets' : 'Быстрые пресеты';
  String get dnsTestBtn => isEn ? 'Test' : 'Проверить';
  String get dnsTestingBtn => isEn ? 'Testing…' : 'Проверка…';
  String get dnsMenuClearCache => isEn ? 'Clear DNS cache' : 'Очистить кэш DNS';
  String get dnsMenuReset =>
      isEn ? 'Reset DNS settings' : 'Сбросить настройки DNS';
  String get dnsCacheClearedFeedback =>
      isEn ? 'DNS & FakeIP cache cleared' : 'Кэш DNS и FakeIP очищен';
  String get dnsResetFeedback => isEn
      ? 'DNS settings restored to defaults'
      : 'Настройки DNS сброшены по умолчанию';
  String get dnsFooterNote => isEn
      ? 'Optimistic DNS cache (sing-box 1.14), persistent FakeIP across reconnects, and automatic exceptions for LAN, Windows and STUN work under the hood. Clear cache via the ⋮ menu.'
      : 'Оптимистичный кэш DNS (sing-box 1.14), сохранение FakeIP между переподключениями и автоисключения для LAN, Windows и STUN работают автоматически. Очистка кэша — в меню ⋮.';
  String get defaultCoreTitle =>
      isEn ? 'Manual core selection (debug)' : 'Выбор ядра вручную (отладка)';
  String get coresFolderBtn => isEn ? 'Cores folder' : 'Папка ядер';
  String get defaultCoreAutoDesc => isEn
      ? 'Recommended: Auto. tros automatically picks the optimal core (AmneziaWG, Xray, Mihomo, sing-box) with 1× silent fallback.'
      : 'Рекомендуется «Авто». tros сам подбирает оптимальное ядро (AmneziaWG, Xray, Mihomo, sing-box) и делает 1× тихий fallback при сбое.';
  String get debugCoreOverrideWarn => isEn
      ? 'Debug override active — automatic selection and silent fallback are disabled.'
      : 'Включено ручное переопределение для отладки — автовыбор и тихий fallback отключены.';
  String get resetCoreAutoBtn => isEn ? 'Reset to Auto' : 'Сбросить в «Авто»';
  String get rawConfigFormatTitle => isEn
      ? 'Config format (auto-detected)'
      : 'Формат конфига (определяется автоматически)';
  String get rawImportAsStandardTitle =>
      isEn ? 'Import as standard profile' : 'Импортировать как обычный профиль';
  String rawImportAsStandardSub(int count, {bool hasInbounds = false}) {
    if (hasInbounds) {
      return isEn
          ? 'Found $count proxy node(s) in full JSON config — tros will extract them with all parameters and manage TUN, ports, and DNS'
          : 'Извлечь узлы из полного JSON-конфига (найдено: $count) — tros сохранит все параметры и сам подключит TUN, порты и DNS';
    }
    return isEn
        ? 'No inbounds/TUN in JSON ($count node(s) found) — tros will manage TUN, ports, and DNS automatically'
        : 'В JSON нет inbounds/TUN (найдено узлов: $count) — tros сам подключит TUN, порты и DNS';
  }

  String rawImportedStandardFeedback(int count) => isEn
      ? 'Imported $count standard profile(s) from JSON'
      : 'Импортировано обычных профилей из JSON: $count';
  String get installedCoresTitle =>
      isEn ? 'Installed cores' : 'Установленные ядра';
  String get coreInstalled => isEn ? 'installed' : 'установлено';
  String get coreNotFound => isEn ? 'not found' : 'не найдено';
  String get winBgServiceTitle =>
      isEn ? 'Windows background service' : 'Фоновый сервис Windows';
  String winServiceRunning(String ver) =>
      isEn ? 'running (v$ver)' : 'работает (v$ver)';
  String get winServiceNotInstalled => isEn ? 'not installed' : 'не установлен';
  String get winServiceDesc => isEn
      ? 'Required for TUN mode, AmneziaWG and Kill Switch without repeated UAC prompts.'
      : 'Нужен для режима TUN, AmneziaWG и Kill Switch без постоянных запросов админа.';
  String get uninstallServiceTooltip =>
      isEn ? 'Uninstall service' : 'Удалить сервис';
  // TLS tricks (Hiddify 6.0 parity + ECH + sing-box mode + uTLS/Mux)
  String get tlsEnableFragmentTitle =>
      isEn ? 'Enable fragmentation' : 'Включить фрагментацию';
  String get tlsFragmentPacketsTitle =>
      isEn ? 'Fragmentation packets' : 'Пакеты фрагментации';
  String get tlsFragmentSizeTitle =>
      isEn ? 'Fragment size' : 'Размер фрагмента';
  String get tlsFragmentSizeHint => isEn
      ? 'Byte size or min-max range (1–1500), e.g. 10-30.'
      : 'Размер кусков в байтах или диапазон min-max (1–1500), например 10-30.';
  String get tlsFragmentSleepTitle =>
      isEn ? 'Fragment delay' : 'Задержка фрагмента';
  String get tlsFragmentSleepHint => isEn
      ? 'Pause between chunks in ms or min-max range (0–2000), e.g. 2-8.'
      : 'Пауза между кусками в мс или диапазон min-max (0–2000), например 2-8.';
  String get tlsSingBoxModeTitle =>
      isEn ? 'sing-box fragmentation mode' : 'Режим фрагментации sing-box';
  String singBoxFragModeLabel(SingBoxFragmentMode mode) => switch (mode) {
    SingBoxFragmentMode.record =>
      isEn ? 'TLS records (faster)' : 'TLS-записи (быстрее)',
    SingBoxFragmentMode.tcp =>
      isEn ? 'TCP segments (deeper)' : 'TCP-сегменты (глубже)',
    SingBoxFragmentMode.both => isEn ? 'Both (TLS + TCP)' : 'Оба (TLS + TCP)',
  };
  String get tlsMixedSniTitle =>
      isEn ? 'Enable mixed SNI case' : 'Включить смешанный регистр SNI';
  String get tlsEchTitle =>
      isEn ? 'SNI encryption (ECH)' : 'Шифрование SNI (ECH)';
  String get tlsSecAdditional => isEn ? 'Additional' : 'Дополнительно';
  String get utlsFingerprintTitle =>
      isEn ? 'uTLS fingerprint' : 'Отпечаток uTLS';
  String utlsFingerprintLabel(String fp) => switch (fp) {
    'chrome' => 'Chrome',
    'firefox' => 'Firefox',
    'safari' => 'Safari',
    'ios' => 'iOS',
    'android' => 'Android',
    'edge' => 'Edge',
    'random' => isEn ? 'Random' : 'Случайный',
    'randomized' =>
      isEn
          ? 'Randomized (varies ClientHello)'
          : 'Рандомизированный (меняет ClientHello)',
    _ => fp,
  };
  String get tlsMuxPaddingTitle =>
      isEn ? 'Multiplexing + padding' : 'Мультиплексирование + padding';
  String get tlsMuxPaddingSub => isEn
      ? 'h2mux/smux stream multiplexing with padding (skipped for XTLS Vision)'
      : 'Мультиплексирование h2mux/smux с padding (пропускается для XTLS Vision)';
  String tlsMenuPreset(TlsFragmentPreset preset) =>
      isEn ? 'Preset: ${preset.nameEn}' : 'Пресет: ${preset.nameRu}';
  String tlsPresetAppliedFeedback(TlsFragmentPreset preset) => isEn
      ? 'TLS preset applied: ${preset.nameEn}.'
      : 'Применён пресет TLS: ${preset.nameRu}.';
  String get tlsMenuReset =>
      isEn ? 'Reset TLS settings' : 'Сбросить настройки TLS';
  String get tlsResetFeedback => isEn
      ? 'TLS tricks settings reset to defaults.'
      : 'Настройки «Хитрости TLS» сброшены к значениям по умолчанию.';

  // Routing screen (Hiddify 6.0 parity + AmneziaVPN Split Tunneling)
  String get routingAutoSelectRowTitle => secAutoSelect;
  String get routingSplitRowTitle =>
      isEn ? 'Split tunneling' : 'Раздельное туннелирование';
  String get routingSplitStatusOff => isEn ? 'Off' : 'Выкл.';
  String routingSplitSummary({
    required SplitTunnelMode siteMode,
    required int siteCount,
    required SplitTunnelMode appMode,
    required int appCount,
  }) {
    final parts = <String>[];
    if (siteMode != SplitTunnelMode.disabled) {
      final modeText = siteMode == SplitTunnelMode.include
          ? (isEn ? 'only listed' : 'только из списка')
          : (isEn ? 'except listed' : 'кроме списка');
      parts.add(
        isEn
            ? 'Sites: $modeText ($siteCount)'
            : 'Сайты: $modeText ($siteCount)',
      );
    }
    if (appMode != SplitTunnelMode.disabled) {
      final modeText = appMode == SplitTunnelMode.include
          ? (isEn ? 'only selected' : 'только выбранные')
          : (isEn ? 'except selected' : 'кроме выбранных');
      parts.add(
        isEn
            ? 'Apps: $modeText ($appCount)'
            : 'Приложения: $modeText ($appCount)',
      );
    }
    return parts.isEmpty ? routingSplitStatusOff : parts.join(' · ');
  }

  String get resolveDestTitle =>
      isEn ? 'Resolve destination' : 'Определять адрес назначения';
  String get resolveDestSub => isEn
      ? 'Resolves domain IPs first so IP rules (LAN, local networks) apply to domains too; slightly slower'
      : 'Сначала определяет IP доменов, чтобы к ним применялись и IP-правила (локальная сеть, РФ); немного медленнее';

  String get ipv6InfoTitle => 'IPv6';
  String get ipv6InfoBody => isEn
      ? 'Controls IPv6 traffic and DNS queries. If the server does not support IPv6, select “Off (IPv4 only)”.'
      : 'Настройка IPv6-трафика и DNS-запросов. Если сервер не поддерживает IPv6, выберите «Выкл. (только IPv4)».';

  String get blockQuicTitle => isEn ? 'Block QUIC' : 'Блокировать QUIC';
  String get blockQuicInfoBody => isEn
      ? 'Blocks UDP port 443 (HTTP/3 QUIC) so browsers and YouTube fall back to TCP/TLS inside the tunnel. Helps when UDP is throttled or filtered.\n\n• By subscription — respects rules in your subscription/Raw config.\n• Always — always blocks QUIC.\n• Never — always allows QUIC.'
      : 'Блокирует UDP-порт 443 (HTTP/3 QUIC), заставляя браузеры и YouTube переходить на TCP/TLS внутри туннеля. Помогает при зависании видео или фильтрации UDP.\n\n• По подписке — уважает правила самой подписки/Raw-конфига.\n• Всегда — всегда блокирует QUIC.\n• Никогда — всегда пропускает QUIC.';

  String get routingMenuImportClip => isEn
      ? 'Import rules from clipboard'
      : 'Импортировать правила из буфера обмена';
  String get routingMenuImportFile =>
      isEn ? 'Import rules from file' : 'Импортировать правила из файла';
  String get routingMenuCopyClip =>
      isEn ? 'Copy rules to clipboard' : 'Копировать правила в буфер обмена';
  String get routingMenuSaveFile =>
      isEn ? 'Save rules to file' : 'Сохранить правила в файл';
  String get routingMenuUpdateSrs =>
      isEn ? 'Update rule databases (.srs)' : 'Обновить базы правил (.srs)';
  String get routingMenuReset =>
      isEn ? 'Reset rules to default' : 'Восстановить правила по умолчанию';

  String get routingRulesSectionTitle =>
      isEn ? 'Routing rules' : 'Правила маршрутизации';
  String get routingAddRuleBtn => isEn ? 'Add rule' : 'Добавить правило';
  String get routingEditRuleTitle =>
      isEn ? 'Edit rule' : 'Редактировать правило';
  String get routingRuleNameLabel =>
      isEn ? 'Rule name (optional)' : 'Название правила (необязательно)';
  String get routingRulePatternsHint => isEn
      ? 'One value per line or comma-separated'
      : 'По одному значению на строку или через запятую';
  String get routingResetConfirmTitle =>
      isEn ? 'Reset routing rules?' : 'Восстановить правила по умолчанию?';
  String get routingResetConfirmBody => isEn
      ? 'Custom rules will be removed and built-in rules will return to their default state and order.'
      : 'Пользовательские правила будут удалены, а встроенные правила вернутся в исходный порядок и состояние.';
  String get routingRulesCopiedMsg => isEn
      ? 'Routing rules copied to clipboard.'
      : 'Правила маршрутизации скопированы в буфер обмена.';
  String routingRulesSavedMsg(String path) =>
      isEn ? 'Rules saved to $path' : 'Правила сохранены в $path';
  String routingRulesImportedMsg(int n) => isEn
      ? 'Imported routing rules: $n.'
      : 'Импортировано правил маршрутизации: $n.';
  String get routingRulesResetMsg => isEn
      ? 'Routing rules restored to default.'
      : 'Правила маршрутизации восстановлены по умолчанию.';
  String get routingKsOverrideBanner => isEn
      ? 'Kill Switch temporarily suspends direct routes and split tunneling.'
      : 'Активен Kill Switch — правила «Напрямую» и раздельное туннелирование временно приостановлены.';

  String builtInRuleTitle(String? key, String fallback) => switch (key) {
    BuiltInRuleKeys.lan => isEn ? 'Direct LAN access' : 'Локальная сеть напрямую',
    BuiltInRuleKeys.ru => isEn ? 'Russian sites & banks' : 'Сайты РФ и банки',
    BuiltInRuleKeys.microsoft =>
      isEn ? 'Microsoft services' : 'Службы Microsoft',
    BuiltInRuleKeys.ads =>
      isEn ? 'Block ads & malware' : 'Блокировка рекламы и вирусов',
    _ => fallback,
  };

  String get routingRuleSetChip =>
      isEn ? 'Rule database (.srs)' : 'База правил (.srs)';
  String get routingDragHint => isEn
      ? 'Drag rules by = to change priority (top rules match first).'
      : 'Перетаскивайте правила за значок = для изменения приоритета (верхние срабатывают первыми).';

  // AmneziaVPN-style Split Tunneling screen
  String get splitTabSites => isEn ? 'Sites' : 'Сайты';
  String get splitTabApps => isEn ? 'Apps' : 'Приложения';

  String get splitSitesToggleTitle =>
      isEn ? 'Site-based split tunneling' : 'Раздельное туннелирование сайтов';
  String get splitSitesToggleSub => isEn
      ? 'Choose which sites use the tunnel and which connect directly'
      : 'Выберите, какие сайты открывать через туннель, а какие напрямую';
  String get splitSitesIncludeTitle => isEn
      ? 'Route only listed sites through the tunnel'
      : 'Через туннель — сайты из списка';
  String get splitSitesIncludeSub => isEn
      ? 'Other sites and games connect directly using local DNS.'
      : 'Остальные сайты и игры подключаются напрямую с локальным DNS.';
  String get splitSitesExcludeTitle => isEn
      ? 'Connect directly to listed sites'
      : 'Напрямую — сайты из списка';
  String get splitSitesExcludeSub => isEn
      ? 'Listed sites use your regular IP address. Other sites use the tunnel.'
      : 'Сайты из списка открываются с вашего обычного IP-адреса, остальные — через туннель.';
  String get splitSitesInputHint => isEn
      ? 'youtube.com, discord.gg or 192.168.1.0/24'
      : 'youtube.com, discord.gg или 192.168.1.0/24';
  String get splitQuickPresetsTitle =>
      isEn ? 'Quick presets' : 'Быстрые наборы';
  String get splitImportAmneziaFile =>
      isEn ? 'Import AmneziaVPN (.json)' : 'Импорт из AmneziaVPN (.json)';
  String get splitImportClip => isEn ? 'From clipboard' : 'Из буфера';
  String get splitExportJson => isEn ? 'Export (.json)' : 'Экспорт (.json)';
  String get splitClearAll => isEn ? 'Clear' : 'Очистить';
  String get splitSitesEmpty => isEn
      ? 'No sites added yet. Type a domain/IP above, pick a quick preset, or import a JSON list.'
      : 'Список сайтов пуст. Введите домен/IP выше, выберите быстрый набор или импортируйте JSON-список.';
  String get splitSiteTypeDomain => isEn ? 'Domain' : 'Домен';
  String get splitSiteTypeIp => 'IP / CIDR';
  String splitSitesImportedMsg(int n) =>
      isEn ? 'Sites added to list: $n.' : 'Добавлено адресов в список: $n.';
  String get splitSitesNoValidMsg => isEn
      ? 'No valid domains or IP addresses found.'
      : 'Подходящие домены или IP-адреса не найдены.';

  String get splitAppsToggleTitle => isEn
      ? 'App-based split tunneling'
      : 'Раздельное туннелирование приложений';
  String get splitAppsToggleSub => isEn
      ? 'Choose which Windows apps use the tunnel and which connect directly'
      : 'Выберите, какие приложения Windows используют туннель, а какие подключаются напрямую';
  String get splitAppsIncludeTitle => isEn
      ? 'Route selected apps through the tunnel'
      : 'Через туннель — выбранные приложения';
  String get splitAppsIncludeSub => isEn
      ? 'Other apps and games connect directly using your regular IP address.'
      : 'Остальные приложения и игры подключаются напрямую с вашего обычного IP-адреса.';
  String get splitAppsExcludeTitle => isEn
      ? 'Connect selected apps directly'
      : 'Напрямую — выбранные приложения';
  String get splitAppsExcludeSub => isEn
      ? 'Other apps use the tunnel. Selected apps use your regular IP address.'
      : 'Остальные приложения используют туннель. Выбранные подключаются с вашего обычного IP-адреса.';
  String get splitAppsInputHint => 'discord.exe, chrome.exe, steam.exe';
  String get splitAppsProcessNote => isEn
      ? 'Matched by process name (.exe, case-insensitive) — rules keep working after Discord/Electron folder updates.'
      : 'Сопоставление идёт по имени процесса (.exe) без учёта регистра — правила не ломаются после автообновлений Discord и Electron-приложений.';
  String get splitAppsTunRequiredBanner => isEn
      ? 'App split tunneling requires TUN (whole PC) mode to accurately identify processes.'
      : 'Для туннелирования по приложениям нужен режим TUN (весь ПК), чтобы ядро точно определяло процессы.';
  String get splitEnableTunBtn => isEn ? 'Switch to TUN' : 'Включить TUN';
  String get splitPickRunningBtn =>
      isEn ? 'From running apps' : 'Из запущенных';
  String get splitBrowseExeBtn => isEn ? 'Browse (.exe)' : 'Обзор (.exe)';
  String get splitRunningDialogTitle =>
      isEn ? 'Select running applications' : 'Выберите запущенные приложения';
  String get splitRunningSearchHint =>
      isEn ? 'Filter by name (.exe)…' : 'Поиск по имени (.exe)…';
  String get splitRunningEmpty => isEn
      ? 'No user applications detected.'
      : 'Запущенные пользовательские приложения не найдены.';
  String get splitAppsEmpty => isEn
      ? 'No applications added yet. Pick from running apps, browse for an .exe, or type a process name above.'
      : 'Список приложений пуст. Выберите из запущенных, нажмите «Обзор (.exe)» или введите имя процесса выше.';
  String get splitPriorityFootnote => isEn
      ? 'App rules take priority over site rules, followed by general routing rules. When only listed destinations use the tunnel, the default DNS resolver connects directly.'
      : 'Сначала применяются правила для приложений, затем для сайтов, затем общие правила. Если через туннель идёт только трафик из списка, DNS по умолчанию работает напрямую.';

  String get routingModeTitle => isEn ? 'Routing mode' : 'Режим маршрутизации';
  String get bypassRuTitle => isEn
      ? 'Direct Russian sites (.ru / .рф / banks)'
      : 'Сайты РФ напрямую (.ru / .рф / банки)';
  String get bypassRuDesc => isEn
      ? 'Regional sites connect directly'
      : 'Сайты региона открываются напрямую';
  String get bypassLanTitle =>
      isEn ? 'Direct local network (LAN)' : 'Локальная сеть напрямую (LAN)';
  String get bypassLanDesc => isEn
      ? 'Direct access to router, local PCs and printers'
      : 'Прямой доступ к роутеру, локальным ПК и принтерам';
  String get blockAdsTitle =>
      isEn ? 'Block ads & trackers' : 'Блокировка рекламы и трекеров';
  String get blockAdsDesc => isEn
      ? 'Drops ad domains at the core engine level'
      : 'Отбрасывает рекламные домены на уровне движка';
  String get splitTunnelTitle =>
      isEn ? 'Per-app Split Tunneling' : 'Split Tunneling по приложениям';
  String get splitTunnelDesc => isEn
      ? 'Choose which processes (.exe) use the tunnel in TUN mode'
      : 'Выберите процессы (.exe), которые будут использовать туннель в режиме TUN';
  String customRulesTitle(int n) =>
      isEn ? 'Custom rules ($n)' : 'Пользовательские правила ($n)';
  String get noCustomRules =>
      isEn ? 'No custom rules yet.' : 'Пользовательских правил нет.';
  String get newRuleTitle => isEn ? 'New rule' : 'Новое правило';
  String get noteOptionalHint =>
      isEn ? 'Comment (optional)' : 'Комментарий (необязательно)';
  String get ruleSetsTitle => isEn
      ? 'Routing databases (.srs / GeoIP)'
      : 'Базы маршрутизации (.srs / GeoIP)';
  String get updateRuleSetsBtn => isEn ? 'Update databases' : 'Обновить базы';
  String get fallbackLabel => isEn ? 'fallback' : 'резервный';

  // Logs screen
  String eventsTab(int n) => isEn ? 'Events ($n)' : 'События ($n)';
  String connectionsTab(int n) => isEn ? 'Connections ($n)' : 'Соединения ($n)';
  String get copyLogsTooltip => isEn ? 'Copy logs' : 'Копировать логи';
  String get clearLogsTooltip => isEn ? 'Clear logs' : 'Очистить логи';
  String get closeAllConnsBtn => isEn ? 'Close all' : 'Сбросить все';
  String get filterAll => isEn ? 'All' : 'Все';
  String get filterErrors => isEn ? 'Errors' : 'Ошибки';
  String get filterCore => isEn ? 'Core' : 'Ядро';
  String get filterSystem => isEn ? 'System' : 'Система';
  String get filterEngine => isEn ? 'Engine' : 'Движок';
  String get filterService => isEn ? 'Service' : 'Сервис';
  String get filterPing => isEn ? 'Ping' : 'Пинг';
  String get verboseLogsTitle =>
      isEn ? 'Verbose logs (Debug)' : 'Подробные логи (Debug)';
  String get verboseLogsSub => isEn
      ? 'Write core info & access logs (applies on next connect / core restart)'
      : 'Включает info и access логи ядер (применится при следующем подключении)';
  String get verboseLogsAppliedNextConnect => isEn
      ? 'Core log level will update on next reconnect.'
      : 'Уровень логов ядра применится при следующем подключении.';
  String get noEventsYet => isEn ? 'No events yet.' : 'Событий пока нет.';
  String get nativeTunKillSwitchHint => isEn
      ? 'Leave Strict privacy in Routing before changing Kill Switch.'
      : 'Сначала отключите строгую приватность в разделе «Маршрутизация».';

  String get xrayProxyStatsHint => isEn
      ? 'Xray reports traffic counters only. To view or close connections, choose Compatible Xray TUN before connecting.'
      : 'Xray передаёт только счётчики трафика. Чтобы видеть и закрывать соединения, перед подключением выберите совместимый режим Xray TUN.';
  String get clashLiveConnsHint => isEn
      ? 'Live list of active connections via Clash API.'
      : 'Живой список активных подключений через Clash API.';
  String get noActiveConns =>
      isEn ? 'No active connections yet.' : 'Активных соединений пока нет.';
  String get connectToSeeConns => isEn
      ? 'Connect to see active connections.'
      : 'Подключитесь, чтобы видеть активные соединения.';

  // Flutter supplies the pubspec version without the build number.
  static const String appVersion = String.fromEnvironment(
    'TROS_UPDATE_VERSION',
    defaultValue: appBuildName ?? '0.4.0-beta',
  );
  String get versionLabel =>
      appVersion.replaceFirst('-beta', isEn ? ' beta' : ' бета');

  // About screen
  String get checkInstalledCores =>
      isEn ? 'Check installed cores' : 'Проверить установленные ядра';
  String coresFoundSubtitle(int found, int total) => isEn
      ? 'Cores detected: $found of $total'
      : 'Обнаружено ядер: $found из $total';
  String get coresRefreshedMsg => isEn
      ? 'Core list and service status refreshed.'
      : 'Список ядер и статус сервиса обновлены.';
  String get updateRuleSetsRow => isEn
      ? 'Update routing databases (.srs)'
      : 'Обновить базы маршрутизации (.srs)';
  String get updateRuleSetsSub => isEn
      ? 'GeoIP and GeoSite for sing-box and Xray'
      : 'GeoIP и GeoSite для sing-box и Xray';
  String get ruleSetsUpdatedMsg =>
      isEn ? 'Rule databases (.srs) updated.' : 'Базы правил (.srs) обновлены.';
  String ruleSetsErrorMsg(String err) =>
      isEn ? 'Database update error: $err' : 'Ошибка обновления баз: $err';
  String get copyIssueReportRow =>
      isEn ? 'Copy diagnostic report' : 'Скопировать отчёт о проблеме';
  String get copyIssueReportSub => isEn
      ? 'Copy core status and recent logs to clipboard'
      : 'Скопировать состояние ядер и последние логи в буфер';
  String get diagCopiedMsg => isEn
      ? 'Diagnostic report copied to clipboard.'
      : 'Диагностический отчёт скопирован в буфер обмена.';
  String get aboutWinServiceRunning => isEn ? 'Running' : 'Запущен';
  String get aboutWinServiceMissing => isEn
      ? 'Not installed (required for TUN & Kill Switch)'
      : 'Не установлен (нужен для TUN и Kill Switch)';
  String get supportedEnginesRow =>
      isEn ? 'Supported engines' : 'Поддерживаемые движки';

  // Window close confirmation dialog
  String get closeDialogTitle => isEn ? 'Close tros?' : 'Закрыть tros?';
  String get closeDialogBody => isEn
      ? 'Minimize to the system tray to keep the connection active, or quit the app.'
      : 'Сверните приложение в трей, чтобы сохранить подключение, или полностью закройте его.';
  String get closeDialogHide => isEn ? 'Hide to tray' : 'Свернуть в трей';
  String get closeDialogExit => isEn ? 'Exit' : 'Выйти';
  String get closeDialogRemember =>
      isEn ? 'Remember my choice' : 'Запомнить выбор';
}
