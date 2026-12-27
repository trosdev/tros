<h1 align="center"><img src="assets/brand/mark.svg" width="32" height="32" alt=""> tros</h1>

<p align="center">
  <strong>Windows x64</strong> · <a href="https://github.com/trosdev/tros/releases/tag/v0.3.0-beta">v0.3.0-beta</a> · <a href="https://tros.run/">tros.run</a> · <a href="LICENSE">MIT</a>
</p>

<p align="center">
  <a href="#русский">Русский</a> &nbsp;·&nbsp; <a href="#english">English</a>
</p>

## Русский

**tros** — сетевой клиент для Windows x64. Вы выбираете, какой трафик направлять через свой сервер, а какой отправлять напрямую. Правила можно задавать для приложений, доменов и диапазонов IP-адресов.

Например, браузер может работать через туннель, а Проводник — обращаться к сетевому диску напрямую.

> [!IMPORTANT]
> **v0.3.0-beta — ранняя бета-версия.** Сейчас мы проводим аудит безопасности кода.
> Для знакомства с клиентом рекомендуем использовать тестовый профиль. Перед публикацией логов удалите из них ключи и ссылки на подписки.

### Что изменилось в v0.3.0-beta

- **Прямой Xray TUN.** Для одного сервера VLESS + REALITY по TCP с IPv4-адресом Xray теперь может принимать трафик Windows без промежуточного sing-box. Выберите **Настройки → Движок и ядра → Xray TUN**. По умолчанию остаётся **Совместимый** режим.
- **Три режима маршрутизации.** Выбирайте «По правилам», «Весь трафик» или «Строгая приватность». В строгом режиме tros отключает прямые исключения и доступ к локальной сети, использует удалённый DNS и проверяет защиту Windows до подключения. Автоматический переход на другое ядро отключён.
- **Диагностика сети.** Откройте **Логи → Диагностика сети**, чтобы увидеть активное ядро, режим и причину выбора. Запустите замер на 5, 15 или 30 минут. Сравните задержку, джиттер и редкие всплески по p95 и p99. Отчёт остаётся в памяти приложения.
- **Статистика Xray.** В прямом TUN скорость, график, объём трафика и счётчики в трее получают данные через локальный gRPC. Просмотр и закрытие отдельных соединений по-прежнему требуют Clash API.
- **Служба Windows 1.6.2.** Клиент проверяет, какому сеансу принадлежат процессы, фильтры и измерения. Ответ от предыдущего запуска больше не должен останавливать новый сеанс. Служба также передаёт показатели загрузки процессора, памяти и повторных передач TCP.

> [!WARNING]
> Включение строгой приватности сразу активирует Kill Switch. Интернет остаётся заблокированным и после отключения туннеля, пока служба работает. Чтобы вернуть обычный доступ, выйдите из строгого режима и отдельно выключите Kill Switch.

### Как читать отчёт о подключении

Откройте **Настройки → Kill switch → Проверить утечки**. Ручная проверка обращается к внешним сервисам IP и DNS. Они видят адрес, с которого пришёл запрос. В зависимости от доступности tros использует ipwho.is, ip.sb, ipify.org, bash.ws и ipleak.net.

- **Системные маршруты.** В режиме TUN на результат влияют правила Windows и исключения для прямого доступа. По одному внешнему IP нельзя подтвердить маршрут каждого приложения.
- **Локальный прокси.** Проверка показывает, какой адрес виден через этот прокси. Другие программы могут использовать свои сетевые настройки.
- **IPv6 и DNS.** Если сервис не ответил, повторите проверку позже. Разные страны у DNS-сервера и внешнего IP сами по себе не доказывают утечку.

### Первый запуск

1. Если открылась **Настройка подключения**, выберите **Автоматическая настройка**. Клиент проверит, что нужно выбранному профилю. Если профилей ещё нет, он предложит службу Windows, sing-box и Xray-core. Для установки или запуска службы подтвердите запрос Windows. Если выбрали «Нет», нажмите **Повторить**.
2. Для своего набора выберите **Ручная настройка**. Нужен хотя бы один совместимый движок. Для TUN, Kill Switch и AmneziaWG требуется служба. В совместимом режиме Xray TUN также нужен sing-box. AmneziaWG устанавливается отдельно. Вернитесь в tros и нажмите **Проверить ещё раз**.
3. На вкладке **Профили** импортируйте конфигурацию своего сервера или добавьте ссылку на подписку.
4. На вкладке **Главная** выберите сервер и нажмите **Подключить**.

**Mihomo** нужен, например, для профиля Clash YAML. Если он не скачивается, можно подключиться через другой совместимый профиль и установить Mihomo позже в разделе **Настройки → Движок и ядра**. Если для Mihomo в режиме TUN не хватает только `wintun.dll`, повторная попытка скачает только эту библиотеку.

Кнопка **Папка ядер** открывает каталог обнаруженных ядер. Служба Windows устанавливает их в `%ProgramData%\tros\cores`. Под каждым установленным ядром указан путь к его файлу. Нажмите на путь, чтобы открыть соответствующую папку.

После **Продолжить без настройки** можно импортировать и выбирать профили. Если для подключения не хватает компонентов, нажмите **Завершить настройку** на главной или на сам узел. Когда нужные компоненты установлены, подключение доступно без перезапуска.

### Прямой Xray TUN

В Windows x64 можно передать TUN самому Xray без промежуточного SOCKS5. По умолчанию сохраняется **Совместимый** режим. Выбор в **Настройки → Движок и ядра → Xray TUN** действует со следующего подключения.

Для прямого режима нужны Xray 26.12.22+, Wintun x64 0.14.1 и служба tros 1.6.1+. Выберите один профиль VLESS + REALITY по TCP с IPv4-адресом сервера. Поддерживаются IPv4 и двойной стек, строгая маршрутизация и MTU 1280–9000. Для цепочек, групп автовыбора, наборов .srs и дополнительных входящих портов доступен совместимый режим. В режиме **Авто** клиент объясняет, почему потребуется связка sing-box → Xray.

#### Настройки → Маршрутизация

| Режим | Как идёт трафик |
| --- | --- |
| По правилам | Сначала проверяются DNS и блокировка QUIC, затем приложения, сайты и IP/CIDR, затем правила в заданном порядке. В режиме включения только выбранных адресатов остальные идут напрямую. |
| Весь трафик | Интернет через выбранный сервер. Региональные исключения, прямые маршруты Microsoft и раздельное туннелирование приостановлены. Блокировки и настройка LAN сохраняются. |
| Строгая приватность | Прямой Xray TUN и обязательный Kill Switch. Прямые исключения и LAN отключены. Клиент не переключается на другое ядро при ошибке. |

Прямой TUN отправляет запросы DNS внутри туннеля на IPv4-адрес резолвера по TCP, UDP 53 или HTTPS. Для FakeDNS требуется распознавание трафика. Не включайте одновременное разрешение IP перед маршрутизацией. Служба сбрасывает кэш Windows при запуске и остановке нативного туннеля. Параметры DNS физических адаптеров клиент не переписывает.

В строгом режиме используется удалённый DNS. Служба разрешает Xray внешний TCP-сеанс только с адресом и портом выбранного сервера. Перед подключением проверяются фильтры Windows, маршруты, DNS и TLS. Адрес проверки берётся из настроенного HTTPS URL или используется `www.gstatic.com`. В строгом режиме клиент повторяет проверку каждые 30 секунд и останавливает сеанс после двух неудач подряд. Недоступность проверочного узла тоже может привести к остановке.

Для режима **Весь трафик** включите TUN. Если в старых настройках остался системный или локальный прокси, клиент попросит выбрать TUN перед запуском. В [правилах процессов Xray](https://xtls.github.io/en/config/routing.html) важен регистр. Если имя приложения было сохранено в нижнем регистре и правило не срабатывает, выберите исполняемый файл заново. Для установки обновления из клиента сначала отключите туннель и выйдите из строгого режима.

**Чтобы вернуть обычный доступ в интернет**, выйдите из строгого режима в разделе «Маршрутизация», затем отдельно выключите Kill Switch. В строгом режиме блокировка сохраняется при закрытии приложения и сбое Xray, пока работает служба. При завершении самой службы [Windows снимает динамические фильтры](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0). Защита в этот промежуток не гарантируется. Сетевой режим не скрывает данные аккаунта, cookies или геолокацию, которой браузер делится с сайтом.

#### Логи → Диагностика сети

Вкладка показывает запущенное ядро и причину его выбора. В прямом TUN tros читает накопительные счётчики Xray по локальному gRPC. Скорость, график и итоговые байты доступны без промежуточного процесса. В трее наведите курсор на значок. Просмотр и закрытие отдельных соединений доступны только при наличии Clash API.

Запустите замер на **5, 15 или 30 минут**. Раз в две секунды клиент проверяет DNS и установку TLS-соединения с указанным узлом. В режиме «По правилам» на маршрут влияют ваши исключения. На результат влияют и сам узел, и резолвер. Джиттер здесь означает среднюю абсолютную разницу между соседними успешными замерами без пропусков. Для p95 нужно 20 ответов, для p99 нужно 100. Ошибки учитываются отдельно.

Служба **1.6.2** добавляет CPU и память процессов ядер, загрузку ПК и повторы TCP по всей системе. При наличии данных отображаются RTT активных TCP-соединений ядра с IPv4-сервером и пинг локального шлюза. Проверка шлюза отключается при запрете LAN или включённом Kill Switch. Прочерк означает отсутствие данных.

UDP Echo включается отдельно для собственного публичного IPv4-адреса и порта 1024–65535 при полном туннелировании. Сервер должен вернуть те же 24 случайных байта за 1,5 секунды. Доля пропущенных ответов описывает только эту пробу. Игра или голосовой чат могут вести себя иначе.

**Как сравнить режимы Xray**

1. Выберите один профиль вручную, режим «Весь трафик» и «Совместимый». Подключитесь с нуля и запустите замер. Сценарий служит меткой. Загрузку, голосовой звонок или игру запустите отдельно.
2. Завершите первый замер, отключитесь и переключите только Xray TUN на прямой режим. Сохраните тот же профиль, версию Xray, DNS, MTU, сеть и нагрузку. Повторите замер той же длительности с той же меткой и настройкой UDP Echo.
3. После двух сопоставимых полных сеансов появится таблица. Повторите отдельно для простоя, одной и той же загрузки, голосового чата и игры со стримом. Пиковая скорость отражает наблюдаемый трафик. Внешние условия клиент проверить не может.

Смена подключения и долгая пауза прерывают замер. Без нажатия кнопки сбор диагностики не ведётся. Отчёты остаются в памяти до очистки или закрытия процесса. Кнопка копирования помещает обезличенную сводку и ряд измерений в буфер обмена без адресов и имён профилей.

### Обновления

В разделе **О программе → Проверить обновления** можно найти новый выпуск. По умолчанию клиент проверяет GitHub Releases примерно раз в 12 часов. Фоновую проверку можно отключить в **Настройки → Общие**. Профили, ключи и адреса серверов в запрос не входят.

| Как обновиться | Что сделать |
| --- | --- |
| Из клиента | Нажмите **Обновить**. После загрузки tros проверит версию, SHA-256 и подпись Ed25519. Подтвердите установку в клиенте и в Windows. |
| Через `*-setup.exe` | Завершите работу tros через значок в трее и запустите установщик обычным двойным щелчком. Он обновит клиент в прежней папке. Удалять текущую версию не нужно. |
| Из портативного ZIP | Завершите работу tros, распакуйте весь архив в новую папку и обновите свой ярлык. Портативные копии остаются отдельными. |

**При переходе с v0.2.0-beta** старый клиент ещё может попросить отключиться удержанием кнопки на главной. После перезапуска tros учтёт настройку автоподключения. Если вы отключились вручную и автоподключение выключено, подключитесь снова на главной.

> [!WARNING]
> Во время замены файлов служба останавливается, Kill Switch приостанавливается и трафик может идти напрямую. Приостановите чувствительные передачи до восстановления соединения. После обновления из клиента tros попытается восстановить активный сеанс. Проверьте статус на главной.

<details>
<summary><strong>Подпись релизов в GitHub Actions</strong></summary>

Один раз запустите `node .\tool\generate_update_key.cjs` на доверенном компьютере с Node.js 22 или новее. В настройках репозитория откройте **Settings → Secrets and variables → Actions**.

- В **Variables** создайте `TROS_UPDATE_PUBLIC_KEY` со значением после знака `=` в выводе команды. Включите завершающие символы `=` самого ключа.
- В **Secrets** создайте `TROS_UPDATE_PRIVATE_KEY` из содержимого `$HOME\tros-update-private.pk8.b64`. Сохраните резервную копию в защищённом офлайн-хранилище. Не добавляйте ключ в Git.

Используйте ту же пару при следующих выпусках. [Сценарий выпуска](.github/workflows/release.yml) встраивает открытый ключ в клиент и подписывает тег, имя EXE и SHA-256 установщика. Самостоятельная сборка без открытого ключа не запустит загруженный установщик.

Перед публикацией GitHub Actions проверяет два пути обновления с `v0.2.2-beta` на отдельных виртуальных машинах Windows. В первом запускается обычный установщик, во втором сценарий имитирует сигнал завершения от старого клиента. Используется опубликованный установщик с фиксированным SHA-256. Для этой проверки он должен оставаться доступным в GitHub Releases. Проверка не подключается к серверам пользователя.

</details>

### Как устроен клиент

| Компонент | Задачи |
| --- | --- |
| [Интерфейс](lib/presentation) · Flutter и Dart | Управление профилями, настройка маршрутов и диагностика. Состоянием приложения управляет Riverpod. |
| [Оркестратор](lib/engine) · Dart | Выбирает совместимое ядро, готовит конфигурацию и управляет подключением. Поддерживает sing-box, Xray-core, Mihomo и AmneziaWG. |
| [tros-service](native/windows_service) · Go | Служба Windows выполняет операции с повышенными правами, в том числе настраивает TUN и применяет правила Kill Switch через Windows Filtering Platform. |

<details>
<summary><strong>Сборка из чистой копии репозитория</strong></summary>

#### 1. Подготовьте окружение

Ориентир для Windows x64 — Flutter 3.50.3, Dart 3.14.3 и Go 1.26.4. Требования к версиям Flutter и Dart указаны в [pubspec.lock](pubspec.lock).

- Установите Git, PowerShell, Go и Flutter.
- В установщике Visual Studio выберите «Разработка классических приложений на C++», CMake и Windows SDK.
- Включите режим разработчика Windows, чтобы Flutter мог создавать символические ссылки для плагинов.

Откройте PowerShell в корне репозитория. При первой сборке понадобится доступ к сети для загрузки зависимостей.

```powershell
go version
flutter doctor -v
```

Проверьте разделы Windows и Visual Studio в выводе Flutter. Для сборки под Windows можно пропустить предупреждения об Android SDK.

#### 2. Соберите службу Windows

```powershell
New-Item -ItemType Directory -Force -Path .\native\cores | Out-Null
go -C native/windows_service build -trimpath -o ../cores/tros-service.exe .
if ($LASTEXITCODE -ne 0) { throw "Ошибка сборки tros-service" }
```

Go записывает службу в `native/cores/tros-service.exe`. **Соберите её до запуска сборки Flutter.** [CMake](windows/CMakeLists.txt) добавляет службу в комплект Release, только если файл уже существует.

#### 3. Соберите клиент

```powershell
flutter pub get --enforce-lockfile
if ($LASTEXITCODE -ne 0) { throw "Не удалось получить зависимости" }
flutter build windows --release
if ($LASTEXITCODE -ne 0) { throw "Ошибка сборки клиента" }
```

#### 4. Проверьте комплект и запустите клиент

```powershell
$release = '.\build\windows\x64\runner\Release'
foreach ($file in 'tros.exe', 'flutter_windows.dll', 'data\app.so', 'cores\tros-service.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $release $file) -PathType Leaf)) {
        throw "В комплекте Release отсутствует $file"
    }
}
Start-Process -FilePath (Join-Path $release 'tros.exe') -WorkingDirectory $release
```

Для переноса на другой компьютер скопируйте **всю папку Release** вместе с DLL, `data/` и `cores/`. Для постоянного ярлыка сохраните копию комплекта за пределами `build/` и укажите путь к `tros.exe` в этой копии.

</details>

<details>
<summary><strong>Проверки для разработчиков</strong></summary>

```powershell
flutter analyze
flutter test test/windows_setup_test.dart test/app_update_test.dart test/network_diagnostics_test.dart test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart test/xray_native_tun_test.dart test/stability_test.dart
go -C native/windows_service vet ./...
go -C native/windows_service test ./...
```

Для проверки конфигураций и gRPC укажите пути к Xray 26.12.22 и 26.11.9 в переменных окружения `TROS_TEST_XRAY_EXE` и `TROS_TEST_XRAY_LEGACY`.

[Интеграционные тесты](test/live_multicore_integration_test.dart) запускайте отдельно на Windows без повышения прав. В `TROS_TEST_CORES_DIR` укажите каталог с копиями ядер и файлами GeoIP/GeoSite, в `TROS_TEST_RULESETS_DIR` — каталог с файлами `.srs`. Для проверки IPC нужна собранная служба в `native/cores/`. Она запускается отдельным процессом с временным каталогом данных. Для проверки реестра используется отдельный временный файл без записи в HKCU.

</details>

### Лицензия

Исходный код tros распространяется по [лицензии MIT](LICENSE). Лицензии сторонних шрифтов и иконок находятся в [assets/licenses](assets/licenses). Для каждого стороннего ядра действует лицензия его проекта.

---

## English

**tros** is a network client for Windows x64. You choose which traffic goes through your server and which connects directly. Routing rules can match applications, domains, and IP address ranges.

For example, you can route your browser through a tunnel while File Explorer connects directly to a network drive.

> [!IMPORTANT]
> **v0.3.0-beta is an early beta.** We're currently auditing the code for security issues.
> We recommend using a test profile while you explore the client. Remove keys and subscription links before sharing logs.

### What's new in v0.3.0-beta

- **Native Xray TUN.** Xray can now handle Windows traffic without a sing-box bridge for a single VLESS + REALITY TCP server with an IPv4 address. Choose **Settings → Engine & cores → Xray TUN**. **Compatible** remains the default.
- **Three routing modes.** Choose Rules, All traffic or Strict privacy. Strict privacy suspends direct exceptions and LAN access, uses remote DNS and checks Windows protection before connecting. It disables automatic fallback to another core.
- **Network diagnostics.** Open **Logs → Network diagnostics** to see the active core, mode and reason for selection. Run a 5, 15 or 30 minute session to compare latency, jitter and spikes at p95 and p99. Reports stay in memory.
- **Xray traffic statistics.** Native TUN uses local gRPC counters for current speeds, graphs, totals and the tray tooltip. Listing and closing individual connections still requires the Clash API.
- **Windows service 1.6.2.** The client tracks which session owns the processes, filters and measurements. A delayed response from an earlier run can no longer stop a new session. The service also provides CPU, memory and TCP retransmission metrics.

> [!WARNING]
> Strict privacy turns on Kill Switch immediately. Internet access stays blocked after disconnecting while the service is running. To restore normal access, leave Strict privacy and then turn off Kill Switch.

### Reading a connection report

Open **Settings → Kill switch → Check for leaks**. A manual check contacts external IP and DNS services. They can see the source address of each request. Depending on availability, tros uses ipwho.is, ip.sb, ipify.org, bash.ws and ipleak.net.

- **System routing.** In TUN mode, Windows routes and direct access rules affect the result. A single external IP cannot confirm the route of every application.
- **Local proxy.** This check shows the address visible through the proxy. Other apps may use their own network settings.
- **IPv6 and DNS.** If a service times out, try again later. A difference between the countries of the DNS server and the external IP alone does not establish a leak.

### First launch

1. If **Connection setup** appears, choose **Automatic setup**. The client checks what your selected profile needs. With no profiles yet, setup offers the Windows service, sing-box and Xray-core. Approve the Windows prompt to install or start the service. If you choose No, click **Retry**.
2. For a smaller set, choose **Manual setup**. You need at least one compatible core. TUN, Kill Switch and AmneziaWG require the service. Compatible Xray TUN mode also needs sing-box. Install AmneziaWG separately, then return to tros and click **Check again**.
3. In **Profiles**, import your server configuration or add a subscription link.
4. On the **Home** tab, select a server and click **Connect**.

Some profiles, including Clash YAML, require **Mihomo**. If the download fails, you can connect with another compatible profile and install Mihomo later in **Settings → Engine & cores**. If Mihomo in TUN mode only lacks `wintun.dll`, retrying downloads just that library.

**Cores folder** opens the directory of the detected cores. The Windows service installs them in `%ProgramData%\tros\cores`. Click the path shown under each installed core to open its own directory.

**Continue without setup** lets you import and select profiles. If components are missing, click **Finish setup** on Home or click the knot. Once the required components are installed, you can connect without restarting.

### Native Xray TUN

On Windows x64, Xray can handle TUN directly without a SOCKS5 bridge. **Compatible** remains the default. Changes in **Settings → Engine & cores → Xray TUN** take effect on the next connection.

Native mode requires Xray 26.12.22+, Wintun x64 0.14.1 and tros service 1.6.1+. Select one VLESS + REALITY TCP profile with an IPv4 server address. IPv4 and dual stack are supported with strict routing and MTU 1280–9000. Use Compatible for chains, auto-select groups, .srs rule sets and extra listeners. **Auto** explains when it needs the sing-box → Xray bridge.

#### Settings → Routing

| Mode | Traffic policy |
| --- | --- |
| Rules | DNS and QUIC handling come first, followed by app rules, sites and IP/CIDR, then the ordered rule list. Include mode sends unmatched traffic directly. |
| All traffic | Internet traffic uses the selected server. Regional, Microsoft and split exceptions are suspended. Blocking and LAN settings remain in effect. |
| Strict privacy | Requires native Xray TUN and Kill Switch. No LAN, direct exceptions or automatic engine fallback. |

Native TUN sends DNS through the tunnel to an IPv4 resolver over TCP, UDP port 53 or HTTPS. FakeDNS requires sniffing and cannot be combined with resolving IPs before routing. The service flushes the Windows DNS cache when starting or stopping native TUN. It leaves physical adapter DNS settings untouched.

Strict privacy uses remote DNS. The service restricts Xray's external TCP connections to the selected server IP and port. The client checks Windows filters, routes, DNS and TLS before reporting a connection. The TLS probe uses your configured HTTPS test host or `www.gstatic.com`. Strict mode repeats the probe every 30 seconds. Two consecutive failures stop the session, including failures caused by an unavailable probe host.

**All traffic** requires TUN. If older preferences specify a system or local proxy, select TUN before connecting. [Xray process rules](https://xtls.github.io/en/config/routing.html) are case-sensitive. If an old lowercase entry does not match, select the executable again. To install an in-app update, disconnect and leave Strict privacy first.

**To restore ordinary connectivity**, leave Strict privacy in Routing, then turn off Kill Switch separately. Strict mode keeps the block on after closing the app or losing Xray while the Windows service runs. [Windows removes dynamic filters](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0) when the service exits. Protection is not guaranteed during that gap. Sites can still use account data, cookies and browser location permissions.

#### Logs → Network diagnostics

The tab shows the running engine and why it was chosen. Native TUN reads cumulative Xray counters over local gRPC for the speed graph, session totals and tray tooltip. Listing and closing individual connections requires a Clash API backend.

Start a **5, 15 or 30 minute** session. Every two seconds tros measures DNS resolution and a TLS handshake to the configured probe host. Routing exceptions apply in Rules mode. The resolver and test host also affect the result. Jitter is the average absolute change between adjacent successful checks without gaps. The p95 and p99 metrics require 20 and 100 replies respectively. Failed checks are counted separately.

Windows service **1.6.2** adds engine CPU and memory, PC load and system-wide TCP retransmissions. When available, the client displays IPv4 TCP RTT from active engine connections to the server and local gateway ping. LAN restrictions and Kill Switch disable the gateway check. A dash means no data.

Optional UDP Echo requires full tunneling and your own responder on a public IPv4 address and port 1024–65535. It must echo 24 random bytes within 1.5 seconds. The missing reply rate only describes this probe. Game and voice traffic may behave differently.

**Compare Xray modes**

1. Manually select one profile, **All traffic** and **Compatible**. Connect from a disconnected state and start a test. Workloads are labels. Start any download, call or game separately.
2. Finish the first session, disconnect and switch only Xray TUN to native. Keep the profile, Xray version, DNS, MTU, network and workload unchanged. Repeat with the same duration, label and UDP Echo setting.
3. Two matching full sessions produce a comparison table. Run separate pairs for idle, a repeatable download, voice and gaming with streaming. Peak throughput reflects observed traffic. External conditions cannot be verified automatically.

A connection change or long pause ends a session. The diagnostic sampler runs only on request. Results stay in memory until cleared or the process exits. Copy exports the summary and relative time series to the clipboard without addresses or profile names.

### Updates

Use **About → Check for updates** to check manually. By default, tros checks GitHub Releases about every 12 hours. Turn this off in **Settings → General**. The request excludes profiles, keys and server addresses.

| Update method | Steps |
| --- | --- |
| In the app | Click **Update**. After downloading, tros verifies the version, SHA-256 and Ed25519 signature. Confirm installation in the app and approve the Windows prompt. |
| With `*-setup.exe` | Quit tros from the system tray and double-click the installer. It updates the client in its existing folder. You can leave the current version installed. |
| Portable ZIP | Quit tros, extract the full archive into a new folder and update your shortcut. Portable copies remain separate. |

**When upgrading from v0.2.0-beta**, the old client may still ask you to hold the disconnect button on Home. After restarting, tros respects your auto-connect setting. If you disconnected manually and auto-connect is off, reconnect from Home.

> [!WARNING]
> While Setup replaces files, the service stops and Kill Switch pauses. Traffic may go directly. Pause sensitive transfers until the connection is restored. After an in-app update, tros will try to restore an active session. Check the status on Home.

<details>
<summary><strong>Release signing in GitHub Actions</strong></summary>

Run `node .\tool\generate_update_key.cjs` once on a trusted machine with Node.js 22 or later. Open **Settings → Secrets and variables → Actions** in the repository.

- Under **Variables**, set `TROS_UPDATE_PUBLIC_KEY` to the printed value after the first `=`, including any trailing Base64 padding.
- Under **Secrets**, set `TROS_UPDATE_PRIVATE_KEY` to the contents of `$HOME\tros-update-private.pk8.b64`. Keep a protected offline backup and never commit this file.

Reuse this pair across releases. The [release workflow](.github/workflows/release.yml) embeds the public key in the client and signs the tag, installer filename and SHA-256. A custom build without the public key cannot launch a downloaded installer through the updater.

Before publishing, GitHub Actions checks two upgrade paths from `v0.2.2-beta` on separate Windows runners. One runs the standalone installer. The other simulates the old client's shutdown acknowledgement. Both use the published installer with a pinned SHA-256, so keep that asset available on GitHub Releases. Neither check connects to a user's server.

</details>

### How it works

| Component | Role |
| --- | --- |
| [Interface](lib/presentation) · Flutter and Dart | Lets you manage profiles, configure routes, and run diagnostics. Riverpod manages application state. |
| [Orchestrator](lib/engine) · Dart | Selects a compatible core, prepares its configuration, and manages the connection. Supports sing-box, Xray-core, Mihomo, and AmneziaWG. |
| [tros-service](native/windows_service) · Go | Runs privileged operations as a Windows service, including TUN setup and enforcement of Kill Switch rules through Windows Filtering Platform. |

<details>
<summary><strong>Build from a fresh clone</strong></summary>

#### 1. Set up your environment

The reference environment for Windows x64 uses Flutter 3.50.3, Dart 3.14.3, and Go 1.26.4. See [pubspec.lock](pubspec.lock) for the Flutter and Dart SDK requirements.

- Install Git, PowerShell, Go, and Flutter.
- In Visual Studio Installer, select **Desktop development with C++**, CMake, and the Windows SDK.
- Enable Windows Developer Mode so Flutter can create symbolic links for plugins.

Open PowerShell at the repository root. The first build needs network access to download dependencies.

```powershell
go version
flutter doctor -v
```

Check the Windows and Visual Studio sections of the Flutter output. You can ignore Android SDK warnings when building for Windows.

#### 2. Build the Windows service

```powershell
New-Item -ItemType Directory -Force -Path .\native\cores | Out-Null
go -C native/windows_service build -trimpath -o ../cores/tros-service.exe .
if ($LASTEXITCODE -ne 0) { throw "Could not build tros-service" }
```

Go writes the service to `native/cores/tros-service.exe`. **Build it before starting the Flutter build.** [CMake](windows/CMakeLists.txt) includes the service in the release bundle only if the file already exists.

#### 3. Build the client

```powershell
flutter pub get --enforce-lockfile
if ($LASTEXITCODE -ne 0) { throw "Could not fetch dependencies" }
flutter build windows --release
if ($LASTEXITCODE -ne 0) { throw "Could not build the client" }
```

#### 4. Check the bundle and launch the client

```powershell
$release = '.\build\windows\x64\runner\Release'
foreach ($file in 'tros.exe', 'flutter_windows.dll', 'data\app.so', 'cores\tros-service.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $release $file) -PathType Leaf)) {
        throw "$file is missing from the release bundle"
    }
}
Start-Process -FilePath (Join-Path $release 'tros.exe') -WorkingDirectory $release
```

To move the client to another computer, copy the **entire Release folder**, including the DLLs, `data/`, and `cores/`. For a permanent shortcut, keep a copy of the bundle outside `build/` and point the shortcut to `tros.exe` in that copy.

</details>

<details>
<summary><strong>Developer checks</strong></summary>

```powershell
flutter analyze
flutter test test/windows_setup_test.dart test/app_update_test.dart test/network_diagnostics_test.dart test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart test/xray_native_tun_test.dart test/stability_test.dart
go -C native/windows_service vet ./...
go -C native/windows_service test ./...
```

For configuration and gRPC checks, set `TROS_TEST_XRAY_EXE` and `TROS_TEST_XRAY_LEGACY` to the Xray 26.12.22 and 26.11.9 executables respectively.

Run the [integration tests](test/live_multicore_integration_test.dart) separately in a non-elevated Windows session. Point `TROS_TEST_CORES_DIR` at copies of the cores and GeoIP/GeoSite files and `TROS_TEST_RULESETS_DIR` at the `.srs` files. The IPC test runs the service binary from `native/cores/` as a separate process with a temporary data directory. The registry test uses a private temporary hive without writing to HKCU.

</details>

### License

The tros source code is available under the [MIT License](LICENSE). See [assets/licenses](assets/licenses) for third-party font and icon licenses. Each third-party core is subject to its own project's license.
