<h1 align="center"><img src="assets/brand/mark.svg" width="32" height="32" alt=""> tros</h1>

<p align="center">
  <strong>Windows x64</strong> · <code>v0.2.2-beta</code> · <a href="https://tros.run/">tros.run</a> · <a href="LICENSE">MIT</a>
</p>

<p align="center">
  <a href="#русский">Русский</a> &nbsp;·&nbsp; <a href="#english">English</a>
</p>

## Русский

**tros** — сетевой клиент для Windows x64. Вы выбираете, какой трафик направлять через свой сервер, а какой отправлять напрямую. Правила можно задавать для приложений, доменов и диапазонов IP-адресов.

Например, браузер может работать через туннель, а Проводник — обращаться к сетевому диску напрямую.

> [!IMPORTANT]
> **v0.2.2-beta — ранняя бета-версия.** Сейчас мы проводим аудит безопасности кода.
> Для знакомства с клиентом рекомендуем использовать тестовый профиль. Перед публикацией логов удалите из них ключи и ссылки на подписки.

### Что изменилось в v0.2.2-beta

- **Подключение без лишних ядер.** Автоматическая настройка сначала устанавливает компоненты выбранного профиля. Если для подключения уже всё есть, недоступный Mihomo больше не блокирует другие профили. Нажмите **Продолжить с установленными ядрами**.
- **Загрузка и повторная попытка.** Загрузку ядра можно отменить. Если сервер перестал отвечать, tros ограничивает время ожидания и предлагает повторить попытку. Если для Mihomo в режиме TUN не хватает только `wintun.dll`, tros скачивает эту библиотеку отдельно. В комплект входит служба Windows `tros-service` 1.5.1.
- **Папка ядер.** Кнопка открывает каталог обнаруженных ядер. Путь под названием каждого установленного ядра ведёт в его папку.
- **Проверка утечек.** В отчёте видны внешние адреса IPv4 и IPv6, все обнаруженные DNS-серверы, настройки прямых маршрутов и состояние Kill Switch. При тайм-ауте IPv6 остаётся непроверенным. Клиент указывает, использовала ли проверка системную маршрутизацию или локальный прокси.
- **Результаты текущего подключения.** При смене профиля или переподключении tros сбрасывает предыдущий внешний IP и результаты проверки. При закрытии отчёта запросы к сервисам диагностики прекращаются.
- **Фоновая работа.** Клиент запрашивает подробный список соединений только при просмотре логов или списка подключений. Счётчики трафика продолжают работать в трее.

### Как читать отчёт о подключении

Откройте **Настройки → Kill switch → Проверить утечки**. Ручная проверка обращается к внешним сервисам IP и DNS. Они видят адрес, с которого пришёл запрос. В зависимости от доступности tros использует ipwho.is, ip.sb, ipify.org, bash.ws и ipleak.net.

- **Системные маршруты.** В режиме TUN на результат влияют правила Windows и исключения для прямого доступа. По одному внешнему IP нельзя подтвердить маршрут каждого приложения.
- **Локальный прокси.** Проверка показывает, какой адрес виден через этот прокси. Другие программы могут использовать свои сетевые настройки.
- **IPv6 и DNS.** Если сервис не ответил, повторите проверку позже. Разные страны у DNS-сервера и внешнего IP сами по себе не доказывают утечку.

### Первый запуск

1. Если открылась **Настройка подключения**, выберите **Автоматическая настройка**. Клиент проверит, что нужно выбранному профилю. Если профилей ещё нет, он предложит службу Windows, sing-box и Xray-core. Для установки или запуска службы подтвердите запрос Windows. Если выбрали «Нет», нажмите **Повторить**.
2. Для своего набора выберите **Ручная настройка**. Нужен хотя бы один совместимый движок. Для TUN, Kill Switch и AmneziaWG требуется служба, а для Xray в режиме TUN также нужен sing-box. AmneziaWG устанавливается отдельно. Вернитесь в tros и нажмите **Проверить ещё раз**.
3. На вкладке **Профили** импортируйте конфигурацию своего сервера или добавьте ссылку на подписку.
4. На вкладке **Главная** выберите сервер и нажмите **Подключить**.

**Mihomo** нужен, например, для профиля Clash YAML. Если он не скачивается, можно подключиться через другой совместимый профиль и установить Mihomo позже в разделе **Настройки → Движок и ядра**. Если для Mihomo в режиме TUN не хватает только `wintun.dll`, повторная попытка скачает только эту библиотеку.

Кнопка **Папка ядер** открывает каталог обнаруженных ядер. Служба Windows устанавливает их в `%ProgramData%\tros\cores`. Под каждым установленным ядром указан путь к его файлу. Нажмите на путь, чтобы открыть соответствующую папку.

После **Продолжить без настройки** можно импортировать и выбирать профили. Если для подключения не хватает компонентов, нажмите **Завершить настройку** на главной или на сам узел. Когда нужные компоненты установлены, подключение доступно без перезапуска.

### Обновления

В разделе **О программе → Проверить обновления** можно найти новый выпуск. По умолчанию клиент проверяет GitHub Releases примерно раз в 12 часов. Фоновую проверку можно отключить в **Настройки → Общие**. Профили, ключи и адреса серверов в запрос не входят.

| Как обновиться | Что сделать |
| --- | --- |
| Из клиента | Нажмите **Обновить**. После загрузки tros проверит версию, SHA-256 и подпись Ed25519. Подтвердите установку в клиенте и в Windows. |
| Через `*-setup.exe` | Завершите работу tros через значок в трее и запустите установщик обычным двойным щелчком. Он обновит клиент в прежней папке. Удалять текущую версию не нужно. |
| Из портативного ZIP | Завершите работу tros, распакуйте весь архив в новую папку и обновите свой ярлык. Портативные копии остаются отдельными. |

**При переходе с v0.2.0-beta** старый клиент ещё может попросить отключиться удержанием кнопки на главной. После перезапуска v0.2.2-beta учтёт настройку автоподключения. Если вы отключились вручную и автоподключение выключено, подключитесь снова на главной.

> [!WARNING]
> Во время замены файлов служба останавливается, Kill Switch приостанавливается и трафик может идти напрямую. Приостановите чувствительные передачи до восстановления соединения. После обновления из клиента tros попытается восстановить активный сеанс. Проверьте статус на главной.

<details>
<summary><strong>Подпись релизов в GitHub Actions</strong></summary>

Один раз запустите `node .\tool\generate_update_key.cjs` на доверенном компьютере с Node.js 22 или новее. В настройках репозитория откройте **Settings → Secrets and variables → Actions**.

- В **Variables** создайте `TROS_UPDATE_PUBLIC_KEY` со значением после знака `=` в выводе команды. Включите завершающие символы `=` самого ключа.
- В **Secrets** создайте `TROS_UPDATE_PRIVATE_KEY` из содержимого `$HOME\tros-update-private.pk8.b64`. Сохраните резервную копию в защищённом офлайн-хранилище. Не добавляйте ключ в Git.

Используйте ту же пару при следующих выпусках. [Сценарий выпуска](.github/workflows/release.yml) встраивает открытый ключ в клиент и подписывает тег, имя EXE и SHA-256 установщика. Самостоятельная сборка без открытого ключа не запустит загруженный установщик.

Перед публикацией GitHub Actions проверяет два пути обновления с `v0.2.1-beta` на отдельных виртуальных машинах Windows. В первом запускается обычный установщик, во втором сценарий имитирует сигнал завершения от старого клиента. Используется опубликованный установщик с фиксированным SHA-256. Для этой проверки он должен оставаться доступным в GitHub Releases. Проверка не подключается к серверам пользователя.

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
flutter test test/windows_setup_test.dart test/app_update_test.dart test/network_diagnostics_test.dart test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart
go -C native/windows_service test ./...
```

[Интеграционные тесты](test/live_multicore_integration_test.dart) запускайте отдельно в тестовой среде. Они могут запускать реальные процессы, обращаться к сети и изменять тестовые записи реестра Windows. Если нужные ядра не установлены, часть сценариев пропускается.

</details>

### Лицензия

Исходный код tros распространяется по [лицензии MIT](LICENSE). Лицензии сторонних шрифтов и иконок находятся в [assets/licenses](assets/licenses). Для каждого стороннего ядра действует лицензия его проекта.

---

## English

**tros** is a network client for Windows x64. You choose which traffic goes through your server and which connects directly. Routing rules can match applications, domains, and IP address ranges.

For example, you can route your browser through a tunnel while File Explorer connects directly to a network drive.

> [!IMPORTANT]
> **v0.2.2-beta is an early beta.** We're currently auditing the code for security issues.
> We recommend using a test profile while you explore the client. Remove keys and subscription links before sharing logs.

### What's new in v0.2.2-beta

- **Connect with the cores you have.** Automatic setup installs the components your selected profile needs first. If those components are ready, a failed Mihomo download no longer blocks other profiles. Choose **Continue with installed cores**.
- **Cancel and retry downloads.** You can cancel a core download. If the server stops responding, tros times out and offers a retry. If Mihomo in TUN mode only needs `wintun.dll`, retrying downloads just that library. This release includes Windows service `tros-service` 1.5.1.
- **Cores folder.** The button opens the folder where tros found the cores. Click the path under an installed core to open its own folder.
- **Leak checks.** The report shows external IPv4 and IPv6 addresses, all DNS servers the check detected, direct routing settings and Kill Switch status. An IPv6 timeout leaves the result unconfirmed. The report tells you whether the check used system routing or the local proxy.
- **Results for the current connection.** Switching profiles or reconnecting clears the previous external IP and report. Closing the report cancels pending requests to diagnostic services.
- **Background activity.** The app requests the full list of connections only while you view logs or inspect connections. Traffic counters keep running in the system tray.

### Reading a connection report

Open **Settings → Kill switch → Check for leaks**. A manual check contacts external IP and DNS services. They can see the source address of each request. Depending on availability, tros uses ipwho.is, ip.sb, ipify.org, bash.ws and ipleak.net.

- **System routing.** In TUN mode, Windows routes and direct access rules affect the result. A single external IP cannot confirm the route of every application.
- **Local proxy.** This check shows the address visible through the proxy. Other apps may use their own network settings.
- **IPv6 and DNS.** If a service times out, try again later. A difference between the countries of the DNS server and the external IP alone does not establish a leak.

### First launch

1. If **Connection setup** appears, choose **Automatic setup**. The client checks what your selected profile needs. With no profiles yet, setup offers the Windows service, sing-box and Xray-core. Approve the Windows prompt to install or start the service. If you choose No, click **Retry**.
2. For a smaller set, choose **Manual setup**. You need at least one compatible core. TUN, Kill Switch and AmneziaWG require the service. Xray in TUN mode also needs sing-box. Install AmneziaWG separately, then return to tros and click **Check again**.
3. In **Profiles**, import your server configuration or add a subscription link.
4. On the **Home** tab, select a server and click **Connect**.

Some profiles, including Clash YAML, require **Mihomo**. If the download fails, you can connect with another compatible profile and install Mihomo later in **Settings → Engine & cores**. If Mihomo in TUN mode only lacks `wintun.dll`, retrying downloads just that library.

**Cores folder** opens the directory of the detected cores. The Windows service installs them in `%ProgramData%\tros\cores`. Click the path shown under each installed core to open its own directory.

**Continue without setup** lets you import and select profiles. If components are missing, click **Finish setup** on Home or click the knot. Once the required components are installed, you can connect without restarting.

### Updates

Use **About → Check for updates** to check manually. By default, tros checks GitHub Releases about every 12 hours. Turn this off in **Settings → General**. The request excludes profiles, keys and server addresses.

| Update method | Steps |
| --- | --- |
| In the app | Click **Update**. After downloading, tros verifies the version, SHA-256 and Ed25519 signature. Confirm installation in the app and approve the Windows prompt. |
| With `*-setup.exe` | Quit tros from the system tray and double-click the installer. It updates the client in its existing folder. You can leave the current version installed. |
| Portable ZIP | Quit tros, extract the full archive into a new folder and update your shortcut. Portable copies remain separate. |

**When upgrading from v0.2.0-beta**, the old client may still ask you to hold the disconnect button on Home. After restarting, v0.2.2-beta respects your auto-connect setting. If you disconnected manually and auto-connect is off, reconnect from Home.

> [!WARNING]
> While Setup replaces files, the service stops and Kill Switch pauses. Traffic may go directly. Pause sensitive transfers until the connection is restored. After an in-app update, tros will try to restore an active session. Check the status on Home.

<details>
<summary><strong>Release signing in GitHub Actions</strong></summary>

Run `node .\tool\generate_update_key.cjs` once on a trusted machine with Node.js 22 or later. Open **Settings → Secrets and variables → Actions** in the repository.

- Under **Variables**, set `TROS_UPDATE_PUBLIC_KEY` to the printed value after the first `=`, including any trailing Base64 padding.
- Under **Secrets**, set `TROS_UPDATE_PRIVATE_KEY` to the contents of `$HOME\tros-update-private.pk8.b64`. Keep a protected offline backup and never commit this file.

Reuse this pair across releases. The [release workflow](.github/workflows/release.yml) embeds the public key in the client and signs the tag, installer filename and SHA-256. A custom build without the public key cannot launch a downloaded installer through the updater.

Before publishing, GitHub Actions checks two upgrade paths from `v0.2.1-beta` on separate Windows runners. One runs the standalone installer. The other simulates the old client's shutdown acknowledgement. Both use the published installer with a pinned SHA-256, so keep that asset available on GitHub Releases. Neither check connects to a user's server.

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
flutter test test/windows_setup_test.dart test/app_update_test.dart test/network_diagnostics_test.dart test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart
go -C native/windows_service test ./...
```

Run the [integration tests](test/live_multicore_integration_test.dart) separately in a test environment. They can start real processes, access the network, and modify test entries in the Windows registry. Some scenarios are skipped if the required cores are missing.

</details>

### License

The tros source code is available under the [MIT License](LICENSE). See [assets/licenses](assets/licenses) for third-party font and icon licenses. Each third-party core is subject to its own project's license.
