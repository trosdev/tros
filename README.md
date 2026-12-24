<h1 align="center"><img src="assets/brand/mark.svg" width="32" height="32" alt=""> tros</h1>

<p align="center">
  <strong>Windows x64</strong> · <code>v0.2.1-beta</code> · <a href="https://tros.run/">tros.run</a> · <a href="LICENSE">MIT</a>
</p>

<p align="center">
  <a href="#русский">Русский</a> &nbsp;·&nbsp; <a href="#english">English</a>
</p>

## Русский

**tros** — сетевой клиент для Windows x64. Вы выбираете, какой трафик направлять через свой сервер, а какой отправлять напрямую. Правила можно задавать для приложений, доменов и диапазонов IP-адресов.

Например, браузер может работать через туннель, а Проводник — обращаться к сетевому диску напрямую.

> [!IMPORTANT]
> **v0.2.1-beta — ранняя бета-версия.** Сейчас мы проводим аудит безопасности кода.
> Для знакомства с клиентом рекомендуем использовать тестовый профиль. Перед публикацией логов удалите из них ключи и ссылки на подписки.

### Что изменилось в v0.2.1-beta

- **Настройка подключения.** При запуске tros проверяет ядра и службу Windows. Можно установить недостающие компоненты автоматически, выбрать их вручную или вернуться к настройке позже с главной. После отказа в правах администратора можно повторить попытку без повторной загрузки уже установленных ядер.
- **Навигация.** Активную вкладку отмечает оранжевый мазок под названием.
- **Анимация троса.** Когда соединение отключено, трос продолжает двигаться даже при переключении в другое окно. В свёрнутом окне и в трее анимация приостанавливается.
- **Автозапуск Windows.** Если запись `tros` указывает на старую копию `tros.exe`, установленный клиент исправит путь и сохранит запуск в свёрнутом виде. Выключенный автозапуск останется выключенным. Копия из ZIP больше не перезаписывает запись установленного клиента.
- **Установка поверх текущей версии.** Новый установщик сверяет версию и папку до остановки клиента и службы. Он разрешает повторную установку той же версии вручную и отклоняет откат на более раннюю. В старых установщиках этой проверки нет.
- **Kill Switch.** Начиная с этой версии, отключение можно подтвердить удержанием кнопки установки в течение 1,5 секунды прямо в окне обновления. Если сеанс сменится до подтверждения Windows, tros попросит повторить действие.
- **Восстановление соединения.** В разделе **Настройки → Общие** появился отдельный переключатель **Подключаться при запуске tros**. Он выключен по умолчанию. Если после обновления служба не подтвердит строгую блокировку трафика, tros предупредит на главной и пропустит автоматическое подключение.

### Первый запуск

1. Если открылась **Настройка подключения**, выберите **Автоматическая настройка**. Клиент установит недостающие компоненты из стандартного набора (служба Windows, sing-box, Xray-core и Mihomo). Для установки или запуска службы подтвердите запрос Windows. Если выбрали «Нет», нажмите **Повторить**.
2. Для своего набора выберите **Ручная настройка**. Нужен хотя бы один совместимый движок. Для TUN, Kill Switch и AmneziaWG требуется служба, а для Xray в режиме TUN также нужен sing-box. AmneziaWG устанавливается отдельно. Вернитесь в tros и нажмите **Проверить ещё раз**.
3. На вкладке **Профили** импортируйте конфигурацию своего сервера или добавьте ссылку на подписку.
4. На вкладке **Главная** выберите сервер и нажмите **Подключить**.

Если выбрать **Продолжить без настройки**, профили и настройки останутся доступны. Чтобы подключиться, нажмите **Завершить настройку** на главной или на сам узел. При следующем запуске tros снова проверит компоненты с учётом вашего выбора.

### Обновления

В разделе **О программе → Проверить обновления** можно найти новый выпуск. По умолчанию клиент проверяет GitHub Releases примерно раз в 12 часов. Фоновую проверку можно отключить в **Настройки → Общие**. Профили, ключи и адреса серверов в запрос не входят.

| Как обновиться | Что сделать |
| --- | --- |
| Из клиента | Нажмите **Обновить**. После загрузки tros проверит версию, SHA-256 и подпись Ed25519. Подтвердите установку в клиенте и в Windows. |
| Через `*-setup.exe` | Завершите работу tros через значок в трее и запустите установщик обычным двойным щелчком. Он обновит клиент в прежней папке. Удалять текущую версию не нужно. |
| Из портативного ZIP | Завершите работу tros, распакуйте весь архив в новую папку и обновите свой ярлык. Портативные копии остаются отдельными. |

**При переходе с v0.2.0-beta** старый клиент ещё может попросить отключиться удержанием кнопки на главной. После перезапуска v0.2.1-beta учтёт настройку автоподключения. Если вы отключились вручную и автоподключение выключено, подключитесь снова на главной.

> [!WARNING]
> Во время замены файлов служба останавливается, Kill Switch приостанавливается и трафик может идти напрямую. Приостановите чувствительные передачи до восстановления соединения. После обновления из клиента tros попытается восстановить активный сеанс. Проверьте статус на главной.

<details>
<summary><strong>Подпись релизов в GitHub Actions</strong></summary>

Один раз запустите `node .\tool\generate_update_key.cjs` на доверенном компьютере с Node.js 22 или новее. В настройках репозитория откройте **Settings → Secrets and variables → Actions**.

- В **Variables** создайте `TROS_UPDATE_PUBLIC_KEY` со значением после знака `=` в выводе команды. Включите завершающие символы `=` самого ключа.
- В **Secrets** создайте `TROS_UPDATE_PRIVATE_KEY` из содержимого `$HOME\tros-update-private.pk8.b64`. Сохраните резервную копию в защищённом офлайн-хранилище. Не добавляйте ключ в Git.

Используйте ту же пару при следующих выпусках. [Сценарий выпуска](.github/workflows/release.yml) встраивает открытый ключ в клиент и подписывает тег, имя EXE и SHA-256 установщика. Самостоятельная сборка без открытого ключа не запустит загруженный установщик.

Перед публикацией GitHub Actions проверяет два пути обновления с `v0.2.0-beta` на отдельных виртуальных машинах Windows. В первом запускается обычный установщик, во втором сценарий имитирует сигнал завершения от старого клиента. Используется опубликованный установщик с фиксированным SHA-256. Для этой проверки он должен оставаться доступным в GitHub Releases. Проверка не подключается к серверам пользователя.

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
flutter pub get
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
flutter test test/windows_setup_test.dart test/app_update_test.dart test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart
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
> **v0.2.1-beta is an early beta.** We're currently auditing the code for security issues.
> We recommend using a test profile while you explore the client. Remove keys and subscription links before sharing logs.

### What's new in v0.2.1-beta

- **Connection setup.** On startup, tros checks the cores and Windows service. Install missing components automatically, choose them manually, or finish setup later from Home. If you decline the administrator prompt, retry without downloading installed cores again.
- **Navigation.** An orange brush stroke marks the active tab.
- **Rope animation.** When disconnected, the rope keeps moving while another window has focus. It pauses when you minimize tros or hide it in the tray.
- **Windows startup.** If the `tros` startup entry still points to an old `tros.exe`, the installed client corrects the path and preserves the option to start minimized. Startup stays off if disabled. Portable copies leave the installed client's entry alone.
- **In-place upgrades.** The new installer checks the version and folder before stopping the client or service. You can reinstall the same version manually. Setup blocks downgrades. Previously released installers lack this check.
- **Kill Switch.** Starting with this version, you can confirm disconnection by holding the install button in the update dialog for 1.5 seconds. If the session changes before Windows approval, tros asks you to try again.
- **Reconnecting.** **Settings → General** now has a separate **Connect when tros starts** switch, off by default. If the service cannot confirm strict Kill Switch protection after an update, tros shows a warning on Home and skips automatic connection.

### First launch

1. If **Connection setup** appears, choose **Automatic setup**. This installs any missing components from the standard set (Windows service, sing-box, Xray-core and Mihomo). Approve the Windows prompt to install or start the service. If you choose No, click **Retry**.
2. For a smaller set, choose **Manual setup**. You need at least one compatible core. TUN, Kill Switch and AmneziaWG require the service. Xray in TUN mode also needs sing-box. Install AmneziaWG separately, then return to tros and click **Check again**.
3. In **Profiles**, import your server configuration or add a subscription link.
4. On the **Home** tab, select a server and click **Connect**.

**Continue without setup** keeps profiles and settings available. To connect, click **Finish setup** on Home or click the knot. On each launch, tros checks the components you selected.

### Updates

Use **About → Check for updates** to check manually. By default, tros checks GitHub Releases about every 12 hours. Turn this off in **Settings → General**. The request excludes profiles, keys and server addresses.

| Update method | Steps |
| --- | --- |
| In the app | Click **Update**. After downloading, tros verifies the version, SHA-256 and Ed25519 signature. Confirm installation in the app and approve the Windows prompt. |
| With `*-setup.exe` | Quit tros from the system tray and double-click the installer. It updates the client in its existing folder. You can leave the current version installed. |
| Portable ZIP | Quit tros, extract the full archive into a new folder and update your shortcut. Portable copies remain separate. |

**When upgrading from v0.2.0-beta**, the old client may still ask you to hold the disconnect button on Home. After restarting, v0.2.1-beta respects your auto-connect setting. If you disconnected manually and auto-connect is off, reconnect from Home.

> [!WARNING]
> While Setup replaces files, the service stops and Kill Switch pauses. Traffic may go directly. Pause sensitive transfers until the connection is restored. After an in-app update, tros will try to restore an active session. Check the status on Home.

<details>
<summary><strong>Release signing in GitHub Actions</strong></summary>

Run `node .\tool\generate_update_key.cjs` once on a trusted machine with Node.js 22 or later. Open **Settings → Secrets and variables → Actions** in the repository.

- Under **Variables**, set `TROS_UPDATE_PUBLIC_KEY` to the printed value after the first `=`, including any trailing Base64 padding.
- Under **Secrets**, set `TROS_UPDATE_PRIVATE_KEY` to the contents of `$HOME\tros-update-private.pk8.b64`. Keep a protected offline backup and never commit this file.

Reuse this pair across releases. The [release workflow](.github/workflows/release.yml) embeds the public key in the client and signs the tag, installer filename and SHA-256. A custom build without the public key cannot launch a downloaded installer through the updater.

Before publishing, GitHub Actions checks two upgrade paths from `v0.2.0-beta` on separate Windows runners. One runs the standalone installer. The other simulates the old client's shutdown acknowledgement. Both use the published installer with a pinned SHA-256, so keep that asset available on GitHub Releases. Neither check connects to a user's server.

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
flutter pub get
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
flutter test test/windows_setup_test.dart test/app_update_test.dart test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart
go -C native/windows_service test ./...
```

Run the [integration tests](test/live_multicore_integration_test.dart) separately in a test environment. They can start real processes, access the network, and modify test entries in the Windows registry. Some scenarios are skipped if the required cores are missing.

</details>

### License

The tros source code is available under the [MIT License](LICENSE). See [assets/licenses](assets/licenses) for third-party font and icon licenses. Each third-party core is subject to its own project's license.
