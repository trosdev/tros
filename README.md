<h1 align="center"><img src="assets/brand/mark.svg" width="32" height="32" alt=""> tros</h1>

<p align="center">
  <strong>Windows x64</strong> · <code>v0.2.0-beta</code> · <a href="https://tros.run/">tros.run</a> · <a href="LICENSE">MIT</a>
</p>

<p align="center">
  <a href="#русский">Русский</a> &nbsp;·&nbsp; <a href="#english">English</a>
</p>

## Русский

**tros** — сетевой клиент для Windows x64. Вы выбираете, какой трафик направлять через свой сервер, а какой отправлять напрямую. Правила можно задавать для приложений, доменов и диапазонов IP-адресов.

Например, браузер может работать через туннель, а Проводник — обращаться к сетевому диску напрямую.

> [!IMPORTANT]
> **v0.2.0-beta — ранняя бета-версия.** Сейчас мы проводим аудит безопасности кода.
> Для знакомства с клиентом рекомендуем использовать тестовый профиль. Перед публикацией логов удалите из них ключи и ссылки на подписки.

### Первый запуск

1. Откройте **Настройки → Движок и ядра**. Если планируете использовать TUN или Kill Switch, установите фоновую службу Windows и подтвердите запрос UAC.
2. Установите нужное ядро. Исполняемые файлы сторонних ядер в репозиторий не входят. Для AmneziaWG используйте его установщик для Windows.
3. На вкладке **Профили** импортируйте конфигурацию своего сервера или добавьте ссылку на подписку.
4. На вкладке **Главная** выберите сервер и нажмите **Подключить**.

### Обновления

В разделе **О программе → Проверить обновления** можно найти новый выпуск. По умолчанию клиент проверяет GitHub Releases примерно раз в 12 часов. Фоновую проверку можно отключить в **Настройки → Общие**. Профили, ключи и адреса серверов в запрос не входят.

Нажмите **Обновить**, чтобы скачать установщик. Клиент проверит версию, SHA-256 и подпись Ed25519. Установка требует отдельного подтверждения. Пока служба перезапускается, Kill Switch приостановлен и трафик может идти напрямую. Для портативной копии откройте страницу выпуска, скачайте ZIP и распакуйте в новую папку после выхода из tros.

<details>
<summary><strong>Подпись релизов в GitHub Actions</strong></summary>

Один раз запустите `node .\tool\generate_update_key.cjs` на доверенном компьютере с Node.js 22 или новее. В настройках репозитория откройте **Settings → Secrets and variables → Actions**.

- В **Variables** создайте `TROS_UPDATE_PUBLIC_KEY` со значением после знака `=` в выводе команды. Включите завершающие символы `=` самого ключа.
- В **Secrets** создайте `TROS_UPDATE_PRIVATE_KEY` из содержимого `$HOME\tros-update-private.pk8.b64`. Сохраните резервную копию в защищённом офлайн-хранилище. Не добавляйте ключ в Git.

Используйте ту же пару при следующих выпусках. [Сценарий выпуска](.github/workflows/release.yml) встраивает открытый ключ в клиент и подписывает тег, имя EXE и SHA-256 установщика. Самостоятельная сборка без открытого ключа не запустит загруженный установщик.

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
flutter test test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart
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
> **v0.2.0-beta is an early beta.** We're currently auditing the code for security issues.
> We recommend using a test profile while you explore the client. Remove keys and subscription links before sharing logs.

### First launch

1. Open **Settings → Engine & cores**. If you plan to use TUN or Kill Switch, install the Windows background service and approve the UAC prompt.
2. Install the core you need. The repository excludes third-party core binaries. For AmneziaWG, use its Windows installer.
3. In **Profiles**, import your server configuration or add a subscription link.
4. On the **Home** tab, select a server and click **Connect**.

### Updates

Use **About → Check for updates** to check manually. By default, tros checks GitHub Releases about every 12 hours. Turn this off in **Settings → General**. The request excludes profiles, keys and server addresses.

Click **Update** to download the installer. The client verifies the version, SHA-256 and Ed25519 signature, then asks before installing. Traffic may go directly while the service restarts and Kill Switch is paused. For a portable copy, open the release page, download the ZIP, quit tros and extract to a new folder.

<details>
<summary><strong>Release signing in GitHub Actions</strong></summary>

Run `node .\tool\generate_update_key.cjs` once on a trusted machine with Node.js 22 or later. Open **Settings → Secrets and variables → Actions** in the repository.

- Under **Variables**, set `TROS_UPDATE_PUBLIC_KEY` to the printed value after the first `=`, including any trailing Base64 padding.
- Under **Secrets**, set `TROS_UPDATE_PRIVATE_KEY` to the contents of `$HOME\tros-update-private.pk8.b64`. Keep a protected offline backup and never commit this file.

Reuse this pair across releases. The [release workflow](.github/workflows/release.yml) embeds the public key in the client and signs the tag, installer filename and SHA-256. A custom build without the public key cannot launch a downloaded installer through the updater.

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
flutter test test/connection_control_test.dart test/dashboard_flags_speedtest_test.dart test/rope_color_test.dart test/ui_smoke_test.dart test/widget_test.dart
go -C native/windows_service test ./...
```

Run the [integration tests](test/live_multicore_integration_test.dart) separately in a test environment. They can start real processes, access the network, and modify test entries in the Windows registry. Some scenarios are skipped if the required cores are missing.

</details>

### License

The tros source code is available under the [MIT License](LICENSE). See [assets/licenses](assets/licenses) for third-party font and icon licenses. Each third-party core is subject to its own project's license.
