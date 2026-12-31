<h1 align="center"><img src="assets/brand/mark.svg" width="32" height="32" alt=""> tros</h1>

<p align="center">
  <strong>Windows x64</strong> · <a href="https://github.com/trosdev/tros/releases/tag/v0.4.0-beta">v0.4.0-beta</a> · <a href="https://tros.run/">tros.run</a> · <a href="LICENSE">MIT</a>
</p>

<p align="center">
  <a href="#русский">Русский</a> &nbsp;·&nbsp; <a href="#english">English</a>
</p>

## Русский

**tros** — сетевой клиент для Windows x64. Вы выбираете, какой трафик направлять через свой сервер, а какой отправлять напрямую. Правила можно задавать для приложений, доменов и диапазонов IP-адресов.

Например, браузер может работать через туннель, а Проводник — обращаться к сетевому диску напрямую.

> [!IMPORTANT]
> **v0.4.0-beta — ранняя бета-версия.** Сейчас мы проводим аудит безопасности кода.
> Для знакомства с клиентом рекомендуем использовать тестовый профиль. Перед публикацией логов удалите из них ключи и ссылки на подписки.

### Что изменилось в v0.4.0-beta

- **Прямой Xray TUN.** Добавили совместимые профили VLESS + REALITY по gRPC и XHTTP, закрепление IPv4 для доменов, ручные цепочки и локальные порты прокси. По умолчанию выбран совместимый режим.
- **Маршруты и DNS.** Проверяйте выбор маршрута до подключения. Для прямого TUN можно задать резервный DNS, время ожидания и исключения из FakeDNS.
- **Восстановление соединения.** Служба Windows 1.7.0 сообщает о смене сети и выходе из сна. Клиент перепроверяет туннель и может повторить подключение к тому же серверу.
- **Мой компьютер.** Откройте **Настройки → Устройство**, чтобы увидеть комплектующие и скопировать краткую сводку без идентификаторов.
- **Диагностика сети.** В логах появились длительность DNS, TCP и TLS по отдельности, пики задержки TCP, показатели Wi-Fi и сравнение новых и повторных запросов UDP Echo.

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

Для прямого режима нужны Xray 26.12.22+, Wintun x64 0.14.1 и служба tros 1.6.1+. Для всех возможностей этой версии обновите службу до **1.7.0**. Используйте IPv4 или двойной стек, строгую маршрутизацию и MTU 1280–9000.

- Поддерживаются VLESS + REALITY по TCP, а также gRPC и XHTTP без Vision. Профилям с дополнительной конфигурацией XHTTP нужен совместимый режим. Для доменного имени закрепите публичный IPv4 сервера. SNI сохраняется. При смене адреса обновите привязку вручную.
- Автовыбор в прямом TUN использует сохранённые результаты проверки задержки и выбирает совместимый сервер при запуске. Ручная цепочка может включать до трёх совместимых узлов. WARP, балансировка и внешние наборы `.srs` требуют совместимого режима. Строгая приватность работает с одним сервером.
- Служба 1.7.0 поддерживает пару локальных портов SOCKS и HTTP на `127.0.0.1`. Открывать их для локальной сети нельзя. В режиме «Авто» клиент объясняет, когда потребуется связка sing-box → Xray.
- **Проверка маршрута** в разделе маршрутизации показывает действие правил Xray без отправки запроса. Для точного ответа иногда нужны данные процесса, адрес назначения или база GeoIP/GeoSite. В таких случаях результат обозначен как неопределённый.

#### Настройки → Маршрутизация

| Режим | Как идёт трафик |
| --- | --- |
| По правилам | Сначала проверяются DNS и блокировка QUIC, затем приложения, сайты и IP/CIDR, затем правила в заданном порядке. В режиме включения только выбранных адресатов остальные идут напрямую. |
| Весь трафик | Интернет через выбранный сервер. Региональные исключения, прямые маршруты Microsoft и раздельное туннелирование приостановлены. Блокировки и настройка LAN сохраняются. |
| Строгая приватность | Прямой Xray TUN и обязательный Kill Switch. Прямые исключения и LAN отключены. Клиент не переключается на другое ядро при ошибке. |

Прямой TUN отправляет запросы DNS внутри туннеля на IPv4-адрес резолвера по TCP, UDP 53 или HTTPS. Для FakeDNS требуется распознавание трафика. Не включайте одновременное разрешение IP перед маршрутизацией. Служба сбрасывает кэш Windows при запуске и остановке нативного туннеля. Параметры DNS физических адаптеров клиент не переписывает. Можно указать запасной резолвер и время ожидания, запросить оба резолвера параллельно или оставить один. При параллельной проверке домен видят оба. Для отдельных доменов можно запросить реальные адреса вместо FakeDNS.

В строгом режиме служба разрешает Xray внешний TCP-сеанс только с адресом и портом выбранного сервера. Перед подключением проверяются фильтры Windows, маршруты, DNS и TLS. Основная проверка использует узел из настроенного HTTPS URL или `www.gstatic.com`. При сетевой ошибке возможна вторая попытка с другим HTTPS-узлом, по умолчанию `www.cloudflare.com`. Резервный адрес можно отключить.

В строгом режиме или при включённом восстановлении прямой TUN проверяет соединение каждые 30 секунд и после сетевых событий. После двух неудач клиент пытается восстановить прежнее соединение либо останавливает его. При включённом восстановлении допускается до трёх повторов за две минуты. Нужны подтверждение сеанса и согласованное состояние защиты. Кнопка отключения отменяет повторы. Для блокировки трафика во время разрыва включите Kill Switch.

Для режима **Весь трафик** включите TUN. Если в старых настройках остался системный или локальный прокси, клиент попросит выбрать TUN перед запуском. В [правилах процессов Xray](https://xtls.github.io/en/config/routing.html) важен регистр. Если имя приложения было сохранено в нижнем регистре и правило не срабатывает, выберите исполняемый файл заново. Для установки обновления из клиента сначала отключите туннель и выйдите из строгого режима.

**Чтобы вернуть обычный доступ в интернет**, выйдите из строгого режима в разделе «Маршрутизация», затем отдельно выключите Kill Switch. В строгом режиме блокировка сохраняется при закрытии приложения и сбое Xray, пока работает служба. При завершении самой службы [Windows снимает динамические фильтры](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0). Защита в этот промежуток не гарантируется. Сетевой режим не скрывает данные аккаунта, cookies или геолокацию, которой браузер делится с сайтом.

#### Настройки → Устройство → Мой компьютер

Под публичным ключом откройте нужную строку, чтобы увидеть процессор, видеокарты, плату, модули памяти, диски, адаптеры, мониторы, корпус, питание, звук и Windows. Кнопка **Обновить** повторяет запрос. Объём видеопамяти берётся из DXGI. Данные разъёмов, износа, аккумулятора и блока питания зависят от прошивки, драйвера и прав доступа. Адрес PCI показывается отдельно от названия слота.

[Модуль Windows](windows/hardware) собирается вместе с клиентом, работает от имени пользователя и завершает работу после чтения. Для каждого источника есть ограничение времени. Результаты остаются в оперативной памяти и не участвуют в формировании HWID. **Скопировать характеристики** помещает в буфер только сводку без серийных номеров, UUID, MAC, SSID, имён ПК и пользователя, настроек подписки и названий аудиоустройств.

#### Логи → Диагностика сети

Вкладка показывает запущенное ядро и причину его выбора. В прямом TUN tros читает накопительные счётчики Xray по локальному gRPC. Скорость, график и итоговые байты доступны без промежуточного процесса. В трее наведите курсор на значок. Просмотр и закрытие отдельных соединений доступны только при наличии Clash API.

Запустите замер на **5, 15 или 30 минут**. Раз в две секунды клиент проверяет DNS и установку TLS-соединения с указанным узлом. В режиме «По правилам» на маршрут влияют ваши исключения. На результат влияют и сам узел, и резолвер. Джиттер здесь означает среднюю абсолютную разницу между соседними успешными замерами без пропусков. Для p95 нужно 20 ответов, для p99 нужно 100. Ошибки учитываются отдельно.

Служба **1.7.0** передаёт нагрузку ПК и ядер, память и системные повторы TCP. Отчёт разделяет DNS, установку TCP и TLS. Для активных соединений ядра с IPv4-сервером показываются распределение наблюдавшихся задержек и максимум с отметкой времени от начала замера. Один выброс не доказывает причину лагов. Пинг роутера отключён при запрете LAN или включённом Kill Switch.

Если Windows поддерживает [запрос качества Wi-Fi](https://learn.microsoft.com/windows/win32/api/wlanapi/ne-wlanapi-wlan_intf_opcode), клиент может сопоставить падение сигнала с задержкой до роутера. Запрос не требует геолокации. SSID и BSSID не запрашиваются. При нескольких возможных сетевых интерфейсах или отсутствии данных появится прочерк либо показатель будет пропущен.

UDP Echo включается отдельно для собственного публичного IPv4-адреса и порта 1024–65535 при полном туннелировании. Сервер должен вернуть те же 24 случайных байта за 1,5 секунды. Доля пропущенных ответов описывает только эту пробу. Игра или голосовой чат могут вести себя иначе. Сначала клиент открывает один сокет, затем сравнивает его с новым сокетом в каждом цикле. В отчёте отдельно показаны задержка, джиттер и самая длинная серия пропусков. Отмена и ошибка отправки не считаются потерей пакета.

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

**Переход с v0.3.0-beta.** Сохраните прежнюю папку установки. После перезапуска проверьте в «О программе» версию службы 1.7.0 и откройте «Настройки → Устройство». Профили, подписки и выбор режима Xray TUN сохраняются. Новые параметры доступны в настройках прямого режима.

> [!WARNING]
> Во время замены файлов служба останавливается, Kill Switch приостанавливается и трафик может идти напрямую. Приостановите чувствительные передачи до восстановления соединения. После обновления из клиента tros попытается восстановить активный сеанс. Проверьте статус на главной.

<details>
<summary><strong>Подпись релизов в GitHub Actions</strong></summary>

Один раз запустите `node .\tool\generate_update_key.cjs` на доверенном компьютере с Node.js 22 или новее. В настройках репозитория откройте **Settings → Secrets and variables → Actions**.

- В **Variables** создайте `TROS_UPDATE_PUBLIC_KEY` со значением после знака `=` в выводе команды. Включите завершающие символы `=` самого ключа.
- В **Secrets** создайте `TROS_UPDATE_PRIVATE_KEY` из содержимого `$HOME\tros-update-private.pk8.b64`. Сохраните резервную копию в защищённом офлайн-хранилище. Не добавляйте ключ в Git.

Используйте ту же пару при следующих выпусках. [Сценарий выпуска](.github/workflows/release.yml) встраивает открытый ключ в клиент и подписывает тег, имя EXE и SHA-256 установщика. Самостоятельная сборка без открытого ключа не запустит загруженный установщик.

Перед публикацией GitHub Actions проверяет два пути обновления с `v0.3.0-beta` на отдельных виртуальных машинах Windows. Сценарий сверяет SHA-256 предыдущего установщика с контрольной суммой в workflow и проверяет подпись Ed25519 для тега, имени файла и SHA-256. В первом тесте обновление выполняет обычный установщик, во втором имитируется подтверждение завершения клиента. Для обеих проверок нужны прежний установщик и его `.sig` в GitHub Releases. При смене исходной версии обновите и её контрольную сумму в workflow. Подключение к пользовательскому серверу не требуется.

</details>

### Как устроен клиент

| Компонент | Задачи |
| --- | --- |
| [Интерфейс](lib/presentation) · Flutter и Dart | Управление профилями, настройка маршрутов и диагностика. Состоянием приложения управляет Riverpod. |
| [Оркестратор](lib/engine) · Dart | Выбирает совместимое ядро, готовит конфигурацию и управляет подключением. Поддерживает sing-box, Xray-core, Mihomo и AmneziaWG. |
| [tros-service](native/windows_service) · Go | Служба Windows выполняет операции с повышенными правами, в том числе настраивает TUN и применяет правила Kill Switch через Windows Filtering Platform. |
| [Мой компьютер](windows/hardware) · C++ | Отдельный модуль `data/tros-hardware.exe` читает характеристики через интерфейсы Windows. |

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
foreach ($file in 'tros.exe', 'flutter_windows.dll', 'data\app.so', 'data\tros-hardware.exe', 'cores\tros-service.exe') {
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
flutter test --concurrency=2
go -C native/windows_service vet ./...
go -C native/windows_service test ./...
```

GitHub Actions запускает все файлы тестов Flutter. Для проверок конфигураций, статистики gRPC и передачи UDP через локальную петлю Windows среда сборки загружает две версии Xray, сверяет SHA-256 и сохраняет их во временном каталоге за пределами релизного комплекта. Для повторения этих проверок локально укажите путь к Xray 26.12.22 в `TROS_TEST_XRAY_EXE`, а к Xray 26.11.9 в `TROS_TEST_XRAY_LEGACY`. Старая версия нужна только для проверки совместимости.

По умолчанию тесты не ищут ядра в папке установленного клиента. Сценарии с несколькими ядрами и отдельным экземпляром службы пропускаются, пока не заданы каталоги тестовых данных.

[Интеграционные тесты](test/live_multicore_integration_test.dart) запускайте отдельно на Windows без повышения прав. В `TROS_TEST_CORES_DIR` укажите каталог с копиями ядер и файлами GeoIP/GeoSite, в `TROS_TEST_RULESETS_DIR` — каталог с файлами `.srs`. Для проверки IPC нужна собранная служба в `native/cores/`. Она запускается отдельным процессом с временным каталогом данных. Для проверки реестра используется отдельный временный файл без записи в HKCU.

</details>

### Лицензия

Исходный код tros распространяется по [лицензии MIT](LICENSE). Лицензии сторонних шрифтов и иконок находятся в [assets/licenses](assets/licenses). Для каждого стороннего ядра действует лицензия его проекта.

---

## English

**tros** is a network client for Windows x64. You choose which traffic goes through your server and which connects directly. Routing rules can match applications, domains, and IP address ranges.

For example, you can route your browser through a tunnel while File Explorer connects directly to a network drive.

> [!IMPORTANT]
> **v0.4.0-beta is an early beta.** We're currently auditing the code for security issues.
> We recommend using a test profile while you explore the client. Remove keys and subscription links before sharing logs.

### What's new in v0.4.0-beta

- **Native Xray TUN.** Added compatible VLESS + REALITY profiles over gRPC and XHTTP, pinned IPv4 addresses for hostnames, manual chains and local proxy ports. Compatible mode remains the default.
- **Routing and DNS.** Preview the route before connecting. Configure a backup resolver, a timeout and FakeDNS exceptions for native TUN.
- **Connection recovery.** Windows service 1.7.0 reports network changes and wake events. The client can recheck the tunnel and retry the same server.
- **My computer.** Open **Settings → Device info** to view components and copy a short summary without identifiers.
- **Network diagnostics.** Logs now show separate DNS, TCP and TLS timing, TCP latency peaks, Wi-Fi readings and UDP Echo comparisons for new and reused sockets.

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

Native mode requires Xray 26.12.22+, Wintun x64 0.14.1 and tros service 1.6.1+. Update the service to **1.7.0** for all features. Use IPv4 or dual stack, strict routing and MTU 1280–9000.

- Use VLESS + REALITY over TCP, or gRPC and XHTTP without Vision. Custom XHTTP extras require Compatible mode. Pin a public IPv4 address for each hostname. The original SNI is preserved. Update pins manually when addresses change.
- Native Auto Select uses cached latency measurements to choose a compatible server at startup. Manual chains support up to three compatible nodes. WARP, load balancing and external `.srs` sets require Compatible mode. Strict privacy requires one server.
- Service 1.7.0 supports a pair of local SOCKS and HTTP ports on `127.0.0.1`. LAN sharing is disabled. Auto mode explains when a sing-box → Xray bridge is required.
- **Route preview** in Routing evaluates Xray rules offline. If the destination IP, process details or GeoIP/GeoSite database are required, the preview indicates that it cannot determine the route.

#### Settings → Routing

| Mode | Traffic policy |
| --- | --- |
| Rules | DNS and QUIC handling come first, followed by app rules, sites and IP/CIDR, then the ordered rule list. Include mode sends unmatched traffic directly. |
| All traffic | Internet traffic uses the selected server. Regional, Microsoft and split exceptions are suspended. Blocking and LAN settings remain in effect. |
| Strict privacy | Requires native Xray TUN and Kill Switch. No LAN, direct exceptions or automatic engine fallback. |

Native TUN sends DNS through the tunnel to an IPv4 resolver over TCP, UDP port 53 or HTTPS. FakeDNS requires sniffing and cannot be combined with resolving IPs before routing. The service flushes the Windows DNS cache when starting or stopping native TUN. It leaves physical adapter DNS settings untouched. Set a backup resolver and timeout, query both resolvers in parallel or leave a single resolver. Both resolvers see the domain in parallel mode. You can exclude specific domains from FakeDNS.

Strict privacy restricts external Xray TCP connections to the selected server IP and port. The client checks Windows filters, routes, DNS and TLS before reporting a connection. The primary check uses the configured HTTPS test host or `www.gstatic.com`. A network failure may trigger a second HTTPS check against `www.cloudflare.com` by default. You can disable the backup host.

With Strict privacy or automatic recovery enabled, native TUN checks connectivity every 30 seconds and after network events. Two consecutive failures trigger recovery or stop the session. Recovery allows up to three retries in two minutes, with verified session ownership and matching protection state. Disconnect cancels retries. Enable Kill Switch to block traffic during interruptions.

**All traffic** requires TUN. If older preferences specify a system or local proxy, select TUN before connecting. [Xray process rules](https://xtls.github.io/en/config/routing.html) are case-sensitive. If an old lowercase entry does not match, select the executable again. To install an in-app update, disconnect and leave Strict privacy first.

**To restore ordinary connectivity**, leave Strict privacy in Routing, then turn off Kill Switch separately. Strict mode keeps the block on after closing the app or losing Xray while the Windows service runs. [Windows removes dynamic filters](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0) when the service exits. Protection is not guaranteed during that gap. Sites can still use account data, cookies and browser location permissions.

#### Settings → Device info → My computer

Below the public key, select a row to inspect CPU, GPUs, motherboard, memory modules, drives, network adapters, displays, chassis, power, audio and Windows. **Refresh** requests a new snapshot. VRAM comes from DXGI. Slot names, drive wear, battery and power supply data depend on firmware, drivers and permissions. The PCI address is separate from the slot label.

The bundled [Windows helper](windows/hardware) runs as the current user and exits after reading each source with a time limit. Results stay in memory and never feed into HWID. **Copy specifications** puts a short summary on the clipboard. It excludes serial numbers, UUIDs, MAC addresses, SSIDs, computer and user names, subscription settings and audio device names.

#### Logs → Network diagnostics

The tab shows the running engine and why it was chosen. Native TUN reads cumulative Xray counters over local gRPC for the speed graph, session totals and tray tooltip. Listing and closing individual connections requires a Clash API backend.

Start a **5, 15 or 30 minute** session. Every two seconds tros measures DNS resolution and a TLS handshake to the configured probe host. Routing exceptions apply in Rules mode. The resolver and test host also affect the result. Jitter is the average absolute change between adjacent successful checks without gaps. The p95 and p99 metrics require 20 and 100 replies respectively. Failed checks are counted separately.

Windows service **1.7.0** reports PC and engine load, memory and system-wide TCP retransmissions. DNS, TCP connect and TLS timings are separate. For active engine connections to an IPv4 server, the report shows the distribution of observed RTTs and the highest measurement with its elapsed time. One outlier cannot establish the cause. LAN restrictions and Kill Switch disable the router ping.

On supported systems [Windows Wi-Fi quality](https://learn.microsoft.com/windows/win32/api/wlanapi/ne-wlanapi-wlan_intf_opcode) lets the client correlate signal drops with router delays. It needs no location permission and requests no SSID or BSSID. Metrics may be absent when data is unavailable or the active interface is ambiguous.

Optional UDP Echo requires full tunneling and your own responder on a public IPv4 address and port 1024–65535. It must echo 24 random bytes within 1.5 seconds. The missing reply rate only describes this probe. Game and voice traffic may behave differently. The first send opens one socket. Each subsequent cycle compares that socket with a new one. The report separates delay, jitter and consecutive misses. Cancellations and local send failures do not count as lost replies.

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

**Upgrading from v0.3.0-beta.** Keep the existing installation folder. After restart check for service 1.7.0 in About and open Settings → Device info. Profiles, subscriptions and the current Xray TUN mode are preserved. Native mode options are available under Engine & cores.

> [!WARNING]
> While Setup replaces files, the service stops and Kill Switch pauses. Traffic may go directly. Pause sensitive transfers until the connection is restored. After an in-app update, tros will try to restore an active session. Check the status on Home.

<details>
<summary><strong>Release signing in GitHub Actions</strong></summary>

Run `node .\tool\generate_update_key.cjs` once on a trusted machine with Node.js 22 or later. Open **Settings → Secrets and variables → Actions** in the repository.

- Under **Variables**, set `TROS_UPDATE_PUBLIC_KEY` to the printed value after the first `=`, including any trailing Base64 padding.
- Under **Secrets**, set `TROS_UPDATE_PRIVATE_KEY` to the contents of `$HOME\tros-update-private.pk8.b64`. Keep a protected offline backup and never commit this file.

Reuse this pair across releases. The [release workflow](.github/workflows/release.yml) embeds the public key in the client and signs the tag, installer filename and SHA-256. A custom build without the public key cannot launch a downloaded installer through the updater.

Before publishing, GitHub Actions checks two upgrade paths from `v0.3.0-beta` on separate Windows runners. It compares the previous installer's SHA-256 with the digest pinned in the workflow and verifies its Ed25519 signature over the tag, filename and SHA-256. One test runs the standalone installer. The other simulates the old client's shutdown acknowledgement. Keep the previous installer and its `.sig` available on GitHub Releases. Update the pinned digest when changing the base version. Neither check connects to a user's server.

</details>

### How it works

| Component | Role |
| --- | --- |
| [Interface](lib/presentation) · Flutter and Dart | Lets you manage profiles, configure routes, and run diagnostics. Riverpod manages application state. |
| [Orchestrator](lib/engine) · Dart | Selects a compatible core, prepares its configuration, and manages the connection. Supports sing-box, Xray-core, Mihomo, and AmneziaWG. |
| [tros-service](native/windows_service) · Go | Runs privileged operations as a Windows service, including TUN setup and enforcement of Kill Switch rules through Windows Filtering Platform. |
| [My computer](windows/hardware) · C++ | The bundled `data/tros-hardware.exe` reads hardware specifications through Windows APIs. |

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
foreach ($file in 'tros.exe', 'flutter_windows.dll', 'data\app.so', 'data\tros-hardware.exe', 'cores\tros-service.exe') {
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
flutter test --concurrency=2
go -C native/windows_service vet ./...
go -C native/windows_service test ./...
```

GitHub Actions runs every Flutter test file. For configuration checks, gRPC statistics and UDP loopback tests, the Windows runner downloads two Xray versions, verifies their SHA-256 digests and keeps them outside the release bundle. To repeat these checks locally, set `TROS_TEST_XRAY_EXE` to the Xray 26.12.22 executable and `TROS_TEST_XRAY_LEGACY` to 26.11.9. Only compatibility checks use the older binary.

By default, tests never look for cores in your installed client. Multi-core and standalone service scenarios are skipped until you provide test directories.

Run the [integration tests](test/live_multicore_integration_test.dart) separately in a non-elevated Windows session. Point `TROS_TEST_CORES_DIR` at copies of the cores and GeoIP/GeoSite files and `TROS_TEST_RULESETS_DIR` at the `.srs` files. The IPC test runs the service binary from `native/cores/` as a separate process with a temporary data directory. The registry test uses a private temporary hive without writing to HKCU.

</details>

### License

The tros source code is available under the [MIT License](LICENSE). See [assets/licenses](assets/licenses) for third-party font and icon licenses. Each third-party core is subject to its own project's license.
