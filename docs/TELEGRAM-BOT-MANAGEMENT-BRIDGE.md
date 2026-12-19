# Telegram Management Bridge — архитектурное решение

**Статус:** ВАРИАНТ B УТВЕРЖДЁН. Решение пользователя от 2026-12-16: отдельный host-level management broker. Детали реализации требуют проверки на целевом VPS до установки служб.  
**Ветка:** `experiment/rust-isolated`.  
**Связанный документ:** [TELEGRAM-BOT-INTEGRATION-PLAN.md](TELEGRAM-BOT-INTEGRATION-PLAN.md).

## 1. Контекст

Telegram-бот должен работать независимо от DNS sidecar. При этом:

- LucX-UI Plugin Manager остаётся владельцем жизненного цикла sidecar;
- DNS runtime не должен запускаться вторым независимым менеджером;
- отдельный Telegram-бот не использует Telegram Bot Token панели;
- бот не должен получать root-доступ или выполнять произвольные shell-команды;
- команды управления должны работать и тогда, когда sidecar остановлен, если сама операция не требует работающего sidecar.

В текущем Rust-коде уже есть loopback HTTP endpoint демона:

- `GET /healthz` — health check;
- `GET /status` — bearer-authenticated status endpoint, token хранится в `LUCX_PLUGIN_DATA/status-api.token`.

Это endpoint чтения состояния, а не полноценный management API. Временный Web UI process имеет session-authenticated endpoints конфигурации, но его bootstrap/session lifecycle предназначен для интерактивной Web UI-сессии и не является подходящим API для фонового Telegram-бота.

CLI Rust executable имеет ограниченные операции `features status`, `features status --json` и `features smart-hosts enable|disable`. Основная подсистема SmartDNS/ActiveDoH не имеет отдельного переключателя. JSON-вариант статуса объединяет конфигурационный флаг Smart Hosts с проверенными полями runtime Status API; он не создаёт независимое состояние DNS-подсистемы. Legacy `smartdns_enabled` принимается только при чтении старых конфигураций и не влияет на работу DNS.

В `scripts/plugin-management.sh` реализован root-only механизм временной авторизации в LucX-UI API для `start/stop/restart` и проверки состояния плагина. Он дополнен неинтерактивным CLI-контрактом: `--plugin-api-status`, `--plugin-api-start`, `--plugin-api-stop`, `--plugin-api-restart`. Команды не открывают меню, не принимают дополнительных аргументов и возвращают JSON с подтверждённым состоянием; ошибки завершаются ненулевым кодом. Секреты и временный admin token не входят в stdout.

## 2. Утверждённое решение

**Правило установки и активации:** ZIP, установленный через LucX-UI, только распаковывает файлы в каталог плагина. Он не запускает скрипты из ZIP, не регистрирует постоянные systemd units и не активирует bot/broker. После установки администратор вручную запускает существующий `scripts/plugin-management.sh` через SSH (обычно командой `dhm`) и выбирает установку/активацию Telegram Bot. Только этот сценарий устанавливает host-level units, создаёт защищённую конфигурацию и включает выбранные службы. Если администратор не выполнял активацию, bot/broker services и cleanup timer не должны быть установлены.

**Выбран и утверждён Вариант B — отдельный host-level management broker.** Это зафиксированное архитектурное решение пользователя от 2026-12-16, а не один из вариантов на рассмотрении. Broker является единственной привилегированной точкой управления для Telegram-бота. Возвращаться к выбору между вариантами A/B/C не требуется; дальнейшая работа должна реализовывать вариант B.

Компоненты:

1. **Telegram bot service** — отдельный непривилегированный процесс, получает Telegram updates и проверяет Telegram user ID по allowlist.
2. **Management broker service** — отдельная системная служба с минимально необходимыми привилегиями; принимает только ограниченный локальный IPC API.
3. **Rust sidecar** — продолжает работать под управлением LucX-UI Plugin Manager; предоставляет свои внутренние возможности только через явно разрешённый интерфейс.
4. **LucX-UI Plugin Manager** — единственный владелец lifecycle sidecar.
5. **plugin-management.sh** — основной SSH-интерфейс администрирования плагина. Существующее меню сохраняется; в него добавляется пункт Telegram Bot. Скрипт сохраняет существующую реализацию API авторизации и неинтерактивный CLI для разрешённых lifecycle действий.

Схема:

```text
Telegram
   |
   | отдельный Bot Token / long polling
   v
Telegram bot service (unprivileged)
   |
   | Unix socket, fixed JSON request/response
   v
Management broker service (privileged boundary)
   |                         |
   | allowlisted CLI/API     | authenticated local sidecar API
   v                         v
plugin-management.sh       Rust sidecar
   |
   v
LucX-UI Plugin Manager
   |
   v
sidecar lifecycle
```

Broker не должен напрямую запускать или останавливать DNS executable. Lifecycle sidecar передаётся существующему LucX-UI Plugin Manager через уже проверенный механизм `plugin-management.sh`.

## 3. IPC: Telegram bot → broker

### 3.1. Транспорт

Использовать Unix domain socket, предварительный путь:

`/run/doh-health-monitor/management.sock`

Путь является проектным значением и должен быть подтверждён при реализации с учётом стандартов целевой ОС.

Требования:

- каталог создаётся systemd через `RuntimeDirectory=` или эквивалент;
- socket не доступен через TCP;
- владелец socket — root (broker сейчас требует effective UID 0);
- доступ на подключение — только отдельной группе, в которую включён bot user;
- broker дополнительно проверяет peer credentials через `SO_PEERCRED` (Linux);
- запрос ограничен по размеру;
- одна команда — один JSON request и один JSON response;
- обязательны таймауты чтения и записи; ограничение времени выполнения helper — обязательный этап hardening до подключения Telegram;
- некорректный JSON, неизвестные поля, неизвестная операция и превышение лимитов отклоняются.

### 3.2. Формат запроса

Формат реализованного broker skeleton:

```json
{
  "version": 1,
  "request_id": "opaque-client-generated-id",
  "command": "plugin.status"
}
```

Ответ:

```json
{
  "ok": true,
  "request_id": "opaque-client-generated-id",
  "result": {}
}
```

Текущий broker skeleton возвращает `ok`, `request_id` и `result` при успехе; при ошибке — `ok=false` и безопасное поле `error`. Ответ не содержит токенов, секретов или необработанного stderr.

Broker должен отвергать неизвестные поля, чтобы ошибочная или будущая версия клиента не могла незаметно расширить семантику запроса.

### 3.3. Первоначальный whitelist операций

Реализованный whitelist текущего этапа:

- `plugin.status`, `plugin.start`, `plugin.stop`, `plugin.restart`;
- `settings.status`;
- `settings.smart_hosts.enable`, `settings.smart_hosts.disable`;
- `(удалено)`, `(удалено)`.

Операции настроек запускают только фиксированные подкоманды существующего Rust CLI `features`. `settings.status` возвращает конфигурационный `smart_hosts_enabled`, постоянный `dns_subsystem: "active"` и нормализованные runtime-поля: `runtime_status_available`, `smartdns_endpoint_health`, `smartdns_active`, `src_updater_state`, `smartdns_prewarmer_state`, `quad_doh_available`, `quad_doh_hostname`. CLI получает runtime-поля через loopback bearer-authenticated `/status`; broker проверяет типы и допустимые значения enum. Если runtime API недоступен, конфигурационный статус сохраняется, а runtime-поля возвращаются как недоступные/null — брокер и Telegram не подменяют их предположениями. Для совместимости с предыдущей версией CLI отсутствие `runtime_status_available` также трактуется как недоступный runtime; старый broker/CLI не должен приводить к ложному healthy status. Для записи остаются только фиксированные Smart Hosts enable/disable операции. Полный `config.set`, произвольное редактирование конфигурации, пользовательские пути/аргументы и операции с другими разделами конфигурации запрещены.

Операции `bot.start/stop/restart` через этот socket на первом этапе не предоставлять: бот не должен иметь возможность отключить сам себя командой, пришедшей через тот же канал. Управление ботом остаётся за локальным `plugin-management.sh`.

## 4. Привилегии и systemd

### 4.0. Установка, активация и удаление плагина

- ZIP installation через LucX-UI только распаковывает файлы. Никакие script hooks не запускаются, Token не запрашивается, systemd units не устанавливаются.
- Первичная установка выполняется вручную через существующий SSH menu scripts/plugin-management.sh (команда dhm), пункт 5 Telegram Bot. Отдельный пользовательский installer/menu не создаётся.
- Activation проверяет наличие bot/broker binaries, cleanup helper и встроенных определений units в `plugin-management.sh`.
- Activation проверяет systemd, нужные команды/CA bundle и runtime UID/GID sidecar; при необходимости устанавливает только недостающие пакеты из фиксированного distro allowlist.
- Отдельный Token вводится скрытым prompt дважды для подтверждения. Allowlist — положительные числовые Telegram user IDs. Token не попадает в argv, environment, stdout/stderr, broker IPC или registration.
- Bot config хранится в одном plugin-local файле `telegram-bot.env` в корне каталога плагина с owner/group/mode root:doh-health-monitor-bot 0640.
- Внешняя registration /var/lib/doh-health-monitor/telegram-bot-registration.json имеет root:root 0600, родительский каталог root:root 0700 и не содержит секретов.
- Bot/broker binaries, root-owned копия plugin-management.sh и cleanup helper копируются в /usr/local/libexec/doh-health-monitor. Bot service запускает staged bot binary от непривилегированного bot user. Plugin-local telegram-bot.env read-only bind-mounted в отдельный /run/doh-health-monitor-telegram-bot/bot.env runtime path.
- Unit files генерируются непосредственно из heredoc-определений в `plugin-management.sh` с актуальными путями и UID/GID. После регистрации включаются broker, cleanup timer и bot.
- Cleanup timer/service и registration создаются только при успешном явном activation. Если бот никогда не активировали, timer, bot/broker units и registration не существуют.

Cleanup watcher запускается каждые 5 минут и требует 6 последовательных подтверждений отсутствия plugin directory (около 30 минут). При возвращении каталога счётчик сбрасывается. После подтверждённого uninstall cleanup останавливает bot/broker, удаляет только фиксированные unit files, делает daemon-reload, удаляет root-owned copies и runtime paths, удаляет только созданные интеграцией учётные записи, затем отключает/удаляет cleanup timer/service/helper и registration последней. Общие системные пакеты не удаляются. Ошибка на основных шагах оставляет registration и watcher для повторной попытки.

### 4.1. Telegram bot service

- отдельный системный пользователь doh-health-monitor-bot без login shell;
- не root;
- config доступен только на чтение через primary group; root-owned `telegram-bot.env` имеет mode 0640; systemd bind-mounts его read-only в bot RuntimeDirectory, чтобы bot не зависел от traversal permissions plugin directory;
- доступ к management socket через SupplementaryGroups=doh-health-monitor-management;
- не имеет доступа к Panel API admin token или прямых root capabilities;
- запускается после сети; systemd Wants/After задаёт запуск broker раньше bot, но bot не привязан к sidecar lifecycle;
- Restart=on-failure;
- stop/restart sidecar не должен останавливать bot service.

### 4.2. Broker service

Broker — root-owned systemd service с ограниченным capability set для проверки panel-owned файлов, смены UID/GID дочернего settings CLI и назначения group socket. Broker:
- не открывает TCP listener;
- принимает только UID отдельного bot user через SO_PEERCRED;
- использует фиксированный Unix socket /run/doh-health-monitor/management.sock, mode 0660 и management group;
- не предоставляет shell API и не принимает исполняемые пути, unit names или URL от клиента;
- вызывает root-owned копию plugin-management.sh с одним фиксированным lifecycle аргументом;
- запускает settings CLI с очищенным окружением и понижением UID/GID до runtime-пользователя плагина;
- использует systemd sandboxing и ReadWritePaths только для plugin data и нужных runtime/lock paths.

Broker требует CAP_DAC_OVERRIDE, CAP_CHOWN, CAP_SETGID и CAP_SETUID: первое нужно для безопасной проверки/чтения panel-owned plugin paths при работе от root, остальные — для socket ownership и drop credentials дочернего CLI. Совместимость capability set и sandbox обязательно проверить на целевом VPS.

### 4.3. Службы и порядок запуска

Фиксированные имена:
- doh-health-monitor-management-broker.service;
- doh-health-monitor-telegram-bot.service;
- doh-health-monitor-telegram-bot-cleanup.service;
- doh-health-monitor-telegram-bot-cleanup.timer.

Broker и bot units включаются только при ручной активации. Bot unit имеет Wants/After на broker, но не Requires, поэтому временная ошибка broker не завершает сам bot process. Cleanup timer имеет период 5 минут и устанавливается только при activation. Ни одна из этих служб не запускает DNS executable; sidecar lifecycle остаётся у LucX-UI Plugin Manager.

### 4.4. Проверка системных зависимостей при ручной активации

Работающий systemd/systemctl — обязательное условие; скрипт не устанавливает или не заменяет init system. Проверяются curl (локальный Panel API), Python 3 (JSON/registration/template helpers), getent/groupadd/useradd/usermod/userdel/groupdel, awk/grep/sed, coreutils utilities, flock/util-linux и CA bundle для HTTPS.

При отсутствии компонентов activation выбирает package manager по /etc/os-release и устанавливает только недостающие пакеты из фиксированного списка:
- Debian/Ubuntu/Linux Mint/Pop: curl, python3, passwd, coreutils, util-linux, mawk, grep, sed, ca-certificates;
- RHEL/Fedora/CentOS/Rocky/AlmaLinux/Oracle Linux: curl, python3, shadow-utils, coreutils, util-linux, gawk, grep, sed, ca-certificates;
- Alpine: curl, python3, shadow, coreutils, util-linux, gawk, grep, sed, ca-certificates, если systemd уже работает.

После установки команды и CA bundle проверяются повторно. При неподдерживаемой ОС/package manager или ошибке установки activation прекращается. Общие системные пакеты не удаляются при uninstall. ZIP extraction не запускает этот preflight.

## 5. Lifecycle sidecar через существующий механизм

В `scripts/plugin-management.sh` выделен неинтерактивный CLI-контракт:

- `--plugin-api-status`;
- `--plugin-api-start`;
- `--plugin-api-stop`;
- `--plugin-api-restart`.

Каждая команда принимает ровно один аргумент режима, не открывает интерактивное меню и выдаёт JSON-ответ с состоянием плагина. Lifecycle-команды переиспользуют `panel_api_action`, включая временную авторизацию, проверку состояния до/после операции и очистку временных данных. Broker должен вызывать скрипт только с фиксированным аргументом, без shell и без пользовательских аргументов.

Требования к реализации:

- команда проходит тот же `require_root` и `resolve_plugin_paths` preflight, что и текущий интерактивный режим;
- вызывает существующие `panel_api_begin`, `panel_api_read_plugin_state`, `panel_api_action`, `panel_api_finish`;
- не читает stdin и не открывает меню;
- выводит только ограниченный machine-readable результат;
- stderr очищается от секретов;
- возвращает ненулевой exit code при отказе API, таймауте или несоответствии ожидаемого состояния;
- не меняет существующую интерактивную семантику;
- сохраняет проверку на работающий standalone process и удаление legacy autostart, если эти проверки входят в текущий lifecycle flow;
- broker вызывает скрипт только с одним из фиксированных аргументов, без shell и без пользовательских аргументов.

Не создавать второй механизм получения admin token: переиспользовать существующий код скрипта. Не передавать временный panel token Telegram-боту или IPC-клиенту.

## 6. Доступ к Rust sidecar

Текущий `GET /status` — bearer-authenticated read-only endpoint. Он не должен автоматически расширяться до произвольного management endpoint.

На первом этапе:

- broker может читать status через существующий защищённый endpoint, если он может безопасно получить нужный status token и адрес из фактической конфигурации;
- token нельзя передавать в bot process или возвращать по IPC;
- если sidecar остановлен, runtime status помечается как недоступный;
- health endpoint остаётся health check, не каналом управления.

Для изменения конфигурации и управления runtime следует добавить отдельный версионируемый типизированный API Rust sidecar либо ограниченный CLI management contract. Этот интерфейс должен:

- иметь отдельную аутентификацию/доверенную границу, не переиспользовать публичный health endpoint;
- принимать только известные операции и типизированные значения;
- использовать общие Rust validation/apply функции;
- сохранять текущие atomic write, backup, lock и no-follow protections;
- не принимать произвольные пути или содержимое shell-команд;
- иметь тесты на авторизацию, malformed payload, unknown fields, concurrency и rollback.

Важное ограничение: sidecar API исчезает вместе с sidecar. Поэтому broker должен различать операции, которые могут выполняться без sidecar (Plugin Manager lifecycle и offline config операции через поддерживаемый CLI), и операции, которые требуют работающего sidecar.

## 7. Конфигурация и секреты

Bot Token и allowlist хранятся внутри plugin directory в корневом файле `telegram-bot.env`. При запуске systemd read-only bind-mounts этот файл в /run/doh-health-monitor-telegram-bot/bot.env; bot получает через environment только путь к runtime mount DOH_TELEGRAM_BOT_CONFIG, не сам Token. Loader открывает файл с O_NOFOLLOW, принимает regular file до 16 KiB, запрещает group-write и любые права для others, проверяет только два разрешённых ключа без дубликатов и валидирует allowlist.

При ручной активации файл `telegram-bot.env` создаётся как root:doh-health-monitor-bot 0640. Bot service читает секрет через primary group, не может его изменять; остальные пользователи не имеют доступа. Activation отклоняет symlink и проверяет owner/group/mode файла. Activation требует root-owned plugin directory без group/other write, чтобы sidecar не мог подменить root-owned secret file.

Внешняя registration находится в /var/lib/doh-health-monitor/telegram-bot-registration.json; каталог root:root 0700, файл root:root 0600. Она хранит plugin root/data path, фиксированные unit/resource names, missing-check counter и flags учётных записей, созданных интеграцией. Token и allowlist туда не записываются.

Unit definitions для bot, broker, cleanup service и cleanup timer встроены в `plugin-management.sh` и генерируются при активации с актуальными путями и проверенными UID/GID.

Bot/broker binaries и trusted helper scripts копируются в /usr/local/libexec/doh-health-monitor как root-owned files. Bot binary запускается непривилегированным bot user; plugin-local telegram-bot.env монтируется read-only в его runtime directory. Cleanup удаляет bot/broker/helper copies и systemd resources после подтверждённого удаления plugin directory.

## 8. Ошибки, повторные запросы и конкуренция

- lifecycle действия сериализуются;
- config mutation сериализуются отдельно или общей блокировкой, если могут затронуть один и тот же config;
- каждому запросу присваивается request ID;
- повтор одного request ID не должен повторно выполнять уже завершённое опасное действие в пределах ограниченного окна;
- broker возвращает явные коды: `unauthorized_peer`, `invalid_request`, `unsupported_operation`, `plugin_unavailable`, `runtime_unavailable`, `operation_timeout`, `operation_failed`;
- длительная операция имеет верхний timeout и конечное состояние;
- broker не должен считать HTTP/API acceptance успешным результатом до проверки ожидаемого plugin state;
- Telegram handler отображает пользователю результат, а не самостоятельно интерпретирует shell output.

## 9. Тестирование

Unit/integration:

- JSON schema и отклонение неизвестных полей;
- peer credentials и запрет чужого UID/GID;
- запрет TCP listener;
- ограничение размера запроса и timeout;
- allowlist операций;
- корректное отображение broker errors;
- отсутствие токенов в логах и ответах;
- безопасный запуск процесса без shell;
- сериализация параллельных lifecycle/config операций;
- idempotency/replay для request ID;
- plugin start/stop/restart через реальный тестовый adapter либо mock API;
- корректная работа, когда sidecar остановлен;
- корректная работа status/lifecycle, когда DNS runtime остановлен;
- bot service остаётся активной при stop/restart sidecar;
- uninstall через панель обнаруживается установленным cleanup timer; upgrade не должен приводить к ложному удалению служб;
- cleanup timer удаляет только ресурсы, зарегистрированные этим плагином, и не активирует службы;
- если ручная активация не выполнялась, никаких bot/broker/cleanup units нет.

На целевом VPS отдельно проверить фактический owner sidecar, panel CLI location, права на plugin data, доступность локального Panel API и совместимость systemd sandbox.

## 10. Порядок реализации утверждённого варианта B

1. [x] Добавить неинтерактивный CLI-контракт lifecycle в `plugin-management.sh`, сохранив текущий интерактивный интерфейс.
2. Спроектировать Rust broker crate/bin и IPC protocol.
3. Реализовать broker с минимальным whitelist read-only операций и lifecycle.
4. Добавить тесты IPC, peer credentials, process invocation и ошибок.
5. Добавить типизированный management API/CLI Rust для настроек и runtime.
6. Добавить Telegram bot service с отдельным Bot Token и allowlist.
7. Подключить bot к broker через Unix socket.
8. [x] Встроить systemd unit definitions в `plugin-management.sh` и добавить ручную установку/управление в существующее SSH-меню `plugin-management.sh`; установка units выполняется только после явного выбора администратора.
9. Реализовать Telegram-команды по мере готовности broker API.
10. Проверить полный lifecycle, независимость, reboot, upgrade и uninstall на целевом VPS.

## 11. Открытые технические проверки перед установкой на VPS

Эти проверки не ставят под сомнение выбор варианта B. Они нужны для безопасной настройки и установки уже утверждённой архитектуры.

1. Фактический UID/GID sidecar и владельцы `LUCX_PLUGIN_DATA`.
2. Где расположен локальный CLI LucX-UI и какой механизм выдачи временного admin token доступен при запуске broker.
3. Версия systemd и доступность systemd credentials.
4. Возможность безопасно ограничить broker отдельным пользователем с минимальным sudo/polkit helper вместо root service.
5. Какие status поля уже доступны в JSON `/status`, чтобы не создавать дублирующий endpoint.
6. Проверить на целевом VPS права доступа к plugin-local секретам и поведение файловой системы/панели при upgrade и удалении. Политика уже утверждена: подтверждённый uninstall удаляет Bot Token и allowlist вместе с каталогом плагина.

До этих проверок архитектура IPC и whitelist зафиксированы как проектное направление, но systemd ownership/permissions и конкретные пути не считаются подтверждёнными для целевого VPS.


## 12. Реализованный broker и host activation flow (2026-12-16)

В rust-core/src/bin/management-broker.rs находится отдельный бинарник doh-health-monitor-management-broker в том же Cargo package, что и sidecar. Это самостоятельный процесс; broker не является частью sidecar. Release script собирает sidecar, Telegram bot и broker binaries; ZIP содержит только manifest, binaries и необходимые scripts. Unit definitions встроены в `plugin-management.sh`, а config создаётся при SSH-активации. Python black-box tests запускают настоящий bot binary против fake Telegram API и Unix-socket broker; ZIP smoke test проверяет состав архива, отсутствие runtime Token и сохранение `telegram-bot.env` при overlay upgrade. Полный CI package/runtime pipeline прошёл успешно: musl binaries собраны, DNS runtime и host-state preservation прошли, ZIP structure и relative checksum проверены. Workflow публикует ZIP и checksum как artifact doh-health-monitor-v3.2.0-linux-amd64 на 30 дней. Установка на VPS не выполнялась. Управление из WebUI отдельно спроектировано в TELEGRAM-BOT-WEBUI-PLAN.md; broker peer/API и UI ещё не реализованы.

### Запуск

Обязательные аргументы:

- --socket ABSOLUTE_PATH;
- --plugin-management ABSOLUTE_PATH;
- --plugin-binary ABSOLUTE_PATH;
- --plugin-data ABSOLUTE_PATH;
- --plugin-uid UID;
- --plugin-gid GID;
- --allowed-uid UID;
- --socket-gid GID.

Broker требует effective UID 0. Каталог socket и каталог trusted helper должны быть root-owned и не writable для group/others. Сам helper должен быть root-owned regular file и не writable для group/others. Plugin binary должен быть regular file, принадлежать указанному runtime UID и не быть writable для group/others; plugin data directory также должен принадлежать этому UID и не быть writable для group/others. Настройки выполняются дочерним процессом с очищенным окружением, от указанного plugin UID/GID и без shell; broker не исполняет plugin binary от root. Эти UID/GID и пути должны определяться при ручной активации на целевом VPS — до этой проверки units не устанавливать. Socket создаётся с mode 0660 и заданной группой. Все пути должны быть абсолютными.

Поддерживаются --help и --version.

### Текущий JSON/IPC контракт

Один клиентский запрос на одно соединение, JSON line terminated by newline, максимум 4096 байт. Таймауты чтения/записи — 5 секунд.

Пример запроса:

```json
{"version":1,"request_id":"r1","command":"plugin.status"}
```

Объект должен содержать ровно три поля: version, request_id, command. Request ID — 1–64 ASCII символа из букв, цифр, - и _. Неизвестные поля, версии и команды отклоняются.

Broker проверяет Linux SO_PEERCRED и допускает только заданный UID. TCP listener отсутствует.

### Вызов lifecycle helper

Разрешённые команды сопоставляются с фиксированными аргументами:

| IPC command | Helper argument |
|---|---|
| plugin.status | --plugin-api-status |
| plugin.start | --plugin-api-start |
| plugin.stop | --plugin-api-stop |
| plugin.restart | --plugin-api-restart |
| settings.status | doh-health-monitor features status |
| settings.smart_hosts.enable | doh-health-monitor features smart-hosts enable |
| settings.smart_hosts.disable | doh-health-monitor features smart-hosts disable |

Lifecycle helper запускается напрямую через std::process::Command с одним фиксированным аргументом; shell command string и пользовательские аргументы не формируются. Для settings broker запускает фиксированный Rust CLI бинарник с `LUCX_PLUGIN_DATA`, очищенным окружением и понижением UID/GID до runtime-пользователя плагина. Существующий CLI выполняет проверку конфигурации, блокировку, backup и атомарную запись; broker не реализует второй редактор config.json. Для status broker извлекает `smart_hosts_enabled` и подтверждение `dns_subsystem: active` из структурированного CLI JSON; SmartDNS не представлен отдельным feature flag. При ошибке клиент получает безопасное сообщение, stderr plugin CLI не передаётся.

### Проверки

В broker добавлены unit/IPC tests для:

- полного whitelist lifecycle и settings-команд;
- строгого парсинга двух feature flags из CLI status output;
- отклонения неизвестных полей, версий, команд и некорректного request ID;
- чтения peer UID через SO_PEERCRED;
- реального socket-pair request/response с тестовым helper;
- отказа неразрешённому UID до вызова helper.

GitHub Actions run 49775835152 для commit 29d607f84ae5046f795d1339cccdaf6459f95554 завершился success: Telegram bot fmt/check/test/Clippy/release build и management broker fmt/test/Clippy/release build прошли. В тесте broker отдельно проверяется CLI output с разным количеством пробелов после `SmartDNS:`, чтобы не зависеть от выравнивания текста. Полная сборка DNS sidecar, Linux musl sidecar build, ZIP packaging, runtime preservation и package smoke tests остаются временно отключёнными до отдельного package этапа.

**Остаётся вне текущего этапа:** фактическая установка на VPS; package assembly и ZIP delivery binaries/helpers; полный runtime/config API и управление upstream/check/hosts; timeout выполнения helper, сериализация конкурентных запросов и replay cache. Сервер сейчас обрабатывает подключения последовательно. Bot и broker проверяются раздельными CI steps; полная сборка DNS sidecar и ZIP/runtime checks временно отключены.

В текущем этапе реализованы пункт 5 существующего `dhm` menu, ручная установка/управление bot и broker, dependency preflight, plugin-local секреты, внешняя registration и cleanup watcher. CI для shell syntax и bot/broker Rust checks проверяется отдельно. Полная сборка DNS sidecar и ZIP packaging пока отключены; activation из ZIP без bot/broker artifacts откажет на preflight. На VPS systemd units не устанавливались. Следующий этап — восстановить package assembly/runtime preservation, затем отдельно проверить UID/GID, пути, sandbox и upgrade/uninstall на целевом VPS.
