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

CLI Rust executable уже имеет ограниченные операции `features status`, `features smart-hosts enable|disable` и `features smartdns enable|disable`. Они требуют `LUCX_PLUGIN_DATA` и работают с конфигурацией через существующую Rust-логику.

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
- `settings.smartdns.enable`, `settings.smartdns.disable`.

Операции настроек запускают только фиксированные подкоманды существующего Rust CLI `features`. Для чтения возвращаются два типизированных boolean-поля; для записи — фиксированное имя функции и итоговое значение. Полный `config.set`, произвольное редактирование конфигурации, пользовательские пути/аргументы и операции с другими разделами конфигурации запрещены. Следующие кандидаты (`dns.status`, `runtime.health`, `upstreams.list`, изменение upstream/check/hosts) требуют отдельного контракта и тестов.

Операции `bot.start/stop/restart` через этот socket на первом этапе не предоставлять: бот не должен иметь возможность отключить сам себя командой, пришедшей через тот же канал. Управление ботом остаётся за локальным `plugin-management.sh`.

## 4. Привилегии и systemd

### 4.0. Установка, активация и удаление плагина

- ZIP package содержит bot/broker binaries, unit templates и необходимые скрипты, но их наличие в архиве не означает установку или запуск.
- Установка ZIP через LucX-UI только распаковывает файлы в каталог плагина. Она не запускает скрипты, не запрашивает токен, не устанавливает systemd units и не активирует службы.
- Первичная установка/активация выполняется администратором вручную через SSH, из существующего scripts/plugin-management.sh (обычно команда dhm). Отдельный пользовательский установщик или параллельное меню не создаются.
- Только явная SSH-активация устанавливает bot/broker units, подготавливает защищённые файлы конфигурации в каталоге плагина, создаёт внешнюю минимальную cleanup registration и устанавливает cleanup timer/service.
- Cleanup timer/service и внешняя registration располагаются вне каталога плагина, чтобы механизм очистки пережил удаление каталога. Внешняя registration не содержит Bot Token или других секретов.
- Cleanup timer только проверяет ранее зарегистрированный plugin path и очищает ранее созданные ресурсы после подтверждённого удаления. Он никогда не устанавливает, не включает и не запускает службы.
- При подтверждённом удалении cleanup останавливает/отключает только заранее allowlisted зарегистрированные units; удаляет принадлежащие интеграции unit files и выполняет daemon-reload; удаляет скопированные host-level binaries/helper scripts; удаляет plugin-local конфигурацию/секреты вместе с каталогом плагина (unlink не гарантирует secure erase); удаляет созданных специально пользователя/группу только если они больше нигде не используются; удаляет runtime paths; внешнюю registration удаляет последней.
- Если cleanup завершается ошибкой, registration сохраняется для повторной попытки. Очистка идемпотентна.
- Отсутствие каталога в одном цикле не считается uninstall: применяется grace period и несколько последовательных проверок; обнаружение каталога сбрасывает счётчик. Это защищает upgrade от ложной очистки.
- Если ручная активация никогда не выполнялась, cleanup timer, bot/broker units и registration не существуют — удалять нечего.

### 4.1. Telegram bot service

- отдельный системный пользователь без login shell;
- не root;
- доступ к Bot Token и allowlist только на чтение через supplementary group; рекомендуемые права `root:doh-health-monitor-bot` `0640`, каталог конфигурации `root:doh-health-monitor-bot` `0750`;
- доступ к management socket через отдельную группу;
- не имеет доступа к Panel API admin token;
- не имеет прямого доступа к `LUCX_PLUGIN_DATA`, если он не требуется для отдельной read-only функции;
- `Restart=on-failure`;
- запускается после сети и после broker socket;
- остановка sidecar не должна останавливать bot service.

### 4.2. Broker service

Broker — привилегированная граница. По умолчанию рассматривать root-owned systemd service, но ограничить его поверхность:

- не открывать TCP listener;
- принимать только соединения от разрешённого bot user/group;
- не предоставлять shell API;
- не принимать исполняемые пути, имена systemd unit или URL от клиента;
- все исполняемые файлы задавать абсолютными путями и фиксировать в коде/конфигурации администратора;
- запускать процессы без shell через аргументы;
- задавать очищенное окружение и явный allowlist env;
- ограничивать stdout/stderr и время выполнения;
- сериализовать lifecycle и config mutation операции общей блокировкой;
- не возвращать клиенту необработанные stderr и данные авторизации;
- использовать systemd sandboxing, где оно совместимо с локальным Panel CLI/API и доступом к данным плагина.

Root здесь нужен только как граница для вызова существующего panel-management механизма и чтения/изменения разрешённых ресурсов. Возможность запустить broker под отдельным пользователем с узким sudo/polkit helper следует проверить на целевой панели; это предпочтительнее, если не ломает текущий CLI auth flow.

### 4.3. Службы и порядок запуска

Предварительные имена:

- `doh-health-monitor-management-broker.service`;
- `doh-health-monitor-telegram-bot.service`;
- `doh-health-monitor-cleanup.service`;
- `doh-health-monitor-cleanup.timer`.

Эти units копируются/регистрируются только при ручной активации из SSH-меню, а не при распаковке ZIP.

Broker создаёт runtime directory/socket. Bot service зависит от готовности socket, но не от запуска sidecar.

Broker не должен требовать, чтобы sidecar был активен для `plugin.status` и lifecycle команд. Операции runtime/config, которым нужен работающий sidecar, должны возвращать отдельный статус `runtime_unavailable`, а не зависать.

Автозапуск бота и автозапуск sidecar остаются независимыми.

## 4.4. Проверка системных зависимостей при ручной активации

Dependency preflight выполняется только по явной SSH-команде активации, до установки/регистрации/запуска bot и broker units. ZIP extraction не запускает проверку и не устанавливает пакеты.

Скрипт определяет поддерживаемый дистрибутив и package manager, проверяет systemd/systemctl, CA certificates и фактические runtime-зависимости поставляемых binaries/scripts. Отсутствующие зависимости разрешено устанавливать только из фиксированного allowlist для поддерживаемой ОС/package manager; после установки выполняется повторная проверка. Нельзя формировать имена пакетов из пользовательского ввода, Telegram-команд или произвольной конфигурации.

При неподдерживаемой ОС, неизвестном package manager или ошибке установки/проверки активация прекращается до запуска служб. Общие системные пакеты не удаляются при uninstall плагина. Точный package allowlist утверждается после проверки зависимостей release binaries и целевых дистрибутивов; предположительные пакеты не устанавливать.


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

Bot Token, allowlist и относящаяся к Telegram-боту конфигурация хранятся внутри каталога установленного плагина. Целевая структура:

```text
<plugin-dir>/
└── config/
    └── telegram-bot/
        ├── bot.env
        └── registration.json
```

Файл `bot.env` содержит отдельный Bot Token и Telegram user ID allowlist. Бот получает через environment только путь `DOH_TELEGRAM_BOT_CONFIG`, но не сам токен. Loader открывает файл с `O_NOFOLLOW`, принимает только regular file, ограничивает размер 16 KiB, запрещает group-write и любые права для others, отклоняет неизвестные/дублирующиеся ключи и валидирует allowlist. Ошибки не раскрывают содержимое файла.

Целевые права при ручной активации: каталог `config/telegram-bot` — `root:doh-health-monitor-bot` `0750`; `bot.env` — `root:doh-health-monitor-bot` `0640`. Bot service читает секрет через supplementary group, но не может его изменять; прочие пользователи не имеют доступа. Loader проверяет mode и тип файла. Activation script ещё должен проверять root ownership, group membership и права traversal родительских каталогов.

Plugin-local `registration.json` фиксирует параметры установки для сверки. Отдельная durable cleanup registration вне каталога содержит только plugin path, фиксированные unit/resource names и состояние проверок — без секретов. Токен не дублируется в `/etc`, не передаётся через argv/IPC и не попадает в логи.

`config/telegram-bot/bot.env.example` содержит только placeholders. Systemd template использует `@PLUGIN_ROOT@` для config path и executable; activation script обязан заменить placeholder проверенным абсолютным plugin path. Шаблон нельзя устанавливать без рендеринга.

Вне plugin directory остаются только ресурсы, необходимые для переживания удаления и последующей очистки: cleanup service/timer, минимальная registration с plugin path, фиксированными unit names и состоянием подтверждения удаления. Эта registration не содержит секретов. Runtime socket и временное состояние находятся в /run/doh-health-monitor/.

Если bot/broker binaries копируются в /usr/local/libexec/doh-health-monitor/, эти копии являются ресурсами плагина и должны удаляться cleanup. Альтернатива — запуск непосредственно из plugin directory; окончательный выбор должен учитывать поведение systemd при обновлении/удалении каталога и быть проверен на целевом VPS.

При подтверждённом удалении плагина Bot Token, allowlist и plugin-local registration удаляются вместе с остальной plugin-local конфигурацией. Сохранение токена после uninstall не предполагается.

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
8. Добавить systemd unit templates и команды установки/управления в существующее SSH-меню `plugin-management.sh`; установка units выполняется только после явного выбора администратора.
9. Реализовать Telegram-команды по мере готовности broker API.
10. Проверить полный lifecycle, независимость, reboot, upgrade и uninstall.

## 11. Открытые технические проверки перед установкой на VPS

Эти проверки не ставят под сомнение выбор варианта B. Они нужны для безопасной настройки и установки уже утверждённой архитектуры.

1. Фактический UID/GID sidecar и владельцы `LUCX_PLUGIN_DATA`.
2. Где расположен локальный CLI LucX-UI и какой механизм выдачи временного admin token доступен при запуске broker.
3. Версия systemd и доступность systemd credentials.
4. Возможность безопасно ограничить broker отдельным пользователем с минимальным sudo/polkit helper вместо root service.
5. Какие status поля уже доступны в JSON `/status`, чтобы не создавать дублирующий endpoint.
6. Проверить на целевом VPS права доступа к plugin-local секретам и поведение файловой системы/панели при upgrade и удалении. Политика уже утверждена: подтверждённый uninstall удаляет Bot Token и allowlist вместе с каталогом плагина.

До этих проверок архитектура IPC и whitelist зафиксированы как проектное направление, но systemd ownership/permissions и конкретные пути не считаются подтверждёнными для целевого VPS.


## 12. Текущая реализация broker skeleton (2026-12-16)

Сборка и тесты GitHub Actions пройдены.

В rust-core/src/bin/management-broker.rs добавлен отдельный бинарник doh-health-monitor-management-broker в том же Cargo package, что и sidecar. Это самостоятельная точка входа; broker не является частью процесса sidecar. При возобновлении package этапа broker binary и unit template должны входить в ZIP-пакет LucX-плагина. Установка/активация host-level service выполняется только вручную администратором через существующее SSH-меню plugin-management.sh; установка ZIP через панель ничего не активирует. Реализация package/install hooks и service activation отложена на время bot-only этапа.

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
| settings.smartdns.enable | doh-health-monitor features smartdns enable |
| settings.smartdns.disable | doh-health-monitor features smartdns disable |

Lifecycle helper запускается напрямую через std::process::Command с одним фиксированным аргументом; shell command string и пользовательские аргументы не формируются. Для settings broker запускает фиксированный Rust CLI бинарник с `LUCX_PLUGIN_DATA`, очищенным окружением и понижением UID/GID до runtime-пользователя плагина. Существующий CLI выполняет проверку конфигурации, блокировку, backup и атомарную запись; broker не реализует второй редактор config.json. Для status broker извлекает только две известные feature flags из CLI output и возвращает JSON booleans. При ошибке клиент получает безопасное сообщение, stderr plugin CLI не передаётся.

### Проверки

В broker добавлены unit/IPC tests для:

- полного whitelist lifecycle и settings-команд;
- строгого парсинга двух feature flags из CLI status output;
- отклонения неизвестных полей, версий, команд и некорректного request ID;
- чтения peer UID через SO_PEERCRED;
- реального socket-pair request/response с тестовым helper;
- отказа неразрешённому UID до вызова helper.

GitHub Actions run 49775835152 для commit 29d607f84ae5046f795d1339cccdaf6459f95554 завершился success: Telegram bot fmt/check/test/Clippy/release build и management broker fmt/test/Clippy/release build прошли. В тесте broker отдельно проверяется CLI output с разным количеством пробелов после `SmartDNS:`, чтобы не зависеть от выравнивания текста. Полная сборка DNS sidecar, Linux musl sidecar build, ZIP packaging, runtime preservation и package smoke tests остаются временно отключёнными до отдельного package этапа.

**Не реализовано в этом этапе:** systemd units, установка broker на VPS, полный runtime/config API, управление upstream/check/hosts, timeout выполнения helper, сериализация конкурентных запросов между несколькими клиентами и replay cache. Сервер сейчас обрабатывает подключения последовательно. Bot и broker проверяются раздельными CI steps; полная сборка DNS sidecar и ZIP/runtime checks временно отключены. Broker должен быть включён в plugin ZIP при возобновлении package/install этапа.

На текущем этапе реализован plugin-local config loader бота и обновлён bot unit template. Не реализованы: SSH activation, установка bot/broker units, проверка owner/group/parent-directory, durable cleanup registration, cleanup timer/service и рендеринг `@PLUGIN_ROOT@` в установленный unit. Следующий этап — безопасная активация через существующее меню `plugin-management.sh`, без автоматических действий при ZIP extraction. До проверки UID/GID и путей на целевом VPS systemd units не устанавливать.
