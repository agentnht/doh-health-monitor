# План внедрения Telegram-бота для DoH Health Monitor

**Статус:** вариант B утверждён 2026-12-16. Telegram bot и broker binaries, bot-local config loader, unit templates, SSH activation/management и uninstall cleanup watcher реализованы. Package assembly восстановлена: release script собирает sidecar, bot и broker, включает binaries, четыре systemd templates, cleanup helper, config example и русскую документацию в ZIP. Python venv содержит black-box harness настоящего bot binary с fake Telegram API и Unix-socket broker, а также ZIP smoke test. CI run 49787300506 успешно прошёл полный musl build, DNS runtime smoke, host-state preservation и package validation. ZIP SHA-256: fba7fd9460a0c2077e984563e32495fa48956b00b5b06b9fbd565adc07a91acd. Текущий workflow дополнительно публикует ZIP и checksum как artifact doh-health-monitor-v3.2.0-linux-amd64 на 30 дней. Установка на VPS не выполнялась.
**Целевая ветка:** `experiment/rust-isolated`.  
**Связанные компоненты:** Rust sidecar, LucX-UI Plugin Manager, `scripts/plugin-management.sh`.

Документ фиксирует архитектуру отдельного Telegram-бота, требования к управлению настройками и работой плагина, ограничения LucX-UI и последовательность внедрения. Отдельные подготовительные этапы уже реализованы; текущий статус указан ниже.


## Текущий статус реализации (2026-12-16)

- [x] Утверждён вариант B: отдельный host-level management broker.
- [x] В plugin-management.sh добавлен неинтерактивный lifecycle CLI.
- [x] Добавлен отдельный Rust binary doh-health-monitor-management-broker.
- [x] Добавлен Unix socket JSON protocol v1, SO_PEERCRED UID allowlist и whitelist plugin.status/start/stop/restart.
- [x] Добавлены IPC/security tests; GitHub Actions прошёл fmt, check, test, clippy, Linux musl build, runtime preservation и package smoke tests.
- [x] Создан отдельный crate `telegram-bot/` с long polling, private-chat фильтром и allowlist Telegram user ID.
- [x] Реализован клиент broker по Unix socket для фиксированных команд управления lifecycle плагина.
- [x] Broker расширен фиксированными операциями `settings.status`, `settings.smart_hosts.enable|disable` и `settings.smartdns.enable|disable`.
- [x] Настройки читаются/изменяются через существующий Rust CLI `features`, который использует общую блокировку, валидацию и резервное копирование `config.json`; broker запускает бинарник от UID/GID runtime-пользователя плагина, а не от root.
- [x] Реализованы Telegram-команды `/settings`, `/smart_hosts_on`, `/smart_hosts_off`, `/smartdns_on`, `/smartdns_off` вместе с lifecycle-командами; разрешены только private chats и user ID из allowlist.
- [x] Telegram bot crate прошёл fmt, check, 12 unit tests, Clippy и release build в bot-only CI.
- [x] Telegram update offset продвигается только после обработки update; при ошибке обработчика update остаётся неподтверждённым для повторной доставки.
- [x] Добавлен Python black-box harness: настоящий bot binary общается с локальным fake Telegram Bot API и временным Unix-socket broker; проверяются private-chat/allowlist, команды, IPC, ответы и update offset.
- [x] Python harness и ZIP smoke test запускаются в отдельном временном Python venv без сторонних пакетов и без доступа к production Telegram/systemd.
- [x] Добавлен отдельный план WebUI управления: активация/деактивация, token rotation, allowlist, session/CSRF и разделение peer credentials broker; реализация WebUI остаётся отдельным этапом.
- [x] Ошибка доставки ответа в Telegram не приводит к повторному выполнению уже обработанной команды; добавлены тесты на подтверждение update и retry.
- [x] Allowlist принимает только положительные числовые Telegram user ID; проверка допуска вынесена в тестируемую функцию и отклоняет групповые чаты и неразрешённых пользователей.
- [x] Подготовлены hardened systemd templates для bot, broker, cleanup service и cleanup timer.
- [x] Бот читает Bot Token и allowlist из plugin-local `config/telegram-bot/bot.env`; токен не передаётся через environment, argv, IPC или логи.
- [x] Config loader отклоняет symlink/non-regular file, превышение 16 KiB, неизвестные/дублирующиеся поля и небезопасные права.
- [x] `plugin-management.sh` получил пункт 5 Telegram Bot: первичная активация, изменение Token/allowlist, start/stop/restart и status.
- [x] SSH activation проверяет наличие shipped artifacts, systemd, runtime UID/GID и права конфигурации; создаёт dedicated bot user/group и management group.
- [x] Token вводится скрыто с повторным подтверждением; allowlist валидируется; `bot.env` создаётся как `root:doh-health-monitor-bot` `0640` в каталоге `root:doh-health-monitor-bot` `0750`.
- [x] Bot и broker binaries, а также доверенные helper scripts копируются в root-owned `/usr/local/libexec/doh-health-monitor`; bot service запускает bot binary от непривилегированного пользователя. Plugin-local `bot.env` read-only bind-mounted в отдельный `/run/doh-health-monitor-telegram-bot/` runtime directory.
- [x] Внешняя registration `/var/lib/doh-health-monitor/telegram-bot-registration.json` содержит только plugin path, фиксированные resource names и flags созданных учётных записей; режим `0600`, каталог `0700`, секретов нет.
- [x] Cleanup timer/service устанавливаются только при ручной активации. Timer повторно проверяет отсутствие plugin directory: 6 последовательных проверок с интервалом 5 минут (около 30 минут); при возвращении каталога счётчик сбрасывается.
- [x] В release script восстановлена package assembly для sidecar, bot и broker; в ZIP включаются binaries, четыре systemd templates, cleanup helper, config example и docs. CI run 49787300506 подтвердил полный состав и целостность ZIP.
- [ ] Проверить реальную установку на целевом VPS; службы на VPS не устанавливались и не запускались.
- [x] Ограниченный typed settings API broker для статуса Smart Hosts/SmartDNS и переключения этих двух настроек.
- [ ] Расширение settings API на остальные редактируемые поля конфигурации и источники DoH/health-check/hosts.
- [ ] Установка broker как host-level службы по явной команде администратора в SSH-меню.

**Поставка и активация:** финальный ZIP должен включать `bin/doh-health-monitor-telegram-bot`, `bin/doh-health-monitor-management-broker`, bot/broker/cleanup unit templates и `scripts/telegram-bot-cleanup.sh`. Package assembly сейчас временно отключён, поэтому активация из текущего ZIP завершится безопасным preflight-отказом при отсутствии этих файлов. Когда комплект появится в ZIP, распаковка по-прежнему только размещает файлы. Администратор вручную запускает `scripts/plugin-management.sh`/`dhm` и выбирает пункт 5. Только тогда устанавливаются host-level resources, запрашивается отдельный Token и включаются bot, broker и cleanup timer. Службы независимы от sidecar/DNS.

**CI текущего этапа:** CI run 49787300506 завершился success. Успешно прошли bot/broker formatting, check, unit tests, Clippy и release builds; Python black-box harness настоящего bot binary с локальными mock Telegram API и broker; полная Linux x86_64 musl-сборка sidecar/bot/broker; Rust Core runtime и host-state preservation tests; ZIP integrity и Python package smoke tests. ZIP SHA-256: fba7fd9460a0c2077e984563e32495fa48956b00b5b06b9fbd565adc07a91acd; artifact публикуется workflow на 30 дней. Установка на VPS не выполнялась. Детали IPC и service activation описаны в `TELEGRAM-BOT-MANAGEMENT-BRIDGE.md`. План управления bot из WebUI (активация/деактивация, ввод и ротация Token, allowlist, session/CSRF security) вынесен в `TELEGRAM-BOT-WEBUI-PLAN.md`; реализация WebUI API и UI — отдельный следующий этап.

## 1. Цель и границы

Нужно добавить отдельного Telegram-бота DoH Health Monitor, через которого администратор сможет:

- получать состояние плагина, DNS и upstream;
- просматривать диагностику и состояние здоровья;
- управлять работой DNS;
- изменять настройки плагина и применять их;
- выполнять разрешённые операции обслуживания.

Бот должен быть независим от DNS runtime: он должен оставаться доступным, когда DNS остановлен или сам LucX-плагин остановлен. При этом бот не должен создавать второй, конкурирующий механизм запуска DNS-процесса.

**Предпочтительный вариант на текущем этапе:** отдельный Telegram-бот с отдельным Bot Token. Интеграция команд в существующего Telegram-бота LucX-UI не входит в текущий план.

## 2. Почему нужен отдельный Telegram Bot Token

Telegram Bot API с long polling использует метод `getUpdates`. Два независимых процесса, одновременно опрашивающих один и тот же токен, будут конкурировать за обновления.

В LucX-UI уже используется собственный Telegram-бот для управления панелью. Передача токена этого бота плагину через `permissions.bot: ["telegram"]` сама по себе не подключает команды плагина к внутреннему маршрутизатору команд бота панели.

Следовательно:

- нельзя запускать второй long-polling процесс с токеном Telegram-бота панели;
- нельзя считать, что `LUCX_TELEGRAM_BOT_TOKEN` предоставляет плагину отдельного бота или интеграцию в router панели;
- для независимого бота DoH Health Monitor нужен отдельный Bot Token, созданный через BotFather;
- токен отдельного бота должен настраиваться независимо от токена LucX-UI.

Альтернативный вариант — доработка самого LucX-UI с маршрутизацией команд сторонних плагинов во встроенном боте. Это потребует изменений панели и не является выбранным вариантом.

## 3. Что уже предоставляет LucX-UI и чего не предоставляет

Ориентиром служит контракт плагинов LucX-UI (`apiVersion: 1`) и документация Plugin Manager.

### 3.1. Контракт sidecar

Плагин поставляется единым ZIP-пакетом с `manifest.json`. Plugin Manager запускает sidecar-процесс и управляет его жизненным циклом.

Переменные окружения, предусмотренные контрактом:

- `LUCX_PLUGIN_ID`;
- `LUCX_PLUGIN_VERSION`;
- `LUCX_PLUGIN_DATA`.

При соответствующем разрешении `permissions.bot: ["telegram"]` панель передаёт настроенный токен своего Telegram-бота через `LUCX_TELEGRAM_BOT_TOKEN`. Это токен встроенного бота панели, а не отдельный токен DoH-бота.

Разрешение `permissions.panelApi` может предоставить `LUCX_PANEL_TOKEN` и `LUCX_PANEL_URL` для поддерживаемых ресурсов Panel API. Доступность ресурсов определяется контрактом панели. Служебные маршруты управления плагинами и настройками панели не становятся доступными плагину через этот API.

### 3.2. Ограничение на управление жизненным циклом плагина

Плагин не должен считать, что может через свой Panel API вызвать служебные endpoints Plugin Manager для `start/stop/restart` самого себя или других плагинов.

Управление жизненным циклом выполняет Plugin Manager через собственные маршруты и пользовательскую авторизацию панели. Внешний процесс не получает эти полномочия только потому, что у него есть `LUCX_PANEL_TOKEN`.

Поэтому отдельный Telegram-бот не может просто вызвать библиотечный метод Rust или обычный Panel API и тем самым получить право запускать/останавливать sidecar. Для этого нужен отдельный, явно спроектированный привилегированный мост к существующему механизму управления.

### 3.3. Поведение Plugin Manager

Согласно изученному контракту:

- Plugin Manager управляет sidecar lifecycle;
- при остановке sidecar отправляется SIGINT, а после таймаута процесс может быть завершён SIGKILL;
- автоматический перезапуск и автозапуск плагина при старте панели не следует считать гарантированными возможностями базового контракта;
- фактический способ запуска sidecar (дочерний процесс или transient systemd unit) зависит от реализации панели;
- нельзя предполагать, что sidecar работает от root;
- нельзя предполагать, что каталог данных sidecar принадлежит root или доступен отдельной системной службе.

Эти свойства необходимо повторно сверить с целевой версией LucX-UI при реализации.

## 4. Существующее управление плагином через скрипт

`README.md` описывает `scripts/plugin-management.sh` как основной SSH-интерфейс администрирования установленного плагина. При первом запуске установленной копии скрипт создаёт `/usr/local/bin/dhm` (если путь свободен); далее меню запускается командой `dhm`. Главное меню уже объединяет диагностику, Web UI, Smart Hosts/SmartDNS и управление LucX-UI API/autostart. Telegram Bot должен быть добавлен в это же меню отдельным пунктом. Не создавать параллельный пользовательский установщик или второе меню.

В ветке уже есть `scripts/plugin-management.sh`. Его текущий механизм управления через LucX-UI важен как образец и должен быть переиспользован, а не заменён вторым независимым менеджером DNS-процесса.

Скрипт выполняется с root-правами и содержит управление плагином через локальный API панели:

- `panel_api_action` поддерживает `start`, `stop`, `restart`;
- перед запросом скрипт получает временный admin API token через локальный CLI панели;
- читает состояние через `/plugins/$PLUGIN_ID/status`;
- вызывает соответствующее действие через `/plugins/$PLUGIN_ID/$action`;
- ожидает требуемого состояния;
- временные данные авторизации очищаются, токен отзывается или ротируется согласно текущей реализации;
- предусмотрены блокировка параллельных операций и обработка ошибок.

Скрипт также управляет автозапуском плагина после старта VPS:

- устанавливает systemd unit `doh-health-monitor-panel-autostart.service`;
- unit запускает тот же скрипт с аргументом `--panel-api-start-on-boot`;
- unit ожидает `network-online.target` и `x-ui.service`;
- обработчик ждёт доступности API панели, проверяет состояние плагина и запускает его через API, если он остановлен;
- предусмотрены включение, отключение и просмотр состояния автозапуска;
- удаляется legacy standalone autostart, чтобы не было двух менеджеров DNS runtime.

Ключевой принцип существующей схемы: systemd unit не запускает DNS executable напрямую. Он вызывает LucX-UI API, а сам DNS-процесс остаётся под управлением Plugin Manager.

**Это поведение необходимо сохранить.** Telegram-бот не должен напрямую запускать DNS executable, создавать конкурирующий systemd unit для DNS или обходить Plugin Manager.

## 5. Предлагаемая архитектура

### 5.0. Подготовленные systemd unit templates

Bot unit template использует `DOH_TELEGRAM_BOT_CONFIG=@PLUGIN_ROOT@/config/telegram-bot/bot.env` и `ExecStart=@PLUGIN_ROOT@/bin/doh-health-monitor-telegram-bot`. Это шаблон: activation script обязан заменить `@PLUGIN_ROOT@` на проверенный абсолютный plugin path до установки. Сам template не установлен и не активирован.

При ручной активации unit files копируются в `/etc/systemd/system/`. Бинарники могут запускаться непосредственно из каталога плагина либо копироваться в фиксированный host-level каталог; при втором варианте cleanup обязан удалить эти копии. Окончательный вариант выбирается и проверяется на целевом VPS с учётом обновления/удаления plugin directory. Конфигурация и секреты при этом остаются plugin-local.

### 5.1. Отдельная служба Telegram-бота

Бот запускается как отдельная systemd service, независимо от sidecar и DNS runtime. Сам факт распаковки ZIP не запускает бот и не устанавливает/не включает его unit. Активация возможна только после явного действия администратора в SSH-меню `dhm`.

Предварительное имя unit:

`doh-health-monitor-telegram-bot.service`

Ожидаемые свойства:

- отдельный процесс;
- отдельный Telegram Bot Token;
- запуск после инициализации сети;
- `Restart=on-failure` или эквивалентная политика восстановления;
- работа при остановленном DNS;
- работа при остановленном sidecar-плагине, насколько это возможно для команд, не требующих доступа к runtime;
- отсутствие зависимости от жизненного цикла sidecar как от родительского процесса.

Бот устанавливается и обслуживается через `scripts/plugin-management.sh`, по аналогии с уже существующим управлением автозапуском. Однако бот — самостоятельная системная служба, а не дочерний процесс sidecar.

### 5.2. Утверждённое размещение конфигурации и секретов

Bot Token и allowlist хранятся внутри каталога установленного плагина: удаление каталога через LucX-UI должно удалять секреты вместе с плагином. В репозитории есть config/telegram-bot/bot.env.example; реальный bot.env создаётся только при ручной SSH-активации и никогда не включается в ZIP.

Целевая структура:

\`\`\`text
<plugin-dir>/
├── bin/
│   ├── doh-health-monitor
│   ├── doh-health-monitor-telegram-bot
│   └── doh-health-monitor-management-broker
├── config/telegram-bot/
│   ├── bot.env.example
│   └── bot.env                 # создаётся только при SSH activation
├── systemd/
│   ├── doh-health-monitor-telegram-bot.service
│   ├── doh-health-monitor-management-broker.service
│   ├── doh-health-monitor-telegram-bot-cleanup.service
│   └── doh-health-monitor-telegram-bot-cleanup.timer
└── scripts/
    ├── plugin-management.sh
    └── telegram-bot-cleanup.sh
\`\`\`

Бот читает Token и allowlist из файла через DOH_TELEGRAM_BOT_CONFIG, содержащий только путь. Loader открывает файл с O_NOFOLLOW, принимает regular file до 16 KiB, запрещает group-write и любые права для others, проверяет два разрешённых ключа без дубликатов и валидирует allowlist. Целевые права: каталог config/telegram-bot — root:doh-health-monitor-bot 0750; bot.env — root:doh-health-monitor-bot 0640. SSH activation создаёт/задаёт эти owner/group/mode и отклоняет symlink для конфигурационных каталогов/файла. Поведение владельца и прав родительского plugin directory всё ещё требуется проверить на целевом VPS.

**Внешнее исключение:** cleanup timer/service, cleanup helper и минимальная durable registration располагаются вне каталога плагина, иначе они исчезнут вместе с ним. Registration находится в /var/lib/doh-health-monitor/telegram-bot-registration.json, каталог — root:root 0700, файл — root:root 0600. В ней только plugin root/data path, фиксированные unit names, счётчик отсутствия каталога и flags системных учётных записей, созданных интеграцией. Token и allowlist не дублируются наружу.

При ручной активации bot/broker binaries копируются в root-owned /usr/local/libexec/doh-health-monitor/; туда же копируются root-owned экземпляр plugin-management.sh и cleanup helper. Bot service запускает bot binary от непривилегированного пользователя; plugin-local bot.env read-only bind-mounted в /run/doh-health-monitor-telegram-bot/bot.env. Все host-level копии удаляются cleanup. Socket — /run/doh-health-monitor/management.sock.

### 5.3. Управление ботом через plugin-management.sh

Пользовательский SSH-интерфейс остаётся единым: существующий scripts/plugin-management.sh/команда dhm. В главное меню добавлен пункт 5 Telegram Bot. Отдельный пользовательский установщик или параллельное меню не создаются.

Вложенное меню реализует:
- первичную установку/активацию bot, broker и cleanup watcher;
- изменение отдельного Bot Token и allowlist;
- start/stop/restart bot и broker;
- status bot, broker и cleanup timer.

Token вводится через скрытый SSH prompt дважды для подтверждения. Он не передаётся через argv/environment, не выводится в stdout/stderr и сохраняется атомарно в plugin-local bot.env. Allowlist принимается как положительные числовые Telegram user ID.

Активация сначала проверяет комплект файлов в установленном ZIP, наличие работающего systemd и runtime UID/GID sidecar. Если обязательных bot/broker binaries или templates нет, установка останавливается до создания служб. Скрипт копирует broker и trusted helper scripts в фиксированный root-owned libexec directory, рендерит unit templates только с проверенными абсолютными путями, устанавливает units в /etc/systemd/system, создаёт внешнюю registration и затем включает broker, cleanup timer и bot. Stop не отключает cleanup timer. Все операции доступны только root через SSH.

### 5.4. Удаление плагина без uninstall hook панели

LucX-UI удаляет каталог плагина, но в текущем контракте нет подтверждённого plugin-provided uninstall hook. Поэтому только при ручной активации устанавливается независимый host-level cleanup timer/service. Если бот ни разу не активировали, timer, services и registration не создаются — удалять нечего.

Timer запускает cleanup helper каждые 5 минут. Отсутствие каталога в одном цикле недостаточно: требуется 6 последовательных отрицательных проверок (около 30 минут). Если каталог снова появляется, счётчик сбрасывается. Это защищает от короткого окна при upgrade; реальное поведение обновления ZIP ещё нужно проверить на целевом VPS.

После подтверждённого удаления helper:
1. Останавливает/отключает только фиксированные bot и broker units.
2. Удаляет их unit files и выполняет systemctl daemon-reload.
3. Удаляет root-owned broker/helper copies и runtime socket/directory.
4. Удаляет bot user/group и management group только если registration подтверждает, что их создала интеграция.
5. Отключает cleanup timer, удаляет cleanup service/timer и cleanup helper.
6. Удаляет внешнюю registration последней.

Cleanup не устанавливает и не активирует службы, не удаляет общие системные пакеты и не трогает DNS sidecar unit. При ошибках на основных шагах registration и cleanup watcher сохраняются для повторной попытки. Удаление plugin-local файла означает unlink, а не гарантированное криптографическое стирание на всех файловых системах.

### 5.5. Проверка и установка системных зависимостей

Dependency preflight выполняется только при явной ручной активации, после проверки наличия bot/broker artifacts и до создания/запуска служб. Работающий systemd/systemctl — обязательное условие; скрипт не пытается заменить init system или устанавливать systemd на хост.

Проверяются curl (локальный Panel API), Python 3 (JSON/registration/template helpers), getent/groupadd/useradd/usermod/userdel/groupdel, awk/grep/sed, coreutils utilities, flock/util-linux и системный CA bundle для HTTPS. Если что-либо отсутствует, скрипт определяет ID дистрибутива и устанавливает только недостающие пакеты из фиксированного списка:
- Debian/Ubuntu/Linux Mint/Pop: curl, python3, passwd, coreutils, util-linux, ca-certificates;
- RHEL/Fedora/CentOS/Rocky/AlmaLinux/Oracle Linux: curl, python3, shadow-utils, coreutils, util-linux, ca-certificates;
- Alpine: соответствующие curl, python3, shadow, coreutils, util-linux, ca-certificates (только если на хосте действительно работает systemd).

После установки наличие команд и CA bundle проверяется повторно. При неподдерживаемой ОС/package manager или ошибке preflight активация прекращается. Общие системные пакеты никогда не удаляются при uninstall.

### 5.4. Обязательный management bridge

Это ключевая часть архитектуры, которую нельзя считать решённой одной общей Rust-библиотекой.

Бот работает отдельно от sidecar, а Plugin Manager владеет жизненным циклом sidecar. Поэтому бот должен иметь безопасный способ запросить действия над DNS и конфигурацией, не запуская DNS самостоятельно и не обращаясь к закрытым служебным endpoints панели.

Рассматриваемые варианты:

**Вариант A — локальный Unix socket / IPC sidecar.**

Sidecar предоставляет ограниченный локальный API для чтения состояния, диагностики и изменения настроек. Telegram-бот обращается к нему через Unix socket.

Преимущества:
- логика DNS и конфигурации остаётся рядом с Rust sidecar;
- можно использовать единый management layer;
- API можно ограничить конкретными операциями.

Ограничение:
- когда Plugin Manager останавливает sidecar, socket исчезает;
- через такой socket нельзя запустить остановленный sidecar;
- для команд, требующих работающего sidecar, бот должен корректно сообщать о недоступности;
- для запуска sidecar всё равно нужен отдельный разрешённый механизм взаимодействия с Plugin Manager.

**Вариант B — отдельный host-level management broker (утверждён).**

Отдельная системная служба предоставляет боту ограниченный Unix socket API. Broker выполняет разрешённые операции и взаимодействует с LucX-UI через уже существующий механизм локального CLI/API и временной авторизации, аналогичный `plugin-management.sh`. Бинарник broker и unit template должны входить в ZIP плагина как файлы. Распаковка ZIP не устанавливает и не активирует broker service: установка unit и запуск службы выполняются только при явной ручной активации администратором через SSH-меню `plugin-management.sh`.

Преимущества:
- broker остаётся доступен, когда sidecar остановлен;
- можно централизовать права и валидацию;
- можно использовать существующий механизм запуска/остановки плагина;
- бот не получает root и не выполняет произвольные shell-команды.

Требования безопасности:
- Unix socket с ограниченными владельцем и группой;
- строгий whitelist операций;
- проверка и валидация всех аргументов;
- никаких произвольных команд, путей или shell-фрагментов от Telegram;
- временные административные токены не передаются боту и не логируются;
- broker не должен превращаться в универсальный root RPC;
- операции с изменением состояния должны иметь понятные результаты, таймауты и обработку повторных запросов.

**Вариант C — вынести DNS runtime в отдельную host service.**

DNS runtime запускается отдельной системной службой, а LucX sidecar становится управляющей интеграцией с панелью.

Это архитектурно более крупное изменение. Оно требует отдельного согласования контракта с LucX-UI и пересмотра текущего владения DNS lifecycle. В рамках текущего плана этот вариант не выбирается без отдельного решения.

### 5.5. Зафиксированное направление

Management bridge утверждён: используется отдельный ограниченный host-level broker. Повторное согласование варианта не требуется. Broker использует существующий механизм `plugin-management.sh` / локальный API панели для lifecycle-операций и предоставляет строго ограниченный IPC интерфейс. Его бинарник поставляется внутри ZIP плагина, но сама распаковка ZIP не устанавливает и не активирует службу. Broker unit устанавливается/обновляется только при явной ручной активации через SSH-меню `plugin-management.sh`.

При этом нельзя просто запускать shell-скрипт с произвольными аргументами из обработчика Telegram-команды. Нужен фиксированный API операций и безопасная модель прав.

Для операций, требующих доступа к внутреннему состоянию sidecar, broker должен использовать отдельный IPC с sidecar или явно сообщать, что sidecar недоступен. Конкретный протокол, список методов и модель владения конфигурацией остаются предметом следующего этапа проектирования.

## 6. Единый Rust management layer

Логику управления DNS и настройками следует вынести в общий Rust management layer, используемый всеми интерфейсами:

- CLI;
- Web UI;
- Telegram-бот;
- внутренние механизмы sidecar.

Предполагаемые обязанности слоя:

- чтение текущего состояния;
- чтение и валидация конфигурации;
- изменение настроек через типизированные операции;
- применение конфигурации;
- перезагрузка необходимых компонентов;
- start/stop DNS в рамках согласованной модели владения процессом;
- диагностика и сбор статуса;
- создание и восстановление резервной копии конфигурации.

Обработчики Telegram-команд не должны самостоятельно редактировать файлы конфигурации или реализовывать отдельные алгоритмы управления. Они должны вызывать ограниченные методы management API.

Важно: общая Rust-библиотека унифицирует бизнес-логику, но сама по себе не даёт отдельному процессу прав на управление Plugin Manager. Межпроцессное взаимодействие и привилегии решаются management bridge/broker, описанным выше.

## 7. Предварительный набор Telegram-команд

Названия ниже предварительные; окончательный интерфейс и права доступа нужно согласовать до реализации.

### 7.1. Информация и диагностика

- `/status` — общее состояние плагина и служб;
- `/dns` — состояние DNS runtime;
- `/upstreams` — upstream и их состояние;
- `/health` — сводка здоровья и диагностика;
- `/botstatus` — состояние отдельной службы бота;
- `/help` — справка.

### 7.2. Управление DNS

Предлагаемые команды:

- `/dns_start`;
- `/dns_stop`;
- `/dns_restart`.

Не использовать для управления DNS команды `/start` и `/stop`: `/start` имеет стандартное значение в Telegram как команда начала взаимодействия с ботом. Управление DNS лучше обозначить отдельным namespace `/dns_*` или реализовать через inline keyboard.

Операции должны идти через management bridge и существующий механизм владения DNS lifecycle. Бот не должен напрямую запускать бинарник или обходить Plugin Manager.

### 7.3. Настройки и обслуживание

- `/settings` — просмотр доступных настроек;
- `/set` — изменение разрешённой настройки с валидацией;
- `/reload` — применение/перезагрузка конфигурации в рамках поддерживаемого runtime;
- `/backup` — создание резервной копии конфигурации;
- `/botrestart` — перезапуск отдельной службы бота, если это разрешено политикой доступа.

Для опасных или потенциально разрушающих операций требуется подтверждение. Следует предусмотреть понятные сообщения об ошибке, результате и текущем состоянии. Не показывать секреты в ответах.

## 8. Авторизация и безопасность

Бот должен быть закрытым административным интерфейсом, а не публичным ботом.

Минимальные требования:

- allowlist Telegram user ID;
- отказ всем пользователям, которых нет в allowlist;
- не считать username достаточным идентификатором;
- хранить allowlist отдельно от Bot Token;
- поддержать безопасное добавление/удаление разрешённых пользователей локальным администратором;
- не принимать команды управления до успешной проверки пользователя;
- ограничить частоту команд и корректно обрабатывать повторные запросы;
- подтверждать критические действия;
- не передавать Bot Token, panel token или другие секреты в сообщения Telegram;
- не логировать секреты и полные заголовки авторизации;
- валидировать все значения настроек на стороне management layer, а не только в Telegram UI.

Бот не должен предоставлять произвольный shell, произвольное чтение/запись файлов или универсальный root-доступ.

## 9. Автозапуск и независимость

Служба бота должна запускаться независимо от DNS-плагина:

- после доступности сети;
- с политикой автоматического восстановления после аварийного завершения;
- без зависимости от того, запущен ли DNS;
- без зависимости от того, запущен ли sidecar, для команд, которые могут обслуживаться broker;
- без запуска DNS executable напрямую.

Автозапуск DNS-плагина и автозапуск Telegram-бота — разные механизмы и должны иметь отдельные статусы и команды управления.

Существующий `doh-health-monitor-panel-autostart.service` продолжает отвечать только за запуск плагина через LucX-UI API. Новый unit отвечает только за Telegram-бота. Нельзя объединять их в одну службу или делать запуск бота условием запуска DNS.

## 10. Этапы внедрения

Рекомендуемая последовательность:

1. [x] **Архитектурный контракт.** Отдельный Bot Token, независимая служба и вариант B утверждены.
2. [x] **Broker skeleton.** Реализованы Unix socket, peer UID check и фиксированный lifecycle whitelist.
3. [x] **Начальный Telegram Bot core.** Создан отдельный crate с long polling, allowlist, private-chat фильтром и командами plugin lifecycle.
4. [x] **Plugin-local secrets.** Config loader, SSH token prompt, file permissions and external cleanup registration implemented.
5. [x] **Manual activation integration.** Existing `dhm` menu now installs/renders bot, broker and cleanup units only after explicit admin action.
6. [x] **Cleanup watcher.** Repeated plugin-directory checks and fixed-resource cleanup implemented; target-host upgrade behavior still needs validation.
7. **Package delivery.** Restore build/package CI and include bot/broker binaries, unit templates and helper in ZIP; validate runtime preservation.
8. **Плагинная поставка и регрессионные проверки.** После завершения bot-focused этапа вернуть сборку sidecar, упаковку ZIP, runtime preservation и package smoke tests.
9. **Команды статуса и диагностики.** Реализовать `/status`, `/dns`, `/upstreams`, `/health`, `/botstatus`, `/help`.
10. **Команды управления DNS.** Реализовать start/stop/restart только через утверждённый bridge и lifecycle-механизм.
11. **Настройки и применение.** Реализовать чтение/изменение настроек, валидацию, применение и резервное копирование.
12. **Тестирование, документация и выпуск.** Проверить права, восстановление после сбоев, обновление и удаление.

## 11. Критерии приёмки

### Установка и жизненный цикл

- ZIP installation только размещает файлы; она не активирует бота, не устанавливает units и не запрашивает токен;
- первичная установка/активация bot и broker выполняется вручную через существующее SSH-меню `scripts/plugin-management.sh` (`dhm`);
- служба бота запускается независимо от DNS;
- остановка sidecar не останавливает службу бота;
- остановка DNS не останавливает службу бота;
- перезагрузка VPS корректно восстанавливает службу бота, если автозапуск включён;
- при штатном upgrade plugin-local конфигурация сохраняется механизмом обновления пакета; cleanup использует grace period и повторные проверки, чтобы временное отсутствие каталога не считалось uninstall;
- подтверждённое удаление каталога приводит к удалению plugin-local Bot Token и allowlist вместе с остальной конфигурацией;
- внешняя cleanup registration не содержит секретов и удаляется последней после успешной очистки.

### Функциональность

- бот показывает состояние DNS, upstream и диагностику;
- бот может выполнять разрешённые операции управления DNS;
- бот может изменять только предусмотренные настройки;
- изменения проходят общую валидацию и применяются через единый management layer;
- ошибки недоступности sidecar, broker или панели возвращаются пользователю корректно;
- команды бота не конфликтуют с командами встроенного Telegram-бота LucX-UI.

### Безопасность

- используется отдельный Bot Token;
- пользователь вне allowlist не может выполнять команды;
- токены не попадают в логи или ответы;
- бот не имеет произвольного shell-доступа;
- broker принимает только whitelist операций;
- бот не запускает DNS executable напрямую;
- lifecycle sidecar остаётся под управлением LucX Plugin Manager.

### Надёжность

- параллельные команды не приводят к конфликтующим изменениям;
- длительные операции имеют таймауты и понятный результат;
- повторные запросы не создают неконтролируемых побочных эффектов;
- аварийное завершение бота приводит к автоматическому восстановлению службы;
- состояние и логи позволяют диагностировать ошибки.

## 12. Оставшиеся задачи реализации

1. Восстановить package build/ZIP assembly и добавить bot/broker binaries, все unit templates и cleanup helper в ZIP; сейчас package этап намеренно отключён.
2. Проверить preservation plugin-local bot.env при upgrade и ложные срабатывания 30-минутного cleanup grace period.
3. Проверить реальный UID/GID sidecar, panel CLI location, права plugin data и systemd sandbox на целевом VPS.
4. Настроить отдельный Telegram Bot Token и allowlist на целевом VPS через SSH prompt.
5. Расширить Telegram API на остальные настройки, upstream/check/hosts и diagnostics; определить подтверждения опасных действий.
6. Выполнить целевой deployment только после отдельного разрешения пользователя.

SSH activation и cleanup integration реализованы в репозитории, но фактическая активация на VPS не выполнялась. Пока ZIP не включает bot/broker artifacts, пункт активации намеренно откажет на preflight.

## 13. Принципы, которые нельзя нарушать

- Отдельный Telegram-бот использует отдельный Bot Token.
- Telegram-бот — отдельная системная служба, а не дочерний процесс sidecar.
- Бот должен оставаться доступным при остановленном DNS.
- DNS runtime и sidecar остаются под управлением согласованного механизма; второй независимый менеджер DNS не создаётся.
- Нельзя запускать DNS executable напрямую из Telegram handler.
- Нельзя считать, что Panel API token плагина даёт доступ к служебным маршрутам Plugin Manager.
- Нельзя передавать боту произвольный shell или root-команды.
- Общий Rust management layer не заменяет IPC и модель привилегий.
- `LUCX_PLUGIN_DATA` нельзя автоматически считать подходящим постоянным хранилищем отдельной системной службы.
- Автозапуск бота и автозапуск плагина — независимые механизмы.
- `plugin-management.sh` остаётся единственным пользовательским SSH-интерфейсом управления; отдельное меню/установщик не создаётся.
- Установка ZIP не запускает post-install scripts и не регистрирует постоянные systemd units; activation — только по явному действию администратора через SSH.
