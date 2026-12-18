# DoH Health Monitor — Rust Core

Экспериментальная Rust-реализация плагина DoH Health Monitor для LucX-UI.

**Статус:** экспериментальная ветка; production-реализация на Go остаётся в ветке main.

> Разработчикам и автоматизированным агентам: перед любыми изменениями сначала прочитать корневой [AGENTS.md](AGENTS.md). В нём зафиксированы правила работы с ветками, CI и обязательный способ запуска полного workflow.

**Версия:** 3.2.0

## Состав проекта

- rust-core/ — основной daemon: DNS/DoH, ActiveDoH, SmartDNS, Smart Hosts, HTTP API и встроенный WebUI.
- ActiveDoH + SmartDNS — единая обязательная DNS-подсистема; Smart Hosts — опциональный SRC consumer (`smart_hosts_enabled`); Quad DoH — независимая A-ветка для non-member доменов; SRC updater работает независимо.
- webui/ — исходники интерфейса, встраиваемые в Rust executable.
- telegram-bot/ — отдельный Telegram-бот для административных команд.
- rust-core/src/bin/management-broker.rs — host-level broker, который принимает ограниченные команды от бота через Unix socket.
- scripts/plugin-management.sh — основной SSH-интерфейс администратора; после установки доступен как команда dhm.
- scripts/telegram-bot-cleanup.sh — cleanup watcher, который устанавливается только при явной активации бота.
- Определения четырёх systemd units встроены в scripts/plugin-management.sh и генерируются при ручной активации.
- docs/ — документация разработчика в репозитории; в ZIP не включается.

## Сборка и проверки

Сборка релизного ZIP рассчитана на Linux x86_64. Требуются Rust stable, musl toolchain, jq, zip, unzip, readelf, file, sha256sum, Python 3 с модулем venv и утилиты runtime-тестов.

~~~bash
bash scripts/install-musl-tools.sh
bash scripts/build-rust-core-release.sh
~~~

Скрипт собирает sidecar, Telegram bot и management broker под x86_64-unknown-linux-musl, выполняет Rust-тесты и runtime smoke tests, формирует компактный ZIP из manifest, бинарников и необходимых scripts; README, docs, systemd templates и config examples в ZIP не включаются. Результат появляется в dist/. CI также публикует проверенный ZIP и SHA-256 как artifact на 30 дней: [GitHub Actions](https://github.com/agentnht/doh-health-monitor/actions/workflows/rust-core.yml).

### Изолированные функциональные тесты Telegram Bot

Python harness запускает настоящий собранный бинарник бота и подключает его к двум локальным тестовым сервисам:
- имитация Telegram Bot API на loopback HTTP;
- временный Unix-socket management broker.

Проверяются авторизация private chat и allowlist, маршрутизация команд, JSON IPC, ответы пользователю и продвижение Telegram update offset. Тест использует фиктивный токен, не обращается к Telegram и не требует root/systemd.

~~~bash
cargo test --manifest-path telegram-bot/Cargo.toml --features integration-test
cargo build --manifest-path telegram-bot/Cargo.toml --features integration-test --release
DOH_TELEGRAM_BOT_TEST_BINARY=telegram-bot/target/release/doh-health-monitor-telegram-bot \
  bash scripts/test-telegram-bot-venv.sh
~~~

Функция подмены Telegram API доступна только при compile-time feature integration-test и принимает исключительно http://127.0.0.1:<port>. Обычная release-сборка всегда использует официальный HTTPS endpoint Telegram.

Проверка состава ZIP без установки:

~~~bash
DOH_TELEGRAM_BOT_TEST_BINARY=telegram-bot/target/release/doh-health-monitor-telegram-bot \
  bash scripts/test-telegram-bot-venv.sh dist/doh-health-monitor-v3.2.0.zip
~~~

## Установка плагина и активация бота

1. Установите ZIP через LucX-UI Plugin Manager обычным способом.
2. Установка ZIP только распаковывает файлы в каталог плагина. Она **не** запускает скрипты, не создаёт systemd units, не включает bot/broker и не запрашивает Token.
3. Подключитесь к серверу по SSH и запустите существующий интерфейс управления:

   ~~~bash
   bash /usr/local/x-ui/bin/plugins/doh-health-monitor/scripts/plugin-management.sh
   ~~~

   При первом запуске установленная копия скрипта создаёт команду dhm, если имя свободно. В дальнейшем используйте dhm.

4. Выберите пункт **5 — Telegram Bot** и затем установку/активацию.
5. Скрипт проверит зависимости и наличие файлов пакета, создаст необходимые служебные учётные записи, запросит отдельный Bot Token скрытым вводом и список разрешённых Telegram user ID.
6. Только после успешной ручной активации будут установлены и запущены bot, broker и cleanup timer.

Если в ZIP отсутствуют bot/broker binaries, cleanup helper или встроенные определения units в plugin-management.sh, активация завершится безопасным отказом до регистрации служб. Не запускайте вручную бинарники из неполного пакета.

## Управление Telegram Bot через SSH

В пункте 5 меню dhm доступны:
- первичная установка и активация;
- смена отдельного Telegram Bot Token и allowlist;
- запуск, остановка и перезапуск bot и broker;
- просмотр состояния bot, broker и cleanup timer.

Для бота нужен **отдельный токен**, созданный через BotFather. Токен Telegram-бота самой LucX-UI панели использовать нельзя: независимый long polling конкурировал бы за обновления панели.

Команды бота доступны только разрешённым Telegram user ID в личном чате:

| Команда | Действие |
|---|---|
| /status | состояние плагина |
| /plugin_start | запуск плагина через LucX-UI Plugin Manager |
| /plugin_stop | остановка плагина через LucX-UI Plugin Manager |
| /plugin_restart | перезапуск плагина через LucX-UI Plugin Manager |
| /settings | состояние основной DNS-подсистемы и Smart Hosts |
| /smart_hosts_on, /smart_hosts_off | включить/выключить Smart Hosts |
| /help | справка |

## Хранение секрета и границы привилегий

- Bot Token и allowlist хранятся в файле telegram-bot.env в корне каталога плагина.
- Целевые права файла: root:doh-health-monitor-bot 0640.
- Активация требует root-owned каталог плагина без group/other write, чтобы sidecar не мог заменить файл с токеном.
- Внешняя registration для cleanup не содержит Token или allowlist.
- Bot работает от отдельного непривилегированного системного пользователя.
- Broker — отдельная host-level служба с фиксированным JSON-протоколом, проверкой peer UID и whitelist операций.
- Lifecycle sidecar остаётся под управлением LucX-UI Plugin Manager. Broker не запускает DNS executable напрямую.
- Telegram Bot не получает произвольный shell, произвольные пути или команды.

## Удаление плагина

Cleanup timer устанавливается только после ручной активации. Он проверяет наличие каталога плагина каждые пять минут и требует шесть последовательных подтверждений отсутствия, чтобы отличать uninstall от краткого окна обновления.

При подтверждённом удалении cleanup останавливает и удаляет только зарегистрированные bot/broker units, их host-level копии и созданные интеграцией учётные записи. Общие системные пакеты не удаляются. При ошибке регистрационная запись сохраняется для повторной попытки. Если бот не активировали, cleanup timer и внешняя registration не создаются.

## План управления из WebUI

Управление ботом из WebUI запланировано отдельным этапом; текущий WebUI пока не предоставляет эту функцию. Требуемый интерфейс и API-контракт описываются в [плане WebUI Telegram Bot](docs/TELEGRAM-BOT-WEBUI-PLAN.md).

## Ветка разработки

- experiment/rust-isolated — линия разработки Rust.
- main — production Go implementation; рутинная работа Rust-ветки её не изменяет.
- Не объединять экспериментальную ветку с main без отдельного решения о миграции и выпуске.

Подробности: [стратегия Rust-ветки](docs/RUST-BRANCH-STRATEGY.md), [план Telegram Bot](docs/TELEGRAM-BOT-INTEGRATION-PLAN.md), [management bridge](docs/TELEGRAM-BOT-MANAGEMENT-BRIDGE.md).
