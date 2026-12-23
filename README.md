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
- examples/ — справочные копии defaults для разработчиков; daemon их не читает, в ZIP они не включаются.

## Сборка и проверки

Сборка релизного ZIP рассчитана на Linux x86_64. Требуются Rust stable, musl toolchain, jq, zip, unzip, readelf, file, sha256sum, Python 3 с модулем venv и утилиты runtime-тестов.

~~~bash
bash scripts/install-musl-tools.sh
bash scripts/build-rust-core-release.sh
~~~

Скрипт собирает sidecar, Telegram bot и management broker под x86_64-unknown-linux-musl, выполняет Rust-тесты и runtime smoke tests, формирует компактный ZIP из manifest, бинарников и необходимых scripts; README, docs, systemd templates и config examples в ZIP не включаются. Результат появляется в dist/. CI также публикует проверенный ZIP и SHA-256 как artifact на 30 дней: [GitHub Actions](https://github.com/agentnht/doh-health-monitor/actions/workflows/rust-core.yml).

### Проверка примеров и Web UI regression

Согласованность справочных копий с каноническими файлами `defaults/` проверяется так:

~~~bash
python3 scripts/test-examples.py
~~~

Regression test подсказки о reload в Web UI использует закреплённый `jsdom@26.1.0`:

~~~bash
npm install --no-save --no-package-lock --ignore-scripts --no-audit --no-fund jsdom@26.1.0
node webui-reload-hint-render-check.js "$PWD"
~~~

Обе проверки запускаются в Rust Core CI. Подробности назначения файлов в `examples/` — [examples/README.md](examples/README.md).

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

## Диагностика Runtime: SRC, SmartDNS и Quad DoH

Daemon предоставляет loopback-only HTTP endpoints:
- `GET /healthz` — liveness HTTP listener. HTTP 200 означает, что listener отвечает; это **не** подтверждение здоровья DNS upstream.
- `GET /status` — bearer-authenticated JSON snapshot. Web UI использует тот же runtime status. Токен хранится в `status-api.token` в data directory плагина; не публикуйте его и не передавайте в диагностические отчёты.

В `/status` процессы и ветки показаны независимо:

| Объект | Поля для диагностики |
|---|---|
| `src_updater` | `state`, `generation` (SHA-256 SRC), `domain_count`, число настроенных источников и ошибок, `last_update_at`, `last_error`, per-source commit/hash/check/error |
| `smartdns_prewarmer` | `state`, SRC и SmartDNS list generation/hash, число доменов списка, доменов с кандидатами и sentinel-доменов без кандидатов, число IPv4-кандидатов, последняя попытка/успех/ошибка и метрики последнего цикла |
| `smartdns` | `endpoint_health`, active IP, generation, время публикации, возраст и признак Last Known Good |
| `quad_doh` | результат последнего запроса (успех/ошибка или ещё не было запросов), счётчики запросов/успехов/ошибок, circuit breaker, bulkhead, cache и последняя ошибка |

Состояния SRC updater: `pending` — ещё нет завершённого обновления; `healthy` — последний цикл без ошибок источников; `degraded` — цикл завершился с ошибками хотя бы одного источника. SRC updater работает независимо от `smart_hosts_enabled`.

Состояния SmartDNS Prewarmer: `disabled` — Smart Hosts выключен; `pending` — ещё нет успешной публикации; `ready` — список опубликован без sentinel-доменов; `partial` — часть SRC доменов пока не имеет IPv4-кандидатов; `degraded` — последняя попытка завершилась ошибкой. Sentinel-домен — SRC hostname, для которого SmartDNS list содержит пустой набор IP (sink entry `0.0.0.0`); это не IPv4-кандидат.

Практический порядок диагностики:
1. При `src_updater.state=degraded` смотрите `src_updater.sources[].last_error` и общее `last_error`; опубликованное предыдущее SRC поколение сохраняется при сбое обновления.
2. При `smartdns_prewarmer.state=pending/partial/degraded` сравните `src_generation` и `list_generation`, число sentinel-доменов и `last_error`. Ошибка Prewarmer не означает, что SRC updater остановлен.
3. `smartdns.endpoint_health=healthy` означает, что активный SmartDNS IP получен из успешно проверенного ActiveDoH endpoint; `degraded` означает выдачу Last Known Good; `unavailable` — актуального адреса нет.
4. Quad DoH диагностируется отдельно по `quad_doh.available` (результат последнего запроса, а не lifetime-история), `circuit_breaker.state`, `retry_in_ms`, bulkhead counters и `last_error`. `false` означает, что последний запрос завершился ошибкой или запросов ещё не было; это не отдельный переключатель. Состояние Quad не меняет SRC или SmartDNS generation.

Счётчики `/status` — накопительные/текущие runtime counters, а не Prometheus exporter и не долговременная история. Для анализа динамики сохраняйте последовательные snapshots с их `updated_at`.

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

При установке нового ZIP поверх существующего плагина с активированным Telegram Bot повторно откройте `dhm` → пункт **5 — Telegram Bot** → **1 — Установить/обновить и активировать**. Этот шаг обновляет root-owned копии bot/broker и unit-файлы, затем перезапускает обе службы. Существующий `telegram-bot.env` сохраняется; Token и allowlist повторно не запрашиваются.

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
| /settings | состояние SmartDNS/ActiveDoH, SRC updater, SmartDNS Prewarmer, Quad DoH и Smart Hosts |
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
