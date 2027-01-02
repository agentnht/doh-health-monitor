# План-график и журнал реализации автономного продукта

**Ветка:** `experiment/rust-quad-doh-integration`
**Спецификация продукта:** [PRODUCT-DESCRIPTION.md](PRODUCT-DESCRIPTION.md)
**Текущий этап:** 0 — инвентаризация и согласование контракта продукта
**Общий статус:** в работе

> Основной принцип: устраняем зависимость от среды распространения, а не возможности самого продукта. Сохраняем существующие DNS-функции, администрирование, транзакционное обновление и восстановление, механизмы сохранения конфигурации при миграции и дополнительные компоненты, если их изменение отдельно не согласовано.

## 1. Правила ведения работ

Этот документ — постоянный журнал перехода на автономную поставку. Существенные результаты каждого пакета работ фиксируются здесь в той же ветке.

Для каждой задачи указываются статус, подтверждение в исходниках, принятые решения, изменённые файлы, коммит, конкретные проверки, запуск CI и фактически полученный результат. Наличие теста в репозитории или сам факт запуска workflow не доказывают успешное прохождение проверки.

Статусы: **не начато**, **в работе**, **заблокировано**, **выполнено**.

Задача считается выполненной только после достижения критерия приёмки и появления проверяемого подтверждения. Соблюдать AGENTS.md и правила ветки/CI. Для изменений только Markdown использовать docs-only.yml; изменения исходников, скриптов, манифестов, конфигурации или workflow требуют соответствующих полных проверок. Нельзя удалять или ослаблять тесты ради зелёного CI.

Нельзя упрощать автономную поставку за счёт незаметного исключения возможностей продукта. Любое предлагаемое удаление функций или изменение поведения требует отдельного явного решения.

## 2. Согласованные границы продукта

| Тема | Договорённость |
|---|---|
| Идентичность продукта | DoH Health Monitor — самостоятельный Linux-продукт без интеграции с панелью или зависимости от сторонних приложений. |
| Сохранение возможностей | Сохраняем runtime, администрирование, транзакции обновления/восстановления, host helpers, управление службами, last-good и config-generation recovery, Telegram Bot и Management Broker. Пользовательский backup/restore продукта не входит в v1. |
| Сторонние приложения | Не являются частью архитектуры или обязательными runtime-зависимостями DoH Health Monitor. Продукт самостоятельно устанавливается, запускается, обновляется, администрируется и удаляется. |
| Xray | Внешняя система. DNS-маршрутизацию оператор настраивает независимо от DoH Health Monitor. Продукт может выполнять диагностические проверки Xray только для чтения; он не управляет Xray и не меняет его конфигурацию. |
| Первая автономная платформа | Только обычный Linux x86_64; baseline первой версии — Ubuntu 24.04.5 LTS x86_64 с systemd. OpenWrt и Entware не входят в v1; их layout и init adapters не проектируются в рамках этого выпуска. |
| Первая автономная платформа | Текущая реализация и выпуск ориентированы на Linux x86_64. Конкретную ОС и контракт init/service manager необходимо согласовать на этапе 0. |
| Стратегия архитектуры | Адаптировать существующую реализацию и её границы; не переписывать продукт с нуля. |

## 3. Общая последовательность этапов

| Этап | Статус | Условие завершения |
|---|---|---|
| 0. Инвентаризация и контракт продукта | **В работе** | Полная карта компонентов и ресурсов, владельцев и жизненного цикла; согласованные автономные пути и интерфейсы, контракт поставки, предположения о службах/init и политика миграции. |
| 1. Автономная идентичность и пути Rust Core | Не начат | Rust Core и CLI работают без обязательных переменных LUCX_* и установки панели. |
| 2. Транзакционный жизненный цикл | Не начат | Автономный жизненный цикл сохраняет проверку целостности, last-good, readiness, commit, rollback и восстановление после аварийного прерывания. |
| 3. Интерфейсы администрирования | Не начат | Admin, Broker, Telegram и диагностика работают без Plugin Manager; механизмы транзакционного восстановления конфигурации сохранены. |
| 4. Автономный выпуск и установщик GitHub | Не начат | Проверенный пакет автономной установки, обновления и удаления с управлением жизненным циклом. |
| 5. Документация и переход | Не начат | Эксплуатационная документация и процедуры миграции/выпуска соответствуют реализации. |

## 4. Этап 0 — инвентаризация и контракт продукта

### 4.1. Первичная инвентаризация репозитория

**Статус: в работе.** Рекурсивное дерево репозитория и основные файлы исполнения/жизненного цикла проверены на ревизии ветки `b11e3aec2f1630886897b18e011819437c48644c`.

| Область | Существующая реализация | Что необходимо сохранить | Связь со средой / что проверить |
|---|---|---|---|
| Rust Core | `rust-core/src/main.rs` и модули в `rust-core/src/` | DNS UDP/TCP, DoH, ActiveDoH, Quad DoH, cache, Smart Hosts/SRC, HTTP health/status API, блокировка процесса и завершение по сигналу | `main.rs` требует `LUCX_PLUGIN_DATA`; читает `LUCX_PLUGIN_ID/VERSION` для идентичности; запускает transaction gate. Перечислить все зависимости от путей и переменных окружения. |
| Конфигурация и runtime-данные | `config.rs`, `config_sources.rs`, `defaults/*` | Проверка, миграции, создание файлов по умолчанию, источники и runtime-состояние | Общий корень сейчас является каталогом данных плагина. Перечислить все файлы, подкаталоги, сохранение и резервирование. |
| Web UI | `webui/index.html`, `webui/app.js`, встроенные через `main.rs`; подкоманда `web` | Авторизованное локальное администрирование и диагностика | Временный процесс завершается при EOF stdin как при остановке супервизора. Сохранить поддержку супервизора панели, но определить автономный жизненный цикл. |
| HTTP API | `rust-core/src/http_server.rs` | Loopback health/status, авторизованный UI, endpoints конфигурации/источников/администрирования, read-only диагностика Xray | Отделить общие API продукта от проверок, специфичных для панели. |
| Транзакционный механизм | `rust-core/src/transaction.rs` | Идентичность сборки и контрольные суммы, проверка манифеста, миграция конфигурации, installed/update state, last-good snapshots, остановка/восстановление служб, установка компонентов, readiness, commit/rollback/recovery | Определяет корень плагина через `bin/..` исполняемого файла и жёстко задаёт пути data/last-good, host libexec и systemd. Сохранить ответственность, заменить контракты, привязанные к среде. |
| Сборщик plugin-релиза | `scripts/build-rust-core-release.sh` | Сборка исполняемых файлов, формирование текущих plugin build metadata/checksums, проверка ZIP | Создаёт ZIP sidecar для x86_64 musl; три исполняемых файла, скрипты и пять plugin satellite-записей. Это не спецификация standalone bundle. Smoke-тесты runtime на хосте/эмуляторе и проверки сохранности явно исключены в самом builder. |
| Адаптер событий LucX | `rust-core/src/lucx_events.rs`; необязательный `LUCX_PLUGIN_SOCKET` в `main.rs` | Интеграция событий и жизненного цикла панели | Протокол LucX; только необязательный адаптер. Отсутствие сокета не должно влиять на Core runtime. |
| Предварительная диагностика | `rust-core/src/plugin_check.rs` | Полезная для эксплуатации диагностика здоровья, процессов и портов | По умолчанию использует имя службы LucX, читает `LUCX_PLUGIN_DATA`, требует root/systemd и семантику конфигурации плагина. Разделить самопроверку продукта и диагностику панели. |
| Меню администрирования | `scripts/plugin-management.sh` | SSH-администрирование, управление службами/функциями, диагностика, запуск Web UI, активация Telegram, backup | Смешивает администрирование продукта с API Plugin Manager, путями плагина и cwd/службой панели. Классифицировать каждый пункт меню. |
| Management Broker | `rust-core/src/bin/management-broker.rs` | Привилегированный IPC с allowlist, проверка UID клиента, ограничения запросов/параллелизма/времени/вывода | Текущие операции вызывают plugin-management script и требуют идентичности binary/data плагина. Сохранить границу безопасности и полезные операции. |
| Telegram Bot | `telegram-bot/src/main.rs` | Проверка приватного чата и allowlist пользователей, long polling, подтверждение, долговечное смещение update offset, клиент Broker | Пути конфигурации/сокета/состояния задаются через env и текущий systemd unit. Сохранить поведение и безопасность. |
| Активация Telegram | `scripts/plugin-management.sh` | Явное opt-in, credentials/config, создание service account/group, units и registration | Registration хранит `plugin_root` и флаги созданных ресурсов. Определить автономную регистрацию и владение ресурсами для cleanup. |
| Очистка Telegram | `scripts/telegram-bot-cleanup.sh` | Безопасная очистка после фактического удаления; защита от ложной очистки при временном отсутствии каталога | Сейчас отслеживает отсутствие каталога плагина. Заменить сигнал удаления, но сохранить подтверждение безопасности и поведение повторных попыток. |
| Backup helper | `scripts/plugin-backup.sh` | Администраторский архив с проверкой и атомарной публикацией | Архивирует дерево пакета, исключая data/. Не называть полной резервной копией пользовательских данных без подтверждения состава. |
| Службы | Создаются/управляются через `plugin-management.sh`; используются `transaction.rs` | Daemon, healthcheck, Telegram/Broker, cleanup и backup supervision | Сопоставить объявленные, генерируемые, включённые, активные и учитываемые транзакциями units. |
| Release metadata и схемы | `manifest.json` (корневой plugin package metadata), `config-schema.json`, генерируемый `build-manifest.json` (внутренний transaction/build metadata плюс plugin satellite deployment entries) | Сохранить config schema и необходимые транзакции build identity/integrity сведения; не переносить plugin package metadata и sidecar contract | Корневой `manifest.json` относится к Plugin Manager/LucX ZIP и не является standalone requirement. Для standalone отдельно определить минимальные внутренние release metadata; `build-manifest.json` нельзя переносить без пересмотра plugin-specific satellite fields. |
| CI и тесты | `.github/workflows/*`, `scripts/test-*`, Rust unit tests | Форматирование, Rust tests/lint, shell/Python/runtime/package/Telegram regression | Проверить активные jobs и пропущенные проверки; наличие теста не равно успешному прохождению. |
| Документация | `README.md` и `docs/*.md` | Поведение продукта, эксплуатация, безопасность, миграция | Определить актуальные нормативные контракты и устаревшие предположения о среде. |

### 4.2. Подтверждённые наблюдения по исходникам

Это наблюдения по исходному коду на указанной выше ревизии ветки, а не проектные предложения.

1. В `main.rs` есть resolver `plugin_data_dir`, который завершается ошибкой, если не задан `LUCX_PLUGIN_DATA`. Daemon, Web UI и CLI используют этот корень данных.
2. При запуске daemon читает `LUCX_PLUGIN_ID` и `LUCX_PLUGIN_VERSION`, используя значения пакета по умолчанию как fallback. `LUCX_PLUGIN_SOCKET` необязателен: listener событий LucX запускается только при наличии переменной.
3. Подкоманда `web` запускает временный listener и завершается при EOF stdin или сигнале остановки.
4. При запуске daemon вызывает `transaction::startup_gate` до старта DNS/background workers. Транзакционная обработка является частью старта продукта, а не просто внешним скриптом упаковки.
5. `transaction.rs` задаёт фиксированные пути для last-good storage, host libexec, Telegram registration и systemd units. Корень установки вычисляется из `bin/..` исполняемого файла; перед применением проверяются упакованные артефакты.
6. Текущий `build-manifest.json` содержит `format_version`, `build_id`, `release_id`, `config_generation` и satellite artifacts (`name`, `scope`, `source`, `target`, `sha256`, `mode`). Это описание текущего plugin transaction input, а не требование к standalone package.
7. Сборщик релиза компилирует Rust Core, Broker и Telegram Bot для `x86_64-unknown-linux-musl`, упаковывает три исполняемых файла и скрипты и создаёт ровно пять satellite-записей: четыре со scope telegram и одну always.
8. Allowlist Broker включает команды жизненного цикла плагина и команды Smart Hosts/settings. Broker проверяет UID Unix peer и применяет ограничения на запросы, параллелизм, время выполнения и размер вывода.
9. Telegram Bot использует отдельный файл конфигурации, Unix socket Broker и долговечный файл update offset. Его systemd unit генерируется скриптом администрирования.
10. Backup helper архивирует дерево пакета, но не runtime data/. Нельзя описывать его как полную резервную копию пользовательских данных, пока состав не подтверждён.
11. `plugin-management.sh` смешивает администрирование продукта с операциями panel API/service, а также с автономными systemd/Telegram/backup операциями.
12. `transaction.rs` перечисляет семь имён units, но модель `MANAGED_SERVICES` отслеживает четыре. Скрипт администрирования генерирует четыре Telegram-related units и объявляет дополнительные константы служб. Их точные отношения необходимо сверить.
13. Комментарии сборщика релиза явно указывают, что runtime smoke-тесты на хосте/эмуляторе и preservation checks отключены во время интеграции Quad DoH. Перед опорой на эти проверки нужно зафиксировать фактическое покрытие CI и условие их возврата.

### 4.3. Задачи этапа 0

| ID | Задача | Статус | Подтверждение / результат | Критерий приёмки |
|---|---|---|---|---|
| S0-01 | Изучить инструкции репозитория и зафиксировать исходное состояние ветки | **Выполнено** | AGENTS.md; исходная ревизия ветки b11e3aec2f1630886897b18e011819437c48644c | Работа соответствует правилам ветки/CI; переключения ветки нет. |
| S0-02 | Перечислить компоненты и артефакты репозитория | **Выполнено — первичная инвентаризация** | Рекурсивное дерево Git; таблица компонентов выше | Классифицированы все executable, scripts, config/default, services, tests и release artifacts. Детальная инвентаризация служб/ресурсов остаётся открытой. |
| S0-03 | Проследить runtime-пути и жизненный цикл запуска Rust Core | **В работе — основные persistent/runtime paths классифицированы** | Выявлены config/source files и их backups, transaction state, SRC generations/catalog/source snapshots, Smart Hosts cache/prewarm state, optional GitHub/Gemini secrets, status token, process/config locks и PID, Web UI admin log, package-root plugin.log, package archive; DNS response cache — in-memory, daemon logs — stderr/journald. | Проверить оставшиеся production path/env call sites, Web UI/CLI/daemon startup/shutdown, generated temp files and runtime sockets/StateDirectory; подтвердить полный перечень SRC/SmartDNS generation artifacts и их retention. |
| S0-04 | Проследить владение ресурсами при транзакциях/обновлении/rollback | **В работе — failure matrix и host satellite lifecycle исследованы** | Сверены manifest scopes, пять packaged artifacts, host libexec snapshot/restore, семь unit files, четыре active-state units, conditional install и Telegram cleanup. Выявлено, что install scope не задаёт prune/uninstall policy. | Закрыть forward-update crash matrix, проверить Stop/Start regression и согласовать ownership/prune contract для standalone paths. |
| S0-05 | Проследить все пункты админ-меню и использование panel API | **В работе — выявлена скрытая panel-зависимость инициализации** | Инициализация корректно меняет config и откатывает её при ошибке, но restart вызывает panel_api_action и требует LucX-UI API даже при обнаруженной standalone-службе. | Разобрать остальные вложенные пункты и оформить целевой split: product lifecycle vs optional panel adapter; не допускать panel API в автономных операциях. |
| S0-06 | Сверить список systemd units и модель состояния служб | **В работе — состав и роли семи snapshot units сопоставлены** | Сверены семь UNITS, четыре MANAGED_SERVICES, Bot/Broker restart counters, readiness ожидание двух oneshot services, четыре Telegram-generated units, backup service/timer и отдельный panel-autostart unit. | Проверить полный install/enable/disable/upgrade/uninstall flow и реальные unit contents/permissions; определить автономный daemon unit contract и политику panel adapter. |
| S0-07 | Проследить Telegram/Broker registration, config, IPC и cleanup | **В работе — activation и cleanup lifecycle прослежены** | Подтверждены ownership flags только для трёх account/group ресурсов, поздняя запись registration, шесть проверок отсутствия package root, cleanup Bot/Broker и ограничения cleanup watcher. Он не является общим uninstall продукта. | Спроектировать durable intent/journal до первого host side effect; определить владение всеми файлами/units/runtime state, повторную активацию и полный uninstall. |
| S0-08 | Сверить назначение package archive, last-good и generation backup | **Выполнено — контракт подтверждён спецификацией и кодом** | `docs/config-generation-and-transactional-updates.md` и `transaction.rs` подтверждают три разных механизма: ежедневный package archive, транзакционный last-good и копию config перед миграцией поколения. Исключение `data/` из package archive и last-good является намеренным. | Зафиксировать эти границы в автономном lifecycle; не вводить пользовательский backup/restore как требование этого перехода. Проверить, что update/rollback сохраняют согласованность комплекта и поколения config. |
| S0-09 | Проверить состав релиза и покрытие CI | **В работе — workflow сопоставлен со сборщиком** | Сам build-rust-core-release.sh не запускает runtime smoke/preservation; однако .github/workflows/rust-core.yml после сборки ZIP отдельно запускает Xray/SmartDNS/Quad DoH E2E и host-state preservation. Следовательно, комментарий сборщика нельзя трактовать как отключение этих workflow jobs. | Сверить все jobs и результаты актуального workflow run; отдельно установить, какие проверки выполняются только workflow, а какие — при самостоятельном вызове builder. |
| S0-10 | Составить матрицу владения ресурсами и жизненного цикла | **В работе — host resources и основные runtime/data paths инвентаризированы** | Добавлена host/sidecar матрица; классифицированы config, source catalogues, SRC generations, caches, transaction state, secrets, logs, locks/PID и package archive. | Свести runtime/data inventory с admin/panel effects из S0-05 и systemd/service identities; определить ownership, update preservation, migration, uninstall/retention для каждого ресурса. |
| S0-11 | Определить каталоги, идентичность и конфигурационный контракт автономного продукта | **В работе — первичная карта ресурсов добавлена (§4.24)** | По текущим исходникам классифицированы release tree, persistent data, derived state, transaction/recovery artifacts, host resources, ephemeral resources и logs; физические пути и права не утверждены | Проверить файловые системы/mount options и service manager на подтверждённых целевых платформах; согласовать install/data/state/backup/run paths, owner/mode, registration и миграцию. |
| S0-12 | Определить жизненный цикл/init и границу привилегий | Не начато | Текущая интеграция systemd изучена; автономный контракт не согласован | Согласованы init/service manager, привилегии установщика, runtime user, привилегии Broker/lifecycle и владение ресурсами. |
| S0-13 | Определить release metadata и inventory компонентов автономной поставки | Не начато | Корневой plugin `manifest.json` исключён из standalone требований; `build-manifest.json` требует пересмотра | Определить, какие сведения нужны установщику и transaction engine, где они хранятся и как проверяются. Не вводить scopes/targets или отдельный manifest-файл без подтверждённого standalone потребителя. |
| S0-14 | Определить миграцию с существующей установки-плагина | Не начато | Существующие пути и поток данных выявлены на общем уровне | Повторяемая миграция сохраняет config/data/credentials/registration и исключает двойное владение службой/конфликт портов. |
| S0-15 | Проверка результатов этапа 0 и согласование контракта | Не начато | Зависит от S0-01 — S0-14 | Все нерешённые вопросы перечислены; контракт продукта готов до начала этапа 1. |

### 4.4. Первичная классификация административного меню

Текущее верхнеуровневое SSH-меню в `scripts/plugin-management.sh` содержит шесть функциональных областей:

| Пункт меню | Текущее поведение | Первичная классификация | Что требуется дальше |
|---|---|---|---|
| Проверка плагина и Xray DNS policy | Запускает Rust preflight и встроенную read-only проверку интеграции Xray DNS | Диагностика продукта плюс preflight адаптера панели/окружения | Разделить общие проверки здоровья продукта и проверки службы панели; оставить проверку Xray только для чтения. |
| Инициализация плагина / выбор DNS-порта / перезапуск | Инициализирует конфигурацию продукта и применяет выбранные параметры DNS listener | Администрирование продукта | Проследить цель перезапуска; в автономном режиме использовать собственное управление жизненным циклом продукта. |
| Web UI через SSH tunnel | Запускает временный процесс Web UI и организует SSH forwarding | Администрирование продукта | Сохранить безопасное поведение туннеля/сессии; только в автономном режиме убрать обязательную зависимость от stdin supervisor панели. |
| Smart Hosts | Вызывает Rust CLI для status/enable/disable | Администрирование продукта | Сохранить существующее поведение CLI/API. |
| LucX-UI API и autostart | Start/stop/restart плагина, состояние панели, Host override API, panel autostart unit | Адаптер панели | Оставить необязательной интеграцией LucX; не превращать эти действия в control plane автономного продукта. |
| Telegram Bot | Активирует/настраивает/запускает/останавливает/перезапускает Bot и Broker | Необязательное администрирование продукта | Сохранить активацию, безопасность и жизненный цикл; заменить привязки к путям плагина. |

Вложенное подменю LucX явно относится к панели. Подменю Telegram содержит продуктовые функции, но сейчас вычисляет пути и идентичность из установки плагина. Подменю Smart Hosts вызывает Rust Core напрямую с `LUCX_PLUGIN_DATA`. Это предварительная классификация: побочные эффекты отдельных функций и failure/rollback paths остаются задачей S0-05.

### 4.5. Переменные окружения и инвентаризация служб — подтверждённые факты исходников

**Переменные окружения, обнаруженные в проверенных основных файлах**

| Переменная | Текущее использование | Классификация |
|---|---|---|
| LUCX_PLUGIN_DATA | Обязательный корень данных Rust Core; также передаётся службе Broker и используется panel scripts | Сейчас обязательна; должна быть заменена разрешением путей продукта. |
| LUCX_PLUGIN_ID / LUCX_PLUGIN_VERSION | Идентичность в startup logs daemon, с fallback на значения пакета | Метаданные панели; идентичность продукта должна браться из release metadata продукта. |
| LUCX_PLUGIN_SOCKET | Необязательный сокет событий LucX | Необязательный panel adapter. |
| DOH_PLUGIN_PORT / DOH_STATUS_URL / DOH_SKIP_PLUGIN_HEALTH_CHECK | Параметры HTTP diagnostics/preflight | Входные параметры интеграционной диагностики; проследить call sites и сохранить необходимые read-only проверки. |
| DOH_TELEGRAM_BOT_CONFIG | Путь к конфигурации Bot | Интерфейс конфигурации продукта; сейчас задаётся systemd unit. |
| DOH_MANAGEMENT_SOCKET | Путь Unix socket Broker | Настройка IPC продукта; значение по умолчанию — /run/doh-health-monitor/management.sock. |
| DOH_TELEGRAM_BOT_STATE_FILE | Долговечный файл update offset Telegram | Путь состояния компонента; значение по умолчанию — /var/lib/doh-health-monitor-telegram-bot/update-offset. |
| DOH_TELEGRAM_TEST_API_BASE_URL | Тестовый endpoint Telegram API для интеграционных тестов | Только тесты; не является production-зависимостью. |

**Роли systemd units, обнаруженные в исходниках**

| Unit | Кто создаёт / текущая роль | Поведение транзакции |
|---|---|---|
| doh-health-monitor-telegram-bot.service | Создаётся при явной активации Telegram | Активное состояние сохраняется и восстанавливается. |
| doh-health-monitor-management-broker.service | Создаётся при явной активации Telegram | Активное состояние сохраняется и восстанавливается. |
| doh-health-monitor-telegram-bot-cleanup.service | Создаётся при явной активации Telegram; oneshot cleanup | Включён в snapshot host units; ожидается завершение. |
| doh-health-monitor-telegram-bot-cleanup.timer | Создаётся при явной активации Telegram | Активное состояние сохраняется и восстанавливается. |
| doh-health-monitor-backup.service | Создаётся при включении ежедневного package backup; oneshot | Включён в snapshot host units; ожидается завершение. |
| doh-health-monitor-backup.timer | Создаётся вместе с backup service | Активное состояние сохраняется и восстанавливается. |
| doh-health-monitor-panel-autostart.service | Создаётся для LucX-UI API autostart после x-ui.service | Включён в snapshot host units; относится к панели, не к автономной службе продукта. |
| doh-health-monitor.service | Устаревший direct-systemd daemon manager | Устаревший путь; скрипт удаляет его при переходе на panel API autostart. |
| doh-health-monitor-healthcheck.service | Устаревшая direct-systemd healthcheck служба | Устаревший путь; удаляется вместе с прежним менеджером. |
| doh-health-monitor-healthcheck.timer | Устаревший direct-systemd healthcheck timer | Устаревший путь; удаляется вместе с прежним менеджером. |

В transaction snapshot намеренно включены семь unit-файлов (четыре Telegram, два backup, один panel autostart). Структура active-state отслеживает четыре постоянные службы/timers (bot, broker, cleanup timer, backup timer). Две oneshot-службы ожидаются до завершения; legacy direct-systemd service и healthcheck units в этот snapshot не входят. Это сверка исходников, а не аудит реально установленных в системе служб.

### 4.6. Первичная матрица владения ресурсами

Это матрица исследования, а не утверждённая схема каталогов. Полные списки файлов и правила необходимо завершить на этапе 0.

| Класс ресурса | Текущий пример | Предварительный владелец | Политика жизненного цикла, которую нужно определить |
|---|---|---|---|
| Исполняемый релиз | Plugin bin/ | Пакет продукта, сейчас устанавливается Plugin Manager | Staging, activation, rollback, retention, uninstall. |
| Runtime-конфигурация | config.json, doh-servers.txt, tst-domen.txt, local-hosts.txt в LUCX_PLUGIN_DATA | Пользовательские/продуктовые данные | Defaults, migration, atomic writes, backup/restore, сохранение при update/uninstall. |
| Runtime-состояние | PID/lock, status token, caches, SRC/Smart Hosts generations, transaction state | Runtime продукта | Сохранение каждого файла, права, регенерация и очистка. |
| Last-good | /var/lib/doh-health-monitor/last-good | Жизненный цикл продукта | Ротация snapshot, целостность, восстановление и retention. |
| Host helpers | /usr/local/libexec/doh-health-monitor/ | Жизненный цикл продукта | Синхронизация версий, checksum, права и rollback. |
| Service definitions | /etc/systemd/system/doh-health-monitor-* | Продукт; отдельно выделить panel-specific units | Enable/disable, state capture/restore, reload, uninstall; никогда не трогать чужие units. |
| Telegram credentials/config | telegram-bot.env и registration JSON | Секреты/конфигурация продукта; точные владелец/mode/path уточнить | Явная активация, защищённое хранение, rotation, backup policy, деактивация и удаление. |
| Telegram state | /var/lib/doh-health-monitor-telegram-bot/update-offset | Компонент Telegram | Долговечный offset, сохранение при restart/update, политика очистки. |
| IPC/runtime sockets | /run/doh-health-monitor/management.sock и LucX event socket | Broker продукта / необязательный panel adapter | Runtime dir, owner/group/mode, безопасная обработка stale socket, очистка при shutdown. |
| Логи | plugin.log и daemon/admin logs | Эксплуатационные данные продукта | Расположение, rotation, redaction, права и retention. |
| Администраторский backup | backup/dhm.gen-*.tar.gz в корне плагина | Администратор/продукт | Точный состав архива, retention и цель восстановления. |
| Внешние ресурсы | Xray config, файлы/units LucX-UI, состояние Plugin Manager | Внешний владелец | Только read-only диагностика; не менять и не удалять при автономном жизненном цикле. |
| Временные файлы | staging dirs, temp files, lock files | Операция, создавшая их | Атомарная публикация, восстановление после аварии и безопасная очистка. |

### 4.7. Открытые вопросы до завершения этапа 0

1. Каков точный перечень systemd units, которые реально создаются, устанавливаются, включаются и управляются? Почему число units в transaction inventory и service-state model различается?
2. Какие текущие units принадлежат продукту, а какие относятся исключительно к panel autostart или Plugin Manager?
3. Каково полное дерево runtime data, включая cache, SRC generations, Smart Hosts, status token, logs, backups и transaction state? Какие части являются долговечными пользовательскими данными?
4. Что именно обещает восстановить администраторский backup? Текущий helper исключает data/. Есть ли другой механизм резервирования пользовательской конфигурации/данных?
5. Создают или изменяют ли first install, startup gate, update или recovery host resources до или после запуска executable через Plugin Manager? Зафиксировать каждое привилегированное действие и identity вызывающего процесса.
6. Какова полная схема Telegram registration и владение bot user/group, management group, env file, state dir, socket и units? Какие действия cleanup зависят от ресурсов, созданных этим продуктом?
7. Какие Broker lifecycle operations для плагина имеют прямой автономный эквивалент, а какие должны стать операциями службы продукта без расширения allowlist?
8. Какие release files нужны во время runtime, но отсутствуют в ZIP? Какие файлы создаются/генерируются, а не поставляются? Сверить содержимое пакета с runtime reads и ссылками из scripts.
9. Какие runtime, preservation и emulator checks сейчас исключены или пропущены? Каковы условие и критерий их возврата?
10. Какова базовая ОС первой автономной версии и контракт init/service manager? Одна лишь сборка x86_64 musl не доказывает совместимость с ОС.
11. Какова политика миграции существующей plugin install, включая data, активное состояние служб, Telegram registration, host helpers, snapshots и откат прерванной миграции?
12. Какие старые документы остаются нормативными по поведению, а какие описывают устаревшие предположения о plugin-only окружении? Зафиксировать ссылки и статус.

## 5. Журнал решений

| ID | Решение | Статус | Примечание |
|---|---|---|---|
| D-01 | Сохранять возможности продукта; зависимости от среды распространения заменять или делать необязательными адаптерами. | **Подтверждено** | Основной принцип для всех этапов. |
| D-02 | LucX-UI и Xray остаются внешними системами; Xray routing настраивается вручную. | **Подтверждено** | Продукт может выполнять read-only диагностику; автоматических изменений Xray/панели нет. |
| D-03 | Первая standalone версия поддерживает только обычный Linux x86_64; baseline — Ubuntu 24.04.5 LTS + systemd. | **Подтверждено** | OpenWrt и Entware вне v1; это не утверждение о совместимости с произвольным Linux-дистрибутивом. |
| D-04 | Структура автономных каталогов и модель user/group. | Ожидает решения | Определить по полной инвентаризации ресурсов. |
| D-05 | Контракт systemd/init первой автономной версии. | Ожидает решения | Сначала проверить поведение текущих units, затем согласовать. |
| D-06 | Поставка и активация Telegram/Broker. | Ожидает решения | Функции сохраняются; согласовать детали упаковки/активации. |
| D-07 | Нужен ли отдельный файл release metadata для standalone и каков его минимальный контракт. | Ожидает решения | Корневой `manifest.json` — plugin/sidecar artifact; `build-manifest.json` — отдельный transaction input с plugin-specific satellite entries. Не наследовать ни один формат автоматически. |
| D-08 | Политика миграции и rollback с plugin installation. | Ожидает решения | Миграция должна восстанавливаться и исключать двойное владение. |

## 6. Журнал реализации и проверок

Добавлять по одной записи на каждый существенный пакет работ. Фиксировать только факты и указывать коммиты, изменённые файлы, CI runs и результаты.

| Дата (UTC) | Этап / задача | Изменение | Коммит | Проверка | Результат |
|---|---|---|---|---|---|
| 2027-01-01 | Исследование этапа 0 / S0-01–S0-09 | Зафиксирована первичная инвентаризация репозитория, runtime, транзакций, служб, пакета и администрирования; исходники приложения не менялись. | [6925c805](https://github.com/agentnht/doh-health-monitor/commit/6925c80529470fd6184a70b5e4449cb7246625fa) | [Проверки документации, запуск 190](https://github.com/agentnht/doh-health-monitor/actions/runs/53133457769) | Успешно: Markdown diff/whitespace и UTF-8. |
| 2027-01-01 | Исследование этапа 0 / S0-03–S0-09 | Расширена трассировка runtime-путей, transaction snapshot/rollback, защиты от двойного владельца служб, Telegram cleanup и областей backup. Первый запуск docs CI (193) выявил лишнюю пустую строку в конце файла; исправлено следующим коммитом. | [dd46a6c7](https://github.com/agentnht/doh-health-monitor/commit/dd46a6c7ac042bfe2ce8da29665b63985aed2a5d), [b5918e6c](https://github.com/agentnht/doh-health-monitor/commit/b5918e6cccf99a943df30a243c949047a320defd) | [Проверки документации, запуск 193](https://github.com/agentnht/doh-health-monitor/actions/runs/53138427968) | Запуск 193 завершился ошибкой из-за пустой строки в EOF. Исправление проверено запуском [194](https://github.com/agentnht/doh-health-monitor/actions/runs/53138498374): успешно. |
| 2027-01-01 | Перевод трекера на русский | Полностью переведён документ и добавлена трассировка путей/IPC. Первый CI (196) выявил завершающие пробелы, использованные для Markdown line breaks; удалены. | [a215c395](https://github.com/agentnht/doh-health-monitor/commit/a215c39571226c0af7402b482a9935048e886b6d) | [Проверки документации, запуск 196](https://github.com/agentnht/doh-health-monitor/actions/runs/53139081036) | Ошибка `git diff --check`: завершающие пробелы в трёх строках заголовка. Исправление подготовлено в следующем коммите. |
| 2027-01-01 | Проверка русской редакции / S0-01–S0-09 | Удалены завершающие пробелы, из-за которых Markdown diff check завершился ошибкой. | [3e92a691](https://github.com/agentnht/doh-health-monitor/commit/3e92a6919a926129e7647c03a4aff36b8602a1bc) | [Проверки документации, запуск 197](https://github.com/agentnht/doh-health-monitor/actions/runs/53139131595) | Успешно: diff/whitespace и UTF-8 checks. |
| 2027-01-01 | Исследование этапа 0 / S0-03–S0-09 | Продолжена проверка путей Rust Core, Broker, LucX socket, Telegram cleanup, переменных окружения и release package. | [0890c8e1](https://github.com/agentnht/doh-health-monitor/commit/0890c8e14f73a0f20e4261de4a15fa8f33be0456) | [Проверки документации, запуск 194](https://github.com/agentnht/doh-health-monitor/actions/runs/53138498374) | Успешно для предыдущего документа; текущая русская редакция требует собственного запуска CI. |

## 7. Запись о завершении этапов

### Этап 0

**Статус:** в работе.

**Выполнено**
- Проверены инструкции репозитория и исходное состояние ветки.
- Собрана рекурсивная инвентаризация репозитория.
- Задокументированы первичные компоненты, runtime, транзакции, упаковка, администрирование, Telegram/Broker и классы ресурсов.
- Зафиксированы согласованные границы продукта.
- Перечислены первичные расхождения и нерешённые вопросы контракта.

**Осталось**
- Завершить подробную трассировку путей, переменных окружения и ресурсов.
- Сверить жизненный цикл units и служб.
- Проследить Telegram registration и cleanup от начала до конца.
- Установить точный охват backup/restore.
- Сопоставить содержимое релиза с runtime/script dependencies и активными проверками CI.
- Согласовать автономные пути, владение ресурсами, модель привилегий/init, release identity/integrity metadata (если требуется) и контракт миграции.

**Проверка завершения:** не отмечать этап 0 завершённым, пока S0-01 — S0-15 не выполнены либо по каждой незакрытой задаче не принято явное согласованное решение. Не начинать реализацию этапа 1 на основании предположений о путях или владении ресурсами.

### 4.8. Подробная трассировка runtime и транзакций — второй пакет исследования

Ниже приведены результаты проверки исходников текущей ветки. Они уточняют, но не отменяют первичную инвентаризацию.

#### Корень данных Rust Core и контракт запуска

1. `main.rs::plugin_data_dir()` — центральный resolver для CLI; сейчас он возвращает ошибку, если не задан `LUCX_PLUGIN_DATA`. У daemon и временного Web UI есть отдельные прямые чтения той же переменной. Следовательно, для отказа от неё нужно унифицировать все три точки входа, а не только изменить один helper.
2. От корня данных зависят CLI-операции получения состояния/настройки функций, включения/отключения Smart Hosts и объяснения DNS. Автономный контракт должен охватывать daemon, Web UI и каждый CLI-вызов.
3. Корень данных используется для:
   - `config.json`;
   - `doh-servers.txt`, `tst-domen.txt`, `local-hosts.txt`;
   - `status-api.token`;
   - `doh-health-monitor.lock` и `doh-health-monitor.pid`;
   - `config.json.bak`, `config.json.lock`;
   - `installed-state.json`, `update-state.json`, `config.json.gen-1.bak`;
   - runtime-подкаталогов cache, Smart Hosts/SRC и поколений updater (перечень по модулям ещё не завершён).
4. `config_sources::initialize_files()` создаёт каталог данных с mode 0700 и создаёт четыре стандартных конфигурационных/source-файла только при их отсутствии. Существующие файлы не считаются удаляемым содержимым пакета.
5. HTTP-редактор конфигурации перед атомарной заменой config записывает защищённую копию `config.json.bak`. Feature CLI и Web UI используют этот общий механизм. Это отдельная копия, не совпадающая ни с package archive, ни с last-good snapshot.
6. `transaction::validate_data_directory()` сейчас требует реальный каталог с владельцем root. При проектировании автономного runtime user нужно сохранить безопасный доступ и отдельно решить, остаётся ли daemon под root или получает более узкие права. Нельзя менять эту проверку без согласованной модели владения.
7. Process lock расположен внутри корня данных. Миграция путей должна исключить ситуацию, когда два binary с разными корнями данных получают независимые блокировки для одной установки продукта.

#### Состояние транзакции, snapshots и восстановление

1. Состояние транзакции хранится в корне данных:
   - `installed-state.json` содержит установленный build/release/config generation и идентичность сборки satellites;
   - `update-state.json` содержит предыдущую/целевую идентичность, фазу/статус, состояние активных служб, необязательное имя config backup и состояние попыток rollback.
   Обе структуры — версионируемые on-disk compatibility contracts. В исходнике есть прямое предупреждение: добавление полей во frozen v1 structs может сломать rollback для старых binary.
2. Last-good расположен не в data root, а жёстко задан в `/var/lib/doh-health-monitor/last-good`. Host helpers — в `/usr/local/libexec/doh-health-monitor`; systemd units — в `/etc/systemd/system`; Telegram registration — в `/var/lib/doh-health-monitor/telegram-bot-registration.json`.
3. Last-good snapshot содержит:
   - копию дерева пакета в `plugin/`, без runtime data;
   - содержимое host libexec в `host/libexec/`;
   - семь явно перечисленных managed unit files в `host/systemd/`;
   - integrity manifest snapshot с path, type, mode, uid/gid, size и SHA-256 файлов.
4. Публикация snapshot сначала выполняется во временную область и проверяется, затем производится ротация. Текущий snapshot сохраняется как предыдущий слот; recovery logic обрабатывает прерванные перестановки каталогов. Перед остановкой служб или изменением package/host state rollback проверяет snapshot целиком.
5. Rollback восстанавливает package tree, host libexec tree и сохранённые unit files; при необходимости возвращает предыдущую config generation из migration backup; переписывает installed state; восстанавливает ранее активные Bot/Broker/timers и записывает завершение rollback. Повторяемые ошибки оставляют durable rollback-pending state; окончательная ошибка rollback требует ручного восстановления.
6. Startup gate проверяет package manifest и satellites. При отсутствии `installed-state.json` он выполняет **adoption уже размещённого package tree**: создаёт baseline snapshot текущего дерева и host files, после чего проводит первую транзакционную регистрацию. Это не FreshInstall: gate не создаёт каталоги/пользователей/службы с нуля и предполагает, что package tree и необходимые host prerequisites уже существуют. Далее выполняются update transaction, остановка ранее активных satellites/timers, установка обязательных satellite artifacts, миграция config, восстановление прежнего active state и readiness перед commit.
7. Commit сначала сохраняет installed identity, затем ротирует last-good. При следующем запуске система сверяет snapshot с installed identity, если процесс остановился между этими записями. Этот порядок и crash recovery — гарантии продукта, которые необходимо сохранить.
8. Transaction engine напрямую вызывает `systemctl` и предполагает systemd paths. Он фиксирует active state четырёх постоянных служб/timers (Bot, Broker, cleanup timer, backup timer), тогда как snapshot семи units дополнительно включает cleanup/backup oneshots и panel autostart. Наличие файла в snapshot не доказывает, что служба активна или принадлежит продукту.
9. Внешний rollback recovery специально рассчитан на запуск из host libexec, когда package executable отсутствует или заменён. Автономный установщик должен сохранить независимый recovery path и безопасную проверку целевых путей.

#### Admin script: режимы standalone и panel сосуществуют в исходниках

Дополнительная проверка показала, что `plugin-management.sh` уже содержит ветви как для панели, так и для автономной службы. Первичная классификация меню не отражала эту часть полностью.

1. `detect_plugin_service()` проверяет и `lucx-plugin-doh-health-monitor`, и автономную `SYSTEMD_SERVICE_NAME`. Скрипт отказывается продолжать, если активны обе службы, а также не выбирает произвольно одну из них, если обе установлены, но неактивны. Эта защита от двойного владельца уже является существующим инвариантом.
2. Panel API autostart — отдельный необязательный адаптер: его unit зависит от `x-ui.service`, передаёт `LUCX_PLUGIN_DATA` и вызывает API Plugin Manager. Пункты меню включают start/stop/restart, API status, Host override и включение/отключение panel autostart unit.
3. Путь миграции на panel autostart удаляет legacy direct-systemd daemon/healthcheck units перед установкой panel API unit. Это не общий uninstall автономного продукта; нельзя использовать этот путь для удаления standalone service definitions.
4. Ежедневный package backup создаёт отдельные systemd service/timer. Helper архивирует дерево пакета, исключая `data/`, `backup/` и `plugin.log`; архив не является полной копией данных.
5. Запуск Web UI явно выполняет `LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$PLUGIN_BIN" web` внутри coprocess и закрывает pipe для остановки процесса. Автономный CLI-контракт может сохранить stdin-supervisor как поддерживаемый режим, но не должен требовать, чтобы pipe предоставляла LucX.
6. Smart Hosts administration вызывает Rust CLI с явной передачей `LUCX_PLUGIN_DATA`. Это вторая конкретная точка вызова, которую нужно преобразовать вместе с daemon и Web UI.
7. Активация Telegram создаёт/проверяет service accounts и groups, записывает `telegram-bot.env` в корень пакета, размещает Bot/Broker/management/cleanup binaries и четыре systemd units в host paths и записывает root-only registration record. Активация выполняется явно и opt-in.
8. Cleanup watcher не удаляет ресурсы немедленно. Он требует шесть последовательных проверок с интервалом пять минут, когда каталог плагина отсутствует; сбрасывает счётчик, если каталог возвращается; отключает Bot/Broker; проверяет активные процессы; удаляет только те accounts/groups, которые создал сам; удаляет cleanup units/registration только после успешной очистки. Сейчас механизм привязан к отсутствию каталога плагина. Для standalone uninstall нужен явный сигнал удаления продукта при сохранении повторных попыток и проверок владения.

#### Области резервного копирования — не смешивать

| Механизм | Текущий охват | Чего он не гарантирует |
|---|---|---|
| Web UI / backup конфигурации функций | Предыдущий `config.json` как `config.json.bak` | Полные source lists, tokens, caches, Telegram credentials или восстановление пакета. |
| Backup миграции config generation | `config.json` до миграции как `config.json.gen-1.bak`, ссылка хранится в transaction state | Общее резервирование пользовательских данных или долгосрочное хранение. |
| Last-good transaction snapshot | Package tree (без runtime data), host libexec, семь managed unit files, integrity manifest | Копию runtime data root; для секретов/config files за пределами сохранённых package/data границ нужна отдельная политика. |
| Admin package backup | Package tree без `data/`, `backup/`, `plugin.log`; хранится один проверенный архив | Восстановление пользовательской конфигурации/данных. Это архив пакета, а не полная резервная копия продукта. |

Таким образом, полный контракт backup/restore автономного продукта остаётся отдельным решением этапа 0. Нельзя незаметно расширять или сужать обещанный состав существующих архивов.

### 4.9. Уточнённые результаты этапа 0 и оставшиеся проверки

| Пункт | Что подтверждено дополнительно | Что ещё необходимо до завершения |
|---|---|---|
| S0-03 runtime paths | Центральная и прямые точки чтения LUCX_PLUGIN_DATA; пути CLI/Web UI/daemon; config/source files; token, lock/PID и transaction state; проверка root-owned data root | Перечислить подкаталоги всех модулей и все файловые пути runtime; собрать env vars всех executable/scripts, отделить тестовые переменные. |
| S0-04 transaction | State files, жёстко заданные host paths, состав/integrity snapshot, staging/rotation, config migration backup, rollback и независимый recovery flow | Сопоставить все failure boundaries и эффекты cleanup с владельцами ресурсов; проверить совместимость state schema и точные правила замены/удаления satellites. |
| S0-05 admin | Различение standalone/panel service, отказ при двойном активном владельце, panel API autostart и удаление legacy units, Web UI и Smart Hosts env call sites, Telegram activation flow | Полностью проследить initialization/restart и read-only diagnostics; проверить побочные эффекты всех пунктов меню и автономную lifecycle command. |
| S0-06 systemd | Семь units в snapshot против четырёх записей active-state; генерируемые Bot/Broker/cleanup и backup units; отдельные panel-autostart и legacy units | Изучить точный standalone unit template, runtime identity, зависимости, install/enable/disable/upgrade/uninstall flows и покрытие тестовыми fixtures. |
| S0-07 Telegram/Broker | Флаги владения в registration, root-only файл, размещение env/config, staging units, повторяемая cleanup logic и условное удаление accounts/groups | Полный dispatch команд Broker и точные IPC directory/socket permissions; все partial-failure/rollback cases активации; политика backup/migration credentials и state. |
| S0-08 backup | Задокументированы четыре разных механизма backup/recovery и их непересекающиеся области | Найти другие пути restore; определить политику полной копии данных, секретов, Telegram state и transaction metadata. |
| S0-09 release/CI | Проверены три executable и четыре script, фиксированные destinations satellites; host recovery helper устанавливается во время commit | Полное соответствие archive runtime dependencies, workflow jobs и намеренно отключённых smoke/preservation checks. |

**Важное уточнение к первичной инвентаризации:** в admin script уже есть ветка определения standalone service и явный отказ при одновременной работе panel и standalone managers. Это не означает, что контракт полной автономной установки/обновления/удаления завершён. Это означает, что существующую защиту от двойного владельца нужно сохранить и довести, а не изобретать заново.

### 4.10. Дополнительная трассировка путей и IPC — третий пакет исследования

1. Повторная проверка `main.rs` подтвердила три отдельные точки чтения `LUCX_PLUGIN_DATA`: общий CLI resolver, запуск Web UI и запуск daemon. Переменные `LUCX_PLUGIN_ID` и `LUCX_PLUGIN_VERSION` используются только для startup identity/logging; `LUCX_PLUGIN_SOCKET` включает необязательный LucX event listener.
2. `gemini.rs` читает Gemini API key относительно корня данных. Путь должен быть относительным и не может выходить за пределы data root; проверяются symlink/path traversal и свойства файла. Ключ — часть защищаемых данных продукта, а не release package.
3. `lucx_events.rs` создаёт родительский каталог сокета, проверяет stale socket и отказывается удалять путь, который не является сокетом либо изменился во время проверки. Сокет должен иметь закрытые права (0600); при штатном завершении listener удаляет только тот socket, идентичность которого проверена. Это поведение относится к необязательному LucX adapter.
4. В `management-broker.rs` Broker проверяет родительский каталог socket: он должен принадлежать root и не быть доступным на запись группе/остальным. Сам socket создаётся с mode 0660 и назначенной management group. Перед заменой stale path проверяется, что это root-owned Unix socket; произвольный файл/каталог не удаляется.
5. Текущий Broker CLI требует абсолютные пути для socket, plugin-management script, plugin binary и plugin data, а также UID/GID и allowed UID. Вызов management script передаёт `LUCX_PLUGIN_DATA`. Значит, Broker пока не отделён от plugin-specific admin entrypoint; автономная замена должна сохранить allowlist и peer-credential checks.
6. `telegram-bot-cleanup.sh` использует фиксированные каталоги `/var/lib/doh-health-monitor`, `/usr/local/libexec/doh-health-monitor` и lock в `/run/lock`. Registration проверяется на root:root, mode 0600; каталог registration — root:root, mode 0700. Удалять registration разрешается только после завершения всех cleanup steps.
7. Cleanup отключает Bot/Broker, проверяет, что службы действительно неактивны, и оставляет registration для повторной попытки при ошибке. Если каталог плагина возвращается, службы восстанавливаются. Runtime-каталоги `/run/doh-health-monitor` и `/run/doh-health-monitor-telegram-bot` удаляются в процессе очистки. Пользователи и группы удаляются только при соответствующих ownership flags и дополнительных проверках процессов/членства.
8. `plugin-management.sh` использует `/usr/local/bin/dhm` как административную ссылку, `/run/lock` для блокировок, фиксированные host paths для healthcheck/backup/Telegram и `/var/lib/doh-health-monitor` для registration/last-good. Эти пути должны быть разнесены по назначению в автономном контракте, а не заменены одной общей директорией.
9. Скрипт релиза действительно включает в plugin ZIP три binary, четыре scripts (`plugin-management.sh`, `check-dns-integration.sh`, `telegram-bot-cleanup.sh`, `plugin-backup.sh`), корневой `manifest.json`, `config-schema.json` и генерируемый `build-manifest.json`. Корневой `manifest.json` — metadata артефакт Plugin Manager/sidecar и не должен автоматически входить в standalone release. `build-manifest.json` — отдельный внутренний файл, который сейчас читает transaction.rs, но его satellite entries содержат plugin deployment contract и требуют отдельного пересмотра. Сборка требует уже собранный integration-test Bot binary. Runtime host/emulator smoke и preservation checks по-прежнему явно исключены комментарием сборщика.
10. Проверенные в этом пакете env/path call sites ещё не образуют исчерпывающий реестр. В частности, нужно завершить инвентаризацию всех модулей runtime data (cache, Smart Hosts/SRC/updater generations), всех unit templates и всех переменных в Telegram Bot и workflows.

**Следствие для проектирования:** нельзя сводить автономизацию к простой замене имени переменной окружения. Требуется единый контракт путей продукта для Core/CLI/Web UI, отдельный контракт host-level ресурсов для транзакций и служб, отдельный runtime IPC contract для Broker и отдельный необязательный адаптер LucX. Эти границы должны ссылаться на одни и те же утверждённые каталоги и владельцев, но не обязаны физически находиться в одном каталоге.


### 4.11. Четвёртый пакет исследования — runtime data, generated units и CI

#### Runtime data: долговечные данные и вычисляемое состояние

Проверены config_sources.rs, smart_hosts.rs, smart_hosts_builder.rs, dns_cache_store.rs, http_server.rs, main.rs и telegram-bot/src/main.rs.

| Файл/каталог относительно data root | Назначение | Предварительная политика |
|---|---|---|
| config.json | Основная конфигурация | Пользовательские данные; сохранять при update и миграции. |
| doh-servers.txt, tst-domen.txt, local-hosts.txt | Источники DoH, health checks и локальных hosts | Пользовательские данные; создавать из embedded defaults только при отсутствии. |
| status-api.token | Bearer token локального status API | Секрет; mode 0600, не включать в release package. |
| doh-health-monitor.lock, doh-health-monitor.pid | Эксклюзивная блокировка и PID daemon | Runtime-only; lock удерживается до очистки PID, чтобы не удалить marker нового процесса. |
| config.json.lock | Блокировка редактирования конфигурации Web UI | Runtime-only; рядом с config. |
| config.json.bak | Предыдущая конфигурация после изменения через Web UI | Восстановительная копия; не заменяет полную резервную копию. |
| config.json.gen-1.bak | Конфигурация до migration config generation | Транзакционная копия; ссылка может храниться в update state. |
| smart-hosts-src-generations/, smart-hosts-src-current | Неизменяемые SRC generations и текущий указатель | Долговечные данные updater; публикация поколений должна переживать update. |
| smartdns-list-generations/, smartdns-list-current | Поколения производного SmartDNS списка | Производные данные; требуется согласованное восстановление вместе с SRC generation. || smart-hosts-runtime-cache.json, legacy smart-hosts-cache.txt | Runtime AUTO-CACHE Smart Hosts | Восстанавливаемое/пересоздаваемое состояние; typed cache валидируется относительно источника. || smart-hosts-builder-state.json | Состояние SRC updater | Долговечная служебная информация о проверке/публикации источников. |
| smart-hosts-sources.json, smart-hosts-builder-sources/ | Пользовательский каталог источников и сохранённые исходные feeds | Смешанные данные: конфигурация источников пользовательская, feed snapshots производные, но полезные для восстановления. |
| smartdns-prewarmer-state.json | Состояние SmartDNS Prewarmer | Долговечное служебное состояние. |
| smart-hosts-source.txt, smart-hosts-src.txt, smartdns-list.txt | Legacy/compatibility inputs | Нужны для миграции и обратной совместимости; нельзя удалять без проверки старых установок. |
| installed-state.json, update-state.json | Идентичность установленной сборки и незавершённой транзакции | Критичные transaction metadata; сохранять совместимость frozen v1 schema и recovery path. |
| Gemini key file (путь из config) | API key, путь относительно data root | Секрет; разрешён только внутри data root, с защитой от symlink/path traversal. |

DNS response cache в dns_cache_store.rs хранится в памяти процесса; не следует добавлять его в backup/restore contract как persistent file. Smart Hosts AUTO-CACHE — отдельный persistent cache в data root, его не путать с DNS response cache.

Список выше подтверждает конкретные пути, но ещё не является полным файловым аудитом всех временных файлов, логов и модулей. Для окончательного завершения S0-03 требуется глобальный поиск всех production file operations и env reads.

#### Telegram Bot и Broker: runtime contract

- Bot требует абсолютный путь DOH_TELEGRAM_BOT_CONFIG; конфигурация содержит только DOH_TELEGRAM_BOT_TOKEN и DOH_TELEGRAM_ALLOWED_USER_IDS, читается как regular file с ограничением размера и безопасными правами.
- Путь IPC задаётся DOH_MANAGEMENT_SOCKET, default: /run/doh-health-monitor/management.sock.
- Durable update offset задаётся DOH_TELEGRAM_BOT_STATE_FILE, default: /var/lib/doh-health-monitor-telegram-bot/update-offset. Запись атомарная с fsync файла и родительского каталога.
- DOH_TELEGRAM_TEST_API_BASE_URL — тестовая подмена Telegram API endpoint, не production setting.
- В генерируемом Bot unit используется отдельный пользователь/группа, RuntimeDirectory и StateDirectory; env с credentials bind-mounted read-only в runtime dir. Broker работает от root с ограниченным capability set, отдельной management group и ограниченными ReadWritePaths.
- При этом Broker пока запускает product binary с LUCX_PLUGIN_DATA и вызывает plugin-management script с plugin-specific arguments. Broker остаётся связан с прежним management entrypoint.
- Telegram activation валидирует артефакты и зависимости, проверяет identity, обеспечивает service accounts, сохраняет/проверяет credentials, устанавливает binaries/scripts и четыре units, пишет root-only registration, делает daemon-reload и включает/запускает службы. При частичном отказе registration намеренно остаётся для повторной диагностики/cleanup; activation не является одной атомарной транзакцией.
- Registration schema v1 хранит plugin root/data path, missing checks, ownership flags для созданных user/group и имена units. Она не хранит Bot token: секрет остаётся в telegram-bot.env в package root.

#### Systemd: фактическая генерация и legacy контур

1. Репозиторий не содержит каталога systemd/ и готовых unit templates на текущей ветке; units генерируются функциями в scripts/plugin-management.sh.
2. telegram_bot_write_unit_files() генерирует Bot, Broker, cleanup oneshot и cleanup timer. install_daily_backup_timer() отдельно генерирует backup service/timer. Panel API autostart unit формируется отдельной функцией и привязан к x-ui.service.
3. Константы doh-health-monitor.service, doh-health-monitor-healthcheck.service и doh-health-monitor-healthcheck.timer относятся к legacy direct-systemd manager. remove_legacy_standalone_autostart() отключает и удаляет их перед включением panel API autostart. Это не текущий автономный installer и не доказательство существования поддерживаемого standalone daemon unit template.
4. Broker unit содержит прямой LUCX_PLUGIN_DATA; Bot unit использует /run и /var/lib paths. Service generation — самостоятельная часть автономизации, а не только перенос Rust Core resolver.

#### CI: уточнение к комментарию release builder

Workflow .github/workflows/rust-core.yml имеет jobs rust-format и telegram-bot (второй зависит от первого). В telegram-bot выполняются TX-05 baseline reader compatibility, shell syntax/ShellCheck, Web UI readiness и management contract, examples, UI rendering, Bot formatting/check/test/Clippy/integration, полный release ZIP build, Xray checker, runtime isolation guard, runtime E2E и host-state preservation. Live Quad9 benchmark — best-effort (continue-on-error).

Важно различать два уровня: при самостоятельном запуске build-rust-core-release.sh runtime E2E и preservation не запускаются; сам скрипт содержит комментарий об их исключении из builder. В GitHub Actions workflow эти проверки выполняются отдельными шагами после сборки ZIP. Поэтому утверждение, что runtime smoke/preservation checks полностью отключены в CI, неверно. Их реальное прохождение нужно проверять по конкретному workflow run.

В PR path filter workflow перечисляет systemd/* и config/telegram-bot/*, но этих каталогов в текущем дереве ветки нет. Это признак устаревших путей в trigger policy и должно быть пересмотрено при изменении workflow.

#### Обновлённые выводы и незавершённые пункты

- S0-03: инвентаризация долговечных data files существенно расширена; остаётся глобальный поиск всех production paths/env и временных файлов.
- S0-05: подтверждён rollback конфигурации при неуспешном restart/readiness; остальные пункты меню ещё требуют полного side-effect trace.
- S0-06: Telegram/backup/panel units генерируются из shell, а standalone daemon unit template в текущей ветке не обнаружен. Это отдельный открытый контракт, а не готовая реализация.
- S0-07: установлены точные Bot env defaults, secret config path, Bot runtime/state dirs и порядок activation. Остались partial-failure paths, полная Broker dispatch matrix и policy backup/migration credentials.
- S0-09: runtime E2E и host-state preservation запускаются workflow отдельно от builder. Нужна проверка актуального run result и mapping каждого теста на гарантию продукта.


### Журнал пакета исследования 4 — runtime data, generated units и CI

- Проверены: rust-core/src/main.rs, config_sources.rs, smart_hosts.rs, smart_hosts_builder.rs, dns_cache_store.rs, http_server.rs, gemini.rs, telegram-bot/src/main.rs, rust-core/src/bin/management-broker.rs, scripts/plugin-management.sh, telegram-bot-cleanup.sh, plugin-backup.sh, .github/workflows/rust-core.yml.
- Подтверждены persistent Smart Hosts/SRC/updater/prewarmer файлы и отделён in-memory DNS response cache от persistent AUTO-CACHE.
- Подтверждены Bot env defaults, secret file handling, runtime/state directories, ownership registration и неатомарные failure boundaries активации.
- Выяснено, что systemd units генерируются скриптом; отдельного systemd/ каталога и действующего standalone daemon unit template в текущем дереве нет. Legacy direct-systemd identifiers удаляются при миграции на panel API autostart.
- Уточнено CI: builder отдельно не запускает runtime E2E/preservation, но workflow запускает их отдельными шагами после сборки.
- Изменён только этот Markdown tracker; исходники, скрипты и workflow не менялись.

- Commit: f5549179dbfcd0b9a198aa0d8677ce75dbbfb138. Docs-only CI run #199 (53140532699) — success: Markdown diff checks passed. Run: https://github.com/agentnht/doh-health-monitor/actions/runs/53140532699.


### 4.12. Пятый пакет исследования — точные границы update/rollback

Трассировка выполнена по transaction.rs: startup_gate_with_runtime(), install_satellites_with_paths(), stop_update_services(), start_services(), snapshot_current_with_paths_and_hooks(), recover_rollback_with_paths(), recover_pending_rollback_with_paths() и commit_after_ready_with_paths().

#### Запуск транзакции и порядок операций

1. startup_gate() вызывается из daemon startup до запуска DNS/HTTP/background workers. Он требует root:root data directory, вычисляет plugin root из current_exe()/bin/.. и использует фиксированные host paths. Это не внешний installer transaction: он стартует после того, как новый package tree уже оказался в plugin root (сегодня это делает Plugin Manager overlay).
2. При отсутствии `installed-state.json` первая adoption делает baseline snapshot текущего package tree и существующих host files. Это регистрация уже размещённого пакета, а не первичная установка: код предполагает существующие package root и host prerequisites, не выполняет полный bootstrap новой установки. Snapshot фиксирует текущее состояние для транзакционной модели, но не является rollback к предыдущей версии и не заменяет FreshInstall/uninstall compensation.
3. При обновлении существующей установки до любых изменений проверяется наличие last-good и совпадение его build_id с installed-state. Несовпадение или отсутствие snapshot блокирует update как небезопасный.
4. До остановки сервисов атомарно записывается update-state с status=update_pending, phase=prepared, предыдущей и целевой build/release/config identities и снимком active state. После этого останавливаются только ранее активные Bot/Broker/cleanup timer/backup timer; cleanup и backup oneshot должны завершиться, прежде чем продолжать.
5. Satellite installation определяется registration file: артефакты scope=telegram пропускаются, если root-owned Telegram registration отсутствует; scope=always (plugin-backup helper) устанавливается независимо. Каждый файл копируется атомарно с проверкой owner/mode и SHA-256. Текущий код не делает manifest-driven prune произвольных дополнительных файлов в host libexec — этот аспект нужно отдельно учесть в uninstall/upgrade design.
6. Создаётся config generation backup (если нужна миграция), его имя фиксируется в update-state; затем миграция применяется атомарно. После этого запускается ранее активный набор служб и транзакция переходит в status=starting/phase=readiness_pending.

#### Readiness, commit и recovery

- Readiness проверяет HTTP /healthz основного daemon (200), активность тех satellite units, которые были активны до update, отсутствие роста restart counters Bot/Broker, завершение cleanup/backup oneshot и наличие Broker socket, если Broker был активен.
- Первая transient readiness failure сохраняет pending для одной попытки после перезапуска процесса. Startup gate долговечно отмечает retry как использованный; повторный transient failure или terminal failure переводит транзакцию в rollback_pending. Это намеренная одноразовая retry policy.
- Commit после readiness копирует текущие management script и recovery executable в host libexec, проверяет build identity, записывает installed-state, затем update-state=committed и только после durable commit record ротирует last-good. Если процесс остановился между commit record и snapshot rotation, следующий startup gate завершает snapshot, сравнив build_id.
- Rollback сначала записывает rollback_pending, затем полностью валидирует last-good (integrity manifest, дерево, владельцы/права) до остановки служб и любых восстановительных изменений. Восстанавливаются package tree, host libexec, семь unit files, прежняя config generation из config.json.gen-1.bak при необходимости, installed-state и прежнее active state служб.
- Host recovery entrypoint работает из host libexec и не вычисляет plugin root через current_exe(). Если live plugin executable отсутствует, проверенный host recovery binary может временно восстановить ожидаемый executable slot; после rollback daemon re-exec запускает восстановленный root-owned executable.
- Ошибка rollback классифицируется: retryable systemd/D-Bus failure оставляет rollback_pending для повторного восстановления; terminal failure записывает rollback_failed/manual_recovery_required и блокирует автоматический старт до ручного вмешательства.
- installed-state и update-state — frozen v1 on-disk contracts с deny_unknown_fields. Нельзя просто добавлять поля: старый recovery binary не сможет прочитать изменённую структуру. Новые поля требуют отдельного версионируемого файла/миграции.

#### Ресурсные границы, которые автономизация обязана сохранить

| Ресурс | Что делает текущая транзакция | Следствие для автономного контракта |
|---|---|---|
| Package tree | Snapshot без data/, backup/, plugin.log; staged restore и атомарная замена дерева | Нужен однозначный install root и сохранение crash-safe directory swap. |
| Runtime data root | installed/update state и config migration backup; целиком в last-good не копируется | Данные/секреты требуют отдельного backup contract, не подменять last-good. |
| Host libexec | Устанавливает satellites и при commit сохраняет management/recovery helpers; snapshot всего дерева | Нужен durable ownership ledger и политика удаления только ресурсов, которыми владеет продукт. |
| Systemd unit files | Snapshot семи имён; active state четырёх постоянных служб/timers; daemon-reload при восстановлении | Отделить файлы определения от фактического active/enabled state; не считать все семь активными. |
| Telegram registration | Определяет, можно ли ставить Telegram-scoped satellites | Registration — переключатель scope, а не доказательство здоровья Bot/Broker. |
| Last-good | Временная staging копия, integrity manifest, ротация current/previous, recovery после прерванной ротации | Сохранить staging/validation/fsync/rotation semantics при смене путей. |
| Recovery executable | Отдельная host-level копия вне заменяемого package tree | Автономное обновление обязано иметь recovery path, независимый от новой/повреждённой версии пакета. |

Ключевое ограничение текущей реализации: транзакция привязана к root-owned data/package directories, systemctl, /etc/systemd/system и фиксированным /var/lib и /usr/local/libexec paths. Поэтому её нельзя объявлять автономной только после снятия LUCX_PLUGIN_DATA; потребуется согласованная замена host resource contract при сохранении описанного порядка операций.

#### Открытые проверки после трассировки

1. Проверить каждую точку отказа между записями фаз и side effects: stop services, satellite copy, config backup/migration, start services, readiness, recovery helper publication, installed-state, committed state и snapshot rotation.
2. Проверить поведение при лишних/устаревших satellite files в host libexec и определить, когда их разрешено удалять.
3. Сопоставить тесты transaction.rs с указанными crash points; проверить ignored tests, baseline reader compatibility и актуальные CI результаты.
4. Спроектировать отдельные контракты `FreshInstall` и `Update`: FreshInstall должен bootstrap-ить чистую установку и обрабатывать частичный отказ без предположения о предыдущей версии; Update должен транзакционно заменять существующую установку, сохраняя last-good и recovery. Не переносить ZIP-overlay/pre-start baseline sequencing как требование целевой поставки.


### Журнал пакета исследования 5 — транзакционные границы

- Прослежены startup gate, первая adoption, update phases, satellite scope gating, readiness retry, commit ordering, last-good rotation и rollback recovery.
- Подтверждено, что текущий startup transaction запускается после появления package tree в plugin root; первая adoption snapshot-ит текущее дерево и регистрирует уже размещённую установку. Это не реализация FreshInstall и не rollback к предыдущему package.
- Уточнено, что Telegram satellites ставятся только при наличии root-owned registration, а always-scoped backup helper — независимо.
- Подтверждена независимая host-level recovery копия и frozen v1 compatibility contract для installed/update state.
- Остались failure-boundary matrix, prune policy host satellites и проектирование отдельного FreshInstall-контракта; pre-start staging до ZIP overlay не является требованием целевой поставки.


### 4.13. Шестой пакет исследования — побочные эффекты административного меню

Повторно прослежены функции run_check(), initialize_plugin(), run_web_ui(), panel_api_action(), install_panel_api_autostart(), panel_api_start_on_boot() и Smart Hosts call sites в scripts/plugin-management.sh.

| Действие | Подтверждённый call path и side effects | Классификация / ограничение |
|---|---|---|
| Проверка состояния | detect_plugin_service() выбирает panel или standalone unit; Rust CLI check вызывается с LUCX_PLUGIN_DATA и именем службы. Затем запускается checker из установленного package, Xray DNS policy проверяется read-only. | Сама Xray проверка не меняет конфигурацию Xray; Rust check пока зависит от plugin data env и знает panel service identity. |
| Инициализация DNS listener | Проверяет config.initialized=false, блокирует config.json.lock, проверяет UDP/TCP bind доступность, формирует временный JSON, сохраняет config.json.bak и атомарно заменяет config. После снятия lock выполняет restart и проверяет оба listener-а; при отказе восстанавливает backup и повторяет restart. | Продуктовая операция, но restart сейчас вызывает panel_api_action() — LucX API. Это скрытая panel-зависимость даже если detect_plugin_service() обнаружил standalone unit. В автономном режиме нужен lifecycle adapter по выбранному владельцу службы, а не безусловный Plugin Manager API. |
| Web UI через SSH tunnel | Запускает отдельный бинарный процесс в coprocess с LUCX_PLUGIN_DATA; получает ephemeral loopback port и bootstrap token; закрытие stdin pipe останавливает процесс; скрипт управляет SSH tunnel и завершением дочернего процесса. | Продуктовая функция; pipe supervisor создаёт сам admin script, LucX для неё не обязателен. Но data path пока plugin-specific. |
| Smart Hosts | CLI status/enable/disable вызывается напрямую с LUCX_PLUGIN_DATA. | Продуктовая функция; убрать env dependency через единый Core path resolver. |
| LucX-UI API submenu | Использует временный admin API token панели, curl config с mode 0600, flock; выполняет API start/stop/restart и ждёт ожидаемое состояние. В cleanup пытается отозвать токен, иначе ротирует его локально. | Необязательный panel adapter. Эти операции не должны становиться control plane автономного продукта. |
| Panel autostart | Проверяет x-ui.service, передаёт start через Plugin Manager API, публикует host-level copy management script и unit, зависящий от x-ui.service. В unit DNS процесс остаётся под управлением Plugin Manager. | Только panel adapter; не использовать как автономный daemon service. |
| Legacy standalone cleanup при panel API action | panel_api_action() вызывает remove_legacy_standalone_autostart(): отключает/удаляет legacy service/timer/healthcheck unit и helper. | Безопасно только в контексте сознательного переключения на panel ownership. Нельзя вызывать из общего product restart path или автономного lifecycle. |

#### Ключевое следствие

Нынешний скрипт уже различает две службы при диагностике, но отдельные продуктовые операции всё ещё безусловно используют LucX API. Нужна явная граница между: (1) операциями конфигурации/Core, (2) абстракцией lifecycle владельца daemon, (3) необязательным LucX API adapter. В автономном режиме не должно быть скрытого вызова panel_api_action() и удаления legacy units, предназначенного для переключения на panel ownership.

Инициализация также предупреждает, что проверка свободного порта и последующий bind не атомарны: probe sockets закрываются до перезапуска daemon, поэтому порт теоретически может занять другой процесс. Это существующая гонка, не связанная с автономизацией; при переносе поведения её нужно сохранить как известное ограничение либо решить отдельным изменением с тестами.


### Журнал пакета исследования 6 — административные side effects

- Подтверждён точный путь инициализации: config lock, backup, атомарная запись, restart, проверка UDP/TCP listeners и восстановление config при ошибке.
- Выявлена скрытая зависимость: restart в initialize_plugin() безусловно использует LucX-UI API, несмотря на наличие standalone service detection.
- Отделены panel-only операции (API token, start/stop/restart, Host override, x-ui autostart и удаление legacy manager) от продуктовых функций (Web UI, Smart Hosts, DNS config, read-only Xray diagnostics).
- Изменён только Markdown tracker; исходники и скрипты не менялись.


### 4.14. Седьмой пакет исследования — Telegram Bot и Broker dispatch

#### Разрешённые операции и фактические исполнители

| Broker operation | Bot command/confirmation | Исполнитель Broker | Зависимость |
|---|---|---|---|
| plugin.status | /status, /plugin_status | plugin-management.sh --plugin-api-status | LucX-UI API |
| plugin.start | /plugin_start | plugin-management.sh --plugin-api-start | LucX-UI API |
| plugin.stop | /confirm_plugin_stop (после отдельного подтверждения) | plugin-management.sh --plugin-api-stop | LucX-UI API |
| plugin.restart | /confirm_plugin_restart (после отдельного подтверждения) | plugin-management.sh --plugin-api-restart | LucX-UI API |
| settings.status | /settings | Rust CLI features status --json | LUCX_PLUGIN_DATA и текущий data root |
| settings.smart_hosts.enable | /smart_hosts_on | Rust CLI features smart-hosts enable | LUCX_PLUGIN_DATA и текущий data root |
| settings.smart_hosts.disable | /confirm_smart_hosts_off | Rust CLI features smart-hosts disable | LUCX_PLUGIN_DATA и текущий data root |

Неизвестные операции отклоняются. Bot не отправляет stop/restart/disable до отдельной подтверждающей команды; state-changing Telegram update старше пяти минут или без даты не исполняется. Bot принимает только приватные чаты и user IDs из allowlist.

#### IPC и модель привилегий

- Broker принимает только фиксированный Operation enum; request line ограничен 4096 bytes, command output — 16 KiB, одновременные соединения — 16, timeout запроса — 10 секунд.
- До чтения команды Broker проверяет Unix peer UID против единственного allowed UID. Socket — root-owned, mode 0660, с выделенной management group; parent directory должен быть root-owned и не writable для group/others. Stale path заменяется только если это root-owned Unix socket; произвольные файлы не удаляются.
- Bot unit работает от отдельного непривилегированного bot user/group; Broker unit работает от root с ограниченным capability set. Credentials Bot доступны через read-only bind mount; Bot state offset хранится отдельно в StateDirectory.
- Для feature commands Broker запускает фиксированный plugin binary с очищенным environment и LUCX_PLUGIN_DATA, затем задаёт plugin UID/GID (текущая конфигурация требует root:root). Для lifecycle commands он запускает root-owned management script с одним фиксированным аргументом. Оба subprocess ограничены process group, deadline и output cap.
- Текущая архитектура фактически смешивает два контура: Smart Hosts/settings команды вызывают продуктовый Rust CLI, а plugin lifecycle команды идут через LucX Plugin Manager API. Поэтому Telegram Bot/Broker не является автономным lifecycle manager, несмотря на отдельный Broker daemon и socket.

#### Следствие для автономизации

Нельзя просто убрать LUCX_PLUGIN_DATA из Broker unit и оставить прежний dispatch. Нужно сохранить неизменными peer credential validation, allowlist, confirmation flow, stale-update rejection, request/output/time limits и privilege separation, но заменить исполнителя plugin.start/stop/restart/status на утверждённый автономный service lifecycle API. Panel API операции должны остаться в отдельном необязательном адаптере. До этого Telegram activation в standalone режиме будет частично работоспособна: settings могут вызываться через CLI после смены path contract, но lifecycle commands останутся привязаны к LucX.


### Журнал пакета исследования 7 — Broker dispatch и security boundary

- Составлена точная таблица семи разрешённых Broker operations и Bot command/confirmation mapping.
- Подтверждены IPC limits, peer UID enforcement, socket owner/mode, stale socket validation и privilege separation Bot/Broker.
- Выявлено, что четыре plugin lifecycle operations Broker вызывают panel API CLI, а три settings operations — Rust features CLI. Автономизация требует смены lifecycle executor без расширения allowlist и без ослабления IPC security.
- Изменён только Markdown tracker; исходники и scripts не менялись.


### Журнал проверок документации — пакет исследований 4–7

- Commit 5fff7db07ed268bc2a73099efc7da20e6e506969 — docs-only CI run #200 (53140585831): success, Markdown diff checks passed. https://github.com/agentnht/doh-health-monitor/actions/runs/53140585831
- Commit b77a52826bf322430c57d91e01f7aab8b3ec4b12 — docs-only CI run #201 (53140718221): success, Markdown diff checks passed. https://github.com/agentnht/doh-health-monitor/actions/runs/53140718221
- Commit 09b467d6009b1bd7a3f61afd7b0ba8b1c3d411c2 — docs-only CI run #202 (53140802714): success, Markdown diff checks passed. https://github.com/agentnht/doh-health-monitor/actions/runs/53140802714


### 4.15. Восьмой пакет исследования — partial activation, cleanup и backup scope

#### Telegram activation: порядок side effects и незакрытое окно

Функция `telegram_bot_activate()` выполняет действия в следующем порядке:

1. Проверяет release artifacts и system dependencies; эти проверки не должны менять ownership продукта.
2. Проверяет plugin root/data/binary ownership и permissions.
3. Создаёт недостающие management group, bot group и bot user. Флаги `TELEGRAM_CREATED_*` пока находятся только в памяти shell-процесса.
4. Создаёт или валидирует `telegram-bot.env` с token и allowlist.
5. Копирует Bot/Broker/management/cleanup binaries/scripts в host libexec и последовательно устанавливает четыре unit files плюс две unit backups.
6. Только после этого пишет root-only registration, где сохраняются plugin root/data path и ownership flags.
7. Выполняет daemon-reload, enable units, запускает cleanup timer, перезапускает Broker и Bot и проверяет active state.

Критическое failure window находится между шагами 3 и 6. Если процесс завершается после создания одной или нескольких учётных записей, после записи credentials или после частичной установки host files/units, но до `telegram_bot_write_registration()`, durable ownership record ещё нет. Cleanup watcher читает только registration и потому не может достоверно определить, какие ресурсы принадлежат незавершённой активации. Это может оставить orphan accounts, credentials, helper binaries или units. Если registration уже записана, последующие ошибки оставляют запись намеренно — это корректно обеспечивает retry, но не закрывает более раннее окно.

Повторный запуск активации также требует особой осторожности: существующие accounts могут быть созданы предыдущим неудачным запуском, однако без registration новый запуск увидит их как существующие и запишет ownership flag=false. Тем самым происхождение ресурсов может быть потеряно окончательно.

**Требование к standalone installer:** до первого host side effect должен существовать durable transaction/intent record с уникальным installation identity, ownership flags и фазой. Каждая операция должна быть идемпотентной либо иметь компенсирующее действие. Завершение activation фиксирует committed state; recovery продолжает или откатывает незавершённую фазу. Нельзя считать сам факт наличия system account доказательством владения продуктом.

#### Cleanup: подтверждённые гарантии и границы

- Cleanup запускается только от root, проверяет root:root mode 0600 registration и mode 0700 родительского каталога, блокирует параллельный запуск через flock.
- Отсутствие plugin root должно наблюдаться шесть последовательных запусков таймера с интервалом пять минут. Возвращение каталога сбрасывает счётчик; повторная проверка после остановки Bot/Broker отменяет cleanup и восстанавливает службы, если каталог вернулся.
- Bot/Broker сначала отключаются и останавливаются. Если любой остаётся active, cleanup прекращается, registration остаётся для retry.
- Затем удаляются их unit files, host executables/scripts и runtime directories. Пользователь удаляется только если его создал продукт и нет процесса с его UID; группы — только если они созданы продуктом и не имеют членов.
- Cleanup units и их host backups удаляются в конце. При неудачном daemon-reload cleanup units восстанавливаются из host backups и timer повторно включается. Registration удаляется последней, после успешного завершения всех проверок/удалений.
- Registration сохраняет только ownership трёх account resources (bot user, bot group, management group), но не имеет отдельных ownership flags для каждого helper/unit/runtime directory. Сейчас это приемлемо лишь при предположении, что эти имена и пути эксклюзивно принадлежат одной установке. Для standalone multi-instance/upgrade design ownership должен быть явным и namespaced.
- Cleanup watcher трактует отсутствие plugin root как uninstall только после длительного периода, но это всё равно косвенный сигнал от внешней системы распространения. У автономного installer должен быть явный uninstall intent, а cleanup должен проверять installation identity, а не только path absence.

#### Backup: что реально сохраняется

Daily helper `plugin-backup.sh`:
- Проверяет абсолютный non-symlink package root, `build-manifest.json` и `config_generation`.
- Создаёт один архив `backup/dhm.gen-<generation>.tar.gz`, mode 0600 root:root.
- Исключает `./data`, `./backup`, `./plugin.log`; проверяет читаемость архива через `tar -tzf`.
- Сначала атомарно публикует новый архив и только затем удаляет предыдущие поколения. При ошибке до публикации прежний архив остаётся.
- Behavioral test проверяет permissions, package contents, исключение runtime secret/log, замену поколения, отказ на invalid/missing/symlink manifest, symlink backup dir и отсутствие jq.

Это внутренний **ежедневный архив комплекта поставки**, а не резервная копия установки или пользовательских данных. Его состав намеренно ограничен package tree: runtime data, конфигурация, секреты, Telegram offset, transaction state, host libexec и systemd units в него не входят. Это соответствует назначению helper и не является пробелом функциональности. Восстановление этого архива как пользовательской копии не требуется.

Не смешивать его с двумя другими механизмами:
- **Last-good** — транзакционный снимок предыдущего принятого комплекта, host libexec и контролируемых units; используется для rollback. Он также намеренно исключает `data/`, `backup/` и `plugin.log`.
- **Generation backup** — исходный `config.json`, атомарно сохранённый перед реальной миграцией поколения и указанный в durable `update-state.json`; при rollback восстанавливается именно он.
- Web UI `config.json.bak` — отдельная копия конфигурации для отката неудачной ручной инициализации; это не часть package archive и не замена generation backup.

Следовательно, отсутствие restore/import команды для daily package archive не является открытым вопросом и не должно становиться блокером standalone-перехода.

#### Предварительная матрица lifecycle/ownership

| Ресурс | Создание/обновление | Восстановление/удаление | Открытый контракт |
|---|---|---|---|
| Bot user/group | telegram_bot_ensure_accounts() | cleanup удаляет только при ownership flag и отсутствии процессов/членов | Durable intent до создания; collision и reuse policy. |
| Management group | telegram_bot_ensure_accounts() | cleanup удаляет только созданную и пустую группу | Учитывать внешние accounts, присоединённые позже. |
| telegram-bot.env | prompt credentials, package root, root:bot-group 0640 | Cleanup сам файл не удаляет; он исчезает вместе с package tree при внешнем uninstall | Секрет должен быть в отдельном persistent secret store и иметь независимую backup/rotation policy. |
| Bot/Broker binaries и management/cleanup helpers | Stage в host libexec | Cleanup удаляет fixed filenames; transaction last-good сохраняет libexec tree | Нужен per-install manifest с hash/owner/mode и safe prune. |
| Bot/Broker/cleanup units | Генерируются и устанавливаются shell script | Cleanup удаляет Bot/Broker units, затем собственные units; transaction восстанавливает snapshot | Генерация должна быть версионируемой и отделённой от panel adapter. |
| RuntimeDirectory /run/... | systemd RuntimeDirectory или cleanup | Удаляется cleanup после остановки | Runtime-only, не backup. |
| Bot StateDirectory /var/lib/... | systemd StateDirectory; атомарный update offset | Cleanup текущим скриптом явно не удаляет persistent StateDirectory | Нужна retention policy для update offset и uninstall. |
| Telegram registration | Пишется после stage host files | Удаляется последней | Добавить intent/phase и расширить ownership journal с backward-compatible migration. |
| Daily package archive | Timer + plugin-backup.sh | Автоматическое restore не найдено в изученных call paths | Определить формат, CLI restore и проверку до публикации восстановленного дерева. |
| Runtime data/secrets | Core и admin features | Last-good/package archive исключают data | Отдельный пользовательский backup/restore contract. |

#### Новые обязательные проверки

1. Inject failure после создания каждой группы и пользователя, после записи token, после каждого host file/unit install, после registration, после daemon-reload, enable, timer start, Broker restart и Bot restart.
2. После каждого отказа повторный activation/cleanup должен определить ownership без утечки и без удаления ранее существовавших системных accounts/resources.
3. Проверить uninstall при plugin root отсутствует/возвращается во время cleanup, Bot/Broker не останавливаются, user process остаётся, group имеет внешнего участника, cleanup unit backup отсутствует, daemon-reload падает.
4. Проверить, удаляет ли systemd StateDirectory после disable/remove units; не предполагать, что удаление unit очищает persistent state автоматически.
5. Сделать отдельный restore design и тесты для package archive и user data; не восстанавливать secrets автоматически без явной политики.


### Журнал пакета исследования 8 — activation/cleanup и backup

- Подтверждён порядок Telegram activation и найдено окно до durable registration, в котором возможны orphan resources и потеря ownership flags.
- Прослежены шесть cleanup checks, reappearance cancellation, stop verification, ownership-gated user/group removal, cleanup unit restoration и финальное удаление registration.
- Подтверждён scope daily package archive и тестовое покрытие его исключений/атомарной публикации; archive не является data backup.
- В изученных backup helper/tests/admin call paths restore workflow не найден; требуется repository-wide search.
- Изменён только Markdown tracker; исходники и scripts не менялись.


### Дополнение к пакету 8 — поиск restore entrypoints и проверка документации

- Выполнен repository-wide GitHub code search по restore backup/archive, restore plugin backup, tar extraction, backup restore data и import backup. Найдены только config backup/migration paths и их tests; entrypoint восстановления daily package archive в результатах поиска не обнаружен. Вывод остаётся ограниченным поисковой индексацией: перед проектированием restore нужен дополнительный ручной проход по всем CLI/API commands.
- Commit 44e6b46cb187b1a7c1ef30cea1a09a88a821ca85 — Docs-only CI run #205 (53154867183): success, Markdown diff checks passed. https://github.com/agentnht/doh-health-monitor/actions/runs/53154867183


### 4.16. Сверка реализации поколений конфигурации и транзакционного обновления со спецификацией

**Основание сверки:** `docs/config-generation-and-transactional-updates.md` и исходники текущей ветки `experiment/rust-quad-doh-integration`. Проверены `rust-core/src/transaction.rs`, `rust-core/src/main.rs`, `rust-core/src/config.rs`, `rust-core/src/config_sources.rs`, `scripts/plugin-management.sh`, `scripts/plugin-backup.sh` и `scripts/build-rust-core-release.sh`. Это сверка исходного кода с документированным контрактом, а не подтверждение VPS-приёмки.

#### Результат по основным контрактам

| Контракт спецификации | Реализация в коде | Результат сверки / значение для standalone |
|---|---|---|
| Разделение `config_generation`, `release_id`, `build_id` | `BuildManifest`, `InstalledState`; builder генерирует уникальный build ID из Git SHA, CI run/timestamp и attempt | Соответствует. В автономном пакете сохранить все три независимых идентификатора. |
| Реестр поколений | `config-schema.json`; Rust сверяет schema version/current generation с build manifest | Соответствует описанному контракту. Преобразование остаётся в Rust, не переносить в shell installer. |
| Виртуальное поколение 1 и первое фактическое 1.1 | Rust принимает только `1` и `1.1`; отсутствие поля трактуется как `1`; defaults создают `1.1` | Соответствует. Нельзя описывать 1 как ранее выпущенную Rust-версию. |
| Миграция 1 → 1.1 | `prepare_config_migration` сохраняет `config.json.gen-1.bak`; `apply_config_migration` добавляет поколение, при отсутствии выводит `initialized`, валидирует через `Config::from_json`, атомарно заменяет config | Соответствует. При совпадении поколения выполняется validation без backup и переписывания. |
| Durable transaction state | `update-state.json` записывается атомарно с fsync; хранит previous/target identities, service state, config backup reference, phase/status и rollback_attempted | Соответствует документированной схеме. Структуры state — frozen v1 с `deny_unknown_fields`; расширять их без версионированного контракта нельзя. |
| Ранний startup/recovery gate | `main.rs` вызывает transaction gate до запуска DNS/background workers; незавершённое состояние обрабатывается до проверки нового manifest | В целом соответствует. Код дополнительно допускает одну durable readiness retry перед rollback; затем выполняет rollback. |
| Проверка текущего plugin build manifest | Rust проверяет build identity, ровно пять satellite entries, scope/source/target/mode/hash, безопасные пути и соответствие поколения в schema registry | Это поведение текущей plugin-поставки. Для standalone определить отдельно, какие проверки остаются нужными; пять plugin satellite entries и их targets не являются обязательным standalone contract. |
| Остановка и восстановление сателлитов | Снимок активных Bot/Broker/Cleanup timer/Backup timer и NRestarts; остановка timers, ожидание oneshot (60/300 сек), остановка Bot/Broker; повторный запуск только прежних активных | Соответствует. Это не общий Stop/Start: обычный запуск не переустанавливает и не перезапускает сателлиты. |
| Установка текущих plugin host artifacts | Временные файлы в целевом каталоге, root ownership/mode, SHA verification, rename; Telegram scope только при registration, always scope независимо | Описывает plugin deployment. В standalone перечень и lifecycle host resources определить независимо, без автоматического переноса scopes/targets. |
| Readiness и commit | HTTP `/healthz` 200, active state прежних units, NRestarts, Broker socket, quiescence oneshots; installed state и committed state durable до ротации last-good | Соответствует основной последовательности. VPS DNS E2E и нагрузочные проверки остаются отдельной приёмкой, не заменяются health endpoint. |
| Last-good | Staging snapshot; package без `data/`, `backup/`, `plugin.log`; host libexec и семь контролируемых unit files; integrity manifest с path/type/mode/uid/gid/size/SHA256; ротация через previous slot | Соответствует. При адаптации сохранить проверку полного snapshot до destructive rollback и staging/rename/fsync semantics. |
| Rollback/recovery | Проверка snapshot до остановки служб и изменений; восстановление package, host libexec/units, generation config backup и installed state; восстановление прежнего active state; `exec` восстановленного бинарника | Соответствует. Host-level recovery executable позволяет выполнить восстановление вне заменяемого plugin tree. |
| Первая adoption / baseline | `--prepare-transactional-update` в `plugin-management.sh` проверяет уже существующую остановленную установку, отсутствие `installed-state.json`/last-good, поддерживаемое поколение config и возможность recovery; затем snapshot-ит текущее дерево, публикует host recovery executable и записывает legacy installed state. | Это **не FreshInstall** и не механизм установки продукта с нуля. Команда рассчитана на уже размещённое дерево и подготовленные host prerequisites. Предварительный запуск до ZIP overlay — историческое требование старого ZIP-based upgrade flow; в целевой standalone поставке ZIP не будет, поэтому это требование не переносится. Нужен отдельный bootstrap-контракт первой установки. |
| Daily package archive | `plugin-backup.sh` берёт generation из build manifest, архивирует package tree, исключает `data/`, `backup/`, `plugin.log`, проверяет tar и атомарно публикует одну копию | Соответствует разделу 9. Это механизм сопровождения поставки, не пользовательский backup. |
| Обычный Stop/Start | Gate сравнивает installed/build/config identity; при совпадении валидирует config и запускает обычный runtime без update transaction | Соответствует инварианту: сателлиты, archive и generation backup не трогаются. |

#### Подтверждённые границы и ограничения текущей реализации

1. **Реализация не автономна.** `transaction.rs` использует `current_exe()/bin/..`, требует root-owned data/plugin directories и жёстко задаёт `/var/lib/doh-health-monitor/last-good`, `/usr/local/libexec/doh-health-monitor`, `/etc/systemd/system`, Telegram registration и systemd unit names. Это границы адаптации, а не основание отказываться от транзакционного механизма.
2. **Формат installed/update state — compatibility contract.** Оба Rust struct используют `deny_unknown_fields`; комментарий в коде прямо запрещает добавлять поля в frozen v1 без отдельного версионированного файла. Новая standalone identity/installation metadata должна вводиться совместимым способом, чтобы старый recovery binary мог прочитать состояние, необходимое для rollback.
3. **Текущая первая adoption не является FreshInstall.** `--prepare-transactional-update` проверяет уже существующий остановленный daemon, отсутствие installed state/last-good, отсутствие symlink в package и host libexec, поддерживаемое поколение config и поддержку `--recover-rollback` предыдущим бинарником. Затем snapshot-ит уже существующее дерево, публикует host recovery executable и записывает legacy installed state. Это поведение полезно как механизм adoption/migration существующей установки, но не задаёт bootstrap новой установки. В целевой standalone поставке ZIP overlay отсутствует, поэтому требование выполнить эту команду до распаковки ZIP удаляется. Необходимо отдельно спроектировать FreshInstall: создание структуры установки и host resources, начальную регистрацию, запуск и readiness; определить компенсацию частичного отказа без притворного rollback к несуществовавшей предыдущей версии.
4. **Snapshot — это не копия пользовательских данных.** Рабочий config возвращается отдельным generation backup. Остальные runtime data остаются на месте при package rollback; миграция обязана быть обратимой или иметь собственный явный recovery contract для затрагиваемых данных.
5. **Current rollback validates snapshot before service stop.** Нельзя переносить destructive stop/restore выше полной проверки целостности last-good. Retryable системная ошибка и terminal failure различаются; после исчерпания допустимой попытки выставляется `rollback_failed` и startup закрывается.
6. **Commit не равен запуску процесса.** Сначала readiness, затем host recovery/helper publication, installed state, committed state и snapshot rotation; только после commit runtime запускает gated DNS/background workers. Сохранить именно эту границу.
7. **Daily package archive не участвует в rollback.** Он создаётся timer-ом отдельно; update lifecycle только останавливает timer и дожидается уже выполняющегося oneshot перед заменой helper. Не использовать архив вместо last-good.
8. **Спецификация описывает текущий LucX/systemd контракт.** В standalone не переносить буквально panel autostart, Plugin Manager API, фиксированные plugin paths и внешние сигналы отсутствия plugin root. Вместо них определить автономный service lifecycle и явный install/update/uninstall intent, сохранив транзакционные гарантии.
9. **Наличие кода не доказывает фактическое поведение на целевой ОС.** Владельцы каталогов, реальные unit contents, daemon-reload, service stop/start, recovery после прерывания и DNS E2E требуют отдельной VPS-приёмки на согласованной платформе.

#### Уточнение статуса Stage 0 по результатам сверки

- S0-04 остаётся **в работе**: основной алгоритм и ключевые failure boundaries подтверждены; необходимо свести каждый crash hook/unit test с фазами durable state и завершить полную матрицу отказов.
- S0-08 переводится в **выполнено**: назначение всех трёх механизмов установлено; отсутствие пользовательского restore у package archive не является дефектом или требованием.
- S0-10 остаётся открытой задачей: ресурсная матрица должна опираться на эту транзакционную модель, отдельно выделяя package files, runtime data, config generations, host helpers, units, credentials и внешние adapters.
- S0-11—S0-14 остаются открытыми: текущая реализация подтверждает поведение, которое требуется сохранить, но не определяет автоматически новые standalone paths, init/service contract, installation identity или миграцию с панели.

#### Журнал сверки

- Проверены спецификация `docs/config-generation-and-transactional-updates.md` и перечисленные выше production source files на текущем HEAD ветки.
- Сверка документирует соответствие/границы реализации; исходники и runtime поведение не изменялись.
- Изменён только `docs/STANDALONE-IMPLEMENTATION-TRACKER.md`; проверки Rust Core не запускаются этой документационной правкой, требуется Docs CI.

### 4.17. Матрица отказов и восстановления транзакционного обновления

**Область:** текущая реализация rust-core/src/transaction.rs и startup orchestration в rust-core/src/main.rs. Матрица относится к Update уже зарегистрированной установки и отдельно отмечает первую adoption. Это не спецификация FreshInstall и не подтверждение VPS-приёмки.

#### 4.17.1. Failure-boundary matrix

| Фаза / durable state | Возможный отказ или crash boundary | Текущее защитное поведение / recovery | Существующие тесты | Недостающая проверка |
|---|---|---|---|---|
| Чтение update state | Файл отсутствует, повреждён, неизвестный status/schema | Незавершённый state обрабатывается до проверки нового manifest; неизвестный status и rollback_failed закрывают startup | update_state_only_treats_incomplete_statuses_as_pending; tx05_state_v1_is_bidirectionally_compatible_with_frozen_previous_schema | Повреждённая/оборванная запись и fail-closed до workers |
| Проверка текущих plugin build metadata | Текущий build-manifest/artifact повреждён при pending transaction | Pending rollback выполняется раньше build metadata validation; без pending state невалидные metadata блокируют запуск | Текущие build-manifest/path/hash validation tests в transaction.rs | Child-process test: corrupt metadata + pending state → rollback раньше validation; standalone metadata contract проверить отдельно |
| Проверка installed identity | Нет installed state, generation расходится с config, last-good отсутствует/не совпадает | Несовпадение generation блокирует update; зарегистрированный Update без соответствующего last-good запрещается | tx05_baseline_reader_reads_current_writer_state; tx05_state_v1_is_bidirectionally_compatible_with_frozen_previous_schema | Полная таблица комбинаций installed state / config / last-good |
| Первая adoption | Snapshot текущего package/host tree не завершён | Ошибка останавливает gate до регистрации транзакции; snapshot не является предыдущей версией. Это не FreshInstall | Общие snapshot integrity/rotation tests | Crash/retry matrix для adoption на каждом шаге snapshot |
| Подготовка last-good | Snapshot отсутствует, повреждён, содержит symlink или не соответствует installed build | Update отказывается начинаться; полный snapshot валидируется до destructive rollback | last_good_integrity_detects_modified_added_removed_and_mode_changed_files; snapshot_validation_rejects_nested_symlink_before_restore_mutation | Отдельный integration test на несовпадение build ID |
| Snapshot staging/rotation | Ошибка copy, manifest write, rename или fsync; crash между current/previous slot | Staging валидируется; после прерывания восстанавливается предыдущий слот либо принимается уже опубликованный валидный новый snapshot | snapshot_rotation_recovers_previous_slot_after_interrupted_publish — отдельный child process с `_exit` в точках `after-previous` и `after-publish`; last_good_integrity_detects_modified_added_removed_and_mode_changed_files | Реальный power-loss/fs durability после `_exit` и аппаратного отключения питания на целевой FS |
| Запись update_pending/prepared | Ошибка atomic state write или crash сразу после durable state | До durable state внешние side effects не должны начаться; после него startup видит pending transaction | Atomic writer и frozen-state tests | Child-process kill сразу после prepared и до stop services |
| Остановка служб | Stop одного unit/timer завершается ошибкой; crash в середине остановки | Pending state остаётся; recovery восстанавливает прежнее active state; ранее inactive units не включаются | tx03 injected stop/start failures и service masks; e2e01_startup_gate_executes_update_with_injected_host_paths | Crash после остановки каждого отдельного unit до записи satellites_stopped |
| Установка host artifacts | Небезопасный source/path, symlink, hash/mode mismatch, ошибка temp write/rename или частичная публикация | Allowlist manifest, SHA, temporary files и rename; pending rollback восстанавливает host libexec/units | packaged_sources_reject_symlinked_parent_directories; relative_manifest_paths_reject_absolute_and_parent_components; staged restore tests | Crash после публикации каждого отдельного host artifact |
| Generation backup | Backup не создан или ссылка на него не стала durable; crash между созданием файла и записью ссылки | Migration должна начинаться только после durable ссылки; лишний неиспользуемый backup безопаснее изменения config без recovery reference | config_migration_backs_up_generation_one_before_atomic_upgrade; migration_does_not_create_backup_for_an_unchanged_generation | Crash между backup creation и update-state reference |
| Config migration | Невалидный config, неподдерживаемая generation, atomic replace failure или crash около rename | Rust валидирует результат; pending rollback восстанавливает backup, указанный в durable state | invalid_migration_never_replaces_working_config; generation_one_config_without_dns_listeners_migrates_as_uninitialized; migration_does_not_override_explicit_uninitialized_state | Child-process crash до/после config rename и fsync |
| Повторный запуск служб | Не удалось запустить Bot/Broker/timers; crash после частичного старта | Pending state ведёт к rollback; запускаются только units, активные до транзакции | tx03 injected start/stop failures; e2e01 успешный injected-path сценарий | Crash после старта каждого unit и до readiness_pending |
| Main readiness | HTTP недоступен, timeout, malformed/truncated response, status не 200 | Первая retryable ошибка сохраняет durable retry checkpoint; следующая попытка после нового запуска; затем rollback | tx03_main_readiness_*; tx03_readiness_failure_allows_one_durable_restart_retry; tx03_startup_gate_retry_checkpoint_survives_process_restart | Проверить отсутствие запуска DNS/background workers на всех отказах |
| Satellite readiness | Ранее активный unit inactive; NRestarts вырос; Broker socket отсутствует; oneshot не завершился | Ошибки делятся на retryable/terminal; readiness проверяет только прежние active units и quiescence jobs | tx03_readiness_failure_classification_controls_retry_and_rollback; проверки verify_satellite_readiness | Отдельный integration case на каждое условие и каждую классификацию |
| Commit/recovery publication | Ошибка копирования management/recovery helper, записи installed state/committed или snapshot rotation; crash между ними | Сначала readiness, helper, installed state, durable committed, затем last-good rotation. После committed startup завершает snapshot publication, а не откатывает принятую сборку | e2e01_startup_gate_executes_update_with_injected_host_paths; commit_after_ready_with_paths | Crash после installed state, после committed и на каждой границе last-good rotation |
| Rollback preflight | Last-good отсутствует/повреждён/не проходит integrity | Весь snapshot проверяется до остановки служб и destructive mutations | snapshot_validation_rejects_nested_symlink_before_restore_mutation; last_good_integrity_detects_modified_added_removed_and_mode_changed_files | Проверка, что при каждой ошибке preflight services и live tree не меняются |
| Rollback package restore | Ошибка staging/rename или crash между directory swaps | Staged restore повторяется из immutable snapshot; после восстановления выполняется re-exec восстановленного binary | staged_directory_restore_recovers_each_rename_boundary проверяет все три состояния rename; staged_plugin_restore_preserves_runtime_state_and_resumes_interrupted_swaps проверяет plugin swap; tx02_rollback_reexecutes_restored_binary_after_live_executable_is_replaced проверяет re-exec | Эти тесты моделируют rename boundaries и прерванные состояния каталогов, но не все являются отдельными child-process `_exit` tests; реальная FS/reboot приёмка остаётся отдельной |
| Rollback host/systemd restore | Ошибка публикации unit, прерывание между unit files, daemon-reload failure | Staging пересобирается из immutable snapshot; retryable daemon-reload failure сохраняет rollback_pending | systemd_unit_restore_replays_after_interruption_between_publications моделирует interruption callback после первого unit; tx03_external_recovery_restores_plugin_host_config_and_installed_state дополнительно запускает независимый recovery process с аварийными выходами после plugin/host/config restoration; tx03_daemon_reload_failure_keeps_rollback_pending_for_retry | Нет отдельного реального systemd daemon-reload crash/power-loss теста на целевой ОС; callback interruption не равен принудительному завершению процесса |
| Rollback config/installed state | Backup отсутствует/повреждён/невалиден; crash во время восстановления config/installed state | Config валидируется, generation сверяется с previous generation; pending rollback допускает повтор | tx03_external_recovery_restores_plugin_host_config_and_installed_state содержит child-process `_exit` после plugin, host и config restoration и последующий recovery; tx03_external_recovery_preserves_readiness_retry_checkpoint; tx03_daemon_reload_failure_keeps_rollback_pending_for_retry | Нужно точечно подтвердить, что child crash-after-config расположен именно между config publication и installed-state publication; если нет — добавить отдельный hook на эту границу. Также отдельно покрыть повреждённый/отсутствующий generation backup |
| Возврат служб/rollback complete | Не удалось запустить ранее активную службу; crash до rollback_complete | При ошибке запуска rollback не объявляется завершённым; terminal failure переводится в rollback_failed/manual_recovery_required. Успешный rollback фиксируется durable и re-exec-ит старый binary | tx03_external_recovery_restores_plugin_host_config_and_installed_state; tx03_daemon_reload_failure_keeps_rollback_pending_for_retry; тестовые stop/start callbacks в этом блоке | Отдельный process-crash hook непосредственно после успешного старта служб и до записи rollback_complete; реальный systemd start failure/reboot acceptance || Retryable / terminal rollback failure | Временная системная ошибка или невосстановимое нарушение snapshot/compatibility | Retryable оставляет rollback_pending; terminal записывает rollback_failed и gate закрывает startup до ручного вмешательства | tx03_daemon_reload_failure_keeps_rollback_pending_for_retry; tx03_external_recovery_* | Полная terminal matrix и доказательство, что workers не запускаются |
| Обычный Stop/Start | Build/config identity совпадают, pending transaction отсутствует | Обычный путь: без update transaction, миграции, установки satellites и изменения last-good/archive | Startup gate short path; Config validation tests | Regression test с hash/mtime package archive, last-good, generation backup и satellites до/после |
#### 4.17.2. Существующее покрытие и точная сила тестов

По актуальному перечню тестов `transaction.rs` (54 теста в текущем файле) подтверждены следующие классы:

- **Snapshot integrity:** `last_good_integrity_detects_modified_added_removed_and_mode_changed_files` проверяет tamper/add/remove/mode; `snapshot_validation_rejects_nested_symlink_before_restore_mutation` — symlink до destructive restore.
- **Snapshot rotation с реальным завершением child process:** `snapshot_rotation_recovers_previous_slot_after_interrupted_publish` вызывает `_exit` после перемещения previous slot и после публикации нового snapshot, затем проверяет восстановление/валидность слота.
- **Directory restore boundaries:** `staged_directory_restore_recovers_each_rename_boundary` моделирует состояния до/между/после rename; `staged_plugin_restore_preserves_runtime_state_and_resumes_interrupted_swaps` проверяет plugin tree и сохранение runtime state. Это проверки recovery из промежуточного состояния, но не все они завершают отдельный процесс аварийно.
- **Systemd unit file restore:** `systemd_unit_restore_replays_after_interruption_between_publications` прерывает callback после первого unit и повторяет restore. Это не проверка реального systemd daemon-reload.
- **Config migration:** `config_migration_backs_up_generation_one_before_atomic_upgrade`, `generation_one_config_without_dns_listeners_migrates_as_uninitialized`, `migration_does_not_override_explicit_uninitialized_state`, `migration_does_not_create_backup_for_an_unchanged_generation`, `invalid_migration_never_replaces_working_config`.
- **Readiness:** HTTP status/parser/deadline/fragmentation/truncation покрыты отдельными `tx03_main_readiness_*` и `tx03_http_response_*` тестами; `tx03_readiness_failure_allows_one_durable_restart_retry` и `tx03_startup_gate_retry_checkpoint_survives_process_restart` проверяют retry между процессами.
- **External rollback recovery:** `tx03_external_recovery_restores_plugin_host_config_and_installed_state` запускает независимый recovery process и инъецирует `_exit` после восстановления plugin, host и config, затем повторяет recovery; `tx03_external_recovery_preserves_readiness_retry_checkpoint` проверяет сохранение checkpoint; `tx03_daemon_reload_failure_keeps_rollback_pending_for_retry` разделяет retryable и terminal rollback failure.
- **Service-state and integrated path:** `e2e01_startup_gate_executes_update_with_injected_host_paths` проходит успешный startup-gate update с injected paths; тесты readiness classification и rollback callbacks проверяют поведение при отказах stop/start.

Важно различать три уровня: (1) unit test с injected error/callback; (2) child-process `_exit` с последующим запуском recovery; (3) реальный systemd/FS/power-loss на целевой ОС. Наличие первого не доказывает второе, а второе не доказывает третье.

#### 4.17.3. Недостающие тесты до закрытия S0-04

1. Child-process crash matrix для **forward update** durable phases: prepared, satellites_stopped, satellites_installed, config_backup_created, migration_applied, readiness_pending. Сейчас отдельный child `_exit` suite есть для snapshot rotation и для отдельных этапов rollback recovery, но не для каждой forward phase.
2. Crash window между каждым внешним side effect и записью следующей phase: остановка каждого unit, публикация каждого host artifact, config backup/reference, config rename, каждый service start.
3. Commit boundary: после installed-state, после committed, до/во время/после last-good rotation. Текущий код явно рассчитан на восстановление snapshot publication после durable committed; нужен отдельный child-process test этой границы и доказательство, что rollback не запускается.
4. Повреждённые release metadata нового пакета при pending transaction: rollback обязан предшествовать их validation.
5. Полная классификация satellite readiness errors: retryable/terminal, число retry и конечный durable status.
6. Terminal rollback failure: rollback_failed, fail-closed и отсутствие запуска DNS/background workers. Часть state classification уже покрыта `tx03_daemon_reload_failure_keeps_rollback_pending_for_retry`; отдельно подтвердить интеграционно, что main startup gate не запускает workers при terminal state.
7. Adoption interruption/retry matrix. Это проверка текущей adoption, не FreshInstall.
8. Stop/Start regression: неизменность package archive, last-good, generation backup, host satellites и их active state при совпадающем build/config identity.
9. Отдельная VPS-приёмка: systemd transitions, ownership/modes, daemon-reload, process kill/power-loss, UDP/TCP DNS E2E и reboot.

#### 4.17.4. Границы для standalone

- Переносится failure-boundary модель транзакции, но не текущие фиксированные LucX/plugin paths и имена unit files.
- FreshInstall исключён из этой матрицы Update. Для него нужна отдельная bootstrap/compensation matrix без previous build и last-good.
- Durable state v1 frozen. Любое изменение формата требует совместимого версионирования с учётом старого recovery binary.
- Runtime data не становится частью package rollback автоматически. Для каждого data migration нужен собственный обратимый контракт; generation backup сохраняет исходный config только при реальной миграции поколения.
- Daily package archive не является rollback source и в транзакции не участвует.

#### Журнал сверки failure matrix

- Матрица составлена по реализации текущей ветки; исходники не менялись.
- Имена существующих тестов приведены для трассировки в rust-core/src/transaction.rs.
- «Недостающая проверка» означает отсутствие найденного отдельного сценария для указанной crash boundary, а не отсутствие тестов всей соседней логики.
- S0-04 остаётся **в работе** до добавления недостающих fault-injection/process-crash tests и завершения mapping test → durable phase → recovery result.

### 4.18. Host satellites, systemd resources и ownership lifecycle

Исследование выполнено по rust-core/src/transaction.rs, scripts/build-rust-core-release.sh, scripts/plugin-management.sh и scripts/telegram-bot-cleanup.sh. Это описание текущего LucX/plugin deployment, а не готовая спецификация standalone путей. Host paths и unit names ниже фиксируют наблюдаемое поведение; переносить их в автономный контракт без отдельного решения нельзя.

#### 4.18.1. Packaged satellites и scope

Release builder создаёт build-manifest.json с пятью записями. Rust валидирует формат v1, обязательные имена/scope/source/target, уникальность имён и target paths, безопасные relative source paths, SHA-256 и mode 0755; каждый packaged source сверяется с manifest hash.

| Manifest name | Scope | Package source | Текущий host target | Назначение |
|---|---|---|---|---|
| telegram-bot | telegram | bin/doh-health-monitor-telegram-bot | /usr/local/libexec/doh-health-monitor/doh-health-monitor-telegram-bot | Необязательный Telegram Bot |
| management-broker | telegram | bin/doh-health-monitor-management-broker | /usr/local/libexec/doh-health-monitor/doh-health-monitor-management-broker | Необязательный privileged Broker |
| plugin-management | telegram | scripts/plugin-management.sh | /usr/local/libexec/doh-health-monitor/plugin-management.sh | Host helper для Bot/Broker lifecycle |
| telegram-cleanup | telegram | scripts/telegram-bot-cleanup.sh | /usr/local/libexec/doh-health-monitor/telegram-bot-cleanup.sh | Cleanup watcher |
| plugin-backup | always | scripts/plugin-backup.sh | /usr/local/libexec/doh-health-monitor/plugin-backup.sh | Daily package archive helper |

Фактические правила install_satellites_with_paths:

1. Наличие Telegram registration определяется по самому факту существования root:root regular file по фиксированному registration path. Symlink, не-файл и не-root ownership приводят к отказу. В этом месте Rust не проверяет schema/content и не проверяет mode 0600; более строгая проверка schema/ownership flags выполняется shell helper при его собственных операциях.
2. Артефакты scope telegram пропускаются, если registration отсутствует. plugin-backup со scope always устанавливается независимо от Telegram.
3. Каждый разрешённый файл публикуется отдельно через copy_regular_file, затем сверяется установленный SHA-256. Это не единая атомарная публикация всего комплекта.
4. После цикла сохраняется фаза satellites_installed. До неё durable state остаётся satellites_stopped; авария в середине набора должна приводить к rollback по last-good.
5. В текущем коде нет общего prune прохода по предыдущему manifest: scope управляет тем, какие файлы устанавливаются, но не удаляет файлы прежнего scope/версии. Нет и отдельного ownership ledger для каждого target.

Текущая схема содержит ровно пять обязательных записей, поэтому отсутствие prune не означает, что текущий builder сегодня выпускает произвольные дополнительные satellites. Это означает, что изменение состава, отключение Telegram или эволюция manifest потребуют отдельного правила удаления и проверки владельца, а не простого исключения записи из нового manifest.

#### 4.18.2. Host libexec и transactional rollback

Текущий каталог — /usr/local/libexec/doh-health-monitor.

- В нём размещаются manifest satellites, host recovery executable doh-health-monitor-recovery, а также helper-файлы, которые могут публиковаться другими функциями admin script.
- Telegram activation отдельно устанавливает Bot, Broker, plugin-management и cleanup scripts; backup setup отдельно устанавливает plugin-backup.sh.
- Last-good snapshot копирует весь host libexec directory как дерево, а не только пять manifest entries. Проверяются root ownership, типы файлов и отсутствие symlinks.
- Rollback восстанавливает каталог через staged directory swap. Если snapshot не содержал host libexec, публикуется пустой каталог. Таким образом, rollback может убрать все новые файлы, появившиеся в этом каталоге после snapshot, а не только файлы, перечисленные в manifest.
- Это безопасно только при чёткой эксклюзивности каталога за данным экземпляром продукта. Для standalone требуется уникальный product-owned каталог или эквивалентная изоляция. Нельзя заменять общий host libexec directory целиком, если там могут находиться чужие файлы/ресурсы.

#### 4.18.3. Семь systemd unit files в snapshot

UNITS в Rust содержит семь имён. Snapshot сохраняет только эти unit files; остальные unit files в /etc/systemd/system не входят в этот список и не должны затрагиваться этой функцией restore.

| Unit | Кто создаёт/публикует | Роль |
|---|---|---|
| doh-health-monitor-telegram-bot.service | Telegram activation | Bot process, отдельный unprivileged user |
| doh-health-monitor-management-broker.service | Telegram activation | Root Broker, restricted capabilities, management socket |
| doh-health-monitor-telegram-bot-cleanup.service | Telegram activation | Root oneshot cleanup watcher |
| doh-health-monitor-telegram-bot-cleanup.timer | Telegram activation | Периодический uninstall detection |
| doh-health-monitor-panel-autostart.service | Отдельный opt-in panel API adapter | Запуск через LucX-UI API после x-ui.service |
| doh-health-monitor-backup.service | install_daily_backup_timer | Daily package archive oneshot |
| doh-health-monitor-backup.timer | install_daily_backup_timer | Daily archive schedule |

Правило восстановления unit files:

- Для каждого из семи имён файл из snapshot публикуется атомарно, а если в snapshot его не было — текущий файл с этим именем удаляется.
- Восстановление повторяемо при прерывании между отдельными unit publications; после восстановления вызывается systemd daemon-reload.
- Это не означает, что Rust устанавливает все семь units. Rust управляет snapshot/restore и частью service lifecycle; генераторы и opt-in flows находятся в shell admin script.

#### 4.18.4. Четыре active-state units — не то же самое, что семь snapshot units

MANAGED_SERVICES содержит только четыре units:

- Bot service;
- Broker service;
- Telegram cleanup timer;
- package backup timer.

Именно для них сохраняются признаки active/inactive. Для Bot и Broker дополнительно фиксируется NRestarts. При update останавливаются только ранее активные managed services и после установки возвращаются только ранее активные.

Дополнительные readiness checks:

- каждый ранее активный unit должен снова стать active;
- для Bot/Broker не допускается рост NRestarts;
- если cleanup oneshot unit существует, ожидается его завершение (до 60 секунд);
- если backup oneshot unit существует, ожидается его завершение (до 300 секунд);
- если Broker должен работать, проверяется management socket.

Следовательно, cleanup service и backup service входят в snapshot и readiness quiescence, но не входят в active-state snapshot. Panel autostart unit входит в snapshot, но не в четыре managed active-state units. Эти различия нужно сохранить явно, не превращая семь имён в одну недифференцированную группу.

#### 4.18.5. Telegram activation и ownership record

Текущий opt-in activation flow:

1. Проверяет packaged Bot/Broker/cleanup artifacts и системные зависимости.
2. Определяет UID/GID plugin binary и проверяет root ownership/permissions package root.
3. Создаёт или проверяет Bot user, Bot group и management group; фиксирует три boolean ownership flags — созданы ли они именно этим activation.
4. Запрашивает отдельный Bot Token и Telegram allowlist; пишет telegram-bot.env в package root с owner/group/mode root:bot-group 0640.
5. Публикует четыре host binaries/scripts и четыре Telegram-related units; копирует cleanup service/timer definitions в libexec как backups.
6. Только после перечисленных side effects пишет внешнюю registration /var/lib/doh-health-monitor/telegram-bot-registration.json (root:root 0600, directory root:root 0700).
7. Делает daemon-reload, enables cleanup timer/Broker/Bot, запускает timer и перезапускает Broker/Bot.

Registration schema v1 содержит plugin root/data paths, missing-check counter, три account/group ownership flags и имена четырёх Telegram units. В ней нет уникального installation ID и полного per-file/per-unit ownership inventory.

**Подтверждённое окно частичной активации:** account/group creation, credentials, libexec publication и unit publication происходят до записи durable registration. Отказ/kill до последнего шага может оставить host resources без registration, по которой cleanup watcher распознаёт их как принадлежащие установке. Это остаётся S0-07 blocker; переносить такую последовательность в standalone нельзя без intent/journal до первого host side effect.

#### 4.18.6. Cleanup watcher — ограниченный Telegram cleanup, не общий uninstall

Текущий watcher запускается timer-ом каждые пять минут и использует шесть последовательных проверок отсутствия package root. Возвращение каталога сбрасывает счётчик. Он использует root-only registration, lock и ownership flags; при ошибке оставляет registration для повторной попытки.

После подтверждения отсутствия каталога watcher:

- отключает Bot/Broker и проверяет, что они остановлены;
- повторно проверяет, не появился ли package root; если появился, пытается вернуть Bot/Broker;
- удаляет Bot/Broker unit files и выполняет daemon-reload;
- удаляет Bot/Broker binaries, host plugin-management helper и recovery executable;
- удаляет два runtime каталога в /run;
- удаляет Bot user/group и management group только если соответствующий ownership flag равен true и дополнительные проверки процессов/членства пройдены;
- удаляет cleanup service/timer и их libexec backups; при ошибке daemon-reload восстанавливает watcher;
- удаляет registration последней.

Это намеренно ограниченная очистка Telegram integration, а не uninstall всего продукта. В частности, текущий watcher не удаляет backup service/timer и plugin-backup.sh, не удаляет panel-autostart unit, не задаёт политику удаления Bot persistent StateDirectory (/var/lib/doh-health-monitor-telegram-bot) и не реализует общий uninstall daemon/config/data. Нельзя выдавать его за готовый uninstall автономного Rust продукта.

Также cleanup registration не является достаточным ownership proof для multi-instance: имена units, libexec directory, account names и registration path глобальные и фиксированные. Нужна явная политика эксклюзивности либо installation-specific namespaces.

#### 4.18.7. Матрица ownership и требуемого standalone поведения

| Ресурс | Текущий владелец/создатель | Update/rollback сейчас | Cleanup сейчас | Требование к standalone |
|---|---|---|---|---|
| Packaged Bot/Broker/helpers | Текущий plugin release package; условно активируются Telegram registration | Текущий build-manifest SHA + per-file publish; rollback через весь libexec snapshot | Только часть файлов удаляется Telegram watcher | Самостоятельная feature activation и ownership; не переносить plugin manifest scopes автоматически |
| plugin-backup.sh | Product, scope always | Устанавливается при update; входит в host snapshot | Telegram watcher не удаляет | Сохранить daily archive capability; включить в общий product uninstall |
| Host libexec directory | Текущая установка продукта по фиксированному пути | Whole-directory snapshot и staged swap | Частично очищается Telegram watcher | Изолированный installation-owned directory; не трогать чужие файлы |
| Telegram Bot/Broker units | Opt-in Telegram activation | Снимок/восстановление среди семи units; active-state среди четырёх | Удаляются watcher-ом | Удалять только при доказанном ownership данного installation |
| Cleanup service/timer | Opt-in Telegram activation | Snapshot/restore; timer active-state tracked | Watcher удаляет себя последним | Сохранить retryable cleanup, но запускать от явного uninstall intent |
| Backup service/timer | Admin script при включении daily archive | Snapshot/restore; timer active-state tracked; oneshot quiescence wait | Telegram watcher не удаляет | Отдельно управлять как product-owned ресурсом |
| Panel autostart unit | Отдельный opt-in LucX adapter | Входит в snapshot, не входит в active-state model | Telegram watcher не удаляет; отдельное disable удаляет unit | Не устанавливать в standalone; не удалять без adapter ownership proof |
| Bot user/groups | Telegram activation, ownership flags | Не являются частью last-good snapshot | Удаляются только если созданы этой установкой и проверки пройдены | Сохранить ownership flags; учитывать совместное использование и UID/GID |
| telegram-bot.env | Секреты Telegram integration, package root | Файл находится в package root и попадает в package snapshot | Исчезает вместе с package root при текущем watcher trigger; отдельного secure erase нет | Явная политика сохранения/удаления секретов при update/migration/uninstall |
| Bot persistent StateDirectory | systemd создаёт /var/lib/doh-health-monitor-telegram-bot | Не входит в package/host libexec snapshot | Не удаляется текущим watcher | Утвердить retention или удаление при подтверждённом uninstall |
| Registration и cleanup backups | Telegram activation | Registration не является частью package manifest; cleanup сохраняет её до конца | Registration удаляется последней | Версионированный ownership journal с installation ID и идемпотентной очисткой |
| Runtime sockets/dirs/lock | Broker/Bot/cleanup | Временные runtime paths; readiness проверяет Broker socket | Удаляются частично из /run, lock удаляется в конце | Отдельный runtime root per installation; stale resource validation |

#### 4.18.8. Выводы и незакрытые проверки

1. **Manifest scope — это install condition, не ownership lifecycle.** Для текущего plugin deployment нужны правила удаления устаревших артефактов и защиты от удаления чужих файлов.
2. **Rollback имеет более широкий охват, чем manifest.** Он заменяет весь host libexec directory и восстанавливает семь конкретных units. Standalone paths должны обеспечить эксклюзивность этого дерева либо перейти на granular ownership.
3. **Snapshot units и active-state units — разные множества.** Семь unit files сохраняются, четыре units участвуют в active-state restoration; два oneshot дополнительно проверяются на quiescence.
4. **Telegram cleanup нельзя переименовывать в product uninstall.** Он не очищает backup/panel resources и Bot persistent state; не имеет общей installation identity.
5. **Activation не имеет durable intent до первого внешнего side effect.** Нужен отдельный crash/retry matrix для аккаунтов, credentials, файлов, units, daemon-reload и enable/start.
6. **Остаются тесты:** scope без registration; повреждённая/невалидная registration; отказ посреди каждого artifact copy; отказ между публикациями четырёх units; restart/enable partial failure; cleanup повторно после каждого удаления; чужие файлы/units и shared accounts; uninstall с активным backup timer/panel adapter; сохранение/удаление Bot StateDirectory по утверждённой политике.
7. Текущий фиксированный layout предполагает одну установку. Multi-instance не поддержан доказанным ownership contract; standalone должен либо явно запретить несколько экземпляров, либо namespace-ить units, libexec, registration, runtime socket/lock и account resources.

**Статус после исследования:** S0-04 дополнен сведениями о host install/rollback/cleanup, но остаётся открыт из-за forward crash matrix и Stop/Start regression. S0-06 получил точное сопоставление unit sets, но standalone service contract не определён. S0-07 остаётся открыт из-за отсутствия durable activation intent и неполного ownership record. S0-10 начат; эта секция покрывает host-level resources, но ещё не всю runtime/data/admin матрицу.

#### 4.18.9. Что реально проверяют текущие host/package tests

Сверены scripts/test-telegram-bot-integration.py, scripts/test-telegram-package.py и scripts/test-plugin-backup.sh.

- Bot black-box test запускает настоящий Bot binary против fake Telegram API и тестового Broker socket. Он проверяет authorization, command mapping, confirmations, replies и повторную доставку старого update. Он не выполняет root activation, создание systemd units, registration, account ownership или cleanup.
- Package test проверяет состав ZIP, executable modes, manifest entries/targets/hash/scope, отсутствие runtime credentials в архиве, статические признаки cleanup policy и preservation runtime config при overlay extraction. Проверки cleanup в основном подтверждают наличие ожидаемых строк/фрагментов в shell script; это не выполнение cleanup watcher в изолированной системе.
- Backup helper test запускается от root в temp tree и поведенчески проверяет archive exclusions, root:root 0600 output, одну копию по поколениям, сохранение последнего корректного архива при invalid/missing/symlink manifest и отказ работать через symlink backup directory.
- В найденном наборе нет end-to-end host activation test, который инъецирует отказ после каждого account/file/unit/registration/systemctl side effect и затем проверяет восстановление или повторную активацию. Нет и полного uninstall test, который проверяет backup/panel units, plugin-backup helper, Bot StateDirectory и все оставшиеся host paths.

Следовательно, package smoke и Bot protocol tests нельзя использовать как доказательство корректности host resource lifecycle. Для S0-07/S0-10 нужны отдельные rootless/fake-systemd harness tests либо disposable VM tests с контролируемыми account database, filesystem и systemd responses.

#### 4.18.10. Telegram activation: side-effect и recovery boundary

Точный порядок telegram_bot_activate и последствий отказа:

| Шаг | Внешний side effect | Durable ownership до/после шага | Поведение при повторном запуске / незакрытый риск |
|---|---|---|---|
| Dependency preflight | При необходимости устанавливает системные пакеты через apt/dnf/yum/apk | Registration ещё нет; ownership пакетов не записывается | Пакеты намеренно не удаляются cleanup watcher-ом как shared system dependencies. Для standalone нужно решить, какие зависимости проверяются, а какие устанавливаются; uninstall не должен удалять общие пакеты. |
| Detect identity | Только чтение UID/GID и прав package root | Нет изменений | Повторяемо; отказ до side effects. |
| Ensure accounts | Последовательно создаёт management group, Bot group, Bot user; ownership flags пока только в shell variables | Durable registration ещё нет | Если процесс завершится после создания одного/нескольких ресурсов, повторный запуск увидит уже существующие записи и выставит created flags в 0. Исходное авторство теряется: нельзя безопасно удалить их автоматически и нельзя доказать, что их создала эта установка. |
| Credentials | Создаёт telegram-bot.env с token/allowlist через temporary file и rename | Секрет лежит в package root; внешней registration ещё нет | При аварии до registration secret и accounts остаются без внешнего ownership record. Повторный запуск обнаружит config и провалидирует его, но не восстановит происхождение accounts. |
| Host libexec publication | Создаёт каталог и последовательно устанавливает Bot, Broker, management helper, cleanup helper | Нет per-file ownership ledger; registration ещё нет | Отказ может оставить часть новых файлов. Повторная установка перезапишет ожидаемые имена, но не классифицирует дополнительные/старые файлы в каталоге. |
| Unit publication | Генерирует temp units; последовательно публикует четыре Telegram unit files и две cleanup unit backups в libexec | Registration ещё нет | Отказ оставляет частично опубликованные units/backups. Повторная активация перезаписывает целевые имена, но не имеет transaction journal и не откатывает уже опубликованные файлы. |
| Registration write | Создаёт root:root 0700 directory и атомарно заменяет root:root 0600 registration file | Первая durable запись Telegram ownership; появляется после всех предыдущих side effects | После успешной записи последующие шаги можно повторять с сохранением трёх ownership flags. Но эта запись не содержит список фактически опубликованных файлов и phase/checkpoint. |
| daemon-reload | Перечитывает systemd units | Registration уже есть | При отказе activation возвращает ошибку, но registration и файлы остаются; повторная активация может повторить daemon-reload. |
| enable | Включает cleanup timer, Broker и Bot | Registration уже есть | Возможна частично enabled конфигурация, так как systemctl enable передаёт несколько units; явного обратного disable уже включённых units нет. |
| Start/restart | Запускает cleanup timer, затем restart Broker, затем restart Bot | Registration уже есть | Возможны timer active + Broker active + Bot failed и другие частичные состояния. Повторная активация повторяет start/restart и проверяет active state, но не имеет durable per-unit progress. |

**Главная неустранимая по текущему коду неоднозначность:** ownership flags создаются в памяти при ensure_accounts, но записываются только после всех account, credential, file и unit side effects. Если процесс погиб до registration, повторная попытка не может отличить ранее созданные этой попыткой accounts от ресурсов, существовавших до неё. Это не просто недостающий cleanup шаг, а потеря информации о владельце.

Для standalone activation требуется отдельный durable intent/journal до первого host side effect. Минимально журнал должен различать намерение, факт создания каждого account/group, публикацию каждого host artifact/unit, завершение daemon-reload, enable/start и финальное подтверждение активации. Запись ownership должна предшествовать side effect или атомарно связываться с ним так, чтобы авария между записью и операцией разрешалась безопасной проверкой фактического состояния. Нельзя считать незавершённую активацию установленной и нельзя удалять ресурс только по совпадению имени.

Требуемые fault-injection точки: после каждого groupadd/useradd; после создания credentials; после каждого libexec install; после каждой unit publication; до/после registration rename; после daemon-reload; после каждого enable; после запуска cleanup timer, Broker и Bot. Для каждого сценария нужны проверки повторного activation, отсутствия удаления ранее существовавших accounts/units, отсутствия неучтённых процессов и восстановления ownership journal.


### 4.19. Runtime/data inventory Rust Core — S0-03

Инвентаризация выполнена по production-коду ветки `experiment/rust-quad-doh-integration`: `config_sources.rs`, `config.rs`, `transaction.rs`, `main.rs`, `http_server.rs`, `smart_hosts.rs`, `smart_hosts_builder.rs`, `gemini.rs`, `logging.rs`, административный скрипт и Telegram cleanup. Ниже зафиксировано текущее расположение и семантика. Это inventory, а не утверждение, что standalone должен сохранить те же пути.

#### 4.19.1. Основной data directory

Текущий `LUCX_PLUGIN_DATA` — корень рабочих данных Rust Core. `config_sources::initialize_files` создаёт его с mode 0700 и заполняет отсутствующие default files. Внутри находятся разные по назначению данные:

| Ресурс | Назначение / владелец | Класс | Требование к standalone |
|---|---|---|---|
| `config.json` | Основная пользовательская конфигурация DNS/DoH, Smart Hosts, cache, Gemini и generation | Пользовательская конфигурация | Сохранять при обновлении бинарников; мигрировать только по явной generation/schema migration |
| `config.json.bak` | Предыдущая конфигурация при Web UI/admin изменении или неудачной операции | Локальная recovery copy конфигурации | Не смешивать с generation backup и last-good; сохранить существующую семантику |
| `config.json.gen-1.bak` | Исходный config перед миграцией generation 1 → 1.1; ссылка хранится в transaction state | Транзакционный migration input | Живёт до завершения/снятия необходимости rollback; не является общим backup |
| `config.json.lock` | Сериализация Web UI/admin config writes | Временная синхронизация, файл может оставаться после операции | Путь должен быть внутри выбранного config/data root; не считать пользовательскими данными |
| `doh-servers.txt` | Пользовательский список DoH upstreams | Пользовательская конфигурация | Сохранять при binary update |
| `tst-domen.txt` | Пользовательский список ActiveDoH health checks | Пользовательская конфигурация | Сохранять при binary update |
| `local-hosts.txt` | Пользовательские локальные DNS host overrides | Пользовательская конфигурация | Сохранять при binary update |
| `doh-servers.txt.bak`, `tst-domen.txt.bak`, `local-hosts.txt.bak` | Предыдущие source files при Web UI/admin edits | Локальная recovery copy | Не удалять как часть замены бинарников; точную ротацию уточнить по admin flows |
| `smart-hosts-sources.json` | Версионированный пользовательский каталог SRC feeds и их параметров | Пользовательская конфигурация | Сохранять; не заменять встроенными defaults при обновлении |
| `smart-hosts-builder-sources/<source-id>.txt` | Последние принятые snapshots отдельных upstream feeds | Persistent product data / last-known-good input | Сохранять; обновление feed выполняется отдельным updater lifecycle |
| `smart-hosts-builder-state.json` | Commit/hash/ETag, last fetch/build, source provenance, SRC generation metadata и domain provenance | Persistent derived state | Сохранять между перезапусками; при повреждении код допускает fallback к default state, но не путать с config |
| `smartdns-prewarmer-state.json` | Состояние/результаты SmartDNS prewarm | Persistent derived state | Сохранять либо безопасно пересоздавать по текущим правилам |
| `smart-hosts-src-current` | Указатель на текущую immutable SRC generation и hashes | Persistent generation pointer | Сохранять атомарно согласованно с generation directories |
| `smart-hosts-src-generations/<generation-id>/src.txt` и `provenance.json` | Immutable SRC membership и provenance конкретной generation | Persistent derived data / generation | Сохранять текущую и все поколения, на которые ещё ссылается контракт; retention/prune отдельно определить |
| `smartdns-list-current` | Указатель на текущую SmartDNS list generation | Persistent generation pointer | Сохранять согласованно с generation directory |
| `smartdns-list-generations/<generation-id>/...` | Immutable derived SmartDNS candidate list generation | Persistent derived data / generation | Сохранять по правилам generation lifecycle; не перегенерировать только из-за binary replacement |
| `smart-hosts-runtime-cache.json` | Typed persistent runtime cache Smart Hosts | Disposable/rebuildable runtime cache | Может быть очищен только по cache compatibility/version policy; не пользовательская конфигурация |
| `smart-hosts-cache.txt` | Legacy cache format для совместимости/миграции | Legacy disposable cache | Не считать authoritative SRC source; сохранять до завершения совместимости |
| `smart-hosts-source.txt`, `smart-hosts-src.txt`, `smartdns-list.txt` | Legacy/compatibility inputs при отсутствии generation pointers | Compatibility data | Не удалять до отдельного решения по прекращению legacy compatibility |
| `status-api.token` | Случайный bearer token status API; создаётся при старте daemon | Секрет / volatile credential | Генерировать/защищать в private runtime state; не переносить в package и не считать стабильным пользовательским секретом |
| `github-token.txt` | Необязательный GitHub token для SRC updater; читается только при ограниченных permissions | Необязательный секрет пользователя | Сохранять при update; никогда не включать в package archive или logs |
| Gemini key file (по умолчанию `gemini_api_key`, либо безопасный относительный путь из config) | API key для Gemini feature | Необязательный секрет пользователя | Сохранять при update; path остаётся внутри data root; не включать в package |
| `webui-admin-check.log` | Локальный журнал admin checks, читается Logs API | Диагностический лог | Отдельная retention/rotation policy; не смешивать с daemon journal |
| `doh-health-monitor.lock`, `doh-health-monitor.pid` | Эксклюзивный daemon flock и PID marker | Runtime coordination | Lock/PID должны быть привязаны к instance runtime identity; PID marker удаляется при штатном завершении |
| `installed-state.json`, `update-state.json` | Установленная build identity и durable transaction/recovery phase | Критическое транзакционное состояние | Сохранять и мигрировать строго по versioned compatibility contract; не считать disposable cache |

#### 4.19.2. Данные вне основного data directory

| Текущий путь | Назначение / владелец | Класс | Требование к standalone |
|---|---|---|---|
| Parent package root `plugin.log` | Отдельный package/admin log, объединяется Logs API с `webui-admin-check.log` | Диагностический лог | Определить самостоятельное место и rotation/retention; daemon Rust logs при этом идут в stderr/journald |
| Package root `telegram-bot.env` | Telegram Bot token и allowlist, создаётся при opt-in activation | Секрет Telegram | Не попадать в release bundle; отдельное защищённое persistent location/ownership и uninstall policy |
| Package root `backup/dhm.gen-<generation>.tar.gz` | Один ежедневный проверенный архив package/release tree | Внутренний update/support archive, не user-data backup | Сохранить назначение и exclusions; не превращать в пользовательский backup |
| `/var/lib/doh-health-monitor/last-good` | Last-good transactional snapshot package/host resources/systemd units | Rollback state | Сохранить транзакционную гарантию; это не runtime data backup |
| `/var/lib/doh-health-monitor/telegram-bot-registration.json` | Root-only Telegram activation/ownership registration | Host ownership metadata / секретно-чувствительное состояние | Привязать к installation identity и durable activation journal; не считать частью config или package manifest |
| `/var/lib/doh-health-monitor-telegram-bot` | systemd Bot StateDirectory, включая persistent Telegram update offset/state | Persistent integration state | Явно решить retention/migration/uninstall; текущий cleanup watcher его не удаляет |
| `/usr/local/libexec/doh-health-monitor` | Установленные host helpers, Bot/Broker binaries и recovery executable | Product-owned host runtime artifacts | Выделить эксклюзивный standalone-owned каталог и ledger; не заменять общее дерево |
| `/etc/systemd/system/` (product `.service` и `.timer` files) | Product daemon, healthcheck, Telegram, cleanup, backup и отдельный panel adapter units | Host service configuration | Управлять только units, ownership которых доказан для конкретной установки |
| `/run/doh-health-monitor/management.sock` и `/run/doh-health-monitor/` | Broker Unix socket; systemd создаёт RuntimeDirectory с mode 0750, Broker root + management group | Ephemeral IPC/runtime | Отдельный runtime root per installation; проверять socket type/owner/group/mode и peer UID перед IPC |\n| `/run/doh-health-monitor-telegram-bot/` и `bot.env` | Bot RuntimeDirectory mode 0700; Telegram env file read-only bind-mounted из package root | Ephemeral runtime + mounted secret | Не переносить bind mount/package path в standalone; сохранить изоляцию Bot и read-only secret access |\n| `/var/lib/doh-health-monitor-telegram-bot/update-offset` | Bot StateDirectory mode 0700; persistent Telegram update offset | Persistent integration state | Сохранение при update; явная migration/retention/uninstall policy |\n| `/run/lock/doh-health-monitor-telegram-cleanup.lock`, `/run/lock/doh-health-monitor-panel-api.lock`, `/run/doh-health-monitor-api.XXXXXX` | Cleanup/API locks и временный curl config для panel API | Ephemeral lock/secret-bearing temp file | Создавать с ограниченными правами, удалять при завершении; panel API resources не создавать в standalone mode |
| systemd journal / stderr | Основной поток Rust Core `logging::emit` пишет timestamped lines в stderr; systemd собирает их | Системный журнал | Не создавать обязательный plugin.log для daemon; standalone unit должен сохранять journal visibility |

#### 4.19.3. Что не является persistent file

- DNS response cache в `dns_cache_store.rs`, ActiveDoH failure caches, Quad failure cache, in-flight resolver/probe state и большинство runtime counters хранятся в памяти процесса. Они пересоздаются при старте и не требуют migration/backup.
- Временные файлы атомарной записи создаются рядом с целевым файлом с PID/sequence suffix и после rename удаляются; незавершённые temp files — recovery debris, а не пользовательские данные. Конкретные write paths должны оставаться на той же filesystem, что и target, чтобы rename оставался атомарным.
- Daemon log lines пишутся в stderr, а не в `plugin.log`; `plugin.log` — отдельный файл package/admin environment. Нельзя смешивать эти источники или предполагать, что standalone daemon обязан писать в старый файл.
- `status-api.token` создаётся заново при каждом запуске daemon. Его нельзя трактовать как долговременный API credential, переносимый между версиями.

#### 4.19.4. Классификация для update, rollback и uninstall

1. **Binary/package replacement:** заменяются release binaries и принадлежащие поставке неизменяемые файлы. Пользовательские config/source catalogues, secrets и SRC/source data не перезаписываются просто потому, что вышла новая версия.
2. **Config generation migration:** отдельная транзакция меняет только необходимые поля config; исходный config backup и durable transaction reference сохраняются до успешного commit/rollback. Это не повод копировать или пересоздавать весь data directory.
3. **Derived data/cache:** Smart Hosts runtime cache, prewarm state и in-memory caches не равны пользовательской конфигурации. Persistent derived generations имеют собственную согласованность и retention; их нельзя без анализа объявлять disposable.
4. **Transaction state:** installed/update state, last-good, generation backup и ownership journal — служебные критические данные. Они не входят в обычную пользовательскую data retention policy и не должны удаляться как cache.
5. **Secrets:** Gemini key, GitHub token, Telegram credentials и status token различаются по владельцу и жизненному циклу. Package/release архивы не должны включать runtime secrets. Сохранение/удаление каждого секрета определяется его владельцем и explicit uninstall policy.
6. **Logs:** daemon journal, package/admin log и Web UI admin-check log — разные источники; их retention не должна влиять на rollback или DNS startup.
7. **Ephemeral runtime:** locks, PID, sockets и временные файлы не мигрируют как user data. Перед удалением runtime root требуется остановить владельцев и проверить отсутствие живых процессов/открытых ресурсов.
8. **Telegram persistent state:** Bot update offset/StateDirectory и registration — не часть основного Rust data root. Их сохранение при update и удаление при uninstall требуют явной политики, а не неявного поведения cleanup watcher.

#### 4.19.5. Незакрытые вопросы S0-03/S0-10

- Проверить полный список source generation files и точные правила очистки старых generations; не предполагать, что каталог можно удалять целиком.
- Найти все temporary file prefixes и определить поведение после crash до rename/после rename.
- Завершить env/path inventory для каждого executable: Rust daemon, Web UI, Smart Hosts CLI, Bot, Broker, cleanup helper и installer.
- Broker/Bot runtime contract уточнён по генерируемым units: Broker socket `/run/doh-health-monitor/management.sock`, Broker RuntimeDirectory 0750; Bot RuntimeDirectory 0700 с read-only bind-mounted `bot.env`, StateDirectory 0700 и persistent offset `/var/lib/doh-health-monitor-telegram-bot/update-offset`. Cleanup удаляет оба `/run` каталога. Осталось проверить все дополнительные temp/socket paths и подтвердить permissions фактическими host tests.
- Уточнить фактические mode/owner для каждого secret и state file на create/read/write paths; не выводить permissions из общего факта, что data root mode 0700.
- Сверить package archive exclusions с новым release layout, не расширяя архив до runtime data и не подменяя им last-good.
- На основании этой таблицы составить единую ownership matrix: creator, authoritative owner, persistence class, update behavior, rollback behavior, migration behavior, uninstall behavior, permissions, recovery after interruption.

**Статус:** это закрывает значительную часть файлового inventory, но не S0-03 целиком. Необходимо завершить socket/env/temp/retention проверку и сверить admin flows. S0-10 остаётся открытым до единой матрицы владения и согласованной uninstall policy.

### 4.20. Инвентаризация административных операций и побочных эффектов — S0-05

Инвентаризация выполнена по текущему коду ветки `experiment/rust-quad-doh-integration`: `scripts/plugin-management.sh`, `rust-core/src/main.rs`, `rust-core/src/http_server.rs`, `rust-core/src/bin/management-broker.rs` и `scripts/telegram-bot-cleanup.sh`. Цель — разделить собственные операции продукта, интеграцию с LucX-UI, host lifecycle и необязательные sidecar-интеграции. Это анализ существующего поведения, не предложение удалять административные возможности.

#### 4.20.1. Product-native операции

| Операция / интерфейс | Реализация сейчас | Изменяемые ресурсы и побочные эффекты | Требование к standalone |
|---|---|---|---|
| Проверка состояния, `dhm check` / пункт меню 1 | Rust CLI `check` с выбранным service name; затем поставляемый `check-dns-integration.sh` | Read-only проверки daemon/service/listeners и Xray DNS policy; внешняя конфигурация Xray не меняется | Сохранить диагностику. Service identity должна поступать от выбранного lifecycle adapter, а не быть зашита как panel unit |
| Первичная инициализация DNS listener, пункт меню 2 | Shell `initialize_plugin`: проверяет инструменты/каталог, при отсутствии создаёт default config, проверяет UDP/TCP bind, пишет `config.json.bak`, атомарно заменяет `config.json` | Меняет только config и локальную recovery copy; затем требует restart и проверяет оба listener-а. При ошибке восстанавливает config из backup и пытается повторно применить её | Сохранить весь config transaction и readiness/compensation. Restart должен идти через lifecycle adapter выбранной установки, а не непосредственно через LucX API |
| Web UI: чтение/изменение config | Rust HTTP API `/api/v1/config`, `/api/v1/config/defaults` | Валидирует конфигурацию, пишет backup и атомарно заменяет config; изменения источников синхронизирует с source files | Product-native; сохранить в standalone без зависимости от панели |
| Web UI: source lists | `/api/v1/sources` | Валидирует provider/check/local-host rows, применяет source files и config, создаёт локальные backups | Product-native; сохранить |
| Web UI: SRC builder catalogue | `/api/v1/builder-sources` | Меняет `smart-hosts-sources.json` через защищённую запись; дальнейший fetch/build выполняют product workers | Product-native; сохранить catalogue и updater lifecycle |
| Web UI: Gemini key | `/api/v1/gemini-key` | Сохраняет ключ в приватный файл mode 0600; содержимое обратно не возвращает | Product-native; сохранить секрет в private data root и исключить из release/package |
| Web UI: cache, logs, status | `/api/v1/smart-hosts-cache`, `/api/v1/logs`, `/api/v1/status` | Read-only доступ к runtime cache, admin-check log, конфигурационному и runtime status | Product-native; сохранить |
| Web UI: admin tests | `/api/v1/tests/run` | Запускает preflight, проверки listener/process lock, DNS/HTTP и read-only Xray policy check; дочерние процессы ограничены timeout/process group/output | Product-native diagnostics, но часть preflight сейчас жёстко привязана к panel service; отвязать service identity |
| Web UI: integration | `/api/v1/integration` | Разрешает только `action=check`; Integrate/Remove возвращают 410 и не меняют Xray | Сохранить read-only диагностику. Не возвращать автоматическое редактирование Xray |
| CLI Smart Hosts | `features status`, `features smart-hosts enable/disable` | Меняет только управляемое поле config; daemon подхватывает его по reload interval, restart не нужен | Product-native; сохранить |
| CLI DNS explain | `dns explain <name>` | Читает config/SRC и объясняет решение DNS; побочных host side effects нет | Product-native; сохранить |

Все перечисленные Web UI endpoints требуют собственную аутентификацию Web UI. Их работа не требует Plugin Manager API. `LUCX_PLUGIN_DATA` сейчас выступает способом передать Rust Core путь к data directory, но это не означает, что сами операции принадлежат панели: standalone должен заменить переменную/контракт пути, сохранив операции и их права доступа.

#### 4.20.2. Удаляемая зависимость: LucX-UI API и автозапуск

Следующие функции — обнаруженные в текущем коде зависимости от LucX-UI/Plugin Manager. Они не входят в целевой продукт и подлежат удалению, а не сохранению в виде необязательного адаптера:

- `panel_api_discover`, `panel_api_begin/request/finish`, `panel_api_read_plugin_state`, `panel_api_action` — обнаруживают локальный CLI `x-ui`, читают panel settings, выпускают временный admin API token, выполняют запросы к `/panel/api/plugins/doh-health-monitor/*`, проверяют JSON success и ожидаемое состояние.
- `configure_panel_api_host` и `panel-api-host` — panel-specific Host override для API, а не продуктовая настройка DNS.
- `install_panel_api_autostart`, `disable_panel_api_autostart`, `panel_api_start_on_boot` и unit `doh-health-monitor-panel-autostart.service` — запускают Rust через Plugin Manager после `x-ui.service`.
- CLI `--plugin-api-status/start/stop/restart` и `--panel-api-start-on-boot` — внутренние команды этого адаптера, а не общий product lifecycle API.
- `detect_panel_cwd` и fallback на `/usr/local/x-ui` — обнаружение panel data root; не может оставаться способом разрешения standalone data path.

Panel API helper выполняет дополнительные host side effects: создаёт временный curl config и lock в `/run`, управляет зарезервированным API token панели, а перед API lifecycle action вызывает `remove_legacy_standalone_autostart`. Последняя функция отключает старые standalone timer/service, удаляет их unit files и healthcheck executable, затем делает daemon-reload. Это не нейтральная API-операция: она переключает владельца процесса и удаляет legacy host artifacts. В standalone этот путь не должен вызываться.

**Подтверждённая скрытая связь:** `initialize_plugin` вызывает `panel_api_action restart` непосредственно после изменения config и при компенсационном восстановлении. Следовательно, standalone не сможет выполнить первичную настройку без LucX-UI API, даже если его daemon уже обслуживается отдельным systemd unit. Требуется общий lifecycle contract с операциями start/stop/restart/status и выбранным владельцем службы; panel adapter и standalone systemd adapter — реализации одного контракта. Инициализация должна использовать выбранный adapter для основного restart и для rollback restart. Нельзя просто заменить первую команду и оставить компенсационную ветку panel-specific.

Panel API autostart, его unit, token, Host override, CLI и переключение legacy service не переносятся в целевой продукт. Это удаляемые остатки прежней среды распространения; standalone installer не создаёт их и не использует. Отдельный panel mode, panel adapter и совместимость с panel deployment не поддерживаются.

#### 4.20.3. Service identity и диагностические привязки

Сейчас `detect_plugin_service` различает `lucx-plugin-doh-health-monitor` и `doh-health-monitor.service`: отказывает при двух одновременно активных владельцах; если активен только один, выбирает его; если оба установлены, но неактивны, не угадывает. Это полезный safety invariant, который нужно сохранить в adapter/ownership detection.

Однако есть дополнительные panel assumptions:

1. При отсутствии `systemctl` функция возвращает panel unit name, чтобы Rust checker выдал preflight error. Для standalone отсутствие service manager должно сообщать реальную проблему окружения, а не подменять identity.
2. Если ни один unit не активен, fallback по умолчанию отдаёт panel unit даже если ни одного unit не установлено. Для standalone выбор должен быть явным и однозначным.
3. `run_webui_plugin_preflight` в Rust жёстко проверяет `lucx-plugin-doh-health-monitor` и его MainPID, а затем проверяет ownership TCP/UDP listener-ов. Это означает, что Web UI Admin Tests остаются panel-bound даже при запуске standalone service.
4. Xray policy checker передаёт `LUCX_PLUGIN_DATA` дочернему скрипту, но сам checker работает read-only. Нужно отделить путь к данным и service identity от содержимого/логики Xray advisory checker.5. Shell checker и Rust preflight должны получать один и тот же service identity из активного installation/lifecycle contract, иначе SSH check и Web UI tests могут давать разные результаты.

Не менять принцип «один активный владелец процесса». При обнаружении одновременно активных panel и standalone services проверка должна завершаться отказом, а не автоматически останавливать один из них или выбирать произвольный.
#### 4.20.4. Host-level функции административного скрипта

| Функция | Побочные эффекты сейчас | Классификация / целевое место |
|---|---|---|
| `ensure_dhm_symlink` | Может создать `/usr/local/bin/dhm` только если скрипт запущен из установленного package scripts dir; не перезаписывает чужой объект | Удобство CLI; ответственность standalone installer/package integration, не Rust Core |
| `install_daily_backup_timer` | Создаёт package `backup/`, копирует `plugin-backup.sh` в libexec, генерирует service/timer, daemon-reload, enable --now | Сохранить внутренний ежедневный package/update archive. Это не user-data backup. Установка/удаление timer — host installer responsibility; обычный Stop/Start не должен повторять provisioning |
| `prepare_transactional_update_baseline` | Создаёт first-update last-good snapshot, публикует recovery executable и management helper, при наличии обновляет panel autostart unit, пишет installed-state | Исторический adoption/baseline helper для уже разложенного package, не FreshInstall. Его panel helper/unit work должен быть отделён от общего transactional update. Существующую транзакционную гарантию сохранить |
| `remove_legacy_standalone_autostart` | Останавливает и удаляет старые daemon/healthcheck units и executable | Только контролируемый переход на panel ownership; запрещён в generic product lifecycle и standalone |
| Telegram dependency preflight | Может установить OS packages через apt/dnf/yum/apk; проверяет curl/python/getent/account tools и др. | Только opt-in Telegram activation. Общие системные зависимости не должны автоматически удаляться при uninstall |
| Telegram account setup | Создаёт management/Bot groups и отдельного unprivileged Bot user; фиксирует три ownership flags только в shell memory до registration | Opt-in sidecar. Сохранить least privilege и ownership checks; до первого side effect нужен durable activation intent/journal |
| Telegram credentials | Запрашивает Bot token/allowlist, пишет `telegram-bot.env` с ограниченными правами | Opt-in secret; отдельный persistent secret location и явная update/uninstall policy |
| Telegram host publication | Копирует Bot/Broker/helper/cleanup в libexec; генерирует и публикует четыре systemd units и cleanup backups | Opt-in sidecar; installation-owned paths/units и crash-safe activation journal обязательны |
| Telegram service controls | start/stop/restart/status для Bot/Broker/cleanup timer через systemctl | Сохранить как управление необязательным sidecar, независимо от DNS daemon lifecycle |
| Telegram cleanup watcher | Удаляет только Telegram-owned subset после подтверждённого исчезновения package root; не является product uninstall | Не переиспользовать как общий standalone uninstall |

Пункт меню с daily backup timer сейчас выполняется при каждом обычном старте административного меню. Это host provisioning side effect, а не read-only открытие меню. В целевой архитектуре его следует перенести в install/upgrade или явную команду управления feature, чтобы обычный просмотр/использование админки не менял systemd units. Сама возможность ежедневного внутреннего архива сохраняется.

#### 4.20.5. Broker: смешанный lifecycle и product settings API

Текущий Broker allowlist разделён по фактическому executor:

| Broker operation | Текущий executor | Фактическое действие | Standalone target |
|---|---|---|---|
| `plugin.status` | `plugin-management.sh --plugin-api-status` | Запрашивает LucX-UI Plugin Manager API; это не прямой статус Rust daemon | Общий lifecycle adapter status |
| `plugin.start` | `plugin-management.sh --plugin-api-start` | Start через LucX-UI API | Общий lifecycle adapter start |
| `plugin.stop` | `plugin-management.sh --plugin-api-stop` | Stop через LucX-UI API; Bot требует confirmation | Общий lifecycle adapter stop; сохранить подтверждение |
| `plugin.restart` | `plugin-management.sh --plugin-api-restart` | Restart через LucX-UI API; Bot требует confirmation | Общий lifecycle adapter restart; сохранить подтверждение |
| `settings.status` | Rust CLI `features status --json` | Конфигурационный и runtime status Smart Hosts/DNS subsystem | Оставить product-native Rust CLI |
| `settings.smart_hosts.enable` | Rust CLI `features smart-hosts enable` | Обновляет config; daemon reload применяет настройку | Оставить product-native Rust CLI |
| `settings.smart_hosts.disable` | Rust CLI `features smart-hosts disable` | Обновляет config; daemon reload применяет настройку; Bot требует confirmation | Оставить product-native Rust CLI; сохранить confirmation |

IPC security не зависит от того, кто управляет daemon: peer UID проверяется до чтения команды; operation allowlist фиксирован; дочерние процессы ограничены deadline, process group и output size. Это сохранить без ослабления. Меняется только lifecycle executor для четырёх `plugin.*` операций; не нужно превращать Broker в произвольный systemctl/API proxy.

Отдельно: `settings.*` операции запускают Rust binary от plugin UID/GID с очищенным environment и явно заданным data path. В standalone нужно подставлять standalone data identity и сохранять тот же credential drop. Нельзя запускать все settings команды от root только потому, что новый installer работает от root.

#### 4.20.6. Границы влияния на Xray и панель

- Ни SSH admin script, ни Web UI diagnostics не изменяют Xray config. Endpoint допускает только read-only `check`; Integrate/Remove возвращают 410.
- DNS outbound/routing и Geosite rules пользователь настраивает самостоятельно средствами управления Xray. DoH Health Monitor не является владельцем этой конфигурации и не интегрируется с панелями управления.
- Web UI admin tests и SSH checker остаются advisory/read-only относительно Xray. Не добавлять перезапуск Xray, правку routing или импорт внешних настроек в standalone installer.

#### 4.20.7. Целевое разбиение ответственности

1. **Rust Core / product-native admin:** config и source editing, validation, local backups, Gemini secret, Smart Hosts controls, status/cache/logs, DNS explain, health/admin diagnostics. Это функциональность продукта и сохраняется.
2. **Daemon lifecycle:** единый product-native механизм start/stop/restart/status управляет собственным systemd unit DoH Health Monitor. Никакого выбора между адаптерами, panel mode или обращения к API стороннего приложения нет. Admin initialization, Broker lifecycle и diagnostics используют этот механизм.
3. **Standalone installer/updater/remover:** установка бинарников, systemd units, host helper paths, daily archive timer, ownership journal, package prerequisites и общая установка/удаление. Операции provisioning не должны скрыто выполняться при открытии меню или обычном Stop/Start.
4. **Optional Telegram sidecar manager:** Bot/Broker accounts, credentials, binaries, units, IPC, activation/recovery/cleanup. Telegram остаётся возможностью продукта, но не обязательной частью FreshInstall и не должен зависеть от LucX Plugin Manager API.
5. **Удаление panel-зависимостей:** LucX-UI API, Plugin Manager CLI/API, panel token/Host discovery, panel autostart, panel-specific service detection и команды управления panel deployment удаляются из runtime, installer, Broker, Web UI и диагностических путей. Отдельного panel режима не существует.

#### 4.20.8. Требуемые проверки до закрытия S0-05

- Lifecycle tests единственного standalone systemd lifecycle: status/start/stop/restart, отсутствующий unit, timeout, неуспешная команда, подтверждение фактического состояния и сериализация операций.
- `initialize_plugin` fault matrix: отказ основного restart, listener readiness timeout, восстановление исходного config, отказ компенсационного restart; подтвердить, что standalone path не вызывает panel API.
- Web UI preflight tests для обоих service identities; проверить PID/listener ownership и отсутствие hardcoded panel unit.
- Xray checker tests: read-only, не пишет Xray config и не вызывает restart; корректно получает standalone data path.
- Broker tests: `plugin.*` направлены в lifecycle adapter, `settings.*` остаются Rust CLI; confirmations и IPC security invariants сохранены.
- Admin menu tests: открытие меню не устанавливает/не включает backup timer; отдельный provisioning command идемпотентен и проверяет ownership.
- Negative tests: standalone runtime, installer, Broker, Web UI и diagnostics не запускают panel CLI/API, не читают panel token/Host override и не создают panel units.
- Telegram activation fault-injection до/после каждого account/file/unit/registration/systemctl side effect; retry не теряет ownership и не удаляет ранее существовавшие shared resources.
- Проверить uninstall с включённым backup timer и Telegram sidecar; каждый удаляемый host resource должен иметь доказуемого owner-а.
- Проверить, что release/update/rollback не удаляет user config, source catalogues, SRC generations и secrets; package archive, last-good и config generation backup остаются разными механизмами.

**Статус:** S0-05 инвентаризация операций и основных side effects выполнена на уровне текущих реализаций. Этап не закрыт: остаются lifecycle contract, service identity abstraction, fault-injection и host-level tests. Выявлена критическая panel dependency в `initialize_plugin` и Web UI preflight; также подтверждено, что ежедневный backup timer сейчас provisioning-ится при открытии меню. Source code не изменялся.

### 4.21. Контракт управления основным DNS daemon — S0-06

Целевой контракт описывает самостоятельное управление Rust DNS daemon. Текущие panel API вызовы, panel service detection и Plugin Manager команды рассматриваются исключительно как удаляемые зависимости старой реализации. В целевой архитектуре нет panel adapter, panel mode, интеграции с LucX-UI или выбора между сторонними владельцами процесса.

#### 4.21.1. Назначение и границы

Единый product-native lifecycle управляет собственным DNS daemon через выделенный systemd unit. Он предоставляет четыре операции:

- `status` — получить подтверждённое состояние daemon;
- `start` — запустить daemon;
- `stop` — остановить daemon;
- `restart` — перезапустить daemon.

Lifecycle не выполняет установку/обновление/удаление, config migration, backup/rollback, provisioning host resources, управление Telegram/Broker, настройку Xray или установку системных пакетов. Он не меняет конфигурацию продукта и не выбирает произвольный процесс по совпадению имени/порта.

#### 4.21.2. Единственная реализация: StandaloneSystemd

`StandaloneSystemd` — единственная реализация lifecycle. Она управляет выделенным systemd unit, принадлежащим установке DoH Health Monitor. Идентичность unit и пути к исполняемому файлу/data root определяются регистрацией установки и проверяются по фактическому содержимому unit.

Других адаптеров и режимов работы нет. Отсутствующая, повреждённая или неизвестная регистрация означает отказ lifecycle-команд до исправления установки; запрещено угадывать unit по PID, порту, имени процесса или найденным сторонним службам.

#### 4.21.3. Общая семантика операций

| Операция | Предусловия | Успех подтверждается | Ошибка / неоднозначность |
|---|---|---|---|
| `status` | Регистрация установки корректна; systemd доступен | Возвращено нормализованное состояние собственного daemon unit | `unavailable`, `not_installed` или `failed` не маскируются под `stopped` |
| `start` | Регистрация корректна; unit принадлежит этой установке; systemd доступен | Подтверждены active/running и штатная готовность daemon | Ошибка команды, timeout, не наступило ожидаемое состояние или конфликт порта/процесса |
| `stop` | Unit принадлежит этой установке | Подтверждены inactive/stopped и завершение процесса | Timeout или процесс остался активен; exit code команды сам по себе не доказывает остановку |
| `restart` | Unit принадлежит этой установке | Подтверждены перезапуск и последующее running/readiness | Ошибка команды, timeout или не наступило running |

Нормализованные состояния: `running`, `stopped`, `failed`, `not_installed`, `unavailable`, `ambiguous`. Ошибки, недоступность и неоднозначность не сводятся к `stopped`.

Команды ограничены timeout и возвращают подтверждённый результат. Принятие команды systemd не равно успешному переходу состояния. Повторный `start` уже работающего экземпляра и `stop` уже остановленного экземпляра имеют идемпотентную семантику; `restart` всегда означает фактический restart. После timeout сначала перечитывается состояние; слепой повтор запрещён.

#### 4.21.4. Инварианты владения и безопасности

1. Установка управляет только собственным зарегистрированным systemd unit и собственными host resources.
2. Перед изменяющей операцией проверяются регистрация, unit path, `ExecStart`, исполняемый файл, data root и ownership/mode. Несовпадение означает отказ, а не попытку подобрать другой unit.
3. Наличие чужого процесса на требуемом DNS-порту или конфликтующего listener приводит к диагностической ошибке. Продукт не останавливает и не перенастраивает сторонние службы автоматически.
4. Lifecycle не удаляет unit files, helper binaries, учётные записи и другие host resources. Их публикация/удаление принадлежат installer/remover.
5. Никакие lifecycle/runtime paths не вызывают LucX-UI, Plugin Manager, их CLI/API, не читают panel token/Host override и не зависят от panel service.
6. Xray DNS policy остаётся read-only advisory; lifecycle операции не меняют Xray и не перезапускают его.

#### 4.21.5. Вызывающие компоненты

| Caller | Требуемое использование |
|---|---|
| SSH/admin `initialize_plugin` | Основной restart после атомарной записи config и компенсационный restart после восстановления backup используют тот же `StandaloneSystemd`. Существующая config transaction и readiness/compensation семантика сохраняются |
| Broker lifecycle commands | `status/start/stop/restart` направляются в product-native lifecycle entrypoint. Сохраняются фиксированный allowlist, peer UID, confirmations в Bot, timeout, process-group/output bounds и JSON response |
| Web UI Admin Tests / preflight | Получают service identity из standalone installation registration; проверяют PID/listener ownership собственного daemon unit |
| SSH `dhm check` и Xray checker | Используют ту же service identity и standalone data path; Xray проверка остаётся read-only |
| Update transaction | Сохраняет transaction-specific stop/start/snapshot/restore protocol и prior-active state. Нельзя заменять его слепым `restart`; lifecycle primitives не обходят transaction gate |
| Web UI config/source editing и Smart Hosts CLI | Не вызывают lifecycle без необходимости: daemon применяет поддерживаемые изменения через reload interval |

#### 4.21.6. Broker contract и privilege boundary

Публичные Broker команды `plugin.status`, `plugin.start`, `plugin.stop`, `plugin.restart` могут сохранять текущие имена ради стабильности Bot API, но их executor полностью product-native и не вызывает `plugin-management.sh --plugin-api-*` или любой panel API.

`settings.status`, `settings.smart_hosts.enable` и `settings.smart_hosts.disable` остаются отдельными Rust CLI операциями от выделенного unprivileged product UID/GID с очищенным environment и явным data root. Не объединять их с root lifecycle executor и не расширять Broker до произвольной команды systemctl или shell.

Подтверждение Bot для stop/restart остаётся обязательным. Lifecycle принимает уже авторизованную команду от Broker и не обходит confirmation.

#### 4.21.7. Ошибки, гонки и восстановление

- Проверка регистрации и unit ownership выполняется перед каждой изменяющей операцией. Lifecycle команды сериализуются; после перехода повторно проверяется фактическое состояние.
- Если systemd недоступен, возвращается `unavailable`, а не `stopped`.
- Если команда завершилась успешно, но ожидаемое состояние не наступило, возвращается ошибка подтверждения состояния.
- После timeout состояние перечитывается; слепой повтор start/stop/restart запрещён.
- Ошибка restart в `initialize_plugin` запускает существующую компенсацию: вернуть исходный config и повторно применить его через тот же `StandaloneSystemd`. Если компенсационный restart не подтверждён, явно сообщить оба результата.
- Для update/rollback действуют durable transaction phases и recovery protocol из раздела 4.17; lifecycle не обходит transaction gate и не меняет update-state самостоятельно.

#### 4.21.8. Проверки реализации до закрытия S0-06

1. Registration: корректная, отсутствующая, неизвестная и повреждённая запись; неверные пути, unit identity, `ExecStart`, ownership и modes.
2. Единственный unit: установлен, не установлен, active/inactive/failed; конфликт порта или чужого listener; отсутствие systemd.
3. `status/start/stop/restart`: уже running/stopped, command failure, timeout, accepted-but-no-state-transition, повторное чтение состояния после timeout.
4. Проверка, что lifecycle commands не удаляют units/helpers, не меняют data/config и не обращаются к сторонним приложениям.
5. `initialize_plugin`: успешный restart, failure до запуска, listener timeout, config restore, успешный и неуспешный compensation restart.
6. Broker: все lifecycle команды направлены в product-native contract; allowlist, UID boundary, confirmation, deadlines, output limits и response schema не ослаблены.
7. Web UI preflight и SSH check используют одну service identity; ни один путь не зависит от panel unit или panel API.
8. Update/rollback regression: прежний active state, stop/start ordering, readiness, last-good restore и durable phases не меняются.

**Статус:** целевой контракт определён для единственного standalone lifecycle. S0-06 не закрыт до реализации `StandaloneSystemd`, durable installation registration и прохождения перечисленных проверок. Все panel/Plugin Manager runtime paths являются предметом удаления, а не совместимости. Source code не изменялся.

### 4.22. Идентичность и durable registration самостоятельной установки — S0-07

**Статус: контракт определён; реализация не начата.** Раздел основан на проверке `rust-core/src/transaction.rs`, `rust-core/src/main.rs` и `scripts/plugin-management.sh` текущей ветки. Он описывает только самостоятельную установку DoH Health Monitor; сторонние приложения и panel deployment не поддерживаются.

#### 4.22.1. Что уже существует и почему этого недостаточно

1. `InstalledState` сериализуется в `installed-state.json` внутри data directory и содержит только `installed_build_id`, `release_id`, `config_generation`, `satellites_build_id`.
2. `UpdateState` в `update-state.json` описывает фазы транзакции, предыдущую/целевую сборку, конфигурацию, snapshot backup и состояние управляемых дополнительных служб. Это журнал update/rollback, а не идентичность установки.
3. Оба JSON-контракта помечены `serde(deny_unknown_fields)`. Предыдущие recovery-бинарники не смогут прочитать payload с добавленными полями. Их v1 shape заморожен; расширять эти структуры полями installation identity запрещено.
4. `transaction::plugin_root()` выводит корень из `current_exe()` по схеме `bin/..` и проверяет root:root directory. Это историческая package layout assumption, не durable identity.
5. Rust Core требует `LUCX_PLUGIN_DATA`; `plugin_data_dir()` не имеет standalone fallback. Daemon создаёт/валидирует этот data directory, затем берёт process lock и запускает transaction gate.
6. Текущий shell helper обнаруживает cwd процесса `x-ui`, использует `/usr/local/x-ui` fallback и вычисляет plugin data/root. Это поведение не переносится в standalone и подлежит удалению вместе с остальными panel assumptions.
7. Основной unit в текущем shell-коде называется `doh-health-monitor.service`; healthcheck и дополнительные Telegram/backup units — отдельные службы. Фактические standalone unit template и финальная install/data paths должны быть определены автономным installer contract, а не унаследованы из panel script.

#### 4.22.2. Разделение трёх видов состояния

| Объект | Ответственность | Правило |
|---|---|---|
| Installation registration | Идентичность одной установленной копии продукта и её фиксированные host paths/unit | Новый отдельный versioned файл; создаётся FreshInstall до enable/start |
| `installed-state.json` | Принятая build/release/config-generation identity | Существующий v1 формат не меняется; не добавлять installation ID, paths или unit owner |
| `update-state.json` | Durable update/rollback phases и предыдущая/целевая build state | Существующий v1 формат не меняется; регистрация не заменяет transaction journal |
| Telegram registration | Владение только Telegram-specific host resources | Остаётся отдельным объектом; не использовать как регистрацию основной установки |

Registration не является backup, last-good snapshot, build manifest или release manifest. Она не хранит секреты, пользовательскую конфигурацию, токены, build payload и состояние Telegram.

#### 4.22.3. Место и формат регистрации

Целевое расположение: `<product_root>/state/installation.json`, где согласованный default product root — `/opt/etc/doh-health-monitor/`. Registration находится внутри общего product root, но вне release tree; это не `/var/lib`-каталог. Родительский каталог — root:root, mode 0700; registration — regular file, root:root, mode 0600. Запрещены symlink, hardlink substitution, неожиданные owner/mode и неатомарная запись. Конкретный `product_root` хранится как стабильная identity установки; release root разрешается через проверенный `current` pointer.

Минимальная versioned schema:

| Поле | Назначение и ограничения |
|---|---|
| `format_version` | Целое число; первая standalone schema — 1 |
| `installation_id` | Случайный UUID, созданный один раз при FreshInstall; неизменен при обычных обновлениях |
| `product_id` | Фиксированное значение `doh-health-monitor`; не задаётся внешней средой |
| `product_root` | Абсолютный канонический стабильный путь к общему корню установки; не разрешается через `current` и не меняется при update |
| `data_root` | Абсолютный канонический путь к persistent data subtree; в v1 находится внутри product root |
| `unit_name` | Фиксированное имя собственного основного systemd unit; не произвольное значение из окружения |
| `executable_path` | Стабильный product-owned path `<product_root>/current/bin/doh-health-monitor`; проверяется как путь через контролируемый symlink, а не canonicalized target release |
| `created_at` | UTC timestamp создания регистрации; диагностическое поле, не источник доверия |

Не включать owner/adapter selector: у продукта ровно один lifecycle и один тип установки. Не включать изменяемый build ID как installation identity — он принадлежит `installed-state.json`. Не включать хеш полного unit file как неизменный identity token: корректное обновление может легально менять unit template. Unit integrity проверяется по структурным инвариантам и допустимым product-owned значениям.

#### 4.22.4. Проверка владения unit и путями

Перед start/stop/restart и перед использованием installation paths проверяется совокупность условий:

1. Registration читается без следования по symlink, ограничена по размеру, строго разбирается по версии и полям, имеет root:root ownership и требуемые modes.
2. `product_root` и `data_root` — абсолютные канонические real paths; недопустимы traversal и неожиданные symlink-компоненты. `executable_path` — стабильный lexical path внутри product root; его `current` component проверяется отдельным release-pointer validator и обязан разрешаться только в непосредственный child `releases/`.
3. Install root и executable принадлежат root и не доступны на запись непривилегированным пользователям; data root имеет отдельно определённые права для daemon identity и не подменяется symlink.
4. `unit_name` соответствует единственному фиксированному имени продукта. Unit file находится в ожидаемом systemd unit directory, является regular root-owned file с безопасным mode.
5. Разобранные `ExecStart` и data-directory environment в unit точно соответствуют зарегистрированным executable/data paths; запрещены дополнительные команды, shell wrappers и неоднозначные override/drop-in, меняющие executable или data root.
6. `systemctl show`/unit properties подтверждают фактический fragment path и загруженную конфигурацию. Одна лишь запись в registration или `is-active` не доказывает ownership.
7. После проверки процесса/сокетов подтверждается, что активный MainPID принадлежит ожидаемому unit/cgroup и executable identity; совпадение только имени процесса или порта недостаточно.

При любом несоответствии lifecycle fail-closed: не подбирает другой unit, не исправляет чужой unit автоматически, не останавливает посторонний процесс и не перезаписывает регистрацию. Диагностика сообщает конкретный конфликт и требует явного repair/reinstall действия.

#### 4.22.5. Создание регистрации при FreshInstall

FreshInstall не имеет предыдущей принятой установки и last-good. Поэтому регистрация создаётся в отдельной bootstrap transaction с собственной компенсацией, а не через update rollback.

Обязательный порядок:

1. Проверить платформенные prerequisites и доступность systemd; убедиться, что целевой install/data path не занят чужими объектами или существующей регистрацией.
2. Создать новый installation ID и подготовить install/data roots с требуемыми owner/mode. Не перезаписывать существующие пользовательские данные.
3. Разместить и проверить release files/executable и необходимые host helpers.
4. Создать unit template с фиксированными executable/data paths; до активации проверить его содержимое и ownership.
5. Создать registration через temp file в том же каталоге, fsync файла, atomic rename и fsync parent directory. До этого момента unit не enable/start.
6. Выполнить daemon-reload, проверить unit ownership через systemd, выполнить начальную инициализацию данных/config согласно отдельному FreshInstall contract.
7. Включить и запустить unit, проверить readiness и фактическую service identity.
8. Только после подтверждённой readiness отметить FreshInstall завершённой; build transaction state и last-good инициализируются по отдельному согласованному bootstrap/update контракту.

Падение между любыми двумя шагами должно быть обнаруживаемым при повторном запуске installer. Installer продолжает только если все уже опубликованные объекты принадлежат той же незавершённой installation ID и соответствуют ожидаемым путям/содержимому. При несовпадении — остановка с диагностикой, без автоматического захвата чужих ресурсов.

#### 4.22.6. Компенсация, повтор и удаление

- До публикации registration installer может безопасно удалить только свои временные staging objects.
- После публикации registration installer читает её и сверяет installation ID с bootstrap journal/ожидаемым запуском; повторный запуск идемпотентен только для той же установки.
- Если enable/start/readiness завершается ошибкой, FreshInstall выполняет компенсирующую остановку только собственного unit, disable и удаление только созданных этим запуском host artifacts. Пользовательские data и ранее существовавшие объекты не удаляются.
- Если компенсация не может доказать ownership или не может остановить собственный процесс, регистрация и диагностические артефакты сохраняются для ручного восстановления; нельзя объявлять установку удалённой.
- Uninstall сначала проверяет registration и unit ownership, останавливает собственный daemon и дополнительные product-owned services, проверяет отсутствие живых процессов, затем удаляет unit/helpers/application tree и registration. Политика сохранения/удаления data root должна быть отдельным явным параметром uninstall; по умолчанию пользовательские данные сохраняются.
- Обычный update сохраняет installation ID и registration. Изменение install/data paths или unit identity не является обычным update и требует отдельной миграционной транзакции с явным решением.

#### 4.22.7. Взаимодействие с остальными контрактами

- Lifecycle S0-06 читает registration и управляет только указанным собственным unit.
- Frozen plugin-era `InstalledState`/`UpdateState` не расширяются и не объявляются standalone source of truth. Standalone transaction/bootstrap journals проектируются отдельно в §4.36; совместимый active-release projection сохраняется только при доказанном consumer. Registration не хранит update phases.
- S0-03 data inventory определяет содержимое/retention data root; registration только указывает на этот root.
- Build/release metadata описывает поставляемую сборку и целостность release files, но не заменяет installation ID.
- Telegram registration остаётся отдельной; её отсутствие не влияет на основную установку или lifecycle.
- В runtime нет обращения к сторонним приложениям, обнаружения их процессов/cwd, panel API или panel-specific paths.

#### 4.22.8. Проверки S0-07

1. Strict schema: valid v1, unknown version/field, malformed JSON, oversize, duplicate/invalid identity fields.
2. Filesystem security: symlink registration/parent/path component, wrong owner/group/mode, hardlink substitution, non-regular files, path traversal, product_root/data_root escape and current target outside releases/.
3. Unit ownership: correct unit, wrong FragmentPath, wrong ExecStart, wrong data root, override/drop-in substitution, unsafe unit owner/mode, unit absent, systemd unavailable.
4. Process identity: MainPID belongs to expected cgroup/executable; stale PID, replaced executable, unrelated listener and port conflict are rejected safely.
5. Atomic publication: crash before temp fsync, after temp fsync, after rename and before parent fsync; no partial JSON accepted.
6. FreshInstall fault injection after each external side effect, including unit publication, registration publication, daemon-reload, enable, start and readiness.
7. Retry: same installation ID resumes safely; foreign/mismatched resources cause fail-closed; repeated successful install does not create another ID or overwrite data.
8. Compensation/uninstall: only owned resources are removed; user data is preserved by default; failed compensation retains enough registration/diagnostics for repair.
9. Update compatibility: registration unchanged across update/rollback; old v1 installed/update state remains readable by recovery binary.
10. Negative tests: no panel/third-party process discovery, API calls, tokens, cwd fallback or service-name guessing.

**Открытый архитектурный вопрос перед реализацией:** точные значения `install_root`, `data_root` и имя unit должны быть закреплены вместе с release layout и systemd template. Предложенная registration location/schema и проверки ownership являются целевым контрактом; нельзя начинать реализацию, пока release layout не согласован. S0-07 остаётся открытым до fault-injection и installer tests. Исходный код не изменён.


### 4.23. Базовые каталоги standalone и привилегии daemon — S0-08

**Статус: направление согласовано; точная структура и платформенная проверка ещё не завершены.** Этот раздел фиксирует решение для первой standalone-версии и не является подтверждением уже реализованной или проверенной поддержки всех платформ.

#### 4.23.1. Привилегии основного процесса

1. В первой standalone-версии основной DoH Health Monitor daemon запускается от `root`.
2. Это решение относится к первой версии и не задаёт автоматически модель привилегий для будущих версий.
3. Запуск daemon от root не отменяет необходимости проверять владельца, режимы доступа и границы записи для каждого каталога и файла.
4. Дополнительные компоненты (Telegram Bot, Management Broker и вспомогательные процессы) не получают автоматически root-привилегии только потому, что основной daemon работает от root. Их модель привилегий и IPC остаются отдельными предметами проверки.

#### 4.23.2. Общий корень

Целевое направление для унификации базовых путей Entware, OpenWrt и обычного Linux:

`/opt/etc/doh-health-monitor`

Этот путь принят как проектная основа для дальнейшего согласования layout. До проверки на целевых системах он не считается гарантированно доступным, постоянным, исполняемым или пригодным для всех типов данных на каждой платформе.

#### 4.23.3. Предварительное назначение каталогов

| Каталог | Назначение | Ограничения |
|---|---|---|
| `bin/` | Основной daemon и поставляемые исполняемые файлы | Неизменяемые файлы релиза; замена в рамках транзакции обновления |
| `libexec/` | Внутренние вспомогательные исполняемые компоненты | Не считать расположение универсально работоспособным до проверки mount options, формата бинарников, интерпретаторов и зависимостей на каждой целевой платформе |
| `scripts/` | Установщик и явно вызываемые административные/обслуживающие скрипты | Не использовать как неявную замену платформенному service manager |
| `config/` | Конфигурация продукта, если она будет отделена от изменяемых runtime-данных | Точный состав и граница с `data/` уточняются по инвентаризации |
| `data/` | Постоянные пользовательские и runtime-данные | Не перезаписывать при замене бинарников; мигрировать только отдельной контролируемой транзакцией |
| `state/` | Installation registration, installed/update state и прочее durable transaction state | Разделять права и атомарность записи по типу файла; не смешивать identity установки с build/update state |
| `backup/` | Внутренние артефакты обновления и восстановления | Разделять last-good, generation/config snapshots и пакетные архивы; это не пользовательская резервная копия продукта |
| `log/` | Журналы продукта | Retention/rotation и права уточнить; не считать лог частью пользовательских данных |
| `run/` | Временные PID/lock/socket и другие runtime-объекты | Требует отдельной проверки: каталог внутри `/opt/etc` может быть непригоден для временных объектов; допустимо платформенно определить фактическое runtime-размещение, сохранив единый логический интерфейс |

Это предварительная схема, а не утверждение, что каждый каталог обязательно должен существовать именно в таком виде. В частности, `config/` и `data/` нельзя разделять механически: окончательная граница должна следовать фактическому составу данных и контракту миграций.

#### 4.23.4. Правило для libexec

Имя `libexec` является логическим именем каталога, а не требованием размещать файлы в системном `/usr/libexec`. Внутренние компоненты могут располагаться под общим корнем продукта, если конкретная платформа позволяет их безопасно исполнять.

До фиксации `libexec/` как обязательного физического пути необходимо проверить на Entware, OpenWrt и выбранной Linux-системе:
- файловую систему и mount options, включая `noexec`;
- поддержку архитектуры и ABI поставляемых бинарников;
- наличие требуемых интерпретаторов и shared libraries;
- права/владельца каталога и файлов;
- запуск компонентов из фактического install tree сервисным механизмом целевой платформы.

Если проверка выявит ограничение, следует изменить физическое размещение или способ запуска соответствующего компонента, а не отказываться от его функциональности.

#### 4.23.5. Разделение общего layout и платформенного service manager

Единые каталоги не означают единый механизм управления службами. Systemd, procd и возможные механизмы Entware должны рассматриваться отдельно. Путь к исполняемому файлу и данным должен задаваться контрактом установки; управление запуском/остановкой делегируется платформенному адаптеру. Нельзя считать systemd обязательным на всех системах только на основании общего layout.

#### 4.23.6. Что требуется согласовать и проверить до реализации

1. Подтвердить точный физический состав общего корня и решить, какие каталоги действительно нужны первой версии.
2. Сверить `/opt/etc` с назначением конфигурационных каталогов, доступностью и политикой монтирования на каждой целевой системе.
3. Проверить исполнимость `bin/` и `libexec/` на Entware, OpenWrt и выбранном Linux; не делать вывод по одному лишь имени каталога.
4. Определить фактическое расположение временных файлов и сокетов; при необходимости отделить физический runtime path от общего постоянного корня.
5. Согласовать расположение installation registration из S0-07, `installed-state.json`, `update-state.json`, Telegram registration, last-good и generation backups с новым layout. Старые `/var/lib` и `/usr/local/libexec` пути нельзя сохранять как скрытые обязательные зависимости.
6. Уточнить границы root-owned immutable release files и root-owned mutable data/state; проверить безопасные режимы доступа.
7. Зафиксировать точный layout только после этих проверок и обновить S0-07/S0-06 так, чтобы registration и lifecycle ссылались на согласованные пути и соответствующий service manager.

**Принято:** основной daemon первой standalone-версии работает от `root`; общий путь рассматривается как `/opt/etc/doh-health-monitor`; `libexec` остаётся предварительным логическим каталогом и требует платформенной проверки. **Не принято:** утверждение об универсальной исполнимости `libexec`, окончательный физический layout всех каталогов и универсальность systemd. Исходный код не изменён.


### 4.24. Первичная карта ресурсов и жизненного цикла путей — S0-11

**Статус: первичная инвентаризация выполнена по текущим исходникам; целевые физические пути и права ещё не утверждены.** Ниже разделены наблюдаемое текущее размещение, назначение ресурса и требуемое поведение standalone. Это не готовая схема каталогов и не разрешение переносить все ресурсы под один общий корень.

#### 4.24.1. Принцип классификации

Каждый ресурс относится к одной из следующих категорий:

1. **Release tree** — исполняемые файлы, скрипты и defaults конкретной версии. Обновляются как единый проверенный комплект; не должны содержать изменяемые пользовательские данные.
2. **Persistent product data** — настройки и пользовательские источники DNS/Smart Hosts. Не заменяются при обновлении бинарников.
3. **Derived/runtime data** — кеши, опубликованные поколения SRC/SmartDNS и служебное состояние работы функций. Их можно пересоздавать только там, где это подтверждено контрактом конкретного компонента.
4. **Transaction state and recovery artifacts** — installed/update state, last-good, generation/config snapshots и внутренние package archives. Каждый тип имеет собственную семантику; объединять их в одну «резервную копию» нельзя.
5. **Host resources** — service-manager units, host helpers, installation/Telegram registration, service accounts/groups.
6. **Ephemeral runtime resources** — sockets, временные файлы и другие объекты, срок жизни которых ограничен запуском/операцией.
7. **Logs** — диагностический вывод и журналы; не являются пользовательскими данными и не должны попадать в last-good как часть package tree.

#### 4.24.2. Release tree и поставляемые файлы

| Текущий объект | Назначение / наблюдение | Целевое обращение |
|---|---|---|
| `bin/doh-health-monitor` | Основной Rust Core; из расположения `bin` определяется текущий plugin root | Остаётся исполняемым файлом релиза. Путь должен быть зарегистрирован как canonical executable path; замена — транзакционная |
| `bin/doh-health-monitor-telegram-bot`, `bin/doh-health-monitor-management-broker` / текущие host copies | Дополнительные компоненты; сейчас часть поставки разворачивается в host libexec | Сохранить компоненты и их отдельные privilege/IPC contracts. Решить, запускать ли непосредственно из release tree или публиковать host copies; не переносить автоматически текущий путь |
| `scripts/plugin-management.sh` | Смешивает SSH-меню и продуктовые операции с panel discovery/API/autostart | Сохранить продуктовые административные операции; panel-specific части удалить. Физическое имя/путь уточнить после разделения функций |
| `scripts/telegram-bot-cleanup.sh` | Cleanup Telegram ресурсов; сейчас зависит от systemd и фиксированных host paths | Сохранить безопасную очистку только принадлежащих продукту ресурсов; привязать к отдельному lifecycle/uninstall contract |
| `scripts/plugin-backup.sh` | Создаёт один проверенный package archive в `<release-root>/backup/dhm.gen-<generation>.tar.gz`; исключает `data/`, `backup/`, `plugin.log` | Сохранить как внутренний update/support artifact. Не считать пользовательским backup. Место хранения и способ запуска пересмотреть для standalone |
| `defaults/*` | Исходные defaults для начального создания файлов данных | Должны оставаться частью релиза и копироваться только при FreshInstall/отсутствии соответствующего файла; не перезаписывать существующие настройки |
| `config-schema.json` | Схема конфигурации | Сохранить как продуктовый контракт; не путать с Plugin Manager metadata |
| `build-manifest.json` | Сейчас содержит build identity/config generation и plugin satellite deployment entries; читается transaction code | Не переносить текущую схему как есть. Оставить только после отдельного определения минимальных standalone release identity/integrity fields |
| корневой `manifest.json` | Plugin Manager/LucX package metadata | Не является standalone release requirement; не включать в целевой release tree без отдельного потребителя |

#### 4.24.3. Persistent product data и derived state

Текущий Rust Core использует один `LUCX_PLUGIN_DATA` как общий data root. По исходникам подтверждены следующие объекты:

| Текущий объект внутри data root | Назначение | Требуемая политика standalone |
|---|---|---|
| `config.json` | Основная конфигурация продукта | Persistent; бинарное обновление не заменяет. Изменение схемы — отдельная контролируемая миграция |
| `doh-servers.txt`, `tst-domen.txt`, `local-hosts.txt` | Пользовательские/операторские DNS-источники и hosts | Persistent; не перезаписывать при update |
| `config.json.bak` | Отдельная recovery copy Web UI/config management | Сохранить отдельную семантику; не смешивать с generation backup или package archive |
| `config.json.gen-1.bak` | Исходная конфигурация перед переходом поколения конфигурации | Сохранять по generation migration contract и ссылке из transaction state; не удалять как обычный cache |
| `config.json.lock` | Координация операций изменения конфигурации | Проверить, должен ли lock оставаться в persistent data root либо перейти в runtime path; не удалять активный lock |
| `installed-state.json` | Текущая принятая build/config-generation identity; frozen v1 schema | Durable transaction state. Схему v1 не расширять: recovery binaries используют strict deserialization |
| `update-state.json` | Durable update/rollback phase and pending state; frozen v1 schema | Durable transaction state. Сохранять crash-recovery semantics и совместимость rollback |
| `doh-health-monitor.lock`, `doh-health-monitor.pid` | Межпроцессная блокировка и PID marker; сейчас находятся в data root | Lock и PID должны иметь однозначную идентичность установки. Физическое размещение можно изменить только сохранив защиту от двух daemon на одних данных |
| `smart-hosts-builder-state.json`, `smart-hosts-sources.json`, `smartdns-prewarmer-state.json` | Builder catalog/state и Prewarmer state | Derived durable state; классифицировать отдельно от пользовательского config и не терять при бинарном update без обоснованной миграции |
| `smart-hosts-builder-sources/*.txt`, `github-token.txt` | Снимки загруженных источников и необязательный GitHub token | Снимки — cache/derived source data с проверкой целостности; token — secret, требует отдельного защищённого хранения и прав, не должен попадать в package archive/logs |
| `smart-hosts-src-generations/<id>/*`, `smart-hosts-src-current` | Immutable SRC generations и активный указатель | Согласованный generation store; публикация атомарна, активное поколение определяется pointer, а не наличием compatibility mirror |
| `smartdns-list-generations/<id>/*`, `smartdns-list-current` | Immutable SmartDNS list generations и pointer | Аналогично SRC: сохранить атомарную публикацию и generation identity |
| `smart-hosts-source.txt`, `smart-hosts-src.txt`, `smartdns-list.txt`, `smart-hosts-cache.txt`, `smart-hosts-runtime-cache.json`, `smart-hosts-builder-state.json` | Compatibility mirrors, legacy inputs и runtime cache | Не удалять по одному факту наличия новых generations. Для каждого файла определить writer/reader, compatibility window и допустимость пересоздания |
| `plugin.log`, `webui-admin-check.log` (если создаются текущим runtime) | Логи | Отделить от persistent user data и recovery snapshots; определить единый log destination/rotation |

Инвентаризация показывает, что текущий data root смешивает настройки, служебные состояния транзакций, кеши, поколения данных, lock/PID и секрет. Поэтому механически переименовать его в `data/` или разделить на `config/`, `data/`, `state/` без пофайловой миграционной схемы нельзя.

#### 4.24.4. Transaction и recovery resources

| Текущий путь/объект | Фактическое назначение | Целевая граница |
|---|---|---|
| `/var/lib/doh-health-monitor/last-good` | Принятый snapshot release tree плюс host libexec и systemd units; не пользовательский data backup | Отдельное durable transaction/recovery storage. Может физически находиться вне release tree; должен быть доступен recovery executable до запуска новой версии |
| `<data-root>/installed-state.json`, `update-state.json` | Текущий build identity и фазы update/rollback | Согласовать с installation registration, но не объединять их схемы и не менять frozen payload |
| `<data-root>/config.json.gen-1.bak` | Generation migration source copy | Отдельный generation backup с durable reference в update state |
| `<release-root>/backup/dhm.gen-*.tar.gz` | Один проверенный архив package tree, исключающий data/ и backup/ | Внутренний package archive; не last-good и не user backup |
| `<data-root>/config.json.bak` | Web UI config recovery copy | Отдельный механизм, не часть package backup |

**Критически важное следствие:** last-good нельзя бездумно перемещать внутрь каталога, который заменяется при обновлении. Recovery path и исполняемый recovery helper должны быть доступны в течение всего окна, когда основной release tree может быть частично заменён. Точный physical layout выбирается после проверки bootstrap/recovery flow.

#### 4.24.5. Host, Telegram и ephemeral resources

| Текущий объект | Назначение | Что требуется для standalone |
|---|---|---|
| `/usr/local/libexec/doh-health-monitor/*` | Host copies Telegram Bot, Broker, cleanup/backup/recovery helpers и скриптов | Сохранить требуемые helper capabilities, но согласовать единое install ownership/path. Не считать `/usr/local/libexec` обязательным для всех платформ |
| `/etc/systemd/system/*.service|*.timer` | Основной daemon, healthcheck, Telegram/Broker, cleanup/backup и исторический panel-autostart units | Состав целевых units определить по реальным продуктовым функциям. Panel-autostart unit исключить; service manager path принадлежит адаптеру платформы |
| `/var/lib/doh-health-monitor/telegram-bot-registration.json` | Durable ownership registration Telegram resources | Сохранить отдельно от installation registration; добавить durable activation journal/ownership checkpoints до первого внешнего side effect |
| `/var/lib/doh-health-monitor-telegram-bot/update-offset` | Долговечное состояние Telegram long polling | Сохранить между перезапусками/обновлениями; определить uninstall retention |
| `<release-root>/telegram-bot.env` и `/run/doh-health-monitor-telegram-bot/bot.env` | Сейчас исходный secret/config и read-only runtime binding | Secret не должен оставаться в заменяемом release tree; перенести в защищённое persistent secret storage, runtime binding оставить временным и read-only |
| `/run/doh-health-monitor/management.sock` | Broker Unix socket | Ephemeral runtime resource; физический run path задаётся платформенным runtime-dir contract, не под `/opt/etc` |
| `/run/lock/doh-health-monitor-telegram-cleanup.lock`, временные `.tmp` | Операционные lock/temp files | Различать transient locks и атомарные temp files. Temp рядом с durable target может быть необходим для atomic rename/fsync и не равен runtime socket/PID |

#### 4.24.6. Исключаемые panel-only ресурсы

В целевой standalone архитектуре не должно быть ресурсов или поведения, предназначенных для LucX/Plugin Manager: обнаружение x-ui process/cwd, вычисление plugin data path, `LUCX_*` environment contract, panel API credentials/token/lock, panel autostart unit, plugin package manifest и `/usr/local/bin/dhm` symlink как побочный эффект установки. Смешанный текущий admin script нельзя удалять целиком: из него предварительно выделяются и сохраняются самостоятельные продуктовые операции.

#### 4.24.7. Выводы и следующие проверки

1. Один текущий data root не означает, что весь его состав должен остаться в одном физическом каталоге. Но разделение на config/data/state допустимо только после определения зависимостей между writers/readers и migration semantics.
2. `/opt/etc/doh-health-monitor` пока является направлением общего корня, но его нельзя автоматически назначить одновременно install root, executable root, persistent data root и runtime root. Назначение `/opt/etc` как config-oriented location требует проверки на каждой целевой платформе.
3. Installation registration из §4.22, installed/update state, last-good, Telegram registration и Telegram offset — разные ресурсы с разными схемами, владельцами и сроками жизни. Их физическое размещение можно согласовать, но нельзя объединять семантически.
4. Основной daemon v1 работает от root; это не означает, что Bot получает доступ на запись к config/state/secret. Broker и Bot сохраняют отдельные privilege/IPC boundaries.
5. Следующий пакет S0-11 должен определить для каждой подтверждённой целевой платформы: доступные постоянные/исполняемые файловые системы, mount options, canonical install/data/state/backup/run paths, owner/mode, atomic rename/fsync semantics, service manager и поведение после reboot.
6. После этой проверки следует утвердить минимальный physical layout и обновить §4.21 (lifecycle), §4.22 (registration) и §4.23 (общий корень). Только затем можно начинать реализацию path resolver и installer.

**Не принято этим разделом:** окончательное размещение любого каталога; перенос last-good внутрь `/opt/etc`; обязательность физического `libexec/`; размещение secrets в release tree; универсальная поддержка systemd/procd/Entware. Исходный код не изменён.

### 4.25. Граница платформ первой standalone-версии

Пользователь подтвердил ограничение первой standalone-версии: **только обычный Linux x86_64**.

Это решение сужает платформенную область Stage 0 и первой поставки. Ранее обсуждавшееся общее направление каталогов для Entware, OpenWrt и Linux не является требованием поддержать все три среды в первой версии.

#### 4.25.1. Входит в первую версию

- Обычная Linux-система на архитектуре x86_64.
- Standalone установка, запуск, обновление и удаление без LucX, Plugin Manager или другого panel runtime.
- Сохранение продуктовых функций, включая DNS/DoH runtime, административные операции, транзакционное обновление и rollback, Telegram Bot и Management Broker в пределах их существующих продуктовых контрактов.
- Основной daemon запускается от root согласно ранее подтверждённому решению.
- Физические пути и service-manager integration выбираются и проверяются для согласованной Linux target environment.

#### 4.25.2. Не входит в первую версию

- OpenWrt и его 'procd' lifecycle.
- Entware и его service/init conventions.
- Требование, чтобы один и тот же физический layout и один installer без изменений работали на Linux, OpenWrt и Entware.
- Универсальная service-manager abstraction, необходимая только для перечисленных разных платформ.

Это не запрещает позднее добавить другие платформы отдельным этапом. Но их особенности не должны усложнять или определять первую Linux x86_64 реализацию без конкретной необходимости.

#### 4.25.3. Что ещё нельзя считать решённым

Формулировка «обычный Linux x86_64» сама по себе **не фиксирует**:
- конкретный дистрибутив и минимальную версию;
- 'systemd' как единственный допустимый service manager;
- 'glibc' или 'musl' как окончательный ABI;
- минимальные версии libc и системных утилит;
- физические install/data/state/backup/run paths;
- допустимые mount options для каталогов с исполняемыми файлами;
- доступность и поведение 'libexec/' в выбранном install root.

Эти свойства следует определить по фактической целевой Linux-среде и проверкам сборки/установки. Нельзя подменять проверку предположением, что любой Linux x86_64 одинаков.

#### 4.25.4. Изменение ближайшего плана

1. Уточнить минимальную целевую Linux-среду (дистрибутив/версия и service manager) либо явно описать поддерживаемый набор.
2. Проверить текущие release binaries и CI build target на соответствие выбранному ABI; сам факт 'x86_64-unknown-linux-musl' не доказывает совместимость с любой Linux-системой.
3. На этой среде проверить executable/persistent/runtime filesystem properties, mount options, ownership/modes, atomic rename/fsync и reboot persistence.
4. После этого зафиксировать physical layout и service lifecycle contract в §§4.21–4.23.
5. Не выполнять платформенную реализацию OpenWrt/Entware в рамках Stage 0 первой версии.

**Статус:** платформенная граница первой версии подтверждена; конкретный Linux baseline и его технические свойства остаются открытыми. Исходный код этим решением не изменяется.

#### 4.25.5. Принятый baseline первой Linux x86_64 версии

Пользователь подтвердил базовую целевую среду первой standalone-версии:

- **Ubuntu 24.04.5 LTS**;
- архитектура **x86_64**;
- service manager — **systemd**.

Эта среда становится исходной точкой разработки, сборки и acceptance-проверок первой версии. Это не означает автоматической поддержки всех дистрибутивов Linux x86_64. Дополнительные дистрибутивы и версии могут быть добавлены после отдельной проверки совместимости.

Следующие технические параметры ещё подлежат проверке/фиксации на baseline:
- фактический ABI release binaries и минимальные runtime dependencies;
- используемые версии systemd и системных утилит;
- физические install/data/state/backup/run paths и mount options;
- исполняемость каталогов, ownership/modes и поведение atomic rename/fsync;
- поведение service lifecycle и recovery после reboot/crash.

**Статус:** Ubuntu 24.04.5 LTS x86_64 + systemd — подтверждённый baseline; остальные технические параметры не считаются автоматически решёнными.

### 4.26. Целевая модель release deployment, update transaction и recovery для standalone v1

**Статус раздела:** архитектура версионных каталогов подтверждена пользователем; подробный transaction contract ниже является целевой спецификацией для дальнейшей сверки и реализации. Физические пути, точная схема нового durable state и конкретные systemd units остаются открытыми до завершения S0-11/S0-12.

#### 4.26.1. Подтверждённая модель каталогов

Для первой standalone-версии используется модель версионных каталогов релизов с атомарным переключением активной ссылки:

- `install_root` — постоянная идентичность установки и корень управления релизами.
- `releases/<build-id>/` — отдельный каталог конкретного релиза. После публикации релиз считается неизменяемым.
- `current` — единственная активная ссылка на каталог внутри `releases/`; переключается атомарно.
- `recovery/` — независимый от активного релиза recovery executable и необходимые для восстановления компоненты.
- Persistent product data, transaction state, installation registration, last-good metadata и секреты располагаются вне release directories. Их точные физические пути ещё не утверждены.
- Ephemeral runtime resources (socket, PID/lock, transient files) размещаются согласно отдельному runtime-path contract; они не должны зависеть от жизненного цикла конкретного релиза.

Схематический пример, не являющийся утверждением окончательных физических путей:

```text
<install_root>/
  releases/
    <build-id-A>/
    <build-id-B>/
  current -> releases/<active-build-id>
  recovery/
    doh-health-monitor-recovery

<persistent roots outside releases/>
  installation registration
  installed/update state
  product config and data
  last-good metadata
  protected secrets
```

Systemd unit использует стабильный путь к executable через `current`. Запущенный процесс при переключении ссылки продолжает исполнять уже загруженный старый executable; поэтому переключение ссылки не заменяет контролируемый stop/start и readiness check.

#### 4.26.2. Инварианты релизов и активной ссылки

1. Каждый опубликованный release directory соответствует одному проверенному `build_id` и не изменяется на месте.
2. До публикации в `releases/<build-id>` кандидат собирается в отдельном staging-каталоге на той же файловой системе, проверяется по manifest и checksum, затем публикуется атомарным rename.
3. Нельзя перезаписывать каталог существующего build ID. Повторная доставка того же ID допускается только после проверки, что содержимое идентично; иначе операция завершается fail-closed.
4. `current` может ссылаться только на непосредственный допустимый каталог внутри данного `install_root/releases/`. Resolver проверяет symlink без доверия к тексту пути: canonical containment, отсутствие неожиданных промежуточных symlink, root ownership и допустимый тип конечного объекта.
5. Временная ссылка создаётся рядом с `current`; затем выполняется atomic rename/replace и fsync каталога-родителя. Все staging/final release каталоги и ссылка должны находиться на одной файловой системе.
6. Нельзя удалять previous/target release, пока транзакция не завершена и durable state/last-good/активные процессы ещё могут на него ссылаться.
7. Нельзя определять постоянный `install_root` через `current_exe()`: при запуске через `current` Linux может вернуть физический путь бинарника в `releases/<build-id>`. Install identity разрешается через отдельную registration с проверками владения и соответствия systemd unit.
8. Recovery executable не хранится только в release tree и не разрешается через `current`. Он должен оставаться доступен при повреждённой/неверной активной ссылке и незавершённом обновлении.

#### 4.26.3. Forward update transaction

Целевой порядок обновления:

1. **Resolve installation.** Прочитать и проверить installation registration, install root, persistent state roots, systemd unit ownership и текущий active release. Не принимать неоднозначные overrides.
2. **Validate candidate.** Проверить формат и размер release metadata, безопасные пути, build/release/config-generation identity, полный перечень обязательных артефактов и SHA-256. Проверять candidate по его staging path, а не по текущему `current`.
3. **Stage release.** Создать staging directory под `releases/`, разместить все release-owned binaries/scripts/defaults/schema/metadata, проверить режимы/владельцев и выполнить fsync файлов и дерева.
4. **Publish immutable release.** Атомарно переименовать staging в `releases/<build-id>`, синхронизировать родительский каталог. С этого момента содержимое каталога не редактируется.
5. **Persist transaction intent.** До первого остановочного или иного внешнего side effect durable update state должен содержать как минимум ожидаемые previous и target build IDs, release IDs, config generations, service activity snapshot и phase. Существующие frozen v1 `UpdateState` нельзя расширять несовместимыми полями; новый формат, если нужен, оформляется отдельно и версионируется.
6. **Quiesce managed services.** Остановить только те product services/timers, которые были активны и которыми владеет установка; сохранить исходное состояние. Stop/Start без update не должен выполнять установку релиза, миграцию или ротацию артефактов.
7. **Migrate configuration if required.** Только если target config generation требует миграции: создать и проверить generation backup, durable-связать его с транзакцией, выполнить миграцию атомарно. Не перезаписывать persistent data при обычной замене бинарников.
8. **Activate target.** Подготовить временную ссылку на target release, проверить её разрешение и атомарно заменить `current`; fsync install root. Durable phase до/после операции должна позволять recovery определить исход даже при process/power loss вокруг rename.
9. **Start previously active services.** Запустить прежний набор активных служб в определённом порядке. Новый daemon стартует через стабильный `current` path.
10. **Readiness.** Проверить main daemon и только те sidecars/services, которые должны быть активны по сохранённому состоянию. Допускается ранее установленная политика одной ограниченной readiness retry; повтор не должен бесконечно продлевать транзакцию.
11. **Commit.** После успешной readiness повторно проверить active release/build identity, записать installed state и committed transaction state с корректным порядком durable writes. Обновить last-good metadata/host snapshot так, чтобы предыдущий accepted release оставался доступен до полной фиксации.
12. **Retention/GC.** Очистка старых релизов выполняется отдельно или как безопасный постcommit этап. Она не является условием успешного запуска и не удаляет release, на который ссылаются active, last-good, незавершённая транзакция или работающий процесс.

Порядок commit и last-good должен быть детализирован при проектировании нового durable state: ни один crash window не должен оставлять committed state без доступного accepted release/recovery path или удалять единственную предыдущую версию до завершения commit.

#### 4.26.4. Crash recovery и rollback

Recovery сначала проверяет installation identity и durable transaction state, затем сопоставляет состояние с фактической ссылкой `current`, существующими release directories и manifest identity. Само значение symlink не является единственным источником истины.

Обязательные crash cases:

| Граница отказа | Ожидаемое восстановление |
|---|---|
| До создания staging | Нет изменений установленной версии; штатный запуск |
| Во время staging | Удалить/пересоздать только принадлежащий транзакции staging после проверки; active release не затронут |
| После публикации target, до transaction intent | Target остаётся неактивным orphan candidate; active release не меняется; безопасная последующая GC |
| После durable intent, до остановки служб | Recovery видит pending transaction; сохраняет/восстанавливает previous active release и исходное service state |
| Во время остановки служб | Идемпотентно завершить quiesce либо выполнить rollback; не запускать неизвестные чужие службы |
| Во время config migration | По durable phase и generation backup восстановить исходную конфигурацию либо безопасно продолжить migration; не угадывать по одному наличию backup |
| Перед atomic switch | current всё ещё previous; target не считать активным |
| После switch, до записи следующей phase | Сравнить current с previous/target из durable intent; target не принимать без readiness/commit |
| Во время старта/readiness | Остановить target services, вернуть current на previous, восстановить config/host resources, запустить прежнее service state |
| После readiness, до commit | Повторно проверить readiness/identity или выполнить rollback по формализованной retry policy; не считать update committed |
| Во время commit writes | Разрешить состояние по durable commit protocol; не удалять previous release, пока commit outcome неоднозначен |
| После commit, до last-good metadata/retention completion | Завершить postcommit reconciliation; committed target остаётся активным, previous не удалять до подтверждённой фиксации |
| Во время reboot/recovery | Независимый recovery executable должен быть доступен без current; восстановление идемпотентно и повторяемо |

Rollback для versioned releases не копирует содержимое старого release поверх нового дерева. Он:
- останавливает target services;
- проверяет сохранённый previous release и его build identity;
- атомарно переключает `current` на previous;
- восстанавливает generation config backup и host-owned resources, если они изменялись транзакцией;
- запускает ранее активные services;
- проверяет readiness/rollback result;
- фиксирует `rolled_back` либо terminal recovery failure.

Если previous release отсутствует, повреждён или не проходит проверку, recovery не выбирает произвольный каталог. Оно прекращает автоматическое восстановление с явной ошибкой и сохраняет диагностические данные. FreshInstall не имеет previous release и не может использовать обычный update rollback как будто last-good уже существует.

#### 4.26.5. Last-good в versioned layout

Эта ранняя формулировка superseded решением пользователя и нормативной матрицей §4.34: last-good в standalone v1 — не ссылка на постоянно хранимый предыдущий release. Перед update проверенный активный release A копируется в самостоятельный last-good snapshot; после успешного commit каталог A может быть удалён из `releases/`, если на него больше нет ссылок/процессов. Last-good содержит проверенную копию release A и только host-owned resources, которые транзакция действительно изменяет; config, data, runtime, secrets, logs и mutable transaction records исключены.

Публикация snapshot должна быть crash-safe: полностью собрать и проверить immutable snapshot directory с metadata/integrity inventory, затем атомарно заменить pointer на него и fsync parent. Предыдущий last-good сохраняется до durable публикации нового pointer и завершения reconciliation. Физический pointer protocol детализируется в §4.36.

Daily package archive исключён из standalone v1. Last-good, config-generation migration backup и Web UI `config.json.bak` — разные внутренние механизмы восстановления; ни один не является пользовательской полной резервной копией.

#### 4.26.6. FreshInstall bootstrap transaction

FreshInstall — отдельный bootstrap, а не update и не adoption существующего plugin tree.

1. Проверить target OS/architecture/systemd и необходимые filesystem properties до side effects.
2. Проверить, что установка отсутствует либо явно распознать уже зарегистрированную установку. Не перехватывать чужие unit, каталоги, users/groups или процессы по совпадению имени.
3. Создать bootstrap intent/journal вне release tree до первого внешнего side effect; journal фиксирует installation ID, выбранные root paths и checkpoints ownership.
4. Создать install/release/persistent/runtime directories с утверждёнными owner/modes и mount constraints.
5. Установить и проверить первый immutable release в `releases/<build-id>`.
6. Создать persistent defaults только при отсутствии целевых файлов; не затирать существующие данные.
7. Установить независимый recovery executable и необходимые systemd units с проверкой ownership.
8. Создать `current` атомарно, указывая на первый проверенный release.
9. Атомарно опубликовать installation registration в соответствии с отдельным identity contract; unit должен однозначно соответствовать registration.
10. Включить/запустить службу и выполнить readiness.
11. Завершить bootstrap journal только после успешной проверки; зафиксировать installed state и начальный accepted release.
12. При ошибке компенсировать только ресурсы, созданные этим bootstrap journal. Не удалять неизвестные или ранее существовавшие пользовательские данные. Не создавать фиктивный previous release/last-good.

Uninstall также должен быть явным ownership-driven протоколом; исчезновение install root не является доказательством авторизованного удаления.

#### 4.26.7. State schema и backward compatibility

Текущие `InstalledState` и `UpdateState` в `transaction.rs` объявлены frozen v1 payloads и используют strict deserialization (`deny_unknown_fields`). Их нельзя расширять новыми полями, если старый recovery binary должен читать эти файлы.

До реализации необходимо:
- сохранить старые структуры и определить, какие существующие build/release fields остаются семантически совместимыми;
- определить отдельный versioned transaction/installation state для active/previous/target release references и bootstrap phases;
- определить reader/writer compatibility между recovery executable текущей и предыдущей версий;
- определить upgrade path для уже существующих state files;
- не переиспользовать `satellites_build_id` как идентификатор всего standalone release: его текущая commit-time логика основана на наличии одного host helper и не доказывает целостность набора;
- сохранить `build-manifest.json` как реально потребляемый transaction механизм: текущий Core читает его для проверки build identity, config generation и satellite artifacts. Его plugin-coupled satellite schema/targets требуется адаптировать к standalone inventory, а не удалять без замены проверок и update consumers.
- не переносить корневой Plugin Manager `manifest.json` и ZIP package flow в standalone без отдельного реального consumer.

#### 4.26.8. Recovery executable и systemd lifecycle

Recovery executable размещается вне `releases/`, принадлежит установке и проверяется через installation registration/ownership. Он не должен требовать запуска main daemon через потенциально повреждённый `current`, чтобы восстановить ссылку или release state.

Systemd unit использует стабильный путь `<install_root>/current/bin/<daemon>`; exact unit name, unit directory, drop-in policy и ownership проверки остаются частью S0-06/S0-12. После переключения ссылки требуется контролируемый restart: уже работающий процесс не меняет executable вслед за symlink. Recovery должен учитывать MainPID/cgroup/executable identity и не воздействовать на не принадлежащие установке процессы.

#### 4.26.9. Обязательные проверки до реализации

- Atomic symlink replacement на Ubuntu 24.04.5 в целевой файловой системе; fsync файла/родительского каталога и поведение после принудительного process kill и reboot.
- Запрет symlink/path traversal и проверка canonical containment для install root, releases и current target.
- Проверка root ownership, modes, hardlink/symlink policy и immutable release tree.
- Crash injection до/после каждой durable phase и atomic rename.
- Recovery при current=previous, current=target, missing current, malformed current, missing/corrupt previous/target.
- Старый recovery binary читает legacy state; новый recovery безопасно обрабатывает legacy и новый versioned state.
- Main daemon и sidecars действительно перезапускаются с ожидаемого физического release; проверить `/proc/<pid>/exe`, MainPID и cgroup.
- FreshInstall crash/compensation на каждом bootstrap checkpoint; повторный запуск installer идемпотентен и не присваивает чужие ресурсы.
- GC никогда не удаляет active/previous/last-good/pending/used release.
- Stop/Start без update не меняет current, release inventory, installed state, backups или config generation.
- Обновление без config migration не изменяет persistent data; миграция и её rollback проверяются отдельно.
- Проверить manifest consumers и все пять текущих satellite entries; для standalone определить, какие компоненты остаются внешними host resources, а какие принадлежат release tree.

#### 4.26.10. Что этим разделом не зафиксировано

Не утверждены: окончательные физические пути; точное имя/формат нового state file; число сохраняемых старых релизов; точный состав host-owned resources; окончательный порядок durable commit/last-good writes; точные unit names; ABI/runtime dependencies; installer interface; migration с plugin install. Эти решения требуют завершения связанных S0 задач и отдельной проверки исходников/тестов.

**Решение пользователя:** использовать versioned release directories и атомарный `current` pointer для standalone v1. **Код этим разделом не изменяется.**


### 4.27. Пофункциональная карта текущего `transaction.rs` и границы адаптации

**Основание:** повторная проверка `rust-core/src/transaction.rs` и точек вызова в `rust-core/src/main.rs` ветки `experiment/rust-quad-doh-integration`. Карта дополняет, а не дублирует §4.12 (порядок транзакции), §4.17 (failure matrix), §4.18 (host satellites/units), §4.22 (installation identity) и §4.26 (целевая versioned-release архитектура). Это инвентаризация текущего кода и план адаптации, не утверждение о реализованном standalone поведении.

#### 4.27.1. Функциональные подсистемы

| Подсистема | Текущие сущности/функции | Ответственность и наблюдаемое поведение | Целевое направление |
|---|---|---|---|
| Package/install identity | `plugin_root()`, `current_exe()`, `validate_data_directory()` | Корень package tree выводится из расположения исполняемого файла; data directory проверяется отдельно | Ввести единый проверенный installation context из installation registration. Не выводить `install_root` из физического executable path |
| Build metadata | `BuildManifest`, `SatelliteArtifact`, `validate_manifest()`, `packaged_file()` | Проверяются build/release identity, config generation, обязательный набор пяти plugin satellite entries, source/target, scope, mode, SHA-256 и schema registry | Сохранить build identity/integrity validation; plugin-specific satellite schema и destinations заменить после классификации consumers |
| Filesystem/security primitives | `read_json()`, `atomic_write()`, `write_json()`, `sha256_file()`, `valid_relative_path()`, `copy_regular_file_with_owner()`, `copy_tree_with_owner()`, directory sync helpers | Ограниченное чтение JSON, no-follow checks, regular-file/path validation, owner/mode enforcement, hashing, temporary publication, rename и fsync | Сохранить как базовые гарантии; проверить их применимость отдельно для release, persistent, recovery, runtime и host-owned roots |
| Config generations | `config_generation()`, `prepare_config_migration()`, `apply_config_migration()` | Определение поколения, generation backup и миграция config 1 → 1.1 с валидацией результата и атомарной заменой | Сохранить семантику generation migration; физически отделить config и generation backup от immutable releases и transaction metadata |
| Service lifecycle | systemctl runner/availability, unit/service inspection, `capture_services()`, `stop_update_services()`, `start_services()` | Фиксированные systemd paths/names; сохраняется исходная активность четырёх managed services, остановка/запуск и readiness учитывают прежнее состояние | Перевести на standalone-owned unit/resource contract. Сохранить правило: update не включает службы, которые до него не работали |
| Satellite deployment | `install_satellites_with_paths()` и manifest artifact helpers | Условная установка Telegram-scoped artifacts при наличии Telegram registration; always-scoped helper устанавливается независимо; проверяются source, target, owner/mode/hash | Для каждого артефакта определить release-owned или host-owned lifecycle; добавить explicit ownership/prune/uninstall semantics |
| Last-good snapshots | `snapshot_current_with_paths*`, host snapshot helpers, integrity manifest writers/validators, snapshot slot/rotation helpers | Копируются package tree (с исключениями) и выбранные host resources; целостность проверяется по inventory/hash/metadata; ротация имеет recovery от прерывания | Перейти к reference на immutable accepted release плюс snapshot только изменяемых host-owned resources; сохранить integrity и interrupted-rotation recovery; поддержать переход со старого snapshot формата |
| Durable state | `InstalledState`, `UpdateState`, `ServiceState`, state read/write helpers, retry/failure persistence | Сохраняются установленная build/config identity, предыдущая/целевая сборки, фазы транзакции и прежняя активность служб | Существующие strict v1 payloads не расширять. Новые installation/transaction/bootstrap данные — отдельная versioned schema |
| Update orchestration | `startup_gate()`, `startup_gate_with_runtime()` | Pending recovery/retry обрабатывается до обычной проверки нового package metadata; затем сравниваются installed identity/generation, готовится last-good, фиксируется intent, выполняются stop/install/migration/start | Разделить startup reconciliation и Update transaction; пути и фазы привязать к install/release/persistent/recovery roots |
| Readiness and commit | `verify_update_readiness()`, main/satellite readiness helpers, `commit_after_ready*` | Проверяются HTTP health endpoint и состояние ранее активных satellites; commit записывает installed/committed state, публикует host helpers и завершает last-good rotation | Сохранить readiness и durable commit ordering, но проверять release identity и полный standalone inventory. Не использовать одиночный helper как доказательство полного satellite build |
| Rollback/recovery | rollback state helpers, snapshot restore/directory swap helpers, `recover_rollback_with_paths()`, `recover_pending_rollback_with_paths()`, `reexec_after_rollback()` | Восстанавливаются package tree, host resources, config generation, installed state и прежняя активность служб; отдельный recovery entrypoint позволяет работать при проблеме с основным executable | Для versioned releases переключать `current` на проверенный previous release; recovery binary должен быть вне releases/current; host restore ограничить ownership ledger |
| Test harness | unit, injected-host-path, child-process crash/recovery и E2E tests внутри файла | Проверяются filesystem integrity, snapshot rotation, directory swap, state compatibility, migration, readiness, external recovery и startup update path | Сохранить применимые тесты и добавить отдельные standalone suites: immutable release/current switch, FreshInstall bootstrap, new state compatibility, ownership/GC и systemd lifecycle на Ubuntu baseline |

#### 4.27.2. Главные точки вызова в Core

Текущий daemon startup в `main.rs` вызывает транзакционный код в следующем порядке:

1. Recovery CLI path вызывает `recover_pending_rollback()` до обычного daemon lifecycle.
2. `run_daemon()` получает data directory из `LUCX_PLUGIN_DATA`, создаёт/валидирует его и инициализирует config source files.
3. Вызывает `startup_gate()` до запуска DNS/HTTP/background workers.
4. При результате RolledBack выполняет `reexec_after_rollback()`.
5. Если update pending, запускает health HTTP endpoint, вызывает `verify_update_readiness()`, затем `commit_after_ready()`.
6. Та же readiness/commit связка присутствует в setup-mode ветке, где DNS listeners ещё не активны.

Следствие: нельзя автономизировать только `transaction.rs`. Startup path в `main.rs`, CLI recovery entrypoint и конфигурация daemon должны перейти на общий installation context. В частности, обязательный `LUCX_PLUGIN_DATA` и LucX event socket listener — самостоятельные старые runtime dependencies, которые не исчезнут от одной замены путей в transaction engine.

#### 4.27.3. Семантика, которую необходимо сохранить

- Проверять pending rollback/recovery до валидации candidate metadata, чтобы повреждённый новый release не блокировал восстановление.
- До первого внешнего update side effect долговечно записывать transaction intent.
- Сохранять предыдущую активность служб и запускать после update/rollback только те службы, которые были активны до операции.
- Делать generation backup до изменения config; не смешивать его с last-good или package archive.
- Проверять целостность всего recovery input до destructive restore.
- Использовать атомарную публикацию, проверку владельцев/режимов и fsync на критических durable boundaries.
- Сохранять retryable/terminal distinction и ограниченную readiness retry policy, если после отдельной проверки standalone она остаётся подходящей.
- Делать recovery идемпотентным и пригодным для повторного запуска после process crash.
- Не выполнять GC как часть обычного Stop/Start; не удалять release, используемый active process или незавершённой транзакцией.

#### 4.27.4. Plugin-specific assumptions, которые не являются standalone requirements

- `plugin_root = current_exe()/bin/..` и вывод установки из физического пути daemon.
- Один `data_dir` как источник installation context и место для разнородных state/config artifacts.
- Plugin overlay/adoption semantics и предположение, что package tree уже размещён до startup gate.
- Пять обязательных satellite entries с plugin-specific source/target и scope.
- `/usr/local/libexec/doh-health-monitor`, `/etc/systemd/system`, legacy registration paths и текущие plugin unit names.
- Snapshot всего plugin tree и host libexec как универсальная модель last-good.
- `satellites_build_id` как будто это идентификатор полного внешнего inventory: текущая commit-time проверка существования одного helper file не доказывает полноту/целостность набора.
- Любые panel/LucX lifecycle hooks. Они не должны превращаться в optional standalone mode.

#### 4.27.5. Уже зафиксировано ранее; повторно не дублировать

| Найденное | Существующая фиксация |
|---|---|
| Порядок startup gate, adoption, update phases, readiness, commit и rollback | §4.12 |
| Forward/recovery crash boundaries и недостающие crash-injection cases | §4.17 |
| Пять satellites, scope gating, семь unit names, четыре managed services, host ownership/prune вопросы | §4.18 |
| Разделение installation identity и executable path | §4.22 |
| Versioned releases, atomic current, FreshInstall, новая state schema, last-good reference, recovery вне releases | §4.26 |
| Root manifest vs build-manifest, plugin ZIP vs standalone artifact | §4.1/§4.26 и рабочий индекс |

Эта карта дополняет существующие разделы и не переопределяет их. Если между историческим inventory и целевым решением есть расхождение, исторический код описывается как факт, а standalone contract задаётся более поздними подтверждёнными решениями пользователя и §4.26.

#### 4.27.6. Завершённые карты и оставшиеся design decisions

Пять карт, обозначенных при первоначальной трассировке, завершены и зафиксированы в следующих разделах:
1. Satellite consumer/ownership map — §4.28.
2. Path and filesystem operation map — §4.29; исходный file inventory уже был в §§4.19/4.24.
3. State readers/writers/transition/compatibility map — §4.30.
4. Systemd and privilege map — §4.31.
5. Builder/workflow/release artifact map — §4.32.

Завершение карт означает, что текущие consumers и известные границы адаптации инвентаризированы. Оно **не** означает, что все целевые решения приняты или реализация готова. Открытыми остаются физические пути и filesystem acceptance, standalone state schema, точное распределение release-owned/host-owned ресурсов, окончательный unit set, optional Bot/backup policy, installer/release format и полный standalone test matrix.

**Статус:** функциональная карта transaction engine зафиксирована как анализ текущей реализации. Никакие Rust source files, scripts или workflows этим разделом не изменяются.


### 4.28. Карта пяти текущих satellite artifacts: consumers, ownership и standalone disposition

**Основание:** `scripts/build-rust-core-release.sh`, `rust-core/src/transaction.rs`, `scripts/plugin-management.sh`, `scripts/plugin-backup.sh`, `scripts/telegram-bot-cleanup.sh`, `rust-core/src/bin/management-broker.rs`, `telegram-bot/src/main.rs` и unit generation в management script. Это карта текущих consumers и предварительная классификация. Целевое размещение ниже — проектное предложение для дальнейшего согласования, а не утверждение, что уже принято окончательное решение о каждой физической директории.

#### 4.28.1. Пять записей build-manifest

| Artifact | Builder source → current target | Прямые consumers / lifecycle | Наблюдаемая роль и риски |
|---|---|---|---|
| `telegram-bot` | `bin/doh-health-monitor-telegram-bot` → `/usr/local/libexec/doh-health-monitor/doh-health-monitor-telegram-bot`; scope `telegram` | Telegram Bot systemd unit; `plugin-management.sh` stages it; `transaction.rs` installs it only with Telegram registration; cleanup watcher removes it | Отдельный unprivileged process. Читает Telegram token/allowlist из config file, использует management Broker Unix socket, хранит Telegram update offset в отдельном StateDirectory. Это продуктовая опциональная функция, не panel adapter |
| `management-broker` | `bin/doh-health-monitor-management-broker` → `/usr/local/libexec/doh-health-monitor/doh-health-monitor-management-broker`; scope `telegram` | Broker systemd unit; Bot connects to socket; `plugin-management.sh` stages it; `transaction.rs` conditional install/readiness; cleanup watcher removes it | Root process с ограниченным capability set; проверяет Unix peer UID, allowlist commands, deadlines/output bounds/process groups. Lifecycle commands сейчас делегирует shell script CLI, который обращается к LucX API; settings commands запускают Core CLI с `LUCX_PLUGIN_DATA` и drop privileges. Нужно сохранить broker security boundary, но заменить panel lifecycle consumer на product-native service operations |
| `plugin-management` | `scripts/plugin-management.sh` → `/usr/local/libexec/doh-health-monitor/plugin-management.sh`; scope `telegram` | Broker запускает CLI аргументы; Telegram activation stages script; transaction commit копирует script в host libexec; legacy panel-autostart unit также вызывает его | Это смешанный administrative script: menu, Web UI tunnel, diagnostics, Smart Hosts, Telegram activation, package backup timer, transaction bootstrap helper и LucX API lifecycle/autostart. Panel-related parts должны быть удалены полностью; продуктовые admin operations и Broker interface нужно разнести/адаптировать. Нельзя считать весь script чистым Telegram component только из-за scope |
| `telegram-cleanup` | `scripts/telegram-bot-cleanup.sh` → `/usr/local/libexec/doh-health-monitor/telegram-bot-cleanup.sh`; scope `telegram` | Cleanup oneshot/timer; registration file; systemd unit and libexec backups; removes Bot/Broker units, host binaries, users/groups and registration after repeated missing-plugin-root checks | Это legacy plugin-directory disappearance watcher, который интерпретирует отсутствие plugin root как вероятный uninstall. Для standalone это неверная модель: исчезновение install root не является authorization. Его cleanup ownership work must move to explicit uninstall journal/protocol; watcher itself should not be carried over as-is |
| `plugin-backup` | `scripts/plugin-backup.sh` → `/usr/local/libexec/doh-health-monitor/plugin-backup.sh`; scope `always` | Daily backup service/timer; script reads `build-manifest.json`; writes `backup/dhm.gen-<generation>.tar.gz` | Это внутренний verified package archive, не пользовательский полный backup. Исключает `data/`, `backup/`, `plugin.log`; валидирует tar, публикует атомарно и оставляет один последний архив. Сохранять отдельное назначение, не смешивать с last-good или config-generation backup |

#### 4.28.2. Shared consumers и взаимодействия

- Builder создаёт три executables (Core, Bot, Broker), четыре scripts (management, DNS check, Telegram cleanup, package backup) и пять manifest entries. DNS check script упакован в release scripts, но не является одной из пяти satellite entries.
- `transaction.rs::validate_manifest()` требует ровно эти пять записей и их точные source/target/scope/mode/hash; `install_satellites_with_paths()` пропускает Telegram-scoped entries без root-owned Telegram registration, а always-scoped package backup helper устанавливает независимо.
- Telegram activation в `plugin-management.sh` проверяет наличие Bot/Broker/cleanup/management artifacts, выполняет dependency preflight, определяет владельца plugin binary, создаёт/проверяет отдельные bot/management accounts, записывает Bot token и allowlist, stages Bot/Broker/management/cleanup в host libexec, генерирует units и записывает registration.
- Bot unit запускается от отдельного системного пользователя; его token config bind-mounted read-only в runtime directory. Update offset хранится в `/var/lib/doh-health-monitor-telegram-bot/update-offset`. Bot не должен получать root privileges.
- Broker unit запускается от root с ограниченным capability set и socket group. Broker socket находится в `/run/doh-health-monitor/management.sock`; Bot допущен через peer UID + socket group. Broker запускает фиксированный management script для lifecycle commands и Core binary для settings commands.
- Telegram registration сейчас содержит plugin root/data paths, ownership flags для созданных accounts и unit names. Cleanup watcher использует эти flags, чтобы удалять только созданные им user/group resources, но сам trigger основан на периодическом отсутствии plugin root.
- Daily package backup timer создаётся при обычном запуске management script; service запускает host-копию `plugin-backup.sh` с package root argument. Это не last-good и не generation backup.
- В transaction code recovery executable не входит в эти пять entries: он отдельно публикуется из Core binary в host libexec. Management script также отдельно копируется при commit для legacy host-level consumers. Эти специальные host copies не должны незаметно теряться при переработке manifest inventory.

#### 4.28.3. Предварительная standalone-классификация

| Artifact / resource | Предварительная роль в standalone v1 | Что требуется до фиксации окончательного placement |
|---|---|---|
| Core daemon binary | Immutable release-owned | Стабильный systemd ExecStart через `current`; main daemon root — уже подтверждено |
| Telegram Bot binary | Optional immutable release-owned | Сохранить unprivileged service, secret isolation, offset state и optional registration; service unit host-owned |
| Management Broker binary | Optional immutable release-owned | Сохранить peer credential/capability boundary; переписать lifecycle adapter без LucX API; unit/socket host/runtime-owned |
| Admin/management script | Не считать автоматически host-owned satellite | Разделить standalone installer/update/remove interface и runtime admin/Broker operations; удалить panel API/autostart полностью |
| Telegram cleanup watcher | Не переносить как watcher | Его безопасные ownership-aware cleanup операции переработать в явный uninstall transaction; отсутствие каталога не trigger |
| Daily package backup helper | Сохранить внутренний archive mechanism, вероятно release-owned | Перепривязать source/manifest/config generation и timer ExecStart к immutable release contract; отдельно определить, нужно ли оставлять daily timer в v1 |
| DNS integration checker | Release/admin diagnostic helper, не satellite | Сохранить read-only диагностику, проверить отсутствие panel/Xray mutation |
| Telegram registration | Persistent installation-owned record, не release artifact | Перевести с plugin_root/plugin_data_dir на installation identity и durable ownership ledger; strict owner/mode/schema |
| Bot token/allowlist | Protected persistent secret/config | Вынести из replaceable release tree; сохранить root-owned restricted permissions и read-only Bot access |
| systemd units | Host-owned resources | Installation-owned registration, exact unit identity, safe update/rollback snapshot и explicit uninstall |
| Recovery executable | Отдельный installation-owned recovery artifact вне releases/current | Стабильный bootstrap/update lifecycle и проверка identity/integrity; не считать одним из пяти satellites |

Эта классификация сохраняет product capability, но удаляет конкретную зависимость от Plugin Manager. Она не разрешает пока конкретные физические пути и не утверждает, что все optional components обязательно должны включаться в минимальную поставку.

#### 4.28.4. Обязательные решения и проверки

1. Установить, какие функции management script остаются в standalone admin interface, а какие команды заменяются native installer/service lifecycle.
2. Перевести Broker `plugin.status/start/stop/restart` с LucX API на standalone service manager, не ослабляя peer UID, allowlist, process group, timeout и output bounds.
3. Определить lifecycle optional Telegram Bot: activation, credential rotation, enable/disable, update, uninstall, account ownership и сохранение offset.
4. Заменить disappearance watcher явным uninstall journal; проверять, что ни одна незарегистрированная/чужая учётная запись или unit не удаляется.
5. Сохранить различие package archive, last-good release reference и config-generation backup; определить, остаётся ли daily package archive/timer обязательным standalone v1.
6. Составить полную ownership inventory host files/units, включая recovery executable, management script copy и cleanup unit backups.
7. Добавить tests на Bot/Broker service privilege boundaries, registration mismatch, partial activation compensation, explicit uninstall retries, and update while Bot/Broker are active/inactive.

**Статус:** текущие consumers пяти manifest entries и основные side effects прослежены. Предварительная release-vs-host классификация записана для последующего уточнения вместе с path, state и systemd maps. Никакие source files, scripts или workflows этим разделом не изменяются.

### 4.29. Path resolver и filesystem operation map: текущие consumers и целевые границы

**Основание:** §§4.19 и 4.24 уже содержат пофайловую инвентаризацию persistent/runtime data. Этот раздел не повторяет полный список файлов, а связывает ключевые path consumers и filesystem operations с целевыми root classes. Проверены transaction.rs, main.rs, config_sources.rs, http_server.rs, Broker, Bot и текущие management/backup/cleanup scripts.

#### 4.29.1. Текущие источники путей

| Path source | Текущее использование | Проблема для standalone |
|---|---|---|
| current_exe()/bin/.. | transaction.rs::plugin_root(); recovery/re-exec использует текущий executable | При versioned release физический executable может находиться внутри releases/<build-id>; это не стабильный install root |
| LUCX_PLUGIN_DATA | Main daemon, CLI, Web UI child process, Broker settings CLI, recovery entrypoint, generated units | Mandatory panel-era data path contract; заменить единым validated installation context, а не переименовать env variable в нескольких местах независимо |
| data_dir.join(...) | config/source files, installed/update state, generation backup, daemon lock/PID, status token, Web UI locks and config backup | Один root смешивает config, durable transaction state, runtime coordination, secrets и derived product data; разделение требует file-by-file consumer migration |
| Transaction constants | LAST_GOOD_ROOT=/var/lib/doh-health-monitor/last-good, HOST_LIBEXEC=/usr/local/libexec/doh-health-monitor, Telegram registration, UNIT_DIR=/etc/systemd/system | Глобальные paths не принадлежат конкретной registration-resolved installation context; multiple installs/ownership boundaries не описаны |
| Shell constants | /usr/local/libexec, /var/lib, /etc/systemd/system, /run, /run/lock, /usr/local/bin/dhm, legacy x-ui paths | Скрипт имеет собственный resolver и legacy panel discovery. В standalone все paths должны исходить из одной installation record или явного platform contract |
| systemd-generated environment/arguments | Bot/Broker units передают data, script, binary, UID/GID, socket paths; backup service передаёт package root | Service definitions могут пережить release switch; arguments и ExecStart должны ссылаться на stable install/current or explicit persistent/runtime roots, not stale release paths |
| Bot environment | DOH_TELEGRAM_BOT_CONFIG, DOH_TELEGRAM_BOT_STATE_FILE, DOH_MANAGEMENT_SOCKET | Разделить protected secret/config, persistent offset и ephemeral IPC; не хранить secret внутри immutable release |
| Broker CLI arguments | --socket, --plugin-management, --plugin-binary, --plugin-data, identity UID/GID and socket GID | Нужен product-native configuration/identity contract и обновление Broker вместе с unit; absolute path validation remains |

#### 4.29.2. Целевые root classes и operation ownership

| Target root class | Какие текущие операции/объекты относятся сюда | Инварианты |
|---|---|---|
| Stable installation root | installation registration, release inventory, releases/, current, stable service identity | Не выводится из executable path; canonical, root-owned; не удаляется обычным update; служит основой containment checks |
| Immutable release root | Core/Bot/Broker binaries, release-owned scripts, config schema/build metadata, read-only defaults | Candidate staged and verified before publication; published release immutable; no persistent secrets/config/state written into it |
| Persistent config/data root | config.json, DNS source files, user settings, SRC/SmartDNS generations, optional user secrets after dedicated policy | Binary update never overwrites user data; migrations are explicit and generation-aware; permissions by data class |
| Durable transaction/state root | installation registration, new transaction/bootstrap journal, installed/update state compatibility, last-good references, generation backup references | Atomic writes, fsync, strict schemas, durable ownership; accessible to recovery before main release starts |
| Recovery root | standalone recovery executable and only recovery-critical metadata/resources | Outside releases/current; independently validated; usable if current is absent, malformed or points to a bad candidate |
| Runtime root | daemon lock/PID, Broker socket, Bot runtime bind, transient process data | Ephemeral, per-installation, service-manager/runtime lifecycle; not part of release or persistent config backup |
| Host-owned resources | systemd unit files, created accounts/groups, explicit host integration files, ownership ledger | Never overwrite/delete without verified installation ownership; changes journaled and reversible |
| Package archive storage | daily dhm.gen-<generation>.tar.gz if retained | Separate from last-good and generation backup; excludes runtime data, secrets and logs as defined by archive contract |

The table defines semantic ownership, not final filesystem path names. Exact physical roots remain open under S0-11.

#### 4.29.3. Critical filesystem operations and durability differences

| Operation family | Current implementation | Required standalone treatment |
|---|---|---|
| Transaction state/manifest write | transaction.rs::atomic_write(): same-directory temporary file, create_new, O_NOFOLLOW, write + file fsync, rename, parent-directory fsync; parent must be real and owned by effective caller | Preserve for durable transaction records; explicitly validate owner/mode and root class |
| Config source replacement | config_sources::atomic_write_limited() and atomic_replace_regular_file(): temporary sibling, file sync, rename, parent-directory sync; reject symlink/non-regular target and symlink parent | Preserve for mutable config/source publication; test mode/owner retention and concurrent writers |
| Initial default creation | config_sources::atomic_create(): temp file with create_new, file sync, hard-link temp to destination to avoid overwriting existing file, then remove temp; unlike replacement helpers, no explicit parent-directory fsync is present | Audit durability contract. Do not assume every helper named atomic has identical power-loss guarantees; decide whether parent fsync is required for FreshInstall defaults |
| JSON state publication | write_json() delegates to transaction atomic writer with mode 0600 | New state schema must preserve strict decoding, bounded sizes and durable parent sync |
| Snapshot publication | staged directory copy, integrity manifest, rename/slot rotation and parent sync/recovery helpers | For release architecture use immutable release publication and atomic current symlink replacement; keep last-good host snapshot limited to changed host resources |
| File copy/install | Safe source resolution, regular-file checks, copy to temporary/target, mode/owner setting, checksum; host satellite installation is atomic per file | Standalone artifact installation must verify full inventory before publication and maintain durable ownership of each host resource |
| Tree restore | Existing staged plugin restore mutates/replaces entries in package root while preserving data/backup/log | Replace with current-pointer switch; do not copy previous release over target release |
| Lock/PID | Daemon flock file and PID marker are in data root; config lock is separate flock file; cleanup/panel API have independent locks | Locks must be keyed to installation identity and stored in appropriate runtime roots; preserve descriptor lifetime and PID compare-before-delete |
| Unix socket | Broker binds /run/doh-health-monitor/management.sock, validates/removes only stale root-owned socket, sets mode 0660 and management group | Per-install runtime path; verify socket type, owner, group, mode and peer credentials; no socket in persistent/release roots |
| Secret publication | Bot config written by shell through temp file/rename with root:bot-group 0640; mounted read-only into Bot runtime dir | Protected persistent secret root, explicit owner/mode, atomic replacement and read-only Bot access; never package/release archive |
| Archive publication | package-backup helper writes temp archive, verifies tar, chmod/chown, renames final, then deletes older generations | Preserve verified publish-before-prune order; keep exclusions and distinction from user backup/last-good |
| Cleanup/removal | Current cleanup watcher removes units, host files, run directories, users/groups after repeated package-root absence | Replace trigger with explicit uninstall intent and ownership journal; cleanup only resources recorded as owned, retryable and idempotent |

#### 4.29.4. Path safety and containment requirements

- Resolve installation registration once into a validated immutable in-memory context; all subsystems receive that context rather than independently infer roots.
- Canonicalize stable roots during install/bootstrap and validate expected parent/child relationships without resolving an intentionally switchable current into installation identity.
- For current, validate that the symlink target is a permitted relative release path and resolves to a direct child under this installation's releases; reject absolute targets, traversal, unexpected nested links and external destinations.
- Do not use canonicalize(current) as the stored installation root; canonicalization is for containment/verification, not identity derivation.
- Keep staging and final release on the same filesystem if publication relies on rename atomicity. Cross-filesystem rename must fail closed; do not silently fall back to copy-and-delete for current switch.
- Every temporary file used for atomic replacement should be created in the destination directory/filesystem, with collision-resistant create_new and cleanup that cannot delete another operation's temp.
- Directory and file fsync requirements must be specified per durable boundary and validated on Ubuntu 24.04.5 target filesystem. File fsync alone does not establish durable directory-entry publication.
- Reject symlink and special-file substitution for registration, state, manifests, config, release artifacts and recovery inputs. Where mutable directories intentionally contain symlinks, explicitly scope that exception rather than weakening a generic resolver.
- Runtime sockets, locks and PID markers must not be included in release snapshots or persistent data backups. A stale PID file alone is not proof of a running process; lock ownership and process identity are separate checks.
- No path-disappearance watcher may infer an authorized uninstall from a missing install directory.

#### 4.29.5. Gaps and implementation prerequisites

1. Build one path resolver/installation context and make Main, transaction, Broker, Bot launcher, CLI and scripts consume it.
2. Decide exact install/config/state/recovery/runtime roots and mount constraints for Ubuntu 24.04.5; verify executable paths are on executable mounts and staging/current are same-filesystem.
3. Audit atomic_create() parent-directory durability and all remaining direct fs::write, shell cp/install/mv/rm, tar publication and systemd file writes against the durability/ownership requirements.
4. Identify every operation that assumes one data root or derives root by parent(), current_exe(), environment variables or hard-coded absolute paths.
5. Define safe multi-install behavior or explicitly enforce one installation per host; fixed global unit names and socket names currently imply one installation.
6. Add tests for symlink replacement races, path traversal, cross-device staging, missing parent, directory fsync failure, crash after file rename, crash after current symlink rename and lock/PID cleanup races.

**Статус:** path inventory from §§4.19/4.24 is now connected to filesystem-operation semantics and target root classes. Exact physical layout and Ubuntu filesystem acceptance remain open. No source code or scripts changed.
### 4.30. State readers/writers, transition semantics и compatibility map

**Основание:** §§4.12, 4.17, 4.19, 4.24 и 4.26 уже фиксируют update order, crash matrix, persistent data и целевую versioned-release schema. Этот раздел сводит конкретные state artifacts, их readers/writers и переходы; он не заменяет эти нормативные разделы.

#### 4.30.1. Реестр state и metadata artifacts

| Artifact | Текущие writers | Текущие readers/consumers | Семантика и standalone disposition |
|---|---|---|---|
| build-manifest.json | build-rust-core-release.sh генерирует в staged package | transaction.rs validate_manifest; plugin-backup.sh читает config_generation; tests/restore используют snapshot copy | Build/release identity + config generation + five plugin satellite deployment entries. Сохранить build identity/integrity role; адаптировать schema после consumer map; не удалять без замены consumers |
| config-schema.json | release builder copies product schema | transaction.rs validates schema_version/current_generation against build manifest; config validation is separate | Product config contract, release-owned read-only metadata; сохранить generation consistency check |
| installed-state.json | transaction.rs write_installed_state; plugin-management.sh creates initial baseline JSON during adoption/bootstrap helper | transaction.rs read_installed_state; startup gate compares build/release/config generation and satellites identity | Frozen strict v1 payload: installed_build_id, release_id, config_generation, satellites_build_id. Не расширять; shell writer и Rust reader должны оставаться согласованными до миграции |
| update-state.json | transaction.rs write_update_state and retry/failure helpers | startup_gate, external recovery, rollback, readiness/commit; plugin-management.sh reads status/phase to gate panel start/recovery | Frozen strict v1 payload: status/phase, previous/target build/release/config identity, previous satellites identity, saved service state, config_backup, rollback_attempted. Новая standalone transaction schema — отдельный файл/format version |
| last-good snapshot + integrity.json | transaction snapshot/rotation code; shell pre-update baseline helper has a separate legacy snapshot writer | startup gate validates snapshot/build ID; rollback validates entire tree before restore; interrupted rotation reconciled | Current snapshot contains package tree + host libexec + units. Target is accepted immutable release reference + snapshots of changed host-owned resources; preserve old-format recovery during migration |
| config.json.gen-1.bak | transaction prepare_config_migration before 1 → 1.1 migration | rollback reads only if update state references exact allowed filename | Transactional generation source copy; keep until transaction/compatibility policy permits; not a user backup |
| config.json.bak | http_server config/feature/Web UI writers before atomic config replacement | config recovery/admin paths and tests | Separate local config recovery copy; not generation backup or last-good |
| telegram-bot-registration.json | plugin-management.sh after accounts/config/host files/units have already been created; cleanup watcher rewrites missing_checks and removes registration last | transaction.rs uses existence + root ownership as Telegram scope gate; plugin-management validates schema/root and reads created account flags; cleanup watcher reads ownership flags and root | Current schema records plugin_root/data_dir, created user/group flags, unit names and missing_checks. No durable activation phases/per-file ledger; new standalone registration must key off installation_id and have intent/checkpoints before side effects |
| telegram-bot.env | plugin-management.sh credential prompt/configure writes token + allowed user IDs through temp/rename | Bot reads via DOH_TELEGRAM_BOT_CONFIG after systemd read-only bind mount | Protected secret/config, currently in package root. Move outside immutable release; preserve root:bot-group 0640-equivalent access and Bot read-only boundary |
| Telegram update offset | Bot persist_offset() writes offset before handling command side effects | Bot load_persisted_offset() skips previously acknowledged updates | Persistent Bot state; private regular file, temp+fsync+rename+parent fsync. At-most-once behavior is intentional to avoid replaying destructive commands after acknowledgement failure |
| status-api.token | Core http_server::write_status_token creates fresh random token at daemon startup | status/Web UI client authorization; Broker settings status CLI can query runtime status | Runtime bearer credential, not stable product secret or release metadata. Keep protected and rotate/recreate under current semantics |
| daily package archive | plugin-backup.sh writes dhm.gen-<config_generation>.tar.gz | Operator/support/update tooling; helper validates archive before publication and keeps one | Internal package archive excludes data/, backup/, plugin.log. Preserve distinction from last-good and generation backup |

#### 4.30.2. Current update state machine

| Durable status | Phase / transition | Writer and meaning | Startup/recovery behavior |
|---|---|---|---|
| update_pending | prepared | startup_gate_with_runtime writes previous/target identities and pre-update ServiceState before service side effects | Pending transaction is recovered/rolled back if interrupted |
| update_pending | satellites_stopped | Written after stop_update_services succeeds | Recovery restores previous package/host/config/service state |
| update_pending | satellites_installed | Written after conditional manifest artifact installation | Recovery restores previous host artifacts and package snapshot |
| update_pending | config_backup_created | Written after prepare_config_migration; config_backup may reference config.json.gen-1.bak | Recovery restores generation backup when present and referenced |
| migration_applied | migration_applied | Written after apply_config_migration succeeds | Still pending until startup/readiness and commit complete |
| starting | readiness_pending | Written after previously active services are started | First transient readiness failure remains pending for one process restart retry |
| starting | readiness_retry | startup_gate durably claims the single retry before next readiness attempt | A further transient or terminal failure moves to rollback_pending |
| rollback_pending | readiness_failed or rollback_started | Persisted on terminal/second readiness failure or before destructive rollback | External recovery may resume; full snapshot validation precedes service stop/restore |
| rollback_failed | rollback_failed/manual recovery required | Persisted for terminal rollback failure | Automatic start/retry is blocked pending manual recovery |
| committed | committed | installed-state is written first, then update-state committed; last-good rotation follows | Startup reconciliation may complete snapshot rotation if commit record exists but rotation was interrupted |
| rolled_back | rollback_complete | Written after previous package/host/config/installed state and service activity are restored | No further external rollback required |

Important ordering: `commit_after_ready_with_paths()` writes installed-state first, then update-state committed, then rotates last-good. The previous last-good must remain available until durable commit is recorded; postcommit snapshot completion must be recoverable. `recover_pending_rollback_with_paths()` does not consume the one readiness retry when status is starting/readiness_pending.

#### 4.30.3. Readers/writers and compatibility constraints

- InstalledState and UpdateState use strict deserialization with deny_unknown_fields. Older recovery binaries cannot safely read an expanded legacy object; keep these payloads frozen and introduce a separate versioned transaction/bootstrap record.
- The shell adoption helper writes installed-state.json using jq and the same four legacy keys; changes to the legacy schema affect both Rust and shell writers/readers.
- The transaction's config_backup field currently accepts only the literal config.json.gen-1.bak. A new migration scheme must not treat arbitrary state-provided paths as trusted filesystem paths.
- satellites_build_id is not a reliable complete inventory identity: commit currently sets it based on whether host_libexec/plugin-backup.sh exists. Do not reuse it for standalone release identity.
- Telegram registration is not an installation registration. It is an optional component ownership record, currently written after multiple host side effects and used as a scope gate. Keep these concepts separate.
- Bot offset has at-most-once semantics: it is persisted before command handling. Changing to at-least-once would risk replaying stop/restart/settings actions and requires a deliberate protocol redesign.
- Daily package archive, last-good, config-generation backup and config.json.bak are four distinct artifacts with different readers, exclusions, retention and rollback roles.
- status-api.token is regenerated at daemon startup and is not equivalent to Telegram Bot token; do not merge their secret lifecycle.

#### 4.30.4. Standalone state design prerequisites

1. Define separate versioned installation registration, transaction journal, bootstrap journal and optional-component ownership record; each needs strict schema/version and atomic writer contract.
2. Define state transition invariants for FreshInstall, Update, Rollback, Recovery and Uninstall; state must be sufficient to reconcile filesystem, current pointer, systemd state and host ownership after any crash boundary.
3. Specify old/new recovery compatibility: which binary reads which state formats, when new-format state may be published, and how rollback remains possible if the new daemon cannot start.
4. Define retention/deletion conditions for generation backups, last-good references, Bot offset, Telegram secret and package archive independently.
5. Add child-process crash injection after each durable state write and immediately before/after each corresponding side effect; test repeated recovery for idempotence.
6. Preserve at-most-once Bot command semantics unless user explicitly chooses a different delivery guarantee.

**Статус:** current state artifacts, writers/readers and update transitions are mapped. New standalone schema, migration order and recovery binary compatibility remain design work. No source code or scripts changed.
### 4.31. Systemd units, service lifecycle и privilege map

**Основание:** текущие unit generation paths в scripts/plugin-management.sh, systemd consumers в transaction.rs, Telegram cleanup script, Broker/Bot source и repository tree. Ubuntu 24.04.5 LTS + systemd — подтверждённый baseline первой standalone версии. Ни один unit file/template не хранится в текущем repository tree; часть unit contents генерируется shell script при Telegram activation или daily backup setup. Это inventory текущего plugin deployment, не standalone unit specification.

#### 4.31.1. Unit inventory и фактическое управление

| Unit / family | Current origin and purpose | Transaction treatment | Standalone disposition |
|---|---|---|---|
| doh-health-monitor.service | Main daemon service identity is referenced/detected by management script; current plugin manager owns its lifecycle. No standalone main daemon unit template is checked into repository | Not in transaction.rs UNITS/MANAGED_SERVICES satellite lists | Standalone installer must explicitly create and own main daemon unit; user confirmed daemon runs as root in v1 |
| doh-health-monitor-healthcheck.service / .timer | Legacy constants and helper path exist in management script; no current checked-in unit template or builder artifact for this unit family was found | Not part of seven transaction snapshot unit names or four managed active-state services | Determine whether healthcheck timer is still required; do not carry constants/old service names without an actual standalone consumer |
| doh-health-monitor-telegram-bot.service | Generated by telegram_bot_write_unit_files during explicit Bot activation | Included in UNITS snapshot; active state and NRestarts captured in ServiceState | Optional product-owned unit; service file host-owned, ExecStart should use stable install/current path; Bot remains unprivileged |
| doh-health-monitor-management-broker.service | Generated during Bot activation; root Broker provides Unix socket and fixed command interface | Included in UNITS snapshot; active state and NRestarts captured | Optional product-owned unit; preserve root + restricted capabilities and peer credential checks; replace LucX lifecycle command adapter |
| doh-health-monitor-telegram-bot-cleanup.service / .timer | Generated during Bot activation; timer periodically checks plugin-root disappearance and service performs cleanup | Both names in UNITS; only timer in MANAGED_SERVICES; oneshot completion is checked before update proceeds | Do not carry watcher trigger. Rework safe cleanup into explicit uninstall transaction; likely no periodic watcher unit |
| doh-health-monitor-panel-autostart.service | Generated by legacy panel API autostart; starts product through LucX-UI after x-ui.service | Included in UNITS snapshot only; not in MANAGED_SERVICES | Must be absent from standalone; no optional panel adapter or panel startup dependency |
| doh-health-monitor-backup.service / .timer | Generated by install_daily_backup_timer; root oneshot creates verified daily package archive at 03:00 | Both names in UNITS; only timer in MANAGED_SERVICES; oneshot completion is checked before update | Keep only if daily package archive remains part of standalone v1; if retained, ExecStart must use stable release path and separate archive storage |

Current transaction constants contain seven UNITS names, but MANAGED_SERVICES captures only four active states: Bot, Broker, cleanup timer and backup timer. Cleanup/backup oneshot service files are checked for running/quiescent state, not captured as active services. Main daemon is outside this satellite list.

#### 4.31.2. Current privilege and sandbox matrix

| Process / operation | User/group and capabilities | Filesystem/network access and hardening | Standalone requirement |
|---|---|---|---|
| Main Rust Core daemon | Runs under current plugin manager's service identity; user decision fixes root for standalone v1 | Owns DNS/HTTP listeners, config/data, process lock and transaction state; current systemd unit definition is external to repository | Root daemon is confirmed for v1. Keep all other components least-privileged; root must not imply shared write access to Bot secrets or state |
| Telegram Bot | Dedicated system user doh-health-monitor-bot; primary group bot; supplementary management group; no home, nologin | RuntimeDirectory and StateDirectory mode 0700; token config read-only bind mount; NoNewPrivileges, PrivateTmp/Devices, ProtectSystem=strict, ProtectHome, no capabilities, AF_UNIX/INET/INET6 only | Preserve unprivileged identity, read-only secret access, persistent offset and restricted IPC/network access |
| Management Broker | User root, group management; CapabilityBoundingSet currently CAP_DAC_OVERRIDE, CAP_CHOWN, CAP_SETGID, CAP_SETUID | RuntimeDirectory mode 0750; socket root:management 0660; ReadWritePaths data/runtime/lock; NoNewPrivileges, PrivateTmp, ProtectSystem=strict, ProtectHome and address-family restrictions | Preserve root-mediated narrow operations and capability minimum; review whether every listed capability remains necessary after native lifecycle rewrite |
| Telegram cleanup oneshot | root:root | NoNewPrivileges, PrivateTmp, ProtectSystem=full, ReadWritePaths includes registration, systemd unit dir, host libexec, /run and /run/lock | No watcher; explicit uninstall worker should receive only the paths it must mutate and validate ownership journal before every removal |
| Daily package backup oneshot | root:root, UMask 0077 | NoNewPrivileges, PrivateTmp, ProtectSystem=strict, ProtectHome, package tree read-only, archive directory read-write | If retained, read-only release input and separately owned archive output; never include persistent user data or secrets |
| Admin/installer shell | require_root for management operations; invoked interactively by root/sudo | May install system packages, create users/groups, write unit files, update registration, publish helpers and call systemctl | Separate installer/update/remove privileged phases; durable intent and ownership checkpoints before first host side effect |
| Recovery executable | Root-owned host copy; external rollback command invoked by root shell/manager | Access to last-good, package tree, host libexec, units, config backup and systemctl | Standalone recovery must be independently runnable outside releases/current and validate installation identity before mutations |

#### 4.31.3. Service lifecycle and ordering

- Current Telegram activation creates accounts, writes token config, stages four host files, writes four systemd units plus cleanup unit backups, then writes registration, runs daemon-reload, enables cleanup timer/Broker/Bot, starts cleanup timer and restarts Broker then Bot. There is no durable per-unit activation journal; partial failures can leave mixed enabled/active states.
- Bot unit Wants/After Broker and network-online; Broker has network-online ordering; Bot/Broker Restart=on-failure with separate restart delays and TimeoutStopSec=15s.
- Cleanup timer runs after boot and periodically every five minutes; the cleanup service checks six consecutive missing plugin-root observations before deleting Bot/Broker units, host files, created accounts/groups and registration. This entire trigger is incompatible with explicit standalone uninstall ownership.
- Backup timer runs daily at 03:00 with Persistent=true; its oneshot must complete before transaction stop/update continues. Update captures whether the timer was active and only restarts it if previously active.
- Transaction stop ordering stops cleanup timer and backup timer, waits for corresponding oneshot services to become inactive, then stops previously active Bot and Broker. Start restores only previously active Bot/Broker/timers and readiness checks their status, restart counters, oneshot quiescence and Broker socket.
- Unit files are written root:root mode 0644 under /etc/systemd/system and systemctl daemon-reload follows publication. Standalone must journal unit file replacement and daemon-reload boundary as host-owned transaction steps.
- systemctl lookup is hardcoded to /usr/bin/systemctl and /bin/systemctl; systemd availability additionally checks /run/systemd/system. The platform baseline makes this reasonable to test, but paths and behavior remain platform adapter inputs rather than transaction globals.

#### 4.31.4. Standalone service contract requirements

1. Define the complete standalone unit set, including the main daemon unit. Exclude panel-autostart and plugin-root disappearance cleanup watcher. Decide separately whether healthcheck and daily package backup timers remain required.
2. Give every unit a single installation owner and stable installation identity. Unit ExecStart/Environment must not point into a stale release directory; release-owned executables use stable current paths, while persistent secrets/data/runtime socket use their dedicated roots.
3. Keep main daemon root as confirmed; keep Bot unprivileged; keep Broker root only for its narrow privileged operations and re-evaluate its capability set after removing LucX APIs.
4. Define User/Group/SupplementaryGroups, UMask, RuntimeDirectory, StateDirectory, ReadWritePaths, ReadOnlyPaths, ProtectSystem, NoNewPrivileges, capability and address-family restrictions for each retained unit.
5. Treat enabled state and active state separately. Update/rollback preserve prior active state; FreshInstall sets only explicitly intended units enabled/active; uninstall disables/removes only units proven to belong to the installation.
6. Add activation/bootstrap journal checkpoints before account creation, each unit publication, daemon-reload, enable and start. Compensation may remove only resources created by this installation.
7. Validate MainPID, cgroup, executable identity and unit fragment path before stop/restart/uninstall. A same-name foreign unit or process must fail closed.
8. Test unit reload and start/stop crash boundaries on Ubuntu 24.04.5, including reboot, systemd job timeout, partially enabled units, missing runtime directory and socket recreation.

**Статус:** current unit inventory, privilege boundaries and transaction service semantics mapped. Standalone unit names/content, healthcheck/backup timer inclusion and exact systemd hardening remain to be decided/tested. No source code or unit files changed.
### 4.32. Release builder, workflow и artifact graph map

**Основание:** scripts/build-rust-core-release.sh, .github/workflows/rust-core.yml, Rust Cargo manifests/lockfiles и тестовые/упаковочные scripts текущей ветки. Этот раздел связывает build inputs, tests, ZIP contents и CI artifact. Текущий workflow — plugin ZIP pipeline, а не standalone release pipeline.

#### 4.32.1. Build inputs → outputs

| Stage | Текущее поведение | Standalone consequence |
|---|---|---|
| Host/target gate | Builder требует Linux host и uname -m x86_64; проверяет cargo, rustup, musl-gcc, readelf, file, zip/unzip, jq, sha256sum | Это host-side gate, но не acceptance test на Ubuntu 24.04.5. Новый pipeline должен быть pinned/tested на согласованном baseline |
| Version identity | Читает id/version из root manifest.json; сверяет Cargo package version, README version и plugin-management menu version | Plugin metadata/version source must be decoupled; standalone identity should not depend on Plugin Manager manifest |
| Rust validation | cargo fmt --check, cargo test --locked, cargo clippy --all-targets -D warnings for rust-core; Bot checks occur separately in workflow | Preserve format/test/lint gates; pin toolchain and runner environment explicitly |
| Cross build | Adds x86_64-unknown-linux-musl; exports -C target-cpu=x86-64, CC_x86_64_unknown_linux_musl=musl-gcc and CFLAGS -march=x86-64 -mtune=generic; builds Core bins and Bot | Current musl target is promising but does not prove runtime compatibility with Ubuntu or other Linux distributions; confirm native-root CA runtime dependency and system packages |
| Executable checks | Checks file and absence of ELF INTERP for Core, Broker and Bot; Core main binary also receives readelf -n x86-64 baseline note check | ELF INTERP absence is checked for all three executables, but explicit x86-64 ISA-note scan currently targets only main Core. Extend/check all shipped executables |
| Stage contents | bin/: Core, Broker, Bot; scripts/: plugin-management.sh, check-dns-integration.sh, telegram-bot-cleanup.sh, plugin-backup.sh; root manifest.json, config-schema.json, generated build-manifest.json | Reclassify every file. Do not copy root Plugin Manager manifest or legacy cleanup watcher into standalone without a consumer; preserve config schema and build integrity functions |
| Build metadata | build-manifest format_version=1, build_id, release_id, config_generation hardcoded 1.1 and five satellite entries with SHA-256/mode/scope/source/target | Keep standalone build identity and integrity metadata; replace plugin deployment destinations and hardcoded policy with explicit release metadata contract |
| ZIP output | Writes versioned plugin ZIP under dist, validates with unzip -t and exact required file list, tests backup helper and Telegram package, writes external SHA-256 file | Standalone package format/installer is not yet defined. Stage and validate output before atomic publication to avoid exposing partial final package |

Current builder stages the root Core binary as bin/<manifest id> (currently doh-health-monitor), plus Broker and Bot. build-manifest satellite hashes cover Bot, Broker and three scripts, but not the main Core executable as a satellite. The final ZIP SHA-256 covers the complete package artifact.

#### 4.32.2. Workflow gates and actual test coverage

| Workflow family | Current coverage | Caveat for standalone |
|---|---|---|
| Rust formatting | cargo fmt --check for Core; Bot and TX-05 baseline reader formatting checked | CI runs on ubuntu-latest, not explicitly pinned Ubuntu 24.04.5 image |
| TX-05 baseline reader | Format, clippy, build, and current writer → frozen baseline reader compatibility test | Preserve reader compatibility test during state schema transition |
| Shell/management contracts | bash -n, ShellCheck subset, Web UI readiness, unified management UI contract, examples, Web UI render check | Management contract contains panel-era concepts; update tests with no-panel standalone semantics |
| Telegram Bot | fmt, cargo check/test/clippy, integration-test feature, integration binary and black-box tests | Preserve optional Bot behavior and security/offset tests |
| Plugin package | Installs jq/zip/unzip/file/binutils/openssl/iproute2/CA/curl/util-linux/coreutils/grep/sed/python venv/ShellCheck; installs musl toolchain; builds/tests ZIP | Package dependencies and zip-specific assertions are not standalone installer acceptance |
| DNS checker | Tests check-dns-integration.sh | Keep read-only Xray diagnostics; ensure no Xray config mutation or panel discovery |
| Quad DoH benchmark | Live Quad9 admission benchmark is best-effort, continue-on-error, warning on network failure | Not a release gate; deterministic runtime tests still run |
| Runtime isolation | CI guard for test isolation | Preserve to prevent host/network side effects outside controlled test harness |
| Runtime E2E | Xray DNS → SmartDNS and Quad DoH end-to-end with hard timeout and controlled sudo environment | This step is present in workflow after builder; do not state runtime E2E is absent from the whole workflow because builder script comments it out |
| Host-state preservation | Separate test-rust-core-runtime-preservation.sh runs after E2E | Also present in workflow; adapt to standalone install roots and preserve host state |
| Artifact upload | Uploads versioned ZIP + SHA-256 as GitHub Actions artifact, retention 30 days | Workflow does not publish a GitHub Release or standalone package; it uploads a CI artifact only |

Workflow identity is named Telegram bot development. Push triggers cover the two experiment branches except Markdown-only changes; pull-request path filters include several systemd/*.service paths, although no unit files/templates currently exist in repository tree. Clean up this path-filter mismatch when standalone unit sources/templates are introduced or obsolete filters are removed.

#### 4.32.3. Corrections to the initial builder assessment

1. The builder script itself comments out runtime host/emulator smoke and preservation checks during Quad DoH integration, but rust-core.yml runs runtime E2E and host-state preservation as later workflow steps. These checks are not absent from the complete workflow; they are outside the builder script.
2. No-ELF-INTERP validation covers all three shipped executables. The explicit readelf -n ISA baseline scan currently covers only the main Core daemon, not Broker and Bot; standalone CI should close that gap.
3. The workflow runner is ubuntu-latest, not pinned to Ubuntu 24.04.5 LTS. It cannot alone serve as acceptance evidence on the confirmed baseline.
4. Existing pipeline builds a plugin ZIP and uploads it as an Actions artifact. It does not create/publish the standalone installer/release format.
5. Current release archive is built directly at its final dist ZIP path after removing the previous file; package validation and SHA creation follow. For standalone release publication, stage and validate the final artifact before atomic publication.

#### 4.32.4. Standalone builder/CI work items

1. Introduce standalone release metadata independent of root Plugin Manager manifest.json; preserve build ID, release ID, config generation and per-file integrity inventory.
2. Decide whether Broker, Bot and optional admin helpers ship in the core release or separate optional artifacts; align build-manifest consumers, unit definitions and update ownership.
3. Apply x86-64 ISA baseline checks to every shipped executable; retain no-INTERP checks where static musl remains chosen, and test actual execution on Ubuntu 24.04.5.
4. Pin Rust toolchain, runner image and required package versions; verify native CA certificates and other runtime dependencies.
5. Add standalone install/update/remove integration tests on Ubuntu 24.04.5, including FreshInstall, interrupted staging, current symlink switch, recovery, rollback, secrets preservation and explicit uninstall.
6. Keep runtime E2E and host-state preservation checks as workflow gates adapted to standalone paths; do not rely on builder-local comments as the workflow test inventory.
7. Validate complete artifact inventory, hashes, modes and metadata before atomically publishing release output; upload artifact only after all required gates pass.
8. Remove obsolete Plugin Manager manifest/version/menu coupling, ZIP-only tests and stale systemd path filters only after replacement standalone checks are present.

**Статус:** current builder/workflow/artifact graph mapped. Initial assessment corrected: E2E and host preservation are workflow steps after builder; explicit ISA-note validation is only for Core, while INTERP absence is checked for all three executables. No source, workflow or build script changed.
### 4.33. Целевой общий filesystem/layout contract: единый product root

**Статус:** принято направление общего root; физическая схема и размещение каждого файла требуют acceptance. Первая standalone-версия поддерживает только Ubuntu 24.04.5 LTS x86_64 + systemd. Общий layout проектируется для последующего Linux/OpenWrt/Entware, но не заявляет их текущую поддержку.

#### 4.33.1. Решение по направлению

В качестве основного общего корня продукта принимается:

`/opt/etc/doh-health-monitor/`

Это default product root для standalone-развёртываний. Требование относится к общей логической структуре и стремлению использовать один физический корень для максимально возможного числа файлов продукта. Оно не означает, что все host-интеграционные артефакты должны физически находиться внутри него.

Принцип: **сначала размещать продуктовые файлы в общем product root; выносить файл за его пределы только при наличии конкретного технического или системного требования и документировать такое исключение.** Не возвращаться автоматически к раздельной FHS-схеме `/opt`, `/etc`, `/var/lib`, `/run` как обязательной для каждой платформы.

#### 4.33.2. Целевая логическая структура

Предварительная структура (имена каталогов и окончательная классификация отдельных файлов ещё подлежат проверке):

```text
/opt/etc/doh-health-monitor/
  releases/
    <build-id-A>/
    <build-id-B>/
  current -> releases/<active-build-id>
  recovery/
    doh-health-monitor-recovery
  config/
    ...
  data/
    ...
  state/
    installation.json
    installed-state.json
    update-state.json
    transaction/
    last-good/
    ownership/
  runtime/
    ...
  backup/
    ...
  logs/
    ...
```

Семантика:
- `releases/<build-id>/` — опубликованные immutable release trees; каждый build ID уникален, содержимое опубликованного release не перезаписывается.
- `current` — относительная symlink только на проверенный release внутри `releases/`; переключение атомарное, staging и target находятся на одном filesystem.
- `recovery/` — recovery executable вне replaceable release tree, чтобы восстановление не зависело от целостности `current`.
- `config/` — конфигурация продукта, сохраняемая при обновлении; секреты — с отдельными строгими owner/mode и без попадания в release.
- `data/` — долговечные данные продукта и компонентные данные, которые не заменяются при обновлении бинарников.
- `state/` — installation identity, lifecycle/transaction/bootstrap state, ownership journal, last-good metadata и иные durable control records. Замороженные legacy payload schemas не расширять; новые standalone records имеют отдельные versioned schemas.
- `runtime/` — только эфемерные socket/PID/lock и временные runtime objects. Они не являются durable state; должны безопасно очищаться/восстанавливаться при boot и после аварийного завершения. Проверить длины Unix socket paths.
- `backup/` — только подтверждённые для v1 внутренние update/compatibility artifacts. Это не user-facing backup продукта; daily package archive, last-good и config-generation backup остаются разными механизмами.
- `logs/` — кандидат для файловых логов только если journald или платформенный logging adapter недостаточен; не создавать дублирующее хранение без необходимости.

Каталоги `config`, `data`, `state`, `runtime`, `backup` и `logs` — смысловые роли, а не окончательное решение о том, что каждый из них обязательно должен существовать или содержать отдельный файл. При file-by-file классификации допускается объединение физического размещения, если это не смешивает разные политики доступа, долговечности и обновления.

#### 4.33.3. Что может оставаться вне product root

Вне `/opt/etc/doh-health-monitor` по природе могут находиться только host integration artifacts, управляемые системным менеджером или ОС:
- systemd unit files и drop-ins в системном unit search path на Ubuntu;
- соответствующие init/procd integration files на будущих OpenWrt/Entware adapters;
- системные user/group database entries и прочие записи, которые ОС требует вести через свои механизмы;
- системный журнал, если используется journald/syslog;
- runtime directory под `/run`, только если конкретный init manager или security contract требует именно системный volatile runtime location.

Это не повод выносить туда продуктовые конфигурацию, данные, регистрацию установки или transaction state. Если runtime можно безопасно держать в общем root и обеспечить корректную очистку при старте, предпочтителен общий root. Для systemd решение о `RuntimeDirectory=` против product-root runtime принимается по результатам проверки socket permissions, boot cleanup и sandboxing.

Recovery executable по умолчанию планируется внутри `<product_root>/recovery/`, а не в `/usr/libexec`. Внешнее размещение допустимо только если конкретная платформа требует его или общий root не обеспечивает необходимую исполняемость/доступность; это отдельное обоснованное adapter exception.

#### 4.33.4. Installation identity и path resolver

Installation registration размещается внутри общего root: предварительный путь `<product_root>/state/installation.json`. Это уточняет прежнее предложение §4.22 о `/var/lib/doh-health-monitor/installation.json`; прежний FHS-путь не является целевым standalone default.

Минимальная identity-модель §4.22 сохраняется: format_version, случайный installation_id, product_id, canonical install_root, canonical data_root (если data_root физически отделён), fixed unit_name и created_at для диагностики. Поля config_root/state_root/runtime_root/recovery_path можно хранить только если их независимость и необходимость подтверждены; не дублировать вычисляемые значения без нужды. Frozen InstalledState/UpdateState не расширять.

Resolver должен исходить из одного доверенного product root и проверять:
- registration schema/version, размер, owner/mode и отсутствие неожиданных symlink/special-file components;
- canonical identity product root и containment всех внутренних roots;
- что `current` разрешается только в допустимый release child;
- что release metadata/build identity соответствует target/current transaction state;
- owner/mode и отсутствие writable-by-untrusted компонентов;
- host unit ExecStart/Environment и service-manager fragment path соответствуют регистрации;
- никакой путь не выводится из `current_exe()`, cwd или наличия каталога; `LUCX_*` environment не является источником standalone path identity.

Если для конкретной платформы product root настраиваемый, значение задаётся только при FreshInstall и затем фиксируется в registration. Update не должен самопроизвольно перемещать root или выбирать альтернативный путь. Default остаётся `/opt/etc/doh-health-monitor`.

#### 4.33.5. Filesystem и platform acceptance gates

До фиксации физической схемы и реализации проверить на Ubuntu 24.04.5 LTS x86_64:
1. `/opt/etc` существует или может быть создан installer-ом безопасно; права и владельцы родительских каталогов не позволяют подмену root.
2. Фактический mount для `/opt/etc` не имеет `noexec` для release и recovery binaries. При невозможности исполнения installer должен завершиться явной ошибкой; скрытый fallback в другой root запрещён.
3. `/opt/etc` допускает требуемые atomic rename/symlink replace и directory fsync; staging и releases/current находятся на одном filesystem.
4. Поведение после reboot: runtime objects удаляются/восстанавливаются, durable state остаётся; аварийно оставшиеся socket/PID/lock не блокируют запуск без проверки владельца и процесса.
5. Unix socket path lengths, systemd sandboxing, service account/group access, secret file permissions и read-only mounts.
6. Восстановление при повреждённом/отсутствующем `current`, повреждённом release и доступном recovery executable.
7. Update, rollback, crash injection и GC не затрагивают config/data и не удаляют active/last-good/pending/process-used releases.
8. Проверить, что будущие OpenWrt/Entware варианты могут использовать ту же относительную структуру и тот же product root без копирования бизнес-логики; platform adapters отвечают только за init/system integration и ограничения ОС.

Требования к durability сохраняются из §4.29: sibling temporary files, file sync, atomic rename, parent-directory sync для durable records; no-follow/special-file validation; fail-closed при cross-filesystem switch. Отдельно исправить/аудировать отличие `config_sources::atomic_create()`, где ранее не было явного parent-directory fsync.

#### 4.33.6. Решения и открытые пункты

**Зафиксировано как направление:** общий default root `/opt/etc/doh-health-monitor`; максимально возможное размещение продуктовых файлов внутри него; общая логическая структура между платформами; host integration остаётся за пределами root только по необходимости.

**Не заморожено до acceptance:** окончательный список подкаталогов и распределение каждого существующего артефакта; права на каждый файл; хранение эфемерного runtime в product root или системном volatile path; необходимость отдельного внешнего recovery copy; наличие файлового logs; сохранение daily package archive в v1; возможность configurable root; подтверждение mount/noexec и atomic durability на Ubuntu; проверки OpenWrt/Entware до объявления их поддерживаемыми.

Схема остаётся target contract, а не описанием уже реализованного поведения. Изменения этого раздела сами по себе не означают изменений Rust source, installer, units или workflow.


### 4.34. File ownership matrix: current artifacts → standalone lifecycle

**Назначение:** свести существующие файлы/каталоги, их фактических writers/readers и целевое владение в standalone. Это классификация по текущему исходному коду и scripts, а не утверждение, что целевые пути или installer уже реализованы.

**Новые решения, принятые при составлении матрицы:**
- Daily package archive, `plugin-backup.sh` и его daily timer не входят в standalone v1. В текущем коде архив создаётся и проверяется, но не является источником автоматического rollback; его единственная отдельная гарантия — дополнительная локальная копия package tree, которая в целевой модели не нужна.
- Предыдущий build не требуется постоянно держать вторым immutable release. Непосредственно перед обновлением текущий проверенный release копируется в last-good; новый build публикуется отдельно. Last-good — одна защищённая копия последней принятой версии плюс необходимые host-owned snapshots. После успешного обновления она остаётся до следующего обновления; при следующем обновлении заменяется только после полной проверки новой last-good.
- Это уточняет предыдущую идею last-good как ссылки на immutable release: целевая модель для v1 — самостоятельная проверенная копия предыдущего рабочего release tree, потому что старый release tree может быть удалён после переключения. Нельзя считать snapshot готовым до проверки полного содержимого, метаданных и durable publication.
- Каталог `backup/` не обязателен только ради daily archive. Generation backup `config.json.gen-1.bak` остаётся рядом с config либо в отдельном versioned config-backup subdirectory; точное имя/путь фиксируется в migration contract. Web UI `config.json.bak` остаётся отдельной короткоживущей копией конфигурации.

#### 4.34.1. Классы владения и lifecycle

| Класс | Владелец и writer | Обновление / rollback | Удаление и защита |
|---|---|---|---|
| Immutable release | Installer/release publisher создаёт временный candidate tree в staging/<transaction-id>/, проверяет и публикует уникальный build tree; Core только читает | Не изменяется после публикации. Update создаёт новый release, затем переключает current | После commit прежний release A удаляется из releases/ только после проверки, что его больше не использует ни один процесс/unit; его проверенная копия остаётся в last-good. Временные build-A/build-B staging-каталоги удаляются после terminal state и проверки отсутствия ссылок/процессов. При незавершённой транзакции их удаляет только recovery после reconciliation. GC удаляет только неактивные, неиспользуемые и незащищённые staging/release trees |
| Persistent config | Пользователь/Web UI/Core; defaults только seed для FreshInstall | Сохраняется при binary update; меняется только явной config migration или пользовательским действием | Не удалять при update/rollback. При uninstall — сохранять по умолчанию |
| Persistent data | Core/Bot и внутренние builders | Сохраняется при binary update и rollback; несовместимые производные данные обновляются отдельно и безопасно пересоздаются | Удалять только по явной политике/подтверждённому uninstall; не включать в last-good |
| Durable state | Installer/Core/Broker/Bot в рамках своих протоколов | Transaction/bootstrap state обеспечивает recovery; installation identity стабильна между update; last-good заменяется транзакционно | Нельзя вручную удалять незавершённое состояние; uninstall очищает только записи своей установки |
| Runtime | Daemon/Broker/Web UI process создаёт при запуске | Не переносится между builds и не восстанавливается из last-good; пересоздаётся при старте | Удаляется после проверки отсутствия соответствующего процесса/владельца |
| Host integration | Installer владеет созданными им systemd units, users/groups и host files; ОС владеет account database | Last-good содержит только те host-owned файлы, которые update действительно изменяет; update восстанавливает только их и предыдущее active/enabled состояние | Удалять только при доказанном ownership по installation journal; чужие одноимённые ресурсы не трогать |
| Build inputs / repository-only | CI/build system; исходники и тесты | Не устанавливаются как runtime files, если не являются явно поставляемым helper | Не включать в package по совпадению имени или расположения |

#### 4.34.2. Release и build metadata

| Текущий артефакт | Фактическое использование / consumer | Целевая категория и путь | Lifecycle / disposition |
|---|---|---|---|
| Core daemon executable | Main service, CLI, DNS/DoH runtime, Web UI/status support | `releases/<build-id>/bin/doh-health-monitor` | Immutable; обновляется только новым release; main daemon остаётся root для v1 |
| Management Broker executable | Telegram Bot IPC и привилегированные lifecycle/settings commands | `releases/<build-id>/bin/doh-health-monitor-management-broker` | Immutable; unit запускает через стабильный `current` path; сохранить peer-credential/allowlist/timeout/output/process-group controls |
| Telegram Bot executable | Telegram polling и пользовательские команды | `releases/<build-id>/bin/doh-health-monitor-telegram-bot` | Immutable optional component; unit запускает unprivileged user; секрет не хранится в release |
| Product lifecycle/admin helpers | Текущие scripts содержат смешанные product и Plugin Manager обязанности | `releases/<build-id>/scripts/` только после переписывания под standalone contract | Не переносить `plugin-management.sh` как есть; убрать LucX API, plugin discovery и panel assumptions. Read-only DNS/Xray diagnostic helper может остаться после отделения panel-specific paths |
| `build-manifest.json` | Builder создаёт; `transaction.rs::validate_manifest` читает build/release/config identity и проверяет package artifact hashes/targets | Release root | Сохранить роль integrity/build identity, адаптировать schema под standalone inventory; не считать root Plugin Manager manifest |
| `config-schema.json` | Transaction validator сверяет schema_version/current_generation с build manifest | Release root | Immutable metadata; не пользовательская конфигурация |
| `defaults/config.json` | Embedded/package seed при создании начальной config | Release seed input (возможно embedded в Core) | Не заменяет существующий пользовательский config при update |
| `defaults/doh-servers.txt`, `defaults/tst-domen.txt`, `defaults/local-hosts.txt` | `config_sources` создаёт пользовательские source files из встроенных defaults при первом bootstrap | Release seed inputs; активные копии — config | Seed только при FreshInstall/отсутствии соответствующего файла; не перезаписывать изменения пользователя |
| Root `manifest.json` | Plugin Manager metadata/version/package identity | Не устанавливается | Исключить из standalone package и runtime |
| `plugin-backup.sh`, backup service/timer | Daily verified package archive; в standalone отдельного consumer не выявлено | Не включать в v1 | Удалить из standalone builder/unit inventory; не путать с last-good или config migration backup |
| `telegram-bot-cleanup.sh` | Polls for plugin-root disappearance and treats it as uninstall | Не включать | Заменить explicit journaled uninstall; root disappearance никогда не является авторизацией удаления |
| `plugin-management.sh` | Содержит plugin discovery, LucX API, lifecycle, Telegram setup, config operations, unit generation, baseline/update helper | Не включать как legacy script | Разделить функции между installer, Core, Broker и самостоятельными product helpers; сохранить продуктовые возможности, убрать panel integration |
| `webui/index.html`, `webui/app.js` | Web UI build/embed inputs; embedded assets served by Core | Build inputs; если runtime external assets потребуются — release | Не класть исходники в runtime без необходимости; embedded UI versioned вместе с Core |
| `rust-core/src/lucx_events.rs` | Optional LucX event socket listener из Core main | Не устанавливать | Удалить LucX event integration из standalone Core; не оставлять optional panel mode |

#### 4.34.3. Config и секреты

| Артефакт | Writer / reader | Целевая категория | Сохранение и backup |
|---|---|---|---|
| `config.json` | Core config parser, Web UI, CLI feature toggles | `config/` | Пользовательский persistent config; не заменять бинарным update; миграция отдельно |
| `doh-servers.txt` | Core config_sources parser/Web UI editor | `config/` | Пользовательский source config; сохранять |
| `tst-domen.txt` | Core health-check config parser | `config/` | Пользовательский source config; сохранять |
| `local-hosts.txt` | Core local-hosts parser/Web UI editor | `config/` | Пользовательский source config; сохранять |
| `smart-hosts-sources.json` | Smart Hosts Builder source catalog; Core/Web UI управляют | `config/` | User-managed catalog; сохранять при update/rollback |
| `config.json.bak` | Web UI config write path сохраняет предыдущий JSON перед заменой | Рядом с `config.json` | Отдельная локальная config recovery copy; не last-good и не generation backup |
| `config.json.gen-<N>.bak` | Transaction migration сохраняет исходную config generation до изменения | Config migration backup | Durable migration source; UpdateState ссылается на него; не заменять до commit/recovery |
| `gemini_api_key` (или значение `gemini_api.key_file`) | Core Gemini client читает key file | Защищённый secret file под `config/secrets/` (путь требует path-contract адаптации) | Не включать в release, last-good package copy или обычные artifacts; сохранить при update |
| Telegram `bot.env` / текущий `telegram-bot.env` | Bot читает `DOH_TELEGRAM_BOT_TOKEN` и allowlist из `DOH_TELEGRAM_ALLOWED_USER_IDS`; systemd передаёт read-only | Защищённый config secret вне release, доступный Bot через read-only mount/credential mechanism | Не копировать в release/last-good; ownership/mode и способ выдачи Bot фиксируются в unit contract |
| Root/owner/mode | Config и secret readers должны проверять regular-file/no-follow и права | Устанавливаются FreshInstall и проверяются при каждом чувствительном чтении | Конкретные UID/GID/mode по каждому файлу требуют отдельного security matrix; не наследовать права из старого plugin root автоматически |

#### 4.34.4. Persistent data и derived state

| Артефакт / семейство | Writer / reader | Целевая категория | Lifecycle |
|---|---|---|---|
| Smart Hosts Builder state: `smart-hosts-builder-state.json` | `smart_hosts_builder` load/save; содержит source commits, source states, SRC generation metadata | `data/` | Durable derived operational state; сохранять между update/rollback |
| Builder source snapshots: `smart-hosts-builder-sources/<source-id>.txt` | Builder хранит per-source last-known-good source snapshots | `data/` | Сохранять; не заменять release update |
| SRC immutable generations: `smart-hosts-src-generations/` | Smart Hosts публикует immutable membership snapshots | `data/` | Durable generation store; GC только по reference/lease policy, не при простом update |
| SRC current pointer: `smart-hosts-src-current` | Smart Hosts atomic pointer to active SRC generation | `data/` | Сохранять и атомарно обновлять; восстановление должно проверять target generation |
| SRC compatibility inputs: `smart-hosts-src.txt`, legacy `smart-hosts-source.txt` | Legacy/compatibility readers and migration paths | `data/` | Пока сохранять для совместимости; удалить только после аудита всех readers и migration coverage |
| SmartDNS list generations: `smartdns-list-generations/`, pointer `smartdns-list-current` | Smart Hosts/Prewarmer publishes verified derived list generations | `data/` | Сохранять; не смешивать с config catalog |
| SmartDNS compatibility mirror: `smartdns-list.txt` | Non-authoritative mirror for compatibility | `data/` | Пересоздаваемая производная копия; authoritative generation/pointer важнее |
| Smart Hosts cache: `smart-hosts-runtime-cache.json`, legacy `smart-hosts-cache.txt` | Runtime verified cache writer/reader; legacy fallback | `data/` | Derived/disposable data; может быть безопасно пересоздана; не включать в last-good |
| SmartDNS prewarmer state: `smartdns-prewarmer-state.json` | Prewarmer state load/save | `data/` | Сохранять для operational continuity; invalid/stale state may be rebuilt according to current validation |
| DNS in-memory response cache | Core process memory only | Runtime memory | Не персистить и не snapshot; естественно теряется при restart |
| Telegram update offset | Bot читает/атомарно сохраняет offset; запись выполняется до side effect command (at-most-once semantics) | `state/telegram/update-offset` | Durable; сохранить при update/rollback, не сбрасывать при перезапуске; не менять at-most-once гарантию молча |
| Telegram registration/ownership record | Installer/Broker lifecycle; текущая запись хранит plugin_root и created user/group flags | `state/ownership/telegram.json` (имя предварительное) | Versioned ownership journal с checkpoints; не является installation identity; не удалять до завершения explicit uninstall |
| Installation registration | FreshInstall создаёт; Core/installer/recovery читают | `state/installation.json` | Стабильный installation_id на всём сроке установки; не включать в release/last-good copy |
| Bootstrap/update transaction records | Installer/Core пишут; recovery читает | `state/bootstrap/`, `state/transaction/` | Durable versioned schemas; frozen legacy InstalledState/UpdateState не расширять; не удалять до terminal state и recovery retention |
| Installed/update legacy payloads | Current Core reads/writes strict v1 `installed-state.json`, `update-state.json` under old data root | Target `state/` after explicit compatibility design | Не менять deny_unknown_fields schema; standalone state contract separate; compatibility migration/recovery remains open |

#### 4.34.5. Runtime, host integration и logs

| Артефакт | Writer / consumer | Целевой класс/путь | Правило |
|---|---|---|---|
| Main daemon lock/PID | Core process lock and startup gate | `runtime/` | Ephemeral; stale PID never trusted without process/executable identity validation |
| Config lock `config.json.lock` | Web UI config atomic edit serialization | `runtime/` или соседний transient lock path | Не является пользовательской config; очистка только после проверки lock ownership |
| `status-api.token` | Core generates fresh bearer token; Broker/Web UI/status client reads | `runtime/` | Runtime credential, не Telegram secret; regenerate safely on daemon startup; не включать в last-good |
| Broker Unix socket | Broker creates; Bot/Core client connects | `runtime/` | Ephemeral; peer UID/GID/socket mode checks retained; recreate after boot |
| Web UI bootstrap/session tokens | Temporary Web UI process generates | Process memory/temporary runtime | Short-lived; не сохранять в release, persistent config или last-good |
| systemd units/drop-ins | FreshInstall installer publishes; systemd reads | Outside root in system unit directory on Ubuntu | Host-owned only after journal proves this installation created/owns them; stable ExecStart via `current` |
| OS users/groups | Installer creates; Bot/Broker/systemd consume | OS account database | Ownership journal records whether installer created each identity; do not delete pre-existing/shared accounts |
| Recovery executable | Installer publishes independent Core recovery mode; systemd/recovery invokes | `recovery/doh-health-monitor-recovery` inside product root by default | Outside `current` and every replaceable release; protect against tampering; update transaction may replace atomically only after validating new recovery-capable binary |
| DNS integration checker | Read-only diagnostic script reads daemon status and externally supplied Xray config if explicitly requested | Candidate release helper | Remove defaults that point to LucX paths or discover panel; no writes to Xray config, no panel API, no auto-mutation |
| Healthcheck helper/timer | Current plugin management generates service/timer; reads daemon health | Host integration + release helper if retained | Retention in v1 remains open; no panel discovery; must be explicit read-only healthcheck |
| `webui-admin-check.log` | Existing admin helper log | `logs/` only if file logging retained | Journald preferred; avoid duplicate logs without operational need |
| `plugin.log` | Legacy plugin/panel log | Not carried | Standalone daemon logs to stderr/journald; no plugin.log compatibility promise |
| Daily archive `dhm.gen-*.tar.gz` | Legacy daily package archive timer | Not present in standalone v1 | Explicitly excluded; no user-facing backup feature introduced |

#### 4.34.6. Last-good copy contract and update sequence

1. Validate installation registration, active `current` target, release metadata, full release inventory/hash/modes and process identity. If the running tree is inconsistent, fail closed; do not snapshot questionable files.
2. The release tree is immutable after publication. Copying it does not by itself require stopping the daemon or other readers. Quiesce only services/processes that the update contract must stop for host-resource changes, configuration migration or the controlled `current` switch; define the safe point explicitly.
3. Build a new temporary last-good snapshot from the exact validated current release tree, preserving required file modes/ownership and rejecting symlinks/special files. Do not include `config/`, `data/`, `runtime/`, secrets, logs or mutable transaction records.
4. Snapshot only host-owned artifacts that this update may replace/change (for example, installer-owned unit files or dedicated host helper files). Record ownership and hashes. Do not snapshot unrelated host resources.
5. Write integrity inventory; fsync files/directories; validate snapshot by reading it back; atomically publish last-good metadata/root. Previous last-good remains intact until the new snapshot is fully verified and published.
6. Only then stage and validate target release B in a transaction-scoped temporary directory, atomically publish it under releases/<build-id-B>/, switch current, perform required config migration separately, and run readiness.
7. If update fails, restore release A from last-good into a new release/staging location or directly through a validated atomic recovery protocol; restore only host-owned resources and prior service activity. Do not restore config/data wholesale. Preserve all transaction staging material until recovery reaches a terminal state.
8. On success, B becomes active and last-good A remains protected until the next update. After readiness/commit, remove the old active release A from releases/ only after proving no process/unit references it. Remove transaction-scoped build-A/build-B temporary directories only after commit, durable terminal state and reference checks. At the next update, replace last-good A only after the current B snapshot is complete, verified and durably published.
9. Recovery executable is outside current/release and must remain usable if release tree, current symlink or transaction candidate is corrupt.
10. FreshInstall has no previous A and must not fabricate a last-good. Bootstrap rollback uses its own ownership journal and compensation rules.

**Important distinction:** last-good is a single rollback generation, not a second permanently installed release and not a user backup. The active release lives under `releases/<build-id>/`; the previous accepted release exists as a verified copy under `state/last-good/` (or another final path selected by state/layout contract). The exact physical last-good path is not yet frozen.

#### 4.34.7. Open decisions and acceptance gates

- Exact paths for legacy installed/update state, last-good payload/metadata and generation backup after migration.
- Whether Broker and Bot always ship in core release or Bot remains separately optional; matrix assumes versioned with Core when included.
- Exact secret ownership/modes and systemd credential/read-only mount strategy for Gemini and Telegram.
- Whether healthcheck timer/helper remains in v1; daily package backup is decided absent.
- Which admin/diagnostic scripts remain after panel-specific logic is removed.
- Exact source/data GC policy for SRC and SmartDNS generations.
- Last-good replacement crash points, disk-space preflight, snapshot durability, interrupted copy cleanup, rollback materialization and recovery executable update.
- Atomic publication of last-good payload plus integrity metadata still needs a concrete representation (for example, immutable snapshot directory plus atomically replaced pointer); do not implement a two-step non-atomic payload/metadata replacement.
- Exact staging layout and cleanup journal: temporary build-A/build-B trees are transaction-owned, retained while transaction state is non-terminal, and garbage-collected only after recovery/commit proves they are unreferenced. No unconditional cleanup on process exit.
- Uninstall retention/deletion policy for config/data; default is preserve user data.
- Validate on Ubuntu 24.04.5 LTS x86_64; future OpenWrt/Entware must reuse logical classes and prove filesystem/init constraints independently.

**Статус:** file ownership/lifecycle matrix drafted from current source and prior maps. This is a target proposal, not implementation. No source, scripts, unit files or workflow changed.


### 4.35. Проверка полноты и непротиворечивости матрицы §4.34

**Результат проверки:** матрица охватывает основные release, config, data, state, runtime, host-owned и recovery artifacts. Найденные замечания уточнены ниже; это не меняет утверждённые границы продукта.

1. **Временные build-A/build-B.** Это transaction-owned staging/work directories, а не постоянные releases и не last-good. При успешном commit временные каталоги удаляются после durable terminal state и проверки, что процессы/units/указатели на них не ссылаются. Прежний active release A удаляется из releases/ после readiness/commit и проверки ссылок; проверенная копия A остаётся в last-good. При незавершённой транзакции staging сохраняется до recovery reconciliation; cleanup при обычном выходе процесса запрещён.
2. **Immutable release и остановка служб.** Само копирование неизменяемого опубликованного release tree в last-good не требует остановки daemon/readers. Останавливаются только компоненты, которым это необходимо для изменяемых host resources, config migration или контролируемого переключения current. Список и safe point должны быть заданы отдельно.
3. **Backup terminology.** Daily package archive, plugin-backup.sh и timer исключены. Пользовательский backup/restore продукта не входит в v1. Сохраняются только внутренние механизмы: last-good для rollback обновления, generation backup перед config migration и локальная config.json.bak Web UI. Эти механизмы не являются полной резервной копией продукта или пользовательских данных.
4. **Panel independence.** Старые упоминания panel supervisor, panel diagnostics, Plugin Manager API и panel-owned lifecycle в ранней инвентаризации являются описанием legacy source behavior, не target requirements. В standalone нет panel adapter/mode; продуктовый daemon lifecycle принадлежит самому продукту.
5. **Last-good atomic publication.** Формулировка «атомарно опубликовать payload/metadata» ещё не определяет физическую операцию. B должен выбрать crash-safe representation (например, immutable snapshot directory с integrity inventory и атомарно заменяемым pointer). Нельзя публиковать payload и metadata двумя независимыми заменами с промежуточным несогласованным состоянием.
6. **Recovery executable.** Он находится вне current и replaceable releases. Его обновление требует отдельной проверенной и атомарной процедуры; нельзя делать recovery зависимым от candidate release, который recovery должен исправлять.
7. **FreshInstall / update distinction.** FreshInstall не имеет A/last-good. Его bootstrap compensation опирается на durable ownership journal. Update обязан иметь проверенный last-good до первой необратимой модификации host resources или switch current.
8. **Data/config boundaries.** Config, secrets, persistent data, runtime credentials и Telegram offset не входят в last-good release copy. Config migration имеет собственный generation backup; runtime credentials пересоздаются; data сохраняется при update/rollback.

**Оставшиеся вопросы для B:** точная схема snapshot pointer и его fsync/rename ordering; staging path и имена transaction-owned dirs; reference detection для процессов/units; момент остановки/старта каждой службы; retention terminal transaction records; disk-space preflight и interrupted-copy cleanup. Эти вопросы нельзя считать решёнными одним фактом завершения матрицы.

**Статус:** review §4.34 выполнен; матрица уточнена и готова служить входом для проектирования versioned standalone installation/bootstrap/transaction state schemas (следующий пакет B). Изменения пока только в документации.


### 4.36. B — versioned standalone installation, bootstrap и transaction state

**Статус:** проектная схема для согласования; исходники не менялись. Этот раздел сводит S0-07 (§4.22), release layout (§4.26), filesystem roots (§4.29), state map (§4.30), service map (§4.31) и ownership matrix (§4.34–4.35). Если старые формулировки §4.22/§4.26 расходятся с ним, применяются более поздние решения §4.33–4.36.

#### 4.36.1. Источники истины и разделение ответственности

| Объект | Единственная ответственность | Не должен выполнять |
|---|---|---|
| `state/installation.json` | Стабильная идентичность одной установки и её фиксированные product/unit paths | Хранить текущий build ID, фазы update, secrets или ownership отдельных sidecars |
| `current` + release `build-manifest.json` | Определять активный release и проверяемую build/config identity | Хранить installation ID или mutable transaction state |
| `state/bootstrap/active.json` | Незавершённый FreshInstall и checkpoints его компенсации | Представлять update/rollback существующей установки |
| `state/transaction/active.json` | Единственная активная update/uninstall transaction и crash reconciliation | Становиться источником пользовательской config/data |
| `state/ownership/host-resources.json` | Доказуемое владение созданными/заменёнными host resources | Угадывать ownership по имени unit, пути или наличию файла |
| `state/last-good/current` | Атомарно выбирать единственный принятый rollback snapshot | Ссылаться на mutable release tree или заменять transaction journal |
| Snapshot `snapshot.json` + `integrity.json` | Идентичность, состав и проверяемость last-good payload | Включать config/data/runtime/secrets/logs или mutable journals |

Активный release определяется только валидированным `current` pointer и manifest в его target. Не создавать второй конкурирующий active-build state file без доказанной необходимости: дублирующий файл и symlink нельзя обновить одной атомарной операцией. `installation.json` не меняется при обычном update.

#### 4.36.2. Installation registration v1

Default: `<product_root>/state/installation.json`, root:root 0600; parent state directories root:root 0700. Предварительная schema:

```json
{
  "format_version": 1,
  "installation_id": "UUID",
  "product_id": "doh-health-monitor",
  "product_root": "/opt/etc/doh-health-monitor",
  "data_root": "/opt/etc/doh-health-monitor/data",
  "unit_name": "doh-health-monitor.service",
  "executable_path": "/opt/etc/doh-health-monitor/current/bin/doh-health-monitor",
  "recovery_path": "/opt/etc/doh-health-monitor/recovery/doh-health-monitor-recovery",
  "created_at": "UTC RFC3339 timestamp"
}
```

- `installation_id` генерируется один раз при FreshInstall и сохраняется при update/rollback.
- `product_root` — стабильный real directory, не release target и не результат `current_exe()`. В v1 это согласованный default; смена root требует отдельной миграции.
- `data_root` — persistent data subtree внутри product root. Config/state/runtime roots выводятся по фиксированному layout contract; не принимать их из environment или произвольного JSON.
- `executable_path` — стабильный lexical path через `current`; проверка symlink target выполняется отдельно: только допустимый непосредственный child `releases/<build-id>/`, root-owned и immutable.
- `unit_name` и `recovery_path` фиксированы для product v1. Не вводить panel/adapter/owner selectors.
- `created_at` диагностический, не security identity.
- Strict schema/version, bounded size, O_NOFOLLOW, regular-file, link-count/owner/mode checks, temp write + file fsync + atomic rename + parent fsync. Любое несовпадение — fail-closed.

#### 4.36.3. FreshInstall bootstrap journal v1

Файл: `state/bootstrap/active.json`. Создаётся после подготовки минимального root/state directory и до первого внешнего host side effect (unit/account publication, daemon-reload, enable/start). Для каждой операции journal сначала фиксирует intent, затем подтверждённый result; повторный запуск сверяет installation ID и fingerprint.

Минимальные поля:
- `format_version`, `transaction_id`, `installation_id`, `operation="fresh_install"`;
- `status`: `in_progress | compensating | committed | manual_recovery_required`;
- `phase`: `intent | layout_ready | release_published | registration_published | ownership_recorded | unit_published | daemon_reloaded | enabled | started | readiness_ok | committed`;
- `target`: build_id, release_id, config_generation, manifest_sha256;
- `resource_journal_ref`: ссылка на ownership journal;
- `created_at`, `updated_at`, `last_error` (ограниченная диагностическая строка).

Bootstrap invariants:
1. FreshInstall не имеет previous build и не создаёт last-good.
2. Installation ID и durable intent появляются до host unit/account side effects.
3. Registration публикуется до enable/start, но наличие registration при незавершённом bootstrap не означает, что установка готова: recovery сначала обрабатывает bootstrap journal.
4. Compensation удаляет только ресурсы, чьё создание подтверждено этим journal; чужие или pre-existing ресурсы сохраняются.
5. Если ownership доказать нельзя, статус становится manual_recovery_required; registration/journal не удаляются.
6. После readiness bootstrap переводится в committed; только после этого обычный update допускается.

Промежуток между созданием самого product root и записью первого journal должен быть безопасным: если root пустой/содержит только ожидаемые bootstrap-created directories и registration отсутствует, повторный FreshInstall может безопасно продолжить; неизвестное содержимое означает fail-closed, не recursive cleanup.

#### 4.36.4. Host ownership journal v1

Файл: `state/ownership/host-resources.json`; strict versioned schema, root:root 0600. Запись на каждый внешний ресурс:
- `resource_id`, `kind` (systemd_unit, systemd_dropin, system_user, system_group, host_file);
- точное имя/path и допустимый product scope;
- `ownership`: created_by_installation или preexisting_not_owned;
- `state`: planned, create_intent, created, replace_intent, replaced, remove_intent, removed;
- fingerprint/hash/mode/uid/gid до и после изменения (где применимо);
- transaction_id и timestamps.

Правила:
- Не принимать одинаковое имя за доказательство владения.
- Если unit/user/group уже существует, installer не присваивает его себе автоматически; либо использует только после строгой проверки и явного правила, либо отказывает.
- Перед заменой своего host file сохранять предыдущий owned fingerprint и новый fingerprint; last-good snapshot содержит только файлы, которые update действительно заменяет.
- Для каждой side effect операции: durable intent → действие → verify actual state → durable result. Recovery различает crash до действия и crash после действия.
- Secrets, config/data, runtime socket/token и account database целиком в ownership journal не копируются; фиксируются только ownership metadata.

#### 4.36.5. Update transaction journal v1

Файл: `state/transaction/active.json`. Один активный update на installation ID; эксклюзивный transaction lock в runtime/state защищает от параллельного installer/Core/Broker update.

Минимальная schema:
- identity: `format_version`, `transaction_id`, `installation_id`, `operation="update"`;
- `status`: `in_progress | rollback_pending | committed | rolled_back | manual_recovery_required`;
- `phase`: `prepared | last_good_copying | last_good_published | candidate_staging | candidate_published | recovery_updated | services_quiesced | current_switch_intent | current_switched | config_backup_created | migration_applied | services_started | readiness_pending | readiness_retry_claimed | commit_intent | committed | rollback_intent | rollback_current_restored | rollback_config_restored | rollback_host_restored | rollback_services_restored | rolled_back`;
- `previous`: build_id, release_id, config_generation, current_target;
- `target`: build_id, release_id, config_generation, candidate_relative_path, manifest_sha256;
- `last_good_snapshot_id` and expected snapshot integrity digest;
- `service_state[]`: fixed unit name, was_active, was_enabled; optional validated restart counters only as diagnostics;
- `config_migration`: required flag, from/to generation, exact generation-backup relative path + hash when applicable;
- `host_resource_changes[]`: references to ownership journal records, not arbitrary paths;
- `readiness`: attempt_count and fixed maximum (current policy is one restart retry);
- `recovery_binary`: previous/new digest and publication state;
- timestamps and bounded last_error.

Paths inside transaction state are relative to validated product/host roots and are resolved with containment/no-follow checks. Never execute, delete or restore a path merely because JSON names it. Every referenced object is independently validated against registration, manifest and ownership journal.

#### 4.36.6. Last-good snapshot and atomic pointer

Proposed layout:

```text
state/last-good/
  current -> snapshots/<snapshot-id>
  snapshots/
    <snapshot-id>/
      snapshot.json
      integrity.json
      release/                 # exact verified copy of accepted release A
      host/                    # only update-owned host files that update changes
```

- Snapshot ID is unique per publication. Snapshot directory is immutable after publication.
- `snapshot.json` binds installation_id, snapshot_id, build_id, release_id, config_generation, source manifest digest, creation time and host-resource inventory reference.
- `integrity.json` lists every payload path, type, size, SHA-256, mode, uid/gid; reject symlink, hardlink substitution and special files unless a separately justified type is added.
- Build and verify snapshot under a transaction-owned temporary name on the same filesystem. fsync every file and directory before publication.
- Publish by creating a temporary relative symlink next to `current`, atomically renaming it over `current`, then fsyncing the parent directory. Resolve and verify the pointer after publication.
- Do not delete the previous snapshot until new pointer is durable and transaction journal records the published snapshot. Recovery reconciles pointer target, snapshot identity and journal phase after any crash.
- Keep one current last-good snapshot after cleanup. Old snapshot and temporary copy are GC candidates only after transaction terminal state and successful pointer reconciliation.
- Include recovery executable/host unit files only when update changes them and only with ownership/hash metadata. Do not copy entire systemd directories or account database.
- Exclude config, data, runtime, secrets, logs, installation/transaction/ownership journals and all mutable state.

#### 4.36.7. Transaction and cleanup ordering

1. Validate registration, product root, active current target, release manifest/full inventory, host ownership and running process/unit identity.
2. Persist the update intent in the currently supported recovery-journal schema, including previous/target identity and the planned recovery-binary transition. This journal version must be readable by the recovery executable that is active before the update.
3. Copy current immutable A into a new last-good snapshot, including the previous recovery executable and only the host files this update will replace; verify and atomically publish last-good pointer. No daemon stop is required merely to copy immutable release files.
4. Stage B and its recovery executable under transaction-owned temporary directories; validate all files/metadata and self-check the candidate recovery binary.
5. Atomically publish the new recovery executable only after the old one is protected in last-good. The new recovery must read the journal format currently on disk and the immediately previous standalone format. Only after the new recovery is active may the transaction journal advance to a newer schema version, if this update requires one. Systemd invokes independent recovery before main daemon.
6. Stage and validate B as an immutable release; publish it under releases/B by same-filesystem rename.
7. Capture active AND enabled state for every managed product unit. Stop only services required for host changes/config migration/current switch; record each completed transition.
8. Apply only required config-generation migration after durable backup and journal reference.
9. Atomically replace current pointer; fsync product root; reconcile actual pointer against transaction intent.
10. Start only services that were active before update; enabled state is preserved independently. Run readiness with bounded retry.
11. Commit durable terminal transaction state. Only then remove transaction staging/build-A/build-B directories and old release A, after proving no process/unit/pointer references them. Keep last-good A.
12. If interrupted before terminal state, do not clean staging or snapshots. Recovery resolves actual current pointer, journal phase, snapshot integrity, service state and host ownership before deciding continue/rollback.
13. On next update, new B snapshot is completely verified and published before replacing prior last-good A. FreshInstall path never fabricates A.

#### 4.36.8. Recovery compatibility gate

- New standalone transaction state is separate from the current frozen plugin-era `InstalledState`/`UpdateState` structs; do not append fields to those strict payloads.
- Before a new transaction format is written, the independently located recovery executable must already be atomically updated to a self-checked version that understands that format and the immediately previous standalone format.
- The systemd main unit must run the independent recovery gate before starting the Core executable, so a rolled-back previous Core does not need to understand an in-flight newer transaction journal.
- Keep a compatibility projection only if implementation proves an existing reader still requires it. Do not keep `satellites_build_id` as standalone release inventory identity; its current heuristic is not a full inventory proof.
- Recovery executable replacement itself is a transaction-owned host change; last-good preserves a verified fallback copy. Do not restore an older recovery binary until the journal is terminal and that binary is known to understand all remaining durable state.
- Schema version changes are explicit migrations with tests. Unknown major version, malformed journal, identity mismatch or untrusted referenced path means fail-closed/manual recovery, never guessed cleanup.

#### 4.36.9. Crash-reconciliation acceptance matrix

| Crash point | Required recovery decision |
|---|---|
| Bootstrap root exists, journal absent | Continue only if root contains no unknown objects; otherwise fail closed |
| Bootstrap intent written, no host resources | Resume or compensate by journal ownership |
| Host side effect happened, result checkpoint absent | Inspect exact resource fingerprint; record result only if it matches intended operation, otherwise manual recovery |
| Last-good temp copy incomplete | Keep old current snapshot; remove incomplete temp only after journal proves no writer/process remains |
| Last-good pointer renamed, journal phase stale | Validate pointer + snapshot identity; advance journal only when both agree |
| B staging incomplete | Keep A/current and last-good; discard only verified transaction-owned incomplete B staging |
| B release published, current still A | Resume activation or rollback; do not delete B before journal reconciliation |
| Recovery binary swapped, transaction phase stale | Run new recovery self-check/schema gate; use old snapshot only if new binary is unusable and journal remains readable |
| Current switched, phase stale | Compare current target to previous/target IDs; target is not accepted until readiness/commit |
| Config migration interrupted | Use exact referenced generation backup; never infer from filename existence alone |
| Readiness/commit interrupted | Follow durable retry/commit protocol; retain last-good and all transaction references |
| Commit terminal, cleanup interrupted | Keep B active and last-good A; repeat idempotent cleanup after reference checks |
| Rollback terminal, cleanup interrupted | Keep A active and last-good valid; repeat cleanup safely |
| Unknown identity/schema/path | Fail closed; preserve evidence and require explicit repair |

#### 4.36.10. Open decisions before implementation

1. Whether `data_root` is a separately registered path or strictly derived as product_root/data for v1; avoid redundant mutable path fields.
2. Exact fixed systemd unit set and which optional Bot/Broker resources are included in active/enabled snapshots.
3. Whether a small stable recovery protocol is preferable to requiring recovery N to read schemas N and N-1; validate boot ordering/ExecStartPre behavior.
4. Exact host resource fingerprint algorithm and ownership journal atomic update semantics.
5. Retention count for terminal transaction records and diagnostics.
6. Exact handling of interrupted recovery executable replacement and recovery-of-recovery.
7. Disk-space preflight formula and maximum snapshot/candidate overlap.
8. Whether active-release compatibility projection is needed for any retained consumer; source of truth must remain unambiguous.

**Статус B:** first versioned schema/transition proposal prepared from the inspected source contracts. It is not yet a frozen implementation specification. Before coding, resolve the open decisions and validate all crash points with fault injection. No Rust source, scripts, unit files or workflow changed.
