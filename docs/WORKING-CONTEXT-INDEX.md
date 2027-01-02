# Рабочий контекст проекта: автономизация DoH Health Monitor

> Назначение: долговременный индекс технического контекста для последовательной работы. Он снижает риск потери решений, ограничений и связей между разделами при ограниченном контекстном окне.
>
> Это не замена спецификации, исходников, тестов или основного журнала. Индекс — навигационный и смысловой слой. При расхождении приоритет у более нового явного решения пользователя, затем у нормативной спецификации и основного журнала.

## 0. Метаданные и правила доверия

- Репозиторий: agentnht/doh-health-monitor.
- Рабочая ветка: experiment/rust-quad-doh-integration. Не переключать ветки.
- Основной нормативный журнал: STANDALONE-IMPLEMENTATION-TRACKER.md.
- Спецификация продукта: PRODUCT-DESCRIPTION.md.
- Спецификация поколений/транзакций: config-generation-and-transactional-updates.md.
- Индекс создан по полному содержимому журнала на ревизии 5eb82fc4bb50c6379a98bf43e133f6f1c0ac74db (разделы 1–7 и 4.1–4.23; 1369 строк основного документа).
- Проверка Docs CI для 5eb82fc4: Documentation checks, run 53163965937, completed/success.
- Индекс является производной записью. Если он расходится с основным журналом, спецификацией или более поздним решением пользователя, индекс исправляется.
- Наблюдение по исходникам не равно целевому требованию; наличие теста не доказывает его успешное прохождение; успешный CI относится только к конкретному commit/run.
- Не выполнять production VPS действия. Пользователь сам управляет тестовой VM и передаёт результаты.
- Не менять код без явного разрешения. Документационные изменения разрешены в рамках согласованных задач.
- Для Rust Core source changes дождаться независимого Rust Core formatting job success, желательно полного workflow. Для Markdown-only изменений использовать Docs CI.
- Не удалять и не ослаблять тесты ради зелёного CI.
- Не переключать ветку; все repository changes делать только в указанной ветке.

## 1. Цель и неизменяемые принципы

### 1.1. Цель

Преобразовать существующий DoH Health Monitor в самостоятельный продукт с автономной поставкой, установкой, обновлением, восстановлением, администрированием и удалением.

Главный принцип пользователя:

> Убирать следует зависимость от конкретной среды распространения, а не возможности самого продукта.

Нужно адаптировать существующие границы, пути и интеграционные механизмы, а не переписывать бизнес-логику или урезать функции.

### 1.2. Возможности, которые сохраняются

- DNS runtime: UDP/TCP, DoH, ActiveDoH, Quad DoH, cache.
- Smart Hosts/SRC, source catalogues, updater, generation builders и prewarmer.
- HTTP health/status API, авторизованный Web UI, локальное администрирование и диагностика.
- Конфигурация, валидация, атомарные записи и миграции поколений.
- Транзакционный update/rollback/recovery, last-good, durable transaction state.
- Host helpers, управление собственными службами и внутренний package archive.
- Опциональные Telegram Bot и Management Broker с существующей моделью безопасности.
- Read-only диагностика Xray DNS policy.

Сохранение функции не означает обязательность её активации при FreshInstall. Telegram остаётся opt-in компонентом.

### 1.3. Что не входит в целевую архитектуру

- LucX-UI, Plugin Manager, их API/CLI, токены, Host override, обнаружение panel cwd/process, panel autostart и panel-specific service detection.
- Xray не является управляемым продуктом: оператор самостоятельно настраивает DNS routing/outbound/geosite. DoH Health Monitor не пишет Xray config и не перезапускает Xray.
- Не должно оставаться panel compatibility mode или необязательного panel control plane. Ранее встречавшиеся в исследовательских разделах формулировки «optional panel adapter» исторические/устаревшие; пользователь явно подтвердил полное отсутствие связи с панелью.
- Не переносить Plugin Manager install/update/uninstall assumptions в standalone installer.

### 1.4. Платформенный охват

Последнее направление пользователя: унифицировать базовый layout каталогов для Entware, OpenWrt и обычного Linux. Это не доказывает, что все три платформы уже поддерживаются или что для них согласованы service-manager adapters.

- Keenetic adapter и общая абстракция «все платформы» не входят автоматически в текущий объём.
- Унификация путей отделена от адаптеров управления службами.
- Systemd нельзя считать универсальным для OpenWrt/Entware. Проверять реальные init/service manager механизмы отдельно.
- Текущий release builder ориентирован на x86_64-unknown-linux-musl; это не доказательство совместимости с конкретной ОС/платформой.

## 2. Согласованные решения и важные уточнения

| ID | Решение / ограничение | Статус и трактовка |
|---|---|---|
| P-01 | Сохранять возможности продукта; удалять зависимости от среды распространения | Подтверждено, главный принцип |
| P-02 | Полная независимость от LucX-UI/Plugin Manager/сторонних приложений | Подтверждено пользователем; никаких panel adapters |
| P-03 | Xray внешний; диагностика только read-only | Подтверждено |
| P-04 | Основной daemon первой standalone-версии работает от root | Подтверждено пользователем. Это решение только для первой версии; не означает автоматического root для Telegram Bot |
| P-05 | Общая основа каталогов: /opt/etc/doh-health-monitor | Принято как проектное направление; точная физическая пригодность каталогов ещё проверяется |
| P-06 | libexec — логическое назначение каталога, не гарантированное место исполнения | Исполнимость проверить на каждой целевой платформе: mount options/noexec, ABI, interpreter/shared libraries, permissions |
| P-07 | Общие каталоги не означают единый init/service manager | Systemd/procd/Entware service mechanisms изучить отдельно |
| P-08 | В первой standalone поставке ZIP не будет | Не проектировать install lifecycle вокруг распаковки ZIP |
| P-09 | Первая установка — FreshInstall, а не adoption существующего package tree | Нет обязательного pre-ZIP baseline; нет предположения о предыдущей версии/last-good |
| P-10 | Существующая backup-модель не является user-facing product backup | Сохранить внутренние механизмы обновления/совместимости; не вводить пользовательский restore как требование этого перехода |
| P-11 | Runtime data не заменяются при обновлении бинарников | Конфигурация меняется только отдельной контролируемой migration transaction, когда это необходимо |
| P-12 | manifest.json в корне — артефакт LucX/Plugin Manager | Не включать автоматически в standalone |
| P-13 | Текущий build-manifest.json содержит plugin satellite deployment contract | Не переносить автоматически; сначала установить, какие release integrity/build fields реально нужны |
| P-14 | installed-state.json и update-state.json v1 frozen | serde(deny_unknown_fields); нельзя добавлять поля без версионированного совместимого контракта |
| P-15 | FreshInstall, Update, Rollback, Uninstall — разные lifecycle operations | FreshInstall не притворяется rollback к несуществовавшей предыдущей версии |
| P-16 | Не считать первую синтетическую generation 1 предыдущим production Rust release | Generation 1 — synthetic baseline; 1.1 — первая фактическая Rust generation |

### 2.1. Уточнения, отменяющие старые предположения

1. Старое требование выполнить baseline до распаковки ZIP не действует: ZIP в целевой поставке не будет.
2. Старый startup adoption не является FreshInstall. FreshInstall создаёт установку с нуля и имеет собственную bootstrap/compensation matrix.
3. Старое предположение «один systemd lifecycle на всех платформах» не подтверждено; общий layout и platform service manager разделены.
4. Старые panel-specific references в исследовательских разделах описывают текущее/историческое состояние исходников, а не целевую архитектуру.
5. Не переносить необязательный panel adapter: пользователь подтвердил, что продукт вообще не связан с панелью.
6. Текущий package archive не является резервной копией продукта и не обязан уметь восстанавливать user data.

## 3. Архитектурная карта компонентов

| Компонент | Основные файлы | Что делает / сохранить | Что отвязать |
|---|---|---|---|
| Rust Core daemon/CLI | rust-core/src/main.rs, rust-core/src/*.rs | DNS runtime, HTTP API, CLI, startup gate, feature controls | LUCX_PLUGIN_DATA/ID/VERSION, plugin root assumptions |
| Transaction engine | rust-core/src/transaction.rs | build identity, update phases, last-good, config migration, readiness, rollback, recovery | hardcoded plugin/systemd/host paths; package manifest satellite assumptions |
| Web UI | webui/index.html, webui/app.js, embedded from Rust | Authorized local admin and diagnostics | panel stdin supervisor must not be required; preserve session/SSH tunnel workflows |
| Admin shell | scripts/plugin-management.sh | SSH administration, init/config, Smart Hosts, Telegram, package archive and diagnostics | Remove panel API, panel discovery, mixed lifecycle and plugin-specific path derivation |
| Management Broker | rust-core/src/bin/management-broker.rs | IPC allowlist, peer UID, deadlines, process group, output bounds | lifecycle executor currently calls Plugin Manager; redirect to product lifecycle without weakening boundary |
| Telegram Bot | telegram-bot/src/main.rs | Telegram polling, private chat/allowlist, confirmations, update offset | explicit product-owned paths, config, socket, state and unit |
| Telegram activation/cleanup | shell functions and scripts/telegram-bot-cleanup.sh | opt-in activation, service account, credentials, Bot/Broker units, retryable cleanup | late ownership registration, plugin-root absence as uninstall signal, fixed host paths |
| Package archive helper | scripts/plugin-backup.sh | internal daily archive with atomic publication/validation | package-root assumptions only; preserve exact exclusions and purpose |
| Release builder | scripts/build-rust-core-release.sh | build binaries and integrity/build metadata | ZIP, root plugin manifest and plugin satellite scopes are not standalone spec |
| Config schema | config-schema.json and Rust config migration | generation/schema validation and migration | preserve Rust-owned migration logic; don't move it into shell installer |

### 3.1. Наблюдения по текущим исходникам (не целевые требования)

- main.rs::plugin_data_dir() сейчас требует LUCX_PLUGIN_DATA. Отдельные прямые чтения есть в daemon и Web UI startup; CLI resolver также использует её. Все entrypoints нуждаются в едином standalone path contract.
- LUCX_PLUGIN_ID/VERSION используются для startup identity/logging fallback; LUCX_PLUGIN_SOCKET включает необязательный LucX event listener. В целевой архитектуре panel protocol support удаляется, а не сохраняется как режим.
- transaction::plugin_root() выводит root через current_exe() -> parent bin -> parent root и проверяет root ownership. Это package layout assumption.
- Transaction code задаёт фиксированные пути last-good под /var/lib/doh-health-monitor/last-good, host helpers под /usr/local/libexec/doh-health-monitor, Telegram registration под /var/lib/doh-health-monitor/telegram-bot-registration.json, systemd unit directory и unit names.
- plugin-management.sh смешивает продуктовые операции и panel operations. Имя скрипта не определяет продуктовую ответственность; panel-only behavior удаляется.
- Telegram Bot сейчас имеет отдельного непривилегированного пользователя/группу; Broker работает от root с ограниченными capabilities. Решение пользователя о root относится только к основному daemon, а не автоматически к sidecars.

## 4. Каталоги и пути

### 4.1. Согласованная отправная точка

Общий корень, принятый как направление:

    /opt/etc/doh-health-monitor/

Предварительная логическая структура:

    /opt/etc/doh-health-monitor/
    ├── bin/       # main daemon and shipped executables
    ├── libexec/   # internal helper executables
    ├── scripts/   # installer and explicitly invoked maintenance scripts
    ├── config/    # possible separation for product configuration; boundary TBD
    ├── data/      # persistent user/runtime data; never overwritten by binary replacement
    ├── state/     # installation identity and durable transaction state
    ├── backup/    # internal update/recovery artifacts, not user backup
    ├── log/       # product/admin logs
    └── run/       # logical runtime files; physical path may be platform-specific

Это схема для дальнейшего уточнения, не полностью замороженный физический layout.

- /opt/etc может быть конфигурационно-ориентированным; проверить writable/persistent mount и filesystem semantics на каждом target.
- bin/ и libexec/ под этим root не гарантированно исполняемы только потому, что каталоги существуют.
- run/ эфемерен; размещение под persistent /opt/etc может быть неуместно. Физический путь может быть platform runtime directory при сохранении единого логического API.
- config/ vs data/ определяется реальными файлами и migration semantics; не разделять механически.
- Старые /var/lib, /usr/local/libexec, /run, /etc/systemd/system нужно распределять по назначению, а не бездумно сводить в одну директорию.
- Installation registration, Telegram registration, installed/update state, last-good и generation backups имеют разные назначения и права; не смешивать.

### 4.2. Проверка libexec и исполняемых файлов

До закрепления libexec как обязательного физического пути проверить на Entware, OpenWrt и выбранном Linux:
1. mount options, включая noexec;
2. CPU architecture, binary format и ABI;
3. наличие interpreter для scripts;
4. shared libraries для динамических executable;
5. owner/mode каталога и файлов;
6. возможность запуска из реального install tree через service manager платформы.

Если платформа блокирует исполнение, изменить физическое размещение или способ запуска компонента; не удалять его функциональность. Root daemon не означает, что все sidecars/helpers тоже должны работать от root.

### 4.3. Installation identity и registration (S0-07 target, paths pending)

Исходное предложение раздела 4.22:
- отдельная versioned installation registration; не добавлять поля в frozen installed-state.json/update-state.json;
- поля: format_version, стабильный UUID installation_id, product_id=doh-health-monitor, canonical install_root, canonical data_root, фиксированный unit_name, canonical executable_path, diagnostic created_at;
- ID создаётся один раз при FreshInstall и сохраняется через update/rollback;
- registration — regular file, строгая schema/size/ownership/mode, atomic publication; reject symlink/path traversal/ambiguous ownership;
- executable находится внутри install_root; release tree root-owned и не writable для unprivileged users; data root имеет отдельно определённые права;
- service definition должна совпадать с зарегистрированными executable/data paths; не угадывать unit и не останавливать чужие процессы;
- при неоднозначности fail closed; не исправлять и не перезаписывать foreign objects автоматически;
- FreshInstall пишет durable bootstrap intent/journal до side effects, атомарно публикует registration, затем enable/start и проверяет readiness;
- compensation удаляет только доказуемо принадлежащие этой установке ресурсы;
- Uninstall по умолчанию сохраняет пользовательские данные;
- прежнее точное расположение /var/lib/doh-health-monitor/installation.json предварительное и должно быть согласовано с новым /opt/etc/doh-health-monitor и платформенным layout.

## 5. Runtime data и семантика ресурсов

### 5.1. Основной data root

| Файл / группа | Значение | Правило жизненного цикла |
|---|---|---|
| config.json | Основная DNS/DoH/Smart Hosts/cache/Gemini/generation config | Сохранять при binary replacement; менять только validated migration/admin transaction |
| config.json.bak | Recovery copy при Web UI/admin edit или failed initialization | Не смешивать с generation backup и last-good |
| config.json.gen-1.bak | Исходный config перед generation 1 -> 1.1 migration | Durable update-state ссылается на него; хранить пока нужен rollback |
| config.json.lock | Сериализация config writes | Runtime coordination, не user data |
| doh-servers.txt, tst-domen.txt, local-hosts.txt | Пользовательские upstream/check/local-host lists | Сохранять при binary update; локальные edit backups отдельны |
| smart-hosts-sources.json | Пользовательский SRC feed catalogue/settings | Сохранять; не заменять встроенными defaults при update |
| smart-hosts-builder-sources/<id>.txt | Принятые upstream feed snapshots | Persistent last-known-good inputs |
| smart-hosts-builder-state.json | Commit/hash/ETag/fetch/build/provenance metadata | Persistent derived state; не config |
| smartdns-prewarmer-state.json | Prewarm state/results | Сохранять или безопасно пересоздавать по текущей логике |
| smart-hosts-src-current, smartdns-list-current | Current generation pointers | Atomic consistency с generation directories |
| smart-hosts-src-generations/<id>/... | Immutable SRC generation и provenance | Сохранять используемые поколения; retention/prune отдельно |
| smartdns-list-generations/<id>/... | Immutable derived SmartDNS list generation | Сохранять по generation lifecycle; не перестраивать только из-за binary update |
| smart-hosts-runtime-cache.json | Typed persistent runtime cache | Disposable только по compatibility/version policy |
| smart-hosts-cache.txt и legacy source/list files | Compatibility formats | Не удалять до отдельного решения по legacy compatibility |
| status-api.token | Random bearer token при daemon startup | Private runtime credential; пересоздаётся при старте, не stable user secret |
| github-token.txt | Optional SRC updater credential | Сохранять при update; никогда не package/log |
| Gemini key | Optional Gemini feature secret; safe relative path constrained to data root | Сохранять; никогда не package/log |
| webui-admin-check.log | Admin checks log через Logs API | Отдельная retention/rotation |
| doh-health-monitor.lock, .pid | Daemon flock/PID marker | Instance-specific coordination; PID marker удалить при штатном завершении |
| installed-state.json, update-state.json | Build identity и durable transaction state | Critical service state; frozen v1 compatibility |

### 5.2. Данные вне текущего data root

- plugin.log: package/admin log, отличен от daemon stderr/journald и Web UI admin-check log.
- telegram-bot.env: Bot token/allowlist; сейчас package-root secret, должен перейти в protected persistent secret location.
- backup/dhm.gen-<generation>.tar.gz: один daily verified package archive, не user data backup.
- Last-good: transactional snapshot accepted release/host resources/units.
- Telegram registration: root-only ownership record, отдельно от installation registration.
- Telegram StateDirectory/update offset: persistent Telegram state, не удаляется текущим cleanup watcher.
- Host helpers: текущий /usr/local/libexec/doh-health-monitor; product-owned только если доказана эксклюзивность.
- Systemd unit files: управлять только доказуемо product-owned units.
- Broker socket: текущий /run/doh-health-monitor/management.sock; ephemeral IPC.
- Bot runtime dir и bind-mounted secret: ephemeral runtime; сохранить Bot isolation/read-only credential access без package-root dependency.
- Lock files и temporary curl config: ephemeral; restrictive permissions и гарантированная очистка.

### 5.3. Что не является persistent

- DNS response cache, ActiveDoH/Quad failure caches, in-flight resolver/probe state и большинство counters находятся в памяти.
- Atomic-write temporary files создаются рядом с target (та же filesystem для atomic rename); crash debris не user data.
- Daemon logs идут в stderr/journald, не обязательно в plugin.log.
- status-api.token создаётся заново при каждом старте daemon.

### 5.4. Lifecycle classification

1. Binary/package replacement: заменить release binaries и immutable shipped files. Не перезаписывать config, source catalogues, secrets или SRC/source data.
2. Config generation migration: отдельная transaction меняет только необходимые поля; source config backup и durable reference живут до commit/rollback.
3. Derived data/cache: отдельно от user config; persistent generations имеют consistency/retention. Не объявлять все derived files disposable.
4. Transaction state: installed/update state, last-good, generation backup, ownership journal — critical, не cache.
5. Secrets: Gemini, GitHub, Telegram credentials и ephemeral status token имеют разные owners/lifecycle. Никогда не включать runtime secrets в package.
6. Logs: daemon journal, package/admin log, Web UI admin-check log — разные источники.
7. Ephemeral runtime: locks/PID/sockets/temp files не мигрируют как user data; перед удалением runtime root остановить owner и проверить отсутствие живых процессов/open resources.
8. Telegram state: offset/StateDirectory и Telegram registration требуют явной update/migration/uninstall policy.

## 6. Backup, update, rollback и config generations

### 6.1. Различать внутренние механизмы

| Механизм | Назначение | Scope / правила |
|---|---|---|
| Daily package archive (plugin-backup.sh) | Внутренний package/update/support artifact | Архивирует package/release tree; исключает data/, backup/, plugin.log; одна generation-копия; проверяет tar; публикует атомарно до удаления старой; не user backup |
| Last-good | Transactional snapshot предыдущего принятого release | Package tree + host helpers + controlled unit files; исключает runtime data/backup/log; integrity manifest содержит path/type/mode/uid/gid/size/SHA256; источник rollback |
| Generation backup | Config rollback input перед schema/generation migration | Исходный config перед реальной migration; ссылка в durable update-state; восстанавливается при rollback |
| Web UI config.json.bak | Локальное восстановление после неудачной ручной config operation | Отдельно от трёх механизмов выше |

Текущий package archive не является полной резервной копией продукта. Отсутствие user-facing restore не дефект и не требование этого перехода. Не вводить пользовательский backup/restore без отдельного решения.

### 6.2. Transaction invariants

- startup_gate() запускается до DNS/HTTP/background workers.
- Pending update/rollback обрабатывается до проверки нового package metadata: corrupt new metadata не должно мешать rollback.
- Текущий first baseline/adoption snapshot-ит уже размещённый package tree. Это не FreshInstall и не rollback к предыдущему release.
- Update валидирует last-good и build identity до destructive work.
- Durable update_pending/prepared записывается до service stop/host changes.
- Останавливаются только services, активные до transaction; oneshot jobs должны завершиться до замены helpers.
- Host artifacts публикуются атомарно с проверкой owner/mode/hash.
- Generation backup и durable reference создаются до config migration.
- Запускаются только ранее активные sidecars; readiness проверяет main HTTP health, прежние active services, restart counters, Broker socket и quiescence oneshots.
- Допускается одна durable retry для transient readiness failure после restart; следующая transient/terminal failure ведёт к rollback.
- Commit order: readiness -> host recovery/helper publication -> installed-state -> durable committed state -> last-good rotation. Crash после committed state должен завершить snapshot publication, а не откатывать принятый build.
- Rollback полностью валидирует snapshot до остановки служб/изменения live state; восстанавливает package, host helpers, units, generation config backup и installed state; возвращает прежнее active state; re-exec восстановленного binary.
- Retryable rollback failure сохраняет rollback_pending. Terminal failure пишет rollback_failed/manual_recovery_required и блокирует startup.
- Обычный Stop/Start при совпадающем build/config identity не устанавливает satellites, не мигрирует config, не вращает archive и не меняет last-good.

### 6.3. Frozen state contracts

- InstalledState / installed-state.json: installed_build_id, release_id, config_generation, satellites_build_id.
- UpdateState / update-state.json: transaction phases, previous/target build/config identities, snapshot backup reference, previous service state.
- Оба Rust struct используют serde(deny_unknown_fields), frozen v1. Не добавлять installation ID/path/unit ownership fields; для них нужен отдельный versioned registration/journal.

### 6.4. Generation rules

- build_id, release_id, config_generation — разные идентификаторы.
- config-schema registry остаётся значимым; migration logic остаётся в Rust, не переносить в shell installer.
- Generation 1 — synthetic baseline, не ранее выпущенная production Rust generation. 1.1 — первая фактическая Rust generation.
- Rust принимает generation 1 и 1.1; отсутствие поля трактуется как 1; defaults создают 1.1.
- Migration 1 -> 1.1 сохраняет backup, добавляет generation, при отсутствии listeners выставляет initialized, валидирует Config::from_json и атомарно заменяет config.
- Если generation совпадает, выполняется validation без backup и переписывания config.

### 6.5. FreshInstall, Update и Uninstall

FreshInstall:
- нет предыдущей installed version, last-good и предположения о package overlay/ZIP;
- preflight платформы и ownership путей;
- подготовка roots/release files;
- durable bootstrap intent/journal до внешних side effects;
- публикация собственных service/helper resources и registration атомарно;
- инициализация default config/data по отдельному контракту;
- enable/start и проверка readiness;
- compensation удаляет только доказуемо созданные этой установкой ресурсы.

Update:
- сохраняет installation identity;
- проверяет installed state и last-good;
- durable transaction до side effects;
- заменяет binaries/helpers, мигрирует config только при необходимости;
- readiness/commit/rollback;
- не перезаписывает user/runtime data при binary replacement.

Uninstall:
- проверяет registration и ownership;
- останавливает только собственные процессы/службы;
- удаляет только принадлежащие установке ресурсы;
- по умолчанию сохраняет user data;
- Telegram cleanup watcher не является общим uninstall.

## 7. Host resources, services и ownership

### 7.1. Семь snapshot units и четыре active-state units

Текущий transaction snapshot включает семь unit files:
1. Telegram Bot service.
2. Management Broker service.
3. Telegram cleanup oneshot.
4. Telegram cleanup timer.
5. Panel autostart service (исторический panel artifact; в standalone отсутствует).
6. Daily package backup oneshot service.
7. Daily package backup timer.

Active-state model отслеживает четыре постоянные службы/timers: Bot, Broker, cleanup timer, package backup timer.

Cleanup и backup oneshot ожидаются на quiescence (исторически до 60/300 секунд). Наличие unit в snapshot не доказывает, что он active или принадлежит продукту. Panel autostart не мигрируется.

Legacy direct-systemd main daemon/healthcheck unit names есть в shell constants и удаляются старым panel migration flow; это не standalone installer. В репозитории нет подтверждённого готового standalone daemon unit template; service definitions генерируются shell для Bot/Broker/cleanup/backup.

### 7.2. Target ownership requirements

- Для каждого файла/unit/account/socket/runtime directory нужны creator, owner, installation identity, permissions и lifecycle.
- Product-owned host helper directory должна быть эксклюзивной для installation или иметь granular ledger. Whole-directory snapshot/restore небезопасен при наличии чужих файлов.
- Семь-unit snapshot semantics нельзя переносить автоматически; определить точный standalone owned unit set.
- Не выводить ownership только из filename, process name, port, path absence или service name.
- Uninstall должен быть идемпотентен и безопасен при частичном отказе/retry.
- Shared system packages нельзя удалять только потому, что удаляется Telegram sidecar.
- Account/group удаляются только при durable proof, что их создала установка, отсутствии процессов и участников группы.
- Текущий Telegram cleanup: шесть последовательных проверок отсутствия package root с интервалом пять минут; отмена при возвращении каталога; остановка Bot/Broker; проверка процессов; удаление только созданных аккаунтов; восстановление cleanup units при daemon-reload failure; registration удаляется последней. Это ограниченный Telegram cleanup, не product uninstall.

### 7.3. Telegram activation defect

Текущая последовательность:
1. preflight artifacts/dependencies;
2. проверка package/data/binary identity;
3. создание management group, bot group, bot user (ownership flags только в shell memory);
4. token/allowlist config;
5. публикация Bot/Broker/helpers и units/backups;
6. только после этого durable registration;
7. daemon-reload, enable/start timer/Broker/Bot, active-state checks.

Критическое crash window: отказ после создания accounts/files/units, но до registration теряет durable сведения о том, что создала эта установка. Повторный запуск может принять собственные ресурсы за ранее существовавшие и потерять ownership flags.

Target:
- durable intent/journal до первого host side effect;
- phase/checkpoint для account, secret, helper, unit, daemon-reload, enable, start;
- per-resource ownership, namespaced installation identity;
- idempotent resume/compensation с fault injection после каждого side effect;
- не удалять resource без доказанного ownership.

Telegram config/secret сейчас находится в package root и должен перейти в protected persistent secret location. Bot update offset сохраняется в StateDirectory, который текущий cleanup не удаляет; нужна явная retention/migration/uninstall policy.

## 8. Admin, Broker и diagnostics

### 8.1. Product-native операции, которые сохраняются

- Проверка состояния, listeners и read-only Xray DNS policy.
- Инициализация DNS listener/config: lock, config backup, atomic write, restart, UDP/TCP listener verification; при ошибке восстановить config и выполнить compensation restart.
- Web UI: config/defaults/source lists/SRC builder catalogue/Gemini key/cache/log/status/admin tests.
- Smart Hosts status/enable/disable CLI.
- DNS explain CLI.
- SSH tunnel launch и secure Web UI session.
- Telegram Bot/Broker opt-in management.

### 8.2. Panel-only операции, удаляемые полностью

- panel_api_discover/begin/request/finish/read_plugin_state/action;
- local x-ui CLI discovery, panel settings/token and Host override;
- /panel/api/plugins/doh-health-monitor/*;
- install_panel_api_autostart, disable_panel_api_autostart, panel_api_start_on_boot;
- doh-health-monitor-panel-autostart.service;
- --plugin-api-status/start/stop/restart, --panel-api-start-on-boot;
- detect_panel_cwd, /usr/local/x-ui fallback;
- panel unit/service detection and legacy direct-systemd-to-panel transition path.

### 8.3. Service identity и diagnostics

Текущие defects:
- absent systemctl возвращает panel unit identity;
- когда ни один unit не active, fallback может вернуть panel unit даже если он не установлен;
- Rust Web UI preflight проверяет hardcoded lucx-plugin-doh-health-monitor MainPID;
- SSH checker и Web UI tests могут разрешать разные service identity.

Target:
- service identity приходит из installation/lifecycle contract;
- один shared resolver для SSH и Web UI diagnostics;
- отсутствие/unavailability service manager сообщается честно, не маскируется как stopped и не заменяется panel unit;
- Xray checker остаётся read-only и получает data path независимо от panel assumptions.

### 8.4. Broker operations и security invariants

Семь текущих allowlisted operations:
- plugin.status/start/stop/restart: сейчас вызывают panel API через shell; target — product lifecycle adapter.
- settings.status, settings.smart_hosts.enable/disable: Rust CLI; остаются product-native.

Сохранить:
- fixed Operation enum; не расширять allowlist без необходимости;
- Unix peer UID validation до чтения request;
- request line max 4096 bytes;
- output max 16 KiB;
- max 16 concurrent connections;
- request timeout 10 seconds;
- root-owned socket parent, не writable group/others;
- socket mode 0660 с management group; stale path заменять только если подтверждён root-owned Unix socket;
- Bot — отдельный unprivileged user/group;
- Broker — root с restricted capability set;
- Bot credentials доступны read-only;
- subprocess process-group/deadline/output caps;
- Bot confirmation для stop/restart и чувствительных settings disable.

Target lifecycle commands должны идти в product-native lifecycle, не Plugin Manager. Settings operations остаются Rust CLI. Сохранить privilege boundary и IPC contract.

## 9. Release/package metadata

- Текущий build-rust-core-release.sh собирает Rust Core, Broker и Telegram Bot для x86_64-unknown-linux-musl.
- Текущий plugin ZIP содержит bin/, scripts/, root manifest.json, config-schema.json, generated build-manifest.json; три binaries и четыре scripts, плюс пять satellite metadata entries (четыре telegram scope, один always).
- Root manifest.json — Plugin Manager/LucX plugin artifact; не standalone requirement.
- build-manifest.json читается transaction code, но satellite scope/source/target описывает plugin deployment. Не переносить автоматически.
- Сохранить необходимые build/release/config-generation identity и integrity checksums, но сначала определить конкретного standalone consumer и минимальную schema.
- Не создавать standalone manifest просто потому, что старый plugin package его содержит.
- config-schema.json остаётся нужен для config generation validation.
- Target distribution не ZIP. Installer получает/проверяет release artifact по отдельно согласованному формату.
- Сам builder при прямом запуске не выполняет runtime smoke/preservation tests; workflow .github/workflows/rust-core.yml запускает E2E и host-state preservation отдельными jobs/steps. Различать builder checks и full workflow coverage.

## 10. Transaction failure matrix и тесты

Подробная исходная матрица — tracker §4.17. Критические crash boundaries:

| Фаза | Необходимые случаи / инвариант |
|---|---|
| State read | Missing, malformed/truncated, unknown status/schema; fail closed до workers |
| Pending state vs release metadata | Pending rollback раньше validation повреждённого нового metadata |
| Installed identity | Комбинации installed state/config generation/last-good; mismatch блокирует update |
| Snapshot staging/rotation | copy/manifest/rename/fsync crashes; восстановление current/previous slots; child process exit и filesystem durability |
| Prepared state | crash сразу после durable prepared и до stop; side effects не раньше durable state |
| Service stop | crash/failure после каждого unit stop; восстановить только ранее active services |
| Host artifacts | unsafe path/symlink/hash/mode/temp write/rename; crash после каждого artifact publication |
| Generation backup | crash между backup creation и durable reference; migration не начинается до durable reference |
| Config migration | invalid config, unsupported generation, replace failure, crash до/после rename/fsync |
| Service start | failure/crash после каждого service start; вернуть previous active set |
| Main readiness | HTTP unavailable, timeout, malformed/truncated response, non-200; ровно одна durable transient retry |
| Satellite readiness | prior active unit inactive, restart counter growth, Broker socket missing, oneshot not quiescent; retryable vs terminal |
| Commit | crash после installed state, после committed state, до/во время/после last-good rotation; committed должен завершить snapshot, не rollback |
| Rollback preflight | corrupt/missing snapshot/symlink; live tree/services не меняются до полной validation |
| Rollback restore | каждый package/host/unit/config/installed-state publication boundary; idempotent child-process recovery |
| Rollback terminal failure | rollback_failed/manual recovery; DNS/background workers не стартуют |
| Ordinary Stop/Start | package archive, last-good, generation backup, satellites и active state неизменны |
| FreshInstall | отдельная bootstrap fault matrix; нет previous version/last-good assumption |
| Uninstall | partial removal, retry, foreign resources, active processes, shared accounts, backup timer и Telegram state |

Текущие тесты покрывают snapshot integrity/tamper/symlink, часть snapshot rotation child _exit, directory rename boundaries, unit callback interruption, config migration validation/backup, readiness parser/deadline/retry, external rollback recovery child processes и injected host paths.

Оставшиеся gaps:
- child-process crash matrix для каждой forward-update durable phase;
- crash между каждым side effect и следующей phase record;
- commit boundary child-process tests;
- corrupt metadata + pending rollback integration test;
- полная retryable/terminal readiness matrix;
- terminal rollback fail-closed startup test;
- adoption interruption matrix (только legacy adoption);
- Stop/Start preservation regression;
- actual VPS/systemd/reboot/power-loss/DNS UDP/TCP acceptance.
Callback interruption не равна process death; _exit test не равен hardware power loss.

## 11. Stage 0 task register

Статусы по последней записи tracker на indexed revision 5eb82fc4:

| ID | Задача | Последний статус | Критерий |
|---|---|---|---|
| S0-01 | Repository instructions and branch baseline | Выполнено | branch/CI rules |
| S0-02 | Components/artifacts inventory | Выполнено, первичная inventory | executable/scripts/config/services/tests/release artifacts; detailed resources still open |
| S0-03 | Rust Core runtime paths/data lifecycle | В работе | полный production paths/env/temp/socket inventory; generation retention/permissions |
| S0-04 | Update/rollback resource ownership | В работе | forward crash matrix, Stop/Start regression, standalone host ownership/prune |
| S0-05 | Admin menu/panel API side effects | Inventory в основном выполнена, не закрыто | product lifecycle split, remove all panel calls, fault injection/host tests |
| S0-06 | Service units/lifecycle | В работе | exact standalone daemon lifecycle, service manager adapter, unit ownership/tests |
| S0-07 | Telegram/Broker registration/config/IPC/cleanup | В работе | durable activation intent before first side effect, ownership journal/uninstall |
| S0-08 | Backup mechanisms scope | Выполнено | archive/last-good/generation backup distinction; no user backup requirement |
| S0-09 | Release contents and CI coverage | В работе | map each workflow job to guarantee and current successful run |
| S0-10 | Unified resource ownership matrix | В работе | creator/owner, persistence, update/rollback/migration/uninstall, permissions/recovery |
| S0-11 | Standalone paths, identity, config contract | В task table не начато; path direction added in §4.23 | finalize root/layout, env/config/CLI precedence, release identity, migration |
| S0-12 | Init/service manager and privilege boundary | В task table не начато; main daemon root decision now confirmed | platform adapters and privileges/ownership for daemon, Broker, Bot, installer |
| S0-13 | Standalone release metadata and component inventory | Не начато | minimal metadata justified by consumers; no plugin manifest assumptions |
| S0-14 | Migration from plugin install | Не начато | repeatable migration preserves config/data/credentials/registration; no double ownership/port conflicts |
| S0-15 | Stage 0 closure | Не начато | S0-01..14 done or explicitly resolved |

Stage 0 нельзя объявлять завершённым, пока каждая задача не выполнена или явно не разрешена. Не начинать Stage 1 на предположениях о путях/ownership.

## 12. Карта основного журнала

Основной tracker на indexed revision — 1369 строк. Карта разделов:

| Раздел | Содержание |
|---|---|
| §§1–3 | Work rules, product boundary, overall stages |
| §4.1 | Component/source inventory |
| §4.2 | Confirmed source observations |
| §4.3 | S0-01…S0-15 task register |
| §4.4 | Six admin menu areas and initial classification |
| §4.5 | Environment variables and service unit inventory |
| §4.6 | Initial resource ownership matrix |
| §4.7 | 12 initial open questions |
| §5 | Decision log D-01…D-08; some old decisions superseded by later user clarification |
| §6 | Historical commit/CI log; old CI must not be represented as current HEAD result |
| §7 | Stage 0 closure checklist |
| §4.8 | Runtime data resolver, transaction state, last-good, legacy panel coexistence, backup scope |
| §§4.9–4.11 | Follow-up path/IPC/data/systemd/CI investigations |
| §4.12 | Update/rollback order, readiness, commit, adoption vs FreshInstall |
| §§4.13–4.15 | Admin side effects, Broker operations/security, Telegram activation/cleanup, backup scope |
| §4.16 | Config-generation and transaction contract comparison |
| §4.17 | Detailed failure/recovery matrix and test coverage/gaps |
| §4.18 | Host satellites, seven unit snapshots/four active-state units, ownership and activation crash window |
| §4.19 | Rust Core persistent/runtime data inventory |
| §4.20 | Admin operations, panel dependencies to remove, Broker target, Xray boundary |
| §4.21 | Main daemon lifecycle contract (originally Systemd-specific; reconcile with multi-platform service-manager decision) |
| §4.22 | Installation identity and durable registration proposal (paths reconcile with /opt/etc root) |
| §4.23 | Common directory proposal, root daemon decision, libexec caveat, platform service manager split |

Исторические акценты:
- §4.8: daemon, Web UI и CLI зависят от plugin data root; process lock находится внутри него; last-good и host helpers снаружи.
- §4.10: Gemini secret path containment, LucX socket security (adapter удаляется), Broker socket ownership/mode, cleanup path assumptions.
- §4.11: persistent SRC generations, Bot env/state defaults; units генерируются shell, а готового standalone service template нет.
- §4.12: current transaction начинается после размещения package tree через Plugin Manager; это не установка с нуля.
- §4.13: config init lock/backup/atomic write/restart/listener check/compensation; restart имеет скрытую panel API dependency.
- §4.14: семь Broker operations: четыре lifecycle через panel API, три settings через Rust CLI.
- §4.15: Telegram activation теряет ownership до registration; cleanup ограничен.
- §4.16: generation/schema/installed-state/manifest/readiness/last-good/rollback сравнены со спецификацией.
- §4.17: crash boundaries и сила тестов; callback interruption не равно process death.
- §4.18: whole-directory host libexec rollback безопасен только при exclusive ownership; manifest scope — install condition, не prune policy.
- §4.19: persistent files, secrets, derived generations, runtime coordination и external paths.
- §4.20: product admin vs panel operations; Broker target; Xray read-only.
- §4.21: точный status/start/stop/restart contract, idempotency, timeout/re-read, ownership, Broker integration и update isolation; исходный StandaloneSystemd contract нужно согласовать с платформенным service manager.
- §4.22: отдельная installation registration и fail-closed identity verification; exact install/data paths/unit ещё открыты.
- §4.23: root daemon v1, /opt/etc/doh-health-monitor как common base, libexec не гарантирован, run может иметь platform-specific physical path, service manager отдельный.

## 13. Сводный список открытых вопросов

### Каталоги и identity
1. /opt/etc/doh-health-monitor — физический корень всего продукта или только config/state? Текущая схема предполагает общий root; проверить семантику на target systems.
2. Какие каталоги реально находятся под ним? Будет ли run/ внешним ephemeral path?
3. Разделять ли config/ и data/? Какие конкретно файлы где?
4. Где installation registration, installed/update state, Telegram registration, last-good и generation backups?
5. Какой единственный источник истины для path resolution (registration, CLI, env, config)? Установить precedence и reject ambiguous overrides.
6. Какие платформы реально входят в first release и каковы filesystem/mount options/ABI?
7. Могут ли bin/ и libexec/ исполняться из выбранного места на каждой платформе?

### Службы и привилегии
8. Какой service manager поддерживается на каждой платформе первой поставки (systemd/procd/Entware scripts)?
9. Root для daemon — принято; отдельно определить Bot/Broker/installer identities.
10. Каково точное имя main service и как доказывается ownership, не только по имени?
11. Одна установка на host — жёсткое ограничение? Если нет, namespace paths, units, sockets, locks, accounts, registration.

### Транзакции и release
12. Какой non-ZIP release artifact и как installer проверяет build/release/config-generation identity и hashes?
13. Какие минимальные metadata реально потребляются installer/transaction engine? Не вводить manifest без consumer.
14. Как задаётся ownership/pruning host helpers? Текущий whole-directory snapshot требует exclusivity.
15. Как FreshInstall bootstrap/compensation journal сосуществует с frozen v1 UpdateState?
16. Как мигрировать plugin install, сохранив config, secrets, Telegram registration и исключив double service/port ownership?

### Data/admin/sidecars
17. Первичная карта ресурсов добавлена в tracker §4.24: release tree, persistent data, derived generations/cache, transaction/recovery artifacts, host resources, ephemeral resources и logs классифицированы. Остались platform filesystem/mount/service-manager checks и точные owner/modes/retention.
18. Telegram durable activation journal, secret path, StateDirectory migration/retention/uninstall.
19. Admin/Broker negative tests: нет panel CLI/API/token/Host/cwd fallback.
20. Xray read-only tests и единый service identity для SSH/Web UI.
21. Точный product-owned service set; старые 7 snapshot units/4 active-state units не являются целевым списком по умолчанию.

### Проверки
22. Завершить S0-04 forward crash matrix и Stop/Start regression.
23. Platform filesystem/executable/service-manager tests.
24. VPS acceptance: owner/modes, service transitions, daemon-reload equivalent, process crash/reboot, UDP/TCP DNS E2E.
25. Map full CI workflow jobs to guarantees and confirm current HEAD results.

## 14. Протокол дальнейшей работы

1. В начале существенной repository-задачи читать этот индекс.
2. Читать релевантные разделы нормативного tracker и product spec; индекс не заменяет их.
3. Для implementation claims повторно получать актуальные исходники и тесты; индексные source observations могут устареть.
4. Перед изменениями проверять current branch/head и CI state.
5. Разделять: user-confirmed decisions, observed code behavior, proposed target contracts, open questions, tests/results.
6. Сохранять все возможности продукта, пока пользователь явно не разрешил изменение поведения.
7. Делать связанные изменения цельными пакетами, без ненужных micro-fixes.
8. Сначала обновлять основной tracker (нормативное решение/статус), затем этот индекс.
9. Записывать exact changed files, commit SHA, CI run ID и conclusion. Не выдавать in-progress workflow за success.
10. Summary не является доказательством поведения исходников; перед кодовыми изменениями inspect actual code.

### Ключ для быстрого восстановления контекста

- GOAL: standalone DoH Health Monitor; убрать зависимость от среды распространения, сохранить функции.
- BRANCH: experiment/rust-quad-doh-integration only.
- NO PANEL: никаких LucX/Plugin Manager API, token, Host, cwd/process discovery, autostart, adapters или modes.
- XRAY: external; read-only diagnostics; routing настраивает оператор.
- V1 DAEMON: root.
- INSTALL LAYOUT: user confirmed versioned releases/<build-id>/ plus atomic current symlink and independent recovery/; exact physical paths still open. Earlier /opt/etc/doh-health-monitor is only a direction, not a frozen path.
- LIBEXEC: logical directory only; execution verify per platform.
- PLATFORMS: first standalone v1 baseline is Ubuntu 24.04.5 LTS x86_64 + systemd; OpenWrt/Entware are out of v1 scope.
- PACKAGE: no ZIP.
- FIRST INSTALL: FreshInstall; no pre-ZIP baseline/adoption assumption.
- UPDATE: replace binaries; migrate config only if needed; preserve data.
- STATE: installed-state/update-state v1 frozen; separate installation registration.
- BACKUPS: package archive != last-good != config generation backup != config.json.bak; none is a full user backup.
- MANIFEST: root manifest.json is Plugin Manager artifact; build-manifest.json is actively consumed by transaction.rs for build/config identity and satellite integrity/install. Preserve its transaction role and adapt plugin-coupled schema/targets to standalone; do not remove it without replacing consumers.
- TELEGRAM/BROKER: preserve as product capabilities; opt-in; durable ownership journal before side effects; Bot least privilege, Broker restricted root.
- TRANSACTION: pending state before side effects; readiness before commit; validate snapshot before destructive rollback; one transient readiness retry; fail closed on terminal recovery failure.
- TESTS: forward crash matrix, commit/rollback boundaries, Stop/Start preservation, FreshInstall/uninstall fault injection, target platform/VPS E2E.
- RULE: never claim source/CI/test success without current evidence.


## 15. Новая инвентаризация ресурсов и путей (§4.24)

- Tracker §4.24 добавлен в commit `67baba33a57b811c6184fae61f85a7aa369e79c7`; S0-11 status row обновлён в `aa9c35c01ffd74096d80753cc7dfbfbdd423bf50`.
- Первичная карта основана на актуальных исходниках ветки, а не только на прежних заметках.
- Классы ресурсов: release tree; persistent product data; derived/runtime data; transaction/recovery artifacts; host resources; ephemeral runtime resources; logs.
- Data root сейчас смешивает: `config.json`, DNS input files, config recovery copies, frozen `installed-state.json`/`update-state.json`, lock/PID, Smart Hosts builder state/source catalog, GitHub token, SRC/SmartDNS immutable generations/pointers, compatibility mirrors и caches.
- Текущий `last-good` находится отдельно в `/var/lib/doh-health-monitor/last-good` и включает release snapshot + host helpers + systemd units; нельзя перемещать его внутрь заменяемого release tree без сохранения recovery availability.
- Текущий package archive создаётся в `<release-root>/backup/dhm.gen-<generation>.tar.gz`, исключает `data/`, `backup/`, `plugin.log`; это внутренний package/update artifact, не пользовательский backup.
- Telegram registration, Telegram long-poll offset, Telegram secret/config, Broker socket и service units — отдельные ресурсы; не объединять их схемы с installation registration.
- `/opt/etc/doh-health-monitor` остаётся направлением общего корня, но не утверждено одновременно как install root, executable root, persistent data root и runtime root. `/opt/etc` нельзя считать исполняемым/постоянным без проверки mount options и платформ.
- S0-11 теперь **в работе**: первичная инвентаризация сделана, platform filesystem/mount/service-manager checks и согласование точных путей/прав остаются.
- Код не изменялся. Документация — только tracker и этот индекс.

## 16. Подтверждённая платформенная граница первой версии (§4.25)

- Пользователь подтвердил: первая standalone-версия — **только обычный Linux x86_64**.
- OpenWrt и Entware не входят в критерии первой версии; 'procd' и Entware init adapters сейчас не проектируются.
- Ранее обсуждавшееся единое направление каталогов для Entware/OpenWrt/Linux не означает, что все эти платформы должны поддерживаться в первом релизе.
- Не считать автоматически выбранными: конкретный дистрибутив/версию, 'systemd', 'glibc'/'musl', минимальные системные зависимости или физические каталоги.
- Текущий release builder с 'x86_64-unknown-linux-musl' сам по себе не доказывает совместимость с произвольным Linux x86_64.
- Следующий шаг: определить минимальную Linux target environment, затем проверить ABI, service manager, executable/persistent/runtime filesystem properties, mount options, ownership/modes, atomic rename/fsync и reboot persistence.
- После проверки зафиксировать physical layout и lifecycle; OpenWrt/Entware вынесены за пределы Stage 0 первой версии.
- Нормативный источник: tracker §4.25. Код не изменён этим решением.

### Baseline первой standalone-версии

- Пользователь подтвердил **Ubuntu 24.04.5 LTS x86_64 с systemd** как baseline первой standalone-версии.
- Это исходная среда разработки, сборки и acceptance-проверок, а не заявление о поддержке любого Linux x86_64.
- ABI/runtime dependencies, минимальные версии системных компонентов, пути, mount options, permissions, atomic rename/fsync и crash/reboot recovery ещё требуют проверки.
- Нормативный источник: tracker §4.25.5.


## 17. Versioned release architecture and transaction specification (§4.26)

- User explicitly confirmed: standalone v1 uses immutable versioned release directories `releases/<build-id>/` and an atomically switched `current` symlink.
- Stable installation identity (`install_root`) is distinct from active release root. Never derive install_root from `current_exe()`: Linux may expose the physical executable path inside the resolved release directory.
- `current` is constrained to a verified release directly under this installation's `releases/`; temporary symlink + atomic rename/replace + parent-directory fsync. Exact filesystem behavior must be tested on Ubuntu 24.04.5.
- Recovery executable remains outside releases/current and must be usable if current is missing, malformed or points to an uncommitted release.
- Persistent product data, installation registration, transaction state, last-good metadata and secrets remain outside immutable release directories; exact physical paths are still undecided.
- Update flow: resolve identity; validate candidate manifest/hashes; stage and fsync; atomically publish immutable release; persist transaction intent before service side effects; quiesce previously active product services; migrate config only if required with generation backup; atomically switch current; restart previously active services; readiness; durable commit; only then permit retention/GC.
- A running process does not change executable when current switches; controlled restart is required. Recovery uses previous/target build IDs and durable transaction state, not symlink value alone.
- Rollback switches current back to verified previous release; restores config generation and changed host resources as required; restores prior service activity and verifies readiness. FreshInstall has no previous release and must not fabricate last-good.
- Last-good transitions from a mandatory full release-tree copy to a durable reference to an accepted immutable release plus snapshots of host-owned resources that actually change during update. Backward compatibility with existing snapshots must be designed before migration.
- FreshInstall is a separate bootstrap transaction with durable intent/ownership checkpoints before side effects; compensation removes only resources created by that bootstrap.
- Existing InstalledState/UpdateState structs are frozen strict v1 payloads (`deny_unknown_fields`): do not add fields. New transaction/bootstrap metadata requires a separate versioned schema and explicit old/new recovery compatibility.
- Critical correction: `build-manifest.json` is consumed by current Rust Core transaction code to validate build identity/config generation and satellite artifacts. Preserve that consumer contract while adapting plugin-specific satellite schema/targets; root `manifest.json` and ZIP remain Plugin Manager artifacts.
- `satellites_build_id` currently does not represent a full release inventory; commit-time logic checks for one helper file. Do not reuse it as standalone release identity without redesign.
- GC must never remove active, pending target, previous/last-good, or process-in-use releases. Stop/Start without update must not switch current or mutate release/state/backup/config generation.
- Normative specification: tracker §4.26. It records confirmed architecture plus target contract and open decisions; it does not mean code is implemented.
- No source code changed. Tracker updated first, then this index. Docs CI status must be checked for the resulting commits before claiming success.

### Immediate follow-up
1. Inspect remaining transaction/recovery functions and tests against §4.26; map every current fixed-root assumption to install_root, active_release_root, persistent roots or recovery root.
2. Design versioned transaction/bootstrap state schema and exact crash-reconciliation algorithm without changing frozen v1 structs.
3. Map each current build-manifest satellite to release-owned vs host-owned standalone artifact; identify every consumer before schema adaptation.
4. Reconcile last-good snapshot format and backward-compatible recovery transition.
5. Complete S0-11 path/filesystem contract and S0-12 systemd/privilege contract before code implementation.


## 18. Transaction engine functional map (§4.27)

- Main tracker §4.27 now contains the function-level map of current `rust-core/src/transaction.rs`, its responsibilities, main.rs call sites, semantics to preserve, plugin-specific assumptions to remove, and remaining maps.
- This is additive to existing §4.12 (transaction sequence/adoption), §4.17 (failure matrix), §4.18 (satellite/host ownership), §4.22 (installation identity) and §4.26 (target versioned-release architecture). Do not duplicate those specifications; cross-reference them.
- Current transaction responsibilities are grouped into: installation/package identity; build manifest validation; filesystem/security primitives; config-generation migration; systemd service lifecycle; satellite deployment; last-good integrity/snapshot; durable installed/update state; update orchestration; readiness/commit; rollback/external recovery.
- Core call sites are in main.rs: recovery CLI; daemon data-dir bootstrap and validation; startup_gate before workers; re-exec after rollback; readiness and commit in normal and setup-mode startup.
- Critical integration boundary: transaction.rs cannot be made standalone in isolation. main.rs still requires LUCX_PLUGIN_DATA and retains the LucX event socket listener; these are separate runtime dependencies to remove, not merely path aliases.
- Preserve transaction invariants: recovery before candidate metadata validation; durable intent before side effects; restore only previously active services; config-generation backup before migration; validate recovery input before destructive restore; atomic publication/fsync/ownership checks; idempotent retryable recovery.
- Plugin-specific assumptions include current_exe-derived plugin_root, overlay/adoption, five fixed satellite destinations/scopes, legacy host paths/unit names, package-tree snapshot model, and the weak satellites_build_id commit heuristic.
- The function map is an inventory of current implementation, not a standalone implementation claim. No Rust source, scripts or workflow files changed.
- The five remaining maps have now been completed and fixed in tracker §§4.28–4.32: satellite consumers/ownership; path/filesystem operations; state readers/writers/compatibility; systemd/privileges; builder/release artifact graph.
- Docs CI for the preceding index commit 8060b783df26a78ac120674aca75abb5d05a05fe (run 53202071213) was subsequently verified as success.


## 19. Satellite artifact consumer and ownership map (§4.28)

- Main tracker §4.28 traces all five current build-manifest satellite entries through builder, transaction installer, management script, Broker/Bot, systemd units, registration, backup and cleanup.
- The five entries are not five equivalent "Telegram satellites": management script is a mixed admin/lifecycle surface; package backup is always-scoped; cleanup is a plugin-root disappearance watcher; Bot and Broker are optional product services.
- Recovery executable is a separate host-level artifact published from the Core binary, not one of the five manifest entries. Management script is also copied separately for legacy host consumers.
- Current Bot is unprivileged and reads a protected token/allowlist config; Broker runs root with restricted capabilities and enforces Unix peer UID/allowlist/deadline/output/process-group controls. Preserve these security boundaries while replacing LucX lifecycle calls.
- Current Broker lifecycle operations call plugin-management CLI paths backed by LucX API. Its settings operations call Core CLI with LUCX_PLUGIN_DATA and drop privileges. Both are migration points; no optional panel adapter is allowed in standalone.
- Cleanup watcher interprets repeated missing plugin-root checks as uninstall and may remove units, binaries, users/groups and registration. Do not carry this trigger into standalone; move ownership-safe cleanup into explicit uninstall transaction/journal.
- Daily package archive is distinct from last-good and generation backup; it excludes data/, backup/, plugin.log, verifies the archive and retains one generation-specific package archive. Preserve this distinction; whether the timer remains mandatory in standalone v1 is still open.
- Proposed placement: Core/Bot/Broker and suitable runtime helpers are candidates for immutable release ownership; units, registration, runtime socket, protected secrets and recovery are installation/host-owned. Exact path/layout is not frozen by this map.
- Remaining maps: all path/filesystem operations; state readers/writers and compatibility; systemd/privilege inventory; builder/workflow/release artifact graph.
- Tracker §§4.18 and 4.27 remain authoritative for previously mapped unit/satellite lifecycle and transaction engine; §4.28 adds the cross-component consumer graph and preliminary disposition.


## 20. Existing path/data inventory cross-reference

- The file-by-file runtime/data/host path inventory was already documented in tracker §§4.19 and 4.24.
- Transaction-specific path dependencies are cross-referenced in §4.27; satellite/external component paths and consumers in §4.28.
- The additional path resolver, target root classes, operation durability matrix and containment requirements are completed in tracker §4.29 (summarized in index §21).
- Physical paths remain open until S0-11 validates Ubuntu 24.04.5 LTS x86_64 filesystem/mount/permissions semantics. No path is frozen from the legacy plugin layout.


## 21. Filesystem roots and operation semantics (§4.29)

- Tracker §§4.19 and 4.24 already contain the file-by-file runtime/data/host path inventory. New §4.29 adds the path-source map, target semantic root classes, operation durability matrix and path containment requirements; do not duplicate the original inventories.
- Current path sources are fragmented: current_exe()/bin/.., LUCX_PLUGIN_DATA, data_dir-relative paths, transaction absolute constants, shell constants, systemd Environment/ExecStart arguments, Bot environment and Broker CLI arguments. Standalone needs one validated installation context.
- Target semantic classes: stable install root; immutable release root; persistent config/data; durable transaction/state; independent recovery root; ephemeral runtime root; host-owned resources; separate package archive storage. Physical path names remain open pending Ubuntu 24.04.5 filesystem/mount validation.
- Important durability finding: transaction::atomic_write(), config_sources::atomic_write_limited() and atomic_replace_regular_file() use sibling temp + file sync + rename + parent-directory sync. config_sources::atomic_create() instead publishes a no-overwrite default via hard-link and removes the temp; it has no explicit parent-directory fsync. Audit this difference before FreshInstall durability claims.
- Preserve no-follow/special-file checks, same-filesystem atomic publication, parent fsync for durable entries, ownership/mode enforcement and idempotent recovery. Cross-filesystem rename must fail closed; no copy/delete fallback for current switch.
- Daemon lock/PID, config lock, Broker socket, Bot runtime bind and other transient objects are not persistent user data or release artifacts. Keep their lifecycle/identity separate.
- Current cleanup watcher treats missing plugin root as uninstall; standalone removal must be explicit, journaled and ownership-driven.
- Tracker §4.29.5 lists path resolver, filesystem acceptance and fault-injection prerequisites. No physical path is frozen by this map.

## 22. State readers/writers and compatibility map (§4.30)

- Tracker §4.30 maps current state/metadata artifacts to their writers, readers, semantics and standalone disposition, plus the current update-state transition table.
- Artifacts covered: build-manifest.json, config-schema.json, frozen installed-state.json and update-state.json, last-good/integrity.json, config.json.gen-1.bak, config.json.bak, Telegram registration, Telegram secret config, Bot update offset, status-api.token and daily package archive.
- InstalledState/UpdateState are strict frozen v1 payloads (deny_unknown_fields). Do not extend them; new standalone installation/transaction/bootstrap metadata requires separate versioned schema and explicit old/new recovery compatibility.
- Current update ordering: prepared intent before side effects; stop services; install satellites; generation backup; migration; restart prior active services; readiness_pending; one durable readiness retry; commit writes installed-state then committed update-state then rotates last-good.
- Rollback validates complete snapshot before destructive changes, restores package/host/config/installed state and prior service activity, then records rolled_back. External recovery intentionally does not consume the readiness retry.
- Telegram registration is optional component ownership metadata, not installation registration. It is currently written after multiple activation side effects and lacks durable per-resource checkpoints.
- Bot update offset is persisted before command side effects, intentionally giving at-most-once handling. Do not silently change this guarantee.
- satellites_build_id is not a full inventory identity; commit currently infers it from existence of one helper file.
- Daily package archive, last-good, config-generation backup and Web UI config.json.bak are distinct artifacts; status-api.token is a regenerated runtime credential, not the Telegram Bot secret.
- New standalone schema, transition invariants and recovery compatibility remain design work. No source changes.
## 23. Systemd unit and privilege map (§4.31)

- Tracker §4.31 maps current unit origins, transaction treatment, privilege/sandbox boundaries and standalone requirements.
- Current repository has no checked-in systemd unit files/templates. Unit contents are generated by plugin-management.sh for Telegram activation and daily package backup; main daemon lifecycle is currently external/plugin-manager-owned.
- transaction.rs lists seven snapshot unit names but tracks active state for only four: Bot, Broker, cleanup timer and backup timer. Cleanup/backup oneshots are checked for quiescence, not active-state restoration. Main daemon is not in this satellite list.
- panel-autostart unit must be excluded from standalone; cleanup disappearance watcher must be replaced by explicit uninstall; healthcheck and daily backup timer inclusion remain decisions.
- Main daemon root is confirmed for standalone v1. Telegram Bot remains unprivileged with no capabilities and read-only secret mount. Broker is root with restricted capabilities and Unix peer UID/socket group controls; review exact capabilities after removing LucX lifecycle calls.
- Current activation has partial-side-effect windows: accounts/config/files/units are created before durable registration; then daemon-reload, enable and start/restart. Standalone activation/bootstrap needs durable intent and per-resource ownership checkpoints before side effects.
- Current update captures/restores only prior active service state; preserve active vs enabled distinction. Validate unit fragment, MainPID, cgroup and executable identity before operating on host units/processes.
- Ubuntu 24.04.5 LTS + systemd is the accepted baseline; exact unit set, unit names, hardening, healthcheck and daily archive timer still require decisions/tests. No unit/source files changed.
## 24. Builder, workflow and release artifact graph (§4.32)

- Tracker §4.32 maps build inputs, toolchain/target flags, executables, scripts, manifests, ZIP staging, test gates and CI artifact upload.
- Current builder is a plugin ZIP builder: version/id are coupled to root manifest.json, README and management menu; it stages three binaries, four scripts, config-schema.json, root manifest.json and generated build-manifest.json; it uploads no standalone installer/release.
- Target is x86_64-unknown-linux-musl with -C target-cpu=x86-64 and generic x86-64 CFLAGS. No ELF INTERP is checked for Core/Broker/Bot; explicit readelf -n ISA baseline scan currently checks only main Core, not Broker/Bot.
- Important correction: builder script comments out runtime host/emulator smoke and preservation checks, but rust-core.yml runs runtime E2E and host-state preservation as later workflow steps. These checks are in the whole workflow, not inside the builder.
- CI runner is ubuntu-latest, not pinned to Ubuntu 24.04.5 LTS; actual baseline acceptance remains required. Live Quad9 benchmark is best-effort, not a gate.
- Workflow uploads ZIP + SHA-256 as an Actions artifact (30-day retention); it does not publish a GitHub Release or standalone artifact. Current ZIP is written directly at final dist path, so standalone publication should stage/validate then atomically publish.
- Existing plugin-specific version coupling, root manifest, ZIP assertions, cleanup watcher, satellite targets and stale systemd path filters must be replaced only alongside standalone equivalents.
- No source/build/workflow changes. Main tracker §4.32.4 lists implementation prerequisites.
## 25. Stage 0 cross-component maps completed

- Tracker §4.27 records the function-level transaction engine map.
- Tracker §4.28 records all five satellite artifacts and their actual consumers/ownership lifecycle.
- Tracker §4.29 maps path sources, semantic filesystem roots, durability differences and path containment requirements; physical paths remain open.
- Tracker §4.30 maps state readers/writers, update transitions, frozen legacy schemas and recovery compatibility constraints.
- Tracker §4.31 maps current systemd units, active/enabled semantics, service ordering, privilege boundaries and hardening.
- Tracker §4.32 maps builder inputs, three executables/four scripts, manifests, ZIP packaging, CI test gates and artifact upload. It corrects two important points: runtime E2E and host preservation run later in the workflow; explicit ELF ISA-note baseline validation currently checks only Core, while no-INTERP checks cover all three binaries.
- Tracker §4.27.6 now marks this map set complete. This means current implementation inventory is complete enough to proceed to target contract design; it does not mean open physical paths, state schema, unit set, optional components, installer format or test acceptance decisions are already resolved.
- All changes in this map sequence are documentation-only. No Rust source, shell script, workflow or runtime configuration was modified.
## 26. Общий product root и переносимый filesystem layout (§4.33)

- Принято направление: единый default product root `/opt/etc/doh-health-monitor/` для standalone Linux/OpenWrt/Entware; первая поставка по-прежнему только Ubuntu 24.04.5 LTS x86_64 + systemd.
- Принцип размещения: максимально возможное число продуктовых файлов держать внутри общего root. Вне него оставлять только host integration artifacts, которые требует ОС/init manager (systemd/procd/init units, системные account records, системный журнал или обязательный volatile runtime).
- Предварительная логическая структура: `releases/<build-id>/`, `current`, `recovery/`, `config/`, `data/`, `state/`, `runtime/`, `backup/`, опционально `logs/`. Это роли для дальнейшей file-by-file классификации, не замороженный перечень каталогов.
- Recovery executable по умолчанию планируется в `<product_root>/recovery/`, вне immutable releases; прежнее предложение `/usr/libexec/doh-health-monitor` не является target default.
- Installation registration предварительно переносится из §4.22 FHS-кандидата `/var/lib/doh-health-monitor/installation.json` в `<product_root>/state/installation.json`; identity и frozen InstalledState/UpdateState schemas сохраняют прежние ограничения.
- Runtime предпочтительно размещать в общем root, если это совместимо с boot cleanup, socket permissions, sandboxing и path-length limits. `/run` остаётся исключением только при доказанном требовании системного менеджера.
- Обязательные acceptance gates: parent/root ownership, executable mount (noexec => явный fail, без скрытого fallback), same-filesystem staging/current atomic switch, rename + fsync durability, reboot/runtime cleanup, socket path length, recovery при повреждённом current, secret permissions, update/rollback/GC.
- Для OpenWrt/Entware общая структура должна переиспользоваться; platform adapters ограничиваются init/system integration и требованиями ОС. Это не означает, что эти платформы уже поддерживаются или прошли тесты.
- Окончательная классификация файлов, права, optional logs/archive, configurable root и исключения из product root остаются открытыми. Это target contract; source/installer/units/workflow не менялись.


## 27. File ownership matrix and last-good copy decision (§4.34)

- Tracker §4.34 maps current package/runtime/config/data/state/host artifacts to their writers, readers, target ownership class, update/rollback behavior and deletion authority.
- User approved excluding the legacy daily package archive, `plugin-backup.sh` and daily timer from standalone v1. No user-facing backup/restore feature is introduced.
- User clarified that a permanently retained previous build tree is unnecessary: immediately before update, snapshot the validated current working release into last-good; then stage/activate the new release. Keep one verified last-good copy until the next update replaces it, and only publish replacement after full validation. Do not keep build A as a second permanent immutable release solely for rollback.
- This revises the earlier proposal that last-good merely references an immutable release. The v1 target is an independently verified copy of the previous release tree plus only the host-owned resources the update may change. It excludes config, data, runtime, secrets and logs.
- Active release remains under `releases/<build-id>/`; previous accepted build is held in last-good. FreshInstall has no previous build and must not fabricate last-good. Recovery executable remains outside current/release.
- Matrix covers Core/Broker/Bot, build-manifest/config-schema/default seeds, excluded Plugin Manager manifest and legacy scripts, config and secrets, Smart Hosts/SRC/SmartDNS data, Telegram offset/registration, installation/transaction state, runtime credentials/socket/PID/locks, systemd units/users/groups, recovery, diagnostics and logs.
- Exact physical paths, modes/UID/GID, Bot optional packaging, healthcheck retention, source-generation GC and last-good crash/disk-space acceptance remain open. No source/scripts/units/workflow changed.


## 28. Matrix review and staging cleanup contract (§4.35)

- Tracker §4.35 records the completeness/consistency review of §4.34; it does not change the agreed product scope.
- Temporary build-A/build-B directories are transaction-owned staging workspaces, not permanent releases or last-good. Remove them only after durable commit/terminal state and reference checks; retain them while recovery is required.
- After successful readiness/commit, remove old release A from releases/ only after proving no process/unit references it. The verified A copy remains in last-good until the next update safely replaces it.
- Copying a published immutable release into last-good does not itself require stopping daemon/readers. Stop only services required for host-resource changes, config migration or the controlled current switch.
- Clarified backup scope: no daily package archive and no user-facing product backup/restore in v1. Retain last-good update rollback, config-generation migration backup and Web UI config.json.bak as distinct internal recovery mechanisms.
- Legacy panel-supervisor/panel-diagnostic statements in early inventory are observations of old implementation, not standalone requirements; no panel adapter/mode is permitted.
- Last-good payload + integrity metadata publication still needs a concrete crash-safe representation in B; no two-step non-atomic publication. Recovery executable stays independent of candidate/current releases.
- Review is complete; next design package B covers versioned standalone installation, bootstrap and transaction state schemas, transitions and crash reconciliation. No source/scripts/units/workflow changed.


## 29. B — standalone state/bootstrap/transaction schema proposal (§4.36)

- Tracker §4.36 proposes separate versioned installation registration, FreshInstall bootstrap journal, host ownership journal, update transaction journal and last-good snapshot metadata/pointer.
- Installation registration target is product-root/state/installation.json under the agreed /opt/etc/doh-health-monitor root; stable identity is separate from active release identity.
- Active release source of truth is the validated current symlink plus its build-manifest; avoid a second competing active-build pointer without an atomic protocol.
- FreshInstall has its own intent/checkpoint/compensation journal and no fabricated last-good. Update journal records previous/target identities, last-good snapshot ID, service active+enabled state, config migration backup, host resource changes and bounded readiness retry.
- Last-good is a verified independent copy of A plus only changed owned host resources. Proposed crash-safe publication: immutable snapshot directory + integrity inventory + atomically replaced current pointer; old snapshot remains until pointer and journal reconcile.
- Temporary build-A/build-B staging trees are transaction-owned and retained while state is non-terminal; successful commit cleanup removes them and old release A only after process/unit/reference checks.
- Recovery compatibility is a hard gate: independently located recovery executable must understand the new and immediately previous journal schema before the transaction writes it; main unit runs recovery before Core.
- Current source inspection confirms frozen strict plugin-era InstalledState/UpdateState payloads and current_exe-derived plugin_root/LUCX_PLUGIN_DATA assumptions; standalone state must not extend frozen payloads or retain panel coupling.
- B remains a proposal. Open decisions include data_root derivation, exact unit set, recovery protocol/version compatibility, ownership fingerprints, terminal journal retention, recovery-of-recovery and disk-space preflight. No source changes.


- Recovery upgrade ordering clarification: write the update intent in the currently supported journal format first; snapshot the old recovery executable; stage and self-check the candidate recovery; atomically publish it; only then advance to a newer transaction schema. The new recovery must read the on-disk and immediately previous standalone journal formats. This removes the circular dependency where a new journal would otherwise be written before the recovery capable of reading it is installed.


- S0-07 was reconciled with §4.36: registration path is product_root/state/installation.json under /opt/etc/doh-health-monitor, with stable product_root and current-based executable path; old /var/lib registration path is not the standalone target. Frozen plugin-era InstalledState/UpdateState are not expanded or treated as standalone source of truth; §4.36 defines the separate standalone journals.
