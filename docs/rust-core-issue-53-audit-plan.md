# Rust core: аудит и план исправлений для PR #52

## Область работ

- Репозиторий: `agentnht/doh-health-monitor`.
- PR: #52, ветка `experiment/rust-core`, base `main`.
- Исходная точка проверки: `63d27f110622701451897435cf5b4f2b0ac94664`.
- Первый кодовый commit в рамках этого этапа: `8e75e58fa220adb68c4ba5c279ccddf2e344b0c9`.
- Все изменения выполняются в рамках PR #52. PR остаётся Draft/open; `main` и production Go runtime не меняются.

Пользователь разрешил менять только код. Существующую документацию не редактировать. Этот файл — единственный новый MD-файл аудита/плана, разрешённый для добавления в `docs/`.

## Реестр патчей из Issue #53

### 1. Release: создать dist до записи ELF notes

**Файл:** `scripts/build-rust-core-release.sh`

**Найденная проблема:** скрипт выполнял
`readelf -n "$BIN" > "$ROOT/dist/elf-notes.txt"`
до создания каталога `dist`. При чистом checkout каталог отсутствует, поэтому перенаправление shell завершается ошибкой до запуска `readelf`.

**Изменение:** перед записью ELF notes добавлен `mkdir -p "$ROOT/dist"`.

**Commit:** `8e75e58fa220adb68c4ba5c279ccddf2e344b0c9`.

**Проверка:** Rust CI run [49089040772](https://github.com/agentnht/doh-health-monitor/actions/runs/49089040772) успешно выполнил canonical release script на чистом checkout: перед запуском `dist/` отсутствовал; сборка release-layout archive и smoke-test извлечённого архива прошли.

### 2. HTTP: `/healthz` не должен зависеть от медленных клиентов

**Файл:** `rust-core/src/http_server.rs`.

**Подтверждённая проблема:** принятые соединения напрямую попадали в пул из 16 блокирующих HTTP-воркеров. Клиент, который не завершал заголовки, удерживал воркер до таймаута; при большом числе таких клиентов `/healthz` задерживался или переставал отвечать.

**Изменение:** чтение header phase перенесено в единый цикл `poll(2)`. Ожидающие соединения ограничены 256; при переполнении закрывается самое старое. Заголовки имеют дедлайн 5 секунд. Полностью буферизованные GET/HEAD `/healthz` обслуживаются в accept-loop; остальные запросы передаются воркерам вместе с уже прочитанными байтами.

**Regression tests:** 300 медленных соединений не должны блокировать `/healthz`; зависший header закрывается по дедлайну; заголовки, поступающие частями, по-прежнему обслуживаются.

**Commit:** `72e83c7e629b5dde3245215e07495be848ccea36`.

**Статус:** исправление внесено; Rust CI run [49089040772](https://github.com/agentnht/doh-health-monitor/actions/runs/49089040772) успешно прошёл все три regression tests и остальные Rust CI stages.

### 3. SERVFAIL cache: привязать к опубликованному состоянию selection

**Файл:** `rust-core/src/active_doh_service.rs`.

**Найденная проблема:** failure cache сейчас индексируется только DNS cache key, хранит SERVFAIL на одну секунду и не содержит selection generation / идентификатора опубликованного состояния. Чтение failure cache происходит до и после single-flight; запись — после исчерпания upstream candidates. Снимок resolver selection читается отдельно, но failure cache не привязан к нему.

**Изменение:** добавлен `FailureScope` с `config_generation` и `selection_generation`; чтение кэша допускается только при точном совпадении области. Кэшированный SERVFAIL восстанавливает регистр вопроса текущего клиента.

Дополнительно при переносе исправлен пограничный случай: `config_generation` хранится непосредственно в `ResolverSnapshot`, а не выводится только из выбранного кандидата. Поэтому смена конфигурации инвалидирует запись и при отсутствии выбранного DoH.

**Regression tests:** область кэша проверяется при смене каждого поколения; отдельно проверяется восстановление регистра.

**Commits:** `04197dc9831ee29e1c3cd7935eae5dd060ad0d14`, `2b82cda987d3a9aea43a8a301c07ce7f966ec90f`.

**Статус:** исправление внесено; Rust CI run [49089040772](https://github.com/agentnht/doh-health-monitor/actions/runs/49089040772) успешно прошёл `cargo check`, unit tests и Clippy.

### 4. Lifecycle/selection/health/reload logging

**Предполагаемая область:** `rust-core/src/main.rs`, `rust-core/src/active_doh_service.rs`, возможно `rust-core/src/active_doh_selector.rs`.

**Текущее состояние:** общий logger уже добавляет RFC3339 UTC timestamp и level и пишет в stderr. В коде уже есть отдельные события для ошибок runtime, Web UI shutdown, LucX event socket, Smart Hosts Builder и некоторых reload/selection действий. Требуется проверить полноту и согласованность событий с patch 0004.

**План проверки/исправления:**
1. Сверить полный перечень lifecycle, selection, health и reload событий с патчем.
2. Добавить недостающие структурно понятные INFO/WARN/ERROR события в точках перехода состояния, а не в циклах опроса.
3. Не логировать секреты, токены, полные DNS payloads или чувствительные пользовательские данные.
4. Исключить дублирование и чрезмерный шум; сохранить однострочный формат текущего logger.
5. Добавить unit tests на формат/наличие событий там, где это возможно без нестабильных временных ожиданий.

**Изменение:** добавлены события START/CONFIG/READY/STOP, публикации ActiveDoH selection, переходов upstream health, reload, CHECK_EXECUTOR и Smart Hosts Builder. Формулировки событий выбора/здоровья вынесены в чистую функцию с unit tests; logger очищает CR/LF.

**Commits:** `836c570074887173b8b9964f6883537d2bf131ac`, `15bb2bb09245857cbc1060299cbf358f70b52f5e`, `d47babf2bccb32efec46a3b59e0a4816ae14e572`, `a7affee44b9e5de9851b76e9f61284d935f97f74`.

**Статус:** внесённые lifecycle/selection/health/reload события прошли Rust CI run [49089040772](https://github.com/agentnht/doh-health-monitor/actions/runs/49089040772). Это не закрывает полный Go logging parity: в исходном аудите отмечено ориентировочно 30 из ~107 Go-событий; подробности кэша, ссылки на source commits и события миграции кэша не перенесены. Это отдельный остаточный объём, не входивший в четыре патча Issue #53; перед реализацией нужен инвентарь событий с разделением Go-specific и обязательных для Rust диагностических событий.

## Последовательность выполнения

1. Сверка всех четырёх патчей с актуальным кодом завершена; патчи перенесены в соответствующие Rust-файлы и release CI.
2. Regression tests из патчей перенесены вместе с изменениями.
3. Rust CI на HEAD `525a075a8dc0af1e6e88d218dd5f928015621b68` завершился success: `cargo fmt --check`, `cargo check --all-targets --locked`, `cargo test --locked`, `cargo clippy --all-targets --locked -- -D warnings`, Linux x86_64 musl build, daemon/Plugin Manager smoke, canonical release-layout build и оба archive smoke tests.
4. Go CI на том же HEAD завершился success: `go vet`, Go tests/coverage, race detector, fuzz/benchmark smoke, staticcheck, govulncheck и Linux amd64 test package.
5. Удалить шесть временных входных файлов отдельным commit; сохранить этот план и проверить итоговый diff PR #52.

## Исходные материалы Issue #53 и обязательная очистка

Пользователь временно разместил все шесть вложений Issue #53 в `docs/`, чтобы их можно было прочитать через GitHub API. Эти файлы являются только входными материалами аудита, не частью конечной документации или поставки.

**Обязательное завершающее действие:** после того как аудит и все четыре патча проверены, необходимые изменения перенесены в код, а результаты проверок зафиксированы, удалить из ветки `experiment/rust-core` все шесть временных файлов:

- `docs/rust-core-reaudit-63d27f1.md.txt`
- `docs/rust-core-patches-description.md.txt`
- `docs/0001-fix-release-create-dist-before-writing-ELF-notes-bui.patch.txt`
- `docs/0002-fix-rust-track-header-phase-connections-with-poll-2-.patch.txt`
- `docs/0003-fix-rust-scope-the-SERVFAIL-cache-to-the-published-s.patch.txt`
- `docs/0004-feat-rust-log-daemon-lifecycle-selection-health-relo.patch.txt`

Не удалять их до завершения сверки и не удалять другие файлы в `docs/`. После удаления проверить diff ветки и убедиться, что временные материалы отсутствуют. Удаление выполнить отдельным понятным commit в рамках PR #52.

Вложения теперь доступны через GitHub API в `docs/`; ограничение загрузчика `user-attachments/files` больше не блокирует аудит.

## Вопросы, не закрываемые серией Issue #53

Эти пункты выявлены повторным аудитом, но не относятся к четырём приложенным патчам. Не менять их без отдельного решения:

- **`scripts/build-release.ps1`**: в ветке Rust он переключён на вызов Rust release script через WSL и больше не выполняет прежние Go version checks, `go vet`, `go test` и сборку Go-бинарника. Требуется решение владельца: сохранять ли Windows Go release path параллельно с Rust.
- **Документальные расхождения**: `RUST_CORE_MIGRATION.md`, `RUST-GO-PARITY-MATRIX.md`, `README.md`. Существующие документы не редактировать в рамках текущего разрешения.
- **M1 (`groups.<g>.active_upstream`)**: конфликт нормативной спецификации и поведения Go as-built требует решения владельца спецификации.
- **Эксплуатационная приёмка**: custom/local CA, pinned Rust toolchain, реальная доставка LucX events, остановка при зависшем upstream и нагрузка на целевом VPS остаются непроверенными здесь.

## Текущие изменения

- `scripts/build-rust-core-release.sh`: `dist/` создаётся до первой записи; повторное создание убрано (`ab9a575e`).
- `.github/workflows/rust-core.yml`: канонический release script выполняется до создания `dist/` экспериментальным ZIP-шагом и предварительно проверяет отсутствие каталога (`b480dcde`).
- `rust-core/src/http_server.rs`: header-phase через `poll(2)`, быстрый `/healthz`, три regression tests (`72e83c7e`).
- `rust-core/src/active_doh_service.rs`: scope SERVFAIL по поколениям, регистр DNS-вопроса и логирование selection/health/reload (`04197dc9`, `2b82cda9`, `836c5700`).
- `rust-core/src/main.rs`, `lucx_events.rs`, `smart_hosts_builder.rs`: lifecycle и Builder logging (`15bb2bb0`, `a7affee4`, `d47babf2`).
- Все четыре патча перенесены. CI подтверждён: Rust run [49089040772](https://github.com/agentnht/doh-health-monitor/actions/runs/49089040772) и Go run [49089040756](https://github.com/agentnht/doh-health-monitor/actions/runs/49089040756) — success на HEAD `525a075a8dc0af1e6e88d218dd5f928015621b68`. PR #52 остаётся open/Draft. Уборка временных входных файлов выполняется отдельным commit.


## H9: сверка Go/Rust-журналирования

Сверка выполнена по исходному инвентарю H9 в `docs/rust-core-audit-report.md` и текущему коду ветки `experiment/rust-core`.

### Метод и количественная оценка

- Исходный аудит зафиксировал около **107 вызовов `logLine` в Go**: `main.go` — 41, `active_doh.go` — 10, `smart_hosts.go` — 28, `smart_hosts_builder.go` — 28.
- В текущем Rust найдено около **31 непосредственной точки вызова `crate::logging::emit`** в daemon/ActiveDoH/Builder-пути (около 12 в `main.rs`, 16 в `active_doh_service.rs`, 3 в `smart_hosts_builder.rs`; helper `publication_log_lines` формирует несколько сообщений). Это согласуется с прежней оценкой «около 30», но **не является точным процентом паритета**: один Rust helper может формировать несколько событий, а один Go callsite может покрывать несколько ветвей.
- Rust logger уже добавляет RFC3339 UTC timestamp, level и нормализует CR/LF в одну строку. Проблема сейчас не в формате logger, а в неполном наборе диагностических событий и контекста.
- CLI-выводы `fmt.Printf`/`println!`, сообщения Web UI и диагностические ответы API не считались daemon log events, если они не шли через общий daemon logger.

### Матрица соответствия

| Область | Что есть в Go | Что есть в Rust сейчас | Оценка |
|---|---|---|---|
| Daemon lifecycle | START, CONFIG, READY, STOP, ошибки HTTP/runtime, shutdown и cleanup | START, CONFIG, READY, STOP, ошибки runtime/worker, часть Web UI lifecycle | **В основном перенесено**. Нужно проверить полноту ошибок graceful shutdown и socket lifecycle; точное совпадение формулировок не требуется. |
| CLI и plugin checks | Ошибки/результаты WEB, CHECK, HEALTHCHECK, FEATURES | Ошибки runtime/Web UI; часть CLI сообщает ошибки через stderr, не daemon logger; CHECK имеет отдельный путь | **Частично**. Не следует превращать обычный CLI stdout в daemon events; проверить только эксплуатационно важные ошибки Plugin Manager. |
| Event socket | Не настроен, start/identity/listening, полученное событие, serve error, shutdown/cleanup | Не настроен, ошибка socket и часть shutdown | **Частично**. Не хватает явных listening/identity/result событий и безопасной диагностики принятых событий. |
| ActiveDoH selection | Цикл отбора, отсутствие bootstrap/check domains, отсутствие здорового endpoint, выбранный сервер/score/latency/freshness, лимиты и bootstrap fallback | Публикация/снятие selection, health transitions, generation, ошибка цикла, retry cadence | **Частично**. Не хватает диагностики причин по кандидатам, bootstrap refresh/revalidation и итогов проверок endpoint. |
| DoH endpoint/IP transport | Результаты IP probes, выбранный IP, alternate IP, retry на alternate IP | Отдельных эквивалентных событий в daemon logger не найдено | **Не перенесено**. Добавить агрегированные probe/selection/retry события без логирования каждого запроса или чувствительных payloads. |
| DNS listeners и forwarding | UDP read/TCP accept errors, DoH retry и DNS upstream selection changed/cleared | Есть события публикации ActiveDoH selection; прямых эквивалентов listener/forwarding errors и retry не найдено | **Не перенесено частично**. Нужны WARN для устойчивых ошибок listener и важнейших retry/fallback переходов, без шума на каждый DNS query. |
| Gemini health | Ошибка Gemini API probe с group/upstream/error | Ошибка Gemini probe с group/upstream/error | **Перенесено**; проверить sanitization error text и отсутствие секретов. |
| Smart Hosts source/runtime cache | Source URL change; загрузка/отклонение source; typed/legacy cache load/reject; migration; enable/disable summary; refresh skip/cancel/incomplete/success; сохранение предыдущего cache; source unchanged/updated/rollback; cache limits и probe retry | В Rust есть часть публикации Source и Builder lifecycle; отдельного сопоставимого журнала Runtime cache lifecycle в `smart_hosts.rs` не найдено | **Крупный пробел**. Приоритет: migration/reject/rollback, refresh outcome и причина сохранения старого cache; затем краткая сводка enabled/source/cache counts. Не логировать cache contents или доменные списки. |
| Smart Hosts Builder | start/stop, migration, state rejection, ожидание готового DoH pool, source availability/skip/checkpoint, retained last-known state, limits, deferred/discarded build, validation/publication/metadata errors, итоговые counts | start/stop, source skipped, retained snapshot, format validation failure, published summary, cycle unchanged/deferred | **Частично**. Не хватает причин deferred/discarded, migration outcomes, checkpoint/persist errors, source catalog/limit diagnostics и подробного итогового результата. |
| Source commit metadata | Go Builder хранит `last_commit_sha`/`source_commits`; в `logLine` сообщениях этих четырёх файлов GitHub commit URL/sha не найдено | Rust Builder также хранит `last_commit_sha`/`source_commits` и использует SHA при fetch/fingerprint, но не выводит их в журнал | **Данные не потеряны, но не наблюдаемы в логах**. Добавить короткий commit SHA и source ID в событие успешного обновления/unchanged; URL необязателен и в Go logger не был parity-контрактом. |
| Cache migration provenance | Go пишет отдельные WARN об ошибках миграции Smart Hosts cache/Builder cache; миграционный state сохраняется | Rust выполняет совместимую работу со state/cache, но журнал не даёт полного результата/версии миграции | **Частично/не подтверждено по журналу**. Логировать тип миграции, source/cache version, success/failure и факт сохранения старого состояния; не печатать содержимое cache. |

### Уточнение по source commits

Формулировка прежней заметки «не перенесены ссылки на коммиты источников» слишком сильная и неточная. Go Builder хранит SHA коммита в state, но среди проверенных 107 вызовов `logLine` нет вывода GitHub commit URL или commit SHA. Rust Builder тоже сохраняет SHA в `source_commits` и `last_commit_sha`; следовательно, это не потеря механизма обновления, а недостающая наблюдаемость в логах. Рекомендация — логировать `source_id` и короткий commit SHA при изменении/подтверждении источника; URL можно формировать при необходимости из repository + SHA + path, но это не обязательный Go-parity пункт.

### Рекомендуемый остаточный объём H9

**P1 — добавить в первую очередь:**
1. Smart Hosts cache/source migration: начало/успех/ошибка, причина отказа, сохранён ли last-known-good state.
2. Smart Hosts refresh: skipped/cancelled/incomplete/failed/published, counts и причина сохранения прежнего cache.
3. Builder: source commit SHA при обновлении, source checkpoint/persist errors, build deferred/discarded с безопасной причиной, publication/metadata outcome.
4. ActiveDoH/DoH: bootstrap/probe итог по endpoint и причина исключения кандидатов; выбранный IP/alternate-IP retry — агрегированно.
5. DNS listener/forwarding: устойчивые ошибки UDP/TCP accept/read и значимые retry/fallback переходы.

**P2 — после P1:**
1. Event socket: listening/identity verified, serve failure, shutdown outcome; не писать полный payload события.
2. Краткая сводка Smart Hosts enabled/disabled, source/cache counts и fingerprint; не раскрывать содержимое источников.
3. Уточнить CLI/Plugin Manager CHECK/HEALTHCHECK сообщения только там, где stderr сейчас скрывает критическую причину отказа.

**Не переносить механически:**
- INFO на каждый DNS query, cache hit или probe attempt; это создаст шум и может раскрывать пользовательские домены.
- Go-specific внутренние детали, которые не имеют смысла в Rust.
- Полные DNS payloads, токены, API keys, Authorization headers, полные source/cache contents и несанитизированные upstream errors.
- GitHub URL на каждый source commit как обязательный контракт: достаточно source ID + short SHA, а URL можно получить из metadata при необходимости.

### Статус H9 после сверки

**H9 — частично закрыт.** Общий logger и основные daemon lifecycle/selection/health/reload/Builder events реализованы и прошли Rust CI. Полного диагностического паритета нет. Основной остаток — Smart Hosts cache/source lifecycle и миграции, подробности Builder, ActiveDoH bootstrap/IP diagnostics, DNS listener/forwarding errors и видимость уже сохраняемых source commit SHA. Это отдельный follow-up объём; в рамках завершённой серии Issue #53 новые кодовые изменения не выполнялись.


### H9 P1/P2 implementation follow-up — 2026-12-13

По разрешению владельца выполнена кодовая часть P1/P2 в ветке experiment/rust-core (PR #52). Существующие документы не менялись; эта запись добавлена только в разрешённый audit plan.

**P1 — реализовано:**
1. rust-core/src/smart_hosts.rs: журналирование загрузки typed/legacy cache и исхода чтения (typed_loaded, typed_rejected, typed_unreadable, legacy_loaded), включения/отключения Runtime, fingerprint и агрегированных source/cache counts. Refresh сообщает о skip, timeout/generation change, неполных результатах, полном outage, persist failure и успешной публикации. При неуспешном refresh явно фиксируется сохранение last-known-good cache; содержимое cache и доменные списки не журналируются.
2. rust-core/src/smart_hosts_builder.rs: source ID + короткий commit SHA при обновлении, итоги Builder cycle/publication, counts и fingerprint; ошибки checkpoint persistence классифицируются отдельно. При ошибке после публикации журнал не утверждает, что предыдущий runtime source остался неизменным.
3. rust-core/src/active_doh_service.rs: агрегированная сводка endpoint/domain probes (пишется при изменении результата, не на каждом цикле), selected endpoint IP, resolver/source и агрегированный счётчик попыток через альтернативные endpoint IP между циклами.
4. rust-core/src/dns_server.rs: ERROR при фатальной ошибке UDP receive/TCP accept; на остановке агрегируются UDP receive/drop/send errors и TCP accepted/rejected/connection errors. Нет журнала на каждый DNS packet или соединение.

**P2 — реализовано/проверено:**
1. rust-core/src/lucx_events.rs: identity/permissions verified, listening, accept failure, агрегированные client I/O errors и результат удаления socket при shutdown. Payload события не журналируется.
2. Smart Hosts Runtime load/disable summary включает enabled state, source/cache counts и короткий fingerprint.
3. CLI/Plugin Manager CHECK/HEALTHCHECK output не менялся: критические ошибки этих команд уже выводятся в stderr; добавление второго timestamped сообщения создало бы дублирование без повышения наблюдаемости.

**HTTP server — два оставшихся замечания закрыты кодом:**
- Чтение ограниченного request body перенесено в non-blocking accept/poll loop. Полный HTTP request передаётся worker pool только после получения заголовков и тела; slow body clients больше не занимают worker. Сохранены header/body size limits и общий request deadline.
- На shutdown неполные запросы (в том числе не приславшие все заголовки) закрываются и учитываются в HTTP shutdown closed incomplete_requests=N. Полностью буферизованные запросы уже переданы worker pool и обрабатываются в рамках существующего graceful drain. Это намеренное поведение: не ждать бесконечно клиентов с незавершённым запросом.
- Добавлены regression tests: 16 одновременно зависших body requests не блокируют admin /status; остановка временного Web UI закрывает соединение с неполным header.

**Проверка CI на HEAD 4d57895ff5f54fd7e269abadcd2fa11b98b38065:**
- Rust workflow run 49107013293 — success: cargo fmt --check, cargo check --all-targets --locked, 261 unit tests, Clippy -D warnings, Linux x86_64 musl build, embedded UI/ELF verification, daemon + temporary Web UI + DNS UDP/TCP + SIGTERM smoke, canonical release archive и extracted-package smoke.
- Go CI run 49107013333 — success: Go vet/tests/coverage/race, fuzz and benchmark smoke, staticcheck, govulncheck, Linux amd64 package.
- HEAD: 4d57895ff5f54fd7e269abadcd2fa11b98b38065. PR #52 остаётся open/Draft; merge не выполнялся, main не изменялся.

**Остаток H9 после P1/P2:** полный Go/Rust diagnostic parity всё ещё не заявляется. В Rust есть агрегаты, а не подробная per-candidate exclusion timeline; bootstrap refresh/revalidation diagnostics не полностью сопоставимы; DNS forwarding retry/fallback не журналируется на уровне каждого запроса (альтернативные IP attempts агрегированы); migration version/begin не выделены в отдельные события. Эти детали оставлены за рамками, чтобы не создавать шум и не раскрывать домены/данные запросов. Статус H9 — **частично закрыт, P1/P2 follow-up выполнен**.


### H9 residual diagnostics — implementation completed, 2026-12-13

По дополнительному разрешению владельца реализованы четыре оставшиеся диагностические области. Изменения находятся в PR #52, ветка `experiment/rust-core`; Go implementation, `main`, PR body и остальные документы не менялись.

**ActiveDoH candidate exclusion и bootstrap refresh**
- На завершение refresh выводится агрегат: configured endpoints, полученные кандидаты, не обновлённые/невалидные endpoint, разрешённые кандидаты, fallback на сохранённые IP, ошибки bootstrap resolution, успешные/неуспешные endpoint probes и длительность цикла.
- При изменении состава/состояния eligibility выводится сводка eligible/excluded и категории: unresolved, stale, cached-IP fallback, bootstrap failure, endpoint probe failure/partial failure, required health-check failure.
- Ошибки выводятся только как безопасные категории/тип ошибки; hostname, endpoint URL, DNS-имена и сырые сетевые ошибки не печатаются.

**DNS forwarding retry/fallback**
- Добавлены агрегированные счётчики retry по transport, HTTP и invalid response; отдельно считаются полученные SERVFAIL/REFUSED и truncated responses, hedged attempts, alternate-IP attempts, успешные и неуспешные переходы на следующий upstream.
- Сводка сбрасывает счётчики на границе ActiveDoH cycle. Нет per-query логирования, идентификаторов клиентов, доменов, DNS payload или сырых ответов.
- Отмена при shutdown не учитывается как upstream failure/retry.

**Cache migration provenance**
- Smart Hosts Runtime: при загрузке legacy text cache фиксируется начало перехода в typed runtime JSON v2. Запись мигрированного cache намеренно откладывается до live verification: legacy IP остаётся кандидатом в памяти, но не записывается как verified без новой проверки. После последующей успешной записи фиксируется завершение миграции; при ошибке — отдельное ERROR. Migration flag ограничен текущим runtime data directory и сбрасывается при disable/смене каталога.
- Smart Hosts Builder checkpoint: распознаётся legacy Go-compatible checkpoint без расширенных Rust-полей; журналируются legacy load, invalid/unreadable state (без содержимого файла), успешная запись расширенного checkpoint или ошибка миграции. Существующий legacy checkpoint parser остаётся совместимым.

**Tests**
- Добавлены проверки категорий ActiveDoH candidate diagnostics и безопасной классификации DoH retry errors.
- Добавлен тест миграции legacy text cache в typed runtime cache после live verification.
- Расширен тест совместимости legacy Go Builder checkpoint, включая распознавание legacy format.
- Обновлены ожидания публикационных логов.

**CI на HEAD `0a77b3a61a7367ba68443b3454a88e50fcb919e5`:**
- Rust workflow run `49112984576` — success: `cargo fmt --check`, `cargo check --all-targets --locked`, 264 unit tests, Clippy `-D warnings`, Linux x86_64 build, embedded UI verification, daemon/Plugin Manager smoke, canonical release archive, sidecar ZIP и extracted-package smoke.
- Go CI run `49112984567` — success: Go vet/tests/coverage/race, fuzz/benchmark smoke, staticcheck, govulncheck и Linux amd64 package.
- H9: **остаточные P1/P2 диагностические области реализованы**. Полный текстовый паритет со всеми Go callsites намеренно не заявляется: Rust использует агрегированные события и не журналирует каждый DNS query/probe. Операционная диагностика существенных причин отказа, retry/fallback и cache/checkpoint migration теперь покрыта.

