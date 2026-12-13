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
