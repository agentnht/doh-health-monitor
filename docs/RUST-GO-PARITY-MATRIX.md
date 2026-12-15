# Rust / Go functional parity matrix

**Repository:** `agentnht/doh-health-monitor`  
**Rust branch:** `experiment/rust-core`  
**Review baseline:** Go implementation on `main`; Rust source and follow-ups reviewed through `3b61437`. Rust and Go CI both passed on this HEAD.

This matrix separates Go behavior, Rust behavior, and the normative target architecture. “Partial” means a behavior is present but its observable contract is not yet equivalent or has not been accepted on LucX.

| Area | Go reference | Rust implementation | Assessment |
|---|---|---|---|
| Plugin Manager CLI | `main.go`, `scripts/plugin-management.sh` | `main.rs`, `plugin_check.rs`, `scripts/plugin-management.sh` | **Matched for exercised entrypoints.** Runtime smoke covers `web`, `check`, `features`, `healthcheck`. |
| ActiveDoH candidate bootstrap | `active_doh.go`, `active_doh_candidates.go` | `active_doh_candidates.rs`, `bootstrap_resolver.rs` | **Close.** Pinned bootstrap resolvers, DNS ID randomness and owner/CNAME validation are present. Live custom-CA acceptance remains. |
| Health checks and selector | `active_doh.go`, `internal/activedoh` | `active_doh_cycle.rs`, `active_doh_probe_runner.rs`, `active_doh_selector.rs`, `active_doh_service.rs` | **Close to target architecture.** All configured targets are measured; `stop_at_first_success` only short-circuits address attempts within one target. Health and selection share probe results. |
| Group `active_upstream` | Go `publishHealthState` uses an independent first-healthy rule | Rust projects the shared ActiveDoH selection into the ActiveDoH group | **Intentional target-architecture divergence.** See conformance §3.2 and terminology §12; do not silently reintroduce a second selector in Rust. |
| DoH HTTP transport | Go `net/http` transport, HTTP/2, `GotConn`, hedge attempts | `doh_client.rs`, pooled `reqwest::blocking::Client` | **Implemented for the reviewed paths.** HTTP/2 via TLS ALPN, HTTP/1.1 fallback, actual peer via `Response::remote_addr()`, and delayed concurrent bootstrap-IP hedging are present. Per-IP latency-adaptive hedge policy and exact Go telemetry semantics remain separate parity questions. |
| DNS wire limits and UDP | Go `maxDNSMessage = 65535`, EDNS-aware UDP handling | `dns_server.rs`, `bootstrap_resolver.rs` | **Aligned on wire-size limit and EDNS truncation.** Regression tests cover the full 65535-byte wire bound. |
| DNS cache policy | `dns_cache.go`, `dns_cache_key.go` | `dns_cache.rs`, `dns_cache_store.rs`, `active_doh_service.rs` | **Mostly aligned.** TTL admission/clamping and response QNAME-case restoration are present. Cache-key canonicalization now mirrors Go’s ID/case/Padding rules; regression tests passed in Rust CI `48768580438`. |
| SmartDNS | Go ActiveDoH selection + endpoint IP probes | `active_doh_service.rs`, `smart_hosts.rs` | **Close to target.** Published address comes from verified DoH endpoint IP probes, with generation-scoped last-known-good behavior. |
| Smart Hosts Builder | Go Builder and runtime fallback | `smart_hosts_builder.rs`, `smart_hosts.rs` | **Close.** Endpoint pinning and actual connected peer observation through reqwest response metadata are implemented; runtime acceptance remains governed by the audit log. |
| Health/status HTTP | Go `/healthz`, Bearer `/status` | `http_server.rs`, `active_doh_service.rs` | **Partial-to-close.** Health body/newline, HEAD and case-insensitive Bearer behavior match. ActiveDoH freshness timestamps and RFC3339 group checks are present; `doh_bootstrap`, reload/error fields and some process metrics still differ. |
| Process lifecycle | Go `process_guard.go`, signal and event socket handling | `main.rs`, `lucx_events.rs` | **Matched for CI smoke.** Shared `doh-health-monitor.lock`, separate PID file, signal shutdown and LucX Unix socket are implemented. |
| Logging | Go `logLine` with timestamp and level | `logging.rs` | **Implemented and CI verified.** Timestamped level-tagged stderr output is intended for LucX/systemd journalctl. |
| Release behavior | Go production release workflow | `release.yml` restored to `main`; Rust workflow uploads candidate artifacts only | **Production release contract preserved.** No Rust GitHub Release publication or switch of the production Go workflow. |

## Remaining blockers before any production switch

1. LucX VPS / Plugin Manager acceptance with the real service lifecycle and event socket.
2. Validate native trust-store behavior against the target VPS, including any custom/local CA.
3. Decide whether HTTP/2 and hedge attempts are mandatory for functional parity; current Rust transport does not implement them.
4. Close `/status` schema differences or explicitly version/document them.
5. Verify actual connected peer address for Builder requests.
6. Inspect the exact candidate ZIP manifest/content and complete LucX acceptance before considering any production switch.

**Production Go and `main` remain unchanged.** The Rust branch stays Draft until these items are closed.

---

# Актуальная матрица функционального паритета Rust / Go (русская версия)

**Срез:** ветка `experiment/rust-core`, HEAD `62b93a4`, 2026-12-11.  
**База сравнения:** production Go на `main`.  
**Статус CI:** Rust и Go workflow на указанном HEAD завершились успешно. Это не заменяет приёмку на реальном LucX VPS.

Эта русская матрица является актуальной оценкой и уточняет/заменяет оценки в расположенной выше исторической англоязычной таблице.

| Область | Реализация Go | Реализация Rust | Оценка |
|---|---|---|---|
| CLI Plugin Manager | `main.go`, `scripts/plugin-management.sh` | `main.rs`, `plugin_check.rs` | **Совпадает по проверенным entrypoint**: `web`, `check`, `features`, `healthcheck` присутствуют; runtime smoke проходит. |
| Bootstrap ActiveDoH | Go bootstrap resolver | `active_doh_candidates.rs`, `bootstrap_resolver.rs` | **Близко**: pinned resolvers, случайный DNS ID, проверка Question/owner и CNAME-цепочки. Custom/local CA на целевом VPS не проверен. |
| ActiveDoH checks и selector | Go проверяет все цели и использует общие probe results | `active_doh_cycle.rs`, `active_doh_probe_runner.rs`, `active_doh_selector.rs`, `active_doh_service.rs` | **Совпадает по ключевой семантике**: все configured targets проверяются; ранний выход ограничен адресами одной цели; health и selection используют общий результат. |
| Расписание health checks | `min(Health.IntervalSeconds, 5 min)` | `health.interval_seconds.min(300)` | **Совпадает**; динамическое изменение интервала не сбрасывает DNS generation/cache. |
| Group `active_upstream` | Go as-built использует отдельное правило публикации | Rust публикует общий ActiveDoH selection | **Нормативный конфликт не закрыт**: conformance §3.2 и terminology document расходятся. Текущее поведение Rust не объявлять окончательно согласованным до решения владельца спецификации. |
| DoH HTTP transport | Go `net/http`, HTTP/2, `GotConn`, hedge attempts | `doh_client.rs`, pooled `reqwest::blocking::Client` | **Реализовано для проверенных путей**: HTTP/2 через TLS ALPN, fallback HTTP/1.1, фактический peer через `Response::remote_addr()`, delayed concurrent bootstrap-IP hedging. Отличия per-IP adaptive hedge policy и telemetry остаются отдельными вопросами parity. |
| DNS wire limits | Go limit 65535 | Rust `MAX_DOH_RESPONSE` / `MAX_DNS_MESSAGE` = 65535 | **Совпадает по размеру**; EDNS-aware UDP truncation и OPT handling покрыты тестами. |
| DNS cache | Go TTL admission и canonical cache key | `dns_cache.rs`, `dns_cache_store.rs`, `active_doh_service.rs` | **В основном совпадает**: TTL ниже min threshold не кэшируется и не повышается; ID/QNAME case/Padding нормализуются по Go-правилам; исходный QNAME case восстанавливается. |
| SmartDNS | Go ActiveDoH selection + endpoint IP probes | `active_doh_service.rs`, `smart_hosts.rs` | **Близко**: опубликованный адрес основан на проверенных DoH endpoint IP, LKG ограничен generation и временем. |
| Smart Hosts Builder | Go Builder использует реальный connected peer через `GotConn` | `smart_hosts_builder.rs`, `smart_hosts.rs` | **Близко**: endpoint pinning и наблюдение фактического peer через response metadata reqwest реализованы; runtime acceptance остаётся отдельной проверкой. |
| HTTP health/status | Go `/healthz`, Bearer `/status` | `http_server.rs`, `active_doh_service.rs` | **Частично**: health body/newline, HEAD, регистр Bearer, timestamps и большая часть counters/process metrics реализованы. Отличаются `doh_bootstrap`, `last_reload`, верхнеуровневый `last_error`, heap metrics и goroutine metrics. |
| Web UI lifecycle | Отдельный временный процесс по запросу менеджера | Rust CLI `web`, отдельный listener на ephemeral port, завершение по EOF/SIGTERM | **Совпадает по архитектурному принципу; live acceptance pending**. |
| HTTP concurrency / health | Go goroutine per request | Rust bounded worker pool и bounded queue | **Совпадает по требованию независимости health endpoint**; регрессионный тест блокирует status handler и проверяет /healthz. |
| Process lifecycle | Go lock/PID, signal handling | `main.rs`, `doh-health-monitor.lock`, `doh-health-monitor.pid` | **Совпадает по lock/PID contract и CI smoke**; фактический timeout остановки в LucX не подтверждён. |
| LucX event socket | Go Unix socket `LUCX_PLUGIN_SOCKET` | `lucx_events.rs` | **Реализовано и unit-tested**: socket 0600, endpoint `/_lucx/events`, ограничение запроса, защита от stale socket. Реальная доставка от LucX не проверена. |
| Logging | Go timestamped `logLine` | `logging.rs` | **Базовый контракт реализован**: RFC3339 timestamp + level в stderr. Полнота прикладных событий может отличаться. |
| Release | Production Go release workflow | Go release workflow восстановлен из `main`; Rust workflow публикует только Actions candidate artifacts | **Production release contract сохранён**: Rust не создаёт GitHub Release и не заменяет Go production binary. |

## Блокеры до production switch

1. Приёмка на реальном LucX VPS: install/start/restart/stop, manager timeout, SIGTERM/SIGKILL.
2. Проверка реальной доставки событий LucX через Unix socket.
3. Проверка системного trust store и custom/local CA целевого VPS.
4. Закрытие или формальное согласование отличий `/status`.
5. Решение о необходимости HTTP/2, hedge attempts и фактического connected peer для parity.
6. Нормативное разрешение противоречия по group `active_upstream`.
7. Проверка фактического candidate ZIP/manifest на целевой платформе.

**Итог:** Rust core проходит текущий CI, но это ещё не эквивалент production acceptance. PR #52 должен оставаться Draft; Go production и `main` не затрагиваются.


## Уточнение актуального `/status` после доработки Rust

Rust `/status` теперь также публикует:

- `doh_bootstrap` — ограниченный снимок endpoint bootstrap IP и endpoint probe outcomes по upstream;
- `last_reload` и `last_error` — время последнего успешного reload callback и последнюю ошибку reload;
- `hedge_wins: 0` — поле схемы есть, но hedging не реализован и счётчик остаётся нулевым.

В `process` Rust сообщает Linux `threads`, RSS, virtual memory и CPU time. Go-specific allocator heap и goroutine metrics не подменяются приблизительными значениями. Поэтому паритет status — **частичный**, хотя ранее отсутствовавшие top-level поля bootstrap/reload теперь присутствуют. Точный CI acceptance ожидается для нового code HEAD.


## Результат финальной проверки status parity и M11 — HEAD `a8d05a0`

- Rust `/status` публикует `doh_bootstrap`, `last_reload`, `last_error`; `hedge_wins` присутствует как 0 без имитации hedging.
- `process` публикует `threads`, RSS, virtual memory и CPU time. Go allocator heap и goroutine metrics не подменяются неточными значениями; это остаётся различием схемы.
- `doh_bootstrap` основан на Rust endpoint candidates/probes и не полностью повторяет Go resolver telemetry (`resolved_by`, `candidate_source`, `last_probe_at`, probe source/error пока отсутствуют).
- M11 закрыт: во всех 24 Rust source files отсутствует `#[allow(dead_code)]`; строгий Clippy `-D warnings` прошёл.
- Rust workflow [48821291862](https://github.com/agentnht/doh-health-monitor/actions/runs/48821291862) и Go CI [48821291928](https://github.com/agentnht/doh-health-monitor/actions/runs/48821291928) — success. В Rust workflow прошли 229 unit tests, статическая сборка, runtime smoke и release-layout archive smoke.

Итог по `/status`: **частичный паритет**, но отсутствие `doh_bootstrap`, `last_reload` и `last_error` больше не является открытой проблемой.


## Дополнение: DoH forwarding hedging (HEAD `8ce0942`)

В Rust добавлен delayed concurrent fallback между проверенными bootstrap IP одного выбранного DoH upstream: первый запрос стартует сразу, следующий запускается через 250 мс при отсутствии ответа; транспортная ошибка запускает следующий IP немедленно. SERVFAIL/REFUSED запускают одну альтернативную попытку с сохранением provider response при неудаче альтернативы. Общий query deadline ограничивает timeout каждой попытки. `hedge_wins` стал реальным счётчиком, `bootstrap_extra_attempts` учитывает дополнительные попытки.

Это закрывает основную функциональную часть H5, но пока не полный Go parity: delay фиксирован 250 мс, без per-IP EWMA; активные проигравшие запросы не отменяются транспортом, а завершаются в пределах своего timeout. Добавлены три регрессионных теста; результаты CI для HEAD `8ce0942` ожидаются.

VPS acceptance временно исключена из текущего этапа по решению пользователя. M1 (нормативное противоречие), M2 (достоверный connected peer API), H4 (HTTP/2) и M12/M13 (другие документы вне разрешённой области) остаются явно открытыми, не маскируются как исправленные.


## Итоговая проверка H5 и локального CI — HEAD `bf1a594`

Rust workflow [48824705878](https://github.com/agentnht/doh-health-monitor/actions/runs/48824705878) — **success**: 232 unit tests, committed fmt, check all targets, strict Clippy, static Linux x86_64 build, runtime/self-check, daemon/Plugin Manager smoke, candidate ZIP и canonical release-layout archive/extraction smoke.

Go CI [48824551910](https://github.com/agentnht/doh-health-monitor/actions/runs/48824551910) — **success**: vet, tests/coverage, race, fuzz smoke, resilience benchmarks, staticcheck, govulncheck и Linux package.

H5 теперь имеет delayed concurrent bootstrap-IP attempts, fast retry при transport error, одну alternate попытку после SERVFAIL/REFUSED, query deadline и реальный `hedge_wins`. Остаются фиксированный 250 ms hedge delay вместо per-IP EWMA и невозможность немедленно прервать синхронный проигравший ureq call; его timeout ограничен query deadline. Три новых теста включены в общий зелёный suite. VPS acceptance отложена отдельно; M1, H4, M2, M12/M13 остаются открытыми.

## Дополнение по результатам EML-020 — 2026-12-15

Следующие замечания проверены и исправлены после более позднего code review; они уточняют/заменяют исторические формулировки выше:

- **HTTP transport:** утверждения об отсутствии HTTP/2, hedge attempts и connected-peer observation устарели. Текущий `doh_client.rs` использует reqwest, HTTP/2 ALPN с HTTP/1.1 fallback, `Response::remote_addr()` и delayed concurrent bootstrap-IP attempts. Не следует трактовать старые строки исторических снимков как актуальные gaps.
- **HTTP response writes:** `http_server.rs::write_response` теперь формирует полный ответ в памяти и делает один `write_all`; это batching на уровне приложения, не гарантия единого TCP segment.
- **EDNS Padding:** валидатор принимает произвольные Padding octets, проверяя framing option. RFC 7830 §3 требует принимать любые значения.
- **Plugin Manager path safety:** production systemd paths фиксированы; test overrides доступны только при явном `DHM_TEST_MODE=1` и внутри проверенного приватного `mktemp -d` root. Обычный root запуск игнорирует `DHM_SYSTEMD_*` environment overrides.

EML-020 CI ещё должен подтвердить committed formatting, unit tests, strict Clippy, shell harness и runtime smoke.