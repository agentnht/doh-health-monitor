# Аудит Rust-кода ветки `experiment/rust-core` (doh-health-monitor)
## Актуализация повторного аудита (2026-12-11)

> Исходный аудит ниже фиксирует baseline-коммит `13a351a`. Его статусы нельзя автоматически переносить на последующие коммиты. Ниже перечислены только пункты, которые повторно сверены с кодом Rust и Go. Полная проверка LucX VPS по-прежнему не выполнялась.

### Подтверждено исправленным в текущей ветке

- **C1:** `stop_at_first_success` ограничивает перебор адресов внутри одной цели; остальные configured checks продолжают выполняться.
- **C2:** CLI-команды `web`, `check`, `features`, `healthcheck` реализованы и проверяются runtime smoke.
- **C3:** daemon и временный Web UI разделены; daemon предоставляет только `/healthz` и Bearer-защищённый `/status`.
- **C5/C6:** ограниченный HTTP worker pool и Unix event socket `LUCX_PLUGIN_SOCKET` реализованы.
- **H1/H2/H6/H10:** повторно проверены TTL admission policy, предел DoH/DNS wire message, интервал health checks и bootstrap DNS ID/owner/CNAME validation.
- **M3–M6, M8–M11, M14:** process lock/PID lifecycle, `/healthz` newline + HEAD, case-insensitive Bearer, восстановление QNAME case, EDNS-aware UDP truncation, пустой `smart_hosts_source_url`, строгие Rust fmt/Clippy checks и query-wide probe deadline присутствуют в коде. M3 и изменения до коммита `7782992` прошли полный Rust и Go CI.

### Частично реализовано или остаётся открытым

- **C4:** `/status` публикует `doh_bootstrap`, `last_reload`, `last_error`, DNS counters, latency percentiles и реальные hedge metrics. Bootstrap telemetry теперь сохраняет resolver/source/timestamps/probe diagnostics и не теряет запись при полном DNS failure; остаются различия Go-specific process metrics. Подробности и CI: §13.14.
- **H3:** native OS trust store включён; приём локального/custom CA на целевом LucX VPS не подтверждён.
- **H4:** pinned `reqwest 0.12` pool выровнен по Go limits; добавлен локальный TLS integration test, который подтверждает фактический выбор `h2` сервером через ALPN с production `dns_client_builder`. Provider-specific поведение на внешнем DoH endpoint и VPS не заявляется; см. §13.15.
- **H5:** query-wide deadline, single-flight, concurrent IP hedging, per-IP EWMA delay, глобальный предел фоновых попыток и немедленная cancellation проигравших async HTTP requests реализованы; см. §13.12.
- **H9:** добавлен общий timestamped level logger `RFC3339 [LEVEL] message` в stderr; timestamp, level и однострочная нормализация покрыты тестом. Полный Rust CI на HEAD `3b61437` прошёл.
- **M1:** обнаружено противоречие между разделом 3.2 этого conformance-документа и целевой семантикой в `DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md`; уточнение внесено ниже.
- **M2:** Builder использует pinned endpoint IP, но фактический peer address установленного TCP socket не считывается напрямую, как Go `GotConn`.
- **M7:** cache key обновлён до Go-подобной canonicalization (transaction ID и QNAME case игнорируются, EDNS Padding удаляется, остальные query bytes сохраняются). Регрессионные тесты прошли в Rust CI на HEAD `3b61437`.

### Release и CI

- Из Git удалены все tracked-файлы `rust-core/target/**`; `.gitignore` исключает `/rust-core/target/`.
- Историческая запись для тогдашнего состояния ветки: `.github/workflows/release.yml` был восстановлен из `main`, чтобы production tag release оставался Go release, а Rust ZIP собирался только как Actions candidate. В текущем дереве `experiment/rust-quad-doh-integration` этого workflow-файла нет; это описание прошлого состояния, не ссылка и не действующая инструкция.
- На коммите `3b61437` полный Rust workflow (fmt, check, 228 unit tests, Clippy, static Linux build, daemon/Plugin Manager smoke, sidecar ZIP и extracted release-layout smoke) и общий Go CI завершились успешно: Rust run `48768580438`, Go run `48768580462`.
- В этот зелёный прогон вошли Go-подобная cache-key canonicalization и timestamped logging.
- Приёмка на реальном LucX VPS / Plugin Manager и проверка custom CA остаются обязательными до production switch.


**Репозиторий:** `agentnht/doh-health-monitor`
**Ветка:** `experiment/rust-core` (не слита в `main`)
**Проверенный коммит:** `13a351a` («docs(rust): record resolver regression coverage», 2026-12-10)
**Дата аудита:** 2026-12-11
**Объём:** ~14,3 тыс. строк Rust в 21 модуле (`rust-core/src`)
**Сверялось с:** Go-реализацией (`main`-код ветки), `docs/PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md`, `DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md`, `SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md`, `SMART-HOSTS-AUTO-CACHE-PLAN.md`, `SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md`, `PLUGIN-MANAGEMENT-UI.md`, `RUST_CORE_MIGRATION.md`, `DEVELOPMENT-PR-MERGE-RELEASE-CONTRACT.md`, `manifest.json`, `scripts/plugin-management.sh`.

---

## 1. Итоговое заключение

Ветка **не готова** заменить Go-реализацию. Ядро Smart Hosts, SmartDNS и политика выбора ActiveDoH портированы близко к спецификациям и Go. Проблемы сосредоточены в трёх местах:

1. **Пробер ActiveDoH** останавливается после первой успешной цели и не проверяет обязательные проверки (в режиме по умолчанию). Это ломает основную функцию плагина: выбор DoH-сервера, через который доступны нужные сервисы.
2. **Оболочка вокруг ядра** (CLI, Web UI, `/status`, `/healthz`, события LucX, логи) не совпадает с контрактом, на который опираются неизменённый `plugin-management.sh` и документация.
3. **DNS-путь и транспорт** проще и местами семантически отличаются от Go (TTL-политика кэша, лимит размера ответа, TLS-корни, пулы соединений, дедлайны).

Положительный вывод: код написан аккуратно (строгий JSON-разбор, ограничения размеров, `O_NOFOLLOW`, константное сравнение токенов, атомарная запись, TOCTOU-безопасный запуск скрипта). `unsafe` ограничен пятью обоснованными местами.

### Сводка по серьёзности

| Уровень | Количество | Идентификаторы |
|---|---|---|
| Критические (блокируют релиз) | 6 | C1–C6 |
| Высокие | 10 | H1–H10 |
| Средние | 14 | M1–M14 |
| Низкие | 7 | L1–L7 |

> **Оговорка о методе.** Все выводы получены чтением кода, тестов и документации, плюс сборкой и запуском тестов. Поведение на живой сети и внутри LucX-UI не воспроизводилось. Там, где вывод зависит от среды, это указано.

---

## 2. Что было запущено и измерено

| Проверка | Результат |
|---|---|
| Клонирование ветки | Успешно, HEAD `13a351a` |
| Тулчейн | Rust 1.100 (conda-forge), `cargo --locked` |
| `cargo test --locked` | **196 тестов пройдено, 0 упало** |
| `cargo fmt -- --check` | **738 различий** в закоммиченном коде (211 в `http_server.rs`) |
| `cargo clippy -D warnings` на закоммиченном коде | Падает (4 ошибки); после `cargo fmt` проходит |
| `cargo clippy --all-targets` после fmt | 7 замечаний новой версии clippy (только тесты) |
| Снятие `#[allow(dead_code)]` (20 мест) | 18 предупреждений о мёртвом коде |
| Самописный SHA-256 против `hashlib` | 204 длины (0…1 МиБ), **0 расхождений** |
| `unsafe` | 5 мест (`flock`, `getuid`/`geteuid`, `signal`), обоснованы |
| `unwrap`/`expect`/`panic` вне тестов | Единичные, на заведомо корректных константах |

---

## 3. Критические находки

### C1. Пробер останавливается после первой успешной цели

- **Где:** `rust-core/src/active_doh_probe_runner.rs:268` (`probe_candidate`).
- **Код:** внутри цикла по целям `if output.last().is_some_and(|r| r.success) && plan.stop_at_first_success { break; }`. План: `stop_at_first_success = !smartdns_enabled` (`active_doh_probe.rs`), то есть включён в режиме по умолчанию.
- **Go:** флаг `stopAtFirstSuccess` (`active_doh.go:49-55, 581, 699-719`) прекращает перебор только **IP-адресов одного домена** внутри `verifyActiveDoHWebsiteIPsDetailed`. Все цели из `tst-domen.txt` проверяются.
- **Эффект при умолчательном `tst-domen.txt`** (9 целей, первая `chatgpt.com` необязательная, три обязательные: `gemini.google.com`, `notebook.google.com`, `accounts.google.com`):
  - Остальные 8 целей не проверяются, если первая прошла.
  - **Селектор:** `required_failed` считается только по имеющимся результатам (`active_doh_selector.rs:177`) и всегда `false`; `score` у всех кандидатов равен 1; ранжирование только по EWMA. Обязательные проверки не влияют на выбор.
  - **Health:** в `run_cycle` (`active_doh_service.rs`, блок `required_failed`) отсутствующий результат обязательной цели считается провалом → все апстримы получают `down`.
  - **Smart Hosts Builder:** кандидаты без результатов обязательных проверок пропускаются при допуске в пул (`required.is_empty()` → `continue`) → пул Builder сжимается до выбранного резолвера.
- **Тесты:** все тесты пробера используют `ProbePlan::new(true, …)` (SmartDNS ВКЛ, `stop_at_first_success = false`). Режим по умолчанию с несколькими целями не покрыт ни одним тестом.
- **Нарушенные требования:** терминология §5.4 («один и тот же набор Checks для каждого Upstream») и §11 п. 4.
- **Исправление:** убрать `break` по целям; остановку оставить только по IP внутри цели; добавить тест `ProbePlan::new(false, …)` с несколькими целями, где обязательная проверка падает у одного кандидата.

### C2. CLI-контракт сломан

- Go принимает подкоманды `web`, `check`, `healthcheck`, `features` (`main.go:360-412`, `features_cli.go`, `healthcheck.go`).
- `scripts/plugin-management.sh` вызывает `$PLUGIN_BIN web` (стр. ~883), `check --plugin-service` (~260), `features` (~947).
- Rust понимает только `--version`, `--run`, `--help`, `--self-check`; всё прочее → `unknown argument`, код выхода 2.
- Итог: пункты меню «Web UI», «Проверка состояния», «Smart Hosts / SmartDNS» перестают работать. Скрипт `test-rust-core-runtime.sh` эти подкоманды не вызывает.
- `RUST_CORE_MIGRATION.md` заявляет `plugin-management.sh` «неизменным», а значит рабочим.

### C3. Модель доступа к Web UI изменена и противоречит документации

- **Документация (`PLUGIN-MANAGEMENT-UI.md`):** Web UI запускается как отдельный временный процесс по выбору в SSH-меню; порт назначается ОС; закрытие пайпа гасит UI, не трогая DNS; после выхода или истечения сессии оператор запускает новую сессию через меню.
- **Rust:** UI вшит в демон и всегда слушает порт 18765 вместе с `/healthz`. При каждом старте в stdout демона печатается `WEB_UI_READY port=… token=…`. Stdout принадлежит менеджеру плагинов, значит **токен попадает в его логи**.
- **Токен и сессия:** одноразовый bootstrap-токен один на процесс, без срока жизни до первого использования. Сессия одна глобальная. После `logout` или истечения 8 часов `bootstrap_used` остаётся `true`; новый токен выдаётся **только при рестарте демона** (с обрывом DNS).
- **Риск безопасности (зависит от среды):** если файл лога плагина читаем другими локальными пользователями (права задаёт LucX, не проверялось), чтение лога даёт админ-сессию: изменение конфига, ключа Gemini, запуск `tests/run` от пользователя демона.

### C4. `/status` содержит захардкоженные нули и не содержит полей Go

- **Где:** `status_handler`, `active_doh_service.rs` (~стр. 395-470).
- **Нулями записаны:** `queries`, `cache_hits`, `dns_coalesced`, `bootstrap_extra_attempts`, `hedge_wins`, `dns_quality_rejections`, `failures`, `active_udp`, `udp_queue_depth`, `udp_dropped`, `active_tcp`, `tcp_rejected`.
- `DnsServerCounters::snapshot()` реализован (реально считает `udp_dropped`, `tcp_rejected`), но **нигде не вызывается** (подтверждено снятием `allow(dead_code)`).
- **Отсутствуют поля Go:** `started_at`, `updated_at`, `doh_forward_p50_ms`, `doh_forward_p95_ms`, `doh_forward_samples`, `heap_*`, `cpu_*`, `goroutines`, `last_reload`, `last_error`, `doh_bootstrap`.
- `active_doh` не содержит `selected_at`, `fresh_until`, `resolved_at` (а документ требует показывать время выбора и срок свежести).
- `last_check` отдаётся как миллисекунды, в Go это RFC 3339.
- `id` и `version` берутся из константы и `CARGO_PKG_VERSION`, а не из `LUCX_PLUGIN_ID`/`LUCX_PLUGIN_VERSION`.
- Web UI читает `started_at`, `updated_at`, `queries`, `failures`, `cache_hits`, поэтому показывает «—» или нули.

### C5. Однопоточный HTTP-сервер блокирует `/healthz`

- `serve()` (`http_server.rs`) обрабатывает соединения последовательно в одном потоке.
- `POST /api/v1/tests/run` выполняется inline: скрипт до 35 с плюс DNS-пробы. Манифест требует ответ `/healthz` за 3 с с интервалом 30 с. Во время обычной админ-операции хост может счесть плагин нездоровым.
- Таймаут 2 с применяется к каждому `read`, а не ко всему запросу: медленный локальный клиент может занимать сервер долго.
- Go обслуживает каждое соединение в своей горутине.

### C6. Нет слушателя событий LucX

- Манифест декларирует события `xray.crash`, `outbound.down`, `outbound.up`.
- Go поднимает unix-сокет `LUCX_PLUGIN_SOCKET` (0600, `/_lucx/events`, лимит 64 КиБ, защита от подмены сокета) и логирует события (`main.go:~505-560, 3020-3290`).
- В Rust нет ни `LUCX_PLUGIN_SOCKET`, ни обработчика. Функционально Go лишь логирует, но контракт с хостом не выполнен.

---

## 4. Высокие находки

### H1. `min_ttl_seconds` работает наоборот

- **Go** (`main.go:~2104`, комментарий в коде): «MinTTL is an admission threshold, not a TTL floor: a response below it is deliberately not cached and its upstream TTL is never increased». Закреплено `TestActiveDoHCacheHonorsMinTTLAdmissionThreshold`.
- **Rust** (`dns_cache.rs`, `prepare_dns_response_for_cache_with_policy`): `bounded = ttl.max(effective_min).min(max_ttl)`, то есть TTL **поднимается** до минимума.
- Итог: ответы живут в кэше дольше, чем разрешает апстрим.

### H2. Лимит DoH-ответа 4096 байт против 65535 в Go

- `MAX_DOH_RESPONSE = 4096` (`doh_client.rs`), Go `maxDNSMessage = 65535`.
- Крупные ответы (TXT, DNSKEY, длинные RRset) отбрасываются как `ResponseTooLarge`, воспринимаются как сбой апстрима, затем перебор кандидатов и SERVFAIL.

### H3. Другое хранилище доверенных корней TLS — устранено в текущей ветке

- Production DoH transport использует `reqwest 0.12` с `features = ["blocking", "http2", "rustls-tls-native-roots"]` в `rust-core/Cargo.toml`. Это включает загрузку системных trust roots для rustls backend; `rust-core/Cargo.lock` содержит `rustls-native-certs 0.8.5`, а пакет `webpki-roots` в lockfile отсутствует.
- По смыслу это соответствует Go `x509.SystemCertPool`: production client опирается на системное хранилище сертификатов, а не на зашитый в приложение Mozilla bundle. Локальный TLS/ALPN test использует отдельный test-only client с отключённой проверкой сертификата; production builder эту настройку не включает.
- Остаточный acceptance: проверить CA корпоративного/локального доверенного хранилища на целевом LucX VPS. Само использование OS trust store задано manifest feature и подтверждено сборкой Rust CI.

### H4. Переиспользование соединений реализовано; HTTP/2 остаётся отличием

- Утверждение о новом `ureq::Agent` на каждый запрос больше не соответствует коду: `PINNED_AGENTS` кэширует `Arc<ureq::Agent>` по hostname, port, pinned bootstrap IP и timeout. Повторные запросы с одинаковым ключом получают один Agent и его connection pool; кэш ограничен 256 записями.
- Добавлен regression test `pinned_agent_reuses_connection_pool_for_same_endpoint_and_pin`: один ключ возвращает тот же Agent; другой pinned IP получает отдельный Agent. Проверка не требует сетевого доступа.
- Документация ureq 2.12.1 подтверждает, что `Agent` держит connection pool для reuse ([README](https://docs.rs/crate/ureq/2.12.1/source/README.md#usage)).
- Остающееся отличие от Go: `ForceAttemptHTTP2` не реализован; транспорт остаётся HTTP/1.1. Кэш полностью очищается при достижении 256 записей, чтобы ограничить число pools.

### H5. Query-wide deadline, hedging и cancellation проигравших запросов реализованы

- `handle_dns_query` создаёт единый `query_deadline` до single-flight; ожидание совпадающего запроса и каждая DoH-попытка ограничены оставшимся временем.
- Реализованы delayed concurrent hedging по проверенным IP, адаптивная per-IP задержка на основе EWMA, retry для transport errors и SERVFAIL/REFUSED, отклонение TC-ответов и глобальный gate фоновых попыток на 512 permit-ов.
- Forwarding использует pooled async reqwest и общий multi-thread Tokio runtime. При выборе победителя проигравшие HTTP request futures отменяются; они не продолжают синхронный `reqwest::blocking` вызов до timeout. Gemini DNS/HTTPS также использует cancellable async transport. Текущая реализация и проверки CI описаны в §13.12 и §13.16.
- SERVFAIL failure cache имеет короткий TTL; число HTTP workers и TCP queue ограничены конфигурацией сервера, а `dns_max_concurrent` управляет DNS gate.

### H6. `health.interval_seconds` игнорируется

- Документ (§11.1, §15.4.1.4) и Go: интервал общего цикла = `min(Health.IntervalSeconds, 5 мин)` (`sharedCheckCycleInterval`, тест `TestSharedCheckCycleIntervalUsesHealthIntervalWithFiveMinuteUpperBound`).
- Rust: `ProbeSchedule::default()` = 5 минут, `health.interval_seconds` нигде не читается (кроме сериализации и валидации). Также зашиты `DEFAULT_PROBE_TIMEOUT` 9 с и `DEFAULT_PROBE_WORKERS` 6.

### H7. Любое изменение конфига сбрасывает выбор и кэш

- `reload_from_disk` при любом отличии `Config` очищает кэш и ставит `ResolverSnapshot::default()`; до завершения нового цикла DNS отвечает SERVFAIL.
- В Go поколение (`buildSnapshot`/`configGeneration`) считается по узкому набору: upstreams, DoH URL, bootstrap, cache, local-hosts, groups, SmartDNS, IPv6. Поля Smart Hosts, health, таймаутов, Gemini в него не входят.
- В Rust, например, переключение `smart_hosts_enabled` из UI вызывает такой сброс.

### H8. Остановка процесса: кодовая cancellation добавлена (историческая находка)

Первоначальный аудит выявил отсутствие stop checks в ActiveDoH cycle и ожидание TCP idle connections. Дополнительно stop token теперь доходит до выполняющихся inbound DNS queries и bootstrap DNS TCP fallback; актуальная реализация и внешняя граница shutdown описаны в §13.16. Приёмка точного timeout через LucX Plugin Manager по-прежнему не выполнялась.

### H9. Журналирование почти отсутствует

- Rust: 13 вызовов `eprintln!` (7 в `active_doh_service.rs`, 6 в `main.rs`), без уровней и временных меток.
- Go: ~107 вызовов `logLine` (main 41, active_doh 10, smart_hosts 28, builder 28).
- Нет записей о смене выбора, публикации Source, событиях Smart Hosts, ошибках DNS. Страница «Логи» будет практически пустой. Нет `journalctl`-fallback, описанного в `PLUGIN-MANAGEMENT-UI.md`.

### H10. Bootstrap-резолвер: предсказуемый ID и слабая валидация

- `NEXT_ID: AtomicU16` начинается с 1 и растёт последовательно (`bootstrap_resolver.rs`). В Go ID из `crypto/rand` (`main.go:3291`).
- Владелец A/AAAA-записей в ответе не сверяется с запрошенным именем и CNAME-цепочкой.
- Подмена ограничена TLS-проверкой DoH (максимум отказ или перенаправление), но защита слабее, чем в Go.

---

## 5. Средние находки

| № | Описание |
|---|---|
| M1 | **`groups.<g>.active_upstream`**: в Rust равно выбранному `server_id`. Conformance §3.2 запрещает считать его псевдонимом; терминология §12 (целевое состояние) требует именно этого; Go (as-built) выбирает «первый up». **Документы противоречат друг другу**, нужно зафиксировать решение (conformance §6.4). |
| M2 | **RemoteAddr не наблюдается, а подразумевается.** Спецификации (Builder 6.4, AUTO-CACHE 6.2–6.3) требуют снимать peer через `httptrace.GotConn`. В Rust сокет привязан к IP, проверка `peer_ip != endpoint_ip` (`lookup_domain_via_resolver_with`) тавтологична. Rust продолжает подтверждать IP, который bootstrap-резолвер уже не отдаёт. |
| M3 | **Lock-файл**: Rust `daemon.lock` без PID-файла; Go `doh-health-monitor.lock` + `.pid`. При апгрейде Go↔Rust взаимного исключения нет. |
| M4 | **`/healthz`**: Rust отдаёт `ok` без перевода строки и 405 на `HEAD`; Go `ok\n`, `GET, HEAD`. |
| M5 | **`/status`**: Rust принимает только точную схему `Bearer …`, Go регистронезависимо. |
| M6 | **Нет восстановления регистра вопроса (0x20)** (`rewriteDNSQuestionCase` в Go). Кэш-хит отдаёт регистр первого запрашивавшего. |
| M7 | **Ключ кэша беднее Go**: имя, qtype, qclass, opcode, CD, DO. Go хэширует весь пакет без ID и EDNS-padding (учитывает RD, AD, ECS и прочие опции). |
| M8 | **UDP-усечение**: фиксированный лимит 1232 (`UDP_RESPONSE_LIMIT`), EDNS клиента игнорируется; при усечении теряется OPT; клиент без EDNS (лимит 512) получает больший пакет. |
| M9 | **Пустой `smart_hosts_source_url`**: Go допускает, Rust отклоняет (`valid_https_url` требует непустой HTTPS-URL). Старый конфиг может не загрузиться. |
| M10 | **CI-гейт форматирования фиктивен**: workflow сначала выполняет `cargo fmt`, затем проверку. Закоммиченный код не отформатирован (738 различий). |
| M11 | **20 × `#[allow(dead_code)]`** маскируют неподключённый код: 18 предупреждений (в том числе `DnsServerStats`, `run_selection_cycle`, `run_and_select`, `serve_udp`, `ready_addresses`, `prepare_dns_response_for_cache`). |
| M12 | **Устаревшая документация**: `PLUGIN-MANAGEMENT-UI.md` помечен «версия 2.5.0» и ссылается на несуществующий `GEOSITE-DNS-ROUTING-DESIGN.md`; не обновлён под Rust (conformance §6.3). |
| M13 | **`RUST_CORE_MIGRATION.md`** называет `/status` и Web UI «implemented», хотя C2 и C4 это опровергают. Критерий статуса «реализовано» (conformance §2.4) не выполнен. |
| M14 | **Пробер без общего дедлайна цикла**: цели × qtypes × IP × 9 с выполняются последовательно внутри кандидата; худший случай растёт линейно. |

---

## 6. Низкие находки

| № | Описание |
|---|---|
| L1 | User-Agent `LucX-DoH-HealthMonitor/3.2.0` зашит строкой в трёх местах, не из `CARGO_PKG_VERSION`. |
| L2 | `bootstrap_resolver`: при первом `Ok(пусто)` второй резолвер для того же qtype не опрашивается. |
| L3 | `build_query` допускает метки только `[A-Za-z0-9-]`; домены с `_` в Smart Hosts не пройдут (в Go ограничения нет). |
| L4 | `tests/run` наследует окружение демона целиком (нет `env_clear`). |
| L5 | `min_ttl` принудительно ≥ 1 (`.max(1)`), в Go допустим 0. |
| L6 | Самописный SHA-256 (`smart_hosts.rs:1182`) корректен, но в коде всего один тест-вектор (`abc`); при том, что `ring` уже есть как транзитивная зависимость. |
| L7 | Диагностический EDNS-маркер (65001, `LUCXDNS1`) доступен любому loopback-процессу, как и в Go (паритет, не дефект). |

---

## 7. Соответствие нормативным документам

Статусы по шкале `PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md` §2.4.

| Документ / требование | Статус | Комментарий |
|---|---|---|
| Матрица сценариев §2.7.5 (ActiveDoH / SmartDNS / Smart Hosts) | **Реализовано** | Порядок ответа local-hosts → base_verified → smartdns_fallback → SERVFAIL; при Smart Hosts ON и SmartDNS OFF промах = SERVFAIL без QNAME-forwarding |
| SmartDNS: глобальный A/AAAA, LKG 30 мин, только проверенный endpoint-IP | **Реализовано** | Совпадает с `smartdns.go` (NODATA для остальных типов) |
| Runtime fallback identity (`server_id`, обе generation, IPv4) | **Реализовано** | Проверка при каждом использовании, на записи и перед отправкой |
| Typed-кэш `version 2` (`base_verified`/`smartdns_fallback`) | **Реализовано** | Схема, дубли, атомарная запись, миграция legacy (разделы 8–9 и 14.4) |
| Builder: источники, readiness gate, лимиты 24/8/16/20000 | **Реализовано** | Все 4 проекта + RussiaFancyLists, опрос 30–60 мин, sentinel `0.0.0.0` |
| Builder: RemoteAddr | **Частично** | По построению, не наблюдается (M2) |
| AUTO-CACHE: 750 мс, 10 мин, 3 ч, 2 ч, 32 воркера, negative 1 мин, singleflight | **Реализовано (по коду)** | Константы совпадают; тестов на 750 мс и cache-only refresh нет |
| ActiveDoH selector: 6 ч, 10 мин, 10 мин, EWMA 0,7/0,3, аварийный failover | **Реализовано** | Совпадает с Go |
| ActiveDoH пробер: полный набор Checks на кандидата | **Нарушено** | C1 |
| Расписание цикла `min(Health.Interval, 5 мин)` | **Нарушено** | H6 |
| Health Monitor ≠ ActiveDoH (conformance §3.2) | **Конфликт документов** | M1 |
| Web UI как отдельный временный процесс | **Нарушено** | C2, C3 |
| `/status` как в Go | **Нарушено** | C4 |
| Событийный сокет LucX | **Нарушено** | C6 |
| Логи + `journalctl`-fallback | **Нарушено** | H9 |
| Парсеры `doh-servers.txt` / `tst-domen.txt` / `local-hosts.txt` | **Реализовано** | Паритет с Go по формату, лимитам, нормализации, OIDC-правилу |
| Валидация `config.json` | **Реализовано** | Диапазоны и единственная группа `google` совпадают (кроме M9) |
| Список полей `POST /api/v1/config` | **Реализовано** | Совпадает с `webUIEditableConfig` (с учётом `*bool`) |
| Процессный контракт (положительный сквозной тест, CI на head SHA) | **Частично / не проверено** | Для Builder есть положительный тест на контролируемом seam; CI-прогон на `13a351a` проверить не удалось |

### 7.1. Матрица сценариев: подтверждённое поведение клиентского A-запроса

| ActiveDoH | SmartDNS | Smart Hosts | Rust-ответ |
|---|---|---|---|
| обязателен | OFF | OFF | A-ответ домена через выбранный DoH, ограниченная попытка через другого здорового кандидата |
| обязателен | ON | OFF | IPv4 выбранного DoH endpoint, QNAME игнорируется |
| обязателен | OFF | ON | base_verified, иначе SERVFAIL |
| обязателен | ON | ON | base_verified → валидный typed `smartdns_fallback` → SERVFAIL |

---

## 8. Покрытие тестами против критериев приёмки

196 тестов проходят, но по телам тестов не найдено проверок для следующих критериев спецификаций:

- бюджет ожидания 750 мс (`WAIT_BUDGET`);
- трёхчасовой cache-only refresh (`CACHE_REFRESH_INTERVAL`);
- отложенный цикл Builder до готовности пула (без checkpoint и публикации);
- запрет параллельных полных сборок и объединение нескольких изменений в одну сборку;
- детектирование изменений по commit SHA и пропуск неизменившихся файлов (`refresh_source`);
- режим `SmartDNS = OFF` с несколькими целями в пробере (C1);
- подкоманды CLI `web`, `check`, `features`, `healthcheck`;
- `/healthz` при занятом потоке; содержимое `/status` против схемы Go.

Тест `builder_prewarms_positive_candidates_and_publishes_pinned_endpoint_ips` подтверждает положительный сценарий Builder на контролируемом seam, но не реальную доступность внешних сайтов (conformance §6.5).

---

## 9. Что подтверждено как корректное

- Строгий JSON-декодер конфигурации без новых зависимостей; лимиты тела и заголовков; отказ от `Transfer-Encoding`, дубликатов `Host`/`Cookie`.
- Константное сравнение токенов; cookie `HttpOnly; SameSite=Strict`; проверка `Origin`; заголовки безопасности и CSP идентичны Go.
- `O_NOFOLLOW` и проверки прав/владельца при чтении логов, ключа Gemini и скрипта; ключ Gemini передаётся в заголовке.
- Скрипт `check-dns-integration.sh` читается в память после проверок и подаётся в `bash` через stdin (TOCTOU закрыт).
- Атомарная запись конфигов с `.bak` и `flock`; все listen-адреса принудительно loopback.
- Привязка DoH к IP с проверкой сертификата по имени хоста; редиректы и прокси отключены.
- `local_hosts.rs`: почти дословный порт Go (TTL 60, SOA для NODATA, типы A/AAAA/SVCB/HTTPS, сохранение OPT).
- Диагностический EDNS-маркер: паритет с Go, обход только для loopback.
- Самописный SHA-256 корректен (204 длины, 0 расхождений).
- Версия `3.2.0` в `Cargo.toml` и манифесте совпадает.

---

## 10. Не проверено

- Поведение на живой сети: реальные DoH-провайдеры, `raw.githubusercontent.com`/GitHub API при работе Builder, реальные Gemini и Google-сервисы.
- Поведение внутри LucX-UI: права лога плагина, таймаут остановки, реакция на `/healthz` и отсутствие слушателя событий.
- Прогон CI на точном head SHA `13a351a` (нет доступа к GitHub Actions).
- Нагрузочное поведение (число одновременных DNS-запросов, давление на TCP-пул).
- Поведение на не-Linux платформах (`unsafe`-вызовы и `flock` рассчитаны на Linux).

---

## 11. Рекомендуемый порядок исправлений

1. **C1.** Убрать `break` по целям в `probe_candidate`; добавить тест `ProbePlan::new(false, …)` с несколькими целями и падающей обязательной проверкой.
2. **C2, C3.** Реализовать `web`, `check`, `features`, `healthcheck`; вернуть режим отдельного процесса `web` с токеном только в пайп шелла; убрать токен из stdout демона; добавить подкоманды в smoke-тест.
3. **C4.** Повторно проверять полноту `/status`; документировать только подтверждённые различия Rust/Go process metrics, не подменять отсутствующие Go heap/goroutine значения фиктивными.
4. **C5.** Пул потоков HTTP, дедлайн на запрос целиком, вынос `tests/run` из потока `/healthz`.
5. **C6.** Слушатель `LUCX_PLUGIN_SOCKET`.
6. **H1.** Исправить семантику `min_ttl_seconds` (порог допуска, без повышения TTL).
7. **H2, H3, H4.** Лимит DoH-ответа 65535; H3 использует `ureq/native-certs` (остался LucX VPS CA acceptance); H4 переиспользует `ureq::Agent` connection pools, но HTTP/2 всё ещё отсутствует.
8. **H5, H6, H7, H8.** H5 cancellation is implemented in the async pinned DoH transport; verify hedging, EWMA, cancellation and bounded worker behavior. H8 now propagates shutdown through ActiveDoH cycles, inbound DNS forwarding, bootstrap UDP/TCP fallback, Gemini checks and TCP idle reads; keep the exact LucX manager timeout as external acceptance. Also preserve health interval `min(health.interval, 5 min)` and narrow fields that invalidate selection.
9. **H9, H10.** Журналирование уровня Go; криптографически случайный ID и проверка owner-name в bootstrap.
10. **M1–M14.** Согласовать `active_upstream` между документами; привести lock/PID, `/healthz`, регистр вопроса, ключ кэша, UDP-усечение; закоммитить результат `cargo fmt`, убрать автоформатирование из CI, снять `allow(dead_code)`; обновить `PLUGIN-MANAGEMENT-UI.md` и `RUST_CORE_MIGRATION.md`.
11. **Тесты.** Закрыть пробелы из раздела 8 тестами внешнего инварианта.

---

## 12. Приложение: ключевые константы (сверка Rust/Go)

| Параметр | Go | Rust | Статус |
|---|---|---|---|
| `DefaultEndpointMaxAge` | 6 ч | 6 ч | совпадает |
| `DefaultMinimumHold` | 10 мин | 10 мин | совпадает |
| `DefaultSwitchCooldown` | 10 мин | 10 мин | совпадает |
| EWMA | 0,7/0,3 | 0,7/0,3 | совпадает |
| Интервал проб | `min(health, 5 мин)` | 5 мин (фикс.) | **расходится** |
| Backoff цикла | 15 с, ×2, до 5 мин | 15 с (`DEFAULT_RETRY_BASE`) | совпадает |
| `activeDoHProbeTimeout` | 9 с | 9 с | совпадает |
| `activeDoHLookupTimeout` | 4 с | 4 с | совпадает |
| SmartDNS LKG | 30 мин | 30 мин | совпадает |
| Builder: воркеры / резолверы / кандидаты / домены | 24 / 8 / 16 / 20000 | 24 / 8 / 16 / 20000 | совпадает |
| AUTO-CACHE ожидание | 750 мс | 750 мс | совпадает |
| AUTO-CACHE свежесть | 10 мин | 10 мин | совпадает |
| AUTO-CACHE refresh / таймаут | 3 ч / 2 ч | 3 ч / 2 ч | совпадает |
| AUTO-CACHE negative TTL | 1 мин | 1 мин | совпадает |
| Максимум DoH-ответа | 65535 | **4096** | **расходится** |
| Максимум DNS-запроса (TCP/UDP) | 65535 | 4096 | расходится |
| `min_ttl_seconds` | порог допуска | нижняя граница | **расходится** |
| TLS-корни | системные | `native-certs` / OS trust store | совпадает по конфигурации; VPS CA acceptance pending |
| ID bootstrap-запроса | `crypto/rand` | счётчик с 1 | **расходится** |
| Gemini model по умолчанию | `gemini-3.8-flash` | `gemini-3.8-flash` | совпадает |

---

## 13. Повторная сверка находок на HEAD `62b93a4` (2026-12-11)

Этот раздел — актуальная оценка состояния ветки после исходного baseline `13a351a`. Он имеет приоритет над историческими формулировками разделов 3–12 выше, если те описывают уже исправленный дефект. Проверены текущие исходники Rust, тесты, workflow и PR #52. Последний Rust workflow на HEAD `62b93a4` завершился **success**: форматирование, check, unit tests, Clippy, статическая сборка, runtime smoke, обе сборки ZIP и проверка извлечённого release-layout прошли. Run: [48771018402](https://github.com/agentnht/doh-health-monitor/actions/runs/48771018402). Общий Go CI на том же HEAD также **success**: [48771018380](https://github.com/agentnht/doh-health-monitor/actions/runs/48771018380).

### 13.1. Критические находки

| ID | Актуальный статус | Повторная проверка |
|---|---|---|
| C1 | **Исправлено** | `probe_candidate` проходит все configured targets; `stop_at_first_success` прекращает только перебор адресов внутри одной цели. Режимы с SmartDNS ON/OFF и несколько целей покрыты тестами. |
| C2 | **Исправлено** | CLI поддерживает `web`, `check`, `features`, `healthcheck`; runtime smoke запускает Plugin Manager entrypoint. |
| C3 | **Исправлено в коде; live acceptance pending** | Web UI запускается отдельной временной командой `web`, порт назначается ОС, daemon обслуживает только `/healthz` и Bearer-`/status`. `WEB_UI_READY` печатается дочерним процессом Web UI в управляющий stdout, не при старте DNS daemon. Поведение реального менеджера LucX ещё требует приёмки. |
| C4 | **Частично исправлено** | Счётчики DNS, latency percentiles, реальные hedge metrics, ActiveDoH freshness timestamps, RFC3339 group `last_check`, process RSS/virtual/CPU/thread metrics и plugin ID/version присутствуют. `doh_bootstrap` теперь включает `resolved_by`, `candidate_source`, `resolved_at`, optional `last_probe_at`, `selected_until`, per-probe `source/result/response_ms/error`; ошибки DNS сохраняются как `resolution_error`, unresolved candidate остаётся видимым, но не выбираемым. Остаются отличия Go-specific process metrics (Rust не выдаёт фиктивные heap allocator/goroutine values); см. §13.14. |
| C5 | **Исправлено** | HTTP обслуживается ограниченным worker pool; запрос имеет общий deadline; тест `healthz_remains_responsive_while_status_handler_is_blocked` подтверждает независимый ответ health endpoint при блокировке status handler. |
| C6 | **Исправлено в коде; live acceptance pending** | `LUCX_PLUGIN_SOCKET`, приватный Unix socket (0600), `/_lucx/events`, ограничение размера, проверка stale socket и обработка событий реализованы и покрыты тестом. Реальный источник событий LucX не проверен. |

### 13.2. Высокие находки

| ID | Актуальный статус | Повторная проверка |
|---|---|---|
| H1 | **Исправлено** | `min_ttl_seconds` — admission threshold: положительный ответ ниже порога не кэшируется, исходный TTL не повышается. |
| H2 | **Исправлено** | DoH response и DNS wire message ограничены 65535 байтами; есть граничные регрессионные тесты. |
| H3 | **Код исправлен; приёмка pending** | `reqwest/rustls-tls-native-roots` использует OS trust store. Custom/local CA необходимо проверить на целевом LucX VPS. |
| H4 | **Частично; см. §13.13** | Pinned `reqwest 0.12` pool aligned с Go по лимитам/idle timeout; HTTP/2 feature включён через TLS ALPN. Отдельная проверка negotiated protocol остаётся открытой. |
| H5 | **Исправлено** | Delayed concurrent hedging, per-IP EWMA, bounded attempts и cancellation проигравшего async HTTP future; 248 tests и полный Rust CI на HEAD `2016ca0`. |
| H6 | **Исправлено** | Scheduler использует `min(health.interval_seconds, 300)`; изменение интервала применяется динамически. |
| H7 | **Исправлено** | `same_active_doh_generation_inputs` ограничивает смену поколения DNS/ActiveDoH значимыми полями. Изменение health interval и другие посторонние настройки не сбрасывают cache/resolver snapshot; это проверяет regression test `unrelated_health_interval_reload_preserves_dns_cache_and_resolver_snapshot`. |
| H8 | **Кодовая cancellation реализована; LucX timeout acceptance pending** | Stop token доходит до ActiveDoH scheduler/cycle, candidate refresh, probe runner, Gemini async DNS/HTTPS и inbound DNS handler. Single-flight wait прерывается polling-ом до 10 мс без изменения исходного query deadline; активные hedged DoH futures отменяются, новые попытки не стартуют. Bootstrap UDP poll-ит stop каждые 100 мс; truncated-response TCP fallback использует cancellable Tokio connect/read/write и оставшееся время общего resolver deadline. TCP idle reads сохраняют 100-мс polling и штатный 10-секундный idle timeout. HTTP `tests/run` завершает child process group при stop. Точный exit time и SIGTERM/SIGKILL совместимость на реальном LucX manager не проверены. |
| H9 | **Исправлено** | Единый logger пишет RFC3339 timestamp, level и сообщение в stderr; формат покрыт тестами, workflow прошёл. Полнота событийного покрытия по сравнению с Go — отдельная задача наблюдаемости, не исходный дефект отсутствия уровней/времени. |
| H10 | **Исправлено** | Bootstrap query ID берётся из `/dev/urandom`; проверяются Question и owner-name A/AAAA с допустимой CNAME-цепочкой. |

### 13.3. Средние находки

| ID | Актуальный статус | Повторная проверка |
|---|---|---|
| M1 | **Не разрешено на уровне нормативных документов** | Восстановленный исходный §3.2 conformance-документа и терминологический документ задают противоречивые правила для `groups.<g>.active_upstream`. В Rust оставлена проекция общего ActiveDoH selection. До отдельного согласованного изменения нормативных документов нельзя называть это документально закрытым; код самовольно не менять. |
| M2 | **Исправлено; см. §13.13** | Builder получает `response.remote_addr()` из DoH socket и сверяет peer IP с pinned endpoint IP до DNS parsing и HTTPS probe; mismatch покрыт отрицательным тестом. |
| M3 | **Исправлено** | Общие с Go пути `doh-health-monitor.lock` и `doh-health-monitor.pid`, flock, права и PID lifecycle реализованы. |
| M4 | **Исправлено** | `/healthz` возвращает Go-compatible body/newline и поддерживает HEAD. |
| M5 | **Исправлено** | Bearer scheme обрабатывается без учёта регистра. |
| M6 | **Исправлено** | QNAME case восстанавливается для исходного запроса после cache lookup. |
| M7 | **Исправлено** | Cache key учитывает DNS query bytes по Go-правилам: исключает transaction ID и EDNS Padding, сохраняет остальные значимые байты; есть регрессионные тесты. |
| M8 | **Исправлено** | UDP truncation учитывает EDNS размер клиента и сохраняет OPT при формировании усечённого ответа. |
| M9 | **Исправлено** | Пустой `smart_hosts_source_url` сохраняется как допустимое значение старого конфига; есть тест. |
| M10 | **Исправлено** | CI проверяет committed formatting через `cargo fmt --check`, не форматируя исходники перед проверкой. |
| M11 | **Исправлено по текущему строгому CI** | Текущие `cargo check` и Clippy `-D warnings` проходят. |
| M12 | **Открыто; вне разрешённой области редактирования** | `PLUGIN-MANAGEMENT-UI.md` и ссылки в нём требуют отдельного обновления. В рамках текущего разрешения этот файл только читался и не изменялся. |
| M13 | **Открыто; вне разрешённой области редактирования** | `RUST_CORE_MIGRATION.md` требует сверки заявлений о готовности с текущими ограничениями. В рамках текущего разрешения этот файл только читался и не изменялся. |
| M14 | **Исправлено частично по требованию bounded work** | Probe cycle теперь имеет общий deadline, ограниченный максимумом 60 секунд, и перед каждым сетевым запросом использует оставшееся время. Это устраняет неограниченный рост времени цикла, но не означает, что весь daemon shutdown гарантированно укладывается в timeout LucX (см. H8). |

### 13.4. Низкие находки

| ID | Актуальный статус | Повторная проверка |
|---|---|---|
| L1 | **Исправлено** | User-Agent формируется с `env!("CARGO_PKG_VERSION")`, а не с зашитой строкой версии. |
| L2 | **Исправлено** | Bootstrap resolver продолжает опрос следующих resolver при пустом ответе первого. |
| L3 | **Открыто / низкий приоритет** | ActiveDoH probe query builder всё ещё ограничивает метки `[A-Za-z0-9-]`; bootstrap parser допускает underscore. Если спецификация требует проверки SRV-подобных имён с underscore, нужен отдельный тест и согласованное расширение. |
| L4 | **Исправлено** | Запуск доверенного preflight shell использует `env_clear()` и передаёт только allowlist переменных окружения. |
| L5 | **Требует уточнения исходного инварианта** | Текущий cache admission явно не повышает TTL и не кэширует TTL=0; отдельного доказательства несовместимости при `min_ttl_seconds=0` в актуальном коде не найдено. Не считать исходную формулировку подтверждённым дефектом. |
| L6 | **Исправлено** | SHA-256 реализован через уже прямую зависимость `ring`; тестовый вектор сохранён. |
| L7 | **Не является дефектом паритета** | Loopback-only диагностический EDNS marker совпадает с Go-поведением; менять без изменения контракта не требуется. |

### 13.5. Оставшиеся внешние приёмки и ограничения

- Реальная установка/запуск/остановка на LucX VPS, включая точный timeout manager и поведение SIGTERM/SIGKILL.
- Реальный event delivery через `LUCX_PLUGIN_SOCKET`.
- Custom/local CA в OS trust store целевого VPS.
- Схема `/status`: либо реализовать недостающие Go fields, либо согласовать и документировать версионированное отличие.
- H5 cancellation проигравшего DoH request реализована и покрыта тестами (§13.12). H8 shutdown propagation теперь охватывает выполняющиеся inbound DNS forwarding и bootstrap TCP fallback; остаётся внешний LucX timeout acceptance (§13.16). Фактический peer observation Builder исправлен (M2).
- Проверка содержимого candidate ZIP/manifest на целевой платформе.
- Нормативное решение по M1; обновление M12/M13 запрещено текущим scope.
- Текущий CI green на HEAD `62b93a4` не заменяет live acceptance и не означает готовность production switch.

### 13.6. Границы изменений

В рамках этой итерации разрешены только дополнения к этому отчёту и parity matrix, обновление описания PR #52 и изменения Rust-кода. Остальные файлы репозитория не редактировались. Production Go, `main` и release workflow не переключались.


### 13.7. Уточнение статуса M11

Статус M11 следует трактовать консервативно: успешный Clippy `-D warnings` подтверждает отсутствие неразрешённых предупреждений в текущей сборке, но сам по себе **не доказывает**, что все прежние `#[allow(dead_code)]` удалены или что весь ранее отмеченный код стал достижимым. До отдельной инвентаризации этих атрибутов и каждого соответствующего символа M11 не закрывается только ссылкой на green CI. В PR M11 отмечен как частично подтверждённый, а не как полностью исправленный.


### 13.8. Дополнение по `/status` после повторной реализации (HEAD после `036747d`)

В Rust добавлены диагностические поля, ранее отсутствовавшие в верхнем уровне `/status`:

- `doh_bootstrap` — map по upstream ID с hostname, разрешёнными/candidate IP, временем разрешения, выбранным endpoint IP и результатами endpoint probes. Это доступный Rust snapshot, а не полный эквивалент Go bootstrap resolver telemetry: поля `resolved_by`, `candidate_source`, `last_probe_at` и probe error/source пока не представлены.
- `last_reload` — время последнего успешного прохода reload callback.
- `last_error` — последняя ошибка чтения/применения конфигурации; очищается после успешного reload callback.
- `hedge_wins` — поле присутствует со значением 0, поскольку Go-style hedge attempts в Rust transport не реализованы. Наличие поля не означает наличие hedging.

Текущая схема процесса остаётся намеренно иной, чем Go: Rust публикует `process.threads`, `rss_bytes`, `virtual_bytes`, `cpu_user_ns`, `cpu_system_ns`; она не выдаёт фиктивные Go allocator heap или goroutine metrics. Поэтому C4 по-прежнему **частично закрыт**, но отсутствие `doh_bootstrap`, `last_reload` и верхнеуровневого `last_error` больше не является актуальным утверждением. Нужен новый CI на кодовом HEAD после этих изменений.


### 13.9. Итог проверки Rust status diagnostics и M11 на HEAD `a8d05a0` (2026-12-11)

**CI подтверждён полностью:** Rust workflow [48821291862](https://github.com/agentnht/doh-health-monitor/actions/runs/48821291862) и общий Go CI [48821291928](https://github.com/agentnht/doh-health-monitor/actions/runs/48821291928) завершились success. Rust job прошёл committed fmt, `cargo check --all-targets`, runtime script syntax, **229 unit tests**, `cargo clippy --all-targets -- -D warnings`, static Linux x86_64 build, executable/UI check, daemon/Plugin Manager runtime smoke, candidate ZIP, canonical release-layout archive и smoke-test извлечённого архива.

**M11 — исправлено.** Повторно проверены все 24 файла `rust-core/src/*.rs`: `#[allow(dead_code)]` не осталось. Строгий Clippy `-D warnings` на этом HEAD проходит. Ранее добавленное предостережение в §13.7 было уместно до инвентаризации; теперь оно заменено этим результатом. В PR M11 отмечается `[x]`.

**C4 остаётся частичным, но прежнее описание отсутствующих полей устарело.** В `/status` добавлены `doh_bootstrap`, `last_reload`, `last_error`; `hedge_wins` явно отдаётся как 0, так как hedging не реализован. `process` намеренно содержит Rust/Linux threads, RSS, virtual memory и CPU time, но не выдумывает Go heap allocator и goroutine values. `doh_bootstrap` — snapshot из данных Rust endpoint candidates/probes, а не полная копия Go resolver telemetry: `resolved_by`, `candidate_source`, `last_probe_at`, probe source/error пока не представлены.

Дополнительно добавлен тест сериализации непустого `doh_bootstrap`: hostname, IPv4/IPv6, selected IP, probe result и latency. Обновлён callback reload: mutable `RefCell` borrow завершается до чтения/записи диагностического состояния, чтобы исключить повторный borrow во время `match`.

Уточнения, заменяющие устаревшие фразы выше по документу:
- В §13.3 строка M11 теперь **исправлено**, не «частично подтверждено».
- В §13.5 требование «реализовать недостающие Go fields `/status`» заменено на проверку/согласование оставшихся различий process metrics и неполной детализации `doh_bootstrap`.
- CI green относится к HEAD `a8d05a0`, а не только к прежнему `62b93a4` или `036747d`.


### 13.10. Повторное закрытие H5: параллельные DoH IP attempts (HEAD `8ce0942`, 2026-12-11)

В Rust forwarding добавлен delayed hedging в пределах одного выбранного upstream:
- первая проверенная bootstrap IP запускается немедленно;
- если ответа нет через 250 мс, запускается следующая проверенная IP параллельно;
- транспортная ошибка запускает следующий доступный адрес без ожидания полного timeout;
- SERVFAIL/REFUSED считаются quality rejection, выполняется одна альтернативная попытка, а исходный provider response сохраняется, если альтернатива не дала usable response;
- каждая попытка ограничена оставшимся общим DNS query deadline; переход к fallback upstream остаётся после исчерпания попыток текущего upstream;
- `hedge_wins` теперь реальный атомарный счётчик, а не константный ноль; `bootstrap_extra_attempts` учитывает дополнительные IP attempts.

Добавлены тесты: медленный первый IP выигрывается hedge-вторым; быстрый первый ответ не запускает hedge; SERVFAIL вызывает одну альтернативную попытку. Потерявшие гонку transport calls не прерываются принудительно, но имеют timeout не больше остатка общего query deadline. В отличие от Go, задержка пока фиксированная (250 мс), а не рассчитывается по per-IP EWMA; поэтому H5 **частично закрыт**, не объявляется полным parity до адаптивной задержки и cancellation/transport parity. CI на этом HEAD ещё должен подтвердить реализацию.

**Отложено по решению пользователя:** все проверки на целевом VPS (custom/local CA, Plugin Manager lifecycle/timeout, реальная доставка LucX events, candidate ZIP на целевой платформе) не входят в текущий этап и не считаются локальными кодовыми дефектами.

**Не исправлять без отдельного разрешения/решения:** M1 требует выбора нормативного контракта для `active_upstream`; M12/M13 относятся к другим документам, которые в текущем разрешении только читаются. M2 исправлен и повторно подтверждён в §13.13. H4 transport pool/HTTP2 capability приведены к Go-конфигурации; остаётся отдельный integration assertion negotiated ALPN protocol.


### 13.11. Проверка H5 и финальный локальный CI — HEAD `bf1a594` (2026-12-11)

Rust workflow [48824705878](https://github.com/agentnht/doh-health-monitor/actions/runs/48824705878) завершился **success** на HEAD `bf1a594`. Подтверждены committed rustfmt, `cargo check --all-targets`, runtime script syntax, **232 unit tests** (включая три новых hedge tests), Clippy `--all-targets -- -D warnings`, статическая Linux x86_64 сборка, self-check, embedded UI check, daemon/Plugin Manager runtime smoke, candidate ZIP, canonical release-layout archive и smoke-test извлечённого архива.

Go CI [48824551910](https://github.com/agentnht/doh-health-monitor/actions/runs/48824551910) также завершился **success**: go vet, tests/coverage, race detector, fuzz smoke, resilience benchmarks, staticcheck, govulncheck и Linux amd64 test package. Между проверенным Go HEAD `9aaf489` и текущим `bf1a594` изменялся только Rust formatting в `active_doh_service.rs`; Go implementation не менялась.

**H5 — частично закрыт кодом и подтверждён тестами на HEAD `bf1a594`.** На этом историческом HEAD задержка была фиксированной (250 мс), а проигравший синхронный transport call не отменялся немедленно. Адаптивная per-IP EWMA задержка и дополнительное ограничение времени жизни фоновых попыток внесены позднее; актуальная проверка приведена в §13.12.

**L5 закрыт как неподтверждённая находка:** текущая политика `min_ttl_seconds` — admission threshold, исходный TTL не повышается; повторный аудит не обнаружил отдельного нарушения. **L3 остаётся низкоприоритетным условным пунктом:** расширять DNS label grammar для underscore нужно только если владелец конфигурационного контракта подтвердит такие check targets; HTTPS hostname validation отдельно остаётся ограничением.

VPS acceptance остаётся отложенной по решению пользователя и не входит в эту CI оценку. Нормативный M1, live H2 ALPN assertion для H4 и документы M12/M13 остаются открытыми; M2 исправлен.


### 13.12. H5: adaptive hedging and cancellation of losing requests — HEAD 3a7b4bc (2026-12-12)

Rechecked Rust forwarding against the Go transport path (active_doh_transport_pool.go, active_doh_forward.go, active_doh_dns.go).

- Per endpoint-hostname/bootstrap-IP pair, successful forwarding latency is recorded as EWMA: new = old × 0.7 + sample × 0.3. Transport errors and quality-rejected responses (SERVFAIL, REFUSED, TC) do not train the EWMA.
- Hedge delay is 1.5 × the median per-IP EWMA, clamped to 100–1500 ms; without observations the fallback is 250 ms.
- TC is rejected as a quality response and advances to another checked bootstrap IP. SERVFAIL/REFUSED retain the one-alternative retry policy while preserving the original provider response if the alternative is not usable.
- Background forwarding attempts are globally limited to 512 permits. The query-wide deadline bounds each attempt.
- The production forwarding path now uses pooled async reqwest clients on a shared two-worker Tokio multi-thread runtime. Each attempt has its own cancellation flag; once a usable winner is selected, the remaining flags are set and the losing async request futures are dropped. This cancels the HTTP request/HTTP2 stream rather than leaving a blocking call to run until timeout.
- The adaptive latency map is attached to the async pool, so EWMA-based hedge timing remains active after the transport change.
- Gemini DNS lookup and pinned HTTPS POST use cancellable async requests. ActiveDoH probe DNS/HTTPS GET and candidate endpoint refresh probes now use the same cancellation-aware transport, supporting H8 shutdown propagation.

Regression coverage includes per-IP EWMA, fallback delay and clamp bounds, quality-response exclusion, TC retry, cancellation of the losing hedge, dropping a pending async future, and shutdown-aware probe paths. Rust suite on this HEAD: **248 passed, 0 failed**.

Rust workflow [48979469580](https://github.com/agentnht/doh-health-monitor/actions/runs/48979469580) — **success**: committed rustfmt, cargo check --all-targets --locked, 248 unit tests, Clippy --all-targets --locked -- -D warnings, Linux x86_64 release executable, embedded UI verification, daemon/Plugin Manager runtime smoke, candidate ZIP and extracted release-layout smoke. Go CI [48979469584](https://github.com/agentnht/doh-health-monitor/actions/runs/48979469584) — **success**; production Go source was not changed.

**H5 result:** the code-level gap for immediate cancellation of losing DoH forwarding requests is closed and covered by tests/CI. Provider-specific latency and external VPS acceptance remain separate operational checks.

### 13.13. H4/M2: DoH transport pool parity и фактический peer address — HEAD `d7cd46c` (2026-12-12)

**H4 — transport pool приведён ближе к Go.** Текущий Rust transport — `reqwest 0.12` с включёнными `blocking`, `http2` и `rustls-tls-native-roots`; HTTP/2 negotiation поддерживается через TLS ALPN, HTTP/1.1 остаётся fallback. Pinned client key сохраняет изоляцию по hostname/port/bootstrap IP. Параметры пула выровнены с Go `newPinnedHTTPTransport` / `activeDoHTransportPool`: максимум 64 pinned clients, entry retention 10 минут, idle connection timeout 10 секунд, максимум 1 idle connection на host. Redirects/proxies отключены, endpoint DNS resolution pinned к заданному IP.

H4 пока отмечается **частично**: HTTP/2 capability включена и конфигурация transport согласована с Go `ForceAttemptHTTP2`, но отдельный live/integration assertion фактически согласованного ALPN протокола ещё не добавлен. Не утверждать, что конкретный DoH provider обязательно обслужил тестовый запрос по HTTP/2.

**M2 — исправлено.** Builder использует `send_dns_query_observed`, получает фактический `response.remote_addr()` из установленного socket и проверяет его IP против pinned bootstrap endpoint IP до разбора DNS-ответа и до HTTPS probe. Сам transport также проверяет peer identity/port. Добавлен отрицательный regression test: если DoH socket сообщает чужой peer IP, Builder возвращает отказ и не начинает HTTPS probe.

Rust workflow [48969574513](https://github.com/agentnht/doh-health-monitor/actions/runs/48969574513) завершился **success** на HEAD `d7cd46c`: committed fmt, `cargo check --all-targets --locked`, **239 unit tests**, Clippy `-D warnings`, Linux x86_64 static build и runtime/release-layout smoke. Go CI [48969574435](https://github.com/agentnht/doh-health-monitor/actions/runs/48969574435) также **success**; Go production source не менялся.



### 13.14. C4: ActiveDoH bootstrap provenance и unresolved diagnostics — HEAD `5427d32` (2026-12-12)

**Bootstrap DNS provenance теперь проходит через весь Rust pipeline.**

- `BootstrapResolver::resolve_detailed()` возвращает найденные IP вместе с адресом фактического bootstrap DNS-сервера, который дал первый пригодный A/AAAA ответ. Существующий `resolve()` сохранён как совместимый wrapper.
- `Candidate` хранит `resolved_by`, `candidate_source`, optional `last_probe_at` и `resolution_error`. Источники Rust-кандидата: `dns` (обычное разрешение), `literal` (IP непосредственно в HTTPS URL), `cache` (повторное использование ранее выбранных IP после ошибки refresh). При cache reuse сохраняются исходные `resolved_by` и `resolved_at`.
- `last_probe_at` фиксируется отдельно после завершения endpoint probe cycle. Если IP не получены и probe не запускался, поле остаётся JSON `null`, а не маскируется временем DNS resolution.
- `EndpointProbe` сохраняет `source` и текст `error` наряду с IP/result/response_ms; `/status` публикует эти значения.
- Полный DNS failure больше не удаляет upstream из status snapshot: unresolved candidate остаётся с пустым IP list и `resolution_error`, но selector отклоняет его, поскольку `valid_candidate()` требует хотя бы один пригодный IP. Такой кандидат не может стать активным.
- Rust не имеет Go `configured_fallback` bootstrap IP list в этом пути; соответствующий source не имитируется. `resolved_by` остаётся null, если реальный DNS ответ не получен.

Регрессионное покрытие добавлено для: resolver identity в `resolve_detailed()`, сохранения unresolved candidate после DNS failure, независимого `last_probe_at`, serialisation `resolved_by`/`candidate_source` и probe `source/error`, а также передачи probe error через refresh path.

**CI подтверждён на одном и том же HEAD `5427d32d51834c8c806a46842ae74a7aeeca40d1`:**
- Rust workflow [48972893410](https://github.com/agentnht/doh-health-monitor/actions/runs/48972893410) — **success**: committed rustfmt, `cargo check --all-targets --locked`, unit tests, Clippy `-D warnings`, Linux x86_64 executable, embedded UI check, daemon/Plugin Manager runtime smoke, candidate ZIP, canonical release-layout archive и extracted-plugin smoke.
- Go CI [48972893346](https://github.com/agentnht/doh-health-monitor/actions/runs/48972893346) — **success**: go vet, tests/coverage, race detector, DNS fuzz/resilience smoke, staticcheck, govulncheck и Linux amd64 test package.

**Итог C4: bootstrap telemetry gap по перечисленным полям закрыт в коде и подтверждён CI. Общий C4 остаётся частично исправленным** из-за намеренно отличающихся Go-specific process metrics (Rust threads/RSS/virtual/CPU вместо Go allocator heap/goroutines) и оставшихся полей/контрактных различий, которые не следует заполнять выдуманными значениями. VPS acceptance по-прежнему отложена по решению пользователя.


### 13.15. H4: фактическая TLS ALPN negotiation для HTTP/2 — HEAD `7f4ecb9` (2026-12-12)

Добавлена отдельная интеграционная проверка negotiated ALPN, не ограничивающаяся наличием feature `http2` в Cargo manifest.

- Общая конфигурация DoH HTTP client вынесена в `dns_client_builder()`; рабочий `build_dns_client()` использует этот же builder. Тест тем самым проходит через те же production настройки reqwest: HTTPS-only, redirect/proxy off, endpoint resolution pinned к bootstrap IP и HTTP/2 capability.
- Тест поднимает локальный TLS server на loopback с ephemeral port. Server предлагает ALPN `h2` и `http/1.1`; reqwest client выполняет TLS handshake, а server считывает реально выбранный протокол через `ServerConnection::alpn_protocol()`.
- Assertion требует именно `h2`. Это подтверждает фактическую TLS ALPN negotiation, а не только включённую compile-time feature.
- Сертификат и его private key — тестовая localhost identity. `danger_accept_invalid_certs(true)` и короткий timeout применяются только к client instance внутри теста; production builder не менялся; bypass сертификата изолирован внутри test-only client instance. `rustls` и `base64` добавлены только в dev-dependencies.
- Тест проверяет negotiation с контролируемым TLS peer; он не утверждает, что любой внешний DoH provider или конкретный VPS обязательно выберет HTTP/2.

**Проверки на кодовом HEAD `7f4ecb901d18a2183b1495b326551ca9638427f7`:**
- Rust workflow [48974295251](https://github.com/agentnht/doh-health-monitor/actions/runs/48974295251) — **success**: committed rustfmt, `cargo check --all-targets --locked`, **242 unit tests**, Clippy `-D warnings`, Linux x86_64 executable, embedded UI, daemon/Plugin Manager runtime smoke, experimental sidecar ZIP и canonical release-layout candidate с extracted-plugin smoke.
- Go CI [48974295238](https://github.com/agentnht/doh-health-monitor/actions/runs/48974295238) — **success**: go vet, Go tests/coverage, race detector, DNS fuzz/resilience smoke, staticcheck, govulncheck и Linux amd64 test package. Production Go source не менялся.

**Итог H4:** pool parity и фактическая ALPN negotiation `h2` теперь покрыты кодом и CI. Внешняя проверка конкретного provider/VPS остаётся частью отложенной acceptance, но не блокирует закрытие этого code-level gap.

### 13.16. H8: shutdown cancellation propagation — HEAD 96f5134 (2026-12-12)

- Main daemon shares its stop Arc<AtomicBool> with the ActiveDoH service thread. The scheduler calls run_cycle_until; shutdown stops candidate refresh, prevents the probe runner from starting further targets/IP attempts, and prevents selector/snapshot publication.
- Regular ActiveDoH probe DNS requests and pinned HTTPS GET requests use cancellable async reqwest calls. Candidate endpoint refresh probes also use cancellable DNS/HTTPS requests; shutdown can drop an already-running request future rather than waiting for its full probe timeout.
- Gemini A lookup and pinned HTTPS POST use the same cancellable async transport.
- Bootstrap DNS UDP receive polls the stop flag at 100 ms while preserving the configured overall resolver timeout. A truncated-response TCP fallback now uses cancellable Tokio connect/write/read; cancellation drops the pending I/O future, and the fallback consumes only the time remaining in the original resolver deadline.
- DNS/TCP idle connection reads poll stop every 100 ms and preserve partial length/query bytes between reads. The normal 10-second TCP idle timeout remains unchanged, so normal keep-alive behavior is not shortened.
- The daemon shares its stop flag with the inbound DNS peer handler. In-flight DNS requests poll shutdown while waiting for single-flight ownership, cancel active hedged DoH attempts, stop launching retries, and return without publishing a stale/failure response after shutdown. The UDP worker and TCP connection thread can therefore leave a pending DoH forward without waiting for the full query deadline.
- HTTP tests/run uses a shutdown-aware child-process wait and terminates the child process group when the daemon stop flag is set; the temporary Web UI retains its bounded graceful shutdown.

Regression tests cover cancellation before an ActiveDoH cycle, no probe transport start after cancellation, bootstrap UDP cancellation while waiting for a reply, cancellation of a bootstrap TCP fallback blocked on its response, dropping pending async HTTP futures, prompt TCP idle-connection shutdown, and cancellation of in-flight inbound DNS forwarding. On code HEAD `3cbd3d9`, formatting, `cargo check --all-targets --locked`, and **250 unit tests** passed. Strict Clippy initially identified two obsolete wrappers; they were removed in `96f5134`, and the complete workflow on that exact HEAD is pending.

**H8 result:** shutdown cancellation now reaches the ActiveDoH cycle, in-flight inbound DNS forwarding, bootstrap UDP and truncated-response TCP fallback, probe runner, endpoint refresh and Gemini transport. The remaining acceptance boundary is the exact process exit time and SIGTERM/SIGKILL behavior under the real LucX Plugin Manager; this is not claimed as verified.



### 13.17. Script-level black-box audit verification — HEAD `5a7519bed65d86d55c88c14af0fbe36c38385362` (2026-12-14)

Проверены не только unit tests, но и фактические вызовы audit/runtime scripts в GitHub Actions на указанном HEAD.

**Rust workflow [49279468872](https://github.com/agentnht/doh-health-monitor/actions/runs/49279468872) — success.** Все шаги job `rust-core` завершились success:
- `Check runtime smoke script syntax`: `bash -n` для runtime/build/install scripts и Python AST parsing для трёх emulator scripts.
- `Run unit tests`, `Run Clippy`, `Build Linux x86_64 executable`, `Verify executable and embedded UI`.
- `Smoke-test the real daemon and Plugin Manager entrypoint`: успешно выполнен `scripts/test-rust-core-runtime.sh` на собранном daemon.
- `Build canonical release-layout plugin archive`: успешно выполнен `scripts/build-rust-core-release.sh`, включая повторные fmt/test/clippy/build, binary self-check, static-link/CPU-baseline checks, runtime smoke и сборку ZIP.
- `Smoke-test extracted release-layout plugin`: runtime smoke повторён на извлечённом из ZIP бинарнике.
- Сборка экспериментального sidecar ZIP, проверка состава/manifest и загрузка artifacts также завершились success.

**Что реально покрывает runtime script и вызываемые им Python emulators:**
- Bootstrap DNS: UDP-ответ с TC → DNS/TCP fallback; принятие полного A-ответа; отклонение TCP-ответа с TC, malformed Authority count и EDNS Extended RCODE. Одновременно проверяются результаты разрешения пяти bootstrap endpoints, endpoint probe и выбор валидного DoH upstream.
- TLS DoH end-to-end: локальный HTTPS DoH emulator с тестовым CA; проверка endpoint GET/POST и отклонение endpoint с неверной TLS identity.
- Black-box DNS: malformed datagram corpus и TCP edge streams; 32 idle DNS/TCP peers; 32 HTTP clients с незавершёнными headers и ещё 32 с незавершёнными bodies при проверке быстрой доступности `/healthz`; 32 concurrent DNS/UDP queries и DNS/TCP query.
- Ответы upstream: неправильный DNS transaction ID, усечённая секция Answer, неверный A RDLENGTH, дублирующиеся SVCB/HTTPS параметры, некорректный ECS и ненулевые EDNS Padding bytes должны быть отвергнуты.
- Cache/fallback: short-lived SERVFAIL cache с восстановлением ID запроса, stale positive answer при последующем HTTP 503, NXDOMAIN/NODATA negative caching с SOA TTL и отсутствие кэширования negative ответа без SOA; 32-way same-key coalescing проверяется по единственному DoH forwarding.
- Runtime/Plugin Manager: bearer auth для status API, Unix event socket и HTTP 204, временный Web UI bootstrap/session cookie, authenticated status/config, logout/revocation/token replay rejection, feature CLI validation/idempotency, DNS local-host UDP/TCP и остановка Web UI по EOF управляющего pipe.
- Shutdown: запрос удерживается DoH emulator 8 секунд; SIGTERM во время in-flight DNS/DoH должен завершить daemon менее чем за 2 секунды и освободить клиентский процесс. Проверка не полагается только на unit-level cancellation.

**Go CI [49279469006](https://github.com/agentnht/doh-health-monitor/actions/runs/49279469006) — success** на том же HEAD: shell/JS syntax, Web UI reload hint, plugin-management shell tests, DNS integration checker tests, go vet, Go tests/coverage и critical coverage gate, race detector, DNS fuzz smoke, resilience benchmark smoke, staticcheck, govulncheck и Linux amd64 package.

**Границы результата:** эти проверки доказывают прохождение CI emulator/runtime сценариев на чистом GitHub Actions runner. Они не являются VPS acceptance: не проверяют реальный systemd unit, реальные PID-owned production listeners, внешнего DoH provider, сетевые условия конкретного VPS или полный root-mode Plugin Manager preflight. Скрипт runtime smoke намеренно проверяет privilege guard для `check` без запуска полноценной проверки systemd/PID на VPS. Также TLS emulator предлагает ALPN только `http/1.1`; он не заменяет отдельный live ALPN `h2` assertion, который фиксируется в предыдущих разделах отчёта.

**Итог:** скриптовое black-box покрытие DNS/bootstrap/DoH/cache/concurrency/runtime/UI/shutdown на HEAD `5a7519b` подтверждено зелёным Rust workflow; Go CI на том же HEAD также зелёный. VPS/provider acceptance и production systemd preflight остаются явно вне этой проверки.


### 13.18. Concurrent in-flight cache publication regression — HEAD `1cbdc0bf497ec7df6d9ce68074168dce0c5d6186` (2026-12-14)

Добавлен Rust regression test `active_doh_service::tests::concurrent_inflight_responses_cannot_write_after_selection_publication`:
- 24 независимых writer threads одновременно подходят к точке записи DNS cache.
- Тест удерживает тот же `cache_scope_lock`, который сериализует публикацию selection и запись ответа; публикует новое `selection_generation`, после чего отпускает lock.
- Каждый writer пытается записать валидный положительный DNS-ответ с A RR, используя старый `FailureScope`. Все 24 записи обязаны вернуть `false`; cache должен остаться пустым.
- Важно: regression использует cacheable positive response, а не SERVFAIL, чтобы тест не проходил ложно из-за штатного отказа кэшировать SERVFAIL.

**Rust workflow [49281077502](https://github.com/agentnht/doh-health-monitor/actions/runs/49281077502) на HEAD `1cbdc0b` — success.** Подтверждены:
- committed rustfmt check, `cargo check --all-targets --locked`, runtime script syntax и strict Clippy;
- `cargo test --locked`: **330 passed, 0 failed**; новый concurrent regression test явно отмечен `ok`;
- Linux x86_64 musl release build, self-check бинарника, static-link и x86-64 baseline verification;
- полный daemon + Plugin Manager runtime smoke;
- canonical release-layout archive build, experimental sidecar ZIP assembly и smoke-test извлечённого release-layout plugin;
- оба release artifacts успешно загружены: `doh-health-monitor-rust-linux-amd64-experimental` и `doh-health-monitor-rust-release-layout-candidate`.

**Go CI [49281077317](https://github.com/agentnht/doh-health-monitor/actions/runs/49281077317) на том же HEAD — success:** все 24 шага, включая Go tests/coverage, race detector, DNS fuzz smoke, staticcheck, govulncheck и Linux amd64 package.

**История проверки:** первый коммит теста `5d3367d` был остановлен rustfmt check; исправление форматирования внесено в `a52dd2d`. При повторном анализе теста выявлено, что SERVFAIL мог не попасть в cache независимо от generation guard; тест усилен положительным cacheable DNS-ответом в `1cbdc0b`. Именно конечный HEAD `1cbdc0b` прошёл оба полных workflow.

**Итог:** конкурентная защита от записи DNS-ответов старого selection generation теперь подтверждена исполняемым Rust-тестом и зелёными Rust/Go CI на одном и том же HEAD. Это не заменяет отдельный нагрузочный тест одновременного переключения конфигурации при реальных сетевых DoH-запросах; этот сценарий остаётся следующим отдельным объектом аудита.


### 13.19. Concurrent config-generation cache publication regression — HEAD `ab0ae644f2c4c0abb4a8b54bece7859018411f02` (2026-12-14)

Добавлен отдельный Rust regression test `active_doh_service::tests::concurrent_inflight_responses_cannot_write_after_config_publication`, дополняющий selection-generation test из 13.18:
- 24 writer threads одновременно достигают точки записи DNS cache.
- Под тем же `cache_scope_lock` публикуется новый `config_generation`, при этом `selection_generation` остаётся прежним.
- Все 24 попытки записи валидного положительного DNS-ответа со старым `FailureScope` обязаны вернуть `false`; DNS cache должен остаться пустым.
- Тем самым config и selection generation проверяются независимо, а не одним составным изменением.

**Rust workflow [49281764111](https://github.com/agentnht/doh-health-monitor/actions/runs/49281764111) на HEAD `ab0ae64` — success.** В логе `cargo test --locked` явно подтверждены оба новых теста (`...after_config_publication ... ok` и `...after_selection_publication ... ok`): **331 passed, 0 failed**. Повторный запуск unit tests внутри canonical release build также дал 331/331. Успешны formatting, all-targets check, script syntax, strict Clippy, Linux x86_64 musl build, executable/static-link/CPU-baseline verification, daemon + Plugin Manager runtime smoke, canonical release-layout archive, experimental sidecar ZIP и smoke-test распакованного plugin. Оба release artifacts загружены.

**Go CI [49281764095](https://github.com/agentnht/doh-health-monitor/actions/runs/49281764095) на том же HEAD — success:** 24/24 шага, включая Go tests/coverage, race detector, DNS fuzz smoke, staticcheck, govulncheck и Linux amd64 package.

**Итог:** устаревшие in-flight ответы отвергаются при независимой смене как `selection_generation`, так и `config_generation`; оба сценария подтверждены конкурентными Rust tests на общем зелёном Rust/Go CI HEAD. Это проверяет generation/cache synchronization на уровне resolver. Полная сетево-интеграционная гонка с одновременно выполняемыми внешними DoH HTTP requests и реальным hot reload всё ещё отдельный сценарий и не заявляется как покрытый этими unit tests.


### 13.20. Concurrent in-flight shutdown cancellation stress — HEAD `6d12af73de19a52d1e8f8e842d0828baceba9f3f` (2026-12-14)

Добавлен `active_doh_service::tests::daemon_shutdown_cancels_many_concurrent_dns_forwarding_attempts`:
- Одновременно запускаются 24 DNS forwarding calls с одним активным DoH endpoint на каждый вызов и отдельным тестовым `DnsRequestGate`.
- Test barrier синхронизирует старт; тест ждёт подтверждения, что все 24 send closures действительно начали работу, и только затем поднимает общий shutdown flag.
- Каждый closure обязан получить cancellation token, выйти по отмене и зафиксировать cancellation. Каждый внешний forwarding call должен завершиться без DNS response и с одним запущенным attempt.
- Проверяется возврат всех 24 cancellation closures и освобождение всех gate permits. Время возврата внешних forwarding calls измеряется отдельно от bounded cleanup внутренних worker threads, чтобы не смешивать latency shutdown и планирование cleanup.

**Rust workflow [49282809860](https://github.com/agentnht/doh-health-monitor/actions/runs/49282809860) на HEAD `6d12af7` — success.** Оба запуска unit tests (обычный и внутри canonical release build) дали **332 passed, 0 failed**. В логах явно отмечены как `ok`:
- `concurrent_inflight_responses_cannot_write_after_config_publication`;
- `concurrent_inflight_responses_cannot_write_after_selection_publication`;
- `daemon_shutdown_cancels_many_concurrent_dns_forwarding_attempts`.

Также успешно завершились formatting, all-targets check, script syntax, strict Clippy, Linux x86_64 musl build, binary/static-link/CPU baseline verification, daemon + Plugin Manager runtime smoke, canonical release-layout archive, experimental sidecar ZIP и smoke-test извлечённого plugin. Оба release artifacts загружены.

**Go CI [49282822988](https://github.com/agentnht/doh-health-monitor/actions/runs/49282822988) на том же HEAD — success:** 24/24 шага.

**История:** прогон на промежуточном SHA `43918ed` остановился на единственном rustfmt переносе строки; исправление — `6d12af7`. На конечном SHA форматирование и все тесты прошли.

**Итог:** теперь подтверждены три отдельные concurrency guarantees: старый cache writer не переживает selection publication; старый cache writer не переживает config publication; 24 одновременно активных DoH forwarding calls отменяются при общем shutdown, не возвращают ответ и освобождают permits. Это всё ещё не заменяет отдельный live-provider/network fault-injection test с реальными HTTPS соединениями и параллельным hot reload на VPS.


### 13.21. Concurrent hedged DoH shutdown stress — HEAD `95df6c8f2c4cdfa468c89ffb292f808c512fc266` (2026-12-14)

Добавлен `active_doh_service::tests::daemon_shutdown_cancels_concurrent_hedged_dns_forwarding_attempts` — дополнение к 24-request single-attempt shutdown stress из 13.20:
- 24 запроса стартуют одновременно, каждый имеет два успешных endpoint IP и запускает hedge attempt по deterministic fallback hedge delay.
- Тест ждёт подтверждения старта всех **48** send closures до установки общего shutdown flag.
- Все 48 cancellation tokens должны быть выставлены; каждый closure должен завершиться как Cancelled.
- Все 24 внешних forwarding calls обязаны вернуть отсутствие DNS response и ровно два запущенных attempts.
- Проверяются 48 завершённых closures, нулевое число активных gate permits и быстрый возврат внешних forwarding calls; cleanup внутренних worker threads ожидается отдельно с bounded deadline.

**Rust workflow [49283773968](https://github.com/agentnht/doh-health-monitor/actions/runs/49283773968) на HEAD `95df6c8` — success.** Unit tests: **333 passed, 0 failed**; тест `daemon_shutdown_cancels_concurrent_hedged_dns_forwarding_attempts ... ok` явно присутствует в логе. Повторный unit-test прогон в canonical release build также дал 333/333. Formatting, all-targets check, script syntax, strict Clippy, Linux x86_64 musl build, binary/static-link/CPU baseline verification, daemon + Plugin Manager smoke, canonical archive build, experimental ZIP, extracted-plugin smoke и оба artifact uploads завершились success.

**Go CI [49283785607](https://github.com/agentnht/doh-health-monitor/actions/runs/49283785607) на том же HEAD — success:** 24/24 шага.

**История форматирования:** первый запуск нового hedged stress test обнаружил только rustfmt line-wrap diffs; они исправлены в последовательных formatting-only commits, конечный SHA `95df6c8` прошёл committed formatting check и оба полных workflow.

**Итог:** shutdown stress теперь покрывает 24 одновременных single-attempt requests и 24 одновременных hedged requests (до 48 активных DoH attempts), проверяя cancellation и освобождение permits. Это всё ещё emulator/unit-level forwarding transport, не внешний live DoH provider и не VPS/systemd acceptance.


### 13.22. Concurrent cache-read isolation across selection publication — HEAD `b32c3526f57d307341f15dfbca76148d018fa953` (2026-12-14)

Добавлен `active_doh_service::tests::concurrent_cache_readers_cannot_serve_after_selection_publication`:
- В DNS cache заранее сохраняется валидный положительный ответ под старым `FailureScope`.
- 24 reader threads синхронно доходят до cache lookup, пока тест удерживает `cache_scope_lock`.
- Под lock публикуется новый `selection_generation`; после release все 24 readers должны получить cache miss, хотя прежняя запись остаётся физически в cache.
- Проверяется, что старая запись недоступна после publication, а не то, что selection switch обязан немедленно очищать весь cache. Это сохраняет предусмотренное поведение stale/cache entries при смене selection.

**Rust workflow [49284400351](https://github.com/agentnht/doh-health-monitor/actions/runs/49284400351) на HEAD `b32c352` — success:** **334 passed, 0 failed** в обычном и повторном unit-test прогоне canonical release build; новый concurrent reader test явно отмечен `ok`. Также прошли rustfmt, all-targets check, script syntax, strict Clippy, Linux x86_64 musl build, binary/static-link/CPU baseline checks, daemon + Plugin Manager runtime smoke, canonical archive, experimental ZIP, extracted-plugin smoke и artifact uploads.

**Go CI [49284409920](https://github.com/agentnht/doh-health-monitor/actions/runs/49284409920) на том же HEAD — success:** 24/24 шага, включая Go tests/coverage, race detector, DNS fuzz and resilience benchmark smoke, staticcheck, govulncheck и Linux amd64 package.

**Итог:** concurrency coverage теперь включает оба направления cache-scope guard: старые in-flight ответы не могут записаться после смены generation, а уже сохранённые ответы старого selection не могут быть прочитаны конкурентными readers после публикации нового selection.


### 13.23. Concurrent stale-cache read isolation across config publication — HEAD `183d1cd97e5ec5d2fb937ac230cf8fdf9405a9a0` (2026-12-14)

Добавлен `active_doh_service::tests::concurrent_stale_readers_cannot_serve_after_config_publication`:
- Сохраняется положительный DNS answer с коротким TTL, после чего он переходит в stale window.
- 24 reader threads синхронно подходят к `stale_response_if_config_current` при удерживаемом `cache_scope_lock`.
- Публикуется новый `config_generation`, не меняя `selection_generation`; все 24 readers должны получить `None`.
- Физическая stale entry остаётся в cache (проверяется `stats().entries == 1`), но старый config больше не может получить её как stale fallback.

**Rust workflow [49285379985](https://github.com/agentnht/doh-health-monitor/actions/runs/49285379985) на HEAD `183d1cd` — success:** **335 passed, 0 failed** в обычном и повторном unit-test прогоне canonical release build; новый concurrent stale-reader test явно отмечен `ok`. Успешны rustfmt, all-targets check, script syntax, strict Clippy, Linux x86_64 musl build, executable/static-link/CPU baseline verification, daemon + Plugin Manager runtime smoke, canonical archive, experimental ZIP, extracted-plugin smoke и оба artifact uploads.

**Go CI [49285389578](https://github.com/agentnht/doh-health-monitor/actions/runs/49285389578) на том же HEAD — success:** 24/24 шага, включая race detector, DNS fuzz, resilience benchmark smoke, staticcheck, govulncheck и Linux amd64 package.

**Итог:** свежие cache reads после смены selection generation и stale fallback reads после смены config generation теперь проверены конкурентными reader tests; старые entries могут оставаться физически сохранёнными в пределах TTL/stale window, но generation guards не позволяют выдать их клиенту.


### 13.24. Concurrent failure-cache read isolation across selection publication — HEAD `7544c82ba4776feb319827cd61df5cc49798d674` (2026-12-14)

Добавлен `active_doh_service::tests::concurrent_failure_cache_readers_cannot_serve_after_selection_publication` для отдельной failure-cache структуры:
- Подготавливается SERVFAIL entry, сохранённая под старым `FailureScope`.
- 24 reader threads синхронно доходят до `cached_failure_if_scope_current`, пока тест удерживает `cache_scope_lock`.
- Публикуется новый `selection_generation` без изменения config generation.
- Все 24 readers должны получить `None`; failure-cache entry старого scope не может выдать старый SERVFAIL после publication.

**Rust workflow [49286101930](https://github.com/agentnht/doh-health-monitor/actions/runs/49286101930) на HEAD `7544c82` — success:** **336 passed, 0 failed** в обычном и повторном unit-test прогоне canonical release build; новый concurrent failure-cache reader test явно отмечен `ok`. Успешны formatting, all-targets check, script syntax, strict Clippy, Linux x86_64 musl build, binary/static-link/CPU baseline verification, daemon + Plugin Manager runtime smoke, canonical archive, experimental ZIP, extracted-plugin smoke и оба artifact uploads.

**Go CI [49286114116](https://github.com/agentnht/doh-health-monitor/actions/runs/49286114116) на том же HEAD — success:** 24/24 шага.

**Итог:** concurrent reader coverage охватывает три независимых пути ответа: fresh positive DNS cache, stale fallback cache и отдельный SERVFAIL failure cache. После generation publication ни один из этих старых scope не должен быть доступен читателю.


### 13.25. Concurrent DNS single-flight waiter shutdown — HEAD `c1833004ab65c6e066927860a04c0605002c1cf9` (2026-12-14)

Добавлен `active_doh_service::tests::daemon_shutdown_releases_concurrent_dns_single_flight_waiters`:
- Один запрос удерживает ownership для single-flight key.
- 24 дополнительных waiter threads одновременно входят в `acquire_dns_flight` с общим shutdown flag и тем же key.
- Тест дожидается, пока счётчик `dns_coalesced` подтвердит, что все 24 реально заблокированы за owner, и только затем выставляет shutdown.
- Все waiters должны проснуться, вернуть отсутствие guard/ownership и завершиться менее чем за 250 ms; owner освобождается после проверки.
- Guard проверяется и уничтожается внутри waiter thread; наружу возвращается только bool. Это избегает возврата borrowed `DnsFlightGuard` за lifetime локального Arc.

**Rust workflow [49287198260](https://github.com/agentnht/doh-health-monitor/actions/runs/49287198260) на HEAD `c183300` — success:** **337 passed, 0 failed** в обычном и повторном unit-test прогоне canonical release build; новый single-flight shutdown test явно отмечен `ok`. Formatting, all-targets check, script syntax, strict Clippy, Linux x86_64 musl build, executable/static-link/CPU baseline checks, daemon + Plugin Manager smoke, canonical archive, experimental ZIP, extracted-plugin smoke и оба artifact uploads — success.

**Go CI [49287207135](https://github.com/agentnht/doh-health-monitor/actions/runs/49287207135) на том же HEAD — success:** 24/24 шага.

**История проверки:** первый вариант тестового harness не компилировался из-за Rust borrow lifetime (`E0515`), поскольку пытался вернуть `DnsFlightGuard` из потока, владеющего локальным Arc. Это исправлено в `c183300`; финальный SHA прошёл все проверки.

**Итог:** shutdown concurrency coverage теперь проверяет не только активные HTTP/DoH attempts и hedge workers, но и запросы, ожидающие освобождения DNS single-flight owner. При shutdown waiters не должны оставаться заблокированными до исходного query deadline.

### 13.26. Дополнение аудита: HTTP response batching, EDNS Padding и root test seams — 2026-12-15

Проверены четыре замечания, отделённые по компоненту и уровню риска.

1. **HTTP response batching (низкий приоритет, Rust).** `http_server.rs::write_response` ранее выполнял несколько `write!` непосредственно в `TcpStream` для status line и каждой строки заголовка. Ответ теперь полностью собирается в буфер заголовков + body и передаётся одним `write_all`. Это сокращает системные вызовы записи на уровне приложения; оно не гарантирует один TCP segment или один `recv` у клиента.
2. **EDNS Padding (низкий приоритет, RFC conformance, Rust).** Удалена проверка, требовавшая нулевые байты в option code 12. Валидатор по-прежнему проверяет структуру и длину опции, но принимает любые значения Padding octets, как требует RFC 7830 §3. Тест переименован и проверяет empty, zero, non-zero и 0xff payload.
3. **Привилегированные path overrides (средний приоритет, общий Plugin Manager script).** Удалены безусловные `DHM_SYSTEMD_UNIT_DIR` и `DHM_SYSTEMD_HEALTHCHECK_PATH` overrides. Production defaults теперь фиксированы. Для shell harness оставлен явный `DHM_TEST_MODE=1`; overrides принимаются только внутри приватного `mktemp -d` root под /tmp или /var/tmp, с проверкой owner/mode 0700 и containment для unit directory и healthcheck parent. Test harness проверяет, что без test flag environment overrides игнорируются. Это устраняет влияние случайно сохранённого root environment на production пути; test mode остаётся намеренным тестовым интерфейсом и не должен передаваться обычной root-сессии.
4. **Информационные наблюдения.** Стартовый порядок логов (SMART_HOSTS runtime disabled до START), незакреплённый `rustup stable` toolchain и измеренная цена глобального `cache_scope_lock` (до 7% на 1 CPU в указанном workload) занесены как наблюдения, не как блокеры. `Cargo.lock` фиксирует зависимости, но сам по себе не фиксирует версию Rust compiler/toolchain.

Кодовые изменения внесены; окончательный статус проверки зависит от CI на новом HEAD.

**EML-020 verification update — 2026-12-15:** итоговый HEAD `08d197a2ebf7812f4ac36c76f28ba1d32dca6657` прошёл полный Rust CI: formatting, all targets, 339 unit tests, Clippy, Linux x86_64 build, embedded UI verification, daemon/Plugin Manager runtime smoke, canonical release archive, sidecar ZIP, extracted release-layout smoke и artifact upload. Общий Go CI на том же HEAD также завершился успешно. Во время проверки были синхронизированы тестовые ожидания: EDNS Padding с произвольными octets принимается, malformed ECS по-прежнему отвергается.