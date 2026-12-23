# Аудит мёртвого кода и коллизий: Rust и shell-скрипты

**Репозиторий:** `agentnht/doh-health-monitor`
**Ветка:** `experiment/rust-quad-doh-integration`
**Проверенный коммит:** `c2b5a134` (2026-12-20)
**Объём:** `rust-core` (21 модуль + broker), `telegram-bot`, 11 shell-скриптов, 5 Python-харнессов, Web UI, документы и конфигурации.

---

## 1. Вердикт

На момент исходного аудита компилятор мёртвого кода не выдавал предупреждений; единственный `#[allow(dead_code)]` был избыточен и удалён в рамках C9. В исходном состоянии на commit `c2b5a134` аудит обнаружил перечисленные ниже проблемы. Последующие remediation C1–C4 устранили часть находок; актуальные статусы приведены в таблице раздела 9 и журнале. C5 реализован и принят полным CI workflow #3298; VPS-проверка ещё не выполнялась. C6 закрыт по CI #3305. C7 закрыт: DNS wire helpers, public-IP validation и `json_quote` унифицированы, все потребители проверены полным CI #3321; подробности — `docs/rust-quad-doh-remediation.md`, §15.18. C8 закрыт полным CI #3332; C9 закрыт полным CI #3333; C10 требует дальнейшей проверки и/или исправлений.

- **2 мёртвых ключа конфигурации**, которые разбираются, проверяются и записываются обратно, но нигде не используются;
- **параллельная тестовая реализация пула DoH-клиентов** (историческая находка; устранена в C1: тесты переведены на production async pool);
- **молчаливая смена семантики** старого ключа `smartdns_enabled` (историческая находка; устранена в C2 явной ошибкой для `false`);
- **дубли security-чувствительного кода** с расходящимися проверками (`atomic_write`; исходное расхождение устранено в C3), тройное копирование DNS-декодера и «публичного IP»;
- **коллизия порта по умолчанию** (5355 это порт LLMNR), воспроизведённая живым запуском;
- набор мёртвых файлов и ссылок в документации.

Совпадений имён юнитов, путей, команд broker/бот и переменных окружения между shell и Rust (то есть настоящих контрактных коллизий) **не обнаружено**: всё согласовано. Web UI (JS/HTML) чист.

> **Граница проверки.** Всё получено статическим анализом и живыми запусками в песочнице (Rust 1.100, 1 CPU). Покрытие кода (llvm-cov) измерить не удалось: в окружении нет llvm-инструментов. Поэтому «мёртвый» означает «нигде не читается и не вызывается по статическому анализу», а не «не исполнялся в тестах».

---

## 2. Как проверялось

| Метод | Результат |
|---|---|
| Снятие `#[allow(dead_code)]`, `cargo build --all-targets` | предупреждений нет (единственный `allow` стоял на `#[cfg(test)]`-функции) |
| `RUSTFLAGS="-W unused -W dead_code -W unreachable_pub"` | 254 предупреждения `unreachable_pub` (избыточный `pub` в бинарном крейте), мёртвого кода нет |
| Использование полей `Config` в производственном коде | 2 поля не читаются (раздел 3.1) |
| Использование Cargo-зависимостей (оба крейта) | все используются |
| Дубли функций по телам и расхождения (Rust) | раздел 5 |
| Одноимённые константы с разными значениями | раздел 4.4 |
| `shellcheck 0.12.0` по 11 скриптам, `bash -n` | 0 ошибок; предупреждения и анализ графа функций: разделы 3.5, 4.5 |
| Контракты shell ↔ Rust (команды broker/бот, переменные окружения, имена юнитов/путей/портов) | расхождений нет |
| JSON `/status`: дубликаты ключей, потребители ключей | дубликатов нет, 244 листовых ключа |
| Web UI: функции, `id` элементов | дублей, мёртвых функций и «висячих» `id` нет |
| Файлы, не упомянутые нигде; пути в документах, которых нет | раздел 3.6 |
| Живые запуски: устаревшие ключи конфига, порт 5355 | разделы 4.1, 4.3 |

---

## 3. Мёртвый код и мёртвые данные

### 3.1. [Средняя] Мёртвые ключи конфигурации

| Ключ | Что происходит | Доказательство |
|---|---|---|
| `smart_hosts_source_url` | разбирается, нормализуется (умолчание на RussiaFancyLists), проверяется (https, ≤ 2048 символов), сохраняется обратно в `config.json`; **нигде не читается**: источники SRC зашиты в `source_specs` | поле не используется нигде вне `config.rs`; после запуска ключ остаётся в файле |
| `upstreams[].bootstrap_ips` | разбирается, проверяется, сериализуется; **не участвует** в получении адресов кандидатов (они берутся из `bootstrap_resolvers`) | поле не используется нигде вне `config.rs` |

Оба ключа остались от прежней модели. Последующее исправление C4 теперь явно отклоняет пользовательское значение `smart_hosts_source_url` (кроме пустого/legacy default) с указанием на `smart-hosts-sources.json`, а непустой `upstreams[].bootstrap_ips` — с указанием на top-level `bootstrap_resolvers`. Таким образом, silent no-op устранён на уровне config validation; физическое удаление legacy полей из схемы/сериализации не выполнялось. Изменение внесено в commit `84e8099c`, тестовая фикстура исправлена в `117aef19`; CI подтверждён последующим прогоном #3244 на HEAD `c5c11b26fae849bfd925c96fdcae6d6c2a8cf1ef`; полный ZIP и E2E шаги прошли успешно.

### 3.2. [Средняя, устранено C1] Производственный пул DoH-клиентов не проверялся тестами; тесты проверяли тестовый дубль

В `doh_client.rs` две параллельные реализации:

| | Производство | Только тесты (`#[cfg(test)]`) |
|---|---|---|
| Пул клиентов | `ASYNC_DNS_CLIENTS` (async `reqwest::Client`), `async_dns_client`, `evict_async_dns_client` | `DNS_CLIENTS`, `DnsPoolEntry`, `pooled_dns_client`, `evict_pooled_dns_client` (blocking-клиент) |
| Устаревание записей | **нет** по возрасту; при заполнении (64) весь пул очищается целиком | есть удаление по возрасту (`DNS_POOL_ENTRY_MAX_IDLE_AGE` 10 мин), вытеснение по давности |
| EWMA для hedge | `ASYNC_DNS_LATENCIES` | читается из тестового пула |

Подсчёт обращений из тестов: к производственному пулу **0**, к тестовому **7**. Тесты `pooled_dns_client_reuses_same_endpoint_and_separates_bootstrap_ips` и `pooled_dns_hedge_delay_uses_per_ip_ewma_and_clamps` проверяют именно тестовый дубль; в самой производственной функции `pooled_dns_hedge_delay` есть ветка под `#[cfg(test)]`, читающая тестовый пул. Единственный тест производственного пути `send_dns_query_pooled_cancellable` проверяет отмену без сетевого ввода-вывода.

Итог: переиспользование клиентов, очистка при переполнении, вытеснение при `Transport`/`PeerMismatch` и обновление EWMA в **реальном** пуле покрыты только сквозными CI-прогонами с эмуляторами (которые я запустить не смог). Поведение тестового и производственного пулов расходится.

**Текущее состояние:** устранено в C1 (см. журнал). Тесты повторного использования и EWMA теперь обращаются к `async_dns_client`/`evict_async_dns_client` и `ASYNC_DNS_LATENCIES`, то есть к production implementation; тестовый blocking pool и тестовая ветка hedge удалены. Полный CI #3241 подтверждён для совокупности C1–C3.

### 3.3. [Низкая] Хвост совместимости, который в норме только пишется

- Зеркало `smart-hosts-src.txt` записывается при каждой публикации SRC и читается только при отсутствии указателя поколения.
- Резервные чтения: `smartdns-list.txt` (compat), Go-овские `smart-hosts-source.txt` и `smart-hosts-cache.txt`. В ветке без Go они достижимы только при миграции.
- Блок `smart_hosts_builder` в `/status` **не читает никто** (ни Web UI, ни `check-dns-integration.sh`, ни бот, ни broker). Он дублирует `src_updater` и показывает **другой «интервал опроса»** (`poll_interval_minutes: 60` против `poll_interval_hours: 24`). Единственная ценность блока — подробности по источникам (SHA коммита, `fetch_origin`).

### 3.4. [Низкая] Мёртвые мелочи в Rust

- `#[allow(dead_code)]` на `#[cfg(test)]`-функции `publish_src_snapshot` (`smart_hosts.rs:792`) избыточен.
- Три префикса ключей кэша `mode1:`, `mode1-stale:`, `mode1-flight:` (`active_doh_service.rs:514–519`): остаток отменённого «режима 1», нужный лишь как пространство имён.
- 254 `pub`-элемента бинарного крейта не нужны (`unreachable_pub`): видимость вводит в заблуждение, будто есть внешний API.
- 34 элемента под `#[cfg(test)]` живут в производственных модулях. В основном это тонкие обёртки (`serve_udp`, `serve_tcp`, `resolve_query` делегируют производственным вариантам), и это нормально. Исключение: пул клиентов (3.2).

### 3.5. [Низкая] Мёртвое в shell

| Где | Что |
|---|---|
| `plugin-management.sh:90` | `PLUGIN_VERSION` вычисляется из манифеста на каждом запуске и нигде не используется (SC2034) |
| `plugin-management.sh:1169` | `passwd_uid` читается, но не сравнивается (проверка UID выполняется отдельно через `id -u`) |
| `test-rust-core-runtime-preservation.sh` | подключён отдельным шагом `Test Rust runtime host-state preservation` в `.github/workflows/rust-core.yml`; вложенный runtime harness проверяет GitHub-hosted runner guard до host mutations |

### 3.6. [Низкая] Мёртвые файлы и ссылки

- `webui-reload-hint-render-check.js`: regression test подсказки о reload в Web UI. Подключён к Rust Core CI; CI устанавливает закреплённый `jsdom@26.1.0` и запускает скрипт.
- `examples/config.example.json`, `examples/doh-servers.example.txt`, `examples/tst-domen.example.txt`: справочные копии канонических `defaults/*`, назначение описано в `examples/README.md`; синхронность проверяется `scripts/test-examples.py` в CI. Конфигурационный пример синхронизирован с текущим `defaults/config.json`.
- Временные Issue #53 attachments отсутствуют в текущем дереве; список в `docs/rust-core-issue-53-audit-plan.md` явно обозначен как историческая provenance-запись, не как ссылки на существующие файлы.
- Упоминания `.github/workflows/release.yml` и `scripts/test-plugin-management.sh` в audit-документах классифицированы как исторические снимки. Они не являются Markdown-навигационными ссылками; `release.yml` дополнительно помечен как отсутствующий в текущей ветке.

---

## 4. Коллизии

### 4.1. [Высокая, устранено C2] Молчаливая смена семантики: старый `smartdns_enabled` принимался и отбрасывался

`config.rs:475`: `let _legacy_smartdns_enabled = boolean(take(&mut root, "smartdns_enabled"), true)?;`

Проверка живым запуском:
- конфиг с `smartdns_enabled: false`, `true` и без ключа даёт одинаковый запуск (код 0, SmartDNS всегда включён);
- в журнале **нет ни слова** об игнорировании ключа (`legacy|deprecated|ignored|smartdns_enabled`: 0 совпадений);
- при старте демон **перезаписывает** `config.json`, удаляя ключ.

Это исходное поведение аудита устранено в C2: `smartdns_enabled=false` теперь отклоняется с понятной ошибкой; `true` принимается как legacy-значение и не сериализуется обратно. Изменение подтверждено полным CI #3241.

### 4.2. [Средняя] Имя настройки не совпадает с её действием

`smart_hosts_source_poll_interval_minutes` (30–60, по умолчанию 60) управляет расписанием **SmartDNS prewarmer**, а не загрузкой источников (SRC updater работает по зашитым 24 ч). В `/status` рядом показаны два разных «интервала опроса» (60 минут и 24 часа). Нужно переименовать или документировать.

### 4.3. [Средняя] Порт по умолчанию 5355 совпадает с портом LLMNR

Живая проверка: при уже занятом `0.0.0.0:5355` (UDP, как у `systemd-resolved` с включённым LLMNR) демон завершается с кодом 1: `bind DNS/UDP 127.0.0.1:5355: Address already in use (os error 98)`. Запасного порта нет. Будет ли `systemd-resolved` слушать 5355 на конкретном дистрибутиве, я не проверял (зависит от версии и настройки LLMNR). Значения 18765 и 5355 согласованы между `defaults/config.json`, `manifest.json`, `check-dns-integration.sh` и документами.

### 4.4. [Средняя/Низкая] Дубли с расходящимся поведением

| Что | Расхождение |
|---|---|
| `atomic_write` (`smart_hosts.rs` и `smart_hosts_builder.rs`) | Исходное расхождение устранено в C3: обе подсистемы используют общий `config_sources::atomic_write_limited` с проверкой parent/target, ограничением размера, `O_NOFOLLOW`, режимом `0600`, fsync и atomic rename. Отдельные реализации удалены. Подтверждено CI #3241 |
| Одноимённые константы | `MAX_DOMAINS` 100 000 (runtime) против 20 000 (Builder); `MAX_SOURCE_FILE_BYTES` 2 МиБ (`config_sources`) против 8 МиБ (Builder); `MAX_CACHE_BYTES` 16 МиБ (Smart Hosts) против 256 МиБ (`config`) |
| Три счётчика `TEMP_SEQUENCE` | `smart_hosts.rs`, `smart_hosts_builder.rs`, `http_server.rs`. Реальных столкновений имён временных файлов нет (имя файла входит в шаблон) |
| `NEXT_QUERY_ID` | счётчик с разным начальным значением в `active_doh_probe_runner.rs` (1) и `gemini.rs` (0x4a21); запросы идут по DoH/TLS, предсказуемость ID безвредна |

### 4.5. [Низкая] Shell: коллизии имён и латентные ошибки

- **Разные функции `fail()` в самостоятельных shell-скриптах** имеют разные контракты и не объединяются. Реальная коллизия устранена: runtime guard больше не объявляет вложенную глобальную `fail()`, а использует отдельную `rust_core_runtime_guard_fail()`. Regression test подтверждает, что `fail()` вызывающего скрипта не меняется.
- **`cmd | grep -q` при `pipefail`** в release/runtime scripts устранены: grep теперь дочитывает поток полностью, а его вывод перенаправляется в `/dev/null`. Это сохраняет семантику поиска и исключает SIGPIPE от раннего закрытия pipe.
- ShellCheck `SC2024` остаётся единственным осознанно исключённым предупреждением: runtime harness запускает команды через `sudo`, но журналы намеренно открывает непривилегированная оболочка в своём временном каталоге. Это поведение сохранено; CI исключает только `SC2024`, остальные предупреждения уровня warning проверяются.

### 4.6. [Низкая] Остаток

- Устаревшая формулировка «режим 1» в UI и скриптах отмечена в плане как этап 9; в Rust-коде остались только префиксы ключей (3.4).

---

## 5. Дублирование кода (одинаковое сегодня, риск расхождения завтра)

| Функция | Копий | Замечание |
|---|---|---|
| `decode_name` (DNS-имя со сжатием) | 3: `bootstrap_resolver`, `doh_client`, `dns_cache` | логика эквивалентна, разные типы результата; парсер безопасности размножен |
| `is_public_ip` | 3: `active_doh_probe_runner`, `active_doh_candidates` (идентичны), `smart_hosts::is_public_ipv4` (только IPv4) | правила для IPv4 эквивалентны |
| `json_quote` | 2 | **идентичны** (различается только `pub(crate)`) |
| `read_u16` | 3 | идентичны |
| `rfc3339_utc` | 3 | разные тела |
| `sha256_hex` | 2 | разные тела |
| `validate_http_response`, `build_query`/`build_dns_a_query`, `listener_owned_by_pid`, `read_regular_file` | по 2 | разные тела |

Рекомендация: вынести в общие модули (`dns_wire`, `fsutil`, `netutil`), чтобы исправление затрагивало один экземпляр.

---

## 6. Что проверено и не имеет проблем

- **Контракты между компонентами согласованы:** набор команд бота совпадает с allowlist broker (7 общих, расхождений 0); переменные окружения (`DOH_MANAGEMENT_SOCKET`, `DOH_TELEGRAM_BOT_CONFIG`, `DOH_TELEGRAM_BOT_STATE_FILE`, `LUCX_PLUGIN_*`) читаются и выставляются согласованно; имена юнитов, пользователей, групп и путей в `plugin-management.sh` и `telegram-bot-cleanup.sh` совпадают по значениям; имена устанавливаемых файлов совпадают с ожидаемыми очисткой.
- **Пространства имён ключей кэша** (`mode1:`, `mode1-stale:`, `mode1-flight:`, `quad:`, `quad-flight:`) не пересекаются.
- **`/status`:** 244 ключа, дубликатов нет; `active_doh` выводится условно, и Web UI это учитывает.
- **Web UI:** 31 функция (мёртвых нет), нет `id`, на которые JS ссылается без наличия в HTML, и наоборот; дубликатов нет.
- **Зависимости:** все 6+3 прямых зависимости используются.
- **Shell:** `bash -n` и `shellcheck` без ошибок; переменные и функции установки и очистки согласованы.
- **Тестовые обёртки** (`serve_udp`, `serve_tcp`, `resolve_query`) честно делегируют производственным функциям.

---

## 7. Не проверено

- Реальное покрытие кода тестами (нет `llvm-cov`), поэтому «не покрыто тестом» выведено по статическому анализу ссылок.
- Сквозные CI-прогоны с эмуляторами (требуют `sudo`, `ip addr add`, `update-ca-certificates`).
- Поведение `systemd-resolved` и порта 5355 на целевых дистрибутивах.
- Код Python-харнессов (`scripts/*.py`) проверен на назначение и подключение, но не построчно.

---

## 8. Рекомендации по порядку и актуальное состояние

1. **4.1 / C2 — выполнено:** `smartdns_enabled=false` отклоняется явно; CI #3241 успешен.
2. **3.2 / C1 — выполнено:** тесты используют production async DoH pool и latency store; CI #3241 успешен.
3. **3.1 / C4 — выполнено:** неподдерживаемые legacy настройки отклоняются с actionable diagnostic; CI #3244 успешен на HEAD `c5c11b26`.
4. **4.4 / C3 — выполнено:** `atomic_write_limited` унифицирован; CI #3241 успешен.
5. **C5 — выполнено по CI:** dynamic DNS listener и setup-only mode приняты полным CI #3298; отдельная VPS-проверка остаётся открытой.
6. **C6 — закрыто:** `/status.smartdns_prewarmer.poll_interval_minutes` публикует эффективный нормализованный интервал Prewarmer; legacy `smart_hosts_builder` остаётся отдельным объектом и не подменяется. Структурная регрессия проверяет оба поля; полный CI #3305 успешен. Детали — `docs/rust-quad-doh-remediation.md`, §15.17.
7. **C7 — закрыто:** все подтверждённые DNS wire, public-IP validation и `json_quote` дубли сведены к общим реализациям с адаптерами для прежних потребительских контрактов. Полный CI #3321 успешен (29/29 шагов); Rust Core — 440 passed, 0 failed, 1 ignored. Детали и commit range — `docs/rust-quad-doh-remediation.md`, §15.18.
8. **C8 — закрыто:** `PLUGIN_VERSION` и `passwd_uid` удалены как неиспользуемые; runtime guard использует namespaced diagnostic helper и тестирует сохранение вызывающей `fail()`; все `grep -q` в pipeline под `pipefail` заменены на полное чтение потока. ShellCheck (warning, кроме обоснованного SC2024), `bash -n` и полный CI #3332 успешны.
9. **C9 — закрыто:** preservation harness подключён отдельным CI шагом и проходит clean-state cleanup + byte-for-byte CA restoration + pre-existing loopback preservation; лишний `#[allow(dead_code)]` удалён с test-only helper. `mode1:`/`mode1-stale:`/`mode1-flight:` подтверждены как активные cache namespaces и сохранены.
10. **C10 — закрыто:** три example-файла документированы как справочные копии `defaults/` и проверяются на точную синхронность в CI; `config.example.json` обновлён до текущих defaults. `webui-reload-hint-render-check.js` подключён к CI с закреплённой зависимостью `jsdom@26.1.0`. Отсутствующие Issue #53 attachments перечислены только как исторические входные материалы; упоминания `release.yml` и `test-plugin-management.sh` классифицированы как исторические, не навигационные ссылки.

C5, C6, C7, C8, C9 и C10 закрыты.

---

## 9. План исправлений и журнал выполнения

Порядок определяется влиянием на фактическую работу DNS/Quad DoH, безопасностью и риском регрессии. Косметические замечания не должны задерживать функциональные исправления.

| ID | Приоритет | Работа | Критерий завершения | Статус |
|---|---|---|---|---|
| C1 | P1 | Удалить тестовый blocking DoH pool; перевести тесты повторного использования и EWMA на production async pool | Нет отдельной тестовой реализации; тесты проверяют те же production client и latency stores, что использует runtime | Проверено CI #3241 |
| C2 | P1 | Исправить миграцию smartdns_enabled: явная обработка старого значения | Значение false не может молча включить обязательный SmartDNS; парсер возвращает понятную ошибку, true остаётся совместимым | Проверено CI #3241 |
| C3 | P1 | Унифицировать atomic_write с ensure_safe_parent | Smart Hosts runtime и Builder используют одну реализацию с проверкой parent/target, ограничением размера и fsync | Проверено CI #3241 |
| C4 | P1 | Исправить неработающие настройки smart_hosts_source_url и upstreams[].bootstrap_ips | Каждый ключ либо реально влияет на runtime, либо явно мигрируется/отклоняется с диагностикой; UI и docs согласованы | Проверено CI #3244 |
| C5 | P2 | Убрать фиксированный DNS port и управлять инициализацией через DHM | Новая схема без legacy migration и фиктивного порта; setup-only mode; DHM выбирает/проверяет UDP+TCP port, атомарно сохраняет, перезапускает через Plugin Manager; Xray policy только advisory | Принято: полный CI #3298 success; VPS не проверялся |
| C6 | P2 | Согласовать имя интервала Prewarmer и структуру `/status` | Config/UI/API однозначно описывают интервал Prewarmer; legacy builder status остаётся отдельным и не подменяет Prewarmer | Закрыто: полный CI #3305 success; §15.17 основного remediation журнала |
| C7 | P2 | Устранить подтверждённые дубли общих примитивов: DNS wire helpers (`decode_name`, `read_u16`), IP validation, `json_quote` и прочие найденные копии | Все подтверждённые дубли сведены без ослабления семантики; каждый потребитель покрыт regression tests | Закрыто: общий DNS reader/decoder, public-IP policy и JSON escaping; regression tests; полный CI #3321 success (29/29) |
| C8 | P3 | Устранить shell dead code/коллизии (`fail`, `PLUGIN_VERSION`, `passwd_uid`, `grep -q` с `pipefail`) | ShellCheck и bash syntax проходят; guard не переопределяет функции вызывающего скрипта | Закрыто: ShellCheck (кроме документированного SC2024), `bash -n`, regression test и полный CI #3332 success (29/29) |
| C9 | P3 | Подключить нужные тестовые harnesses, убрать лишний `allow`; сохранить используемые cache namespaces | Тестовые сценарии включены в CI либо явно помечены; неиспользуемые элементы удалены; используемые ключи не ломаются | Закрыто: preservation harness включён в CI и прошёл оба host-state сценария; избыточный allow удалён; mode1 namespaces сохранены; полный CI #3333 success (30/30 steps) |
| C10 | P3 | Проверить ссылки и назначение примеров | Навигационные ссылки ведут на существующие файлы; исторические ссылки явно помечены; примеры задокументированы или удалены после проверки потребителей | Закрыто: examples/README + sync regression; Web UI reload test включён в CI; отсутствующие ссылки классифицированы как исторические; полный CI #3337 success (33/33 steps) |

### Журнал

#### 2026-12-21 — C4: legacy SRC URL и per-upstream bootstrap

- `smart_hosts_source_url` оставлен только как legacy compatibility field: пустое значение и штатный legacy default принимаются; custom URL отклоняется с пояснением, что SRC источники настраиваются через `smart-hosts-sources.json`.
- Непустой `upstreams[].bootstrap_ips` отклоняется с пояснением, что Rust runtime не поддерживает per-upstream bootstrap; предлагается использовать top-level `bootstrap_resolvers`.
- Обновлены тесты валидации и фикстура upstream merge: фикстура больше не предполагает поддержку per-upstream bootstrap.
- Commits: `84e8099c3e4b0e837dd4554fd61028df2eba8110`, `117aef19cc3f7fa9d36488ffba30f2ee545a3c05`.
- Последующая проверка: CI workflow run #3244 (`50728215404`) завершился `completed / success` на HEAD `c5c11b26fae849bfd925c96fdcae6d6c2a8cf1ef`, содержащем C4 и rustfmt correction.
- Все 29 шагов job успешны, включая `Build and test complete plugin ZIP`, live Quad9 admission, runtime isolation guard и `Test Xray DNS to SmartDNS and Quad DoH end-to-end`. C4 закрыт.



#### 2026-12-21 — C1: production DoH pool tests

- Удалены cfg(test)-реализация DnsPoolEntry/DNS_CLIENTS, тестовые pooled_dns_client и evict_pooled_dns_client.
- Удалена тестовая ветка pooled_dns_hedge_delay, которая читала latency из тестового blocking pool.
- Тест повторного использования клиента теперь вызывает async_dns_client и evict_async_dns_client — те же функции, что используются production forwarding path.
- Тест EWMA теперь записывает и проверяет ASYNC_DNS_LATENCIES, то есть production latency store.
- Сетевой обмен в этих unit-тестах не выполняется; проверяются идентичность пула, изоляция bootstrap IP, EWMA и clamp. Интеграционный transport path остаётся предметом существующих integration/E2E тестов.
- Commit: 938eb2251aa39419af728a315cb43441a2874c4f.
- Полный CI #3241 на HEAD `a084f95abdc99fb94d119ba3ddd4c1b226670563` завершился success; C1 входит в проверенный набор C1–C3.


#### 2026-12-21 — C2: legacy smartdns_enabled

- Значение smartdns_enabled=false теперь приводит к явной ошибке загрузки конфигурации с объяснением, что SmartDNS является обязательной подсистемой и старое отключение больше не поддерживается.
- Значение true принимается как совместимое legacy-значение; сериализация не возвращает устаревший ключ.
- Тест обновлён: проверяет принятие true, отказ для false и текст ошибки.
- Это намеренно fail-safe поведение: конфигурация с false не будет незаметно переписана и не включит DNS-маршрутизацию без явного решения оператора.
- Commit: 14670e60bd5b03af445cce227c89398fcc53fb0a.
- Полный CI #3241 на HEAD `a084f95abdc99fb94d119ba3ddd4c1b226670563` завершился success; C2 входит в проверенный набор C1–C3.


#### 2026-12-21 — C3: единая безопасная atomic write

- Добавлен общий config_sources::atomic_write_limited с ограничением размера, проверкой parent directory и target на symlink/non-regular file, временным файлом 0600/O_NOFOLLOW, fsync файла, atomic rename и fsync каталога.
- smart_hosts.rs и smart_hosts_builder.rs теперь используют общий writer; две расходившиеся реализации и отдельная проверка ensure_safe_parent удалены.
- Добавлен Unix-тест: запись обычного файла проходит; превышение лимита, symlink-target и symlink-parent отклоняются; исходный target за symlink не меняется.
- Commit range: 42a169a2, 3e43f778, ce481a75, 7ca186d1, 198fd1a8, 92132ad2 (unused imports removed after consolidating the writer).
- Финальная проверка: CI #3241 завершился `success` на `a084f95abdc99fb94d119ba3ddd4c1b226670563`; все 29 шагов job успешны, включая полный `Build and test complete plugin ZIP`, 430 unit tests (429 ранее прошли; после исправления фикстуры повторный полный suite зелёный), runtime guard и Xray DNS → SmartDNS → Quad DoH E2E.
- В CI #3240 выявлена и исправлена только тестовая фикстура: snapshot создавался до создания родительского каталога. Исправление — commit `a084f95a`; безопасное требование общего writer к существующему parent directory сохранено.
- Rustfmt, тесты, Clippy, production/package build и E2E подтверждены CI #3241. C1–C3 закрыты.



#### 2026-12-21 — C5: DHM initialization и dynamic DNS listener

- Удалён фиксированный DNS listener port из новых defaults. Config теперь содержит `initialized=false`, а DNS UDP/TCP addresses представлены optional значениями; старая конфигурационная схема явно не поддерживается.
- До инициализации daemon остаётся в setup-only mode: loopback HTTP health/status доступны панели, но DNS listeners, DNS workers и ActiveDoH scheduler не запускаются.
- В SSH меню DHM добавлен отдельный пункт инициализации: авто-выбор или ручной порт, одновременная проверка UDP/TCP bind, backup + atomic config replacement, restart через LucX-UI Plugin Manager, проверка обоих listeners и rollback при неудаче.
- Web UI больше не редактирует DNS listener/port; показывает состояние read-only. Panel API autostart helper пропускает плагин до `initialized=true`.
- Xray checker читает порт из config, проверяет direct/domain rule, route, outbound rewrite, route order и `dns.servers`; Xray policy несоответствия выводятся как WARN и не блокируют plugin readiness. Web UI также отображает их как предупреждения, а не ошибки.
- DHM не изменяет Xray config; после инициализации выводит outbound и port-53 routing snippets с фактическим выбранным `rewritePort`.
- Основной план реализации: `docs/quad-doh-integration-plan.md`, §11.16.
- CI-verified commit: `aa65591e2359cdb7d09929124a77dcc79c07f236`; полный Rust Core workflow #3298 (`50737472392`) завершился `completed/success`, все 29 steps successful, включая ZIP build, Xray checker, runtime isolation, Xray DNS → SmartDNS / Quad DoH E2E и upload verified ZIP.
- Полный Rust Core workflow #3298 завершился успешно; C5 принят по CI. VPS не изменялся, отдельная VPS-проверка инициализации остаётся открытой.




#### 2026-12-23 — C7: общие DNS wire helpers

- В `dns_cache.rs` `read_u16` стала общей `pub(crate)` функцией с checked offset/bounds; `bootstrap_resolver.rs` удалил локальную копию и использует общий reader.
- `dns_cache::decode_name` теперь общий decoder, возвращающий lowercase labels (`Vec<Vec<u8>>`). Bootstrap resolver вызывает его через адаптер, который сохраняет прежний контракт `Vec<u8>` с точкой после каждой label; вызывающий код QNAME/CNAME не менялся.
- Сохранены проверки DNS header boundary, backward-only compression pointers, повторных pointer targets/cycles, label type/length, packet bounds и максимальной expanded name length. `skip_name_internal` не объединялся: его `known_offsets` проверяет pointer на ранее разобранную границу label — это отдельный validation contract.
- Добавлены regression tests для shared decoder (labels, lowercase, compressed/root names, cycle) и `read_u16` (big-endian, short/empty buffer, offset overflow); существующие consumer tests продолжают проверять malformed/truncated names, forward/header pointers, oversized names и DNS response/CNAME parsing.
- Commits: `96f85c6a111144ba7125eaf2a62dea856a7a50af`, `cd5453eb33eeb313dd4a79902e0b97dda58aa984`, `20e8f496344b2b59d3b276eb3a4a1f62551e5ee5`, `db7eaa68781f3e8353492f715163a9c86325f3ba`, `ff0547ea6eeab1250727dbd3cd399e1d7814c0eb`.
- Полный CI #3308 завершился success на `ff0547ea6eeab1250727dbd3cd399e1d7814c0eb`: 29/29 шагов успешны; Rust Core — 438 passed, 0 failed, 1 ignored; live Quad9 admission — 1 passed. Plugin ZIP, Clippy, Xray DNS checker, runtime isolation, Xray DNS → SmartDNS/Quad DoH E2E и artifact upload также успешны.
- Границы выполненной части на момент этой записи: объединены `read_u16`/`decode_name` между `dns_cache` и `bootstrap_resolver`; последующий коммит `88a4b296` перевёл `dns_diagnostic.rs` на общий `read_u16` (полный CI #3309 success). `doh_client.rs` всё ещё имеет локальные `read_u16`/`decode_name`; возможные дубли IP validation и `json_quote` не объявлены эквивалентными и не изменены. Следовательно, C7 остаётся открытым.



#### 2026-12-23 — C7: `dns_diagnostic` использует общий `read_u16`

- В `dns_diagnostic.rs` удалена локальная реализация `read_u16`, которая делала `offset + 2` без checked arithmetic; модуль импортирует `crate::dns_cache::read_u16`.
- EDNS OPT parsing и marker stripping используют общий big-endian reader с checked offset/bounds. Контракты вызывающих функций и поведение malformed/truncated packet не менялись.
- Commit: `88a4b2962c8628579a549341c1252343766167a9`.
- Полный CI #3309: 29/29 шагов success; Rust Core 438 passed, 0 failed, 1 ignored; live Quad9 admission 1 passed; ZIP build/verification, Xray checker, runtime isolation, Xray DNS → SmartDNS/Quad DoH E2E и artifact upload успешны.
- C7 остаётся частичным: `doh_client.rs` всё ещё содержит локальные `read_u16`/`decode_name`; IP validation и `json_quote` требуют дальнейшей инвентаризации.

#### 2026-12-23 — Повторная сверка C6–C10 по текущей ветке (до завершающих C7 изменений)

- C6: закрыто. `/status.smartdns_prewarmer.poll_interval_minutes` показывает нормализованное runtime значение; legacy `smart_hosts_builder` остаётся отдельным. Структурная проверка обоих полей и полный CI #3305 — success; см. основной remediation журнал, §15.17.
- C7 на момент этой промежуточной сверки было частично выполнено: общий DNS reader/decoder использовался `bootstrap_resolver`, а `dns_diagnostic.rs` был переведён на общий reader (CI #3309). Последующие завершающие изменения и окончательный статус зафиксированы в записи C7 ниже.
- C8: подтверждены текущие остатки: `PLUGIN_VERSION` присваивается, но дальше в `plugin-management.sh` не используется; `passwd_uid` читается, но не проверяется; вложенная `fail()` в CI guard объявляется глобально; в release/runtime scripts остаются `grep -q` pipelines.
- C9: `test-rust-core-runtime-preservation.sh` существует, но отсутствует в `.github/workflows/rust-core.yml`; `#[allow(dead_code)]` на test-only `publish_src_snapshot` остаётся. Префиксы `mode1:`, `mode1-stale:` и `mode1-flight:` реально формируют ключи resolver cache, поэтому это не подтверждённый dead code.
- C10 (состояние на момент промежуточной сверки): три example-файла и `webui-reload-hint-render-check.js` существовали; шесть Issue #53 attachment-файлов, `.github/workflows/release.yml` и `scripts/test-plugin-management.sh` отсутствовали. Классификация и дальнейшее подключение regression test выполнены в записи C10 ниже.
- C7 implementation commits: `96f85c6a`, `cd5453eb`, `20e8f496`, `db7eaa68`, `ff0547ea` (общие DNS helpers), `88a4b296` (общий `read_u16` в `dns_diagnostic`). Полный CI #3308 и CI #3309: оба workflow завершились success, 29/29 шагов; Rust Core 438 passed, 0 failed, 1 ignored. В #3309 live Quad9 admission — 1 passed; workflow также подтвердил plugin ZIP build/verification, Xray DNS checker, runtime isolation guard, Xray DNS → SmartDNS/Quad DoH E2E и verified artifact upload. Это evidence для частичной реализации, а не для полного закрытия C7.
- Проверка исходников и CI evidence выполнена по GitHub-ветке; локальные shell/Rust тесты в рамках этой документальной актуализации не запускались. Код не изменялся.

#### 2026-12-23 — C7: закрытие оставшихся общих примитивов

- `doh_client.rs` переведён на `dns_cache::read_u16` и `dns_cache::decode_name`; локальный dotted-byte decoder заменён адаптером, сохраняющим lowercase имя с завершающей точкой. Добавлен прямой regression test этого контракта.
- `active_doh_probe_runner.rs` больше не содержит собственной public-IP validation; обе production-фильтрации используют `active_doh_candidates::is_public_ip`. `smart_hosts::is_public_ipv4` сохранена как публичный compatibility wrapper к той же policy; добавлен тест границ IPv4 special-use диапазонов.
- Локальная `json_quote` в `active_doh_service.rs` удалена; сервис использует `config::json_quote`. Повторная инвентаризация Rust sources не выявила других определений этих общих примитивов. `skip_name_internal` оставлен отдельным по причине `known_offsets` contract.
- Commits: `25a9759c`, `39741cc8`, `c1f70c78`, `fd7b0fc7`, `01997d52`, `c2ddaf04`, `5ab2d9c7`, `f5a13dce`, `635d506f`, `17717a94`, `9c21a13d`, `8a35cf3c`; ранее выполненные DNS commits перечислены в основном remediation журнале, §15.18.
- Полный CI #3321 на HEAD `8a35cf3ce92358dce66fb38bf0340773a299a089` завершился success: 29/29 шагов, 0 failures; Rust Core 440 passed, 0 failed, 1 ignored. Clippy, musl plugin ZIP build/verification, live Quad9 admission (1 passed), Xray checker, runtime isolation, Xray DNS → SmartDNS/Quad DoH E2E и artifact upload также успешны.
- Package SHA-256: `305d3001ea8b100e098a5539b2d10c29d931fb3cae5e8d6a969410280dff13cf`; artifact ID `17654150857`.
- **C7 закрыт.** Все подтверждённые дубли исходного аудита устранены без изменения потребительских контрактов.

#### 2026-12-23 — C9: runtime host-state preservation в CI и test-only helper

- `.github/workflows/rust-core.yml` теперь запускает `scripts/test-rust-core-runtime-preservation.sh` отдельным шагом после обычного runtime E2E; скрипт также включён в pull-request path filters.
- Preservation harness прошёл clean-state сценарий (runtime smoke создал и удалил собственные CA/loopback ресурсы), затем pre-existing-state сценарий: заранее установленный CA восстановлен byte-for-byte, существующий loopback address сохранён; утечки audit-owned alias не обнаружены.
- Избыточный `#[allow(dead_code)]` удалён с `#[cfg(test)]` helper `SmartHostsRuntime::publish_src_snapshot`. Helper сохранён: он используется 11 раз в unit tests. Префиксы `mode1:`, `mode1-stale:`, `mode1-flight:` сохранены как действующие resolver-cache namespaces.
- Commits: `4064881ba1a39fa486429bd3dfa1064c828aa3fc` (workflow), `e4f76893d7edfd58424be5b8473fc4479b6c785a` (helper attribute).
- Полный Rust Core workflow #3333 на HEAD `e4f76893d7edfd58424be5b8473fc4479b6c785a` завершился success: 30/30 шагов, 0 failures. Rust Core: 440 passed, 0 failed, 1 ignored; live Quad9 admission: 1 passed; management/broker tests, Clippy, plugin ZIP build/verification, Xray checker, runtime isolation, Xray DNS → SmartDNS/Quad DoH E2E и runtime host-state preservation успешны.
- Preservation log: `Rust runtime host-state preservation passed: clean-state cleanup and pre-existing CA/loopback restoration.`
- Artifact ID `17658125299`, size 5,025,194 bytes; uploaded artifact ZIP digest `3be908f64719782c98652ace9b1f94f1fb7927ff17136c992eee05098dcff6e9`.
- **C9 закрыт.**

#### 2026-12-23 — C8: устранение shell dead code, глобальной коллизии и `grep -q` pipelines

- Из `plugin-management.sh` удалено неиспользуемое вычисление `PLUGIN_VERSION`; `passwd_uid` исключён из локальных переменных и заменён пропуском соответствующего поля `getent passwd` при разборе записи. Проверки primary GID, home и nologin/false shell сохранены.
- `rust-core-runtime-ci-guard.sh` больше не объявляет вложенную `fail()` (которая фактически глобально переопределяла вызывающую функцию). Добавлена `rust_core_runtime_guard_fail()` с уникальным именем. `test-rust-core-runtime-guard.sh` проверяет, что пользовательская `fail()` остаётся неизменной после отказа guard.
- В `build-rust-core-release.sh`, `test-rust-core-runtime.sh` и `test-rust-core-runtime-preservation.sh` все `grep -q` в pipeline заменены на grep, дочитывающий вход целиком, с выводом в `/dev/null`. Отдельные `grep -q` по файлам/here-strings оставлены: там нет раннего закрытия upstream pipe.
- В `.github/workflows/rust-core.yml` добавлены `bash -n` для всех затронутых C8 scripts и ShellCheck с уровнем `warning`. Исключён только SC2024: `sudo` не управляет shell redirection, но в runtime harness журналы намеренно создаются оболочкой пользователя в её временном каталоге; менять это на `sudo tee` означало бы изменить права/владение файлов.
- Implementation commits: `12f3123e`, `643ab805`, `0f51be4a`, `33a1ba93`, `c373ccbf`, `b4a103a1`, `8a613f7b`, `3cf91913`, `8aaddd0a`, `732a3acf`, `a0ecc241`, `bc6be2ea`, `18f8e9ec`, `c0ec83f6`.
- Полный CI #3332 на HEAD `c0ec83f6e57c87230c19074c70ca677b28bce585` завершился success: 29/29 шагов, 0 failures. ShellCheck, bash syntax, management contract, Telegram bot tests/Clippy, broker tests/Clippy, Rust Core 440 passed / 0 failed / 1 ignored, live Quad9 admission 1 passed, ZIP build/verification, Xray checker, runtime isolation guard и Xray DNS → SmartDNS/Quad DoH E2E успешны.
- Package SHA-256: `e3513a0fee6ec1f0b49cb813110d4ccb3de25a63e5dd35f56b3cb8fc79b51253`; uploaded artifact ID `17657155130` (5,025,110 bytes; artifact archive digest `2b48ed1a8fc88949a5a28fbe50f6f0bdeabf3ae55a6013b96be97133cbdee0d6`).
- **C8 закрыт.**


#### 2026-12-23 — C10: examples, Web UI reload regression и исторические ссылки

- Добавлен `examples/README.md`: каталог описан как developer reference only; daemon его не читает, а ZIP его не включает. Все три example-файла привязаны к каноническим файлам `defaults/`.
- `examples/config.example.json` синхронизирован с `defaults/config.json`, включая Quad DoH defaults. Добавлен `scripts/test-examples.py`, который проверяет JSON и byte-for-byte совпадение всех трёх пар example/default; проверка включена в Rust Core CI и PR path filters.
- `webui-reload-hint-render-check.js` сохранён как полезный regression test (он проверяет серверные варианты 7 s, 5 s и legacy response без поля). В Rust Core CI добавлена установка точного `jsdom@26.1.0` без сохранения package manifest/lockfile и запуск теста; сам скрипт добавлен в PR path filters.
- Root README теперь ссылается на каталог examples и содержит локальные команды обеих проверок.
- Исторические ссылки классифицированы: шесть Issue #53 вложений отсутствуют и перечислены в плане только как provenance; `.github/workflows/release.yml` и `scripts/test-plugin-management.sh` не восстанавливаются, так как упоминания в audit-документах описывают прежнее состояние. Упоминание release workflow в `docs/rust-core-audit-report.md` явно помечено как историческое; план Issue #53 больше не описывает удаление вложений как незавершённое действие.
- Изменённые source/test/workflow commits: `ac77f740` (sync config example), `18ba3f65` (example regression test), `924970e3` (examples README), `ee736e4a` (CI checks), `56c927ca` (config object assertion), `92d6d004` (sync DoH server example comment). Documentation commits: `c925bf35` (README), `7714d525` (Issue #53 historical inventory), `bc097605` (release reference classification), `55840dba` (C10 closure record).
- Полный Rust Core workflow #3337 на HEAD `92d6d004e339f77f08e60e72d87729b841bfa18d` завершился `success`: 33/33 шагов, 0 failures. `cargo test`: 440 passed, 0 failed, 1 ignored; bot 17 passed; broker 13 passed; live Quad9 admission 1 passed; example synchronization, Web UI reload rendering, ZIP build/verification, Xray checker, runtime isolation, Xray DNS → SmartDNS/Quad DoH E2E и runtime host-state preservation успешны.
- Artifact ID `17659305453`, size 5,025,118 bytes; uploaded artifact ZIP digest `d20f5eb5537d819d5837438b94552043c7f29f4a0bfa988edbe1738fcae1036c`.
- **C10 закрыт.**
