# План устранения замечаний аудита Quad DoH

**Назначение:** рабочий реестр решений, этапов, проверок и доказательств. Исходные формулировки и результаты аудита сохранены в docs/rust-quad-doh-audit-da6dcd4.md; этот документ не заменяет и не переписывает аудит.

**Рабочая ветка:** experiment/rust-quad-doh-integration  
**Последняя ревизия с подтверждённым полным CI этапов 7–9:** `24f4dde988f2f0f429f243687db8b9f736d29e01` (19.12.2026; CI #50455629621 / #3109, success).  
**Последняя ревизия журнала remediation:** `88a4b2962c8628579a549341c1252343766167a9` (23.12.2026; полный CI #3309, success). Workflow подтвердил повторное использование общего DNS `read_u16` в `dns_diagnostic.rs`, Rust Core tests, plugin ZIP build/verification, live Quad9 admission, Xray DNS integration checker, runtime isolation guard, Xray DNS → SmartDNS/Quad DoH E2E и artifact upload.
**Последние кодовые изменения:** A-only DNS policy — `3d1667431fbb75a545827af1b34cc0732e2ba70a`; runtime E2E harness — `11ebd760f892144baea7dd4d165ceccabe18a6d5`; stage 8 status/metrics и Prewarmer persistence — до `450080a63a91d00e92ce0ed84163e53f88524580`; stage 9 management layer — до `24f4dde988f2f0f429f243687db8b9f736d29e01`. Полный CI #50455629621 успешно прошёл на этом HEAD.  
**Статус:** этапы A–F и исходный этап 7 подтверждены успешными полными CI; A-only DNS policy и повторная интеграционная проверка исходного этапа 7 закрыты полным CI #50450098790 на `008cd4f2cc8c01a4de481e401313543761963840`. Исходный этап 8 закрыт полным CI #50452183901 на `450080a63a91d00e92ce0ed84163e53f88524580`; исходный этап 9 закрыт полным CI #50455629621 на `24f4dde988f2f0f429f243687db8b9f736d29e01`. Этап 7 ранее подтвердил полный Xray DNS → TCP → TLS/SNI путь. D0 выровнял архитектурную модель и миграцию legacy config; D1 закрыл Broker/L1. Ранее подтверждённые concurrency/deadline/process-group исправления 4.4 сохранены. 4.10/L3 (`ReadWritePaths`) подтверждено package test. Полный CI #50399559279 успешно прошёл на commit `975b61cda79135db403bd3fa8e3060cb4e7e4ecf`.

## 1. Зафиксированная очередность

| Очерёдность | Этап | Аудит | Область |
|---|---|---|---|
| 1 | A | 4.1 | Seed SRC, резервная загрузка raw, ETag, token, политика отсутствия SRC |
| 2 | B | 4.2 | Quad bulkhead, circuit breaker, failure cache, защита local-hosts/SmartDNS |
| 3 | C | 4.3 | Справедливое распределение общего timeout budget между адресами Quad |
| 4 | D0 | 4.5, 4.8 | Удаление legacy SmartDNS toggle; сохранение Smart Hosts toggle; миграция старой конфигурации — **закрыт** |
| 5 | D1 | 4.4, 4.10/L1 | Broker concurrency/deadline/process timeout; структурированный статус после D0 — **закрыт** |
| 6 | E | 4.6–4.7, 4.10/L6 | Telegram update idempotency/confirmation; Cargo.lock и --locked; proxy policy | Закрыт полным CI #50405617891 |
| 7 | F | 4.5 | Удаление legacy SmartDNS-off semantics; текущая A-only политика client IN QTYPE | Закрыт полным CI #50450098790 на `008cd4f2cc8c01a4de481e401313543761963840` |
| 8 | Исходный этап 7 | — | Xray DNS → TCP → TLS/SNI; повторная проверка DNS QTYPE-политики после A-only изменения — **закрыт полным CI #50450098790** |
| 9 | Исходный этап 8 | 4.8 | Независимые статусы, метрики и эксплуатационная документация | Закрыт полным CI #50452183901 на `450080a63a91d00e92ce0ed84163e53f88524580` |
| 10 | Исходный этап 9 | 4.8 | Скрипты, Web, Telegram, удаление активной логики «режим 1» |

Исходные номера этапов 7–9 оставлены как исторические идентификаторы целей плана; фактическая очередность теперь явно задаётся этой таблицей.

## 1.1. Корректировка порядка: архитектурное выравнивание перед завершением D

По результатам сверки с целевой моделью из `docs/quad-doh-integration-plan.md` добавляется корректирующий этап **D0** между закрытыми A–C и закрытием D. Он не переоткрывает A–C и не переставляет исходные этапы 7–9; он уточняет контракт конфигурации и управления, от которого зависит L1.

| Очерёдность | Этап | Область | Критерий |
|---|---|---|---|
| 1–3 | A, B, C | Без изменений | Остаются закрытыми по ранее подтверждённым CI |
| 4 | D0 | Удаление legacy `smartdns_enabled`; сохранение `smart_hosts_enabled`; совместимость старых config; проверка неизменности существующего Quad DoH и SRC lifecycle | Нет отдельного SmartDNS toggle ни в runtime, ни в интерфейсах; legacy false не отключает основную подсистему |
| 5 | D1 (остаток D) | Management Broker concurrency/deadline/process group + L1 structured status по новой модели | JSON-контракт отражает только реальные состояния; тесты и полный CI успешны |
| 6 | E | Telegram idempotency/confirmation, Cargo.lock/--locked, proxy policy | Закрыт полным CI #50405617891 |
| 7 | F | Семантика A/AAAA и устранение старого поведения SmartDNS-off | Проверено по матрице; отдельного SmartDNS-off больше нет |
| 8–10 | Исходные 7–9 | Xray DNS→TCP→TLS/SNI; статусы/метрики/docs; управляющий слой | Сохранить исходную зависимость и порядок |

Smart Hosts остаётся отключаемым через `smart_hosts_enabled`. ActiveDoH + SmartDNS — единая обязательная подсистема без отдельного флага. Quad DoH уже реализован: этап D0 только проверяет сохранность текущего транспорта, его настройки, deadline, TLS identity, bulkhead/circuit breaker и маршрутизацию; повторная реализация не допускается. SRC updater остаётся независимым от Smart Hosts.

## 2. Связь аудита с этапами

| Находка | Решение / этап | Критерий закрытия |
|---|---|---|
| 4.1 SRC зависит от GitHub API, нет seed/ETag | A | Чистый запуск и отказы API/raw проверены; SRC доступен из seed/LKG либо действует явно выбранная политика |
| 4.2 Quad блокирует общий DNS worker pool | B | Blackhole/шторм Quad не задерживает local-hosts и SmartDNS; concurrency ограничена; breaker восстанавливается |
| 4.3 Blackhole первого адреса не даёт попробовать второй | C | Второй адрес пробуется в рамках того же абсолютного deadline; ни один retry не получает новый budget |
| 4.4 Broker последовательно ждёт клиентов и subprocess | D | Idle/trickle/hung subprocess не блокируют broker; есть общий deadline и bounded concurrency |
| 4.5 Legacy SmartDNS off приводит к SERVFAIL для SRC members; A/AAAA различаются | D0 + F | Legacy flag не влияет на runtime; матрица A/AAAA имеет согласованную документированную семантику |
| 4.6 Telegram повторно исполняет старые updates; нет подтверждения | E | Restart/replay/crash-window тесты; подтверждение опасных операций |
| 4.7 Нет Cargo.lock и --locked для бота | E | Lockfile в репозитории; CI и release build используют --locked |
| 4.8 Управляющий слой не отражает модель | D0 + исходные 8–9 | Quad/SRC/Smart Hosts statuses согласованы; legacy SmartDNS toggle и самостоятельный ActiveDoH удалены |
| 4.9 CI и AGENTS расходятся | Сквозная проверка; этапы A–F и CI-план | Полный workflow и package path подтверждены. Модульная матрица CI и отдельный release/package workflow помечены историческим необязательным предложением; не являются блокером или критерием приёмки. |
| 4.10/L1 Broker парсит локализованный CLI текст | D | Машинный статус имеет структурированный контракт, не зависящий от локали |
| 4.10/L2 Quad cache hit проходит через общий flight registry | C/B | **Закрыто**: cache hit обслуживается до singleflight; после ожидания flight выполняется повторная проверка cache; runtime подтверждает coalescing 32 одинаковых запросов в один DoH exchange |
| 4.10/L3 ReadWritePaths=/etc слишком широк | D или отдельная hardening-проверка | Подтверждён минимальный набор записываемых путей и systemd-тест |
| 4.10/L4 runtime harness меняет host networking/system CA без guard | Сквозная проверка CI/runtime | **Закрыто по full CI #50459246532**: fail-closed guard и negative/positive regression tests прошли; runtime E2E также прошёл на том же HEAD |
| 4.10/L5 порядок логов | Отдельная низкоприоритетная уборка | **Закрыто по full CI #3227**: `READY` выводится до запуска ActiveDoH scheduler; Prewarmer запускается только из scheduler и потому пишет startup-сообщение после `READY`. Regression test порядка прошёл. |
| 4.10/L6 reqwest использует proxy env по умолчанию | E | Явная и протестированная proxy/no-proxy политика для сервиса |

### Повторная проверка L2/L4/L5 (19.12.2026)

- **L2 закрыто по текущей реализации.** В `quad_doh_dns_response_with_transport` положительный Quad cache проверяется до `acquire_dns_flight`, поэтому cache hit не ждёт общий flight registry. После ожидания flight cache проверяется повторно, чтобы follower использовал ответ, сохранённый leader. Runtime harness требует `COALESCED_FORWARDS == 1` для 32 одинаковых параллельных запросов. Это подтверждает, что исправленный порядок сохраняет coalescing и не допускает лишних DoH exchanges. Реализация и проверка присутствуют в HEAD ветки; полный CI #3109 завершился success на `24f4dde988f2f0f429f243687db8b9f736d29e01`.
- **L4 закрыто по full CI #50459246532** на commit `36191e0a407d32656583118e9014c565cfe931c1`. Runtime harness теперь вызывает fail-closed guard до host side effects; добавлены проверки отказа без явного opt-in, на self-hosted marker и при несовпадении workspace, а также разрешённого hosted-runner контекста. В полном workflow шаг **Test Rust runtime CI isolation guard** завершился success; следующий шаг **Test Xray DNS to SmartDNS and Quad DoH end-to-end** также завершился success. Существующие EXIT/INT/TERM cleanup и `flock` сохранены. Guard является защитой от случайного локального запуска, а не криптографическим доказательством: доверенная граница по-прежнему обеспечивается GitHub-hosted ephemeral runner и workflow policy.
- **L5 остаётся открытым, низкий приоритет.** `run_daemon` пишет `START`/`CONFIG`, затем bind-ит listeners, запускает SRC updater, scheduler и listener threads и только после этого пишет `READY`. Scheduler запускает Prewarmer в отдельном потоке, который самостоятельно пишет `SMARTDNS_PREWARMER started`; поэтому startup-сообщения фоновых workers не имеют детерминированного порядка относительно `READY`. Отдельного упорядочивания/регрессионной проверки в текущем коде не найдено.

## 3. Уточнения по результатам проверки исходного CI

### Run #2850 на базовом commit

- Workflow: Telegram bot development, файл .github/workflows/rust-core.yml.
- Run: https://github.com/agentnht/doh-health-monitor/actions/runs/50259374923
- Commit: 950f969d6c0c63faaa33c6c518f7f756d98a4a87.
- Итог: completed / success; единственный job telegram-bot — completed / success.
- Все шаги job завершились успешно: форматирование/проверки Telegram, тесты и Clippy, Python harness syntax checks, integration tests, production bot build, broker format/tests/Clippy/build, musl toolchain, полный plugin ZIP, Xray checker и E2E, upload artifact.
- В логах явно подтверждён запуск sudo -n bash scripts/test-rust-core-runtime.sh ... . Runtime harness завершился успешно; лог содержит итог Rust black-box audit emulator passed и перечень нагрузочных/протокольных сценариев. Следовательно, утверждение исходного аудита «полный test-rust-core-runtime.sh не проверен» было верным на момент аудита, но на базовом commit этого remediation report оно уже устарело.
- Artifact: doh-health-monitor-v3.2.0-linux-amd64, ID 17210546161, размер 4,811,428 bytes, SHA-256 74a06a6e4345f0309d788810396c6a3f5dbfab78df1aa72ee23715c12517b1f3; artifact не expired на момент проверки.

### Что run #2850 не доказывает

- Успешный workflow подтверждает состояние только commit 950f969...; он не закрывает замечания 4.1–4.8 и не заменяет targeted regression tests для них.
- На момент run #2850 workflow оставался одним длинным job; динамическая выборочная матрица модулей и отдельный release/package workflow не были реализованы. Это историческое описание состояния, а не обязательная работа: предложение по modular CI помечено необязательным и не блокирует приёмку.
- Наличие успешного runtime harness в этом run не означает, что он встроен именно в build-rust-core-release.sh: по workflow он вызывается отдельным шагом.
- Проверка на реальном VPS/LucX и реальная Telegram API проверка этим run не подтверждаются.

## 4. Архитектурные ограничения для исправлений

1. Выбор DNS-ветки остаётся ответственностью DNS Runtime: SRC member → SmartDNS; non-member → Quad DoH.
2. Quad DoH остаётся транспортом и не становится отдельным DNS selector/proxy subsystem; не использовать danny30au/rust-doh-proxy.
3. SRC updater независим от SmartDNS, ActiveDoH и Smart Hosts Prewarmer; Smart Hosts off не останавливает SRC membership.
4. SmartDNS list — производные кандидаты; он не определяет SRC membership.
5. Сохранить local-hosts override, branch-aware cache и изоляцию Quad/SmartDNS/ActiveDoH caches.
6. Клиентский DNS pipeline для IN поддерживает только A; все остальные QTYPE дают локальный NODATA. Не смешивать это с внутренним bootstrap A/AAAA и внутренними HTTPS/TLS transport/probe операциями.
7. Timeout: dns_query_timeout — общий предел обработки DNS запроса; quad_doh_timeout_seconds — дополнительный предел только Quad transport; effective deadline — минимум оставшегося общего budget и Quad cap. Один абсолютный deadline покрывает bootstrap, coalescing и все попытки; retry не сбрасывает timeout.
8. TLS hostname/SAN/chain validation и pinned peer проверки обязательны; не добавлять bypass.
9. Не удалять Xray per-domain rules до доказанного DNS → TCP → TLS пути с корректным SNI.
10. Не удалять/ослаблять существующие тесты ради зелёного CI. Python harness дополняет Rust tests, не заменяет их.

## 5. Журнал выполнения

| Этап | Статус | Коммит | Полный CI | Примечание |
|---|---|---|---|---|
| A | Закрыт: push CI и ручной полный CI успешны | `90bfac4ce30e091f49899d133655f63ee4e79660` | [#2861 success](https://github.com/agentnht/doh-health-monitor/actions/runs/50267283101); также [#2864 success](https://github.com/agentnht/doh-health-monitor/actions/runs/50269823492) | 387 Rust Core tests; runtime emulator/smoke; Xray E2E; ZIP artifact SHA указан ниже |
| B | Закрыт; полный CI success | `5d282285ce450faf05d12384edac9482295006c4` | [#2871, attempt 2](https://github.com/agentnht/doh-health-monitor/actions/runs/50276155534): success, 25/25 steps; ZIP artifact `17218507314`, SHA-256 `c81ecce25f88be373674a118e4a2569123d3191b0ab20e6cd07bbda153244ccc` | Quad bulkhead 8, circuit breaker 3 failures/5s, singleflight before transport admission, local-hosts before shared DNS gate, observable admission state |
| C | Закрыт; failover и failure-cache regression прошли полный CI | `de6417a5a24ed5b0ef78af113ad41097c9012fb0` … `ae4151291c5468d119abd696bf0c88e65e26e1ee` | [#2875 success](https://github.com/agentnht/doh-health-monitor/actions/runs/50376266369) и [#2879 success](https://github.com/agentnht/doh-health-monitor/actions/runs/50382204782); оба workflow/job завершились success, все 25 шагов прошли | Общий deadline сохраняется при failover; второй адрес получает шанс после blackhole первого; добавлен короткий generation-scoped failure cache; проверены ZIP, Xray checker и DNS → SmartDNS/Quad DoH E2E |
| D0 + D | D0 запланирован; D частично закрыт, остался L1 | `176dde98`, `bc9fa07`, `d862883`, `bfd781c`, `e99d147`, `540739c`, `c6af7f5`, `45496c5` | [#2894 success](https://github.com/agentnht/doh-health-monitor/actions/runs/50387281682): 23/23 steps success | Broker formatting, regression tests, Clippy, build, plugin ZIP, Xray checker и DNS E2E прошли. Осталось заменить парсинг локализованного статуса на структурированный контракт (4.10/L1).
| E | Запланирован | — | — | Не начат |
| F | Запланирован | — | — | Не начат |
| Исходный 7 | **Закрыт; повторная DNS-policy validation и полный Xray E2E успешны** | `008cd4f2cc8c01a4de481e401313543761963840` | [#50450098790 success](https://github.com/agentnht/doh-health-monitor/actions/runs/50450098790) | 398 Rust Core tests; runtime black-box emulator; Xray checker; UDP/TCP A-only DNS matrix; локальный NODATA для всех non-A IN QTYPE; TCP/TLS с original SNI и SAN verification; plugin ZIP artifact `17293599750`, SHA-256 `fff5438868b051d283d1ab741353d94e6ecd04d77fac8be8c35d449837bae8db` |
| Исходный 8 | **Закрыт полным CI** | `450080a63a91d00e92ce0ed84163e53f88524580` | [#50452183901 success](https://github.com/agentnht/doh-health-monitor/actions/runs/50452183901) | 400 Rust Core tests; SRC/Prewarmer generations, counts and sentinel regression; Prewarmer last-good checkpoint retention; JSON status contract; Web UI; Xray checker/runtime E2E; ZIP artifact `17295546474`, SHA-256 `bda1a03f30ffa394553310483b5d2ac439bdb1c91dfe06edb631909f2ff3949a` |
| Исходный 9 | Ожидает A–F и 8 | — | — | Scripts/Web/Telegram |

Этап может быть отмечен завершённым только после targeted tests, полного GitHub Actions workflow на коммите с последними изменениями, проверки каждого job/step, логов и артефактов. При ошибке — исправление, новый commit и новый полный CI.


## 6. Реализация этапа A — устойчивость SRC

### 6.1 Решение по отсутствующему SRC

Выбрана политика **embedded seed + per-source LKG**. На первом запуске DNS Runtime не должен получать пустое SRC только потому, что GitHub API недоступен. Поэтому seed публикуется до запуска DNS listeners. Fail-open на Quad при отсутствии SRC не вводился: начальный membership определяется встроенным каталогом, а обновление источника выполняется независимо и сразу после seed publication.

### 6.2 Seed-каталоги

| Режим | Seed source ID | Источник snapshot | Доменов после нормализации |
|---|---|---|---:|
| multi-source | `astracat-base-hosts` | ASTRACAT2022/host-DNS, `main/base_hosts.txt` | 179 |
| russiafancylists | `russiafancylists-smart-hosts` | Noktomezo/RussiaFancyLists, `main/lists/hosts/smart.hosts` | 591 |

Сами seed-файлы находятся в `rust-core/src/seed-src-multi-source-hosts.txt` и `rust-core/src/seed-src-russiafancylists-hosts.txt`. На первом запуске исходное содержимое сохраняется в обычный source snapshot; hash и parsed membership проходят тот же код нормализации и публикации SRC generation. Это также делает seed резервной per-source LKG при недоступности сети.

### 6.3 Сетевая загрузка

1. Сначала выполняется GitHub API commit lookup.
2. Если API недоступен/ограничен/возвращает непригодный ответ, используется raw.githubusercontent.com с default branch, указанной в SourceSpec.
3. При успешном API lookup и неизменившемся commit используется проверенный локальный snapshot.
4. Для повторного raw branch fetch используется ETag, если validator относится к тому же URL.
5. `304` не создаёт новый snapshot и не считается успехом без проверенного локального LKG; в этом случае выполняется unconditional fetch.
6. Полученный body ограничивается по размеру, проверяется parser-ом и только затем атомарно сохраняется. Последний валидный snapshot остаётся доступен при ошибке нового fetch.

Необязательный token: файл `github-token.txt` в plugin data directory, права `0600`. Небезопасный по правам файл игнорируется. Token используется только для API request.

### 6.4 Тесты этапа A

- `src_refresh_falls_back_to_raw_default_branch_when_github_api_is_unavailable`
- `src_refresh_uses_etag_and_accepts_not_modified_only_with_valid_lkg`
- `src_refresh_uses_immutable_commit_and_optional_private_github_token`
- `embedded_src_seeds_are_valid_for_both_supported_modes`
- `first_boot_seed_is_published_as_lkg_and_forces_immediate_refresh`
- `checkpoint_state_round_trips_go_json_fields` — дополнительно проверяет ETag; отсутствующее поле ETag в старых checkpoint остаётся допустимым.

### 6.5 CI и артефакт

- Code commit: `90bfac4ce30e091f49899d133655f63ee4e79660`.
- Push-triggered full CI run: [#2861](https://github.com/agentnht/doh-health-monitor/actions/runs/50266054659), conclusion `success`.
- Rust Core 387/387, Management Broker 6/6; Telegram suites 12/12 и 13/13.
- Runtime emulator и runtime smoke прошли; Xray checker и DNS → SmartDNS/Quad DoH E2E прошли.
- ZIP artifact ID: `17213870134`, size 4,825,751 bytes.
- Artifact SHA-256: `7a6274f5c1eabfa8b8f5da5105570850e46728d2897cc67c07b463ef030679dc`.

**Закрытие этапа A:** выполнено. Ручной полный workflow [#2861, attempt 2](https://github.com/agentnht/doh-health-monitor/actions/runs/50267283101) на финальном HEAD `1cffaa02130fa1553014d9cb95274a63c92c6bbc` завершился `success`; единственный job и все шаги завершились успешно, включая ZIP build/verification, Xray integration checker, Xray DNS → SmartDNS/Quad DoH E2E и artifact upload. Финальный artifact ID `17213073699`, размер 4,825,752 bytes, SHA-256 `e9010846abc79705d250dbf1d8d9dc352f025b1b372d3d0d8e5e09fe43b82249`. Полный CI также подтвердил Rust Core 387/387, Management Broker 6/6, Telegram suites 12/12 и 13/13, runtime black-box audit emulator и runtime smoke.


## 7. Этап B — изоляция Quad DoH (реализация)

Реализация добавляет admission control в Quad runtime, а не в ActiveDoH selector:

- отдельный atomic bulkhead с пределом 8 in-flight запросов и быстрым отказом при saturation;
- bulkhead permit владеет ссылкой на свой runtime и не зависит от lifetime DNS caller; для detached blocking worker permit передаётся внутрь worker и освобождается только при его фактическом завершении;
- branch/generation-scoped singleflight предшествует bulkhead admission, поэтому coalesced followers не расходуют transport permits, а только flight leader получает transport permit;
- circuit breaker привязан к Quad runtime generation: threshold 3 последовательные ошибки, cooldown 5 секунд, один half-open probe; успешный probe закрывает circuit;
- результаты старых in-flight запросов не меняют состояние breaker после смены его epoch;
- local-hosts lookup перемещён перед общим upstream dns_gate, чтобы локальные ответы не зависели от занятости upstream slots;
- Quad status показывает лимит/активные/rejected bulkhead requests и состояние circuit breaker.

Негативный cache пока не добавляется: текущий branch-scoped singleflight объединяет одновременные одинаковые запросы, а circuit breaker даёт глобальную защиту при массовом upstream outage. Это решение должно пройти targeted load tests; если последовательные одинаковые запросы после ошибки создают лишний upstream retry, будет добавлен cache с коротким TTL и ключом, включающим SRC и Quad runtime generations.

**Проверки в этом коммите:** bulkhead saturation/release, отдельность от общего DNS gate, breaker open/half-open/close, защита от stale completion, recovery после неудачного half-open probe и local-hosts при насыщенном upstream gate. Полный CI и нагрузочная проверка ожидают завершения.


### 7.1 Первый полный CI и исправление форматирования

Push-triggered full CI [#2865](https://github.com/agentnht/doh-health-monitor/actions/runs/50271519850) и [#2866](https://github.com/agentnht/doh-health-monitor/actions/runs/50272124319) остановились на проверке форматирования Rust-файлов. Логи обоих запусков показали только rustfmt diffs в новых блоках; compile/test/runtime шаги ещё не выполнялись. После первого запуска исправлены основные переносы, после второго — лишние пустые строки в конце quad_doh.rs. Тесты и проверки не удалялись и не ослаблялись. Обязателен повторный полный workflow на новом HEAD.


### 7.2 Исправление E2E: singleflight и bulkhead

Первый повтор полного CI подтвердил все 392 Rust-теста, сборку ZIP и DNS checker, но runtime emulator выявил конфликт: 32 одинаковых параллельных DNS-запроса конкурировали за 8 bulkhead permits до coalescing, из-за чего часть followers получала SERVFAIL. Исправлен порядок: сначала branch/generation-scoped singleflight и повторная проверка cache, затем bulkhead/circuit admission только для leader. Уникальные запросы при saturation по-прежнему получают немедленный SERVFAIL; coalesced followers ждут общего результата в пределах исходного DNS deadline. Тесты не ослаблялись.


### 7.3 Полный CI и закрытие этапа B

Полный workflow [#2871, attempt 2](https://github.com/agentnht/doh-health-monitor/actions/runs/50276155534) успешно завершился на HEAD `5d282285ce450faf05d12384edac9482295006c4`: job `telegram-bot` success, 25/25 steps success, ошибок нет. Проверены форматирование, Telegram/broker checks, 392 Rust tests, Clippy, release build, ZIP verification, Xray DNS integration checker, runtime black-box emulator и DNS → SmartDNS/Quad DoH E2E. Artifact ID `17218507314`, размер 4,828,853 bytes, SHA-256 `c81ecce25f88be373674a118e4a2569123d3191b0ab20e6cd07bbda153244ccc`. Успешный job был вручную rerun (attempt 2), повторно прошёл все шаги.

В runtime emulator отдельно проверено восстановление circuit breaker после серий fault injection: после трёх ошибок circuit открывается, после cooldown допускает один half-open probe, успешный probe возвращает состояние closed. Тестовые паузы и успешные recovery probes добавлены в эмулятор; production threshold/cooldown не менялись.

**Этап B закрыт. Этап C также закрыт по полным CI #2875 и #2879. Следующий по очереди — этап D: отказоустойчивость Management Broker.**


## 8. Этап C — общий timeout budget и failover Quad DoH

Этап C реализован в серии коммитов после B:

- `136c8739` — исправлен failover Quad DoH, когда первый адрес blackhole;
- `025580be` и `de6417a5` — regression test и уточнение проверки общего deadline/fair failover budget;
- `ec947c3` — короткий failure cache, ограниченный Quad runtime generation;
- `7a4e030`, `b6afc11`, `ae415129` — форматирование и корректировки интеграционной проверки с учётом cached SERVFAIL.

**Проверка полного процесса:**

- [Run #2875](https://github.com/agentnht/doh-health-monitor/actions/runs/50376266369), commit `de6417a5a24ed5b0ef78af113ad41097c9012fb0`: completed / success; единственный job и все 25 шагов успешны.
- [Run #2879](https://github.com/agentnht/doh-health-monitor/actions/runs/50382204782), commit `ae4151291c5468d119abd696bf0c88e65e26e1ee`: completed / success; единственный job и все 25 шагов успешны. Включая management broker checks, ZIP build/verification, Xray checker и DNS → SmartDNS/Quad DoH E2E.

Run #2879 проверяет более позднее состояние C, включая failure-cache correction. Этап C закрыт; это не означает, что последующие изменения Broker автоматически проверены этими workflow.

## 9. Этап D — Management Broker (текущий этап)

В ветке уже присутствует реализация в серии коммитов:

- `176dde98` — ограничение конкурентных Broker connections и deadline-aware process helpers;
- `67d33bf`, `bc9fa07`, `b16217c` — исправления framing/byte literals и absolute request deadline с завершением process group при timeout;
- `d862883` — конкурентное обслуживание клиентов с жёстким connection cap;
- `bfd781c` — regression tests для deadline, process group и connection cap;
- `1a9c4c6`, `9f0cece`, `e99d147`, `540739c` — корректировки slow-drip test, test-only imports, резервирование времени на response и исправление bounded stdout handling.

Затронутые основные файлы: `rust-core/src/bin/management-broker.rs`; в общей серии также менялись `rust-core/src/active_doh_service.rs`, `rust-core/src/quad_doh.rs` и runtime test script.

### 9.1 Полный CI после исправления форматирования

- Исправление форматирования: commit `c6af7f5af3c0ffb01222a9f7815bae7abee612dd`, файл `rust-core/src/bin/management-broker.rs`.
- Актуальный branch HEAD: `45496c5a2b9a6819f0a820308bae2faab6cd57c8` (включает форматировочное исправление и обновление этого отчёта).
- [GitHub Actions #2894](https://github.com/agentnht/doh-health-monitor/actions/runs/50387281682): completed / success; job `telegram-bot` success, все 23 рабочих шага успешны.
- Успешно прошли **Check management broker formatting**, **Test management broker**, **Run management broker Clippy**, **Build management broker**, полный plugin ZIP build/verification, Xray DNS integration checker, DNS → SmartDNS/Quad DoH E2E и upload artifact.
- Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `17267357249`, размер 4,866,634 bytes, SHA-256 `72ff7741608ea8b680003bfc98c8adb8f76a2b96c4d57e5184a806e9b313d2ec`.
- Старый [#2891](https://github.com/agentnht/doh-health-monitor/actions/runs/50385471883) остаётся исторической неудачной попыткой до форматировочного исправления; его skipped steps более не являются текущим состоянием проверки.

### 9.2 Что подтверждено

Полный CI #50399559279 подтвердил все критерии D0/D1 на commit `975b61cda79135db403bd3fa8e3060cb4e7e4ecf`:

- Broker concurrency, абсолютный request deadline, ограничение stdout и завершение process group при timeout (4.4).
- Структурированный JSON status contract: `smart_hosts_enabled` и постоянное `dns_subsystem: "active"`; Broker проверяет типы и значение. Независимого `smartdns_enabled` нет (L1).
- Legacy config с `smartdns_enabled: false` загружается, значение игнорируется, новая сериализация поле не содержит.
- Smart Hosts остаётся переключаемым; ActiveDoH + SmartDNS — обязательная единая подсистема.
- Quad DoH transport и независимый SRC updater сохранены; runtime DNS → SmartDNS/Quad DoH E2E успешен.
- Cleanup unit ограничен `/etc/systemd/system`; package test подтверждает отсутствие широкого `/etc` (L3).
- Полная сборка ZIP и upload artifact успешны.

**CI artifact:** `doh-health-monitor-v3.2.0-linux-amd64`, SHA-256 `58034c30437d1e835661a588907524dc2e4c8494b10e670d651000c67bb9b1f6`.

### 9.3 Статус D и следующий этап

**D0, D1 и E закрыты.** Остаточных пунктов этапов D и E нет. Следующий по утверждённому порядку — F, затем исходные этапы 7–9.


## 10. Этап E — Telegram idempotency, confirmation и воспроизводимая сборка

На ветке реализованы следующие изменения; этап закрыт после успешного полного workflow:

- telegram-bot/Cargo.lock создан Cargo и добавлен в репозиторий. CI и release/package script используют --locked для check/test/clippy/build Telegram bot, включая integration-test и musl release target.
- Telegram offset загружается из постоянного файла /var/lib/doh-health-monitor-telegram-bot/update-offset. Файл обновляется через временный файл, fsync и атомарный rename; права файла — 0600, symlink запрещён. systemd создаёт отдельный StateDirectory с mode 0700.
- При старте бот восстанавливает offset; update с ID ниже сохранённого offset пропускается. Сообщения старше 24 часов не исполняются. Отсутствующее поле message.date сохраняет совместимость с тестовыми/нестандартными payload.
- **Явная crash policy:** Telegram Bot API и Management Broker не предоставляют общей транзакции. Поэтому offset фиксируется на диске до side effect — at-most-once, чтобы падение после выполнения команды не привело к повторному запуску plugin_restart/другой операции. Узкое обратное окно остаётся: падение после фиксации offset, но до вызова Broker может привести к потере команды, зато не к её повторному исполнению. Это осознанный выбор в пользу отсутствия повторных разрушительных действий.
- plugin_stop, plugin_restart и smart_hosts_off требуют отдельной команды подтверждения. Подтверждение связано с исходным chat ID, Telegram user ID и конкретной операцией, действует 60 секунд и удаляется после попытки подтверждения. После перезапуска процесса ожидающее подтверждение сбрасывается.
- HTTP client использует reqwest::ClientBuilder::no_proxy(). systemd дополнительно очищает HTTP_PROXY, HTTPS_PROXY, ALL_PROXY и lowercase-варианты. Telegram API соединяется напрямую; ambient proxy variables не влияют на сетевой путь.
- Black-box integration harness проверяет порядок подтверждений, точные broker commands/request IDs, сохранение offset, restart процесса и принудительную повторную доставку прежнего batch без повторных broker side effects. Unit tests покрывают persistence, replay skip, stale message и привязку подтверждения к user/chat/command/expiry.

**Подтверждение закрытия:** полный GitHub Actions workflow [#50405617891](https://github.com/agentnht/doh-health-monitor/actions/runs/50405617891) успешно прошёл на кодовом commit `2a0745dcf9c6c817efdfc90293c4947e9051c484`; artifact `doh-health-monitor-v3.2.0-linux-amd64` загружен. Проверены Telegram unit/black-box tests, lockfile guard, package validation, Broker и runtime DNS → SmartDNS/Quad DoH E2E.


## 11. Этап F — семантика клиентских DNS QTYPE (историческое закрытие, политика уточнена позднее)

Первоначальный этап F зафиксировал ограниченный набор отключённых типов. После отдельного согласования политика расширена до A-only для обычного клиентского DNS pipeline; код обновлён в `active_doh_service.rs`:

- A (QTYPE 1): SRC member → Smart Hosts при включённом `smart_hosts_enabled`, иначе SmartDNS; SRC non-member → независимый Quad DoH; неизвестное membership → SERVFAIL.
- Любой другой QTYPE класса IN: локальный NODATA (NOERROR, Answer count 0), независимо от SRC membership и Smart Hosts. Это включает AAAA, TXT, SVCB, HTTPS, MX, CNAME, CAA, SRV и неизвестные типы. Ответ формируется до local-hosts и выбора upstream.
- QCLASS, отличный от IN, не меняется.
- Внутренний bootstrap resolver продолжает использовать A/AAAA для разрешения hostname DoH endpoint-ов; это не клиентский DNS pipeline.
- Диагностические запросы, помеченные внутренним diagnostic-маркером, в текущем коде обходят обычную QTYPE-политику. Их поведение не следует считать покрытым A-only контрактом.
- Legacy `smartdns_enabled` игнорируется и не попадает в новую сериализацию; Smart Hosts остаётся отдельным переключателем.

**Regression tests в текущем коде:** `dns_query_routing_matrix_keeps_src_membership_a_only` проверяет A routing для SRC member/non-member/unknown, Smart Hosts on/off, широкий набор non-A IN QTYPE и сохранение маршрута для non-IN. `every_non_a_in_type_produces_nodata` проверяет локальный NODATA helper для различных известных и неизвестных QTYPE. Ранее существующие AAAA helper tests не означают, что клиентский AAAA разрешён: classifier перехватывает его до SmartDNS response path.

**Историческое подтверждение:** полный workflow [#50409151420](https://github.com/agentnht/doh-health-monitor/actions/runs/50409151420) прошёл на commit `3e9f6a965efff068aa4e36d5ad596beac12253a4`, но он предшествует расширению политики на TXT и остальные non-A типы. Поэтому этот CI подтверждает только прежнюю матрицу; новую политику нужно подтвердить повторным полным CI на текущем HEAD.


## 12. Исходный этап 7 — Xray DNS → TCP → TLS/SNI (закрыт полным CI #50450098790)

**Что остаётся подтверждённым историческим CI #50417110553:**
- Xray UDP и TCP DNS interception; SRC member A направляется в SmartDNS/ActiveDoH, non-member A — в Quad DoH.
- Клиентский TCP/TLS проходит через Xray SOCKS inbound к IP из DNS-ответа; исходный hostname сохраняется в SNI и HTTP Host, SAN/цепочка сертификата проверяются при IP pinning.
- Внутренний bootstrap resolver сохраняет AAAA-разрешение IPv6 DoH endpoint-а; проверялись bootstrap AAAA и pinned HTTPS probe к IPv6 endpoint-у.

**Что изменилось после этого CI:**
- Прежний CI проверял AAAA/SVCB/HTTPS → NODATA, но TXT → ActiveDoH. Последнее больше не соответствует текущему контракту.
- Текущая политика обычных клиентских запросов класса IN: только A маршрутизируется; любой non-A QTYPE, включая TXT, AAAA, SVCB, HTTPS, MX, CNAME и неизвестные типы, должен получать локальный NODATA до local-hosts и upstream selection.
- Текущий `scripts/test-rust-core-runtime.sh` проверен полным CI: non-A QTYPE `2, 5, 15, 16, 28, 33, 64, 65, 255` проходят по UDP и TCP для SRC member и non-member; runtime harness проверяет отсутствие этих запросов в ActiveDoH и Quad DoH logs.
- Diagnostic-marked DNS requests остаются отдельным исключением: текущий handler пропускает их мимо обычного клиентского QTYPE classifier. Этап 7 проверяет обычные Xray client queries без diagnostic marker.

**TCP/TLS/SNI часть не менялась** последним QTYPE commit; повторный runtime E2E в CI #50450098790 подтвердил её совместную работу с новой A-only DNS policy.

**Подтверждение закрытия:** полный GitHub Actions workflow [#3033](https://github.com/agentnht/doh-health-monitor/actions/runs/50450098790) завершился `success` на commit `008cd4f2cc8c01a4de481e401313543761963840`; job `telegram-bot` и все шаги завершились успешно. Rust Core — 398/398; runtime black-box audit emulator — passed; Xray DNS integration checker — passed; Xray DNS → SmartDNS/Quad DoH E2E — passed; runtime smoke — passed. Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `17293599750`, размер 4,892,782 bytes, SHA-256 `fff5438868b051d283d1ab741353d94e6ecd04d77fac8be8c35d449837bae8db`, `expired=false` на момент проверки.

## 13. Исходный этап 8 — независимые статусы, метрики и эксплуатационная диагностика

**Область изменений:**
- `/status.src_updater` — отдельное состояние SRC updater, SRC SHA-256 generation, домены, число настроенных источников/ошибок, last update и per-source диагностика. SRC updater остаётся независимым от Smart Hosts enablement.
- `/status.smartdns_prewarmer` — отдельное состояние Prewarmer, SRC/list generation fingerprints, число доменов списка, доменов с кандидатами, sentinel-доменов без кандидатов, IPv4-кандидатов, последняя попытка/успех/ошибка и метрики последнего цикла.
- Prewarmer сохраняет last attempt/error и метрики цикла отдельно от успешного build checkpoint; неудача не перезаписывает last successful build time/fingerprint.
- `/status.smartdns.endpoint_health` различает `healthy`, `degraded` (Last Known Good) и `unavailable`. Quad DoH остаётся отдельной веткой с availability, request counters, circuit breaker, bulkhead, cache и last error.
- Web UI отображает SRC updater, SmartDNS Prewarmer и Quad DoH в отдельных карточках. README описывает значения состояний, границы `/healthz` и `/status`, а также порядок диагностики.

**Проверки пройдены в полном CI #50452183901:** status generation/counts/sentinel regression; сохранение Prewarmer error/attempt без перезаписи успешного checkpoint; JSON contract `/status`; SmartDNS endpoint health states. Rust Core — 400/400.

**Закрытие этапа 8:** полный GitHub Actions workflow [#3056](https://github.com/agentnht/doh-health-monitor/actions/runs/50452183901) завершился `success` на commit `450080a63a91d00e92ce0ed84163e53f88524580`; job и все шаги завершились успешно. Rust Core — 400/400; package ZIP build/validation — passed; Xray DNS checker — passed; runtime black-box emulator, Xray DNS → SmartDNS/Quad DoH E2E и runtime smoke — passed. Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `17295546474`, размер 4,896,923 bytes, SHA-256 `bda1a03f30ffa394553310483b5d2ac439bdb1c91dfe06edb631909f2ff3949a`.

## 14. Исходный этап 9 — управляющий слой: scripts, Web, Telegram

- Удалено поле `dns_mode` из Status API; checker и Web UI больше не интерпретируют «режим 1».
- Web UI показывает одну карточку SmartDNS/ActiveDoH, в которой выбранный upstream является внутренней диагностикой обязательной подсистемы, а не отдельным режимом.
- CLI/Broker передают нормализованные live statuses SRC updater, SmartDNS Prewarmer, SmartDNS endpoint и Quad DoH в Telegram `/settings`. Runtime API недоступен — состояние явно помечается unavailable.
- SSH activation option 1 теперь является install/update path: копирует новые host-level binaries/units и перезапускает broker и bot. Документировано повторное выполнение после обновления ZIP.
- Package tests проверяют uninstall guard, шестикратное подтверждение отсутствия plugin directory, удаление только integration-owned units/registration/accounts и отсутствие удаления общих системных пакетов.

**Закрытие этапа 9:** полный GitHub Actions workflow [#3109](https://github.com/agentnht/doh-health-monitor/actions/runs/50455629621) завершился `success` на commit `24f4dde988f2f0f429f243687db8b9f736d29e01`; все шаги job `telegram-bot` завершились успешно. Telegram unit/black-box integration, Broker tests/Clippy, package ZIP build/validation, Xray DNS checker и runtime E2E — passed. Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `17296743033`, размер 4,919,479 bytes, SHA-256 `2e9e121fa0efb26f5d8e5e905fb1ec7afebd834f29c6409a0ca50cb511246541`.


## 15. План работ по рекомендациям `rust-quad-doh-recommendations-36191e0.md`

**Базовый аудит:** commit `36191e0a`, 19.12.2026. Подробные технические решения и критерии приведены в разделе 11 `docs/quad-doh-integration-plan.md`; этот документ фиксирует порядок remediation и статус выполнения.

### 15.1. Очерёдность

| Очерёдность | Пакет | Пункты | Что должно быть сделано до закрытия |
|---|---|---|---|
| 0 | Runtime harness safety и startup logs | L4, L5 | L4: проверить fail-closed guard до host side effects, негативные/позитивные тесты и полный runtime CI. L5: детерминированный READY/log ordering contract и regression test |
| 1 | Имя и приватность | R1, R4 | Развести Member/NonMember/SrcUnavailable; не отправлять служебные namespace во внешний Quad; зафиксировать RCODE |
| 2 | Семантика источников | R2 | Инвентаризировать SourceSpec и выбрать exact/suffix по каждому источнику с доказательством |
| 3 | CNAME membership | R3 | Проверка CNAME chain, bounded depth/cycle handling, cache/routing generation correctness |
| 4 | SRC completeness/protection | R7, R9 | Seed/origin/age и защита от опасного shrink с LKG |
| 5 | Quad transport resilience/capacity | R5, R6 | Классификация ошибок bootstrap, stale policy и измеренная admission strategy |
| 6 | Route observability | R8 | Bounded metrics и безопасная explain диагностика |
| 7 | Low priority | R10, R11, R12 | QCLASS policy, Telegram command age, broker zombie-aware test |

### 15.2. Правила исполнения

- Не переносить все R1–R12 в один большой кодовый commit. Каждый пакет должен иметь отдельный scope, targeted regression suite и собственную запись о результате.
- Перед реализацией сверять пункт с текущим HEAD: рекомендация является finding на commit `36191e0a`, а не гарантией, что дефект всё ещё присутствует.
- Сначала согласовать семантику источников (R2), служебных имён (R4), CNAME и QCLASS; не выводить протокольное поведение из одного примера.
- Сохранять A-only клиентский IN contract, независимость SRC updater, SmartDNS/ActiveDoH unity, отдельность Quad DoH и все существующие cache/generation/deadline/TLS invariants.
- Любые пороги shrink и admission wait/concurrency выбирать по данным, а не только по значениям из рекомендации.
- Для каждого кодового пакета: targeted tests → полный CI на последнем commit → анализ всех шагов/логов → только затем закрытие пункта.
- Для изменений только в документации использовать docs-only workflow; не запускать release/package build, поскольку код и пакетный артефакт не меняются.

### 15.3. Текущий статус при добавлении плана

- **R1–R12:** план сформирован; повторная проверка текущего HEAD и реализация ещё не выполнены. Не считать их закрытыми.
- **L2:** закрыто ранее по коду и runtime coalescing test; не переоткрывать без нового контрпримера.
- **L4:** закрыто по full CI [#3120](https://github.com/agentnht/doh-health-monitor/actions/runs/50459246532) на commit `36191e0a407d32656583118e9014c565cfe931c1`; guard regression и runtime E2E прошли. Переменные окружения сами по себе не являются криптографической границей изоляции; hosted ephemeral runner/workflow policy остаются частью доверенной границы.
- **L5:** открыт, низкий приоритет; отдельная работа после проверки порядка startup логов.
- **Docs-only:** текущая задача меняет только эти два документа; package build/release не является критерием приёмки.

### 15.4. Журнал выполнения

| Пакет | Статус | Evidence |
|---|---|---|
| План R1–R12 | Документирован | recommendations `36191e0a`; integration plan §11 |
| L2 | Закрыт | runtime coalescing 32 одинаковых запросов → 1 DoH exchange; CI #3109 |
| L4 | Закрыто | full CI #50459246532: runtime guard regression + runtime E2E success |
| L5 | Закрыт | Full CI #3227 на `8f63ece2`; `ready_is_emitted_before_scheduler_worker_is_started` passed; 429 Rust Core tests passed |
| R1–R12 | Открыты до повторной проверки | см. integration plan §11 |


### 15.5. Повторная проверка R1–R4 и старт исправлений (19.12.2026)

На HEAD `945891b227d3fc45a5e2c90299474674a18c27af` повторно проверены исходники. R1, R2, R3 и R4 **подтверждены в текущем коде**; это статический аудит, а не утверждение о прохождении runtime tests.

| Пункт | Статус проверки | Подтверждённая причина |
|---|---|---|
| R1 | Дефект подтверждён | `src_membership_with_generation` возвращает `None` как при невалидном для SRC hostname, так и при пустом SRC; оба пути дают SERVFAIL. |
| R2 | Дефект подтверждён | В `SourceSpec` отсутствует match mode; wildcard/leading-dot prefixes нормализуются в точное имя; runtime membership — exact lookup. |
| R3 | Дефект подтверждён | SRC проверяется только для исходного QNAME; CNAME targets в Quad answer не участвуют в выборе маршрута. |
| R4 | Дефект подтверждён | Нет общего фильтра локальных/зарезервированных namespace перед Quad; пользовательский local-hosts lookup не покрывает неизвестные служебные имена. |

**Порядок исправлений:** R1 → R4 → R2 → R3. Каждый пункт — отдельный кодовый scope и regression tests. Нельзя считать пункт закрытым до прохождения targeted tests и полного CI на финальном commit. При реализации сохраняются A-only IN policy, существующие DNS wire validation, local-hosts precedence, Quad cache/generation/deadline и TLS validation.

**Статус на момент записи:** R1–R4 — проверены, исправления начаты, но не закрыты. R5–R12 — без изменений, открыты.


### 15.6. Прогресс реализации R1/R4 (19.12.2026)

- **R1 — принят по полному CI #3165.** Трёхсостоянийный SRC membership отличает `Member`, `NonMember` и `SrcUnavailable`; неподдерживаемое matcher-ом имя при доступном SRC маршрутизируется в Quad, отсутствие SRC остаётся fail-closed.
- **R4 — принят по полному CI #3165.** Перед upstream admission действует фильтр одноуровневых и special-use DNS имён с локальным NXDOMAIN; explicit local-hosts responses сохраняют приоритет. Boundary regression tests и runtime E2E прошли.
- Кодовый HEAD: `384852f5522749998e5b740269b768b63cd4315f`.
- Полный CI [#3165](https://github.com/agentnht/doh-health-monitor/actions/runs/50508721506) завершился `success` на HEAD `281f966a44fadb76b1d1c6bac4e39594167ac9b0`; все build/test/Clippy/runtime E2E и upload шаги успешны.
- **R2 — принят по полному CI #3165:** Exact/Suffix source match mode, persistent suffix metadata, source catalog policy/migration и отсутствие synthetic prewarm entries прошли 408 Rust tests и runtime E2E. **R3** — следующий открытый этап. R5–R12 без изменений.


### 15.7. Прогресс реализации R2 (19.12.2026)

- Повторная проверка текущей реализации подтвердила, что прежний parser удалял wildcard/leading-dot префиксы, а runtime membership выполнял только exact lookup.
- Реализован `exact`/`suffix` на уровне immutable SRC generation. Suffix roots сохраняются в отдельном metadata поле, а generation hash учитывает эти правила.
- Suffix membership работает только на границе DNS-метки и не синтезирует дочерние домены для SRC, кандидатов или подогрева. Для suffix-only поддомена без собственных кандидатов сохраняется штатный fallback на текущий ActiveDoH.
- По умолчанию suffix включён только для `immalware-root-domains`; остальные источники exact. Добавлена миграция нетронутого default catalog v1, пользовательские каталоги не переписываются.
- Добавлены регрессионные тесты на exact/suffix, label boundary, restart persistence, отсутствие расширения prewarm списка и миграцию каталога.
- **Статус: принят по полному CI #3165.** Финальный HEAD `281f966a44fadb76b1d1c6bac4e39594167ac9b0`; run [#3165](https://github.com/agentnht/doh-health-monitor/actions/runs/50508721506), conclusion `success`. Прошли `cargo fmt`, сборка, Clippy, 408/408 Rust tests, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, полный runtime Xray → SmartDNS/Quad DoH E2E и upload artifact. Тестовые fixture names переведены с зарезервированной `.test` на `.com`; R4 production policy сохранена. Следующий этап — R3.


### 15.8. Реализация R3 — CNAME-aware SRC membership (19.12.2026)

- Повторная проверка подтвердила, что Quad A-ответ ранее возвращался и кэшировался без проверки CNAME targets.
- Зафиксирована политика: если CNAME target принадлежит SRC в той же generation, исходный QNAME должен разрешаться через Smart Hosts/ActiveDoH; Quad A и alias chain не возвращаются клиенту. Если target не входит в SRC, ответ остаётся Quad-ответом.
- Добавлен parser Answer-section CNAME-цепочки с ограничением в восемь переходов, проверкой конфликтующих alias RR и обнаружением циклов. Некорректная/циклическая/слишком длинная цепочка должна завершаться SERVFAIL и не кэшироваться.
- Интегрирована проверка каждого target против захваченной SRC generation. При обнаружении SRC member запрос исходного QNAME передаётся в Smart Hosts или SmartDNS/ActiveDoH в зависимости от настройки; такой ответ не попадает в Quad cache.
- Добавлены unit tests для цепочек 1/2/8, цикла, превышения лимита и конфликтующих CNAME RR, а также runtime-level regression test для CNAME target в SRC и изоляции Quad cache.
- **Статус: принят по полному CI #3176.** Кодовый HEAD `64947f2d4deda9b7bad396e4c81a9568a18de2f6`; run [#3176](https://github.com/agentnht/doh-health-monitor/actions/runs/50512006720), conclusion `success`. Rust Core — 411/411 tests; `cargo fmt`, сборка, Clippy, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, полный runtime Xray → SmartDNS/Quad DoH E2E и upload artifact прошли. Тест `quad_cname_into_src_uses_active_doh_answer_for_original_qname` подтверждает маршрутизацию исходного QNAME при CNAME target в SRC и отсутствие Quad cache pollution. Ошибка fixture с двойным экранированием newline исправлена до успешного запуска; тестовый SRC использует валидное имя `member.com`.


### 15.9. Сводный статус R1–R4 после приёмки R3 (19.12.2026)

| Пункт | Итог | Evidence |
|---|---|---|
| R1 | Принят | Полный CI #3165; трёхсостоянийный SRC membership |
| R4 | Принят | Полный CI #3165; local/reserved namespace filter с local-hosts precedence |
| R2 | Принят | Полный CI #3165; Exact/Suffix source match mode и редактируемый source catalog |
| R3 | Принят | Полный CI #3176; CNAME-aware SRC routing, bounded chain и cache isolation |

На момент этой исторической записи R5–R12 оставались открытыми. R5 принят отдельно в §15.10; R6–R12 впоследствии приняты в §15.10–15.15. L5 принят в §15.16.


### 15.10. Приёмка R5 — Quad bootstrap cache resilience (19.12.2026)

**Повторная проверка:** до исправления resolve_query_until удалял весь bootstrap address cache при любой ошибке, кроме Cancelled. Это включало HTTP status, Content-Type, invalid DNS response и response body failures, которые не доказывают непригодность bootstrap IP.

**Реализация:**

- QuadDohError разделён на Connection и ResponseRead. Ошибка reqwest connect/TLS handshake классифицируется отдельно через is_connect(); ошибка чтения HTTP body имеет отдельный ResponseRead.
- Cache invalidation выполняется только для Connection и PeerMismatch. Timeout, generic Transport, HTTP status, invalid Content-Type, response size, response read и DNS wire validation не удаляют bootstrap адреса.
- При подтверждённой проблеме исключается конкретный IP; остальные адреса сохраняются. Изменённый набор синхронизируется с persistent cache.
- Добавлен persistent JSON cache version 1, привязанный к полному Quad DoH URL. Запись — temp file + sync + atomic rename; Unix permissions — 0600. Повреждённый, несовместимый, endpoint-mismatched, небезопасный или слишком старый файл игнорируется fail-safe и не мешает старту.
- Политика: fresh TTL 300 секунд; максимальный stale age 6 часов от времени успешного bootstrap resolution. При ошибке свежего bootstrap используется LKG адресный набор только пока он в пределах этого срока. Отмена/shutdown не включает stale fallback; срок stale не продлевается от повторного использования.
- Сохранены TLS hostname/SAN/chain validation, pinned peer check, общий absolute deadline, Quad bulkhead/circuit breaker и независимость от ActiveDoH/SRC.

**Regression tests:** классификация ошибок для cache invalidation; persistence round-trip с endpoint binding; проверка Unix file mode 0600.

**Приёмка закрыта:** полный GitHub Actions workflow [#3182](https://github.com/agentnht/doh-health-monitor/actions/runs/50522199714) завершился success на HEAD 48e2eb54682f4ddacea40322194a0f114ccf5119. Rust Core — 413 passed, 0 failed; Clippy, сборка, полный plugin ZIP build/verification, Xray DNS checker, runtime isolation guard, Xray DNS → SmartDNS/Quad DoH E2E и artifact upload прошли. Artifact ID 17323951089; SHA-256 b31239abaee3d74bfc2d9dede79efdade0ad027b5256f857e1ad4a9018b838a4.

**Следующий этап после R5:** R6 — bounded admission strategy; принят в §15.11. R7 — отдельный открытый этап SRC seed, origin/age/status и защиты от опасного shrink.


### 15.11. Приёмка R6 — bounded Quad admission (19.12.2026)

**Finding:** Quad bulkhead ограничивал восемь активных exchanges, но отклонял запрос сразу при насыщении. Singleflight объединял одинаковые QNAME до admission, однако burst разных QNAME мог вызвать SERVFAIL даже при здоровом Quad9.

**Live measurement:** GitHub Actions step Measure live Quad9 admission under unique-QNAME burst выполнял реальные HTTPS DoH-запросы к dns.quad9.net с 30 одновременными уникальными QNAME. Использовались реальные TLS/SNI/certificate и pinned-peer проверки; bootstrap cache заранее заполнялся двумя Quad9 anycast IP, чтобы измерение не зависело от UDP/53.

| Strategy | Success | Reject | Errors | Max in-flight | p50 | p95 |
|---|---:|---:|---:|---:|---:|---:|
| Immediate | 8/30 | 22 | 0 | 8 | 5 ms | 7 ms |
| FIFO 50 ms | 30/30 | 0 | 0 | 8 | 14 ms | 24 ms |
| FIFO 75 ms | 30/30 | 0 | 0 | 8 | 13 ms | 22 ms |

50 ms queue: 22 queued samples, 257 ms cumulative wait, 19 ms maximum wait, zero queue timeouts. 75 ms queue: 241 ms cumulative wait, 18 ms maximum wait, zero timeouts. Выбрана production policy **8 active / 32 queued / 50 ms max wait**: 50 ms обслужили весь burst, сохранив ограниченный admission delay и неизменный upstream concurrency.

**Implementation:**

- QuadBulkhead теперь использует FIFO waiter queue с hard cap 32; max admission wait 50 ms.
- Active exchanges по-прежнему ограничены 8. Очередь не меняет лимит upstream concurrency.
- Queue wait ограничен исходным DNS absolute deadline; shutdown/cancellation удаляет waiter; overflow и timeout fail closed.
- Новые запросы не обходят уже ожидающих. Permit drop пробуждает очередь.
- Quad /status дополнен queued, queue_timeouts, queue_wait_samples, queue_wait_total_ms и queue_wait_max_ms; rejected остаётся отдельным счётчиком.
- Local hosts/reserved-name paths выполняются до Quad admission; same-QNAME singleflight followers не занимают отдельные места очереди.
- Unit coverage: slot release, bounded deadline, shutdown, FIFO ordering, queue cap, synthetic burst comparison.

**Acceptance:** полный GitHub Actions workflow [#3198](https://github.com/agentnht/doh-health-monitor/actions/runs/50526978908) success на HEAD e08d2289034109439c3fb742b907c8a2f1afeda7. Rust Core 417 passed, 0 failed (1 live test отдельно выполнен); live Quad9 burst step passed; formatting, Clippy, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, Xray → SmartDNS/Quad DoH E2E и artifact upload passed. Artifact ID 17324958621; SHA-256 11b7ad95df3ed6e5018cd80ba77c104d56d14889dcfa2354efaca7b57d303b7c.

### 15.12. Приёмка R7 — SRC seed completeness, origin/age/status и shrink protection (20.12.2026)

**Findings:** полноценный seed cold start был подробно покрыт для multi-source, но не для RussiaFancyLists; status учитывал ошибки выключенных feeds при вычислении общего SRC health.

**Implementation:**

- Добавлена regression-проверка полного cold start RussiaFancyLists. Для обоих поддерживаемых режимов seed покрывает все enabled sources выбранного режима; каждому feed соответствуют отдельный raw snapshot, content hash и `fetch_origin=seed`.
- Checkpoint хранит SRC origin (`seed`, `network`, `lkg`), время публикации generation, число доменов и source provenance. Status/API отдаёт generation age, domain count, enabled source count, enabled source errors и подробное состояние feeds. CLI status и Telegram settings message также показывают source count и source errors.
- Ошибки выключенных источников не учитываются в active SRC health. Их диагностические записи сохраняются; они не могут сами по себе сделать текущую generation degraded.
- Per-source shrink >50% и aggregate shrink >30% отклоняются. Baseline строится по сопоставимым активным источникам; новые и удалённые feeds не создают ложного shrink. Для подтверждённого намеренного крупного изменения существует явный per-source `allow_large_shrink=true`.
- При отклонении candidate generation сохраняются прежняя SRC и LKG snapshots, а причина фиксируется в checkpoint/status. Успешный последующий refresh проходит обычный publish path и обновляет origin/health.
- Сохранены raw-branch provenance и совместимость legacy checkpoint migration.

**Regression tests:** `first_boot_seed_publishes_russia_fancy_lists_mode_with_complete_provenance`, `builder_status_reports_lkg_origin_generation_age_count_and_source_health`; расширена проверка, что disabled source error не увеличивает active `source_errors`. `successful_src_publish_recovers_from_lkg_and_clears_degraded_error` проверяет recovery metadata после успешной network publication: origin `network`, очистка предыдущей degraded-причины и обновление timestamp/domain count. Existing tests cover per-source/aggregate shrink thresholds, removed-source baseline, LKG restoration and snapshot rollback.

**Acceptance:** полный GitHub Actions workflow [#3213](https://github.com/agentnht/doh-health-monitor/actions/runs/50577358371) success на HEAD `f3fb89c684e65d94535c832cfbb5f46a441989d2`. Rust Core — 425 passed, 0 failed, 1 ignored; Telegram bot и management broker tests passed. `cargo fmt`, Rust build/tests, Clippy, complete plugin ZIP verification, live Quad9 burst benchmark, Xray DNS integration checker, runtime isolation guard, full Xray → SmartDNS/Quad DoH E2E и artifact upload прошли. Artifact ID 17346535789; SHA-256 `88ae6ef910fa80ee11be9dc9c3ab2daf45df5eeb29389dfac59f26f2d6172775`.

**R7 принят.** Следующий пункт — R8 (route observability); R9–R12 остаются открытыми.


### 15.13. Приёмка R8 — bounded route observability и read-only DNS explain (20.12.2026)

- /status.route_decisions: fixed-cardinality counters для route decisions, refused/invalid-name и branch cache hit/miss; QNAME не попадает в labels.
- Quad DoH latency histogram публикует p50/p95/sample count; Circuit Breaker экспортирует переходы opened/half-opened/closed.
- Локальная команда dns explain <name> показывает route priority, SRC generation/origin, matched source provenance (включая suffix), cache namespace, breaker state и latency. Она не отправляет DNS-запрос и не меняет состояние.
- Regression tests: bounded latency percentiles, explain branch matrix, breaker transition counters.
- Full CI [#50583442631](https://github.com/agentnht/doh-health-monitor/actions/runs/50583442631) success, HEAD 94e5ee032c2eb35ef2216215fee1282297c5b47f; Rust Core 428 passed, 0 failed, 1 ignored; полный runtime workflow и artifact upload прошли.

### 15.14. Приёмка R9 — SRC shrink protection как отдельный этап (20.12.2026)

R9 реализован вместе с R7, без дублирования кода: per-source shrink строго более 50% и aggregate shrink строго более 30% отклоняются до публикации; baseline сопоставляет стабильный source ID и неизменившиеся repository/path; новые и удалённые источники не искажают сравнение; намеренный крупный shrink требует явного allow_large_shrink=true. При отказе сохраняются прежняя generation и LKG snapshots, причина попадает в checkpoint/status.

Regression coverage и исходная приёмка зафиксированы в плане интеграции, §11.13. Code CI [#50583442631](https://github.com/agentnht/doh-health-monitor/actions/runs/50583442631) прошёл полностью; документационный CI R9 [#50581282714](https://github.com/agentnht/doh-health-monitor/actions/runs/50581282714) — success.

### 15.15. Приёмка R10–R12 (20.12.2026)

- **R10:** non-IN QCLASS получает локальный REFUSED до cache/upstream; добавлены response, route matrix и cache-bypass regression tests.
- **R11:** state-changing Telegram updates требуют message.date и не старше 5 минут; read-only age policy и confirmation binding сохранены; Rust unit и black-box integration tests прошли.
- **R12:** zombie-aware /proc state check подтверждает, что descendant не исполняется после process-group kill; management broker tests и Clippy прошли.
- Full CI [#50583442631](https://github.com/agentnht/doh-health-monitor/actions/runs/50583442631) success на HEAD 94e5ee032c2eb35ef2216215fee1282297c5b47f, все 27 основных job steps успешны.

**R8–R12 приняты.**

### 15.16. Приёмка L5 — детерминированный READY/startup ordering (20.12.2026)

- **Контракт READY:** обязательные UDP, TCP и HTTP listeners успешно bind-нуты, listener workers созданы; после записи `READY` запускается ActiveDoH scheduler.
- `run_after_ready` обеспечивает строгий порядок: сначала синхронно выводится `READY`, только затем создаётся scheduler thread. SmartDNS Prewarmer создаётся внутри scheduler lifecycle, поэтому его `SMARTDNS_PREWARMER started` и последующие сообщения не могут опередить `READY`.
- Фоновые workers не ожидают логирование и не блокируются барьером: scheduler просто запускается после READY.
- Regression test `process_lifecycle_tests::ready_is_emitted_before_scheduler_worker_is_started` проверяет последовательность `READY` → `SCHEDULER_STARTED`.
- **Full CI #3227:** [run #50601592340](https://github.com/agentnht/doh-health-monitor/actions/runs/50601592340), success на HEAD `8f63ece2f08afd4bacfc78c1f8a030c853ad6900`. Все 27 основных шагов успешны; Rust Core — 429 passed, 0 failed, 1 ignored; regression test прошёл. Полный plugin ZIP build/verification, live Quad9 admission, Xray DNS integration checker, runtime isolation guard, Xray DNS → SmartDNS/Quad DoH E2E и artifact upload — success.
- Artifact: `doh-health-monitor-v3.2.0-linux-amd64`, ID `17355762954`, размер 5,026,580 bytes, SHA-256 `0c0aa46adc04f0b5973da2a1bd2b4f4d00e2a847174dce54275beed9cf3f9b0c`.
- **L5 закрыт.** Модульная перестройка CI остаётся историческим необязательным предложением из integration plan §7 и не входит в критерии завершения текущей интеграции.


### 15.17. Приёмка C6 — интервал SmartDNS Prewarmer в status API (23.12.2026)

**Finding:** в status API отсутствовал явный `poll_interval_minutes` внутри объекта `smartdns_prewarmer`. Из-за этого потребитель статуса не мог получить фактический интервал фонового Prewarmer непосредственно из его собственного status-объекта.

**Implementation:**

- В `rust-core/src/active_doh_service.rs` поле `smartdns_prewarmer.poll_interval_minutes` добавлено в JSON status.
- Значение берётся из `settings.smart_hosts_source_poll_interval_minutes` и проходит через `smart_hosts_builder::normalize_poll_interval` — ту же нормализацию, что используется worker Prewarmer. Поэтому status отражает эффективный интервал, а не необработанное значение конфигурации.
- Legacy-объект `smart_hosts_builder` и его статус не подменяются данными Prewarmer: он остаётся отдельным корневым объектом. Регрессионный тест структурно разбирает JSON и проверяет оба контракта отдельно: `smartdns_prewarmer.poll_interval_minutes == 60`, а `smart_hosts_builder.poll_interval_minutes == 0` для отключённого builder в тестовой конфигурации.
- Изменение не добавляет отдельную настройку и не меняет период работы worker; оно публикует в status уже используемое runtime значение.

**Regression test:** `status_handler_omits_active_endpoint_until_selection_and_never_exposes_url` проверяет тип и значение поля внутри каждого из двух JSON-объектов, а не просто наличие строки `poll_interval_minutes` в общем ответе.

**Acceptance:** полный GitHub Actions workflow [#3305](https://github.com/agentnht/doh-health-monitor/actions/runs/51298191007) завершился `success` на HEAD `d34c78377027ff71cd973012f7921535e465841d`. Единственный job `telegram-bot` завершён успешно; все 29/29 шагов завершены, failures отсутствуют. В том числе прошли Rust checks/tests, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, полный Xray DNS → SmartDNS/Quad DoH E2E и upload verified plugin ZIP.

**Commits:** `c57c42069581dc76d5d031859b1f9eea9478160f` (добавление поля), `de89d55ccb1b20e3fadac53a04b5eb7ce05d1a49` (нормализация значения), `d34c78377027ff71cd973012f7921535e465841d` (структурная регрессионная проверка и сохранение legacy builder status).

**C6 закрыт.**

### 15.18. C7 — выполненная часть: общие DNS wire helpers (23.12.2026)

**Scope:** устранить дублирование `read_u16` и `decode_name` между `dns_cache.rs` и `bootstrap_resolver.rs`, сохранив существующие контракты обоих потребителей.

**Implementation:**

- `dns_cache::read_u16` стала общей `pub(crate)` функцией; bootstrap resolver использует её вместо локальной копии. Считывание big-endian `u16` выполняется с `checked_add(2)` и проверкой границ.
- `rust-core/src/dns_diagnostic.rs` переведён на `crate::dns_cache::read_u16`; локальный helper удалён. Коммит `88a4b296` содержит только это изменение (1 insertion, 6 deletions), а EDNS OPT parsing использует общий checked reader без изменения вызывающей логики.
- **Оставшийся DNS wire дубль:** `rust-core/src/doh_client.rs` всё ещё содержит локальные `read_u16` и `decode_name`. Его decoder формирует прежнее lowercase dotted-byte представление; при унификации нужно сохранить этот контракт через адаптер к общему `dns_cache::decode_name`.
- `dns_cache::decode_name` стала общей `pub(crate)` реализацией и возвращает lowercase labels как `Vec<Vec<u8>>`. Для чтения pointer byte и вычисления следующего offset используются checked offsets.
- `bootstrap_resolver::decode_name` оставлена тонким адаптером: вызывает общий wire decoder и восстанавливает прежнее представление — lowercase bytes с точкой после каждой label. Поэтому сравнение QNAME, CNAME owner/target и обработка root name сохраняют прежний контракт без изменений вызывающего кода.
- Общий decoder сохраняет проверки DNS header boundary (target не ниже offset 12), только backward compression pointers, повторных pointer targets/cycles, label type/length, packet bounds и expanded name length не более 255 octets.
- `skip_name_internal` в `dns_cache.rs` намеренно остаётся отдельным: он дополнительно ведёт `known_offsets` и проверяет, что compression pointer указывает на ранее разобранную границу label. Это отдельный validation contract, которого у bootstrap decoder нет; сведение этих функций в один проход без общего контекста ослабило бы проверку.
- Нормализация и политика DNS routing/cache/upstream не менялись.

**Regression coverage:**

- Shared decoder: сохранение границ labels, lowercase normalization, compressed name, root name и отказ на compression cycle.
- Существующие тесты обоих потребителей сохраняют проверки forward pointer, pointer в DNS header, oversized names, malformed/truncated names, CNAME и DNS response parsing.
- `read_u16` tests проверяют big-endian, короткий буфер, пустой буфер и overflow offset.

**Commits:**

- `96f85c6a111144ba7125eaf2a62dea856a7a50af` — expose shared DNS u16 reader.
- `cd5453eb33eeb313dd4a79902e0b97dda58aa984` — reuse shared DNS u16 reader in bootstrap resolver.
- `20e8f496344b2b59d3b276eb3a4a1f62551e5ee5` — expose shared DNS name decoder and add focused regression tests.
- `db7eaa68781f3e8353492f715163a9c86325f3ba` — reuse shared DNS name decoder in bootstrap resolver.
- `ff0547ea6eeab1250727dbd3cd399e1d7814c0eb` — rustfmt correction for the new tests.

**Проверка выполненных частей:** полный GitHub Actions workflow [#3308](https://github.com/agentnht/doh-health-monitor/actions/runs/51304650205) завершился `success` на HEAD `ff0547ea6eeab1250727dbd3cd399e1d7814c0eb`; он подтвердил общий `read_u16`/`decode_name` для `dns_cache` и `bootstrap_resolver`. Затем полный workflow [#3309](https://github.com/agentnht/doh-health-monitor/actions/runs/51307001104) завершился `success` на HEAD `88a4b2962c8628579a549341c1252343766167a9`: 29/29 шагов успешны, Rust Core — 438 passed, 0 failed, 1 ignored; live Quad9 benchmark — 1 passed. Также прошли cargo fmt/build/tests/Clippy, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, Xray DNS → SmartDNS/Quad DoH E2E и verified artifact upload. CI #3309 подтверждает перевод `dns_diagnostic` на общий reader; он не закрывает оставшиеся локальные `read_u16`/`decode_name` в `doh_client.rs`.

Artifact: `doh-health-monitor-v3.2.0-linux-amd64`, ID `17650572400`, размер 5,029,813 bytes, SHA-256 `8c3e213c9e0ce5ea524811026d47b7ccec6f4db4c900a370eae97fcaf0009078`.

Первый прогон #3307 остановился только на `cargo fmt --check`: форматирование двух новых тестовых массивов было исправлено в `ff0547e`; повторный полный workflow #3308 прошёл успешно.

**C7 частично выполнен.** Общие `read_u16`/`decode_name` для `dns_cache` и `bootstrap_resolver` прошли CI #3308; `dns_diagnostic` переведён на общий `read_u16` и прошёл CI #3309. Полное закрытие C7 требует унифицировать оставшиеся локальные `read_u16`/`decode_name` в `doh_client.rs` и завершить инвентаризацию остальных исходных кандидатов (IP validation, `json_quote` и другие подтверждённые копии).
