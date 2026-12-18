# План устранения замечаний аудита Quad DoH

**Назначение:** рабочий реестр решений, этапов, проверок и доказательств. Исходные формулировки и результаты аудита сохранены в docs/rust-quad-doh-audit-da6dcd4.md; этот документ не заменяет и не переписывает аудит.

**Рабочая ветка:** experiment/rust-quad-doh-integration  
**Базовый commit для этого плана:** 950f969d6c0c63faaa33c6c518f7f756d98a4a87  
**Статус:** remediation A–F запланированы; реализация исправлений ещё не начата этим документальным изменением.

## 1. Зафиксированная очередность

| Очерёдность | Этап | Аудит | Область |
|---|---|---|---|
| 1 | A | 4.1 | Seed SRC, резервная загрузка raw, ETag, token, политика отсутствия SRC |
| 2 | B | 4.2 | Quad bulkhead, circuit breaker, failure cache, защита local-hosts/SmartDNS |
| 3 | C | 4.3 | Справедливое распределение общего timeout budget между адресами Quad |
| 4 | D | 4.4, 4.10/L1 | Broker concurrency/deadline/process timeout; структурированный статус |
| 5 | E | 4.6–4.7, 4.10/L6 | Telegram update idempotency/confirmation; Cargo.lock и --locked; proxy policy |
| 6 | F | 4.5 | Предупреждение при отключении SmartDNS; A/AAAA и не-A semantics |
| 7 | Исходный этап 7 | — | Xray и полный DNS → TCP → TLS путь с SNI |
| 8 | Исходный этап 8 | 4.8 | Независимые статусы, метрики и эксплуатационная документация |
| 9 | Исходный этап 9 | 4.8 | Скрипты, Web, Telegram, удаление активной логики «режим 1» |

Исходные номера этапов 7–9 оставлены как исторические идентификаторы целей плана; фактическая очередность теперь явно задаётся этой таблицей.

## 2. Связь аудита с этапами

| Находка | Решение / этап | Критерий закрытия |
|---|---|---|
| 4.1 SRC зависит от GitHub API, нет seed/ETag | A | Чистый запуск и отказы API/raw проверены; SRC доступен из seed/LKG либо действует явно выбранная политика |
| 4.2 Quad блокирует общий DNS worker pool | B | Blackhole/шторм Quad не задерживает local-hosts и SmartDNS; concurrency ограничена; breaker восстанавливается |
| 4.3 Blackhole первого адреса не даёт попробовать второй | C | Второй адрес пробуется в рамках того же абсолютного deadline; ни один retry не получает новый budget |
| 4.4 Broker последовательно ждёт клиентов и subprocess | D | Idle/trickle/hung subprocess не блокируют broker; есть общий deadline и bounded concurrency |
| 4.5 SmartDNS off приводит к SERVFAIL для SRC members; A/AAAA различаются | F | Последствия выключения подтверждаются; матрица A/AAAA имеет согласованную документированную семантику |
| 4.6 Telegram повторно исполняет старые updates; нет подтверждения | E | Restart/replay/crash-window тесты; подтверждение опасных операций |
| 4.7 Нет Cargo.lock и --locked для бота | E | Lockfile в репозитории; CI и release build используют --locked |
| 4.8 Управляющий слой не отражает модель | Исходные 8–9 | Quad/SRC/SmartDNS statuses согласованы; действующий «режим 1» и самостоятельный ActiveDoH удалены |
| 4.9 CI и AGENTS расходятся | Сквозная проверка; этапы A–F и CI-план | Полный ручной workflow и package path подтверждены; modular CI/release separation остаются отдельной работой, если сохраняется требование плана |
| 4.10/L1 Broker парсит локализованный CLI текст | D | Машинный статус имеет структурированный контракт, не зависящий от локали |
| 4.10/L2 Quad cache hit проходит через общий flight registry | C/B | Проверить на профиле/тестах; оптимизировать только при доказанной пользе и без нарушения coalescing |
| 4.10/L3 ReadWritePaths=/etc слишком широк | D или отдельная hardening-проверка | Подтверждён минимальный набор записываемых путей и systemd-тест |
| 4.10/L4 runtime harness меняет host networking/system CA без guard | Сквозная проверка CI/runtime | Безопасный guard от запуска вне изолированной CI-среды; проверка cleanup после сбоя |
| 4.10/L5 порядок логов | Отдельная низкоприоритетная уборка | Логи отражают фактический порядок запуска |
| 4.10/L6 reqwest использует proxy env по умолчанию | E | Явная и протестированная proxy/no-proxy политика для сервиса |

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
- В workflow остаётся один длинный job; динамическая выборочная матрица модулей и отдельный release/package workflow из плана CI не реализованы этим фактом.
- Наличие успешного runtime harness в этом run не означает, что он встроен именно в build-rust-core-release.sh: по workflow он вызывается отдельным шагом.
- Проверка на реальном VPS/LucX и реальная Telegram API проверка этим run не подтверждаются.

## 4. Архитектурные ограничения для исправлений

1. Выбор DNS-ветки остаётся ответственностью DNS Runtime: SRC member → SmartDNS; non-member → Quad DoH.
2. Quad DoH остаётся транспортом и не становится отдельным DNS selector/proxy subsystem; не использовать danny30au/rust-doh-proxy.
3. SRC updater независим от SmartDNS, ActiveDoH и Smart Hosts Prewarmer; Smart Hosts off не останавливает SRC membership.
4. SmartDNS list — производные кандидаты; он не определяет SRC membership.
5. Сохранить local-hosts override, branch-aware cache и изоляцию Quad/SmartDNS/ActiveDoH caches.
6. Сохранить A-only scope и не регрессировать существующий AAAA контракт без отдельного согласования.
7. Timeout: dns_query_timeout — общий предел обработки DNS запроса; quad_doh_timeout_seconds — дополнительный предел только Quad transport; effective deadline — минимум оставшегося общего budget и Quad cap. Один абсолютный deadline покрывает bootstrap, coalescing и все попытки; retry не сбрасывает timeout.
8. TLS hostname/SAN/chain validation и pinned peer проверки обязательны; не добавлять bypass.
9. Не удалять Xray per-domain rules до доказанного DNS → TCP → TLS пути с корректным SNI.
10. Не удалять/ослаблять существующие тесты ради зелёного CI. Python harness дополняет Rust tests, не заменяет их.

## 5. Журнал выполнения

| Этап | Статус | Коммит | Полный CI | Примечание |
|---|---|---|---|---|
| A | Запланирован | — | — | Не начат |
| B | Запланирован | — | — | Не начат |
| C | Запланирован | — | — | Не начат |
| D | Запланирован | — | — | Не начат |
| E | Запланирован | — | — | Не начат |
| F | Запланирован | — | — | Не начат |
| Исходный 7 | Ожидает A–F | — | — | Xray DNS → TCP → TLS/SNI |
| Исходный 8 | Ожидает A–F и 7 | — | — | Статусы/метрики/docs |
| Исходный 9 | Ожидает A–F и 8 | — | — | Scripts/Web/Telegram |

Этап может быть отмечен завершённым только после targeted tests, полного GitHub Actions workflow на коммите с последними изменениями, проверки каждого job/step, логов и артефактов. При ошибке — исправление, новый commit и новый полный CI.
