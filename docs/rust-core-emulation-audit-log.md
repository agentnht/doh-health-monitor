# Журнал аудита Python-эмуляции Rust Core

> Это отдельный рабочий журнал аудита тестового стенда и Python-эмуляторов. Он не заменяет и не переписывает исторический [отчёт аудита Rust Core](rust-core-audit-report.md): тот документ фиксирует аудит Rust/Go parity и его собственные baseline/статусы. Здесь учитываются только проверки эмуляторов, harness, воспроизводимости и сетевой fault injection.

**Репозиторий:** `agentnht/doh-health-monitor`  
**Рабочая ветка:** `experiment/rust-core`  
**PR:** [#52 (Draft)](https://github.com/agentnht/doh-health-monitor/pull/52)  
**Базовый проверенный HEAD для этой записи:** `48253d074274a6114f43064de0007069400adf67`  
**Дата записи:** 2026-12-14  
**Статус журнала:** аудит продолжается; завершение не заявляется.

## 1. Назначение и правила ведения

Журнал отвечает на четыре вопроса:

1. Какие Python-эмуляторы и harness-файлы проверены по исходникам?
2. Какие сценарии реально выполнялись в CI на настоящем Rust daemon?
3. Какие дефекты тестового стенда найдены, исправлены и повторно проверены?
4. Какие сценарии остаются непокрытыми или требуют внешней приёмки?

Статусы:
- **PASS** — сценарий выполнен, есть подтверждение в CI или отдельном тесте.
- **REVIEWED** — исходник прочитан, но поведение ещё не подтверждено отдельным тестом.
- **ISSUE** — найден дефект/риск, исправление и регрессия ещё не подтверждены.
- **TODO** — проверка ещё не выполнена.
- **LIMITATION** — ограничение метода, которое нельзя трактовать как пройденный тест.

Каждая последующая запись должна содержать дату, commit SHA, изменённые файлы, команды/CI run, результаты, новые дефекты и остаточные ограничения. Нельзя переносить PASS на другой HEAD без повторной проверки.

## 2. Объект аудита

| Файл | Назначение | Начальный статус |
|---|---|---|
| `scripts/rust-core-bootstrap-dns-emulator.py` | UDP/TCP DNS bootstrap fixture для проверки resolver fallback и отказных DNS-ответов | REVIEWED; требуется отдельная проверка самого эмулятора |
| `scripts/rust-core-doh-https-emulator.py` | Локальный TLS DoH upstream, HTTP/DNS fixtures, управляемые ответы и ошибки | REVIEWED; требуется усиление HTTP-контракта и отдельные тесты |
| `scripts/rust-core-audit-emulator.py` | Black-box malformed-packet, concurrency и responsiveness harness против Rust daemon | REVIEWED; основной сценарий PASS в CI |
| `scripts/test-rust-core-runtime.sh` | Оркестрация сертификатов, loopback, эмуляторов, daemon, проверок и cleanup | REVIEWED; найден риск небезопасного cleanup |

## 3. Что уже выполнено на HEAD 48253d0

### 3.1 Runtime black-box harness — PASS

CI Rust run [49357044705](https://github.com/agentnht/doh-health-monitor/actions/runs/49357044705), job ID `151893593935`, выполнил `scripts/test-rust-core-runtime.sh` с настоящим Rust daemon.

В логе есть явное сообщение:

```
Rust black-box audit emulator passed: 1610 malformed DNS datagrams,
5 TCP edge streams, 32 idle DNS/TCP peers, 32 stalled HTTP headers
and bodies, 32 concurrent DNS/UDP queries, 1 DNS/TCP query,
end-to-end DoH success, invalid-response/failure-cache and
malformed-answer and invalid-RDATA checks, 32-way same-key DNS
coalescing, and 20 valid DNS/health rounds.
```

Также CI сообщил:

```
Rust runtime smoke passed: DNS/HTTP stress, DoH validation,
bootstrap fallback, TLS verification and prompt SIGTERM cancellation
of an in-flight DoH request.
```

Фактически пройденные сценарии:

| Сценарий | Результат |
|---|---|
| 1 610 malformed DNS UDP datagrams, включая seeded random corpus | PASS |
| DNS reserved Z bit rejection | PASS в harness |
| Некорректный EDNS Padding до local DNS handlers | PASS в harness |
| 5 DNS/TCP framing edge streams | PASS |
| 32 idle DNS/TCP peers при сохранении доступности health/DNS | PASS |
| 32 незавершённых HTTP headers | PASS |
| 32 незавершённых HTTP bodies | PASS |
| 32 параллельных корректных DNS/UDP-запроса с проверкой ID | PASS |
| Один корректный DNS/TCP запрос с length-prefixed response | PASS |
| End-to-end запрос через выбранный TLS DoH upstream | PASS |
| Отказ от DoH ответа с mismatched DNS transaction ID и проверка failure cache | PASS |
| Отказ от усечённого Answer section без TC flag | PASS |
| Отказ от некорректной A RDATA length | PASS |
| Отказ от duplicate SVCB SvcParam key | PASS |
| Отказ от malformed ECS и non-zero EDNS Padding | PASS |
| Stale positive answer после upstream 503; повторные запросы не создают лишние upstream обращения | PASS |
| NXDOMAIN/NODATA и SOA-derived negative TTL; NXDOMAIN без SOA не кэшируется | PASS |
| 20 последовательных DNS + /healthz rounds после fault injection | PASS |
| 32 одинаковых DNS-запроса и single-flight/coalescing | PASS; см. ограничение синхронизации ниже |
| SIGTERM во время незавершённого DoH запроса | PASS в runtime smoke |

### 3.2 Bootstrap DNS / TLS DoH интеграция — PASS

Тот же runtime smoke подтверждает:

- UDP DNS truncation запускает TCP fallback.
- TCP ответ, который всё ещё имеет TC=1, не принимается как полный.
- Проверяются malformed Authority и EDNS extended RCODE.
- Неверный TLS certificate hostname не проходит проверку.
- Валидный endpoint выбирается, после чего запросы проходят через TLS DoH.
- Проверяются DoH probe POST и GET.
- Rust daemon не публикует Web UI routes на daemon HTTP listener.

### 3.3 Сопутствующие runtime сценарии — PASS

В runtime smoke также входят token-protected status API, LucX event socket, отдельный Web UI bootstrap/session/logout и одноразовый токен, feature toggles/idempotence, local-host DNS по UDP/TCP и EOF shutdown управляющего pipe временного Web UI.

### 3.4 Остальные CI проверки — PASS

В Rust job на этом HEAD успешно прошли committed rustfmt, all-targets checks, runtime script syntax, Rust unit tests (338 tests), Clippy, Linux x86_64 executable build, embedded UI verification, daemon/Plugin Manager entrypoint smoke, canonical release-layout ZIP assembly и extracted release-layout smoke с загрузкой артефакта.

Go CI run [49357044506](https://github.com/agentnht/doh-health-monitor/actions/runs/49357044506) также завершился успешно. Это подтверждает отсутствие регрессии в проверяемом Go CI, но не является отдельным аудитом Python эмуляторов.

## 4. Результаты чтения исходников и найденные риски

### EML-001 — cleanup может удалить чужое состояние

**Файл:** `scripts/test-rust-core-runtime.sh`  
**Статус:** ISSUE; исправление не внесено.

Cleanup безусловно выполняет удаление:

- адреса `1.1.1.1/32` с loopback интерфейса;
- сертификата `/usr/local/share/ca-certificates/rust-core-audit-ca.crt`;
- затем запускает `update-ca-certificates`.

Перед установкой скрипт не фиксирует, существовали ли адрес и сертификат до теста. На чистом CI это прошло, но на повторно используемом хосте cleanup может удалить ресурс, который не принадлежал текущему запуску.

**Требуемое исправление:** перед изменениями записывать исходное состояние; устанавливать/добавлять только при отсутствии; удалять только созданное этим запуском; при наличии исходного файла сохранять и восстанавливать его содержимое/атрибуты. Проверить поведение при ошибке на каждом промежуточном шаге. Предпочтительнее изоляция в network namespace, если это совместимо с тестовой средой.

### EML-002 — устойчивость DNS emulator к не-ASCII QNAME

**Файл:** `scripts/rust-core-bootstrap-dns-emulator.py`  
**Статус:** ISSUE; требуется отдельный regression test.

При разборе DNS QNAME строгий ASCII decode может выбросить `UnicodeDecodeError`. Нужно проверить, перехватывает ли его worker boundary: необработанное исключение не должно завершать UDP worker или снижать число обслуживающих workers. Аналогичный путь нужно проверить в HTTPS DoH emulator при разборе DNS payload.

**Требуемое исправление:** malformed packet должен быть отвергнут контролируемо; исключение не должно завершать серверный worker. Добавить тест, который посылает не-ASCII label, затем валидный запрос и проверяет, что валидный запрос всё ещё обслуживается.

### EML-003 — HTTP contract в HTTPS emulator недостаточно строгий

**Файл:** `scripts/rust-core-doh-https-emulator.py`  
**Статус:** ISSUE / REVIEW; требуется уточнить все маршруты и фикстуры по полному исходнику и добавить assertions.

Текущая проверка не должна считать успешным произвольный Host/path. Для DoH endpoint важно проверять ожидаемые Host, path, method, Content-Type, Content-Length и корректность DNS message body. Отдельно проверить поведение при частичном теле, лишнем теле, некорректном Content-Length, закрытии клиента и timeout.

**Требуемое исправление:** явная таблица допустимых Host/path/method и предсказуемые HTTP ошибки для недопустимых запросов; регрессионные тесты на каждый отказной случай.

### EML-004 — concurrency test single-flight не гарантирует синхронный старт

**Файл:** `scripts/rust-core-audit-emulator.py`  
**Статус:** REVIEWED; усиление теста требуется.

Используется ThreadPoolExecutor на 32 workers. Это проверяет конкурентный вызов, но не гарантирует, что все клиенты дошли до отправки в один узкий временной интервал. Нужен start barrier/event и контроль, что все клиенты готовы до одновременного выпуска запросов. Проверку ровно одной DoH-транзакции оставить обязательной.

### EML-005 — часть DNS assertions проверяет байтовую подстроку

**Файл:** `scripts/rust-core-audit-emulator.py`  
**Статус:** REVIEWED; усиление требуется.

В нескольких местах наличие A-записи определяется поиском байтов `c0 00 02 7b` в полном DNS response. Это не доказывает, что байты находятся в ожидаемом RR/RDATA. Следует использовать полноценный parser для Question/Answer/Authority/Additional, проверить RR type/class/RDLENGTH и извлечённый IP. TTL следует читать по структурно определённому offset, а не через позицию относительно конца пакета.

## 5. Что ещё предстоит

### 5.1 Самостоятельные тесты эмуляторов

- [ ] Unit tests bootstrap DNS emulator: валидные UDP/TCP запросы, malformed header/QNAME, non-ASCII labels, truncation, transaction ID, qtype, bounds.
- [ ] Unit tests HTTPS DoH emulator: TLS lifecycle, SNI/Host/path, методы, Content-Type, Content-Length, partial body, disconnect, timeout, concurrency.
- [ ] Unit tests audit harness helpers: DNS query encoder/parser, TCP framing, RR parser и TTL extraction.
- [ ] Проверка readiness/PID file и cleanup при раннем падении каждого процесса.
- [ ] Проверка повторного запуска и параллельных запусков harness без конфликтов портов, сертификатов, адресов и PID files.

### 5.2 Расширение fault injection

- [ ] Частичные DNS/TCP length prefix и payload с задержкой между фрагментами.
- [ ] Peer disconnect до и после length prefix, во время тела и перед ответом.
- [ ] UDP loss/delay/duplicate/reorder в контролируемой локальной среде.
- [ ] TLS: expired certificate, untrusted CA, wrong SAN/hostname, SNI mismatch, handshake timeout, abrupt close.
- [ ] HTTP: 4xx/5xx, redirect, неверные Content-Type/Content-Length, chunked/unsupported framing, oversized body, slow headers/body.
- [ ] DoH: неверный ID, вопрос, QDCOUNT, TC, RCODE, секции RR, EDNS options, compression loops/pointers и граничные размеры.
- [ ] IPv6 bootstrap/DoH, если поддерживается production contract.
- [ ] Длительная нагрузка, разные query keys, churn cache, worker saturation и shutdown под нагрузкой.

### 5.3 Интеграционные ограничения

- [ ] Реальный Plugin Manager lifecycle (install/start/stop/restart) с настоящим systemd unit и PID-owned sockets.
- [ ] Реальная доставка/повторная доставка LucX events.
- [ ] Проверка custom/local CA и реального сетевого поведения на целевом VPS.
- [ ] Проверка candidate ZIP на целевой платформе.

Эти пункты не считаются пройденными только потому, что CI smoke завершился успешно.

## 6. Текущая сводка

| Область | Статус |
|---|---|
| Runtime smoke на настоящем Rust daemon | PASS |
| DNS malformed corpus и TCP framing smoke | PASS в CI |
| TLS DoH и bootstrap fallback smoke | PASS в CI |
| Cache / negative TTL / stale / single-flight smoke | PASS в CI |
| Самостоятельная корректность Python DNS emulator | ISSUE / требуется regression suite |
| Самостоятельная корректность Python HTTPS emulator | REVIEW / ISSUE |
| Cleanup / сохранность исходного состояния хоста | ISSUE |
| Синхронизация concurrency harness | REVIEW / усилить |
| Структурный разбор DNS ответов в harness | REVIEW / усилить |
| Расширенная fault injection | TODO |
| Реальный Plugin Manager lifecycle | TODO / внешняя приёмка |

**Общий статус:** runtime smoke пройден на зафиксированном HEAD, но аудит эмуляторов как самостоятельных тестовых инструментов НЕ завершён. Ни один ISSUE выше не считается исправленным до коммита и повторного CI/regression run.

## 7. История записей

### 2026-12-14 — начальная запись

- Проверены исходники трёх Python скриптов и shell orchestrator на HEAD `48253d074274a6114f43064de0007069400adf67`.
- Сверены CI run `49357044705` и `49357044506`; Rust runtime black-box harness и release-layout smoke завершились успешно.
- Зафиксированы EML-001…EML-005 и оставшаяся матрица проверок.
- Изменения в Python/shell код пока не внесены; это baseline findings для следующего этапа.


## 8. Продолжение аудита — 2026-12-14

### EML-001 — cleanup host state: исправление внесено, подтверждение ожидается

В scripts/test-rust-core-runtime.sh добавлена сериализация через flock (lock берётся до создания TMP), backup исходного CA через cp -a, восстановление исходного файла с атрибутами либо удаление только созданного тестом CA. Loopback 1.1.1.1/32 удаляется только если текущий запуск сам успешно добавил адрес. Cleanup восстанавливает CA при частичном отказе установки/обновления. Коммиты: 611df70, 8de4f85, 27c00b3, 6caa719.

Осталось подтвердить полный runtime CI и отказные пути с предсуществующими ресурсами и ошибками промежуточных операций. До этого EML-001 не считается PASS.

### EML-002 — non-ASCII DNS QNAME: исправление и regression tests добавлены

Оба parser теперь перехватывают UnicodeDecodeError на уровне label и возвращают None. Добавлен scripts/test-rust-core-emulators.py: проверяется контролируемый отказ обоих parser, последующий валидный query, а также реальный bootstrap UDP worker — malformed datagram затем valid query с проверкой ответа и живучести worker. Тест встроен в scripts/test-rust-core-runtime.sh до системных изменений. Коммиты: da71fa4, e9a9ce5, 35a136f.

CI подтверждение для текущего HEAD ожидается; EML-002 пока IN_PROGRESS, не PASS.

### CI для текущего набора изменений

Последний проверенный HEAD до этой записи: 6caa7194f947e58da354c6e98df25bd71b78c850. Rust Core workflow для последовательных коммитов был запущен; итоговый статус нужно сверить по run, привязанному к актуальному HEAD. PR #52 остаётся Draft, base main не менялся.


### EML-003 — HTTP contract в HTTPS emulator: исправление и tests добавлены

DoH emulator теперь проверяет HTTP/1.1, ровно один Host, допустимые Host/path для GET и POST, запрет Transfer-Encoding, ровно один корректный Content-Length (POST), диапазон размера DNS body, единственный точный Content-Type application/dns-message и фактическую длину прочитанного тела. GET разрешён только для probe host на `/`; POST — только для valid DoH host на `/dns-query`. Ошибки malformed framing больше не приводят к ValueError/необработанному чтению тела.

В scripts/test-rust-core-emulators.py добавлены HTTP handler tests: валидный DoH POST, неверные Host/path, GET allow/deny, отсутствующий/дублированный Content-Length, chunked framing, неправильный Content-Type и нечисловой Content-Length. Tests запускаются runtime smoke до системных изменений. Дополнительно cleanup trap отключает повторное срабатывание EXIT/INT/TERM во время собственного exit. Коммиты: 2dba470, 8748263, 9c68a46, 91c72f1, 030211f.

Статус EML-003: IN_PROGRESS до завершения CI и подтверждения совместимости с реальными запросами Rust runtime smoke.


### EML-004 — single-flight concurrency harness: barrier добавлен

В scripts/rust-core-audit-emulator.py добавлен threading.Barrier на 33 участника: все 32 клиента создают сокеты и ожидают общий release перед отправкой. HTTPS emulator задерживает upstream response для coalesce.audit.test на 200 ms, чтобы burst успел попасть в single-flight registry. Проверка 32 ответов с сохранёнными DNS IDs и ровно одной DoH-транзакции в shell harness сохранена. Коммиты: be4a766, 38f169f. Статус: IN_PROGRESS до CI.

### EML-005 — структурный DNS response parser: добавлен в harness

В scripts/rust-core-audit-emulator.py добавлены read_dns_name (с bounds checks и проверкой compression pointers), parse_dns_message (Question/Answer/Authority/Additional, RR header и RDLENGTH), assert_a_answer и a_record_ttl. Проверки A RDATA больше не ищут байтовую подстроку в произвольном месте пакета; stale TTL и SOA negative TTL читаются из структурно найденных RR. Статус: IN_PROGRESS до CI и review граничных compression cases. Коммиты: 74c0f72, e08b96d.

Текущий набор EML-001…005 изменён в коде; ни один пункт не считается PASS до полного CI на одном актуальном HEAD. Отдельно остаются отказные host-state сценарии для EML-001 и расширенные parser edge tests для EML-005.


### Дополнительная проверка структурного DNS parser и cleanup

EML-005: assert_a_answer/a_record_ttl дополнительно связывают найденную A RR с именем из Question section; compression pointer не может ссылаться в DNS header, вперёд или за пределы пакета. Raw A-RDATA substring assertions отсутствуют. Коммит: 7ad7022.

EML-001: cleanup trap теперь снимает EXIT/INT/TERM handlers в начале выполнения, чтобы собственный exit не запускал cleanup повторно. Коммит: 030211f.

Ожидается единый CI прогон для актуального HEAD после стабилизации набора изменений. Пока все EML исправления остаются IN_PROGRESS до CI; EML-001 также требует отдельной проверки предсуществующих системных ресурсов/частичного отказа.


## 9. CI verification of EML-002…EML-005 — 2026-12-14

Актуальный HEAD: `1d9edc9efd1ca0acb7ecf6d2cce05ddbd4c64497`. Rust workflow run `49361431000` завершился success; все шаги зелёные: rustfmt, cargo check all targets, shell syntax, unit tests, Clippy, Linux x86_64 build, executable/UI verification, real daemon + Plugin Manager entrypoint smoke, canonical release-layout build, extracted-layout smoke и artifact upload. Общий CI run `49361431054` также success.

В Rust workflow log подтверждено выполнение `scripts/test-rust-core-emulators.py`: 8 tests за 0.507 s, OK. Прошли проверки non-ASCII DNS parser обоих emulator, живучести bootstrap UDP worker после malformed QNAME, DoH HTTP contract и положительного POST. В black-box audit log подтверждены 32-way same-key DNS coalescing и весь DNS malformed-input набор; runtime smoke завершился сообщением `Rust runtime smoke passed`, включая TLS verification и SIGTERM cancellation.

Статусы: EML-002 PASS (CI); EML-003 PASS (CI); EML-004 PASS (CI); EML-005 PASS (CI). Это PASS в пределах текущих regression/smoke сценариев, не утверждение о полном fuzz/performance аудите. EML-001 остаётся IN_PROGRESS: CI прошёл обычный setup/cleanup на чистом runner, но не проверяет отказные пути при pre-existing CA/loopback и частичном сбое установки/восстановления.


## 10. EML-001 host-state preservation and expanded HTTP regression coverage — 2026-12-14

Актуальный кодовый HEAD, прошедший Rust workflow: `d731a31f266923735db0764fc897c5b02bdd29ac`; Rust run `49364335998` — success. Общий CI run `49364335991` — success.

### EML-001 — cleanup проверяет восстановление, а CI проверяет оба исходных состояния

Runtime cleanup теперь устанавливает EXIT handler до снимка системного состояния; INT/TERM завершают процесс кодами 130/143, после чего выполняется единый cleanup. Loopback address получает уникальную метку `lo:ra-${BASHPID}`; удаление адреса адресуется именно по этой метке, поэтому обычный `1.1.1.1/32` без метки не удаляется. После удаления проверяется отсутствие метки. Ошибки удаления, восстановления CA, `update-ca-certificates`, проверки содержимого CA и удаления TMP переводят cleanup в failure, если исходный статус до этого был успешным.

Добавлен `scripts/test-rust-core-runtime-preservation.sh`, подключённый к Rust workflow вместо одиночного runtime smoke. Он выполняет два полных smoke pass: (1) на чистом runner и проверяет отсутствие созданного CA и alias `lo:ra-*`; (2) с заранее созданным валидным CA и заранее добавленным `1.1.1.1/32` под отдельной меткой — после smoke сравнивает CA byte-for-byte и проверяет сохранность loopback alias. Wrapper удаляет собственные fixtures и обновляет trust store при выходе. В job log есть явное сообщение `Rust runtime host-state preservation passed: clean-state cleanup and pre-existing CA/loopback restoration.` Статус EML-001: PASS (CI сценарии clean-state + pre-existing-state).

### EML-003 — дополнительные HTTP edge cases

Python regression suite расширен до 10 tests. Помимо предыдущих кейсов добавлены HTTP/1.0, дублирующийся Host, GET с Content-Length/Transfer-Encoding, POST с oversized body, короткое тело и 5000-значное поле Content-Length. Для гигантского decimal width emulator возвращает 413 до вызова int(), предотвращая ValueError из-за лимита преобразования больших чисел Python. Duplicate Host на GET теперь возвращает 400. Проверка 413 опирается на код, а не изменяемую reason phrase Python. Все 10 tests завершились OK на CI run `49364335998`.

### Итог EML-001…EML-005

- EML-001: PASS (CI clean-state cleanup + pre-existing CA/loopback preservation).
- EML-002: PASS (CI non-ASCII parser rejection + UDP worker survival).
- EML-003: PASS (CI 10 HTTP/DNS emulator regression tests including HTTP framing and large Content-Length).
- EML-004: PASS (CI barrier-synchronized 32-way same-key coalescing; one upstream transaction asserted).
- EML-005: PASS (CI structural DNS response parser used by black-box audit).

Rust workflow `49364335998` прошёл все шаги: rustfmt, cargo check, unit tests, Clippy, Linux x86_64 build, executable/UI verification, runtime + preservation smoke, canonical release-layout build, extracted-layout smoke и artifact upload. Загружены `doh-health-monitor-rust-release-layout-candidate` и `doh-health-monitor-rust-linux-amd64-experimental`. Общий Go CI `49364335991` также прошёл; Go runtime не изменялся.

Эти статусы закрывают именно EML-001…005 в рамках перечисленных regression/smoke сценариев. Расширенный длительный fault-injection, нестабильная сеть и реальный systemd lifecycle Plugin Manager остаются отдельными этапами аудита.


## 11. EML-006 — DoH HTTP response fault injection — 2026-12-14

Кодовый HEAD `10b375892d2bf9673b1eb2ecdf02f3d9ec7e6bcc` прошёл Rust push workflow `49365935189`, Rust PR workflow `49365949446` и общий Go CI `49365949581` — все success.

В `scripts/rust-core-doh-https-emulator.py` добавлены пять response fault modes: HTTP 404, HTTP 503, HTTP 200 с `Content-Type: text/plain`, HTTP 200 с укороченным телом при завышенном Content-Length и HTTP 200 с 65 536-byte body. `scripts/rust-core-audit-emulator.py` проверяет, что каждый из этих случаев превращается в DNS SERVFAIL с корректным transaction ID и нулём Answer RR. `scripts/test-rust-core-runtime.sh` проверяет точное количество upstream attempts: 404 — 1, 503 — 1, invalid Content-Type — 1, short body — 2, oversize body — 1.

Short-body scenario выявил ожидаемую retry semantics: `DohError::Transport` инициирует ровно одну повторную попытку в pooled DNS client; после второй неудачи запрос возвращает SERVFAIL. Shell assertion сначала ошибочно ожидал одну попытку, затем был уточнён до двух, не ослабляя ограничение. HTTP status/content-type/oversize errors не повторяются. Итоговый Rust runtime smoke прошёл, black-box audit завершился success, 10 Python regression tests — OK. EML-006: PASS (CI).

Оставшиеся отдельные fault-injection направления: DNS/TCP persistent pipelining и disconnects в середине frame; UDP loss/delay/duplication/reordering; TLS expired/untrusted certificate; HTTP delayed body/slow headers и connection reset на разных фазах; IPv6 path; длительная нагрузка, cache churn и worker saturation. Это ещё не покрыто текущим PASS.


## 12. EML-007 — DNS/TCP persistent framing and disconnect coverage — 2026-12-14

Rust workflow `49367047306` завершился success на кодовом HEAD `94e3321b7d7698b2f12f7ff4f7afaac3516de0c2`; общий CI `49367065671` также success. Black-box harness расширен: malformed TCP stream corpus теперь включает disconnect после неполного DNS message body; затем отдельное persistent TCP соединение получает два DNS length-prefixed запроса подряд и обязано вернуть оба ответа с правильными transaction IDs и структурно валидными A RR. Это подтверждает, что неполный frame не ломает listener и TCP handler продолжает обслуживать соединение после первого ответа. Итоговый Rust runtime smoke прошёл, release-layout archive и extracted-layout smoke прошли, оба артефакта загружены. EML-007: PASS (CI).

Следующие fault-injection этапы: UDP loss/delay/duplication/reordering; TLS untrusted/expired certificate; HTTP slow headers/body и connection reset на фазах handshake/request/response; IPv6; длительная нагрузка, cache churn и worker saturation. Они пока не считаются покрытыми.


## 13. EML-008 — bootstrap DNS UDP packet loss — 2026-12-14

Кодовый HEAD `e5c838fdae5646f08ff2f216d2a3c86dd3cff140` прошёл Rust push workflow `49368148860` и Rust PR workflow `49368162256` — оба success; общий Go CI `49368162294` также success. Оба Rust workflow прошли весь набор шагов, включая unit tests, Clippy, real daemon + preservation smoke, release-layout build, extracted-layout smoke и artifact upload. Загружены оба release candidate artifacts.

Bootstrap DNS emulator теперь намеренно теряет UDP A response для `loss.bootstrap-audit.invalid`, логирует `response=dropped` и не отправляет datagram. Runtime config включает шестого DoH-кандидата `loss`. Shell harness проверяет потерянный запрос в emulator log и точные counters `configured=6`, `resolution_failed=4`; остальные кандидаты должны продолжить resolution/probe, и рабочий `valid` endpoint выбирается. Полный runtime smoke прошёл. EML-008: PASS (CI).

EML-007 success summary теперь точно сообщает о двух последовательных DNS/TCP queries в одном persistent connection. Тест неполного frame и последующего успешного pipelining прошёл на тех же двух зелёных Rust workflows.

Оставшиеся отдельные fault-injection направления: delayed/duplicate/reordered UDP responses; TLS untrusted/expired certificates; HTTP slow headers/body и connection reset на handshake/request/response; IPv6; длительная нагрузка, cache churn и worker saturation. Они пока не покрыты текущими PASS.


## 14. EML-009 — delayed and out-of-order bootstrap UDP response — 2026-12-14

Кодовый HEAD `280190c714b7d5a24e1aaf4e3f204c555e68fc28` прошёл Rust push workflow `49370234777` и Rust PR workflow `49370217110` — оба success; общий Go CI `49370234967` также success. Все workflow завершились полностью, включая runtime + preservation smoke, canonical release-layout, extracted-layout smoke и artifact upload.

Bootstrap DNS emulator добавил кандидата `delay.bootstrap-audit.invalid`: UDP A response с TC=1 отправляется отдельным потоком с задержкой 500 ms, в то время как UDP worker продолжает отвечать другим параллельным запросам. Shell harness проверяет scheduled/delayed события, последующий TCP fallback и порядок логов: быстрый UDP response от `valid` обязан предшествовать delayed response. Проверены точные bootstrap counters `configured=7`, `resolved=3`, `resolution_failed=4`, `endpoint_probe_successes=1`, `endpoint_probe_failures=2`; выбранным остаётся `valid`. Полный runtime smoke прошёл. EML-009: PASS (CI).

Итого EML-001…009 закрыты в рамках перечисленных регрессионных и fault-injection сценариев. Остались: duplicate UDP response delivery; TLS untrusted/expired certificates; HTTP slow headers/body и connection reset на handshake/request/response; IPv6; длительная нагрузка, cache churn и worker saturation. Они пока не покрыты текущими PASS.


## 15. EML-010 — duplicate bootstrap UDP response — 2026-12-14

Кодовый HEAD `8118cafe98008a48d6f1d66e9ecb45139777dac8` прошёл Rust push workflow `49371906171`, Rust PR workflow `49371890679` и общий Go CI `49371906230` — все success. Rust workflow полностью завершил unit tests, Clippy, Linux build, runtime + host-state preservation smoke, canonical release-layout build, extracted-layout smoke и artifact upload. Загружены оба release candidate artifacts.

Bootstrap DNS emulator добавил `duplicate.bootstrap-audit.invalid`: для одного UDP A query отправляются два идентичных TC=1 datagram с интервалом 20 ms. Harness проверяет порядок первого ответа и duplicate response в emulator log, затем TCP fallback и успешное разрешение кандидата. Точные counters: `configured=8`, `resolved=4`, `resolution_failed=4`, `endpoint_probe_successes=1`, `endpoint_probe_failures=3`; выбранным остаётся `valid`. Полный runtime smoke прошёл. EML-010: PASS (CI).

Итого EML-001…010 закрыты в рамках перечисленных регрессионных и fault-injection сценариев. Остаются: TLS untrusted/expired certificates; HTTP slow headers/body и connection reset на handshake/request/response; IPv6; длительная нагрузка, cache churn и worker saturation. Эти направления пока не покрыты текущими PASS.


## 16. EML-011 — untrusted TLS certificate rejection — 2026-12-14

HEAD `009d370c24f716749117f7bf0c5c183f6fd3f2c1` прошёл Rust workflow `49373063083` и общий Go CI `49373063263` (оба success). Rust job завершил unit tests, Clippy, Linux build, real daemon + Plugin Manager entrypoint smoke, canonical release-layout assembly, extracted-layout smoke и artifact upload.

В runtime harness добавлен `untrusted.bootstrap-audit.invalid` на отдельном HTTPS emulator (порт 444) с самоподписанным leaf-сертификатом, не подписанным доверенным audit CA. Проверки требуют: DNS/TCP bootstrap завершается; HTTPS emulator готов; в его access log отсутствуют GET/POST для этого host (TLS handshake не должен доходить до HTTP); bootstrap counters равны `configured=9`, `resolved=5`, `resolution_failed=4`, `endpoint_probe_successes=1`, `endpoint_probe_failures=4`; выбранный endpoint остаётся `valid`. Полный runtime smoke прошёл в Rust CI. EML-011: PASS (CI).

Примечание: временные логи эмуляторов сохраняются в `$TMP` и не публикуются как CI artifacts; факт прохождения внутренних assertions подтверждён exit status runtime smoke, но независимого артефакта с этими временными логами нет.


## 17. EML-011 follow-up — HTTPS emulator cleanup — 2026-12-14

При post-CI review обнаружено неверное вложение `fi` в `cleanup()` для trusted/untrusted HTTPS emulator: ожидание trusted launcher охватывало cleanup следующего процесса. Штатный запуск не выявил утечку, но структура была хрупкой. Исправлено отдельным commit `fc885d0bea8574bd5c80c5fc14146b937edfc083`: оба процесса теперь останавливаются и ожидаются независимыми блоками. Bash syntax check и полный Rust workflow на последующем HEAD прошли. EML-011 cleanup follow-up: PASS (CI).

## 18. EML-012 — expired but trusted TLS certificate rejection — 2026-12-14

HEAD `92ab513bb3df8a40ca0ac3499ac75671e4b8de57` прошёл Rust push workflow `49374861617`, Rust PR workflow `49374877906` и общий Go CI `49374877926` — все success. Rust job прошёл 338 unit tests, formatting, all targets, Clippy, Linux build, real daemon + Plugin Manager runtime smoke, canonical release-layout assembly, extracted-layout smoke и artifact upload. Загружены оба release artifacts: experimental Linux amd64 ZIP и canonical release-layout candidate.

Добавлен upstream `expired.bootstrap-audit.invalid` с HTTPS emulator на порту 445. Leaf certificate подписан тем же audit CA, который установлен как доверенный; `openssl ca` задаёт срок действия 2020-01-01—2020-01-02. Предварительный `openssl verify -CAfile audit-ca.crt` обязан завершиться ошибкой `certificate has expired` (а не unknown issuer). Runtime assertions требуют успешного DNS/TCP bootstrap, готового TLS emulator, отсутствия GET/POST для expired host, ожидаемых counters `configured=10`, `resolved=6`, `resolution_failed=4`, `endpoint_probe_successes=1`, `endpoint_probe_failures=5`, а также сохранения `valid` как выбранного upstream. Полный runtime smoke прошёл; EML-012: PASS (CI).

После EML-012 остаются не покрытыми текущими PASS: HTTP slow headers/body и connection reset на handshake/request/response; IPv6; длительная нагрузка, cache churn и worker saturation. Полноценный Plugin Manager lifecycle под реальным systemd и проверка на реальной сети/VPS также остаются отдельными задачами.


## 19. EML-013 — slow DoH response headers and body — 2026-12-14

HEAD `93e84c01fdc58f358b0e6db2f414caaf75b2295d` прошёл Rust push workflow `49376154499`, Rust PR workflow `49376167633` и общий Go CI `49376167660` — все success. Rust job прошёл 338 unit tests, formatting, all targets, Clippy, Linux build, real daemon + Plugin Manager runtime smoke, canonical release-layout assembly, extracted-layout smoke и artifact upload. Загружены оба release artifacts.

DoH emulator добавил два управляемых upstream response faults: `slow-headers.audit.test` отправляет status line и неполный header block, затем задерживает завершение заголовков; `slow-body.audit.test` отправляет корректные HTTP headers и только половину DNS body, затем задерживает остаток. В runtime config установлены `doh_timeout_seconds=3` и `dns_query_timeout_seconds=4`, а black-box client ждёт до 6 секунд. Для обоих qname проверяется DNS SERVFAIL; shell assertions дополнительно подтверждают, что каждый сценарий действительно дошёл до соответствующего slow-start участка emulator. CI log: `Rust black-box audit emulator passed ... two slow DoH response-header/body timeout cases`; runtime smoke passed. EML-013: PASS (CI).

Следующий незакрытый класс: TCP connection reset на TLS handshake, HTTP request и HTTP response. IPv6, длительная нагрузка, cache churn и worker saturation также остаются TODO; полноценный Plugin Manager lifecycle под реальным systemd и проверка на реальной сети/VPS — отдельные задачи.


## 20. EML-014 — TCP resets during TLS/HTTP exchanges — 2026-12-14

HEAD `ca903dcaf2cb1f98e4f54f4ebf71069e3d88e9cc` прошёл Rust push workflow `49377647269`, Rust PR workflow `49377653339` и общий Go CI `49377653944` — все success. Rust job прошёл 338 unit tests, formatting, all targets, Clippy, Linux build, real daemon + Plugin Manager runtime smoke, canonical release-layout assembly, extracted-layout smoke и artifact upload. Загружены оба release artifacts.

DoH HTTPS emulator переведён с TLS-wrapped listening socket на raw TCP listener с TLS wrapping принятых соединений, чтобы детерминированно инжектировать RST до TLS handshake. Добавлены три fault cases: `request-reset.audit.test` — reset после полного приёма HTTP request до status line; `response-reset.audit.test` — reset после отправки части DNS body при большем Content-Length; `tls-handshake-reset.audit.test` — bounded reset новых TLS handshakes, активируемый успешным `arm-handshake-reset.audit.test` и завершающийся до последующих smoke сценариев. Для всех reset queries проверяется DNS SERVFAIL без answer records; shell дополнительно проверяет emulator markers и фактический `TLS_HANDSHAKE_RESET` log. CI log: `Rust black-box audit emulator passed ... TLS-handshake/request/response TCP reset cases`; runtime smoke passed. EML-014: PASS (CI).

Остаются не покрытыми текущими PASS: IPv6; длительная нагрузка, cache churn и worker saturation. Полноценный Plugin Manager lifecycle под реальным systemd и проверка на реальной сети/VPS также остаются отдельными задачами.


## 21. EML-015 — IPv6 coverage review started — 2026-12-14

Проверка начата на текущем HEAD ветки `experiment/rust-core` (исходники: `scripts/rust-core-bootstrap-dns-emulator.py`, `scripts/test-rust-core-runtime.sh`, `scripts/test-rust-core-emulators.py`). На этом этапе IPv6 ещё НЕ PASS.

Обнаружен существенный пробел в прежней тестовой заготовке: bootstrap emulator содержит fixture `ipv6.bootstrap-audit.invalid` и формирует AAAA RDATA `2606:4700:4700::1111`, но его UDP/TCP sockets создаются только через `socket.AF_INET` и bind выполняется на `127.0.0.1:53`. Runtime config также задаёт bootstrap resolver `127.0.0.1`; в upstream list нет IPv6-specific DoH endpoint, а shell harness не отправляет IPv6 client traffic. Следовательно, наличие AAAA fixture не доказывает IPv6 transport, IPv6 listener, IPv6 bootstrap resolver или IPv6 DoH connectivity. Предыдущий план EML-015 уточнён: сначала требуется отдельный dual-stack/IPv6 transport harness, а затем проверки Rust daemon.

План EML-015:
1. Проверить фактическую IPv6 поддержку Rust DNS listener и bootstrap resolver по Rust source/config, не выводя её из AAAA fixture.
2. Добавить независимые IPv6 UDP/TCP bootstrap listeners на `::1` и явно проверять получение DNS запросов по IPv6; сохранить IPv4 fixtures без изменения их поведения.
3. Проверить IPv6 DNS client path к daemon (UDP и TCP), если он заявлен конфигурацией/реализацией; отдельно проверить IPv6 DoH upstream через `::1` с корректным SAN/IP SAN и bootstrap semantics.
4. Отдельно проверить отсутствие IPv6 route/connection и документировать ожидаемый fallback на IPv4 только если такой fallback предусмотрен кодом.
5. Проверить тестовый runner на окружениях без IPv6 loopback: явный skip допустим только с диагностикой и не может считаться PASS IPv6.

До добавления и выполнения этих тестов EML-015 остаётся TODO; текущий статус — REVIEWED (coverage gap confirmed). Не менять Rust runtime behavior без отдельного подтверждения дефекта в Rust source.

### EML-015 source review follow-up

Дополнительно просмотрены `rust-core/src/bootstrap_resolver.rs`, `dns_server.rs`, `doh_client.rs`, `config.rs` и `main.rs` на том же исходном HEAD до записи журнала. Bootstrap resolver выбирает IPv4/IPv6 wildcard bind для UDP по семейству `SocketAddr`, TCP fallback подключается к тому же literal resolver address; DNS daemon создаёт UDP/TCP sockets из конфигурационных `SocketAddr`, а `doh_client.rs` использует `IpAddr` для pinned bootstrap peer. Это подтверждает наличие IPv6-capable code paths, но текущие unit tests, найденные в resolver/server, в основном привязаны к `127.0.0.1`; полноценного end-to-end IPv6 integration smoke не обнаружено.

Важное ограничение плана: `ipv6_enabled` имеет default `false`; перед тестом надо проверить его точную семантику в local-host AAAA synthesis, не трактовать его как глобальный переключатель bind IPv6 listeners. DNS listener bind адрес задаётся отдельно через `dns_listen_udp` и `dns_listen_tcp`. Для EML-015 нужно явно настроить `[::1]:port` и `bootstrap_resolvers=["::1"]`, затем проверять IPv6 transport независимо от local-host IPv6 feature.

Текущая запись добавлена коммитом `80ac623fc2143ebff3587e83d6597b7de6b11dca`. Это документация coverage gap, не кодовое исправление и не PASS. Следующий технический шаг — добавить IPv6 bootstrap emulator sockets и отдельный runtime smoke путь с IPv6-only bootstrap resolver, сохранив текущий IPv4 smoke.


### EML-015 runtime failure diagnosis and emulator fix — 2026-12-15

На HEAD `69eefdae124fe3c6721ed26e2b6fcdc137f8a668` оба Rust runtime workflow завершились failure на шаге real daemon smoke; общий CI прошёл. Из job logs подтверждено, что bootstrap DNS обслуживает IPv4/IPv6 запросы, включая UDP TC и TCP fallback. Endpoint probes завершались с `InvalidDnsResponse` для `valid`; пять отрицательных TLS fixtures завершались `Transport` до HTTP request, как и ожидается для недоверенных/неверных сертификатов.

Причина `InvalidDnsResponse` локализована в `scripts/rust-core-doh-https-emulator.py`: A и AAAA answer owner name использовал литерал `b"\\\\xC0\\\\x0C"` (ASCII-последовательность вместо DNS compression pointer bytes `C0 0C`). Исправлено на корректный двухбайтовый pointer `b"\\xC0\\x0C"`. В `scripts/test-rust-core-emulators.py` добавлены точные проверки pointer bytes для A и AAAA ответов, а также A RDATA. Изменения: emulator commit `6abb15e2590969615b38e0917f71513225dce1b2`, regression tests commit `0b3666d0b681caaf213a9b09f8d19bb06c170941`.

На момент записи исправление отправлено в `experiment/rust-core`, но новый Rust runtime workflow ещё не появился/не завершился. Поэтому это root-cause fix submitted, не подтверждённый PASS. EML-015 остаётся IN PROGRESS до успешного CI и полного IPv6 runtime smoke.


### EML-015 follow-up: explicit-port Host handling — 2026-12-15

На HEAD `0097dad8d51fc36920b689b827e11797c84c4e21` исправление DNS compression pointer подтверждено 13/13 Python emulator tests, Rust formatting/all-targets/unit tests/Clippy/build, а также основным black-box runtime smoke. Отдельный IPv6-only runtime smoke всё ещё завершался отказом: bootstrap AAAA разрешал DoH endpoint в `2606:4700:4700::1111`, но endpoint probe возвращал `HttpStatus(404)`; затем upstream не выбирался, и AAAA health check не запускался.

Причина второго отказа — HTTP DoH emulator проверял POST `Host` буквально на равенство hostname, хотя endpoint использует нестандартный порт `:446`, и корректный HTTP authority header содержит `ipv6.bootstrap-audit.invalid:446`. GET handler уже отделял порт, POST handler — нет. Исправлено: POST handler нормализует hostname из Host authority перед сравнением, сохраняя точное hostname/path/content-type и framing validation. Добавлен регрессионный тест POST с явным `:446`. Коммиты: `5f8dcd061d6c39b2d40309a9d07c263098dd686e` (fix), `83be10f2a7c0a0ef4069362657348264aa2465a0` (test).

На момент записи новый Rust push workflow на HEAD `83be10f2a7c0a0ef4069362657348264aa2465a0` queued; runtime PASS ещё не подтверждён. EML-015 остаётся IN PROGRESS.


### EML-015 CI failure diagnosis and AAAA fixture correction — 2026-12-15

На HEAD `902fe00d77953b4ae304fab9fe39a947179d6afb` оба Rust workflow завершились failure на шаге `Smoke-test the real daemon and Plugin Manager entrypoint`; общий CI завершился success. Rust formatting, all-targets, unit tests, Clippy, Linux build и embedded UI verification прошли. Основной black-box emulator прогнал 14 Python tests и общий runtime stress успешно; отказ произошёл только в отдельном IPv6-only сценарии.

Точная причина по daemon log: `HEALTH upstream=ipv6 ... DNS returned no globally routable address for pinned HTTPS verification`. В `scripts/rust-core-doh-https-emulator.py` AAAA health fixture намеренно возвращал `2001:db8::123` — documentation-only префикс, который Rust ActiveDoH корректно отфильтровывает как непубличный. Из-за этого endpoint probe не мог выбрать IP для pinned HTTPS health request, несмотря на то что IPv6 bootstrap transport и HTTPS endpoint настроены.

Исправлена именно тестовая fixture, не production Rust filtering: AAAA answer теперь возвращает `2606:4700:4700::1111`, тот же адрес, который runtime harness назначает локальному IPv6 loopback alias и на который привязывает HTTPS emulator. Регрессионный тест проверяет точный AAAA RDATA. Это позволяет проверять глобальный-address eligibility и pinned IPv6 HTTPS путь без обращения к внешней сети. Не ослаблялись проверки глобальной маршрутизируемости.

Статус на момент записи: fixture correction подготовлена на ветке `experiment/rust-core`; Python emulator tests и новый CI ещё должны подтвердить её. EML-015 остаётся IN PROGRESS, не PASS.


### EML-015 second IPv6 runtime failure — non-default HTTPS port rejected — 2026-12-15

Повторный CI на HEAD `3cbbb2889090622f0a8bfc408c46164855c1efa7` подтвердил, что новая глобальная AAAA fixture работает: bootstrap refresh resolved=1, endpoint_probe_successes=1, а основной emulator stress и все 14 Python tests прошли. Но отдельный IPv6 health target не был выбран. Точная ошибка в daemon log: `HTTPS probe 2606:4700:4700::1111: InvalidEndpoint`.

Root cause: `rust-core/src/doh_client.rs` во всех pinned HTTPS GET/POST variants жёстко требовал `endpoint.port == 443`. IPv6 runtime DoH URL использует корректный явный порт `446`; endpoint probe уже проходил, но обязательный HTTPS health GET отвергался до сети. Это несогласованность transport API и endpoint URL, не проблема IPv6 routing/TLS.

Исправление: pinned HTTPS transport теперь валидирует ожидаемый hostname отдельно, сохраняя разрешённый порт из разобранного URL. Парсер по-прежнему отвергает port 0 и некорректные authorities; IP pinning, TLS hostname/SNI, redirect policy и peer verification остаются без ослабления. Добавлен unit regression test: custom port 8443 допустим при точном hostname, чужой hostname отвергается. Реальный IPv6 runtime smoke на порту 446 остаётся обязательной интеграционной проверкой.

Статус: исправление подготовлено на `experiment/rust-core`; EML-015 остаётся IN PROGRESS до успешного CI runtime smoke.

### EML-015 final verification — IPv6 runtime coverage PASS — 2026-12-15

Проверка завершена на HEAD `6e2eb0cf6a6d4777f01750c1b964cc1ab90a240f`. Оба Rust workflow и общий CI на этом exact HEAD завершились `success`:

- Rust push: [49397308696](https://github.com/agentnht/doh-health-monitor/actions/runs/49397308696)
- Rust PR: [49397318276](https://github.com/agentnht/doh-health-monitor/actions/runs/49397318276)
- General CI: [49397318275](https://github.com/agentnht/doh-health-monitor/actions/runs/49397318275)

В обоих Rust job успешно прошли committed rustfmt, all-targets, runtime script syntax, unit tests, Clippy, Linux x86_64 executable build, embedded UI verification, real daemon + Plugin Manager entrypoint smoke, canonical release-layout ZIP assembly, sidecar ZIP assembly, extracted release-layout smoke и artifact upload.

Лог runtime smoke явно подтверждает: `Rust runtime smoke passed: DNS/HTTP stress, DoH validation, bootstrap fallback, TLS verification, IPv6 AAAA bootstrap and pinned HTTPS, and prompt SIGTERM cancellation of an in-flight DoH request.` Это сообщение получено в обоих Rust job, включая повторный запуск runtime smoke на распакованном release-layout ZIP. Дополнительно в том же runtime выполнены 14/14 Python emulator tests; присутствуют отдельные подтверждения IPv6 bootstrap UDP truncation и TCP fallback, а также корректного AAAA ответа.

Тем самым подтверждены все критерии EML-015:
- IPv6 bootstrap DNS transport и AAAA bootstrap;
- IPv6 UDP truncation с TCP fallback;
- IPv6 DNS listener/client path в runtime сценарии;
- IPv6 pinned HTTPS DoH endpoint и health path;
- endpoint использует explicit non-default port 446 с сохранённой проверкой hostname/TLS;
- runtime smoke проходит как из обычного build output, так и из распакованного release-layout ZIP.

В CI опубликованы release artifacts; PR #52 остаётся open Draft, merge не выполнялся. EML-015: **PASS (CI)**. Это закрывает именно IPv6 coverage stage; общий аудит Python-эмуляторов остаётся IN PROGRESS из-за независимых EML findings и TODO, перечисленных выше.

## 22. EML-016 — sustained DNS load, cache churn and worker saturation — 2026-12-15

Проверка выполнена на HEAD `12d15a420e6c21f6aa578afa973181674c789b77`. Изменены только тестовые harness/emulator/configuration files:
- `scripts/rust-core-audit-emulator.py` — расширен black-box workload;
- `scripts/test-rust-core-runtime.sh` — runtime stress profile с `dns_max_concurrent=32`, FIFO cache limit 64 entries и 65536 bytes;
- `scripts/rust-core-doh-https-emulator.py` — управляемая задержка и фактический peak-concurrency instrumentation для saturation fixture.

Проверки на настоящем Rust daemon:
1. **FIFO cache churn:** 96 уникальных cache keys при лимите 64 записи. После заполнения cache первый key запрошен повторно и был forwarded upstream второй раз (доказательство eviction); последний key повторно обслужен из cache без дополнительного DoH POST.
2. **Worker/request-gate saturation:** 48 синхронно стартующих DNS/TCP clients с уникальными QNAME. Проверены успешные ответы и явные SERVFAIL для избыточной конкурентности. HTTPS emulator фиксирует peak active DoH requests; фактическая конкурентность не превышает настроенный gate 32.
3. **Sustained mixed load:** восемь клиентов в течение шести секунд чередуют hot cache keys и новые churn keys. Все ответы проверяются структурно как успешные DNS A responses; /healthz проверяется в течение нагрузки с latency <1.5 s. После burst подтверждены новый DNS success и responsive health endpoint.

Оба Rust workflow выполнили один и тот же black-box suite на обычном build output и повторно при проверке extracted release-layout plugin. В логах каждого workflow явно присутствует:
`Rust black-box audit emulator passed: ... 96-key FIFO cache churn with eviction verification, 32-way same-key DNS coalescing, 48-client DNS gate saturation with bounded upstream concurrency, six seconds of 8-client sustained load and post-load recovery.`

Подтверждённые CI runs на exact HEAD:
- Rust push: [49400474381](https://github.com/agentnht/doh-health-monitor/actions/runs/49400474381) — success;
- Rust PR: [49400464451](https://github.com/agentnht/doh-health-monitor/actions/runs/49400464451) — success;
- General CI: [49400473965](https://github.com/agentnht/doh-health-monitor/actions/runs/49400473965) — success.

В обоих Rust runs прошли formatting, all-targets, Python harness syntax, unit tests, Clippy, Linux x86_64 build, embedded UI, real daemon/Plugin Manager entrypoint smoke, canonical archive, sidecar ZIP, extracted release-layout smoke и artifact upload. Общий CI прошёл Go tests/coverage, race detector, DNS fuzz, resilience benchmark, staticcheck, govulncheck и test package build. Оба Rust run опубликовали release-layout candidate и experimental Linux amd64 artifacts.

EML-016: **PASS (CI)**. Изменений production Rust runtime behavior не потребовалось; этап добавил воспроизводимое stress coverage. Общий аудит Python-эмуляторов остаётся IN PROGRESS: расширенная fault injection (включая UDP loss/delay/duplicate/reorder beyond current bootstrap fixtures), длительные soak/cache churn beyond bounded CI run, реальный systemd Plugin Manager lifecycle и проверка на целевом VPS/реальной сети остаются отдельными задачами.


## 23. EML-017 — client-facing UDP loss, delay, duplication and reordering — 2026-12-15

Проверка выполнена на HEAD \`f752a5cbc6dd7d721a50f1e7fc9fd3d0e2cfd8bd\`. Production Rust runtime code не менялся. В \`scripts/rust-core-audit-emulator.py\` добавлен локальный UDP fault-injection proxy между тестовыми DNS clients и настоящим Rust daemon. Каждый проксируемый запрос отправляется daemon с отдельного upstream UDP socket; proxy сохраняет исходного client destination и transaction ID для ответа.

Fault scenarios:
1. **Client-to-daemon request loss:** первый запрос \`fault-drop-request.audit.test\` намеренно отброшен. Клиент повторяет тот же DNS transaction; второй запрос получает успешный ответ. Проверено ровно два полученных proxy datagrams.
2. **Daemon-to-client response loss:** первый ответ daemon намеренно отброшен proxy после получения от upstream socket. Повторный запрос с тем же transaction ID успешно обслуживается daemon; проверено ровно два полученных proxy datagrams.
3. **Bounded response delay:** ответ для \`fault-delay.audit.test\` задерживается на 180 ms; клиент получает валидный NOERROR A response, измеренная задержка должна быть не менее 150 ms и менее 1.5 s.
4. **Response duplication:** proxy отправляет клиенту два одинаковых DNS datagrams. Первый ответ проверяется; затем отдельный запрос с новым transaction ID успешно проходит, то есть дубликат не повреждает последующую транзакцию.
5. **Response reordering:** два параллельных уникальных QNAME обслуживаются одновременно, а proxy отправляет полученные ответы в обратном порядке. Каждый client проверяет свой transaction ID и валидный A response; число upstream запросов для каждого QNAME остаётся равным одному.

После fault scenarios дополнительно проверены обычный DNS A query и \`/healthz\` (<1.5 s). Fault injection реализована только в Python test harness; конфигурация production Rust daemon и его transport semantics не ослаблялись.

Оба Rust workflow выполнили black-box harness на обычном Linux build output и повторно на extracted release-layout plugin; все четыре runtime smoke исполнения (push/PR × обычный/extracted layout) завершились success. В обоих Rust workflow прошли committed formatting, all-targets, Python/runtime script syntax, unit tests, Clippy, Linux x86_64 build, embedded UI verification, real daemon + Plugin Manager smoke, canonical release-layout archive, sidecar ZIP, extracted release-layout smoke и artifact upload. General CI также завершился success.

Подтверждённые CI runs на exact HEAD:
- Rust push: [49455287877](https://github.com/agentnht/doh-health-monitor/actions/runs/49455287877) — success.
- Rust PR: [49455296160](https://github.com/agentnht/doh-health-monitor/actions/runs/49455296160) — success.
- General CI: [49455296192](https://github.com/agentnht/doh-health-monitor/actions/runs/49455296192) — success.

Artifacts:
- PR release-layout candidate: [16839998888](https://github.com/agentnht/doh-health-monitor/actions/runs/49455296160/artifacts/16839998888).
- PR experimental Linux amd64: [16839799572](https://github.com/agentnht/doh-health-monitor/actions/runs/49455296160/artifacts/16839799572).
- Push release-layout candidate: [16840047983](https://github.com/agentnht/doh-health-monitor/actions/runs/49455287877/artifacts/16840047983).
- Push experimental Linux amd64: [16840302364](https://github.com/agentnht/doh-health-monitor/actions/runs/49455287877/artifacts/16840302364).

EML-017: **PASS (CI)**. PR #52 остаётся open Draft; merge не выполнялся, \`main\` не изменялась. Общий аудит остаётся IN PROGRESS: расширенный длительный soak, systemd Plugin Manager lifecycle в реальном окружении и проверка на целевом VPS/реальной сети остаются отдельными этапами.


## 24. EML-018 — extended client-facing DNS/UDP soak — 2026-12-15

Проверка выполнена на HEAD \`ac873d481ef0e4270dbbda5421af96eba2442ccc\`. Production Rust runtime code и runtime configuration не менялись. В \`scripts/rust-core-audit-emulator.py\` добавлен 30-секундный black-box soak на реальном daemon после предыдущих cache churn, gate saturation и UDP fault-injection сценариев.

Workload:
- 8 параллельных UDP clients в течение 30 секунд;
- каждый клиент чередует один повторяющийся hot QNAME и уникальные churn QNAME (hot:churn = 9:1);
- между запросами каждого клиента — 50 ms pacing, чтобы проверять устойчивость и cache churn без намеренного повторного насыщения 32-slot request gate;
- каждый полученный ответ проверяется на точный DNS transaction ID, успешный QR/NOERROR, точное QNAME/QTYPE/QCLASS и валидный A RR;
- минимальный объём — 400 успешных ответов на клиента и 3200 суммарно;
- во время soak каждые 250 ms проверяется \`/healthz\`, latency должна быть <1.5 s;
- после завершения soak выполняются отдельные fresh DNS A query и health check для проверки восстановления.

На exact HEAD все Rust jobs прошли обычный runtime smoke, затем повторили его из extracted release-layout plugin. Следовательно, 30-second soak прошёл в обоих layout для push и PR (четыре runtime исполнения). General CI также завершился success.

Подтверждённые CI runs на exact HEAD:
- Rust push: [49456882272](https://github.com/agentnht/doh-health-monitor/actions/runs/49456882272) — success.
- Rust PR: [49456887538](https://github.com/agentnht/doh-health-monitor/actions/runs/49456887538) — success.
- General CI: [49456887570](https://github.com/agentnht/doh-health-monitor/actions/runs/49456887570) — success.

Artifacts:
- Push release-layout candidate: [16841975818](https://github.com/agentnht/doh-health-monitor/actions/runs/49456882272/artifacts/16841975818).
- Push experimental Linux amd64: [16842045553](https://github.com/agentnht/doh-health-monitor/actions/runs/49456882272/artifacts/16842045553).
- PR release-layout candidate: [16842045561](https://github.com/agentnht/doh-health-monitor/actions/runs/49456887538/artifacts/16842045561).
- PR experimental Linux amd64: [16840269776](https://github.com/agentnht/doh-health-monitor/actions/runs/49456887538/artifacts/16840269776).

EML-018: **PASS (CI)**. PR #52 остаётся open Draft; merge не выполнялся, \`main\` не изменялась. Общий аудит остаётся IN PROGRESS: systemd Plugin Manager lifecycle в реальном systemd окружении и проверка на целевом VPS/реальной сети остаются отдельными этапами.


## 25. EML-019 — systemd Plugin Manager lifecycle and rollback contract — 2026-12-15

Проверка выполнена на HEAD \`0f357d2125e2ae0b6dda5a6ebc50587f7de47b2d\`. В \`scripts/plugin-management.sh\` исправлены два отказных пути:
- Если \`systemctl daemon-reload\` или \`systemctl enable\` не проходит при установке panel API-autostart unit, новый unit удаляется, выполняется best-effort повторный \`daemon-reload\`, а операция возвращает ошибку вместо оставления частично установленного unit.
- При отключении unit \`disable --now\` больше не игнорируется безусловно. Если команда завершилась ошибкой и unit всё ещё active, операция прерывается, файл unit сохраняется. Перед удалением unit дополнительно проверяется, что служба уже не active.

Для безопасного lifecycle harness пути \`SYSTEMD_UNIT_DIR\` и \`SYSTEMD_HEALTHCHECK_PATH\` теперь допускают env override через \`DHM_SYSTEMD_UNIT_DIR\` и \`DHM_SYSTEMD_HEALTHCHECK_PATH\`; production defaults остаются \`/etc/systemd/system\` и \`/usr/local/libexec/doh-health-monitor-healthcheck\`.

В \`scripts/test-plugin-management.sh\` добавлен изолированный временный systemd unit directory, mock \`systemctl\` state machine и stub Panel API. Проверены:
1. Установка panel API-autostart unit, его enable и правильный \`After=network-online.target x-ui.service\` / \`ExecStart\`.
2. Остановка и удаление legacy standalone service, healthcheck service и timer.
3. Отказ \`systemctl enable\`: новый unit удаляется, enabled state не подменяется ложным успехом.
4. Отказ \`disable --now\` при active unit: операция завершается ошибкой, unit file остаётся на месте.
5. Успешный \`disable --now\`: unit переходит в inactive/disabled, файл удаляется, выполняется \`daemon-reload\`.

Подтверждённый test output:
- \`[PASS] systemd autostart installation enables the unit and removes legacy standalone units\`
- \`[PASS] systemd enable failure rolls back the newly installed unit\`
- \`[PASS] systemd disable failure preserves active unit; successful disable stops and removes it\`
- \`All plugin management shell tests passed.\`

Важно: это детерминированная проверка systemd lifecycle contract через mock \`systemctl\`, а не запуск службы под настоящим systemd PID 1. Реальный systemd boot/start/stop и взаимодействие с фактической панелью на целевом VPS остаются отдельным EML-этапом; этот PASS не подменяет такую проверку.

Подтверждённые CI runs на exact HEAD:
- Rust push: [49459517271](https://github.com/agentnht/doh-health-monitor/actions/runs/49459517271) — success.
- Rust PR: [49459507545](https://github.com/agentnht/doh-health-monitor/actions/runs/49459507545) — success.
- General CI: [49459517283](https://github.com/agentnht/doh-health-monitor/actions/runs/49459517283) — success.

Artifacts:
- Push release-layout candidate: [16841797946](https://github.com/agentnht/doh-health-monitor/actions/runs/49459517271/artifacts/16841797946).
- Push experimental Linux amd64: [16842333363](https://github.com/agentnht/doh-health-monitor/actions/runs/49459517271/artifacts/16842333363).
- PR release-layout candidate: [16840994627](https://github.com/agentnht/doh-health-monitor/actions/runs/49459507545/artifacts/16840994627).
- PR experimental Linux amd64: [16840889665](https://github.com/agentnht/doh-health-monitor/actions/runs/49459507545/artifacts/16840889665).

EML-019: **PASS (CI, mocked lifecycle contract)**. PR #52 остаётся open Draft; merge не выполнялся, \`main\` не изменялась. Общий аудит остаётся IN PROGRESS до реального systemd/VPS/network validation.

## 26. EML-020 — review findings: HTTP batching, EDNS Padding and privileged test paths — 2026-12-15

Внесены исправления по результатам дополнительного code review:

- `rust-core/src/http_server.rs`: `write_response` формирует HTTP status line, headers и body в одном `Vec<u8>` и выполняет один `TcpStream::write_all`. Это устраняет десятки мелких write-вызовов на уровне приложения, но не обещает один TCP segment/один client recv.
- `rust-core/src/dns_cache.rs`: `validate_rdata` больше не отвергает EDNS option code 12 из-за ненулевых octets. Структурная проверка option framing сохранена. Регрессионный тест `dns_section_validator_accepts_arbitrary_edns_padding_octets` покрывает пустой, нулевой, ненулевой и `0xff` padding. Основание: RFC 7830 §3 требует принимать Padding octets любого значения.
- `scripts/plugin-management.sh`: production пути `/etc/systemd/system` и `/usr/local/libexec/doh-health-monitor-healthcheck` стали фиксированными. Test-only overrides требуют явного `DHM_TEST_MODE=1`, приватного `mktemp -d` root (owner=current euid, mode 0700, под /tmp или /var/tmp) и containment проверок. `scripts/test-plugin-management.sh` проверяет, что без test mode переменные окружения игнорируются.

Информационные замечания: ранний SMART_HOSTS runtime disabled log до START; `rustup stable` без точного pin compiler toolchain; глобальный `cache_scope_lock` показывает до 7% overhead на 1 CPU в сообщённом workload. Это не блокеры. Lockfile фиксирует версии зависимостей, но не compiler toolchain.

Итог EML-020 на HEAD `08d197a2ebf7812f4ac36c76f28ba1d32dca6657`: **PASS**. Повторный полный Rust CI завершился успешно: rustfmt, all-target check, runtime smoke script syntax, 339 unit tests, Clippy, Linux x86_64 build, embedded UI verification, daemon + Plugin Manager smoke, canonical release archive, sidecar ZIP, extracted release-layout smoke и artifact upload — все успешны. Общий Go CI на том же HEAD также завершился успешно, включая shell helper tests (в том числе production path override guard), go vet, Go tests/coverage, race detector, fuzz/benchmark smoke, staticcheck, govulncheck и package build.

Во время проверки выявлены и исправлены только тестовые ожидания:
- EDNS unit-test fixture теперь формирует корректный OPT RDLENGTH для переменной длины Padding.
- Runtime emulator теперь проверяет успешную обработку ненулевого Padding (RFC 7830), а malformed ECS остаётся отрицательным тестом.
- Устаревшие утверждения emulator о необходимости отклонять ненулевой Padding удалены.

Первоначальные промежуточные CI failures были связаны с форматированием теста, некорректной длиной тестового OPT RDATA и устаревшими ожиданиями emulator; все исправлены, полный повторный CI прошёл.