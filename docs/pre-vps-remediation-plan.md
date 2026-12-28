# Общий план исправлений перед VPS-испытаниями

**Репозиторий:** `agentnht/doh-health-monitor`  
**Рабочая ветка:** `experiment/rust-quad-doh-integration`  
**Базовый проверенный commit:** `872b80369371854c086db3e791f40fa4fe92dc91`  
**Источники:** `docs/rust-quad-doh-deep-audit-872b803.md`, последующий аудит Rust Core и Web UI, функциональные испытания update pipeline в изолированном chroot.  
**Назначение:** единый реестр работ и критериев допуска к VPS acceptance.

> Этот документ объединяет результаты нескольких проверок. Статус «подтверждено» означает, что проблема была воспроизведена или непосредственно обнаружена в коде. «Архитектурный риск» означает, что уязвимое поведение следует из структуры кода, но отдельное воспроизведение не обязательно проводилось. Успешный тест в chroot с fake systemctl не считается доказательством работы с настоящим systemd.

## 1. Итоговый вердикт

Основной DNS/DoH-путь показал хорошие результаты в проведённых тестах: фаззинг не выявил panic, показатели файловых дескрипторов и потоков оставались стабильными, основные ограничения ресурсов и протокольные сценарии проверялись ранее. В глубоком аудите зафиксированы 454 успешных Rust-теста (1 ignored), 14 broker-тестов и 17 telegram-bot-тестов. Эти числа относятся к фактическим логам указанного аудита/CI, а не к новому запуску в рамках подготовки этого плана.

При этом переходить к VPS acceptance пока преждевременно. Остаются:
- критические риски восстановления и повторного запуска после rollback;
- несовместимость старой конфигурации с миграцией;
- неисправный backup helper;
- недостатки supervision HTTP/UDP/probe workers;
- ошибки/пробелы административной диагностики;
- недостаточное E2E-покрытие транзакционного обновления в CI;
- недоказанное поведение на настоящем systemd и в окружении LucX.

## 2. Правила приоритизации

| Приоритет | Значение |
|---|---|
| P0 | Блокирующий риск потери работоспособности или невозможности штатного обновления/восстановления. Исправить до VPS. |
| P1 | Подтверждённый функциональный или эксплуатационный дефект. Исправить до VPS. |
| P2 | Архитектурный риск или недостаток доказательств. Закрыть тестом и/или исправлением до VPS, если явно не переклассифицировано после анализа. |
| P3 | Улучшение качества и сопровождения. Допускается отдельное решение о переносе за пределы VPS acceptance. |

P2 не означает, что авария обязательно произойдёт при обычной работе. В этом проекте P2 также используется для проблем, которые необходимо закрыть до VPS-испытаний.

## 3. Единый реестр находок

### 3.1. Обновление, rollback и совместимость

| ID | Источник | Проблема | Приоритет | Текущий статус |
|---|---|---|---|---|
| TX-01 | Deep audit H1; последующий аудит F-07 | Восстановление snapshot удаляет рабочие файлы до полной проверки и завершения копирования. Прерывание может оставить plugin root без исполняемого файла. | P0 | Частично исправлено: staged/replayable plugin root, host libexec и systemd managed units; остаются power-loss и реальный re-exec/systemd acceptance tests. |
| TX-02 | Deep audit H2 | После успешного rollback повторный `exec` использует `current_exe()`, который в Linux может указывать на удалённый файл с суффиксом `(deleted)`. | P0 | Закрыто в части восстановления plugin executable и реального re-exec: путь сохраняется до restore; интеграционный тест подтверждает `(deleted)` для старого image и запуск восстановленного binary. Rust Core CI #3479 — success. Полный E2E всей транзакции остаётся в E2E-01. |
| CFG-01 | Deep audit H3 | Миграция условного базового формата конфигурации (виртуальное поколение 1) в первое фактическое поколение Rust 1.1 не согласована с появлением `initialized`. | P0 | Миграция, backup, inference `initialized` и regression tests подтверждены CI; синтетический контракт закрыт. Реального предыдущего Rust-релиза не существовало |
| BK-01 | Deep audit H4; повторная проверка текущего файла | `scripts/plugin-backup.sh` неверно присваивал аргумент `PLUGIN_ROOT`: shell получал буквальное escaped-выражение вместо значения аргумента. | P1 | Исправление присутствует; поведенческие тесты helper проходят в полном CI. Осталась эксплуатационная проверка на целевой системе до VPS acceptance |
| TX-03 | Deep audit M2 | Жёсткая политика rollback: временная ошибка readiness может привести к откату на следующем старте даже после исчезновения причины; отказ `systemctl daemon-reload` может блокировать восстановление. | P1 | Частично подтверждено: daemon-reload failure сохраняет `rollback_pending` и повторный внешний recovery завершает rollback; readiness классифицируется на retryable (HTTP readiness, неактивная служба, broker socket) и terminal (рост NRestarts, timeout oneshot/невозможность проверить счётчик). Одна повторная попытка фиксируется в state; retryable failure после неё и terminal failure ведут к rollback. Ошибки stop/start services fail-closed переводят state в `rollback_failed/manual_recovery_required`; #3597/#3598 success. Повторный recovery после terminal failure блокируется без повторных service callbacks; CI #3600 success. Внешний recovery дополнительно проверен через два отдельных OS-процесса: первый сохраняет checkpoint после искусственного daemon-reload failure, второй читает checkpoint и завершает rollback; CI #3603 success. Durable startup-gate retry decision дополнительно проверен между двумя отдельными OS-процессами: первый фиксирует единственную попытку (`readiness_retry`), второй по сохранённому checkpoint выбирает rollback; CI #3608 success. Полный control flow `startup_gate_with_paths()` проверен между процессами с production `recover_rollback_with_paths()`: readiness retry без начала rollback → реальное восстановление plugin/host/unit/config до retryable daemon-reload failure с durable `rollback_pending/rollback_retry_pending` → отдельный процесс продолжает восстановление и завершает `rolled_back/rollback_complete`; CI #3617 success. Инъецируются только внешние daemon-reload и stop/start service callbacks. Дополнительно `recover_pending_rollback_with_paths()` проверен на retryable interruption после восстановления plugin/host/unit/config/installed-state и до `start_services`: первая попытка оставляет `rollback_pending/rollback_retry_pending`, повторная завершает восстановление и запускает ранее активные службы; CI #3703 success. Это retryable fault injection внутри теста, не power-loss и не отдельный процесс. В #3707 добавлена ещё более ранняя граница: interruption после восстановления plugin root, но до host-level satellites/units; повторный recovery восстанавливает host/config/installed state и затем запускает службы. Production update pipeline целиком и настоящий systemd acceptance остаются открыты; дополнительно positive HTTP `/healthz` readiness probe с проверкой GET и ответа HTTP 200 подтверждён тестом `tx03_main_readiness_accepts_only_http_200_health_response` и полным CI #3626. HTTP code-level пакет завершён: exhaustive status/parser byte matrix, 503 и malformed/truncated response, fragmented/coalesced headers/body, 16 KiB boundary, абсолютный deadline до/после socket read и retry budget подтверждены CI #3660–#3684. Открыты только operational acceptance production update pipeline и настоящий systemd/D-Bus |
| TX-04 | Deep audit M3; последующий аудит F-07 | Проверка last-good ограничивается build ID и не подтверждает целостность всего дерева snapshot. | P1 | Реализована проверка полного дерева по SHA-256/метаданным; Rust Core CI #3473 успешно прошёл. Хеш-манифест не является подписью против злоумышленника с root-доступом. |
| TX-05 | Deep audit M4 | Форматы `UpdateState` и `InstalledState` не имеют устойчивой стратегии совместимости при добавлении новых полей; `deny_unknown_fields` может помешать старому бинарнику прочитать состояние после отката. | P2 | Архитектурный риск по коду |
| SYS-01 | Deep audit M1; последующий аудит update pipeline | Вызовы `systemctl` выполняются через PATH и без жёсткого таймаута; зависание systemd/D-Bus может задержать или остановить запуск. | P1 | Кодовая защита реализована: фиксированные `/usr/bin/systemctl`/`/bin/systemctl`, таймауты и раздельная диагностика; unit tests + полный CI #3581 success. Проверка на настоящем systemd остаётся в SYS-02 |
| E2E-01 | Предыдущий аудит F-05 | В проверенном CI run отсутствует полный E2E transactional rollback с readiness failure и проверкой всего восстановленного состояния. | P2 | Расширяется в CI: внешний recovery после daemon-reload failure проверяет config backup, managed units и installed state (#3590–#3592 success); отказы stop/start services и блокировка повторного recovery после terminal failure подтверждены #3597/#3598/#3600 success; сохранение checkpoint между двумя отдельными OS-процессами и завершение rollback вторым процессом подтверждены #3603 success; durable retry-vs-rollback decision через два процесса подтверждён #3608 success; трёхпроцессный сценарий `startup_gate_with_paths()` с production `recover_rollback_with_paths()` и проверкой восстановленных plugin/host/unit/config/installed state после retryable daemon-reload failure подтверждён CI #3617 success. В #3703 добавлена точка отказа после восстановления plugin tree, host libexec, managed units, config и installed-state, но до запуска служб: первый recovery сохраняет `rollback_pending/rollback_retry_pending`, повторный recovery идемпотентно завершает `rolled_back/rollback_complete` и запускает ранее активные службы. В #3707 покрыта более ранняя точка между plugin root и host-level satellites/units: при interruption plugin tree уже старый, host-level files, config и installed-state ещё новые; повторный recovery завершает host/config/installed-state restore и только затем запускает службы. Полный production update pipeline и настоящий systemd acceptance не доказаны. HTTP readiness code-level contract (200/503, strict parser, malformed/truncated responses, header limit, fragmentation, body/EOF independence, absolute deadline и retry budget) дополнительно завершён CI #3660–#3684; фактическое acceptance на целевой системе остаётся открытым |
| LOG-01 | Последующий аудит update pipeline | В update pipeline недостаточно событий журналирования; по `plugin.log` нельзя восстановить этапы остановки служб, замены файлов, запуска и rollback. | P2 | Частично закрыто: все 13 lifecycle event identifiers имеют стабильный structured message contract; child-process test подтверждает реальную запись UPDATE_BEGIN через timestamped INFO stderr line и отсутствие token/password полей. CI #3699 success. Фактический маршрут stderr в plugin.log/journald и восстановление полного update/rollback по целевому журналу ещё не подтверждены. |
| SYS-02 | Последующий аудит update pipeline | Реальное поведение timers, oneshot-служб, Bot/Broker и NRestarts не проверено с настоящим systemd. | P2 | Недостаток интеграционных доказательств |

**Связь TX-01 и TX-04:** это одна область исправления — целостность и безопасное восстановление last-good. Но критерии разные: TX-04 требует обнаруживать повреждение snapshot до восстановления, TX-01 — гарантировать, что неудачное или прерванное восстановление не уничтожит текущую рабочую версию и может быть повторено.

### 3.2. Web UI и supervision Rust Core

| ID | Источник | Проблема | Приоритет | Текущий статус |
|---|---|---|---|---|
| WEB-01 | Предыдущий аудит F-01 | Неверное имя process lock в Web UI diagnostic: producer/consumer используют несовпадающий контракт. | P2 | Закрыто: diagnostic использует фактический PID marker `doh-health-monitor.pid`; regression test прошёл CI #3447 |
| SUP-HTTP | Предыдущий аудит F-02 | Нет восстановления HTTP workers после panic; worker может выбыть из пула, уменьшая его ёмкость. | P2 | Частично закрыто: panic request handler изолируется; unexpected panic вне handler loop перехватывается supervisor, worker перезапускается с bounded exponential backoff 50 ms–1.6 s. Тесты обоих сценариев и полный CI #3693 success. Отдельный health/metrics сигнал и circuit-breaker policy при систематических panic не реализованы. |
| SUP-UDP | Предыдущий аудит F-03 | Нет восстановления UDP workers после panic. | P2 | Частично закрыто: panic внутри отдельного UDP job изолируется; unexpected panic вне job loop перехватывается supervisor, worker перезапускается с bounded exponential backoff 50 ms–1.6 s. Оба сценария покрыты tests; полный CI #3695 success. Отдельные health/metrics сигналы и circuit-breaker policy при систематических panic не реализованы. |
| SUP-PROBE | Предыдущий аудит F-04 | Panic ActiveDoH probe worker может распространиться через scope и остановить scheduler/daemon. | P2 | Частично закрыто: panic отдельного candidate probe преобразуется в неуспешную матрицу ProbeResult; worker продолжает следующий candidate. Unexpected panic вне candidate processing перехватывается supervisor, worker перезапускается с bounded exponential backoff 50 ms–1.6 s. Оба сценария и полный CI #3697 success. Отдельные health/metrics сигналы и circuit-breaker policy при систематических panic не реализованы. |

Для supervision требуется не просто добавить `catch_unwind`, а определить политику жизненного цикла:
- где именно перехватывается panic;
- как фиксируется завершение worker;
- как восстанавливается требуемое число workers;
- как ограничивается частота повторных запусков при постоянной ошибке;
- как выдаётся health/metrics сигнал о деградации;
- что происходит, если восстановить worker невозможно.

### 3.3. DNS/DoH и качество сопровождения

| ID | Источник | Проблема | Приоритет | Текущий статус |
|---|---|---|---|---|
| DNS-01 | Deep audit M5 | Для CNAME-алиаса в SRC ответ SmartDNS не сопровождается кэшированием решения Quad; повторные запросы снова занимают слот bulkhead. | P2 | По коду; нагрузочное влияние отдельно не измерялось |
| FS-01 | Deep audit M6 | Snapshot предполагает, что объекты plugin root (кроме исключений) — root-owned regular files/directories. Сокеты, FIFO и объекты с другим владельцем могут блокировать запуск. | P2 | Требует проверки фактической структуры LucX/VPS |
| CI-01 | Deep audit L1 | `clippy --all-targets -D warnings` падал на тестовом коде (`question_mark`); CI использует незакреплённый stable toolchain. | P2 | Зафиксировано в глубоком аудите; перепроверить на текущем toolchain |
| CFG-02 | Deep audit L2/L5 | Есть неиспользуемые ключи конфигурации; описание миграций в `config-schema.json` лишь частично соответствует исполняемому коду. | P3 | Зафиксировано в глубоком аудите |
| TEST-01 | Deep audit L3 | Тест пакета проверял наличие строк в backup script, а не фактическое выполнение скрипта. | P1 | Причина, по которой BK-01 не был обнаружен CI-тестом |
| DNS-02 | Deep audit L4 | Список специальных локальных доменных суффиксов может быть неполным (`.localdomain`, `.corp`, `.home`, `.intranet`, reverse zones). | P3 | Нужен анализ ожидаемой политики, не считать автоматическим дефектом |
| REF-01 | Deep audit L6 | В коде остаются дубли общих функций (`atomic_write`, `decode_name`, `is_public_ip` и др.). | P3 | Технический долг |

## 4. Что уже проверено и не нужно начинать заново

### 4.1. Результаты глубокого аудита

В `docs/rust-quad-doh-deep-audit-872b803.md` зафиксированы:
- Rust Core: 454 теста прошли, 1 ignored;
- broker: 14 тестов прошли;
- telegram-bot: 17 тестов прошли;
- shell syntax и ShellCheck прошли;
- фаззинг инициализированного демона: panic не обнаружены, fd/thread counts стабильны;
- режим неинициализированного демона проверен через health/status;
- транзакционные сценарии H1–H3 проверялись на живом демоне в песочнице;
- реальный systemd, LucX и VPS не использовались.

Эти результаты — базовые доказательства, а не замена повторному CI после исправлений.

### 4.2. Последующие chroot-проверки update pipeline

На release Rust Core binary из пакета, соответствующего build ID `git-872b80369371-build-51406621046-1`, в изолированном chroot проверены:
- частичная установка satellites с последующим rollback;
- readiness failure из-за отсутствующего management broker socket и последующий rollback;
- успешное обновление и commit;
- сохранение активного состояния Bot/Broker и timers через fake systemctl;
- сохранение NRestarts в fake systemctl;
- отсутствие Telegram registration: Telegram-scoped satellites пропускаются, plugin-backup scope=always обновляется.

Ограничения этих проверок:
- systemctl был подменён stateful fake implementation;
- предыдущая версия в сценарии частичной установки была синтетическим fixture, а не настоящим историческим Go/Rust release binary;
- это не полный E2E в CI;
- реальный systemd и VPS не проверялись;
- эти тесты не закрывают аварийное прерывание непосредственно внутри restore snapshot.

### 4.3. Ранее успешные CI

- Rust Core CI #3442, run ID `51406621046`, SHA `872b803...` — success.
- Docs CI #97, run ID `51389522879` — success.

Это исторические результаты на предыдущем commit, а не CI для будущих исправлений.

## 5. План работ и порядок реализации

### Этап 0. Зафиксировать базовую линию и тестовые контракты

1. Сохранить исходные сценарии и ожидаемые состояния для каждой находки.
2. Разделить unit, integration, fault-injection и acceptance тесты.
3. Для каждого теста фиксировать, что именно он доказывает и какие внешние компоненты подменены.
4. Не менять одновременно несколько независимых подсистем без промежуточного CI.

**Выход:** матрица «находка → исправление → тест → доказательство».

### Этап 1. Backup и Web UI diagnostic

**BK-01 / TEST-01**
1. Исправить передачу аргумента plugin root в `scripts/plugin-backup.sh`.
2. Проверить работу с абсолютным каталогом-песочницей.
3. Проверить создание архива, содержимое, права 0600 и атомарную публикацию.
4. Проверить отсутствие архива при некорректном manifest, отсутствующем jq, symlink и некорректном каталоге.
5. Заменить текстовый тест на поведенческий.

**WEB-01**
1. Согласовать имя process lock между создателем и диагностикой.
2. Добавить тест работающего, отсутствующего и stale lock.
3. Проверить административный Web UI diagnostic end-to-end на уровне соответствующего контракта.

**Выход:** работающий backup helper и корректная диагностика.

### Этап 2. Критическая надёжность rollback и совместимость

**TX-01 / TX-04**
1. Полностью валидировать snapshot до любых разрушительных действий.
2. Проверять структуру, типы объектов, владельцев, права и целостность файлов.
3. Копировать snapshot в staging рядом с целевым каталогом.
4. Проверять staging после копирования.
5. Выполнять замену с атомарным переключением там, где это допускает файловая система и структура каталогов.
6. Продумать восстановление после crash между rename/rotation операциями.
7. Не удалять единственную доступную копию last-good до подтверждения нового состояния.

**TX-02**
1. Получать путь к восстановленному executable из plugin root до начала destructive restore.
2. Не полагаться на `current_exe()` после удаления запущенного файла.
3. Добавить интеграционный тест, который завершает реальный rollback и проверяет успешный exec восстановленного бинарника.

**CFG-01**
1. Зафиксировать семантику миграции условного (виртуального) legacy-формата поколения 1 в первое фактическое Rust-поколение 1.1.
2. Для синтетического legacy-конфига с DNS-портами сохранить корректное состояние initialized по заданному контракту; не трактовать fixture как конфиг, созданный предыдущим Rust-релизом.
3. Если автоматическая миграция невозможна, завершать её понятной диагностикой до фиксации транзакции.
4. Согласовать код, `config-schema.json`, `plugin-management.sh` и документацию.
5. Добавить исторический fixture конфигурационного файла и тест миграции; отдельно указать, что fixture не является артефактом предыдущего Rust-релиза.

**TX-05**
1. Ввести версию формата UpdateState/InstalledState.
2. Определить политику чтения неизвестных полей и обратной совместимости.
3. Проверить сценарий: новая версия записала состояние → rollback запускает старую версию → старая версия читает состояние.

**Выход:** crash-safe rollback, повторный запуск после rollback и обновление с предыдущего реально выпущенного поддерживаемого поколения, когда такой Rust-релиз появится.

### Этап 3. Управление systemd и политика восстановления

**SYS-01**
1. Использовать фиксированный путь к systemctl либо явно обоснованный безопасный механизм поиска.
2. Ввести таймаут для каждой команды.
3. Обрабатывать timeout отдельно от обычного ненулевого exit status.
4. Добавить тесты зависшего systemctl, недоступного D-Bus и отсутствующей команды.

**TX-03**
1. Разделить временные readiness failures и необратимые ошибки.
2. Определить, допустима ли ограниченная повторная попытка до rollback.
3. Сделать rollback повторяемым и идемпотентным.
4. Не считать единичный сбой daemon-reload достаточным основанием для потери возможности восстановления.
5. Определить внешний recovery path, который не зависит от исполняемого файла внутри заменяемого plugin root.

**SYS-02**
1. Поднять отдельную disposable VM с настоящим systemd.
2. Проверить timers, oneshot services, Bot/Broker, stop/start order и NRestarts.
3. Проверить timeout и зависшие службы.
4. Проверить, что неактивные до обновления службы не запускаются.
5. Проверить восстановление исходного состояния после rollback.

**Выход:** управляемые по времени команды systemd и подтверждённая интеграция с настоящим менеджером служб.

### Этап 4. Supervision workers и ActiveDoH probe

**SUP-HTTP**
- Защитить границу worker от panic.
- Восстанавливать потерянную ёмкость пула.
- Добавить тест panic одного worker и проверки числа обслуживающих workers до/после.

**SUP-UDP**
- Добавить supervision UDP workers.
- Проверить восстановление после panic и продолжение DNS-обслуживания.
- Проверить, что постоянные panic не создают бесконечный цикл быстрого перезапуска.

**SUP-PROBE**
- Изолировать probe cycle от scheduler.
- Перехватывать panic на уровне отдельного probe.
- Сохранять работу scheduler после ошибки.
- Проверить, что один probe не завершает daemon.

**Выход:** fault-injection тесты подтверждают восстановление и отсутствие каскадного завершения daemon.

### Этап 5. E2E transactional update, журналирование и CI

**E2E-01 — обязательный сценарий**
1. Подготовить предыдущую поддерживаемую версию и last-good snapshot.
2. Начать update.
3. Остановить активные службы.
4. Установить satellites.
5. Создать backup конфигурации и выполнить миграцию.
6. Запустить службы и основной daemon.
7. Принудительно сорвать readiness.
8. Запустить rollback.
9. Проверить plugin tree, host-level satellites, config, installed-state, update-state и службы.
10. Повторно запустить процесс и убедиться, что восстановленная версия действительно исполняется.

Отдельно добавить crash/fault-injection точки:
- после записи rollback state;
- в процессе staging;
- между rename операций;
- после восстановления plugin root, но до host-level satellites;
- после восстановления конфигурации, но до запуска служб.

**LOG-01**
Добавить структурированные события:
- UPDATE_BEGIN;
- UPDATE_SERVICE_STOPPED;
- UPDATE_ONESHOT_IDLE;
- UPDATE_SATELLITE_INSTALLED;
- UPDATE_CONFIG_BACKUP_CREATED;
- UPDATE_CONFIG_MIGRATED;
- UPDATE_SERVICE_STARTED;
- UPDATE_READINESS_OK;
- UPDATE_COMMITTED;
- UPDATE_ROLLBACK_BEGIN;
- UPDATE_ROLLBACK_RESTORED;
- UPDATE_ROLLBACK_FAILED.

Событие успеха писать только после проверки результата. Проверить реальный маршрут stderr/journald в plugin.log. Не журналировать токены и содержимое секретной конфигурации.

**CI-01**
- Закрепить Rust toolchain.
- Устранить clippy failure.
- Включить новые behavioral/fault-injection тесты в CI.
- Сохранить текущие тесты как regression suite.
- Убедиться, что полный CI запускается на итоговом commit.

**Выход:** E2E rollback в CI, диагностируемый update pipeline и успешный полный CI.

### Этап 6. Остальные улучшения и VPS acceptance

**DNS-01:** оценить повторные Quad-запросы для CNAME alias в SRC; добавить кэширование только после определения корректной семантики и теста TTL/инвалидации.

**FS-01:** на disposable VM/LucX-подобном окружении проверить реальные типы объектов и владельцев в plugin root, включая сокеты событий и логи. Не ослаблять fail-closed проверки без доказанной необходимости.

**CFG-02:** согласовать декларативную схему миграций с исполняемым кодом; удалить или документировать неиспользуемые поля.

**DNS-02:** определить требуемую политику специальных доменных зон и добавить тесты только для утверждённого списка.

**REF-01:** выносить общие функции в единые модули отдельным рефакторингом, не смешивая с критическими исправлениями.

VPS acceptance допускается только после прохождения обязательных критериев раздела 7 и отдельного разрешения владельца системы.

## 6. Матрица обязательных проверок

| Область | Минимальная проверка | Где |
|---|---|---|
| Backup | Реальный запуск и проверка архива | Изолированная shell sandbox + CI |
| Web UI lock | Producer/consumer contract | Unit/integration CI |
| HTTP supervision | Panic одного worker, восстановление ёмкости | Rust CI |
| UDP supervision | Panic worker, продолжение DNS | Rust CI |
| ActiveDoH | Panic probe, scheduler продолжает работу | Rust CI |
| Snapshot | Symlink, повреждение, ошибка копирования, crash points | Fault-injection CI |
| Rollback exec | Восстановление и повторный exec старого бинарника | Integration CI |
| Config migration | Реальный fixture предыдущей версии | Integration CI |
| systemctl | Timeout, stop/start, daemon-reload | CI shim + disposable VM |
| Telegram satellites | Registration present/absent и invalid registration | Integration CI |
| Readiness | Broker socket отсутствует, HTTP readiness failure | Integration CI |
| E2E rollback | Полное восстановление всех компонентов | CI |
| Logging | События update/rollback в конечном plugin.log | Integration VM |
| LucX filesystem | Владельцы, права, сокеты, расположение логов | Disposable VM |
| Release | ZIP, manifest, hashes, executable permissions | Release CI |

## 7. Критерии допуска к VPS

### Обязательные блокирующие условия

- [ ] BK-01: backup helper запускается и создаёт проверенный архив.
- [ ] WEB-01: process lock contract исправлен и покрыт regression test.
- [ ] TX-01/TX-04: snapshot проверяется до восстановления; crash не уничтожает единственную рабочую копию.
- [ ] TX-02: после rollback восстановленный бинарник успешно запускается.
- [ ] CFG-01: синтетический legacy-формат конфигурации мигрирует в первое фактическое поколение Rust либо получает явную безопасную диагностику до commit.
- [ ] TX-03/TX-05: recovery повторяем, формат состояния совместим между целевой и предыдущей версиями.
- [ ] SYS-01/SYS-02: команды systemctl ограничены по времени, поведение проверено на настоящем systemd.
- [ ] SUP-HTTP/SUP-UDP/SUP-PROBE: panic одного worker/probe не приводит к незаметной деградации или завершению daemon.
- [ ] E2E-01: полный readiness-failure rollback проходит в CI.
- [ ] LOG-01: журнал позволяет восстановить ход update/rollback.
- [ ] CI-01: полный CI на итоговом commit успешен.
- [ ] Документация отражает фактическую реализацию.

### Условия, требующие отдельного решения

- [ ] DNS-01: принято решение по кэшированию CNAME alias.
- [ ] FS-01: подтверждена совместимость реальной структуры LucX с требованиями snapshot.
- [ ] CFG-02/DNS-02/REF-01: согласовано, что эти задачи закрываются до VPS или явно переносятся.

## 8. Что не следует делать повторно

1. Не переписывать уже реализованный transactional update pipeline целиком.
2. Не повторять успешные chroot-сценарии без изменения кода или тестового контракта.
3. Не считать fake systemctl доказательством настоящего systemd.
4. Не считать установку файла plugin-backup доказательством работоспособности самого backup helper.
5. Не считать 454 теста из прежних CI повторно пройденными после новых исправлений.
6. Не менять DNS policy, Xray DNS policy или правила direct/domain, уже согласованные ранее, без отдельной новой причины.
7. Не запускать VPS acceptance до закрытия блокирующих условий и отдельного разрешения.

## 9. Рекомендуемая очередность кратко

1. BK-01 + TEST-01: исправить backup и сделать поведенческий тест.
2. WEB-01: исправить process lock contract.
3. TX-01/TX-04 + TX-02 + CFG-01: устранить критические риски rollback и старой конфигурации.
4. TX-03/TX-05 + SYS-01: сделать recovery и управление systemctl устойчивыми.
5. SUP-HTTP + SUP-UDP + SUP-PROBE: закрыть supervision.
6. SYS-02 + FS-01: проверить настоящее systemd и файловую модель окружения.
7. E2E-01 + LOG-01: автоматизировать полный rollback и журналирование.
8. CI-01: полный CI и документация.
9. VPS acceptance — отдельным этапом после разрешения.

---

**Итог:** до VPS нужно закрыть не только F-01–F-05 и неисправность backup, но и H1–H3, M1–M4 из глубокого аудита. Самый высокий риск — не обычный путь DNS/DoH, а способность системы безопасно обновиться, пережить ошибку обновления и самостоятельно восстановить рабочую версию даже при аварийном прерывании rollback.


## Журнал закрытия этапов

### Этап 1 — backup helper и Web UI process lock

**Статус:** закрыт по результатам CI.

- **BK-01:** исправлено раскрытие аргумента `PLUGIN_ROOT` в `scripts/plugin-backup.sh`; добавлена явная проверка наличия `jq`.
- **TEST-01:** добавлен поведенческий тест `scripts/test-plugin-backup.sh`, запускающий упакованный helper на временном plugin root. Проверяются создание/замена архива, содержимое, исключение runtime-данных, права и владельцы, отказ на некорректном manifest, отсутствующем manifest, относительном пути и symlink root, а также сохранение предыдущего корректного архива при ошибке.
- **WEB-01:** Web UI diagnostic переведена с неверного `daemon.lock` на фактический PID marker `doh-health-monitor.pid`; добавлен regression test, проверяющий корректный PID и отказ принимать старое имя.
- **CI:** Rust Core workflow #3447, run ID `51839086091`, commit `e76d7b6bc49a53214bfaa3df8b8b3aa736216606` — **success**. Все 32 шага завершились успешно; в частности, шаг 26 `Build and test complete plugin ZIP` и шаг 32 `Upload verified plugin ZIP` прошли.
- **Ограничения доказательства:** Rust regression test и тест упакованного helper подтверждены CI; локально Rust-тесты не запускались из-за отсутствия Rust toolchain. VPS и настоящий systemd не проверялись.
- **Результат:** BK-01, TEST-01 и WEB-01 закрыты в рамках CI. Общие критерии допуска к VPS остаются незакрытыми.

### TX-04 — staging и восстановление host-level satellites (частичный подэтап)

**Статус:** подэтап реализован и прошёл CI; TX-01/TX-04 в целом остаются открытыми.

- Восстановление `/usr/local/libexec/doh-health-monitor` переведено с удаления рабочего каталога до копирования на схему: проверка snapshot → копирование в соседний staging-каталог → проверка и sync staging → ротация рабочего каталога в previous → публикация staging.
- Добавлена сверка промежуточных состояний при следующем запуске: до ротации, после переноса target в previous, после публикации staging до удаления previous. При наличии только previous он возвращается на место; неоднозначное состояние отклоняется.
- Добавлен regression test для трёх границ rename-последовательности. Валидация host snapshot дополнительно отклоняет symlink/не-каталоги в корнях host, libexec и systemd.
- **Коммиты:** `b0b74ad` — первая реализация; `4d0a8bd` — уточнение проверки snapshot и теста; `fa6ce5d` — rustfmt.
- **CI:** Rust Core workflow #3452, run ID `51842570023`, commit `fa6ce5da33d46b5a67524149e11d1897b660153b` — **success**, все 32 рабочих шага завершились успешно, включая шаг 26 `Build and test complete plugin ZIP` и шаг 32 `Upload verified plugin ZIP`.
- **Ограничения:** тест моделирует состояния файловой системы между rename-операциями, но не является power-loss испытанием на реальной файловой системе. Plugin root всё ещё восстанавливается старым способом; TX-02 (повторный exec после восстановления) и полноценная атомарная замена plugin root не закрыты. Systemd unit-файлы восстанавливаются по отдельности атомарной публикацией каждого файла, а не заменой всего каталога.
- **Результат:** host-level libexec restore получил staging и recovery для основных rename-границ. Не отмечать TX-01/TX-04 как закрытые и не считать этот результат допуском к VPS.


### TX-01 / TX-02 — staged plugin-root restore и возобновляемый rollback (частичный подэтап)

**Статус:** реализация и регрессионные проверки прошли Rust Core CI; полное закрытие TX-01/TX-02/TX-04 пока не заявляется.

- Восстановление plugin root больше не удаляет весь текущий каталог перед копированием. Snapshot сначала копируется в sibling staging-каталог и валидируется; старые элементы при замене перемещаются в sibling previous-каталог.
- Runtime-объекты верхнего уровня `data`, `backup` и `plugin.log` исключены из операции: они не копируются, не перемещаются и не удаляются.
- Элементы plugin root и `bin` публикуются поэтапно. Исполняемый файл текущего daemon публикуется последним одним `rename` поверх существующего файла, чтобы до последней операции путь запуска оставался доступным.
- Повторный запуск восстановления использует состав неизменяемого snapshot, а не только содержимое уже частично опустевшего staging-каталога. Добавлены проверки сценариев прерывания после перемещения старого элемента и после публикации snapshot до очистки previous/staging.
- Путь к исполняемому файлу захватывается до замены. `StartupGate::RolledBack` передаёт этот путь в `reexec_after_rollback()`; re-exec больше не пытается повторно разрешать путь через `current_exe()` после замены запущенного файла.
- Состояние `rollback_pending` теперь возобновляется при следующем старте даже с `rollback_attempted=true`. Явный `rollback_failed` по-прежнему блокирует автоматические попытки и требует ручного восстановления.
- **Регрессионные тесты:** `staged_plugin_restore_preserves_runtime_state_and_resumes_interrupted_swaps`, `staged_directory_restore_recovers_each_rename_boundary`, `snapshot_validation_rejects_nested_symlink_before_restore_mutation`.
- **CI:** Rust Core workflow #3467, run ID `51846169488`, commit `df7a9cd94c7bccfaeb5c4a0b97ce8015032cff12` — **success**. Все 34 шага job завершились успешно, включая шаг 26 `Build and test complete plugin ZIP`, шаг 31 `Test Rust runtime host-state preservation` и шаг 32 `Upload verified plugin ZIP`. Rust Core test suite: **458 passed, 0 failed, 1 ignored**.
- **Ограничения доказательства:** rename-boundary tests моделируют завершение процесса между операциями, но не заменяют power-loss испытания на реальной файловой системе. Успешный реальный re-exec восстановленного бинарника пока не проверен отдельным интеграционным тестом. Полная криптографическая проверка целостности всего last-good snapshot (TX-04), совместимость форматов состояния (TX-05), восстановление systemd unit-каталога как единого набора и испытание на VPS остаются открытыми.
- **Результат:** закрыта существенная часть риска TX-01: plugin-root restore стал staged и возобновляемым, runtime state сохраняется; устранён кодовый дефект TX-02 с повторным разрешением `current_exe()`. Не считать TX-01/TX-02/TX-04 полностью закрытыми и не считать этот результат допуском к VPS.


### TX-04 — контроль целостности last-good snapshot

**Статус:** реализация и регрессионные тесты прошли Rust Core CI; TX-04 закрыт в пределах защиты от случайного/непреднамеренного повреждения snapshot.

- При создании last-good формируется `integrity.json` (format_version=1).
- Манифест содержит отсортированный список всех объектов дерева snapshot, включая каталоги и файлы: относительный путь, тип, mode, uid, gid, размер и SHA-256 для каждого файла. Сам манифест исключён из списка, чтобы избежать самоссылки.
- Проверяется точное соответствие дерева манифесту: добавление/удаление/переименование объекта, изменение типа, владельца, прав, размера или содержимого приводит к отказу.
- Манифест должен быть обычным root:root файлом с mode 0600 и ограниченным размером; неизвестные поля и неподдерживаемая версия схемы отклоняются.
- Полный snapshot проверяется при сопоставлении с installed build и повторно перед rollback. При rollback проверка выполняется до остановки служб и до любых изменений plugin/host файлов.
- Старый snapshot без integrity manifest не принимается для rollback. При штатном старте уже установленной текущей версии он будет пересоздан из текущего plugin root и host state до следующего обновления.
- Регрессионный тест `last_good_integrity_detects_modified_added_removed_and_mode_changed_files` проверяет изменение файла, добавление и удаление файлов, изменение mode и отсутствие манифеста. Тест `snapshot_validation_rejects_nested_symlink_before_restore_mutation` продолжает проверять отказ на вложенной symlink.
- **CI:** Rust Core workflow #3473, run ID `51848495625`, commit `6cc76a62b2c1a98437147c01ab95cda4a4d290dc` — **success**. Шаг 26 `Build and test complete plugin ZIP` и все последующие шаги прошли. Rust Core suite: **459 passed, 0 failed, 1 ignored**. Тесты Telegram bot (17), management broker (18) и runtime host-state preservation (14) также прошли.
- **Ограничение модели угроз:** SHA-256 в локальном манифесте выявляет повреждение относительно сохранённого манифеста, но не обеспечивает криптографическую аутентичность против субъекта, способного одновременно переписать snapshot и его манифест (например, злоумышленника с root-доступом). Для защиты от такой модели угроз нужен внешний доверенный ключ/подписанный манифест, это не входит в текущий TX-04.
- **Открыто:** TX-01 остаётся частично закрытым — power-loss/реальное filesystem crash testing, отдельный успешный интеграционный тест re-exec и полный atomic/recoverable restore systemd units остаются отдельными критериями. TX-05, TX-03, CFG-01 и E2E-01 также остаются открытыми.
- **VPS:** не запускался и не изменялся.


### TX-01 — staged и повторяемое восстановление managed systemd units (частичный подэтап)

**Статус:** реализация прошла Rust Core CI; TX-01 в целом остаётся открытым.

- Восстановление семи managed unit-файлов теперь сначала собирает полный staging-набор вне `/etc/systemd/system`, в sibling-каталоге `/etc/systemd/.doh-health-monitor-systemd-rollback-stage`.
- Staging валидируется и синхронизируется до публикации. Каждый файл публикуется атомарной заменой; отсутствующие в snapshot managed units удаляются через проверку `symlink_metadata`, без следования по symlink.
- После публикации всего набора синхронизируется каталог и выполняется `systemctl daemon-reload`. Staging удаляется только после успешного reload.
- Операция повторяема: при следующем запуске незавершённый staging удаляется и строится заново из неизменяемого проверенного snapshot; публикация всех managed units повторяется. Это покрывает прерывание между заменами файлов при условии, что процесс восстановления запускается снова.
- Временные файлы `copy_regular_file()` получили уникальный суффикс с timestamp, чтобы остаток от аварийного завершения не блокировал следующую попытку.
- Добавлен тест `remove_unit_file_if_present_handles_missing_regular_and_symlink_paths` для безопасного удаления отсутствующего файла, regular file и symlink с отказом для directory. Сам полный цикл systemd staging/replay пока не имеет отдельного fault-injection unit test; он должен быть проверен в расширенном chroot/systemd harness.
- **CI:** Rust Core workflow #3475, run ID `51850130447`, commit `bbbb22fe63bb6c17ced47be27565659df32df00f` — **success**, 34 шага. Rust Core suite: **460 passed, 0 failed, 1 ignored**. Telegram bot (17), management broker (18), runtime host-state preservation (14) прошли.
- **Ограничения:** не проверены настоящий systemd, power loss, файловая система после внезапного отключения питания и успешный re-exec восстановленного бинарника в отдельном end-to-end тесте. Ветка не испытывалась на VPS.
- **Результат:** ещё один участок TX-01 стал replayable; TX-01 не закрывать до оставшихся fault-injection и acceptance критериев.


### TX-01 — fault-injection test публикации systemd unit (дополнение к частичному подэтапу)

- Добавлен тест `systemd_unit_restore_replays_after_interruption_between_publications`: он моделирует прерывание между публикациями systemd unit-файлов и проверяет, что повторный запуск восстановления завершает публикацию набора.
- **CI:** Rust Core workflow #3477, run ID `51852209352`, commit `c7cf247cbe723e7ff2707450544d4fe28cfa7bba` — **success**, 34 из 34 шагов; Rust Core suite: **461 passed, 0 failed, 1 ignored**.
- Это подтверждает replay-поведение в тестовой модели, но не заменяет проверку настоящего systemd, power-loss и реального восстановления после сбоя файловой системы.
- **Результат:** покрытие TX-01 дополнено fault-injection regression test; TX-01 в целом остаётся открытым. VPS не запускался.


### TX-01 — подтверждение документации после фиксации fault-injection результата

- Запись о тесте `systemd_unit_restore_replays_after_interruption_between_publications` и Rust Core CI #3477 добавлена в этот журнал отдельным commit.
- **Docs CI:** Documentation checks workflow #106, run ID `51897051989`, commit `3730c1a32ef4c65f1f442ff4ebfb92fc341404c0` — **success**.
- **Результат:** изменение документации прошло Docs CI. Это подтверждает корректность документационного изменения, но не расширяет технические гарантии теста: настоящий systemd, power-loss и VPS acceptance по-прежнему не проверялись.

### TX-02 — интеграционная проверка re-exec восстановленного бинарника

**Статус:** закрыт в части дефекта повторного запуска после замены plugin executable; полный transactional E2E остаётся отдельной задачей E2E-01.

- Добавлен тест `tx02_rollback_reexecutes_restored_binary_after_live_executable_is_replaced`.
- Тест запускает отдельный процесс из `plugin/bin/daemon`, затем выполняет production `restore_plugin_tree()` с включёнными проверками root:root. Восстановленный executable публикуется поверх файла, из которого продолжает выполняться дочерний процесс.
- До повторного запуска тест проверяет, что `/proc/self/exe` старого процесса действительно указывает на удалённый image с суффиксом `(deleted)`.
- Затем дочерний процесс вызывает production `reexec_after_rollback()` с заранее сохранённым путём. После настоящего системного `exec` восстановленный тестовый бинарник создаёт completion marker; родитель проверяет marker и успешный exit status.
- Тест исполняется с root privileges, поскольку production guard требует root:root executable. В CI это обеспечивается `sudo -n`; восстановление дерева выполняется с `require_root_owner=true`.
- **Коммиты:** `dfc444c981e25e497133d25e852066f2d87ecd42` — интеграционный тест; `ded02ac41663d8115ce9c2f101185ec84eb08fa4` — rustfmt.
- **CI:** полный Rust Core workflow #3479, run ID `51898012735`, commit `ded02ac41663d8115ce9c2f101185ec84eb08fa4` — **success**, 34 из 34 шагов. В логе подтверждён конкретный тест `tx02_rollback_reexecutes_restored_binary_after_live_executable_is_replaced ... ok`; Rust Core suite: **462 passed, 0 failed, 1 ignored**. Runtime E2E и host-state preservation также завершились успешно.
- **Граница доказательства:** тест выполняет реальную замену plugin tree и OS-level exec восстановленного файла, но не запускает весь `recover_rollback()` вместе с systemd, config migration и управлением satellites. Сквозная транзакционная проверка остаётся в E2E-01; настоящий systemd, power-loss и VPS acceptance этим тестом не подтверждаются.
- **VPS:** не запускался и не изменялся.

## Реализованные этапы (добавлено 2026-12-26)

### CFG-01 — совместимость условного базового формата конфигурации с первым поколением Rust 1.1

**Статус: закрыто по критериям кода и CI.**

- Для тестового условного формата поколения 1 миграция в первое фактическое поколение Rust 1.1 выводит отсутствующее поле `initialized` из сохранённых DNS listener: если заданы оба адреса UDP/TCP, устанавливается `true`; если оба отсутствуют/пусты — `false`. Это заранее заданный контракт обратной совместимости, а не миграция с реально выпущенного Rust 1.0.
- Явно присутствующее значение `initialized` не переопределяется. Несогласованная конфигурация отклоняется штатной валидацией, а исходный `config.json` остаётся нетронутым.
- Добавлен fixture `defaults/config.json` из исторического commit `c2b5a134`, в котором DNS-порты присутствуют, а поля `initialized` и `config_generation` ещё нет. Fixture подтверждает содержимое файла в той ревизии, но не является конфигом, созданным рабочим Rust-релизом поколения 1.
- Тесты покрывают миграцию этого fixture с сохранением DNS-портов и backup исходника, миграцию конфига без DNS listeners в неинициализированное состояние, а также отказ при явно заданном `initialized=false` с портами без замены исходного файла.
- `config-schema.json` описывает операцию миграции и правило вывода `initialized`; сообщение `scripts/plugin-management.sh` объясняет, что legacy-конфигурация мигрируется при обновлении, а не ручной инициализацией.
- Атомарная запись мигрированного файла и резервное копирование `config.json.gen-1.bak` сохранены; суффикс `gen-1` обозначает условный формат/контракт, а не установленный Rust-релиз 1.0.
- Проверка: GitHub Actions run [#3493](https://github.com/agentnht/doh-health-monitor/actions/runs/51902530354) — **success**; включая Rust Core tests, сборку и проверку ZIP, runtime E2E и host-state preservation.
- VPS и реальная установка не использовались; приёмка на настоящем systemd/LucX остаётся отдельной эксплуатационной проверкой.


### TX-05 — фиксация совместимого legacy state v1 (частичный этап)

**Статус:** контракт v1 зафиксирован тестами; TX-05 остаётся открытым до проверки предыдущим бинарником.

- Сверены определения `InstalledState`, `ServiceState` и `UpdateState` с кодом базового аудиторского commit `872b80369371854c086db3e791f40fa4fe92dc91`. Состав и типы полей совпадают.
- Существующие `installed-state.json` и `update-state.json` сохранены без новых полей и без version envelope: предыдущие читатели используют `deny_unknown_fields`, поэтому изменение JSON shape несовместимо с rollback.
- В `transaction.rs` добавлены замороженные структуры прежней схемы v1 и тест `tx05_state_v1_is_bidirectionally_compatible_with_frozen_previous_schema`. Он проверяет оба направления: JSON от текущих writers принимается frozen v1 reader; JSON от frozen v1 writer читается текущими readers.
- **CI:** Telegram bot development workflow #3497, run ID `51912748397`, commit `b49e8fdee437ca092f7fdb90040452160d946959` — **success**. В Rust Core suite тест TX-05 прошёл; итог: **465 passed, 0 failed, 1 ignored**. Management broker: 14 passed; Telegram bot: 17 passed. Полная сборка ZIP, runtime E2E и host-state preservation также завершились успешно.
- **Граница доказательства:** frozen v1 reader повторяет условный state-контракт из экспериментальной ревизии `872b803`, но не является reader-ом предыдущего выпущенного Rust-бинарника. Такого Rust-релиза до текущего поколения не существовало. Поэтому сценарий `new writer → previous supported Rust binary reader` пока не имеет реального предыдущего Rust-артефакта и не может считаться проверенным.
- **Дальше:** установить точный previous supported artifact и добавить CI-интеграцию, которая запускает именно его для чтения state, созданного новой версией. До этого TX-05 остаётся открытым.
- **VPS:** не запускался и не изменялся.


#### TX-05 — уточнение предыдущего поддерживаемого артефакта (2026-12-26)

- Проверена официальная release-цепочка репозитория: `main` документирует релиз `v3.2.0`, а `.github/workflows/release.yml` собирает пакет через Go (`setup-go`, `go build`), не через Rust Core.
- В теге `v3.1.2` отсутствует `rust-core/Cargo.toml`; следовательно, предыдущий официальный Go-релиз не содержит Rust Core и не является бинарником, который может читать `installed-state.json` / `update-state.json` по Rust-контракту. До текущего поколения не было рабочего Rust-релиза.
- Commit `872b80369371854c086db3e791f40fa4fe92dc91` содержит экспериментальный Rust Core и совпадающую схему state v1. Это исходная ревизия для проверки reader-контракта, а не выпущенный или развёрнутый Rust-релиз.
- Поэтому нельзя честно заявить, что найден «предыдущий поддерживаемый бинарник Rust Core». Проверка бинарника, собранного из `872b803`, относится только к совместимости с экспериментальной Rust-ревизией (*experimental Rust revision compatibility*), а не к совместимости с предыдущим официальным release.
- TX-05 остаётся открытым. До появления предыдущего поддерживаемого Rust Core release фактический критерий rollback между поддерживаемыми релизами не имеет применимого предыдущего Rust-артефакта.

#### TX-05 — repository-pinned baseline state reader (2026-12-26)

- Baseline reader сохранён непосредственно в текущей ветке репозитория: `tests/fixtures/tx05/baseline-reader/`. В составе — самостоятельный Cargo crate, исходник reader-а и `BASELINE.md` с происхождением контракта.
- В fixture перенесены структуры `InstalledState`, `ServiceState`, `UpdateState` с `deny_unknown_fields`, а также поведение `read_json()`, `read_installed_state()` и `read_update_state()` из `rust-core/src/transaction.rs` экспериментального commit `872b80369371854c086db3e791f40fa4fe92dc91`.
- Специализированный workflow собирает reader из checkout текущей ветки, затем тест текущего Rust Core записывает оба state-файла штатными writer-функциями и передаёт их отдельному baseline executable. Проверяются декодированные значения полей обеих структур и вложенного `ServiceState`.
- Workflow больше не делает `git worktree add`, не получает исторический commit, не модифицирует исторический исходный код и не использует Actions artifacts или логи прошлых запусков. SHA указан только для provenance.
- Обычный Rust Core suite сохраняет этот тест в ignored-наборе; специализированный workflow запускает его явно. Baseline crate отдельно проходит `cargo fmt --check`, Clippy с `-D warnings` и build.
- **Граница доказательства:** fixture воспроизводит замороженный reader-контракт экспериментальной, никогда не выпущенной и не развёрнутой Rust-ревизии. Это проверка текущих writers против закреплённой схемы чтения, а не совместимость с предыдущим поддерживаемым production Rust release. TX-05 остаётся открытым до появления такого предыдущего релиза и проверки его неизменённого reader-а.
- **VPS:** не запускался и не изменялся.

#### TX-05 — эксперимент с конфигурационной совместимостью собранных артефактов (2026-12-26)

- Для изолированного эксперимента временное поле `tx05_compat_probe: "new-writer-v1"` было добавлено в `defaults/config.json` и синхронизированный `examples/config.example.json`; новый Rust reader принимал и отбрасывал маркер при сериализации.
- Собран новый ZIP из текущей ветки: Telegram bot development workflow #3508, run ID `51928048479`, commit `5f17113d74045c21c7b7b46eec758e953c413cd8` — **success**, все 30 шагов; артефакт `doh-health-monitor-v3.2.0-linux-amd64`, ID `17904447340`.
- В качестве старого бинарника использован уже существовавший артефакт предыдущей сборки, без пересборки. В изолированном каталоге ему передан полный `defaults/config.json` из нового writer с тестовым полем. Старый бинарник завершился с кодом 1: `unknown field "tx05_compat_probe" in config`.
- Новый бинарник из артефакта #3508 получил тот же полный JSON, принял конфигурацию и перешёл в `SETUP_REQUIRED initialized=false`; тестовый процесс остановлен timeout после 8 секунд. Ошибок разбора JSON/конфигурации не было. Предупреждения `systemctl` обусловлены отсутствием systemd в тестовом контейнере и не влияют на вывод о разборе конфигурации.
- Специализированный TX-05 workflow #11, run ID `51928048468`, также завершился **success**; его job собрал инструментированный executable из экспериментального исходного commit `872b803` и выполнил readback state через функции `read_installed_state()` и `read_update_state()` этой ревизии. Это проверка совместимости с зафиксированным baseline reader-контрактом, не запуск неизменённого бинарника выпущенного или развёрнутого Rust-релиза.
- **Граница доказательства:** искусственный маркер доказывает реакцию бинарников на неизвестное поле конфигурации. Это не тест чтения `installed-state.json` / `update-state.json` и не закрывает TX-05. Старый официальный v3.2.0 артефакт относится к Go release-цепочке; он не является предыдущим Rust Core release.
- После эксперимента тестовый маркер, его временная parser-логика и тесты удалены из `rust-core/src/config.rs`, `defaults/config.json` и `examples/config.example.json`. Артефакт #3508 сохранён в GitHub Actions как экспериментальный результат; он не является кандидатом на выпуск.
- **Итог:** реакция собранных Go- и экспериментального Rust-бинарников на неизвестное поле воспроизведена; TX-05 остаётся открытым до корректного readback state-файлов неизменённым предыдущим поддерживаемым Rust Core бинарником.
- **VPS:** не запускался и не изменялся.


## Уточнение модели поколений Rust и конфигурации (2026-12-26)

- **Поколение 1 / условный формат 1.0 — виртуальная базовая модель.** Оно было введено проектом заранее как тестовый контракт для проверки будущих изменений конфигурации и обратной совместимости. Рабочего тестового или production-релиза Rust поколения 1.0 не существовало.
- **Поколение 1.1 — первое фактически реализованное поколение Rust и, следовательно, первое реальное поколение Rust в проекте.** Номер 1.1 сохраняется как обозначение версии/схемы, но не означает, что до него был выпущен или развёрнут Rust 1.0.
- **VPS:** Rust-версия ещё ни разу не запускалась на VPS. Не существует фактического production-конфига или state, записанного Rust-поколением 1.0 либо 1.1 на VPS.
- **CFG-01:** сценарий «поколение 1 → 1.1» — синтетическая проверка миграции от условного базового формата к первому реальному Rust-поколению. Исторический fixture из commit `c2b5a134` — это исходный файл конкретной ревизии, но не свидетельство существования Rust-релиза 1.0.
- **TX-05:** обозначение legacy state v1 также относится к заранее зафиксированному совместимому контракту/схеме. Проверка reader-кода из `872b803` не доказывает совместимость с ранее развёрнутым Rust production-релизом: эта экспериментальная Rust-ревизия не была таким релизом.
- **Терминология:** использовать «условное/виртуальное поколение 1», «синтетический legacy-формат» и «первое фактическое поколение Rust 1.1». Не использовать формулировки «предыдущий Rust-релиз 1.0», «исторический production Rust 1.0» или «конфиг, созданный предыдущим Rust-релизом».
- Будущая проверка обратной совместимости должна опираться на реально выпущенный и поддерживаемый предыдущий Rust-артефакт, когда такой артефакт появится. До этого синтетические проверки остаются превентивными тестами контрактов.

## Контрольная точка CI #3549 — LOG-01, реализация событий (2026-12-26)

- **Какой шаг:** подэтап LOG-01 — реализация структурированных lifecycle-событий в update pipeline в `rust-core/src/transaction.rs` (UPDATE_BEGIN, этапы остановки/установки/миграции/запуска/readiness/commit и rollback).
- **Проверка:** GitHub Actions run [#3549](https://github.com/agentnht/doh-health-monitor/actions/runs/51912748397) для commit `00905746608de0243e6bc348b8ec84df18e14e0d` завершился **success**. В этом commit были применены rustfmt-исправления к реализации событий; сам запуск включал полный job Telegram bot development, включая Rust Core package build/tests, Clippy, runtime E2E и host-state preservation.
- **Что засчитано:** реализация событий на уровне update pipeline и прохождение CI для соответствующего commit.
- **Что не засчитано:** LOG-01 в целом ещё не закрыт. Требуется отдельное доказательство, что события действительно попадают в ожидаемый `plugin.log`/journald маршрут и по фактическому журналу можно восстановить последовательность update/rollback. Unit-тест формирования сообщений сам по себе этого не доказывает.
- **Граница доказательства:** CI #3549 не проверяет последующие изменения TX-05 (repository-pinned baseline reader/workflow) и последующий rustfmt commit `4033b431911cf77a76be5a5b6e84fe17f4cee695`.

## Результаты повторной проверки CI после TX-05 baseline reader (2026-12-26)

- **Основной CI #3566:** [run 52001346981](https://github.com/agentnht/doh-health-monitor/actions/runs/52001346981), commit `4033b431911cf77a76be5a5b6e84fe17f4cee695` — **success**. Job `telegram-bot` завершился успешно; Rust Core suite: **471 passed, 0 failed, 2 ignored**; management broker: **14 passed**; Telegram bot: **17 passed**. Сборка полного plugin ZIP, runtime E2E и host-state preservation также завершились успешно. Предыдущий fmt failure #3565 исправлен и на #3566 не воспроизвёлся.
- **TX-05 baseline reader #4:** [run 52001346977](https://github.com/agentnht/doh-health-monitor/actions/runs/52001346977), тот же commit — **success**. Baseline crate прошёл `cargo fmt --check`, Clippy с `-D warnings` и build; интеграционный тест `tx05_baseline_reader_reads_current_writer_state` прошёл (**1 passed**). Он проверяет текущие state writers против repository-pinned frozen reader.
- **Статус TX-05:** остаётся открытым по исходному критерию совместимости с предыдущим поддерживаемым Rust production release. Такого предыдущего Rust release пока нет; успешный baseline-reader тест подтверждает только закреплённый экспериментальный контракт, не совместимость между двумя выпущенными Rust-релизами.
- **Статус LOG-01:** реализация событий прошла CI; проверка фактического маршрута событий в `plugin.log`/journald и восстановление последовательности по реальному журналу всё ещё не выполнены. LOG-01 целиком не закрыт.
- Оба запуска относятся к commit `4033b431...`. Последующие изменения только документации, включая эту запись, не меняют исходный код и отдельного Rust CI не требуют.


## BK-01 / TEST-01 — расширение поведенческих проверок backup helper (2026-12-26)

- В `scripts/test-plugin-backup.sh` добавлены реальные отказные сценарии: symlink вместо `build-manifest.json`, symlink вместо каталога `backup/` и отсутствие `jq` в PATH.
- Проверяется, что symlinked backup directory не позволяет записать архив за пределами plugin root, а отказные сценарии не удаляют или не подменяют ранее созданный валидный архив. Для отсутствующего `jq` дополнительно проверяется, что helper не создаёт временных файлов.
- Сам helper запускается из полного package build/test на staged-копии, то есть проверяется именно файл, который попадёт в ZIP, а не только исходник репозитория.
- **Полный CI #3567:** [run 52002472817](https://github.com/agentnht/doh-health-monitor/actions/runs/52002472817), commit `d0ab8e0fc998cb6242f9ac296b2aa92826b545de` — **success**. В job подтверждена строка `Plugin backup behavioral tests passed.`; полный Rust Core/package workflow, runtime E2E и host-state preservation завершились успешно.
- **TX-05 workflow #8:** [run 52002472820](https://github.com/agentnht/doh-health-monitor/actions/runs/52002472820), тот же commit — **success**; это независимый baseline-reader workflow, не дополнительное доказательство BK-01.
- **Статус BK-01:** исправление и поведенческий CI-контракт подтверждены. Этап 1 по BK-01/TEST-01 закрыт на уровне кода и CI; проверка фактического backup на целевой LucX-системе остаётся эксплуатационным критерием и не выполнялась. VPS не использовался и не изменялся.


### CFG-01 — inference `initialized` при чтении синтетического поколения 1 (2026-12-26)

- При прямом чтении legacy JSON без поля `initialized` `Config::from_json()` теперь выводит состояние только для условного поколения `1`: оба DNS listener адреса заданы — `initialized=true`; иначе `false`.
- Явно записанное значение `initialized` всегда сохраняется и проходит обычную валидацию; несовместимое сочетание (например, `false` при заданных DNS listeners) отклоняется. Для поколения `1.1` inference не применяется.
- Добавлены три parser regression tests: inference по обоим listeners, отсутствие обоих listeners и приоритет явного значения. Существующая транзакционная миграция `1 → 1.1` продолжает отдельно создавать backup, добавлять `initialized` только при отсутствии поля, устанавливать generation `1.1` и валидировать результат до atomic write.
- **Основной CI #3569:** [run 52003694752](https://github.com/agentnht/doh-health-monitor/actions/runs/52003694752), commit `3caab4912dcf7a810c5d58b97c763649fb3a9b88` — **success**. Rust Core: **474 passed, 0 failed, 2 ignored**; management broker: **14 passed**; Telegram bot: **17 passed**, integration feature: **18 passed**. В логах явно подтверждены все три новых теста. Полная сборка ZIP, Clippy, runtime E2E и host-state preservation завершились успешно.
- **TX-05 workflow #9:** [run 52003694747](https://github.com/agentnht/doh-health-monitor/actions/runs/52003694747) — **success**; это независимый baseline-reader workflow и не является доказательством CFG-01.
- **Статус CFG-01:** синтетическая миграция virtual generation `1` в первое фактическое Rust generation `1.1` закрыта на уровне кода и CI. Это не миграция с ранее выпущенного Rust production-релиза: такого релиза не было. VPS не использовался.


### TX-01 — дополнительные сценарии восстановления plugin root и подтверждение CI (2026-12-27)

- Исправлено копирование snapshot при восстановлении: проверка root:root теперь корректно передаётся через рекурсивное копирование, а тестовый режим без требования root-владельца не теряет это свойство на вложенных файлах. Обычные production-вызовы по-прежнему требуют root ownership.
- Расширен тест staged_plugin_restore_preserves_runtime_state_and_resumes_interrupted_swaps: проверяются возобновление после подготовки полного staging-набора до ротации live tree, повторное построение staging после частичной очистки и завершение очистки после публикации восстановленного executable.
- **CI #3575:** run ID 52007337927, commit e5b17068742d3e45ebdd26af18713b726c30165a — **success**; исправление копирования snapshot прошло основной Rust Core workflow.
- **CI #3578:** run ID 52009427746, commit 5bde1888640191f123fbb229badf8df96adec1ba — **success**. Rust Core: cargo fmt --check и Clippy прошли; тесты — **474 passed, 0 failed, 2 ignored**. Тест staged_plugin_restore_preserves_runtime_state_and_resumes_interrupted_swaps завершился успешно. Полный workflow, runtime E2E и host-state preservation также прошли.
- **Граница доказательства:** fault-injection тесты моделируют прерывание процесса между файловыми операциями; они не являются испытанием внезапного отключения питания или повреждения файловой системы. Настоящий systemd acceptance и VPS-проверка не выполнены.
- **Результат:** доказательная база частичного исправления TX-01 расширена; TX-01 остаётся открытым до выполнения оставшихся power-loss/filesystem и эксплуатационных acceptance-критериев. VPS не запускался и не изменялся.


### SYS-01 — ограничение времени и безопасный запуск systemctl (2026-12-27)

**Статус:** реализация и unit/regression tests прошли полный CI; эксплуатационное подтверждение на настоящем systemd не выполнено.

- Вызовы больше не ищут `systemctl` через изменяемый `PATH`. Используются фиксированные исполняемые пути `/usr/bin/systemctl` и `/bin/systemctl` с проверкой regular executable.
- Все команды запускаются через общий runner с `stdin= null`, отдельными stdout/stderr и жёстким deadline: 30 секунд для обычных команд, 5 секунд для probe `--version`. Timeout и ненулевой exit status возвращают разные диагностические ошибки; при timeout дочерний процесс завершается и ожидается.
- `service_is_active` и `service_restart_count` переведены на общий runner; прямых `Command::new("systemctl")` вызовов не осталось.
- Тест `sys01_systemctl_runner_distinguishes_success_failure_and_timeout` проверяет успешный ответ, ошибку с диагностикой D-Bus, timeout и отсутствующий executable.
- **CI:** основной workflow #3581, run ID `52011686212`, commit `c9aac42a54ceedb613f5ffab6fbeb173ca93b0d1` — **success**. Отдельный job `Rust Core formatting` и основной `telegram-bot` job завершились успешно; в основном job прошли TX-05 format/Clippy/build/read test, полный package build, runtime E2E, host-state preservation и artifact upload.
- **Граница доказательства:** unit test моделирует недоступный D-Bus сообщением fake executable; он не проверяет реальный D-Bus, поведение настоящего systemd или таймаут зависшего systemd manager. Эти критерии относятся к SYS-02 и disposable VM.
- **Результат:** SYS-01 закрыт на уровне реализации и CI. Общий допуск `SYS-01/SYS-02` к VPS остаётся открытым до проверки настоящего systemd. VPS не использовался и не изменялся.


### TX-03 — повторяемый rollback при временном отказе daemon-reload (2026-12-27)

- Внешний recovery получил инъецируемую операцию systemd reload. Production path использует `run_systemd_daemon_reload()`, который проверяет доступность systemctl, запускает `daemon-reload` и маркирует отказ как retryable rollback error.
- Регрессионный сценарий `tx03_external_recovery_preserves_readiness_retry_checkpoint` теперь выполняет две реальные попытки recovery в рамках теста: первая получает искусственный отказ daemon-reload, проверяет сохранённый `rollback_pending` / `rollback_retry_pending` и восстановленные старые plugin/host markers; вторая повторяет recovery, успешно выполняет reload callback и завершает cleanup. Callback подтверждён двумя вызовами.
- Отдельный тест `tx03_daemon_reload_failure_keeps_rollback_pending_for_retry` также прошёл. В полном Rust Core suite подтверждены readiness retry тесты `tx03_readiness_failure_allows_one_durable_restart_retry` и сценарии внешнего recovery.
- **CI #3584:** [run 52013533649](https://github.com/agentnht/doh-health-monitor/actions/runs/52013533649), commit `f12c28d959dbeb7a964f08f31b694a37fecb3620` — **success**. Независимый job Rust Core formatting прошёл. Основной job завершился успешно: Rust Core **475 passed, 0 failed, 2 ignored**; TX-05 format/Clippy/build/test прошли; Telegram checks, Clippy и integration tests прошли; собран и загружен plugin ZIP; runtime E2E и host-state preservation прошли.
- **Граница доказательства:** отказ daemon-reload симулирован callback, а не настоящим systemd/D-Bus. Этот результат доказывает сохранение checkpoint и повторяемость внешнего recovery на тестовом уровне, но не закрывает политику классификации всех readiness/irrecoverable failures, настоящий systemd acceptance или полный E2E всей транзакции.
- **Результат:** закрыт конкретный под-сценарий retry после временного daemon-reload failure на уровне кода и CI. TX-03 остаётся открытым до завершения остальных критериев. VPS не использовался и не изменялся.


### TX-03 — классификация readiness failures и durable retry policy (2026-12-27)

- Проверки readiness объединены в `verify_update_readiness()`: при ошибке решение о повторе/rollback сохраняется в `update-state.json` до завершения процесса.
- **Retryable:** недоступный HTTP health endpoint, ещё не активная ранее управляемая satellite-служба и ещё не созданный management broker socket. Первый такой сбой оставляет `starting/readiness_pending`; `startup_gate()` durably переводит его в `readiness_retry` и разрешает ровно одну повторную попытку после перезапуска.
- **Terminal:** рост `NRestarts` у ранее активных Bot/Broker, невозможность получить исходный/текущий счётчик перезапусков и превышение таймаута ожидания oneshot cleanup/backup. Такой сбой сразу сохраняет `rollback_pending/readiness_failed`. Повторный retryable сбой после уже заявленной попытки также переводит транзакцию в `rollback_pending/readiness_failed`.
- Добавлен тест `tx03_readiness_failure_classification_controls_retry_and_rollback`: проверяет сохранение первой retryable ошибки, durable claim единственной попытки, перевод повторного retryable сбоя в rollback и немедленный rollback для terminal ошибки. Существующий `tx03_readiness_failure_allows_one_durable_restart_retry` также прошёл.
- **CI #3587:** [run 52014678276](https://github.com/agentnht/doh-health-monitor/actions/runs/52014678276), commit `895c8b73b8c1c963207256be1262998d201698e1` — **success**. Независимый `Rust Core formatting` job прошёл; основной job завершился успешно. Rust Core: **476 passed, 0 failed, 2 ignored**; TX-05 checks, Telegram tests/Clippy, package ZIP build, runtime E2E, host-state preservation и artifact upload также прошли.
- **Граница доказательства:** классификация и durable state transitions проверены unit/regression tests; реальные systemd состояния, NRestarts, socket lifecycle и тайминги oneshot не проверялись на disposable VM. Полный E2E transactional rollback остаётся отдельным критерием E2E-01.
- **Результат:** readiness classification и единственная retry policy реализованы и подтверждены CI. TX-03 остаётся открытым до полного transactional E2E и проверки на настоящем systemd. VPS не использовался и не изменялся.


### E2E-01 — расширение проверки повторного rollback config и systemd units (2026-12-27)

- В тесте `tx03_external_recovery_preserves_readiness_retry_checkpoint` расширен сценарий повторного внешнего recovery после искусственного отказа `daemon-reload`: кроме plugin root и host libexec, проверяются два systemd unit-файла (Bot и Broker) и backup конфигурации.
- После первой неудачной попытки проверяется checkpoint: старые plugin/host/unit файлы уже восстановлены, а новая конфигурация ещё не заменена backup-копией. Состояние остаётся `rollback_pending/rollback_retry_pending`.
- После второй попытки, когда injected reload callback начинает возвращать успех, проверяется завершение rollback: конфигурация восстановлена из `config.json.gen-1.bak`, оба unit-файла и остальные markers содержат старые значения, installed state указывает на предыдущий build/release/generation, а update state — `rolled_back/rollback_complete`.
- **CI #3590:** [run 52015744970](https://github.com/agentnht/doh-health-monitor/actions/runs/52015744970) — Rust Core formatting и основной workflow прошли для первого варианта сценария с config backup и одним unit-файлом.
- **CI #3591:** [run 52016959821](https://github.com/agentnht/doh-health-monitor/actions/runs/52016959821), commit `98eab578f4ff02e430c3afa45a626b1bc39d7a30` — оба job завершились **success**: отдельный `Rust Core formatting` и основной `telegram-bot`. В основном job прошли TX-05 format/lint/build/test, Rust Core/Telegram проверки и Clippy, package ZIP, runtime E2E, host-state preservation и artifact upload.
- **Граница доказательства:** отказ systemd reload вводится тестовым callback; это не запуск настоящего systemd/D-Bus. Тест напрямую выполняет внешний recovery helper, а не весь production update pipeline от начала установки до readiness failure и rollback. Не проверены также все host/runtime объекты и фактические состояния служб/timers.
- **Результат:** подтверждён дополнительный под-сценарий повторного rollback с отложенным восстановлением config и двумя managed units. E2E-01 остаётся открытым до сквозного transactional E2E с readiness failure и проверкой полного набора восстановленного состояния; SYS-02/настоящий systemd остаётся отдельным критерием. VPS не использовался и не изменялся.


### TX-03 / E2E-01 — аудит полноты результатов CI #3592–#3598 (2026-12-27)

- **CI #3592:** [run 52018318070](https://github.com/agentnht/doh-health-monitor/actions/runs/52018318070), commit `3773995f76001ed98b8111eb22c68f8eda9ec993` — оба job (Rust Core formatting и основной workflow) **success**. Внешний rollback recovery дополнен проверкой удаления пяти systemd unit-файлов, отсутствующих в last-good snapshot: они отсутствуют как после первой попытки с ошибкой daemon-reload, так и после успешного повторного recovery. Rust Core: **476 passed, 0 failed, 2 ignored**; Clippy, TX-05, ZIP, runtime E2E, host-state preservation и artifact upload прошли.
- **CI #3593:** [run 52019265309](https://github.com/agentnht/doh-health-monitor/actions/runs/52019265309) — неуспешная попытка из-за независимой проверки Rust Core formatting; основной job был заблокирован зависимостью от formatting. Исправление форматирования внесено перед #3594.
- **CI #3594:** [run 52019319927](https://github.com/agentnht/doh-health-monitor/actions/runs/52019319927), commit `acb1afbf92197df23887634d0eb8ce81b4f9d010` — formatting и основной workflow **success**. В тесте внешнего recovery заменён флаг управления службами на инъецируемые capture/stop/start callbacks. Проверяется, что перед daemon-reload останавливается фактически активный набор Bot/Broker, а после успешного продолжения rollback восстанавливается сохранённое прежнее состояние: Bot активен, Broker неактивен, cleanup timer активен, backup timer неактивен. При искусственном отказе daemon-reload start callback не вызывается; после повторной попытки callback запуска получает именно сохранённую маску служб/timer. Rust Core: **476 passed, 0 failed, 2 ignored**; основной workflow и остальные проверки прошли.
- **CI #3595:** [run 52020524837](https://github.com/agentnht/doh-health-monitor/actions/runs/52020524837) — cancelled при появлении следующего commit; не засчитывается как успешная проверка.
- **CI #3596:** [run 52020540407](https://github.com/agentnht/doh-health-monitor/actions/runs/52020540407) — неуспешная попытка форматирования нового тестового сценария; исправлена до #3597.
- **CI #3597:** [run 52020606008](https://github.com/agentnht/doh-health-monitor/actions/runs/52020606008), commit `f7f790bbe92a482ab03f808dbcfa25d68130a9be` — оба job **success**. Добавлена проверка fail-closed при ошибке восстановления служб после восстановления файлов, config и installed state: state становится `rollback_failed/manual_recovery_required`, предыдущие данные уже восстановлены, но service activation failure не маскируется как успешный rollback. Rust Core: **476 passed, 0 failed, 2 ignored**; Clippy, ZIP, runtime E2E, host-state preservation и artifact upload прошли.
- **CI #3598:** [run 52022137143](https://github.com/agentnht/doh-health-monitor/actions/runs/52022137143), commit `d61dd588a959ef9d3bf70e1fbdbef914eb2e965b` — оба job **success**. Добавлен обратный fail-closed сценарий: если stop callback завершается ошибкой до начала rollback, сохраняется `rollback_failed/manual_recovery_required`; start callback не вызывается, plugin root, host libexec, systemd units, config и installed state остаются в текущем (новом) состоянии. Rust Core: **476 passed, 0 failed, 2 ignored**; Clippy, ZIP, runtime E2E, host-state preservation и artifact upload прошли.
- **История попыток:** #3593 и #3596 — реальные неуспешные formatting runs; #3595 — cancelled; исправленные проверки подтверждены последующими #3594 и #3597. Эти результаты не удаляются и не выдаются за успешные прогоны.
- **Граница доказательства:** service/timer состояния и ошибки stop/start представлены тестовыми callbacks. Проверки доказывают порядок вызовов, сохранение данных и fail-closed state transitions, но не поведение настоящего systemd/D-Bus и не сквозное выполнение production update pipeline на disposable VM.

### TX-03 / E2E-01 — отказ stop/start services и fail-closed terminal state (2026-12-27)

- В расширенном тесте `tx03_external_recovery_restores_plugin_host_config_and_installed_state` проверяется отказ остановки Bot/Broker до начала восстановления: recovery возвращает injected stop failure, сохраняет `rollback_failed/manual_recovery_required`, не запускает start callback и не меняет plugin root, host libexec, systemd unit files, config или installed state.
- В предыдущем CI #3597 тот же тест подтвердил fail-closed поведение при отказе активации служб после восстановления файловой системы/config/installed state: состояние становится `rollback_failed/manual_recovery_required`; restored state остаётся на предыдущей версии.
- **CI #3598:** [run 52022137143](https://github.com/agentnht/doh-health-monitor/actions/runs/52022137143), commit `d61dd588a959ef9d3bf70e1fbdbef914eb2e965b` — **success**. Rust Core formatting и основной job прошли; Rust Core suite: **476 passed, 0 failed, 2 ignored**. TX-05, Clippy, package ZIP, runtime E2E, host-state preservation и artifact upload также прошли.
- Добавлены assertions, что повторный внешний recovery после terminal stop/start failure немедленно отклоняется по `rollback_failed`, не повторяет stop/start callbacks и не меняет состояние файлов/config. Первый запуск **CI #3599** ([run 52022960423](https://github.com/agentnht/doh-health-monitor/actions/runs/52022960423), commit `082a61bc3bf65c1e5a7057c9757fca42c4c5d949`) прошёл отдельный Rust Core formatting, но основной Rust Core suite завершился **475 passed, 1 failed, 2 ignored**: тестовое ожидание newline в config было ошибочно задано как буквальные `\\n`. Это ошибка нового assertion, а не production rollback code.
- Исправлено ожидание реального перевода строки в commit `e5403700b9306a7836c33c685020c606b4678fbe`. **CI #3600:** [run 52023274134](https://github.com/agentnht/doh-health-monitor/actions/runs/52023274134), commit `e5403700b9306a7836c33c685020c606b4678fbe` — оба job (`Rust Core formatting` и основной `telegram-bot`) завершились **success**. В полном Rust Core suite: **476 passed, 0 failed, 2 ignored**; тест `tx03_external_recovery_restores_plugin_host_config_and_installed_state` прошёл, включая проверки повторного вызова после terminal stop/start failure. TX-05, ShellCheck, Telegram checks/Clippy/integration, полный ZIP build, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload также прошли. Best-effort benchmark завершился success, поэтому report о недоступном benchmark был штатно skipped.
- **Граница доказательства:** service stop/start и daemon-reload представлены тестовыми callbacks, а не настоящим systemd/D-Bus. Это не сквозной запуск полного production update→readiness failure→rollback; не проверены реальные service/timer состояния на disposable VM.
- **Результат:** fail-closed реакция на stop/start failure подтверждена CI #3597/#3598. Запрет повторного автоматического recovery после terminal failure подтверждён #3600. TX-03 и E2E-01 остаются открытыми; VPS не использовался и не изменялся.

### TX-03 / E2E-01 — межпроцессное продолжение внешнего rollback recovery (2026-12-27)

- Сценарий `tx03_external_recovery_restores_plugin_host_config_and_installed_state` теперь запускает recovery в отдельных дочерних OS-процессах того же тестового бинарника. Родительский процесс подготавливает файловое состояние и передаёт дочерним процессам пути и режим через environment.
- Первый дочерний процесс выполняет recovery с инъецированным отказом daemon-reload. Он завершается после ожидаемой ошибки; родитель проверяет, что durable state сохранил `rollback_pending/rollback_retry_pending`, старые plugin/host/unit/config markers восстановлены в предусмотренном checkpoint состоянии, а журнал service events содержит только первую stop-операцию.
- Второй, независимо запущенный дочерний процесс читает сохранённое состояние с диска и завершает rollback. Родитель проверяет последовательность событий `stop:3` → `stop:3` → `start:5`, подтверждающую повторную остановку фактически активных служб и восстановление сохранённой предыдущей service/timer маски. Проверяется итоговое восстановление config и installed state.
- Исправлено тестовое ожидание newline: проверка должна сопоставлять реальные переводы строк в event log, а не буквальные символы `\n`.
- **CI #3603:** [run 52071957546](https://github.com/agentnht/doh-health-monitor/actions/runs/52071957546) — отдельный job `Rust Core formatting` и основной `telegram-bot` job завершились **success**. Тест `tx03_external_recovery_restores_plugin_host_config_and_installed_state` прошёл; Rust Core suite: **476 passed, 0 failed, 2 ignored**. TX-05, Clippy, package ZIP, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload также прошли.
- **Граница доказательства:** process boundary и durable filesystem checkpoint проверяются реальными отдельными OS-процессами. Ошибка/успех daemon-reload и stop/start services остаются инъецированными callbacks; это не подтверждает поведение настоящего systemd/D-Bus. Тест запускает внешний recovery helper, а не полный production update pipeline от начала установки через readiness failure до rollback.
- **Результат:** подтверждено продолжение rollback recovery после завершения одного процесса и запуск восстановления отдельным процессом на уровне Rust Core CI. TX-03 и E2E-01 остаются открытыми до сквозного production transactional E2E и проверки на настоящем systemd/disposable VM. VPS не использовался и не изменялся.


### TX-03 — межпроцессное сохранение решения startup-gate о единственной readiness retry (2026-12-27)

- Вынесено решение pending startup state в `startup_gate_pending_action()`, которое используется production `startup_gate()`: если durable retry ещё не заявлен, фиксируется `readiness_retry` и возвращается `RetryReadiness`; если retry уже использован и update остаётся pending, выбирается `Rollback`. Для не-pending/terminal состояний helper возвращает `None`, чтобы сохранить существующую обработку статусов в `startup_gate()`.
- Добавлен тест `tx03_startup_gate_retry_checkpoint_survives_process_restart`: первый дочерний OS-процесс читает состояние `starting/readiness_pending`, заявляет единственную retry и сохраняет `starting/readiness_retry`; второй независимый процесс читает тот же файл и выбирает `Rollback`. Родитель проверяет сохранённый checkpoint после каждого процесса.
- **CI #3607:** [run 52073146090](https://github.com/agentnht/doh-health-monitor/actions/runs/52073146090) — отдельный Rust Core formatting job прошёл, но основной job завершился failure из-за Clippy `if_same_then_else` в одинаковых ветках нового теста. Это исторический неуспешный запуск.
- Исправлены одинаковые ветки тестовых assertions в commit `aebcc1da15a36bc64ae21c5c65e1d08c0cbf77dd`. **CI #3608:** [run 52074051501](https://github.com/agentnht/doh-health-monitor/actions/runs/52074051501) — Rust Core formatting и основной `telegram-bot` job завершились **success**. Тест `tx03_startup_gate_retry_checkpoint_survives_process_restart` прошёл; Rust Core: **477 passed, 0 failed, 2 ignored**. TX-05, Clippy, Telegram tests/integration, полный plugin ZIP, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload также прошли.
- **Граница доказательства:** два отдельных процесса проверяют durable выбор между retry и rollback через production-used helper, но тест не вызывает весь `startup_gate()` и не проверяет фактический возврат `StartupGate::RolledBack`/выполнение production rollback. Реальные systemd/D-Bus не задействованы; VPS не использовался.
- **Результат:** durable retry-vs-rollback decision подтверждён между перезапусками процесса на уровне helper и CI. TX-03/E2E-01 остаются открытыми до интеграционного теста полного `startup_gate()`/production transactional E2E и проверки на настоящем systemd/disposable VM.


### TX-03 / E2E-01 — startup-gate routing через полный control flow (2026-12-27)

- В startup_gate() выделен внутренний startup_gate_with_paths(data_dir, root, executable, recover). Публичный entry point передаёт production recover_rollback; тест может подставить recovery callback, сохраняя весь startup-gate control flow, включая durable retry claim, выбор rollback, обработку ошибки и результат StartupGate.
- Тест tx03_startup_gate_retry_checkpoint_survives_process_restart теперь вызывает startup_gate_with_paths() в двух отдельных дочерних OS-процессах: первый возвращает StartupGate::Continue { update_pending: true } и сохраняет starting/readiness_retry; второй проходит ветку rollback и возвращает StartupGate::RolledBack { executable }. В этом тесте recovery callback пока no-op: он подтверждает routing/return semantics, но не восстанавливает plugin/host/config и не запускает recover_rollback_with_paths().
- CI #3610: https://github.com/agentnht/doh-health-monitor/actions/runs/52074829800 — независимый formatting job прошёл, основной job завершился failure на Clippy needless_borrow после рефакторинга root в &Path. Rust Core tests до Clippy: 477 passed, 0 failed, 2 ignored; новый тест прошёл. Это исторический неуспешный запуск.
- Clippy correction: убраны лишние & в validate_manifest, snapshot_current и install_satellites внутри startup_gate_with_paths; сохранён &root в commit_after_ready, где root остаётся owned PathBuf.
- CI #3612: https://github.com/agentnht/doh-health-monitor/actions/runs/52075250503, commit d66174b53cc919c6591cd8c0c745bf9b9bb9f6e3 — оба job (Rust Core formatting и основной telegram-bot) завершились success. Тест tx03_startup_gate_retry_checkpoint_survives_process_restart прошёл; Rust Core: 477 passed, 0 failed, 2 ignored. TX-05, Clippy, Telegram tests/integration, полный plugin ZIP, runtime E2E, host-state preservation и artifact upload также прошли.
- Граница доказательства: startup gate теперь проверен как единый control flow между двумя процессами, но recovery callback в тесте no-op. Не доказано, что startup gate корректно интегрирует retryable failure из реального recover_rollback_with_paths() и повторный recovery; это следующий тестовый шаг. Реальный systemd/D-Bus и VPS не использовались.
- Результат: подтверждены production-used startup-gate routing и durable переход retry → rollback на уровне control flow. TX-03/E2E-01 остаются открытыми.


### TX-03 / E2E-01 — межпроцессная проверка retryable ошибки внутри startup-gate (2026-12-27)

- Тест `tx03_startup_gate_retry_checkpoint_survives_process_restart` расширен до трёх независимых дочерних OS-процессов, каждый из которых вызывает полный `startup_gate_with_paths()`:
  1. Первый процесс заявляет единственную readiness retry и возвращает `StartupGate::Continue { update_pending: true }`; на диске остаётся `starting/readiness_retry`.
  2. Второй процесс выбирает rollback; injected recovery callback возвращает retryable daemon-reload failure. Startup gate сохраняет `rollback_pending/rollback_retry_pending` и возвращает ошибку, не теряя возможность повторного восстановления.
  3. Третий процесс читает checkpoint, повторно выбирает rollback; injected success callback сохраняет `rolled_back/rollback_complete`, а startup gate возвращает `StartupGate::RolledBack { executable }`.
- Проверка исправила важный пробел теста: успешный callback теперь сам записывает terminal update state, поэтому assertion `rolled_back/rollback_complete` подтверждает реально сохранённое состояние, а не только возвращаемое значение startup gate.
- **CI #3613:** [run 52076536615](https://github.com/agentnht/doh-health-monitor/actions/runs/52076536615) — Rust Core formatting failure (rustfmt mismatch); основной job заблокирован.
- **CI #3614:** [run 52076584538](https://github.com/agentnht/doh-health-monitor/actions/runs/52076584538) — formatting success, основной job cancelled после следующего исправляющего commit; не засчитывается как полный успешный прогон.
- **CI #3615:** [run 52076798883](https://github.com/agentnht/doh-health-monitor/actions/runs/52076798883), commit `1cf23b2d8f6f81c71fcef1f8703a63ad1080a363` — оба job (`Rust Core formatting` и основной `telegram-bot`) завершились **success**. Тест `tx03_startup_gate_retry_checkpoint_survives_process_restart` прошёл; Rust Core: **477 passed, 0 failed, 2 ignored**. TX-05, Clippy, Telegram tests/integration, полный plugin ZIP, runtime E2E, host-state preservation и artifact upload также прошли.
- **Граница доказательства:** подтверждён durable переход состояния и routing полного startup-gate control flow через три процесса. Ошибка и успех recovery всё ещё вводятся тестовыми callbacks; тест не вызывает production `recover_rollback_with_paths()`, не выполняет фактическое восстановление plugin/host/config/unit state и не взаимодействует с настоящим systemd/D-Bus. VPS не использовался.
- **Результат:** startup gate сохраняет возможность повторного rollback после retryable ошибки и завершает его при следующем запуске на уровне state-machine/control-flow test. Следующий шаг — подключить к startup gate настоящий `recover_rollback_with_paths()` с подменёнными только внешними systemd/service callbacks, чтобы проверить реальную последовательность восстановления файлов, config и installed state между процессами. TX-03/E2E-01 остаются открытыми.


### TX-03 / E2E-01 — startup-gate и production rollback recovery между тремя процессами (2026-12-27)

- Тест `tx03_external_recovery_restores_plugin_host_config_and_installed_state` расширен до единой последовательности из трёх независимых дочерних OS-процессов, каждый вызывает полный `startup_gate_with_paths()`:
  1. Первый процесс получает `starting/readiness_pending`, фиксирует единственную readiness retry и возвращает `StartupGate::Continue { update_pending: true }`. Родитель проверяет `starting/readiness_retry`, отсутствие `rollback_attempted`, неизменённые новые plugin/host markers и отсутствие service/recovery events.
  2. Второй процесс выбирает rollback и вызывает настоящий production helper `recover_rollback_with_paths()` через `tx03_process_startup_gate_recover`. Реальные файловые/config/installed-state операции не подменяются. Инъецированный daemon-reload callback возвращает временную ошибку; сохраняется `rollback_pending/rollback_retry_pending`. Проверяются старые plugin/host markers, оба managed unit-файла, удаление пяти unit-файлов, отсутствующих в snapshot, восстановленный config checkpoint и остановка текущих служб.
  3. Третий процесс повторно входит в startup gate, снова вызывает production `recover_rollback_with_paths()` и завершает восстановление. Проверяются итоговые plugin/host/unit файлы, отсутствие лишних units, окончательное восстановление config и `installed-state.json` (`old-build`, release `1.0`, config generation `1.1`), а также `rolled_back/rollback_complete`.
- **CI #3617:** [run 52078488525](https://github.com/agentnht/doh-health-monitor/actions/runs/52078488525), commit `31a6ae27884241ab8e351c348edeb19d12a9c7dc` — оба job (`Rust Core formatting` и основной `telegram-bot`) завершились **success**. Тест `tx03_external_recovery_restores_plugin_host_config_and_installed_state` прошёл; Rust Core: **477 passed, 0 failed, 2 ignored**. TX-05, Clippy, Telegram tests/integration, полный plugin ZIP, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload также прошли.
- **Граница доказательства:** rollback использует production файловую/config/installed-state логику, но daemon-reload и stop/start services остаются инъецированными callbacks. Тест не запускает весь production update/install pipeline и не доказывает работу настоящего systemd/D-Bus. VPS не использовался.
- **Результат:** readiness retry, retryable rollback failure и возобновление настоящего rollback helper подтверждены через три отдельных процесса с durable filesystem/state checkpoint. TX-03/E2E-01 остаются открытыми до сквозного production update pipeline и проверки на disposable VM с настоящим systemd.

### TX-03 / E2E-01 — результаты CI #3620–#3626 и HTTP readiness probe (2026-12-27)

- **CI #3620:** [run 52079726311](https://github.com/agentnht/doh-health-monitor/actions/runs/52079726311) — после исправления pattern matching для режимов дочернего процесса оба job завершились **success**. Этот прогон подтвердил корректное выполнение трёхпроцессного сценария внешнего recovery, подготовленного предыдущими изменениями.
- **CI #3621:** [run 52081355206](https://github.com/agentnht/doh-health-monitor/actions/runs/52081355206), commit `38871cf58d9794bcf7cb21e8d723bf47b716f5d` — оба job (Rust Core formatting и основной `telegram-bot`) **success**. В сценарий добавлена вторая проверка недоступной HTTP readiness endpoint: после уже использованной единственной retry ошибка сохраняется как `rollback_pending/readiness_failed`, после чего startup gate начинает production `recover_rollback_with_paths()`; daemon-reload failure сохраняет retryable rollback checkpoint для следующего процесса.
- **CI #3622:** [run 52082300875](https://github.com/agentnht/doh-health-monitor/actions/runs/52082300875) — cancelled при появлении следующего commit; не засчитывается как успешная проверка.
- **CI #3623:** [run 52082334663](https://github.com/agentnht/doh-health-monitor/actions/runs/52082334663) — Rust Core formatting прошёл, основной job завершился **failure** в новом HTTP readiness test: тестовый сервер отправлял некорректно экранированные символы вместо CRLF, клиент не получал ожидаемый HTTP response (в логе — connection refused). Это ошибка тестового fixture, не production probe.
- **CI #3624:** [run 52082743150](https://github.com/agentnht/doh-health-monitor/actions/runs/52082743150) — cancelled при следующем исправлении; не засчитывается как успешный прогон. Промежуточная попытка широкого изменения escape-последовательностей была откатана/локализована, чтобы не менять посторонние fixtures.
- **CI #3625:** [run 52082757160](https://github.com/agentnht/doh-health-monitor/actions/runs/52082757160) — независимый Rust Core formatting job завершился **failure** из-за единственного rustfmt layout mismatch в вызове `write_all`; основной job был skipped по зависимости от formatting.
- **Исправление тестового сервера:** commit `d90250cf1f1920442104a9774bce988f8ede7071` применил только требуемый rustfmt layout к HTTP response write; корректные CRLF и остальные fixture escape-последовательности сохранены.
- **CI #3626:** [run 52082821791](https://github.com/agentnht/doh-health-monitor/actions/runs/52082821791), commit `d90250cf1f1920442104a9774bce988f8ede7071` — оба job завершились **success**. Независимый `Rust Core formatting` прошёл; тест `tx03_main_readiness_accepts_only_http_200_health_response` прошёл. Rust Core: **478 passed, 0 failed, 2 ignored**; management broker: **14 passed**; Telegram: **17 passed**, integration feature: **18 passed**. TX-05, Clippy, package ZIP, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload также прошли.
- **Что именно проверяет HTTP test:** локальный TCP server принимает запрос `GET /healthz HTTP/1.1` и возвращает `HTTP/1.1 200 OK`; production `verify_main_readiness()` принимает такой ответ. Это positive-path тест фактического HTTP exchange, а не только проверка наличия listener.
- **Граница доказательства:** пока не проверены non-200 HTTP response (например 503), неполный/некорректный response и истечение readiness deadline; не проверены реальный HTTP server/runtime deployment и настоящий systemd/D-Bus. Внешние systemd/service callbacks в rollback tests остаются injected. VPS не использовался и не изменялся.
- **Следующий шаг (выполнен после #3626):** negative-path HTTP 503 проверка и ограничение всех socket I/O timeout оставшимся общим readiness deadline; подробные результаты #3627–#3632 приведены в следующем разделе.
- **Результат:** положительный HTTP readiness контракт и интеграция с уже существующим startup-gate/rollback сценарием подтверждены CI #3626. TX-03 и E2E-01 остаются открытыми.


### TX-03 — HTTP readiness: non-200 и соблюдение общего deadline; CI #3627–#3632 (2026-12-27)

- **CI #3627:** [run 52083759465](https://github.com/agentnht/doh-health-monitor/actions/runs/52083759465) — оба job cancelled при поступлении следующего commit; успешной проверкой не считается.
- **CI #3628:** [run 52083774851](https://github.com/agentnht/doh-health-monitor/actions/runs/52083774851) — Rust Core formatting job завершился failure из-за rustfmt layout mismatch в новом negative-path тесте; основной job skipped зависимостью от formatting.
- **CI #3629:** [run 52083842481](https://github.com/agentnht/doh-health-monitor/actions/runs/52083842481), commit `59c50afeb68e33cedc1be0050cc1f7c0eb443464` — оба job завершились **success**. Тест `tx03_main_readiness_rejects_non_200_health_response` прошёл: локальный HTTP сервер возвращает 503, probe отклоняет ответ и возвращает ошибку с `RETRYABLE_READINESS_PREFIX`. Rust Core: **479 passed, 0 failed, 2 ignored**; Clippy, TX-05, Telegram tests/integration, полный plugin ZIP, runtime E2E, host-state preservation и artifact upload прошли.
- Следующий тест выявил, что `verify_main_readiness_with_timeout()` принимал общий timeout, но внутри использовал фиксированные connect timeout 250 ms и read/write timeout 1 s. Это могло позволить одной сетевой операции превысить общий readiness deadline.
- В commit `9aa872305d2f88a0c216e61debab44d4e55c3dc7` connect timeout ограничен минимумом из оставшегося времени и 250 ms; read/write timeout — оставшимся временем и 1 s. Production entry point сохраняет общий timeout 5 s.
- **CI #3630:** [run 52085326378](https://github.com/agentnht/doh-health-monitor/actions/runs/52085326378) — cancelled следующим commit; не засчитывается как успешный прогон.
- **CI #3631:** [run 52085340660](https://github.com/agentnht/doh-health-monitor/actions/runs/52085340660) — независимый Rust Core formatting завершился failure из-за двух rustfmt layout mismatches в новом deadline test; основной job skipped.
- Formatting-only correction в commit `fd866fe06e95df73e0dd5d5b0997b7c4dfdbca86` исправила только layout двух выражений.
- **CI #3632:** [run 52085419259](https://github.com/agentnht/doh-health-monitor/actions/runs/52085419259), commit `fd866fe06e95df73e0dd5d5b0997b7c4dfdbca86` — оба job завершились **success**. Независимый `Rust Core formatting` прошёл; тест `tx03_main_readiness_respects_overall_http_deadline` прошёл: тестовый HTTP сервер задерживает корректный 200 response на 700 ms, probe с timeout 200 ms возвращает retryable error до истечения 500 ms. Также прошли positive HTTP 200 и negative HTTP 503 тесты. Rust Core: **480 passed, 0 failed, 2 ignored**; management broker: **14 passed**; Telegram: **17 passed**, integration feature: **18 passed**. Clippy, TX-05, полный plugin ZIP, live Quad9 admission benchmark, Xray DNS integration checker, runtime CI isolation guard, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload завершились success. Условный шаг report unavailable live benchmark skipped ожидаемо, так как benchmark прошёл.
- **Граница доказательства:** timeout тест проверяет задержанный HTTP response на локальном TCP fixture и deadline helper; это не доказывает все реальные сетевые ошибки/потери пакетов в production окружении. Production timeout 5 s сохранён; systemd/D-Bus acceptance и VPS не затрагивались.
- **Результат:** main HTTP readiness проверен на positive 200, negative 503 и на ограничение общей длительности сетевых операций. Retryable classification для HTTP отказа сохранена. TX-03 и E2E-01 остаются открытыми до оставшихся transactional/systemd acceptance критериев.


### TX-03 — проверка полноты HTTP 200 response и усечённого ответа; CI #3633–#3637 (2026-12-27)

- Добавлен parser `http_response_is_200()`: readiness теперь требует полного HTTP header terminator (`\\r\\n\\r\\n`), корректной status line с версией HTTP/1.0 или HTTP/1.1 и status code ровно 200. Это устраняет прежнюю возможность принять усечённый ответ только по префиксу `HTTP/1.1 200 `.
- Parser ищет status line в исходном response, включая случай без дополнительных header fields, и отдельно требует завершённый блок headers.
- Тест `tx03_main_readiness_rejects_truncated_http_200_response` отправляет status line 200 и неполные headers без завершающего разделителя; probe должен отклонить его с retryable readiness error.
- **CI #3633:** [run 52086267530](https://github.com/agentnht/doh-health-monitor/actions/runs/52086267530) — cancelled следующим commit; не засчитывается.
- **CI #3634:** [run 52086282236](https://github.com/agentnht/doh-health-monitor/actions/runs/52086282236) — Rust Core formatting failure: rustfmt layout mismatch в helper и тесте; основной job skipped.
- **CI #3635:** [run 52086346734](https://github.com/agentnht/doh-health-monitor/actions/runs/52086346734) — formatting снова failure из-за тех же layout mismatches; основной job skipped.
- **CI #3636:** [run 52086413416](https://github.com/agentnht/doh-health-monitor/actions/runs/52086413416) — независимый Rust Core formatting **success**, основной job failure только в assertion теста: после retry последняя ошибка могла содержать `connection refused`, поэтому проверка конкретной подстроки была чрезмерно строгой. Rust Core: **480 passed, 1 failed, 2 ignored**. Runtime/package шаги были пропущены из-за failure.
- В commit `9464e11fbe66bf17a22ed656182c8f303222ad94` assertion скорректирован: тест проверяет retryable classification и общий контекст ошибки, не предполагая, что последняя причина соединения всегда одна и та же.
- **CI #3637:** [run 52086784692](https://github.com/agentnht/doh-health-monitor/actions/runs/52086784692), commit `9464e11fbe66bf17a22ed656182c8f303222ad94` — оба job завершились **success**. Независимый Rust Core formatting прошёл. Все четыре HTTP readiness теста прошли: positive HTTP 200, HTTP 503 rejection, truncated HTTP 200 rejection и общий deadline при задержанном ответе. Rust Core: **481 passed, 0 failed, 2 ignored**; management broker: **14 passed**; Telegram: **17 passed**, integration feature: **18 passed**. Clippy, TX-05, полный plugin ZIP, live Quad9 admission benchmark, Xray DNS integration checker, runtime CI isolation guard, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload также завершились success. Условный unavailable benchmark report skipped ожидаемо, поскольку benchmark прошёл.
- **Граница доказательства:** локальные TCP fixtures покрывают валидный 200, 503 и усечённые headers; не исчерпывают все варианты некорректной HTTP grammar, закрытия соединения и реальные сетевые сбои. Production timeout 5 s сохраняется. Systemd/D-Bus acceptance и VPS не затрагивались.
- **Результат:** readiness probe больше не считает достаточным один лишь префикс status line; для успеха требуется завершённый header block и HTTP 200. Тестовый сценарий и полный CI подтверждены #3637. Следующий шаг — прямые parser-level тесты для минимального валидного HTTP/1.0/1.1 response без дополнительных headers и некорректной status line, чтобы зафиксировать границы нового parser без зависимости от сетевого fixture. TX-03/E2E-01 остаются открытыми.



### TX-03 — прямые parser-level тесты HTTP readiness response; CI #3638–#3640 (2026-12-27)

- Добавлен тест `tx03_http_response_parser_requires_complete_valid_200_status` для parser без сетевого fixture. Проверяются: минимальный корректный HTTP/1.1 200, минимальный HTTP/1.0 200, отказ для HTTP 503, некорректной HTTP version token, status code `2000` и незавершённого header block.
- В первой версии тестовые CRLF были записаны как буквальные двойные escape-последовательности, а не реальные байты CRLF. Исправление ограничено строками нового теста; посторонние fixtures не менялись.
- **CI #3638:** [run 52087614154](https://github.com/agentnht/doh-health-monitor/actions/runs/52087614154) — cancelled при поступлении следующего commit; не засчитывается.
- **CI #3639:** [run 52087625636](https://github.com/agentnht/doh-health-monitor/actions/runs/52087625636) — независимый Rust Core formatting job завершился failure из-за единственного rustfmt layout mismatch в последнем assert нового parser test; основной job skipped.
- Formatting-only correction в commit `2bdfe37e3f3f6ceb445ff87859f555089d3aa500` изменила только layout этого assert.
- **CI #3640:** [run 52087705629](https://github.com/agentnht/doh-health-monitor/actions/runs/52087705629), commit `2bdfe37e3f3f6ceb445ff87859f555089d3aa500` — независимый **Rust Core formatting job завершился success**. В основном job успешно прошли TX-05 formatting/lint/build/test, ShellCheck, Telegram checks/tests, Clippy, integration tests, сборка plugin ZIP и live Quad9 admission benchmark. Rust Core: **482 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый parser test и четыре HTTP readiness теста (200, 503, truncated response, overall deadline) прошли.
- Основной job #3640 был **cancelled** на шаге `Test Xray DNS to SmartDNS and Quad DoH end-to-end`; host-state preservation и artifact upload после отменённого шага были skipped. Поэтому #3640 подтверждает Rust Core formatting, тесты и перечисленные предшествующие проверки, но не является полным успешным workflow.
- **Граница доказательства:** parser-level cases фиксируют ограниченный набор допустимых/недопустимых status/header примеров; это не исчерпывающий RFC HTTP parser conformance suite. Runtime E2E и host-state preservation в #3640 не завершились. Реальный systemd/D-Bus acceptance и VPS не проверялись.
- **Результат:** независимый Rust Core formatting gate и Rust Core tests для parser-level HTTP readiness contract прошли в #3640. Полный workflow остаётся незавершённым из-за cancellation на runtime E2E. Следующий шаг — расширить parser негативными случаями для malformed status line/headers и затем повторить полный workflow, включая runtime E2E и host-state preservation. TX-03/E2E-01 остаются открытыми.


### TX-03 — runtime E2E deadline и строгая HTTP readiness parser; CI #3641–#3647 (2026-12-27)

- В commit `5fe7f04cab01eeaaa664b8d8fd466b71f226831b` для шага `Test Xray DNS to SmartDNS and Quad DoH end-to-end` установлен внешний GitHub Actions timeout 12 минут и внутренний `timeout` 10 минут с TERM и последующим KILL через 15 секунд. Это ограничение выбрано с запасом относительно ранее успешно проходивших полных workflow длительностью около 6–7 минут.
- **CI #3641:** [run 52109321836](https://github.com/agentnht/doh-health-monitor/actions/runs/52109321836) — Rust Core formatting прошёл. В основном job прошли TX-05, ShellCheck, Telegram checks/tests, Clippy, ZIP и benchmark. После запуска runtime E2E прогон был остановлен до завершения; этот запуск не подтверждает полный workflow.
- Далее начато ужесточение `http_response_is_200()`: parser проверяет CRLF framing, только HTTP/1.0 или HTTP/1.1, ровно трёхзначный status code 200, reason phrase и синтаксис header fields; malformed response должен отклоняться.
- **CI #3642:** [run 52110629065](https://github.com/agentnht/doh-health-monitor/actions/runs/52110629065) — Rust Core formatting failure: rustfmt требовал переноса длинных выражений в parser; основной job skipped.
- **CI #3643:** [run 52110735902](https://github.com/agentnht/doh-health-monitor/actions/runs/52110735902) — formatting failure: оставшиеся layout mismatches в проверке reason phrase и header token/value; основной job skipped.
- **CI #3644:** [run 52110781381](https://github.com/agentnht/doh-health-monitor/actions/runs/52110781381) — оба job cancelled при поступлении следующего commit; успешной проверкой не считается.
- **CI #3645:** [run 52110824939](https://github.com/agentnht/doh-health-monitor/actions/runs/52110824939) — оба job cancelled при поступлении следующего commit; успешной проверкой не считается.
- **CI #3646:** [run 52110862992](https://github.com/agentnht/doh-health-monitor/actions/runs/52110862992) — formatting failure: rustfmt потребовал компактный layout проверки reason phrase/header token; основной job skipped.
- Formatting corrections выполнены в отдельных commits, без изменения поведения parser. В #3647 новый негативный тест `tx03_http_response_parser_rejects_malformed_status_lines_and_headers` прошёл вместе с ранее существовавшим parser test и сетевыми readiness тестами.
- **CI #3647:** [run 52110949004](https://github.com/agentnht/doh-health-monitor/actions/runs/52110949004), commit `d1028aa6ce3443dd11f1de6e69380ee629b21806` — оба job (`Rust Core formatting` и основной `telegram-bot`) завершились **success**. Rust Core: **483 passed, 0 failed, 2 ignored**. TX-05, Clippy, Telegram tests/integration, полный plugin ZIP, live Quad9 admission benchmark, Xray DNS integration checker, runtime CI isolation guard, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли.
- **Граница доказательства:** parser test покрывает конкретные malformed status/header cases, но это не полная RFC conformance suite. Runtime E2E timeout теперь ограничен на уровне шага и процесса; он не доказывает корректное завершение каждого возможного внутреннего дочернего процесса на всех сигналах. Реальный systemd/D-Bus acceptance и VPS не проверялись.
- **Следующий шаг:** добавить положительный parser-level response с reason phrase и несколькими корректными headers, чтобы доказать, что строгая валидация не отвергает допустимые HTTP/1.x ответы с header fields. TX-03/E2E-01 остаются открытыми.


### TX-03 — ограниченное чтение HTTP readiness headers; CI #3648–#3652 (2026-12-27)

- **CI #3648:** [run 52112021141](https://github.com/agentnht/doh-health-monitor/actions/runs/52112021141), commit `1033ed9e21ea895b549bc43b466176bb21d07780` — оба job (`Rust Core formatting`, основной `telegram-bot`) завершились success. Rust Core: **483 passed, 0 failed, 2 ignored**. Добавленный positive parser case с reason phrase и несколькими корректными headers прошёл.
- Следующий дефект: readiness probe использовал `read_to_end`, ожидая EOF и читая тело ответа, хотя для readiness достаточно полного HTTP header block. Это добавляло ненужное ожидание закрытия соединения и позволяло каждому успешному частичному чтению заново запускать socket read timeout.
- В `d031d92a303c90c8d1b1ec642cee21f7cd3a72bf` введён отдельный bounded reader: максимум 16 KiB на response headers; после каждого чтения socket timeout пересчитывается от единого абсолютного deadline; функция возвращает управление сразу после `CRLF CRLF`, не дожидаясь тела или EOF.
- В `eedf2d2d1957c0c2852f71a089f2b8d26dc77a8c` добавлены проверки: успешный readiness при открытом соединении и неполном/непереданном body; отказ при header block более 16 KiB; абсолютный deadline при медленной побайтовой передаче.
- **CI #3649:** [run 52112996025](https://github.com/agentnht/doh-health-monitor/actions/runs/52112996025) — cancelled при следующем commit; не засчитывается.
- **CI #3650:** [run 52113026706](https://github.com/agentnht/doh-health-monitor/actions/runs/52113026706) — cancelled при следующем commit; не засчитывается.
- **CI #3651:** [run 52113053861](https://github.com/agentnht/doh-health-monitor/actions/runs/52113053861), commit `eedf2d2d1957c0c2852f71a089f2b8d26dc77a8c` — Rust Core formatting failure: четыре rustfmt layout differences в header reader и двух тестах; основной job не запускался.
- Formatting-only correction в commit `cd85f3b54bb17c16ba5ddfd5418baff7f433a44a` применена только к layout тех выражений, которые указал rustfmt.
- **CI #3652:** [run 52113141121](https://github.com/agentnht/doh-health-monitor/actions/runs/52113141121) — независимый **Rust Core formatting завершился success**. На момент записи основной `telegram-bot` job для этого commit ещё не появился/не завершился; новые bounded-reader тесты и полный workflow пока не считаются подтверждёнными.
- **Граница доказательства:** подтверждён только formatting. Новые socket-level tests ещё должны пройти Rust Core suite и основной CI. Ограничение 16 KiB относится к header block, а не к HTTP body, которое readiness probe больше не читает. Реальный systemd/D-Bus acceptance и VPS не проверялись.
- **Следующий шаг:** проверить успешный Rust Core и полный CI для bounded reader; если они пройдут, перейти к следующему readiness/rollback boundary из TX-03. TX-03/E2E-01 остаются открытыми.


### TX-03 — EOF до завершения HTTP readiness headers; аудит CI #3652–#3656 (2026-12-27)

- Уточнение результата CI #3652: [run 52113141121](https://github.com/agentnht/doh-health-monitor/actions/runs/52113141121) — независимый Rust Core formatting job завершился success, но основной job был запущен и завершился failure в tx03_http_response_header_reader_enforces_absolute_deadline: тест ожидал неверный текст ошибки. Это не был успешный Rust Core suite.
- В commit 93fe524c63e759c76f80fad12dd9f5a992c3a42b исправлено только ожидание теста: bounded reader возвращает deadline expired while reading headers.
- CI #3653: [run 52113971886](https://github.com/agentnht/doh-health-monitor/actions/runs/52113971886) — Rust Core formatting и основной job success; Rust Core 483 passed, 0 failed, 2 ignored. TX-05, ShellCheck, Clippy, Telegram tests/integration, полный plugin ZIP, live Quad9 benchmark, Xray checker, runtime isolation, runtime DNS E2E, host-state preservation и artifact upload прошли.
- Добавлен тест tx03_http_response_header_reader_enforces_exact_size_boundary: полный response header block ровно в 16 KiB принимается и разбирается как HTTP 200; response, у которого завершающий delimiter выходит за 16 KiB, отклоняется как oversized.
- CI #3654: [run 52114817012](https://github.com/agentnht/doh-health-monitor/actions/runs/52114817012) — отменён следующим commit до завершения; не засчитывается.
- CI #3655: [run 52114834902](https://github.com/agentnht/doh-health-monitor/actions/runs/52114834902), commit c5ec845ad0d29c6dda6babe7ccc66298fc39239b — оба job success. Rust Core 487 passed, 0 failed, 2 ignored. Точная граница 16 KiB проверена. TX-05, ShellCheck, Clippy, Telegram tests/integration, ZIP, live Quad9 benchmark, Xray checker, runtime isolation, runtime DNS E2E, host-state preservation и artifact upload прошли.
- Добавлен тест tx03_http_response_header_reader_rejects_eof_before_header_terminator: TCP peer отправляет status line и неполные headers, затем закрывает соединение; reader обязан вернуть ошибку connection closed before response headers completed, а не принять response как readiness success.
- CI #3656: [run 52115747846](https://github.com/agentnht/doh-health-monitor/actions/runs/52115747846), commit e07cc166d7ea10d65b503e3eb8c372a6b903f163 — независимый Rust Core formatting success, основной job success; Rust Core 488 passed, 0 failed, 2 ignored. Новый EOF test прошёл. TX-05 formatting/lint/build/test, ShellCheck, Telegram checks/tests/integration, Clippy, полный plugin ZIP, live Quad9 benchmark, Xray checker, runtime isolation, runtime DNS E2E, host-state preservation и artifact upload прошли.
- Граница доказательства: EOF сценарий покрывает закрытие peer после неполного header block; это не полный HTTP parser conformance suite. 16 KiB ограничение относится к response headers, не к body. TCP peer и systemd callbacks в unit/integration tests не являются проверкой реальной systemd/D-Bus среды. VPS не затрагивался.
- Результат: bounded reader проверен на абсолютный deadline, открытое соединение без body, превышение лимита и точную границу размера; дополнительно подтверждён отказ при EOF до завершения headers. TX-03/E2E-01 остаются открытыми до operational acceptance и фактической проверки rollback/readiness на целевой системе.


### TX-03 — дополнительные управляющие символы HTTP parser и аудит CI #3657 (2026-12-27)

- В commit `f2ed421f31441c49a49057ac1b41b8284ca7d3c2` добавлены отрицательные parser cases: NUL и DEL в значении header field, а также SOH в reason phrase. Parser должен отклонять эти управляющие символы; разрешёнными остаются HTAB, видимые ASCII и obs-text в соответствующих позициях.
- **CI #3657:** [run 52116663889](https://github.com/agentnht/doh-health-monitor/actions/runs/52116663889) — независимый `Rust Core formatting` и основной `telegram-bot` job завершились **success**. Rust Core: **488 passed, 0 failed, 2 ignored**; новый malformed HTTP response test прошёл. TX-05, ShellCheck, Telegram checks/tests/integration, Clippy, полный plugin ZIP, live Quad9 benchmark, Xray checker, runtime isolation, runtime DNS E2E, host-state preservation и artifact upload также завершились success.
- **Граница доказательства:** добавленные случаи расширяют набор parser негативных тестов, но не являются полным RFC conformance suite. Отдельно выявлено, что fixture в `tx03_http_response_header_reader_rejects_eof_before_header_terminator` содержит буквальные backslash-последовательности `\\r\\n`, а не CRLF bytes; тест всё равно проверяет закрытие peer, но не моделирует корректно начатые HTTP headers. Следующий шаг — исправить fixture и повторно прогнать полный CI.
- VPS и реальная systemd/D-Bus среда не использовались; TX-03/E2E-01 остаются открытыми.


### TX-03 — корректный EOF fixture и HTTP parser допустимые edge bytes; CI #3658–#3659 (2026-12-27)

- В commit `fe74e648cb396624ea50701294a155acf57b752e` исправлен fixture `tx03_http_response_header_reader_rejects_eof_before_header_terminator`: TCP peer теперь отправляет действительные CRLF bytes в status line и header field, затем закрывает соединение до завершающего пустого header line. Таким образом тест действительно проверяет EOF после начала корректного HTTP header block.
- **CI #3658:** [run 52117540923](https://github.com/agentnht/doh-health-monitor/actions/runs/52117540923) — Rust Core formatting и основной `telegram-bot` job завершились **success**. Rust Core: **488 passed, 0 failed, 2 ignored**; исправленный EOF test прошёл. TX-05, ShellCheck, Telegram checks/tests/integration, Clippy, plugin ZIP, live Quad9 benchmark, Xray checker, runtime isolation, runtime DNS E2E, host-state preservation и artifact upload также прошли.
- Следующий parser positive case добавлен в commit `085b9cf59f0013b3d92c0901c1c85fdaa53907a2`: проверяется корректный HTTP/1.1 200 с пустой reason phrase и разрешёнными HTAB/obs-text в header value. Это дополняет отрицательные проверки управляющих байтов и подтверждает, что parser не запрещает допустимые по грамматике байты.
- **CI #3659:** [run 52118521812](https://github.com/agentnht/doh-health-monitor/actions/runs/52118521812) запущен; на момент записи ожидается независимый Rust Core formatting gate. Rust Core tests и основной workflow пока не подтверждены.
- Граница доказательства: эти cases покрывают конкретные HTTP/1.x status/header правила, а не исчерпывающую RFC conformance suite. TCP fixtures не заменяют реальную systemd/D-Bus и VPS acceptance; VPS не затрагивался. TX-03/E2E-01 остаются открытыми.


- **Аудит CI #3659–#3660:** CI #3659 [run 52118521812](https://github.com/agentnht/doh-health-monitor/actions/runs/52118521812), commit `085b9cf59f0013b3d92c0901c1c85fdaa53907a2`, завершился formatting failure: rustfmt требовал перенести длинный assert на несколько строк; основной job был skipped. Это исторический неуспешный прогон.
- В commit `4fa10fc8b6078ae34152c89e0de89fbaa18d8445` выполнена только rustfmt layout correction указанного assert, без изменения тестируемого поведения.
- **CI #3660:** [run 52118582030](https://github.com/agentnht/doh-health-monitor/actions/runs/52118582030) — независимый **Rust Core formatting завершился success**. Основной `telegram-bot` job поставлен в очередь; положительный parser edge case (empty reason phrase, HTAB и obs-text в header value) пока не подтверждён Rust Core suite. Проверить основной job после его завершения.

### TX-03 — HTTP readiness parser: допустимые/запрещённые байты и аудит CI #3660–#3666 (2026-12-27)

- **CI #3660:** [run 52118582030](https://github.com/agentnht/doh-health-monitor/actions/runs/52118582030), commit `4fa10fc8b6078ae34152c89e0de89fbaa18d8445` — оба job завершились success; Rust Core **488 passed, 0 failed, 2 ignored**. Подтверждён positive parser case с пустой reason phrase, HTAB и obs-text в header value.
- **CI #3661:** [run 52119408387](https://github.com/agentnht/doh-health-monitor/actions/runs/52119408387), commit `c4664fc7d16864775292df4198f074945237321d` — formatting и основной job success; Rust Core **488 passed, 0 failed, 2 ignored**.
- **CI #3662:** [run 52120433738](https://github.com/agentnht/doh-health-monitor/actions/runs/52120433738), commit `be4b26ef74282a7006fcb9c6b0aeb278cdc33dbd` — formatting и основной job success; Rust Core **488 passed, 0 failed, 2 ignored**.
- **CI #3663:** [run 52121672838](https://github.com/agentnht/doh-health-monitor/actions/runs/52121672838), commit `9574c238755628cda98ba1b68bb44b231ee0e1d7` — Rust Core formatting success, основной job failure: **487 passed, 2 failed, 2 ignored**. Первая ошибка была в некорректном тестовом списке: двоеточие — разделитель имени и значения header field, а не недопустимый байт внутри имени. Вторая — системные `TimedOut/WouldBlock` на абсолютном socket deadline не переводились в ожидаемую deadline error. Исправления внесены следующим commit.
- **CI #3664:** [run 52128597352](https://github.com/agentnht/doh-health-monitor/actions/runs/52128597352), commit `d4b0a6f8c6610f3c89d9eff8b27749da913d3be8` — formatting и основной job success; Rust Core **489 passed, 0 failed, 2 ignored**. Deadline reader теперь нормализует истечение абсолютного deadline; двоеточие удалено из некорректного тестового набора. Полный runtime E2E, host-state preservation и ZIP upload прошли.
- **CI #3665:** [run 52133052315](https://github.com/agentnht/doh-health-monitor/actions/runs/52133052315), commit `7449ad1ba856725088a06a879d8884276bfe0adc` — оба job cancelled следующим commit до проверки; не засчитывается.
- Следующий тест добавлен в commit `885ae2ba6b38d1e7db1acbb78cc4ec775975491d`: `tx03_http_response_parser_rejects_control_bytes_in_reason_and_header_values`. Для reason phrase и header value проверяются все байты диапазона `0x00–0x1F`, кроме разрешённого HTAB и framing CR/LF, плюс DEL (`0x7F`). Каждая из 30 проверяемых позиций отклоняется в обоих контекстах; корректные HTAB и obs-text уже покрыты positive case.
- **CI #3666:** [run 52133078627](https://github.com/agentnht/doh-health-monitor/actions/runs/52133078627), commit `885ae2ba6b38d1e7db1acbb78cc4ec775975491d` — независимый Rust Core formatting и основной `telegram-bot` job завершились **success**. Rust Core: **490 passed, 0 failed, 2 ignored**; management broker: **14 passed**. TX-05 formatting/lint/build/test, ShellCheck, Web UI contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 admission benchmark, Xray DNS integration checker, runtime CI isolation guard, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Benchmark step завершился success; условный шаг сообщения о недоступности benchmark был skipped.
- **Граница доказательства:** новые проверки доказывают отклонение перечисленных control bytes и DEL в двух parser fields, но не заявляют полную RFC conformance. Весь набор выполняется на локальных parser fixtures; он не заменяет проверку с настоящим systemd/D-Bus. Host-state preservation проверяет production cleanup в изолированном CI harness, а не состояние реального VPS.
- **Результат:** строгая HTTP readiness parser проверена положительными status/header cases, malformed status/header cases, токенами имён, EOF, 16 KiB границей, абсолютным deadline и control-byte rejection. TX-03/E2E-01 остаются открытыми до operational acceptance и фактического rollback/readiness испытания на целевой системе. VPS не затрагивался.

### TX-03 — полный диапазон HTTP obs-text; CI #3667 (2026-12-27)

- В commit `f53e4d584306cf96c1231d616568a55d36fbf3f5` добавлен `tx03_http_response_parser_accepts_obs_text_in_reason_and_header_values`.
- Тест проходит каждый байт `0x80–0xFF` через HTTP reason phrase и header value и требует принятия ответа HTTP 200. Это дополняет отрицательный тест управляющих байтов/DEL и существующие примеры HTAB и obs-text; тест подтверждает, что parser не требует UTF-8 для разрешённых HTTP field octets.
- **CI #3667:** [run 52133986990](https://github.com/agentnht/doh-health-monitor/actions/runs/52133986990), commit `f53e4d584306cf96c1231d616568a55d36fbf3f5` — независимый **Rust Core formatting SUCCESS**, основной `telegram-bot` job **SUCCESS**. Rust Core: **491 passed, 0 failed, 2 ignored**; management broker: **14 passed**. TX-05 formatting/lint/build/test, ShellCheck, Web UI contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 admission benchmark, Xray DNS integration checker, runtime CI isolation guard, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли.
- **Граница доказательства:** parser-level fixtures покрывают полный диапазон obs-text для этих двух полей; это не является заявлением полной RFC conformance и не заменяет operational acceptance на целевой системе. systemd callbacks в CI и host-state проверки остаются изолированными тестами; VPS не затрагивался.

### TX-03 — HTTP empty header values и optional whitespace; CI #3668–#3669 (2026-12-27)

- В commit `f593a85b01a08426761a5a6cda02a9c9d88edd14` начат тест `tx03_http_response_parser_handles_empty_values_and_optional_whitespace`. Первая версия содержала двойное экранирование CR/LF/HTAB в byte strings и не моделировала реальные HTTP-разделители; её workflow #3668 был отменён после исправления тестовой фикстуры. Это историческое выполнение не засчитывается.
- Исправленная фикстура внесена отдельным commit `11e80ab6b8814734b204bf3eeb3a639b0d5d0b53`. Positive cases проверяют пустое поле, значение из одного SP/HTAB, смешанный OWS, leading/trailing OWS и несколько полей. Negative cases проверяют TAB вместо status-line SP, лишний SP перед status code, whitespace перед двоеточием в имени поля и bare LF.
- **CI #3669:** [run 52137285769](https://github.com/agentnht/doh-health-monitor/actions/runs/52137285769), commit `11e80ab6b8814734b204bf3eeb3a639b0d5d0b53` — независимый **Rust Core formatting SUCCESS**. Основной `telegram-bot` job на момент записи находится в очереди; тесты Rust Core и полный workflow ещё не подтверждены.
- **Граница доказательства:** на данном этапе подтверждена только rustfmt-проверка. До завершения основного job нельзя утверждать, что новые positive/negative parser cases прошли. VPS не затрагивался.


### TX-03 — exhaustive HTTP readiness status-code matrix; CI #3669–#3670 (2026-12-27)

- **CI #3669:** [run 52137285769](https://github.com/agentnht/doh-health-monitor/actions/runs/52137285769), commit `11e80ab6b8814734b204bf3eeb3a639b0d5d0b53` — после исправления CR/LF/HTAB fixtures оба job завершились **success**. Независимый Rust Core formatting и основной `telegram-bot` job прошли; TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Это уточняет предыдущую запись #3669, где основной job ещё ожидался.
- В commit `9c13e3735428dcbc84d14249112c17b6530a2cab` добавлен `tx03_http_response_parser_accepts_only_status_code_200`: перебираются все 1000 трёхзначных HTTP status codes от 000 до 999; parser должен принимать только 200 и отклонять остальные 999 значений.
- **CI #3670:** [run 52138311462](https://github.com/agentnht/doh-health-monitor/actions/runs/52138311462), commit `9c13e3735428dcbc84d14249112c17b6530a2cab` — независимый **Rust Core formatting SUCCESS**. Основной `telegram-bot` job на момент записи выполняется; новый exhaustive test и полный workflow пока не подтверждены.
- **Граница доказательства:** status-code matrix проверяет решение parser для всех трёхзначных кодов при валидных HTTP/1.1 status lines; она не заменяет socket-level readiness tests и не заявляет полную RFC conformance. VPS и настоящая systemd/D-Bus среда не затрагивались.
- Уточнение результата **CI #3670**: основной `telegram-bot` job также завершился **SUCCESS**. Rust Core: **493 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый exhaustive status-code matrix прошёл. TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload завершились success. ZIP опубликован как artifact `doh-health-monitor-v3.2.0-linux-amd64` (artifact ID `17987488496`).


### TX-03 — exhaustive HTTP field-name byte matrix; CI #3671 (2026-12-27)

- В тесте `tx03_http_response_parser_validates_every_header_name_byte` перебираются все значения байта `0x00–0xFF` в позиции имени HTTP-заголовка. Ожидаемое принятие определяется ASCII alphanumeric и полным набором RFC `tchar`; CR, LF и двоеточие исключены, поскольку имеют структурное значение для HTTP framing и разделителя поля.
- Коммит с тестом: `4fca613554a4261198c36e31594924796ccaf35c`. Попытки #3671 на промежуточных исправлениях fixtures отменены следующими push; run `52139564518` на промежуточном состоянии `1ec43c3cf95d0cc8a7c8c58337edac375c7e67e2` завершился **failure**: rustfmt потребовал свернуть одно выражение в строку; основной job был skipped. Это форматировочное замечание исправлено без изменения поведения теста.
- Финальный форматированный коммит: `2c02956f91155f29e90cff8fba07affdc8c97775`. CI [run 52139633812](https://github.com/agentnht/doh-health-monitor/actions/runs/52139633812): независимый **Rust Core formatting SUCCESS**. На момент обновления плана основной `telegram-bot` job ещё не завершён; полный CI и выполнение нового теста пока не подтверждены.
- В ходе коррекции проверено, что существующие shell/systemd и rollback test fixtures восстановлены без изменений относительно базового файла; итоговое изменение в тесте ограничено матрицей field-name bytes и rustfmt.
- VPS и настоящая systemd/D-Bus среда не затрагивались.


### TX-03 — итог CI #3671 и exhaustive HTTP reason/header-value byte matrix; CI #3671–#3675 (2026-12-27)

- Уточнение результата **CI #3671**: [run 52139633812](https://github.com/agentnht/doh-health-monitor/actions/runs/52139633812), commit `2c02956f91155f29e90cff8fba07affdc8c97775` — независимый Rust Core formatting и основной `telegram-bot` job завершились **SUCCESS**. Rust Core: **494 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Матрица `tx03_http_response_parser_validates_every_header_name_byte` прошла. TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `17988303255`.
- Следующий parser test добавлен commit `b9759d5e9f1a6a11c8a48bf56a26f96050fb7e1a`: `tx03_http_response_parser_validates_every_reason_and_header_value_byte`. Для каждого байта `0x00–0xFF`, кроме CR/LF как framing delimiters, проверяется ожидаемое принятие в reason phrase и HTTP header value: HTAB, SP, VCHAR и obs-text должны приниматься; остальные control bytes — отклоняться. Это объединяет и расширяет уже существовавшие раздельные проверки control bytes/obs-text.
- **CI #3675:** [run 52140640805](https://github.com/agentnht/doh-health-monitor/actions/runs/52140640805), commit `b9759d5e9f1a6a11c8a48bf56a26f96050fb7e1a` — оба job, Rust Core formatting и основной `telegram-bot`, завершились **SUCCESS**. Rust Core: **495 passed, 0 failed, 2 ignored**; management broker: **14 passed**. TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Реальный Quad9 burst benchmark: immediate success 8/reject 22; bounded 50 ms success 28/reject 2; bounded 75 ms success 30/reject 0; max in-flight 8. Artifact `doh-health-monitor-v3.2.0-linux-amd64.zip`, ID `17988902851`.
- Граница доказательства: byte matrix проверяет parser classification этих двух HTTP полей на synthetic byte fixtures; не является полной RFC conformance suite и не заменяет operational acceptance на целевой системе. VPS и настоящая systemd/D-Bus среда не затрагивались.


- Следующий parser test добавлен commit `e7c03b171e5ae64c4b78c3bbac9c0a96c305d6b1`: `tx03_http_response_parser_preserves_reason_and_header_value_byte_classification`. Он повторяет полную матрицу `0x00–0xFF`, но проверяет каждый байт внутри непустого префикса и суффикса, отдельно в reason phrase и header value. Это проверяет классификацию не только в односимвольном значении, но и при наличии окружающего текста; CR/LF пропущены как framing delimiters.
- **CI #3676:** [run 52141757281](https://github.com/agentnht/doh-health-monitor/actions/runs/52141757281), commit `e7c03b171e5ae64c4b78c3bbac9c0a96c305d6b1` — независимый Rust Core formatting job `161232116356` завершился **SUCCESS**. Основной `telegram-bot` job `161232233484` создан и ожидает запуска (`queued`); Rust Core suite и полный workflow пока не подтверждены.

### TX-03 — итог CI #3676 и bare line-break rejection; CI #3677 (2026-12-27)

- Уточнение результата **CI #3676**: [run 52141757281](https://github.com/agentnht/doh-health-monitor/actions/runs/52141757281), commit `e7c03b171e5ae64c4b78c3bbac9c0a96c305d6b1` — независимый Rust Core formatting и основной `telegram-bot` job завершились **SUCCESS**. Rust Core: **496 passed, 0 failed, 2 ignored**; management broker: **14 passed**. TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли.
- Следующий parser test добавлен commit `ed82df0d40c8c8aebc6497347f266b2e91cf8898`: `tx03_http_response_parser_rejects_bare_line_breaks_in_status_and_header_values`. Отдельно проверяются bare CR и bare LF внутри reason phrase и header value, а также obsolete folded header с continuation через SP или HTAB. Все случаи должны отклоняться; валидные CRLF framing delimiters остаются неизменными.
- **CI #3677:** [run 52142811322](https://github.com/agentnht/doh-health-monitor/actions/runs/52142811322), commit `ed82df0d40c8c8aebc6497347f266b2e91cf8898` — независимый **Rust Core formatting SUCCESS** (job `161235478380`). Основной `telegram-bot` job `161235592662` на момент обновления ожидает запуска; Rust Core suite и полный workflow пока не подтверждены.
- Граница доказательства: это parser-level regression test для framing/obs-fold cases; он не является полной RFC conformance suite и не заменяет operational acceptance на целевой системе. VPS и настоящая systemd/D-Bus среда не затрагивались.


### TX-03 — пакетная HTTP readiness проверка: фрагментированный CRLF terminator; CI #3677–#3678 (2026-12-27)

- Уточнение результата **CI #3677**: [run 52142811322](https://github.com/agentnht/doh-health-monitor/actions/runs/52142811322), commit `ed82df0d40c8c8aebc6497347f266b2e91cf8898` — независимый Rust Core formatting и основной `telegram-bot` job завершились **SUCCESS**. Полный набор TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошёл.
- Пакетный аудит существующего HTTP readiness parser/reader подтвердил уже имеющееся покрытие: HTTP/1.0/1.1 и только status 200; полный диапазон status codes; RFC token bytes для header names; полный byte classification reason phrase/header values; bare CR/LF и obs-fold rejection; empty values/OWS; повторяющиеся поля; EOF до завершения заголовков; лимит 16 KiB с точной границей; абсолютный deadline; отсутствие ожидания body/EOF после полного header block.
- В рамках интеграционного взаимодействия reader/parser добавлен один тест `tx03_main_readiness_handles_fragmented_header_terminator_without_waiting_for_body` в commit `5cef52958faf854798cd507ebffe43b89b2e65c8`. Он передаёт завершающий `CRLFCRLF` частями через TCP, затем оставляет соединение открытым без тела; probe должен успешно завершиться сразу после полного header block.
- **CI #3678:** [run 52144203832](https://github.com/agentnht/doh-health-monitor/actions/runs/52144203832), commit `5cef52958faf854798cd507ebffe43b89b2e65c8` — независимый **Rust Core formatting SUCCESS** (job `161239890097`). Основной `telegram-bot` job `161240032100` на момент обновления поставлен в очередь; Rust Core suite и полный workflow ещё не подтверждены.
- Граница доказательства: пакетный аудит и новые проверки — parser/socket-level CI fixtures; они не являются полной RFC conformance certification и не заменяют operational acceptance на целевой системе. Реальный systemd/D-Bus rollback/readiness тест не выполнялся. VPS не затрагивался.


- Уточнение результата **CI #3678**: [run 52144203832](https://github.com/agentnht/doh-health-monitor/actions/runs/52144203832), commit `5cef52958faf854798cd507ebffe43b89b2e65c8` — Rust Core formatting и основной `telegram-bot` job завершились **SUCCESS**. Полный workflow, включая Rust Core suite, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload, прошёл.
- Следующая корректировка сделана после проверки устойчивости самого socket-level теста: прежняя проверка полагалась на фиксированный временной порог и однократное чтение TCP request, что могло дать нестабильность при фрагментации/нагрузке CI. В commit `6405cf84ea2d1f8809afc994d949a0d494778c13` тест `tx03_main_readiness_handles_fragmented_header_terminator_without_waiting_for_body` переведён на чтение запроса до полного CRLFCRLF и синхронизацию через канал: сервер удерживает соединение открытым без body и освобождается только после возврата readiness probe. Это устраняет зависимость утверждения от wall-clock порога и непосредственно проверяет, что probe не ждёт EOF/body.
- **CI #3679:** [run 52145689006](https://github.com/agentnht/doh-health-monitor/actions/runs/52145689006), commit `6405cf84ea2d1f8809afc994d949a0d494778c13` — независимый **Rust Core formatting SUCCESS** (job `161244650955`). Основной `telegram-bot` job поставлен в очередь; Rust Core suite и полный workflow пока не подтверждены.
- VPS не затрагивался; настоящая systemd/D-Bus readiness/rollback проверка не выполнялась.


### TX-03 — итог детерминированного fragmented-header теста и сквозной absolute deadline; CI #3679–#3680 (2026-12-27)

- Уточнение результата **CI #3679**: [run 52145689006](https://github.com/agentnht/doh-health-monitor/actions/runs/52145689006), commit `6405cf84ea2d1f8809afc994d949a0d494778c13` — независимый Rust Core formatting и основной `telegram-bot` job завершились **SUCCESS**. Rust Core: **498 passed, 0 failed, 2 ignored**; management broker: **14 passed**. TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, runtime Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Тест fragmented header terminator использует чтение запроса до полного CRLFCRLF и mpsc synchronization; сервер удерживает соединение без body до возврата probe, исключая wall-clock race.
- В commit `2f65b2eabe9a46fdae18327b7dfd10a55bbf411a` добавлен `tx03_main_readiness_enforces_absolute_deadline_during_fragmented_response`. В отличие от прежнего reader-only теста, новый test проходит через `verify_main_readiness_with_timeout`: локальный HTTP сервер принимает полный GET и передаёт response header по одному байту с паузой 20 ms. Каждая отдельная порция приходит до истечения обычного socket read timeout, но полный ответ не укладывается в общий deadline 180 ms. Probe обязан завершиться retryable readiness error с причиной `deadline expired while reading headers`, а не продлевать общий бюджет на каждом чтении.
- **CI #3680:** [run 52146850985](https://github.com/agentnht/doh-health-monitor/actions/runs/52146850985), commit `2f65b2eabe9a46fdae18327b7dfd10a55bbf411a` — независимый **Rust Core formatting SUCCESS**. На момент этой записи основной `telegram-bot` job ещё выполняется на шаге **Build and test complete plugin ZIP**. TX-05, ShellCheck, Web UI/management contracts, Telegram formatting/check/tests, Clippy, Python harness syntax, Telegram integration feature, isolated test binary build, black-box Telegram integration tests, package dependencies и musl toolchain завершились success. Rust Core test summary, ZIP build/test, live benchmark, Xray checker, runtime isolation/E2E, host-state preservation и artifact upload пока не подтверждены.
- Граница доказательства: новый тест проверяет end-to-end передачу абсолютного deadline через TCP readiness probe при непрерывном fragmented response; он не заменяет полную RFC conformance suite или operational acceptance на целевой системе. VPS и настоящая systemd/D-Bus среда не затрагивались.


### TX-03 — пакетное закрытие оставшихся HTTP readiness deadline замечаний; CI #3680–#3682 (2026-12-27)

- **CI #3680:** [run 52146850985](https://github.com/agentnht/doh-health-monitor/actions/runs/52146850985), code commit `2f65b2eabe9a46fdae18327b7dfd10a55bbf411a` — Rust Core formatting и основной `telegram-bot` workflow завершились **SUCCESS**. Rust Core: **499 passed, 0 failed, 2 ignored**; management broker: **14 passed**. ZIP build/test, live benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Верифицирован end-to-end fragmented HTTP response test: deadline передаётся от readiness probe в header reader и ограничивает полный fragmented response.
- Пакетный повторный аудит `verify_main_readiness_with_timeout` и `read_http_response_headers` выявил оставшиеся нарушения общего временного бюджета: (1) retry backoff безусловно спал 100 ms и мог продлить probe за абсолютный deadline; (2) ранний `TimedOut`/`WouldBlock` от socket read завершал проверку, хотя общий deadline ещё не наступил; (3) ошибка установки write timeout игнорировалась.
- В пакетном code commit `7df929f0cf28560ee3a0ec6a570e8134fa153bf1` исправлены все три пункта: retry sleep ограничен оставшимся временем; ранний socket timeout повторяет чтение с пересчитанным remaining budget, а после deadline возвращает однозначную deadline error; ошибка установки write timeout сохраняется как диагностическая причина. Добавлен регрессионный тест `tx03_main_readiness_retry_backoff_does_not_exceed_deadline`, проверяющий, что retry backoff не добавляет отдельные 100 ms сверх короткого общего deadline.
- Commit `1e4328864f40254c8777f45e5ba94bfb16f12c9f` — только rustfmt correction после первого CI formatting failure; первый запуск #3682 на code commit `7df929f...` обнаружил только две rustfmt layout разницы, не компиляционную/тестовую ошибку.
- **CI #3682:** [run 52148143641](https://github.com/agentnht/doh-health-monitor/actions/runs/52148143641), final commit `1e4328864f40254c8777f45e5ba94bfb16f12c9f` — оба job, независимый **Rust Core formatting** и основной `telegram-bot`, завершились **SUCCESS**. Полный workflow прошёл, включая Rust Core tests, ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload.
- **Documentation checks #3681:** [run 52147498114](https://github.com/agentnht/doh-health-monitor/actions/runs/52147498114), commit `33e35dced2a81993e75a0656cf68919738b09671` — **SUCCESS**; в том коммите уже были зафиксированы уточнённые результаты #3679 и статус #3680.
- HTTP readiness code-level audit на этом пакетном шаге закрывает parser grammar/byte validation, status-code handling, header-size boundary, fragmented header terminator, EOF/body independence, абсолютный deadline при fragmented response и retry backoff. Это не является RFC certification или operational acceptance на целевой системе. VPS и настоящая systemd/D-Bus среда не затрагивались.

### TX-03 — post-read deadline guard и coalesced body; CI #3683–#3684 (2026-12-27)

- Дополнительный аудит выявил пограничное условие: read_http_response_headers() проверял абсолютный deadline до каждого socket read, но после read() с полным terminator не перепроверял время перед успешным возвратом. Добавлена проверка Instant::now() >= deadline после получения bytes и до распознавания завершённого header block.
- Интеграционный тест tx03_main_readiness_does_not_wait_for_http_body_or_connection_close сделан детерминированным: сервер читает полный GET request, отправляет headers и частичное body одним TCP write, оставляет соединение открытым и ждёт сигнал теста. Probe обязан вернуться до release сервера; это проверяет coalesced body и отсутствие ожидания EOF.
- **CI #3683:** [run 52149320550](https://github.com/agentnht/doh-health-monitor/actions/runs/52149320550), commit 23c353025876d708fd29e2186ce6cca728582c7e — Rust Core formatting failure из-за одного rustfmt layout mismatch. Основной job дошёл до Rust Core test suite (501 passed, 0 failed, 2 ignored), затем завершился failure при сборке test binary из-за дублированного #[test]. Workflow не дошёл до ZIP/runtime E2E/host-state/upload.
- Commit 6bdee2f57150f2b45f01bb433dce09f7540784f6 — rustfmt correction. Commit 6b025f74d7b6bda3e0792f69a1f62afe93a3aa3e — удалён повторный #[test]; production deadline guard не менялся.
- **CI #3684:** [run 52149829211](https://github.com/agentnht/doh-health-monitor/actions/runs/52149829211), final commit 6b025f74d7b6bda3e0792f69a1f62afe93a3aa3e — Rust Core formatting и основной telegram-bot job **SUCCESS**. Rust Core: **500 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый body/keep-alive test, fragmented-response deadline test и retry-backoff deadline test прошли. ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64.zip, ID 17992825297, SHA256 d6aea311ab9fdcad6a149c4e69fb1958ebcd0f12d410c92d4b2fb0057df01daf.
- **Итог HTTP code-level audit:** parser grammar/status/header bytes, 16 KiB limit и exact boundary, EOF/truncation, fragmented terminator, coalesced body, no-wait-for-body/EOF, connect/read/write timeout budgeting, retry backoff и deadline checks до/после socket reads покрыты реализацией и CI tests. Пакетная HTTP readiness работа закрыта на уровне кода и CI; TX-03/E2E-01 остаются открытыми для фактической operational/systemd acceptance на целевой системе. VPS не использовался и не изменялся.
### SUP-HTTP — изоляция panic в обработчике запроса и сохранение ёмкости worker pool; CI #3685–#3686 (2026-12-27)

- В `serve_inner()` каждый из 16 HTTP workers забирает задания из общей bounded queue (capacity 64). Ранее `handle_connection()` вызывался напрямую; panic из request handler завершал поток и навсегда уменьшал worker pool.
- Добавлен `run_http_worker()` и `catch_unwind(AssertUnwindSafe(...))` вокруг обработки каждого queued request. При panic пишется ERROR с индексом worker; поток не завершается, а возвращается к приёму следующего элемента очереди. Поэтому panic внутри `handle_connection()` не требует respawn/backoff и не уменьшает штатную ёмкость пула.
- Добавлен тест `http_worker_survives_panicking_request_handler_and_processes_next_request`: запускается один worker, первая задача намеренно паникует, вторая задача обязана обработаться тем же worker; проверяются два вызова handler и штатное завершение worker после закрытия очереди.
- Code commit `6ac6a2c3986f156393724cafdf1ba9b83a2a54f8` добавил panic boundary и regression test. **CI #3685:** [run 52151181003](https://github.com/agentnht/doh-health-monitor/actions/runs/52151181003) — Rust Core formatting SUCCESS; Rust Core tests: **501 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Основной job завершился failure на `clippy::type_complexity` для типа receiver; package build и последующие E2E шаги не засчитываются.
- Commit `1a91c765d5c79ccdad16e6eea5e6d702b2dd3f6c` ввёл `HttpWorkItem` и `HttpWorkReceiver` aliases, устранив Clippy warning без изменения поведения.
- **CI #3686:** [run 52151695295](https://github.com/agentnht/doh-health-monitor/actions/runs/52151695295), final commit `1a91c765d5c79ccdad16e6eea5e6d702b2dd3f6c` — независимый **Rust Core formatting SUCCESS** и основной `telegram-bot` job **SUCCESS**. Rust Core: **501 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый panic-recovery test прошёл. Clippy, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact `doh-health-monitor-v3.2.0-linux-amd64.zip`, ID `17991944435`, SHA256 `57be123dd841b49fb2cc48c54db02f3f55b1a56850c06f3bc9326485462ddbb0`.
- **Граница доказательства:** подтверждён panic именно внутри request handler и сохранение worker после него. Отдельная автоматическая замена worker при panic вне request-dispatch loop не добавлена; если требуется гарантия от произвольного внутреннего worker panic, это отдельное расширение supervision. Настоящий systemd/D-Bus и VPS не использовались.

### SUP-UDP — изоляция panic при обработке UDP-задания; CI #3688–#3689 (2026-12-28)

- В rust-core/src/dns_server.rs обработчик DNS peer уже имел собственную panic boundary и возвращал SERVFAIL при panic внутри peer handler. Но полный путь обработки полученного UDP job в worker loop не был защищён: неожиданный panic в логике задания мог завершить поток.
- Вынесен run_udp_worker_loop(); обработка каждого полученного UdpJob обёрнута в catch_unwind(AssertUnwindSafe(...)). При panic worker пишет ERROR с индексом и продолжает читать bounded queue. Учёт udp_queue_depth и active_udp выполняется с guard, поэтому при unwind счётчики возвращаются к корректным значениям.
- Добавлен udp_worker_survives_panicking_job_and_processes_next_job: один worker получает два задания; closure намеренно паникует на первом и успешно обрабатывает второе. Проверяются два вызова, одно успешное выполнение, нулевые active/queue counters и нормальное завершение потока после закрытия очереди.
- Code commit 3bfe4451e00b8c62f2b24794ee6f065e0f894f09. **CI #3688:** [run 52213925671](https://github.com/agentnht/doh-health-monitor/actions/runs/52213925671) — Rust Core formatting обнаружил только rustfmt layout mismatch в вызове truncate_udp_response; основной workflow не считается успешным.
- Commit b8a135ec4b55087934122dc94761e446af65e25d — форматирование-only correction, production behavior не менялся.
- **CI #3689:** [run 52214024993](https://github.com/agentnht/doh-health-monitor/actions/runs/52214024993), final commit b8a135ec4b55087934122dc94761e446af65e25d — независимый **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **502 passed, 0 failed, 2 ignored**; management broker: **14 passed**. TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64.zip, ID 18017991988, SHA256 02fb96a91c9d3a2fff335ee7283209a8e52917d9596dc9ff85b890f921badfc1.
- **Граница доказательства:** подтверждён panic при обработке отдельного UDP job и продолжение работы тем же worker. Panic вне closure обработки job, включая саму инфраструктуру цикла/получения задания, не приводит к supervisor restart; автоматическая замена worker и backoff policy не реализованы. Это локальная panic isolation, а не полный lifecycle supervisor.
- Настоящий systemd/D-Bus и VPS не использовались.

### SUP-PROBE — изоляция panic в ActiveDoH candidate workers; CI #3690–#3691 (2026-12-28)

- В active_doh_probe_runner.rs candidate workers запускались через std::thread::scope без panic boundary. Panic внутри probe_candidate мог выйти из scoped thread, распространиться через scope и сорвать весь selection cycle, включая scheduler callback.
- Добавлена per-candidate граница catch_unwind(AssertUnwindSafe(...)). Если обработка кандидата паникует, формируется полный набор неуспешных ProbeResult для каждого configured target этого кандидата с диагностической причиной; worker пишет ERROR с индексом и продолжает очередь кандидатов.
- Добавлена внешняя catch_unwind вокруг worker loop: неожиданный panic за пределами обработки candidate не выходит из scoped thread и не распространяется в scheduler. Такой worker завершается; автоматического respawn в рамках текущего цикла нет.
- Регрессионный тест probe_worker_survives_panicking_candidate_and_processes_next_candidate использует один worker и PanicOnceTransport: первый candidate вызывает injected panic, получает failure result, второй candidate успешно проходит DNS+HTTPS probes тем же worker. Проверяется полная матрица результатов и успешное восстановление обработки очереди.
- Первоначальный code commit 881b12365e1eeb6762279f4039441ccae1a01dd7. **CI #3690:** [run 52216738922](https://github.com/agentnht/doh-health-monitor/actions/runs/52216738922) — независимый Rust Core formatting обнаружил только rustfmt layout differences в импорте и двух assert expressions; основной job был skipped.
- Commit 2be176c9a5e02f11b69e711196e58edc20b3a73e — rustfmt correction и explicit move capture/references для worker closure.
- **CI #3691:** [run 52216832919](https://github.com/agentnht/doh-health-monitor/actions/runs/52216832919), final commit 2be176c9a5e02f11b69e711196e58edc20b3a73e — независимый **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **503 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый panic-isolation test прошёл. TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, Clippy, Python harness syntax, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64.zip, ID 18018817590, SHA256 8d486f43cb6220a2e793ee13045f3edb4e722dc8c988fbf64ff93a00b117c749.
- **Граница доказательства:** подтверждена изоляция panic при обработке кандидата и отсутствие распространения panic worker thread в scheduler. Внешняя boundary предотвращает unwind через scope, но worker при panic вне candidate processing завершается и не заменяется; respawn/replacement policy, backoff и health/metrics сигнал деградации пока отсутствуют. Поэтому SUP-PROBE закрыт только частично, полный supervision lifecycle остаётся открытым.
- Настоящий systemd/D-Bus и VPS не использовались.

### SUP-HTTP — supervisor restart для panic вне request handler; CI #3692–#3693 (2026-12-28)

- Предыдущий SUP-HTTP шаг защищал только вызов request handler. Panic в остальной части worker loop мог завершить один из 16 HTTP threads; число живых workers уменьшалось до конца процесса.
- Добавлен run_http_worker_supervised(): worker loop выполняется под внешним catch_unwind. При unexpected panic supervisor пишет ERROR с worker index и числом сбоев, ждёт bounded exponential backoff и повторно запускает loop с тем же shared receiver. Backoff: 50, 100, 200, 400, 800, затем максимум 1600 ms. Повторный запуск продолжается до штатного закрытия очереди или shutdown.
- worker_done теперь отправляется supervisor ровно один раз после окончательного выхода, а не отдельной попыткой worker loop; это сохраняет graceful-shutdown accounting при нескольких рестартах. Worker loop проверяет shutdown и не ждёт receiver timeout дольше 100 ms после запроса остановки.
- Существующая per-request catch_unwind сохранена: panic внутри handle_request не вызывает restart/backoff и тот же worker немедленно берёт следующее задание.
- Существующий тест http_worker_survives_panicking_request_handler_and_processes_next_request переведён на supervisor API. Добавлен http_worker_supervisor_restarts_after_unexpected_worker_panic_with_backoff: injected panic в before-receive boundary, затем тот же supervisor получает queued request и обрабатывает его; проверяется завершение worker и backoff sequence.
- Первоначальный commit 1cadd442526a38f77a2ddb763b8ee7fbb3bce33b. **CI #3692:** run 52217753822 отменён следующим исправляющим commit до завершения; не засчитывается как успешная проверка.
- Commit 161d3c632a84fb09c89252c9d8189434cb4e1d49 сохраняет отдельный request_shutdown Arc, используемый handler closure, при передаче supervisor собственного shutdown handle.
- **CI #3693:** [run 52217799331](https://github.com/agentnht/doh-health-monitor/actions/runs/52217799331), final commit 161d3c632a84fb09c89252c9d8189434cb4e1d49 — независимый **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **504 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Оба HTTP worker panic tests, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64.zip, ID 18018223777, SHA256 99e30506feda2d8f6a80b6f7b1ef806d2acf0af9a288ceb1e4d93b58a2c43668.
- **Граница доказательства:** подтверждён restart после injected panic в worker-loop boundary и сохранение worker capacity в тестовом сценарии. Backoff ограничивает частоту рестартов, но отдельные metrics/health endpoint для degraded worker и circuit-breaker/manual escalation при постоянных panic не добавлены. Поэтому SUP-HTTP остаётся частично закрытым до полного operational supervision contract.
- Настоящий systemd/D-Bus и VPS не использовались.

### SUP-UDP — supervisor restart для panic вне job processing; CI #3694–#3695 (2026-12-28)

- Предыдущий SUP-UDP шаг защищал обработку каждого UdpJob через catch_unwind, но panic в инфраструктуре worker loop вне closure задания мог завершить один из UDP threads без восстановления.
- Добавлены run_udp_worker_supervised() и bounded exponential restart backoff: 50, 100, 200, 400, 800 и максимум 1600 ms. Внешняя panic boundary охватывает worker loop; при unexpected panic логируется ERROR с worker index/failure count, после backoff loop запускается снова с теми же receiver, stop flag и counters. Supervisor прекращает рестарты при shutdown или штатном закрытии очереди.
- Существующая per-job panic boundary сохранена: panic при обработке одного UdpJob не запускает supervisor restart и worker сразу продолжает следующий job. ActiveUdp guard продолжает возвращать active_udp к корректному значению при unwind.
- Добавлен udp_worker_supervisor_restarts_after_unexpected_worker_panic_with_backoff: injected panic в before-receive boundary, затем тот же supervisor получает queued UdpJob и обрабатывает его. Проверяются повторный вход в worker loop, успешная обработка, нулевые active/queue counters и значения backoff.
- Code commit 30c6fe964dec57c29ff649771411216d46fd4f8a. **CI #3694:** [run 52218717458](https://github.com/agentnht/doh-health-monitor/actions/runs/52218717458) — Rust Core formatting обнаружил только rustfmt layout mismatch в существующем per-job regression test после расширения сигнатуры worker loop; основной job skipped.
- Commit fbe82c4233ca6986c64d4a2b7fff2aaf45137b92 — formatting-only correction; production behavior не менялся.
- **CI #3695:** [run 52218825547](https://github.com/agentnht/doh-health-monitor/actions/runs/52218825547), final commit fbe82c4233ca6986c64d4a2b7fff2aaf45137b92 — независимый **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **505 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Оба UDP panic recovery/supervisor tests, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64.zip, ID 18020196237, SHA256 cf7b7654cea83404640843a8d792732d3ae2ecc2343974d536826e4c645779fa.
- **Граница доказательства:** подтверждён restart после injected panic вне job handler и сохранение UDP worker capacity в тестовом сценарии. Backoff ограничивает частоту рестартов, но отдельные metrics/health endpoint и circuit-breaker/manual escalation при постоянных panic не реализованы. Поэтому SUP-UDP остаётся частично закрытым до полного operational supervision contract.
- Настоящий systemd/D-Bus и VPS не использовались.

### SUP-PROBE — supervisor restart для panic вне candidate processing; CI #3696–#3697 (2026-12-28)

- Предыдущий SUP-PROBE шаг изолировал panic внутри probe_candidate и создавал failure ProbeResult, но unexpected panic в остальной части worker loop завершал scoped thread. Хотя panic не выходил из scope, worker capacity в текущем probe cycle уменьшалась.
- Добавлены probe_worker_restart_backoff() и run_probe_worker_supervised(). Внешняя catch_unwind boundary теперь оборачивает полный candidate loop; при unexpected panic логируется ERROR с worker index/failure count, затем worker повторно запускает loop с теми же atomic candidate index и shared results после bounded exponential backoff: 50, 100, 200, 400, 800 и максимум 1600 ms. Shutdown прекращает цикл рестартов.
- Существующая per-candidate panic boundary сохранена: panic внутри probe_candidate преобразуется в неуспешные ProbeResult для всех configured targets кандидата, после чего тот же worker немедленно продолжает очередь без restart delay.
- Добавлен probe_worker_supervisor_restarts_after_unexpected_panic_with_backoff: injected panic вне candidate processing, повторный запуск closure тем же supervisor и успешное выполнение следующей операции; проверяются два вызова, одно успешное выполнение и backoff sequence.
- Code commit 30f67b733d65ecd1df2ab3124c898a0033644073. **CI #3696:** [run 52219831111](https://github.com/agentnht/doh-health-monitor/actions/runs/52219831111) — Rust Core formatting обнаружил только rustfmt layout mismatch в двух assert expressions; основной job skipped.
- Commit 64830655465053574b4db1487627be50cce01eff — formatting-only correction; дополнительно передан mutable worker closure непосредственно в catch_unwind, чтобы избежать избыточной closure обёртки.
- **CI #3697:** [run 52219923177](https://github.com/agentnht/doh-health-monitor/actions/runs/52219923177), final commit 64830655465053574b4db1487627be50cce01eff — независимый **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **506 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Оба ActiveDoH panic isolation/supervisor tests, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64.zip, ID 18019816892, SHA256 b9efd2cf5c1e0d2dd1b3831793cb83103e9d35be69dfba5830af27fade467a4a.
- **Граница доказательства:** подтверждён restart после injected panic вне candidate processing, сохранение обработки candidate queue и bounded backoff. Отдельные metrics/health endpoint и circuit-breaker/manual escalation при постоянных panic не реализованы. Поэтому SUP-PROBE остаётся частично закрытым до полного operational supervision contract.
- Настоящий systemd/D-Bus и VPS не использовались.

## Контрольная точка LOG-01 — structured event contract и реальный stderr emission; CI #3698–#3699 (2026-12-28)

- Расширен update_lifecycle_event_messages_have_stable_structured_fields: проверяются все 13 событий UPDATE_BEGIN, UPDATE_SERVICE_STOPPED, UPDATE_ONESHOT_IDLE, UPDATE_SATELLITE_INSTALLED, UPDATE_CONFIG_BACKUP_CREATED, UPDATE_CONFIG_MIGRATED, UPDATE_SERVICE_STARTED, UPDATE_READINESS_OK, UPDATE_READINESS_FAILED, UPDATE_COMMITTED, UPDATE_ROLLBACK_BEGIN, UPDATE_ROLLBACK_RESTORED и UPDATE_ROLLBACK_FAILED; каждый message начинается с event=<EVENT> и остаётся однострочным.
- Добавлен update_lifecycle_event_is_emitted_to_stderr_as_a_single_structured_line. Parent test запускает тот же test binary как child process с --exact/--nocapture; child вызывает production log_update_event("UPDATE_BEGIN", ...). Parent захватывает stderr и проверяет timestamped [INFO] event=UPDATE_BEGIN, structured build-id fields, single-line output и отсутствие token=/password= полей.
- Первоначальный commit 4de075280b15fc89a561783d3bbe33408d0e7364. **CI #3698:** [run 52220916988](https://github.com/agentnht/doh-health-monitor/actions/runs/52220916988) — Rust Core formatting обнаружил только rustfmt layout mismatch в assert; основной job skipped.
- Commit 87938e04875f49406ec341a89b09ada2e2d6b64c — formatting-only correction.
- **CI #3699:** [run 52221070412](https://github.com/agentnht/doh-health-monitor/actions/runs/52221070412), final commit 87938e04875f49406ec341a89b09ada2e2d6b64c — независимый **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **507 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Оба lifecycle event tests, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64.zip, ID 18020103498, SHA256 7393050b9c7d88ffb9ffc7a9474591b16f66f90ab8e04703f1f4a9cf577521d0.
- **Не засчитывать как успешный live benchmark:** best-effort Quad9 benchmark в этом же run завершился assertion failure: immediate success=8/reject=22; bounded-50ms success=24/reject=6 (6 queue timeouts, нарушено требование bounded wait); bounded-75ms success=30/reject=0. Workflow явно обработал это как non-blocking best-effort failure и продолжил deterministic checks, E2E, host-state preservation и artifact upload. Это отдельное наблюдение по реальному resolver/network timing, не failure LOG-01 и не Rust Core test suite.
- **Граница доказательства LOG-01:** теперь подтверждена реальная доставка production lifecycle event через logging::emit() в stderr в child process. Это не доказывает, что stderr фактически направляется в ожидаемый plugin.log/journald на целевой системе, и не доказывает восстановление полного update/rollback по реальному журналу. LOG-01 остаётся частично закрытым; target systemd/plugin.log acceptance и полный E2E-01 остаются открытыми. Секреты не включаются в tested event details; токены и содержимое config не журналировались.
- Настоящий systemd/journald и VPS не использовались.
## Контрольная точка E2E-01 — повтор recovery после восстановления config до запуска служб; CI #3701–#3703 (2026-12-28)

- Расширен RollbackRecoveryPaths callback after_config_restored. В production path используется no-op callback; он вызывается после восстановления и проверки config, записи предыдущего installed-state.json, но до start_services. Это точная fault-injection граница, не изменение production sequence.
- В tx03_external_recovery_restores_plugin_host_config_and_installed_state добавлен retryable interruption на этой границе. Первый вызов recover_pending_rollback_with_paths() реально выполняет восстановление plugin tree, host libexec, systemd unit snapshot, config и installed state; injected retryable error до service activation переводит durable update state в rollback_pending/rollback_retry_pending.
- Проверяется, что plugin marker, host marker, config и installed state уже относятся к предыдущей версии, а service-start callback ещё не вызывался. Второй вызов recovery повторно применяет восстановление и переводит state в rolled_back/rollback_complete; previously-active service callback вызывается один раз.
- CI #3701: https://github.com/agentnht/doh-health-monitor/actions/runs/52222463187 — Rust Core formatting failure: только rustfmt layout mismatch в новом callback; main job skipped.
- CI #3702: https://github.com/agentnht/doh-health-monitor/actions/runs/52222589209 — formatting success; Rust Core 506 passed, 1 failed, 2 ignored. Новый тестовый сценарий ошибочно повторно использовал injected daemon-reload failure и завершился до точки config restore. Это failure тестовой инъекции, не успешный результат; runtime E2E/host-state/artifact skipped.
- Commit a367e3bf3b4bc3af6b419b47b04f925c60f32860 изолировал fault injection: для этого сценария daemon-reload callback успешен, а единственный retryable failure происходит после config/installed-state restoration.
- CI #3703: https://github.com/agentnht/doh-health-monitor/actions/runs/52223056188, final commit a367e3bf3b4bc3af6b419b47b04f925c60f32860 — independent Rust Core formatting SUCCESS, основной telegram-bot job SUCCESS. Rust Core: 507 passed, 0 failed, 2 ignored; management broker: 14 passed. Новый recovery boundary test, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли.
- Live Quad9 benchmark в #3703 прошёл: immediate success=8/reject=22; bounded-50ms success=30/reject=0, queue_timeouts=0; bounded-75ms success=30/reject=0, queue_timeouts=0; max_in_flight=8. Immediate mode intentionally rejects excess burst traffic; bounded modes completed all 30 requests.
- Artifact doh-health-monitor-v3.2.0-linux-amd64, ID 18020918288, size 5,150,535 bytes.
- Граница доказательства: подтверждена повторяемость production recovery helper при retryable interruption после восстановления config/installed-state и до service activation. Это не аварийное завершение процесса, не power-loss test и не full production update entrypoint startup_gate() с настоящими service/systemd operations. Полный E2E-01 остаётся открытым до сквозного update pipeline и отдельного operational acceptance на disposable VM с настоящим systemd. VPS не использовался и не изменялся.
## Контрольная точка E2E-01 — повтор recovery между plugin root и host-level restore; CI #3706–#3707 (2026-12-28)

- Добавлен callback after_plugin_restored в RollbackRecoveryPaths. В production используется no-op; он вызывается сразу после восстановления plugin snapshot и до восстановления host-level libexec/satellite и systemd unit snapshot.
- В существующий полный external recovery test добавлена retryable interruption на этой границе. После первой попытки plugin marker уже previous, но host marker и systemd units остаются target/new; config и installed-state также ещё target/new; service-start callback не вызван. Durable state становится rollback_pending/rollback_retry_pending.
- Повторный вызов recover_pending_rollback_with_paths() повторно восстанавливает plugin tree, затем host-level satellites/units, config и installed-state, переводит state в rolled_back/rollback_complete и вызывает service-start callback один раз.
- **CI #3706:** [run 52224032218](https://github.com/agentnht/doh-health-monitor/actions/runs/52224032218) — Rust Core formatting failure только из-за layout одного assert; основной job skipped.
- Commit b8757bffce73915c395441614cd8217d44a1e498 — formatting-only correction.
- **CI #3707:** [run 52224128725](https://github.com/agentnht/doh-health-monitor/actions/runs/52224128725), final commit b8757bffce73915c395441614cd8217d44a1e498 — independent Rust Core formatting SUCCESS, основной telegram-bot job SUCCESS. Rust Core: **507 passed, 0 failed, 2 ignored**; management broker: 14 passed. Plugin/host recovery boundary tests, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли.
- Best-effort live Quad9 benchmark: immediate success=8/reject=22; bounded-50ms success=26/reject=4, queue_timeouts=4; bounded-75ms success=30/reject=0, queue_timeouts=0; max_in_flight=8. Следовательно, 50ms live queue budget в этом запуске не выдержал все запросы; 75ms завершил все 30. Это non-blocking benchmark observation, не failure Rust Core suite или основной workflow.
- Artifact doh-health-monitor-v3.2.0-linux-amd64, ID 18020764999, size 5,150,685 bytes.
- Граница доказательства: подтверждены два повторяемых rollback interruption points — после plugin root до host-level restore и после полного plugin/host/config/installed-state restore до service activation. Это retryable callback fault injection, не принудительное завершение процесса/power-loss и не полный production update entrypoint с настоящими systemd/service callbacks. E2E-01 остаётся открытым до full production update pipeline и operational acceptance на disposable VM. VPS не использовался и не изменялся.

## Контрольная точка E2E-01 — передача runtime-контекста startup-gate recovery callback; CI #3710–#3719 (2026-12-28)

- Вынесен тестовый startup-gate runtime с инъекцией snapshot root, host libexec, systemd unit directory, registration file и service callbacks. Production startup_gate() по-прежнему использует штатные системные пути и production callbacks; тестовый сценарий запускает production startup-gate control flow на изолированных root-owned временных путях.
- CI #3710: [run 52226867107](https://github.com/agentnht/doh-health-monitor/actions/runs/52226867107) — independent Rust Core formatting SUCCESS, основной telegram-bot job SUCCESS.
- Расширен контракт recovery callback внутри startup_gate_with_runtime(): callback получает ссылку на StartupGatePaths, чтобы следующий тестовый шаг мог вызвать именно recover_rollback_with_paths() с теми же изолированными путями и service callbacks, не обращаясь к production host directories. Существующие startup_gate_with_paths() callers сохраняют совместимый production callback через адаптер; поведение production recovery не менялось.
- CI #3715: [run 52228250159](https://github.com/agentnht/doh-health-monitor/actions/runs/52228250159) — formatting SUCCESS, Rust Core 507 passed / 1 failed / 2 ignored. Ошибка в тестовом harness: sudo очищал env vars и child process повторно запускал себя, поскольку не видел recursion guard. Это не runtime product failure.
- Commit 5d4697e93dbca6eced65e3fa9bd131b77ff5f4a2 передал child-test variables явно через sudo -n env. CI #3716: [run 52229522524](https://github.com/agentnht/doh-health-monitor/actions/runs/52229522524) — Rust Core formatting SUCCESS, основной telegram-bot job SUCCESS; полный pipeline, runtime Xray DNS E2E, host-state preservation и plugin ZIP upload прошли.
- В CI #3718: [run 52231916864](https://github.com/agentnht/doh-health-monitor/actions/runs/52231916864) Rust Core formatting SUCCESS; Rust Core 508 passed / 0 failed / 2 ignored, включая e2e01_startup_gate_executes_update_with_injected_host_paths. Main job завершился Clippy failure: два добавленных поля reload_systemd/systemd_reload в StartupGatePaths ещё не использовались. Эти поля удалены, поскольку будут добавлены вместе с кодом, который начнёт их использовать.
- Final code commit 9927f1758d989aa60f2087a8be64dbffd88a157a; cleanup commit c7357b07f9e3859e8edb35c9618eb0a9314242e4. **CI #3719:** [run 52232453368](https://github.com/agentnht/doh-health-monitor/actions/runs/52232453368), final commit c7357b07f9e3859e8edb35c9618eb0a9314242e4 — independent **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **508 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, best-effort live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64, ID 18024249268, size 5,150,305 bytes.
- **Граница доказательства:** подтверждён полный production startup-gate update path на изолированных host paths и безопасная тестовая root-owned fixture. Recovery callback пока ещё инъецируется в этом E2E update test; новый runtime-context callback contract подготовил возможность подключить настоящий recover_rollback_with_paths() к startup gate, но сам сквозной startup-gate → production rollback helper сценарий ещё не реализован. Не заявлять E2E-01 закрытым. Настоящие systemd/D-Bus и VPS не использовались; disposable-VM operational acceptance остаётся отдельным обязательным шагом.

## Контрольная точка E2E-01 — startup gate вызывает production rollback helper в отдельном процессе; CI #3720–#3723 (2026-12-28)

- Cross-process тест TX-03 переведён с startup_gate_with_paths() на startup_gate_with_runtime() с отдельными test-owned путями snapshot root, host libexec, systemd unit directory и registration file. В recovery callback передаётся StartupGatePaths; тестовый callback вызывает настоящий recover_rollback_with_paths(), используя его production snapshot validation, plugin/host/unit/config/installed-state restore и durable rollback state transitions.
- Сценарий сохраняет три отдельных процесса: первый проверяет readiness failure и claim единственной readiness retry; второй повторно проверяет недоступный HTTP endpoint, проходит через production startup gate в rollback и получает injected retryable daemon-reload failure; третий повторно проходит startup gate, вызывает production rollback helper и завершает rollback. Проверяются plugin/host/unit/config/installed-state markers, retry_pending checkpoint, stop/start callback sequence и rolled_back/rollback_complete.
- Systemd daemon-reload и service capture/stop/start callbacks остаются инъецированными тестовыми callbacks; filesystem restore и transaction logic выполняются production helper. Это не настоящий systemd/D-Bus и не VPS acceptance.
- **CI #3720:** [run 52233521806](https://github.com/agentnht/doh-health-monitor/actions/runs/52233521806) — Rust Core formatting failure только из-за rustfmt layout env assignment; main job skipped.
- Commit 39920f3e51bf6ad88e2760eb63a685991ca57042 — formatting-only correction.
- **CI #3721:** [run 52233603470](https://github.com/agentnht/doh-health-monitor/actions/runs/52233603470) — independent Rust Core formatting SUCCESS; main job failed Clippy dead_code, поскольку новые runtime fields читались только из test-only callback. Rust Core до Clippy: 508 passed, 0 failed, 2 ignored.
- Commit ea59247af041b044e38aefca4b0ed17b2ba1164d перенёс production startup_gate() на startup_gate_with_runtime() и добавил recover_rollback_with_startup_paths(), который передаёт production runtime paths и real systemd callbacks в recover_rollback_with_paths(). Старый startup_gate_with_paths() оставлен test-only.
- **CI #3722:** [run 52234043016](https://github.com/agentnht/doh-health-monitor/actions/runs/52234043016) — formatting SUCCESS, main job failed Clippy dead_code для obsolete recover_rollback wrapper и тестового RollbackRecoveryFn alias в production build. Обёртка удалена; alias помечен cfg(test).
- Final code commit 6e29f1584546fa100636648c090d7134c5415832. **CI #3723:** [run 52234468626](https://github.com/agentnht/doh-health-monitor/actions/runs/52234468626) — independent **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **508 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый cross-process startup-gate → production rollback-helper test, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, best-effort live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Artifact doh-health-monitor-v3.2.0-linux-amd64, ID 18024534242, size 5,150,286 bytes.
- **Результат:** закрыта тестовая граница «readiness failure → startup gate → production rollback helper → retryable recovery → новый процесс → успешный rollback» на изолированной filesystem fixture. E2E-01 всё ещё не закрыт целиком: полный success path update + readiness verification + commit и реальная operational acceptance на disposable VM с systemd остаются отдельными проверками. VPS не использовался и не изменялся.

## Контрольная точка E2E-01 — production update → HTTP readiness → durable commit; CI #3726–#3729 (2026-12-28)

- Расширен e2e01_startup_gate_executes_update_with_injected_host_paths: тест выполняет startup_gate_with_runtime() на изолированных root-owned путях, который проходит полный update pipeline (snapshot, stop callbacks, satellite install, config backup/migration, start callbacks, durable starting/readiness_pending state).
- После startup gate тест поднимает локальный HTTP health server и вызывает настоящий verify_update_readiness() с GET /healthz; сервер отвечает HTTP/1.1 200. До commit проверяется, что transaction всё ещё starting/readiness_pending и installed-state отсутствует.
- Затем тест вызывает production commit logic через commit_after_ready_with_paths() с test-owned plugin root, host libexec, unit dir, last-good snapshot и root-owned executable fixture. Сам production commit helper выполняет satellite readiness check, публикует plugin-management.sh и recovery executable через штатный copy_regular_file() (без ослабления owner checks), записывает installed-state и committed state, после durable commit ротирует last-good snapshot.
- Проверяется installed_build_id/release_id/config_generation/satellites_build_id, наличие опубликованных host files, last-good snapshot соответствующий target build и валидность snapshot.
- Production commit_after_ready() теперь тонкая обёртка, передающая реальные plugin_root(), HOST_LIBEXEC, UNIT_DIR, last_good_path() и current_exe() в commit_after_ready_with_paths(). Старая snapshot_current() fixed-path обёртка удалена как неиспользуемая; production snapshot code — snapshot_current_with_paths().
- **CI #3726:** [run 52235717973](https://github.com/agentnht/doh-health-monitor/actions/runs/52235717973) — Rust Core formatting failure только из-за rustfmt layout одного assert; основной job skipped.
- Commit 4d41e30bee5f943430a0a092af87e64a945f8ee5 — formatting-only correction. **CI #3727:** [run 52235792798](https://github.com/agentnht/doh-health-monitor/actions/runs/52235792798) — independent Rust Core formatting SUCCESS; main job выявил ошибку test fixture: cargo test current_exe() не удовлетворял production root-owner/regular-file gate при публикации recovery executable. Update и HTTP readiness уже прошли до этой точки.
- Commit f838bde9525441c84c35b6191ce622be216a2a6e заменил source executable в тесте на заранее созданный root-owned regular file внутри изолированного plugin fixture; production owner checks не менялись. **CI #3728:** [run 52236275995](https://github.com/agentnht/doh-health-monitor/actions/runs/52236275995) — formatting SUCCESS; новый E2E test и Rust Core suite прошли (508 passed, 0 failed, 2 ignored), но main job не прошёл Clippy из-за оставшейся неиспользуемой snapshot_current() wrapper. Первая попытка main job также имела отдельный transient failure в management-broker socket test; при повторном запуске этого job management-broker прошёл 14/14, а единственной оставшейся причиной failure была dead_code для snapshot_current().
- Final code commit c21f68547b585942fb86649c1d9edf928a4c47f5 удалил obsolete wrapper. **CI #3729:** [run 52237215179](https://github.com/agentnht/doh-health-monitor/actions/runs/52237215179) — independent **Rust Core formatting SUCCESS**, основной telegram-bot job **SUCCESS**. Rust Core: **508 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый full update→HTTP readiness→commit test, Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Live Quad9 benchmark: immediate 8 success/22 reject; bounded-50ms 30/30, 0 queue timeouts; bounded-75ms 30/30, 0 queue timeouts; max in-flight 8. Artifact doh-health-monitor-v3.2.0-linux-amd64, ID 18027545713, size 5,149,979 bytes.
- **Результат:** подтверждён полный update success path на изолированной filesystem fixture: startup gate выполняет update, настоящий HTTP readiness probe возвращает 200, commit остаётся заблокирован до readiness, затем production commit logic durable пишет installed-state/committed и публикует last-good snapshot. Recovery executable в тесте — root-owned fixture file, а не работающий тестовый бинарник; это проверяет production file-publication safeguards, но не полноценный exec/restart recovery на целевой ОС.
- E2E-01 по-прежнему не закрыт целиком: отсутствует operational acceptance на disposable VM с настоящими systemd/D-Bus, unit/service lifecycle и фактическим процессным re-exec после rollback. CI использовал callbacks для service control; VPS не использовался и не изменялся.

## Контрольная точка E2E-01 / TX-01 — аварийное завершение процесса внутри rollback и recovery новым процессом; CI #3730–#3732 (2026-12-28)

- В тесте `tx03_external_recovery_restores_plugin_host_config_and_installed_state` добавлен отдельный сценарий настоящей границы процесса. Первый процесс проходит production startup gate и входит в `recover_rollback_with_paths()`; после записи durable `rollback_pending/rollback_started`, остановки служб и восстановления plugin root injected callback вызывает `libc::_exit(86)`. Это намеренно обходит Rust destructors, panic unwinding, обработчики ошибок и сохранение retryable failure state.
- Родитель проверяет состояние непосредственно после аварийного завершения: plugin marker уже предыдущего поколения; host libexec и systemd units остаются целевого поколения; config и installed state ещё целевые; сервисы остановлены; transaction остаётся `rollback_pending/rollback_started`, `rollback_attempted=true`.
- Затем отдельный новый процесс повторно входит через production startup gate и вызывает настоящий rollback helper. Повторное восстановление завершается `rolled_back/rollback_complete`; проверены previous plugin/host/unit/config/installed-state и последовательность service callbacks `stop → stop → start`. Повторный stop ожидаем: после аварийного завершения первый процесс уже остановил активные службы, но durable transaction не дошла до service activation.
- **CI #3730:** [run 52251631085](https://github.com/agentnht/doh-health-monitor/actions/runs/52251631085) — formatting failure: rustfmt требовал свернуть условие и форматировал две длинные цепочки assert; основной job skipped.
- **CI #3731:** [run 52251723955](https://github.com/agentnht/doh-health-monitor/actions/runs/52251723955) — formatting failure: одна из двух одинаковых цепочек assert осталась неотформатированной; основной job skipped. Исправление ограничено formatting.
- **CI #3732:** [run 52251814217](https://github.com/agentnht/doh-health-monitor/actions/runs/52251814217), final commit `b6658bb044028f71fba593925a50a86a54189aed` — independent **Rust Core formatting SUCCESS**, основной `telegram-bot` job **SUCCESS**. Rust Core: **508 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Новый abrupt-process-crash recovery test прошёл. Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Quad9: immediate 8 success/22 reject; bounded-50ms 30/30, bounded-75ms 30/30, queue timeouts 0, max in-flight 8. Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `18032362142`, size 5,149,983 bytes.
- **Граница доказательства:** `_exit(86)` доказывает восстановление после abrupt process termination без Rust cleanup/error persistence на конкретной plugin/host границе. Это не физический power-loss test: он не имитирует потерю питания, write-cache flush failure или повреждение файловой системы. Следующие точки для TX-01 — аварийное завершение на границах host/unit/config/installed-state и commit/snapshot rotation, затем отдельная disposable-VM/systemd acceptance. VPS не использовался и не изменялся.

## Контрольная точка E2E-01 / TX-01 — аварийное завершение после durable restore, до service activation; CI #3733–#3735 (2026-12-28)

- Расширен тот же multi-process production rollback test второй hard-crash точкой. Отдельный процесс проходит production startup gate и настоящий `recover_rollback_with_paths()`; после восстановления plugin root, host libexec, systemd unit snapshot, config и installed state, но непосредственно перед `start_services`, injected callback вызывает `libc::_exit(87)`.
- Родитель проверяет, что после аварийного завершения все plugin/host/unit/config/installed-state markers уже соответствуют предыдущему поколению, но durable transaction всё ещё `rollback_pending/rollback_started`; service event log содержит только `stop`, без `start`.
- Новый процесс повторяет rollback из durable pending state, заново останавливает службы, идемпотентно подтверждает restore и вызывает start callback; state становится `rolled_back/rollback_complete`, event sequence — `stop → stop → start`.
- **CI #3733:** [run 52252927611](https://github.com/agentnht/doh-health-monitor/actions/runs/52252927611) — Rust Core formatting failure: rustfmt требовал развернуть одну цепочку assert; основной job skipped.
- **CI #3734:** [run 52253014789](https://github.com/agentnht/doh-health-monitor/actions/runs/52253014789) — Rust Core formatting SUCCESS; основной job failure в новом сценарии: тестовый daemon-reload callback не принимал режим `crash-after-config` и возвращал ошибку до контрольной точки `_exit(87)`. Production recovery code не менялся.
- Commit `72595f9522435e1f9a9bacda6f5d7a6bf9cd57e9` расширил только test callback mode: daemon reload считается успешным в двух режимах аварийного завершения, чтобы выполнение дошло до соответствующего fault-injection hook.
- **CI #3735:** [run 52253497789](https://github.com/agentnht/doh-health-monitor/actions/runs/52253497789), commit `72595f9522435e1f9a9bacda6f5d7a6bf9cd57e9` — independent **Rust Core formatting SUCCESS**, основной `telegram-bot` job **SUCCESS**. Rust Core: **508 passed, 0 failed, 2 ignored**; management broker: **14 passed**. Оба abrupt process termination сценария (#3732 plugin/host boundary и #3735 before service activation) прошли. Clippy, TX-05, ShellCheck, Web UI/management contracts, Telegram checks/tests/integration, plugin ZIP build/test, live Quad9 benchmark, Xray checker, runtime isolation, Xray DNS→SmartDNS→Quad DoH E2E, host-state preservation и artifact upload прошли. Quad9: immediate 8 success/22 reject; bounded-50ms 30/30, bounded-75ms 30/30, queue timeouts 0, max in-flight 8. Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `18031779952`, size 5,149,998 bytes.
- **Граница доказательства:** подтверждены два abrupt process termination checkpoint-а: (1) после plugin root restore до host restore; (2) после plugin/host/config/installed-state restore до service activation. `_exit` обходит cleanup и обработку ошибки, но не является физическим power-loss test и не моделирует повреждение файловой системы или потерю write cache. Следующий TX-01 шаг — crash boundary во время snapshot slot/last-good rotation и отдельная disposable-VM/systemd acceptance. VPS не использовался и не изменялся.
