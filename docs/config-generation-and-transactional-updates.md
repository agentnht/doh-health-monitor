# Поколения конфигурации и транзакционное обновление

**Статус:** реализация внесена в код; окончательное принятие зависит от полного Rust Core CI и Docs CI, затем требуется отдельная VPS-приёмка.
**Ветка:** `experiment/rust-quad-doh-integration`.

Документ описывает фактический контракт текущей реализации. Он отделяет автоматическую проверку/восстановление от первого перехода на транзакционную модель, для которого нужен предварительный baseline до распаковки первого нового ZIP.

## 1. Цели и инварианты

Система должна:

1. Различать поколение конфигурации, версию релиза и конкретную сборку.
2. Обнаруживать каждую новую сборку, даже если `release_id` не изменился.
3. Обновлять основной комплект и host-level копии сателлитов как согласованную транзакцию.
4. Не затрагивать сателлиты при обычном Stop/Start.
5. Не запускать DNS и фоновые workers до завершения update/recovery gate.
6. Проверять готовность основного HTTP health endpoint и тех сателлитов, которые были активны до обновления.
7. При неудаче восстанавливать предыдущий комплект и совместимое с ним поколение config.
8. Не хранить копии основного бинарника в `data`.

Rust — источник истины для чтения/валидации config, совместимости поколений, миграций, манифеста и state machine. JSON-файлы содержат декларативные метаданные и durable state, но не заменяют Rust-логику.

## 2. Поколения конфигурации

### 2.0. Статус поколений и историческая модель

Поколение `1` — **виртуальный базовый формат**, заранее введённый как контракт для тестирования будущих изменений конфигурации и обратной совместимости. Рабочего тестового или production-релиза Rust поколения `1.0` не существовало. Rust-версия ещё не запускалась на VPS.

Поколение `1.1` — первое фактически реализованное поколение Rust и первое реальное поколение Rust в проекте. Номер `1.1` обозначает идентификатор формата/схемы; он не подразумевает существование выпущенной Rust-версии `1.0`.

Поэтому переход `1 → 1.1` — **синтетический compatibility/migration scenario** от условного базового формата к первому фактическому Rust-формату. Отсутствие `config_generation` и явное значение `"1"` обозначают этот условный legacy-контракт, а не доказывают, что такой конфиг когда-либо был записан Rust production-релизом. Исторические fixtures могут происходить из конкретных исходных ревизий, но это не превращает виртуальное поколение в выпущенный Rust-релиз.

### 2.1. Поддерживаемые поколения

- Отсутствующее поле `config_generation` означает поколение `"1"`.
- Явное `"1"` также означает поколение 1.
- Текущий целевой формат — `"1.1"`.
- Неизвестные значения отклоняются Rust validator-ом.
- `Config::default_config()` и `defaults/config.json` создают поколение `"1.1"`.
- Поколение меняется только при изменении формата или требований к config, а не при каждой сборке.

Переход 1 → 1.1 служит проверкой заранее предусмотренного compatibility path, а не обновлением с реально выпущенного Rust 1.0. Миграция добавляет `"config_generation": "1.1"`; если `initialized` отсутствует, выводит его из сохранённых DNS listener (оба UDP/TCP адреса заданы — `true`, оба отсутствуют/пусты — `false`); явно заданное `initialized` не переопределяет. Затем Rust валидирует результат через `Config::from_json` и атомарно заменяет рабочий файл. Остальные настройки сохраняются.

### 2.2. `config-schema.json`

Файл располагается в корне plugin root и входит в ZIP. Текущий реестр содержит:

- `schema_version: 1`;
- `current_generation: "1.1"`;
- описания поколений `1` и `1.1`;
- миграцию `1 → 1.1` типа `metadata_only`.

При запуске Rust сверяет поколение из build manifest с `current_generation` в schema registry. Фактическое преобразование выполняется Rust-кодом, а не Bash или JSON. Config document обязан иметь JSON object в корне; массивы, scalar и null не трактуются как legacy generation 1.

## 3. Идентификаторы и манифесты

### 3.1. Различие идентификаторов

| Поле | Назначение |
|---|---|
| `config_generation` | Формат и требования к config |
| `release_id` | Версия релиза из `manifest.json` |
| `build_id` | Уникальная конкретная сборка |

Build ID включает Git SHA, уникальный CI run ID (либо локальный timestamp) и номер попытки. Поэтому повторная сборка одного release создаёт новый build ID.

### 3.2. `build-manifest.json`

Сборка создаёт файл после подготовки бинарников и host-level артефактов. Он входит в ZIP и содержит `format_version`, `build_id`, `release_id`, `config_generation` и пять satellite entries:

| Артефакт | Scope | Source в ZIP | Host target |
|---|---|---|---|
| Telegram Bot | `telegram` | `bin/doh-health-monitor-telegram-bot` | `/usr/local/libexec/doh-health-monitor/doh-health-monitor-telegram-bot` |
| Management Broker | `telegram` | `bin/doh-health-monitor-management-broker` | `/usr/local/libexec/doh-health-monitor/doh-health-monitor-management-broker` |
| Plugin management | `telegram` | `scripts/plugin-management.sh` | `/usr/local/libexec/doh-health-monitor/plugin-management.sh` |
| Telegram cleanup | `telegram` | `scripts/telegram-bot-cleanup.sh` | `/usr/local/libexec/doh-health-monitor/telegram-bot-cleanup.sh` |
| Package backup helper | `always` | `scripts/plugin-backup.sh` | `/usr/local/libexec/doh-health-monitor/plugin-backup.sh` |

Каждая запись содержит SHA-256 и mode `0755`. Rust проверяет точный набор имён, scope, source и target, безопасные относительные пути и каждый компонент source path (symlink запрещён), разрешённый host target, mode и SHA-256. Scope `always` устанавливается независимо от Telegram activation; entries `telegram` устанавливаются только при наличии Telegram registration.

SHA проверяется на границе установки. На обычном Stop/Start полный пересчёт SHA сателлитов не выполняется.

### 3.3. `data/installed-state.json`

Хранит:

- `installed_build_id`;
- `release_id`;
- `config_generation`;
- `satellites_build_id` (nullable, если host-level комплект не установлен).

Файл записывается атомарно с mode `0600`. Его build ID сравнивается с текущим манифестом при старте.

## 4. Early startup gate и обычный Stop/Start

Rust gate запускается после захвата process lock и инициализации файлов данных, но до запуска DNS, HTTP и фоновых workers. Последовательность:

1. Прочитать update state. Если транзакция не завершена, выполнить rollback из last-good до проверки нового package manifest: повреждённый manifest или артефакт нового ZIP не должен блокировать восстановление.
2. При отсутствии pending transaction проверить build manifest и config schema.
3. Заблокировать запуск при `rollback_failed`.
4. Сравнить текущие build/config generations с installed state.
5. Выбрать обычный запуск или update transaction.

| Состояние | Действие |
|---|---|
| Build ID и поколение совпадают, транзакции нет | Обычный запуск |
| Build ID изменился | Обновление комплекта; миграция только если изменилось поколение |
| Поколение config отличается от установленного состояния | Проверка совместимости и транзакционная миграция |
| Найдена незавершённая транзакция | Rollback до запуска workers |
| `rollback_failed` | Fail closed; требуется ручная диагностика |

После успешного commit новый startup сверяет build ID last-good. Если процесс завершился после durable commit, но до обновления last-good, snapshot восстанавливается из текущего комплекта до запуска workers.

Обычный Stop/Start:

- не останавливает и не перезапускает Bot, Broker, Cleanup Timer или Backup Timer;
- не копирует host-level файлы;
- не запускает миграцию;
- не изменяет config backup или last-good;
- не пересчитывает SHA сателлитов.

## 5. Сателлиты и lifecycle

Внешние systemd units:

| Unit | Назначение |
|---|---|
| `doh-health-monitor-telegram-bot.service` | Telegram Bot |
| `doh-health-monitor-management-broker.service` | Broker |
| `doh-health-monitor-telegram-bot-cleanup.service` | Cleanup oneshot |
| `doh-health-monitor-telegram-bot-cleanup.timer` | Cleanup timer |
| `doh-health-monitor-panel-autostart.service` | Boot-time Panel API helper |
| `doh-health-monitor-backup.service` | Daily package backup oneshot |
| `doh-health-monitor-backup.timer` | Daily backup timer |

Panel API Autostart — boot-time oneshot, не watchdog. Он не управляет сателлитами и не запускается при каждом Stop/Start.

Перед обновлением сохраняется активное состояние Bot, Broker, Cleanup Timer и Backup Timer, а также значения `NRestarts` Bot/Broker. Timer units штатно останавливаются; уже выполняющиеся cleanup/backup oneshots должны завершиться. Затем останавливаются Bot и Broker. `disable` не используется.

После установки новых файлов запускаются только те units, которые были активны до транзакции. Проверяется active state, Broker socket, отсутствие роста `NRestarts` и завершение cleanup/backup oneshots. Неактивные до обновления units не включаются самопроизвольно.

## 6. Транзакционное обновление

### 6.1. Почему gate обязателен

LucX-UI распаковывает ZIP до запуска нового sidecar. Поэтому прежний plugin root уже перезаписан к моменту старта нового Rust binary. Host-level сателлиты могут продолжать работать и вызывать заменяемые файлы.

Предыдущий комплект хранится вне plugin root. Незавершённая транзакция обнаруживается новым daemon до запуска обычных workers. Ручной Start через Panel API также попадает в Rust gate.

### 6.2. Последовательность

1. LucX-UI останавливает sidecar и распаковывает ZIP.
2. Новый daemon захватывает process lock, инициализирует runtime files и выполняет early startup gate.
3. Gate проверяет manifest/schema и читает installed/update state.
4. При новом build ID создаётся durable `update-state.json` до первой операции над host-level файлами.
5. Проверяется наличие last-good, соответствующего предыдущему installed build.
6. Сохраняется состояние активных units и счётчики автоматических рестартов Bot/Broker.
7. Останавливаются Cleanup и Backup timers; ожидается завершение выполняющихся oneshots (до 60 секунд для Cleanup и до 300 секунд для Backup).
8. Останавливаются Bot и Broker; проверяется, что они перестали быть active.
9. Host-level файлы подготавливаются во временных файлах, сверяются по SHA и атомарно заменяются. Backup helper устанавливается всегда; Telegram artifacts — только при наличии registration.
10. При необходимости создаётся поколенческий config backup, затем выполняется Rust migration.
11. Запускаются только ранее активные Bot, Broker и timers.
12. Основной daemon загружает/валидирует config и bind-ит UDP, TCP и HTTP listeners. Пока update не committed, запускается только HTTP health listener; DNS UDP/TCP workers, SRC updater, event socket и scheduler остаются gated.
13. Проверяется HTTP `GET /healthz` (HTTP 200), состояние сателлитов, Broker socket, restart counters и quiescence oneshots.
14. Записываются installed state и `committed`; новый пакет и host-level комплект атомарно становятся last-good.
15. Только после commit запускаются DNS workers и фоновые workers, затем публикуется обычный READY marker.

В setup-only режиме DNS listeners не создаются; readiness ограничивается config, HTTP health и сателлитами, которые были активны.

Если gate/readiness завершается ошибкой до commit, update state остаётся pending. Следующий запуск выполняет rollback до старта workers. Ошибка после commit относится к обычной runtime-диагностике: комплект уже прошёл обязательный update readiness.

### 6.3. Установка host-level файлов

Rust проверяет пять разрешённых manifest entries. Источники должны быть обычными файлами внутри plugin root; host targets разрешены только внутри `/usr/local/libexec/doh-health-monitor/`. Файлы копируются во временные файлы в target directory, получают mode/owner root:root, сверяются по SHA и публикуются rename-ом. При rollback восстанавливаются весь host libexec directory и контролируемые systemd unit files из last-good.

## 7. Config migration и backup

Текущий тестовый переход — только `1 → 1.1` (виртуальный legacy-формат → первое фактическое поколение Rust):

1. Прочитать config; отсутствие поля означает поколение `1`.
2. Проверить поддерживаемый переход.
3. Атомарно сохранить исходный файл как `data/config.json.gen-1.bak`; суффикс `gen-1` обозначает условный формат, а не установленный Rust-релиз.
4. Записать ссылку на backup в update state до изменения рабочего config.
5. Добавить `config_generation: "1.1"`.
6. Если `initialized` отсутствует, вывести его из сохранённых DNS listener; явно заданное значение не переопределять.
7. Валидировать результат Rust `Config::from_json`.
8. Атомарно заменить `config.json`.

Если поколение уже целевое, backup не создаётся и config не переписывается. Неизвестные поколения и неподдерживаемые переходы блокируют update. При rollback восстанавливается именно backup, указанный в durable update state, после проверки совместимости.

Схема backup:

```text
data/
    config.json
    config.json.gen-1.bak
```

Backup создаётся только перед миграцией. Обычный Stop/Start и ночной package archive его не меняют. Бинарники в `data` не копируются.

## 8. Last-good

### 8.1. Расположение и защита

`/var/lib/doh-health-monitor/last-good/`

Каталог вне plugin root и вне `data`, root:root; родительский каталог защищён mode `0700`. В нём сохраняется предыдущий успешно установленный комплект.

### 8.2. Содержимое

- plugin package files, включая основной бинарник, скрипты, Web UI, defaults, `config-schema.json` и `build-manifest.json`;
- host-level `/usr/local/libexec/doh-health-monitor/`;
- контролируемые systemd units Bot, Broker, Cleanup, Panel Autostart и Backup.

Из plugin snapshot исключаются `data/`, `backup/` и `plugin.log`. Рабочий config восстанавливается отдельным поколенческим backup.

### 8.3. Атомарное обновление

Новый snapshot сначала создаётся в staging directory. Предыдущий last-good сохраняется как `.last-good.previous`; новый каталог публикуется rename-ом. Старый snapshot удаляется только после успешной публикации. При восстановлении, если основной last-good отсутствует, проверяется previous slot.

Commit state и installed state становятся durable до ротации last-good. Если процесс прервался после commit, но до snapshot, следующий startup сравнивает build ID и завершает snapshot до обычного запуска. Если last-good не может быть восстановлен/обновлён, startup блокируется.

## 9. Ежедневный package archive

Ночной архив и last-good — разные механизмы.

- Каталог: `<plugin-root>/backup/`.
- Расписание: ежедневно в 03:00.
- Имя: `dhm.gen-<config_generation>.tar.gz`.
- Хранение: одна последняя успешно проверенная копия.
- Helper: `scripts/plugin-backup.sh`, host copy — `/usr/local/libexec/doh-health-monitor/plugin-backup.sh`.
- SSH management menu устанавливает/обновляет `doh-health-monitor-backup.service` и `doh-health-monitor-backup.timer`.

Архив включает package files, в том числе build manifest и config schema, но исключает:

```text
backup/
data/
plugin.log
```

Helper создаёт временный архив в backup directory, проверяет его через `tar -tzf`, атомарно публикует новый файл и только после успеха удаляет архивы предыдущих поколений. При ошибке старый архив остаётся. Backup timer и выполняющийся backup oneshot участвуют в update lifecycle: timer останавливается, oneshot завершается до замены helper.

## 10. Readiness и commit

Обязательные update checks:

**Комплект**
- build manifest и config schema соответствуют целевой сборке;
- точный набор пяти host artifacts присутствует;
- SHA исходников и установленных файлов совпадает;
- config валиден и соответствует целевому поколению.

**Сателлиты**
- каждый ранее активный unit снова active;
- Bot/Broker не увеличили `NRestarts` относительно значения до update;
- Broker socket доступен, если Broker был активен;
- Cleanup и Backup oneshots завершены;
- ранее активные timers снова active.

**Основной daemon**
- config загружен и валиден;
- UDP/TCP DNS sockets и HTTP listener успешно bind-нуты для initialized config;
- HTTP `/healthz` отвечает HTTP 200;
- до commit DNS workers, SRC updater, event socket и scheduler не запускаются.

После commit запускаются DNS и остальные workers. Readiness gate не заменяет отдельные VPS DNS E2E и нагрузочные испытания.

## 11. Update state и recovery

Файл: `data/update-state.json`.

Он атомарно записывается с fsync до перехода к следующей опасной операции. Содержит status/phase, previous и target build/release/config generations, сохранённое состояние сателлитов, restart counters, config backup filename и `rollback_attempted`.

Текущие status значения:

| Status | Значение |
|---|---|
| `update_pending` | Транзакция начата |
| `migration_applied` | Миграция завершена |
| `starting` | Сателлиты запущены; ожидается main readiness/commit |
| `committed` | Новый комплект принят |
| `rollback_pending` | Recovery выполняется |
| `rolled_back` | Предыдущий комплект восстановлен |
| `rollback_failed` | Автоматическое восстановление не удалось |

Phase дополнительно отражает `prepared`, `satellites_stopped`, `satellites_installed`, `config_backup_created`, `migration_applied`, `readiness_pending`, `rollback_started`, `rollback_complete` или `manual_recovery_required`.

Незавершёнными считаются все update/recovery statuses до `committed` или `rolled_back`. Повторный запуск сначала выполняет recovery. Одна автоматическая попытка rollback; если она не удалась, фиксируется `rollback_failed`, и обычный запуск блокируется.

## 12. Rollback

1. Записать `rollback_pending` и `rollback_attempted=true`.
2. Остановить активные новые Bot/Broker/timers и дождаться oneshots.
3. Восстановить plugin package из last-good, не затрагивая `data`, `backup` и `plugin.log`.
4. Восстановить host libexec и контролируемые systemd units.
5. Если миграция применялась, восстановить config из указанного generation backup и проверить Rust validator.
6. Восстановить previous installed state.
7. Запустить только те сателлиты, которые были активны до транзакции; проверить active state и отсутствие новых автоматических рестартов.
8. Записать `rolled_back`.
9. Повторно выполнить восстановленный бинарник через exec, чтобы процесс продолжил работу именно на восстановленном коде.

При ошибке обязательного шага recovery следующая попытка не повторяет rollback автоматически: устанавливается `rollback_failed` и требуется ручная диагностика.

## 13. Panel API Autostart и ручной Start

Boot-time helper проверяет `data/update-state.json` до Panel API Start:

- `committed` и `rolled_back` разрешают обычный Start;
- незавершённые состояния пропускают автоматический Start;
- `rollback_failed`, неизвестное или повреждённое состояние блокирует Start с ошибкой.

Это дополнительная защита. Ручной Start из UI/API может обойти helper, поэтому основной gate находится в Rust.

## 14. Первый переход на транзакционную модель

У старой версии, установленной до этого механизма, нет `installed-state.json`, `build-manifest.json` и last-good snapshot. После распаковки первого нового ZIP новый Rust binary уже не может восстановить прежний package из plugin root: ZIP overlay произошёл до его запуска.

Поэтому перед первым VPS deployment нового транзакционного build требуется один раз создать baseline **до распаковки ZIP**:

1. Остановить основной плагин через Panel API.
2. Сохранить новый ZIP на VPS, не распаковывая его поверх установленного plugin root.
3. Извлечь из нового ZIP `scripts/plugin-management.sh` во временный файл.
4. Запустить его с `LUCX_PLUGIN_DATA`, указывающим на текущий plugin data directory:

```bash
unzip -p /path/to/new-plugin.zip scripts/plugin-management.sh > /tmp/dhm-plugin-management.sh
chmod 0700 /tmp/dhm-plugin-management.sh
LUCX_PLUGIN_DATA=/usr/local/x-ui/bin/plugins/doh-health-monitor/data \\
  bash /tmp/dhm-plugin-management.sh --prepare-transactional-update
```

Команда требует root и остановленный daemon. Она создаёт last-good из ещё установленного старого plugin root, host libexec и существующих units, а также legacy installed state. Если установленный package уже содержит build manifest, его generation должна совпадать с рабочим config. Существующий baseline не перезаписывается.

После этого можно устанавливать ZIP обычным способом. Если предварительная команда не выполнена, первый startup создаст baseline из уже распакованного нового package; это позволит восстановить config/host files при bootstrap failure, но **не позволит откатить код к предыдущему ZIP**. Поэтому для первой VPS-приёмки pre-update baseline обязателен.

## 15. Поведение сценариев

| Сценарий | Поведение |
|---|---|
| Обычный Stop/Start | Только основной sidecar; сателлиты и backups не переустанавливаются |
| Reboot без pending transaction | Обычный startup |
| Новый ZIP, тот же release | Новый build ID обнаруживается |
| Новый build, то же поколение | Обновление комплекта без config migration |
| Новый build, новое поколение | Update + generation backup + migration |
| Ошибка SHA/установки host file | Pending transaction; recovery/rollback |
| Ошибка config migration | Rollback с исходным config backup |
| Не готов активный сателлит или HTTP health | Rollback |
| Reboot во время update | Recovery до обычных workers |
| Ручной Start при pending state | Rust gate выполняет recovery |
| Ошибка rollback | `rollback_failed`, ручная диагностика |

## 16. Хранилища

| Данные | Расположение |
|---|---|
| Working config | `data/config.json` |
| Generation backup | `data/config.json.gen-N.bak` |
| Installed build | `data/installed-state.json` |
| Update transaction | `data/update-state.json` |
| Last-good | `/var/lib/doh-health-monitor/last-good/` |
| Nightly archive | `<plugin-root>/backup/dhm.gen-N.tar.gz` |
| Build metadata | `<plugin-root>/build-manifest.json` |
| Config generation registry | `<plugin-root>/config-schema.json` |

В `data` не хранятся копии бинарников основного плагина.

## 17. Остаточные ограничения и VPS-приёмка

Кодовая реализация не заменяет VPS-приёмку. До испытания необходимо подтвердить:

1. На VPS выполнить обязательную одноразовую pre-update baseline команду до установки нового ZIP.
2. Проверить владельца и права `/var/lib/doh-health-monitor/last-good`, `data/installed-state.json`, `data/update-state.json` и config backup.
3. Проверить, что фактические unit names и host-level пути совпадают с текущими VPS.
4. Проверить ежедневный backup timer после открытия SSH management menu и убедиться, что архив создаётся в 03:00 и содержит только один последний файл.
5. Провести успешное обновление и проверить installed state, host SHA, активные units и DNS UDP/TCP E2E.
6. Отдельно проверить rollback на контролируемом отказе, затем подтвердить, что восстановленный старый бинарник запускается и config соответствует его поколению.
7. Повторить обычный Stop/Start и подтвердить, что Bot/Broker/Cleanup/Backup units не перезапускаются.

Регрессионные unit tests проверяют legacy/default generation, отклонение malformed/non-object/unsupported generation values, успешную миграцию с сохранением исходного backup, отказ при невалидном migrated config без замены рабочего файла, отсутствие лишнего backup при no-op migration, безопасность relative paths (включая symlinked parent directories) и классификацию pending/committed/rolled-back state.

Реальные systemd операции и deployment на VPS в рамках реализации кода не выполняются. До успешного полного Rust Core CI и Docs CI, а затем отдельной VPS-приёмки этап не считается закрытым.
