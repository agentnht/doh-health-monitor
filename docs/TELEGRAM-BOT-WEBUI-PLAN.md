# План управления Telegram Bot из WebUI

**Статус:** согласованный следующий этап проектирования; интерфейс и API ещё не реализованы.  
**Ветка:** experiment/rust-isolated.  
**Зависимости:** отдельный Telegram Bot, management broker, существующая session-authenticated WebUI.

## 1. Цель

Добавить в существующий WebUI отдельный раздел «Telegram Bot», чтобы администратор мог без SSH:

- активировать и деактивировать Telegram Bot;
- просматривать состояние bot, management broker и uninstall cleanup timer;
- задавать отдельный Bot Token, менять его и сохранять allowlist Telegram user ID;
- проверять корректность конфигурации и перезапускать bot после её изменения;
- видеть безопасные диагностические сообщения без раскрытия секрета.

WebUI не должен заменять LucX-UI Plugin Manager для lifecycle самого DNS sidecar. Telegram Bot и broker — host-level services, их управление выполняется через ограниченный интерфейс broker.

## 2. Термины и действия

Нужно различать два сценария:

1. **Активация / деактивация бота** — включение или выключение самого Telegram polling service. Деактивация останавливает и отключает bot service, но сохраняет Token, allowlist, broker и cleanup watcher. Это позволяет повторно активировать бота без повторной установки.
2. **Удаление Telegram-интеграции** — полное удаление bot/broker units, конфигурации и созданных интеграцией учётных записей. Это отдельное опасное действие с подтверждением. В первой версии WebUI его не предоставлять: очистка host-level ресурсов выполняется uninstall cleanup watcher после удаления каталога плагина через панель. Отдельная ручная команда полного удаления интеграции в текущем SSH-меню пока не предусмотрена.

Cleanup watcher остаётся активным при обычной деактивации бота: он нужен для очистки host-level ресурсов, если каталог плагина будет удалён из панели.

## 3. Размещение в интерфейсе

Добавить вкладку или отдельную секцию «Telegram Bot» в текущий WebUI.

### Состояние

Отображать раздельно:
- интеграция установлена / не установлена;
- bot service: active / inactive / failed / not installed;
- broker service: active / inactive / failed / not installed;
- cleanup timer: active / inactive / not installed;
- последнюю безопасную ошибку активации/запуска, если доступна.

Не показывать полный конфиг, Bot Token, содержимое environment или registration JSON.

### Управление

- «Активировать» — доступна только при установленной интеграции и корректно сохранённой конфигурации.
- «Деактивировать» — останавливает и отключает только bot polling service; broker и cleanup timer остаются включёнными.
- «Перезапустить» — перезапускает bot после проверки broker и конфигурации.
- «Обновить статус» — получает фактическое состояние systemd через broker.

Если bot/broker ещё не установлены, WebUI должен показать: «Первичная установка выполняется через SSH: dhm → Telegram Bot → Установить/активировать». WebUI не должен пытаться самостоятельно устанавливать пакеты, создавать системных пользователей или устанавливать systemd units в первом релизе.

### Конфигурация

- Поле Bot Token типа password, изначально пустое.
- Кнопка «Сохранить новый Token»; повторный ввод для подтверждения.
- Поле allowlist Telegram user ID — список числовых ID, один или несколько.
- Сохранённый Token никогда не возвращается в браузер. Для уже настроенного бота показывать только «Token задан», без маскированного фрагмента, длины или fingerprint.
- Изменение allowlist без Token не должно требовать повторной отправки текущего секрета.
- После сохранения показывать только результат операции и состояние службы.

## 4. Безопасность Token

Обязательные требования:

- Token передаётся только в same-origin WebUI session POST через loopback/SSH tunnel (либо HTTPS, если он предусмотрен фактической схемой доступа) и далее по защищённому локальному IPC broker; не через query string, URL, argv, environment или browser storage.
- В браузере не сохранять Token в localStorage, sessionStorage, IndexedDB, cookies или автозаполняемом поле. После submit немедленно очищать password input.
- Не включать Token в GET/status/config responses, HTML bootstrap payload, ошибки, логи, audit output, telemetry или диагностические дампы.
- Не отражать Token в ответе API даже при ошибке валидации.
- Проверять CSRF token и Origin/Host для изменяющих запросов; использовать только существующую WebUI session cookie с HttpOnly, SameSite и Secure там, где TLS termination это позволяет.
- Запретить кэширование ответов конфигурационных endpoint: Cache-Control: no-store.
- Разрешить только same-origin requests; не включать CORS для management endpoints.
- Ограничить размер тела запроса и количество ID; валидировать каждый ID как положительное целое число.
- Запись конфигурации атомарная: временный файл в том же каталоге, fsync, owner root:bot-group, mode 0640, atomic rename.
- Broker не должен записывать Token в stdout/stderr. Ошибки должны быть фиксированными безопасными кодами без исходного payload.
- После успешной записи перезапускать bot только по явной команде пользователя или как часть подтверждённого «Сохранить и применить». При ошибке перезапуска сохранять новую конфигурацию и показывать точное безопасное состояние.

## 5. WebUI → broker архитектура

WebUI backend уже использует отдельную session-authenticated сессию. Для bot management нужен дополнительный строго типизированный интерфейс broker.

Предлагаемые операции:
- telegram.status — состояние служб и факт наличия конфигурации, без секрета;
- telegram.configure — передать новый Token и/или allowlist, валидировать и атомарно сохранить;
- telegram.activate — enable/start bot service;
- telegram.deactivate — stop/disable bot service;
- telegram.restart — restart bot service после проверки broker;
- telegram.validate_config — проверить формат и права файла, не возвращая содержимое.

Не добавлять универсальную операцию systemctl, произвольное имя unit, shell command, путь к файлу или произвольную запись. Unit names, config path и команды должны оставаться фиксированными внутри broker.

Текущий broker socket ограничен peer UID Telegram Bot. Перед реализацией требуется отдельный WebUI peer contract:
- определить фактический UID процесса WebUI на целевом запуске;
- не добавлять root/общего пользователя панели в allowlist без отдельного обоснования;
- предпочтительно отдельный Unix socket или отдельный набор разрешённых команд для WebUI;
- проверять SO_PEERCRED и разделять права Telegram Bot и WebUI;
- не разрешать Telegram Bot вызывать операции telegram.configure, telegram.activate или telegram.deactivate.

WebUI не должен обращаться к systemd напрямую. Broker — единственная точка выполнения host-level операций. Первичная установка units и системных зависимостей остаётся в SSH-пункте 5 до отдельного решения о расширении модели привилегий.

## 6. API и обработка ошибок

Предлагаемые endpoint names — проектный контракт, окончательные пути выбрать при реализации:

- GET /api/telegram/status
- POST /api/telegram/config
- POST /api/telegram/activate
- POST /api/telegram/deactivate
- POST /api/telegram/restart

Все endpoint требуют активную WebUI session. Изменяющие операции требуют CSRF/Origin проверки. GET возвращает только состояния и boolean token_configured; секрет не возвращается.

Ошибки разделить на понятные категории: integration_not_installed, invalid_token_format, invalid_allowlist, broker_unavailable, service_start_failed, service_stop_failed, config_write_failed. Не возвращать необработанный stderr или чувствительные данные.

## 7. Тестирование

Перед включением WebUI management обязательны:

1. Unit tests сериализации запросов/ответов и валидации allowlist.
2. Broker tests: peer UID separation, whitelist, отказ неизвестным полям/командам, отсутствие Token в ответах и логах.
3. HTTP integration tests: без session — 401/403; неправильный Origin/CSRF — отказ; корректная сессия — разрешённая операция.
4. Secret tests: Token не появляется в GET, HTML, ошибках, логах и browser storage; файл создаётся с root/group 0640.
5. Lifecycle tests: activate/deactivate/restart не затрагивают DNS sidecar и cleanup timer.
6. Failure tests: broker недоступен, systemd action failed, частичная запись конфигурации, неправильные права.
7. Browser tests: поле Token пустое после сохранения и после перезагрузки страницы.
8. E2E test на изолированной VM с mock systemd/broker; не выполнять операции на production VPS в CI.

## 8. Этапы реализации

- [ ] Подтвердить UID WebUI процесса и границу привилегий broker.
- [ ] Зафиксировать отдельный peer/socket и протокол WebUI management.
- [ ] Реализовать broker handlers и unit tests.
- [ ] Добавить session/CSRF-protected HTTP endpoints.
- [ ] Добавить UI-секцию состояния, Token/allowlist и кнопки активации/деактивации.
- [ ] Добавить Python black-box tests для HTTP + broker + fake systemd.
- [ ] Пройти CI и отдельную проверку безопасности секретов.
- [ ] Провести ручную проверку на тестовой VM до обсуждения установки на production VPS.

## 9. Что не входит в первую реализацию

- Установка системных пакетов из WebUI.
- Создание системных пользователей/групп из WebUI.
- Полное удаление Telegram-интеграции и очистка host-level ресурсов из WebUI.
- Передача Bot Token в Telegram Bot или использование токена бота LucX-UI панели.
- Управление DNS sidecar в обход LucX-UI Plugin Manager.
