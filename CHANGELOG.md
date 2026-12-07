## [Unreleased]

## [3.2.0] - 2026-12-07

### Release scope
- Audit item L13 (LICENSE) is deliberately deferred for v3.2.0 by repository-owner decision; no LICENSE file is introduced in this release.

### DNS cache: семантика ключей, TTL и ограниченное ожидание
- DNS cache и singleflight используют нормализованный ключ: transaction ID не влияет на совпадение, ASCII-регистр QNAME нормализуется, а из OPT удаляется только EDNS Padding (option 12). COOKIE, ECS, DO/CD, QTYPE/QCLASS и остальные значимые поля сохраняют различия.
- Cache hit и singleflight follower получают собственные transaction ID и исходное написание QNAME. Ожидание follower ограничено `dns_query_timeout_seconds` (резервно 5 секунд без актуального config snapshot); при таймауте возвращается SERVFAIL.
- `min_ttl_seconds` трактуется как порог допуска ответа в cache, а не как минимальный TTL: ответ с RR TTL ниже порога не кэшируется, upstream TTL никогда не повышается.
- Обычные ответы и fixed-TTL transient responses используют общий ограниченный путь вставки в cache; политика выбора TTL остаётся у вызывающей стороны.

### Security и Web UI
- Trusted diagnostic script проверяется и запускается через один открытый file descriptor: symlink запрещён, проверяются тип, владелец, права записи и размер файла; TOCTOU окно между проверкой и исполнением закрыто.
- Unix event socket создаётся с правами `0600` непосредственно при bind под ограничивающим `umask`.
- Fingerprint перезагружаемого config основан на SHA-256 содержимого и обнаруживает замену файла даже при сохранённом mtime.
- Reload transaction освобождает lock через scoped deferred cleanup; ранние выходы не оставляют блокировки.
- Web UI обменивает одноразовый bootstrap ticket на случайную сессию с 8-часовым сроком действия; сервер проверяет expiry, а POST logout отзывает сессию и очищает cookie.

### Локальные DNS-имена и тестовое покрытие
- `local-hosts.txt` принимает DNS service labels с ведущим underscore (например, `_dmarc` и `_acme-challenge`); удалённые Smart Hosts каталоги продолжают использовать строгую проверку.
- Smart Hosts A-response ветка вынесена из верхнего dispatch path без потери lease/generation/fallback revalidation.
- Добавлены положительные и error-path тесты оставшихся critical entry points; coverage gate проверяет каждый перечисленный путь, включая monitor loops, DoH/HTTPS probes, event socket, Web UI и Gemini probe.

### Health Monitor, ActiveDoH и Smart Hosts Runtime

- Health Monitor и ActiveDoH selection используют общий CheckExecutor: одна DNS/pinned HTTPS-проба создаёт подробный результат для обоих потребителей; собственные Health thresholds и Selector hysteresis сохранены.
- ActiveDoH исполняет настроенные `Check.QTypes`; пустой список использует A+AAAA default с учётом SmartDNS IPv4-only policy. Изменение QTypes инвалидирует старый ActiveDoH generation.
- Добавлен typed Smart Hosts Runtime cache v2 с раздельными `base_verified` и per-domain `smartdns_fallback`; fallback связан с server ID, ActiveDoH config/selection generations и IPv4, перепроверяется перед ответом и уступает успешной base-проверке.
- При Smart Hosts miss запрещён неявный QNAME-specific forwarding: SmartDNS ON может ответить только текущим проверенным глобальным IPv4; без подходящей base/fallback записи возвращается SERVFAIL.


### Smart Hosts Builder
- Разделены verified source и Runtime cache: Builder записывает все пары DoH endpoint IP + domain, прошедшие DNS и pinned HTTPS/TLS-проверку доступности сайта (с Host/SNI и проверкой сертификата по модели PR #44), только в `smart-hosts-source.txt`; `smart-hosts-cache.txt` после сборки остаётся пустым.
- Runtime cache заполняется лениво только при A-запросе клиента. Трёхчасовая проверка ограничена уже клиентскими cache-парами и не обходит полный source-каталог.
- Одноразовая миграция очищает eager cache, созданный предыдущей версией Builder, сохраняя verified source. Per-IP freshness и retry/backoff PR #43 сохранены.
- DNS-проверки из Web UI помечаются loopback-only EDNS-маркером: тесты обходят Smart Hosts и обычный DNS cache, не попадают в клиентский on-demand cache path; маркер удаляется перед отправкой upstream.


### Smart Hosts Builder: собственная проверенная база из нескольких источников
- Добавлен режим `multi-source` по умолчанию: доменные каталоги импортируются из Dartraiden/no-russia-hosts, ASTRACAT2022/host-DNS, ImMALWARE/dns.malw.link и Internet-Helper/GeoHideDNS. Альтернативный режим `russiafancylists` использует только `Noktomezo/RussiaFancyLists/lists/hosts/smart.hosts`.
- Для каждого исходного файла отслеживается последний commit SHA; опрос выполняется с настраиваемым интервалом 30–60 минут (по умолчанию 60), а неизменившиеся файлы не скачиваются и не запускают повторную полную проверку пар. Сигнал ActiveDoH может повторить только первоначальную сборку после прогрева DoH-пула.
- Домены нормализуются, дедуплицируются и объединяются с сохранением происхождения. IP из сторонних hosts-файлов не считаются доверенными; sinkhole/loopback/private mappings исключаются из каталога.
- Кандидаты IPv4 обнаруживаются через недавно прогретые и проверенные ActiveDoH upstream-ы. В рабочую базу попадают только публичные IPv4, которые прошли отдельную pinned HTTPS/TLS-проверку с правильными SNI, Host и проверкой сертификата.
- Проверенные пары ранжируются по задержке; для каждого домена сохраняются несколько рабочих адресов. Новая source/cache база публикуется атомарно только после успешного завершения сборки. При ошибке или пустом результате предыдущая база сохраняется.
- Отдельный цикл каждые 3 часа повторно проверяет уже известные пары и атомарно обновляет только `smart-hosts-cache.txt`; `smart-hosts-source.txt` не меняется, а при полном сбое предыдущий Runtime-кэш сохраняется.
- Добавлены ограничения на размер источников, число доменов, кандидатов и проверок, общий лимит HTTPS-проб, сохранённые копии источников и checkpoint-файл Builder.
- В Web UI добавлен выбор режима источников и настройка интервала опроса 30–60 минут (по умолчанию 60 минут).
- Для каждого файла сохраняются commit SHA, content hash, время последней успешной загрузки/проверки и последняя ошибка; состояние выводится в диагностике. Web UI показывает путь файла, время проверки и сокращённый content hash; ранее опубликованные домены/provenance сохраняются при временной недоступности источника и локального snapshot.
- Старое `smart_hosts_source_url` оставлено в config schema для совместимости, но больше не управляет Builder.

## [3.1.2] - 2026-12-04

### Smart Hosts: проверка по запросу с независимым backoff для каждого IP
- Удалён ежечасный фоновый обход всего verified cache: HTTPS-проверка выполняется только при обращении клиента и только для запрошенного домена.
- Для каждой пары hostname/IPv4 хранится собственное состояние проверки: время последнего результата, успешность, число последовательных ошибок и следующая допустимая попытка.
- Успешные адреса перепроверяются по запросу через 10 минут. Просроченный IP не выдаётся до повторного подтверждения, при этом другие ещё свежие адреса того же домена продолжают отвечать.
- Неуспешный адрес исключается из активного cache, но остаётся в source; повторная проверка выполняется при следующем запросе домена после индивидуального backoff ActiveDoH: 15/30/60/120/240 секунд, затем не чаще раза в 5 минут.
- Сохранённый cache после перезапуска считается требующим проверки и перепроверяется при первом запросе соответствующего домена. Формат `smart-hosts-cache.txt` не изменён.
- Добавлены тесты независимого восстановления IP, cooldown, проверки только запрошенного домена, исключения просроченного адреса из DNS и сохранения результата на диске.

### SSH-меню: управление Smart Hosts и SmartDNS
- Добавлены отдельные команды включения, отключения и проверки статуса Smart Hosts и SmartDNS.
- Изменения конфигурации записываются атомарно с резервной копией `config.json.bak` и применяются горячей перезагрузкой без перезапуска демона.
- Перед включением SmartDNS проверяется наличие хотя бы одной строки обязательного health-check (`required=1`).

### Документация и выпуск
- README обновлён под поведение Smart Hosts после on-demand перепроверки и индивидуального per-IP backoff.
- Версия синхронизирована на `3.1.2` в manifest, Go binary, DoH User-Agent, SSH management menu и README.
## [3.1.1] - 2026-12-03

### Smart Hosts: периодическая перепроверка verified cache
- Добавлена независимая от трёхчасового обновления источника почасовая перепроверка всех IPv4, уже находящихся в `smart-hosts-cache.txt`: запуск каждый час в `HH:05 UTC`, первый запуск — в `00:05 UTC`.
- Каждый hostname/IP проверяется отдельным pinned HTTPS-запросом с сохранением TLS SNI и HTTP Host исходного домена.
- IPv4, переставшие проходить проверку, удаляются из runtime-кэша и persistent-файла; успешно перепроверенные адреса сохраняются, включая несколько рабочих адресов одного домена.
- Перепроверка ограничена общим пулом проб, отменяется при выключении Smart Hosts или смене поколения источника. Неполный/отменённый проход не публикует частичный результат и не очищает прежний кэш.
- Добавлены тесты UTC-расписания, удаления нерабочего IPv4 с сохранением на диске и сохранения всех рабочих адресов.

### Документация и выпуск
- README обновлён для версии 3.1.1: описаны почасовая перепроверка и официальный путь установки с проверкой SHA-256 и release attestation.
- Версия синхронизирована в manifest, Go binary, DoH User-Agent, SSH management menu и README.

## [3.1.0] - 2026-12-03

### Web UI: Smart Hosts и компоновка
- Добавлена отдельная вкладка просмотра содержимого read-only файла `smart-hosts-cache.txt` с количеством записей и размером.
- URL источника IPv4-переопределений вынесен в конфигурацию `smart_hosts_source_url`; редактирование доступно только при включённом Smart Hosts. Старые конфигурации автоматически получают прежний URL по умолчанию.
- При смене URL предыдущие динамические source/cache очищаются, а новый источник загружается немедленно; ручной `local-hosts.txt` не затрагивается.
- Основные состояния Active DoH, SmartDNS и Smart Hosts вынесены в верхние карточки; прочие показатели перенесены ниже.

### Исправление адреса SmartDNS
- Исправлена ошибка, из-за которой SmartDNS выбирал IP контрольных сайтов, разрешённых через DoH. Теперь клиентам отдаётся IP самого выбранного DoH endpoint-а из его bootstrap-состояния; IP контрольных доменов используются исключительно для health-check.

### Smart Hosts: динамические IPv4 из проверенного источника
- Добавлен независимый переключатель `smart_hosts_enabled` (по умолчанию `false`), доступный в Web UI и применяемый hot reload без перезапуска DNS listener-ов.
- Добавлена загрузка RussiaFancyLists `smart.hosts` по HTTPS с поддержкой ETag / HTTP 304, проверкой размера и содержимого, атомарным сохранением последней рабочей версии и обновлением по трёхчасовым границам UTC+3.
- Добавлен hosts-парсер с нормализацией доменов, объединением дубликатов и фильтрацией кандидатов до публичных IPv4. Некорректная новая база не заменяет сохранённый источник и verified cache.
- Для A-запросов сохранён приоритет ручного `local-hosts.txt`; дальше используются подтверждённые записи `smart-hosts-cache.txt`. При cache miss IPv4-кандидаты проверяются параллельно pinned HTTPS-запросами к самому IP с исходными TLS SNI и HTTP Host.
- Добавлены singleflight для одинаковых доменов, глобальный лимит HTTPS-проб, ограничение DNS-ожидания Smart Hosts до 750 мс и фоновое завершение незаконченных проверок. В DNS и persistent cache попадают только проверенные адреса; при отсутствии подтверждённого IP используется ActiveDoH / SmartDNS.
- Для доменов из Smart Hosts source/cache и ручного `local-hosts.txt` AAAA отвечает локальным `NOERROR / NODATA`, пока функция включена. При выключении динамические файлы игнорируются и прежнее DNS-поведение восстанавливается; сохранённые файлы не удаляются.
- В `/status` добавлены безопасные счётчики источника, кэша и проб без публикации имён клиентских доменов и локальных путей. Source update очищает только автоматический кэш, не затрагивая ручной `local-hosts.txt`.

### Совместимость и обновление
- Конфигурация 3.0.0 совместима с обновлением на 3.1.0: отсутствующий `smart_hosts_enabled` декодируется как `false`; переустановка с очисткой каталога данных не требуется.
- Добавлены регрессионные тесты ETag/304, восстановления source/cache, rollback при неудачном обновлении, pinned HTTPS/SNI/Host, приоритета ручных записей, AAAA suppression, hot reload и отключённого режима.

## [3.0.0] - 2026-12-03

### Стоимость проб ActiveDoH
- Проба домена строится по «плану», который выводится из конфигурации. Вне SmartDNS проверка адресов останавливается после первого подтверждённого адреса (как до 3.0.0), потому что селектору нужно знать только, что домен работает. При `smartdns_enabled=true` и `ipv6_enabled=false` AAAA-запрос и проверки IPv6-адресов не выполняются: такой адрес не может быть выдан клиенту. Для типичного ответа (4 IPv4 + 2 IPv6) это 6 → 1 HTTPS-проверка на домен вне SmartDNS и 6 → 4 при IPv4-only SmartDNS; для набора по умолчанию (6 серверов × 9 доменов) 324 → 54 и 324 → 216 проверок за цикл.
- Бюджет адресов на домен снижен с 32 до 8 и теперь общий для A и AAAA; AAAA-запрос не выполняется, если IPv4-ответ уже исчерпал бюджет. Проверка адресов прекращается при отмене цикла.
- Цикл проверки адресов вынесен из `probeActiveDoHDomain` в `lookupActiveDoHWebsiteIPs` и `verifyActiveDoHWebsiteIPs`; добавлены тесты с поддельным DoH-транспортом (раньше `probeActiveDoHDomain` не был покрыт тестами).

### Web UI
- Подсказки после сохранения («hot reload до 30 секунд») больше не зашиты в код: интервал hot reload настраивается (`reload_interval_seconds`, по умолчанию 5 с). Ответы сохранения конфигурации и источников содержат `reload_interval_seconds`, интерфейс показывает реальное значение, а `reload_note` строится из него; старый демон без этого поля даёт нейтральный текст «при ближайшей проверке».

### SmartDNS: единый глобальный IP выбранного DoH endpoint-а
- При `smartdns_enabled=true` A/AAAA-запросы, попавшие в listener, получают bootstrap IP самого выбранного DoH endpoint-а; исходный QNAME не пересылается, а адреса контрольных сайтов не используются как ответ клиенту. При выключенном SmartDNS обычный ActiveDoH возвращает ответ исходного QNAME.
- Для ответа используются выбранный и успешно проверенный bootstrap IP endpoint-а либо самый быстрый успешный pinned HTTPS probe в соответствующем семействе адресов. Контрольные `required=1` проверки определяют доступность DoH endpoint-а, но не требуют общего IP между разными сайтами. SmartDNS по-прежнему требует хотя бы одну обязательную проверку.
- Last Known Good для bootstrap IP того же ActiveDoH generation сохраняется не дольше 30 минут, если endpoint IP временно не удаётся подтвердить. Истечение срока проверяется непосредственно при DNS-ответе: устаревший адрес не выдаётся, вместо него возвращается SERVFAIL.
- Включение SmartDNS через hot reload публикует bootstrap IP выбранного endpoint-а из сохранённого цикла без повторного cross-probe по адресам контрольных сайтов.
- В `/status` и Web UI отражаются текущие IPv4/IPv6 endpoint-а, generation, время активации и последней проверки, возраст и признак Last Known Good. DNS-запросы не инициируют внеочередной цикл выбора ActiveDoH после transport failure.

### Обновление версии и документации
- Версия синхронизирована на `3.0.0` в `manifest.json`, Go binary, DoH User-Agent, SSH management menu и README.
- Обновлена архитектурная схема: показаны оба поведения listener-а (обычный DoH forwarding и SmartDNS), общий-IP gate, cross-probe budget, гистерезис адреса, Last Known Good и диагностика.
- Добавлены регрессионные тесты общего IP, ограниченного cross-probe, справедливого бюджета, обязательных проверок, hysteresis, Last Known Good, runtime priming и Web UI/status.

## [2.5.0] - 2026-11-24

### DNS resilience fixes
- Add benchmarks for fresh resolver cache hits, DNS singleflight, pinned transport reuse and bounded stale fallback timing.
- Expand end-to-end coverage for stale fallback timing/recheck suppression and forwarding hedge metrics; remove test-only singleflight waiter state and make cache stale-TTL arguments explicit. Group resilience counters under one runtime metrics field.
- Expose bounded-cardinality p50/p95 DoH forwarding latency estimates from a fixed histogram; no per-domain or per-IP metrics are exported.
- Add fuzz targets for DNS packet handling and stale/TTL parsing, with bounded smoke runs in GitHub Actions.
- Cache valid provider-originated SERVFAIL responses separately for at most five seconds when negative caching is enabled; never stale-serve or cache synthetic/truncated SERVFAIL responses.
- Adapt bootstrap hedging from measured per-IP forwarding latency (1.5× median, clamped to 100–1500ms) with a conservative fallback before observations exist. Tighten selector EWMA tie-breaks to require at least 25% and 100ms improvement while retaining repeated-cycle and hold/cooldown gates.
- Reuse pinned HTTP transports and keep-alive connections by exact DoH hostname/bootstrap-IP identity. The pool is capped at 64 entries, expires idle identities, and preserves hostname TLS SNI while dialing the pinned address.
- Add a bounded 1.8-second client response budget for eligible stale ActiveDoH answers, plus a bounded per-query failure recheck suppression window to avoid repeatedly hitting an unavailable upstream.
- Recover panics at UDP/TCP DNS worker boundaries, log stack traces, and prevent one malformed request or unexpected handler failure from permanently consuming a bounded worker.
- Keep an `endpoint_ip` stale-answer cache in a configuration-scoped namespace independent of ActiveDoH selection generation. A withdrawn selector can therefore still serve a recently expired answer with TTL=1 during the configured stale window.
- Bound `SERVFAIL` and `REFUSED` handling to one alternate bootstrap-IP retry. If no usable answer is found, return the last DNS policy response from the provider instead of synthesizing a new SERVFAIL or walking every bootstrap IP.
- Trigger an early ActiveDoH selection cycle only after transport-level forwarding failures, with a 30-second per-process debounce. Query-specific DNS responses no longer cause repeated health-probe cycles.
- Initialize `stale_ttl_seconds` to the 1800-second (30-minute) default before decoding both startup and hot-reloaded configuration. Missing fields inherit the 1800-second default; explicit zero remains an opt-out.
- Add regression tests for stale serving after selector withdrawal, bounded SERVFAIL retry, trigger debounce, and config migration through startup/hot-reload paths.
- Add an end-to-end `resolver`-mode regression: a successful upstream answer is cached, the upstream then fails, and the same query receives the stale RRset with TTL=1 inside the configured stale window.
- Limit delayed bootstrap hedging to one parallel alternate attempt per DNS request; subsequent failures advance sequentially. Adaptive per-IP hedge timing and bounded connection pooling are enabled.


## [2.4.0] - 2026-11-23

### Сквозное DNS-forwarding через ActiveDoH
- В режиме `endpoint_ip` исходный DNS-запрос A/AAAA передаётся выбранному здоровому DoH endpoint-у. Bootstrap IP используется только для подключения к DoH-серверу и больше не подменяет DNS-ответ запрошенного домена.
- TCP-соединение закрепляется за bootstrap IP, при этом сохраняются hostname endpoint-а, TLS SNI, проверка сертификата и HTTP Host. При транспортной, HTTP-ошибке или некорректном DNS-ответе перебираются остальные bootstrap IP выбранного endpoint-а.
- Клиент получает исходный DNS-ответ upstream-а, включая CNAME, отрицательные ответы и EDNS/DNSSEC-данные. TTL исходного ответа сохраняется в первом ответе; ограничения применяются к копии в кэше. Кэш привязан к поколению конфигурации и выбранного endpoint-а и инвалидируется при переключении.
- Ошибка живого DNS-запроса инициирует внеочередную проверку ActiveDoHSelector, не меняя его политику health scoring и выбора endpoint-а.

### Проверки
- Добавлены unit-тесты пересылки исходного DNS-пакета, сохранения CNAME/адресного ответа и retry по нескольким bootstrap IP.
- CI PR #36 (run `45058053887`) успешно выполнил module tidy, gofmt, shell/JavaScript checks, DNS integration tests, `go vet`, Go tests и critical-path coverage gate, race detector, staticcheck, govulncheck и Linux amd64 build.
- Ручная проверка пользовательского маршрута через DNS роутера: Gemini, AI Studio и Notebook открылись; AI Studio и Notebook потребовали дополнительной проверки безопасности аккаунта Google.

## [2.3.6] - 2026-11-22

### Управление жизненным циклом через LucX-UI API
- SSH-меню получило отдельное подменю Start / Stop / Restart / Status: все операции выполняются через штатный Plugin Manager API LucX-UI. Сам DNS sidecar остаётся под управлением панели, поэтому кнопки Start/Stop в интерфейсе панели управляют тем же процессом.
- Добавлен опциональный systemd one-shot helper `doh-health-monitor-panel-autostart.service`, который запускается после `x-ui.service`, ждёт готовности локального API и запускает sidecar только если он остановлен. Он не владеет процессом, не использует периодический watchdog и не отменяет ручной Stop из панели.
- Временный Bearer token с ограниченным жизненным циклом создаётся локальным CLI панели с отдельным зарезервированным именем и scope `admin`. Plaintext не сохраняется постоянно: скрипт удаляет токен через API, а при сбое очистки ротирует зарезервированный token slot. Добавлена блокировка одновременных API-операций.
- Добавлена настройка точного `webDomain` Host header для панелей с глобальным DomainValidator. API-запрос по-прежнему отправляется на локальный адрес панели; значение override хранится в каталоге данных с правами `0600`.
- При первом lifecycle-действии или включении API-автозапуска удаляются старые standalone systemd service/timer от v2.3.5, чтобы избежать двух менеджеров одного DNS-процесса. Отключение нового автозапуска не останавливает уже работающий daemon.
- Исправлена безопасная работа CLI панели из её собственного рабочего каталога и добавлены проверки статусов, JSON-ответов, token ID, Host override и systemd unit.

### Диагностика и миграция
- Пункт 1 SSH-меню автоматически определяет активную службу DoH Health Monitor и проверяет правильный unit в panel или legacy standalone systemd режиме.
- Добавлена безопасная миграция со старых standalone service/timer, исключающая одновременное управление одним процессом через два менеджера.
- Добавлены регрессионные тесты для выбора process manager, обработки Host override и ответов LucX-UI API.

### Проверки
- PR #34 и post-merge CI для main прошли: module tidy, gofmt, shell/JavaScript syntax, plugin-management и DNS checker tests, `go vet`, Go tests с critical-path coverage gate, race detector, staticcheck, govulncheck и Linux amd64 package build.
- Проверки CI не заменяют live smoke test панели на пользовательском VPS; такой тест не заявляется как выполненный.

## [2.3.5] - 2026-11-22

### Автономный запуск и восстановление демона
- Добавлен опциональный standalone systemd service и периодический health-check timer, настраиваемые из пункта 4 меню plugin-management.sh. Демон может работать без LucX-UI и запускаться непосредственно при загрузке Linux.
- Реализован PID-файл в $LUCX_PLUGIN_DATA/doh-health-monitor.pid: он создаётся после успешного bind UDP/TCP/HTTP listener-ов и удаляется при штатной остановке.
- Добавлена межпроцессная flock-блокировка, предотвращающая одновременный запуск через LucX-UI и systemd; stale PID после аварийного завершения безопасно заменяется после захвата lock.
- Systemd перезапускает аварийно завершившийся процесс через 5 секунд с лимитом 5 запусков за 5 минут. Ежеминутный timer проверяет фактический /healthz, перезапускает нездоровый active service и повторяет запуск после состояния failed; намеренно остановленный inactive service остаётся остановленным.
- Добавлен read-only CLI healthcheck, который проверяет настроенный HTTP listener без изменения config.json.

### Проверки
- Добавлены тесты PID/lock lifecycle и HTTP health probe; CI проверяет генерацию systemd unit-ов и маршрутизацию меню.
- Для PR #31 прошли gofmt, shell checks, plugin management tests, Go tests, critical-path coverage gate, race detector, staticcheck, govulncheck и Linux amd64 package build.

## [2.3.4] - 2026-11-22

### CI и надёжность ActiveDoH
- Форматирование Go в CI переведено на read-only проверку `gofmt`: workflow больше не создаёт bot-коммиты в ветках pull request и не запускает повторный workflow после форматирования.
- Добавлен обязательный coverage gate: покрытие критических DNS/ActiveDoH путей должно быть строго выше 60%.
- Retry scheduler ActiveDoH выделен в тестируемый цикл; при отзыве выбора логируются планируемая задержка и номер последовательной неудачи, после восстановления явно фиксируется возврат к штатному интервалу.
- Добавлен детерминированный outage/recovery тест: backoff 15/30/60/120/240 секунд, cap штатным интервалом 5 минут, возврат к обычной cadence после успешной проверки и новый старт с 15 секунд при последующем отказе.
- Проверенный coverage на текущем коде: общий проект — 67.1%; `handleDNS` — 81.0%; `serveUDP` — 100%; `serveUDPWithHandler` — 92.2%; `reloadLoop` — 62.5%; ActiveDoH selection/candidates/retry — 86.1–100%.

### Проверки
- Для PR #29 и post-merge commit `90d2b2c` успешно прошли gofmt, module tidy, shell/JavaScript checks, `go vet`, unit tests, critical coverage gate, race detector, `staticcheck`, `govulncheck` и Linux amd64 build.

## [2.3.3] - 2026-11-22

### Второй раунд аудита DNS и ActiveDoH
- SERVFAIL, REFUSED и окончательно усечённые DNS-ответы обрабатываются как ошибки конкретного запроса: текущий запрос переходит к следующему resolver, но сам upstream не отправляется в cooldown.
- Для отозванного выбора ActiveDoH добавлен повторный backoff 15/30/60/120/240 секунд с ограничением обычным интервалом проб.
- Bootstrap сообщает явную причину, когда DoH hostname разрешается только в непубличные адреса.
- QR=1 пакеты больше не получают ответ; неподдерживаемые DNS opcode получают NOTIMP.
- Усечённые ответы сохраняют исходную OPT-запись, если она помещается в лимит UDP-ответа.
- Cooldown resolver mode 2 сохраняется при reload и удаляется, если resolver исключён из конфигурации.
- Legacy system DNS получает адреса listener-ов для защиты от DNS-петли.

### Диагностика и тестирование
- `plugincheck` запускает `systemctl` и `ss` по абсолютным путям и сверяет PID владельца TCP/UDP listener-а с `MainPID` systemd-службы; одного факта занятости порта недостаточно.
- Добавлен сквозной тест, который отправляет DNS-запросы через живой UDP listener до и после обновления источников через `reloadLoop`.
- Поведение SERVFAIL-порога пересмотрено: отдельный порог не вводится. SERVFAIL может быть специфичен для имени (например, DNSSEC/политика зоны), поэтому он остаётся мягкой ошибкой только текущего запроса и не должен позволять одному домену демотировать исправный resolver.

### Provenance релизного архива
- Релизный ZIP сопровождается SHA-256 и GitHub artifact attestation на основе Sigstore. Команды проверки добавлены в README.

## [2.3.2] - 2026-11-21

### Control domains and first-install defaults
- `notebooklm.google.com` удалён из фиксированного набора ActiveDoHSelector; теперь selector проверяет семь доменов, а максимальный score/check_count равен 7.
- Строка `notebooklm.google.com;A,AAAA;0;;;0` удалена из встроенного `defaults/tst-domen.txt` и примера. При первой установке создаётся ровно девять проверок: семь selector-доменов, `notebook.google.com` (A/AAAA + HTTPS 200) и `accounts.google.com` (OIDC).
- Существующий пользовательский `tst-domen.txt` при обновлении не переписывается. На существующей установке устаревшую строку нужно удалить вручную после резервного копирования файла.

### Security hardening
- Web UI больше не выдаёт сессионную cookie любому loopback-клиенту: доступ начинается с одноразового bootstrap-токена, который SSH-меню выводит в URL. Токен сравнивается constant-time, потребляется один раз, затем выполняется redirect без секрета в адресной строке.
- DNS/HTTP listener validation принимает только loopback IP literal и порты 1–65535; внешний bind и некорректные порты отклоняются до сохранения конфигурации.
- Gemini API key нельзя сохранить поверх `config.json`, файлов источников, логов, backup или временных файлов.
- Ошибки DoH транспортов больше не раскрывают URL path/query и endpoint credentials; URL выбранного endpoint-а в `/status` ограничен origin.
- Исправлена маска секретов в Web UI logs; префикс `Authorization: Bearer` сохраняется, значение заменяется на `[REDACTED]`.
- Чтение `config.json`, DoH/health/local-hosts sources и файлов перед backup выполняется через bounded `O_NOFOLLOW` reader; сам открытый descriptor проверяется как regular file, устраняя гонку `Lstat` → `ReadFile`.
- Подробный loopback `/status` требует случайный bearer-токен из `$LUCX_PLUGIN_DATA/status-api.token` (0600); неаутентифицированный `/healthz` возвращает только `ok`. Web UI backend аутентифицируется к `/status` локальным токеном, не раскрывая его браузеру.
- Bootstrap IP DoH endpoint-ов фильтруются по глобальной публичной адресации; частные, loopback, link-local, multicast и зарезервированные IP не пробуются.
- Удалён неиспользуемый Go panel-integration subsystem: выдача admin-токенов, panel API mutation, Xray planner и диагностический Tunnel lifecycle больше не входят в исходники sidecar. Оставлен только read-only preflight службы/listener/status.
- Полностью удалена Go-зависимость SQLite (`modernc.org/sqlite`) и её транзитивные зависимости; в sidecar больше нет SQLite driver, `database/sql` panel adapter или build-tagged legacy пути.

### DNS reliability and wire correctness
- При отказе всех upstream-ов режима `resolver` возвращается DNS `SERVFAIL`, а не синтетический `NOERROR/NODATA`; искусственный ответ не попадает в кэш.
- Resolver upstream failures используют cooldown, чтобы запросы не ожидали последовательные timeout каждого заранее известного упавшего upstream-а.
- ActiveDoHSelector переключается на здоровую альтернативу в первом probe cycle при score=0, обходя `MinimumHold` и `SwitchCooldown`; если здоровой альтернативы нет, выбор немедленно отзывается.
- UDP DNS payload ограничивается размером, объявленным клиентом в EDNS OPT, либо классическим лимитом 512 байт без EDNS. При усечении ответ сохраняет целые DNS questions/resource records, получает флаг `TC` и согласованные section counts.
- Error DNS packets теперь содержат корректный заголовок и только валидную question section; malformed короткий запрос получает полноценный 12-byte `FORMERR`.
- Исправлена индексация результатов Web UI dig test при более чем 50 запросах.
- OIDC discovery URL с trailing slash/query/fragment отклоняется при разборе, а не проходит валидацию и падает на проверке issuer.

### Reload, management and build
- `reload_interval_seconds` используется как фактический интервал hot reload; после изменения конфигурации таймер перенастраивается.
- Изменение listener addresses или `dns_max_concurrent` сохраняется в конфигурации, но runtime использует прежние bound values до перезапуска. Остальные изменения config/source продолжают применяться без блокировки всего reload цикла.
- Web UI HTTP listener test требует реального ответа `/healthz`; свободный порт больше не считается признаком работающего listener-а.
- Новые listener addresses проверяются попыткой bind до записи конфигурации; занятый порт отклоняется заранее.
- CI проверяет `gofmt`, `staticcheck`, `govulncheck`, race detector и coverage; GitHub Actions закреплены по commit SHA. Release assets публикуются без перезаписи существующих файлов.
- Go CI выполняет `go test -race ./...`; legacy panel/SQLite integration suite удалён вместе с неиспользуемым кодом и зависимостями.

### Version
- Go binary, User-Agent strings, management menu и `manifest.json` синхронизированы на `2.3.2`.
- README дополнен новыми границами безопасности, DNS failover/truncation и правилами hot reload.

# Changelog

## [2.3.1] - 2026-11-21

### Defaults: DoH providers and health checks
- Добавлен DoH endpoint Pereval: `pereval;https://free.pereval.top/dns-query`. Он включён во встроенный `defaults/doh-servers.txt` и пример конфигурации.
- Добавлена обязательная проверка `notebook.google.com`: DNS A/AAAA и HTTPS GET `https://notebook.google.com/` с ожидаемым HTTP 200; `verify_oidc=0`.
- Обновлены embedded defaults и примеры; регрессионный тест проверяет семь DoH provider rows (включая `system-dns`) и десять health-check записей, а также точные параметры Pereval и Notebook.
- Изменения defaults применяются автоматически при первой установке/первом создании файлов. Уже существующие пользовательские `doh-servers.txt` и `tst-domen.txt` при обновлении намеренно сохраняются без автоматической перезаписи.

### Version
- Версия Go-бинарника и `manifest.json` обновлена до `2.3.1`.

## [2.3.0] - 2026-11-21

### Local hosts editor
- Добавлен управляемый `local-hosts.txt` и редактор Local hosts в Web UI; редактируются только точные DNS-имена, системный `/etc/hosts` не затрагивается.
- При первом старте существующие `local_hosts` из `config.json` однократно мигрируют в новый файл; уже существующий `local-hosts.txt` не перезаписывается.
- Добавлены проверки hostname, отдельных IPv4/IPv6 списков, дубликатов и лимитов; комментарии и отключённые строки сохраняются.
- Изменение файла выполняется через `local-hosts.txt.bak` с правами `0600`, атомарную замену и общий межпроцессный config lock; daemon применяет валидный новый snapshot через hot reload до 30 секунд.
- Добавлены регрессионные тесты миграции, source checksum/runtime config generation, API/UI сохранения, backup и отклонения некорректных записей.

### Geosite DNS routing
- Добавлены два взаимоисключающих режима DNS listener-а: `endpoint_ip` (default) и `resolver`.
- Geosite matching вынесен на сторону Xray: DNS port 53 направляется в DNS outbound, его `settings.rules` отправляют Geosite HIT через `direct` на plugin listener, а остальные запросы — через `hijack` во встроенный DNS Xray.
- Добавлен read-only checker структуры DNS path: он находит direct rule с непустым `domain` и выводит найденные значения; конкретная Geosite-категория, число/порядок DNS rules и catch-all action не зашиты в проверку. Команды CLI `integrate/remove` и Web UI mutation endpoint отключены, так как унаследованный planner не совместим с этой DNS-моделью.
- Плагин не включает собственный Geosite matcher и не ведёт динамическую базу пользовательских QNAME.

### ActiveDoHSelector и endpoint_ip
- Выделен самостоятельный `internal/activedoh.Selector` с восемью контрольными доменами, A/AAAA DoH probes и HTTPS/TLS probes с проверкой SNI/Host/certificate.
- Режим `endpoint_ip` возвращает bootstrap IP выбранного DoH endpoint-а, а не IP запрошенного сайта.
- Добавлены freshness, deterministic scoring, anti-flap, failure grace cycles, minimum hold, switch cooldown и config generation fencing.
- TTL ответов ограничен 60 секундами и остатком freshness endpoint-а; synthetic NODATA не кэшируется.

### Resolver mode и DNS cache
- Добавлены упорядоченные upstream-ы `system`, UDP, TCP и DoH с последовательным fallback по транспортным ошибкам, timeout, SERVFAIL, REFUSED и unusable truncated responses.
- System resolver по умолчанию использует `/etc/resolv.conf`; `resolver_upstreams: []` остаётся явно пустым списком и не восстанавливается в default автоматически.
- Для UDP DNS добавлен retry по TCP при TC; system resolver отказывается от прямого совпадения nameserver с локальным plugin listener на порту 53.
- Разделены cache namespace/generation режимов 1 и 2. Positive cache TTL режима 2 ограничен 300 секундами; первый ответ клиенту сохраняет upstream TTL.
- Negative caching NXDOMAIN/NODATA использует `min(SOA RR TTL, SOA.MINIMUM)` с cap 300 секунд. Исправлена классификация CNAME→NODATA; ответы без SOA и synthetic NODATA не кэшируются.

### Контрольные домены
- Встроенный `tst-domen.txt` сокращён до девяти проверок: восемь доменов ActiveDoHSelector и отдельная OIDC-проверка `accounts.google.com`.
- Уже существующий пользовательский `tst-domen.txt` при обновлении сохраняется; для применения нового набора к старой установке требуется резервная копия и ручная замена файла.

### DNS wire policy и документация
- Plugin DNS listener обслуживает A/AAAA; остальные QTYPE получают `NOERROR`/NODATA без SOA и без кэширования.
- Добавлены примеры `resolver_upstreams`, README с двумя режимами и ручной схемой Xray Geosite DNS outbound.
- Синхронизирован `manifest.json` и version string бинарника на `2.3.0`.

### Проверки
- GitHub Actions: `go vet ./...`, `go test ./...`, module tidy, shell/JavaScript syntax и Linux amd64 build.
- Отдельный DoH integration workflow: Go integration/unit tests, Python compile/unit tests, synthetic SQLite lifecycle и shell syntax.
- CI #1046: module tidy, shell/JavaScript syntax, management/checker regression tests, `go vet ./...`, `go test ./...` и Linux amd64 package build — PASS; DoH integration #891 — PASS.
- VPS smoke tests пройдены: read-only Xray preflight, клиентский DNS path для `habr.com`/ `example.com`, ActiveDoH failover, resolver A/AAAA, CLI/Web UI DNS mode save, backup permissions и hot reload. Внутренний Xray matcher trace не заявляется.
- Runtime-проверки Local hosts UI и SSH tunnel под non-root не проводились и не входят в release acceptance scope.

## [2.2.1] - 2026-11-17

### Интерактивный Web UI
- Web UI расширен от read-only dashboard до полноценного интерфейса управления, запускаемого по запросу из SSH-меню и доступного через SSH-туннель.
- Добавлена навигация по разделам: обзор, конфигурация, DoH-сервера, домены и проверки, логи.
- Добавлено редактирование поддерживаемых разделов `config.json`: DNS listeners, таймауты, health, cache, bootstrap resolvers и Gemini API; доступны сброс поддерживаемых параметров к значениям по умолчанию и индикация необходимости перезапуска для изменений listener-ов.
- Добавлены редакторы `doh-servers.txt` и `tst-domen.txt`: сохранение порядка, управление активностью строк через комментарии и проверка данных до записи.
- Добавлена загрузка Gemini API key в настроенный приватный файл с правами `0600`; значение ключа не возвращается через API.
- Добавлен ограниченный просмотр журнала плагина и отдельный сохраняемый журнал операций интеграции/деинтеграции.

### Диагностика и интеграция
- Добавлены операционные проверки конфигурации, исходных файлов, DNS listener-портов и реальные DNS A/AAAA-запросы к настроенному UDP listener. Результаты показывают домен, тип запроса, ответ и длительность.
- Добавлены подтверждаемые действия Integrate / DeIntegrate в Web UI; они используют существующий Go workflow, а не отдельную реализацию интеграции.
- Диагностическая проверка Xray сохраняется read-only; обычный запуск Web UI не останавливает и не перезапускает DNS daemon.

### Безопасность
- Все management API-маршруты защищены сессионной HttpOnly cookie и проверками loopback Host/Origin.
- Для файлов управления используется allowlist; конфигурация и текстовые источники валидируются до атомарной записи.
- Входные JSON-данные ограничены по размеру и структуре; команды диагностики используют фиксированные аргументы без shell-интерполяции браузерного ввода.
- Операции Integrate / DeIntegrate требуют явного подтверждения; секрет Gemini не раскрывается браузеру и сохраняется с правами `0600`.

### Проверки
- CI: `go vet ./...`, `go test ./...`, проверка синтаксиса shell и JavaScript, сборка тестового пакета Linux amd64.
- Отдельный DoH integration test workflow.
- Runtime-проверки на пользовательском VPS не считаются выполненными GitHub Actions и в этот список не включены.

## [2.2.0] - 2026-11-17

### SSH-меню и Web UI мониторинга
- Добавлен интерактивный Bash-скрипт управления плагином `scripts/plugin-management.sh`. Он запускается из SSH-сессии от root и предоставляет пункты Integrate, Remove, read-only Check и запуск Web UI.
- Установочный ZIP теперь включает `scripts/plugin-management.sh` и используемый им `scripts/check-dns-integration.sh`; локально установленное меню выполняет read-only checker без дополнительной загрузки из сети.
- При первом запуске меню из каталога установленного плагина создаёт симлинк `/usr/local/bin/dhm`. Короткая команда `dhm` запускает то же меню; существующий файл или чужая ссылка не перезаписываются.
- Сохранён альтернативный запуск непосредственно из GitHub через `bash <(curl -fsSL https://raw.githubusercontent.com/agentnht/doh-health-monitor/main/scripts/plugin-management.sh)`. Поскольку скрипт в этом режиме передаётся через process substitution, он не создаёт постоянный симлинк.
- Команды Integrate и Remove вызываются из существующего Go CLI после явного подтверждения; диагностика Check не изменяет настройки Xray. Дополнительная проверка конфигурации Xray выполняется отдельным read-only скриптом.
- В Go-бинарник добавлены отдельные режимы `check` и `web`; обычный запуск без аргументов по-прежнему запускает DNS daemon.
- Добавлен встроенный Web UI, запускаемый только по запросу из SSH-меню. Он работает отдельным процессом и не останавливает, не перезапускает и не перенастраивает DNS daemon.
- Web UI слушает только `127.0.0.1` на динамически назначенном ОС порту. Скрипт получает фактический порт через readiness-сообщение, формирует команду SSH local port forwarding и адрес для браузера. Открывать порт в firewall или менять UFW не требуется.
- Жизненный цикл Web UI привязан к управляющей SSH-сессии: при штатном выходе, сигналах завершения или потере управляющего соединения процесс корректно завершает HTTP-сервер. Закрытие только отдельного SSH-туннеля не останавливает Web UI, пока управляющая сессия остаётся активной.
- Добавлен защищённый read-only API `GET /api/v1/status` с cookie сессии `HttpOnly`/ `SameSite=Strict`, проверками Host/Origin, запретом кеширования и ограниченным набором возвращаемых полей. Секреты, конфигурация целиком и сырые ошибки не выдаются; изменяющих API-маршрутов нет.
- Dashboard показывает доступность daemon, версию, DNS listeners, счётчики запросов и ошибок, состояние cache и Gemini API, upstream-группы и состояния серверов. Для каждого upstream доступны время последней проверки, streak-счётчики и результаты отдельных DNS/HTTP-проверок.
- Компактная панель использует две верхнеуровневые области и три колонки данных; состояния UP/DOWN визуально различаются. Раскрытые подробности upstream сохраняются при периодическом и ручном обновлении. Check duration обозначает длительность полного цикла проверок, а не RTT одного DNS-запроса.

### Надёжность DNS и восстановление upstream
- Добавлена общая строгая валидация DNS-ответов от DoH и системных DNS-resolver-ов: сверяются transaction ID, QR, OPCODE, QNAME, QTYPE и QCLASS исходного запроса. Несовпадающий или некорректный ответ отклоняется.
- Добавлен 30-секундный cooldown для upstream после неудачного пользовательского запроса. Пока он действует, доступные серверы пробуются раньше проблемного; успешный запрос снимает cooldown досрочно, а по истечении срока upstream снова участвует в обычном порядке.
- Если все upstream находятся в cooldown, для следующей попытки выбирается сервер с ближайшим временем окончания cooldown, чтобы не отправлять каждый запрос одновременно на все известные проблемные endpoint.
- При сетевой/транспортной ошибке соединения с выбранным DoH IP выполняется повторная попытка с другим адресом из уже разрешённых или настроенных резервных IP. Альтернативные адреса предварительно проверяются DoH-пробой; при неудаче выполняется обычный failover на следующий upstream.
- Добавлены регрессионные тесты на несовпадения QNAME/QTYPE/QCLASS и другие поля DNS-ответа, порядок и восстановление после cooldown, а также выбор альтернативного IP.

### Устойчивость Integrate и диагностического self-test
- Учтено отложенное применение изменений Xray со стороны LucX-UI: проверка временного диагностического Tunnel ожидает появления TCP/UDP loopback listeners до 75 секунд с учётом фонового цикла применения панели.
- Неуспешный DNS self-test больше не отменяет уже применённую и подтверждённую постоянную DNS-интеграцию. Временные диагностические ресурсы очищаются отдельно; ошибки теста и очистки сообщаются независимо.

### Управление DoH upstream и health-check через текстовые источники
- `doh-servers.txt` стал единственным источником истины для DoH providers: формат `stable_id;https_url`, порядок строк задаёт приоритет, hostname endpoint можно менять без переименования ID.
- Добавлен `tst-domen.txt` с шестью полями: domain, qtypes, required, http_url, expected_status и verify_oidc. HTTP выполняется только при заданном URL; required влияет только на итоговый health state.
- Встроенные `doh-servers.txt` и `tst-domen.txt` создаются при первом запуске только при отсутствии пользовательских файлов. Старый URL-only DoH список автоматически мигрирует к стабильным ID.
- `config.json` генерируется из двух файлов-источников с сохранением остальных настроек. SHA-256 двух файлов хранится в памяти процесса; файлы проверяются каждые 30 секунд.
- Валидные изменения применяются атомарно через новый runtime snapshot без перезапуска DNS-процесса. Некорректные изменения целиком отклоняются; ранее применённая конфигурация продолжает работать.
- После успешной перезагрузки источников конфигурации health-check цикл запускается немедленно, а не ожидает окончания стандартного интервала мониторинга.
- Удалены необязательные HTTP-пробы корневых URL `ssl.gstatic.com` и `www.googleapis.com`; DNS-проверки оставлены.
- Показатель `latency_ms` переименован в `check_duration_ms` / Check duration: это длительность полного health-check цикла upstream.

### Миграция
- Старые hostname-based upstream IDs сопоставляются со стабильными IDs (включая `doh.dagami.ru` → `dagami`); прочие настройки `config.json`, в том числе кэш, local_hosts, Gemini API, Bootstrap DNS и integration flag, сохраняются.
- Старые пользовательские текстовые файлы сохраняются; существующий `tst-domen.txt` не перезаписывается. Проверка формата не исправляет и не удаляет ошибочный пользовательский файл.

### Проверки
- Добавлены тесты создания встроенных файлов, сохранения существующих файлов, миграции старого формата, разбора полного набора полей, стабильных provider IDs, генерации config.json, сохранения несвязанных настроек и контрольных сумм.
- Добавлен сценарий отклонения некорректного источника с сохранением последнего рабочего runtime.

## [2.1.0] - 2026-11-16

### Go 2.1.0 live staging validation
- 2026-11-16: установленный основной Go-бинарник версии 2.1.0 успешно проверен на тестовом VPS командами `integrate` и `remove`; отдельный тестовый executable не использовался.
- Preflight подтвердил активный сервис `lucx-plugin-doh-health-monitor`, слушатели `127.0.0.1:5355` по UDP/TCP и JSON status API; endpoint LucX-UI был автоматически обнаружен, installer-provided credential успешно загружен.
- `integrate` добавил DNS outbound `dns-out`, DNS server `127.0.0.1:5355` и глобальное TCP/UDP правило для порта 53. Запись панели прошла API read-back verification; правило `xui-dns-allow` осталось под управлением LucX-UI.
- Диагностический Tunnel (inbound ID 1, loopback port 15353) успешно вернул положительные DNS A-ответы по UDP и TCP: `104.20.23.154` и `172.66.147.243`. Временная allow-запись `finalRule` и диагностический inbound были удалены; очистка подтверждена read-back и анализом внешних ссылок.
- `remove` успешно удалил выбранные постоянные ресурсы без внешних ссылок (port-53 route, `dns-out`, DNS server `127.0.0.1:5355`); API read-back подтвердил удаление, итоговый флаг `integration=false`.
- Финальное состояние тестового VPS после проверки: постоянная DNS-интеграция удалена намеренно, поскольку за успешным `integrate` последовал успешный `remove`.

### Go daemon startup and upstream probe results
- Полный `plugin.log` подтверждает штатный старт sidecar 2.1.0: создан первичный `data/config.json`, загружены 6 upstreams и 1 group, подняты DNS UDP/TCP на `127.0.0.1:5355`, HTTP status listener на `127.0.0.1:18765` и Unix event socket; процесс перешёл в `READY`.
- Startup DoH IP discovery выбрал рабочий адрес для каждого проверенного hostname. Отдельные кандидаты дали ошибки: IPv6 `network is unreachable`, а также timeout и `connection refused` для отдельных IPv4 адресов. Для каждого hostname при этом был выбран успешный IP; предупреждения не помешали запуску.
- После успешного `integrate` и после `remove` daemon зарегистрировал `CONFIG reloaded` без ошибок. Это согласуется с успешным обновлением флага `integration` и hot reload конфигурации работающим процессом.

### Runtime DNS smoke tests
- `curl http://127.0.0.1:18765/healthz` вернул `ok`; `/status` вернул корректный JSON с версией `2.1.0`, loopback listeners и `active_upstream: system-dns`.
- В status snapshot выбранный `system-dns` имел состояние `up`; также `up` были `dns.bezmezhau.com`, `dns.comss.one` и `doh.dagami.ru`. Два из шести кандидатов — `dns.zapret.moe` и `eu.geohide.ru` — имели состояние `down` из-за обязательной Gemini HTTP-проверки (EOF и redirect на Google Sorry соответственно). Поэтому health-check всех upstream не был полностью зелёным, но выбранный `system-dns` работал штатно.
- В status snapshot: `queries=2`, `failures=0`, `udp_dropped=0`, `tcp_rejected=0`, очереди и активные соединения пустые.
- `dig @127.0.0.1 -p 5355 example.com A` по UDP и тот же запрос с `+tcp` по TCP оба вернули `NOERROR` и два A-ответа (`104.20.23.154`, `172.66.147.243`); измеренное время — 15 ms по UDP и 1 ms по TCP.

### Перенос интеграции в Go
- В основной бинарник добавлены явные команды `integrate` и `remove`; обычный запуск DNS daemon не обращается к API панели и не получает admin credential.
- Получение/переиспользование локального admin API credential выполняется только внутри `integrate` или `remove`; секрет не выводится в журнал и хранится вне каталога плагина с правами 0600.
- Успешный `integrate` записывает `integration: true` в `$LUCX_PLUGIN_DATA/config.json`; успешный `remove` сбрасывает флаг. При ошибке операции состояние не меняется.
- Версия пакета и манифеста повышена до 2.1.0. Автоматический запуск интеграции и автоматический remove при удалении плагина в этот релиз не входят.

### Безопасность сборки
- Предпочтительный Go toolchain и CI закреплены на Go 1.27.4 для включения исправления GO-2026-6859 в net/http; директива go 1.23 сохранена как минимальная версия языка/модуля.

### Интеграция с LucX-UI
- Исправлена передача SSL-контекста в пользовательский HTTPS-обработчик: режим IP SAN теперь использует SNI `localhost`, сохраняет проверку цепочки сертификата и отдельно проверяет точный IP SAN; версия адаптера 1.5.1.
- TLS-автоопределение разделяет HTTP без сертификата, HTTPS с IP SAN и HTTPS с DNS SAN. Для IP-сертификата SNI отделён от проверяемого IP SAN, при этом проверка цепочки доверия остаётся обязательной; для явного HTTPS URL добавлены `--tls-mode` и `--tls-name`.
- Версия Xray переведена из блокирующего allowlist-гейта в диагностическую информацию: неизвестная или не определившаяся версия не требует ручного RISK; совместимость проверяется по фактическому API, структуре конфигурации и read-back.
- Bearer credential больше не запрашивается у оператора: адаптер читает `XUI_API_TOKEN` из root-only install result, переиспользует собственный защищённый credential или создаёт отдельный именованный API-токен через локальную CLI LucX-UI; добавлены проверки безопасного хранения и тесты.
- Исправлено использование автоматически обнаруженного URL: API-клиент получает разрешённый endpoint, а не необязательный аргумент `--base-url`.
- Исправлено интерактивное чтение подтверждений из /dev/tty: устройство открывается отдельными потоками чтения и записи, поскольку TTY не поддерживает seek и режим Python r+ завершается ошибкой.
- API-адаптер автоматически определяет локальный URL панели из read-only настроек SQLite, включая порт, web base path, TLS и webDomain; учитывает runtime XUI_PORT и не печатает скрытый web base path.

### Поведение Integrate / Remove
- Integrate применяет единый desired-state план, затем проверяет DNS через диагностический Tunnel по UDP и TCP. После попытки теста выполняется очистка: каждый inbound и `finalRule` удаляется только при отсутствии внешнего использования вне диагностического плана. Ранее существовавший/переиспользованный объект не сохраняется только из-за своего происхождения. Очистка выполняется и при ошибке теста; ошибка очистки выводится отдельно.
- Remove использует тот же план интеграции, удаляет только выбранные им ресурсы без внешних ссылок и отправляет все безопасные удаления одним API update. Точное loopback allow-исключение `127.0.0.1:5355` в `direct.settings.finalRules` удаляется при отсутствии внешних DNS-потребителей; сам outbound `direct`, `geoip:private` block и остальные правила сохраняются.
- Удалён пользовательский CLI-флаг `--plan-only`; возможный перезапуск Xray сообщается NOTICE без интерактивного подтверждения.

### Семантическое DNS-планирование и Integrate / Remove
- Добавлен общий read-only анализатор Xray-конфига: повторно использует совместимый DNS-outbound независимо от тега, DNS-сервер и подходящие routing/balancer-цепочки; добавляет только недостающие объекты.
- Новые outbound tags и routing ruleTags выбираются с проверкой всех используемых тегов, включая inbound/outbound/balancer/API/DNS server/DNS application, и префиксов balancer/observatory selectors, а также незакрытых ссылок из routing rules и fallbackTag; ссылки в новых правилах используют фактически выбранные имена. Дубли определённых Xray-тегов блокируют план.
- Добавлен анализ порядка и пересечений правил порта 53: частные правила сохраняются, а широкие конфликтующие правила, которые перехватили бы DNS до fallback, блокируют план вместо создания недостижимого правила. DNS-outbound с ограниченными qType/domain или DNS server с ограничениями queryStrategy/IP не ошибочно считаются полностью совместимыми.
- API apply и offline dry-run используют общий планировщик; runtime checker также определяет outbound по активному правилу порта 53, а не по фиксированному имени.
- API-адаптер переведён на две директивы `integrate` и `remove`; обе строят новый план по текущему состоянию панели, без backup, snapshot, ownership journal и rollback.
- Integrate переиспользует совместимые DNS-объекты, добавляет недостающие и запускает Tunnel self-test. Маркеры Tunnel используются только для идентификации диагностического ресурса; решение об удалении inbound и `finalRule` принимается по внешним ссылкам в live-конфигурации, а не по `added/reused`.
- Remove находит DNS outbound/server/port-53 route по семантическим признакам, проверяет ссылки (routing, balancer, observatory, proxy chain, DNS policy) и удаляет только неподелённые объекты; после каждого API update выполняется read-back и новый план. Версия API-адаптера: 1.7.0.

### Безопасность интеграции
- API-адаптер не сохраняет и не восстанавливает прежнюю конфигурацию Xray. При следующем вызове выбирается только Integrate или Remove, и решение строится по текущему live state.

## [2.0.1] - 2026-11-11

### Интеграция с LucX-UI
- README дополнен пошаговой инструкцией ручного подключения DNS-шлюза через редактор Xray в LucX-UI без запуска интеграционного скрипта.
- Добавлены английская и русская версии документации по API-интеграции, безопасной проверке конфигурации, резервному копированию и откату.
- API-адаптер проверяет версию Xray на целевом VPS: непроверенная версия сопровождается предупреждением и требует явного подтверждения; версия LucX-UI показывается только как справочная и не блокирует работу.

## [2.0.0] - 2026-11-11

### Системный DNS как полноценный upstream
- Добавлен `system-dns` — первый кандидат в Google-профиле, использующий nameserver-ы VPS из `/etc/resolv.conf`.
- Системный DNS проходит тот же набор DNS, Gemini HTTPS и Google Accounts OIDC проверок, что и DoH-кандидаты; он участвует в выборе активного шлюза и автоматическом failover на DoH при отказе.
- DNS-пакеты передаются системным nameserver-ам напрямую по UDP; при усечённом ответе выполняется повтор по TCP. Серверы из `resolv.conf` перебираются в указанном порядке с ограниченным таймаутом.
- Старые `config.json` автоматически нормализуются: `system-dns` добавляется первым в памяти, сохраняя относительный приоритет существующих DoH. Редактировать `doh-servers.txt` для системного DNS не требуется.
- В `/status` показываются текущие системные nameserver-ы и ошибка чтения resolver-конфигурации, если она возникла.
- `bootstrap_resolvers` остаются отдельным механизмом и используются только для разрешения hostname DoH endpoint.

### Ресурсная устойчивость и health-check
- Интервал полного цикла health-проверок по умолчанию составляет 25 минут; одна успешная проверка возвращает upstream в `up`, одна неудачная переводит его в `down` (`success_threshold=1`, `failure_threshold=1`).
- HTTP-клиенты одноразовых pinned health/Gemini-проверок закрывают idle connections; для transport заданы ограниченные idle-пулы и таймаут.
- UDP обрабатывается фиксированным пулом рабочих потоков и ограниченной очередью; TCP ограничен 128 одновременными соединениями, с idle/read и write timeout.
- DNS-кэш ограничен одновременно числом записей и байтами (8 MiB по умолчанию), использует FIFO eviction и хэшированные ключи; включённый кэш с `max_entries=0` запрещён.
- Убрана запись журнала на каждый успешный DNS-запрос; удалённые upstream/group health-записи и Gemini timestamps очищаются при hot reload.
- В `/status` добавлены счётчики UDP/TCP нагрузки и отказов, размер кэша, число goroutines, показатели heap и накопленное user/system CPU-время процесса.
- Добавлены регрессионные тесты ресурсных ограничений и benchmark cache hit.

### Проверки на VPS
- При временной недоступности системных nameserver-ов активный upstream автоматически переключился с `system-dns` на `doh.dagami.ru`.
- После восстановления системного DNS следующий health-check вернул активный upstream на `system-dns`.

## [1.7.1] - 2026-11-10

### Архитектура DNS-шлюза
- Оставлен единственный профиль пригодности DoH-серверов — `google`; проверка пригодности для обычного использования удалена.
- Удалён выбор профиля по QNAME: контрольные домены больше не участвуют в маршрутизации пользовательских DNS-запросов.
- Любой DNS-запрос, поступивший на локальный listener, передаётся через активный DoH-upstream профиля `google`, независимо от запрашиваемого домена.
- Старые конфигурации с несколькими группами автоматически нормализуются до единственной группы `google`; legacy-поля `domains` и `fake_dns` принимаются, но не используются.
- Список Google health-checks приведён к 25 уникальным контрольным доменам; Gemini и Google Accounts остаются обязательными проверками.
- Обновлены пример конфигурации, README и тесты произвольных QNAME через Google DoH gateway.

## [1.7.0] - 2026-11-10

## Что нового в 1.7.0

### Диагностика DoH bootstrap и выбора IP
- В `/status` добавлен объект `doh_bootstrap` с разрешёнными A/AAAA IP для каждого upstream, bootstrap resolver, временем разрешения и текущим выбранным IP.
- Для последнего цикла выбора сохраняются все проверенные кандидаты, источник адресов, результат DoH/TLS-проверки и задержка каждого IP.
- В журнал добавлены отдельные строки `DoH IP probe` по каждому IP-кандидату: успешные проверки записываются как INFO, ошибки — как WARN.
- Итоговая строка `DoH IP selected` дополнена временем окончания pin-периода.
- Проверки IP по-прежнему выполняются параллельно; TLS SNI и проверка сертификата используют hostname DoH endpoint.
- Сохранены шестичасовой pin выбранного IP, принудительное обновление после ошибки подключения и резервный механизм `bootstrap_ips`.

### DoH proxy providers по умолчанию
- Стандартный список upstream заменён на GeoHide EU (`eu.geohide.ru`), Dagami (`doh.dagami.ru`), Comss.one (`dns.comss.one`), Bezmezhau (`dns.bezmezhau.com`) и Zapret (`dns.zapret.moe`).
- Все пять провайдеров добавлены в стандартный приоритет всех доменных групп и в автоматически создаваемый `doh-servers.txt`.
- Shecan исключён до обновления TLS-сертификата. Google Public DNS, Cloudflare и Quad9 исключены из списка DoH upstream и не являются резервными proxy-серверами.
- Независимые bootstrap DNS IP (`1.1.1.1`, `8.8.8.8`) сохранены только для разрешения адресов самих DoH hostname; они не используются как upstream для пользовательских запросов.
- Health-check Google, OpenAI и YouTube переведены на лёгкие контрольные URL, проверенные с VPS.

### Проверки
- Добавлены тесты на сбор подробных результатов параллельной проверки IP и безопасный снимок bootstrap-статуса.

## [1.6.0] - 2026-11-10

## Что нового в 1.6.0

### Локальные DNS-переопределения local_hosts
- Добавлена необязательная настройка `local_hosts` для задания локальных DNS-ответов по точным именам хостов.
- По умолчанию `local_hosts` пустой: если ничего не настроено, DNS-запросы продолжают обрабатываться обычным DoH-механизмом без изменений.
- Для A возвращаются только заданные IPv4-адреса, для AAAA — только заданные IPv6-адреса.
- Если для запрошенного семейства адресов список пуст, возвращается NOERROR/NODATA, а не NXDOMAIN.
- Для HTTPS (тип 65) и SVCB (тип 64) у настроенных имён возвращается пустой ответ. Это убирает DNS-подсказки с IP-адресами и ECH-конфигурацию, но не отключает HTTPS или TLS.
- Запросы других типов и запросы к именам, отсутствующим в `local_hosts`, по-прежнему идут через DoH.
- Локальные DNS-ответы используют TTL 60 секунд; флаг AD сбрасывается.
- Поддерживается только точное совпадение имени: без wildcard. Регистр не учитывается, завершающая точка нормализуется.

### Конфигурация и документация
- Добавлена проверка имён хостов и IP-адресов при загрузке конфигурации; IPv4 и IPv6 проверяются отдельно.
- Изменения `local_hosts` применяются через hot reload без перезапуска плагина. При ошибке новая конфигурация отклоняется, а последняя корректная продолжает работать.
- README дополнен подробной русскоязычной инструкцией: примеры JSON, выбор IP-адресов, поведение A/AAAA/HTTPS/SVCB, hot reload и проверка через `dig`.

### Важные замечания
- `local_hosts` влияет только на DNS-ответы и сам по себе не настраивает маршрутизацию трафика через прокси.
- Приложения, использующие собственный DoH-резолвер, могут обходить локальный DNS-плагин.
- Клиентская DNSSEC-валидация может отклонять локальные неподписанные ответы; сброс AD не отключает такую проверку.

### Проверки
- `go vet ./...` — passed.
- `go test ./...` — passed.
- GitHub Actions CI — passed.

## [1.5.0]

### Reliability
- Resolve DoH endpoint A/AAAA records automatically through independent bootstrap DNS resolvers.
- Benchmark all resolved DoH IPs concurrently using a real DoH query and pin traffic to the fastest responsive address.
- Refresh bootstrap addresses every six hours and after connection failures, retaining the last working IP list during temporary DNS failures.
- Keep TLS hostname verification and SNI while dialing resolved IP addresses.
- Preserve legacy bootstrap_ips as optional fallback addresses.

### Packaging
- Exclude README.md and examples/ from release ZIPs; keep them in the source repository.

## [1.4.0]

### Security
- Strengthened OIDC issuer and discovery URL validation.
- Hardened Gemini API key file handling.
- Improved Unix event socket cleanup to prevent removal of replaced sockets.

### Reliability
- Detect HTTP and Gemini response read failures and oversized response bodies.
- Clear stale active upstream state when no usable upstream remains.
- Added regression tests for security and health-state handling.

### Documentation
- Updated installation and version information.
- Clarified LucX-UI event handling.
- Removed legacy resolver references.
- Clarified rollback and data-directory removal behavior.

## [1.3.0]

- Initial tracked release: UDP/TCP DNS proxy with DoH upstreams, health monitoring, `/healthz` and `/status`, optional Gemini API mode.
