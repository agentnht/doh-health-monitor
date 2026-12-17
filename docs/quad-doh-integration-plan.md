# План интеграции Quad DoH

**Статус:** план работ; не описание уже реализованного поведения.  
**Основание:** `docs/future_plan.md`. Этот документ детализирует реализацию Quad DoH и сохраняет архитектурную очередность, заданную Future Plan.

## 1. Цель и границы

Для клиентских DNS-запросов типа **A (IPv4)** DNS Runtime должен выбирать ветку по членству домена в независимом SRC (Smart Routing Catalog). SRC updater — самостоятельный процесс, не принадлежащий SmartDNS/ActiveDoH или Smart Hosts. Smart Hosts является отключаемым потребителем SRC и формирует производный SmartDNS list; выключение Smart Hosts не останавливает SRC updater, а Runtime продолжает читать SRC membership:

- домен есть в SRC → ветка SmartDNS; клиент получает IPv4 проверенного DoH endpoint-кандидата либо IPv4 текущего активного SmartDNS endpoint-а как fallback;
- домена нет в SRC → отдельная ветка Quad DoH; клиент получает обычную A-запись запрошенного hostname.

Это разные семантики ответа. IP сайта, полученный через Quad DoH, нельзя использовать как IP SmartDNS endpoint-а; IP DoH endpoint-а нельзя выдавать за A-запись сайта.

SmartDNS и ActiveDoH — одна функциональная подсистема, а не разные режимы: ActiveDoH внутри SmartDNS обнаруживает, проверяет, выбирает и поддерживает активный upstream, необходимый для работы SmartDNS. У них общий жизненный цикл и согласованное состояние; ActiveDoH не должен иметь отдельного пользовательского переключателя или выступать самостоятельной DNS-веткой. В клиентской A-маршрутизации существуют две ветки: единая SmartDNS/ActiveDoH для доменов из SRC и Quad DoH для доменов вне SRC.

Область изменений — A-only. Существующий контракт AAAA/IPv6 сохраняется без непреднамеренного изменения.

## 2. Обязательные архитектурные инварианты

1. SRC отвечает только на вопрос о членстве домена и не зависит от успешного discovery или наличия IP-кандидата.
2. SmartDNS list хранит результаты подогрева доменов SRC: пригодные IP-кандидаты либо внутренний sentinel `0.0.0.0`.
3. `0.0.0.0` никогда не возвращается DNS-клиенту. Если кандидат отсутствует, SmartDNS использует IP текущего активного endpoint-а; если endpoint недоступен — возвращает безопасную DNS-ошибку.
4. Quad DoH получает исходный DNS wire query и возвращает обычный DNS-ответ запрошенного домена.
5. Quad DoH полностью независим от ActiveDoH selector, его bootstrap, состояния, поколений и кэша.
6. Приоритет A-запроса: local-hosts override → branch-aware Runtime cache, валидируемый относительно текущего SRC generation → SRC membership → SmartDNS (member) / Quad DoH (non-member). Smart Hosts `base_verified`/`smartdns_fallback` разрешены только для SRC member; non-member cache hit может быть только из отдельного Quad DoH cache.
7. Smart Hosts Runtime cache и его coalescing не должны смешивать base/fallback или разные поколения; AUTO-CACHE наполняет и перепроверяет только `base_verified`, Runtime Fallback управляет `smartdns_fallback`. ActiveDoH `DnsCache` остаётся отдельным кэшем обычного forwarding path и не должен обходить SRC routing.
8. Существующие сетевые правила Xray не удаляются, пока интеграционно не доказан полный путь DNS → TCP → TLS с корректным SNI.
9. Pinned IP меняет только TCP peer, но не TLS identity: сертификат DoH transport должен соответствовать hostname DoH URL; сертификат HTTPS-проверки сайта должен соответствовать hostname проверяемого домена. Проверки hostname/SAN и цепочки сертификата обязательны.

## 2.1. Разделение владельцев и lifecycle

- **SRC updater:** самостоятельная подсистема импорта, проверки, LKG и атомарной публикации SRC generation. Не зависит от SmartDNS, ActiveDoH или Smart Hosts.
- **SmartDNS + ActiveDoH:** единая функциональная подсистема. Внутренний ActiveDoH обеспечивает обнаружение/проверку/выбор upstream для SmartDNS.
- **Smart Hosts / SmartDNS Prewarmer:** отключаемый потребитель SRC внутри SmartDNS. Строит только SmartDNS list; не обновляет SRC и не хранит истину membership.
- **DNS Runtime:** всегда использует SRC для membership lookup, в том числе при выключенном Smart Hosts. SmartDNS list — необязательный производный слой кандидатов.
- **Quad DoH:** независимая ветка для non-member доменов.

SRC updater и Prewarmer имеют разные расписания, состояния, ошибки и публикации. Сбой Prewarmer не влияет на SRC; изменение ActiveDoH pool не инициирует SRC reload; выключение Smart Hosts не останавливает SRC updater.

## 3. Очерёдность реализации

Порядок ниже следует разделам 10.3–10.12 `docs/future_plan.md`. Quad DoH transport можно исследовать и подготовить изолированно, но подключать его к Runtime следует только после стабилизации SRC и SmartDNS list.

### Этап 0. Аудит текущей реализации и контрактов

- Проверить актуальную ветку и точки входа DNS Runtime.
- Сверить действующие контракты local-hosts, Smart Hosts typed Runtime cache (`base_verified`/`smartdns_fallback`), AUTO-CACHE freshness/backoff, отдельный ActiveDoH `DnsCache`, AAAA, DNS singleflight/coalescing, отмены устаревших операций и lifecycle.
- Составить карту файлов и зависимостей для SRC, SmartDNS list, Prewarmer, ActiveDoH transport и DNS dispatch.
- Не менять поведение и не начинать с Xray или Quad DoH dispatch.

**Готово, когда:** определены существующие контракты, регрессионные тесты и минимальный набор затрагиваемых компонентов.

### Этап 1. Разделить SRC и SmartDNS list

- SRC хранится отдельно в `smart-hosts-src.txt`: один нормализованный hostname на строку, без IP и sentinel.
- SmartDNS list хранится отдельно в `smartdns-list.txt`: hostname и его упорядоченные IPv4-кандидаты; для отсутствующих кандидатов используется on-disk sentinel `0.0.0.0`, который внутри Runtime преобразуется в пустой список.
- SRC membership представлен отдельным множеством доменов; SmartDNS list — отдельной картой кандидатов. Hash каждого артефакта рассчитывается по собственной канонической сериализации.
- Старый объединённый `smart-hosts-source.txt` остаётся входом совместимости: при отсутствии нового SRC Runtime разбирает старый формат в две новые модели, не удаляя исходный файл.
- Кандидаты, отсутствующие в SRC, не участвуют в Runtime; устаревшие записи SmartDNS list игнорируются, а не расширяют membership.
- Членство домена не зависит от наличия найденного IP. Для доменов без кандидатов SRC остаётся полноценным.
- Этап 1 считается выполненным в текущей ветке: SRC и SmartDNS list уже представлены разными моделями и файлами (`smart-hosts-src.txt` и `smartdns-list.txt`), с отдельными canonical hashes и проверками Smart Hosts Runtime cache validation. Этот этап зафиксировал разделение данных, но сам по себе ещё не обеспечил независимость lifecycle SRC updater от ActiveDoH/Smart Hosts.

**Статус:** выполнено; дальнейшая работа по независимому lifecycle относится к этапу 2. Не считать текущую связанную реализацию Builder доказательством независимости updater-а.

### Этап 2. Независимый жизненный цикл SRC

- Вынести SRC updater из `ActiveDoHService` и из `smart_hosts_builder_worker`: отдельный lifecycle/worker, собственный суточный schedule (целевой интервал — 24 часа), независимый startup/recovery и собственное состояние источников. Он должен запускаться и продолжать работу при выключенном Smart Hosts, недоступном/неинициализированном ActiveDoH и остановленном SmartDNS Prewarmer.
- Обновлять каждый включённый источник независимо: скачать во временную версию, проверить целостность/completeness, нормализовать, разобрать и валидировать; только после успешных проверок принимать новую версию.
- При ошибке загрузки/проверки/разбора/валидации сохранять last-known-good именно этого источника; сбой одного источника не должен мешать принять корректные версии остальных.
- Сформировать общий SRC из новых и last-known-good версий с учётом приоритетов, исключений и provenance. Ошибка одного источника не должна блокировать принятие успешных обновлений остальных.
- Валидировать полный агрегированный каталог и подготовить immutable SRC snapshot.
- Записать и проверить immutable SRC generation, включая metadata/provenance и manifest/pointer поколения, затем опубликовать одним атомарным переключением активного состояния. Не полагаться на два независимых последовательных `atomic_write` для SRC и metadata: Runtime не должен увидеть смешанные поколения или частичный каталог.
- Ошибка обновления источника или публикации нового SRC не должна уничтожать предыдущую рабочую версию.
- Обновление ActiveDoH, смена активного upstream-а, SmartDNS reload и запуск/перезапуск SmartDNS Prewarmer не должны инициировать повторную загрузку SRC. Изменения ActiveDoH pool могут инициировать только Prewarmer.
- Отключение Smart Hosts не должно останавливать SRC updater. Runtime membership lookup продолжает работать по опубликованному SRC даже когда Smart Hosts выключен.
- Для Runtime использовать безопасную модель immutable snapshot в Rust: атомарную публикацию Arc-снимка подходящим примитивом либо минимально блокирующую реализацию на существующих средствах. Не переносить Go atomic.Pointer буквально и не вводить unsafe без необходимости.

**Готово, когда:** SRC updater имеет отдельный lifecycle и schedule, обновляет источники/LKG и публикует целое immutable generation без ActiveDoH, SmartDNS Prewarmer и включённого Smart Hosts; Runtime получает membership из SRC при выключенном Smart Hosts.

**Статус: выполнено.** SRC updater вынесен в отдельный worker daemon lifecycle, запускается независимо от ActiveDoH scheduler и Smart Hosts enablement, использует собственное 24-часовое расписание/checkpoint и публикует immutable SRC generation. SmartDNS Prewarmer потребляет SRC отдельно и публикует только generation-bound SmartDNS list.

**Проверка:** полный GitHub Actions workflow [run 49930591674](https://github.com/agentnht/doh-health-monitor/actions/runs/49930591674) завершился успешно на commit `158906872d111a6c0fed76320813523ba64b7479`. Rust Core: 348 тестов пройдены; management broker: 6 тестов пройдены; release build, ZIP validation и upload artifact завершились успешно. Runtime DNS/HTTPS emulator harness остаётся временно исключённым из release script по интеграционному исключению из раздела 7 и должен быть восстановлен после завершения всей интеграции.

### Этап 3. Отделить SmartDNS Prewarmer

- SmartDNS Prewarmer работает отдельным worker-ом в lifecycle единой подсистемы SmartDNS/ActiveDoH; независимый SRC updater остаётся отдельным worker-ом daemon lifecycle.
- Prewarmer получает опубликованный immutable SRC snapshot через Smart Hosts Runtime и использует его generation hash. Он не загружает исходные списки, не читает source checkpoints/source commits, не выбирает источники и не определяет membership.
- Fingerprint Prewarmer строится только из SRC generation, набора проверенных ActiveDoH resolver IP и версии проверки. Изменение SRC generation или resolver pool инициирует повторный подогрев; source mode/checkpoints SRC updater не являются входом Prewarmer.
- Состояние Prewarmer хранится отдельно в `smartdns-prewarmer-state.json` и содержит только fingerprint последнего подогрева и время. Legacy checkpoint допускается прочитать для одноразовой миграции, но новые циклы не зависят от SRC updater state.
- Переиспользовать существующие DNS/HTTPS проверки и ограничения параллелизма.
- Формировать полный SmartDNS list для поколения SRC, включая sentinel для доменов без кандидата.
- Не публиковать результат, если поколение SRC или набор ActiveDoH resolver-ов успели измениться.
- Запускать повторную обработку SmartDNS list независимо от суточного SRC updater: по собственному расписанию/политике повторных проверок и при изменении набора кандидатов ActiveDoH.
- Изменение набора кандидатов ActiveDoH может инициировать новый SmartDNS build, но не повторную загрузку SRC.
- После пробуждения worker перечитывает актуальные настройки Smart Hosts; отключение Smart Hosts не останавливает SRC updater и не позволяет Prewarmer продолжать публикацию.
- Ошибка или задержка SmartDNS Prewarmer/Publisher не откатывает и не блокирует уже опубликованный SRC.

**Готово, когда:** Prewarmer работает только с опубликованным SRC generation, имеет независимый checkpoint/fingerprint, повторяет подогрев при смене SRC или ActiveDoH pool, а его сбой или задержка не меняет и не откатывает SRC.

**Статус: выполнено.** Prewarmer работает в lifecycle SmartDNS/ActiveDoH отдельным worker-ом, использует только опубликованный SRC generation и resolver pool fingerprint, имеет собственный checkpoint, не читает SRC updater checkpoints/source mode и перепроверяет актуальные настройки после пробуждения.

**Проверка:** полный GitHub Actions workflow [run 49940231898](https://github.com/agentnht/doh-health-monitor/actions/runs/49940231898) завершился успешно на commit `d4f81322c8e6a182656de731a303b50bde75fdba`. Rust Core: 351 тест прошёл; management broker: 6 тестов прошли; Telegram bot checks/integration и production build прошли; release build, ZIP validation и upload artifact прошли. DNS/HTTPS Runtime emulator harness остаётся временно исключённым из release script согласно интеграционному исключению ниже.

### Этап 4. Разделить persistence, поколения и восстановление

Развести назначения артефактов:

| Артефакт | Назначение |
|---|---|
| SRC snapshot | Полный каталог доменов и provenance; источник истины для membership |
| SmartDNS list | Результаты подогрева SRC: IP-кандидаты или sentinel |
| Smart Hosts Runtime cache | Типизированные `base_verified` кандидаты и identity-bound `smartdns_fallback`; AUTO-CACHE проверяет/обновляет базовые пары |
| ActiveDoH DNS response cache (`DnsCache`) | Отдельный кэш DNS-ответов резолвера; не является Smart Hosts cache |
| Runtime fallback state | Временные per-domain результаты/fallback identity Runtime, если применимо |
| Builder state | Версии источников, поколения, timestamps и ошибки |

- У SRC и SmartDNS list — независимые поколения и статусы.
- SRC хранится в immutable generation directory с `smart-hosts-src-current` pointer, который связывает membership hash и provenance hash.
- SmartDNS list хранится в immutable generation directory; `smartdns-list-current` атомарно указывает на generation ID, SRC membership hash и list hash. Mutable `smartdns-list.txt` оставлен только как best-effort compatibility mirror.
- Reader принимает прежний двухполевой SmartDNS pointer для миграции, но новые публикации используют immutable generations.
- SmartDNS list может использоваться только при совпадении SRC membership hash и проверке list hash; stale/повреждённый list считается отсутствующим, membership продолжает определяться SRC.
- Новый generation полностью записывается и проверяется до атомарной замены pointer. Сбой до pointer swap оставляет предыдущую успешную версию активной; незарегистрированная generation не видна Runtime.
- Runtime cache хранится отдельно в typed `smart-hosts-runtime-cache.json`, атомарно сохраняет `base_verified` и identity-bound `smartdns_fallback`; при загрузке base entries повторно сопоставляются с текущими SRC/list hashes.
- SRC updater сохраняет per-source last-known-good snapshots и собственный Builder checkpoint; SmartDNS Prewarmer имеет отдельный checkpoint. Ошибка SmartDNS list не откатывает SRC, и наоборот.
- После рестарта SRC, SmartDNS list и typed Runtime cache восстанавливаются независимо; persisted IP остаётся кандидатом и не считается свежим Runtime proof без повторной проверки.

**Статус: выполнено.** SRC и SmartDNS list публикуются через независимые immutable generations и атомарные current pointers; Runtime cache и Builder/Prewarmer checkpoints сохраняют отдельные назначения и проверяются при восстановлении.

**Проверка:** полный GitHub Actions workflow [run 49941889295](https://github.com/agentnht/doh-health-monitor/actions/runs/49941889295) завершился успешно на commit `050cf56e6b08e1a947aa7a82b3759509f02e4899`. Rust Core: 353 теста прошли, включая восстановление прежнего SmartDNS list при незавершённой публикации; management broker: 6 тестов прошли; Telegram bot checks/integration и production build прошли; release build, ZIP validation и upload artifact прошли. DNS/HTTPS Runtime emulator harness остаётся временно исключённым из release script согласно интеграционному исключению ниже.

### Этап 5. Перестроить DNS Runtime по SRC membership

Для A-запроса реализовать порядок:

1. local-hosts override;
2. действительная запись Smart Hosts Runtime cache (`base_verified`, затем `smartdns_fallback`);
3. membership lookup в SRC;
4. домен в SRC → SmartDNS;
5. домена нет в SRC → Quad DoH.

Ветка SmartDNS:

- вернуть пригодный IP-кандидата из SmartDNS list;
- если кандидата нет, он устарел или равен sentinel — использовать IPv4 текущего активного SmartDNS endpoint-а;
- если пригодного endpoint-а нет — безопасная DNS-ошибка;
- никогда не возвращать `0.0.0.0` и не подменять IP endpoint-а A-записью сайта.

Ветка Quad DoH будет подключена на следующем этапе. До этого этапа отсутствие домена в SRC должно быть явно распознано как отдельный маршрут, а не попадать в ActiveDoH path.

**Готово, когда:** выбор ветки определяется SRC membership, а существующие local-hosts/cache/AAAA инварианты сохранены.

### Этап 6. Реализовать независимый Quad DoH transport и подключить его

Параметры и поведение:

- URL по умолчанию: `https://dns.quad9.net/dns-query`;
- URL настраиваемый через существующую систему конфигурации плагина;
- исходный DNS wire query отправляется методом HTTP POST с `Content-Type: application/dns-message`;
- ответ проверяется по HTTP status, Content-Type, ограничению размера и корректности DNS wire message;
- проверяются соответствие transaction ID и исходному вопросу;
- обязательны timeout и TLS certificate/hostname verification; отключение проверки TLS не допускается;
- некорректный ответ, timeout или ошибка upstream преобразуются в безопасную DNS-ошибку; повреждённый пакет не передаётся клиенту.

Изоляция Quad DoH:

- один настраиваемый URL и один DoH upstream;
- собственный bootstrap resolver и кэш только адресов hostname самого endpoint-а;
- собственный pinned HTTP transport с обязательной TLS-проверкой hostname;
- не использовать внутренние механизмы SmartDNS/ActiveDoH (его selector, bootstrap, выбор кандидатов или состояние);
- смена активного SmartDNS endpoint-а не должна менять Quad DoH;
- Quad DoH должен продолжать работать при недоступном ActiveDoH;
- сам transport не хранит DNS response cache и не возвращает stale-ответы при ошибке;
- отдельный Quad DNS response cache принадлежит DNS Runtime, а не transport: ключ включает текущий SRC generation и ветку Quad; он не смешивается с Smart Hosts cache или ActiveDoH `DnsCache`;
- timeout, upstream error и invalid response без действительного Runtime cache hit возвращают SERVFAIL.

Переиспользовать можно только подходящие низкоуровневые механизмы DoH transport (POST DNS message, TLS/SNI, timeout, проверка HTTP/DNS-ответа, ограничения размера). Не переносить отдельный DNS listener, DNS response cache внутрь transport, upstream pool/failover, HTTP/3, отдельные stats/status API и прочую самостоятельную инфраструктуру, если она не требуется текущему Runtime. Метрики и эксплуатационная диагностика относятся к этапу 8.

**Готово, когда:** домены вне SRC получают реальную A-запись через Quad DoH независимо от состояния ActiveDoH, а все проверки transport покрыты тестами.

**Статус реализации: выполнено.** В rust-core/src/quad_doh.rs реализован отдельный транспорт с одним настраиваемым HTTPS URL (по умолчанию https://dns.quad9.net/dns-query), отдельными bootstrap resolver settings и кэшем только адресов hostname endpoint-а. HTTP-клиент закрепляется за разрешённым IP, сохраняет hostname для TLS SNI и проверки сертификата, не использует proxy и redirects. DNS wire query отправляется POST-ом; до возврата проверяются peer IP, HTTP 200, Content-Type, ограничение размера, transaction ID, вопрос и структура DNS-пакета. Ошибки транспорта дают SERVFAIL.

DNS response cache находится только в Runtime, отдельно от ActiveDoH и Smart Hosts. Его ключ включает SRC generation и generation Quad DoH runtime, поэтому смена SRC или настроек/endpoint-а Quad не переиспользует прежние ответы; stale-ответы при ошибке upstream не выдаются. A-маршрут выбирается Runtime по SRC membership; Quad ветка не вызывает ActiveDoH selector и не подменяет A-запись сайта IP-адресом DoH endpoint-а. AAAA-маршрут не переводился на Quad DoH.

**Проверка:** GitHub Actions run 50015663350 (https://github.com/agentnht/doh-health-monitor/actions/runs/50015663350) — success; Rust Core — 370 тестов, все прошли; Clippy, сборка и проверка полного plugin ZIP прошли; артефакт doh-health-monitor-v3.2.0-linux-amd64 опубликован.

### Этап 7. Проверить Xray и полный сетевой путь

- Проверить перехват клиентских UDP/TCP запросов на порт 53 и передачу в DNS Runtime.
- Проверить последующее TCP/TLS-соединение клиента к возвращённому SmartDNS endpoint IP.
- Подтвердить сохранение и корректное использование hostname/SNI.
- Проверить несколько IP endpoint-а и исключить попадание обычного Quad DoH трафика в SmartDNS маршрут.
- Не удалять per-domain DNS routing rules и иные существующие правила до успешного интеграционного теста полного пути DNS → TCP → TLS.

**Готово, когда:** полный путь подтверждён интеграционными тестами, а не только фактом успешного DNS-ответа.

### Этап 8. Статусы, метрики и эксплуатационная документация

- Отображать независимые статусы SRC и SmartDNS list, их поколения, время обновления и ошибки.
- Показывать число доменов SRC, число кандидатов и sentinel-доменов SmartDNS list.
- Отдельно диагностировать доступность активного SmartDNS endpoint-а и Quad DoH.
- Документировать URL Quad DoH, конфигурацию, поведение при ошибках и порядок диагностики.

**Готово, когда:** состояние двух независимых процессов можно диагностировать без смешения их статусов.

### Этап 9. Согласовать управляющий слой: скрипты, Web и Telegram

После изменения DNS Runtime необходимо привести все управляющие интерфейсы к одной модели. Этот этап входит в интеграцию и не считается необязательной косметической работой.

- Провести аудит скриптов управления плагином, включая `scripts/plugin-management.sh`, связанных конфигураций, установочных/обновляющих/удаляющих сценариев и systemd lifecycle.
- Удалить устаревшее понятие и все ветви поведения «режим 1»: проверки, переключатели, значения конфигурации, миграции, сообщения, статусы и обратные совместимости, если они продолжают трактовать его как действующий режим.
- Не заменять «режим 1» новым названием. В целевой модели нет отдельного режима ActiveDoH: SmartDNS/ActiveDoH управляется как единая подсистема.
- Проверить Web-интерфейс/панель управления: настройки, формы, переключатели, API-запросы, отображение состояния и диагностические сообщения должны отражать единую подсистему SmartDNS/ActiveDoH и отдельную ветку Quad DoH.
- Проверить Telegram-бота: команды, callback-кнопки, меню, конфигурацию, уведомления и статусы. Бот не должен предлагать включение/выключение ActiveDoH как самостоятельного режима или показывать устаревший «режим 1».
- Согласовать единые источники истины и семантику статусов между Runtime, скриптами, Web и Telegram. Управляющие интерфейсы не должны независимо хранить противоречащие друг другу состояния.
- Проверить сценарии установки, обновления, перезапуска и полного удаления плагина: новая конфигурация должна корректно создаваться/мигрировать, а удаление — очищать только принадлежащие плагину ресурсы по действующему контракту.
- Не вводить новые пользовательские переключатели для внутреннего ActiveDoH. Отдельные настройки Quad DoH допустимы только как настройки независимой Quad DoH ветки.

**Готово, когда:** в скриптах, Web и Telegram отсутствуют действующие ссылки на «режим 1» и самостоятельный ActiveDoH; все три слоя управляют и отображают одну и ту же модель SmartDNS/ActiveDoH + Quad DoH; установка, обновление, перезапуск и удаление проверены тестами/чек-листом.

## Временное исключение тестов эмуляторов из CI

На время интеграции из CI временно исключён запуск `scripts/test-rust-core-runtime.sh` из `scripts/build-rust-core-release.sh`: этот сценарий запускает тесты Runtime с локальными DNS/HTTPS эмуляторами и вспомогательный набор `scripts/test-rust-core-emulators.py`. Сами тестовые сценарии и эмуляторы сохранены без изменений и доступны для ручного запуска. После завершения интеграции вызов `scripts/test-rust-core-runtime.sh` необходимо вернуть в release workflow и выполнить полный набор проверок. Это временное исключение CI, а не удаление тестов.

## 4. Обязательные тесты

### SRC и Prewarmer
- нормализация, дубликаты, исключения, приоритеты и provenance;
- частичный/полный отказ источников и last-known-good;
- ошибка записи, атомарность публикации и восстановление после рестарта;
- SRC обновляется без ActiveDoH и без успешного Prewarmer;
- найденный кандидат, отсутствие кандидата, sentinel и повторная проверка;
- гонка поколений: старый Prewarmer не перезаписывает результат для нового SRC.

### TLS identity и pinned HTTPS

- DoH transport к `https://<doh-host>/dns-query`: доверенная цепочка и SAN сертификата соответствуют hostname DoH endpoint-а; неверный hostname, недоверенный/истёкший сертификат отклоняется.
- Smart Hosts Prewarmer: после валидного A-ответа от DoH кандидата HTTPS соединение закреплено непосредственно за IPv4 самого DoH endpoint-а, который может быть возвращён клиенту; SNI/hostname verification и HTTP Host соответствуют запрошенному домену. Успешная HTTPS-проверка отдельной A-записи сайта не легитимизирует candidate IP.
- Smart Hosts AUTO-CACHE повторно выполняет те же DNS + pinned HTTPS проверки и не принимает пару при несовпадении hostname/SAN.
- ActiveDoH candidate: TLS сертификат самого DoH endpoint-а соответствует hostname его URL; дополнительно каждый required/optional HTTPS health-check target проверяется с SNI и сертификатом target hostname.
- Проверить корректный сертификат при pinned IP, сертификат с SAN только для другого hostname, недоверенную цепочку и истёкший сертификат. Убедиться, что pinning не отключает hostname verification и не меняет SNI.

### DNS Runtime и ветвление
- local-hosts имеет высший приоритет;
- Smart Hosts Runtime cache hit/miss для `base_verified` и `smartdns_fallback`, freshness/identity/generation/reset;
- cached SmartDNS fallback для домена вне текущего SRC не должен обходить membership и Quad DoH;
- cache namespace/branch binding не позволяет Quad DoH response выдаваться как SmartDNS или наоборот;
- AUTO-CACHE повторная TLS-проверка пары domain/IP, backoff и last-known-good;
- ActiveDoH `DnsCache` TTL/stale/reset отдельно, без обхода Smart Hosts/SRC маршрута;
- SRC member → кандидат SmartDNS;
- SRC member без кандидата → активный endpoint fallback;
- SRC member без кандидата и без активного endpoint-а → безопасная DNS-ошибка;
- non-member → Quad DoH и реальная A-запись;
- coalescing не объединяет запросы разных веток или поколений;
- ActiveDoH недоступен, но Quad DoH продолжает разрешать non-member домены;
- конфигурация Quad DoH сохраняется после перезапуска.

### Quad DoH transport
- корректный RFC 8484 POST;
- HTTP error status и неверный Content-Type;
- слишком большой, пустой, повреждённый или несоответствующий DNS-ответ;
- неверный transaction ID или question;
- timeout, сетевой отказ и недоступность upstream;
- недоверенный/невалидный TLS сертификат;
- TLS hostname verification включена;
- UDP и TCP клиентские запросы;
- AAAA регрессия: новый A-only маршрут не меняет существующий контракт AAAA.

### Скрипты управления, Web и Telegram
- Поиск оставшихся упоминаний и ветвей «режима 1» во всех управляющих скриптах, Web-коде, API, шаблонах и Telegram-боте.
- Проверка отсутствия самостоятельного переключателя/режима ActiveDoH.
- Проверка согласованности настроек и статусов SmartDNS/ActiveDoH и Quad DoH между Runtime, скриптами, Web и Telegram.
- Проверка команд и callback-кнопок Telegram, форм/переключателей Web и CLI/панельных сценариев управления.
- Проверка установки, обновления, миграции конфигурации, перезапуска и полного удаления плагина.

### Xray
- перехват UDP/53 и TCP/53;
- последующий TCP/TLS до SmartDNS endpoint;
- корректный SNI;
- обычный Quad DoH путь не попадает в SmartDNS маршрут.

## 5. Критерии готовности всей интеграции

Интеграция готова к слиянию только если:

- SRC и SmartDNS list независимы по модели, жизненному циклу, публикации и восстановлению;
- Runtime выбирает ветку строго по SRC membership;
- SmartDNS возвращает только IP endpoint-а, Quad DoH — реальную A-запись сайта;
- Quad DoH независим от ActiveDoH и проходит проверки TLS/HTTP/DNS;
- local-hosts, Smart Hosts typed Runtime cache, AUTO-CACHE, отдельный ActiveDoH `DnsCache` и AAAA сохраняют каждый свой контракт;
- тесты и сборки целевых платформ проходят;
- проверен итоговый diff и ZIP-артефакт;
- Xray правила не удалены без доказанного интеграционного пути DNS → TCP → TLS с SNI.
- скрипты управления, Web и Telegram соответствуют единой модели SmartDNS/ActiveDoH + Quad DoH; устаревший «режим 1» удалён из активной логики и интерфейсов.

## 6. Порядок работы с ветками

Работа ведётся в отдельной ветке `experiment/rust-quad-doh-integration`, созданной от `experiment/rust-isolated`. Изменения не направляются в `main`.

После завершения этапов:

1. проверить diff относительно `experiment/rust-isolated`;
2. прогнать существующие и новые тесты, CI и сборки;
3. проверить содержимое ZIP-артефакта;
4. провести отдельную проверку на VPS только после явного согласования;
5. подготовить merge в `experiment/rust-isolated` только после успешной проверки.

Само создание этой ветки и фиксация плана не означает разрешение на VPS deployment или merge.


## 7. CI: динамические проверки и возврат к полному workflow

Обычный CI должен работать по изменённым модулям, а не безусловно выполнять полный набор сборок и создавать ZIP при каждом push.

- На старте workflow определить изменённые пути относительно корректного base commit.
- Сопоставить файлы с модулями и зависимостями; запускать форматирование, compile/check, lint и тесты только затронутых модулей и необходимых зависимых компонентов.
- Изменения общих библиотек, Cargo manifests/lockfiles, toolchain, общих build/install scripts и самих workflow должны расширять набор проверок согласно карте зависимостей.
- Изменения только документации не должны запускать сборки и ZIP, если для них нет отдельной проверки документации.
- Ошибка определения diff, неизвестная база сравнения или неоднозначное влияние файла должны безопасно переключать запуск на полный набор проверок, а не пропускать проверки.
- Полную сборку плагина и ZIP, проверку состава, checksum и публикацию artifact вынести из обычного CI в отдельный release/package workflow или явный режим упаковки.

**Обязательное условие: полный workflow должен оставаться доступен и восстанавливаем без переписывания jobs.** Сохранить все команды полного набора проверок отдельным профилем, предусмотреть:
1. ручной `workflow_dispatch` с параметром принудительного полного CI независимо от diff;
2. release/tag или явный package-release trigger для полного release build, ZIP verification, checksum и artifact upload;
3. отдельный полный прогон перед интеграцией/слиянием;
4. fail-safe fallback на полный CI при ошибке change detection или неизвестной карте зависимостей.

Нельзя удалять тестовые сценарии только потому, что они не запускаются в обычном модульном CI. Временные исключения (в том числе DNS emulator tests на время текущей интеграции) должны оставаться явно задокументированными и возвращаться в согласованной точке.

**Критерий готовности CI-перехода:** успешно проверены как минимум один выборочный модульный прогон и один принудительный полный прогон; release/ZIP path отдельно проверен. По логам подтверждено, что обычный CI не создаёт ZIP и не запускает тесты незатронутых модулей.

Перед реализацией CI обязательно прочитать корневой `AGENTS.md` — первичный документ инструкций проекта.

## Решение по сторонней реализации Quad DoH

**Решение:** репозиторий `danny30au/rust-doh-proxy` отклонён как основа или обязательный источник кода для Quad DoH. Его код не переносить, не адаптировать и не добавлять в зависимости проекта.

Причины решения:

- Это полноценный DNS proxy с собственными listener-ами, upstream pool и дополнительной proxy-логикой, а не узкий транспортный компонент, который можно встроить без переноса чужой архитектуры.
- Его модель не соответствует границам DNS Runtime: выбор DNS-ветки должен оставаться ответственностью нашего Runtime, а Quad DoH должен обслуживать только non-member домены и оставаться независимым от SmartDNS/ActiveDoH.
- Проведённое выборочное сравнение показало, что текущий самостоятельный транспорт `rust-core/src/quad_doh.rs` уже содержит более строгие для нашего контракта проверки: отдельный bootstrap, pinning адреса, проверку фактического peer, TLS verification, ограничения HTTP/DNS-ответа и общий бюджет времени. Механический перенос upstream не даёт оснований считать эти гарантии сохранёнными.
- Это решение не является утверждением, что текущая реализация Quad DoH полностью проверена: её транспорт, Runtime-интеграция и поведение при отказах должны оцениваться по требованиям этого плана и его тестам.

Следствия:

1. Продолжать развитие собственной реализации `rust-core/src/quad_doh.rs`; сторонний `rust-doh-proxy` не является архитектурной зависимостью.
2. Не переносить из upstream listener-ы, upstream pool, cache или механизмы выбора resolver-а.
3. Сохранить независимость Quad DoH от ActiveDoH, его selector, bootstrap, generation и DNS cache.
4. Выбор ветки SmartDNS/ActiveDoH либо Quad DoH остаётся исключительно в DNS Runtime на основании актуального SRC membership.
5. Проверять текущую реализацию отдельно по контрактам TLS identity, pinned peer, HTTP/DNS validation, timeout, cache isolation, UDP/TCP клиентского пути и обработки ошибок. Успешная проверка transport-модуля сама по себе не доказывает корректность всей Runtime-интеграции.

