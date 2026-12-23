# План интеграции Quad DoH

**Статус:** план работ; не описание уже реализованного поведения.  
**Основание:** `docs/future_plan.md`. Этот документ детализирует реализацию Quad DoH и сохраняет архитектурную очередность, заданную Future Plan.

## 1. Цель и границы

Для клиентских DNS-запросов типа **A (IPv4)** DNS Runtime должен выбирать ветку по членству домена в независимом SRC (Smart Routing Catalog). SRC updater — самостоятельный процесс, не принадлежащий SmartDNS/ActiveDoH или Smart Hosts. Smart Hosts является отключаемым потребителем SRC и формирует производный SmartDNS list; выключение Smart Hosts не останавливает SRC updater, а Runtime продолжает читать SRC membership:

- домен есть в SRC → ветка SmartDNS; клиент получает IPv4 проверенного DoH endpoint-кандидата либо IPv4 текущего активного SmartDNS endpoint-а как fallback;
- домена нет в SRC → отдельная ветка Quad DoH; клиент получает обычную A-запись запрошенного hostname.

Это разные семантики ответа. IP сайта, полученный через Quad DoH, нельзя использовать как IP SmartDNS endpoint-а; IP DoH endpoint-а нельзя выдавать за A-запись сайта.

SmartDNS и ActiveDoH — одна функциональная подсистема, а не разные режимы: ActiveDoH внутри SmartDNS обнаруживает, проверяет, выбирает и поддерживает активный upstream, необходимый для работы SmartDNS. У них общий жизненный цикл и согласованное состояние; ActiveDoH не должен иметь отдельного пользовательского переключателя или выступать самостоятельной DNS-веткой. В клиентской A-маршрутизации существуют две ветки: единая SmartDNS/ActiveDoH для доменов из SRC и Quad DoH для доменов вне SRC.

A-маршрутизация остаётся SRC-aware; клиентские IN-запросы AAAA/SVCB/HTTPS отвечаются локальным NODATA согласно утверждённой политике.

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


### Remediation-этап A. Устойчивый старт и обновление SRC (аудит 4.1)

- Добавить проверенное seed-поколение SRC в поставляемый пакет. Seed должен иметь явную версию/происхождение и проходить ту же нормализацию, валидацию и проверку целостности, что и загружаемые данные.
- Изменить загрузчик источников: сбой GitHub commits API, rate limit или отсутствие ответа не должны блокировать попытку получить raw-содержимое. Резервный путь обязан проверять полноту, формат и ожидаемый hash; не принимать частичное/пустое содержимое.
- Поддержать ETag и If-None-Match для raw-источников, корректно различать неизменившийся источник и ошибку обновления.
- Предусмотреть необязательный GitHub token для API-запросов; секрет не логировать и не включать в состояние/диагностику.
- Зафиксировать поведение при отсутствии seed и любого LKG. Без явного решения нельзя молча переводить все A-запросы в SERVFAIL или выдавать непроверенные данные. Выбранная политика должна быть отражена в конфигурации, статусе и предупреждении.
- Сохранить per-source LKG и атомарную публикацию immutable SRC generation.

**Обязательные проверки:** чистый data directory и первый запуск без сети; API 403/rate limit/5xx при доступном raw; raw недоступен; ETag 304; повреждённый/неполный raw; seed fallback; перезапуск с LKG; отсутствие любого пригодного SRC; параллельное обновление источников и атомарность поколения.

**Готово, когда:** новый экземпляр начинает маршрутизацию с проверенного seed либо с явно выбранной и диагностируемой безопасной политики; API commits endpoint больше не является единственной точкой отказа.

### Remediation-этап B. Изоляция Quad DoH и защита DNS Runtime (аудит 4.2)

- Ввести bulkhead для Quad: отдельный лимит одновременных запросов и отдельное ограничение очереди/ожидания. Перегрузка Quad должна приводить к быстрому контролируемому отказу, а не занимать все общие DNS workers.
- Добавить circuit breaker с ограниченным временем охлаждения и контролируемым восстановлением. Состояния breaker должны быть наблюдаемы; массовая ошибка Quad не должна сбрасывать или повреждать SmartDNS/SRC.
- Рассмотреть краткий negative/failure cache только для ошибок Quad с ограниченным TTL и корректной привязкой к конфигурации/generation. Не кэшировать поздние ответы и не превращать временный отказ в длительную недоступность.
- Гарантировать, что local-hosts обслуживается до захвата ресурсов Quad и не ждёт свободного Quad worker. SmartDNS member path также не должен блокироваться очередью Quad.
- Не смешивать Quad cache, SmartDNS cache и ActiveDoH cache; не менять SRC membership из-за отказа Quad.

**Обязательные проверки:** blackhole/медленный Quad под нагрузкой; saturation лимита; breaker open/half-open/close; восстановление после отказа; local-hosts и SRC-member latency во время шторма non-member; отсутствие утечки permit/worker после timeout/cancel; изоляция кэшей и поколений.

**Готово, когда:** нагрузка/зависание Quad не может исчерпать общий ресурс DNS Runtime и не задерживает local-hosts/SmartDNS сверх их собственного бюджета.

### Remediation-этап C. Распределение общего timeout budget между Quad адресами (аудит 4.3)

- Сохранить согласованную семантику единого абсолютного deadline: dns_query_timeout — общий предельный срок обработки DNS-запроса; quad_doh_timeout_seconds — дополнительный верхний предел только транспортной операции Quad DoH.
- Эффективный deadline Quad transport равен минимуму оставшегося DNS budget и настроенного Quad transport cap. Bootstrap, ожидание coalescing/singleflight, connect/TLS/HTTP и повторные адреса расходуют один и тот же бюджет.
- При нескольких bootstrap-адресах распределять остаток бюджета так, чтобы blackhole первого адреса не съедал весь срок и не лишал второй адрес попытки. Политика долей/параллелизма должна быть детерминированной и ограниченной оставшимся абсолютным deadline.
- Допускается кратковременно учитывать неудачный адрес для изменения порядка последующих запросов, но состояние должно иметь TTL, быть изолировано от SRC/ActiveDoH и не отменять проверку адреса навсегда.
- Не выдавать поздний ответ и не кэшировать его. Ни одна retry-попытка не получает новый полный timeout.

**Обязательные проверки:** первый адрес blackhole, второй отвечает; оба адреса blackhole; быстрый отказ первого; медленный TLS/HTTP; deadline исчерпан на bootstrap или coalescing; поздний ответ после deadline; один адрес в списке; несколько адресов и разные порядки; проверка, что сумма попыток не выходит за абсолютный deadline.

**Готово, когда:** второй доступный адрес реально получает шанс ответить в пределах исходного общего бюджета, а все стадии и повторы строго подчинены одному абсолютному deadline.

### Корректирующий этап 6A. Зафиксировать неделимую основную DNS-подсистему

**Статус: выполнено.** Реализация и полный CI подтверждены run #50399559279 на commit `975b61cda79135db403bd3fa8e3060cb4e7e4ecf`.

Этот этап уточняет уже реализованную архитектуру и не меняет порядок исходных этапов 0–6 или remediation A–C.

- ActiveDoH и SmartDNS — два названия функций одной обязательной подсистемы с единым lifecycle. Ни один из них не является отдельным пользовательским режимом.
- Удалить `smartdns_enabled` из актуальной модели конфигурации, runtime routing, HTTP/Web API, CLI, Management Broker, Telegram и установочных/управляющих скриптов.
- При чтении старых конфигураций игнорировать legacy `smartdns_enabled` независимо от его старого значения; при следующей записи конфигурации не сериализовать это поле. Миграция должна сохранять остальные параметры и резервную копию.
- Сохранить `smart_hosts_enabled` как единственный переключатель дополнительного Smart Hosts/Prewarmer. Его выключение не отключает основную SmartDNS/ActiveDoH подсистему, SRC membership lookup, SRC updater или Quad DoH.
- Сохранить существующий Quad DoH transport и его независимые параметры/защиты. Не создавать второй транспорт, selector или новый переключатель без подтверждённого требования.
- Сохранить SRC updater как самостоятельный lifecycle. Smart Hosts остаётся отключаемым потребителем опубликованного SRC и производителем SmartDNS list.
- Для SRC members при Smart Hosts off использовать штатную основную SmartDNS/ActiveDoH ветку; для non-members — уже реализованную Quad DoH ветку. Не менять согласованную A-only область и существующий AAAA контракт.
- Обновить статусы и машинный контракт так, чтобы он отражал только реальные управляемые состояния (как минимум `smart_hosts_enabled` и существующий Quad transport health/config, если уже экспортируется), без фиктивного `smartdns_enabled`.

**Регрессионные проверки:** legacy config с `smartdns_enabled: false` не отключает DNS и успешно загружается; новая сериализация не содержит `smartdns_enabled`; Smart Hosts on/off меняет только Smart Hosts/Prewarmer; SRC updater продолжает работать; SRC member маршрутизируется в SmartDNS/ActiveDoH при обоих состояниях Smart Hosts; non-member продолжает маршрутизироваться в существующий Quad DoH; HTTP/CLI/Broker/Telegram не предлагают отдельное управление SmartDNS.

**Готово, когда:** код, конфигурационная миграция, интерфейсы, тесты и оба рабочих документа согласованы; полный CI и runtime DNS → SmartDNS/Quad DoH E2E успешны на одном и том же HEAD.

### Remediation-этап D. Отказоустойчивость Management Broker (аудит 4.4 и L1)

**Статус: выполнено.** D0 удалил независимый `smartdns_enabled`, сохранил `smart_hosts_enabled` и добавил миграционную совместимость. D1 подтвердил структурированный JSON status contract, Broker concurrency/deadline/process group и L1. Полный CI #50399559279 прошёл на commit `975b61cda79135db403bd3fa8e3060cb4e7e4ecf`; L3 cleanup path также проверен package test.

- Перейти от последовательного обслуживания соединений к ограниченной конкурентной обработке. Установить верхнюю границу активных соединений и политику отказа при переполнении.
- Ввести единый deadline всего запроса, а не только таймаут каждого отдельного read; медленная передача по одному байту не должна продлевать запрос бесконечно.
- Ограничить размер входа и выхода. Ограничение должно действовать при чтении/сборке, а не после неограниченного накопления.
- Для дочерних процессов задать deadline выполнения, завершать по таймауту весь принадлежащий запуску process group и собирать статус завершения. Обработать отмену клиента и shutdown broker.
- Сохранить SO_PEERCRED, allowed UID, allowlist, строгий JSON, env_clear, сброс привилегий и текущие границы файловых прав.
- Убрать зависимость машинного статуса от русскоязычных строк CLI: добавить стабильный структурированный контракт (предпочтительно JSON) с версионированием/тестами совместимости.
- Сузить ReadWritePaths до реально необходимых путей, если проверка покажет, что широкое /etc не требуется.

**Обязательные проверки:** idle client; trickle client; превышение лимита размера; конкурентные клиенты; исчерпание connection cap; зависший дочерний процесс и process group; timeout/cancel; broker продолжает отвечать после каждого отказа; локаль/изменение человекочитаемого CLI текста не меняет JSON-статус.

**Готово, когда:** один клиент или дочерний процесс не может заблокировать broker, а машинный протокол статуса не зависит от локализованного текста.

### Remediation-этап E. Идемпотентность Telegram и воспроизводимость сборки (аудит 4.6–4.7)

- Защитить обработку Telegram updates от повторного исполнения после рестарта: проверять возраст message.date, устойчиво сохранять подтверждённый offset/идентификатор обработанного update и обеспечить атомарность между выполнением команды и фиксацией результата настолько, насколько позволяет API. Реализация использует постоянный StateDirectory и атомарную запись offset.
- Явно определить поведение при повторной доставке одного update и при падении между выполнением команды и сохранением offset. Выбран at-most-once контракт: offset fsync/rename фиксируется до side effect, поэтому повторное выполнение исключено, но падение в узком промежутке после commit offset и до Broker call может потерять команду. Это предпочтительнее повторного plugin_restart/другой разрушительной операции.
- Добавить подтверждение для разрушительных/системно значимых команд (plugin_stop, plugin_restart, отключение Smart Hosts); подтверждение должно быть привязано к пользователю, чату, команде и короткому сроку действия. Реализация — отдельные подтверждающие команды, TTL 60 секунд, одноразовое состояние в памяти; restart бота отменяет pending confirmation. Сохранить allowlist и private-chat ограничения.
- Добавить telegram-bot/Cargo.lock, собирать и проверять бота с --locked в CI и release/package scripts. Lockfile генерируется Cargo и обновляется намеренно.
- Убедиться, что прокси-переменные окружения не меняют сетевой путь бота неожиданно; зафиксировать требуемую политику proxy/no-proxy в коде и systemd-конфигурации. Реализация использует reqwest .no_proxy() и очищает proxy env в systemd.

**Обязательные проверки:** restart с pending update; старый update; повторный update; crash-window вокруг выполнения команды; повторное подтверждение/просроченное подтверждение/чужой пользователь; две параллельные команды; сборка с --locked на чистом checkout; отсутствие lockfile должно завершать CI ошибкой.

**Готово, когда:** перезапуск не воспроизводит устаревшие команды, критичные действия подтверждаются, а production build воспроизводим по lockfile.

**Этап E закрыт:** полный CI [#50405617891](https://github.com/agentnht/doh-health-monitor/actions/runs/50405617891) успешно прошёл на commit `2a0745dcf9c6c817efdfc90293c4947e9051c484`, включая unit/black-box Telegram tests, missing-lockfile guard, package validation и runtime DNS → SmartDNS/Quad DoH E2E. Артефакт `doh-health-monitor-v3.2.0.zip`, SHA-256 `aeb000dd38b12dce19fedc6510402a133ffc8348e403665e45064c88674293a7`. Следующий этап по утверждённой очередности — F.

### Remediation-этап F. Семантика основной DNS-подсистемы и согласованность A/AAAA (аудит 4.5)

**Этап F закрыт.**

- ActiveDoH + SmartDNS — единая постоянно активная подсистема; legacy `smartdns_enabled` не влияет на маршрутизацию и игнорируется как при true, так и при false.
- A маршрутизируется по SRC membership: member → Smart Hosts при включённом `smart_hosts_enabled`, иначе SmartDNS; non-member → независимый Quad DoH; неизвестное membership → SERVFAIL.
- AAAA (28), SVCB (64) и HTTPS (65) всегда получают локальный NODATA для IN-класса независимо от SRC membership, Smart Hosts и `ipv6_enabled`; запросы не достигают ActiveDoH, SmartDNS или Quad DoH, включая имена из local-hosts.
- TXT (16) и остальные типы IN-запросов (например MX, CAA, SRV) сохраняют обычный ActiveDoH forwarding/cache path. Не-IN классы не затрагиваются.
- Единственный пользовательский переключатель дополнительной функции — `smart_hosts_enabled`; SmartDNS-off отсутствует во всех управляющих интерфейсах.

**Проверки:** regression matrix покрывает SRC member/non-member/unknown × Smart Hosts on/off × A/AAAA/TXT/SVCB/HTTPS; legacy config test покрывает `smartdns_enabled` true/false × Smart Hosts true/false. Runtime smoke подтверждает DNS/UDP и DNS/TCP маршруты: SRC member → SmartDNS, non-member → Quad DoH, AAAA/SVCB/HTTPS → локальный NODATA, TXT → ActiveDoH; дополнительно проверены TLS verification, bootstrap fallback, IPv6 AAAA bootstrap, pinned HTTPS и SIGTERM cancellation.

**Подтверждение закрытия F и последующей политики типов:** полный GitHub Actions workflow [#50417110553](https://github.com/agentnht/doh-health-monitor/actions/runs/50417110553) успешно прошёл на commit `c1d4349c781dc028aae6fda20c4094bd70d3c6f9`: Rust Core 398/398, Telegram, Broker, Clippy, package validation, Xray DNS integration checker и полный runtime DNS → SmartDNS/Quad DoH E2E. Артефакт `doh-health-monitor-v3.2.0-linux-amd64` загружен.

**Результат:** legacy SmartDNS-off не меняет работу DNS; A маршрутизируется по SRC, AAAA/SVCB/HTTPS получают локальный NODATA, TXT и остальные типы сохраняют ActiveDoH forwarding.

**Правило прохождения remediation A–F:** каждый этап закрывается отдельным коммитом или явно выделенной логической серией коммитов, тестами на конкретные сценарии отказа и успешным полным GitHub Actions workflow. Успешный CI на предыдущем коммите не закрывает новый этап. После A–F выполнить полный набор Runtime emulator tests; он не заменяет Rust unit/integration tests. Этапы исходного плана 7–9 выполняются после A–F и сохраняют свои исходные цели.

### Исходный этап 7. Проверить Xray и полный сетевой путь

- Проверить перехват клиентских UDP/TCP запросов на порт 53 и передачу в DNS Runtime.
- Проверить последующее TCP/TLS-соединение клиента через Xray к возвращённому SmartDNS endpoint IP (включая SOCKS/TCP путь).
- Подтвердить сохранение исходного hostname в TLS SNI, проверку SAN/цепочки сертификата и HTTP Host при pinning TCP peer на IP.
- Проверить UDP и TCP DNS для AAAA/SVCB/HTTPS: локальный NODATA для SRC members и non-members, отсутствие запросов этих типов в ActiveDoH/Quad DoH и отсутствие HTTPS/SVCB/ECH hints в ответах.
- Проверить TXT для SRC members и non-members: обычный ActiveDoH forwarding/cache path, без Quad DoH.
- Проверить несколько IP endpoint-а и исключить попадание обычного Quad DoH трафика в SmartDNS маршрут.
- Сохранить внутренний AAAA bootstrap для IPv6 DoH endpoint-ов при локальном NODATA на клиентские AAAA.
- Не удалять per-domain DNS routing rules и иные существующие правила до успешного интеграционного теста полного пути DNS → TCP → TLS.

**Готово, когда:** полный путь подтверждён интеграционными тестами, а не только фактом успешного DNS-ответа.

**Статус: закрыт.** Полный GitHub Actions workflow [#50417110553](https://github.com/agentnht/doh-health-monitor/actions/runs/50417110553) завершился `success` на commit `c1d4349c781dc028aae6fda20c4094bd70d3c6f9`; все 24 шага прошли. Runtime подтвердил Xray UDP/TCP DNS, A routing, локальный NODATA AAAA/SVCB/HTTPS, TXT ActiveDoH, TCP/TLS через Xray SOCKS к DNS-selected SmartDNS IP с исходным SNI и SAN verification, IPv6 bootstrap и pinned HTTPS. Artifact ID `17279782463`, SHA-256 `e99a84c7873ff8626f3b514b71bbb02e2ccc55fb0a9d033da9745d617d2a5c15`.

### Исходный этап 8. Статусы, метрики и эксплуатационная документация

- Отображать независимые статусы SRC и SmartDNS list, их поколения, время обновления и ошибки.
- Показывать число доменов SRC, число кандидатов и sentinel-доменов SmartDNS list.
- Отдельно диагностировать доступность активного SmartDNS endpoint-а и Quad DoH.
- Документировать URL Quad DoH, конфигурацию, поведение при ошибках и порядок диагностики.

**Критерий закрытия выполнен:** SRC updater и SmartDNS Prewarmer диагностируются независимо; активный SmartDNS endpoint и Quad DoH имеют отдельные health/status поля.

**Реализация и подтверждение этапа 8 — закрыт полным CI [#3056](https://github.com/agentnht/doh-health-monitor/actions/runs/50452183901) на commit `450080a63a91d00e92ce0ed84163e53f88524580`:**
- `/status` экспортирует отдельные объекты `src_updater` и `smartdns_prewarmer`, не смешивая SRC generation и SmartDNS list generation.
- SRC status содержит SHA-256 поколения, число доменов, число настроенных источников/ошибок, время последнего обновления и per-source ошибки.
- Prewarmer status содержит fingerprint поколения списка, число доменов с кандидатами и sentinel-доменов, число IPv4-кандидатов, последнюю попытку/успех/ошибку и метрики последнего цикла.
- SmartDNS endpoint получает отдельный `endpoint_health` (healthy/degraded/unavailable); Quad DoH уже имеет независимые availability/circuit/bulkhead/request counters.
- Web UI отображает SRC updater, SmartDNS Prewarmer и Quad DoH в отдельных карточках. Эксплуатационные состояния и порядок диагностики описаны в README.

### Исходный этап 9. Согласовать управляющий слой: скрипты, Web и Telegram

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

**Реализация и подтверждение исходного этапа 9 — закрыт полным CI [#3109](https://github.com/agentnht/doh-health-monitor/actions/runs/50455629621) на commit `24f4dde988f2f0f429f243687db8b9f736d29e01`:**
- Из Status API удалено устаревшее поле `dns_mode`. DNS checker больше не читает «режим 1» или отдельный active DoH server; он диагностирует независимые `smartdns.endpoint_health`, `src_updater`, `smartdns_prewarmer`, `quad_doh` и опциональный `smart_hosts`.
- Web UI объединяет выбранный ActiveDoH upstream и SmartDNS endpoint в одну карточку SmartDNS/ActiveDoH; отдельная карточка и строка DNS mode удалены. Описание A-only маршрутизации учитывает приоритет Smart Hosts; IPv6 настройка обозначена как внутренняя upstream-проверка, а не клиентский AAAA.
- `features status --json` получает runtime-состояния через loopback bearer-authenticated `/status`. Management Broker валидирует enum/boolean поля и передаёт их Telegram; при недоступном Runtime API или старом CLI статусы помечаются недоступными, не подменяются предположениями.
- Telegram `/settings` показывает состояние SmartDNS endpoint, SRC updater, SmartDNS Prewarmer, Quad DoH и Smart Hosts. Команд включения/выключения самостоятельного SmartDNS/ActiveDoH нет.
- Повторная активация Telegram Bot после обновления ZIP обновляет staged host-level bot/broker binaries и перезапускает обе службы. README описывает этот update path; package test проверяет guard от ошибочного удаления при обновлении и удаление только принадлежащих интеграции ресурсов.
- Добавлены management contract checks, расширены status checker tests, Telegram unit/black-box tests, Broker parser tests и runtime-проверка `features status --json`.

**Результаты CI #3109:** Telegram unit/Clippy/black-box integration и production build — passed; Management Broker formatting/tests/Clippy/build — passed; package build/validation — passed; Xray DNS integration checker — passed; полный runtime Xray DNS → SmartDNS/Quad DoH E2E — passed. Artifact `doh-health-monitor-v3.2.0-linux-amd64`, ID `17296743033`, размер 4,919,479 bytes, SHA-256 `2e9e121fa0efb26f5d8e5e905fb1ec7afebd834f29c6409a0ca50cb511246541`.

## Runtime emulator tests в CI

`script/build-rust-core-release.sh` не запускает runtime smoke внутри package build, но полный GitHub Actions workflow отдельно запускает `scripts/test-rust-core-runtime.sh` на собранном release-бинарнике в шаге **Test Xray DNS to SmartDNS and Quad DoH end-to-end**. Вызов не исключён из CI: он выполняется после Xray DNS integration checker. Полный runtime smoke и локальные DNS/HTTPS эмуляторы сохранены; повторное полное прохождение подтверждено workflow [#3109](https://github.com/agentnht/doh-health-monitor/actions/runs/50455629621).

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
- AAAA/SVCB/HTTPS: IN-запросы отвечаются локальным NODATA и не раскрывают HTTPS/SVCB hints (включая ECHConfigList) клиенту.

### Скрипты управления, Web и Telegram
- Поиск оставшихся упоминаний и ветвей «режима 1» во всех управляющих скриптах, Web-коде, API, шаблонах и Telegram-боте.
- Проверка отсутствия самостоятельного переключателя/режима ActiveDoH.
- Проверка согласованности настроек и статусов SmartDNS/ActiveDoH и Quad DoH между Runtime, скриптами, Web и Telegram.
- Проверка команд и callback-кнопок Telegram, форм/переключателей Web и CLI/панельных сценариев управления.
- Проверка установки, обновления, миграции конфигурации, перезапуска и полного удаления плагина.

### Xray
- перехват UDP/53 и TCP/53;
- последующий TCP/TLS через Xray SOCKS inbound до SmartDNS endpoint IP;
- корректный исходный SNI, SAN/chain validation и HTTP Host при IP pinning;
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


## 7. Историческое предложение по CI: динамические проверки и возврат к полному workflow

**Статус: историческая рекомендация, необязательная.** Раздел сохранён как контекст первоначального проектного плана. Модульная матрица CI и отдельный release/package workflow не являются обязательными задачами, не блокируют приёмку интеграции и не требуют реализации в рамках текущих этапов. Действующие правила проверок определяются корневым `AGENTS.md`.

На момент составления плана предлагалось, чтобы обычный CI работал по изменённым модулям, а не безусловно выполнял полный набор сборок и создавал ZIP при каждом push.

- На старте workflow определить изменённые пути относительно корректного base commit.
- Сопоставить файлы с модулями и зависимостями; запускать форматирование, compile/check, lint и тесты только затронутых модулей и необходимых зависимых компонентов.
- Изменения общих библиотек, Cargo manifests/lockfiles, toolchain, общих build/install scripts и самих workflow должны расширять набор проверок согласно карте зависимостей.
- Изменения только документации не должны запускать сборки и ZIP, если для них нет отдельной проверки документации.
- Ошибка определения diff, неизвестная база сравнения или неоднозначное влияние файла должны безопасно переключать запуск на полный набор проверок, а не пропускать проверки.
- Полную сборку плагина и ZIP, проверку состава, checksum и публикацию artifact вынести из обычного CI в отдельный release/package workflow или явный режим упаковки.

**Историческое условие предложения (не обязательство текущей ветки):** полный workflow должен оставаться доступен и восстанавливаем без переписывания jobs. Предложение предусматривало сохранение всех команд полного набора проверок отдельным профилем:
1. ручной `workflow_dispatch` с параметром принудительного полного CI независимо от diff;
2. release/tag или явный package-release trigger для полного release build, ZIP verification, checksum и artifact upload;
3. отдельный полный прогон перед интеграцией/слиянием;
4. fail-safe fallback на полный CI при ошибке change detection или неизвестной карте зависимостей.

Нельзя удалять тестовые сценарии только потому, что они не запускаются в обычном модульном CI. Временные исключения (в том числе DNS emulator tests на время текущей интеграции) должны оставаться явно задокументированными и возвращаться в согласованной точке.

**Исторический критерий готовности этого предложения (не критерий приёмки текущих этапов):** успешно проверены как минимум один выборочный модульный прогон и один принудительный полный прогон; release/ZIP path отдельно проверен. По логам подтверждено, что обычный CI не создаёт ZIP и не запускает тесты незатронутых модулей.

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

## 8. Очерёдность после повторного аудита

Перед исходным этапом 7 выполняются remediation A–F в следующем порядке:

1. A — seed SRC, резервный raw fallback, ETag и политика отсутствующего SRC (аудит 4.1).
2. B — bulkhead/circuit breaker и защита local-hosts/SmartDNS от Quad overload (4.2).
3. C — распределение одного абсолютного timeout budget между Quad адресами (4.3).
4. D — ограниченная конкурентность, request deadline, timeout дочерних процессов и структурированный статус broker (4.4, L1).
5. E — защита Telegram от повторов, подтверждение опасных команд, Cargo.lock/--locked (4.6–4.7).
6. F — предупреждение при выключении SmartDNS и согласованная семантика A/AAAA (4.5).
7. Затем исходные этапы 7, 8 и 9: Xray end-to-end, статусы/метрики/документация, управляющий слой.

Прослеживаемость замечаний аудита и текущее состояние проверки ведутся отдельно в docs/rust-quad-doh-remediation.md. Первоначальный файл аудита сохраняется как неизменённая запись исходных находок; уточнения и результаты последующих проверок вносятся в remediation report.



## 9. Статус исполнения remediation

### Этап A — устойчивость SRC

**Статус:** этапы A и B закрыты по targeted tests и полному CI. Следующий этап по согласованной очередности — C: распределение общего Quad DoH timeout budget между адресами. Актуальная ветка может содержать последующие корректировки после закрытия B; их статус определяется CI на соответствующем HEAD.

**Кодовый commit:** `90bfac4ce30e091f49899d133655f63ee4e79660`  
**Полный CI:** [run #2861](https://github.com/agentnht/doh-health-monitor/actions/runs/50266054659) — completed / success.

Реализовано:

- В бинарник встроены два проверенных seed-каталога: `multi-source` из ASTRACAT host-DNS (179 доменов) и `russiafancylists` из RussiaFancyLists (591 домен).
- При отсутствии опубликованного SRC seed сохраняется как snapshot и per-source LKG, затем публикуется как immutable SRC generation до запуска DNS listeners.
- Seed привязан к реальному source ID соответствующего режима: `astracat-base-hosts` либо `russiafancylists-smart-hosts`.
- Публикация seed сбрасывает checkpoint последнего SRC-цикла, очищает старую ошибку и заставляет updater немедленно начать сетевое обновление.
- GitHub API commit lookup больше не является обязательным условием загрузки: при ошибке API используется raw URL с заранее зафиксированной default branch соответствующего репозитория.
- ETag сохраняется в per-source checkpoint; `If-None-Match` применяется только для совпадающего URL. Ответ `304` принимается только при наличии локального snapshot с валидными hash и форматом; при отсутствии пригодного LKG выполняется безусловная повторная загрузка.
- Необязательный GitHub token читается из `github-token.txt` в data directory только при правах `0600`; он передаётся только GitHub API, не raw endpoint.
- Выбранная политика отсутствующего SRC: встроенный seed + per-source LKG, без fail-open переключения на Quad. Seed не заменяет последующие обновления.

Регрессионные проверки:

- API 403 → raw branch fallback;
- ETag и `304 Not Modified` при валидном LKG;
- immutable commit path и optional token;
- парсинг обоих seed-каталогов;
- публикация seed, сохранение его как LKG и принудительный немедленный refresh;
- round-trip checkpoint с ETag при обратной совместимости с checkpoint без этого поля.

Дополнительно полный CI выявил гонку в тесте unauthorized Management Broker peer: клиент мог записать запрос уже после того, как сервер закрыл сокет, получая случайный `BrokenPipe`. Тест исправлен детерминированно: запрос ставится в socket buffer до старта обработчика; проверки авторизации и ожидаемого отказа сохранены.

**Подтверждённый результат run #2861:**

- Rust Core: 387 passed, 0 failed;
- Management Broker: 6 passed, 0 failed;
- Telegram test suites: 12 passed и 13 passed;
- runtime black-box audit emulator: passed (1610 malformed DNS datagrams, concurrency/saturation, cache churn, soak и recovery);
- runtime smoke: passed;
- Xray DNS integration checker: passed;
- Xray DNS → SmartDNS/Quad DoH end-to-end: passed;
- полный plugin ZIP build и verification: passed;
- artifact опубликован: [doh-health-monitor-v3.2.0-linux-amd64](https://github.com/agentnht/doh-health-monitor/actions/runs/50266054659/artifacts/17213870134);
- SHA-256 artifact: `7a6274f5c1eabfa8b8f5da5105570850e46728d2897cc67c07b463ef030679dc`.

**Этап A закрыт по полному процессу AGENTS.md.** Ручной полный workflow [run #2861, attempt 2](https://github.com/agentnht/doh-health-monitor/actions/runs/50267283101) завершился успешно на HEAD `1cffaa02130fa1553014d9cb95274a63c92c6bbc`. После финальной фиксации статуса A и подготовки этапа B полный workflow на актуальном HEAD `586779ef874a9dad8361d614a8d0fb8065d0241e` также завершился успешно: [run #2864](https://github.com/agentnht/doh-health-monitor/actions/runs/50269823492), conclusion `success`, все 25 шагов прошли. Включая ZIP build/verification, runtime black-box emulator/smoke, Xray checker, DNS → SmartDNS/Quad DoH E2E и upload artifact ID `17214133642`; SHA-256 `8669e416adabf4e7881f4fe5a9f4702004397a959deff6a89e8a5a2adf61de58`. Следующий кодовый этап — **B: изоляция Quad DoH (bulkhead/circuit breaker)**.


### Этап B — изоляция Quad DoH и защита DNS Runtime

**Статус:** этап B реализован и закрыт по полному CI. [full CI #2871, attempt 2](https://github.com/agentnht/doh-health-monitor/actions/runs/50276155534) завершился успешно на HEAD `5d282285ce450faf05d12384edac9482295006c4`; все 25 шагов единственного job прошли, включая 392 Rust-теста, сборку/проверку plugin ZIP, Xray DNS checker и полный runtime DNS → SmartDNS/Quad DoH E2E. ZIP artifact ID `17218507314`, SHA-256 `c81ecce25f88be373674a118e4a2569123d3191b0ab20e6cd07bbda153244ccc`.

Решения реализации:

- Quad DoH получает отдельный non-blocking bulkhead на 8 запросов. Очереди ожидания нет: при насыщении запрос немедленно получает SERVFAIL, не занимая worker дополнительным ожиданием.
- Bulkhead привязан к конкретному экземпляру Quad runtime. При reload/смене generation admission state создаётся заново; состояние Quad не смешивается с SRC или ActiveDoH.
- Bulkhead permit удерживается detached transport worker до фактического завершения blocking reqwest запроса, даже если DNS caller уже вышел по deadline/cancel. Это не позволяет коротким timeout-ам освобождать admission раньше живого сетевого worker.
- Quad singleflight выполняется до bulkhead admission: одинаковые followers не расходуют транспортные permits, ожидая один upstream exchange; уникальные лидеры по-прежнему немедленно отклоняются при saturation.
- Circuit breaker: 3 последовательные транспортные ошибки открывают circuit на 5 секунд; после cooldown разрешается один half-open probe. Успех закрывает breaker и сбрасывает streak; ошибка снова открывает circuit. Отмена/некорректный локальный запрос не считается upstream failure.
- local-hosts обрабатывается до общего DNS upstream gate. Поэтому даже при заполненном upstream gate локальные записи продолжают отвечать.
- В status.quad_doh добавляются bulkhead_limit, bulkhead_active, bulkhead_rejected, а также circuit_breaker.state, consecutive_failures и retry_in_ms.
- Отдельный Quad failure cache на этом шаге не вводится: branch-scoped singleflight схлопывает одновременные одинаковые запросы, а circuit breaker ограничивает повторные upstream failures. Решение проверено runtime emulator: 32 одинаковых параллельных запроса объединяются в один DoH exchange; серии upstream faults открывают circuit после трёх ошибок, а после cooldown успешный half-open probe восстанавливает транспорт. Дополнительный generation-scoped failure cache по результатам этих проверок не требуется.
- **Закрытие аудиторского L2:** положительный Quad cache проверяется до singleflight, а после ожидания flight выполняется повторная проверка cache. Поэтому cache hit не проходит через общий flight registry; параллельные cache misses по-прежнему coalesce-ятся. Runtime harness проверяет 32 одинаковых запроса → ровно один upstream DoH exchange (`COALESCED_FORWARDS == 1`); результат повторно подтверждён полным CI #3109.

Targeted tests:
- bulkhead saturation/release и независимость от общего DNS gate;
- breaker open/half-open/close и единственный probe;
- устаревшие in-flight completions не закрывают уже открытый breaker;
- незавершённый half-open probe возвращает circuit в open;
- local-hosts отвечает при насыщенном общем upstream gate.


**Результаты этапа B:**
- 392/392 Rust tests passed; Clippy и formatting checks passed.
- Bulkhead saturation/release, независимость от общего DNS gate, local-hosts при насыщении, circuit open/half-open/recovery и защита от stale completion проверены.
- Runtime emulator подтвердил 32 coalesced запросов → ровно один upstream DoH exchange; 96-key cache churn и последующие проверки; Quad DoH не отдаёт stale answer после истечения TTL.
- Полный Xray DNS → SmartDNS/Quad DoH runtime E2E и упаковка ZIP прошли.
- [full CI #2871, attempt 2](https://github.com/agentnht/doh-health-monitor/actions/runs/50276155534) повторён вручную на уровне единственного workflow job (attempt 2); все 25 шагов успешны.

## 10. Клиентская DNS-политика: только A

**Зафиксированное решение:** в обычном клиентском DNS pipeline поддерживается только DNS RR типа A (QTYPE 1). Для запросов класса IN (QCLASS 1) любой другой тип получает локальный ответ NODATA (NOERROR, Answer count = 0), без обращения к upstream:

- **A (1):** единственный тип, проходящий через маршрутизацию Runtime. Для домена из SRC используется единая ветка SmartDNS/ActiveDoH (с учётом Smart Hosts); для домена вне SRC — Quad DoH.
- **AAAA (28):** локальный NODATA; клиентский IPv6 DNS-ответ не предоставляется.
- **Все остальные типы IN:** локальный NODATA, включая TXT (16), SVCB (64), HTTPS (65), MX, CNAME и прочие типы. Политика задаётся общим правилом «любой QTYPE, кроме A», а не закрытым перечнем известных типов.
- **Класс, отличный от IN:** это решение его поведение не меняет; существующая маршрутизация таких запросов сохраняется отдельно.

NODATA для не-A запросов должен формироваться в начале клиентской обработки, до local-hosts и до выбора SRC/SmartDNS/Quad upstream. Таким образом, локальные overrides также не становятся источником ответов не-A типов в стандартном клиентском pipeline. Реализация должна быть согласована с helper-ом формирования NODATA и его проверками QTYPE/QCLASS.

### Граница действия политики

Ограничение относится только к DNS-запросам клиентов, обрабатываемым Runtime. Оно **не является глобальным запретом** на использование других DNS QTYPE внутри приложения и не должно менять:

- bootstrap-разрешение hostname-ов DoH endpoint-ов: внутренний `BootstrapResolver` продолжает самостоятельно запрашивать A и AAAA у заданных bootstrap resolver-ов;
- refresh списка ActiveDoH-кандидатов, получение их IPv4/IPv6 адресов, повторное использование предыдущих адресов и проверку endpoint IP;
- health probes кандидатов, их явно настроенные QTYPE и HTTPS-проверки с pinning IP;
- алгоритм оценки и выбора активного кандидата, его hysteresis/LKG и публикацию состояния;
- SmartDNS Prewarmer / Smart Hosts: построение, перепроверку и публикацию подогретого списка доменов SRC;
- отдельный транспорт Quad DoH, его bootstrap, cache, bulkhead и circuit breaker.

Эти внутренние процессы обращаются к своим transport/bootstrap API напрямую и не проходят через клиентский классификатор QTYPE. Поэтому отключение клиентских AAAA/TXT/SVCB/HTTPS-запросов не должно ломать обнаружение, проверку, выбор или подогрев кандидатов и списка.

**Критерии реализации и регрессии:**

1. Для клиентского IN-запроса A сохраняются все существующие ветки SRC member → SmartDNS/Smart Hosts и non-member → Quad DoH.
2. Для любого клиентского IN QTYPE, отличного от A, возвращается локальный NODATA; upstream forwarding не вызывается.
3. NODATA формируется до local-hosts и branch selection, согласно выбранной политике.
4. Запросы не-IN не меняют поведение в рамках этой задачи.
5. Тесты bootstrap подтверждают, что внутреннее разрешение A/AAAA hostname-ов DoH endpoint-ов продолжает работать.
6. Тесты ActiveDoH candidate refresh/probe/selector и SmartDNS Prewarmer подтверждают, что их работа и подогрев не зависят от клиентской QTYPE-политики.

Это архитектурное решение и требование к реализации; само добавление раздела в план не означает, что соответствующие изменения кода уже внесены или проверены.


## 11. План функциональных улучшений по рекомендациям аудита от 19.12.2026

**Источник:** `docs/rust-quad-doh-recommendations-36191e0.md`, проверенный commit `36191e0a`. Этот раздел переводит R1–R12 из аудиторских рекомендаций в последовательный план. Наличие пункта в плане не означает, что он уже реализован.

### 11.1. Принципы выполнения

1. Сначала подтвердить каждую находку на текущем HEAD: исходный отчёт фиксирует состояние на `36191e0a`, поэтому перед реализацией проверить, не изменились ли код, конфигурация и тесты.
2. Не менять за один этап одновременно классификацию имени, семантику источника, CNAME routing и transport resilience: у каждого изменения должны быть собственные регрессии и наблюдаемый критерий.
3. Не менять утверждённые архитектурные инварианты: SRC — источник истины о членстве; SmartDNS list — только производные кандидаты; SRC updater независим; SmartDNS/ActiveDoH — одна обязательная подсистема; Quad DoH — отдельный transport для non-member.
4. Не расширять клиентскую QTYPE-политику: обычные клиентские IN-запросы маршрутизируются только для A, остальные получают локальный NODATA. Внутренние bootstrap/probe/prewarm запросы не должны попасть под этот классификатор.
5. Не считать тесты только на mock transport доказательством реальной пропускной способности или доступности Quad9. Для R5/R6 отдельно определить, какие проверки воспроизводимы в CI, а какие требуют контролируемого сетевого стенда.
6. Каждая реализация закрывается targeted regression tests, полным CI на HEAD с последними изменениями и проверкой всех job/steps. Документационные изменения сами по себе не требуют release/package build: для них использовать docs-only workflow.

### 11.2. Очерёдность работ

| Порядок | Пакет | Рекомендации | Приоритет | Зависимость / причина порядка |
|---|---|---|---|---|
| 0 | Подтвердить текущую базу и L4/L5 | L4, L5 | Высокий для безопасности harness; L5 низкий | Проверить результат последнего CI и фактическое состояние guard; L5 не блокирует функциональные DNS исправления |
| 1 | Семантика имени и защита внутренних имён | R1, R4 | Высокий / средний | Минимальные изменения перед membership lookup и внешним forwarding |
| 2 | Семантика SRC membership по источникам | R2 | Высокий | Требует инвентаризации каждого источника и согласования exact/suffix; влияет на правильность маршрута |
| 3 | CNAME-aware routing | R3 | Средний/высокий | После фиксации базовой семантики membership; требует определить обработку цепочек, циклов и cache |
| 4 | Надёжность публикации SRC | R7, R9 | Средний / низкий-средний | Origin и baseline generation нужны для безопасной защиты от резкого сокращения |
| 5 | Quad bootstrap и admission capacity | R5, R6 | Средний | Разделить исправления cache invalidation и capacity; нагрузочную политику принимать по измерениям |
| 6 | Диагностика маршрута | R8 | Средний | После стабилизации решений маршрутизации, чтобы метрики отражали окончательные ветки |
| 7 | Протокольные и эксплуатационные мелочи | R10, R11, R12 | Низкий | Изолированные небольшие изменения, можно выполнять независимо после высоких приоритетов |

### 11.3. Пакеты и критерии приёмки

#### Пакет 0 — CI runtime harness и startup logs (L4/L5)

- L4: проверить текущий guard на runtime harness, убедиться, что он срабатывает до любых операций с CA store, loopback и системными сервисами; отказать по умолчанию вне разрешённого CI контекста; сохранить существующий cleanup и flock.
- Не считать переменные окружения, которые можно произвольно задать локально, криптографическим доказательством изоляции. Guard — защита от случайного запуска; реальная граница безопасности должна обеспечиваться GitHub-hosted ephemeral runner и workflow policy.
- Проверить позитивный путь на GitHub-hosted runner, отрицательные сценарии без opt-in, с self-hosted marker и с несовпадающим workspace. Убедиться, что sudo не теряет необходимые переменные.
- L4 закрывать только после успешного runtime isolation guard test и полного runtime E2E в CI.
- L5: отдельно определить детерминированный контракт startup logging: все обязательные сообщения запуска компонентов должны предшествовать единственному `READY`, либо явно маркироваться как post-ready. Добавить тест на порядок, не сериализуя и не блокируя рабочие фоновые потоки без необходимости.

**Приёмка:** отказ harness происходит до host side effects; cleanup regression остаётся зелёной; CI подтверждает разрешённый запуск на ephemeral hosted runner; startup log ordering имеет тестируемый контракт.

#### Пакет 1 — R1/R4: корректная классификация имён и запрет утечки служебных имён

- Разделить результат membership lookup на три состояния: `Member`, `NonMember`, `SrcUnavailable`. Ошибка нормализации/непригодность имени для membership не должна маскироваться под недоступность SRC.
- Для синтаксически допустимых DNS wire labels, которые не подходят текущему формату SRC (например, label с underscore), определить явную политику: безопасная передача в Quad как non-member либо локальный протокольный отказ. Не возвращать SERVFAIL только потому, что имя не прошло доменный validator.
- До Quad forwarding выделить служебные/локальные namespace: localhost, single-label, `.local`, `.localhost`, `.lan`, `.home.arpa`, `.internal`, `.invalid`, `.test`, `.onion`, reverse lookup namespaces. Для каждого класса определить локальную обработку; не отправлять внутренние имена третьей стороне.
- Не вводить blanket NXDOMAIN без проверки конфликта с локальными resolver/hosts semantics; зафиксировать ожидаемый RCODE для каждого класса.
- Добавить unit и runtime tests, подтверждающие отсутствие upstream call и корректный RCODE.

**Приёмка:** имя не становится `SrcUnavailable` из-за membership validator; внутренние имена не попадают в Quad; существующие local-hosts и A-only инварианты сохранены.

#### Пакет 2 — R2: явная семантика источников SRC

- Составить таблицу всех SourceSpec: формат, назначение, ожидаемая семантика, URL/путь и доказательство из документации самого источника.
- Для каждого источника явно выбрать `exact` или `suffix`; не выводить suffix-семантику только из имени файла.
- Если используется `suffix`, проверять совпадение по DNS label boundary (полное имя и последовательные родительские suffixes), а не строковый `ends_with`, чтобы `notexample.com` не совпадал с `example.com`.
- Сохранить prewarmer/SmartDNS candidates только для явно перечисленных записей; suffix membership не должен синтезировать несуществующие candidate entries.
- Сохранять provenance: source ID, исходная запись, режим exact/suffix; подготовить тестируемую диагностику.
- До реализации зафиксировать ожидаемую маршрутизацию репрезентативных parent/child пар для каждого типа источника.

**Приёмка:** каждый source имеет задокументированную семантику; тесты покрывают exact, suffix, границу меток, несколько уровней поддоменов и конфликт нескольких источников; SmartDNS prewarm не расширяет список неявными поддоменами.

#### Пакет 3 — R3: CNAME-aware membership

- Зафиксировать точную политику для Quad response, содержащего CNAME: когда проверяется target membership и как формируется ответ исходному QNAME.
- Ограничить глубину цепочки, обнаруживать циклы, некорректные owner/target names и отсутствие конечного A; не допускать бесконечной обработки.
- Определить поведение при смешанной цепочке, нескольких CNAME RR и target в SRC; не нарушать DNS wire semantics и TTL.
- Обеспечить, чтобы cache key/metadata различали исходный QNAME, SRC generation и итоговое routing decision; не возвращать cached Quad response после решения о SmartDNS route.
- Добавить тесты цепочек 1/2/8 звеньев, цикла, превышения лимита, target member/non-member, cache hit/miss и смены SRC generation.

**Приёмка:** CNAME не позволяет обойти SRC membership policy; циклы и malformed chains безопасно завершаются; cache не смешивает Quad и SmartDNS ответы.

**Реализуемая политика R3:** после успешного Quad A-ответа анализируется только фактическая Answer-section CNAME-цепочка. При первом target, который является `Member` в той же SRC generation, исходный QNAME разрешается через соответствующую Smart Hosts/ActiveDoH ветку; Quad A и сама alias-цепочка клиенту не возвращаются. Если цепочка не содержит SRC target, Quad answer сохраняется как обычный ответ и может попасть в Quad cache. Несовпадение SRC generation, недоступность SRC, конфликтующие CNAME RR, цикл или цепочка длиннее восьми переходов завершаются локальным SERVFAIL без кэширования Quad answer. Quad cache остаётся привязан к исходному QNAME, SRC generation и Quad runtime generation; ответы, перенаправленные в Smart Hosts/ActiveDoH, в Quad cache не записываются.

**Текущий статус реализации:** R3 реализован и принят по полному CI #3176 (411/411 Rust tests, полный runtime E2E); детали и evidence — в §11.8.

#### Пакет 4 — R7/R9: полнота и защита SRC generations

- Сформировать seed из всех включённых источников для каждого поддерживаемого режима, с воспроизводимым snapshot и проверяемым provenance. Не подменять отсутствие одного источника данными другого.
- Добавить в status/API (и затем в Telegram отображение) origin `seed`/`network`/`lkg`, generation age, domain count и source health. Не вводить новые поля до фиксации совместимого JSON contract.
- Ввести защиту от резкого сокращения per-source и aggregate SRC. Пороговые значения (предложения отчёта: >50% для источника и >30% суммарно) сначала проверить на истории источников; учитывать намеренные изменения и новые/удалённые источники.
- При подозрительном сокращении не публиковать опасное поколение, сохранять LKG, выставлять degraded и записывать понятную причину. Для raw fallback фиксировать provenance.
- Проверить восстановление после подтверждённого upstream update и миграцию старых checkpoints.

**Приёмка:** cold start даёт seed с явным origin; LKG сохраняется при подозрительном shrink; корректное крупное обновление можно принять через обоснованный policy path; status показывает происхождение и возраст поколения.

#### Пакет 5 — R5/R6: Quad bootstrap и admission capacity

- R5: классифицировать ошибки Quad transport. Не инвалидировать bootstrap address cache при HTTP/DNS/response validation errors; инвалидировать только при подтверждённой проблеме соединения/TLS/peer/address.
- R5: определить serve-stale-while-error policy, максимальный stale age, persistence format/permissions и безопасное восстановление после restart. Любые pinned/bootstrap hints должны сохранять обязательную TLS hostname/SAN/chain validation; никакого TLS bypass.
- R6: измерить arrival rate, RTT, in-flight distribution и reject rate при healthy Quad. Сравнить bounded short queue (например 50–150 ms) с конфигурируемым concurrency limit; не увеличивать очередь без upper bound и cancellation/deadline propagation.
- Не менять абсолютный DNS deadline: admission wait входит в исходный budget, retries не получают новый budget.
- Нагрузочный тест должен различать duplicate singleflight и уникальные QNAME; проверить p50/p95, SERVFAIL/reject, fairness и local-hosts latency.

**Приёмка:** не относящиеся к адресу ошибки не сбрасывают bootstrap cache; stale policy ограничена и документирована; admission решение подтверждено измерениями и не ломает deadline/bulkhead isolation.

#### Пакет 6 — R8: диагностика маршрута

- Добавить bounded-cardinality counters по решениям: local_hosts, a_only_nodata, smartdns, smart_hosts, quad, unavailable, invalid_name; cache hit/miss по соответствующим веткам.
- Добавить Quad latency histogram/quantiles и breaker transitions, без high-cardinality labels по hostname.
- Определить read-only operator endpoint/CLI explain: выбранная ветка, membership result, source provenance, SRC generation, cache path и breaker state. Защитить endpoint от публичного раскрытия внутренних DNS имён и источников.
- Согласовать API, /status, Web и Telegram отображение; не дублировать данные, которые уже есть в status.

**Приёмка:** оператор может объяснить маршрут конкретного имени; метрики bounded-cardinality; диагностика не меняет routing и не раскрывает данные неавторизованным клиентам.

#### Пакет 7 — R10/R11/R12: низкоприоритетные исправления

- R10: отдельно определить RCODE для QCLASS != IN (REFUSED или NOTIMP), сохранить существующий A-only контракт для IN и покрыть тестом, что non-IN не уходит во внешний resolver.
- R11: сократить допустимый возраст только для state-changing Telegram commands; read-only команды могут сохранить общий TTL. Отклонять отсутствие `message.date` для изменяющих команд; сохранить confirmation TTL/user/chat/operation binding.
- R12: в broker test определять завершение descendant process с учётом zombie state (`/proc/<pid>/stat`, `Z` = завершён), сохранив проверку, что процесс не исполняется и process group kill реально произошёл.

**Приёмка:** тесты R10–R12 изолированы, не ослабляют проверки безопасности и не меняют поведение read-only команд.

### 11.4. Definition of Done

- Решение и ожидаемая DNS семантика документированы до изменения кода.
- Для каждого пакета есть targeted tests, включая negative cases и cache/generation boundaries.
- Rust fmt, Clippy и все относящиеся к пакету unit/integration/runtime tests проходят.
- Полный GitHub Actions workflow на точном финальном HEAD завершён успешно; все jobs/steps проверены.
- Для сетевых характеристик отдельно указано, что измерено в CI emulator, а что — на реальном Quad9.
- Документы обновлены фактическими commit/run evidence; открытые пункты не помечаются закрытыми только по наличию реализации.


### 11.5. Повторная проверка R1–R4 на HEAD перед реализацией (19.12.2026)

Проверен исходный код ветки `experiment/rust-quad-doh-integration` на HEAD `945891b227d3fc45a5e2c90299474674a18c27af`. Все четыре finding подтверждены; это статическая проверка текущей реализации, не результат нового runtime-теста.

| Пункт | Результат проверки | Точки кода | Решение для исправления |
|---|---|---|---|
| R1 | Подтверждён. `src_membership_with_generation()` возвращает `None` и для отсутствующего SRC, и для имени, отвергнутого `valid_host()`. Handler преобразует оба случая в `Unavailable`/SERVFAIL. | `smart_hosts.rs`, `active_doh_service.rs` | Ввести явное трёхсостояние: Member, NonMember, SrcUnavailable. Непригодное для SRC сопоставления, но синтаксически допустимое DNS-имя не должно изображать отсутствие SRC; оно идёт по согласованному Quad маршруту. Некорректный DNS wire format по-прежнему отклоняется на DNS validation layer. |
| R2 | Подтверждён. `SourceSpec` не содержит match mode; парсер сводит `+.`, `*.` и начальную точку к обычному домену; membership — exact `HashSet::contains`. Источник `immalware-root-domains` использует файл `domains_with_subdomains.txt`, но загружен как общий `domains`. | `smart_hosts_builder.rs`, `smart_hosts.rs` | Добавить явный режим на уровне источника после инвентаризации каждого feed. Suffix применяется только при runtime membership; prewarm и candidate catalog остаются из явных записей. |
| R3 | Подтверждён. Маршрут определяется до Quad только по QNAME; Quad response принимается/кэшируется без SRC-проверки CNAME targets. Наличие CNAME helper в DNS cache не реализует routing. | `active_doh_service.rs`, `dns_cache.rs`, `quad_doh.rs` | Разобрать валидированный CNAME chain в ответе Quad, ограничить глубину и обнаруживать циклы; при попадании target в SRC выбрать SmartDNS ответ для исходного QNAME. Проверить кэш и поколения SRC/Quad. |
| R4 | Подтверждён. До SRC/Quad выполняется только lookup в пользовательском `local_hosts`; общего namespace classifier нет. Поэтому, например, `localhost` при отсутствии локальной записи может уйти в Quad. | `active_doh_service.rs`, `local_hosts.rs` | Ввести отдельный классификатор зарезервированных/локальных namespace до upstream. Не отправлять такие имена наружу. RCODE и границы списка namespace определить тестами; не применять blanket reverse-DNS блокировку без исключений. |

**Порядок реализации:** R1 → R4 → R2 → R3. Все четыре пункта реализованы и приняты по полным CI: R1/R4/R2 — #3165, R3 — #3176. R5–R12 остаются открытыми и не затрагивались этим пакетом.


### 11.6. Ход реализации R1 и R4

На кодовых commit `ff387ecb25478d369d80592435c7db9fc866c565` и `384852f5522749998e5b740269b768b63cd4315f` начаты исправления:

- **R1 — реализация внесена:** добавлен `SrcMembershipState` с состояниями `Member`, `NonMember`, `SrcUnavailable`; DNS handler использует явный результат. Имя, не поддерживаемое SRC hostname matcher, при доступном SRC маршрутизируется как non-member в Quad. Добавлен unit test на unavailable → invalid-name/non-member → member.
- **R4 — реализация внесена:** после явного local-hosts lookup и до upstream admission добавлена классификация одноуровневых и special-use имён; они получают локальный NXDOMAIN. Проверяются границы suffix matching; обычные имена и похожие строки не блокируются. Explicit local-hosts entries сохраняют приоритет.

**Приёмка R1/R4:** подтверждена полным CI #3165 (run ID `50508721506`) на HEAD `281f966a44fadb76b1d1c6bac4e39594167ac9b0`: Rust fmt/build/tests, Clippy, runtime isolation guard и полный Xray → SmartDNS/Quad DoH E2E прошли. R4 сохраняет приоритет явного local-hosts и локальный NXDOMAIN для reserved/single-label имён. Тестовые домены переведены с `.test` на `.com`, чтобы E2E проверял upstream routing, не обходя namespace policy.

### 11.7. Реализация R2 — Exact/Suffix SRC membership (19.12.2026)

- `SourceSpec.match_mode` теперь применяется при построении SRC. `exact` означает только точное совпадение; `suffix` включает корень и поддомены при обязательной границе DNS-метки.
- Suffix roots сохраняются в metadata immutable SRC generation, учитываются в generation hash и восстанавливаются после restart. Старые generation с плоским provenance metadata остаются совместимыми и читаются как exact-only.
- По умолчанию `suffix` включён только для `immalware-root-domains` (`lists/domains_with_subdomains.txt`); остальные предустановленные источники — `exact`. Нетронутый каталог v1, созданный предыдущей реализацией, мигрирует этот default; пользовательский каталог не перезаписывается.
- Suffix не порождает поддомены в `src.txt`, SmartDNS candidate catalog или prewarm. Для suffix-only QNAME без собственной записи кандидатов Smart Hosts использует штатный fallback на текущий ActiveDoH endpoint; адрес родительского домена не наследуется.
- Добавлены regression tests: label boundary, suffix persistence после reload, отсутствие синтетических доменов, default feed policy и migration.
- **Приёмка закрыта:** полный CI [#3165](https://github.com/agentnht/doh-health-monitor/actions/runs/50508721506) завершился `success` на HEAD `281f966a44fadb76b1d1c6bac4e39594167ac9b0`. `cargo fmt`, сборка, Clippy, 408/408 Rust tests, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, полный Xray → SmartDNS/Quad DoH E2E и upload artifact прошли. В ходе приёмки исправлены исчерпывающий match при чтении suffix metadata и устаревшие runtime fixtures, использовавшие зарезервированную `.test`; production policy не ослаблялась. Следующий этап — R3: CNAME-chain-aware routing.


### 11.8. Приёмка R3 — CNAME-aware SRC membership (19.12.2026)

- Quad A response теперь анализируется по фактической Answer-section CNAME-цепочке. Если target впервые становится `Member` в той же SRC generation, исходный QNAME разрешается через настроенную Smart Hosts/ActiveDoH ветку; Quad A и alias chain не возвращаются клиенту.
- Если CNAME targets не входят в SRC, сохраняется обычный Quad answer. Ответы, перенаправленные в Smart Hosts/ActiveDoH, не записываются в Quad cache. Cache key остаётся изолирован исходным QNAME, SRC generation и Quad runtime generation.
- Parser ограничивает цепочку восемью переходами, выявляет циклы, конфликтующие CNAME RR и некорректные wire names. Ошибочные цепочки завершаются локальным SERVFAIL без кэширования Quad answer. Изменение SRC generation во время обработки также приводит к fail-closed SERVFAIL.
- Regression tests: CNAME depth 1/2/8, cycle, overlong chain, conflicting CNAME RR; runtime regression проверяет CNAME target в SRC, ответ для исходного QNAME и отсутствие Quad cache pollution.
- **Приёмка закрыта:** полный CI [#3176](https://github.com/agentnht/doh-health-monitor/actions/runs/50512006720) завершился `success` на кодовом HEAD `64947f2d4deda9b7bad396e4c81a9568a18de2f6`. Rust Core — 411/411 tests; `cargo fmt`, сборка, Clippy, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, полный Xray → SmartDNS/Quad DoH E2E и upload artifact прошли.
- **Итог remediation:** R1–R4 приняты ранее; R5 принят в §11.9; R6 принят в §11.10; R7–R12 остаются открытыми.


### 11.9. Приёмка R5 — устойчивость Quad bootstrap cache (19.12.2026)

Повторная проверка подтвердила, что до исправления любой non-cancelled Quad transport error удалял весь bootstrap address cache, включая HTTP status, Content-Type, response body и DNS wire validation failures. Это смешивало отказ endpoint/application response с доказанной непригодностью bootstrap IP.

Реализовано:

- Разделены ошибки Connection и ResponseRead. Ошибка установления соединения/TLS handshake классифицируется отдельно через reqwest::Error::is_connect(); ошибка чтения тела ответа не считается ошибкой адреса.
- Bootstrap cache не инвалидируется при Timeout, generic Transport, HTTP status, invalid Content-Type, oversized body, response-read failure или invalid DNS response.
- Только подтверждённые Connection и PeerMismatch удаляют конкретный проблемный IP из набора. Остальные адреса сохраняются; изменение атомарно отражается в persistent cache.
- Добавлен endpoint-bound JSON cache quad-doh-bootstrap-cache.json, version 1. Содержимое привязано к полному Quad DoH URL. Запись выполняется через временный файл и atomic rename; на Unix устанавливаются права 0600. Cache с неверным форматом, другой endpoint, небезопасными permissions или истёкшим возрастом игнорируется без отказа запуска DNS Runtime.
- Fresh TTL — 5 минут. Ограниченный stale lifetime — максимум 6 часов от успешного bootstrap resolution, без продления срока при повторном использовании. Если новый bootstrap lookup завершается ошибкой, но сохранённый адресный набор ещё в пределах stale lifetime, он используется как fallback. Отмена/shutdown stale fallback не включает.
- Сохранены TLS hostname/SAN/chain validation, pinned peer validation, абсолютный deadline и независимость Quad от ActiveDoH/SRC cache.

Regression tests проверяют классификацию cache invalidation и persistence round-trip с endpoint binding и Unix permissions.

**Приёмка закрыта:** полный workflow [#3182](https://github.com/agentnht/doh-health-monitor/actions/runs/50522199714) завершился success на HEAD 48e2eb54682f4ddacea40322194a0f114ccf5119. Rust Core — 413/413 tests; fmt, Clippy, сборка и полный plugin ZIP build/verification прошли. Также успешны management broker checks, Xray DNS integration checker, runtime isolation guard, полный Xray → SmartDNS/Quad DoH E2E и upload artifact. Artifact ID 17323951089, SHA-256 b31239abaee3d74bfc2d9dede79efdade0ad027b5256f857e1ad4a9018b838a4.

**Следующий пункт:** R6 — измеренная admission capacity strategy. R7 (SRC seed/completeness/shrink protection) остаётся отдельным открытым пунктом.


### 11.10. Приёмка R6 — bounded Quad admission (19.12.2026)

**Повторная проверка:** Quad bulkhead ограничивал восемь одновременных запросов, но при заполнении немедленно отклонял все новые уникальные QNAME. Singleflight уже объединял одинаковые QNAME до admission, однако burst уникальных имён мог получить SERVFAIL при здоровом Quad9.

**Измерение на реальном Quad9:** live test отправлял 30 одновременных уникальных QNAME непосредственно на https://dns.quad9.net/dns-query. TLS/SNI/certificate и pinned peer checks выполнялись реальным runtime; bootstrap address cache в тесте был заранее заполнен известными Quad9 anycast IP, чтобы измерение не зависело от внешнего UDP/53 bootstrap.

| Admission policy | Success | Rejected | Errors | Max in-flight | p50 | p95 |
|---|---:|---:|---:|---:|---:|---:|
| Immediate, no queue | 8/30 | 22 | 0 | 8 | 5 ms | 7 ms |
| FIFO queue, 50 ms | 30/30 | 0 | 0 | 8 | 14 ms | 24 ms |
| FIFO queue, 75 ms | 30/30 | 0 | 0 | 8 | 13 ms | 22 ms |

Для 50 ms queue: 22 requests waited; суммарное ожидание 257 ms, максимальное ожидание 19 ms, queue timeouts 0. Для 75 ms queue: суммарное ожидание 241 ms, максимум 18 ms, queue timeouts 0. Выбран предел **50 ms**: все 30 запросов обслужены, измеренный максимум ожидания 19 ms, а дополнительное разрешённое ожидание меньше. Сравнение повторяется в live workflow; значения p50/p95 отражают end-to-end admission + Quad response time.

**Реализация:**

- Сохранён предел 8 активных Quad exchanges; добавлена FIFO очередь максимум на 32 ожидающих запроса с максимальным ожиданием 50 ms.
- Очередь не расширяет число активных upstream exchanges и не использует unbounded waiters.
- Ожидание ограничено исходным абсолютным DNS deadline и shutdown/cancellation signal. При отмене waiter удаляется из очереди; timeout/overflow приводит к контролируемому admission rejection.
- FIFO порядок не позволяет новым запросам обгонять ожидающие; permit drop будит очередь.
- /status показывает active/queued/rejected, queue timeouts, samples, total wait и maximum wait.
- Локальные hosts и локальные reserved-name ответы разрешаются до Quad admission; shared DNS gate остаётся отдельным механизмом. Singleflight followers для одного QNAME не создают отдельных Quad admissions.
- Добавлены unit tests на освобождение слота, deadline, shutdown, FIFO fairness, ограничение числа waiters и burst simulation (30 unique QNAME, 60 ms simulated RTT).

**Приёмка закрыта:** полный workflow [#3198](https://github.com/agentnht/doh-health-monitor/actions/runs/50526978908) завершился success на HEAD e08d2289034109439c3fb742b907c8a2f1afeda7. Rust Core — 417 passed, 0 failed; один live test отмечен ignored в обычном наборе и отдельно успешно выполнен workflow step Measure live Quad9 admission under unique-QNAME burst. Formatting, Clippy, plugin ZIP build/verification, Xray DNS integration checker, runtime isolation guard, полный Xray → SmartDNS/Quad DoH E2E и artifact upload прошли. Artifact ID 17324958621, SHA-256 11b7ad95df3ed6e5018cd80ba77c104d56d14889dcfa2354efaca7b57d303b7c.

### 11.11. Приёмка R7 — полнота и защита SRC generations (20.12.2026)

**Повторная проверка:** seed уже покрывал multi-source режим, а второй поддерживаемый режим проверялся только на валидность embedded файла. Также status подсчитывал ошибки всех настроенных источников, включая выключенные, из-за чего старый error отключённого feed мог ошибочно переводить активный SRC updater в degraded.

**Реализация и подтверждённые инварианты:**

- Cold start проверен для обоих режимов. Seed строится только из всех включённых источников выбранного режима; каждый источник получает отдельный snapshot, content hash и provenance `fetch_origin=seed`. Отсутствие источника не маскируется содержимым другого feed.
- Generation checkpoint сохраняет origin `seed`/`network`/`lkg`, publication timestamp, domain count и per-domain source provenance. Status/API показывает origin, age, domain count, source count, source errors и состояние отдельных источников. CLI status и Telegram settings display также передают/показывают число включённых источников и ошибки feeds.
- Source count и source errors для здоровья текущего поколения учитывают только enabled feeds. Выключенные источники остаются в диагностическом списке, но их старые ошибки не ухудшают состояние активной SRC generation.
- Shrink protection сравнивает сопоставимые источники: отклоняет сокращение более 50% для отдельного источника и более 30% для aggregate SRC. Удалённые/новые источники не искажают baseline; намеренное крупное изменение разрешается явным `allow_large_shrink=true` на затронутом источнике.
- При подозрительном shrink опасная generation не публикуется; прежние snapshots и SRC остаются LKG, в checkpoint/status сохраняется причина отказа. После успешного upstream refresh origin и health обновляются штатным publish path.
- Сохранена миграция legacy checkpoints и provenance для raw-branch fallback.

**Regression coverage:** добавлены полные cold-start assertions для RussiaFancyLists (в дополнение к multi-source), проверка всех seed snapshots/hash/provenance и опубликованной generation, а также status test для LKG origin/age/domain count и исключения disabled feed errors. Существующие tests проверяют per-source/aggregate thresholds, границы 50%/30%, removed-source baseline, LKG restoration и snapshots rollback. Добавлен `successful_src_publish_recovers_from_lkg_and_clears_degraded_error`: после успешной публикации origin становится `network`, предыдущая degraded-причина очищается, timestamp и domain count обновляются.

**Приёмка закрыта:** полный workflow [#3213](https://github.com/agentnht/doh-health-monitor/actions/runs/50577358371) завершился `success` на HEAD `f3fb89c684e65d94535c832cfbb5f46a441989d2`. Rust Core — 425 passed, 0 failed, 1 ignored; Telegram bot tests и management broker tests passed; `cargo fmt`, build, Clippy, complete plugin ZIP verification, live Quad9 burst benchmark, Xray DNS integration checker, runtime isolation guard и полный Xray → SmartDNS/Quad DoH E2E прошли. Artifact ID 17346535789, SHA-256 `88ae6ef910fa80ee11be9dc9c3ab2daf45df5eeb29389dfac59f26f2d6172775`.

**R7 принят.** R8 и R9 приняты в §§11.12–11.13.

### 11.12. Приёмка R8 — route observability и DNS explain (20.12.2026)

**Реализация:**

- /status.route_decisions содержит bounded atomic counters для local-hosts, reserved-name, A-only NODATA, refused (non-IN QCLASS), Smart Hosts, SmartDNS, Quad DoH, unavailable и invalid-name. Отдельно считаются Smart Hosts и Quad cache hit/miss. QNAME и другие пользовательские строки не используются как labels или ключи метрик.
- Quad DoH публикует собственную bounded latency histogram с p50/p95 и sample count; в status также экспортируются счётчики переходов Circuit Breaker: opened, half-opened и closed.
- Добавлена локальная read-only операторская команда dns explain <name>. Она не отправляет DNS-запрос и не меняет runtime state; показывает фактический route priority (local-hosts/reserved-name/SRC membership), SRC generation/origin, provenance наиболее подходящего source для домена (включая suffix match), branch cache namespace, Quad breaker state/transitions и latency quantiles.
- Все счётчики имеют фиксированную кардинальность; доменные имена доступны только в явном локальном explain-ответе, а не в агрегированных метриках.

**Regression coverage:** quad_latency_histogram_reports_bounded_percentiles, dns_explain_reports_membership_branch_and_cache_namespace, проверки переходов Circuit Breaker, route/cache counters и /status export.

**CI evidence:** полный workflow [#50583442631](https://github.com/agentnht/doh-health-monitor/actions/runs/50583442631) завершился success на HEAD 94e5ee032c2eb35ef2216215fee1282297c5b47f. Rust Core — 428 passed, 0 failed, 1 ignored. Telegram bot, management broker, formatting, Clippy, полный plugin ZIP build/verification, live Quad9 admission, Xray DNS integration checker, runtime isolation guard и полный Xray DNS → SmartDNS/Quad DoH E2E прошли. Artifact ID 17348673517 (ZIP 5,024,858 bytes).

**R8 принят.**

### 11.13. Приёмка R9 — защита SRC от резкого сокращения (20.12.2026)

**Проверенная реализация:** до записи source snapshots, checkpoint и публикации SRC candidate сравнивается с предыдущей generation по provenance. Сопоставимые источники определяются по стабильному source ID и неизменившимся repository/path; добавленные и удалённые/изменённые источники не искажают baseline. Сокращение отдельного источника строго более чем на 50% и aggregate SRC строго более чем на 30% отклоняется. Намеренное крупное изменение допускается только через явный `allow_large_shrink=true` в каталоге источников; aggregate override требует согласия всех изменённых источников.

При отклонении candidate не публикуется, checkpoint сохраняет degraded error и причину, прежнее SRC generation и source snapshots остаются LKG. Успешное обновление позднее может восстановить сетевое поколение. Provenance `fetch_origin=raw-branch` сохраняется для fallback fetch.

**Regression coverage:** `src_shrink_protection_blocks_single_source_drop_over_fifty_percent`, `src_shrink_protection_uses_per_source_and_aggregate_thresholds`, `src_shrink_thresholds_are_strict_at_fifty_and_thirty_percent`, `src_shrink_protection_excludes_removed_sources_and_migrates_legacy_checkpoints`, `rollback_source_snapshots_restores_lkg_and_removes_new_snapshot`. Проверены strict boundaries 50%/30%, явное разрешение intentional shrink, исключение удалённых feeds и восстановление LKG snapshots.

**CI evidence:** полный workflow [#3216](https://github.com/agentnht/doh-health-monitor/actions/runs/50580601206) завершился `success` на HEAD `06aba06700580d6e3888774b40cd3b02b507800c`. Эти проверки выполнялись в полном Rust Core/production workflow, включая форматирование, Clippy, сборку и runtime E2E. Документационный workflow [#3217](https://github.com/agentnht/doh-health-monitor/actions/runs/50581282714) также завершился `success`.

**R9 принят без дублирования реализации:** shrink protection уже было внесено и протестировано в рамках предыдущих изменений R7; в R9 зафиксирована отдельная проверка соответствия исходной рекомендации.


### 11.14. Приёмка R10–R12 — DNS class, Telegram freshness и process-group verification (20.12.2026)

**R10 — DNS QCLASS:** запросы с QCLASS, отличным от IN, получают локальный REFUSED (RCODE 5) до cache lookup, DNS gate и любого upstream forwarding. Non-IN не может обойти политику через заранее заполненный DNS cache. В route_decisions экспортируется отдельный bounded counter refused.

**R11 — Telegram freshness:** для state-changing команд требуется присутствующая message.date и возраст не более 5 минут. Отсутствующая дата или устаревшее сообщение игнорируется до выполнения операции. Для read-only команд сохранено прежнее общее ограничение 24 часа; confirmation TTL и привязка подтверждения к пользователю/чату/операции не ослаблены.

**R12 — process-group termination:** проверка дочернего процесса читает состояние в /proc/<pid>/stat; zombie state Z считается завершённым исполнением, а не живым процессом. Regression test по-прежнему проверяет, что потомок не исполняется после timeout и process-group kill.

**Regression coverage:** refused_response_preserves_question_and_transaction_id, non-IN route matrix и non_in_qclass_is_refused_before_a_fresh_dns_cache_hit; stale_messages_are_rejected_and_state_changes_require_fresh_dates плюс black-box Telegram integration; timed_out_child_process_group_is_killed.

**CI evidence:** полный workflow [#50583442631](https://github.com/agentnht/doh-health-monitor/actions/runs/50583442631) завершился success на HEAD 94e5ee032c2eb35ef2216215fee1282297c5b47f. Все 27 основных шагов job успешны, включая Rust Core 428/0/1 ignored, Telegram bot integration, broker tests/Clippy, production ZIP, live Quad9 admission, Xray DNS checker, runtime isolation guard и полный Xray → SmartDNS/Quad DoH E2E.

**R10, R11 и R12 приняты. R8–R12 закрыты.**

### 11.15. VPS-обкатка интеграции (20–21.12.2026)

Проверка выполнена на VPS после удаления старой версии плагина через LucX Plugin Manager и установки ZIP v3.2.0. Проверка проводилась read-only командами и штатным меню управления; изменения конфигурации Xray и исправления файлов плагина на VPS в рамках этой диагностики не выполнялись.

#### Установка и состав пакета

- ZIP содержит отдельные бинарники `doh-health-monitor-management-broker` и `doh-health-monitor-telegram-bot`.
- Первоначальная запись о том, что после установки sidecar-бинарники отсутствовали в `/opt/doh-health-monitor-rust-test/bin/`, была ошибочной: при проверке пользователь посмотрел не тот каталог.
- Следовательно, отсутствие sidecar-бинарников после установки, их ручное копирование в data-каталог и возможная фильтрация файлов со стороны LucX Plugin Manager не являются установленными фактами. Этот пункт исключается из доказательной базы Telegram/Broker activation; наличие и корректность sidecar-файлов сами по себе не объясняют зафиксированную ошибку activation.

#### Базовое состояние daemon и SRC

При первоначальной read-only проверке:
- `lucx-plugin-doh-health-monitor` был active; DNS TCP/UDP listeners на порту 5355 и HTTP `/healthz` отвечали healthy.
- SRC updater — healthy: 2126 domains, 0 source errors.
- SmartDNS/ActiveDoH: проверенный endpoint был недоступен.
- SmartDNS Prewarmer — degraded, sentinel=0.
- Quad DoH: последний запрос отмечен как неуспешный либо ещё не выполнявшийся; однозначного успешного live-запроса на этом этапе не зафиксировано.
- Smart Hosts включён; source — 2126 domains / 0 IPv4 candidates; verified cache — 0 domains / 0 IPv4; probes success=0, failure=0, active_operations=0, active_probes=0.

Эти показатели подтверждают загрузку SRC, но не подтверждают готовность SmartDNS-кандидатов или успешную работу Quad DoH. Причина недоступности upstream endpoint-ов на VPS не установлена.

#### Xray DNS integration checker

Read-only checker обнаружил:
- Xray config доступен по пути `/usr/local/x-ui/bin/config.json`.
- Найден один global TCP/UDP port 53 route в `dns-out`.
- `dns-out` использует UDP rewrite на `127.0.0.1:5355`.
- `dns-out.settings.rules` не содержит правила `action=direct` с непустым массивом `domain`.
- Port-53 route расположен до правила `geoip:private`.
- У встроенного Xray DNS есть upstream в `dns.servers`; listener плагина в `dns.servers` не добавлен.

Отсутствие `direct/domain` в `dns-out.settings.rules` соответствует принятой архитектуре этой реализации: DNS-маршрутизация выполняется самим плагином после получения запроса через Xray DNS outbound с UDP rewrite на loopback listener. Это поле не является обязательным условием данной схемы, и его пустота не означает незавершённую ручную Xray policy configuration или дефект интеграции. Соответствующее предупреждение checker следует трактовать как advisory-проверку альтернативной Xray DNS policy, а не как критерий приёмки выбранной plugin-owned routing model. Checker read-only и конфигурацию не менял.

#### Web UI readiness — подтверждённый дефект

При выборе Web UI launcher получил:
- `WEB_UI_READY port=40303 token=<64 hex chars>`;
- затем `WEB_UI supervisor control pipe closed` и отказ запуска Web UI.

Сопоставление реализации выявило несовпадение readiness contract:
- Rust генерирует bootstrap token из 32 случайных байт, то есть 64 hex-символа.
- Shell readiness parser в `scripts/plugin-management.sh` принимает token по regex `[A-Za-z0-9_-]{43}`.

Следовательно, корректно сформированное Rust-сообщение отвергается shell parser из-за длины token. Это подтверждённый блокирующий дефект Web UI; на VPS исправление не выполнялось.

#### Telegram/Broker activation

- Telegram menu показывало Registration отсутствует, broker и bot inactive, cleanup timer inactive.
- Активация завершилась сообщением: `Не удалось определить непривилегированного владельца DNS binary`.
- Первоначально код требовал UID/GID DNS binary строго больше нуля. Позднее пользователь подтвердил, что и каталог плагина, и DNS binary принадлежат `root:root`. Это объясняет исходный отказ: root UID/GID не проходили проверку на непривилегированную identity.
- Ownership data directory отдельно не был зафиксирован в исходной VPS-диагностике; новая root-based модель явно требует `root:root` также для plugin data и проверяет это до запуска Broker.
- Предположение о том, что sidecar binaries отсутствовали в plugin `bin/`, отозвано: первоначально был проверен не тот каталог. Этот факт не используется для объяснения неудачной активации.

Исходный отказ Telegram/Broker activation локализован в несовместимости ownership policy с фактической root:root моделью установленного плагина. Исправление внесено в §11.19 и принято по CI; повторная активация на VPS ещё не выполнялась. Расположение sidecar-файлов не считается установленной проблемой.

#### Клиентский DNS smoke test

На Windows команда `nslookup gemini.google.com` сначала показала timeout (2 секунды), затем получила non-authoritative answer `143.20.64.55` от resolver `192.168.11.1`.

Это подтверждает, что клиентский resolver в итоге ответил с задержкой, но не доказывает, что конкретный запрос прошёл через Xray → plugin → Quad DoH. Результат не засчитывается как end-to-end подтверждение Quad DoH.

#### Service lifecycle и наблюдавшиеся exit 1

В журнале `lucx-plugin-doh-health-monitor.service` за 20.12.2026 зафиксировано:
- 15:22:17 — systemd начал остановку службы.
- 15:22:20 — SIGTERM не завершил процесс в пределах stop timeout; systemd применил SIGKILL, результат — timeout.
- 15:22:21 — служба была запущена снова.
- 15:25:00 — основной процесс завершился с code=exited, status=1/FAILURE.
- 15:32:35 — служба была запущена ещё раз после systemd daemon-reload из пользовательской session.
- 15:42:42 — основной процесс снова завершился с status=1/FAILURE.

Контекст панели: в 15:13–15:14 выполнялось штатное обновление LucX с версии `.397` до `.419`, включая остановку и повторный запуск `x-ui.service`. До установки текущей версии пользователь также остановил и удалил старый плагин через панель. Эти операции являются контекстом lifecycle, но не устанавливают инициатора stop в 15:22 и не объясняют два последующих exit 1.

В проверенных интервалах journal:
- у записей службы были только `_PID=1`, `_COMM=systemd`, `_TRANSPORT=journal`;
- сообщений Rust `runtime error`, `ERROR`, `STOP requested` или panic не обнаружено;
- поиск соответствующих сообщений в `x-ui.service` также ничего не вернул.

Код daemon выводит runtime error через stderr перед `exit(1)`. Почему эти сообщения отсутствуют в доступных журналах, не установлено; фактическое направление stdout/stderr transient unit LucX не подтверждено. Поэтому причина двух exit 1 остаётся неизвестной. Признаков OOM в показанных systemd lifecycle records нет.

#### Повторный live-monitor тест

Для повторной проверки были открыты две SSH-сессии:
- первая непрерывно слушала journal;
- во второй выполнялось штатное управление/перезапуск плагина.

Во время этого теста падение службы не произошло и повторно поймать exit 1 не удалось. Это означает, что проблема не воспроизведена в данном запуске, но не опровергает ранее зафиксированные завершения процесса.

#### Дополнительная диагностика: исчерпание файловых дескрипторов (отложено)

После первоначальной VPS-обкатки в runtime log были найдены повторные ошибки `EMFILE` (`os error 24`) при `accept()`:
- DNS/TCP listener: `No file descriptors available`;
- LucX event socket: `accept failed` с тем же `EMFILE`;
- после ошибки DNS/TCP worker daemon получал `STOP requested because a worker exited` и завершался; в одном из эпизодов после ошибки event socket был выведен `STOP clean=true`, хотя причина завершения worker-а была ошибкой.

По исходникам текущей ветки предварительно установлено:
- DNS/TCP default `tcp_max_connections` — 128;
- HTTP server имеет лимит 256 pending connections, очередь 64 и 16 workers;
- это потенциально значимый общий FD budget, но указанные лимиты не доказывают, что все соединения одновременно были открыты;
- `accepted=0` у DNS/TCP в показанных отрезках не позволяет объяснить исчерпание только DNS/TCP-клиентами;
- точный источник расхода FD, фактическое число открытых дескрипторов и soft/hard `RLIMIT_NOFILE` процесса пока не установлены.

Предварительный вывод: `EMFILE` — process-wide exhaustion, затронувший несколько listener-ов. Ошибка worker-а сейчас способна привести к остановке daemon-а; диагностическая запись `STOP clean=true` для event socket требует отдельной проверки error propagation. По имеющимся данным нельзя утверждать, что виноват конкретно HTTP server, утечка FD или заданный systemd limit.

Для следующей проверки подготовлены read-only команды наблюдения за FD count и лимитом живого процесса (`/proc/<pid>/fd`, `/proc/<pid>/limits`). Они должны быть выполнены одновременно с воспроизведением нагрузки/перезапуска. До получения этих данных лимиты соединений и настройки VPS не менять.


#### Результаты read-only диагностики FD на работающем процессе (21.12.2026)

Диагностика выполнена на живом процессе lucx-plugin-doh-health-monitor.service без перезапуска службы и без изменения VPS. PID на момент проверки — 3551287.

**Фактический лимит и динамика FD**

- /proc/<pid>/limits: Max open files — soft limit **1024**, hard limit **524288**.
- Разовые снимки количества FD менялись: первоначально 281, затем 420; отдельный продолжительный опрос показал выраженные волны примерно от 118 до 847 FD с резкими сбросами. Сам опрос был тяжёлым (обход каждого FD с readlink), интервалы между измерениями оказались неравномерными и во время него CPU доходил до 100%; поэтому эти значения показывают характер колебаний, но не являются точным непрерывным профилем нагрузки.
- В более позднем разовом снимке классифицировано **878 FD**: 162 sockets, 473 eventpoll, 234 eventfd, 9 other. Это около **85,7% soft limit** (запас 146 FD). Снимки не атомарны: FD могли открываться и закрываться во время обхода.
- В одном снимке ps -T показал около 130 потоков с именем reqwest-interna; отдельный снимок состояний таких потоков показал 127 потоков в ep_poll и 8 в состоянии Rsl. Количество потоков и FD меняется во времени. ep_poll означает ожидание событий в epoll и само по себе не доказывает зависание.
- ps ранее показывал 186 потоков всего. Показатель %CPU из ps является усреднённым за время жизни процесса, а не мгновенным измерением.

**Атрибуция повторяющегося UDP socket**

ss -a -n -p -e сопоставил inode 102452485 с UDP listener 127.0.0.1:5355 процесса плагина. На него ссылались 34 FD. Это ожидаемое следствие реализации dns_server.rs, а не установленная утечка: serve_udp_with_peer() сохраняет исходный socket, создаёт один sender_socket через try_clone() и затем создаёт по копии для каждого UDP worker. При default udp_workers=32 получается 34 дескриптора одного listener (исходный + sender clone + 32 worker clones). Этот расход FD объяснён и сам по себе не является дефектом.

**Найденные в исходниках источники массового создания blocking HTTP clients**

Проверен исходный код ветки на commit 5234964bddafff4d0cb9172c9d524bb472c63998:

1. В rust-core/src/doh_client.rs структура ClientKey для PINNED_CLIENTS включает host, port, bootstrap_ip и точный timeout: Duration. При каждом новом ключе pinned_client() строит новый reqwest::blocking::Client; при создании клиента timeout и connect_timeout также задаются из переданного значения.
2. В rust-core/src/active_doh_service.rs в пути проверки Smart Hosts вычисляется остаточный remaining = timeout - started.elapsed(), после чего он передаётся в send_pinned_https_get_detailed(). Эта функция вызывает pinned_client() с переданным timeout. Поскольку остаток времени меняется от вызова к вызову, он создаёт множество различных ключей даже для того же endpoint и bootstrap IP. Это сильный, непосредственно подтверждённый кодом кандидат на причину роста числа blocking clients и потоков reqwest-interna.
3. Кэш PINNED_CLIENTS очищается целиком при достижении 256 записей (clients.clear()). Такой сброс может объяснять часть наблюдавшихся резких падений количества FD, но связь с конкретными волнами на VPS пока не доказана.
4. Отдельно send_dns_query_observed() в doh_client.rs каждый раз вызывает build_dns_client(), то есть создаёт свежий blocking client для cold probe path. Этот путь используется, в частности, через send_dns_query() из active_doh_probe_runner.rs. При частых endpoint probes это ещё один источник churn blocking clients.
5. Основной pooled DNS forwarding path использует async reqwest::Client и общий ASYNC_RUNTIME (один статический runtime с двумя worker threads), поэтому найденные места создания blocking clients не следует смешивать с async pool основного forwarding path.

**Вывод и границы доказанного**

Наблюдение большого числа потоков reqwest-interna, высокого числа eventpoll/eventfd и волнообразного FD count согласуется с массовым созданием blocking clients. В исходниках найдены два конкретных механизма такого создания: изменяющийся timeout в ключе PINNED_CLIENTS и новый blocking client на каждый cold DNS probe. Это сильная причинная гипотеза, подкреплённая конкретными call sites, но runtime-профилирование пока не доказало, какая доля каждого снимка FD/потоков приходится на каждый механизм.

**Предлагаемое исправление (реализовано; CI-приёмка выполняется):**

- Убрать динамический остаточный timeout из идентичности pooled client. Стабильный client должен переиспользоваться для одного endpoint/bootstrap IP; индивидуальный deadline запроса задавать на уровне request. При этом отдельно сохранить корректный ограниченный connect timeout и не ослабить исходные ограничения по времени.
- Для cold DNS probe path переиспользовать ограниченный набор blocking clients либо перевести probes на уже существующий async pooled path, если это сохраняет требуемую изоляцию и семантику probes.
- Не очищать весь client cache по достижении 256 записей без контроля активных ссылок и без политики ограниченного eviction; определить стабильный bounded key space.
- Добавить тесты на переиспользование клиента при разных request deadlines, ограниченность числа клиентов при повторных probes и отсутствие массового создания blocking workers.
- После исправления сравнить на VPS FD/потоки при сопоставимой нагрузке. Не увеличивать soft limit как замену исправлению жизненного цикла клиентов.

**Статус:** read-only диагностика FD выполнена; blocking HTTP client lifecycle исправлен в исходниках (стабильная identity, request-level timeout, bounded LRU и отдельный bounded pool cold DNS probes). Полный Rust Core CI выполняется; повторная VPS-валидация ещё не выполнена. VPS не изменялся.

**Статус:** исходная VPS-диагностика завершена; code remediation вынесена в §11.17. Runtime-профилирование после исправления остаётся отдельным шагом VPS-приёмки.

#### Повторная остановка daemon из-за исчерпания FD (21.12.2026, 04:21 UTC)

В последующем эпизоде на установленном плагине зафиксирована точная последовательность:

- 04:21:12 — `EVENT_SOCKET accept failed: No file descriptors available (os error 24)`.
- 04:21:12 — `LucX event socket: No file descriptors available (os error 24)`.
- 04:21:12 — daemon запросил остановку: `STOP requested because a worker exited: udp=false tcp=false http=false scheduler=false src_updater=false event_socket=true`.
- 04:21:12–04:21:18 — listeners, SRC updater и SmartDNS Prewarmer остановились; в 04:21:18 записано `STOP clean=true`.
- systemd в 04:21:18 сообщил `Deactivated successfully`. Это штатное завершение уже после того, как daemon сам запросил STOP из-за ошибки event_socket; запись systemd не означает, что первопричина была штатной командой остановки.

Таким образом, в этом эпизоде причина завершения установлена: process-wide исчерпание файловых дескрипторов (EMFILE) не позволило event socket выполнить `accept()`; ошибка worker-а привела к остановке daemon. Это не просто неизвестный `exit 1` из более ранних наблюдений.

**Инвентаризация установленного каталога плагина (21.12.2026, после остановки)**

Read-only `find` по `/usr/local/x-ui/bin/plugins/doh-health-monitor` подтвердил наличие **34 файлов**, общий размер каталога — **12 MB**. Все три исполняемых файла находятся в ожидаемом каталоге `bin/`:

- `bin/doh-health-monitor` — 5,842,376 bytes;
- `bin/doh-health-monitor-management-broker` — 647,976 bytes;
- `bin/doh-health-monitor-telegram-bot` — 5,010,640 bytes.

Следовательно, прежнее наблюдение об отсутствии sidecar binaries относилось к отдельному тестовому каталогу `/opt/doh-health-monitor-rust-test/bin/` и не описывает фактическое содержимое установленного каталога плагина. Для установленного пути их наличие подтверждено.

Также подтверждено, что `data/smart-hosts-src.txt` существует (33,653 bytes; mtime 04:04:43), а `plugin.log` существует (34,590 bytes; mtime 04:21:18). Первоначальное предположение об удалении этих файлов было ошибочным: проверялся не тот каталог. Файлы не были удалены.

Инвентаризация не доказывает отсутствие кратковременного удаления/пересоздания в прошлом; она фиксирует состояние после остановки. Никакие файлы или настройки VPS в ходе этой проверки не изменялись.

**Уточнённый вывод:** фактический trigger остановки в эпизоде 04:21 — EMFILE на event socket. Ранее найденные механизмы churn blocking HTTP clients (динамический timeout в ключе `PINNED_CLIENTS` и создание нового blocking client в cold DNS probe path) остаются сильными source-level кандидатами на чрезмерный FD расход, но их вклад в конкретное значение FD в момент 04:21 не измерен. Требуется исправить lifecycle/reuse blocking clients и повторить пассивное измерение FD под сопоставимой нагрузкой. До этого не повышать soft limit и не менять VPS.

**Статус:** повторный эпизод остановки классифицирован; отсутствие файлов опровергнуто; бинарники в установленном `bin/` подтверждены. Причина роста FD до исчерпания ещё не доказана runtime-профилированием. VPS не изменялся.

#### Итог VPS-приёмки

| Область | Результат |
|---|---|
| Установка sidecar binaries | Наличие бинарников в установленном `bin/` подтверждено последующей проверкой; первоначальное сообщение об их отсутствии было ошибочным |
| Daemon startup и healthz | Успешны при первоначальной проверке |
| SRC updater | Healthy, 2126 domains, 0 source errors |
| SmartDNS/ActiveDoH и Prewarmer | Degraded; endpoint недоступен, sentinel=0 |
| Quad DoH live path | Не подтверждён |
| Xray DNS policy | Port-53 → plugin rewrite настроен; пустой `dns-out.settings.rules` ожидаем при plugin-owned routing и не является дефектом |
| Web UI | FAIL: readiness token length mismatch |
| Telegram/Broker | FAIL: owner detection; фактический UID/GID не установлен |
| Client DNS smoke test | Ответ после timeout; маршрут через plugin не доказан |
| Lifecycle | Два exit 1 наблюдались, причина неизвестна; повторно не воспроизведены |

**Статус:** VPS-обкатка выявила один подтверждённый кодовый дефект Web UI readiness contract и несколько незавершённых интеграционных условий. Первоначальное сообщение об отсутствии sidecar binaries после установки отозвано: последующей проверкой их наличие в установленном `bin/` подтвердилось. End-to-end приёмка Quad DoH на VPS не пройдена: успешная маршрутизация non-SRC клиентского запроса через Xray и plugin не доказана. Повторный live-monitor тест не поймал отвала. Никакие исправления в рамках этой VPS диагностики не выполнялись.

**Остаётся проверить отдельно:** фактические UID/GID plugin binary и Telegram activation; доступность SmartDNS/ActiveDoH и Quad DoH upstream; маршрутизацию контрольного non-SRC QNAME с одновременным наблюдением DNS Runtime logs; сбор stderr transient service LucX и диагностику exit 1.



### 11.16. C5 — DHM initialization, dynamic DNS listener and advisory Xray policy (21.12.2026)

**Целевое решение**

- Не поддерживать миграцию старой конфигурационной схемы плагина. Новая установка получает `initialized: false`; `dns_listen_udp` и `dns_listen_tcp` отсутствуют (в runtime-модели — `None`), а не содержат фиктивный/зарезервированный порт.
- До инициализации daemon работает в setup-only состоянии: loopback HTTP `/healthz` и защищённый `/status` доступны для Plugin Manager, но DNS UDP/TCP listeners, DNS workers, SRC updater и ActiveDoH scheduler не запускаются. Это не позволяет панели считать процесс аварийным из-за отсутствующего DNS порта и не публикует фиктивный DNS listener.
- Пункт SSH-меню DHM «Инициализация плагина» предлагает автоматический выбор свободного порта либо ручной ввод. Проверяются оба транспорта на одном loopback-порту; конфигурация сохраняется через backup + атомарную замену, затем выполняется restart только через LucX-UI Plugin Manager.
- После restart DHM проверяет фактическое наличие UDP и TCP listeners. Если оба listener-а не поднялись, восстанавливает backup и возвращает процесс в setup-only состояние. Между закрытием probe-сокетов и bind daemon остаётся небольшая гонка за порт; post-start verification является обязательной.
- DNS listener и его порт управляются только DHM. Web UI показывает их состояние read-only и не предлагает менять эти поля.
- Panel API autostart helper не запускает плагин до `initialized: true`; после инициализации использует штатный Plugin Manager API.
- DHM не редактирует Xray config. После успешной инициализации он только выводит готовые фрагменты outbound и routing rule с выбранным `rewritePort`. В outbound должен быть хотя бы один `action=direct` с непустым `domain` array (например, в примере используется `geosite:habr`; оператор заменяет его на утверждённый набор Geosite/domain entries). Port-53 route: ровно одно глобальное `type=field`, `port=53`, `network=tcp,udp`, `outboundTag=dns-out`; правило ставится перед `geoip:private`. Встроенный Xray DNS должен иметь upstream в `dns.servers`, но plugin listener туда не добавляется.
- Xray policy checker остаётся read-only и advisory-only. Несоответствие routing rule, outbound rewrite, direct/domain rule, route order или `dns.servers` выводится как WARN и не блокирует daemon startup, DHM initialization или DNS forwarding. Отдельно проверяется runtime health самого плагина только когда он инициализирован; порт берётся из config, не из default `5355`.

**Внесено в текущую реализацию ветки**

- В Rust Config добавлено явное поле `initialized` и optional DNS listener addresses; defaults теперь не содержат DNS port.
- Daemon запускает HTTP-only setup mode при `initialized: false`; после инициализации требует обе DNS addresses.
- Rust plugin preflight распознаёт setup-only state и берёт порт из `config.json`.
- DHM SSH menu получил пункт инициализации с авто/ручным выбором, UDP/TCP probe, atomic config replacement, panel API restart, post-start listener check, rollback и выводом Xray snippets.
- Web UI больше не редактирует DNS listener fields; они представлены read-only. HTTP listener и прочие настройки остаются в обычной конфигурации.
- Xray checker переведён на динамический порт и advisory warnings; checker tests обновлены для неинициализированного состояния и несовпадения rewritePort.

**Результат CI-приёмки C5**

- Полный Rust Core workflow #3298 (50737472392), commit aa65591e2359cdb7d09929124a77dcc79c07f236: status=completed, conclusion=success.
- Успешны все jobs/steps: shell syntax и DHM menu contract; Rust/Telegram/broker format, tests и Clippy; сборка полного plugin ZIP; live Quad9 admission; Xray DNS integration checker; runtime CI isolation guard; Xray DNS → SmartDNS / Quad DoH E2E; upload verified plugin ZIP.
- C5 принят по CI. Отдельная проверка установки/инициализации на VPS ещё не выполнялась; VPS не изменялся.

### 11.17. FD/client lifecycle remediation (23.12.2026)

**Область работ**

Этот пункт продолжает диагностику §11.15. Подтверждённый runtime-факт — исчерпание process-wide FD (`EMFILE`) с остановкой daemon на ошибке `event_socket.accept()`. Найденные исходниками механизмы создания blocking HTTP clients являются конкретными источниками churn, но их доля в исторических пиках FD не была измерена; исправление этих механизмов не следует трактовать как доказательство единственной первопричины без повторного VPS-профилирования.

**План исправления**

1. Убрать request timeout из ключа `PINNED_CLIENTS`: идентичность клиента определяется только endpoint hostname/port и bootstrap IP.
2. Перенести индивидуальный deadline на каждый blocking request через `RequestBuilder::timeout(timeout)`; сохранить отдельный ограниченный connect timeout.
3. Заменить полную очистку pinned client map при достижении лимита на bounded LRU eviction. Удаление записи из cache не должно инвалидировать активный запрос, удерживающий `Arc<Client>`.
4. Заменить создание нового blocking client на каждый cold DNS probe на отдельный bounded reusable pool, keyed by endpoint/port/bootstrap IP; включить ограниченный idle connection reuse.
5. Добавить regression tests: reuse при разных request deadlines, изоляция разных bootstrap IP, LRU eviction без invalidation активного Arc, повторное использование cold-probe client и жёсткая граница размера pool.
6. Запустить полный Rust Core workflow, включая production ZIP, runtime E2E и host-state preservation.
7. После успешного CI выполнить отдельное read-only VPS сравнение FD/thread counts под сопоставимой нагрузкой. Не повышать soft `RLIMIT_NOFILE` и не менять VPS как часть этого исправления.

**Критерий завершения кода/CI:** blocking clients переиспользуются по стабильной endpoint identity; request deadlines не создают новые clients и продолжают ограничивать каждый запрос; оба blocking pools имеют фиксированную ёмкость и вытесняют только cache ownership, не активные `Arc` handles; полный Rust Core CI успешен.

**Результат реализации и CI (23.12.2026):**

- `PINNED_CLIENTS`: стабильный ключ hostname/port/bootstrap IP; request timeout удалён из identity.
- Blocking GET/POST задают индивидуальный deadline через `RequestBuilder::timeout(timeout)`; connect timeout ограничен отдельно.
- Полная очистка pinned cache заменена bounded LRU eviction с ёмкостью 256 записей. Вытеснение удаляет только cache ownership; активные запросы продолжают удерживать свой `Arc<Client>`.
- Cold DNS probe больше не создаёт новый blocking client на каждый вызов: используется отдельный bounded pool ёмкостью 64 клиента с ограниченным idle connection reuse.
- Добавлены regression tests на LRU eviction, сохранение активного `Arc`, reuse pinned client при стабильной endpoint identity, различие bootstrap IP и reuse cold-probe client.

**Полный Rust Core CI #3341:** [run 51334917869](https://github.com/agentnht/doh-health-monitor/actions/runs/51334917869) — `completed / success`, все 33 шага job успешны на code HEAD `83a6f841a136db1f09644018dd070901ea8710fc`.

- Rust Core: **442 passed, 0 failed, 1 ignored**.
- Telegram bot: 17 тестов; black-box integration suite прошёл.
- Management Broker: 13 тестов; Clippy прошёл.
- Live Quad9 admission: 1 test passed.
- Xray DNS checker, runtime isolation guard, Xray → SmartDNS/Quad DoH E2E и host-state preservation — успешны.
- Production plugin ZIP собран и проверен; artifact [doh-health-monitor-v3.2.0-linux-amd64](https://github.com/agentnht/doh-health-monitor/actions/runs/51334917869/artifacts/17663993649), SHA-256 `a2f07b18c65d92aa79b070cb3c0219deb08a230cb2628f947c9eee76999be42d`.

**Статус:** code remediation и полный Rust Core CI приняты. Повторное VPS измерение FD/thread counts под сопоставимой нагрузкой остаётся отдельным read-only этапом приёмки; оно не выполнялось. `RLIMIT_NOFILE` не повышался, VPS не изменялся.


### 11.18. Web UI readiness token contract remediation (23.12.2026)

**Подтверждённая причина (§11.15):** Rust create_webui_bootstrap_token() генерирует 32 случайных байта и кодирует их в lowercase hex, то есть выдаёт ровно 64 символа [0-9a-f]. SSH launcher в scripts/plugin-management.sh проверял readiness token как 43 символа [A-Za-z0-9_-]. Из-за этого корректная строка WEB_UI_READY port=<port> token=<token> отвергалась обоими shell parser-ами (parse_web_ui_ready_port и parse_web_ui_ready_token), после чего supervisor pipe закрывался и запуск Web UI прекращался.

**Исправление:**
- Оба readiness parser-а приведены к реальному producer contract: token должен состоять ровно из 64 lowercase hex символов ([0-9a-f]{64}).
- Формат генератора Rust и его 256-bit entropy не менялись; ослабление проверки до произвольной длины или общего URL-safe alphabet не вводилось.
- Добавлен scripts/test-webui-readiness-contract.sh, который source-ит реальный launcher и проверяет приём 64-символьного token, корректное извлечение port/token, отказ от старого 43-символьного формата, отказ от non-hex token обоими parser-ами и отказ от порта вне диапазона.
- Regression test подключён к Rust Core workflow: syntax validation, ShellCheck и отдельный исполняемый CI step Test Web UI readiness contract.

**Полный Rust Core CI #3345:** [run 51351200972](https://github.com/agentnht/doh-health-monitor/actions/runs/51351200972) — completed / success на code HEAD a4866e7e604011ccaada2327eff7cb780e7ceaa3. Все workflow steps завершились успешно; отдельный Web UI readiness regression step, ShellCheck, полный plugin ZIP build/test, runtime E2E и host-state preservation прошли.

- Production artifact: [doh-health-monitor-v3.2.0-linux-amd64](https://github.com/agentnht/doh-health-monitor/actions/runs/51351200972/artifacts/17671567233), SHA-256 6e1cfc9246ca809288680a7b4dcd4a0644d9bbc9eec58474d406c35625889fcf.

**Статус:** Web UI readiness code fix и полный Rust Core CI приняты. Повторный запуск Web UI на VPS сознательно отложен вместе с остальными VPS-проверками; VPS не изменялся в рамках этой работы.


### 11.19. Telegram/Broker activation: root:root plugin runtime identity (23.12.2026)

**Причина**

На VPS каталог плагина и DNS binary принадлежат `root:root`. Предыдущий activation contract требовал UID/GID binary строго больше нуля и отвергал корректную для данной установки root identity. Management Broker также явно запрещал `plugin_uid=0`. Следовательно, shell activation и Broker не поддерживали фактическую ownership model установленного plugin runtime.

**Принятое решение**

- DNS binary и plugin data directory должны принадлежать строго `root:root`; shell activation проверяет оба UID/GID как нулевые значения.
- Management Broker принимает только plugin runtime identity `UID=0, GID=0`, проверяет совпадение UID и GID как для binary, так и для data directory, и сохраняет проверки regular file/directory, отсутствие group/other write и защиту путей.
- Broker запускается от root и выполняет plugin management CLI с root identity. Ограничения на фиксированный набор операций, проверку Unix peer credentials (`SO_PEERCRED`), socket group/ACL, process-group timeout, защищённые root-owned host files и systemd sandboxing сохранены.
- Telegram Bot продолжает работать под отдельной непривилегированной системной учётной записью. Root используется только внутри Broker для выполнения разрешённых plugin CLI операций.
- Автоматический `chown` на VPS не выполнялся. Activation не меняет ownership установленных файлов.

**Regression coverage**

- Добавлена Rust unit test проверка root runtime identity: принимается только пара `0:0`; UID или GID, отличные от нуля, отклоняются.
- Обновлён `scripts/test-management-ui-contract.py`: проверяет root ownership contract в shell activation, UID/GID validation в Broker и проверку group ownership binary/data.
- В Rust Core workflow тест включён в существующий management contract step; broker formatting, tests и Clippy выполняются отдельно.

**Результат полного Rust Core CI #3351**

- [Run 51355701985](https://github.com/agentnht/doh-health-monitor/actions/runs/51355701985) — `completed / success`, code HEAD `e21cf4f5272f4cb8549ad9db426e4c2b0c94be1c`.
- Все 32 рабочих шага завершились успешно: shell validation/ShellCheck, Web UI readiness regression, unified management contract, Telegram bot tests и black-box integration, Broker formatting/tests/Clippy/build, полный production ZIP build/test, live Quad9 admission, Xray DNS checker, runtime isolation guard, Xray → SmartDNS/Quad DoH E2E, host-state preservation и artifact upload.
- Rust Core: **442 passed, 0 failed, 1 ignored**. Management Broker: **14 passed, 0 failed**.
- Production artifact: [doh-health-monitor-v3.2.0-linux-amd64](https://github.com/agentnht/doh-health-monitor/actions/runs/51355701985/artifacts/17671334601), SHA-256 `8700d6610d57e93d9bac19e243691effcf641b3537f5d74ccf9b0f6a5afcd82a`.

**Статус:** root:root activation contract исправлен и принят полным Rust Core CI. VPS не изменялся; повторная Telegram/Broker activation на VPS и проверка фактического ownership plugin data directory остаются отдельным эксплуатационным шагом.
