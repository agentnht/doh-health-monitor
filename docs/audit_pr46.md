# Аудит PR #46: код, runtime-пути и соответствие документации

- **Дата первичного аудита:** 2026-12-05
- **Репозиторий:** `agentnht/doh-health-monitor`
- **Ветка:** `feature/smart-hosts-builder-v3.2.0-pr46`
- **Проверенный commit кода:** `8b10953da0f936d7623ffa5b7b3f4b17bf48b91c`
- **PR:** [#46](https://github.com/agentnht/doh-health-monitor/pull/46)
- **Область:** production Go-код, интеграция DNS/ActiveDoH/SmartDNS/Smart Hosts Builder/Runtime cache, конфигурация, тесты, нормативные документы и последний CI для проверенного commit.

> Важно: §§1–8 фиксируют baseline первичного аудита на указанном commit. Исправления после аудита и их проверки отражены отдельно в §9; исходные findings сохранены, чтобы осталась трассируемость от проблемы к remediation.
>
> **Ретроспектива на 2026-12-07:** PR #46 был слит в `main` (merge commit `90dc0950208f4dbefbc660acd0dd58da3ea89dd4`). Stacked PR #49 был слит в ветку PR #48, PR #48 — в ветку PR #46; их итоговый код вошёл в `main` вместе с PR #46. PR #50 с финальными release notes также слит в `main`; итоговый `main` на момент обновления — `1897ca6351d67ce6bd321c5df862557e785e3d7f`, post-merge CI #2041 прошёл успешно. PR #47 закрыт без merge; его отдельный план сохранён в репозитории как исторический документ. Упоминания незакрытых PR/веток ниже отражают состояние на дату соответствующих этапов и не описывают текущее состояние репозитория.

## 1. Итог

**Общий результат: частичное соответствие документации; до устранения критичных расхождений нельзя считать PR полностью соответствующим целевой Runtime-семантике.**

Основной Builder pipeline реализован достаточно последовательно: импортирует каталоги доменов, нормализует их, сохраняет provenance, получает фактический IPv4 DoH-соединения через `httptrace.GotConn → Conn.RemoteAddr()`, отдельно проверяет сайт по pinned HTTPS и публикует полный Source. Source и Runtime Cache разделены; Builder не выполняет eager cache fill. AUTO-CACHE использует on-demand проверки, индивидуальные retry-состояния и ограниченный клиентский бюджет.

Проблемы находятся прежде всего на границах компонентов:

1. При промахе Smart Hosts или отсутствии пригодного base-адреса клиентский A-запрос может незаметно перейти в обычный QNAME-specific ActiveDoH и получить A-запись целевого сайта. Это противоречит требованию fail-closed.
2. SmartDNS и вспомогательный Builder admission helper допускают выбранный bootstrap IP без endpoint-specific probe, когда список probe-результатов пуст. Это противоречит правилу «только проверенный IP».
3. Результаты ActiveDoH probe cycle не имеют самостоятельной идентичности набора Checks. Изменение `tst-domen.txt` может оставить старые результаты формально пригодными для Builder.
4. ActiveDoH выполняет собственный набор сетевых проверок отдельно от Health Monitor и не использует `Check.QTypes` из конфигурации.
5. Типизированный per-domain `smartdns_fallback`, описанный Runtime Fallback контрактом, в текущем коде не реализован: при SmartDNS ON запрос просто получает глобальный ответ через SmartDNS handler.

Дополнительно найдены неиспользуемые в production части старой модели SmartDNS, оставшийся legacy URL-based источник Smart Hosts и провал текущего CI на двух замечаниях staticcheck.

## 2. Шкала приоритетов

- **P1 — блокирующее поведенческое расхождение:** может привести к выдаче ответа, который нормативный контракт запрещает, либо к нарушению безопасного отказа.
- **P2 — существенное архитектурное/корректностное расхождение:** влияет на актуальность результатов, семантику выбора, интеграцию или заявленную функциональность.
- **P3 — технический долг / качество:** не обязательно ломает текущий штатный путь, но оставляет мёртвые ветви, неполную проверку целостности или проблемы сопровождения.

## 3. Найденные проблемы

> **Исторический baseline аудита.** §§3–8 фиксируют состояние ветки на момент первичного аудита до remediation. Формулировки «не реализовано», «открыто» и результаты тестов в этих разделах относятся к тому baseline-снимку. Актуальное состояние после выполненных изменений, acceptance tests и CI следует читать в §9; он имеет приоритет над baseline findings.

### P1. Smart Hosts miss не закрывается безопасным отказом

**Код:** [main.go](../main.go), `Runtime.handleDNSWithDiagnosticMode`; [active_doh_dns.go](../active_doh_dns.go), `activeDoHDNSResponseWithOptions`; [smart_hosts.go](../smart_hosts.go), `resolveA`.

Текущая последовательность в обработчике:

1. проверяется ручной `local-hosts`;
2. при включённом Smart Hosts вызывается `resolveA`;
3. если `resolveA` не вернул готовый адрес, обработчик продолжает выполнение;
4. запрос уходит в `activeDoHDNSResponseWithOptions`;
5. при выключенном SmartDNS этот путь может переслать исходный QNAME в обычный ActiveDoH и вернуть A-запись запрошенного домена.

`resolveA` возвращает отсутствие ответа не только при отсутствии домена в Source, но и при sentinel `0.0.0.0`, отсутствии свежего адреса, незавершённой проверке, истечении 750 ms, retry cooldown или отказе операции. Во всех этих случаях код не формирует обязательный для Smart Hosts безопасный отказ.

**Почему это важно:** целевой контракт для сочетания Smart Hosts ON / SmartDNS OFF — только `base_verified`, иначе SERVFAIL. Переход на обычный DNS-ответ целевого сайта является запрещённым обходом этой политики.

**Документация:** [PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md](PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md), §2.7.3 и таблица §2.7.5; [SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md), §§5, 11, 14.

**Что требуется:** разделить обычный miss и diagnostic path; для обычного клиентского A-запроса при Smart Hosts ON после неуспешного поиска base-адреса разрешать только актуальный типизированный SmartDNS fallback, если он включён и проходит проверку идентичности. В противном случае возвращать SERVFAIL. Обычный QNAME-specific ActiveDoH не должен быть неявным fallback.

**Недостающие регрессионные сценарии:** Smart Hosts ON + SmartDNS OFF для неизвестного домена; sentinel `0.0.0.0`; нет source-кандидатов; все пары на cooldown; превышен 750 ms; cache write failure; disable/config generation change во время проверки. Во всех вариантах без разрешённого результата ожидается SERVFAIL, а не A-ответ сайта.

### P1. SmartDNS публикует непроверенный bootstrap IP при пустом списке probes

**Код:** [smartdns.go](../smartdns.go), `smartDNSBootstrapIPForFamily`; [smartdns_endpoint_test.go](../smartdns_endpoint_test.go).

В `smartDNSBootstrapIPForFamily` есть две ветви, разрешающие непроверенный адрес:

- если `selectedIP` является публичным и `len(probes) == 0`, функция возвращает его сразу;
- если выбранного адреса нет, но список probes пуст, функция может вернуть первый допустимый IP из `resolvedIPs`.

Обе ветви используют факт DNS-разрешения как замену успешной endpoint-specific HTTPS/DoH-проверке. При непустом списке probes код ведёт себя строже: выбирает только адрес с `Result == "ok"`, а при отсутствии успешных результатов возвращает пустой адрес.

**Почему это важно:** §10.12 и §13.1 общего DoH/SmartDNS контракта теперь прямо запрещают публиковать непроверенный bootstrap IP; при отсутствии успешной проверки и допустимого Last Known Good должен применяться безопасный отказ.

**Документация:** [DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md), §§10.12, 13.1 и аудит §15.5.

**Покрытие тестами:** `TestSmartDNSBootstrapAddressRequiresSuccessfulEndpointProbe` проверяет успешный выбранный IP, более быстрый успешный резервный IP и явный `Result = "error"`. Сценарий пустого `probes` отсутствует, поэтому оба обхода остаются незамеченными тестом.

**Что требуется:** удалить raw-bootstrap fallback. Адрес принимается только при соответствующем успешном endpoint-specific probe. Пустая история probes должна давать пустой результат; сохранение ранее опубликованного адреса допускается только отдельной LKG-логикой для того же selection generation и в пределах 30 минут. Добавить тесты для пустого списка при заполненном и пустом `selectedIP`, а также для `resolvedIPs` без probes.

### P2. Builder admission также допускает SelectedIP без probe history

**Код:** [smart_hosts_builder.go](../smart_hosts_builder.go), `smartHostsDoHSelectedIPv4`.

Функция сначала валидирует публичность `bootstrap.SelectedIP`. Если `LastProbe` непуст, она требует совпадающий IP с `Result == "ok"`; если `LastProbe` пуст, функция возвращает SelectedIP напрямую.

Это аналогичный по смыслу fail-open путь на границе допуска Upstream к Builder. В обычном успешном цикле ActiveDoH фактический DoH-запрос обычно приводит к заполнению probe state, но helper сам не гарантирует это предусловие.

**Документация:** [SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md), §6 и §6.1; общий контракт — §13.1 терминологического документа.

**Что требуется:** не считать отсутствие probe history доказательством проверки. Если контракт Builder требует именно endpoint-specific probe, helper должен возвращать пустой адрес без явного успешного результата. Добавить тест на пустой `LastProbe`.

### P2. Generation ActiveDoH не включает набор Checks

**Код:** [main.go](../main.go), `buildSnapshot`; [active_doh.go](../active_doh.go), `activeDoHConfigMatches`; [smart_hosts_builder.go](../smart_hosts_builder.go), `smartHostsWarmedDoHResolvers` и `smartHostsBuilderSnapshotMatches`.

`Snapshot.activeDoHGeneration` вычисляется по Upstreams, DoH URLs, bootstrap resolvers, Cache и LocalHosts. Конфигурация `Groups` и `Group.Checks` в fingerprint не включена. `activeDoHConfigMatches` сравнивает только этот generation.

При этом Builder получает завершённые результаты из `smartDNSCycle` и проверяет совпадение selection generation и ServerID. У самого набора результатов нет отдельной версии/отпечатка списка Checks. Поэтому после изменения `tst-domen.txt` старый cycle может оставаться формально совпадающим с текущим ActiveDoH selection. Проверка `smartHostsBuilderSnapshotMatches` защищает сборку от изменения Groups между её началом и концом, но не доказывает, что сохранённый `smartDNSCycle` был выполнен именно по текущему набору Checks.

Аналогичная проблема возникает при изменении параметров Check без смены DoH endpoint identity: Selector generation основан на Candidate identity/address set и config generation, но не на fingerprint проверок.

**Риск:** Builder может использовать результаты старых обязательных проверок для допуска Upstream к prewarm после редактирования контрольного списка или параметров проверок. Включение/выключение SmartDNS и IPv6 также влияет на probe plan, но эти параметры не входят в ActiveDoH generation.

**Документация:** [DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md), §§10, 15.4 и 17; [SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md), §§6–7.

**Что требуется:** ввести отдельный Checks/probe-plan generation или fingerprint, включающий нормализованные Groups/Checks и влияющие на probe plan переключатели. Записывать его в завершённый cycle и требовать совпадения при admission в Builder. При смене Checks инвалидировать старые результаты до нового полного цикла. Добавить reload-тест: изменяется Required, HTTPURL или QTypes, а Builder не использует старый cycle.

### P2. ActiveDoH игнорирует Check.QTypes

**Код:** [config_sources.go](../config_sources.go), `parseHealthChecks`; [main.go](../main.go), `runChecks`; [active_doh.go](../active_doh.go), `activeDoHProbePlanFor`, `probeActiveDoHDomain` и `lookupActiveDoHWebsiteIPs`.

Конфигурационный формат `tst-domen.txt` сохраняет `Check.QTypes`. Health Monitor использует этот набор (если он пуст — A и AAAA) и пытается выполнить указанные типы DNS-запросов. ActiveDoH вместо этого выбирает фиксированный набор A/AAAA в `activeDoHProbePlanFor`, исходя из SmartDNS и глобального IPv6 toggle. Конкретный `Check.QTypes` в ActiveDoH probe path не применяется.

Таким образом, одна и та же Check-конфигурация может иметь разные DNS-проверки в Health Monitor и ActiveDoH. Например, настройка только A или только AAAA не соблюдается ActiveDoH probe path.

**Документация:** общий терминологический контракт, §§5.2, 15.4.1 и 15.4.1.1, описывает QTypes как параметры Check и требует общий исполнитель, не меняющий критерии пригодности кандидата.

**Что требуется:** определить единый смысл списка QTypes (в текущем Health Monitor это набор альтернатив, где достаточно успешного ответа одного типа) и одинаково применять его в обоих контурах. Покрыть A-only, AAAA-only, несколько QTypes и конфигурацию с пустым значением.

### P2. Health Monitor и ActiveDoH имеют два независимых сетевых исполнителя Checks

**Код:** [main.go](../main.go), `monitorLoop/runChecks`; [active_doh.go](../active_doh.go), `runActiveDoHSelectionWithProbe/probeActiveDoHDomain`.

Health Monitor выполняет Checks с интервалом по умолчанию 25 минут. ActiveDoH отдельно делает DNS/HTTPS probe cycle каждые 5 минут. Это две серии сетевых обращений к тем же Upstream и контрольным доменам.

Семантика также не полностью совпадает:

- если у Check нет `HTTPURL`, Health Monitor выполняет DNS-проверку, а ActiveDoH строит `https://<domain>/` и делает pinned HTTPS-проверку сайта;
- если `HTTPURL` задан, механизмы проверки HTTP/HTTPS, набор допустимых адресов и сохраняемые результаты различаются;
- ActiveDoH сохраняет подробные адреса/latency сайта в `ProbeResult`, Health Monitor публикует агрегированный HealthEntry и ProbeStatus;
- ActiveDoH, как указано выше, отдельно трактует QTypes.

Это дублирует сетевую нагрузку и позволяет Health state и Selection policy одновременно оценивать один Upstream по разным результатам.

**Документация:** [DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md), §§15.4.1, 15.4.1.1, 15.4.2 и 15.4.3. Документ прямо помечает два цикла как текущее архитектурное расхождение и задаёт целевой общий CheckExecutor.

**Что требуется:** объединить сетевые операции в общий CheckExecutor, который один раз выполняет полный контракт пары Upstream + Check, обновляет Health state и передаёт тот же согласованный результат в Selector. Сохранить разные пороги Health Monitor и hysteresis Selector: это разные политики поверх общего наблюдения, а не повод запускать два probe цикла.

### P2. SmartDNS fallback не оформлен как типизированная per-domain Runtime cache запись

**Код:** [active_doh_dns.go](../active_doh_dns.go), `activeDoHDNSResponseWithOptions`; [main.go](../main.go), `handleDNSWithDiagnosticMode`; [smart_hosts.go](../smart_hosts.go).

При включённом SmartDNS `activeDoHDNSResponseWithOptions` сразу вызывает `smartDNSActiveIPResponse`. То есть для Smart Hosts miss глобальный SmartDNS ответ может быть возвращён клиенту, но он не записывается как отдельная per-domain запись `smartdns_fallback` с сохранённой идентичностью и generation.

Текущий Smart Hosts cache содержит базовые проверенные пары. В нём нет полноценного типизированного fallback, привязанного к `server_id`, `active_doh_generation`, `selection_generation` и IPv4. Не реализованы правила его повторной проверки при каждом использовании и приоритетная перепроверка базовой пары перед отдачей fallback cache hit.

**Документация:** [SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md), §§5–8, 11–13; [PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md](PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md), §2.7.4. Оба документа уже обозначают эту часть как целевой контракт, который текущим кодом ещё не реализован.

**Оценка:** это не утверждение, что глобальный SmartDNS ответ сейчас всегда неверен. Это незавершённая часть специфицированной модели per-domain fallback/cache и её invalidation semantics.

**Что требуется:** внедрить отдельный тип `smartdns_fallback`, сохранять полную identity, повторно валидировать актуальность ActiveDoH при каждом использовании, не допускать записи от старого selection generation и гарантировать, что base_verified имеет приоритет над fallback.

### P3. Старый SmartDNS address selector и cross-probe helper не подключены к production path

**Код:** [smartdns.go](../smartdns.go), `setSmartDNSActiveAddress`, `chooseSmartDNSAddress`, `bestSmartDNSAddress`; [smartdns_crossprobe.go](../smartdns_crossprobe.go), `crossProbeRequiredIPs`; тесты [smartdns_hysteresis_test.go](../smartdns_hysteresis_test.go) и [smartdns_patch_corrections_test.go](../smartdns_patch_corrections_test.go).

В текущем runtime после ActiveDoH selection вызывается `setSmartDNSActiveDoHEndpointAddress`, который выбирает IP из bootstrap/probe состояния самого DoH endpoint-а. Старый `setSmartDNSActiveAddress` не вызывается production path. Он выбирает адреса из `ProbeResult.Addresses`, то есть адреса контрольных сайтов, и применяет к ним отдельный hysteresis (2 цикла, 75%, 25 ms).

`crossProbeRequiredIPs` также реализован и имеет unit-тесты, но в production ActiveDoH cycle не вызывается. Он выполняет дополнительные проверки IP контрольных сайтов, а не IP DoH endpoint-а.

**Риск:** эти функции выглядят как действующая часть SmartDNS, поскольку находятся в production-пакетах и покрыты тестами. Но тесты доказывают поведение helper-ов, а не их интеграцию. Повторно подключать их к текущему endpoint-IP пути нельзя без отдельного архитектурного решения: они работают с другим типом IP.

**Документация:** [DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md), §10.13, корректно описывает это различие.

**Что требуется:** либо удалить старую ветку и тесты, если она больше не поддерживается, либо вынести её в явно обозначенный legacy/experimental слой. Не смешивать её с текущим endpoint-IP SmartDNS. Cross-probe helper не должен считаться включённой runtime-функцией только потому, что его unit-тест проходит.

### P3. Legacy URL-based Smart Hosts refresh оставлен в коде, но отключён в production

**Код:** [main.go](../main.go), инициализация `smartHosts.setExternalRefresh(false)`; [smart_hosts.go](../smart_hosts.go), `refreshLoop`, `refresh`, `publishSource`, `setSourceURL`.

Менеджер Smart Hosts всё ещё содержит прежний механизм периодического получения одного hosts-файла по `SmartHostsSourceURL`, ETag и отдельной публикации. Но production startup явно выключает external refresh; обновление каталога теперь принадлежит Builder. Поле `SmartHostsSourceURL` остаётся в Config, получает default и проходит validation, хотя для нового Builder pipeline это не основной источник.

Это не полностью мёртвый код: отдельные методы и ветви остаются используемыми тестами/совместимостью. Но в штатном production lifecycle это второй, неактивный способ обновления Source, который усложняет понимание владения данными.

**Что требуется:** принять явное решение о backward compatibility. Если старый URL-based режим окончательно снят, удалить его код и связанные конфигурационные поля/тесты согласованно. Если он должен остаться для старых конфигураций, описать точный режим включения и тестировать переключение владельца Source. Не включать его параллельно с Builder.

### P3. Builder сохраняет ContentHash, но не использует его для проверки локального snapshot

**Код:** [smart_hosts_builder.go](../smart_hosts_builder.go), `refreshSource`, `smartHostsBuilderFingerprint`, состояние `SourceFiles.ContentHash`.

При неизменившемся SHA удалённого файла Builder читает сохранённый локальный snapshot и проверяет, что его формат разбирается. Сохранённый `ContentHash` при этом не сравнивается с фактически прочитанными байтами. Fingerprint сборки строится на commit SHA файлов и resolver IP, а не на проверенном хеше локального snapshot.

**Риск:** локально изменённый, но синтаксически допустимый snapshot может быть принят как содержимое прежнего удалённого commit, пока commit SHA не изменится. Это прежде всего защита от локальной порчи/подмены данных, а не удалённая атака.

**Что требуется:** вычислять hash прочитанного snapshot и сверять его с сохранённым `ContentHash`; при несовпадении повторно загружать содержимое по подтверждённому commit SHA и обновлять snapshot только после валидации. Добавить тест изменения валидного локального hosts-файла при неизменном remote commit SHA.

### P2. Текущий CI не зелёный: staticcheck выдаёт ST1005

**Проверка:** GitHub Actions [CI run #1847](https://github.com/agentnht/doh-health-monitor/actions/runs/47530088891) для проверенного commit `8b10953...`.

Успешно завершились:
- проверка зависимостей и tidy;
- gofmt;
- проверка release metadata;
- shell/Web UI syntax checks;
- `go vet ./...`;
- Go tests и critical-path coverage;
- race detector;
- DNS fuzz smoke tests;
- benchmark smoke tests.

**Завершившийся с ошибкой шаг:** `staticcheck`. Сообщения:
- `smart_hosts.go:808:10: error strings should not be capitalized (ST1005)`;
- `smart_hosts.go:819:11: error strings should not be capitalized (ST1005)`.

Из-за этого шага `govulncheck`, Linux amd64 build и загрузка test artifact были пропущены. Следовательно, нельзя считать, что весь CI pipeline для проверенного commit завершился успешно. Сам файл отчёта после аудита будет новым commit; этот статус относится именно к указанному SHA кода.

## 4. Что соответствует документации

Проверенные участки, которые в целом согласованы с текущими спецификациями:

### Smart Hosts Builder

- Режимы multi-source и RussiaFancyLists разделены; multi-source использует восемь файловых источников, а не смешивает альтернативный RussiaFancyLists с основным набором.
- Импортируемые hosts IP используются для распознавания формата строки, но не переносятся в Source как готовые назначения.
- Доменный каталог сохраняет домены, даже если prewarm не дал адресов; отсутствие кандидатов сериализуется sentinel `0.0.0.0`.
- Сохраняется provenance домена по источникам; временная недоступность источника не считается намеренным удалением его доменов.
- Builder допускает несколько UpstreamRuntime из завершённого ActiveDoH cycle, если их обязательные Checks прошли; это рабочий пул для Builder, а не несколько глобально активных ActiveDoH серверов.
- Фактический IPv4 DoH-соединения берётся через `httptrace.GotConn → Conn.RemoteAddr()`; A-адрес сайта используется только как pinned destination HTTPS-проверки сайта.
- Source публикуется атомарно; обновление Source очищает Runtime Cache, увеличивает source generation и отменяет in-flight операции старого поколения.
- При отсутствии допущенных resolver-ов Builder способен опубликовать каталог с sentinel, не подменяя отсутствие prewarm ошибкой импорта.

### AUTO-CACHE и жизненный цикл

- Builder не заполняет Runtime Cache заранее; cache пополняется при клиентском запросе.
- В Runtime проверяется свежесть конкретной пары domain/IP; после перезапуска in-memory состояния проверки сбрасываются, сохранённый cache address требует повторной проверки.
- On-demand проверки имеют ограниченный 750 ms клиентский budget; незавершённые операции могут продолжиться в фоне.
- Для одного домена операции объединяются, сетевые проверки ограничены общим semaphore.
- Трёхчасовой cache-only refresh обходит только пары, уже присутствующие в Runtime Cache; он не расширяет Source и не подогревает все домены каталога.
- Disable отменяет операции и блокирует позднюю публикацию; Builder migration выполняется до запуска DNS listeners.

### ActiveDoH и DNS forwarding

- Selector реализует sticky selection, подтверждение Required failure в двух циклах, MinimumHold/SwitchCooldown и аварийное снятие выбора при полной потере успешных проверок.
- Forwarding path привязывает TLS SNI к hostname, а dial — к проверенному bootstrap IP; выполняет валидацию DNS response и проверяет generation перед возвратом результата.
- Request-level fallback на другой здоровый Upstream не меняет sticky global selection.
- SmartDNS в основном path использует IP самого выбранного DoH endpoint-а, а не A-адрес контрольного сайта; состояние связывается с selection generation, LKG ограничен 30 минутами.

Эти положительные результаты не отменяют findings из §3: они описывают локально корректные части, но не доказывают соответствие сквозного клиентского поведения всем нормативным контрактам.

## 5. Мёртвый, дублирующий и требующий решения код

| Участок | Наблюдение | Рекомендация |
|---|---|---|
| `setSmartDNSActiveAddress` и address hysteresis helpers | Удалены из production-файла вместе с отдельными тестами; текущий endpoint-IP путь оставлен единственным | Выполнено Не возвращать selector, основанный на IP контрольных сайтов |
| `crossProbeRequiredIPs` | Остаётся не вызываемым production helper, явно помечен legacy/experimental; тесты проверяют только helper | Изолировано Не считать runtime-функцией; удалять отдельным решением, если не появится owner |
| URL-based manager `refreshLoop/refresh/publishSource` | Сохранён для совместимости, но `externalRefresh` теперь false по умолчанию; включается явно | Изолировано Builder остаётся единственным production owner Source |
| `SmartHostsSourceURL` | Поле/default/validation сохранены для чтения старых конфигов; помечено legacy compatibility only | Совместимость Не использовать как активный production source |
| `ContentHash` в Builder state | Байты snapshot сверяются с сохранённым SHA-256; при mismatch/missing hash требуется повторная загрузка | Исправлено Есть regression test на синтаксически валидное tampering |
| Health Monitor и ActiveDoH probes | Общий `checkExecutor.Execute` выполняет DNS + pinned HTTPS один раз на Upstream/domain; один набор результатов обновляет Health и Selector | Исправлено Раздельные Health thresholds и Selector policies сохранены |
| `Check.QTypes` в ActiveDoH | Настроенные QTypes исполняются; explicit list authoritative, пустой default зависит от режима SmartDNS/IPv6, duplicate domains объединяют QTypes | Исправлено A-only, AAAA-only, multiple/default и IPv4-only semantics покрыты tests |

Не следует удалять helper только на основании отсутствия прямого вызова в одном файле: перед cleanup нужно проверить все build tags, интерфейсы, CLI/Web UI, тестовые seams и legacy migration. В этом отчёте «неиспользуемый» означает отсутствие вызова в проверенном штатном production path, а не отсутствие символа в тестах.

## 6. Рекомендуемый порядок исправлений

1. **P1 fail-closed и typed fallback — реализовано:** при Smart Hosts ON запрещён неявный QNAME forwarding; при SmartDNS ON miss может использовать только валидный per-domain typed fallback с полной identity, иначе SERVFAIL; при SmartDNS OFF остаётся только base_verified или SERVFAIL. SmartDNS raw bootstrap bypass также удалён.
2. **Checks/probe-plan generation — исправлено:** generation включает Groups/Checks, QTypes, SmartDNS и IPv6; старый snapshot после изменения inputs отклоняется.
3. **Общий CheckExecutor — реализован:** Health Monitor и ActiveDoHSelector получают один массив результатов от единственного DNS/HTTPS execution cycle; Health thresholds и Selector hysteresis остаются раздельными.
4. **Check.QTypes — реализовано:** explicit configured QTypes исполняются, empty default и IPv4-only policy согласованы; результат auxiliary pin lookup не подменяет DNS success/failure настроенного QTYPE.
5. **Legacy cleanup — в основном выполнено:** старый control-site address selector удалён; cross-probe явно изолирован; URL poller выключен по умолчанию и оставлен только как явный compatibility mode; SmartHostsSourceURL сохранён для чтения старых config.
6. **Quality — исправления внесены, pipeline ожидает подтверждения:** ContentHash validation добавлен, оба ST1005 error strings исправлены. Требуется полный CI с govulncheck и Linux build; см. §9.

## 7. Проверенные тесты и ограничения аудита

В коде просмотрены ключевые production-пути и связанные тесты: ActiveDoH selection/forwarding, SmartDNS endpoint/LKG/status, Smart Hosts Builder, Source publication, Runtime Cache, migration/reload и selector. Проверялись не только определения функций, но и точки их вызова в startup, reload, DNS handler и ActiveDoH cycle.

Подтверждённый автоматический результат — workflow CI для commit `8b10953...` (см. §3). В данной среде отдельный локальный запуск Go test suite не выполнялся; результаты успешных тестов и race detector взяты из лога этого GitHub Actions run. Реальный сетевой прогон по всем внешним источникам и целевым доменам на пользовательском VPS не выполнялся. Содержимое внешних источников в реальном времени не перепроверялось: предмет аудита — код и документация зафиксированной ветки, а не актуальность самих внешних каталогов.

Аудит является глубоким статическим review основных сквозных путей PR #46 и выявленных интеграционных рисков, но не заменяет эксплуатационное тестирование в панели/Xray/Geosite и на пользовательском сервере.

## 8. Состояние PR

На момент фиксации аудита PR #46 оставался открытым и не слитым в `main`. Этот отчёт добавляется только в feature-ветку. В рамках аудита production Go-код, `main`, настройки auto-merge, tags и releases не изменялись.

## 9. Remediation после первичного аудита

**Ветка:** `feature/smart-hosts-builder-v3.2.0-pr46`  
**Основа:** §§1–8 этого отчёта, а также нормативный [архитектурный индекс](PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md).

### 9.1. Исправления в production code

| Finding | Изменение | Внешний инвариант |
|---|---|---|
| P1 SmartDNS raw bootstrap bypass | `smartDNSBootstrapIPForFamily` принимает только SelectedIP + LastProbe + family; сырые `ResolvedIPs`/Candidate IP исключены из fallback | Публикуется только точный IP с `Result=ok`; empty LastProbe/нет успешных probe → пусто, далее только допустимый LKG или SERVFAIL/NODATA |
| P1 Smart Hosts miss → QNAME forwarding | Клиентский A handler при Smart Hosts ON завершает miss/failure SERVFAIL вместо обычного ActiveDoH forwarding | Sentinel, absent domain, нет кандидата/manager/lease и timeout не превращаются в обычную A-запись сайта |
| Builder endpoint admission | `smartHostsDoHSelectedIPv4` требует matching `LastProbe.Result=ok`; пустая история запрещает допуск | Builder не использует непроверенный endpoint bootstrap |
| Stale Checks/probe plan | `activeDoHGeneration` включает Groups/Checks, QTypes, SmartDNS и IPv6 | Изменение набора Checks/probe inputs делает старый ActiveDoH snapshot несовместимым |
| Общий CheckExecutor | Добавлен `checkExecutor.Execute`; DNS/HTTPS Check выполняется один раз на пару Upstream + normalized domain, результат используется Health Monitor и ActiveDoHSelector | Health и Selector не запускают два независимых одинаковых набора сетевых проб |
| Check.QTypes | ActiveDoH использует настроенные QTypes, dedup/merge для повторяющихся доменов, default A+AAAA и IPv4-only policy только для implicit default | A-only, AAAA-only, multiple QTypes и defaults проверяются непосредственно на реальном DNS executor path |
| Typed SmartDNS fallback | Добавлен versioned Runtime cache v2 с отдельными `base_verified` и `smartdns_fallback`, полной selection identity и атомарным сохранением | Fallback per-QNAME не смешивается с Source; базовый адрес имеет безусловный приоритет |
| Fallback lifecycle | DNS A handler проверяет fallback при base miss, использует cache hit без 750 ms ожидания, перепроверяет identity и base перед публикацией | Stale server/config/selection/IP не выдаётся; без текущего SmartDNS endpoint — SERVFAIL |
| ContentHash | Snapshot hash пересчитывается и сравнивается с сохранённым ContentHash; повреждённый или старый snapshot повторно загружается по подтверждённому commit SHA | Локальная валидная по формату подмена snapshot не принимается под старым remote commit |
| Мёртвый SmartDNS selector | Удалён старый selector контрольных IP и его изолированные hysteresis tests | Не остаётся второго набора функций, похожего на production SmartDNS, но использующего другой тип IP |
| Cross-probe helper | Явно помечен legacy/experimental и неинтегрированным | Unit test helper не трактуется как доказательство runtime-интеграции |
| Старый URL Source poller | По умолчанию disabled; explicit opt-in только для compatibility/tests; комментарии фиксируют Builder как единственного production owner | В штатном lifecycle два конкурирующих Source owner не запускаются |
| Staticcheck ST1005 | Два сообщения об ошибке приведены к lower-case | Исправлены оба исходных замечания staticcheck |

### 9.2. Добавленные регрессионные проверки



- `smartdns_endpoint_test.go`: SelectedIP + пустой LastProbe → no address; пустой SelectedIP + пустой LastProbe → no address; candidate IPv4 не публикуется без endpoint probe.
- `smart_hosts_builder_test.go`: Builder rejects selected endpoint при пустом LastProbe; синтаксически корректное изменение локального snapshot при неизменном remote commit приводит к повторной загрузке оригинального содержимого.
- `smart_hosts_test.go`: при здоровом ActiveDoH selection Smart Hosts miss возвращает SERVFAIL и не вызывает ActiveDoH forwarder; отсутствие manager также даёт SERVFAIL; legacy URL poller выключен по умолчанию и тестируется только через explicit opt-in.
- `active_doh_generation_test.go`: изменение check domain, Check.QTypes или probe-plan toggle меняет ActiveDoH generation; старый snapshot отвергается после изменения Checks.
- `active_doh_test.go`: A-only, AAAA-only, multiple/deduplicated и empty/default QTypes; явный AAAA при IPv4-only SmartDNS; merge повторных checks; один CheckExecutor result обновляет Health и ActiveDoHSelector; cadence shared cycle.
- `smart_hosts_test.go`: typed cache round-trip, раздельные base/fallback секции, legacy migration, full identity invalidation по каждому полю, persistence/reload, запись fallback для QNAME вне Source, base замещает fallback, ошибки записи cache, быстрый fallback cache hit без 750 ms ожидания и end-to-end DNS A response через текущую SmartDNS identity.

### 9.3. Статус нормативного контракта после реализации

| Контракт | Статус после изменений |
|---|---|
| SmartDNS: только endpoint IP с успешным probe, safe failure, same-generation LKG | Исправление внесено; regression tests сохранены |
| Smart Hosts: нет неявного QNAME forwarding при miss | Fail-closed реализован; клиентский A path не возвращается к A-записи сайта |
| Builder: допуск только проверенного DoH endpoint | Исправление внесено; regression tests сохранены |
| Checks/probe-plan generation | Generation включает домены, QTypes, SmartDNS и IPv6; stale snapshots отклоняются |
| Общий CheckExecutor | Реализован: одна сеть-проба на Upstream + normalized Check; Health и Selector потребляют один ProbeResult |
| ActiveDoH соблюдает Check.QTypes | Реализовано: explicit QTypes, default semantics, duplicate merge и SmartDNS IPv4-only ограничения покрыты tests |
| Typed per-domain `smartdns_fallback` | Реализовано в cache v2: server/config/selection/IP identity, validation, persistence/reload и invalidation |
| Base/fallback priority | Реализован: base_verified всегда побеждает, успешная base-проверка удаляет fallback; fallback cache hit не ждёт 750 ms |
| Legacy selectors / source refresh ownership | Удалено или безопасно изолировано; legacy config сохранён для совместимости |
| ContentHash и staticcheck findings | Исправления внесены; regression tests включены в полный CI |

### 9.4. Проверки CI и ограничения

GitHub Actions PR workflow [#1929](https://github.com/agentnht/doh-health-monitor/actions/runs/47550826979) завершился со статусом **success** на точном code SHA `546dd963988f5bc0813d291cc6d12077c5e96991`. Успешно завершились dependency verification, `go mod tidy`, gofmt, release metadata, shell/Web UI и plugin-management checks, `go vet ./...`, `go test ./...` с coverage, critical-path coverage, `go test -race ./...`, DNS fuzz smoke, DNS resilience benchmark smoke, staticcheck, govulncheck, Linux amd64 test-package build и upload-artifact.

Workflow [#1930](https://github.com/agentnht/doh-health-monitor/actions/runs/47550928292) также завершился **success** на commit `28918acfd09e5878fe0128a6714df22c050e5f67`; он содержит тот же Go code, что #1929, и обновлённый терминологический spec. Сравнение blob SHA подтверждает, что Go-файлы `main.go`, `active_doh.go`, `smart_hosts.go`, `smart_hosts_fallback.go`, `smart_hosts_test.go`, `active_doh_test.go`, `internal/activedoh/selector.go` и `smartdns.go` не менялись после code SHA #1929. Более поздние commits в этой feature-ветке изменяли только README и документацию.

Предыдущий workflow [#1864, attempt 2](https://github.com/agentnht/doh-health-monitor/actions/runs/47534089458) относится к baseline remediation на SHA `93661f297be6215cf0c9a2de0ff4ae13addc8682` и не используется как доказательство текущей реализации.

Отдельный локальный запуск Go toolchain в этой среде не выполнялся — проверки выполнены GitHub Actions. Реальный сетевой прогон всех внешних источников и доменов на пользовательском VPS остаётся эксплуатационным тестом вне CI. Успех CI подтверждает тесты и сборку контролируемого окружения, но не заменяет такой эксплуатационный прогон.

**Оценка закрытия:** ранее открытые блоки — общий CheckExecutor, применение Check.QTypes в ActiveDoH и typed per-domain SmartDNS fallback — реализованы в feature-ветке и покрыты acceptance/regression tests из §9.2. PR #46 остаётся открытым; merge не выполнялся.


## 10. Security/reliability follow-up — stacked PR #48

The independent runtime/security audit findings L6, L4, L1, L7 and L8 are addressed in stacked PR [#48](https://github.com/agentnht/doh-health-monitor/pull/48), based on the exact head of PR #46. The historical PR #47 is a closed Builder-plan PR and is not reused.

| Finding | Remediation | Regression evidence |
|---|---|---|
| L6 — diagnostic shell script trust / TOCTOU | Open the approved script once with `O_NOFOLLOW`; validate the opened descriptor as a regular file owned by root or the plugin user, reject group/world-writable files and enforce a 1 MiB bound; execute the already-open descriptor via `bash /dev/fd/3`. | `webui_admin_security_test.go`: trusted regular file accepted; symlink, non-regular file and group-writable file rejected. |
| L4 — Unix event socket permission race | Apply restrictive umask before bind during single-threaded startup, so the socket is created private rather than chmodded after it becomes visible. Verify the resulting socket is private. | `event_socket_security_test.go`: socket exists as a Unix socket with mode 0600 and accepts a local connection. |
| L1 — config reload based only on mtime ordering | Snapshot the config file's SHA-256 and compare content fingerprints; a restored or equal mtime no longer hides a content change. | `config_fingerprint_test.go`: changed config content with the original mtime produces a different fingerprint. |
| L7 — manual reload lock release paths | Scope each reload transaction in a closure and defer an idempotent release for both the file lock and process mutex; existing early exits remain explicit but cannot leak the lock. | Full reload integration tests and race detector. |
| L8 — unbounded DNS singleflight follower wait | Bound follower wait by configured DNS query timeout (5 s fallback when unavailable); timeout returns SERVFAIL without running a duplicate upstream operation. | `dns_flight_test.go`: follower timeout, SERVFAIL and leader completion. |

The stacked PR must pass the complete CI workflow on its exact head before being considered ready. Its base is `feature/smart-hosts-builder-v3.2.0-pr46`; neither `main` nor PR #46 is modified by this follow-up. Merge, auto-merge, tag and release remain unauthorized without separate explicit approval.


## 11. DNS cache, local-hosts and Web UI lifecycle follow-up — stacked PR #49

Stacked PR [#49](https://github.com/agentnht/doh-health-monitor/pull/49) starts from PR #48's exact head and contains these remediations:

| Finding | Remediation | Regression evidence |
|---|---|---|
| L2 — DNS cache key includes wire-level variations | Cache key ignores transaction ID, normalizes ASCII QNAME case, and strips only EDNS Padding option 12 from OPT RDATA. DNS COOKIE, ECS, DO/CD, QTYPE/QCLASS and remaining query bytes remain significant. Cache hits and singleflight followers receive their own transaction ID and QNAME casing. | `dns_cache_key_test.go`: equivalent case/padding queries share keys; COOKIE/ECS/DO/CD/QTYPE remain distinct; cache hit restores case/ID; malformed/short packets do not panic. |
| L3 — MinTTL meaning and mismatch | `MinTTL` is an admission threshold: responses whose minimum RR TTL is lower are not cached; TTL is never raised. Removed an ActiveDoH path override that bypassed the configured threshold. README and UI label now state the actual meaning; default/example are 5 seconds. | `dns_cache_monitor_test.go` and `active_doh_servfail_cache_test.go`: below/at/above threshold behavior in ordinary cache and real ActiveDoH DNS response path. |
| L9 — duplicate cache insertion code | `cachePut` and fixed-TTL transient responses now use the same bounded `cacheStoreWithTTL` path; policy-specific TTL decisions stay in their respective callers. | Existing ordinary-cache and transient SERVFAIL tests plus the full test suite. |
| L10 — deep nested DNS handler | Extracted Smart Hosts A-query handling from the top-level DNS handler and centralized the repeated leased base-response path, retaining generation/fallback revalidation and publication under the manager lease. | Existing Smart Hosts Runtime and DNS integration regression tests. |
| L11 — underscore DNS service labels | `local-hosts.txt` accepts leading-underscore service labels; remote Smart Hosts catalogs retain strict hostname validation. | `config_sources_test.go`: `_dmarc`, `_acme-challenge`, `_sip._tcp` accepted only by local-hosts policy; malformed labels rejected. |
| L12 — Web UI session lifecycle | Bootstrap now rotates to a new random session token, the cookie expires after 8 hours, session authorization checks server-side expiry/current token, and POST logout revokes the token and expires the cookie. | `webui_test.go`: rotated expiring cookie, authenticated session, logout/replay rejection and expired-token rejection. |
| L14 — zero-coverage runtime and probe paths | Added deterministic positive/error-path tests for `monitorLoop`/`runChecks`, `probeDoHIP`, `probeSmartHostsHTTPS`, `probeSmartHostsDoH`, `startEventSocket`, `runWebUI` and `geminiProbe`. The coverage gate requires every named production entry point to exceed the configured threshold. | `dns_cache_monitor_test.go`; `audit_remaining_coverage_test.go`; `event_socket_security_test.go`; `webui_test.go`; `scripts/check-critical-coverage.sh`. The exact-head CI #2032 passed Go tests, coverage gate and all remaining workflow stages. |

**L13 — LICENSE is intentionally not changed.** Adding a license file creates a legal grant and cannot be selected by implementation preference. The repository owner must choose the intended license; no license terms are inferred or invented by this PR.

На момент подготовки stacked PR #49 его base-веткой была `feature/audit-pr47-security-reliability`; PR #48 тогда оставался открытым. Впоследствии PR #49 был слит в PR #48, а PR #48 — в PR #46; оба набора изменений вошли в `main` через merge PR #46. Этот абзац описывает историческую последовательность, а не текущее состояние веток.
