# Архитектура плагина и соответствие кода спецификациям

**Назначение:** единая точка входа в архитектурную документацию плагина и карта соответствия между документированными контрактами, исходным кодом и тестами.

**Область применения:** весь doh-health-monitor. Для PR #46 дополнительно действует явно ограниченный объём Smart Hosts: клиентские DNS-запросы типа A и IPv4.

> Этот документ — обязательная карта архитектурных источников. Перед изменением кода разработчик должен определить затрагиваемый контракт по этой карте, прочитать соответствующую спецификацию и проверить связанные тесты. Название Go-типа, комментарий в коде или текущее случайное поведение функции не могут молча переопределить документированный контракт.

## 1. Как пользоваться этим документом

Этот файл объединяет ссылки на документы, описывающие работу плагина, указывает назначение каждого документа и устанавливает правила соответствия кода.

Он не дублирует целиком каждую спецификацию. Детальные требования находятся в профильных документах ниже. Этот индекс определяет:
1. какой документ отвечает за конкретную часть поведения;
2. какие документы являются нормативными, а какие — справочными или историческими;
3. какие компоненты кода реализуют соответствующие контракты;
4. как разрешать противоречия и как обновлять документацию вместе с кодом и тестами.

## 2. Иерархия документов и сила требований

### 2.1. Нормативные архитектурные спецификации

Следующие документы задают требования к поведению соответствующих подсистем. Код и тесты должны им соответствовать.

| Документ | За что отвечает | Нормативный охват |
|---|---|---|
| [Терминология DoH servers, ActiveDoH и Upstream](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md) | Единые определения списка DoH-серверов, DoH-кандидата, провайдера, HTTPS endpoint, bootstrap resolver, bootstrap IPv4, фактического RemoteAddr, Upstream-групп и глобального ActiveDoH selection | Обязательный словарь терминов для всей архитектуры; термины нельзя переопределять в профильных документах |
| [SmartDNS Mode 1 — контракт глобального IP-ответа](SMARTDNS-MODE1-SPEC.md) | Входные списки режима (`id;url` и `tst-domen.txt`), ограничения проверок и допусков Mode 1, получение адреса выбранного ActiveDoH endpoint-а, глобальный DNS-ответ A/AAAA и поведение при отсутствии пригодного адреса | Нормативный контракт именно режима SmartDNS Mode 1. Глобальный выбор ActiveDoH и значения его сущностей определяются терминологией; per-domain Source/Runtime Cache и применение SmartDNS как fallback для Smart Hosts определяются отдельными Smart Hosts спецификациями |
| [Smart Hosts Multi-Source Builder](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md) | Источники доменов, полный объединённый каталог, подогрев DoH-кандидатов, фиксация фактического RemoteAddr, HTTPS-проверка целевого сайта и публикация доменов с кандидатами либо sentinel `0.0.0.0` | Нормативный контракт Builder и формата/смысла Source в PR #46 |
| [Smart Hosts AUTO-CACHE Runtime](SMART-HOSTS-AUTO-CACHE-PLAN.md) | Жизненный цикл Runtime Cache базовых пар: on-demand проверки, per-IP freshness/retry, singleflight, 750 ms budget, ограничение параллелизма и периодический cache-only refresh | Нормативный контракт AUTO-CACHE; Source поступает от Builder, а сам AUTO-CACHE не импортирует внешние списки и не строит Source |
| [Smart Hosts Runtime и SmartDNS fallback](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md) | Политика клиентского A-ответа: local-hosts, base_verified vs smartdns_fallback, identity fallback, typed cache schema/migration, поколения и ошибки | Нормативный целевой контракт Runtime response и fallback; механика freshness/retry базовых пар делегирована AUTO-CACHE Runtime spec |

Если изменение затрагивает больше одной подсистемы, должны быть прочитаны все соответствующие нормативные документы. Например, изменение происхождения IP базовой пары затрагивает как минимум словарь терминов, Builder spec, AUTO-CACHE Runtime spec и Runtime semantics.

### 2.2. Операционная и пользовательская документация

| Документ | Назначение | Как использовать |
|---|---|---|
| [README](../README.md) | Назначение плагина, установка, конфигурация, эксплуатация, диагностика и обзор основных режимов | Основной операторский вход в проект. Краткое описание не заменяет профильную спецификацию |
| [Web UI и управление плагином](PLUGIN-MANAGEMENT-UI.md) | Страницы Web UI, редактируемые файлы, API, диагностика, отображение ActiveDoH и групп Health Monitor | Нормативен для описанного пользовательского интерфейса и административных операций; архитектурные DNS-контракты определяются профильными спецификациями |
| [Общая схема архитектуры](architecture.svg) | Визуальное представление основных частей плагина | Иллюстрация. Если схема расходится с нормативной спецификацией, приоритет у текста спецификации; схему нужно исправить |
| [Схема Smart Hosts](smart-hosts.svg) | Визуальное представление потока Smart Hosts | Иллюстрация. Не заменяет Builder spec и Runtime semantics |

### 2.3. Разделение ответственности между ActiveDoH, SmartDNS и Smart Hosts

Документы описывают связанные, но самостоятельные слои. Они используют общий словарь, однако не подменяют друг друга:

| Документ / спецификация | Единственный владелец ответственности | Что не должно дублироваться или переопределяться в других документах |
|---|---|---|
| [Терминология DoH / ActiveDoH / Upstream](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md) | Общие определения DoH-кандидата, Upstream, UpstreamRuntime, bootstrap resolver/IP, фактического RemoteAddr, ActiveDoH selection/config generation/selection generation, Source, базовой пары и адреса SmartDNS; политика глобального ActiveDoH selection и разделение текущего и целевого Health Monitor | Профильные документы не вводят альтернативные определения этих сущностей и не выводят один вид IP/состояния из другого без явно описанного перехода |
| [SmartDNS Mode 1](SMARTDNS-MODE1-SPEC.md) | Контракт глобального режима: входные списки серверов и health-check доменов, требования Mode 1 к кандидатам/required checks, получение адреса выбранного ActiveDoH endpoint-а, глобальный ответ A/AAAA независимо от QNAME, Last Known Good и безопасный отказ | Не задаёт per-domain Source, фактический RemoteAddr базовой пары, Smart Hosts Runtime Cache, per-IP freshness/backoff или условия, при которых глобальный адрес становится fallback конкретного Smart Hosts запроса |
| [Smart Hosts Multi-Source Builder](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md) | Формирование Source: импорт внешних файлов, source checkpoints, provenance, объединение доменов, допуск UpstreamRuntime, первичный prewarm, получение RemoteAddr, pinned HTTPS проверка сайта, ранжирование и атомарная публикация | Не определяет on-demand Runtime Cache, per-IP freshness/backoff, singleflight, ожидание клиентского запроса или cache-only refresh |
| [Smart Hosts AUTO-CACHE Runtime](SMART-HOSTS-AUTO-CACHE-PLAN.md) | Потребление Source: повторная проверка отдельных опубликованных базовых пар, Runtime Cache, per-IP freshness/backoff, singleflight, concurrency limits, ожидание 750 ms и трёхчасовой cache-only refresh | Не импортирует источники, не объединяет домены/provenance, не обнаруживает и не публикует новые Source candidates, не выбирает ActiveDoH и не определяет SmartDNS fallback identity |
| [Smart Hosts Runtime и SmartDNS fallback](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md) | Приоритет клиентского A-ответа: local-hosts, base_verified и smartdns_fallback, идентичность fallback, поколения ответа, SERVFAIL, typed cache schema/migration и правила применения глобального SmartDNS IPv4 в запросе Smart Hosts | Не формирует глобальный SmartDNS endpoint IP, не определяет импорт Source и не дублирует on-demand state machine AUTO-CACHE |

**Поток данных и границы контрактов:**

1. ActiveDoH выбирает один глобальный DoH-кандидат по правилам и состояниям из терминологии.
2. SmartDNS Mode 1 использует этот глобальный выбор и публикует адрес самого выбранного endpoint-а для глобального QNAME-независимого ответа.
3. Независимо от глобального SmartDNS-ответа Builder формирует per-domain Source из нескольких допущенных UpstreamRuntime; в Source сохраняется фактический RemoteAddr конкретного DoH-соединения.
4. AUTO-CACHE потребляет Source и наполняет Runtime Cache только после клиентского обращения, повторно проверяя базовые пары.
5. Runtime Fallback определяет допустимый ответ конкретному клиентскому A-запросу: base_verified имеет приоритет; глобальный SmartDNS IPv4 может использоваться только по правилам fallback identity и generation checks.

**Два значения Last Known Good не являются одной записью.** Last Known Good в SmartDNS Mode 1 — состояние глобального адреса выбранного ActiveDoH endpoint-а. `smartdns_fallback` — отдельная типизированная запись Smart Hosts Runtime Cache, связанная с доменом и идентичностью SmartDNS/ActiveDoH. Правила 30-минутного SmartDNS Last Known Good сами по себе не заменяют проверку `server_id`, `active_doh_generation` и `selection_generation` для Runtime fallback.

**Граница совместимости:** утверждение SmartDNS Mode 1 о сохранении обычного QNAME-specific forwarding при выключенном SmartDNS относится к базовому режиму, когда Smart Hosts выключен. Если Smart Hosts включён, допустимость и порядок ответа определяются Runtime Fallback Semantics: при SmartDNS OFF отсутствие base_verified ведёт к SERVFAIL, а не к обычной A-записи сайта.

Исторические PR, changelog и закрытые прототипы могут объяснять происхождение решений, но не изменяют действующие нормативные контракты сами по себе.

### 2.4. Два независимых статуса: сила документа и реализация

Нельзя смешивать два разных вопроса:

1. **Что документ предписывает?** Это статус документа и сила его требований.
2. **Что плагин действительно делает в текущем коде?** Это статус реализации, который устанавливается по исходникам, фактическому пути вызова и регрессионным тестам.

Слово «нормативный» означает, что код должен прийти к описанному поведению. Оно **не означает**, что всё это поведение уже реализовано. Аналогично, подробное описание текущей функции не превращает её случайное поведение в обязательный контракт.

Статусы силы документа:

| Статус | Значение | Как трактовать |
|---|---|---|
| **Нормативный контракт** | Устанавливает обязательное наблюдаемое поведение или архитектурное ограничение | Код и тесты должны ему соответствовать. Если реализация расходится, это дефект/долг реализации, а не повод молча переписать смысл документа |
| **Целевая архитектура** | Описывает требуемую модель, рефакторинг или поведение, к которому нужно прийти | Не выдавать за уже работающую функцию. Выполнение подтверждается кодом и тестами |
| **As-built / текущее состояние** | Фиксирует, что именно делает текущая реализация на момент аудита | Источник для ответа «как работает сейчас», но не разрешение сохранять поведение, противоречащее нормативному контракту |
| **Операционная справка** | Объясняет установку, настройки, интерфейс, диагностику и эксплуатационные процедуры | Полезна оператору; не заменяет архитектурные DNS-контракты |
| **Исторический / иллюстративный** | Сохраняет старый план или визуально объясняет поток | Не задаёт текущих требований; при расхождении обновляется или остаётся явно помеченным как история |

Статусы реализации:

| Статус реализации | Критерий |
|---|---|
| **Реализовано** | Нужный путь существует в текущем коде, вызывается в штатном сценарии и защищён относящимися к нему тестами |
| **Частично реализовано** | Часть требований работает, но остаются перечисленные расхождения, отдельные конкурирующие пути или недостающие данные |
| **Целевое / не реализовано** | Описан требуемый результат или рефакторинг, которого ещё нет в рабочем пути |
| **Не проверено** | Документ или код не дают достаточных оснований подтвердить соответствие; статус нельзя повышать по предположению |

Для статуса «реализовано» недостаточно наличия функции, структуры или теста на отдельный helper: требуется подтвердить, что production path действительно вызывает эту логику и что тест проверяет внешне наблюдаемое свойство. Успешная проверка контролируемого transport/probe seam не подтверждает доступность реальных внешних сайтов с пользовательского сервера.

### 2.5. Матрица документов: что читать и что считать фактом

Таблица ниже разграничивает содержание файлов. Диапазон разделов указывает, где искать именно соответствующий слой описания; он не означает, что весь файл имеет один статус.

| Документ | Роль и сила требований | Описание текущей реализации (as-built) | Нормативные / целевые положения | Вывод о соответствии |
|---|---|---|---|---|
| [Терминология DoH, ActiveDoH и Upstream](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md) | Смешанный документ: обязательный словарь плюс описание существующего алгоритма и целевой интеграции | Разделы [6–10](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#6-health-monitor-единый-исполнитель-проверок), [13](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#13-как-из-выбранного-upstream-получается-ipv4-smartdns), [15.1–15.3](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#15-текущее-состояние-кода-pr-46-и-целевой-контракт) описывают действующие раздельные Health Monitor и ActiveDoH, текущий Selector и фактическую разницу путей | Разделы [1–5](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#1-краткая-модель) и [16–17](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#16-нормативный-словарь) закрепляют термины; [10](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#10-политика-выбора-и-гистерезис-activedoh) задаёт точную политику выбора; [11–12](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#11-единый-цикл-проверок-что-именно-должно-происходить) описывают целевое объединение исполнителя и Selection state; [13.1](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#131-нормативный-контракт-клиентского-dns-ответа-в-smartdns-mode-1) — обязательный SmartDNS ответ; [15.4](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#154-какие-части-существующего-activedoh-сохраняются) — требования к интеграции | Алгоритм удержания/переключения уже существует в ActiveDoHSelector; единый исполнитель проверок и единый выбор для группы описаны как целевое состояние. Нельзя объявлять всю целевую интеграцию реализованной по факту наличия Selector |
| [SmartDNS Mode 1](SMARTDNS-MODE1-SPEC.md) | Нормативный контракт глобального режима SmartDNS; его термины и глобальный выбор опираются на Terminology spec | `active_doh.go`, `internal/activedoh/selector.go`, `smartdns.go` и `active_doh_dns.go` реализуют ActiveDoH selection, публикацию выбранного endpoint IP и глобальный DNS-ответ; разделы 15.1–15.3 Terminology spec фиксируют, что Health Monitor и ActiveDoH сейчас используют отдельные циклы | Документ определяет входные списки Mode 1, требования к required checks, выбор/публикацию bootstrap IP выбранного endpoint-а, глобальный QNAME-независимый A/AAAA-ответ, инвалидирование при смене selection generation, Last Known Good того же поколения не более 30 минут и SERVFAIL/NODATA при отсутствии пригодного адреса | Глобальный SmartDNS Mode 1 — отдельный контракт и не является Smart Hosts Runtime. При Smart Hosts OFF выключенный SmartDNS оставляет обычный QNAME-specific путь; при Smart Hosts ON взаимодействие задаёт Runtime Fallback Semantics. Объём Smart Hosts PR #46 по-прежнему ограничен клиентским A/IPv4 и не сужает отдельный контракт Mode 1 |
| [Smart Hosts Multi-Source Builder](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md) | Нормативная спецификация формирования и публикации Source | Текущее поведение реализуют `smart_hosts_builder.go`, `smart_hosts.go` и Builder tests: импорт объединяет домены независимо от IP; публикация сохраняет полный каталог, а при отсутствии кандидатов использует `0.0.0.0` | Разделы [2–7](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md#2-целевая-архитектура) задают import, provenance, допуск UpstreamRuntime, prewarm, RemoteAddr и публикацию; [7.1](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md#71-передача-source-в-auto-cache) определяет передачу Source в AUTO-CACHE; [10–11](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md#10-критерии-приёмки) — критерии и тесты | Формирование полного каталога и публикация Source реализованы; остальные критерии подтверждаются отдельно тестами Builder |
| [Smart Hosts AUTO-CACHE Runtime](SMART-HOSTS-AUTO-CACHE-PLAN.md) | Нормативная спецификация жизненного цикла Runtime Cache | `smart_hosts.go` реализует Source/Cache restore, on-demand проверки, per-IP состояния, singleflight, concurrency limits и трёхчасовой cache-only refresh; `smart_hosts_builder.go` предоставляет Runtime probe adapter | Разделы [3–9](SMART-HOSTS-AUTO-CACHE-PLAN.md#3-входные-данные-и-формат-runtime-cache) задают вход Source, кэш, on-demand state machine, endpoint/site revalidation, freshness/backoff и periodic cache-only refresh; [12–13](SMART-HOSTS-AUTO-CACHE-PLAN.md#12-критерии-приёмки-auto-cache) — приёмку и карту кода | Основной механизм реализован; backoff metadata текущей реализацией не переживает рестарт, а typed fallback cache относится к отдельному Runtime Fallback контракту |
| [Smart Hosts Runtime и SmartDNS fallback](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md) | Приоритет клиентского A-ответа, local-hosts override, base_verified / smartdns_fallback, fallback identity, поколения и SERVFAIL | Нормативный целевой контракт ответа и typed cache model; базовая проверка и жизненный цикл base cache делегированы AUTO-CACHE spec | Разделы [1–13](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#1-главный-контракт) и [15](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#15-что-не-следует-менять-в-рамках-этой-спецификации) задают политику ответа, fallback identity, generation checks и целевую модель cache; раздел [14](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#14-текущее-расхождение-которое-исправляет-этот-план) фиксирует расхождение реализации | Runtime response contract остаётся целевым, пока различия раздела 14 не устранены и критерии приёмки не подтверждены тестами |
| [Web UI и управление плагином](PLUGIN-MANAGEMENT-UI.md) | Операционная документация; нормативна только для описанных UI/API и административных действий | Весь документ описывает текущие SSH/Web UI, API, диагностику и ограничения интерфейса | Не задаёт алгоритмы выбора DoH, SmartDNS или Smart Hosts DNS-ответов; по этим вопросам следует переходить к профильным спецификациям | Использовать для работы оператора и изменения UI, но не как источник DNS-семантики |
| [README](../README.md) | Пользовательская и эксплуатационная документация | Описывает назначение, конфигурацию и наблюдаемое использование плагина на пользовательском уровне | Не является полным архитектурным контрактом; краткое описание режимов подчиняется профильным документам | Если текст README расходится с профильной спецификацией, исправляется README |
| [architecture.svg](architecture.svg), [smart-hosts.svg](smart-hosts.svg) | Иллюстрации | Показывают упрощённые потоки | Не устанавливают обязательных условий или алгоритмов | При расхождении исправляется схема; текстовые контракты имеют приоритет |

### 2.6. Как определить, соответствует ли конкретная функция плагина документации

Для проверки конкретного поведения использовать следующий порядок:

1. **Сначала выбрать сценарий и режим.** Например: обычный DNS, SmartDNS Mode 1, Builder или клиентский Smart Hosts Runtime. Не переносить правила одного режима на другой.
2. **Открыть нормативный контракт из матрицы.** Для формирования Source — Builder spec; для Runtime Cache, on-demand checks и cache-only refresh — AUTO-CACHE spec; для приоритета клиентского ответа и SmartDNS fallback — Runtime semantics; для общих типов и IP — терминологический контракт.
3. **Прочитать отмеченный as-built раздел.** Для ActiveDoH и Health Monitor это разделы 15.1–15.3 терминологического документа; для Runtime — раздел 14.
4. **Сопоставить штатный путь выполнения с требованиями.** Проверить не только функцию, но и кто её вызывает, какие данные передаются, что возвращается клиенту и какие состояния публикуются.
5. **Найти тест, проверяющий внешний инвариант.** Тест только на helper или сериализацию не подтверждает весь клиентский путь.
6. **Зафиксировать результат по каждому требованию:** реализовано, частично реализовано, целевое/не реализовано или не проверено. Не присваивать один общий статус всему документу, если его разделы описывают разные состояния.

Если нормативный раздел и as-built описание расходятся, это расхождение должно оставаться видимым до исправления кода или явного пересмотра контракта. Нельзя подменять формулировку «так работает сейчас» утверждением «так и должно работать».

#### 2.7. Карта режимов: что использует плагин и что получает клиент

Этот раздел отвечает на практический вопрос: **что произойдёт с клиентским A-запросом при каждом сочетании переключателей**.

Ключевое разграничение:

- **ActiveDoH — обязательная базовая подсистема DNS.** Это не дополнительный независимый resolver, который включают поверх другого режима. ActiveDoH выбирает один глобальный DoH endpoint и предоставляет DoH-пул для рабочих операций.
- **SmartDNS** — необязательный режим ответа поверх ActiveDoH. Он меняет смысл клиентского ответа: вместо A-записи запрошенного домена отдаёт IP выбранного DoH endpoint-а.
- **Smart Hosts** — необязательный per-domain слой поверх ActiveDoH. Он пытается вернуть IP фактического DoH endpoint-а, через который конкретный домен был разрешён и проверен. При включённом SmartDNS может использовать глобальный SmartDNS IP как fallback.
- **local-hosts.txt** — отдельный ручной слой приоритета. Совпадающая ручная IPv4-запись проверяется раньше динамических Smart Hosts, SmartDNS и обычного DoH forwarding.

Поэтому выражения «только SmartDNS» и «только Smart Hosts» ниже означают соответствующий переключатель включён, второй выключен, а базовый ActiveDoH работает. Они не означают, что эти механизмы могут самостоятельно заменить ActiveDoH.

##### 2.7.1. Базовый ActiveDoH endpoint — SmartDNS OFF, Smart Hosts OFF

**Что работает**

1. ActiveDoHSelector периодически проверяет включённые кандидаты из doh-servers.txt по контрольным доменам из tst-domen.txt.
2. Для кандидатов обновляется bootstrap-состояние DoH endpoint-ов и выполняются DNS/HTTPS health probes.
3. Selector выбирает один глобальный DoH Upstream. Решение основывается на допустимости кандидата, успешности обязательных проверок, Score, EWMA и sticky/anti-flap правилах.
4. Клиентский DNS-запрос сам по себе не запускает переоценку кандидатов и не меняет глобальный выбор.

**Что получает клиент**

Для A-запроса example.com плагин пересылает исходный QNAME example.com через текущий выбранный DoH endpoint и возвращает DNS-ответ этого домена, полученный от DoH-сервера. Это может быть A-запись домена, CNAME-цепочка или корректный отрицательный DNS-ответ. Это **не** IP самого DoH endpoint-а.

При транспортной/HTTP-ошибке запроса допускается ограниченная попытка через другой кандидат, прошедший последний полный health cycle. Такая попытка обслуживает только конкретный запрос и сама по себе не переключает глобальный ActiveDoH selection. При отсутствии пригодного ответа возможны предусмотренный stale cache либо SERVFAIL согласно настройкам и состоянию cache.

**Зависимости и границы**

- Это базовая DNS-ветка, на которой основаны два необязательных слоя ниже.
- SmartDNS не требуется.
- Smart Hosts не требуется.
- Правила панели/Xray решают, какие QNAME попадут в DNS listener плагина; плагин не назначает домены этим правилам.

Подробности: [алгоритм удержания и переключения ActiveDoH](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#10-политика-выбора-и-гистерезис-activedoh), [текущее состояние и разница Health Monitor / ActiveDoH](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#15-текущее-состояние-кода-pr-46-и-целевой-контракт), [обычная DNS-ветка и ActiveDoH в README](../README.md#511-единственный-режим-dns-activedoh-и-smartdns).

##### 2.7.2. Только SmartDNS — SmartDNS ON, Smart Hosts OFF

**Что работает**

ActiveDoH продолжает выбирать глобальный DoH Upstream точно так же, как в базовом режиме. SmartDNS не выбирает отдельного кандидата и не является вторым DoH resolver-ом. Он берёт уже выбранный ActiveDoH endpoint и определяет пригодный IPv4 самого endpoint-а из его bootstrap/проверенного состояния.

**Что получает клиент**

На любой A-запрос, направленный в listener плагина, QNAME не пересылается DoH-серверу ради получения A-записи сайта. Клиент получает один и тот же текущий IPv4 выбранного DoH endpoint-а независимо от имени запроса.

Например, если опубликованный IPv4 endpoint-а равен 192.0.2.53, запросы example.com A и video.example A оба получают 192.0.2.53. Это IP DoH-сервера, а не адреса этих сайтов и не адреса контрольных сайтов.

Если пригодного адреса выбранного endpoint-а временно нет, может использоваться Last Known Good того же поколения ActiveDoH не более 30 минут. При отсутствии действующего ActiveDoH selection или пригодного/ещё допустимого Last Known Good клиент получает SERVFAIL.

Этот 30-минутный Last Known Good относится к глобальному состоянию SmartDNS Mode 1. Он не является per-domain записью `smartdns_fallback` в Smart Hosts Runtime Cache и не подменяет identity/generation checks из Runtime Fallback Semantics.

**Зависимости и границы**

- SmartDNS **обязательно зависит от ActiveDoH selection** и bootstrap-состояния выбранного Upstream.
- SmartDNS не зависит от Smart Hosts и работает при выключенном Smart Hosts.
- SmartDNS не создаёт таблицу QNAME → IP и не меняет глобальный выбор ActiveDoH.
- Для SmartDNS требуется хотя бы одна обязательная контрольная проверка в tst-domen.txt.

Подробности: [контракт DNS-ответа SmartDNS Mode 1](SMARTDNS-MODE1-SPEC.md#dns-request-handling), [получение IP выбранного endpoint-а и Last Known Good](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#13-как-из-выбранного-upstream-получается-ipv4-smartdns), [полная политика выбора ActiveDoH](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md#10-политика-выбора-и-гистерезис-activedoh).

##### 2.7.3. Только Smart Hosts — Smart Hosts ON, SmartDNS OFF

**Что работает**

1. Builder получает домены из выбранного набора источников и строит общий каталог.
2. Для каждого домена выполняет A-запросы через недавно прогретые DoH Upstream-ы из ActiveDoH-пула, прошедшие обязательные проверки.
3. В Source записывает каждый домен объединённого каталога. Для прошедших подогрев доменов дополнительно записывает фактический IPv4 DoH HTTP(S)-соединения, снятый с RemoteAddr; для доменов без кандидата записывает `0.0.0.0`. A-запись сайта используется отдельно как pinned destination для HTTPS-проверки самого сайта.
4. Builder публикует Source атомарно. Runtime cache наполняется лениво, когда клиент действительно запрашивает домен.
5. При клиентском запросе Runtime перепроверяет подходящие пары «домен + IPv4 DoH peer». Свежая base_verified запись возвращается сразу; иначе запускается проверка с ожиданием не более 750 мс, а незавершённая работа может продолжиться в фоне. Запись Source с `0.0.0.0` остаётся членом каталога, но содержит пустой список кандидатов: sentinel не передаётся в Runtime probe, cache или DNS A-ответ.

**Что должен получить клиент по целевому контракту**

- Если для запрошенного домена есть прошедшая Runtime-проверку базовая пара, клиент получает один или несколько IPv4 фактических DoH endpoint-ов, сохранённых для этого домена.
- Это может быть IP любого подходящего DoH endpoint-а из Source, а не обязательно глобально выбранный ActiveDoH IP.
- Если за бюджет ожидания нет подтверждённого базового адреса, при выключенном SmartDNS целевой ответ — SERVFAIL. Обычная A-запись сайта не должна становиться незаметной подменой Smart Hosts.
- Если домен отсутствует в Source, базовой пары для него нет; при SmartDNS OFF целевой ответ также SERVFAIL, если нет ручного local-hosts override.

**Важное расхождение текущего кода**

Для домена с `0.0.0.0` текущий `smartHostsManager.resolveA` видит членство в Source, но не находит кандидатов и возвращает отсутствие Smart Hosts ответа; sentinel в DNS-ответ не попадает. Как и при другом промахе Smart Hosts, main DNS handler после неудачи `smartHosts.resolveA` продолжает обработку через `activeDoHDNSResponse`. При SmartDNS OFF эта ветка выполняет обычный QNAME-specific ActiveDoH forwarding. Поэтому клиент **сейчас может получить обычную A-запись запрошенного домена**, а не SERVFAIL, когда Smart Hosts не дал готового ответа. Это описано как расхождение в [Runtime semantics, раздел 14](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#14-текущее-расхождение-которое-исправляет-этот-план). Целевой контракт разделов 1, 2, 5 и 13 Runtime semantics требует убрать такой неявный обход.

**Зависимости и границы**

- Smart Hosts не требует включённого SmartDNS.
- Smart Hosts **зависит от ActiveDoH-инфраструктуры**: Builder требует свежий ActiveDoH selection и завершённый цикл проверок, а для построения/Runtime-перепроверки нужны недавно прогретые DoH Upstream-ы.
- Уже подтверждённая и ещё свежая base_verified запись может обслужить запрос из Runtime cache; для новых сборок и перепроверок требуется рабочий DoH-пул.
- Smart Hosts не меняет глобальный ActiveDoH selection и не меняет глобальный SmartDNS IP.
- local-hosts IPv4 override имеет приоритет над Smart Hosts.

Подробности: [источники и алгоритм Builder](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md#2-целевая-архитектура), [DoH-проверка и фиксация RemoteAddr](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md#6-проверка-через-прогретый-doh-и-выбор-ip-сервера), [Runtime-порядок ответа](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#5-целевой-алгоритм-обработки-клиентского-a-запроса), [текущее расхождение](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#14-текущее-расхождение-которое-исправляет-этот-план).

##### 2.7.4. Smart Hosts + SmartDNS — оба переключателя ON

**Порядок ответа клиенту по целевому контракту**

1. Ручной local-hosts IPv4 override.
2. Свежий base_verified для запрошенного домена: клиент получает фактический IPv4 DoH-соединения из соответствующей Source-пары.
3. Если базовый результат не готов в пределах 750 мс либо домена нет в Source, используется текущий глобальный IPv4 активного SmartDNS endpoint-а.
4. Если нет ни базового адреса, ни действующего SmartDNS endpoint IPv4, возвращается SERVFAIL.

Таким образом, Smart Hosts имеет приоритет как более точное per-domain соответствие, а SmartDNS является глобальным резервным ответом. При fallback клиент получает IP **глобально выбранного** DoH endpoint-а, а не A-запись запрошенного сайта.

Здесь действуют два согласованных контракта: SmartDNS Mode 1 определяет происхождение и семантику глобального endpoint IPv4; Runtime Fallback Semantics определяет, разрешено ли использовать этот адрес для конкретного Smart Hosts запроса и как проверить его идентичность (`server_id`, `active_doh_generation`, `selection_generation`, IPv4). Last Known Good SmartDNS не отменяет эти проверки.

**Что происходит сейчас**

Текущий DNS handler уже проверяет local-hosts, затем Smart Hosts, а при отсутствии результата переходит в общий ActiveDoH DNS handler. При включённом SmartDNS этот handler возвращает глобальный SmartDNS IPv4, поэтому сам fallback-ответ клиенту соответствует требуемому смыслу. Однако сейчас этот fallback не сохраняется как отдельная типизированная запись smartdns_fallback в Smart Hosts Runtime cache. Требуемые cache identity, selection generation, немедленный возврат валидного fallback cache hit и правила invalidation описаны в Runtime semantics, разделы 6–8; они являются целевым контрактом, а не доказательством уже законченной реализации.

**Зависимости и границы**

- Требуется ActiveDoH: без действующего выбора SmartDNS fallback недоступен, а Builder/Runtime не может обновить базовые пары.
- SmartDNS нужен только для глобального fallback. Сам Smart Hosts base_verified может существовать и обслуживаться независимо от SmartDNS.
- SmartDNS не заменяет и не перезаписывает base_verified. Появившаяся или восстановленная базовая пара снова имеет приоритет.
- Если отключить SmartDNS, Smart Hosts продолжит работать по базовым парам; при отсутствии базового результата целевое поведение — SERVFAIL.
- Если отключить Smart Hosts, остаётся только SmartDNS-глобальный ответ.

Подробности: [главный Runtime-контракт и сочетания переключателей](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#1-главный-контракт), [порядок cache и замещения](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#6-приоритет-и-замещение-cache-записей), [идентичность SmartDNS fallback](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md#7-идентичность-и-актуальность-smartdns-fallback).

##### 2.7.5. Сводная таблица сочетаний

| Базовый ActiveDoH | SmartDNS | Smart Hosts | Ответ клиенту на A-запрос без совпавшего ручного local-hosts |
|---|---|---|---|
| Обязателен | OFF | OFF | A-ответ запрошенного домена от выбранного DoH endpoint-а; QNAME forwarding |
| Обязателен | ON | OFF | IPv4 самого глобально выбранного DoH endpoint-а; QNAME игнорируется |
| Обязателен | OFF | ON | **Целевой контракт:** base_verified IPv4 для домена, иначе SERVFAIL. **Текущий код:** при miss/failure может перейти к обычному ActiveDoH A-ответу домена |
| Обязателен | ON | ON | base_verified IPv4 для домена; если его нет — глобальный SmartDNS IPv4; если нет обоих — SERVFAIL. Сейчас fallback отдаётся через SmartDNS handler, но ещё не оформлен как отдельная типизированная Runtime cache-запись |

Таблица описывает только клиентский A path. Она не включает диагностические Web UI DNS-запросы: они используют специальный обход Smart Hosts Runtime cache. Строка SmartDNS ON / Smart Hosts OFF подчиняется SmartDNS Mode 1. Для Smart Hosts ON приоритет имеет Runtime Fallback Semantics; фраза о QNAME-specific forwarding при SmartDNS OFF не разрешает обходить Smart Hosts и возвращать A-запись сайта.

##### 2.7.6. Что не зависит друг от друга, а что обязательно связано

| Компонент | Нужен для ActiveDoH-only | Нужен для SmartDNS | Нужен для Smart Hosts |
|---|---|---|---|
| doh-servers.txt и корректные DoH-кандидаты | Да | Да, через ActiveDoH | Да, через ActiveDoH-пул |
| ActiveDoHSelector и актуальный выбор | Да | Да, обязательно | Да для Builder и обновления/перепроверки DoH-пула |
| Bootstrap resolver и состояние IP DoH endpoint-а | Для подключения к выбранному DoH endpoint-у | Да, для глобального IP-ответа | Для подключения к DoH endpoint-ам и снятия фактического RemoteAddr |
| tst-domen.txt / обязательные health checks | Для допуска и выбора кандидатов | Да; SmartDNS требует минимум одну required-проверку | Да, Builder использует прошедшие обязательные проверки endpoint-ы |
| SmartDNS toggle | Нет | Это сам переключатель режима | Нет; нужен только для fallback |
| Smart Hosts Builder + Source | Нет | Нет | Да |
| Smart Hosts AUTO-CACHE Runtime Cache и per-IP проверки | Нет | Нет | Да |
| local-hosts.txt | Ручной override с общим приоритетом | Ручной override с общим приоритетом | Ручной override перед динамической парой |

**Итог зависимостей:** ActiveDoH — основание всех трёх вариантов. SmartDNS зависит от ActiveDoH, но не от Smart Hosts. Smart Hosts зависит от ActiveDoH-пула, но не требует SmartDNS. При совместном включении SmartDNS дополняет Smart Hosts только резервной глобальной веткой; он не нужен для базовых проверенных пар.

## 3. Базовые архитектурные сущности

### 3.1. Список DoH-серверов и кандидаты

- doh-servers.txt — редактируемый список кандидатов в формате id;https-url.
- Каждая активная строка — самостоятельный DoH-сервер-кандидат.
- В конфигурационной модели нет отдельной иерархии «организация-провайдер → множество endpoint-ов»; внутреннее имя парсерной структуры DoHProvider не меняет эту семантику.
- config.json содержит записи Upstream, связанные с ID кандидатов; HTTPS URL кандидата загружается из doh-servers.txt.
- Bootstrap resolvers используются для разрешения hostname DoH endpoint-ов. Они не являются кандидатами из doh-servers.txt.

Подробный словарь: [терминология DoH / ActiveDoH / Upstream](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md).

### 3.2. Upstream-группа и глобальный ActiveDoH — разные механизмы

- Group связывает ID Upstream с набором проверок.
- Group.Upstreams — ссылки на ID; это не IP-адреса и не список установленных TCP-соединений.
- Group.Checks — контрольные домены и параметры проверок.
- ActiveDoHSelector выбирает один глобальный активный DoH-кандидат.
- groups.<group>.active_upstream — отдельное поле статуса Health Monitor. Оно не является псевдонимом ActiveDoHSelector.Current().Candidate.ServerID.
- Web UI должен показывать эти состояния раздельно.

### 3.3. Не смешивать адреса

В реализации присутствуют разные значения, которые нельзя обозначать одной общей фразой «IP DoH-сервера»:

| Значение | Источник | Назначение |
|---|---|---|
| **Bootstrap IPv4 hostname-а endpoint-а** | DNS-разрешение hostname DoH endpoint-а через bootstrap resolver | Кандидатный набор адресов для соединения и проверок endpoint-а |
| **Фактический удалённый IPv4 DoH-соединения** | httptrace.GotConn → Conn.RemoteAddr() для конкретного DoH HTTP-запроса | Фиксируется Builder/Runtime в базовой паре Smart Hosts |
| **A-запись целевого сайта** | DNS A-ответ, полученный через DoH для домена сайта | Только адрес назначения pinned HTTPS-проверки сайта; никогда не динамический Smart Hosts ответ |
| **IPv4 активного SmartDNS endpoint-а** | Bootstrap/проверенное состояние кандидата, выбранного ActiveDoHSelector, опубликованное SmartDNS | Глобальный адрес SmartDNS и запасной smartdns_fallback для Smart Hosts |

Детальные алгоритмы и ограничения: [SmartDNS spec](SMARTDNS-MODE1-SPEC.md), [Builder spec](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md), [Runtime semantics](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md).

**Не смешивать два уровня Last Known Good/cache:** SmartDNS хранит пригодность глобального адреса ActiveDoH endpoint-а в своём состоянии; Smart Hosts Runtime Cache хранит per-domain `smartdns_fallback` с отдельной идентичностью и поколениями. Глобальный SmartDNS LKG не является автоматическим cache hit для домена.

## 4. Карта потоков данных

### 4.1. Выбор активного DoH endpoint-а и SmartDNS

```text
doh-servers.txt
  ID + HTTPS URL каждого DoH-кандидата
        |
        v
config_sources.go
  Парсинг и связывание ID с Upstream
        |
        v
Snapshot / UpstreamRuntime
  HTTP client + bootstrapResolver для каждого кандидата
        |
        v
active_doh.go
  Bootstrap lookup и контрольные проверки из Group.Checks
        |
        v
internal/activedoh/selector.go
  Один глобальный ActiveDoH selection + generation
        |
        v
smartdns.go
  Выбор/публикация IPv4 выбранного endpoint-а
        |
        v
Клиентский A-запрос в режиме SmartDNS
  Глобальный IPv4 активного SmartDNS endpoint-а
```

Глобальная политика ActiveDoH selection и определения Selection state: [Terminology spec, разделы 10 и 13](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md). Контракт получения endpoint IP и ответа режима: [SMARTDNS-MODE1-SPEC.md](SMARTDNS-MODE1-SPEC.md). Этот поток не описывает per-domain Smart Hosts fallback.

### 4.2. Smart Hosts Builder

```text
Источники доменных имён
        |
        v
Builder импортирует домены
  IP mapping-и внешних hosts-файлов не становятся кандидатами
        |
        v
DoH A-запрос через прогретый UpstreamRuntime
        |
        +-------------------------------+
        |                               |
        v                               v
Фактический RemoteAddr              A-записи целевого сайта
DoH HTTP-соединения                 только для HTTPS probe
        |                               |
        |                               v
        |                       Pinned HTTPS с исходными
        |                       TLS SNI и HTTP Host
        |                               |
        +---------------+---------------+
                        |
                        v
Успешная пара:
целевой домен -> фактический IPv4 DoH-соединения
                        |
                        v
smart-hosts-source.txt
```

Контракт: [SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md).

### 4.3. AUTO-CACHE Runtime: жизненный цикл базовой пары

~~~text
smart-hosts-source.txt (опубликован Builder)
        |
        v
AUTO-CACHE загружает Source candidate
        |
        v
Клиентский A-запрос домена
        |
        v
Per-IP state: fresh / due / in backoff
        |
        +-- есть свежий base_verified --> отдать Runtime Fallback layer
        |
        +-- есть due candidates
                |
                v
       Параллельная Runtime revalidation
       через допущенные UpstreamRuntime
                |
                v
       Проверка RemoteAddr == Source candidate
       + pinned HTTPS сайта по его A-записи
                |
          +-----+------+
          |            |
         успех        ошибка
          |            |
          v            v
  Runtime Cache     per-IP retry/backoff
  base_verified     без изменения Source
          |
          v
  Cache-only refresh раз в 3 часа
  только уже кэшированных пар
~~~

Контракт: [SMART-HOSTS-AUTO-CACHE-PLAN.md](SMART-HOSTS-AUTO-CACHE-PLAN.md).

### 4.4. Runtime Fallback: выбор клиентского A-ответа

~~~text
Клиентский A-запрос
        |
        v
local-hosts IPv4 override
        |
        +-- есть запись --> вернуть ручной IPv4
        |
        v
AUTO-CACHE: base_verified
        |
        +-- действителен --> базовый IPv4
        |
        v
smartdns_fallback
        |
        +-- совпадает с текущим SmartDNS selection --> вернуть fallback
        |
        +-- отсутствует/устарел
        |
        v
Текущий SmartDNS endpoint (если разрешён)
        |
        +-- пригоден --> сохранить/вернуть fallback
        |
        +-- отсутствует --> SERVFAIL
~~~

Контракт: [SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md).

## 5. Соответствие документации исходному коду

Таблица связывает основные архитектурные контракты с владельцами реализации. Это карта для поиска и ревью; она не означает, что весь контракт реализован в одном файле.

| Область | Нормативный документ | Основные файлы реализации |
|---|---|---|
| Чтение списка DoH-серверов, ID и URL | Terminology spec; SmartDNS Mode 1 для требований к входному списку режима | config_sources.go, dns_config_management.go, webui_admin.go |
| Конфигурационные Upstream, Snapshot и HTTP-клиент | Terminology spec | main.go, config_sources.go |
| Bootstrap resolution hostname-ов endpoint-ов | Terminology spec; SmartDNS Mode 1 для правил использования bootstrap-адреса в глобальном ответе | main.go (bootstrapResolver, newDoHClient) |
| Health checks, ActiveDoH candidate и глобальный выбор | Terminology spec (модель, политика выбора и текущие/целевые циклы); SmartDNS Mode 1 (ограничения режима и required checks) | active_doh.go, internal/activedoh/selector.go, main.go (Health Monitor) |
| Глобальный SmartDNS IPv4/AAAA, Last Known Good и generation | SmartDNS Mode 1 + Terminology spec (типы IP и поколения) | smartdns.go, active_doh.go, internal/activedoh/selector.go, active_doh_dns.go |
| Builder: источники, DoH lookup, RemoteAddr, target HTTPS probe, Source publication | Builder spec и терминология | smart_hosts_builder.go, smart_hosts_builder_test.go |
| AUTO-CACHE: потребление Source, проверки базовых пар, cache, freshness, backoff и cache-only refresh | AUTO-CACHE Runtime spec и терминология; Builder spec для смысла Source candidate | smart_hosts.go, smart_hosts_builder.go (Runtime probe adapter), smart_hosts_test.go |
| Runtime response policy: base_verified, SmartDNS fallback identity и SERVFAIL | Runtime Fallback Semantics + Terminology spec (идентификаторы и поколения); SmartDNS Mode 1 — только источник/семантика глобального IP | main.go, active_doh_dns.go, smartdns.go, smart_hosts.go |
| Клиентский DNS path, local-hosts, Smart Hosts и SmartDNS routing | Runtime Fallback Semantics для Smart Hosts ON; SmartDNS Mode 1 для Smart Hosts OFF / SmartDNS ON | main.go, active_doh_dns.go, smartdns.go |
| Административные файлы, API и Web UI | PLUGIN-MANAGEMENT-UI.md | webui_admin.go, webui.go, webui/app.js, webui/index.html |

### 5.1. Связанные тесты

При изменении контракта должны запускаться относящиеся к нему тесты. Основные группы:

- Источники конфигурации и связь ID/URL: config_sources_test.go, webui_admin_test.go.
- Snapshot, UpstreamRuntime и bootstrap: main_test.go и тесты bootstrap/DoH.
- ActiveDoH selection и устойчивость выбора: active_doh_test.go, active_doh_dns_test.go, active_doh_resilience_audit_test.go, тесты в internal/activedoh.
- SmartDNS Mode 1: `smartdns_*_test.go` и `active_doh_dns_test.go` — глобальный QNAME-независимый A/AAAA-ответ, источник endpoint IP, Last Known Good и реакция на смену ActiveDoH selection generation.
- Builder и происхождение IP: smart_hosts_builder_test.go.
- AUTO-CACHE: per-IP state, freshness/backoff, singleflight, 750 ms, semaphore, cache-only refresh, restore и source-generation invalidation: smart_hosts_test.go и related DNS/Builder tests.
- Runtime response/fallback priority, `smartdns_fallback` identity (server ID, config/selection generations и IPv4), приоритет base_verified и SERVFAIL: Runtime semantics acceptance tests и DNS path tests. Эти тесты не заменяются тестами глобального SmartDNS Mode 1.
- Web UI и диагностический обход: webui_test.go, webui_admin_test.go, dns_diagnostic_test.go.

Список тестов может расширяться. При добавлении нового поведения должен добавляться тест, который проверяет его контракт, а не только внутренний вызов конкретной функции.

## 6. Обязательные правила соответствия кода

### 6.1. Сначала определить сущность, затем менять код

Перед изменением нужно установить, о какой сущности идёт речь:

- строка списка DoH-серверов;
- DoH-сервер-кандидат;
- настроенный HTTPS endpoint;
- bootstrap resolver;
- bootstrap IPv4 endpoint-а;
- фактический удалённый IPv4 конкретного DoH-соединения;
- Upstream / UpstreamRuntime;
- конфигурационная Upstream-группа;
- глобальный выбор ActiveDoHSelector;
- глобальный опубликованный IPv4 SmartDNS;
- Last Known Good глобального состояния SmartDNS Mode 1;
- отдельная per-domain запись `smartdns_fallback` в Smart Hosts Runtime Cache;
- отдельное состояние Health Monitor.

Запрещено выводить одно из этих значений из другого без явно описанного и протестированного перехода.

### 6.2. Нельзя смешивать назначение IP-адресов

- Bootstrap IPv4 endpoint-а не автоматически равен фактическому RemoteAddr конкретного запроса.
- Фактический RemoteAddr базовой пары не автоматически равен глобальному SmartDNS IPv4.
- Last Known Good SmartDNS Mode 1 не тождественен per-domain `smartdns_fallback` в Runtime Cache.
- A-запись целевого сайта не является ни одним из этих адресов.
- groups.<group>.active_upstream не является источником глобального ActiveDoH selection.
- ID DoH-кандидата, URL endpoint-а и IPv4 endpoint-а — три разных поля/понятия.

### 6.3. Изменение контракта требует согласованного изменения документов и тестов

Если меняется семантика поведения:

1. определить все затронутые нормативные спецификации по таблице раздела 5;
2. сначала обновить терминологию и формальное описание поведения;
3. обновить критерии приёмки и тесты;
4. реализовать код;
5. проверить, что код, документация и тесты описывают один и тот же порядок действий;
6. обновить этот индекс, если добавлен новый архитектурный документ или изменилась зона ответственности.

Не оставлять изменения поведения, которое описано только в комментарии к коду или в разговорном обсуждении.

### 6.4. Разрешение противоречий

Если два нормативных документа противоречат друг другу:

- не выбирать трактовку по удобству реализации;
- не считать более новый код автоматически правильным;
- явно зафиксировать конфликт;
- обновить оба затронутых документа так, чтобы у контракта было одно значение;
- добавить или исправить тесты;
- только затем менять реализацию.

Если нормативная спецификация противоречит README или иллюстрации, профильная нормативная спецификация имеет приоритет, а README/иллюстрация должны быть приведены в соответствие.

AUTO-CACHE Runtime, Builder и Runtime Fallback — отдельные нормативные спецификации. Builder Spec определяет Source, AUTO-CACHE Spec — жизненный цикл проверенных базовых пар, Runtime Fallback Semantics — приоритет и допустимость клиентского ответа. SmartDNS Mode 1 определяет глобальный endpoint IP и QNAME-независимый ответ режима; он не определяет per-domain fallback cache. При включённом Smart Hosts правила ответа и применения SmartDNS IP берутся из Runtime Fallback Semantics, а не из общего compatibility-пункта Mode 1 о выключенном SmartDNS. Ни один документ не заменяет другой; при изменении границы ответственности нужно согласованно обновить все затронутые документы и тесты.

### 6.5. Разделять документированное целевое поведение и фактическую реализацию

Использовать статусы и порядок проверки из разделов [2.4–2.6](#24-два-независимых-статуса-сила-документа-и-реализация). Спецификация может описывать требуемое поведение, которое ещё не реализовано. В таком случае:

- статус должен быть указан отдельно для требования или группы требований, а не автоматически для всего файла;
- текущее состояние подтверждается production path и относящимися к нему тестами;
- нельзя объявлять соответствие кода только потому, что документ обновлён или в коде есть одноимённая функция;
- нельзя объявлять CI проверкой реальной сетевой доступности всего внешнего доменного каталога, если тесты используют контролируемый transport/probe seam.

## 7. Зафиксированные границы PR #46

Для изменений Smart Hosts в PR #46 действуют следующие ограничения:

- рассматриваются только клиентские DNS-запросы типа **A**;
- используются только IPv4-адреса;
- AAAA, IPv6 и ручные IPv6-записи полностью исключены из объёма изменений и критериев приёмки;
- ручные IPv4-записи local-hosts.txt сохраняют приоритет;
- Source содержит только пары «целевой домен + фактический удалённый IPv4 DoH-соединения», прошедшие Builder-проверки;
- A-запись целевого сайта используется только для pinned HTTPS-проверки;
- SmartDNS fallback — отдельный тип runtime-ответа, не базовая пара Builder;
- Runtime cache не должен автоматически заполняться полным Source;
- диагностические Web UI DNS-запросы не должны считаться обычными клиентскими запросами для заполнения Smart Hosts Runtime cache;
- ограничения A/IPv4 относятся к изменениям Smart Hosts PR #46 и не сужают самостоятельный контракт SmartDNS Mode 1, который описывает глобальные A/AAAA-ответы IPv4/IPv6.

Эти ограничения распределены между [Builder spec](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md), [AUTO-CACHE Runtime spec](SMART-HOSTS-AUTO-CACHE-PLAN.md) и [Runtime semantics](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md).

## 8. Список документов проекта

Для быстрого перехода используйте матрицу статусов в разделе [2.5](#25-матрица-документов-что-читать-и-что-считать-фактом). Ссылки ниже — каталог нормативных и справочных материалов:

1. [Архитектура плагина и соответствие кода спецификациям — этот документ](PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md)
2. [Терминология DoH servers, ActiveDoH и Upstream](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md)
3. [SmartDNS Mode 1](SMARTDNS-MODE1-SPEC.md)
4. [Smart Hosts Multi-Source Builder](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md)
5. [Smart Hosts AUTO-CACHE Runtime](SMART-HOSTS-AUTO-CACHE-PLAN.md)
6. [Smart Hosts Runtime и SmartDNS fallback](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md)
7. [Web UI и управление плагином](PLUGIN-MANAGEMENT-UI.md)
8. [README — эксплуатация и установка](../README.md)
9. [Общая схема архитектуры](architecture.svg)
10. [Схема Smart Hosts](smart-hosts.svg)

---

## Итоговое правило

**Код плагина должен соответствовать нормативным спецификациям, перечисленным в этом индексе.** Для каждой изменяемой подсистемы должны быть понятны её сущности, источник данных, переходы между состояниями, владелец реализации и проверяющие тесты.

Ни одно понятие и ни один адрес не должны трактоваться «по смыслу названия» или по усмотрению автора изменения. Если точного определения или контракта нет — сначала он фиксируется в документации, затем реализуется и проверяется тестами.
