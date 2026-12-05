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
| [SmartDNS Mode 1 — контракт глобального IP-ответа](SMARTDNS-MODE1-SPEC.md) | Выбор активного DoH-кандидата, проверки endpoint-а, получение и публикация его bootstrap IP, глобальный ответ SmartDNS и поведение при отсутствии активного выбора | Нормативный контракт ActiveDoH/SmartDNS |
| [Smart Hosts Multi-Source Builder](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md) | Источники доменов, правила импорта, DoH-проверка, фиксация фактического удалённого IPv4 DoH-соединения, HTTPS-проверка целевого сайта и публикация Source | Нормативный контракт Builder и формата/смысла Source в PR #46 |
| [Smart Hosts Runtime и SmartDNS fallback](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md) | Приоритет local-hosts, обработка клиентского A-запроса, base_verified, smartdns_fallback, Runtime cache, миграция, freshness, retry/backoff, поколения и ошибки | Нормативный целевой контракт Runtime Smart Hosts в PR #46; документ отдельно отмечает текущее расхождение реализации и требуемого поведения |

Если изменение затрагивает больше одной подсистемы, должны быть прочитаны все соответствующие нормативные документы. Например, изменение происхождения IP базовой пары затрагивает как минимум словарь терминов, Builder spec и Runtime semantics.

### 2.2. Операционная и пользовательская документация

| Документ | Назначение | Как использовать |
|---|---|---|
| [README](../README.md) | Назначение плагина, установка, конфигурация, эксплуатация, диагностика и обзор основных режимов | Основной операторский вход в проект. Краткое описание не заменяет профильную спецификацию |
| [Web UI и управление плагином](PLUGIN-MANAGEMENT-UI.md) | Страницы Web UI, редактируемые файлы, API, диагностика, отображение ActiveDoH и групп Health Monitor | Нормативен для описанного пользовательского интерфейса и административных операций; архитектурные DNS-контракты определяются профильными спецификациями |
| [Общая схема архитектуры](architecture.svg) | Визуальное представление основных частей плагина | Иллюстрация. Если схема расходится с нормативной спецификацией, приоритет у текста спецификации; схему нужно исправить |
| [Схема Smart Hosts](smart-hosts.svg) | Визуальное представление потока Smart Hosts | Иллюстрация. Не заменяет Builder spec и Runtime semantics |

### 2.3. Исторический документ — не использовать как текущий контракт

| Документ | Статус | Ограничение |
|---|---|---|
| [Исторический план Smart Hosts Runtime v3.1.x](SMART-HOSTS-AUTO-CACHE-PLAN.md) | Исторический план прежней реализации | Не является нормативной спецификацией текущего multi-source Builder и Runtime PR #46. Его старые предположения о проверяемых IP и кэше не должны переноситься в текущую реализацию без явного повторного утверждения в актуальных спецификациях |

Исторические PR, changelog и закрытые прототипы могут объяснять происхождение решения, но не изменяют действующий контракт сами по себе.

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

Контракт: [SMARTDNS-MODE1-SPEC.md](SMARTDNS-MODE1-SPEC.md).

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

### 4.3. Smart Hosts Runtime для клиентского A-запроса

```text
Клиентский A-запрос
        |
        v
local-hosts IPv4 override
        |
        +-- есть запись --> вернуть ручной IPv4; не заполнять Smart Hosts cache
        |
        v
Runtime cache: base_verified
        |
        +-- актуален --> вернуть базовый IPv4
        |
        v
Runtime cache: smartdns_fallback
        |
        +-- совпадает с текущим SmartDNS selection --> вернуть сразу;
        |   due-проверки базовых кандидатов продолжить в фоне
        |
        +-- отсутствует или устарел
        |
        v
Source candidates + on-demand per-IP проверки
        |
        +-- успех в пределах 750 ms --> base_verified
        |
        +-- нет успеха за 750 ms
        |
        v
Текущий SmartDNS endpoint (если SmartDNS включён и активен)
        |
        +-- пригоден --> сохранить/вернуть smartdns_fallback
        |
        +-- отсутствует --> SERVFAIL
```

Валидный fallback cache hit возвращается без повторного ожидания 750 ms, пока due-проверки базовых кандидатов продолжаются в фоне. При появлении base_verified он имеет приоритет над fallback.

Контракт: [SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md).

## 5. Соответствие документации исходному коду

Таблица связывает основные архитектурные контракты с владельцами реализации. Это карта для поиска и ревью; она не означает, что весь контракт реализован в одном файле.

| Область | Нормативный документ | Основные файлы реализации |
|---|---|---|
| Чтение списка DoH-серверов, ID и URL | Терминология DoH / ActiveDoH / Upstream; SmartDNS spec | config_sources.go, dns_config_management.go, webui_admin.go |
| Конфигурационные Upstream, Snapshot и HTTP-клиент | Терминология DoH / ActiveDoH / Upstream | main.go, config_sources.go |
| Bootstrap resolution hostname-ов endpoint-ов | Терминология DoH / ActiveDoH / Upstream; SmartDNS spec | main.go (bootstrapResolver, newDoHClient) |
| Проверка кандидатов и глобальный выбор ActiveDoH | SmartDNS spec | active_doh.go, active_doh_dns.go, internal/activedoh/selector.go |
| Глобальный SmartDNS IPv4 и его generation | SmartDNS spec | smartdns.go, active_doh.go, internal/activedoh/selector.go |
| Builder: источники, DoH lookup, RemoteAddr, target HTTPS probe, Source publication | Builder spec и терминология | smart_hosts_builder.go, smart_hosts_builder_test.go |
| Runtime Smart Hosts: Source, cache, freshness, backoff и пары | Runtime semantics и Builder spec | smart_hosts.go, smart_hosts_test.go |
| Клиентский DNS path, local-hosts, Smart Hosts и SmartDNS routing | Runtime semantics и SmartDNS spec | main.go, active_doh_dns.go, smartdns.go |
| Административные файлы, API и Web UI | PLUGIN-MANAGEMENT-UI.md | webui_admin.go, webui.go, webui/app.js, webui/index.html |

### 5.1. Связанные тесты

При изменении контракта должны запускаться относящиеся к нему тесты. Основные группы:

- Источники конфигурации и связь ID/URL: config_sources_test.go, webui_admin_test.go.
- Snapshot, UpstreamRuntime и bootstrap: main_test.go и тесты bootstrap/DoH.
- ActiveDoH selection и устойчивость выбора: active_doh_test.go, active_doh_dns_test.go, active_doh_resilience_audit_test.go, тесты в internal/activedoh.
- SmartDNS: smartdns_*_test.go и active_doh_dns_test.go.
- Builder и происхождение IP: smart_hosts_builder_test.go.
- Runtime Smart Hosts, cache, generation и retry/backoff: smart_hosts_test.go, DNS path tests и regression tests PR #46.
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
- отдельное состояние Health Monitor.

Запрещено выводить одно из этих значений из другого без явно описанного и протестированного перехода.

### 6.2. Нельзя смешивать назначение IP-адресов

- Bootstrap IPv4 endpoint-а не автоматически равен фактическому RemoteAddr конкретного запроса.
- Фактический RemoteAddr базовой пары не автоматически равен глобальному SmartDNS IPv4.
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

Исторический план SMART-HOSTS-AUTO-CACHE-PLAN.md не может переопределять Builder spec или Runtime semantics PR #46.

### 6.5. Разделять документированное целевое поведение и фактическую реализацию

Спецификация может описывать требуемое поведение, которое ещё не реализовано. В таком случае:

- документ должен явно маркировать статус требования;
- тесты должны показывать, реализовано ли оно;
- нельзя объявлять соответствие кода только потому, что документ обновлён;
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
- диагностические Web UI DNS-запросы не должны считаться обычными клиентскими запросами для заполнения Smart Hosts Runtime cache.

Эти ограничения закреплены в [Builder spec](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md) и [Runtime semantics](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md).

## 8. Список документов проекта

Для быстрого перехода:

1. [Архитектура плагина и соответствие кода спецификациям — этот документ](PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md)
2. [Терминология DoH servers, ActiveDoH и Upstream](DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md)
3. [SmartDNS Mode 1](SMARTDNS-MODE1-SPEC.md)
4. [Smart Hosts Multi-Source Builder](SMART-HOSTS-MULTI-SOURCE-BUILDER-SPEC.md)
5. [Smart Hosts Runtime и SmartDNS fallback](SMART-HOSTS-RUNTIME-FALLBACK-SEMANTICS.md)
6. [Web UI и управление плагином](PLUGIN-MANAGEMENT-UI.md)
7. [README — эксплуатация и установка](../README.md)
8. [Исторический план Smart Hosts Runtime v3.1.x — справочно, не нормативен для PR #46](SMART-HOSTS-AUTO-CACHE-PLAN.md)
9. [Общая схема архитектуры](architecture.svg)
10. [Схема Smart Hosts](smart-hosts.svg)

---

## Итоговое правило

**Код плагина должен соответствовать нормативным спецификациям, перечисленным в этом индексе.** Для каждой изменяемой подсистемы должны быть понятны её сущности, источник данных, переходы между состояниями, владелец реализации и проверяющие тесты.

Ни одно понятие и ни один адрес не должны трактоваться «по смыслу названия» или по усмотрению автора изменения. Если точного определения или контракта нет — сначала он фиксируется в документации, затем реализуется и проверяется тестами.
