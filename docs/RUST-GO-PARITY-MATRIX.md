# Матрица функционального паритета Rust / Go

**Репозиторий:** agentnht/doh-health-monitor  
**Rust branch:** experiment/rust-core  
**База сравнения:** production Go на main.  
**Статус:** Rust core проходит CI и runtime smoke, но остаётся экспериментальной реализацией. Production release path и manifest на main остаются Go.

Матрица фиксирует проверенные факты, а не обещание полной эксплуатационной эквивалентности. **Matched** означает совпадение проверенного поведения; **Partial** — функциональность есть, но остаётся schema/operational gap; **Open** — требуется нормативное решение или внешняя приёмка.

## Текущая матрица

| Область | Production Go | Rust experiment | Оценка |
|---|---|---|---|
| Production release | scripts/build-release.ps1 собирает Go Linux/amd64 binary; release.yml публикует Go sidecar | scripts/build-rust-core-release.sh собирает отдельный экспериментальный musl ELF и candidate ZIP | **Go остаётся production.** Rust candidate не публикуется как официальный release и не заменяет Go release workflow. |
| Локальная сборка Windows | PowerShell build-release.ps1: проверка версии, go vet ./..., go test ./..., GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build, ZIP + SHA256 | Rust release script запускается на Linux x86_64; PowerShell script не запускает Rust format/test/Clippy | **Разные задачи; README должен явно их разделять.** |
| Plugin Manager CLI | Go binary и scripts/plugin-management.sh | Rust binary поддерживает no-argument manager entrypoint и команды web, check, features, healthcheck | **Matched для проверенных entrypoints**; реальная LucX VPS приёмка остаётся отдельным gate. |
| Web UI lifecycle | UI assets включены в Go binary; команда web запускает отдельный временный процесс и loopback HTTP listener | UI assets embedded; CLI web запускает отдельный временный процесс/listener | **Matched по операторской модели.** Утверждение, что отдельного UI process нет, неверно для обеих реализаций. |
| DoH HTTP transport | Go net/http, HTTP/2, httptrace.GotConn, peer через Conn.RemoteAddr(), hedging | pooled reqwest 0.12 blocking client, rustls-tls-native-roots, HTTP/2 ALPN с HTTP/1.1 fallback, peer через Response::remote_addr(), delayed concurrent hedging | **Основной путь реализован.** Клиент и API отличаются; не описывать Rust как ureq. |
| Peer pin validation | Go проверяет фактический connected peer через GotConn | Rust читает remote_addr() из HTTP response и сверяет peer IP/port с ожидаемым bootstrap endpoint | **Реализовано и покрыто тестами**; не утверждать, что Rust не наблюдает фактический peer. |
| ActiveDoH candidate bootstrap | Go bootstrap resolver и pinned endpoint transport | active_doh_candidates.rs, bootstrap_resolver.rs | **Близко.** Осталась проверка custom/local CA и сети на целевом VPS. |
| Health checks / selector | Общие Go probe results, отдельные Health и selector policies | active_doh_cycle.rs, active_doh_probe_runner.rs, active_doh_selector.rs, active_doh_service.rs | **Близко к целевому контракту.** Общие результаты проверок используются раздельными policies. |
| Group active_upstream | Go publishHealthState() выбирает первый up Upstream в порядке конфигурации, иначе первый не-down | Rust проецирует глобальный ActiveDoH selection в поле группы | **OPEN — нормативный конфликт.** Conformance §3.2 требует независимого Health Monitor state; terminology §12 и §16 задаёт alias глобального выбора. Go as-built соответствует первой модели, Rust — второй. Реализацию Rust не менять до решения владельца контракта. |
| DNS UDP/TCP | Go bounded UDP/TCP listeners, framing, deadlines и overload behavior | Rust bounded workers/queues, UDP truncation, TCP framing, limits, deadlines и graceful shutdown | **Близко;** unit и daemon smoke подтверждают основные пути. |
| DNS cache | Go cache TTL policy, negative/stale cache, canonical key и generation handling | Rust cache/store, TTL admission, negative/failure/stale handling, singleflight, generation guards, QNAME case restore | **Близко.** Различия и исключения должны оцениваться по конкретному cache contract, а не по наличию общего cache. |
| EDNS Padding | Padding option является транспортным заполнением; ненулевые octets допустимы | Rust validator принимает произвольное содержимое EDNS Padding; Padding исключён из canonical cache key | **Согласовано с RFC 7830 §3.** Ненулевой Padding не должен сам по себе приводить к SERVFAIL. |
| SmartDNS | Глобальный ActiveDoH selection и проверенные endpoint IP | active_doh_service.rs, smart_hosts.rs, generation-scoped LKG | **Близко.** Публикуются проверенные IP DoH endpoint-а, LKG ограничен поколением и сроком. |
| Smart Hosts Builder / Runtime | Go Builder, peer observation через GotConn, on-demand cache и fallback | smart_hosts_builder.rs, smart_hosts.rs, peer observation через reqwest response metadata | **Основные механизмы реализованы.** Source/Builder и Runtime cache разделены по текущему контракту; будущая архитектура SRC/SmartDNS split не считается уже внедрённой. |
| HTTP status | Go /healthz, bearer /status, allocator/goroutine metrics | Rust /healthz, bearer /status, doh_bootstrap, last_reload, last_error, process RSS/VM/CPU/threads | **Partial.** Go-specific heap allocator и goroutine metrics не имеют прямого эквивалента в Rust; bootstrap telemetry также не полностью идентична. |
| Lifecycle / LucX events | Go lock/PID, signals, Unix event socket | Rust lock/PID, signals, lucx_events.rs, bounded event endpoint | **CI smoke реализован;** фактическая доставка от LucX и manager shutdown timeout на VPS не подтверждены. |
| Logging | Timestamped level-tagged Go logs | Timestamped level-tagged Rust stderr logs | **Базовый контракт реализован.** Полнота отдельных прикладных событий может отличаться. |

## Проверки и доказательства

### Rust experiment

Последний зафиксированный кодовый CI snapshot прошёл:
- cargo fmt --check;
- cargo check --all-targets;
- **339 unit tests**;
- cargo clippy -- -D warnings;
- Linux x86_64 musl build и static-link/ISA checks;
- embedded UI verification;
- daemon + Plugin Manager smoke;
- canonical release archive, sidecar ZIP и extracted release-layout smoke.

### Production Go

scripts/build-release.ps1 локально выполняет:
- согласование версии manifest, Go source/User-Agent, SSH menu, README и CHANGELOG;
- go vet ./...;
- go test ./...;
- cross-build Linux/amd64 с CGO_ENABLED=0;
- staging, ZIP и SHA-256.

Go GitHub CI дополнительно выполняет:
- go mod tidy и проверку чистоты module files;
- gofmt;
- release metadata consistency;
- shell и JavaScript syntax;
- Web UI reload-hint rendering test;
- plugin-management shell helper tests;
- approved Geosite DNS integration checker tests;
- go vet ./...;
- Go tests с coverage и critical-path coverage gate;
- go test -race ./...;
- DNS fuzz smoke tests;
- DNS resilience benchmark smoke;
- staticcheck;
- govulncheck;
- Linux amd64 test package build.

Успешный CI не заменяет проверку реальной установки/обновления на LucX VPS.

## Открытые вопросы до production switch

1. Согласовать нормативную семантику groups.<group>.active_upstream (см. ниже).
2. Проверить install/start/restart/stop, manager timeout и доставку LucX events на реальном VPS.
3. Проверить системный trust store и custom/local CA целевой системы.
4. Согласовать различия /status или зафиксировать их как допустимую версионированную схему.
5. Проверить фактический candidate ZIP/manifest на целевой платформе.

**Production Go и ветка main не заменяются экспериментальным Rust core.**

## Отдельное решение: семантика groups.<group>.active_upstream

Документы сейчас противоречат друг другу:

- PLUGIN-ARCHITECTURE-AND-CODE-CONFORMANCE.md §3.2: поле — независимое состояние Health Monitor, не alias ActiveDoH.
- DOH-SERVERS-ACTIVEDOH-UPSTREAM-TERMINOLOGY.md §12: для группы ActiveDoH поле отражает глобально выбранный ActiveDoH ID.
- §16 того же terminology document повторяет alias-интерпретацию.
- Go publishHealthState() реализует независимый first-healthy выбор.
- Rust публикует в поле группы глобальный ActiveDoH selection.

До согласования не менять реализацию и не называть расхождение исправленным.

Варианты для утверждения:

**A. Независимое поле Health Monitor (as-built Go).**  
active_upstream остаётся first-healthy/health-state projection группы. Глобальный ActiveDoH selection публикуется отдельно. UI показывает оба состояния. Это сохраняет смысл Health Monitor и не смешивает «здоров» с «выбран глобальным selector».

**B. Alias глобального ActiveDoH (target из §12).**  
Для ActiveDoH-группы active_upstream всегда равен ActiveDoHSelector.Current().Candidate.ServerID. Тогда Go as-built должен быть признан несовместимым с целевым контрактом; отдельно нужно определить поведение для групп, не участвующих в глобальном ActiveDoH pool.

**C. Развести поля явно.**  
Оставить active_upstream для независимого Health Monitor state, а для глобального выбора использовать отдельное поле/объект active_doh (уже присутствующий в status). Это наиболее явно разделяет две state machine и не требует называть два разных значения одним термином.

Решение по A/B/C должен подтвердить владелец архитектурного контракта. До этого Rust implementation остаётся без изменений, а документы должны помечать вопрос как OPEN.
