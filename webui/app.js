(() => {
  const $ = (id) => document.getElementById(id);
  const text = (id, value) => { $(id).textContent = value == null || value === "" ? "—" : String(value); };
  const number = (value) => new Intl.NumberFormat("ru-RU").format(Number(value || 0));
  const when = (value) => value ? new Date(value).toLocaleString("ru-RU") : "—";
  // The daemon reports the interval it really uses (reload_interval_seconds).
  function reloadHint(result) {
    const seconds = Number(result && result.reload_interval_seconds);
    return seconds > 0 ? "в течение " + seconds + " с" : "при ближайшей проверке";
  }
  let configState = null;
  const sourceState = { doh: [], checks: [], hosts: [] };

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body != null) headers.set("Content-Type", "application/json");
    const response = await fetch(path, {
      ...options, headers, cache: "no-store", credentials: "same-origin"
    });
    let payload = {};
    try { payload = await response.json(); } catch (_) { /* handled below */ }
    if (!response.ok) throw new Error(payload.error || ("HTTP " + response.status));
    return payload;
  }

  function notice(id, message, good) {
    const node = $(id);
    node.textContent = message || "";
    node.classList.toggle("success", Boolean(good));
    node.classList.toggle("error", Boolean(message) && !good);
  }

  function renderGroups(groups) {
    const root = $("groups");
    const expandedUpstreams = new Set(
      Array.from(root.querySelectorAll("details[data-upstream-key]"))
        .filter((details) => details.open)
        .map((details) => details.dataset.upstreamKey)
    );
    root.replaceChildren();
    const entries = Object.entries(groups || {});
    if (!entries.length) {
      root.textContent = "Нет данных о группах.";
      return;
    }

    for (const [id, group] of entries) {
      const section = document.createElement("section");
      section.className = "group";
      const heading = document.createElement("h3");
      heading.textContent = id;
      const active = document.createElement("p");
      active.textContent = "Активный upstream: " + (group.active_upstream || "—");
      const list = document.createElement("ul");
      list.className = "upstream-list";

      for (const [upstreamID, state] of Object.entries(group.upstreams || {})) {
        const item = document.createElement("li");
        item.className = "upstream";
        const details = document.createElement("details");
        const expansionKey = JSON.stringify([id, upstreamID]);
        details.dataset.upstreamKey = expansionKey;
        details.open = expandedUpstreams.has(expansionKey);
        const summary = document.createElement("summary");
        const duration = state.check_duration_ms == null ? "" : " · Check duration: " + number(state.check_duration_ms) + " мс";
        const stateValue = String(state.state || "unknown");
        const stateLabel = document.createElement("span");
        stateLabel.className = "upstream-state";
        stateLabel.textContent = stateValue === "up" || stateValue === "down" ? stateValue.toUpperCase() : stateValue;
        if (stateValue.toLowerCase() === "up") stateLabel.classList.add("upstream-state-up");
        if (stateValue.toLowerCase() === "down") stateLabel.classList.add("upstream-state-down");
        summary.append(document.createTextNode(upstreamID + ": "), stateLabel, document.createTextNode(duration));
        const meta = document.createElement("p");
        meta.className = "muted";
        meta.textContent = "Последняя проверка: " + when(state.last_check) +
          " · Успешных подряд: " + number(state.success_streak) +
          " · Неуспешных подряд: " + number(state.failure_streak);
        details.append(summary, meta);

        const checks = Array.isArray(state.checks) ? state.checks : [];
        if (checks.length) {
          const checkTitle = document.createElement("p");
          checkTitle.className = "check-title";
          checkTitle.textContent = "Результаты проверок";
          const checkList = document.createElement("ul");
          checkList.className = "check-list";
          for (const check of checks) {
            const checkItem = document.createElement("li");
            const requirement = check.required ? "обязательная" : "дополнительная";
            let result = check.domain + " · " + requirement + " · DNS: " + (check.dns_ok ? "OK" : "ошибка");
            if (check.http_checked) {
              result += " · HTTP: " + (check.http_ok ? "OK" : "ошибка");
              if (check.http_status) result += " (" + check.http_status + ")";
            } else {
              result += " · HTTP: не проверялся";
            }
            checkItem.textContent = result;
            checkList.append(checkItem);
          }
          details.append(checkTitle, checkList);
        } else {
          const noChecks = document.createElement("p");
          noChecks.className = "muted";
          noChecks.textContent = "Детальные DNS/HTTP-проверки не настроены.";
          details.append(noChecks);
        }
        item.append(details);
        list.append(item);
      }
      section.append(heading, active, list);
      root.append(section);
    }
  }

  function appendMetric(root, label, value, helpText) {
    const row = document.createElement("div");
    row.className = "metric";
    const name = document.createElement("span");
    name.textContent = label;
    if (helpText) {
      const help = document.createElement("span");
      help.className = "help-tip";
      help.tabIndex = 0;
      help.setAttribute("role", "img");
      help.setAttribute("aria-label", "Справка: " + helpText);
      help.dataset.tooltip = helpText;
      help.textContent = "?";
      name.append(document.createTextNode(" "), help);
    }
    const detail = document.createElement("strong");
    detail.textContent = value == null || value === "" ? "—" : String(value);
    row.append(name, detail);
    root.append(row);
  }

  function renderSmartDNS(smart, upstream) {
    const root = $("smartdns");
    root.replaceChildren();
    const addMetric = (label, value, helpText) => appendMetric(root, label, value, helpText);
    if (!smart) {
      addMetric("Состояние", "Статус недоступен");
    } else {
      const health = smart.endpoint_health || (smart.active ? "healthy" : "unavailable");
      const labels = {
        healthy: "Активен",
        degraded: "Работает на последнем известном адресе",
        unavailable: "Нет доступного проверенного endpoint"
      };
      addMetric("Состояние", labels[health] || health);
      if (smart.active) {
        addMetric("IPv4 endpoint SmartDNS для A-ответов", smart.ipv4);
        addMetric("IPv6 endpoint (внутренние проверки)", smart.ipv6 || (smart.ipv6_enabled ? "нет подходящего" : "не используется"));
        addMetric("Активен с", when(smart.since));
        addMetric("Проверен", when(smart.updated_at) + " (" + number(smart.age_seconds) + " с назад)");
        addMetric("TTL A-ответа", number(smart.answer_ttl_seconds) + " с");
        if (smart.last_known_good) {
          addMetric("Источник адреса", "Last Known Good");
        }
      } else {
        addMetric("SmartDNS A-ветка", "нет endpoint; Smart Hosts отображается отдельно");
      }
    }

    // ActiveDoH is an internal upstream selector of the mandatory SmartDNS
    // subsystem, not a separately managed DNS mode.
    if (!upstream) {
      addMetric("Выбранный DoH upstream", "Пока не выбран");
      return;
    }
    addMetric("Выбранный DoH upstream", upstream.server_id + " (" + upstream.hostname + ")");
    addMetric("Bootstrap IPv4 upstream", (upstream.ipv4 || []).join(", ") || "нет");
    addMetric("Bootstrap IPv6 upstream", (upstream.ipv6 || []).join(", ") || "нет");
    addMetric("Результат проверок upstream", number(upstream.score) + "/" + number(upstream.check_count));
    addMetric("EWMA probe latency", upstream.latency_ms > 0 ? number(upstream.latency_ms) + " ms" : "—");
    addMetric("Поколение upstream", number(upstream.generation));
    addMetric("Upstream выбран", when(upstream.selected_at));
    addMetric("Bootstrap IP актуальны до", when(upstream.fresh_until),
      "Это срок актуальности текущего набора bootstrap IP, а не время гарантированной доступности или запланированного переключения.");
  }

  function renderSmartHosts(smart) {
    const root = $("smart-hosts");
    root.replaceChildren();
    const addMetric = (label, value) => appendMetric(root, label, value);
    if (!smart || !smart.enabled) {
      addMetric("Состояние", "Выключен");
      return;
    }
    addMetric("Состояние", smart.last_error ? "Работает с предупреждением" : "Активен");
    addMetric("Домены SRC", number(smart.source_domains));
    addMetric("IP-кандидаты SmartDNS", number(smart.source_ipv4_candidates));
    addMetric("Кэшированные домены / IP", number(smart.cache_domains) + " / " + number(smart.cache_ipv4));
    addMetric("Успешные / неуспешные пробы", number(smart.probe_successes) + " / " + number(smart.probe_failures));
    if (smart.last_error) addMetric("Последняя ошибка Smart Hosts", smart.last_error);
  }

  function renderSrcUpdater(src) {
    const root = $("src-updater");
    root.replaceChildren();
    const addMetric = (label, value) => appendMetric(root, label, value);
    if (!src) { addMetric("Состояние", "Статус недоступен"); return; }
    const labels = { healthy: "Работает", degraded: "Есть ошибки источников", pending: "Ожидает первого обновления" };
    addMetric("Состояние", labels[src.state] || src.state || "Неизвестно");
    addMetric("Домены SRC", number(src.domain_count));
    addMetric("Источники: ошибки / всего", number(src.source_errors) + " / " + number(src.source_count));
    addMetric("Поколение SRC", src.generation ? String(src.generation).slice(0, 16) : "ещё не опубликовано");
    addMetric("Последнее обновление", when(src.last_update_at));
    addMetric("Следующее плановое обновление", "через 24 часа после завершения цикла");
    if (src.last_error) addMetric("Ошибка SRC", src.last_error);
    for (const source of (src.sources || [])) {
      const sha = source.last_commit_sha ? source.last_commit_sha.slice(0, 12) : "ещё не получен";
      const contentHash = source.content_hash ? source.content_hash.slice(0, 12) : "нет";
      const fetched = source.last_successful_fetch ? when(source.last_successful_fetch) : "нет успешной загрузки";
      const checked = source.last_checked_at ? when(source.last_checked_at) : "не проверялся";
      addMetric("Источник " + source.source_id, sha + " · " + fetched);
      addMetric("Проверка " + source.source_id, checked + " · SHA256 " + contentHash);
      if (source.last_error) addMetric("Ошибка " + source.source_id, source.last_error);
    }
  }

  function renderSmartDNSPrewarmer(prewarmer) {
    const root = $("smartdns-prewarmer");
    root.replaceChildren();
    const addMetric = (label, value) => appendMetric(root, label, value);
    if (!prewarmer) { addMetric("Состояние", "Статус недоступен"); return; }
    const labels = { ready: "Готов", partial: "Есть домены без IP-кандидатов", degraded: "Ошибка последнего цикла", pending: "Ожидает первого подогрева", disabled: "Выключен вместе со Smart Hosts" };
    addMetric("Состояние", labels[prewarmer.state] || prewarmer.state || "Неизвестно");
    addMetric("Поколение SRC", prewarmer.src_generation ? String(prewarmer.src_generation).slice(0, 16) : "нет");
    addMetric("Поколение списка", prewarmer.list_generation ? String(prewarmer.list_generation).slice(0, 16) : "не опубликовано");
    addMetric("Домены списка", number(prewarmer.domain_count));
    addMetric("Домены с кандидатами", number(prewarmer.candidate_domains));
    addMetric("Sentinel-домены без кандидатов", number(prewarmer.sentinel_domains));
    addMetric("IPv4-кандидаты", number(prewarmer.candidate_ips));
    addMetric("Последняя попытка", when(prewarmer.last_attempt_at));
    addMetric("Последний успешный подогрев", when(prewarmer.last_success_at));
    addMetric("Проверено пар / резолверов", number(prewarmer.last_checked_pairs) + " / " + number(prewarmer.last_resolver_count));
    if (prewarmer.last_error) addMetric("Ошибка Prewarmer", prewarmer.last_error);
  }

  function renderQuadDoH(quad) {
    const root = $("quad-doh");
    root.replaceChildren();
    const addMetric = (label, value) => appendMetric(root, label, value);
    if (!quad) { addMetric("Состояние", "Статус недоступен"); return; }
    addMetric("Последний результат", quad.available ? "Запрос завершился успешно" : "Запрос неуспешен или ещё не выполнялся");
    addMetric("Endpoint", quad.hostname);
    addMetric("Запросы / успехи / ошибки", number(quad.requests) + " / " + number(quad.successes) + " / " + number(quad.failures));
    addMetric("Circuit breaker", quad.circuit_breaker ? quad.circuit_breaker.state : "—");
    addMetric("Повторная проверка через", number(quad.circuit_breaker && quad.circuit_breaker.retry_in_ms) + " ms");
    addMetric("Bulkhead: активно / лимит", number(quad.bulkhead_active) + " / " + number(quad.bulkhead_limit));
    addMetric("Отказы bulkhead", number(quad.bulkhead_rejected));
    addMetric("Кэш: записи / попадания", number(quad.cache_entries) + " / " + number(quad.cache_hits));
    if (quad.last_error) addMetric("Последняя ошибка Quad DoH", quad.last_error);
  }

  async function loadStatus() {
    $("refresh").disabled = true;
    text("updated", "Загрузка…");
    try {
      const status = await api("/api/v1/status");
      text("version", status.version);
      text("daemon", "Доступен");
      text("started", when(status.started_at));
      text("dns-udp", status.dns_udp);
      text("dns-tcp", status.dns_tcp);
      text("queries", number(status.queries));
      text("failures", number(status.failures));
      text("cache-hits", number(status.cache_hits));
      text("dns-coalesced", number(status.dns_coalesced));
      text("stale-cache-hits", number(status.stale_cache_hits));
      text("bootstrap-extra-attempts", number(status.bootstrap_extra_attempts));
      text("hedge-wins", number(status.hedge_wins));
      text("dns-quality-rejections", number(status.dns_quality_rejections));
      text("active-udp", number(status.active_udp));
      text("active-tcp", number(status.active_tcp));
      text("udp-dropped", number(status.udp_dropped));
      text("cache", status.cache && status.cache.enabled
        ? number(status.cache.entries) + " / " + number(status.cache.max_entries) + " записей"
        : "Выключен");
      text("gemini", status.gemini_api);
      text("updated", when(status.updated_at));
      renderSmartDNS(status.smartdns, status.active_doh);
      renderSmartHosts(status.smart_hosts);
      renderSrcUpdater(status.src_updater);
      renderSmartDNSPrewarmer(status.smartdns_prewarmer);
      renderQuadDoH(status.quad_doh);
      renderGroups(status.groups);
      $("error").textContent = "";
    } catch (error) {
      text("daemon", "Недоступен");
      $("error").textContent = "Не удалось получить состояние: " + error.message;
      text("updated", "Ошибка обновления");
    } finally {
      $("refresh").disabled = false;
    }
  }

  function setPath(object, path, value) {
    const parts = path.split(".");
    let target = object;
    for (const part of parts.slice(0, -1)) target = target[part];
    target[parts[parts.length - 1]] = value;
  }

  function addConfigField(container, labelText, path, value, kind = "text") {
    if (kind === "checkbox") {
      const label = document.createElement("label");
      label.className = "check-field";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = Boolean(value);
      input.dataset.path = path;
      input.dataset.kind = kind;
      const span = document.createElement("span");
      span.textContent = labelText;
      label.append(input, span);
      container.append(label);
      return;
    }
    const label = document.createElement("label");
    label.className = "field";
    label.textContent = labelText;
    const input = document.createElement("input");
    input.type = kind === "number" ? "number" : "text";
    input.value = value == null ? "" : String(value);
    input.dataset.path = path;
    input.dataset.kind = kind;
    label.append(input);
    container.append(label);
  }

  function renderConfig(config) {
    configState = config;
    $("config-smart-hosts").replaceChildren();
    $("config-general").replaceChildren();
    $("config-health").replaceChildren();
    $("config-cache").replaceChildren();
    $("config-gemini").replaceChildren();

    const smartHostsSettings = $("config-smart-hosts");
    addConfigField(smartHostsSettings, "Включить Smart Hosts", "smart_hosts_enabled", config.smart_hosts_enabled, "checkbox");
    const smartHostsToggle = smartHostsSettings.querySelector('input[data-path="smart_hosts_enabled"]');
    const sourceCatalogHint = document.createElement("p");
    sourceCatalogHint.className = "muted";
    sourceCatalogHint.textContent = "Состав внешних источников больше не переключается preset-ом: управляйте отдельными источниками во вкладке SRC sources. Старое поле режима используется только для первоначального заполнения каталога при первой установке.";
    smartHostsSettings.append(sourceCatalogHint);
    addConfigField(smartHostsSettings, "Перепроверять IP-кандидаты SmartDNS каждые (мин., 30–60)", "smart_hosts_source_poll_interval_minutes", config.smart_hosts_source_poll_interval_minutes || 60, "number");
    const sourcePollInput = smartHostsSettings.querySelector('input[data-path="smart_hosts_source_poll_interval_minutes"]');
    sourcePollInput.min = "30";
    sourcePollInput.max = "60";
    sourcePollInput.step = "1";
    const syncSmartHostsControls = () => {
      sourcePollInput.disabled = !smartHostsToggle.checked;
    };
    smartHostsToggle.addEventListener("change", syncSmartHostsControls);
    syncSmartHostsControls();

    const general = $("config-general");
    const dnsListenerHint = document.createElement("p");
    dnsListenerHint.className = "muted";
    dnsListenerHint.textContent = config.initialized
      ? `DNS listener: ${config.dns_listen_udp} (UDP/TCP). Порт управляется только через SSH-команду dhm → «Инициализация плагина».`
      : "DNS listener не инициализирован. Используйте SSH-команду dhm → «Инициализация плагина» для выбора свободного порта.";
    general.append(dnsListenerHint);
    addConfigField(general, "HTTP listener", "http_listen", config.http_listen);
    addConfigField(general, "Reload interval (сек.)", "reload_interval_seconds", config.reload_interval_seconds, "number");
    addConfigField(general, "DNS query timeout (сек.)", "dns_query_timeout_seconds", config.dns_query_timeout_seconds, "number");
    addConfigField(general, "DoH timeout (сек.)", "doh_timeout_seconds", config.doh_timeout_seconds, "number");
    addConfigField(general, "Quad DoH URL", "quad_doh_url", config.quad_doh_url);
    addConfigField(general, "Quad DoH timeout (сек.)", "quad_doh_timeout_seconds", config.quad_doh_timeout_seconds, "number");
    addConfigField(general, "DNS max concurrent", "dns_max_concurrent", config.dns_max_concurrent, "number");
    addConfigField(general, "Использовать IPv6 в проверках upstream", "ipv6_enabled", config.ipv6_enabled, "checkbox");

    const health = $("config-health");
    addConfigField(health, "Interval (сек.)", "health.interval_seconds", config.health.interval_seconds, "number");
    addConfigField(health, "Timeout (сек.)", "health.timeout_seconds", config.health.timeout_seconds, "number");
    addConfigField(health, "Failure threshold", "health.failure_threshold", config.health.failure_threshold, "number");
    addConfigField(health, "Success threshold", "health.success_threshold", config.health.success_threshold, "number");

    const cache = $("config-cache");
    addConfigField(cache, "Enabled", "cache.enabled", config.cache.enabled, "checkbox");
    addConfigField(cache, "Не кэшировать при TTL ниже (сек.)", "cache.min_ttl_seconds", config.cache.min_ttl_seconds, "number");
    addConfigField(cache, "Max TTL (сек.)", "cache.max_ttl_seconds", config.cache.max_ttl_seconds, "number");
    addConfigField(cache, "Negative TTL (сек.)", "cache.negative_ttl_seconds", config.cache.negative_ttl_seconds, "number");
    addConfigField(cache, "Stale TTL (сек.)", "cache.stale_ttl_seconds", config.cache.stale_ttl_seconds, "number");
    addConfigField(cache, "Max entries", "cache.max_entries", config.cache.max_entries, "number");
    addConfigField(cache, "Max bytes", "cache.max_bytes", config.cache.max_bytes, "number");
    $("config-bootstrap").value = (config.bootstrap_resolvers || []).join("\n");
    $("config-quad-bootstrap").value = (config.quad_doh_bootstrap_resolvers || []).join("\n");

    const gemini = $("config-gemini");
    addConfigField(gemini, "Enabled", "gemini_api.enabled", config.gemini_api.enabled, "checkbox");
    addConfigField(gemini, "Required for group", "gemini_api.required_for_group", config.gemini_api.required_for_group, "checkbox");
    addConfigField(gemini, "Group ID", "gemini_api.group_id", config.gemini_api.group_id);
    addConfigField(gemini, "Model", "gemini_api.model", config.gemini_api.model);
    addConfigField(gemini, "Interval (сек.)", "gemini_api.interval_seconds", config.gemini_api.interval_seconds, "number");
    addConfigField(gemini, "Key file (relative path)", "gemini_api.key_file", config.gemini_api.key_file);
    addConfigField(gemini, "Max output tokens", "gemini_api.max_output_tokens", config.gemini_api.max_output_tokens, "number");
    const promptLabel = document.createElement("label");
    promptLabel.className = "field";
    promptLabel.style.gridColumn = "1 / -1";
    promptLabel.textContent = "Prompt";
    const prompt = document.createElement("textarea");
    prompt.rows = 2;
    prompt.dataset.path = "gemini_api.prompt";
    prompt.dataset.kind = "text";
    prompt.value = config.gemini_api.prompt || "";
    promptLabel.append(prompt);
    gemini.append(promptLabel);
  }

  async function loadConfig() {
    const config = await api("/api/v1/config");
    renderConfig(config);
  }

  function collectConfig() {
    if (!configState) throw new Error("Конфигурация ещё не загружена");
    const next = JSON.parse(JSON.stringify(configState));
    for (const input of document.querySelectorAll("[data-path]")) {
      let value;
      if (input.dataset.kind === "checkbox") value = input.checked;
      else if (input.dataset.kind === "number") value = Number(input.value);
      else value = input.value;
      setPath(next, input.dataset.path, value);
    }
    next.bootstrap_resolvers = $("config-bootstrap").value.split(/\r?\n/).map(v => v.trim()).filter(Boolean);
    next.quad_doh_bootstrap_resolvers = $("config-quad-bootstrap").value.split(/\r?\n/).map(v => v.trim()).filter(Boolean);
    // DNS listener lifecycle and port are exclusively managed by DHM initialization.
    delete next.initialized;
    delete next.dns_listen_udp;
    delete next.dns_listen_tcp;
    return next;
  }

  async function saveConfig() {
    const button = $("save-config");
    button.disabled = true;
    notice("config-note", "Сохранение…", false);
    try {
      const nextConfig = collectConfig();
      const sourceModeChanged = configState && nextConfig.smart_hosts_source_mode !== configState.smart_hosts_source_mode;
      const result = await api("/api/v1/config", { method: "POST", body: JSON.stringify(nextConfig) });
      renderConfig(result.config);
      let message = result.restart_required
        ? "Сохранено с резервной копией config.json.bak. Изменение HTTP listener/dns_max_concurrent вступит в силу после перезапуска плагина."
        : "Конфигурация сохранена с резервной копией config.json.bak. Новые значения будут применены hot reload " + reloadHint(result) + ".";
      if (sourceModeChanged) message += " Режим источников Smart Hosts изменён: Builder загрузит выбранные каталоги и запустит проверку после обнаружения их текущих версий.";
      notice("config-note", message, true);
    } catch (error) {
      notice("config-note", error.message, false);
    } finally {
      button.disabled = false;
    }
  }

  async function resetConfigSection(section) {
    const button = document.querySelector('[data-default-section="' + section + '"]');
    if (button) button.disabled = true;
    try {
      const result = await api("/api/v1/config/defaults", { method: "POST", body: JSON.stringify({ section }) });
      renderConfig(result.config);
      notice("config-note", "Раздел " + section + " восстановлен по умолчанию и сохранён.", true);
    } catch (error) {
      notice("config-note", error.message, false);
    } finally {
      if (button) button.disabled = false;
    }
  }

  const sourceFields = {
    doh: ["ID", "HTTPS URL"],
    checks: ["Domain", "QTypes", "Required (0/1)", "HTTP URL", "Expected status", "Verify OIDC (0/1)"],
    hosts: ["Hostname", "IPv4 (comma-separated)", "IPv6 (comma-separated)"]
  };

  function renderSource(kind) {
    const body = $(kind === "doh" ? "doh-rows" : kind === "checks" ? "check-rows" : "hosts-rows");
    body.replaceChildren();
    sourceState[kind].forEach((row, index) => {
      const tr = document.createElement("tr");
      if (!row.editable) {
        const td = document.createElement("td");
        td.colSpan = kind === "doh" ? 4 : kind === "checks" ? 8 : 5;
        td.className = "source-comment";
        td.textContent = row.raw || "#";
        tr.append(td);
        body.append(tr);
        return;
      }

      const enabledCell = document.createElement("td");
      const enabled = document.createElement("input");
      enabled.type = "checkbox";
      enabled.checked = Boolean(row.active);
      enabled.setAttribute("aria-label", "Активировать строку " + (index + 1));
      enabled.addEventListener("change", () => { row.active = enabled.checked; });
      enabledCell.append(enabled);
      tr.append(enabledCell);

      sourceFields[kind].forEach((fieldName, fieldIndex) => {
        const td = document.createElement("td");
        const input = document.createElement("input");
        input.type = "text";
        input.value = row.fields[fieldIndex] || "";
        input.placeholder = fieldName;
        input.setAttribute("aria-label", fieldName + ", строка " + (index + 1));
        input.addEventListener("input", () => { row.fields[fieldIndex] = input.value; });
        if (!row.active) input.style.opacity = ".65";
        td.append(input);
        tr.append(td);
      });

      const actionCell = document.createElement("td");
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "danger small";
      remove.textContent = "del";
      remove.setAttribute("aria-label", "Удалить строку " + (index + 1));
      remove.addEventListener("click", () => {
        sourceState[kind].splice(index, 1);
        renderSource(kind);
      });
      actionCell.append(remove);
      tr.append(actionCell);
      body.append(tr);
    });
  }

  async function loadSources() {
    const data = await api("/api/v1/sources");
    sourceState.doh = data.doh || [];
    sourceState.checks = data.checks || [];
    sourceState.hosts = data.hosts || [];
    renderSource("doh");
    renderSource("checks");
    renderSource("hosts");
  }

  function addSourceRow(kind) {
    const count = kind === "doh" ? 2 : kind === "checks" ? 6 : 3;
    sourceState[kind].push({ active: true, editable: true, fields: Array(count).fill("") });
    renderSource(kind);
    const body = $(kind === "doh" ? "doh-rows" : kind === "checks" ? "check-rows" : "hosts-rows");
    const last = body.querySelector("tr:last-child");
    const firstInput = last && last.querySelector("input[type=text]");
    if (firstInput) firstInput.focus();
  }

  async function saveSources(kind) {
    const button = $(kind === "doh" ? "doh-save" : kind === "checks" ? "check-save" : "hosts-save");
    const note = kind === "doh" ? "doh-note" : kind === "checks" ? "check-note" : "hosts-note";
    button.disabled = true;
    notice(note, "Проверка и сохранение…", false);
    try {
      const result = await api("/api/v1/sources", {
        method: "POST",
        body: JSON.stringify({ kind, rows: sourceState[kind] })
      });
      await loadSources();
      notice(note, "Список сохранён. Демон перечитает его автоматически " + reloadHint(result) + ".", true);
    } catch (error) {
      notice(note, error.message, false);
    } finally {
      button.disabled = false;
    }
  }

  function renderTests(summary) {
    const root = $("test-results");
    root.replaceChildren();
    const label = summary.status + " · OK: " + number(summary.passed) +
      " · Предупреждения: " + number(summary.warnings) +
      " · Ошибки: " + number(summary.failed) + " · " + when(summary.run_at);
    text("tests-summary", label);
    for (const test of summary.tests || []) {
      const card = document.createElement("details");
      card.className = "result";

      const head = document.createElement("summary");
      head.className = "result-summary";
      const name = document.createElement("span");
      name.className = "result-name";
      name.textContent = test.name || "Проверка";

      const state = document.createElement("span");
      const passed = test.status === "OK";
      const warning = test.status === "NODATA" || test.status === "NXDOMAIN" || test.status === "WARN";
      state.className = "result-status " + (passed ? "ok" : warning ? "warn" : "bad");
      state.textContent = passed ? "OK" : (test.status || "NotOK");

      const toggle = document.createElement("span");
      toggle.className = "result-toggle";
      toggle.setAttribute("aria-hidden", "true");
      toggle.textContent = passed ? "✓" : warning ? "!" : "›";
      head.append(name, state, toggle);
      card.append(head);

      const content = document.createElement("div");
      content.className = "result-details";
      if (test.domain) {
        const meta = document.createElement("p");
        meta.className = "muted";
        meta.textContent = test.domain + " · " + test.qtype + " · " +
          String(test.transport || "DNS").toUpperCase() + " · " + number(test.duration_ms) + " мс";
        content.append(meta);
      } else if (test.duration_ms) {
        const meta = document.createElement("p");
        meta.className = "muted";
        meta.textContent = number(test.duration_ms) + " мс";
        content.append(meta);
      }
      if (test.answer) {
        const answer = document.createElement("pre");
        answer.textContent = test.answer;
        content.append(answer);
      }
      if (test.reason) {
        const reason = document.createElement("pre");
        reason.textContent = test.reason;
        content.append(reason);
      }
      if (!content.childNodes.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "Дополнительные сведения отсутствуют.";
        content.append(empty);
      }
      card.append(content);
      root.append(card);
    }
  }

  async function runTests() {
    const button = $("run-tests");
    button.disabled = true;
    text("tests-summary", "Проверки выполняются…");
    try {
      const summary = await api("/api/v1/tests/run", { method: "POST", body: "{}" });
      renderTests(summary);
    } catch (error) {
      text("tests-summary", "Не удалось запустить проверки: " + error.message);
    } finally {
      button.disabled = false;
    }
  }

  async function loadBuilderSources() {
    const data = await api("/api/v1/builder-sources");
    $("builder-sources-json").value = JSON.stringify({ sources: data.sources || [] }, null, 2);
    notice("builder-sources-note", "Загружено источников: " + number((data.sources || []).length), true);
  }

  async function saveBuilderSources() {
    const button = $("builder-sources-save");
    button.disabled = true;
    notice("builder-sources-note", "Проверка каталога…", false);
    try {
      let payload;
      try { payload = JSON.parse($("builder-sources-json").value); }
      catch (_) { throw new Error("Некорректный JSON."); }
      const result = await api("/api/v1/builder-sources", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      $("builder-sources-json").value = JSON.stringify({ sources: (result.sources && result.sources.sources) || [] }, null, 2);
      notice("builder-sources-note", "Каталог сохранён. SRC updater подхватит изменения автоматически.", true);
    } catch (error) {
      notice("builder-sources-note", error.message, false);
    } finally {
      button.disabled = false;
    }
  }

  async function loadSmartHostsCache() {
    const button = $("refresh-smart-hosts-cache");
    const output = $("smart-hosts-cache");
    button.disabled = true;
    output.textContent = "Загрузка smart-hosts-cache.txt…";
    try {
      const result = await api("/api/v1/smart-hosts-cache");
      const content = result.content || "";
      output.textContent = content || (result.available ? "Кэш пока пуст." : "Файл ещё не создан. Он появится после подтверждения первого IPv4-адреса.");
      text("smart-hosts-cache-meta", (result.available ? "Файл доступен" : "Файл ещё не создан") + " · Записей: " + number(result.entries) + " · Размер: " + number(result.bytes) + " байт");
    } catch (error) {
      output.textContent = "Не удалось прочитать кэш: " + error.message;
      text("smart-hosts-cache-meta", "Ошибка чтения");
    } finally {
      button.disabled = false;
    }
  }

  function setPageOpen(name, open) {
    const panels = Array.from(document.querySelectorAll("[data-page-panel]"));
    const targetPanels = panels.filter(panel => panel.dataset.pagePanel === name);
    if (!targetPanels.length) return;

    const currentlyOpen = targetPanels.some(panel => !panel.hidden);
    const shouldOpen = open == null ? !currentlyOpen : Boolean(open);

    // Only one management page may be active. Clicking the current tab closes it;
    // clicking another tab replaces the previous page instead of stacking panels.
    panels.forEach(panel => {
      panel.hidden = !shouldOpen || panel.dataset.pagePanel !== name;
    });
    document.querySelectorAll("[data-page]").forEach(button => {
      const selected = shouldOpen && button.dataset.page === name;
      button.setAttribute("aria-selected", String(selected));
      button.setAttribute("aria-expanded", String(selected));
    });
    if (shouldOpen && name === "logs") {
      loadLogs();
    }
    if (shouldOpen && name === "smart-hosts-cache") {
      loadSmartHostsCache();
    }
    if (shouldOpen && name === "hosts") {
      loadSources().catch(error => notice("hosts-note", error.message, false));
    }
    if (shouldOpen && name === "builder-sources") {
      loadBuilderSources().catch(error => notice("builder-sources-note", error.message, false));
    }
  }

  function activatePage(name) {
    setPageOpen(name);
  }

  async function saveGeminiKey() {
    const button = $("save-gemini-key");
    const key = $("gemini-key").value.trim();
    if (!key) {
      notice("config-note", "Сначала введите новый Gemini API key.", false);
      return;
    }
    button.disabled = true;
    try {
      const result = await api("/api/v1/gemini-key", { method: "POST", body: JSON.stringify({ key }) });
      $("gemini-key").value = "";
      notice("config-note", result.message || "Ключ сохранён.", true);
    } catch (error) {
      notice("config-note", error.message, false);
    } finally {
      button.disabled = false;
    }
  }

  async function loadLogs() {
    const button = $("refresh-logs");
    button.disabled = true;
    $("logs").textContent = "Загрузка…";
    try {
      const result = await api("/api/v1/logs?lines=250");
      text("logs-source", "Источник: " + result.source);
      $("logs").textContent = (result.lines || []).join("\n");
    } catch (error) {
      $("logs").textContent = "Не удалось прочитать логи: " + error.message;
    } finally {
      button.disabled = false;
    }
  }

  $("refresh").addEventListener("click", () => {
    loadStatus();
    loadConfig().catch(error => notice("config-note", error.message, false));
  });
  $("logout").addEventListener("click", async () => {
    try {
      await api("/api/v1/logout", { method: "POST" });
      const message = document.createElement("p");
      message.textContent = "Сессия завершена. Закройте эту вкладку. Для нового входа запустите Web UI через SSH-меню повторно.";
      document.body.replaceChildren(message);
    } catch (error) {
      notice("error", error.message, false);
    }
  });
  $("save-config").addEventListener("click", saveConfig);
  $("save-gemini-key").addEventListener("click", saveGeminiKey);
  $("doh-add").addEventListener("click", () => addSourceRow("doh"));
  $("check-add").addEventListener("click", () => addSourceRow("checks"));
  $("hosts-add").addEventListener("click", () => addSourceRow("hosts"));
  $("doh-save").addEventListener("click", () => saveSources("doh"));
  $("check-save").addEventListener("click", () => saveSources("checks"));
  $("hosts-save").addEventListener("click", () => saveSources("hosts"));
  $("run-tests").addEventListener("click", runTests);
  $("refresh-logs").addEventListener("click", loadLogs);
  $("refresh-smart-hosts-cache").addEventListener("click", loadSmartHostsCache);
  $("builder-sources-reload").addEventListener("click", loadBuilderSources);
  $("builder-sources-save").addEventListener("click", saveBuilderSources);
  document.querySelectorAll("[data-page]").forEach(button => {
    button.addEventListener("click", () => activatePage(button.dataset.page));
  });
  document.querySelectorAll("[data-default-section]").forEach(button => {
    button.addEventListener("click", () => resetConfigSection(button.dataset.defaultSection));
  });

  loadStatus();
  loadConfig().catch(error => notice("config-note", error.message, false));
  loadSources().catch(error => {
    notice("doh-note", error.message, false);
    notice("check-note", error.message, false);
    notice("hosts-note", error.message, false);
  });
  window.setInterval(loadStatus, 15000);
})();
