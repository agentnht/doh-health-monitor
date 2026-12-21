const { JSDOM } = require("jsdom");
const fs = require("fs");
const REPO = process.argv[2];
if (!REPO) throw new Error("usage: node webui-reload-hint-render-check.js <repo-root>");
const html = fs.readFileSync(REPO + "/webui/index.html", "utf8").replace(/<script[^>]*src="\/app.js"[^>]*><\/script>/, "");
const appJS = fs.readFileSync(REPO + "/webui/app.js", "utf8");
const cfg = { initialized: true, dns_listen_udp: "127.0.0.1:5533", dns_listen_tcp: "127.0.0.1:5533", http_listen: "127.0.0.1:18765", reload_interval_seconds: 7,
  dns_query_timeout_seconds: 15, doh_timeout_seconds: 10, dns_max_concurrent: 256, health: { interval_seconds: 1, timeout_seconds: 1, failure_threshold: 1, success_threshold: 1 },
  cache: { enabled: true, min_ttl_seconds: 1, max_ttl_seconds: 1, negative_ttl_seconds: 1, stale_ttl_seconds: 1, max_entries: 1, max_bytes: 1 },
  bootstrap_resolvers: ["1.1.1.1"], gemini_api: { enabled: false, required_for_group: false, group_id: "g", model: "m", interval_seconds: 1, key_file: "k", prompt: "p", max_output_tokens: 1 },
  smart_hosts_enabled: false, smart_hosts_source_mode: "multi-source", smart_hosts_source_poll_interval_minutes: 60, ipv6_enabled: false };
async function run(label, postBody) {
  const { window } = new JSDOM(html, { runScripts: "outside-only", pretendToBeVisual: true });
  window.Headers = class { constructor(h){this.m=new Map(Object.entries(h||{}));} set(k,v){this.m.set(k,v);} };
  window.fetch = async (path, opts) => {
    const post = opts && opts.method === "POST";
    const body = path.includes("/api/v1/config") ? (post ? postBody : cfg) : { id: "x", groups: {}, smartdns: { enabled: false, answer_ttl_seconds: 60 } };
    return { ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) };
  };
  window.eval(appJS);
  await new Promise((r) => setTimeout(r, 150));
  if (window.document.querySelector('input[data-path="smartdns_enabled"]')) throw new Error("obsolete SmartDNS toggle is still rendered");
  window.document.getElementById("save-config").click();
  await new Promise((r) => setTimeout(r, 150));
  const message = window.document.getElementById("config-note").textContent;
  console.log("[" + label + "]", message);
  window.close();
  return message;
}
(async () => {
  const seven = await run("daemon reports 7 s", { ok: true, restart_required: false, config: cfg, reload_interval_seconds: 7 });
  const five = await run("daemon reports 5 s", { ok: true, restart_required: false, config: cfg, reload_interval_seconds: 5 });
  const older = await run("older daemon, field absent", { ok: true, restart_required: false, config: cfg });
  for (const [name, message, value] of [
    ["7 s", seven, "7 с"], ["5 s", five, "5 с"], ["legacy daemon", older, "при ближайшей проверке"]
  ]) {
    if (!message.includes(value)) throw new Error(name + " rendered an unexpected reload hint: " + message);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
