const get = (id) => document.getElementById(id);
const escape = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char]);
const format = (value, maximumFractionDigits = 2) => value.toLocaleString("fr-FR", {maximumFractionDigits});
const fraction = (count, total) => total ? `${format(count / total * 100)} %` : "—";
let dashboard;
let selected;
let busy = false;

async function request(path, method = "GET") {
  const response = await fetch(path, {method});
  const body = await response.json();
  if (!response.ok) throw new Error(body.error ?? `HTTP ${response.status}`);
  return body;
}

function technique(id) {
  return `<a class="technique" href="https://attack.mitre.org/techniques/${escape(id.replace(".", "/"))}/" target="_blank" rel="noopener noreferrer">${escape(id)}</a>`;
}

function renderDashboard() {
  const m = dashboard.metrics;
  const metrics = [
    ["Journaux collectés", format(m.events), `${format(m.alerts)} alertes · ${format(m.actions)} actions locales`],
    ["Taux de détection", fraction(m.detected, m.trials), `${m.detected} / ${m.trials} rejeux avec alerte attendue`],
    ["Faux positifs", fraction(m.false_positives, m.baseline), `${m.false_positives} / ${m.baseline} événements de référence`],
    ["Délai moyen", m.latency_ms === null ? "—" : `${format(m.latency_ms)} ms`, "Ingestion → détection locale"],
  ];
  get("metrics").innerHTML = metrics.map(([label, value, detail]) =>
    `<article class="metric"><span>${label}</span><strong>${value}</strong><small>${detail}</small></article>`).join("");
  get("scenarios").innerHTML = Object.entries(dashboard.scenarios).map(([id, [title, description, rule, count]]) => `
    <article class="scenario">
      <div class="scenario-heading"><h3>${escape(title)}</h3><span class="tag">${count} log${count > 1 ? "s" : ""}</span></div>
      <p>${escape(description)}</p>
      <button type="button" data-replay="${id}">Rejouer<span class="sr-only"> ${escape(title)}</span><span aria-hidden="true"> →</span></button>
    </article>`).join("");
  renderHistory();
  renderRules();
}

function renderHistory() {
  get("history-count").textContent = `${dashboard.runs.length} rejeu${dashboard.runs.length === 1 ? "" : "x"} récents`;
  get("history").innerHTML = dashboard.runs.length ? `<div class="history-list" aria-label="Rejeux récents">${dashboard.runs.map((run) => `
    <button type="button" data-run="${run.id}" aria-pressed="${selected === run.id}">
      <strong>${escape(dashboard.scenarios[run.scenario][0])}</strong>
      <span>${new Date(run.created).toLocaleTimeString("fr-FR")} · ${run.events} log${run.events > 1 ? "s" : ""} · ${run.alerts} alerte${run.alerts === 1 ? "" : "s"}</span>
    </button>`).join("")}</div>` : "";
  if (!selected) get("report").innerHTML = `<div class="empty"><div aria-hidden="true">↳</div><h3>Aucun rejeu pour le moment</h3><p>Choisissez un scénario pour examiner ses journaux, ses alertes et les actions associées.</p></div>`;
}

function renderRules() {
  const query = get("rule-search").value.toLocaleLowerCase("fr-FR").trim();
  const rules = dashboard.rules.filter((rule) => `${rule.id} ${rule.technique} ${rule.title}`.toLowerCase().includes(query));
  get("rule-catalog").innerHTML = rules.length ? `<table><thead><tr><th scope="col">ID</th><th scope="col">Détection</th>
    <th scope="col">ATT&amp;CK</th><th scope="col">Niveau</th><th scope="col">Faux positif plausible</th></tr></thead><tbody>${rules.map((rule) => `
      <tr><td>${rule.id}</td><td><details><summary>${escape(rule.title)}</summary><code>${escape(rule.logic)}</code></details></td>
      <td>${technique(rule.technique)}</td><td>${rule.level} / 15</td><td>${escape(rule.false_positive)}</td></tr>`).join("")}</tbody></table>` :
    `<p class="no-rules">Aucune règle ne correspond au filtre.</p>`;
}

function renderIncident(incident, baseline) {
  const {rule, response} = incident;
  const sent = new Date(incident.created).toLocaleTimeString("fr-FR");
  const state = incident.verified ? "Vérifié" : "À vérifier";
  return `<article class="incident">
    <div class="incident-heading"><div><p class="quiet">Alerte ${rule.id} · ${technique(rule.technique)}</p><h4>${escape(rule.title)}</h4></div>
      <span class="tag ${baseline ? "warning" : "threat"}">${baseline ? "Faux positif" : `Niveau ${rule.level}`}</span></div>
    <dl class="response-flow">
      <div><dt>Notification locale</dt><dd>${sent}</dd></div>
      <div><dt>Ticket ${escape(incident.ticket)}</dt><dd>${state}</dd></div>
      <div><dt>Action de réponse</dt><dd>${response ? `${escape(response[0])} · ${escape(response[2])}` : "Triage manuel"}</dd></div>
    </dl>
    ${response ? `<div class="containment"><div><span class="quiet">${escape(response[1])} · ${escape(incident.resource)}</span>
      <p>${escape(incident.state_before)} <span aria-label="devient">→</span> <strong>${escape(incident.current_state ?? incident.state_after)}</strong></p></div>
      <span class="tag success">Action locale appliquée</span></div>` : ""}
    ${incident.verified ? "" : `<button type="button" class="verify" data-verify="${incident.ticket}">Marquer le ticket vérifié</button>`}
  </article>`;
}

async function showRun(id) {
  const report = await request(`/api/runs/${id}`);
  selected = id;
  renderHistory();
  const [title, , expected] = dashboard.scenarios[report.run.scenario];
  get("report").innerHTML = `<div class="run-detail">
    <div class="run-heading"><div><h3 id="run-heading" tabindex="-1">${escape(title)}</h3>
      <p class="quiet">${escape(report.run.created)} · ${expected ? `Règle attendue ${expected}` : "Trafic autorisé"}</p></div>
      <a class="export" href="/api/runs/${id}/export">Exporter JSON</a></div>
    <div class="evidence-grid">
      <div><h4 class="step">Collecte · ${report.events.length}</h4><div class="raw-events">${report.events.map((event) => `
        <details><summary><strong>${escape(event.payload.aws.eventName)}</strong><span>${escape(event.source)}</span></summary>
        <pre>${escape(JSON.stringify(event.payload, null, 2))}</pre></details>`).join("")}</div></div>
      <div><h4 class="step">Détection et réponse · ${report.incidents.length}</h4>${report.incidents.length ? report.incidents.map((incident) =>
        renderIncident(incident, !expected)).join("") : "<p>Aucune alerte de niveau 10 ou plus.</p>"}</div>
    </div></div>`;
}

async function withStatus(message, work) {
  if (busy) return;
  busy = true;
  get("full-run").disabled = true;
  get("status").textContent = message;
  try {
    get("status").textContent = await work();
  } catch (error) {
    get("status").textContent = `Erreur · ${error.message}`;
  } finally {
    busy = false;
    get("full-run").disabled = false;
  }
}

function replay(ids) {
  return withStatus("Rejeu en cours…", async () => {
    const runs = [];
    try {
      for (const id of ids) runs.push(await request(`/api/replay/${id}`, "POST"));
    } finally {
      dashboard = await request("/api/dashboard");
      renderDashboard();
      if (runs.length) {
        await showRun(runs[0].id);
        get("run-heading").focus();
      }
    }
    return ids.length === 1 ? "Rejeu terminé." : `${ids.length} scénarios rejoués.`;
  });
}

get("full-run").addEventListener("click", () => replay(Object.keys(dashboard.scenarios)));
get("rule-search").addEventListener("input", () => dashboard && renderRules());
document.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  const {replay: scenario, run, verify} = button.dataset;
  if (scenario) replay([scenario]);
  if (run) withStatus("Chargement du rejeu…", async () => { await showRun(run); return ""; });
  if (verify) withStatus("Vérification du ticket…", async () => {
    await request(`/api/tickets/${verify}/verify`, "POST");
    await showRun(selected);
    get("run-heading").focus();
    return `Ticket ${verify} vérifié.`;
  });
});

withStatus("Chargement du laboratoire…", async () => {
  dashboard = await request("/api/dashboard");
  renderDashboard();
  if (dashboard.runs.length) await showRun(dashboard.runs[0].id);
  return "";
});
