const get = (id) => document.getElementById(id);
const escape = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char]);
const format = (value, maximumFractionDigits = 2) => value.toLocaleString("fr-FR", {maximumFractionDigits});
const fraction = (count, total) => total ? `${format(count / total * 100)} %` : "—";
let dashboard;
let selected;
let activeReport;
let busy = false;

const steps = [
  ["collect", "Collecte", "Collecter les journaux"],
  ["detect", "Détection", "Analyser les journaux"],
  ["ticket", "Incident", "Créer le ticket et notifier"],
  ["respond", "Réponse", "Appliquer le playbook"],
  ["verify", "Vérification", "Vérifier le résultat"],
];
const activeLabels = ["Prêt à collecter", "Journaux collectés", "Analyse terminée", "Ticket créé",
  "Réponse enregistrée", "Vérification terminée"];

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
    ["Analyse par alerte", m.latency_ms === null ? "—" : `${format(m.latency_ms)} ms`, "Temps de traitement local moyen"],
  ];
  get("metrics").innerHTML = metrics.map(([label, value, detail]) =>
    `<article class="metric"><span>${label}</span><strong>${value}</strong><small>${detail}</small></article>`).join("");
  get("scenarios").innerHTML = Object.entries(dashboard.scenarios).map(([id, [title, description, , count]]) => `
    <article class="scenario">
      <div class="scenario-heading"><h3>${escape(title)}</h3><span class="tag">${count} log${count > 1 ? "s" : ""}</span></div>
      <p>${escape(description)}</p>
      <button type="button" data-prepare="${id}">Préparer<span class="sr-only"> ${escape(title)}</span><span aria-hidden="true"> →</span></button>
    </article>`).join("");
  renderHistory();
  renderRules();
  renderValidation();
}

function renderValidation() {
  const rows = dashboard.runs.filter((run) => run.stage >= 2);
  const mappings = new Map(dashboard.rules.map((rule) => [rule.id, rule.technique]));
  const showRules = (observed) => observed ? observed.split(",").map((id) =>
    `${escape(id)} · ${technique(mappings.get(Number(id)))}`).join("<br>") : "—";
  get("validation").innerHTML = rows.length ? `<table><thead><tr><th>Scénario</th><th>Règle attendue</th><th>Alertes observées · ATT&amp;CK</th>
    <th>Analyse moyenne</th><th>Faux positifs</th></tr></thead><tbody>${rows.map((run) => `<tr>
    <td>${escape(dashboard.scenarios[run.scenario][0])}</td><td>${run.expected ?? "Trafic autorisé"}</td>
    <td>${showRules(run.observed_rules)}</td><td>${run.analysis_ms === null ? "—" : `${format(run.analysis_ms)} ms`}</td>
    <td>${run.expected === null ? `${run.false_positives} / ${run.events}` : "—"}</td></tr>`).join("")}</tbody></table>` :
    "<p>Analysez un scénario pour afficher ses résultats.</p>";
}

function renderHistory() {
  get("history-count").textContent = `${dashboard.runs.length} rejeu${dashboard.runs.length === 1 ? "" : "x"} récents`;
  get("history").innerHTML = dashboard.runs.length ? `<div class="history-list" aria-label="Rejeux récents">${dashboard.runs.map((run) => `
    <button type="button" data-run="${run.id}" aria-pressed="${selected === run.id}">
      <strong>${escape(dashboard.scenarios[run.scenario][0])}</strong>
      <span>${new Date(run.created).toLocaleTimeString("fr-FR")} · ${run.events} log${run.events > 1 ? "s" : ""} · ${run.alerts} alerte${run.alerts === 1 ? "" : "s"}</span>
    </button>`).join("")}</div>` : "";
  if (!selected) get("report").innerHTML = `${progress(-1, 0)}<div class="empty"><h3>Choisissez un scénario pour commencer</h3><p>« Bucket exposé » illustre la chaîne complète sur un seul événement et montre l’effet du confinement.</p></div>`;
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

function progress(stage, inspected) {
  return `<ol class="pipeline" aria-label="Étapes du pipeline">${steps.map(([, title], index) => {
    const number = index + 1;
    const completed = number <= stage;
    const next = number === stage + 1;
    const body = `<span class="pipeline-index" aria-hidden="true">${completed ? "✓" : number}</span>
      <span><strong>${title}</strong><small>${completed ? "Terminée" : next ? "À exécuter" : "En attente"}</small></span>`;
    return `<li>${completed ? `<button type="button" data-inspect="${number}" aria-pressed="${number === inspected}">${body}</button>` :
      `<div class="pipeline-future" ${next ? 'aria-current="step"' : ""}>${body}</div>`}</li>`;
  }).join("")}</ol>`;
}

function logs(events) {
  return `<div class="raw-events">${events.map((event) => `
    <details><summary><strong>${escape(event.payload.aws.eventName)}</strong><span>${escape(event.source)}</span></summary>
    <pre>${escape(JSON.stringify(event.payload, null, 2))}</pre></details>`).join("")}</div>`;
}

function alertEvidence(incident) {
  const {rule} = incident;
  return `<article class="incident">
    <div class="incident-heading"><div><p class="quiet">Alerte ${rule.id} · ${technique(rule.technique)}</p><h4>${escape(rule.title)}</h4></div>
      <span class="tag threat">Niveau ${rule.level}</span></div>
    <details class="rule-evidence"><summary>Voir la condition de détection</summary><code>${escape(rule.logic)}</code></details>
    <p class="quiet identifier">Événement ${escape(incident.event_id)}</p>
    ${incident.indicator ? `<div class="intel"><strong>Renseignement local</strong><p>${escape(incident.indicator)} · ${escape(incident.intelligence_description)}</p>
      <small>${escape(incident.intelligence_source)}</small></div>` : ""}</article>`;
}

function ticketEvidence(incident) {
  const sent = incident.notified ? new Date(incident.notified).toLocaleTimeString("fr-FR") : null;
  return `<article class="incident"><div class="incident-heading"><h4>${escape(incident.ticket)}</h4>
    ${sent ? `<span class="tag success">Notification locale · ${sent}</span>` : ""}</div>
    <p>${escape(incident.notification ?? `Créé à partir de l’alerte ${incident.rule.id}.`)}</p></article>`;
}

function responseEvidence(incident, applied, baseline) {
  const {response} = incident;
  if (!response) return `<p>${applied && baseline ? "Faux positif consigné. La modification S3 était autorisée." : "Triage manuel prévu."}</p>`;
  const [playbook, type, action] = response;
  return `<article class="incident"><div class="incident-heading"><h4>${escape(playbook)} · ${escape(action)}</h4>
    <span class="tag ${applied ? "success" : "warning"}">${applied ? "Appliqué localement" : "À appliquer"}</span></div>
    <p class="quiet">${escape(type)} · ${escape(incident.resource)}</p>
    <div class="state-grid"><div><span>État initial</span><strong>${escape(incident.state_before)}</strong></div>
    <div><span>${applied ? "État après réponse" : "État à l’ouverture"}</span><strong>${escape(applied ? incident.current_state : incident.state_before)}</strong></div>
    <div><span>État attendu</span><strong>${escape(incident.state_after)}</strong></div></div></article>`;
}

function renderRun(inspected = activeReport.run.stage) {
  const {run, events, incidents} = activeReport;
  const [title, description, expected, count] = dashboard.scenarios[run.scenario];
  const stage = run.stage;
  const next = steps[stage];
  const response = incidents[0]?.response;
  let nextLabel = next?.[2];
  if (stage === 3) nextLabel = response ? `${response[0]} · ${response[2]}` :
    expected ? "Consigner le triage" : "Classer comme faux positif";
  const explanations = [
    `${count} ${count === 1 ? "journal sera collecté" : "journaux seront collectés"} lorsque vous lancerez la collecte.`,
    `${events.length} ${events.length === 1 ? "journal reçu" : "journaux reçus"}. L’analyse compare les événements aux règles et applique les seuils de corrélation.`,
    `${incidents.length} ${incidents.length === 1 ? "alerte générée" : "alertes générées"}. Le ticket et la notification seront liés à l’alerte.`,
    "Le ticket est ouvert. Contrôlez la cible du playbook et son état avant d’appliquer la réponse.",
    "Vérifiez l’état de la ressource et consignez le résultat dans le ticket.",
    "Le journal, l’alerte, le ticket et le résultat sont réunis dans l’export de preuve.",
  ];
  const summaries = ["", `${events.length} ${events.length === 1 ? "journal" : "journaux"}`, "Règles évaluées",
    "Ticket et notification", "Réponse du laboratoire", "Résultat vérifié"];
  const evidence = ["", logs(events), incidents.map(alertEvidence).join("") || "<p>Aucune alerte de niveau 10 ou plus.</p>",
    incidents.filter((incident) => incident.ticket).map((incident) => ticketEvidence(incident) + responseEvidence(incident, false, !expected)).join(""),
    incidents.filter((incident) => incident.ticket).map((incident) => responseEvidence(incident, true, !expected)).join(""),
    incidents.filter((incident) => incident.verified).map((incident) => `${ticketEvidence(incident)}${responseEvidence(incident, true, !expected)}
      ${incident.probe_after ? `<div class="intel"><strong>Contrôle de l’effet</strong>
        <p>Avant · ${escape(incident.probe_before ?? "Non enregistré")}</p><p>Après · ${escape(incident.probe_after)}</p></div>` : ""}
      <p class="verified">${incident.action ? "État attendu confirmé" : "Triage vérifié"} · ${escape(new Date(incident.verified).toLocaleTimeString("fr-FR"))}</p>`).join("")];
  get("report").innerHTML = `<div class="run-detail">
    <div class="run-heading"><div><h3 id="run-heading" tabindex="-1">${escape(title)}</h3><p class="quiet">${escape(description)}</p></div>
      <span class="tag">${stage} / 5 étapes</span></div>
    ${progress(stage, inspected)}
    <div class="stage-card">
      <div><h4 id="stage-heading" tabindex="-1">${activeLabels[stage]}</h4><p>${escape(explanations[stage])}</p></div>
      ${next ? `<button class="primary" type="button" data-step="${next[0]}">${escape(nextLabel)} <span aria-hidden="true">→</span></button>` :
        `<a class="export primary" href="/api/runs/${run.id}/export">Exporter la preuve JSON ↓</a>`}
    </div>
    ${inspected ? `<div class="evidence" aria-label="Résultat de l’étape"><h4 id="evidence-heading" tabindex="-1">${summaries[inspected]}</h4>
      ${evidence[inspected] || "<p>Aucun incident associé à ce rejeu.</p>"}</div>` : ""}
    </div>`;
}

async function showRun(id) {
  activeReport = await request(`/api/runs/${id}`);
  selected = id;
  sessionStorage.setItem("pfa-selected-run", id);
  renderHistory();
  renderRun();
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
    get("full-run").disabled = !dashboard;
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

get("full-run").addEventListener("click", () => replay(dashboard.core_scenarios));
get("presentation").addEventListener("click", () => {
  const active = document.body.classList.toggle("presentation");
  get("presentation").setAttribute("aria-pressed", active);
  get("presentation").textContent = active ? "Quitter le mode présentation" : "Mode présentation";
});
get("rule-search").addEventListener("input", () => dashboard && renderRules());
document.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  const {prepare, run, step, inspect} = button.dataset;
  if (prepare) withStatus("Préparation du scénario…", async () => {
    const {id} = await request(`/api/prepare/${prepare}`, "POST");
    dashboard = await request("/api/dashboard");
    renderDashboard();
    await showRun(id);
    get("run-heading").focus();
    return "Scénario prêt.";
  });
  if (run) withStatus("Chargement du rejeu…", async () => {
    await showRun(run);
    get("run-heading").focus();
    return "";
  });
  if (step) withStatus("Exécution de l’étape…", async () => {
    await request(`/api/runs/${selected}/${step}`, "POST");
    dashboard = await request("/api/dashboard");
    renderDashboard();
    await showRun(selected);
    get("stage-heading").focus();
    return `${activeLabels[activeReport.run.stage]}.`;
  });
  if (inspect && !busy) {
    renderRun(Number(inspect));
    get("evidence-heading").focus();
  }
});

withStatus("Chargement du laboratoire…", async () => {
  dashboard = await request("/api/dashboard");
  renderDashboard();
  const previous = sessionStorage.getItem("pfa-selected-run");
  const run = dashboard.runs.find(({id}) => id === previous) ?? dashboard.runs[0];
  if (run) await showRun(run.id);
  return "";
});

function renderWazuh(state) {
  const configured = state.status !== "unconfigured";
  get("wazuh-check").disabled = !configured || state.status === "running";
  get("wazuh-status").textContent = {
    unconfigured: "Activez cette vérification au démarrage avec --wazuh-stack. Le pipeline de démonstration reste disponible ci-dessus.",
    ready: "La pile Docker pfa-local doit être démarrée.",
    running: "Collecte et indexation en cours. Le SIEM peut prendre quelques instants.",
    passed: "Trois alertes indexées, trois tickets et trois réponses en simulation vérifiés.",
    error: state.message,
  }[state.status];
  get("wazuh-evidence").innerHTML = state.status === "passed" ? `<table><thead><tr><th>Règle</th><th>Index et alerte</th>
    <th>Ticket</th><th>Réponse en simulation</th><th>Délai jusqu’à la réponse</th></tr></thead><tbody>${state.evidence.map((row) => `<tr>
    <td>${escape(row.indexed_rule)}</td><td>${escape(row.index)}<br><code>${escape(row.alert_id)}</code></td>
    <td>${escape(row.ticket)}</td><td>${escape(row.action)}</td><td>${format(row.response_delay_seconds)} s</td></tr>`).join("")}</tbody></table>
    <div class="wazuh-actions"><a class="export" href="/api/wazuh/export">Exporter les preuves Wazuh</a>
    <a href="https://127.0.0.1:8443" target="_blank" rel="noopener">Ouvrir le tableau de bord Wazuh</a></div>` : "";
  if (state.status === "running") setTimeout(loadWazuh, 1800);
}

async function loadWazuh(method = "GET") {
  try {
    renderWazuh(await request("/api/wazuh", method));
  } catch (error) {
    renderWazuh({status: "error", message: error.message});
  }
}

get("wazuh-check").addEventListener("click", () => loadWazuh("POST"));
loadWazuh();
