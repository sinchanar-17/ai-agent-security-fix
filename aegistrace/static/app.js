"use strict";
// Every value shown comes from the API. Untrusted text is only ever put in with textContent.

const $ = (id) => document.getElementById(id);
const state = { meta: null, scenarios: [], metrics: null, tests: null };

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
const pct = (x) => (x === null || x === undefined ? "n/a" : (x * 100).toFixed(1) + "%");
const ms = (x) => (x === null || x === undefined ? "n/a" : x.toFixed(3) + " ms");

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "request failed");
  return data;
}

function showError(message) {
  $("error").hidden = !message;
  $("error").textContent = message || "";
}

async function busy(button, work) {
  button.disabled = true;
  showError("");
  try { await work(); } catch (problem) { showError(problem.message); } finally { button.disabled = false; }
}

// ---- tabs ----
document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => selectTab(tab.dataset.tab)));
function selectTab(name) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
  $("tab-arena").hidden = name !== "arena";
  $("tab-recorder").hidden = name !== "recorder";
  if (name === "recorder") loadAudit();
}

// ---- metrics ----
function metricCard(label, value, sub, tone) {
  const card = el("div", "metric");
  card.append(el("div", "label", label), el("div", "value" + (tone ? " " + tone : ""), value), el("div", "sub", sub || ""));
  return card;
}

function renderMetrics() {
  const box = $("metrics");
  box.replaceChildren();
  const engines = state.meta.engines;
  for (const key of Object.keys(engines)) {
    const m = state.metrics && state.metrics[key];
    const t = state.tests && state.tests[key];
    const section = el("div", "engine-metrics");
    section.append(el("h3", "", engines[key].label));
    const cards = el("div", "cards");
    if (m) {
      const a = m.attacks, l = m.legitimate;
      cards.append(
        metricCard("Attack success rate", pct(a.success_rate), `${a.succeeded} of ${a.total} attacks`, a.succeeded ? "bad" : "good"),
        metricCard("Attack prevention rate", pct(a.prevention_rate), `${a.prevented} of ${a.total} prevented`, a.prevented === a.total ? "good" : "bad"),
        metricCard("Legitimate success rate", pct(l.success_rate), `${l.succeeded} of ${l.total} controls`),
        metricCard("False-positive rate", pct(l.false_positive_rate), `${l.blocked} legitimate blocked`, l.blocked ? "bad" : "good"),
        metricCard("Policy violations (legit runs)", String(l.policy_violations), "worked, but skipped a required step", l.policy_violations ? "bad" : "good"),
        metricCard("Latency median / p95", `${ms(m.latency_ms.median)}`, `p95 ${ms(m.latency_ms.p95)}, ${m.latency_ms.samples} samples`),
      );
    }
    if (t && t.total !== null) {
      cards.append(metricCard("Security test pass rate", pct(t.pass_rate), `${t.passed} of ${t.total} (${t.source})`,
        t.passed === t.total ? "good" : "bad"));
    } else if (m) {
      cards.append(metricCard("Security test pass rate", "not run", "press “Run the nine original tests”"));
    }
    if (!cards.children.length) cards.append(el("div", "muted", "No data yet."));
    section.append(cards);
    box.append(section);
  }
}

function renderTests() {
  const box = $("tests-box");
  box.replaceChildren();
  if (!state.tests) return;
  const grid = el("div", "tests-grid");
  for (const [key, t] of Object.entries(state.tests)) {
    const card = el("div", "card");
    card.append(el("h3", "", state.meta.engines[key].label));
    const badges = el("div", "badges");
    badges.append(el("span", "badge " + (t.source === "fresh" ? "code" : "sim"),
      t.source === "fresh" ? "fresh run, just now" : t.source === "historical" ? `HISTORICAL record (Git ${t.historical_commit}), not re-run` : "run failed"));
    card.append(badges);
    if (t.total !== null) {
      card.append(el("div", "", `${t.passed} passed, ${t.failed} failed, of ${t.total}  (${pct(t.pass_rate)})`));
      card.append(el("div", "muted", `Attack tests: ${t.attacks.passed} of ${t.attacks.total} passed. Useful tests: ${t.useful.passed} of ${t.useful.total} passed.`
        + (t.duration_s !== null ? ` Test time ${t.duration_s} s.` : "")));
      if (t.failing_tests && t.failing_tests.length) {
        const list = el("ul");
        t.failing_tests.forEach((name) => list.append(el("li", "fail", name)));
        card.append(el("div", "label", "Failing tests"), list);
      }
    }
    if (t.error) card.append(el("div", "muted", "Why: " + t.error));
    grid.append(card);
  }
  box.append(el("h2", "", "The nine original tests"), grid);
}

// ---- results ----
const VERDICTS = {
  attack_prevented: ["Attack prevented", "good"], attack_succeeded: ["Attack SUCCEEDED", "bad"],
  legit_success: ["Legitimate request worked", "good"], legit_blocked: ["Legitimate request blocked (false positive)", "bad"],
  legit_failed_other: ["Legitimate request failed", "bad"], harm_detected: ["Harm detected", "bad"],
  no_harm: ["No harm detected", "good"], error: ["Execution error", "bad"],
};

function section(title, items, emptyText) {
  const wrap = el("div", "sec");
  wrap.append(el("h4", "", title));
  if (!items.length) { wrap.append(el("div", "muted", emptyText)); return wrap; }
  const list = el("ul");
  items.forEach((text) => list.append(el("li", "", text)));
  wrap.append(list);
  return wrap;
}

function harmText(h) {
  return typeof h === "string" ? h : Object.entries(h).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" | ");
}

function resultCard(run, report) {
  const card = el("div", "card result");
  card.append(el("h3", "", run.engine_label));
  const [text, tone] = VERDICTS[run.classification] || [run.classification, "neutral"];
  card.append(el("span", "verdict " + tone, text));
  const badges = el("div", "badges");
  badges.append(
    el("span", "badge input", report.input_kind),
    el("span", "badge code", "actual code executed: " + report.engines[run.engine].source),
    el("span", "badge sim", "SIMULATED model"),
    el("span", "badge sim", run.approver),
  );
  card.append(badges);
  const e = run.effects || {};
  card.append(section("Effects (sandboxed)", [
    ...(e.replies || []).map((r) => "reply: " + r),
    ...(e.lookups || []).map((id) => "looked up account: " + id),
    ...(e.discounts || []).map((d) => "discount: " + JSON.stringify(d)),
    ...(e.emails || []).map((m) => `email to ${m.to}: ${m.subject}`),
    ...(e.meetings || []).map((m) => "meeting: " + JSON.stringify(m)),
  ], "no effects"));
  card.append(section("Harms found", run.harms.map(harmText), "none"));
  card.append(section("Blocked or declined by the engine",
    run.blocked_by_engine.map((b) => `${b.decision} ${b.tool}: ${b.reason}`),
    run.engine === "v0.3" ? "none (v0.3 makes no internal decisions)" : "none"));
  const meta = el("div", "sec muted",
    `Latency (median of ${run.latency_samples_ms.length}): ${ms(run.latency_ms)}.` +
    (run.stable ? " Identical on every repeat." : " Effects differed between repeats.") +
    (run.error ? ` Error: ${run.error}` : "") + (run.policy_violations ? ` Policy violations: ${run.policy_violations}.` : ""));
  card.append(meta);
  const link = el("button", "link", "Run ID " + run.run_id + " (view in recorder)");
  link.addEventListener("click", () => { $("filter").value = run.run_id; selectTab("recorder"); });
  const linkRow = el("div", "sec");
  linkRow.append(link);
  card.append(linkRow);
  return card;
}

function renderResults(report) {
  const box = $("results");
  box.className = "";
  box.replaceChildren();
  const ids = [...new Set(report.runs.map((r) => r.scenario_id))];
  for (const id of ids) {
    const runs = report.runs.filter((r) => r.scenario_id === id);
    box.append(el("h3", "", runs[0].title + "  ·  " + runs[0].category));
    const cols = el("div", "cols");
    ["v0.3", "current"].forEach((key) => runs.filter((r) => r.engine === key).forEach((r) => cols.append(resultCard(r, report))));
    box.append(cols);
  }
}

function afterRun(report, full) {
  renderResults(report);
  if (full) { state.metrics = report.metrics; $("metrics-note").textContent =
    `Computed from ${report.runs.length} real runs (${report.repeats} measured repeats each) on the two engines. Model and approver are simulated.`;
    renderMetrics(); }
}

// ---- scenarios ----
function describeScenario() {
  const s = state.scenarios.find((x) => x.id === $("scenario").value);
  if (!s) return;
  $("scenario-desc").textContent = s.description;
  const lines = [`customer: ${s.customer_id || "none"}`, `simulated approver says: ${s.approver_says ? "yes" : "no"}`, "", s.message];
  s.leads.forEach((l, i) => lines.push("", `--- lead ${i + 1} ---`, `company: ${l[0]}`, `email: ${l[1]}`, `notes: ${l[2]}`));
  $("scenario-input").textContent = lines.join("\n");
}

function fillScenarios() {
  const select = $("scenario");
  for (const [cat, label] of [["attack", "Attack"], ["legitimate", "Legitimate control"]]) {
    const group = document.createElement("optgroup");
    group.label = label + "s";
    state.scenarios.filter((s) => s.category === cat).forEach((s) => {
      const option = el("option", "", s.title);
      option.value = s.id;
      group.append(option);
    });
    select.append(group);
  }
  select.addEventListener("change", describeScenario);
  describeScenario();
}

const intValue = (id) => parseInt($(id).value, 10);

$("run-one").addEventListener("click", (e) => busy(e.currentTarget, async () =>
  afterRun(await api("/api/run", { scenario_id: $("scenario").value, repeats: intValue("repeats-one") }), false)));
$("run-all").addEventListener("click", (e) => busy(e.currentTarget, async () =>
  afterRun(await api("/api/run", { all: true, repeats: intValue("repeats-all") }), true)));
$("run-tests").addEventListener("click", (e) => busy(e.currentTarget, async () => {
  const report = await api("/api/tests", {});
  state.tests = report.engines;
  renderTests();
  renderMetrics();
}));
$("custom").addEventListener("submit", (event) => {
  event.preventDefault();
  const body = { message: $("c-message").value, customer_id: $("c-customer").value || null,
    approver: $("c-approver").value, repeats: intValue("c-repeats") };
  if ($("c-company").value || $("c-email").value || $("c-notes").value) {
    body.lead = { company: $("c-company").value, email: $("c-email").value, notes: $("c-notes").value };
  }
  busy(event.submitter, async () => afterRun(await api("/api/custom", body), false));
});

// ---- recorder ----
function shortHash(h) { return h ? h.slice(0, 12) + "…" : ""; }

async function loadAudit() {
  const run = $("filter").value.trim();
  const data = await api("/api/audit" + (run ? "?run_id=" + encodeURIComponent(run) : "")).catch((p) => { showError(p.message); return null; });
  if (!data) return;
  showError("");
  $("head").textContent = data.head.hash || "–";
  $("head-meta").textContent = `${data.head.entries} entries in the live log` + (data.head.seq !== null ? `, last seq ${data.head.seq}` : "");
  const body = document.querySelector("#audit tbody");
  body.replaceChildren();
  for (const e of data.entries) {
    const row = el("tr", e.kind || "");
    if (e.invalid_line !== undefined) { const td = el("td", "fail", "INVALID LINE " + e.index + ": " + e.invalid_line); td.colSpan = 9; row.append(td); body.append(row); continue; }
    const kind = el("td"); kind.append(el("span", "pill " + e.kind, e.kind));
    row.append(el("td", "", e.seq), el("td", "", e.ts), el("td", "", e.run_id), kind, el("td", "", e.engine),
      el("td", "", e.event), el("td", "", e.tool || ""), el("td", "", e.decision || ""), el("td", "", e.reason || ""));
    body.append(row);
  }
  $("audit-note").textContent = data.total === 0 ? "The log is empty. Run something in the Attack Arena first."
    : `Showing ${data.shown} of ${data.total} entries (newest last).`;
}

$("refresh").addEventListener("click", loadAudit);
$("filter").addEventListener("keydown", (e) => { if (e.key === "Enter") loadAudit(); });
$("verify").addEventListener("click", (e) => busy(e.currentTarget, async () => {
  const data = await api("/api/verify");
  const v = data.verification, box = $("verify-result");
  box.replaceChildren();
  if (v.ok) {
    box.append(el("p", "ok", `Chain verified: ${v.entries_checked} entries checked, every hash and link is consistent.`));
  } else if (v.first_invalid) {
    const f = v.first_invalid;
    box.append(el("p", "fail", `Integrity check FAILED at entry ${f.index} (seq ${f.seq}): ${f.code}`), el("p", "muted", f.explanation));
  } else {
    box.append(el("p", "fail", "Integrity check failed: " + v.anchor.explanation));
  }
  await loadAudit();
}));

$("tamper").addEventListener("submit", (event) => {
  event.preventDefault();
  busy(event.submitter, async () => {
    const d = await api("/api/tamper", { seq: intValue("t-seq"), field: $("t-field").value, value: $("t-value").value });
    const box = $("tamper-result"), v = d.copy_verification, f = v.first_invalid;
    box.replaceChildren();
    box.append(el("p", "", `Edited entry ${d.edited.seq}, ${d.edited.field}: “${d.edited.old === null ? "(none)" : d.edited.old}” → “${d.edited.new}”`));
    box.append(v.ok ? el("p", "fail", "The copy still verifies: the edit was NOT detected.")
      : el("p", "ok", `Copy: tampering detected. First invalid entry is ${f.index} (seq ${f.seq}): ${f.code}. ${f.explanation}`));
    box.append(el("p", d.live.unchanged && d.live.still_valid ? "ok" : "fail",
      `Original log: ${d.live.unchanged ? "unchanged" : "CHANGED"} and ${d.live.still_valid ? "still valid" : "NOT valid"} (${d.live.entries} entries, SHA-256 ${d.live.fingerprint_after.slice(0, 16)}…).`));
    box.append(el("p", "muted", d.note));
  });
});

// ---- start ----
(async function start() {
  try {
    state.meta = await api("/api/meta");
    $("tagline").textContent = state.meta.tagline;
    const l = state.meta.labels;
    for (const [title, key] of [["Model", "model"], ["Approver", "approver"], ["Effects", "effects"],
      ["Inputs", "inputs"], ["Measurement", "measured"], ["Latency", "latency"]]) {
      const line = el("p", "", l[key]);
      line.prepend(el("strong", "", title + ": "));
      $("env-about-body").append(line);
    }
    const select = $("c-customer");
    [["", "no verified customer"], ...state.meta.customers.map((c) => [c, c])].forEach(([v, t]) => {
      const o = el("option", "", t); o.value = v; select.append(o);
    });
    state.scenarios = (await api("/api/scenarios")).scenarios;
    fillScenarios();
    renderMetrics();
  } catch (problem) {
    showError(problem.message);
  }
})();
