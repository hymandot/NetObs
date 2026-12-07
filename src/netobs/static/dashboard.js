const protocols = ["dns", "tcp", "tls", "http"];
const colors = {dns: "#b7a2ff", tcp: "#6bdcc8", tls: "#82acff", http: "#f2af7a"};
const views = {
  overview: ["Overview", "Network overview", "Monitor reachability, latency, and disruptions across your targets."],
  measurements: ["Measurements", "Measurements", "Inspect individual probes, findings, and anomaly scores."],
  targets: ["Targets", "Targets", "Configure endpoints to measure from this instance."],
};

const state = {
  token: "", targets: [], view: "overview", before: null, previous: [], readings: [],
  summary: null, enabledSeries: new Set(protocols), activeBucket: null, generation: 0,
};
const byId = (id) => document.getElementById(id);
const number = new Intl.NumberFormat();
const timestamp = new Intl.DateTimeFormat(undefined, {dateStyle: "medium", timeStyle: "short"});
const clock = new Intl.DateTimeFormat(undefined, {hour: "numeric", minute: "2-digit"});
const pretty = (value) => value.replaceAll("_", " ").replace(/^./, (character) => character.toUpperCase());
const milliseconds = (value) => value == null ? "—" : `${value.toFixed(2)} ms`;

function element(tag, text = null, className = "") {
  const node = document.createElement(tag);
  if (text !== null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function button(label, handler, className = "") {
  const node = element("button", label, className);
  node.type = "button";
  node.addEventListener("click", handler);
  return node;
}

function notice(message = "") {
  byId("notice").textContent = message;
  byId("notice").hidden = !message;
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers);
  if (state.token) headers.set("Authorization", `Bearer ${state.token}`);
  if (options.method && options.method !== "GET") {
    headers.set("Content-Type", "application/json");
    headers.set("X-NetObs-Request", "1");
  }
  const response = await fetch(path, {...options, headers, cache: "no-store"});
  if (response.status === 401) {
    const modal = byId("auth-modal");
    if (!modal.open) modal.showModal();
    throw new Error("API access token required");
  }
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw new Error(typeof payload.detail === "string" ? payload.detail : `Request failed (${response.status})`);
  }
  return response;
}

async function get(path) {
  return (await api(path)).json();
}

function query() {
  const params = new URLSearchParams({hours: byId("hours").value});
  if (byId("target-filter").value) params.set("target_id", byId("target-filter").value);
  return params;
}

function renderTargets() {
  const filter = byId("target-filter");
  const selected = filter.value;
  filter.replaceChildren(element("option", "All targets"));
  filter.firstChild.value = "";
  for (const target of state.targets) {
    const option = element("option", target.archived ? `${target.label} (archived)` : target.label);
    option.value = target.id;
    filter.append(option);
  }
  filter.value = Array.from(filter.options).some((option) => option.value === selected) ? selected : "";
  const rows = state.targets.filter((target) => !target.archived).map((target) => {
    const row = element("tr");
    const name = element("td");
    name.append(element("strong", target.label), element("small", target.url));
    const status = element("td");
    status.append(element("span", target.enabled ? "Enabled" : "Paused", `pill ${target.enabled ? "ok" : "skipped"}`));
    const actions = element("td");
    const controls = element("div", null, "table-actions");
    controls.append(button("Edit", () => targetForm(target)), button("Archive", () => archiveForm(target)));
    actions.append(controls);
    row.append(name, element("td", target.external ? "External" : "Loopback"),
      element("td", `${target.interval}s`), status, actions);
    return row;
  });
  byId("target-list").replaceChildren(...(rows.length ? rows : [emptyRow(5, "Add a target to start monitoring.")]));
}

function emptyRow(columns, message) {
  const row = element("tr");
  const cell = element("td", message, "empty");
  cell.colSpan = columns;
  row.append(cell);
  return row;
}

function renderSummary(summary) {
  state.summary = summary;
  const healthy = summary.outcomes.healthy || 0;
  const degraded = summary.outcomes.degraded || 0;
  const disrupted = summary.outcomes.disrupted || 0;
  const total = healthy + degraded + disrupted;
  for (const [name, value] of Object.entries({total, healthy, degraded, disrupted})) {
    byId(`count-${name}`).textContent = number.format(value);
  }
  byId("health-caption").textContent = total ? `${(healthy / total * 100).toFixed(1)}% of samples` : "Share of samples";
  byId("protocol-list").replaceChildren(...protocols.map((protocol) => {
    const successful = summary.protocols.find((item) => item.protocol === protocol && item.status === "ok");
    const failed = summary.protocols.find((item) => item.protocol === protocol && item.status === "failed");
    const skipped = summary.protocols.find((item) => item.protocol === protocol && item.status === "skipped");
    const checks = (successful?.count || 0) + (failed?.count || 0);
    const share = checks ? (successful?.count || 0) / checks : null;
    const row = element("div", null, "protocol-row");
    const heading = element("div", null, "protocol-label");
    heading.append(element("span", null, `protocol-dot ${protocol}`), element("strong", protocol.toUpperCase()),
      element("span", share == null ? "—" : `${(share * 100).toFixed(0)}%`));
    const progress = element("progress");
    progress.max = 1;
    progress.value = share || 0;
    progress.setAttribute("aria-label", `${protocol.toUpperCase()} successful share`);
    if (share == null) progress.setAttribute("aria-valuetext", "No checks performed");
    const caption = element("div", null, "protocol-caption");
    const count = checks ? `${number.format(checks)} checked` : "No checks performed";
    caption.append(element("span", skipped ? `${count} · ${number.format(skipped.count)} skipped` : count),
      element("span", milliseconds(successful?.average_ms)));
    row.append(heading, progress, caption);
    return row;
  }));
  const episodes = summary.episodes.map((episode) => {
    const row = element("article", null, "episode");
    const mark = element("span", episode.disrupted ? "!" : "◇", `metric-mark ${episode.disrupted ? "red" : "amber"}`);
    mark.setAttribute("aria-hidden", "true");
    const description = element("div");
    const outcome = episode.disrupted ? "Disruption" : "Degradation";
    const recovery = episode.recovered_at ? ` · Recovered ${timestamp.format(new Date(episode.recovered_at))}` : " · No recovery observed";
    const samples = `${number.format(episode.samples)} ${episode.samples === 1 ? "sample" : "samples"}`;
    description.append(element("strong", episode.label),
      element("small", `${outcome} · ${samples}${recovery}`));
    row.append(mark, description, element("time", timestamp.format(new Date(episode.started_at)), "episode-time"));
    row.lastChild.dateTime = episode.started_at;
    return row;
  });
  byId("episodes").replaceChildren(...(episodes.length ? episodes : [element("p", "No disruptions in this range.", "empty")]));
  drawChart();
}

const chart = byId("chart");
const chartContext = chart.getContext("2d");
let chartPoints = [];
let plot = {left: 48, right: 12, start: 0, end: 1, width: 0};

function drawChart() {
  const {width, height} = chart.getBoundingClientRect();
  if (!width || !height) return;
  const ratio = window.devicePixelRatio || 1;
  chart.width = Math.round(width * ratio);
  chart.height = Math.round(height * ratio);
  const ctx = chartContext;
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  const points = new Map();
  for (const item of state.summary?.series || []) {
    if (!state.enabledSeries.has(item.protocol) || item.average_ms == null) continue;
    const time = Date.parse(item.time);
    if (!points.has(time)) points.set(time, {});
    points.get(time)[item.protocol] = item.average_ms;
  }
  chartPoints = [...points.entries()].sort((left, right) => left[0] - right[0]);
  if (state.activeBucket != null && state.activeBucket >= chartPoints.length) state.activeBucket = null;
  const empty = byId("chart-empty");
  empty.hidden = chartPoints.length > 0;
  empty.textContent = state.summary?.series.length ? "No samples for visible series" : "Waiting for measurement data";
  const end = Date.parse(state.summary?.snapshot_at) || Date.now();
  const start = Date.parse(state.summary?.since) || end - 3600000;
  const top = 18;
  const bottom = height - 27;
  plot = {left: 47, right: 14, start, end, width};
  const x = (time) => plot.left + (time - start) / (end - start) * (width - plot.left - plot.right);
  const maximum = Math.max(4, ...chartPoints.flatMap(([, point]) => Object.values(point)));
  const magnitude = 10 ** Math.floor(Math.log10(maximum / 4));
  const step = Math.ceil(maximum / (4 * magnitude)) * magnitude;
  const y = (value) => bottom - value / (step * 4) * (bottom - top);
  ctx.font = "11px system-ui";
  ctx.lineWidth = 1;
  ctx.fillStyle = "#a2a9bd";
  ctx.strokeStyle = "#2c3045";
  ctx.textAlign = "right";
  ctx.textBaseline = "middle";
  for (let index = 0; index <= 4; index++) {
    const value = index * step;
    const row = y(value);
    ctx.beginPath();
    ctx.moveTo(plot.left, row);
    ctx.lineTo(width - plot.right, row);
    ctx.stroke();
    ctx.fillText(Number(value.toPrecision(3)).toString(), plot.left - 7, row);
  }
  const ticks = width > 560 ? 5 : 3;
  ctx.textBaseline = "top";
  for (let index = 0; index < ticks; index++) {
    const fraction = index / (ticks - 1);
    const time = start + fraction * (end - start);
    ctx.textAlign = index === 0 ? "left" : index === ticks - 1 ? "right" : "center";
    const label = Number(byId("hours").value) > 24
      ? new Date(time).toLocaleDateString(undefined, {month: "short", day: "numeric"}) : clock.format(time);
    ctx.fillText(label, x(time), bottom + 8);
  }
  const bucketMs = Math.max(30000, (end - start) / 95);
  for (const protocol of state.enabledSeries) {
    ctx.strokeStyle = colors[protocol];
    ctx.fillStyle = colors[protocol];
    ctx.lineWidth = 2;
    let last = null;
    for (const [time, point] of chartPoints) {
      if (!(protocol in point)) continue;
      const destination = [x(time), y(point[protocol])];
      if (last && time - last.time <= bucketMs * 1.2) {
        ctx.beginPath();
        ctx.moveTo(...last.position);
        ctx.lineTo(...destination);
        ctx.stroke();
      }
      ctx.beginPath();
      ctx.arc(...destination, time === chartPoints[state.activeBucket]?.[0] ? 4 : 2.4, 0, Math.PI * 2);
      ctx.fill();
      last = {time, position: destination};
    }
  }
  const tooltip = byId("chart-tooltip");
  const active = chartPoints[state.activeBucket];
  tooltip.hidden = !active;
  if (active) {
    const [time, point] = active;
    ctx.strokeStyle = "#777d9b";
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 3]);
    ctx.beginPath();
    ctx.moveTo(x(time), top);
    ctx.lineTo(x(time), bottom);
    ctx.stroke();
    ctx.setLineDash([]);
    tooltip.textContent = [timestamp.format(time), ...Object.entries(point).map(([name, value]) =>
      `${name.toUpperCase()} ${milliseconds(value)}`)].join(" · ");
  }
}

for (const protocol of protocols) {
  const toggle = button("", () => {
    if (state.enabledSeries.has(protocol)) state.enabledSeries.delete(protocol);
    else state.enabledSeries.add(protocol);
    toggle.setAttribute("aria-pressed", String(state.enabledSeries.has(protocol)));
    state.activeBucket = null;
    drawChart();
  });
  toggle.setAttribute("aria-pressed", "true");
  toggle.append(element("span", null, `protocol-dot ${protocol}`), element("span", protocol.toUpperCase()));
  byId("legend").append(toggle);
}
new ResizeObserver(drawChart).observe(chart);
chart.addEventListener("pointermove", (event) => {
  if (!chartPoints.length) return;
  const localX = event.clientX - chart.getBoundingClientRect().left;
  const nearest = plot.start + (plot.end - plot.start) * (localX - plot.left) / (plot.width - plot.left - plot.right);
  const index = chartPoints.reduce((best, point, current) =>
    Math.abs(point[0] - nearest) < Math.abs(chartPoints[best][0] - nearest) ? current : best, 0);
  if (state.activeBucket !== index) {
    state.activeBucket = index;
    drawChart();
  }
});
chart.addEventListener("pointerleave", () => {
  state.activeBucket = null;
  drawChart();
});
chart.addEventListener("keydown", (event) => {
  if (!chartPoints.length || !["ArrowLeft", "ArrowRight", "Escape"].includes(event.key)) return;
  event.preventDefault();
  if (event.key === "Escape") state.activeBucket = null;
  else state.activeBucket = Math.min(chartPoints.length - 1, Math.max(0,
    (state.activeBucket ?? (event.key === "ArrowLeft" ? chartPoints.length : -1)) + (event.key === "ArrowLeft" ? -1 : 1)));
  drawChart();
});

function renderReadings(rows) {
  state.readings = rows.slice(0, 25);
  byId("reading-count").textContent = rows.length ? `${state.readings.length} measurements on this page` : "No measurements in this range";
  byId("previous-page").disabled = !state.previous.length;
  byId("next-page").disabled = rows.length < 26;
  const rendered = state.readings.map((reading) => {
    const row = element("tr");
    const outcome = element("td");
    outcome.append(element("span", pretty(reading.outcome), `pill ${reading.outcome}`));
    row.append(element("td", timestamp.format(new Date(reading.started_at))),
      element("td", targetLabel(reading.target_id)), outcome);
    for (const protocol of protocols) {
      const probe = reading.probes[protocol];
      const cell = element("td");
      const label = probe.status === "ok" ? milliseconds(probe.latency_ms) : pretty(probe.status);
      cell.append(element("span", label, `pill ${probe.status}`));
      if (probe.status_code) cell.append(element("small", String(probe.status_code)));
      row.append(cell);
    }
    const actions = element("td");
    actions.append(button("Evidence", () => showDetails(reading)));
    row.append(actions);
    return row;
  });
  byId("readings").replaceChildren(...(rendered.length ? rendered : [emptyRow(8, "No measurements to show.")]));
}

function targetLabel(id) {
  return state.targets.find((target) => target.id === id)?.label || `Target ${id}`;
}

function showDetails(reading) {
  byId("detail-heading").textContent = `${targetLabel(reading.target_id)} · ${timestamp.format(new Date(reading.started_at))}`;
  const findings = reading.findings.map((item) => {
    const card = element("article", null, "finding");
    const evidence = element("ul");
    for (const entry of item.evidence) evidence.append(element("li", `${entry.protocol.toUpperCase()} · ${entry.detail}`));
    card.append(element("h3", pretty(item.category)), element("p", `${pretty(item.kind)} · ${item.confidence} confidence`), evidence);
    return card;
  });
  for (const item of reading.anomalies) {
    const card = element("article", null, "finding");
    card.append(element("h3", pretty(item.method)), element("p",
      `${pretty(item.metric)} · score ${item.score} · ${item.baseline_size} baseline measurements`));
    findings.push(card);
  }
  byId("findings").replaceChildren(...(findings.length ? findings : [element("p", "No findings or anomalies recorded.")]));
  byId("probe-details").textContent = JSON.stringify(reading.probes, null, 2);
  byId("details-modal").showModal();
}

function targetForm(target = null) {
  byId("target-form").dataset.id = target?.id || "";
  byId("target-modal-title").textContent = target ? "Edit target" : "Add target";
  byId("form-label").value = target?.label || "";
  byId("form-url").value = target?.url || "";
  byId("form-url").readOnly = Boolean(target);
  byId("form-interval").value = target?.interval || 30;
  byId("form-enabled").checked = target?.enabled ?? true;
  byId("target-error").textContent = "";
  byId("target-modal").showModal();
}

function archiveForm(target) {
  byId("archive-form").dataset.id = target.id;
  byId("archive-summary").textContent = `Archive ${target.label} and stop new measurements?`;
  byId("archive-error").textContent = "";
  byId("archive-modal").showModal();
}

async function mutate(path, method, payload, modal, action, error) {
  action.disabled = true;
  error.textContent = "";
  try {
    await api(path, {method, body: payload ? JSON.stringify(payload) : undefined});
    modal.close();
    await refresh();
  } catch (failure) {
    error.textContent = failure.message;
  } finally {
    action.disabled = false;
  }
}

byId("target-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const id = event.currentTarget.dataset.id;
  const payload = {label: byId("form-label").value, interval: Number(byId("form-interval").value), enabled: byId("form-enabled").checked};
  if (!id) payload.url = byId("form-url").value;
  void mutate(id ? `/api/targets/${id}` : "/api/targets", id ? "PUT" : "POST", payload,
    byId("target-modal"), byId("save-target"), byId("target-error"));
});

byId("archive-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void mutate(`/api/targets/${event.currentTarget.dataset.id}`, "DELETE", null,
    byId("archive-modal"), byId("archive-submit"), byId("archive-error"));
});

byId("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  state.token = byId("auth-token").value;
  byId("auth-token").value = "";
  byId("auth-error").textContent = "";
  try {
    await get("/api/status");
    byId("auth-modal").close();
    await refresh();
  } catch (error) {
    state.token = "";
    byId("auth-error").textContent = error.message;
  }
});

async function download(format) {
  try {
    const params = new URLSearchParams({limit: "1000"});
    const target = byId("target-filter").value;
    if (target) params.set("target_id", target);
    const response = await api(`/api/export/${format}?${params}`);
    const url = URL.createObjectURL(await response.blob());
    const link = element("a");
    link.href = url;
    link.download = `netobs.${format}`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    notice(error.message);
  }
}

async function refresh() {
  const generation = ++state.generation;
  const sync = byId("sync-status");
  try {
    const [targets, status] = await Promise.all([get("/api/targets?archived=true"), get("/api/status")]);
    if (generation !== state.generation) return;
    state.targets = targets;
    renderTargets();
    byId("workspace").textContent = status.lab ? "Local lab" : "NetObs instance";
    byId("worker").textContent = status.monitoring ? "Monitoring active" : "Monitoring offline";
    byId("workspace").closest(".workspace").classList.toggle("active", status.monitoring);
    const params = query();
    let data;
    if (state.view === "overview") data = await get(`/api/summary?${params}`);
    if (state.view === "measurements") {
      params.set("limit", "26");
      if (state.before) params.set("before", state.before);
      data = await get(`/api/measurements?${params}`);
    }
    if (generation !== state.generation) return;
    if (state.view === "overview") renderSummary(data);
    if (state.view === "measurements") renderReadings(data);
    sync.textContent = `Updated ${clock.format(Date.now())}`;
    notice();
  } catch (error) {
    if (generation !== state.generation) return;
    sync.textContent = "Data unavailable";
    if (!byId("auth-modal").open) notice(error.message);
  }
}

function resetPaging() {
  state.before = null;
  state.previous = [];
  state.activeBucket = null;
  void refresh();
}

function switchView() {
  const fragment = location.hash.slice(1);
  if (fragment === "main" && state.generation) return;
  const previous = state.view;
  state.view = Object.hasOwn(views, fragment) ? fragment : "overview";
  for (const link of document.querySelectorAll("[data-nav]")) {
    if (link.dataset.nav === state.view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  for (const view of Object.keys(views)) byId(`view-${view}`).hidden = view !== state.view;
  const [crumb, title, subtitle] = views[state.view];
  byId("crumb").textContent = crumb;
  byId("title").textContent = title;
  byId("subtitle").textContent = subtitle;
  byId("filters").hidden = state.view === "targets";
  byId("new-target").hidden = state.view !== "targets";
  if (state.generation && previous !== state.view) byId("main").focus();
  resetPaging();
}

for (const close of document.querySelectorAll("[data-close]")) {
  close.addEventListener("click", () => byId(close.dataset.close).close());
}
byId("new-target").addEventListener("click", () => targetForm());
byId("refresh").addEventListener("click", refresh);
byId("hours").addEventListener("change", resetPaging);
byId("target-filter").addEventListener("change", resetPaging);
byId("export-json").addEventListener("click", () => download("json"));
byId("export-csv").addEventListener("click", () => download("csv"));
byId("next-page").addEventListener("click", () => {
  if (!state.readings.length) return;
  state.previous.push(state.before);
  state.before = state.readings.at(-1).id;
  void refresh();
});
byId("previous-page").addEventListener("click", () => {
  state.before = state.previous.pop() ?? null;
  void refresh();
});
window.addEventListener("hashchange", switchView);
switchView();
window.setInterval(() => {
  if (!document.hidden && !document.querySelector("dialog[open]")) void refresh();
}, 10000);
