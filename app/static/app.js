"use strict";

const tabs = [...document.querySelectorAll('[role="tab"]')];
const output = document.querySelector("#result-content");
const resultsPanel = document.querySelector(".result-panel");
const emptyResult = output.firstElementChild.cloneNode(true);
const statusIndicator = document.querySelector("#model-status");
const statusText = document.querySelector("#model-status-text");
const forms = {
  single: {
    form: document.querySelector("#single-form"),
    field: document.querySelector("#single-url"),
    error: document.querySelector("#single-error"),
    title: "Analyze",
  },
  batch: {
    form: document.querySelector("#batch-form"),
    field: document.querySelector("#batch-urls"),
    error: document.querySelector("#batch-error"),
    title: "Analyze batch",
  },
};
const reports = {single: {kind: "empty"}, batch: {kind: "empty"}};
const percent = new Intl.NumberFormat("en-US", {
  style: "percent", minimumFractionDigits: 2, maximumFractionDigits: 2,
});
const whole = new Intl.NumberFormat("en-US");
let mode = "single";
let modelInfo = null;
let batchLimit = 100;

function make(tag, className, value) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (value !== undefined) element.textContent = value;
  return element;
}

function readiness(ready) {
  statusIndicator.dataset.state = ready ? "ready" : "error";
  statusText.textContent = ready ? "Local model ready" : "Model unavailable";
}

function urlLines() {
  return forms.batch.field.value.split(/\r\n|[\r\n]/).filter(line => line.trim() !== "");
}

function updateCount() {
  const n = urlLines().length;
  const counter = document.querySelector("#batch-count");
  counter.textContent = whole.format(n) + " / " + batchLimit + " URLs";
  counter.classList.toggle("exceeded", n > batchLimit);
}

function inlineError(key, message = "") {
  const {field, error} = forms[key];
  error.textContent = message;
  error.hidden = !message;
  if (message) field.setAttribute("aria-invalid", "true");
  else field.removeAttribute("aria-invalid");
}

function changeMode(tab, focus = false) {
  mode = tab.id === "single-tab" ? "single" : "batch";
  for (const entry of tabs) {
    const active = entry === tab;
    entry.setAttribute("aria-selected", String(active));
    entry.tabIndex = active ? 0 : -1;
    document.getElementById(entry.getAttribute("aria-controls")).hidden = !active;
  }
  if (focus) tab.focus();
  render();
}

for (const tab of tabs) {
  tab.addEventListener("click", () => changeMode(tab));
  tab.addEventListener("keydown", event => {
    const current = tabs.indexOf(tab);
    const next = {
      ArrowRight: (current + 1) % tabs.length,
      ArrowLeft: (current + tabs.length - 1) % tabs.length,
      Home: 0,
      End: tabs.length - 1,
    }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    changeMode(tabs[next], true);
  });
}

function singleResult(row) {
  const flagged = row.predicted_label === "Phishing";
  const card = make("div", "score-result" + (flagged ? " flagged" : ""));
  const score = make("progress", "score-bar");
  score.max = 1;
  score.value = row.phishing_score;
  score.setAttribute("aria-label", "Phishing score");
  let interpretation = flagged ? "Flagged for review." : "Below the model’s advisory cutoff.";
  if (modelInfo) interpretation += " Cutoff " + percent.format(modelInfo.threshold) + ".";
  card.append(
    make("span", "verdict" + (flagged ? " flagged" : ""), row.predicted_label),
    make("p", "score-caption", "Phishing score"),
    make("p", "large-score", percent.format(row.phishing_score)),
    score,
    make("p", "score-explanation", interpretation),
    make("p", "result-url", row.url),
  );
  return card;
}

function batchResult(data, submitted) {
  const rows = data.results;
  const invalid = rows.filter(row => row.validation_errors.length).length;
  const flagged = rows.filter(row => row.predicted_label === "Phishing").length;
  const container = make("div", "batch-result");
  container.append(make("p", "batch-summary",
    whole.format(rows.length - invalid) + " analyzed · " + whole.format(flagged) +
    " flagged · " + whole.format(invalid) + " invalid"));
  const wrap = make("div", "table-wrap");
  wrap.tabIndex = 0;
  wrap.setAttribute("aria-label", "Batch prediction results");
  const table = make("table", "result-table");
  const heading = table.createTHead().insertRow();
  for (const title of ["URL", "Score", "Result"]) {
    const cell = make("th", "", title);
    cell.scope = "col";
    heading.append(cell);
  }
  const body = table.createTBody();
  rows.forEach((row, index) => {
    const line = body.insertRow();
    line.insertCell().textContent = row.url ?? submitted[index];
    line.insertCell().textContent = row.phishing_score === null ? "—" : percent.format(row.phishing_score);
    const verdict = line.insertCell();
    if (row.validation_errors.length) {
      verdict.append(make("span", "verdict invalid", "Invalid URL"),
        make("p", "result-cell-error", row.validation_errors[0]));
    } else {
      const state = row.predicted_label === "Phishing" ? " flagged" : "";
      verdict.append(make("span", "verdict" + state, row.predicted_label));
    }
  });
  wrap.append(table);
  container.append(wrap);
  return container;
}

function render() {
  const state = reports[mode];
  if (state.kind === "single") {
    output.replaceChildren(singleResult(state.data));
  } else if (state.kind === "batch") {
    output.replaceChildren(batchResult(state.data, state.submitted));
  } else {
    const message = emptyResult.cloneNode(true);
    if (state.kind === "busy") {
      message.querySelector("h3").textContent = "Analyzing…";
      message.querySelector("p").textContent = "The local model is scoring your input.";
    } else if (mode === "batch") {
      message.querySelector("p").textContent = "Submit a list to review the scores by URL.";
    }
    output.replaceChildren(message);
  }
}

async function post(key, body, submitted) {
  inlineError(key);
  const form = forms[key].form;
  const button = form.querySelector("button");
  const caption = button.querySelector("span");
  button.disabled = true;
  caption.textContent = "Analyzing…";
  form.setAttribute("aria-busy", "true");
  reports[key] = {kind: "busy"};
  render();
  try {
    const route = key === "single" ? "/api/predict" : "/api/predict/batch";
    const response = await fetch(route, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const validation = data.validation_errors?.[0] ?? data.detail;
      inlineError(key, typeof validation === "string" ? validation : "Analysis failed. Please try again.");
      reports[key] = {kind: "empty"};
      return;
    }
    if (data.model_version) readiness(true);
    reports[key] = {kind: key, data, submitted};
  } catch {
    readiness(false);
    inlineError(key, "The local API could not be reached. Check that the app is running and try again.");
    reports[key] = {kind: "empty"};
  } finally {
    caption.textContent = forms[key].title;
    button.disabled = false;
    form.removeAttribute("aria-busy");
    render();
    if (mode === key && reports[key].kind === key && matchMedia("(max-width: 720px)").matches) {
      resultsPanel.scrollIntoView({block: "nearest"});
    }
  }
}

forms.single.form.addEventListener("submit", event => {
  event.preventDefault();
  const url = forms.single.field.value;
  if (!url.trim()) {
    inlineError("single", "Enter a URL to analyze.");
    forms.single.field.focus();
    return;
  }
  post("single", {url});
});

forms.batch.form.addEventListener("submit", event => {
  event.preventDefault();
  const urls = urlLines();
  if (!urls.length || urls.length > batchLimit) {
    inlineError("batch", urls.length ? "Analyze at most " + batchLimit + " URLs at a time." : "Enter at least one URL.");
    forms.batch.field.focus();
    return;
  }
  post("batch", {urls}, urls);
});

for (const key of Object.keys(forms)) {
  forms[key].field.addEventListener("input", () => {
    inlineError(key);
    if (key === "batch") updateCount();
  });
}

async function initialize() {
  try {
    const response = await fetch("/api/model");
    if (!response.ok) throw new Error("Model information unavailable");
    modelInfo = await response.json();
    batchLimit = modelInfo.max_batch_size;
    forms.single.field.maxLength = modelInfo.max_url_length;
    document.querySelector("#model-version").textContent = "V" + modelInfo.model_version;
    const metrics = modelInfo.metrics;
    document.querySelector("#benchmark-label").textContent =
      modelInfo.benchmark + " · " + whole.format(metrics.sample_count) + " URLs";
    document.querySelector("#metric-precision").textContent = percent.format(metrics.precision);
    document.querySelector("#metric-recall").textContent = percent.format(metrics.recall);
    document.querySelector("#metric-fpr").textContent = percent.format(metrics.false_positive_rate);
    document.querySelector("#metric-roc").textContent = metrics.roc_auc.toFixed(3);
    const note = document.querySelector("#benchmark-note");
    note.textContent = percent.format(metrics.phishing_prevalence) +
      " of the benchmark was labeled phishing. Precision depends on the mix of URLs.";
    note.hidden = false;
    updateCount();
  } catch {
    document.querySelector("#benchmark-label").textContent = "Benchmark data unavailable.";
  }
  try {
    const response = await fetch("/api/health");
    readiness(response.ok && (await response.json()).status === "ready");
  } catch {
    readiness(false);
  }
}

initialize();
