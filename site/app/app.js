// The page.  All reading and scanning happens in worker.js.
const $ = (id) => document.getElementById(id);
// Started this way, the worker is bound by the page's rule against contacting other sites.
const starter = new Blob([`import ${JSON.stringify(new URL("worker.js", location.href).href)};`], { type: "text/javascript" });
const worker = new Worker(URL.createObjectURL(starter), { type: "module" });
const waiting = new Map();
let calls = 0, data = { files: [], findings: [], stories: [], captures: [] }, chosen = null, page = 0, busy = false, reading = "";

worker.onmessage = ({ data: m }) => {
  if (m.id) {
    const { resolve, reject } = waiting.get(m.id);
    waiting.delete(m.id);
    m.error ? reject(new Error(m.error)) : resolve(m.result);
  } else if (m.failed) {
    say(`SENTINEL could not start: ${m.failed}. Try a current version of Chrome, Edge, Firefox, or Safari.`);
    $("status").textContent = "";
  } else if ("progress" in m) {
    $("status").textContent = m.progress < 0 ? `Looking for attacks in ${reading}…` : `Reading ${reading}: ${m.progress.toLocaleString("en")} records`;
  } else if (!busy) {
    $("status").textContent = m.step;
  }
};
worker.onerror = (e) => say(`SENTINEL could not start: ${e.message || "the browser blocked it"}.`);

function call(action, ...args) {
  return new Promise((resolve, reject) => {
    waiting.set(++calls, { resolve, reject });
    worker.postMessage({ id: calls, action, args });
  });
}

function say(text, good = false) {
  $("message").textContent = text;
  $("message").hidden = !text;
  $("message").classList.toggle("good", good);
}

// Text from files is only ever added as text, never as HTML.
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c != null));
  return node;
}

const time = (t) => (t || "").slice(0, 19).replace("T", " ");

function table(place, heads, rows, empty, { pick, fixed = [], level = -1 } = {}) {
  if (!rows.length) return place.replaceChildren(el("p", { textContent: empty }));
  const body = el("tbody");
  rows.forEach((row, i) => {
    const tr = el("tr");
    row.forEach((value, c) => {
      const td = el("td", { textContent: value ?? "" });
      if (c === level) td.className = `level ${value}`, td.textContent = value[0].toUpperCase() + value.slice(1);
      else if (fixed.includes(c)) td.className = "fixed";
      tr.append(td);
    });
    if (pick) {
      tr.tabIndex = 0;
      tr.onclick = () => pick(i, tr);
      tr.onkeydown = (e) => {
        if (e.key === "Enter" || e.key === " ") e.preventDefault(), pick(i, tr);
        const next = { ArrowDown: tr.nextElementSibling, ArrowUp: tr.previousElementSibling }[e.key];
        if (next) e.preventDefault(), next.focus(), next.click();
      };
    }
    body.append(tr);
  });
  place.replaceChildren(el("table", {}, el("thead", {}, el("tr", {}, ...heads.map((h) => el("th", { textContent: h, scope: "col" })))), body));
  place.scrollTop = 0;
}

function show(view) {
  for (const tab of document.querySelectorAll("[role=tab]")) {
    const on = tab.dataset.view === view;
    tab.setAttribute("aria-selected", on);
    tab.tabIndex = on ? 0 : -1;
    $(tab.dataset.view).hidden = !on;
  }
}

// ------------------------------------------------------------------ findings
function showFindings() {
  const words = $("filter").value.toLowerCase(), level = $("severity").value, status = $("shown").value;
  const rows = data.findings.filter((f) =>
    (!level || f.severity === level) &&
    (!status || (status === "open" ? f.status !== "dismissed" : f.status === status)) &&
    (!words || JSON.stringify(f).toLowerCase().includes(words)));
  $("count").textContent = `${rows.length} of ${data.findings.length}`;
  table($("findings-table"), ["Severity", "Finding", "ATT&CK", "Time (UTC)", "File"],
    rows.map((f) => [f.severity, f.title, f.technique, time(f.time), f.file]),
    data.findings.length ? "No finding matches the filter." : "Nothing suspicious was found. That does not prove the files are clean.",
    { level: 0, fixed: [2, 3], pick: (i, tr) => {
      mark(tr);
      showDetail(rows[i]);
      if (innerWidth <= 900) $("detail").scrollIntoView();
    } });
  const at = Math.max(0, rows.findIndex((f) => f.id === chosen));
  const row = $("findings-table").querySelectorAll("tbody tr")[at];
  if (row) mark(row), showDetail(rows[at]);
  $("detail").hidden = !row;
}

function mark(tr) {
  tr.parentElement.querySelector("[aria-selected=true]")?.removeAttribute("aria-selected");
  tr.setAttribute("aria-selected", true);
}

function showDetail(f) {
  chosen = f.id;
  const facts = [["Severity", `${f.severity} (confidence: ${f.confidence})`], ["Technique", [f.technique, f.technique_name].filter(Boolean).join(" ")],
    ["Time (UTC)", time(f.time)], ["Evidence", [f.file, f.where].filter(Boolean).join(", ")], ["Rule", f.rule], ["Status", f.status]];
  const review = (label, status) => el("button", { className: "button", textContent: label, onclick: async () => {
    await call("set_status", f.id, status);
    await refresh();
  } });
  $("detail").replaceChildren(
    el("h2", { textContent: f.title }), el("p", { textContent: f.explanation || "" }), el("p", { textContent: f.meaning || "" }),
    el("h3", { textContent: "What to do next" }), el("pre", { textContent: f.advice }),
    el("dl", {}, ...facts.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })])),
    el("pre", { textContent: Object.entries(f.observed).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join("\n") }),
    el("p", { className: "actions" }, ...(f.status === "new" ? [review("Confirm", "confirmed"), review("Dismiss", "dismissed")] : [review("Undo review", "new")])));
  $("detail").scrollTop = 0;
}

// ------------------------------------------------------------------ story, events, network, files
function fill(select, names) {
  const before = select.selectedIndex;
  select.replaceChildren(...names.map((n, i) => el("option", { value: i, textContent: n })));
  select.selectedIndex = names.length ? Math.min(Math.max(before, 0), names.length - 1) : -1;
  select.hidden = !names.length;
}

function showStory() {
  const story = data.stories[$("which-story").selectedIndex];
  $("which-story").closest(".bar").hidden = !story;
  $("summary").textContent = story ? story.summary : "No story yet. SENTINEL tells one when several findings belong together.";
  $("steps").replaceChildren(...(story?.steps ?? []).map((s) => el("li", { className: s.severity }, el("button", { onclick: () => openFinding(s.finding_id) },
    el("span", { className: "what", textContent: s.title }), el("span", { className: "when", textContent: `${s.stage}, ${s.severity}, ${s.time}` })))));
}

function openFinding(id) {
  chosen = id;
  $("filter").value = $("severity").value = $("shown").value = "";
  show("findings");
  showFindings();
  $("findings-table").querySelector("[aria-selected=true]")?.scrollIntoView({ block: "center" });
}

let search = 0;
async function showEvents() {
  const log = data.files.filter((f) => f.kind === "log")[$("which-log").selectedIndex], mine = ++search;
  for (const id of ["event-filter", "back", "next", "event-count"]) $(id).hidden = !log;
  if (!log) return table($("events-table"), [], [], "Open a log file to see its events.");
  const found = await call("events", log.id, $("event-filter").value, page);
  if (mine !== search) return; // a newer search is on its way
  $("event-count").textContent = `${found.total.toLocaleString("en")} events, page ${page + 1} of ${found.pages}`;
  $("back").disabled = page === 0;
  $("next").disabled = page + 1 >= found.pages;
  table($("events-table"), ["Time (UTC)", "Source", "Event", "Source IP", "User", "Computer", "Message"],
    found.rows.map((r) => [time(r[0]), ...r.slice(1, 7)]), "No event matches.", { fixed: [0] });
}

function showNetwork() {
  const capture = data.captures[$("which-capture").selectedIndex];
  $("which-part").hidden = !capture;
  if (!capture) return table($("network-table"), [], [], "Open a network capture (.pcap or .pcapng) to see who talked to whom.");
  if ($("which-part").value === "talks") {
    table($("network-table"), ["Source", "Port", "Destination", "Port", "Protocol", "Packets", "Bytes", "First seen (UTC)"],
      capture.talks.map((r) => [...r.slice(0, 7), time(r[7])]), "No conversations.", { fixed: [7] });
  } else {
    table($("network-table"), ["Time (UTC)", "Kind", "Source", "Destination", "Name", "Request"],
      capture.names.map((r) => [time(r[0]), ...r.slice(1)]), "No DNS or web requests.", { fixed: [0] });
  }
}

async function refresh() {
  data = await call("overview");
  $("start").hidden = true;
  $("work").hidden = $("report").hidden = false;
  $("more-rules").hidden = Boolean($("more-rules").dataset.done) || !data.files.some((f) => f.kind === "log");
  fill($("which-story"), data.stories.map((s) => s.title));
  fill($("which-log"), data.files.filter((f) => f.kind === "log").map((f) => f.name));
  fill($("which-capture"), data.captures.map((c) => c.name));
  table($("files-table"), ["File", "Records", "Findings", "SHA-256", "Notes"],
    data.files.map((f) => [f.name, f.records.toLocaleString("en"), f.findings, f.sha256, f.notes.join(" ")]), "");
  page = 0;
  showFindings();
  showStory();
  showNetwork();
  await showEvents();
}

// ------------------------------------------------------------------ actions
async function work(job) {
  if (busy) return;
  busy = true;
  say("");
  for (const id of ["open", "open-too", "demo", "more-rules"]) $(id).disabled = true;
  try {
    await job();
  } catch (error) {
    say(error.message);
  }
  busy = false;
  for (const id of ["open", "open-too", "demo", "more-rules"]) $(id).disabled = false;
  $("status").textContent = "";
}

const open = (files) => files.length && work(async () => {
  const problems = [], good = [];
  for (const file of files) {
    reading = file.name;
    $("status").textContent = `Reading ${file.name}…`;
    try {
      const result = await call("open", file);
      result.repeated ? problems.push(`${file.name} is already open.`) : good.push(result);
    } catch (error) {
      problems.push(`${file.name}: ${error.message}`);
    }
  }
  if (good.length) {
    await refresh();
    show("findings");
  }
  if (problems.length) say(problems.join(" "));
});

$("open").onclick = $("open-too").onclick = () => $("files").click();
$("files").onchange = (e) => { const files = [...e.target.files]; e.target.value = ""; open(files); };
$("demo").onclick = () => work(async () => {
  reading = "the demo";
  $("status").textContent = "Preparing the demo…";
  await call("demo");
  await refresh();
  show("story");
  say("This is a staged attack with made-up addresses. Reload the page to start with your own files.", true);
});
$("more-rules").onclick = () => work(async () => {
  $("status").textContent = "Adding the Sigma rules and scanning again…";
  const before = data.findings.length, count = await call("sigma");
  await refresh();
  $("more-rules").dataset.done = $("more-rules").hidden = true;
  say(`${count.toLocaleString("en")} Sigma rules added. New findings: ${data.findings.length - before}.`, true);
});
$("report").onchange = async (e) => {
  const kind = e.target.value;
  e.target.value = "";
  const type = { html: "text/html", csv: "text/csv", json: "application/json" }[kind];
  const link = el("a", { href: URL.createObjectURL(new Blob([await call("report", kind)], { type })), download: `sentinel-report.${kind}` });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
};
$("find").onclick = async () => {
  const found = await call("find", $("pasted").value);
  table($("text-table"), ["Type", "Value", "What it is"], found, "No address, domain, or hash found.");
};

for (const id of ["filter", "severity", "shown"]) $(id).oninput = showFindings;
$("which-story").onchange = showStory;
$("which-capture").onchange = $("which-part").onchange = showNetwork;
$("which-log").onchange = () => { page = 0; showEvents(); };
let pause;
$("event-filter").oninput = () => { clearTimeout(pause); pause = setTimeout(() => { page = 0; showEvents(); }, 250); };
$("back").onclick = () => { page--; showEvents(); };
$("next").onclick = () => { page++; showEvents(); };

const tabs = [...document.querySelectorAll("[role=tab]")];
tabs.forEach((tab, i) => {
  tab.onclick = () => show(tab.dataset.view);
  tab.onkeydown = (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (step) { const next = tabs[(i + step + tabs.length) % tabs.length]; next.click(); next.focus(); }
  };
});
show("findings");

addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("over"); });
addEventListener("dragleave", (e) => e.relatedTarget || document.body.classList.remove("over"));
addEventListener("drop", (e) => { e.preventDefault(); document.body.classList.remove("over"); open([...e.dataTransfer.files]); });
