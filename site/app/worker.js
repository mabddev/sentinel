// Runs SENTINEL's Python code away from the page, so the page stays responsive.
import { loadPyodide } from "../pyodide/pyodide.mjs";

const here = (name) => new URL(name, import.meta.url).href;
let py, engine, mounts = 0;

async function start() {
  postMessage({ step: "Starting Python…" });
  py = await loadPyodide({ indexURL: here("../pyodide/") });
  postMessage({ step: "Loading the scanner…" });
  const [code, glue] = await Promise.all([
    fetch(here("sentinel.zip")).then((r) => r.arrayBuffer()),
    fetch(here("engine.py")).then((r) => r.text()),
  ]);
  py.unpackArchive(code, "zip", { extractDir: "/lib/sentinel-app" });
  py.FS.writeFile("/lib/sentinel-app/engine.py", glue);
  py.FS.mkdirTree("/work");
  py.runPython("import sys; sys.path.insert(0, '/lib/sentinel-app')");
  engine = py.pyimport("engine").Engine((n) => postMessage({ progress: n }));
}

// Files stay on disk and are read piece by piece.
function mount(file) {
  const folder = `/files/${++mounts}`;
  py.FS.mkdirTree(folder);
  py.FS.mount(py.FS.filesystems.WORKERFS, { files: [file] }, folder);
  return `${folder}/${file.name}`;
}

const plain = (value) => (value?.toJs ? value.toJs({ dict_converter: Object.fromEntries, create_pyproxies: false }) : value);

const actions = {
  open: (file) => plain(engine.open(mount(file))),
  async sigma() {
    const answer = await fetch(here("sigma.json"));
    if (!answer.ok) throw new Error("The Sigma rules are missing from this copy of the site.");
    const count = engine.add_sigma(await answer.text());
    engine.scan_logs_again();
    return count;
  },
};
for (const name of ["demo", "overview", "events", "set_status", "find", "report"]) {
  actions[name] = (...args) => plain(engine[name](...args));
}

const ready = start();
onmessage = async ({ data: { id, action, args } }) => {
  try {
    await ready;
    postMessage({ id, result: await actions[action](...args) });
  } catch (error) {
    const lines = String(error.message ?? error).trim().split("\n");
    postMessage({ id, error: lines[lines.length - 1].replace(/^[\w.]*(Error|Exception): /, "") });
  }
};
ready.then(() => postMessage({ step: "" }), (error) => postMessage({ failed: String(error.message ?? error) }));
