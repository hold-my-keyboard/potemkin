import init, { PotemkinWeb } from "./pkg/potemkin_web.js";
import { WebAudioPlayer } from "./web-audio.js";
import { runWasiP1Module } from "./wasi-p1.js";

const SNAPSHOT_KEY = "potemkin_web_snapshot_v1";

const elOut = document.getElementById("term-output");
const elForm = document.getElementById("term-form");
const elInput = document.getElementById("term-input");
const elPrompt = document.getElementById("prompt");
const elStatus = document.getElementById("status-pill");
const elAudioPill = document.getElementById("audio-pill");
const elVfsList = document.getElementById("vfs-list");
const elPreviewTitle = document.getElementById("preview-title");
const elPreviewBody = document.getElementById("preview-body");
const elLoadedTools = document.getElementById("loaded-tools");
const chkAudioEnable = document.getElementById("chk-audio-enable");
const chkMicAllow = document.getElementById("chk-mic-allow");
const wasmUpload = document.getElementById("wasm-upload");

const audioPlayer = new WebAudioPlayer();
const wasiTools = new Map(); // cmdName -> WebAssembly.Module
let bashModule = null;
let sandbox = null;
let currentVfsDir = "/workspace";
const history = [];
let historyIdx = -1;

function appendLine(cls, text) {
  if (!text) return;
  const div = document.createElement("div");
  div.className = cls;
  div.textContent = text;
  elOut.appendChild(div);
  elOut.scrollTop = elOut.scrollHeight;
}

function updatePrompt() {
  if (!sandbox) return;
  elPrompt.textContent = `${sandbox.user()}@potemkin:${sandbox.cwd()}$`;
}

function refreshVfs(dir = currentVfsDir) {
  if (!sandbox) return;
  currentVfsDir = dir;
  elVfsList.innerHTML = "";
  let entries = [];
  try {
    entries = JSON.parse(sandbox.vfs_list_dir(dir));
  } catch (err) {
    appendLine("line-err", `VFS error (${dir}): ${err}`);
    return;
  }

  if (dir !== "/") {
    const parent = dir.replace(/\/[^/]+$/, "") || "/";
    const li = document.createElement("li");
    li.className = "vfs-item";
    li.innerHTML = `<span>..</span><span class="vfs-meta">dir</span>`;
    li.addEventListener("click", () => refreshVfs(parent));
    elVfsList.appendChild(li);
  }

  entries.sort((a, b) => {
    if (a.file_type === "dir" && b.file_type !== "dir") return -1;
    if (a.file_type !== "dir" && b.file_type === "dir") return 1;
    return a.name.localeCompare(b.name);
  });

  for (const entry of entries) {
    const full = dir === "/" ? `/${entry.name}` : `${dir}/${entry.name}`;
    const li = document.createElement("li");
    li.className = "vfs-item";
    const nameSpan = document.createElement("span");
    nameSpan.textContent = entry.file_type === "dir" ? `${entry.name}/` : entry.name;
    const metaSpan = document.createElement("span");
    metaSpan.className = "vfs-meta";
    metaSpan.textContent = entry.file_type === "dir" ? "dir" : `${entry.len} B`;
    li.append(nameSpan, metaSpan);
    li.addEventListener("click", () => {
      if (entry.file_type === "dir") {
        refreshVfs(full);
      } else {
        previewFile(full);
      }
    });
    elVfsList.appendChild(li);
  }
}

function previewFile(path) {
  try {
    const bytes = sandbox.vfs_read_bytes(path);
    const text = new TextDecoder().decode(bytes.subarray(0, 8192));
    elPreviewTitle.textContent = `${path} (${bytes.length} bytes)`;
    elPreviewBody.textContent = text;
  } catch (err) {
    elPreviewTitle.textContent = path;
    elPreviewBody.textContent = `Cannot preview: ${err}`;
  }
}

async function runCommand(raw) {
  const cmd = raw.trim();
  if (!cmd || !sandbox) return;

  history.push(cmd);
  historyIdx = history.length;
  appendLine("line-cmd", `${elPrompt.textContent} ${cmd}`);

  if (bashModule) {
    if (cmd === "clear") {
      elOut.innerHTML = "";
    } else {
      try {
        const wres = await runWasiP1Module(
          bashModule,
          ["/bin/bash", "-c", cmd],
          "",
          sandbox,
          wasiTools,
        );
        if (wres.stdout) appendLine("line-out", wres.stdout.replace(/\n$/, ""));
        if (wres.stderr) appendLine("line-err", wres.stderr.replace(/\n$/, ""));
      } catch (err) {
        appendLine("line-err", `bash.wasm error: ${err}`);
      }
    }
  } else {
    const rawRes = sandbox.exec(cmd);
    let res;
    try {
      res = JSON.parse(rawRes);
    } catch (err) {
      appendLine("line-err", `Internal error: ${err}`);
      return;
    }

    if (res.stdout === "\x1b[2J\x1b[H") {
      elOut.innerHTML = "";
    } else if (res.stdout) {
      appendLine("line-out", res.stdout.replace(/\n$/, ""));
    }
    if (res.stderr) {
      appendLine("line-err", res.stderr.replace(/\n$/, ""));
    }

    if (res.delegated) {
      const { cmd: dcmd, args, stdin } = res.delegated;
      const mod = wasiTools.get(dcmd);
      if (mod) {
        try {
          const wres = await runWasiP1Module(mod, [dcmd, ...args], stdin, sandbox, wasiTools);
          if (wres.stdout) appendLine("line-out", wres.stdout.replace(/\n$/, ""));
          if (wres.stderr) appendLine("line-err", wres.stderr.replace(/\n$/, ""));
        } catch (err) {
          appendLine("line-err", `${dcmd}: WASI error: ${err}`);
        }
      } else {
        appendLine("line-err", `bash: ${dcmd}: command not found (load a WASI .wasm pack to enable)`);
      }
    }
  }

  const played = audioPlayer.drainAndPlay(sandbox);
  if (played.length > 0) {
    const last = played[played.length - 1];
    elAudioPill.textContent = `audio: played ${last.duration_ms}ms @ ${last.sample_rate}Hz`;
    elAudioPill.className = "pill pill-ok";
  }

  updatePrompt();
  refreshVfs(currentVfsDir);
}

async function boot() {
  try {
    await init();
    sandbox = new PotemkinWeb("user");
    window.__potemkin = sandbox;

    // Probe optional local WASI packs served by web/serve.mjs.
    try {
      const br = await fetch("/packs/bash/bash.wasm");
      if (br.ok) {
        bashModule = await WebAssembly.compile(await br.arrayBuffer());
      }
    } catch {
      // Optional bash.wasm not served; fallback shell remains active.
    }

    for (const [cmdName, url] of [["jq", "/packs/text/jaq.wasm"]]) {
      try {
        const r = await fetch(url);
        if (r.ok) {
          wasiTools.set(cmdName, await WebAssembly.compile(await r.arrayBuffer()));
        }
      } catch {
        // Optional pack not served.
      }
    }

    const toolList = [];
    if (bashModule) toolList.push("bash");
    for (const name of wasiTools.keys()) toolList.push(name);
    elLoadedTools.textContent = toolList.length
      ? `Loaded WASI tools: ${toolList.join(", ")}`
      : "Loaded WASI tools: none";

    // Seed `/usr/bin/*` stubs so `bash.wasm` resolves browser built-ins and loaded WASI tools
    // through PATH and dispatches them via `potemkin_proc.host_spawn`.
    const seedCmds = [
      "uname", "cat", "ls", "cp", "mv", "rm", "rmdir", "mkdir", "touch",
      "ln", "readlink", "stat", "head", "tail", "wc", "grep", "sort", "uniq",
      "basename", "dirname", "aplay", "play", "speaker-test", "arecord",
      ...wasiTools.keys(),
    ];
    for (const cmdName of seedCmds) {
      try {
        sandbox.register_bin_stub(cmdName);
      } catch {
        // ignore if already present or read-only
      }
    }

    elStatus.textContent = bashModule ? "ready (bash.wasm)" : "ready";
    elStatus.className = "pill pill-ok";
    appendLine(
      "line-sys",
      bashModule
        ? "Potemkin Faux Linux ready with real bash.wasm (Brush) running inside WebAssembly."
        : "Potemkin Faux Linux ready inside WebAssembly. Try clicking a quick command or typing below.",
    );
    updatePrompt();
    refreshVfs("/workspace");
    previewFile("/workspace/README.txt");
  } catch (err) {
    elStatus.textContent = "failed";
    appendLine("line-err", `Failed to boot PotemkinWeb: ${err}`);
  }
}

elForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const cmd = elInput.value;
  elInput.value = "";
  runCommand(cmd);
});

elInput.addEventListener("keydown", (e) => {
  if (e.key === "ArrowUp" && history.length > 0) {
    historyIdx = Math.max(0, historyIdx - 1);
    elInput.value = history[historyIdx] || "";
    e.preventDefault();
  } else if (e.key === "ArrowDown" && history.length > 0) {
    historyIdx = Math.min(history.length, historyIdx + 1);
    elInput.value = history[historyIdx] || "";
    e.preventDefault();
  }
});

document.querySelectorAll(".chip[data-cmd]").forEach((btn) => {
  btn.addEventListener("click", () => runCommand(btn.getAttribute("data-cmd")));
});

document.querySelectorAll("[data-dir]").forEach((btn) => {
  btn.addEventListener("click", () => refreshVfs(btn.getAttribute("data-dir")));
});

document.getElementById("btn-refresh-vfs").addEventListener("click", () => refreshVfs());

document.getElementById("btn-snapshot").addEventListener("click", () => {
  if (!sandbox) return;
  try {
    const b64 = sandbox.vfs_snapshot_b64();
    localStorage.setItem(SNAPSHOT_KEY, b64);
    appendLine("line-sys", `Snapshot saved (${Math.round(b64.length / 1024)} KB in localStorage).`);
  } catch (err) {
    appendLine("line-err", `Snapshot failed: ${err}`);
  }
});

document.getElementById("btn-restore").addEventListener("click", () => {
  if (!sandbox) return;
  const b64 = localStorage.getItem(SNAPSHOT_KEY);
  if (!b64) {
    appendLine("line-err", "No snapshot found in localStorage.");
    return;
  }
  try {
    sandbox.vfs_restore_b64(b64);
    updatePrompt();
    refreshVfs(sandbox.cwd());
    appendLine("line-sys", "Snapshot restored.");
  } catch (err) {
    appendLine("line-err", `Restore failed: ${err}`);
  }
});

chkAudioEnable.addEventListener("change", () => {
  audioPlayer.enabled = chkAudioEnable.checked;
});

chkMicAllow.addEventListener("change", () => {
  if (sandbox) {
    sandbox.set_allow_capture(chkMicAllow.checked);
    appendLine(
      "line-sys",
      `Mic capture policy set to ${chkMicAllow.checked ? "ALLOWED" : "DENIED (default)"}.`,
    );
  }
});

wasmUpload.addEventListener("change", async () => {
  const file = wasmUpload.files?.[0];
  if (!file) return;
  const name = file.name.replace(/\.wasm$/i, "");
  const mod = await WebAssembly.compile(await file.arrayBuffer());
  wasiTools.set(name, mod);
  if (sandbox) {
    try {
      sandbox.register_bin_stub(name);
    } catch {
      // ignore
    }
  }
  const toolList = [];
  if (bashModule) toolList.push("bash");
  for (const k of wasiTools.keys()) toolList.push(k);
  elLoadedTools.textContent = `Loaded WASI tools: ${toolList.join(", ")}`;
  appendLine("line-sys", `Loaded WASI Preview 1 tool '${name}' (${file.size} bytes).`);
});

boot();
