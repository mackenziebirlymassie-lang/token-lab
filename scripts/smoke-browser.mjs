import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import assert from "node:assert";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";

const REPO_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png"
};

function findBrowser() {
  const candidates = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error("No Chrome/Chromium binary found. Checked: " + candidates.join(", "));
}

function loadVercelHeaders() {
  const cfg = JSON.parse(fs.readFileSync(path.join(REPO_DIR, "vercel.json"), "utf8"));
  const globalRule = cfg.headers.find((h) => h.source === "/(.*)");
  const sandboxRule = cfg.headers.find((h) => h.source.includes("sandbox"));
  const toMap = (rule) => {
    const map = {};
    for (const h of rule?.headers || []) {
      map[h.key] = h.key === "Content-Security-Policy"
        ? h.value.replace(/;\s*upgrade-insecure-requests\b/gi, "")
        : h.value;
    }
    return map;
  };
  const baseHeaders = toMap(globalRule);
  const sandboxHeaders = { ...baseHeaders, ...toMap(sandboxRule) };
  return { baseHeaders, sandboxHeaders };
}

function startServer() {
  const { baseHeaders, sandboxHeaders } = loadVercelHeaders();
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const p = (req.url || "/").split("?")[0];
      const isSandbox = p === "/app.html" || p === "/sandbox";
      const rel = p === "/" ? "index.html" : (p === "/sandbox" ? "app.html" : p.replace(/^\/+/, ""));
      const fp = path.resolve(REPO_DIR, rel);
      if (!fp.startsWith(REPO_DIR + path.sep) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      res.writeHead(200, {
        ...(isSandbox ? sandboxHeaders : baseHeaders),
        "Content-Type": MIME[path.extname(fp).toLowerCase()] || "application/octet-stream"
      });
      fs.createReadStream(fp).pipe(res);
    });
    srv.listen(0, "127.0.0.1", () => resolve({ server: srv, baseUrl: `http://127.0.0.1:${srv.address().port}` }));
  });
}

function launchChrome(chromePath, userDataDir) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      chromePath,
      [
        "--headless=new",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--remote-debugging-port=0",
        "--no-first-run",
        "--disable-extensions",
        `--user-data-dir=${userDataDir}`,
        "about:blank"
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    let err = "";
    const t = setTimeout(() => reject(new Error("Chrome startup timeout: " + err)), 15000);
    proc.stderr.on("data", (d) => {
      err += d.toString();
      const m = err.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(t);
        resolve({ proc, wsUrl: m[1] });
      }
    });
  });
}

class CDP {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.id = 1;
    this.pending = new Map();
    this.events = [];
    this.ws.addEventListener("message", (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        m.error ? reject(new Error(m.error.message)) : resolve(m.result);
      } else if (m.method) {
        this.events.forEach((f) => f(m));
      }
    });
  }
  open() {
    return this.ws.readyState === 1 ? Promise.resolve() : new Promise((r) => this.ws.addEventListener("open", r, { once: true }));
  }
  send(method, params = {}, sessionId) {
    const id = this.id++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify(sessionId ? { id, method, params, sessionId } : { id, method, params }));
    });
  }
  close() {
    try { this.ws.close(); } catch {}
  }
}

const CONTRAST_EXPR = `(() => {
  const parseRgba = (s) => {
    const m = s.match(/rgba?\\(([^)]+)\\)/);
    if (!m) return [0,0,0,1];
    const p = m[1].split(',').map(Number);
    return [p[0], p[1], p[2], p.length === 4 ? p[3] : 1];
  };
  const comp = (fg, bg) => [fg[0]*fg[3]+bg[0]*(1-fg[3]), fg[1]*fg[3]+bg[1]*(1-fg[3]), fg[2]*fg[3]+bg[2]*(1-fg[3])];
  const lum = ([r,g,b]) => {
    const c = [r,g,b].map(v => { const x=v/255; return x<=0.03928 ? x/12.92 : Math.pow((x+0.055)/1.055, 2.4); });
    return 0.2126*c[0] + 0.7152*c[1] + 0.0722*c[2];
  };
  const ratio = (a,b) => { const l1=lum(a), l2=lum(b); return (Math.max(l1,l2)+0.05)/(Math.min(l1,l2)+0.05); };
  const effBg = (el) => {
    const layers = [];
    for (let c=el; c && c.nodeType===1; c=c.parentElement) {
      const bg = parseRgba(getComputedStyle(c).backgroundColor);
      if (bg[3] > 0) layers.unshift(bg);
    }
    return layers.reduce((acc, l) => comp(l, acc), [0,0,0]);
  };
  const fails = [];
  for (const el of document.querySelectorAll('body *')) {
    if (!el.checkVisibility || !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
    if (![...el.childNodes].some(n => n.nodeType === 3 && n.nodeValue.trim().length > 0)) continue;
    const st = getComputedStyle(el);
    const fg = parseRgba(st.color);
    const bg = effBg(el);
    const cr = ratio(fg[3] < 1 ? comp(fg, bg) : [fg[0], fg[1], fg[2]], bg);
    const sz = parseFloat(st.fontSize), bold = parseInt(st.fontWeight, 10) >= 600;
    const minR = (sz >= 24 || (sz >= 18.66 && bold)) ? 3.0 : 4.5;
    if (cr < minR) fails.push({ tag: el.tagName, cls: el.className, text: el.textContent.trim().slice(0, 30), ratio: Number(cr.toFixed(2)), minR });
  }
  return fails;
})()`;

async function main() {
  const chromePath = findBrowser();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "tl-ci-"));
  const { server, baseUrl } = await startServer();
  let chrome = null;
  let cdp = null;

  try {
    chrome = await launchChrome(chromePath, userDataDir);
    cdp = new CDP(chrome.wsUrl);
    await cdp.open();

    const { browserContextId } = await cdp.send("Target.createBrowserContext", {});
    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank", browserContextId });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    await cdp.send("Page.enable", {}, sessionId);
    await cdp.send("Runtime.enable", {}, sessionId);

    const errors = [];
    cdp.events.push((m) => {
      if (m.sessionId !== sessionId) return;
      if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") {
        errors.push(m.params.args.map((a) => a.value).join(" "));
      }
      if (m.method === "Runtime.exceptionThrown") {
        errors.push(m.params.exceptionDetails.text);
      }
    });

    const evalJs = async (expr) => {
      const r = await cdp.send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result?.value;
    };

    // 1. Landing page /
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false }, sessionId);
    await cdp.send("Page.navigate", { url: `${baseUrl}/` }, sessionId);
    for (let i = 0; i < 60; i++) {
      const ready = await evalJs(`document.getElementById("hero-key-dot")?.dataset.ready === "true" && document.querySelectorAll(".exchange-item").length > 0`);
      if (ready) break;
      await new Promise((r) => setTimeout(r, 80));
    }

    assert.strictEqual(await evalJs(`document.getElementById("verdict-pill").dataset.state`), "breach");
    await evalJs(`document.getElementById("btn-defense-toggle").click()`);
    for (let i = 0; i < 40; i++) {
      if ((await evalJs(`document.getElementById("verdict-pill").dataset.state`)) === "block") break;
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.strictEqual(await evalJs(`document.getElementById("verdict-pill").dataset.state`), "block");

    await evalJs(`document.querySelector(".exchange-trigger").click()`);
    assert.strictEqual(await evalJs(`document.querySelector(".exchange-detail-wrap").dataset.open`), "true");
    await evalJs(`document.querySelector(".exchange-trigger").click()`);
    assert.strictEqual(await evalJs(`document.querySelector(".exchange-detail-wrap").dataset.open`), "false");

    assert.deepStrictEqual(await evalJs(CONTRAST_EXPR), []);
    await evalJs(`document.getElementById("btn-theme-toggle").click()`);
    await new Promise((r) => setTimeout(r, 100));
    assert.deepStrictEqual(await evalJs(CONTRAST_EXPR), []);
    await evalJs(`document.getElementById("btn-theme-toggle").click()`);

    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 360, height: 800, deviceScaleFactor: 2, mobile: true }, sessionId);
    await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: true }, sessionId);
    assert(await evalJs(`document.scrollingElement.scrollWidth - document.scrollingElement.clientWidth <= 1`), "Landing 360px overflow");
    const smallTargets = await evalJs(`(() => {
      const out = [];
      for (const el of document.querySelectorAll('a[href], button')) {
        if (el.classList.contains('skip-link') || !el.checkVisibility || !el.checkVisibility()) continue;
        const r = el.getBoundingClientRect();
        if (r.width < 44 || r.height < 44) out.push(el.textContent.trim().slice(0, 24));
      }
      return out;
    })()`);
    assert.deepStrictEqual(smallTargets, [], "Touch targets < 44px: " + smallTargets.join(", "));

    // 2. Workbench /app.html#config= under strict air-gapped CSP
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false }, sessionId);
    const sandboxHref = await evalJs(`document.getElementById("bench-open-sandbox").getAttribute("href")`);
    await cdp.send("Page.navigate", { url: `${baseUrl}/${sandboxHref}` }, sessionId);
    for (let i = 0; i < 60; i++) {
      const ready = await evalJs(`(document.getElementById("keypair-chip")?.textContent || "").includes("RSA-2048")`);
      if (ready) break;
      await new Promise((r) => setTimeout(r, 100));
    }

    const appHtml = fs.readFileSync(path.join(REPO_DIR, "app.html"), "utf8");
    assert.strictEqual(/\sstyle\s*=/.test(appHtml), false, "app.html must not contain static style= attributes");
    assert(await evalJs(`document.getElementById("compliance-bar").style.transform.startsWith("scaleX(")`));
    await evalJs(`document.getElementById("btn-jwks-drawer").click()`);
    assert.strictEqual(await evalJs(`document.getElementById("jwks-drawer").dataset.open`), "true");
    await evalJs(`document.getElementById("jwks-close").click()`);
    await new Promise((r) => setTimeout(r, 300));
    assert.strictEqual(await evalJs(`document.getElementById("jwks-drawer").hidden`), true);

    assert.deepStrictEqual(await evalJs(CONTRAST_EXPR), []);
    await evalJs(`document.getElementById("btn-run-selftest").click()`);
    for (let i = 0; i < 80; i++) {
      if ((await evalJs(`document.getElementById("selftest-summary")?.textContent || ""`)).includes("PASSED")) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    const selfTest = await evalJs(`document.getElementById("selftest-summary").textContent`);
    assert.strictEqual(selfTest, "38/38 PASSED");
    assert.deepStrictEqual(errors, [], "Console/CSP errors: " + errors.join("; "));

    console.log("Browser smoke OK:", JSON.stringify({ browser: path.basename(chromePath), selfTest, errors: 0 }));
  } finally {
    if (cdp) { await cdp.send("Browser.close").catch(() => {}); cdp.close(); }
    if (chrome?.proc) try { chrome.proc.kill(); } catch {}
    server.close();
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
