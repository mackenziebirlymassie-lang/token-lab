(function (root) {
  "use strict";

  const $ = (id) => document.getElementById(id);

  function safeGet(k) {
    try { return root.localStorage.getItem(k); } catch (_) { return null; }
  }

  function safeSet(k, v) {
    try { root.localStorage.setItem(k, v); } catch (_) {}
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatActor(id) {
    const map = {
      CLIENT_SPA: "Client",
      ATTACKER_PROXY: "Attacker",
      ROGUE_IDP: "Rogue IdP",
      AUTH_SERVER: "Auth Server",
      RESOURCE_SERVER: "Resource API"
    };
    return map[id] || String(id || "Peer");
  }

  function extractJwtFromExchange(ex) {
    const reqHeaders = ex.request && ex.request.headers;
    if (reqHeaders && typeof reqHeaders.Authorization === "string") {
      const m = reqHeaders.Authorization.match(/^(?:Bearer|DPoP)\s+([^\s]+)$/i);
      if (m && m[1].split(".").length === 3) return m[1];
    }
    const body = ex.response && ex.response.body;
    if (body && typeof body === "object") {
      const candidate = body.forged_access_token || body.access_token;
      if (typeof candidate === "string" && candidate.split(".").length === 3) return candidate;
    }
    return null;
  }

  function renderColoredJwt(jwt, C) {
    const parsed = C.parseJwt(jwt);
    if (!parsed.ok) return "";
    return (
      `<div class="jwt-strip mono" aria-label="Wire JWT token preview">` +
      `<span class="jwt-h">${escapeHtml(parsed.parts[0])}</span>.` +
      `<span class="jwt-p">${escapeHtml(parsed.parts[1])}</span>.` +
      `<span class="jwt-s">${escapeHtml(parsed.parts[2] || "")}</span>` +
      `</div>`
    );
  }

  function initThemeToggle() {
    const btn = $("btn-theme-toggle");
    if (!btn) return;
    function apply(theme) {
      const t = theme === "light" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", t);
      btn.textContent = t === "dark" ? "Light Mode" : "Dark Mode";
      btn.setAttribute("aria-pressed", String(t === "light"));
      safeSet("tokenlab.theme", t);
    }
    apply(safeGet("tokenlab.theme") || "dark");
    btn.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme");
      apply(current === "dark" ? "light" : "dark");
    });
  }

  function initCopyHash() {
    const copyBtn = $("btn-copy-hash");
    const hashEl = $("exe-sha256");
    if (!copyBtn || !hashEl) return;
    copyBtn.addEventListener("click", () => {
      const hash = hashEl.textContent.trim();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(hash).catch(() => {});
      }
      copyBtn.textContent = "Copied";
      setTimeout(() => { copyBtn.textContent = "Copy SHA-256"; }, 900);
    });
  }

  async function initLiveBench() {
    const TL = root.TokenLab;
    const C = TL && TL.Crypto;
    const P = TL && TL.Protocol;
    if (!C || !P) return;

    const keyMetaEl = $("hero-key-meta");
    if (!C.hasSubtle()) {
      if (keyMetaEl) keyMetaEl.textContent = "Web Crypto unavailable here";
      $("verdict-summary").textContent = "Open via localhost or HTTPS to run live Web Crypto traces in the hero bench.";
      return;
    }

    const [asKey, attackerAsKey, clientDpop, attackerDpop] = await Promise.all([
      C.generateAsKeypair("key-2026-01"),
      C.generateAsKeypair("evil-key-01"),
      C.generateDpopKeypair("client"),
      C.generateDpopKeypair("attacker")
    ]);
    const keys = { asKey, attackerAsKey, clientDpop, attackerDpop };

    if (keyMetaEl) {
      const shortFp = String(asKey.fingerprint || "").replace(/^SHA256:/, "");
      keyMetaEl.textContent = `RSA-2048 · ${asKey.kid} · fp:${shortFp}`;
    }

    // Populate "Open breached" links for all 10 scenarios so clicking from the ledger preloads exact vulnerable state.
    document.querySelectorAll(".js-open-breached").forEach((link) => {
      const scId = link.getAttribute("data-scenario");
      const sc = P.SCENARIOS.find((s) => s.id === scId);
      if (!sc) return;
      const breachedPolicy = {
        ...P.HARDENED_POLICY,
        [sc.controlKey]: P.VULNERABLE_POLICY[sc.controlKey]
      };
      const cfg = C.jsonToB64Url({ policy: breachedPolicy, scenarioId: sc.id });
      link.href = `app.html#config=${cfg}`;
    });

    const benchState = {
      scenarioId: "pkce_intercept",
      defenseOn: false,
      runSeq: 0
    };

    const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
    const defenseBtn = $("btn-defense-toggle");
    const verdictBar = $("bench-verdict");

    function updateTabSelection(scenarioId) {
      let matched = false;
      tabBtns.forEach((btn) => {
        const isCurrent = btn.getAttribute("data-scenario") === scenarioId;
        if (isCurrent) matched = true;
        btn.setAttribute("aria-selected", String(isCurrent));
        btn.setAttribute("tabindex", isCurrent ? "0" : "-1");
      });
      if (!matched && tabBtns[0]) {
        tabBtns[0].setAttribute("tabindex", "0");
      }
      document.querySelectorAll(".ledger-row").forEach((row) => {
        row.classList.toggle("is-active", row.getAttribute("data-scenario-id") === scenarioId);
      });
    }

    async function executeBench() {
      const mySeq = ++benchState.runSeq;
      const sc = P.SCENARIOS.find((s) => s.id === benchState.scenarioId) || P.SCENARIOS[0];
      updateTabSelection(sc.id);

      const activePolicy = {
        ...P.HARDENED_POLICY,
        [sc.controlKey]: benchState.defenseOn
          ? P.HARDENED_POLICY[sc.controlKey]
          : P.VULNERABLE_POLICY[sc.controlKey]
      };

      const cfgHash = C.jsonToB64Url({ policy: activePolicy, scenarioId: sc.id });
      $("bench-open-sandbox").href = `app.html#config=${cfgHash}`;

      $("bench-active-rfc").textContent = sc.rfc;
      $("bench-scenario-title").textContent = `#${sc.num} ${sc.title}`;
      $("bench-control-name").textContent = `${sc.controlKey}: ${String(activePolicy[sc.controlKey])}`;

      defenseBtn.setAttribute("aria-checked", String(benchState.defenseOn));
      $("defense-switch-text").textContent = benchState.defenseOn ? "Defense: ON" : "Defense: OFF";

      const t0 = performance.now();
      const session = await P.runAllSteps(P.createFlowSession(sc.id, activePolicy, keys));
      const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
      if (mySeq !== benchState.runSeq) return;

      const out = session.outcome || { status: "BLOCKED", httpStatus: 400, summary: "Flow halted." };
      const breached = out.status === "BREACHED";

      verdictBar.className = "verdict-bar " + (breached ? "verdict-breached" : "verdict-blocked");
      const pill = $("verdict-pill");
      pill.className = "status-pill mono " + (breached ? "status-breached" : "status-blocked");
      pill.textContent = `${out.status} · HTTP ${out.httpStatus}`;
      $("verdict-timing").textContent = `${elapsedMs} ms real Web Crypto`;
      $("verdict-summary").textContent = out.summary;

      const exList = $("bench-exchanges");
      const exchanges = session.exchanges || [];
      $("bench-frame-count").textContent = `${exchanges.length} frames`;
      exList.innerHTML = "";

      exchanges.forEach((ex, idx) => {
        const item = document.createElement("div");
        item.className = `exchange-item kind-${ex.kind || "legit"}`;
        item.style.animationDelay = `${idx * 35}ms`;
        item.setAttribute("role", "listitem");

        let shortPath = ex.request && ex.request.url ? ex.request.url : "";
        shortPath = shortPath.replace(/^https:\/\/[^/]+/, "") || "/";

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "exchange-trigger";
        btn.setAttribute("aria-expanded", "false");
        btn.innerHTML =
          `<span class="exchange-route">${escapeHtml(formatActor(ex.actorFrom))} → ${escapeHtml(formatActor(ex.actorTo))} · ${escapeHtml(ex.request.method)} ${escapeHtml(shortPath)}</span>` +
          `<span class="exchange-status">${escapeHtml(String(ex.response.status))} ${escapeHtml(ex.response.statusText || "")}</span>`;

        const detail = document.createElement("div");
        detail.className = "exchange-detail mono";
        detail.hidden = true;

        const respDesc = ex.response && ex.response.body && ex.response.body.error_description;
        const detailLine = respDesc
          ? `Reason: ${respDesc}`
          : `URL: ${ex.request.url}`;
        const jwt = extractJwtFromExchange(ex);
        detail.innerHTML =
          `<p class="exchange-detail-line">${escapeHtml(detailLine)}</p>` +
          (jwt ? renderColoredJwt(jwt, C) : "");

        btn.addEventListener("click", () => {
          const isOpen = !detail.hidden;
          exList.querySelectorAll(".exchange-detail").forEach((d) => { d.hidden = true; });
          exList.querySelectorAll(".exchange-trigger").forEach((b) => { b.setAttribute("aria-expanded", "false"); });
          if (!isOpen) {
            detail.hidden = false;
            btn.setAttribute("aria-expanded", "true");
          }
        });

        item.appendChild(btn);
        item.appendChild(detail);
        exList.appendChild(item);
      });
    }

    tabBtns.forEach((btn, index) => {
      btn.addEventListener("click", () => {
        benchState.scenarioId = btn.getAttribute("data-scenario");
        benchState.defenseOn = false;
        executeBench();
      });

      btn.addEventListener("keydown", (e) => {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        e.preventDefault();
        const nextIdx = e.key === "ArrowRight"
          ? (index + 1) % tabBtns.length
          : (index - 1 + tabBtns.length) % tabBtns.length;
        tabBtns[nextIdx].focus();
        tabBtns[nextIdx].click();
      });
    });

    defenseBtn.addEventListener("click", () => {
      benchState.defenseOn = !benchState.defenseOn;
      executeBench();
    });

    document.querySelectorAll(".js-load-scenario").forEach((btn) => {
      btn.addEventListener("click", () => {
        benchState.scenarioId = btn.getAttribute("data-scenario");
        benchState.defenseOn = false;
        executeBench();
        $("hero-bench").scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
    });

    await executeBench();
  }

  function initExploitFilter() {
    const filterBtns = Array.from(document.querySelectorAll(".filter-btn"));
    const rows = Array.from(document.querySelectorAll(".ledger-row"));
    if (!filterBtns.length || !rows.length) return;

    function applyFilter(mode) {
      filterBtns.forEach((b) => {
        b.setAttribute("aria-checked", String(b.getAttribute("data-filter") === mode));
      });
      rows.forEach((row) => {
        const group = row.getAttribute("data-group");
        row.hidden = mode !== "all" && group !== mode;
      });
    }

    filterBtns.forEach((btn, idx) => {
      btn.addEventListener("click", () => applyFilter(btn.getAttribute("data-filter")));
      btn.addEventListener("keydown", (e) => {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        e.preventDefault();
        const next = e.key === "ArrowRight"
          ? (idx + 1) % filterBtns.length
          : (idx - 1 + filterBtns.length) % filterBtns.length;
        filterBtns[next].focus();
        filterBtns[next].click();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    initCopyHash();
    initExploitFilter();
    initLiveBench().catch(() => {});
  });
})(window);
