(function (root) {
  "use strict";

  const TL = root.TokenLab;
  const C = TL.Crypto;
  const P = TL.Protocol;

  const $ = (id) => document.getElementById(id);
  const textEncoder = new TextEncoder();

  const ACTOR_X = {
    CLIENT_SPA: 95,
    ATTACKER_PROXY: 285,
    ROGUE_IDP: 285,
    AUTH_SERVER: 475,
    RESOURCE_SERVER: 665
  };

  const VALID_KINDS = new Set(["legit", "intercept", "breach", "blocked"]);
  const VALID_PKCE = new Set(["S256", "plain", "DISABLED"]);
  const VALID_JWT_MODES = new Set(["STRICT_RS256", "VULNERABLE_DYNAMIC_ALG"]);

  const WALKTHROUGH_STEPS = [
    {
      title: "1. Pick a Vulnerability",
      body: "Click 'Load Vulnerable' or run '#1 Authorization Code Interception' on the left to test how an unprotected flow fails.",
      targetId: "scenario-list-oauth"
    },
    {
      title: "2. Inspect the Breach",
      body: "Watch the dashed Amber/Crimson arrows in the Swimlane and read the Verdict Card at the top to see what got stolen.",
      targetId: "verdict-card"
    },
    {
      title: "3. Harden & Verify in 1 Click",
      body: "Click 'Enable Defense & Replay' on a breached Verdict Card to turn on the exact missing RFC control and block the attack.",
      targetId: "defense-list"
    },
    {
      title: "4. Tamper Live in the JWT Workbench",
      body: "Edit 'sub' in the Payload JSON editor below and watch the Signature badge flip invalid in real time.",
      targetId: "jwt-payload-input"
    }
  ];

  const state = {
    policy: { ...P.HARDENED_POLICY },
    keys: null,
    keyCounter: 1,
    activeScenarioId: null,
    flowSession: null,
    autoRunActive: false,
    autoRunTimer: null,
    activeJwt: "",
    lastPayloadObj: null,
    lastBreachDiff: null,
    ignoreExpOnReplay: false,
    verifySeq: 0,
    verifyTimer: null,
    lastOpenerEl: null,
    wtIndex: -1,
    lastRenderedExchangeCount: 0,
    drawerCloseTimer: null,
    wtCloseTimer: null,
    defenseRefs: {},
    scenarioRefs: {}
  };

  const reducedMotionQuery = root.matchMedia
    ? root.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };

  function prefersReducedMotion() {
    return Boolean(reducedMotionQuery && reducedMotionQuery.matches);
  }

  function safeStorageGet(key) {
    try {
      return root.localStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }

  function safeStorageSet(key, val) {
    try {
      root.localStorage.setItem(key, val);
    } catch (_) {
      // Ignore restricted file:// storage errors.
    }
  }

  function applyTheme(theme, suppressTransitions) {
    const t = theme === "light" ? "light" : "dark";
    if (suppressTransitions) {
      document.documentElement.setAttribute("data-theme-switching", "true");
    }
    document.documentElement.setAttribute("data-theme", t);
    const btn = $("btn-theme-toggle");
    btn.textContent = t === "dark" ? "Light Mode" : "Dark Mode";
    btn.setAttribute("aria-pressed", String(t === "light"));
    safeStorageSet("tokenlab.theme", t);
    if (suppressTransitions) {
      void document.body.offsetHeight;
      requestAnimationFrame(() => {
        document.documentElement.removeAttribute("data-theme-switching");
      });
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function copyText(text, btn) {
    const done = () => {
      if (!btn) return;
      const orig = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = orig;
      }, 900);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => done());
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
      } catch (_) {}
      document.body.removeChild(ta);
      done();
    }
  }

  function updateKeyHeaderAndDrawer() {
    if (!state.keys) return;
    const { asKey } = state.keys;
    $("keypair-chip").textContent = `RSA-2048 · ${asKey.kid} · ${asKey.fingerprint}`;
    $("jwks-json-view").textContent = JSON.stringify(asKey.jwks, null, 2);
    $("pem-text-view").textContent = asKey.publicKeyPem;
  }

  function renderCompliance() {
    const comp = P.computeCompliance(state.policy);
    const pill = $("compliance-pill");
    const bar = $("compliance-bar");
    pill.textContent = `${comp.score}/${comp.total} ${comp.status}`;
    pill.className = "badge mono " + (
      comp.status === "HARDENED" ? "badge-safe" : comp.status === "PARTIAL" ? "badge-warn" : "badge-danger"
    );
    bar.style.transform = `scaleX(${Math.max(0, Math.min(1, comp.score / comp.total))})`;
  }

  function buildDefensesOnce() {
    const container = $("defense-list");
    container.innerHTML = "";
    state.defenseRefs = {};

    for (const ctrl of P.CONTROLS) {
      const row = document.createElement("div");
      row.className = "defense-row";

      const top = document.createElement("div");
      top.className = "defense-top";

      const meta = document.createElement("div");
      meta.className = "defense-meta";
      meta.innerHTML = `<span class="defense-label">${escapeHtml(ctrl.label)}</span>` +
        `<span class="defense-rfc mono">${escapeHtml(ctrl.rfc)}</span>`;

      const actions = document.createElement("div");
      actions.className = "defense-actions";

      const tipBtn = document.createElement("button");
      tipBtn.type = "button";
      tipBtn.className = "tooltip-btn";
      tipBtn.textContent = "?";
      tipBtn.setAttribute("aria-label", `Explain ${ctrl.label}`);
      tipBtn.setAttribute("aria-expanded", "false");

      const tipBox = document.createElement("div");
      tipBox.className = "tooltip-popover";
      tipBox.hidden = true;
      tipBox.textContent = ctrl.tooltip;

      tipBtn.addEventListener("click", () => {
        const next = tipBox.hidden;
        tipBox.hidden = !next;
        tipBtn.setAttribute("aria-expanded", String(next));
      });

      actions.appendChild(tipBtn);

      if (ctrl.type === "bool") {
        const sw = document.createElement("button");
        sw.type = "button";
        sw.className = "switch-btn";
        sw.setAttribute("role", "switch");
        sw.setAttribute("aria-label", ctrl.label);
        const labelSpan = document.createElement("span");
        const thumbSpan = document.createElement("span");
        thumbSpan.className = "switch-thumb";
        thumbSpan.setAttribute("aria-hidden", "true");
        sw.appendChild(labelSpan);
        sw.appendChild(thumbSpan);
        sw.addEventListener("click", () => {
          if (ctrl.key === "allowImplicitGrant") {
            state.policy.allowImplicitGrant = !state.policy.allowImplicitGrant;
          } else if (ctrl.key === "jwtVerifyMode") {
            state.policy.jwtVerifyMode =
              state.policy.jwtVerifyMode === "STRICT_RS256" ? "VULNERABLE_DYNAMIC_ALG" : "STRICT_RS256";
          } else {
            state.policy[ctrl.key] = !state.policy[ctrl.key];
          }
          onPolicyChanged();
        });
        actions.appendChild(sw);
        state.defenseRefs[ctrl.key] = { type: "bool", ctrl, sw, labelSpan };
      }

      top.appendChild(meta);
      top.appendChild(actions);
      row.appendChild(top);

      if (ctrl.type === "pkce") {
        const seg = document.createElement("div");
        seg.className = "segmented";
        seg.setAttribute("role", "group");
        seg.setAttribute("aria-label", "PKCE Mode");
        const segButtons = {};
        for (const mode of ["S256", "plain", "DISABLED"]) {
          const b = document.createElement("button");
          b.type = "button";
          b.className = "seg-btn";
          b.textContent = mode === "DISABLED" ? "OFF" : mode;
          b.addEventListener("click", () => {
            state.policy.pkceMode = mode;
            onPolicyChanged();
          });
          seg.appendChild(b);
          segButtons[mode] = b;
        }
        row.appendChild(seg);
        state.defenseRefs[ctrl.key] = { type: "pkce", ctrl, segButtons };
      }

      row.appendChild(tipBox);
      container.appendChild(row);
    }
    syncDefenses();
  }

  function syncDefenses() {
    for (const ref of Object.values(state.defenseRefs)) {
      if (ref.type === "bool") {
        const isOn = ref.ctrl.isHardened(state.policy);
        ref.sw.setAttribute("aria-checked", String(isOn));
        ref.labelSpan.textContent = isOn ? "ON" : "OFF";
      } else {
        for (const [mode, btn] of Object.entries(ref.segButtons)) {
          btn.setAttribute("aria-pressed", String(state.policy.pkceMode === mode));
        }
      }
    }
  }

  function buildScenariosOnce() {
    const oauthBox = $("scenario-list-oauth");
    const tokenBox = $("scenario-list-token");
    oauthBox.innerHTML = "";
    tokenBox.innerHTML = "";
    state.scenarioRefs = {};

    for (const sc of P.SCENARIOS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "scenario-card";
      const top = document.createElement("div");
      top.className = "scenario-top";
      const titleSpan = document.createElement("span");
      titleSpan.className = "scenario-title";
      titleSpan.textContent = `#${sc.num} ${sc.title}`;
      const badge = document.createElement("span");
      badge.className = "badge";
      top.appendChild(titleSpan);
      top.appendChild(badge);
      const desc = document.createElement("span");
      desc.className = "scenario-desc";
      desc.textContent = sc.shortDesc;
      btn.appendChild(top);
      btn.appendChild(desc);
      btn.addEventListener("click", () => launchScenario(sc.id, true));
      (sc.group === "oauth" ? oauthBox : tokenBox).appendChild(btn);
      state.scenarioRefs[sc.id] = { sc, btn, badge };
    }
    syncScenarios();
  }

  function syncScenarios() {
    for (const ref of Object.values(state.scenarioRefs)) {
      const defended = ref.sc.isDefended(state.policy);
      ref.btn.classList.toggle("active", state.activeScenarioId === ref.sc.id);
      ref.badge.className = `badge ${defended ? "badge-safe" : "badge-danger"}`;
      ref.badge.textContent = defended ? "DEFENDED" : "AT RISK";
    }
  }

  function renderVerdict() {
    const card = $("verdict-card");
    const s = state.flowSession;
    if (!s || !s.outcome) {
      card.className = "verdict-card verdict-idle";
      card.innerHTML =
        `<div class="verdict-title-row">` +
        `  <span class="badge badge-neutral">${s ? `IN PROGRESS (${s.step}/4)` : "READY"}</span>` +
        `  <h3>${s && s.scenario ? escapeHtml(s.scenario.title) : "Select an exploit scenario or step through OAuth 2.1"}</h3>` +
        `</div>` +
        `<p class="verdict-summary">${s ? "Click Step Forward or Auto-Run to continue this trace." : "Choose any attack on the left to observe live exploit behavior, or press Step Forward for a clean PKCE login."}</p>`;
      return;
    }

    const o = s.outcome;
    const isBreach = o.status === "BREACHED";
    const isAuthorized = o.status === "AUTHORIZED";
    card.className = "verdict-card " + (isBreach ? "verdict-breached" : "verdict-blocked");
    const badgeCls = isBreach ? "badge-danger" : "badge-safe";
    const icon = isBreach ? "✕ BREACHED" : isAuthorized ? "✓ AUTHORIZED" : "✓ BLOCKED";

    let html =
      `<div class="verdict-title-row">` +
      `  <span class="badge ${badgeCls}">${icon}</span>` +
      `  <span class="badge badge-neutral mono">HTTP ${escapeHtml(o.httpStatus)} · ${escapeHtml(o.actor)}</span>` +
      `  <span class="badge badge-neutral mono">${escapeHtml(o.rfcRef)}</span>` +
      `</div>` +
      `<p class="verdict-summary">${escapeHtml(o.summary)}</p>`;

    if (isBreach && o.vulnerableControl) {
      html += `<div class="verdict-actions"><button id="btn-enable-defense" type="button" class="btn btn-primary">Enable Defense &amp; Replay</button></div>`;
    }

    if (state.lastBreachDiff && !isBreach) {
      const d = state.lastBreachDiff;
      html +=
        `<div class="diff-box">` +
        `  <div class="audit-head">` +
        `    <strong>Defense Diff (Step ${d.pivotStep})</strong>` +
        `    <span class="badge badge-safe mono">${escapeHtml(d.beforeStatus)} → ${escapeHtml(d.afterStatus)}</span>` +
        `  </div>` +
        `  <div class="diff-row"><span class="section-sub">Control</span><span class="mono">${escapeHtml(d.controlLabel)}: ${escapeHtml(String(d.beforeValue))} → ${escapeHtml(String(d.afterValue))}</span></div>` +
        `  <div class="diff-row"><span class="section-sub">Before</span><span class="mono audit-danger">${escapeHtml(d.beforeSummary)}</span></div>` +
        `  <div class="diff-row"><span class="section-sub">After</span><span class="mono">${escapeHtml(d.afterSummary)}</span></div>` +
        `</div>`;
    }

    if (s.scenario) {
      html +=
        `<details class="why-details">` +
        `  <summary>Why this matters (${escapeHtml(s.scenario.rfc)})</summary>` +
        `  <p>${escapeHtml(s.scenario.whyMatters)}</p>` +
        `</details>`;
    }

    card.innerHTML = html;

    const fixBtn = $("btn-enable-defense");
    if (fixBtn) {
      fixBtn.addEventListener("click", async () => {
        const ctrl = P.CONTROLS.find((c) => c.key === o.vulnerableControl);
        if (!ctrl) return;
        const prevSession = state.flowSession;
        state.policy[ctrl.key] = ctrl.hardenedValue;
        onPolicyChanged();
        await launchScenario(s.scenarioId, true, false);
        state.lastBreachDiff = P.diffSessions(prevSession, state.flowSession, ctrl.key);
        renderVerdict();
      });
    }
  }

  function renderSwimlane() {
    const svg = $("swimlane-svg");
    const g = $("swimlane-arrows");
    g.innerHTML = "";
    const rogueBadge = $("rogue-idp-badge");
    const exchanges = state.flowSession ? state.flowSession.exchanges : [];
    const prevCount = state.lastRenderedExchangeCount || 0;
    const animateNew = !prefersReducedMotion();
    const showRogue = state.activeScenarioId === "idp_mixup" ||
      exchanges.some((e) => e.actorFrom === "ROGUE_IDP" || e.actorTo === "ROGUE_IDP");
    rogueBadge.hidden = !showRogue;

    const height = Math.max(270, 96 + exchanges.length * 44);
    svg.setAttribute("viewBox", `0 0 760 ${height}`);
    svg.querySelectorAll(".actor-lifeline").forEach((line) => line.setAttribute("y2", String(height - 12)));
    if (showRogue) {
      const rogueRect = rogueBadge.querySelector("rect");
      const rogueText = rogueBadge.querySelector("text");
      rogueRect.setAttribute("y", String(height - 38));
      rogueText.setAttribute("y", String(height - 23));
    }

    exchanges.forEach((ex, idx) => {
      const y = 78 + idx * 44;
      const x1 = ACTOR_X[ex.actorFrom] || 95;
      const x2 = ACTOR_X[ex.actorTo] || 475;
      const kind = VALID_KINDS.has(ex.kind) ? ex.kind : "legit";
      const cls = `flow-line flow-${kind}`;
      const marker = `url(#arrow-${kind})`;
      const targetGroup = (animateNew && idx >= prevCount)
        ? (() => {
            const entryG = document.createElementNS("http://www.w3.org/2000/svg", "g");
            entryG.setAttribute("class", "flow-entry");
            entryG.style.setProperty("--flow-dir", x2 >= x1 ? "-10px" : "10px");
            g.appendChild(entryG);
            return entryG;
          })()
        : g;

      if (x1 === x2) {
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("d", `M ${x1} ${y - 8} C ${x1 + 52} ${y - 8}, ${x1 + 52} ${y + 14}, ${x1 + 4} ${y + 14}`);
        path.setAttribute("class", cls);
        path.setAttribute("marker-end", marker);
        targetGroup.appendChild(path);
      } else {
        const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
        line.setAttribute("x1", String(x1));
        line.setAttribute("y1", String(y));
        line.setAttribute("x2", String(x2));
        line.setAttribute("y2", String(y));
        line.setAttribute("class", cls);
        line.setAttribute("marker-end", marker);
        targetGroup.appendChild(line);
      }

      const shortPath = (ex.request.url || "").replace(/^https?:\/\/[^/]+/, "");
      const labelText = `${ex.step}. ${ex.request.method} ${shortPath.slice(0, 22)} -> ${ex.response.status}`;
      const pillW = Math.min(300, Math.max(156, Math.ceil(labelText.length * 6.8 + 16)));
      const rawCenter = x1 === x2 ? x1 + 60 : (x1 + x2) / 2;
      const labelX = Math.max(pillW / 2 + 8, Math.min(752 - pillW / 2, rawCenter));

      const pill = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      pill.setAttribute("x", String(labelX - pillW / 2));
      pill.setAttribute("y", String(y - 19));
      pill.setAttribute("width", String(pillW));
      pill.setAttribute("height", "16");
      pill.setAttribute("rx", "2");
      pill.setAttribute("class", "step-badge-bg");
      targetGroup.appendChild(pill);

      const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
      text.setAttribute("x", String(labelX));
      text.setAttribute("y", String(y - 7));
      text.setAttribute("text-anchor", "middle");
      text.setAttribute("class", "flow-step-text");
      text.textContent = labelText;
      targetGroup.appendChild(text);
    });
    state.lastRenderedExchangeCount = exchanges.length;
  }

  function renderPkceVisualizer() {
    const box = $("pkce-visualizer");
    const pkce = state.flowSession && state.flowSession.pkce;
    if (!pkce) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.innerHTML =
      `<div class="jwt-box-head"><span class="field-label">PKCE Pipeline (${escapeHtml(pkce.method)})</span></div>` +
      `<div class="pkce-row"><span class="section-sub">code_verifier</span><span class="mono">${escapeHtml(pkce.codeVerifier)}</span></div>` +
      `<div class="pkce-row"><span class="section-sub">code_challenge</span><span class="mono">${escapeHtml(pkce.codeChallenge)}</span></div>`;
  }

  function renderWireLog() {
    const list = $("wire-log-list");
    const exchanges = state.flowSession ? state.flowSession.exchanges : [];
    $("wire-count").textContent = `${exchanges.length} exchange${exchanges.length === 1 ? "" : "s"}`;

    if (!exchanges.length) {
      list.innerHTML = `<div class="empty-trace">No packets recorded yet. Select a scenario or press Step Forward.</div>`;
      return;
    }

    list.innerHTML = "";
    for (const ex of exchanges) {
      const card = document.createElement("div");
      card.className = "wire-card";

      const statusCls = ex.response.status >= 400
        ? "badge-danger"
        : ex.interceptedByAttacker
          ? "badge-warn"
          : "badge-safe";

      const head = document.createElement("div");
      head.className = "wire-head";

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "wire-toggle";
      toggleBtn.setAttribute("aria-expanded", "false");
      toggleBtn.innerHTML =
        `<span class="badge badge-neutral mono">STEP ${escapeHtml(ex.step)}</span>` +
        `<span class="badge ${statusCls} mono">${escapeHtml(ex.response.status)}</span>` +
        `<span class="mono">${escapeHtml(ex.request.method)} ${escapeHtml(ex.request.url)}</span>` +
        `<span class="section-sub">${escapeHtml(ex.actorFrom)} → ${escapeHtml(ex.actorTo)}</span>`;

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-xs";
      copyBtn.textContent = "Copy Raw";
      copyBtn.addEventListener("click", () => copyText(JSON.stringify(ex, null, 2), copyBtn));

      const body = document.createElement("div");
      body.className = "wire-body";
      body.hidden = true;
      body.innerHTML =
        `<span class="field-label">Request (${escapeHtml(ex.timestamp)})</span>` +
        `<pre class="mono code-block">${escapeHtml(JSON.stringify(ex.request, null, 2))}</pre>` +
        `<span class="field-label" style="display:block;margin-top:8px;">Response</span>` +
        `<pre class="mono code-block">${escapeHtml(JSON.stringify(ex.response, null, 2))}</pre>`;

      toggleBtn.addEventListener("click", () => {
        const open = body.hidden;
        body.hidden = !open;
        toggleBtn.setAttribute("aria-expanded", String(open));
      });

      head.appendChild(toggleBtn);
      head.appendChild(copyBtn);
      card.appendChild(head);
      card.appendChild(body);
      list.appendChild(card);
    }
  }

  function renderFlowControls() {
    const s = state.flowSession;
    const step = s ? s.step : 0;
    const done = s ? s.done : false;
    $("btn-step-forward").textContent = done ? "Flow Complete" : `Step Forward (${step}/4)`;
    $("btn-step-forward").disabled = !state.keys || done;
    $("step-indicator").textContent = `Step ${step} / 4`;
  }

  function renderFlowAll() {
    renderFlowControls();
    renderVerdict();
    renderSwimlane();
    renderPkceVisualizer();
    renderWireLog();
  }

  function stopAutoRun() {
    state.autoRunActive = false;
    if (state.autoRunTimer) {
      clearTimeout(state.autoRunTimer);
      state.autoRunTimer = null;
    }
    $("btn-auto-run").textContent = "Auto-Run";
  }

  async function launchScenario(scenarioId, autoRun, clearDiff = true) {
    if (!state.keys) return;
    stopAutoRun();
    if (clearDiff) state.lastBreachDiff = null;
    state.activeScenarioId = scenarioId;
    state.lastRenderedExchangeCount = 0;
    state.flowSession = P.createFlowSession(scenarioId, state.policy, state.keys);
    syncScenarios();
    renderFlowAll();
    if (autoRun) {
      await P.runAllSteps(state.flowSession);
      if (state.flowSession.activeJwt) {
        setActiveJwt(state.flowSession.activeJwt);
      }
      renderFlowAll();
    }
  }

  async function stepForwardOnce() {
    if (!state.keys) return;
    if (!state.flowSession) {
      state.flowSession = P.createFlowSession(state.activeScenarioId, state.policy, state.keys);
    }
    await P.advanceStep(state.flowSession);
    if (state.flowSession && state.flowSession.activeJwt) {
      setActiveJwt(state.flowSession.activeJwt);
    }
    renderFlowAll();
  }

  function onPolicyChanged() {
    renderCompliance();
    syncDefenses();
    syncScenarios();
    scheduleJwtVerify();
  }

  // --- JWT Workbench (Focus-Aware Bidirectional Sync + Race-Safe Verify) ---

  function renderSegmentedJwtPreview(token) {
    const preview = $("jwt-segmented-preview");
    const raw = (token || "").trim();
    $("jwt-byte-len").textContent = `${textEncoder.encode(raw).length} B`;
    if (!raw) {
      preview.textContent = "No token loaded.";
      return;
    }
    const parts = raw.split(".");
    if (parts.length === 3) {
      preview.innerHTML =
        `<span class="seg-header">${escapeHtml(parts[0])}</span>` +
        `<span class="seg-dot">.</span>` +
        `<span class="seg-payload">${escapeHtml(parts[1])}</span>` +
        `<span class="seg-dot">.</span>` +
        `<span class="seg-signature">${escapeHtml(parts[2] || "(empty)")}</span>`;
    } else {
      preview.textContent = raw;
    }
  }

  function setSigningButtonsDisabled(disabled) {
    const off = !state.keys || disabled;
    $("btn-sign-rs256").disabled = off;
    $("btn-strip-none").disabled = off;
    $("btn-sign-hs256").disabled = off;
  }

  function renderJwtAudit() {
    const box = $("jwt-audit-box");
    const raw = (state.activeJwt || "").trim();
    if (!raw) {
      box.hidden = true;
      return;
    }
    const res = C.auditExternalJwt(raw, { localIssuer: P.ORIGINS.AUTH_SERVER });
    box.hidden = false;
    const count = res.findings.length;
    const hasDanger = res.findings.some((f) => f.severity === "danger");
    const badgeCls = count === 0 ? "badge-safe" : hasDanger ? "badge-danger" : "badge-warn";
    const summaryText = count === 0 ? "Audit: Clean" : `Audit: ${count} issue${count === 1 ? "" : "s"}`;

    let html =
      `<div class="audit-head">` +
      `  <span class="badge ${badgeCls}">${summaryText}</span>` +
      (res.isExternal ? `<span class="badge badge-warn">External / Unrecognized Issuer</span>` : `<span class="badge badge-neutral">Local AS Issuer</span>`) +
      `</div>`;

    if (count > 0) {
      html += `<ul class="audit-list">` +
        res.findings.map((f) => `<li class="${f.severity === "danger" ? "audit-danger" : "audit-warn"}"><span class="mono">${escapeHtml(f.code)}:</span> ${escapeHtml(f.message)}</li>`).join("") +
        `</ul>`;
    }
    box.innerHTML = html;
  }

  function setActiveJwt(token) {
    state.activeJwt = token || "";
    const rawEl = $("jwt-raw-input");
    const headEl = $("jwt-header-input");
    const payEl = $("jwt-payload-input");

    if (document.activeElement !== rawEl) {
      rawEl.value = state.activeJwt;
    }
    renderSegmentedJwtPreview(state.activeJwt);

    const parsed = C.parseJwt(state.activeJwt);
    if (parsed.ok) {
      state.lastPayloadObj = parsed.payload;
      if (document.activeElement !== headEl) {
        headEl.value = JSON.stringify(parsed.header, null, 2);
      }
      if (document.activeElement !== payEl) {
        payEl.value = JSON.stringify(parsed.payload, null, 2);
      }
      $("jwt-header-error").hidden = true;
      $("jwt-payload-error").hidden = true;
      setSigningButtonsDisabled(false);
    } else {
      state.lastPayloadObj = null;
      setSigningButtonsDisabled(true);
      if (state.activeJwt.trim()) {
        $("jwt-header-error").textContent = `Raw JWT invalid (${parsed.reason}) — fix token before signing.`;
        $("jwt-header-error").hidden = false;
      } else {
        $("jwt-header-error").hidden = true;
      }
    }
    updateTtlBadge();
    renderJwtAudit();
    scheduleJwtVerify();
  }

  function readJsonEditors() {
    let header = null;
    let payload = null;
    let ok = true;

    try {
      header = JSON.parse($("jwt-header-input").value);
      if (!header || typeof header !== "object" || Array.isArray(header)) throw new Error("Must be JSON object");
      $("jwt-header-error").hidden = true;
    } catch (err) {
      ok = false;
      $("jwt-header-error").textContent = "Header JSON error: " + err.message;
      $("jwt-header-error").hidden = false;
    }

    try {
      payload = JSON.parse($("jwt-payload-input").value);
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error("Must be JSON object");
      $("jwt-payload-error").hidden = true;
    } catch (err) {
      ok = false;
      $("jwt-payload-error").textContent = "Payload JSON error: " + err.message;
      $("jwt-payload-error").hidden = false;
    }

    setSigningButtonsDisabled(!ok);
    return ok ? { header, payload } : null;
  }

  function syncFromJsonEditors() {
    const parsed = readJsonEditors();
    if (!parsed) return;
    state.lastPayloadObj = parsed.payload;
    const existingSig = (state.activeJwt.split(".")[2]) || "";
    const rebuilt = C.jsonToB64Url(parsed.header) + "." + C.jsonToB64Url(parsed.payload) + "." + existingSig;
    state.activeJwt = rebuilt;
    if (document.activeElement !== $("jwt-raw-input")) {
      $("jwt-raw-input").value = rebuilt;
    }
    renderSegmentedJwtPreview(rebuilt);
    updateTtlBadge();
    renderJwtAudit();
    scheduleJwtVerify();
  }

  function updateTtlBadge() {
    const badge = $("jwt-ttl-badge");
    const p = state.lastPayloadObj;
    if (!p || typeof p.exp !== "number") {
      badge.className = "status-pill status-neutral mono";
      badge.textContent = "TTL --:--";
      return;
    }
    const rem = p.exp - Math.floor(Date.now() / 1000);
    if (rem <= 0) {
      badge.className = state.ignoreExpOnReplay ? "status-pill status-warn mono" : "status-pill status-danger mono";
      badge.textContent = state.ignoreExpOnReplay ? "EXPIRED (IGNORED)" : `EXPIRED (${Math.abs(rem)}s ago)`;
    } else {
      const m = String(Math.floor(rem / 60)).padStart(2, "0");
      const s = String(rem % 60).padStart(2, "0");
      badge.className = "status-pill status-safe mono";
      badge.textContent = `EXPIRES ${m}:${s}`;
    }
  }

  function scheduleJwtVerify() {
    if (state.verifyTimer) clearTimeout(state.verifyTimer);
    state.verifyTimer = setTimeout(runJwtVerifyNow, 60);
  }

  async function runJwtVerifyNow() {
    const badge = $("jwt-sig-badge");
    if (!state.keys || !state.activeJwt.trim()) {
      badge.className = "status-pill status-neutral";
      badge.textContent = "NO TOKEN";
      return;
    }
    const seq = ++state.verifySeq;
    const res = await C.verifyJwt(state.activeJwt, {
      asKey: state.keys.asKey,
      jwtVerifyMode: state.policy.jwtVerifyMode,
      expectedIss: P.ORIGINS.AUTH_SERVER,
      expectedAud: P.AUDIENCE,
      ignoreExp: state.ignoreExpOnReplay
    });
    if (seq !== state.verifySeq) return; // Discard stale async verification result.

    if (res.sigStatus === "VALID") {
      badge.className = "status-pill status-safe";
      badge.textContent = `✓ SIGNATURE VALID (${res.alg} · ${res.kid || "pem"})`;
    } else if (res.sigStatus === "UNSIGNED_ACCEPTED") {
      badge.className = "status-pill status-warn";
      badge.textContent = "▲ UNSIGNED ACCEPTED (alg:none)";
    } else {
      badge.className = "status-pill status-danger";
      badge.textContent = `✕ ${res.sigStatus}: ${res.sigReason}`;
    }
  }

  // --- Drawer, Walkthrough & Import Validation ---

  function openJwksDrawer() {
    clearTimeout(state.drawerCloseTimer);
    state.lastOpenerEl = document.activeElement;
    const drawer = $("jwks-drawer");
    drawer.hidden = false;
    void drawer.offsetWidth;
    drawer.setAttribute("data-open", "true");
    $("btn-jwks-drawer").setAttribute("aria-expanded", "true");
    $("jwks-close").focus();
  }

  function closeJwksDrawer() {
    const drawer = $("jwks-drawer");
    if (drawer.hidden) return;
    clearTimeout(state.drawerCloseTimer);
    drawer.setAttribute("data-open", "false");
    $("btn-jwks-drawer").setAttribute("aria-expanded", "false");
    if (state.lastOpenerEl && typeof state.lastOpenerEl.focus === "function") {
      state.lastOpenerEl.focus();
    }
    if (prefersReducedMotion()) {
      drawer.hidden = true;
    } else {
      state.drawerCloseTimer = setTimeout(() => {
        if (drawer.getAttribute("data-open") !== "true") {
          drawer.hidden = true;
        }
      }, 250);
    }
  }

  function clearWalkthroughHighlight() {
    document.querySelectorAll(".walkthrough-highlight").forEach((el) => {
      el.classList.remove("walkthrough-highlight");
    });
  }

  function showWalkthroughStep(index) {
    clearWalkthroughHighlight();
    clearTimeout(state.wtCloseTimer);
    const pop = $("walkthrough-popover");
    if (index < 0 || index >= WALKTHROUGH_STEPS.length) {
      state.wtIndex = -1;
      pop.setAttribute("data-open", "false");
      if (prefersReducedMotion()) {
        pop.hidden = true;
      } else {
        state.wtCloseTimer = setTimeout(() => {
          if (pop.getAttribute("data-open") !== "true") pop.hidden = true;
        }, 210);
      }
      return;
    }
    state.wtIndex = index;
    const step = WALKTHROUGH_STEPS[index];
    $("wt-step-label").textContent = `STEP ${index + 1}/${WALKTHROUGH_STEPS.length}`;
    $("wt-title").textContent = step.title;
    $("wt-body").textContent = step.body;
    $("wt-prev").disabled = index === 0;
    $("wt-next").textContent = index === WALKTHROUGH_STEPS.length - 1 ? "Finish" : "Next";
    pop.hidden = false;
    void pop.offsetWidth;
    pop.setAttribute("data-open", "true");

    const target = $(step.targetId);
    if (target) {
      target.classList.add("walkthrough-highlight");
      target.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }

  function sanitizeImportedPolicy(raw) {
    const next = { ...P.HARDENED_POLICY };
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return next;
    if (VALID_PKCE.has(raw.pkceMode)) next.pkceMode = raw.pkceMode;
    if (VALID_JWT_MODES.has(raw.jwtVerifyMode)) next.jwtVerifyMode = raw.jwtVerifyMode;
    for (const k of [
      "allowImplicitGrant", "strictRedirectUri", "enforceStateCsrf",
      "enforceIssValidation", "requireDpopBinding", "rotateRefreshTokens", "pinJwksUri"
    ]) {
      if (typeof raw[k] === "boolean") next[k] = raw[k];
    }
    return next;
  }

  function sanitizeImportedExchanges(rawList) {
    if (!Array.isArray(rawList)) return [];
    const safe = [];
    for (let i = 0; i < rawList.length; i++) {
      const ex = rawList[i];
      if (!ex || typeof ex !== "object" || !ex.request || typeof ex.request !== "object" || !ex.response || typeof ex.response !== "object") {
        throw new Error(`Invalid exchange object at index ${i}.`);
      }
      safe.push({
        id: typeof ex.id === "string" ? ex.id : `imported_${i + 1}`,
        step: typeof ex.step === "number" ? ex.step : i + 1,
        timestamp: typeof ex.timestamp === "string" ? ex.timestamp : "--:--:--.000",
        actorFrom: ACTOR_X[ex.actorFrom] ? ex.actorFrom : "CLIENT_SPA",
        actorTo: ACTOR_X[ex.actorTo] ? ex.actorTo : "AUTH_SERVER",
        interceptedByAttacker: Boolean(ex.interceptedByAttacker),
        kind: VALID_KINDS.has(ex.kind) ? ex.kind : "legit",
        request: {
          ...ex.request,
          method: typeof ex.request.method === "string" ? ex.request.method : "GET",
          url: typeof ex.request.url === "string" ? ex.request.url : "/"
        },
        response: {
          ...ex.response,
          status: typeof ex.response.status === "number" ? ex.response.status : 200
        }
      });
    }
    return safe;
  }

  function disableCryptoControls() {
    for (const id of [
      "btn-rotate-keys", "btn-jwks-drawer", "btn-step-forward", "btn-auto-run",
      "btn-sign-rs256", "btn-strip-none", "btn-sign-hs256", "btn-reissue-token",
      "btn-probe-vault", "btn-run-selftest"
    ]) {
      $(id).disabled = true;
    }
  }

  function scheduleNextAutoStep() {
    if (!state.autoRunActive || !state.flowSession || state.flowSession.done) {
      stopAutoRun();
      return;
    }
    state.autoRunTimer = setTimeout(async () => {
      if (!state.autoRunActive || !state.flowSession) {
        stopAutoRun();
        return;
      }
      await stepForwardOnce();
      if (!state.autoRunActive || !state.flowSession || state.flowSession.done) {
        stopAutoRun();
      } else {
        scheduleNextAutoStep();
      }
    }, 280);
  }

  function bindEvents() {
    $("btn-theme-toggle").addEventListener("click", () => {
      const curr = document.documentElement.getAttribute("data-theme");
      applyTheme(curr === "dark" ? "light" : "dark", true);
    });

    $("btn-rotate-keys").addEventListener("click", async () => {
      if (!state.keys) return;
      state.keyCounter += 1;
      const newKid = `key-2026-${String(state.keyCounter).padStart(2, "0")}`;
      state.keys.asKey = await C.generateAsKeypair(newKid);
      updateKeyHeaderAndDrawer();
      scheduleJwtVerify();
    });

    $("btn-jwks-drawer").addEventListener("click", openJwksDrawer);
    $("jwks-close").addEventListener("click", closeJwksDrawer);
    $("btn-copy-jwks").addEventListener("click", () => copyText($("jwks-json-view").textContent, $("btn-copy-jwks")));
    $("btn-copy-pem").addEventListener("click", () => copyText($("pem-text-view").textContent, $("btn-copy-pem")));

    $("btn-preset-hardened").addEventListener("click", () => {
      state.policy = { ...P.HARDENED_POLICY };
      onPolicyChanged();
    });

    $("btn-preset-vulnerable").addEventListener("click", () => {
      state.policy = { ...P.VULNERABLE_POLICY };
      onPolicyChanged();
    });

    $("btn-step-forward").addEventListener("click", stepForwardOnce);

    $("btn-auto-run").addEventListener("click", () => {
      if (!state.keys) return;
      if (state.autoRunActive) {
        stopAutoRun();
        return;
      }
      if (!state.flowSession || state.flowSession.done) {
        state.lastRenderedExchangeCount = 0;
        state.flowSession = P.createFlowSession(state.activeScenarioId, state.policy, state.keys);
        renderFlowAll();
      }
      state.autoRunActive = true;
      $("btn-auto-run").textContent = "Pause";
      scheduleNextAutoStep();
    });

    $("btn-reset-trace").addEventListener("click", () => {
      stopAutoRun();
      state.lastBreachDiff = null;
      state.lastRenderedExchangeCount = 0;
      state.flowSession = null;
      renderFlowAll();
    });

    $("btn-copy-jwt").addEventListener("click", () => copyText(state.activeJwt, $("btn-copy-jwt")));

    $("jwt-raw-input").addEventListener("input", (e) => {
      setActiveJwt(e.target.value);
    });

    $("jwt-header-input").addEventListener("input", syncFromJsonEditors);
    $("jwt-payload-input").addEventListener("input", syncFromJsonEditors);

    $("chk-ignore-exp").addEventListener("change", (e) => {
      state.ignoreExpOnReplay = e.target.checked;
      updateTtlBadge();
      scheduleJwtVerify();
    });

    $("btn-sign-rs256").addEventListener("click", async () => {
      const parsed = readJsonEditors();
      if (!parsed || !state.keys) return;
      setActiveJwt(await C.signJwtRs256(parsed.header, parsed.payload, state.keys.asKey));
    });

    $("btn-strip-none").addEventListener("click", () => {
      const parsed = readJsonEditors();
      if (!parsed) return;
      setActiveJwt(C.createUnsignedJwt(parsed.header, parsed.payload));
    });

    $("btn-sign-hs256").addEventListener("click", async () => {
      const parsed = readJsonEditors();
      if (!parsed || !state.keys) return;
      setActiveJwt(await C.signJwtHs256(parsed.header, parsed.payload, state.keys.asKey.publicKeyPem));
    });

    $("btn-reissue-token").addEventListener("click", async () => {
      if (!state.keys) return;
      const curr = state.lastPayloadObj || {};
      const fresh = await P.issueAccessToken(state.keys, {
        sub: curr.sub || "user_42",
        scope: curr.scope || "profile:read vault:read",
        dpopJkt: state.policy.requireDpopBinding ? state.keys.clientDpop.jkt : null
      });
      setActiveJwt(fresh);
    });

    $("btn-probe-vault").addEventListener("click", async () => {
      if (!state.keys) return;
      const asAttacker = $("chk-attacker-dpop").checked;
      const res = await P.probeVault(state.activeJwt, state.policy, state.keys, {
        asAttacker,
        ignoreExp: state.ignoreExpOnReplay
      });
      $("vault-probe-output").textContent = JSON.stringify(
        { httpStatus: `${res.status} ${res.statusText}`, body: res.body },
        null,
        2
      );
    });

    $("btn-copy-link").addEventListener("click", () => {
      const encoded = C.jsonToB64Url({ policy: state.policy, scenarioId: state.activeScenarioId });
      const base = root.location.href.split("#")[0];
      const fullUrl = `${base}#config=${encoded}`;
      try {
        root.history.replaceState(null, "", `#config=${encoded}`);
      } catch (_) {
        try { root.location.hash = `config=${encoded}`; } catch (_) {}
      }
      copyText(fullUrl, $("btn-copy-link"));
    });

    $("btn-export-json").addEventListener("click", () => {
      const payload = {
        schemaVersion: "1.1",
        exportedAt: new Date().toISOString(),
        policy: state.policy,
        activeScenarioId: state.activeScenarioId,
        currentStep: state.flowSession ? state.flowSession.step : 0,
        outcome: state.flowSession ? state.flowSession.outcome : null,
        ignoreExpOnReplay: state.ignoreExpOnReplay,
        exchanges: state.flowSession ? state.flowSession.exchanges : [],
        activeJwt: state.activeJwt
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `token-lab-trace-${Date.now()}.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });

    $("btn-import-json").addEventListener("click", () => $("file-import-json").click());
    $("file-import-json").addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        try {
          stopAutoRun();
          const data = JSON.parse(String(reader.result));
          if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("Root JSON value must be an object.");
          }
          state.policy = sanitizeImportedPolicy(data.policy);
          const scenario = P.SCENARIOS.find((s) => s.id === data.activeScenarioId) || null;
          state.activeScenarioId = scenario ? scenario.id : null;
          state.ignoreExpOnReplay = Boolean(data.ignoreExpOnReplay);
          $("chk-ignore-exp").checked = state.ignoreExpOnReplay;

          const exchanges = sanitizeImportedExchanges(data.exchanges);
          const importedOutcome = data.outcome && typeof data.outcome === "object"
            ? {
                status: ["BREACHED", "BLOCKED", "AUTHORIZED"].includes(data.outcome.status) ? data.outcome.status : "BLOCKED",
                httpStatus: data.outcome.httpStatus || 200,
                actor: String(data.outcome.actor || "IMPORTED_TRACE"),
                summary: String(data.outcome.summary || "Imported snapshot."),
                vulnerableControl: data.outcome.vulnerableControl || null,
                rfcRef: String(data.outcome.rfcRef || "Imported"),
                data: data.outcome.data || null
              }
            : {
                status: "BLOCKED",
                httpStatus: 200,
                actor: "IMPORTED_TRACE",
                summary: "Imported read-only partial trace snapshot. Click Reset Trace or a scenario to run live.",
                vulnerableControl: null,
                rfcRef: "Imported",
                data: null
              };

          state.lastRenderedExchangeCount = 0;
          // Imported traces are read-only snapshots (`done: true`) so stepping cannot crash on missing live closures.
          state.flowSession = {
            scenarioId: state.activeScenarioId || "imported",
            scenario,
            policy: { ...state.policy },
            keys: state.keys,
            step: typeof data.currentStep === "number" ? data.currentStep : exchanges.length,
            done: true,
            exchanges,
            outcome: importedOutcome,
            pkce: null
          };
          onPolicyChanged();
          renderFlowAll();
          if (typeof data.activeJwt === "string") setActiveJwt(data.activeJwt);
        } catch (err) {
          $("vault-probe-output").textContent = "Import JSON error: " + err.message;
        }
        e.target.value = "";
      };
      reader.readAsText(file);
    });

    $("btn-run-selftest").addEventListener("click", async () => {
      if (!state.keys) return;
      $("selftest-summary").textContent = "Running self-check matrix…";
      const report = await TL.runSelfTest(state.keys);
      $("selftest-summary").textContent = `${report.passed}/${report.total} PASSED`;
      const drawer = $("selftest-drawer");
      drawer.hidden = false;
      drawer.innerHTML =
        `<div class="jwt-box-head">` +
        `  <strong>Self-Check Report (${report.passed}/${report.total} passed)</strong>` +
        `  <button id="btn-close-selftest" type="button" class="btn btn-xs">Hide</button>` +
        `</div>` +
        `<div class="selftest-grid">` +
        report.results
          .map(
            (r) =>
              `<div class="selftest-item"><span>${escapeHtml(r.name)}</span>` +
              `<span class="badge ${r.pass ? "badge-safe" : "badge-danger"}">${r.pass ? "PASS" : "FAIL"}</span></div>`
          )
          .join("") +
        `</div>`;
      $("btn-close-selftest").addEventListener("click", () => {
        drawer.hidden = true;
      });
    });

    $("btn-guide").addEventListener("click", () => showWalkthroughStep(0));
    $("wt-skip").addEventListener("click", () => showWalkthroughStep(-1));
    $("wt-prev").addEventListener("click", () => showWalkthroughStep(state.wtIndex - 1));
    $("wt-next").addEventListener("click", () => {
      if (state.wtIndex >= WALKTHROUGH_STEPS.length - 1) {
        showWalkthroughStep(-1);
      } else {
        showWalkthroughStep(state.wtIndex + 1);
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeJwksDrawer();
        showWalkthroughStep(-1);
        return;
      }
      const drawer = $("jwks-drawer");
      if (e.key === "Tab" && drawer && !drawer.hidden) {
        const focusables = [...drawer.querySelectorAll(
          'button:not([disabled]), [href], input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )].filter((el) => el.offsetParent !== null || el === document.activeElement);
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (!drawer.contains(document.activeElement)) {
          e.preventDefault();
          first.focus();
        } else if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    });
  }

  async function init() {
    applyTheme(safeStorageGet("tokenlab.theme") || "dark");
    buildDefensesOnce();
    buildScenariosOnce();
    bindEvents();

    if (!C.hasSubtle()) {
      $("insecure-context-banner").hidden = false;
      $("keypair-chip").textContent = "Web Crypto Unavailable";
      disableCryptoControls();
      return;
    }

    const [asKey, attackerAsKey, clientDpop, attackerDpop] = await Promise.all([
      C.generateAsKeypair("key-2026-01"),
      C.generateAsKeypair("evil-key-01"),
      C.generateDpopKeypair("client"),
      C.generateDpopKeypair("attacker")
    ]);
    state.keys = { asKey, attackerAsKey, clientDpop, attackerDpop };

    // Restore shareable #config= URL hash if provided.
    let hashScenario = null;
    try {
      const h = root.location.hash || "";
      if (h.startsWith("#config=")) {
        const decoded = C.b64UrlToJson(h.slice("#config=".length));
        if (decoded && typeof decoded === "object") {
          if (decoded.policy) state.policy = sanitizeImportedPolicy(decoded.policy);
          if (decoded.scenarioId && P.SCENARIOS.some((s) => s.id === decoded.scenarioId)) {
            hashScenario = decoded.scenarioId;
          }
        }
      }
    } catch (_) {}

    updateKeyHeaderAndDrawer();
    onPolicyChanged();
    renderFlowAll();

    if (hashScenario) {
      await launchScenario(hashScenario, true);
    } else {
      const starterJwt = await P.issueAccessToken(state.keys, {
        dpopJkt: state.policy.requireDpopBinding ? state.keys.clientDpop.jkt : null
      });
      setActiveJwt(starterJwt);
    }
    setInterval(updateTtlBadge, 1000);
  }

  document.addEventListener("DOMContentLoaded", init);
})(window);
