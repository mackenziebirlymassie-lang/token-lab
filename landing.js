(function (root) {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const reducedMotionQuery = root.matchMedia
    ? root.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };

  function prefersReducedMotion() {
    return Boolean(reducedMotionQuery && reducedMotionQuery.matches);
  }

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

  function syncGlidePill(container, activeBtn) {
    if (!container) return;
    const pill = container.querySelector(".glide-pill");
    if (!pill) return;
    if (!activeBtn || activeBtn.hidden || container.clientWidth === 0 || container.clientHeight === 0) {
      pill.setAttribute("data-visible", "false");
      return;
    }
    const top = Math.max(0, activeBtn.offsetTop);
    const left = Math.max(0, activeBtn.offsetLeft);
    const right = Math.max(0, container.clientWidth - (left + activeBtn.offsetWidth));
    const bottom = Math.max(0, container.clientHeight - (top + activeBtn.offsetHeight));
    pill.style.clipPath = `inset(${top}px ${right}px ${bottom}px ${left}px round 4px)`;
    pill.setAttribute("data-visible", "true");
  }

  function swapVerdictSummary(el, nextText, animate) {
    if (!el) return;
    if (!animate || prefersReducedMotion() || el.textContent === nextText) {
      el.classList.remove("is-exit", "is-enter-start");
      el.textContent = nextText;
      return;
    }
    clearTimeout(el._swapTimer);
    el.classList.remove("is-enter-start");
    el.classList.add("is-exit");
    el._swapTimer = setTimeout(() => {
      el.textContent = nextText;
      el.classList.remove("is-exit");
      el.classList.add("is-enter-start");
      void el.offsetWidth;
      el.classList.remove("is-enter-start");
    }, 140);
  }

  function initThemeToggle() {
    const btn = $("btn-theme-toggle");
    if (!btn) return;
    function apply(theme, suppressTransitions) {
      const t = theme === "light" ? "light" : "dark";
      if (suppressTransitions) {
        document.documentElement.setAttribute("data-theme-switching", "true");
      }
      document.documentElement.setAttribute("data-theme", t);
      btn.textContent = t === "dark" ? "Light Mode" : "Dark Mode";
      btn.setAttribute("aria-pressed", String(t === "light"));
      safeSet("tokenlab.theme", t);
      if (suppressTransitions) {
        void document.body.offsetHeight;
        requestAnimationFrame(() => {
          document.documentElement.removeAttribute("data-theme-switching");
        });
      }
    }
    apply(safeGet("tokenlab.theme") || "dark", false);
    btn.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme");
      apply(current === "dark" ? "light" : "dark", true);
    });
  }

  function initCopyHash() {
    const copyBtn = $("btn-copy-hash");
    const hashEl = $("exe-sha256");
    const iconSwap = $("copy-icon-swap");
    const labelEl = $("copy-hash-label");
    if (!copyBtn || !hashEl) return;

    let timer = null;
    copyBtn.addEventListener("click", () => {
      const hash = hashEl.textContent.trim();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(hash).catch(() => {});
      }
      if (iconSwap) iconSwap.setAttribute("data-state", "copied");
      if (labelEl) labelEl.textContent = "Copied";
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (iconSwap) iconSwap.setAttribute("data-state", "idle");
        if (labelEl) labelEl.textContent = "Copy SHA-256";
      }, 1200);
    });
  }

  function initOffscreenTelemetryObserver() {
    const strip = $("telemetry-strip");
    if (!strip || typeof IntersectionObserver !== "function") return;
    const io = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          strip.setAttribute("data-offscreen", String(!entry.isIntersecting));
        }
      },
      { threshold: 0.01 }
    );
    io.observe(strip);
  }

  function initScrollReveals() {
    const items = Array.from(document.querySelectorAll("[data-reveal-item]"));
    if (!items.length || prefersReducedMotion() || typeof IntersectionObserver !== "function") {
      return;
    }

    const thresholdTop = root.innerHeight * 0.92;
    const pending = [];
    items.forEach((el) => {
      const rect = el.getBoundingClientRect();
      if (rect.top > thresholdTop) {
        el.setAttribute("data-reveal", "pending");
        pending.push(el);
      } else {
        el.setAttribute("data-reveal", "visible");
      }
    });
    if (!pending.length) return;

    const io = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (!entry.isIntersecting) continue;
          entry.target.setAttribute("data-reveal", "visible");
          io.unobserve(entry.target);
        }
      },
      { rootMargin: "0px 0px -10% 0px", threshold: 0.05 }
    );
    pending.forEach((el) => io.observe(el));
  }

  async function initLiveBench() {
    const TL = root.TokenLab;
    const C = TL && TL.Crypto;
    const P = TL && TL.Protocol;
    if (!C || !P) return;

    const keyMetaEl = $("hero-key-meta");
    const keyDotEl = $("hero-key-dot");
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
    if (keyDotEl) {
      keyDotEl.setAttribute("data-ready", "true");
    }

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

    const tabContainer = $("bench-tabs");
    const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
    const defenseBtn = $("btn-defense-toggle");
    const verdictBar = $("bench-verdict");
    const verdictPill = $("verdict-pill");
    const verdictIconSwap = $("verdict-icon-swap");
    const verdictPillText = $("verdict-pill-text");
    const verdictSummary = $("verdict-summary");

    function updateTabSelection(scenarioId) {
      let activeTabBtn = null;
      tabBtns.forEach((btn) => {
        const isCurrent = btn.getAttribute("data-scenario") === scenarioId;
        if (isCurrent) activeTabBtn = btn;
        btn.setAttribute("aria-selected", String(isCurrent));
        btn.setAttribute("tabindex", isCurrent ? "0" : "-1");
      });
      if (!activeTabBtn && tabBtns[0]) {
        tabBtns[0].setAttribute("tabindex", "0");
      }
      syncGlidePill(tabContainer, activeTabBtn);

      document.querySelectorAll(".ledger-row").forEach((row) => {
        row.classList.toggle("is-active", row.getAttribute("data-scenario-id") === scenarioId);
      });
    }

    if (typeof ResizeObserver === "function" && tabContainer) {
      const ro = new ResizeObserver(() => {
        const selected = tabBtns.find((b) => b.getAttribute("aria-selected") === "true") || null;
        syncGlidePill(tabContainer, selected);
      });
      ro.observe(tabContainer);
    }

    async function executeBench(userInitiated) {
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
      const swapState = breached ? "breach" : "block";

      verdictBar.classList.remove("is-shaking", "verdict-breached", "verdict-blocked");
      verdictBar.classList.add(breached ? "verdict-breached" : "verdict-blocked");

      verdictPill.classList.remove("is-confirmed", "status-breached", "status-blocked");
      verdictPill.classList.add(breached ? "status-breached" : "status-blocked");
      verdictPill.setAttribute("data-state", swapState);
      if (verdictIconSwap) verdictIconSwap.setAttribute("data-state", swapState);
      if (verdictPillText) {
        verdictPillText.textContent = `${out.status} · HTTP ${out.httpStatus}`;
      }

      if (userInitiated && !prefersReducedMotion()) {
        clearTimeout(verdictBar._shakeTimer);
        clearTimeout(verdictPill._confirmTimer);
        if (breached) {
          void verdictBar.offsetWidth;
          verdictBar.classList.add("is-shaking");
          verdictBar._shakeTimer = setTimeout(() => verdictBar.classList.remove("is-shaking"), 280);
          verdictBar.addEventListener("animationend", (e) => {
            if (e.animationName === "verdictShake") verdictBar.classList.remove("is-shaking");
          }, { once: true });
        } else {
          void verdictPill.offsetWidth;
          verdictPill.classList.add("is-confirmed");
          verdictPill._confirmTimer = setTimeout(() => verdictPill.classList.remove("is-confirmed"), 320);
          verdictPill.addEventListener("animationend", (e) => {
            if (e.animationName === "verdictConfirm") verdictPill.classList.remove("is-confirmed");
          }, { once: true });
        }
      }

      $("verdict-timing").textContent = `${elapsedMs} ms real Web Crypto`;
      swapVerdictSummary(verdictSummary, out.summary, Boolean(userInitiated));

      const exList = $("bench-exchanges");
      const exchanges = session.exchanges || [];
      $("bench-frame-count").textContent = `${exchanges.length} frames`;
      exList.innerHTML = "";

      const animateFrames = Boolean(userInitiated) && !prefersReducedMotion();

      exchanges.forEach((ex, idx) => {
        const item = document.createElement("div");
        item.className = `exchange-item kind-${ex.kind || "legit"}${animateFrames ? " is-entering" : ""}`;
        if (animateFrames) {
          item.style.animationDelay = `${idx * 35}ms`;
        }
        item.setAttribute("role", "listitem");

        let shortPath = ex.request && ex.request.url ? ex.request.url : "";
        shortPath = shortPath.replace(/^https:\/\/[^/]+/, "") || "/";

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "exchange-trigger";
        btn.setAttribute("aria-expanded", "false");
        btn.innerHTML =
          `<span class="exchange-route">${escapeHtml(formatActor(ex.actorFrom))} → ${escapeHtml(formatActor(ex.actorTo))} · ${escapeHtml(ex.request.method)} ${escapeHtml(shortPath)}</span>` +
          `<span class="exchange-right">` +
          `  <span class="exchange-status">${escapeHtml(String(ex.response.status))} ${escapeHtml(ex.response.statusText || "")}</span>` +
          `  <svg class="exchange-chevron" width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">` +
          `    <path d="M4 6L8 10L12 6" stroke="currentColor" stroke-width="1.6" stroke-linecap="square"></path>` +
          `  </svg>` +
          `</span>`;

        const detailWrap = document.createElement("div");
        detailWrap.className = "exchange-detail-wrap";
        detailWrap.setAttribute("data-open", "false");
        detailWrap.inert = true;

        const detail = document.createElement("div");
        detail.className = "exchange-detail";

        const inner = document.createElement("div");
        inner.className = "exchange-detail-inner mono";

        const respDesc = ex.response && ex.response.body && ex.response.body.error_description;
        const detailLine = respDesc
          ? `Reason: ${respDesc}`
          : `URL: ${ex.request.url}`;
        const jwt = extractJwtFromExchange(ex);
        inner.innerHTML =
          `<p class="exchange-detail-line">${escapeHtml(detailLine)}</p>` +
          (jwt ? renderColoredJwt(jwt, C) : "");

        detail.appendChild(inner);
        detailWrap.appendChild(detail);

        btn.addEventListener("click", () => {
          const isOpen = detailWrap.getAttribute("data-open") === "true";
          exList.querySelectorAll(".exchange-detail-wrap").forEach((w) => {
            w.setAttribute("data-open", "false");
            w.inert = true;
          });
          exList.querySelectorAll(".exchange-trigger").forEach((b) => {
            b.setAttribute("aria-expanded", "false");
          });
          if (!isOpen) {
            detailWrap.setAttribute("data-open", "true");
            detailWrap.inert = false;
            btn.setAttribute("aria-expanded", "true");
          }
        });

        item.appendChild(btn);
        item.appendChild(detailWrap);
        exList.appendChild(item);
      });
    }

    tabBtns.forEach((btn, index) => {
      btn.addEventListener("click", () => {
        benchState.scenarioId = btn.getAttribute("data-scenario");
        benchState.defenseOn = false;
        executeBench(true);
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
      executeBench(true);
    });

    document.querySelectorAll(".js-load-scenario").forEach((btn) => {
      btn.addEventListener("click", () => {
        benchState.scenarioId = btn.getAttribute("data-scenario");
        benchState.defenseOn = false;
        executeBench(true);
        $("hero-bench").scrollIntoView({
          behavior: prefersReducedMotion() ? "auto" : "smooth",
          block: "nearest"
        });
      });
    });

    await executeBench(false);
  }

  function initExploitFilter() {
    const group = $("filter-group");
    const filterBtns = Array.from(document.querySelectorAll(".filter-btn"));
    const rows = Array.from(document.querySelectorAll(".ledger-row"));
    if (!group || !filterBtns.length || !rows.length) return;

    function applyFilter(mode) {
      let activeBtn = null;
      filterBtns.forEach((b) => {
        const matched = b.getAttribute("data-filter") === mode;
        if (matched) activeBtn = b;
        b.setAttribute("aria-checked", String(matched));
      });
      syncGlidePill(group, activeBtn);
      rows.forEach((row) => {
        const groupName = row.getAttribute("data-group");
        row.hidden = mode !== "all" && groupName !== mode;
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

    if (typeof ResizeObserver === "function") {
      const ro = new ResizeObserver(() => {
        const checked = filterBtns.find((b) => b.getAttribute("aria-checked") === "true") || filterBtns[0];
        syncGlidePill(group, checked);
      });
      ro.observe(group);
    }

    applyFilter("all");
  }

  document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    initCopyHash();
    initOffscreenTelemetryObserver();
    initScrollReveals();
    initExploitFilter();
    initLiveBench().catch(() => {});
  });
})(window);
