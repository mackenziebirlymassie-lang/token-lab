(function (root) {
  "use strict";

  const TL = (root.TokenLab = root.TokenLab || {});
  const reducedMotionQuery = root.matchMedia
    ? root.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };

  function prefersReducedMotion() {
    return Boolean(reducedMotionQuery && reducedMotionQuery.matches);
  }

  function safeGet(key) {
    try {
      return root.localStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }

  function safeSet(key, val) {
    try {
      root.localStorage.setItem(key, val);
    } catch (_) {
      // Ignore restricted file:// storage errors.
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function applyTheme(theme, toggleBtn, suppressTransitions) {
    const t = theme === "light" ? "light" : "dark";
    const docEl = root.document && root.document.documentElement;
    if (!docEl) return t;
    if (suppressTransitions) {
      docEl.setAttribute("data-theme-switching", "true");
    }
    docEl.setAttribute("data-theme", t);
    if (toggleBtn) {
      toggleBtn.textContent = t === "dark" ? "Light Mode" : "Dark Mode";
      toggleBtn.setAttribute("aria-pressed", String(t === "light"));
    }
    safeSet("tokenlab.theme", t);
    if (suppressTransitions && root.document.body) {
      void root.document.body.offsetHeight;
      const raf = root.requestAnimationFrame || ((cb) => setTimeout(cb, 0));
      raf(() => {
        docEl.removeAttribute("data-theme-switching");
      });
    }
    return t;
  }

  TL.UI = {
    prefersReducedMotion,
    safeGet,
    safeSet,
    escapeHtml,
    applyTheme
  };
})(typeof window !== "undefined" ? window : globalThis);
