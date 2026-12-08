# Contributing to TOKEN-LAB

## Core Constraints

1. **Zero Runtime Dependencies:** Do not add npm runtime packages, CDNs, or external fonts/scripts.
2. **`file://` Compatibility:** Classic `<script defer>` tags attached to `window.TokenLab` only (never `<script type="module">`).
3. **1:1 Policy & Exploit Parity:** Every security switch in `protocol.js` must map to at least one automated exploit assertion in `TokenLab.runSelfTest()`.

## Verification Checklist Before Opening a PR

1. Syntax check all JS files:
   ```powershell
   node --check crypto.js; node --check protocol.js; node --check app.js
   ```
2. Run the 38-assertion self-test inside `app.html` (`Run Self-Check (10x3 Matrix)`) or Node >= 19.
3. If modifying web files or `desktop/`, rebuild and verify the Windows executable:
   ```powershell
   .\build-exe.ps1
   ```
