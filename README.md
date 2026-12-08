# TOKEN-LAB

[![CI](https://github.com/mackenziebirlymassie-lang/token-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/mackenziebirlymassie-lang/token-lab/actions/workflows/ci.yml)

Zero-dependency, browser-native **OAuth 2.0 / 2.1, PKCE, DPoP, and JWT exploit sandbox** powered by real Web Crypto (`window.crypto.subtle` RSA-2048, ECDSA P-256, HMAC-SHA256, SHA-256).

- **Live Site:** [https://token-lab-gamma.vercel.app](https://token-lab-gamma.vercel.app) ([/sandbox](https://token-lab-gamma.vercel.app/sandbox))
- **Offline / Portable:** Open `index.html` or `app.html` directly via `file://` or any static host.
- **Windows Desktop Executable:** Download the standalone 194 KB `TOKEN-LAB.exe` from [GitHub Releases](https://github.com/mackenziebirlymassie-lang/token-lab/releases/latest) or build from source.

## Features

- **Authentic Web Crypto (Zero Mock Hashes):** Live RSA-2048 keypairs (`RS256`) with key rotation (`kid`), canonical SPKI PEM / JWKS (`/.well-known/jwks.json`), ECDSA P-256 (`ES256`) DPoP proofs + RFC 7638 `jkt` thumbprints, and UTF-8-safe Base64URL.
- **10 Interactive Exploit Scenarios & 9 RFC Controls (`1:1` Parity):**
  1. Authorization Code Interception (`RFC 7636` PKCE `S256`)
  2. Legacy Implicit Grant Leak (`OAuth 2.1` `response_type=token`)
  3. Loose `redirect_uri` Exfiltration (`RFC 9700 §2.1` raw exact match)
  4. CSRF Account Binding (`RFC 9700 §2.1` `state`)
  5. JWT `alg: "none"` Stripping (`RFC 8725 §3.1`)
  6. RS256-to-HS256 Key Confusion (`RFC 8725 §3.2`)
  7. IdP Mix-Up (`RFC 9207` `iss` parameter)
  8. Stolen Bearer Replay vs. DPoP (`RFC 9449` `cnf.jkt`)
  9. Refresh Token Replay & Rotation Family Revocation (`RFC 9700 §4.14.2`)
  10. JWT `jku` Header Spoofing (`RFC 8725 §3.10`)
- **Breach-vs-Blocked Diff:** Click **Enable Defense & Replay** on any breach to flip only the vulnerable control and inspect the exact wire pivot step.
- **External JWT Auditor:** Paste any third-party JWT to flag `alg:none`, symmetric `HS*`, `jku`/`x5u`/`jwk` headers, missing `exp`, >1h TTL, missing claims, and plaintext PII keys.
- **Shareable Lab Links & Trace Export:** Copy `#config=` URLs or export/import `.json` session traces.

## Windows `.exe` Download & Build

- **Download:** [`TOKEN-LAB.exe` (v1.2.0, 194 KB)](https://github.com/mackenziebirlymassie-lang/token-lab/releases/latest/download/TOKEN-LAB.exe)
  - SHA-256: `C8968C7A496D0A0108D59652061DD77CB1D3270DB8015710F645CE356EF18B92`
  - Verify in PowerShell: `Get-FileHash TOKEN-LAB.exe -Algorithm SHA256`
- **Build from Source (Windows `.NET Framework 4.x` + Node):**
  ```powershell
  .\build-exe.ps1
  ```

## Deploy to Vercel

Import `mackenziebirlymassie-lang/token-lab` in the Vercel Dashboard with **Framework Preset: `Other`** (configured via [vercel.json](vercel.json) with `/sandbox` -> `/app.html` and security headers).

## Self-Test (38 Assertions)

Run in browser DevTools (`app.html`) or Node >= 19:

```js
const report = await TokenLab.runSelfTest();
console.log(`${report.passed}/${report.total} passed`, report);
```

## Project Layout

```text
├── .github/workflows/
│   └── ci.yml          # Node 24 38-check matrix, CSS check & Windows .exe build CI
├── index.html          # Editorial Security Blueprint landing page & live hero bench
├── landing.css         # Landing page styles (dark + WCAG AA light theme)
├── landing.js          # Hero Web Crypto bench, gliding pills & ledger filters
├── og-image.png        # 1200x630 OpenGraph / Twitter social preview card
├── app.html            # 4-zone interactive security workbench
├── style.css           # Workbench styles (dark + WCAG AA light theme)
├── crypto.js           # Web Crypto engine & External JWT Auditor
├── protocol.js         # Virtual OAuth/RS/AS bus, 10 exploits, 38-check suite
├── ui-shared.js        # Shared storage, HTML escaping & theme helper
├── app.js              # UI controller, SVG swimlane, JWT editor, #config links
├── scripts/
│   └── smoke-browser.mjs # Headless Chrome CSP, UI, contrast & 38-check smoke suite
├── build-exe.ps1       # Compiles dist/TOKEN-LAB.exe via built-in csc.exe
├── desktop/
│   ├── Program.cs      # Embedded loopback HTTP server & app-window launcher
│   └── make-icon.mjs   # Generates 32x32 .ico asset
└── vercel.json         # Static Vercel routes & security headers
```

## License

[MIT](LICENSE)
