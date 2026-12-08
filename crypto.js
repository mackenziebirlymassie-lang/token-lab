(function (root) {
  "use strict";

  const TL = (root.TokenLab = root.TokenLab || {});
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  function makeError(code, message, extra) {
    const err = extra && extra.typeError ? new TypeError(message) : new Error(message);
    err.code = code;
    if (extra) {
      for (const k of Object.keys(extra)) {
        if (k !== "typeError") err[k] = extra[k];
      }
    }
    return err;
  }

  /** Return true when `window.crypto.subtle` (or `globalThis.crypto.subtle`) is available. */
  function hasSubtle() {
    return Boolean(root.crypto && root.crypto.subtle);
  }

  function subtle() {
    if (!hasSubtle()) {
      throw makeError(
        "ERR_SUBTLE_UNAVAILABLE",
        "Web Crypto subtle API unavailable in this context. Open via file://, http://localhost, https://, or Node >= 19."
      );
    }
    return root.crypto.subtle;
  }

  function toUint8(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    return textEncoder.encode(String(input));
  }

  function bytesToBase64(bytes) {
    const arr = toUint8(bytes);
    let binary = "";
    const CHUNK = 8192;
    for (let i = 0; i < arr.length; i += CHUNK) {
      binary += String.fromCharCode.apply(null, arr.subarray(i, i + CHUNK));
    }
    return btoa(binary);
  }

  function base64ToBytes(b64) {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  /** Encode bytes as unpadded Base64URL. */
  function bytesToB64Url(bytes) {
    return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  /** Decode Base64URL string into `Uint8Array`; throws `ERR_INVALID_BASE64URL` on bad chars/type. */
  function b64UrlToBytes(b64url) {
    if (typeof b64url !== "string") {
      throw makeError(
        "ERR_INVALID_BASE64URL",
        `Expected Base64URL string (A-Z, a-z, 0-9, -, _), received ${typeof b64url}.`,
        { typeError: true }
      );
    }
    const bad = b64url.match(/[^A-Za-z0-9\-_]/);
    if (bad) {
      throw makeError(
        "ERR_INVALID_BASE64URL",
        `Invalid Base64URL character ${JSON.stringify(bad[0])} at index ${bad.index}; allowed characters are A-Z, a-z, 0-9, -, _.`,
        { invalidChar: bad[0], index: bad.index }
      );
    }
    const pad = (4 - (b64url.length % 4)) % 4;
    const normalized = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
    return base64ToBytes(normalized);
  }

  /** Encode a UTF-8 string (including non-ASCII/emoji) to Base64URL. */
  function utf8ToB64Url(str) {
    return bytesToB64Url(textEncoder.encode(String(str)));
  }

  /** Decode a Base64URL string back to UTF-8 text. */
  function b64UrlToUtf8(b64url) {
    return textDecoder.decode(b64UrlToBytes(b64url));
  }

  /** JSON-serialize and encode as UTF-8 Base64URL. */
  function jsonToB64Url(obj) {
    return utf8ToB64Url(JSON.stringify(obj));
  }

  /** Decode Base64URL UTF-8 JSON into a JS value. */
  function b64UrlToJson(b64url) {
    return JSON.parse(b64UrlToUtf8(b64url));
  }

  /** Generate `byteLen` (default 32) CSPRNG random bytes as Base64URL. */
  function randomB64Url(byteLen = 32) {
    const buf = new Uint8Array(byteLen);
    root.crypto.getRandomValues(buf);
    return bytesToB64Url(buf);
  }

  /** Compute raw SHA-256 `Uint8Array` digest. */
  async function sha256Bytes(input) {
    const digest = await subtle().digest("SHA-256", toUint8(input));
    return new Uint8Array(digest);
  }

  /** Compute unpadded Base64URL SHA-256 digest. */
  async function sha256B64Url(input) {
    return bytesToB64Url(await sha256Bytes(input));
  }

  /** Compute lowercase hex SHA-256 digest. */
  async function sha256Hex(input) {
    const bytes = await sha256Bytes(input);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function formatSpkiPem(spkiBuffer) {
    const b64 = bytesToBase64(new Uint8Array(spkiBuffer));
    const lines = b64.match(/.{1,64}/g) || [];
    return "-----BEGIN PUBLIC KEY-----\n" + lines.join("\n") + "\n-----END PUBLIC KEY-----";
  }

  /** Generate RFC 7636 PKCE pair for `"S256"`, `"plain"`, or `null` when `"DISABLED"`. */
  async function generatePkce(mode = "S256") {
    if (mode === "DISABLED") return null;
    const codeVerifier = randomB64Url(32);
    if (mode === "plain") {
      return { method: "plain", codeVerifier, codeChallenge: codeVerifier };
    }
    const codeChallenge = await sha256B64Url(codeVerifier);
    return { method: "S256", codeVerifier, codeChallenge };
  }

  /** Verify `codeVerifier` against `codeChallenge` under `"S256"` or `"plain"`. */
  async function verifyPkce(codeVerifier, codeChallenge, method) {
    if (typeof codeVerifier !== "string" || typeof codeChallenge !== "string" || !codeVerifier) {
      return false;
    }
    if (method === "plain") return codeVerifier === codeChallenge;
    if (method === "S256") return (await sha256B64Url(codeVerifier)) === codeChallenge;
    return false;
  }

  /** Generate RSA-2048 (`RS256`) Authorization Server keypair, canonical SPKI PEM, and JWKS. */
  async function generateAsKeypair(kid = "key-2026-01") {
    const pair = await subtle().generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256"
      },
      true,
      ["sign", "verify"]
    );
    const spki = await subtle().exportKey("spki", pair.publicKey);
    const rawJwk = await subtle().exportKey("jwk", pair.publicKey);
    const publicKeyPem = formatSpkiPem(spki);
    const publicJwk = {
      kty: rawJwk.kty,
      use: "sig",
      alg: "RS256",
      kid,
      n: rawJwk.n,
      e: rawJwk.e
    };
    const hex = await sha256Hex(spki);
    return {
      kid,
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      publicKeyPem,
      publicJwk,
      jwks: { keys: [publicJwk] },
      fingerprint: "SHA256:" + hex.slice(0, 16).toUpperCase()
    };
  }

  /** Generate ephemeral ECDSA P-256 (`ES256`) DPoP keypair and RFC 7638 `jkt` thumbprint. */
  async function generateDpopKeypair(label = "client") {
    const pair = await subtle().generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const fullJwk = await subtle().exportKey("jwk", pair.publicKey);
    // RFC 7638 canonical lexicographic key order for EC P-256 thumbprint.
    const publicJwk = {
      crv: fullJwk.crv,
      kty: fullJwk.kty,
      x: fullJwk.x,
      y: fullJwk.y
    };
    const jkt = await sha256B64Url(JSON.stringify(publicJwk));
    return { label, privateKey: pair.privateKey, publicKey: pair.publicKey, publicJwk, jkt };
  }

  /**
   * Sign an RFC 9449 DPoP proof (`typ: "dpop+jwt"`, `alg: "ES256"`).
   * @param {object} dpopKey - Keypair from `generateDpopKeypair()`.
   * @param {object} [opts] - `{ htu, htm="GET", ath?, iat?, jti? }`.
   */
  async function createDpopProof(dpopKey, opts = {}) {
    if (!dpopKey || !dpopKey.privateKey || !dpopKey.publicJwk) {
      throw makeError(
        "ERR_INVALID_DPOP_KEY",
        "createDpopProof(dpopKey, opts) requires a valid DPoP keypair from generateDpopKeypair().",
        { typeError: true }
      );
    }
    const { htm = "GET", htu, ath, iat, jti } = opts;
    if (!htu || typeof htu !== "string") {
      throw makeError(
        "ERR_MISSING_HTU",
        `createDpopProof() requires opts.htu (target URL string), received ${JSON.stringify(htu)}.`,
        { typeError: true }
      );
    }
    const header = { typ: "dpop+jwt", alg: "ES256", jwk: dpopKey.publicJwk };
    const payload = {
      jti: jti || randomB64Url(12),
      htm: String(htm).toUpperCase(),
      htu,
      iat: typeof iat === "number" ? iat : Math.floor(Date.now() / 1000)
    };
    if (ath) payload.ath = ath;
    const signingInput = jsonToB64Url(header) + "." + jsonToB64Url(payload);
    const sig = await subtle().sign(
      { name: "ECDSA", hash: "SHA-256" },
      dpopKey.privateKey,
      textEncoder.encode(signingInput)
    );
    return signingInput + "." + bytesToB64Url(sig);
  }

  /**
   * Verify an RFC 9449 DPoP proof JWT; returns `{ ok, code, reason, jkt?, payload? }`.
   * @param {string} proofJwt
   * @param {object} [opts] - `{ htm="GET", htu?, ath?, expectedJkt?, ignoreIat=false, nowSec? }`.
   */
  async function verifyDpopProof(proofJwt, opts = {}) {
    const { htm = "GET", htu, ath, expectedJkt, ignoreIat = false, nowSec } = opts;
    const parsed = parseJwt(proofJwt);
    if (!parsed.ok) return { ok: false, code: "ERR_DPOP_MALFORMED", reason: parsed.reason };
    const { header, payload } = parsed;
    if (header.typ !== "dpop+jwt" || header.alg !== "ES256" || !header.jwk) {
      return { ok: false, code: "ERR_DPOP_HEADER", reason: "DPoP header requires typ=dpop+jwt, alg=ES256, and jwk." };
    }
    const { crv, kty, x, y } = header.jwk;
    if (kty !== "EC" || crv !== "P-256" || !x || !y) {
      return { ok: false, code: "ERR_DPOP_JWK", reason: "Unsupported DPoP JWK (expected EC P-256)." };
    }
    const canonicalJwk = { crv, kty, x, y };
    const jkt = await sha256B64Url(JSON.stringify(canonicalJwk));
    try {
      const key = await subtle().importKey(
        "jwk",
        { ...canonicalJwk, ext: true },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
      const valid = await subtle().verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        b64UrlToBytes(parsed.signature),
        textEncoder.encode(parsed.parts[0] + "." + parsed.parts[1])
      );
      if (!valid) return { ok: false, code: "ERR_DPOP_SIG", jkt, reason: "DPoP proof ES256 signature failed." };
    } catch (err) {
      return { ok: false, code: "ERR_DPOP_SIG", jkt, reason: "DPoP proof verification error: " + err.message };
    }

    if (expectedJkt && jkt !== expectedJkt) {
      return {
        ok: false,
        code: "ERR_DPOP_JKT_MISMATCH",
        jkt,
        reason: `DPoP thumbprint mismatch (proof jkt ${jkt.slice(0, 10)}... != token cnf.jkt ${expectedJkt.slice(0, 10)}...).`
      };
    }
    if (String(payload.htm || "").toUpperCase() !== String(htm).toUpperCase()) {
      return { ok: false, code: "ERR_DPOP_HTM_MISMATCH", jkt, reason: `DPoP htm mismatch (got ${payload.htm}, expected ${htm}).` };
    }
    if (htu && payload.htu !== htu) {
      return { ok: false, code: "ERR_DPOP_HTU_MISMATCH", jkt, reason: `DPoP htu mismatch (got ${payload.htu}, expected ${htu}).` };
    }
    if (ath && payload.ath !== ath) {
      return { ok: false, code: "ERR_DPOP_ATH_MISMATCH", jkt, reason: "DPoP ath (access token hash) mismatch." };
    }
    const now = typeof nowSec === "number" ? nowSec : Math.floor(Date.now() / 1000);
    if (!ignoreIat && (typeof payload.iat !== "number" || Math.abs(now - payload.iat) > 120)) {
      return { ok: false, code: "ERR_DPOP_IAT_WINDOW", jkt, reason: "DPoP iat outside valid +/-120s window." };
    }
    return { ok: true, code: "OK", reason: "Valid DPoP proof.", jkt, payload };
  }

  /** Parse a JWT string into header/payload JSON without verifying signature; returns `{ ok, code, reason, ... }`. */
  function parseJwt(token) {
    if (typeof token !== "string" || !token.trim()) {
      return { ok: false, code: "ERR_JWT_EMPTY", reason: "Empty token." };
    }
    const parts = token.trim().split(".");
    if (parts.length !== 3) {
      return { ok: false, code: "ERR_JWT_SEGMENTS", parts, reason: `Expected 3 dot-separated segments, found ${parts.length}.` };
    }
    try {
      const header = b64UrlToJson(parts[0]);
      const payload = b64UrlToJson(parts[1]);
      if (!header || typeof header !== "object" || Array.isArray(header)) {
        return { ok: false, code: "ERR_JWT_DECODE", parts, reason: "JWT header must be a JSON object." };
      }
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        return { ok: false, code: "ERR_JWT_DECODE", parts, reason: "JWT payload must be a JSON object." };
      }
      return { ok: true, code: "OK", reason: "Parsed JWT.", parts, header, payload, signature: parts[2] };
    } catch (err) {
      return { ok: false, code: "ERR_JWT_DECODE", parts, reason: "JWT decode error: " + err.message };
    }
  }

  /** Sign header + payload with RSA-2048 (`RS256`) using `asKey.privateKey`. */
  async function signJwtRs256(header, payload, asKey) {
    const cleanHeader = { ...header, alg: "RS256", typ: header.typ || "JWT", kid: asKey.kid };
    const signingInput = jsonToB64Url(cleanHeader) + "." + jsonToB64Url(payload);
    const sig = await subtle().sign(
      { name: "RSASSA-PKCS1-v1_5" },
      asKey.privateKey,
      textEncoder.encode(signingInput)
    );
    return signingInput + "." + bytesToB64Url(sig);
  }

  /** Sign header + payload with HMAC-SHA256 (`HS256`) using `secretString`. */
  async function signJwtHs256(header, payload, secretString) {
    const cleanHeader = { ...header, alg: "HS256", typ: header.typ || "JWT" };
    const signingInput = jsonToB64Url(cleanHeader) + "." + jsonToB64Url(payload);
    const hmacKey = await subtle().importKey(
      "raw",
      textEncoder.encode(String(secretString)),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const sig = await subtle().sign("HMAC", hmacKey, textEncoder.encode(signingInput));
    return signingInput + "." + bytesToB64Url(sig);
  }

  /** Build an unsigned `alg: "none"` JWT (`header.payload.`). */
  function createUnsignedJwt(header, payload) {
    const cleanHeader = { ...header, alg: "none", typ: header.typ || "JWT" };
    return jsonToB64Url(cleanHeader) + "." + jsonToB64Url(payload) + ".";
  }

  async function verifyRs256(signingInput, signature, asKey, isHardened) {
    if (!signature) return { ok: false, code: "ERR_MISSING_SIG", status: "INVALID", reason: "Missing RS256 signature segment." };
    if (!asKey) return { ok: false, code: "ERR_MISSING_KEY", status: "INVALID", reason: "AS public key unavailable." };
    try {
      const valid = await subtle().verify(
        { name: "RSASSA-PKCS1-v1_5" },
        asKey.publicKey,
        b64UrlToBytes(signature),
        textEncoder.encode(signingInput)
      );
      if (valid) {
        return { ok: true, code: "OK", status: "VALID", reason: `Verified RS256 signature against ${asKey.kid}.` };
      }
      return {
        ok: false,
        code: "ERR_INVALID_SIG",
        status: "INVALID",
        reason: isHardened
          ? "RS256 cryptographic signature verification failed (token tampered or key rotated)."
          : "RS256 signature mismatch."
      };
    } catch (err) {
      return { ok: false, code: "ERR_INVALID_SIG", status: "INVALID", reason: "RS256 verify error: " + err.message };
    }
  }

  /**
   * Verify JWT signature and claims under `STRICT_RS256` or `VULNERABLE_DYNAMIC_ALG`.
   * Returns `{ ok, parsedOk, code, reason, sigValid, sigStatus, sigReason, claimsValid, expired, secondsRemaining, claimsErrors }`.
   */
  async function verifyJwt(token, opts = {}) {
    const {
      asKey,
      jwtVerifyMode = "STRICT_RS256",
      expectedIss,
      expectedAud,
      ignoreExp = false,
      nowSec
    } = opts;

    const parsed = parseJwt(token);
    if (!parsed.ok) {
      return {
        ok: false,
        parsedOk: false,
        code: "ERR_JWT_PARSE",
        reason: parsed.reason,
        sigValid: false,
        sigStatus: "INVALID",
        sigReason: parsed.reason,
        claimsValid: false,
        expired: false,
        secondsRemaining: null,
        claimsErrors: [parsed.reason]
      };
    }

    const { header, payload, parts, signature } = parsed;
    const alg = String(header.alg || "");
    const signingInput = parts[0] + "." + parts[1];
    let sigValid = false;
    let sigCode = "ERR_INVALID_SIG";
    let sigStatus = "INVALID";
    let sigReason = "";

    if (jwtVerifyMode === "STRICT_RS256") {
      if (alg !== "RS256") {
        sigCode = "ERR_DISALLOWED_ALG";
        sigStatus = "DISALLOWED_ALG";
        sigReason = `Disallowed JWT alg "${alg || "missing"}" under STRICT_RS256 pinning.`;
      } else if (header.kid && asKey && header.kid !== asKey.kid) {
        sigCode = "ERR_KID_MISMATCH";
        sigReason = `Unknown or rotated key ID (token kid="${header.kid}", active="${asKey.kid}").`;
      } else {
        const rs = await verifyRs256(signingInput, signature, asKey, true);
        sigValid = rs.ok;
        sigCode = rs.code;
        sigStatus = rs.status;
        sigReason = rs.reason;
      }
    } else {
      // VULNERABLE_DYNAMIC_ALG: trusts attacker-controlled header.alg.
      if (alg.toLowerCase() === "none") {
        sigValid = true;
        sigCode = "ERR_UNSIGNED_ACCEPTED";
        sigStatus = "UNSIGNED_ACCEPTED";
        sigReason = "Vulnerable verifier accepted unsigned alg=\"none\" token!";
      } else if (alg === "HS256") {
        if (!signature || !asKey) {
          sigCode = "ERR_MISSING_SIG";
          sigReason = "Missing HS256 signature or AS public key PEM.";
        } else {
          try {
            const hmacKey = await subtle().importKey(
              "raw",
              textEncoder.encode(asKey.publicKeyPem),
              { name: "HMAC", hash: "SHA-256" },
              false,
              ["verify"]
            );
            sigValid = await subtle().verify(
              "HMAC",
              hmacKey,
              b64UrlToBytes(signature),
              textEncoder.encode(signingInput)
            );
            sigCode = sigValid ? "OK" : "ERR_INVALID_SIG";
            sigStatus = sigValid ? "VALID" : "INVALID";
            sigReason = sigValid
              ? "Vulnerable RS256-to-HS256 verifier accepted HMAC signed with public PEM!"
              : "HS256 HMAC verification failed against public PEM.";
          } catch (err) {
            sigReason = "HS256 verify error: " + err.message;
          }
        }
      } else if (alg === "RS256") {
        const rs = await verifyRs256(signingInput, signature, asKey, false);
        sigValid = rs.ok;
        sigCode = rs.code;
        sigStatus = rs.status;
        sigReason = rs.reason;
      } else {
        sigCode = "ERR_DISALLOWED_ALG";
        sigStatus = "DISALLOWED_ALG";
        sigReason = `Unsupported JWT alg "${alg}".`;
      }
    }

    const now = typeof nowSec === "number" ? nowSec : Math.floor(Date.now() / 1000);
    const claimsErrors = [];
    let claimsCode = null;
    let expired = false;
    let secondsRemaining = null;
    if (typeof payload.exp === "number") {
      secondsRemaining = payload.exp - now;
      expired = secondsRemaining <= 0;
      if (expired && !ignoreExp) {
        claimsCode = "ERR_TOKEN_EXPIRED";
        claimsErrors.push(`Token expired ${Math.abs(secondsRemaining)}s ago.`);
      }
    }
    if (expectedIss && payload.iss !== expectedIss) {
      claimsCode = claimsCode || "ERR_ISS_MISMATCH";
      claimsErrors.push(`Issuer mismatch (got "${payload.iss}", expected "${expectedIss}").`);
    }
    if (expectedAud && payload.aud !== expectedAud) {
      claimsCode = claimsCode || "ERR_AUD_MISMATCH";
      claimsErrors.push(`Audience mismatch (got "${payload.aud}", expected "${expectedAud}").`);
    }

    const claimsValid = claimsErrors.length === 0;
    const ok = sigValid && claimsValid;
    const code = !sigValid ? sigCode : (!claimsValid ? claimsCode : "OK");
    const reason = !sigValid ? sigReason : (!claimsValid ? claimsErrors[0] : sigReason);

    return {
      ok,
      parsedOk: true,
      code,
      reason,
      header,
      payload,
      alg,
      kid: header.kid || null,
      sigValid,
      sigStatus,
      sigReason,
      claimsValid,
      expired,
      secondsRemaining,
      claimsErrors
    };
  }

  const SENSITIVE_CLAIM_RE = /^(password|secret|ssn|credit_card|card_number|private_key|api_key|pin)$/i;

  /**
   * Inspect any pasted JWT for header/claim misconfigurations without needing a signing key.
   * @param {string} token
   * @param {object} [opts] - `{ localIssuer="https://auth.idp.internal", nowSec? }`.
   */
  function auditExternalJwt(token, opts = {}) {
    const { localIssuer = "https://auth.idp.internal", nowSec } = opts;
    const parsed = parseJwt(token);
    if (!parsed.ok) {
      return {
        ok: false,
        isExternal: false,
        alg: null,
        issuer: null,
        findings: [{ severity: "danger", code: "ERR_JWT_PARSE", message: parsed.reason }]
      };
    }

    const { header, payload } = parsed;
    const alg = typeof header.alg === "string" ? header.alg : "";
    const issuer = typeof payload.iss === "string" ? payload.iss : null;
    const isExternal = !issuer || issuer !== localIssuer;
    const now = typeof nowSec === "number" ? nowSec : Math.floor(Date.now() / 1000);
    const findings = [];

    if (!alg || alg.toLowerCase() === "none") {
      findings.push({ severity: "danger", code: "AUD_ALG_NONE", message: `Unsigned or missing alg header (${alg || "missing"}).` });
    } else if (/^HS(256|384|512)$/i.test(alg)) {
      findings.push({ severity: "warn", code: "AUD_SYMMETRIC_ALG", message: `Symmetric HMAC alg (${alg}); unsafe if secret is shared with public clients.` });
    }

    const injected = ["jku", "x5u", "jwk"].filter((k) => header[k] !== undefined);
    if (injected.length) {
      findings.push({ severity: "danger", code: "AUD_HEADER_KEY_INJECTION", message: `Untrusted key-location header (${injected.join(", ")}) risks key-spoofing.` });
    }

    if (typeof payload.exp !== "number") {
      findings.push({ severity: "danger", code: "AUD_NO_EXP", message: "Missing exp claim (token never expires)." });
    } else {
      if (payload.exp <= now) {
        findings.push({ severity: "warn", code: "AUD_EXPIRED", message: "Token is expired." });
      }
      if (typeof payload.iat === "number" && payload.exp - payload.iat > 3600) {
        findings.push({ severity: "warn", code: "AUD_LONG_TTL", message: `Token lifetime (${Math.round((payload.exp - payload.iat) / 60)}m) exceeds 1 hour.` });
      }
    }

    if (!issuer) findings.push({ severity: "warn", code: "AUD_NO_ISS", message: "Missing iss (issuer) claim." });
    if (!payload.aud) findings.push({ severity: "warn", code: "AUD_NO_AUD", message: "Missing aud (audience) claim." });
    if (!payload.sub) findings.push({ severity: "warn", code: "AUD_NO_SUB", message: "Missing sub (subject) claim." });

    const sensitiveKeys = Object.keys(payload).filter((k) => SENSITIVE_CLAIM_RE.test(k));
    if (sensitiveKeys.length) {
      findings.push({
        severity: "danger",
        code: "AUD_SENSITIVE_CLAIM",
        message: `Sensitive claims (${sensitiveKeys.join(", ")}) in plaintext payload; JWTs are Base64URL-encoded, not encrypted.`
      });
    }

    return { ok: true, isExternal, alg, issuer, findings };
  }

  TL.Crypto = {
    hasSubtle,
    bytesToB64Url,
    b64UrlToBytes,
    utf8ToB64Url,
    b64UrlToUtf8,
    jsonToB64Url,
    b64UrlToJson,
    randomB64Url,
    sha256Bytes,
    sha256B64Url,
    sha256Hex,
    generatePkce,
    verifyPkce,
    generateAsKeypair,
    generateDpopKeypair,
    createDpopProof,
    verifyDpopProof,
    parseJwt,
    signJwtRs256,
    signJwtHs256,
    createUnsignedJwt,
    verifyJwt,
    auditExternalJwt
  };
})(typeof window !== "undefined" ? window : globalThis);
