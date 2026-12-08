# Security Policy

## Scope & Intended Use

TOKEN-LAB is an offline, client-side educational sandbox. All RSA-2048 and ECDSA P-256 keys are generated ephemerally inside your browser session (`window.crypto.subtle`) and never transmitted over any network.

- **Do not paste live production secrets, active user access tokens, or private keys** into the sandbox or export files.
- **External JWT Auditor** inspects token payloads purely locally in-memory without making network calls.

## Reporting a Vulnerability

If you discover a bug in the sandbox's cryptographic checks, HTML escaping, or desktop loopback launcher (`desktop/Program.cs`), please open a GitHub Security Advisory or issue at `https://github.com/mackenziebirlymassie-lang/token-lab` with reproduction steps.
