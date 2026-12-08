<div align="center">

# Web Security Guard

Header, CSP, SRI, TLS, secret, supply-chain, and WCAG checks on Python 3.8+ stdlib with a local UI on `127.0.0.1:8125`.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.5.0-green?style=flat-square)](package.json)
[![Python](https://img.shields.io/badge/python-%3E%3D3.8-yellow?style=flat-square)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-315-lightgrey?style=flat-square)](tests/)

| Port `8125` | CLI commands `15` | REST routes `14` | MCP tools `12` |

</div>

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/web-security-guard.git
cd web-security-guard
pip install -e .
python3 server.py --port 8125
# open http://127.0.0.1:8125
sec-guard audit https://example.com --json
sec-guard csp --framework nextjs --preset strict --format netlify
```

## How It Fits

```mermaid
flowchart LR
    T[URL / HTML / dir] --> C[cli.py router]
    C --> A[auditor / csp / sri / ssl / isolation / secrets / supply / wcag]
    C --> S[ui_server.py :8125]
    S --> U[public/ workstation]
    S --> R[REST /api/*]
    A --> M[mcp_server.py stdio]
```

## CLI & API

| Area | Command / Route | Source |
| --- | --- | --- |
| Audit URL or file | `sec-guard audit <url\|file> --json` | `src/web_security_guard/cli.py` |
| CI gate | `sec-guard check ./public/index.html --min-score 85` | `src/web_security_guard/cli.py` |
| CSP policy | `sec-guard csp --preset strict --format netlify` | `src/web_security_guard/csp.py` |
| SRI hash / inject | `sec-guard sri ./public/app.js -a sha384` | `src/web_security_guard/sri.py` |
| TLS inspect | `sec-guard ssl example.com --port 443 --json` | `src/web_security_guard/ssl_inspector.py` |
| Isolation | `sec-guard isolation https://example.com --json` | `src/web_security_guard/isolation_guard.py` |
| Secrets scan | `sec-guard secrets ./public --json` | `src/web_security_guard/secret_scanner.py` |
| Supply chain | `sec-guard supply ./public/index.html --json` | `src/web_security_guard/supply_chain_auditor.py` |
| Contrast | `sec-guard contrast "#FFFFFF" "#0F172A" --level AAA` | `src/web_security_guard/wcag.py` |
| Diff / fix / patch | `sec-guard diff a.html b.html` / `sec-guard fix --server-type nginx` | `src/web_security_guard/cli.py` |
| Serve UI | `sec-guard serve --host 127.0.0.1 --port 8125` | `src/web_security_guard/ui_server.py` |
| MCP stdio | `sec-guard mcp` / `sec-guard mcp --config claude` | `src/web_security_guard/mcp_server.py` |
| REST audit | `POST /api/audit` · `POST /api/csp/generate` | `src/web_security_guard/ui_server.py` |
| REST assets | `POST /api/sri/hash` · `POST /api/sri/inject` | `src/web_security_guard/ui_server.py` |
| REST posture | `POST /api/ssl/inspect` · `POST /api/isolation` | `src/web_security_guard/ui_server.py` |
| REST project | `POST /api/secrets` · `POST /api/supply-chain` | `src/web_security_guard/ui_server.py` |
| REST ops | `POST /api/remediate` · `POST /api/diff/compare` · `POST /api/patch/apply` | `src/web_security_guard/ui_server.py` |
| REST misc | `GET /health` · `GET /api/mcp/config` · `POST /api/export-zip` | `server.py` |

`bin/web-security.js` launches the web UI (`web` / `--web`) or Electron desktop (no args); `npm start` runs `python3 -m web_security_guard.cli serve --port 8125`.

## Test

```bash
pytest tests/
PYTHONPATH=src python3 -m web_security_guard.cli --test
```

<details>
<summary>Repository tree</summary>

```text
web-security-guard/
├── server.py                  # loopback entrypoint (127.0.0.1:8125)
├── bin/web-security.js        # node launcher (web / electron)
├── bin/web-security-guard-tui # terminal dashboard launcher
├── public/                    # static browser workstation
├── src/web_security_guard/
│   ├── cli.py / auditor.py / csp.py / sri.py
│   ├── ssl_inspector.py / isolation_guard.py
│   ├── secret_scanner.py / supply_chain_auditor.py
│   ├── remediator.py / diff_analyzer.py / wcag.py
│   └── mcp_server.py / ui_server.py
├── tests/                     # pytest suite (315 tests)
└── electron/main.cjs          # desktop shell (package.json main)
```

</details>

## License

MIT — see [LICENSE](LICENSE). Built by **Neal Frazier Tech ([@1nc0gn30](https://github.com/1nc0gn30)) / NullAI Platform** ([nullai.tech](https://nullai.tech)).
