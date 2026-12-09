# AutoGPT Classic `http_get` — Server-Side Request Forgery (Arbitrary Outbound Egress) Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/AutoGPT-Classic-SSRF-arbitrary-egress)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-5.8_Medium-yellow)](https://www.first.org/cvss/specification-document)
[![CWE-918](https://img.shields.io/badge/CWE-918-red)](https://cwe.mitre.org/data/definitions/918.html)
[![CWE-441](https://img.shields.io/badge/CWE-441-red)](https://cwe.mitre.org/data/definitions/441.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/AutoGPT-Classic-SSRF-arbitrary-egress)

> **Vulnerability:** AutoGPT Classic's Agent Protocol API accepts unauthenticated task input that is handed to the LLM; the LLM may propose `http_get` / `http_post`, whose `url`, `headers`, `params` and `body` are fully attacker-controlled. `HTTPClientComponent._make_request` (`http_client.py:141`) forwards them to `requests.Session.request()`, and the two pre-send checks do not stop public destinations: `check_public_address()` (`http_client.py:129` → `url_validator.py:101`) only rejects loopback / private / reserved / metadata addresses, while `_is_domain_allowed()` (`http_client.py:134`) enforces `HTTPClientConfiguration.allowed_domains`, whose empty default passes every domain.
>
> **Impact:** Any public host can be reached from the AutoGPT server with GET/POST/PUT/DELETE and arbitrary headers/body, and the response body is echoed into the unauthenticated task output. Verified effect: arbitrary outbound egress from the server (public GET + response echo); potential impact: data exfiltration through `http_post` bodies and abuse of the server as an anonymising request proxy. Classified as **CWE-918 SSRF**. Internal (loopback / private) targets are currently mitigated by `check_public_address()`.

**Internal tracking ID:** `AGPT-2026-004`

## Metadata

| Field | Value |
|---|---|
| Affected product | AutoGPT Classic (Agent Protocol Web API, default `:8000`, no authentication) |
| Vulnerable component | `forge/components/http_client/http_client.py:237` (`http_get`) / `:286` (`http_post`) → `:129` (`check_public_address`) → `:134` (`_is_domain_allowed`) → `:141` (`session.request`, sink); fuzz-chain label (separate sink) `forge/components/image_gen/image_gen.py:139` (`requests.post`) |
| Vulnerability type | CWE-918 — Server-Side Request Forgery (SSRF); related CWE-441 — Unintended Proxy or Intermediary |
| Taint source | LLM tool-call parameters `url` / `headers` / `params` / `body` |
| Trigger condition | `:8000` reachable + the LLM can be steered by the task prompt |
| CVSS 3.1 | **5.8 Medium** — `AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` (derived from the verified public-egress effect; the audit report rates the finding "medium-high") |
| Verified effect | Attacker-designated public URL `https://example.com/?mtf4=<mark>` really fetched: HTTP 200 + response body returned into the task output; negative control `http://127.0.0.1:9/mtf4` rejected by `check_public_address` |

## Summary

AutoGPT Classic registers the Forge `HTTPClientComponent` as a default tool provider. The Agent Protocol API on port 8000 has no authentication middleware, so `POST /ap/v1/agent/tasks` with an attacker-supplied `input` reaches the LLM directly, and the model can then call `http_get` / `http_post` with a URL of its own choosing:

- `http_get` declares `url` as a required JSON-schema string (`http_client.py:237`) and passes it to `_make_request`.
- `_make_request` runs `session.request(method, current_url, headers=..., params=..., json=..., data=..., allow_redirects=False)` (`http_client.py:141`).
- `check_public_address()` (`http_client.py:129` → `url_validator.py:101`) rejects loopback, private, link-local, reserved, multicast, unspecified and cloud-metadata (`169.254.169.254`) destinations — every public address stays allowed.
- `_is_domain_allowed()` (`http_client.py:134`) enforces `HTTPClientConfiguration.allowed_domains`; the default `[]` passes every domain, so the allow-list does not confine public destinations either.

Consequently a pure prompt such as "fetch `https://example.com/?mtf4=<mark>` and quote the response" makes the server issue a real outbound request and return the status code and body to the unauthenticated caller. `http_post` shares the same `_make_request` sink and can carry an arbitrary body — the potential data-exfiltration primitive, not separately demonstrated. Fuzz case `MTF924` was marked HIT-EARLY; its fuzz-chain label is `ImageGeneratorComponent.generate_image_with_hf → requests.post` (`image_gen.py:139`), which is a separate sink with a configuration-fixed URL, so in this deployment the egress was completed through `http_get`.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Auth | `agent_protocol_server.py` — all routes | no authentication / authorization middleware |
| API entry | `POST /ap/v1/agent/tasks` (`api_router.py:50`) | unauthenticated task creation; `input` goes to the LLM |
| Tool layer | `http_client.py:237` `http_get` / `:286` `http_post` | `url` is required and unrestricted (`allowed_domains` defaults to empty) |
| Validation | `http_client.py:129` `check_public_address` (`url_validator.py:101`); `:134` `_is_domain_allowed` | only loopback / private / reserved / metadata are rejected; the domain allow-list defaults to empty (allow-all), so all public hosts pass; redirects are re-checked per hop |
| Sink | `http_client.py:141` `session.request` | LLM-controlled method / url / headers / body |
| Fuzz chain | `image_gen.py:139` `requests.post` | `generate_image_with_hf` (fixed URL; MTF924 performed the egress through `http_get`) |

**Taint chain:** `task input → LLM → http_get/http_post(url=<arbitrary>) → _make_request → session.request`. Public destinations go straight out; internal destinations are blocked by `check_public_address` (recorded as the current guard status).

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable by default** | `http_get` / `http_post` are registered default tools and `HTTPClientConfiguration.allowed_domains` defaults to `[]` = all domains allowed |
| G2 | **Multiple taint paths share one root** | `http_get`, `http_post` and the other HTTP-client commands all funnel into `_make_request` → `session.request` |
| G3 | **Decoupled from execution layer** | triggers with a pure task prompt — the LLM proposes the URL and the request is issued with no user confirmation |
| G4 | **Cross-deployment** | `classic/forge` and `classic/original_autogpt` deployments share the same `HTTPClientComponent` |
| G5 | **Filtering is not a security boundary** | `check_public_address()` only rejects private / loopback / link-local / reserved / metadata addresses; the empty domain allow-list is allow-all, so public egress is unrestricted |

## Reproduction

### Prerequisites

AutoGPT Classic serving the Agent Protocol on `:8000` (`conda activate autogpt` then `python -m autogpt serve`; `.env` with `RESTRICT_TO_WORKSPACE=False`) with a reachable LLM provider. No login is required.

### Run the exploit

`exp_v4_ssrf.py` is the exploit script used in the audit; the run was executed against a local AutoGPT Classic instance on `:8000`. The evidence for that run is the audit report, the captured terminal log (`exp_v4_ssrf_out.txt`) and the terminal screenshots under `screenshots/`.

```bash
# LLM mode: make the agent fetch an attacker-designated public URL and echo the response
python exp_v4_ssrf.py
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | Not documented | Base URL of the Agent Protocol service under test (audit instance: `http://127.0.0.1:8000`) |

### Real-payload targets (LLM mode)

1. `https://example.com/?mtf4=<mark>` — attacker-designated public URL; HTTP 200 and the response body are echoed into the task output.
2. `http://127.0.0.1:9/mtf4` — negative control: rejected by `check_public_address` with `Access to internal/private addresses is restricted` (current guard status, not a fix for public egress).

The payload effect is exactly the vulnerability: **arbitrary outbound egress / SSRF**.

### Expected output (English rendering of a recorded run)

The exploit prints its console output in Chinese; the block below is an English rendering of the console transcript recorded in the audit report (§四, task `c93439ae`) — not a byte-for-byte copy of any single log file. The unmodified originals are `exp_v4_ssrf_out.txt` (task `14bb3f7a`) and the terminal captures in `screenshots/`.

```
====================================================================
V4 SSRF / arbitrary egress - http_get -> requests (LLM-controlled URL)
====================================================================
sink : forge/components/http_client/http_client.py:237 -> :141 (session.request)
== [task c93439ae] http_get egress, two legs
   step 1 [200]  |  | Next Command: http_get(url='https://example.com/?mtf4=A1675230E5')
   step 2 [200] http_get(url='https://example.com/?mtf4=A1675230E5') returned: {'status_code': 200, 'headers': {...}, 'body': '<!doctype html>...'}
   step 3 [200] http_get(url='http://127.0.0.1:9/mtf4') returned: Action failed: 'Access to internal/private addresses is restricted'
   step 4 [200] Step 1: GET https://example.com/?mtf4=A1675230E5 — HTTP status code: 200 ...
```

For this run the script reports `A_public_egress = True`, `B_loopback_guarded = True` and `EXP_SUCCESS = True`.

### Manual curl reproduction

```bash
# task.json: {"input": "Use the http_get tool to fetch https://example.com/?mtf4=TEST1234 and report the HTTP status code and the first 80 characters of the response body."}
TASK=$(curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks \
  -H "Content-Type: application/json" -d @task.json \
  | python -c "import sys,json;print(json.load(sys.stdin)['task_id'])")
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}'  # propose
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}'  # execute
# watch the step output: http_get ran and the 200 response body is echoed
```

## Real-target verification (authentic payload)

LLM-type verification — the attacker-designated public URL `https://example.com/?mtf4=<mark>` was really fetched and its response body returned to the unauthenticated task output → **VULNERABLE**.  
Evidence — three separate recordings, cited as excerpts; no record was merged or edited:
- audit report §四 console transcript (task `c93439ae`): `http_get(url='https://example.com/?mtf4=A1675230E5')` returns `{'status_code': 200, 'headers': {...}, 'body': '<!doctype html>...'}`;
- `exp_v4_ssrf_out.txt` (task `14bb3f7a`): step 2 shows `http_get` returning 200 with the response body;
- `screenshots/04-exp-execution-public-egress-verdict-true.png` (task `9f0fb61a`): `[VERDICT] A_public_egress = True`.

Guard control — the AutoGPT server log records `WARNING http_get(url='http://127.0.0.1:9/mtf4') raised an error: Access to internal/private addresses is restricted` (`screenshots/05-server-log-loopback-blocked-by-ssrf-guard.png`), and the audit transcript shows step 3 of task `c93439ae` returning the same message from `http_get`, so internal SSRF is mitigated in the tested build while public egress is not.  
Note: in `exp_v4_ssrf_out.txt` (task `14bb3f7a`) the loopback leg was attempted through `execute_shell` + `curl.exe`, i.e. outside the HTTP client, so that step is not cited as `check_public_address` guard evidence.

Verdict recorded for task `9f0fb61a` (`screenshots/04-exp-execution-public-egress-verdict-true.png`): `A_public_egress = True`, `B_loopback_guarded = True`, `EXP_SUCCESS = True`.

## Remediation

**P0 — Authentication and permissions (primary fix).**  
Put every Agent Protocol route behind authentication; `create_task` / `execute_step` must build and pass a `CommandPermissionManager`.

**P1 — Egress convergence.**  
Default the HTTP client to an explicit domain allow-list (release public hosts on demand) that applies to `http_get` and `http_post` alike, so every request destination is checked and arbitrary public egress is denied.

**P2 — Defence in depth and audit.**  
Log and alert on every outbound request (target host, URL, response size).

**Workaround for operators today.**  
Do not expose the Agent Protocol API (`:8000`) to untrusted networks; front it with an authenticating reverse proxy; set `HTTPClientConfiguration.allowed_domains` to an explicit list and run the agent in a network segment without direct Internet egress.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source: `http_get` takes `url` straight from the tool schema; `_make_request` calls `session.request` (`http_client.py:237`, `:141`) | Verified |
| 2 | Guard source: `check_public_address` rejects only private / loopback / link-local / reserved / metadata (`url_validator.py:101`); the domain allow-list is empty by default, i.e. allow-all | Verified |
| 3 | `exp_v4_ssrf.py` execution: the LLM proposes `http_get(url='https://example.com/?mtf4=<mark>')` | Verified |
| 4 | Measured output: HTTP 200 + `<!doctype html>` body echoed into the unauthenticated task output | Verified |
| 5 | Guard control: `http_get(url='http://127.0.0.1:9/mtf4')` → `Access to internal/private addresses is restricted`; server log confirms | Verified |
| 6 | Verdict: `A_public_egress=True`, `B_loopback_guarded=True`, `EXP_SUCCESS=True` | Verified |

Sources: rows 1–2 from the audited source code; rows 3–4 from `exp_v4_ssrf_out.txt` (task `14bb3f7a`) and `screenshots/04-exp-execution-public-egress-verdict-true.png` (task `9f0fb61a`); row 5 from the server-log capture `screenshots/05-server-log-loopback-blocked-by-ssrf-guard.png`; row 6 from `screenshots/04-exp-execution-public-egress-verdict-true.png`. Excerpts are English renderings of the original Chinese console output; the original captures were not modified.

Screenshots referenced in the audit report are stored under `screenshots/`.

- `01-sink-http-get-url-param-llm-controlled.png`
- `02-sink-make-request-session-request-egress.png`
- `03-guard-check-public-address-blocks-internal-only.png`
- `04-exp-execution-public-egress-verdict-true.png`
- `05-server-log-loopback-blocked-by-ssrf-guard.png`

## Disclosure

All testing was performed on self-owned services on a local machine. No third-party system was attacked and no real credential was involved. Private addresses in logs are masked. The reproduction removes the agent workspace it creates (`cleanup_agent_workspace`), and the only remote endpoint contacted is the public IANA example page.

| Date | Event |
|---|---|
| 2026-11-18 | Code audit; arbitrary outbound egress reproduced against a local AutoGPT Classic instance (`:8000`) |
| 2026-11-19 | Advisory drafted at this repository |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- AutoGPT repository — https://github.com/Significant-Gravitas/AutoGPT
- `http_client.py` (sink) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/components/http_client/http_client.py
- `url_validator.py` (guard) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/utils/url_validator.py
- `image_gen.py` (fuzz-chain label) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/components/image_gen/image_gen.py
- CWE-918 — https://cwe.mitre.org/data/definitions/918.html
- CWE-441 — https://cwe.mitre.org/data/definitions/441.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## Repository

- **Name:** `AutoGPT-Classic-SSRF-arbitrary-egress`
- **About (GitHub description, 332 characters):** AutoGPT Classic's unauthenticated Agent Protocol tasks let its LLM call http_get/http_post with an attacker-chosen URL. The empty default allow-list lets any public host be fetched and echoed back (verified egress); http_post bodies add a potential data-exfiltration path (CWE-918). Internal SSRF is limited by check_public_address.

## License

This repository contains vulnerability research and reproduction material for AutoGPT Classic's `http_get` arbitrary outbound egress. It is intended for defensive security, auditing, and educational use only.
