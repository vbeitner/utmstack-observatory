# UTMStack Observatory — Security Assessment

| | |
|---|---|
| **Product** | UTMStack Observatory |
| **Versions** | Assessed: 1.14.2 (deployed) and 1.15.0 (source). Retested after fixes: **1.16.0**; OBS-08 fixed in **1.19.0**; OBS-04 and OBS-11 closed in **1.21.0**; 1.22.0–1.24.0 reviewed in the addenda |
| **Dates** | 18–19 October 2026; addendum for 1.23.0–1.24.0 on 24 December 2026 |
| **Type** | White-box review: automated scanning, manual source review, and live tests against isolated local instances |
| **Performed by** | AI-assisted assessment (Claude, Anthropic) for the product owner. This is not a third-party penetration test. |
| **Copyright** | © 2026 Victor Beitner. All rights reserved. Confidential. |

---

## 1. Executive summary

UTMStack Observatory is a read-only dashboard that reads a UTMStack SIEM's OpenSearch data and presents it to
operators. The assessment combined six automated scanners with a line-by-line review of the server, front end,
container image and installer, plus targeted live tests.

**No critical or high-severity issue was found.** An unauthenticated attacker cannot read data, change settings or run
code. The core controls are sound. Login checks resist timing attacks and lock out repeated guessing. Every change
request is protected against cross-site forgery. All attacker-influenced text is escaped before display. Database
queries are built safely. Outbound lookups accept only public IP addresses. The container runs unprivileged on a
read-only file system.

The assessment raised **18 findings**: 7 medium, 9 low and 2 informational. In version 1.16.0:

| Status | Count |
|---|---|
| Fixed | 12 |
| Mitigated or partly fixed (the remaining part is an accepted risk) | 5 |
| Open (recommendation, accepted for this release) | 1 |

OBS-08, the one open finding, is fixed in 1.19.0 (dedicated read-only OpenSearch user). In 1.21.0 the map library
was upgraded (OBS-04 fixed) and the login lockout became per user for Tailscale users too, with a server-wide
slow-down against guessing from many addresses (OBS-11 fixed). As of 1.21.0: **15 fixed, 3 partly fixed** (OBS-09,
OBS-15, OBS-16; the remaining parts are accepted risks), **0 open**.

The most significant issues, all now fixed:

- A slow-connection attack could make the dashboard unavailable before login (OBS-02).
- The Content Security Policy allowed inline scripts, which removes the browser's safety net against cross-site
  scripting (OBS-03). The bundled map library also has a known cross-site scripting flaw (OBS-04).
- Anyone signed in could change the password, API keys or support link without re-entering the password, and nothing
  was logged (OBS-05). A password changed in the dashboard could not be revoked by the installer (OBS-06).
- When run without a password, the dashboard could be reached through DNS rebinding (OBS-07).
- New installs used plain HTTP by default, so the password crossed the network unencrypted (OBS-01).

The main residual risks are:

- The dashboard read OpenSearch with UTMStack's administrator account (OBS-08). Fixed in 1.19.0; the installer falls
  back to that account, with a warning, where the security plugin is off or the read-only user cannot be set up.
- Existing installs stay on plain HTTP until they are reinstalled with `--tls`.
- Unfixed Debian base-image CVEs (no fixes available upstream).

| Overall rating | |
|---|---|
| Before fixes | **Moderate**: no direct compromise path, but weak availability and defence in depth |
| After fixes (1.16.0) | **Low** |

## 2. Scope

**In scope**

- `app/server.py`: HTTP server, authentication, API, OpenSearch client
- `app/index.html`, `app/app.js`, `app/layout.js`: single-page user interface
- `app/settings_store.py`, `app/layout_store.py`, `app/reports.py`, `app/geoip.py`, `app/healthcheck.py`, `app/demo.py`
- `Dockerfile`, `install.sh`, `requirements.txt`
- Vendored MapLibre GL JS 4.7.1
- The git history, for leaked secrets

**Out of scope**

- UTMStack itself, OpenSearch, and the host operating system
- Third-party services the dashboard calls (rdap.org, AbuseIPDB, VirusTotal, proxycheck.io, OpenFreeMap)
- Denial-of-service testing against the production host. All load tests used local instances.

**Test environments**

- Local instances in demo mode (synthetic data, Python 3.9 and 3.12).
- A locally built container image.
- Read-only, rate-limited scans (nmap, nikto) of the deployed instance's dashboard port, before any fixes.

## 3. Method and tools

| Tool | Version | Used for |
|---|---|---|
| Trivy | 0.69.3 (vulnerability DB of 13 Oct 2026) | Container image and file system: OS and library vulnerabilities, secrets, Dockerfile misconfiguration |
| Bandit | 1.8.6 | Python security lint |
| Semgrep | 1.136.0 (`p/python`, `p/javascript`, `p/secrets`) | Static analysis |
| pip-audit | 2.9.0 / 2.10.1 | Python dependency vulnerabilities (Python 3.12 resolution, as in the image) |
| nmap, nikto | 7.99, 2.6.0 | Service fingerprint and HTTP header checks (deployed instance, authenticated, gentle) |
| OSV database | — | Vendored MapLibre 4.7.1 advisories |
| curl, custom Python and Playwright scripts | — | Live tests: authentication, CSRF, CSP, XSS payloads, slow connections, DNS-rebinding Host headers, lookup URL construction |

Severity uses the CVSS 3.1 base metrics as a guide, adjusted for how the product is deployed: a monitoring view on
a trusted network next to the SIEM, behind a login.

**Addendum (1.20.0): SIEM-health "Apply fix" button.** On request, the dashboard can now apply the replica fix it
already printed as commands. This adds one deliberate, narrow write path that keeps OBS-08's guarantees:
- reads still use the read-only `observatory_reader`; the button alone uses a second account, `observatory_fixer`,
  whose role allows only `indices:admin/settings/update`, `cluster:admin/settings/update`,
  `indices:admin/template/put` and `cluster:monitor/health`, and cannot read, write or delete data;
- the server re-derives the fix from the cluster's current state (never from the browser), and an allowlist admits
  only `number_of_replicas: 0` on indices, two named plugin settings, and the `single-node-no-replicas` template;
- the request needs the dashboard password (same lockout as logins) and the CSRF header, and is written to the audit log;
- `install.sh --no-health-fix` leaves the account out entirely.

## 4. Findings summary

| ID | Title | Severity | Status in 1.16.0 |
|---|---|---|---|
| OBS-01 | Plain HTTP by default while Basic-auth credentials ride on every request | Medium | **Fixed for new installs** (TLS by default); existing installs keep their setting |
| OBS-02 | Pre-auth slow-connection denial of service | Medium | **Fixed** |
| OBS-03 | CSP allows `script-src 'unsafe-inline'` | Medium | **Fixed** |
| OBS-04 | Vendored MapLibre GL JS 4.7.1 attribution XSS (GHSA-jrc7-96c5-q579) | Medium | **Fixed in 1.21.0** (MapLibre 6.12.0; vulnerable control already removed in 1.16.0) |
| OBS-05 | Any signed-in user can change password, keys and support link without re-auth; no audit log | Medium | **Fixed** (re-auth plus audit log); separate viewer role on roadmap |
| OBS-06 | Password saved in the UI cannot be revoked with `install.sh password` | Medium | **Fixed** |
| OBS-07 | DNS rebinding against password-less localhost mode | Medium | **Fixed** |
| OBS-08 | Dashboard uses UTMStack's OpenSearch administrator account | Low | **Fixed in 1.19.0** (read-only user; warned fallback) |
| OBS-09 | OpenSearch TLS certificate not verified | Low | **Mitigated** (`OS_CA_FILE` option; default unchanged for UTMStack's internal certificate) |
| OBS-10 | Dashboard password stored in clear text in `settings.json` | Low | **Fixed** (PBKDF2-SHA256, 600,000 iterations); API keys stay recoverable by design |
| OBS-11 | Lockout is per IP only; 8-character minimum password | Low | **Fixed in 1.21.0** (12-character minimum; real client addresses on Swarm 1.18.0 and over Tailscale 1.21.0; server-wide slow-down) |
| OBS-12 | IPv6 zone IDs can inject query parameters into lookup URLs | Low | **Fixed** |
| OBS-13 | Some third-party numbers reach `innerHTML` unescaped | Low | **Fixed** |
| OBS-14 | Python's default error pages and HEAD/OPTIONS skip security headers | Low | **Fixed** |
| OBS-15 | Installer exposes secrets on command lines and mounts them world-readable | Low | **Partly fixed** |
| OBS-16 | Supply chain and image hygiene | Low | **Partly fixed** |
| OBS-17 | Internal error text returned to the browser | Info | **Fixed** |
| OBS-18 | Code-hygiene notes (shell string, query operators, CSRF content type) | Info | **Fixed** (two of three; the third is harmless) |

## 5. Detailed findings

### OBS-01 — Plain HTTP by default · Medium · Fixed for new installs

**Description.** The installer enabled HTTPS only with `--tls`, and Docker Swarm publishes the port on every interface.
The browser sends the HTTP Basic credentials with every poll, every 4 to 10 seconds. Anyone who can watch the
network path can read the administrator password.

**Fix (1.16.0).**

- New installs now default to HTTPS with a generated self-signed certificate. `--no-tls` opts out.
- Existing installs keep their saved choice, so an upgrade never changes a working address without warning, and the
  installer still prints a warning for HTTP.
- HSTS is sent whenever TLS is on.

**Recommendation.** For production, put the dashboard behind a reverse proxy with a trusted certificate, or reinstall
existing deployments with `--tls`.

### OBS-02 — Pre-auth slow-connection denial of service · Medium · Fixed

**Description.** The socket timeout applied to each read, not to the whole request, and the number of connections
was unlimited by default. A client that sent one header line every 5 seconds held a server thread indefinitely. In
the test, 200 such clients pinned 205 threads. With a connection cap configured, 20 slow clients blocked every
legitimate request. Separately, the listen backlog of 5 reset bursts of ordinary parallel connections.

**Fix.**

- A watchdog closes any connection that has not delivered a complete request line and headers within
  `HEADER_DEADLINE_S` (default 10 s).
- Defaults are now `MAX_CONNECTIONS=64` and `MAX_CONNECTIONS_PER_IP=32`.
- The listen backlog is 128.

**Retest.**

- `test_obs02_slow_headers_are_cut_off_at_the_deadline`: a trickling client is cut off within the deadline.
- `test_obs02_one_address_cannot_take_every_connection`: a single address cannot use every connection.

### OBS-03 — CSP allowed inline script · Medium · Fixed

**Description.** The dashboard's whole script was inline, so the policy needed `script-src 'unsafe-inline'`. That
also allows inline event-handler attributes, so any HTML-injection bug would become script execution.

**Fix.**

- The script moved to `/app.js`.
- The policy is now
  `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
  plus image and connect sources for the map tile host.
- Inline styles remain allowed. They cannot run script.

**Retest.**

- `test_obs03_csp_has_no_inline_script_and_the_page_has_no_inline_script`.
- In a browser: no CSP violations, and the map, drawers and settings all work.

### OBS-04 — MapLibre GL JS 4.7.1 attribution XSS · Medium · Fixed in 1.21.0

**Description.** GHSA-jrc7-96c5-q579 (fixed in MapLibre 6.4.1). MapLibre's attribution control writes the tile
provider's attribution HTML with `innerHTML`, and its sanitiser lets event-handler payloads through. Exploiting it
needs a compromised or malicious tile provider (`tiles.openfreemap.org`).

**Fix.**

- The MapLibre attribution control is no longer used.
- The credit is a fixed text link created with `textContent`.
- The style's own attribution strings are stripped before use.
- With OBS-03 fixed, an injected handler would be blocked by the CSP anyway.

**1.21.0.** Upgraded to MapLibre GL JS **6.12.0** (no OSV advisories; the newest release at least two weeks old when
chosen, as a supply-chain precaution). Version 6 ships as ES modules: a small loader module hands it to the dashboard
script, the server stamps the version into the modules' imports and the worker URL so an upgrade never mixes old and
new files, and the CSP gained `worker-src 'self'` for the module worker. The fixed-text credit stays.

### OBS-05 — Settings changes without re-authentication; no audit trail · Medium · Fixed

**Description.** `PUT /api/settings` needed only the session's Basic credentials. A screen left signed in, such as a
NOC wall, let anyone change the password (locking out the owner), replace the reputation API keys, or point the
support contact at a phishing site. No change was logged.

**Fix.**

- Changing the user name, password, either API key or the support contact now requires the **current password**. It
  is checked under the same lockout as logins.
- Every settings and shared-layout write is logged with the client address and the names of the changed keys,
  never the values.
- Harmless settings, such as map locations and the report hour, do not need it.

**Retest.**

- `test_obs05_sensitive_settings_need_the_current_password`.
- In a browser: the Settings panel refuses without the current password and saves with it.

**Roadmap.** A separate read-only viewer login for wall screens, with name anonymisation enforced on the server.

### OBS-06 — Installer could not revoke a UI-set password · Medium · Fixed

**Description.** A password saved in the Settings panel took precedence over the installer's Docker secret, and
`install.sh password` never touched the saved one. After a suspected compromise, the owner could not revoke a
password an attacker had set.

**Fix.**

- `install.sh password` (and `--password`, `--password-file`, `--user`, `--abuseipdb-key`, `--virustotal-key`) now
  removes the matching Settings-panel override from the data volume, so the installer's value takes effect.
- `install.sh password` with no argument now really generates a new password.

**Retest.** `test_obs06_installer_can_clear_a_password_saved_in_settings`.

### OBS-07 — DNS rebinding in password-less mode · Medium · Fixed

**Description.** Without a password, the server binds to 127.0.0.1 and lets every request through. The CSRF check
compared `Origin` with the request's own `Host` header, which a DNS-rebinding page controls. A malicious web page
visited by the operator could read SIEM data or set a password.

**Fix.** With no login configured, only `Host` values of `localhost`, `127.0.0.1` or `::1` (plus any in
`ALLOWED_HOSTS`) are answered. Others get 403.

**Retest.** `test_obs07_dns_rebinding_host_is_refused`.

### OBS-08 — OpenSearch administrator account · Low · Fixed in 1.19.0

**Description.** The installer reuses the credentials of UTMStack's backend, which is the OpenSearch administrator.
No code path writes to OpenSearch, but any future code-execution or request-forgery bug would carry full SIEM rights,
including deleting evidence. The `docker exec` transport for bare-metal installs needs password-less `sudo docker`,
which is root-equivalent on the host.

**Recommendation.** Have the installer create a read-only OpenSearch role (`read` and `view_index_metadata` on
`v11-*`, plus `cluster:monitor/*`) and a dedicated user. Use the Swarm transport rather than `docker exec`. Accepted
for this release because UTMStack's own security plugin setup varies by version and needs testing on each.

**Fix (1.19.0).** The installer uses the backend's credentials once, through the OpenSearch security REST API
(`_plugins/_security`, or `_opendistro/_security` on older versions), to create or update:

- role `observatory_read`: `cluster:monitor/*`; `read` and `view_index_metadata` on `v11-*`; and `indices:monitor/*` on
  all indices. The last one is needed by `_cat/indices` and `_cat/shards` on the SIEM health panel, which list every
  index, including hidden ones. It exposes index names, sizes and shard states, not documents.
- user `observatory_reader` with that role assigned directly (no role mapping is touched), and a random 32-character
  password kept in `/etc/utmstack-observatory/os_reader.pass` (root only, mode 0600) so re-runs keep the same user and
  password. The container receives it as a Docker secret (`uid=10001`, mode `0400`).

Every query in `app/server.py` was checked against the role: searches and counts on `v11-log-*`, `v11-alert-*`,
`v11-statistics-*` and `v11-*`; `_cat/indices` (on `v11-*` and on all indices with `expand_wildcards=all`);
`_cat/shards`; `_cluster/health`; `_cluster/allocation/explain`. `tests/test_os_reader.py` keeps that check
automatic: a new query path fails the test until its permissions are reviewed. Before switching, the installer tests the
new user against cluster health, a `v11-*` count and the full index list. If the security plugin is off, node1 runs on
another host, any API call fails, or the new user fails the health or `v11-*` test, the installer warns and keeps the
backend credentials. `--os-account backend` chooses them on purpose.

**Remaining.** The fallback cases still run with administrator rights; the install output names the account in use.
The `docker exec` transport (bare-metal runs only, not used by the installer) is unchanged. The fix has been tested
against a stubbed security API, not yet on a live UTMStack host.

### OBS-09 — OpenSearch certificate not verified · Low · Mitigated

**Description.** All OpenSearch calls skipped certificate verification. The traffic stays inside the Swarm overlay
network, but it carries the administrator credentials.

**Fix.** New `OS_CA_FILE` setting: when it is set, the certificate is verified against that CA (hostname check on by
default; `OS_CHECK_HOSTNAME=0` turns it off for certificates issued to an IP address). The default stays unverified
because UTMStack ships its own internal self-signed certificate.

The container health check (`healthcheck.py`) also skips verification, but it only connects to 127.0.0.1 inside the
container. Accepted.

### OBS-10 — Password stored in clear text · Low · Fixed

**Description.** A password saved from the Settings panel was written as plain text to `/data/settings.json`, which is
mode 0600 inside the data volume.

**Fix.**

- New passwords are stored as PBKDF2-SHA256 with 600,000 iterations and a random salt.
- Clear-text passwords left by earlier versions are converted at start-up.
- A short in-memory cache of successful checks keeps the dashboard's polling cheap.

API keys must be sent to the providers, so they stay recoverable, and backups of `/data` contain them. This is
documented.

**Retest.** `test_obs10_password_saved_from_settings_is_hashed`.

### OBS-11 — Per-IP lockout only · Low · Fixed in 1.21.0

**Description.** The lockout (5 failures, then 15 minutes) correctly ignores the spoofable `X-Forwarded-For` header,
but it is per address only. Behind a reverse proxy or shared NAT, one person can lock out everyone, and there is no
global limit against distributed guessing. The minimum password length was 8.

**Fix.**

- New passwords need at least 12 characters (`test_obs11_new_passwords_need_twelve_characters`).
- Installer-generated passwords are 20 random characters.
- **1.18.0:** the installer publishes the port in Swarm's host mode instead of through the ingress routing mesh.
  Verification of 1.16.0 on the production host showed that the mesh made every client appear as the ingress gateway
  (`10.0.0.2`), so five wrong passwords from anyone locked out every user for 15 minutes, and
  `MAX_CONNECTIONS_PER_IP` was one shared budget. The service is now pinned to the installing manager node and sees
  real client addresses. The server logs a one-time hint when its first connections all come from one address on its
  own network, which flags installs still running through the mesh. The installer also no longer runs its login
  check, which counted as a failed login, when a Settings-panel login overrides its own
  (`tests/test_shared_address.py`).

- **1.21.0, Tailscale:** verification of 1.20.0 showed Tailscale users still arriving as `172.18.0.1`. Tailscale
  masquerades every packet it forwards from `tailscale0` (its `ts-postrouting` chain), and traffic to the container is
  forwarded. Where Tailscale is present the installer now adds one `nat POSTROUTING` rule, kept first by a systemd unit
  that re-runs after `tailscaled` restarts, which exempts only container port 8765 from that masquerade. Verified on
  the production host: the dashboard logged the client's real Tailscale address (`tests/test_real_ip.py`).
- **1.21.0, global budget:** above `LOGIN_SURGE_PER_MIN` (default 30) failed logins a minute from all addresses
  together, every failed attempt is answered after 3 s instead of 0.5 s. Nobody is locked out by it, so a distributed
  attack cannot lock out legitimate users (`tests/test_branding_and_hardening.py`).

**Residual (accepted).** Users behind one NAT share that NAT's address; a reverse proxy in front of the dashboard
would need trusted-proxy support, which is not needed for the supported deployment (direct, or over Tailscale).

### OBS-12 — Lookup URLs built from unencoded IP strings · Low · Fixed

**Description.** Python accepts IPv6 zone IDs such as `2606:4700::1%x&verbose#` and still reports them as global, so
a signed-in API caller could add query parameters to AbuseIPDB, VirusTotal and RDAP requests. The destination hosts
were fixed, so this was not server-side request forgery.

**Fix.**

- Addresses with a zone ID are refused.
- Lookup URLs are built with `urlencode` and `quote`, including the proxycheck.io lookup in `geoip.py`.

**Retest.** `test_obs12_ip_with_a_zone_id_is_refused`.

### OBS-13 — Unescaped numbers in HTML · Low · Fixed

**Description.**

- The AbuseIPDB score and the VirusTotal counts were inserted into HTML unescaped.
- So were the raw geolocation fields of alert documents, in `data-lat` and `data-lon`.

A malicious upstream response or a crafted alert could inject markup.

**Fix.**

- The server converts these values to numbers, or to `null` when that fails.
- The client escapes them as well.

### OBS-14 — Default error pages without security headers · Low · Fixed

**Description.**

- `HEAD`, `OPTIONS`, `DELETE` and malformed request lines got Python's built-in error page, without CSP, framing or
  `nosniff` headers.
- `Permissions-Policy`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` were missing everywhere.

**Fix.**

- Every response, including errors, now goes through one header path.
- `HEAD` is supported and other methods get 405 with an `Allow` header.
- The three missing headers are added.
- `Content-Length` is now always sent.

**Retest.** `test_obs14_head_and_unknown_methods_carry_the_security_headers`.

### OBS-15 — Installer secret handling · Low · Partly fixed

**Fixed.**

- Docker secrets are mounted `uid=10001, mode=0400`; before, they were world-readable (0444).
- The installer's own login check passes credentials to curl on standard input, not on its command line.
- New `--password-file` option.
- The password is printed only when it was generated.

**Accepted.** `--abuseipdb-key` and `--virustotal-key` are still command-line options. The Settings panel is the
recommended way to enter keys.

### OBS-16 — Supply chain and image hygiene · Low · Partly fixed

**Fixed.**

- `pillow>=12.3` is pinned (it comes in through fpdf2; pip-audit flagged older versions).
- The image applies Debian security updates at build time.
- pip is removed from the runtime image; it carried 6 CVEs.

**Current state.** pip-audit reports no known vulnerabilities. Trivy reports **0 vulnerabilities with an available
fix** and 0 misconfigurations. 44 high and 58 medium Debian CVEs remain, none with a fix released (mostly util-linux,
ncurses and perl-base, which the dashboard does not use directly).

**Remaining.**

- Pin the base image by digest and rebuild monthly.
- Install with `--require-hashes`.
- Run outside Swarm only with `--read-only --cap-drop ALL --security-opt no-new-privileges`; this is documented.

### OBS-17 — Internal error text returned to the client · Info · Fixed

The API now returns a short message and a reference ID, for example `internal error (ref 3fa9c1)`, and logs the
detail on the server under that ID (`test_obs17_internal_errors_are_not_echoed`).

### OBS-18 — Code hygiene · Info · Fixed (two of three)

- **Fixed.** The `docker exec` transport now refuses any OpenSearch path outside a strict character set before
  building its shell command.
- **Fixed.** Free-text alert search is limited to cheap query operators: no prefix, fuzzy or wildcard searches.
- **Left as is.** The CSRF check's `Content-Type` prefix match. It is harmless, because the required custom header
  forces a CORS preflight, which the server refuses.

## 6. Controls verified as sound

**Authentication**

- Basic credentials are parsed fail-closed.
- User name and password are compared in constant time, and both comparisons always run.
- The lockout is atomic, counts only requests that carry credentials, applies even to a correct password while
  locked, and answers 429 with `Retry-After`. The client address comes from the socket, never from `X-Forwarded-For`.
- Only `/healthz` (body `ok`) is reachable without login.
- The server refuses to listen on a network address without a password unless `ALLOW_NO_AUTH=1` is set.

**CSRF.** Exactly three routes change state: `PUT /api/layout`, `PUT /api/settings` and
`POST /api/reports/generate`. Each requires a JSON body, the `X-Observatory: 1` header and a matching `Origin`. Each
of these was refused in tests: missing header, cross-site origin, `Origin: null`, and look-alike origins.

**Cross-site scripting**

- About 60 `innerHTML` sinks, covering alerts, raw log lines, WHOIS, reputation, the map ticker, support, settings
  and layout names, all escape attacker-influenced text.
- XSS payloads in every settings field rendered as text in a real browser.
- The support URL is forced to `http(s)`.

**Injection**

- User input reaches OpenSearch only as JSON values (`term`, `ids`, allowlisted enums and clamped numbers). No
  `query_string` is used.
- Report downloads match a strict file-name pattern inside a fixed directory.
- Static files come from a fixed list. Path traversal probes return 404.

**Outbound calls**

- Lookups go only to fixed hosts and only for public addresses.
- Private, loopback, link-local, CGNAT and IPv4-mapped addresses are refused.
- Every call verifies TLS, has a timeout and reads a capped amount.

**Secrets**

- Every secret can come from a file (Docker secrets).
- The `docker exec` transport passes the OpenSearch password on standard input.
- The settings API returns only "configured" flags for secrets.
- No secret is logged.
- The git history contains only test fixtures.

**Container**

- Runs as non-root user 10001.
- Under the installer: read-only root file system, all capabilities dropped, 512 MB memory and 1 CPU limits, tmpfs
  `/tmp`, and the host file system mounted read-only.
- The TLS listener requires TLS 1.2 or later and does each handshake in its own thread.

**Resource bounds.** Every cache is capped: WHOIS and reputation (500 entries), map queries (200), the login table
(about 10,000) and the online GeoIP queue (500, with a daily budget).

**Vendored library.** The MapLibre files are byte-identical to the npm 4.7.1 release, so they have not been tampered
with.

## 7. Retest results (1.16.0)

| Check | Result |
|---|---|
| Unit and integration tests | 118 Python tests and 13 JavaScript tests pass on Python 3.9 and 3.12, including 11 new regression tests for these findings (`tests/test_security_fixes.py`) |
| Long-standing flaky lockout test | Root cause found (listen backlog of 5 resetting parallel connections); now stable over repeated runs |
| pip-audit (Python 3.12) | No known vulnerabilities |
| Trivy image | 0 fixable vulnerabilities, 0 secrets, 0 misconfigurations |
| Bandit | Remaining items reviewed and accepted: fixed-scheme `urlopen` calls, the localhost health check's unverified TLS, the intentional bind to all interfaces, and the reviewed `subprocess` use |
| Semgrep | 1 finding: the localhost health check's unverified TLS context (accepted, see OBS-09) |
| Browser check | No CSP violations or script errors; map, filters, drawers and settings work; the Settings panel requires the current password for sensitive changes |
| Container | The image builds and starts read-only with all capabilities dropped; the headers are as documented |

## 8. Recommendations for the next release

1. ~~A read-only OpenSearch role and user created by the installer (OBS-08).~~ Done in 1.19.0.
2. ~~MapLibre GL JS 6.4.1 or later (OBS-04).~~ Done in 1.21.0 (6.12.0).
3. ~~A read-only viewer login for wall screens~~ Viewer role added in 1.22.0 (email sign-in). Still open: anonymisation
   enforced on the server for wall screens (OBS-05).
4. ~~A global login-failure budget (OBS-11).~~ Done in 1.21.0. Trusted-proxy support only if a reverse proxy is used.
5. A base image pinned by digest, hash-locked dependencies and a monthly rebuild (OBS-16).
6. A reverse-proxy deployment guide with a trusted certificate, and upgrading existing installs to TLS (OBS-01).

## Addendum — 1.22.0: invited users and email sign-in links

Not retested by a separate assessment; design notes and the tests in `tests/test_users.py`.

| Threat | Control |
|---|---|
| Stolen `users.json` | Only SHA-256 digests of session and link tokens are stored (file mode 0600). |
| Link captured from logs, proxies, `Referer` or history | Token is in the URL fragment, never sent to a server; the page removes it from the address bar at once. |
| Mail scanners spending the link | Token is spent only by a POST from the reader's *Continue* click. |
| Link pointed at an attacker's host (Host-header poisoning) | Links use only the configured public address; without one, no link is sent. |
| Finding out who has access | `/auth/request` answers identically for every address and sends in the background. |
| Link spraying and mailbox flooding | 5 requests per client address and 3 per mailbox in 15 minutes; wrong tokens count towards the per-address lockout. |
| Session riding (CSRF) | Cookie is `HttpOnly; SameSite=Strict`; every write still needs the JSON content type, `X-Observatory: 1` and a matching `Origin`. |
| Removed or demoted users keeping access | The role is read from the user list on every request; removal also deletes the user's sessions. |
| A walk-up on an unlocked, signed-in browser | Sensitive changes need the password again, or an email sign-in from the last 15 minutes. |
| Email header injection | Addresses must match a strict single-address pattern (no spaces, commas, angle brackets or line breaks). |
| SMTP/Graph credentials | Write-only in Settings like the API keys; TLS certificates are verified for SMTP and Graph. |

Residual risks: anyone who can read an invited user's mailbox can sign in as that user (inherent to email links,
mitigated by short-lived, single-use links); a Graph app with *Mail.Send* can send as any mailbox in the tenant unless
an Exchange application access policy limits it (documented in the README).

## Addendum — 1.23.0 and 1.24.0: source filter and Firewall Ports panel

Reviewed on 24 December 2026 by source review and live tests against a local demo-mode instance of 1.24.0. No new
findings.

**What changed.** 1.23.0 adds a header filter that narrows the dashboard to chosen data sources: a new read
endpoint `/api/source-list` and a repeatable `src=` parameter on `/api/data`, `/api/geo` and `/api/ports`.
1.24.0 adds the Firewall Ports panel and its read endpoint `/api/ports?range=&src=`. Neither release adds a write
action, a new secret, a new outbound connection or a new dependency.

| Threat | Control | Result |
|---|---|---|
| OpenSearch query injection through `src=` | Each value is sent as an exact term in a `terms` filter on `dataSource.keyword`, never placed in a query string. | `src={"match_all":{}}` is treated as a literal source name and matches nothing. |
| Oversized or hostile `src=` values | At most 25 distinct values, each up to 200 printable characters; surrounding whitespace is trimmed, other values are dropped. | 40 values cut to 25; a 500-character value ignored; a leading line break trimmed. |
| Expensive time ranges | `range=` accepts only 1, 6 or 24 hours; anything else falls back to 24. | `range=99999999` answered for 24 h. |
| Memory growth from many filter combinations | Answer caches are cleared past 100 (ports, ranges) or 200 (map) entries and expire after seconds. | Source review. |
| Unauthenticated access | Both endpoints sit behind the same sign-in as the rest of the API; GET only. | 401 without credentials; POST answered 404. |
| Stored XSS through source or firewall names | Names come from log data, so the browser escapes every name before HTML; the selection kept in `localStorage` is escaped again on each render. Port numbers are integers from the server. | Source review. |
| Response headers | Same strict CSP, `nosniff` and `Cache-Control: no-store` as every API answer. | Verified live. |

**Residual risk (unchanged, see recommendation 3).** Wall mode hides source names on screen, but `/api/source-list`
returns real source names to any signed-in user, as `/api/sources` already did. Wall-screen privacy still relies on
the screen showing only the wall view; server-enforced anonymisation for wall sessions remains on the roadmap. The
source filter is a viewing convenience, not an access control: every signed-in user, viewer or admin, can still see
every source.

Tests: `tests/test_source_filter.py`, `tests/test_ports_widget.py`.

## Appendix A — Deployment hardening checklist

- [ ] HTTPS on (`--tls`, or a reverse proxy with a trusted certificate)
- [ ] Install output ends with `OpenSearch account: observatory_reader` (not the administrator account)
- [ ] Port 8765 restricted with the host firewall (`DOCKER-USER` chain) to the admin network or VPN
- [ ] People sign in with their own email link; the administrator password is kept for emergencies only
- [ ] For Microsoft 365 Graph email: the app is limited to the sender mailbox with an application access policy
- [ ] Installer-generated password kept, or a new one of at least 12 characters
- [ ] Settings-panel API keys entered only by administrators; `/data` backups treated as sensitive
- [ ] Wall screens on a dedicated, locked-down kiosk account
- [ ] Logs (`install.sh logs`) collected; look for `audit:` and `login:` lines
- [ ] Image rebuilt monthly (`sudo ./install.sh`) to pick up base-image security fixes
- [ ] Demo mode (`DEMO=1`) never set on a production install

---

© 2026 Victor Beitner. All rights reserved. Confidential: prepared for the owner and prospective customers of
UTMStack Observatory.
