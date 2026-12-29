# Security notes - Hunt Console

## 1.2.7 (2026-12-29): weekly review

Scope: the 1.2.6 tree; focus on JSON parsing of untrusted files (KEV, STIX, manual input, ATT&CK bundle, SIEM entity columns), the URL fetcher and the query guard. The finding was reproduced with scripts on 1.2.6; the regression test fails on 1.2.6 and passes on 1.2.7.

| ID | Severity | Where | Problem (reproduction on 1.2.6) | Fix |
|----|----------|-------|------|-----|
| VULN-27 | Low | `cve_hunt/kev.py`, `manual_input/json_parser.py`, `manual_input/stix_parser.py`, `explanation/attck_bundle.py`, `connectors/sentinel.py` | `json.loads` raises `RecursionError` (not `ValueError`) on deeply nested input and none of these callers caught it. `{"vulnerabilities": [[[...]]]}` with 100,000 levels: CLI `cve --kev` printed a traceback; the MCP `cve` job raised `RecursionError`; the same shape crashed `parse_json`, `parse_stix_bundle`, `load_attck_bundle_from_file` and a Sentinel row whose `Entities` column held it. A non-UTF-8 ATT&CK bundle raised `UnicodeDecodeError`. Availability only (no memory growth; fails fast). | `RecursionError` is converted to each module's normal input error (`ValueError`, `ManualInputParseError`, `AttckBundleLoadError`); Sentinel treats the column as empty; bundle files that are not UTF-8 raise `AttckBundleLoadError`. |

Regression test: `test_vuln27_*`. Full suite: 239 passed (pytest).

Tools: `pip-audit` on `requests` and `msal`: no known vulnerabilities. `bandit` (excluding tests and B101): same items as last week (B314 DOCX ElementTree, reviewed; B108 `mcp_server/paths.py` deny-list; B311 backoff jitter; subprocess use in the build script only).

Advisories: searches (standard mode) returned only CVE-2026-25645 for requests (known; floor 2.33.0); the MCP results (CVE-2026-116686 and others) were not opened, and the ones already assessed are client-side or unrelated to this stdio server. CISA KEV: cisa.gov was not fetched; govdelivery bulletin titles only. Nothing found that concerns this tool's dependencies. No CPython advisory was confirmed relevant (tracker pages list entries without enough detail; not verified individually).

Resolved from last week's "unconfirmed": with `HTTPS_PROXY` set, `fetch_report_url` fails (connection error); the pinned handler connects to the proxy address after the same private-address check and does not issue a CONNECT, so the SSRF check cannot be bypassed that way, and report fetching through a proxy is simply unsupported. The `Validation errors:` line in the hunt package prints a Python list of strings built from regex-matched identifiers (`[A-Za-z0-9_.-]`) and internal table names, so it cannot carry Markdown or HTML from input; not a vulnerability.

Not covered / unconfirmed this week: the KQL guard was read but not fuzzed against `partition`/`fork`/`mv-apply` sub-queries with their own source (no Kusto engine available to confirm what a tenant would accept); the Windows installer was not run.

## 1.2.6 (2026-12-22): weekly review

Scope: the 1.2.5 tree; focus on the DOCX/HTML loaders (last reviewed only for size), plus bandit and pip-audit, which could be installed this week. Each finding was reproduced with a script on 1.2.5 and each new regression test fails on 1.2.5 and passes on 1.2.6.

| ID | Severity | Where | Problem (reproduction on 1.2.5) | Fix |
|----|----------|-------|------|-----|
| VULN-25 | Medium | `report_parser/format_loaders.py` | `load_text_from_docx` ran `para.iter(w:t)` for every `<w:p>`, including nested ones, so cost is depth x size. A DOCX of 887 bytes with 40,000 nested paragraphs took 11.5 s (5,000: 0.15 s; 10,000: 0.59 s; 20,000: 2.8 s; x4 per doubling); 200,000 levels did not finish in 60 s. CLI `report` has no timeout; the MCP worker's 60 s timeout bounds it there (availability only). | Element nesting deeper than 100 levels is refused with `ReportLoadError` (checked in one linear pass). Real documents nest paragraphs only through text boxes. |
| VULN-26 | Low | `report_parser/format_loaders.py` | A DOCX whose `word/document.xml` used an unsupported compression method, was encrypted, or had a bad CRC raised `NotImplementedError`, `RuntimeError`, `BadZipFile`; an oversize entry raised a bare `ValueError` (traceback in the CLI). Availability only. | These are caught and raised as `ReportLoadError`. |

Regression tests: `test_vuln25_*`, `test_vuln26_*`. Full suite: 238 passed (pytest).

Tools: `pip-audit` on the project's declared dependencies (`requests>=2.33.0`, `msal>=1.28`): no known vulnerabilities. `pip-audit` on the whole audit environment lists pypdf 6.17.0 and soupsieve 2.9.2 advisories; Hunt Console does not import either (its PDF parser is built in), so not applicable. `bandit` (1.9.4): the only Medium/High items in shipped code are B314 on the DOCX `ElementTree.fromstring` (reviewed: Python's expat refused an entity-amplification DOCX with "limit on input amplification factor"; input is size-capped; now also depth-capped) and B108 in `mcp_server/paths.py` (a deny-list of system directories, not a temp-file use). Other findings are asserts in tests.

Advisories: requests only CVE-2026-25645 (known; floor 2.33.0). MCP: CVE-2026-116686 listed in search results (client-side schema resolution; not applicable to this stdio server, as noted last week); other MCP ids in results (CVE-2026-52869, -59950, CVE-2025-66416) not opened this week. CISA KEV bulletins of 2026-12-15 (VMware vCenter CVE-2026-123903, ONLYOFFICE Workspace CVE-2026-142119) and 2026-12-16 (22 entries, incl. Cisco ASA/FTD, FortiWeb, SAP NetWeaver, Veeam, F5, Next.js, Windows) were read via the CISA govdelivery bulletins (cisa.gov itself not fetched); none concern this tool's dependencies. Debian's python3.13 tracker lists open issues but carries no dates and descriptions are truncated, so no CPython advisory was confirmed relevant.

Reviewed with no issue found: HTML loader against 500k nested tags, 500k attributes, unclosed comments/scripts and entity floods (all under 1 s).

Not covered / unconfirmed: with `HTTPS_PROXY` set the pinned HTTPS handler connects to the proxy directly (functionality, no bypass found); the `Validation errors:` line of the hunt package is unescaped (values are backend column names); Windows installer, Docker image and live tenants not run.


---

## 1.2.5 (2026-12-15): weekly review

Scope: the 1.2.4 tree; this week's focus was the Markdown hunt package, the shared query sanitiser, the PCAP decoder and sandbox, the URL fetcher and the MCP protocol/sandbox modules (read line by line, no issue found in the last four).

| ID | Severity | Where | Problem (reproduction on 1.2.4) | Fix |
|----|----------|-------|------|-----|
| VULN-23 | Low | `explanation/schema.py` | A user-supplied ATT&CK bundle with technique name `<img src=x onerror=alert(1)>`, description `[click](javascript:alert(1)) ![x](http://a/b.png)` plus a code fence and `# H1` was written verbatim into the Markdown hunt package (`QueryExplanation.to_markdown`): raw HTML, links, images, fences and headings all survived. Reproduced with a script on 1.2.4. Needs a hostile bundle file; the bundle is operator-supplied. | Technique name, tactic and description go through `md_escape` (length-bounded, single line). |
| VULN-24 | Low | `backends/base.py` | `sanitize_value` removed query metacharacters and CR/LF but passed NUL, ESC, VT, FF, DEL, NEL, U+2028/2029 and BOM into KQL/SPL text (reproduced). No quote breakout; such characters truncate or split queries in downstream tools and logs. | Control characters, line/paragraph separators and BOM are stripped; tab becomes a space. |

Regression tests: `test_vuln23_*`, `test_vuln24_*` (both fail on 1.2.4). Full suite: 236 passed.

Dependencies: requests only CVE-2026-25645 (known; floor 2.33.0; Ubuntu USN-8825-1 confirms that id only). No msal CVE confirmed (Fedora updates name no id; Snyk detail not shown). MCP advisories read (CVE-2026-116686, Red Hat: MCP client schema resolver fetching external/local references) affect MCP clients talking to untrusted servers; this server is stdio, a server only, and never resolves schema references: not applicable. NVD pages could not be rendered. cisa.gov was not fetched; the govdelivery bulletin of 2026-11-27 (GeoServer x2, Drupal) was read.

Not covered / unconfirmed: with HTTPS_PROXY set the pinned HTTPS handler connects to the proxy host directly rather than tunnelling; it fails closed for private proxies, so no bypass found (functionality only). The report text `Validation errors:` line in the hunt package is not escaped (values are backend column names, not external input). bandit/pip-audit were not run (no package index). Windows installer and live tenants not tested.

---

## 1.2.4 (2026-12-08): weekly review

Scope: the 1.2.3 tree; focus on the areas last week listed as not covered: the LogScale guard, graph/tabular forms in the KQL guard, control characters in Sigma output, the URL fetcher's download time, plus a lighter pass over MCP path confinement, the GUI storage/sinks and the Linux installer. Each finding was reproduced with a script on 1.2.3 before it was fixed, and each new regression test fails on 1.2.3 and passes on 1.2.4.

| ID | Severity | Where | Problem (reproduction on 1.2.3) | Fix |
|----|----------|-------|------|-----|
| VULN-19 | Low-Medium | `connectors/query_guard.py` | `SigninLogs \| make-graph UserId --> AppId with AuditLogs on Id \| graph-match (a)-->(b) project a` and `... \| graph("PersistedGraph")` were ACCEPTED. Microsoft Learn documents the `with` node sources as "tabular expressions" and `graph()` as referencing "a persisted graph entity", both applicable to Azure Monitor and Microsoft Sentinel. Guard acceptance only; no live tenant. Relevant to callers that pass their own query text to `run_query`; generated queries never use graph operators. | `graph` added to the forbidden words (covers `make-graph`, `graph-match`, `graph-to-table`, `graph-shortest-paths`, `graph-mark-components`, `graph()`). |
| VULN-20 | Low-Medium | `connectors/query_guard.py` | `match(file="secrets.csv", field=UserName, strict=false)`, `correlate(...)`, `$myq()` and `$"other saved"()` were ACCEPTED by `enforce_lql_scope`. `lookup()` was already blocked; the LogScale docs describe `match()` as reading lookup files (from 1.218 also from another view the user can read) and saved searches as callable with `$"NAME"()`, so a saved search could hide `readFile`/`join` from the guard. Guard acceptance only; no live tenant. No generator emits LogScale queries. | `match` and `correlate` forbidden; `$name(` / `$"name"(` outside strings rejected (a `$` regex anchor is still allowed). |
| VULN-21 | Low | `backends/yaml_emit.py` | An IR title with NUL or ESC produced Sigma YAML that PyYAML refuses ("unacceptable character #x0000"); CR and NEL were folded to spaces by the parser, so the parsed title differed from the source. No structural breakout (strings stay double-quoted). Reachable from untrusted report/alert titles through the CLI; the MCP output path already replaced control characters. Raw ESC in an output file can also drive a terminal when the file is printed. | All C0/C1 controls, DEL, U+2028/2029 and U+FEFF are emitted as YAML escapes; values round-trip exactly. |
| VULN-22 | Low | `report_parser/url_fetcher.py` | With the per-read timeout scaled to 1 s, a local TLS server sending one byte every 0.5 s kept `fetch_report_url` downloading after 12 s (the per-read timeout never fires; with the real 15 s timeout and the 50 MiB cap this is effectively unbounded). CLI `report --url` only; the MCP server does not fetch URLs. Last week this was listed as unconfirmed. | Body read in chunks with a 120 s total deadline (`TOTAL_DOWNLOAD_DEADLINE_SECONDS`). |

Reviewed with no issue found: MCP path confinement (`mcp_server/paths.py`: realpath + per-component `O_NOFOLLOW` open, hidden and hard-linked files refused), MCP output cleaning (control and invisible characters replaced, which is why VULN-21 did not reach MCP clients), GUI (no `innerHTML`/`eval`/`dangerouslySetInnerHTML`, every `window.storage` call passes `shared=false`, one key per hunt), Linux installer (offline wheel install with `--no-index --no-deps`, `mktemp -d` work dir removed on exit).

Not covered this week: KQL stored functions and LogScale user parameters inside allowed tables are not resolved by the guard (keep the service principal on least-privilege read roles; the guard is a second layer); when `HTTPS_PROXY` is set, the pinned HTTPS handler in the URL fetcher connects to the proxy host directly instead of tunnelling (observed in testing; the security effect was not determined, so this is listed as unconfirmed); `bandit` and `pip-audit` could not be installed (no package index); Windows installer and Docker image not run; no live-tenant test.

---

## 1.2.3 (2026-12-01): weekly review

Scope: the 1.2.2 tree; focus on the connector query guard, the SQL-like backends and the CLI output path. The finding was reproduced on 1.2.2 with a script and its regression test fails on 1.2.2.

| ID | Severity | Where | Problem (reproduction on 1.2.2) | Fix |
|----|----------|-------|------|-----|
| VULN-18 | Low-Medium | `connectors/query_guard.py` | `enforce_kql_scope` only checked the first table and a word deny-list. `SigninLogs \| where X in (AuditLogs \| project Y)`, `... in (AuditLogs)` and `... in (workspace("o").AuditLogs \| project Y)` were all ACCEPTED. KQL `in` takes a tabular expression (Microsoft docs), so an allow-listed query could read non-allow-listed tables or other workspaces. Only guard acceptance was tested; no live tenant. Not reachable from generated queries (their values are sanitised); relevant to any caller that passes its own query text to `run_query`. | Arguments of `in`, `!in`, `in~`, `has_any`, `has_all` must be literals only; `workspace`, `app`, `resource`, `adx`, `arg` added to the forbidden words. |

Not covered this week: the LogScale guard was not re-attacked for equivalent subquery forms, bandit and pip-audit could not be installed (no package index), advisory research read search-result listings only (no new advisory for `requests`/`msal` confirmed; cisa.gov not fetched), Windows installer and Docker image not run, no live-tenant test.

---

## 1.2.2 (2026-11-24): weekly review

Scope: the 1.2.1 source tree, with extra attention to areas the 2026-11-17 review did not reach in depth: the PCAP decoder, `mcp_server/` (jobs, protocol, sandbox, paths, audit), the manual-input parsers, the KEV loader and the URL fetcher. Each finding was reproduced with a script on the 1.2.1 code before it was fixed, and each regression test in `tests/test_security_regressions.py` was run on the 1.2.1 code and fails there.

| ID | Severity | Where | Problem (reproduction on 1.2.1) | Fix |
|----|----------|-------|------|-----|
| VULN-14 | Medium | `report_parser/ioc_extraction.py` | `_inside_url()` scanned every URL span for every domain match: quadratic. `"http://a.com " * n`: 104 KB -> 1.6 s, 52 KB -> 0.43 s (x4 per doubling); extrapolated about 150 s for the 1 M characters the MCP tool accepts (killed by the 60 s worker timeout) and hours for the CLI's 5 MB cap. | Binary search over the (ordered, non-overlapping) URL spans. |
| VULN-15 | Medium | `manual_input/stix_parser.py` | `([A-Za-z0-9:\-\.'_]+)\s*=` retried at every offset of a long run without `=`: a 40 KB pattern took 11.4 s (20 KB 3.3 s), so a few MB of STIX would run for hours. CLI only (`manual --stix`); the MCP tools do not accept STIX. | Path length bounded to 64 and the match must start at the start of a run. |
| VULN-16 | Medium | `report_parser/url_fetcher.py` | `_is_private_or_reserved()` did not block 100.64.0.0/10 (carrier-grade NAT; used by Tailscale and many VPNs), `fec0::/10` (IPv6 site-local), or NAT64 `64:ff9b::/96`. `is_safe_url("https://x.example.org/", resolver=lambda h: ["100.100.100.100"])` returned `(True, 'ok')`. An attacker-chosen hostname with an A record in that range reached internal hosts from the machine running `huntconsole report --url`. The CLI only; MCP does not fetch URLs. | Also require `is_global`, block those networks explicitly, and judge the IPv4 address embedded in IPv4-mapped and 6to4 IPv6 addresses. Re-checked at connect time as before. |
| VULN-17 | Low | `manual_input/csv_parser.py`, `cve_hunt/kev.py` | A CSV field over 128 KiB raised `_csv.Error` (traceback); a KEV entry with a whitespace-only `vendorProject` raised `IndexError` in `build_ir_from_cves` (CLI traceback; generic "could not process the input" through MCP). Availability only. | CSV errors become `ManualInputParseError`; KEV strings are stripped. |

Reviewed with no issue found: the PCAP decoder and pcap-to-IR path (DNS/SNI/Host values containing quotes, pipes or `//` came out sanitised in KQL, SPL and Sigma; 20,000 distinct names rendered in 0.03 s per backend), `mcp_server/` protocol framing, sandbox, path confinement, audit and rate limiter, the KQL/LogScale guard after last week's rewrite, GUI storage and sinks (no `innerHTML`, `eval`, or shared storage).

Dependency and advisory research is in the review report in the project. Search-result listings only were read this week; no new advisory affecting `requests`, `msal`, or the standard-library-only MCP server was confirmed.

Not covered: `bandit` and `pip-audit` could not be installed (no package index reachable), no live-tenant test, the Windows installer and Docker image were not run, memory use for a 200 MiB DOCX `document.xml` was not measured, and a slow-drip HTTPS response (one byte per timeout period) can still hold the CLI's URL fetch for longer than the per-read timeout (unconfirmed; no total deadline).

---

## 1.2.1 (2026-11-17): weekly review

Scope: the whole 1.2.0 source tree. Each finding was reproduced with a script on the 1.2.0 code before it was fixed,
and each regression test in `tests/test_security_regressions.py` was run on the 1.2.0 code and fails there.

| ID | Severity | Where | Problem (reproduction on 1.2.0) | Fix |
|----|----------|-------|------|-----|
| VULN-09 | Medium | `connectors/query_guard.py` | The guard stripped strings with a regex before comments, which disagrees with the real KQL/LogScale lexer. `SigninLogs \| where U == @"\" \| union AuditLogs \| where C == "x"` and a quote inside a `//` comment both ACCEPTED, so `union` reached the API. (Only the guard was tested; no live tenant.) | One left-to-right tokenizer: verbatim `@"..."` strings (no backslash escapes), `//` comments, unterminated strings, KQL backtick/tilde strings and LogScale block comments handled or refused. |
| VULN-10 | Medium | `report_parser/format_loaders.py` | Per-stream decompression cap only. 40 streams in a 1.1 MB PDF -> 118 s, 227 M characters, 517 MiB (linear; a 50 MiB PDF would run for hours). | 64 MiB total decompression budget and 16 MiB total extracted text per PDF. |
| VULN-11 | Low | `explanation/schema.py` | Hunt package Markdown: `detection.name` (untrusted report/alert title) was placed raw in the explanation summary, and caveats raw too; HTML, links, images and headings survived (VULN-06 had only covered the top of the file). | `md_escape` (moved to `explanation/schema.py`, still importable from `cli`) applied to summary and caveats. |
| VULN-12 | Medium | `report_parser/ioc_extraction.py` | `_DOMAIN_RE` and `_EMAIL_RE` quadratic on `a.a.a.a...`: 8 KB -> 2 s, 80 KB -> 7 s (email), extrapolated hours for the 5 MB cap. | Bounded repeats (`{1,12}` labels; local part <= 64, domain <= 253). 5 MB adversarial input now ~10 s. |
| VULN-13 | Medium | `report_parser/format_loaders.py` | `stream\r?\n(.*?)\r?\nendstream` rescanned to end of file for every `stream` without `endstream`: 140 KB -> 31 s; also the `<<(.*?)>>` dictionary lookup (2.6 MB -> 7 s). | Linear `find()`-based scanner; dictionary taken from the text after the previous `endobj`. |

Dependency and advisory research for this review is summarised in the review report in the project; no new advisory
affecting `requests`, `msal` or the standard-library-only MCP server was confirmed. Not covered this week: `bandit` and
`pip-audit` could not be installed (no package index reachable), no live-tenant test, the Windows installer was not run,
and XML (DOCX) memory use for a 200 MiB `document.xml` was not measured.

---

## 1.2.0 (2026-10-29): MCP server

1.2.0 adds `huntconsole-mcp`. Its security design, and a line-by-line mapping to the MCP security
best practices and local-server guidance, are in [mcp_server/SECURITY.md](mcp_server/SECURITY.md).
In short: stdio only, read-only and offline tools, no third-party code, file access only to folders
the operator names, untrusted parsing in a sandboxed worker, strict input and output schemas, rate
limiting, and an audit log that never records argument contents. No finding from the 1.1.0 audit
below changes.

---

# Security notes - Hunt Console 1.1.0

Audit date: 2026-10-23. Scope: the Python source tree of 1.0.0. The GUI artifact was reviewed but not changed.
Every finding below was reproduced with a script on the 1.0.0 code before it was fixed, except where stated.
`tests/test_security_regressions.py` holds one regression test per finding. Those tests were also run against the
1.0.0 code to confirm that they fail there (6 fail, as expected; see "How this was verified").

## Fixed in 1.1.0

| ID | Severity | Where | Problem | Fix |
|----|----------|-------|---------|-----|
| VULN-01 | High | `connectors/sentinel.py` | The table allow-list only inspected the first pipe segment. `union AuditLogs, ...`, `... \| union X`, `let`, `union *` all passed, so any table the service principal could read was reachable. | `connectors/query_guard.py`: default-deny. One statement, must start with an allow-listed table, strings and comments stripped first, join/union/let/externaldata/evaluate/find/search/database/cluster and similar are rejected. |
| VULN-02 | High | `backends/ms_kql.py`, `backends/splunk_spl.py` | Values for numeric fields were not validated. A port of `443 or 1==1` rendered as-is, and in SPL `0 \| delete index=main` rendered with a live pipe (`GREATER_THAN` / `LESS_THAN` were not sanitised at all). Report, PCAP and alert content can reach these values. | `render_number()` accepts only real numbers or all-digit strings; anything else is rejected and reported as a caveat on an empty result. Nothing is dropped silently. |
| VULN-03 | Medium | `report_parser/format_loaders.py` | PDF FlateDecode bomb: `zlib.decompress(bufsize=...)` does not cap output; the size check ran after the memory was allocated (206 MiB peak measured for a 96 MiB payload). | Streaming `decompressobj().decompress(data, max_length)`. |
| VULN-04 | Medium | `connectors/*.py` | Alert, detection and incident IDs were placed into a management-API URL path. `../../providers/...` changed the resource requested with the service principal's token. | `validate_identifier()` allow-list on every ID before use. |
| VULN-05 | Low | `connectors/sentinel.py` | The `Tactics` column (tactic names such as `Execution`) was stored as `mitre_techniques`. | Reads `Techniques`; only well-formed `T####[.###]` IDs are kept. Same filter for CrowdStrike. |
| VULN-06 | Low | `cli.py` | Untrusted report titles and descriptions were written raw into the Markdown hunt package (HTML, links, headings, fence breakout). | `md_escape()` on untrusted fields; code fences cannot be closed by query text; file names restricted to `[A-Za-z0-9_.-]`. |
| VULN-07 | Medium | `report_parser/url_fetcher.py` | DNS rebinding: the host was validated with one lookup and fetched with another, so a hostname could pass the check and then resolve to an internal address. | The connection is pinned to an address that is checked at connect time. TLS verification and the hostname check stay on. |
| VULN-08 | Medium | `parser/sandbox.py` | The parent joined the child before reading its result. A result larger than the pipe buffer blocked the child, so valid large captures were reported as timeouts (measured: 20,000 packets timed out). | Read the result first, then join; the timeout now applies to the read. |
| HARDEN-01 | Low | `report_parser/format_loaders.py` | DOCX zip-bomb check trusted the declared sizes in the zip header. | Bounded read of the actual stream. **No dedicated regression test** (a lying zip header was not crafted). |
| HARDEN-02 | Low | `report_parser/ioc_extraction.py` | CVE regex stopped at 7 digits. | Allows 4-19 digits. |
| HARDEN-03 | Low | `connectors/crowdstrike_falcon.py` | Only the repo name was checked. | `enforce_lql_scope()` rejects join/repo/view/readFile and similar. |

## Dependency review

| Package | Finding | Action |
|---------|---------|--------|
| requests | CVE-2026-25645: predictable temp file name in `extract_zipped_paths()`; local attacker with write access to the temp dir; CVSS 4.4. Fixed in 2.33.0. | Optional-extra floor raised to `requests>=2.33.0`. This code does not call `extract_zipped_paths()`, so practical exposure is low. |
| setuptools | CVE-2026-59890: Unicode normalisation bypass of MANIFEST.in exclusions when **building source distributions**; fixed in 83.0.0. | Affects people who build sdists, not people who install. The build requirement was left at `>=68` so `--offline` installs keep working; upgrade setuptools in any environment where you build releases. |
| msal | No advisory found in the searches run. That is not proof there is none. | Unchanged (`>=1.28`). Run `pip-audit` yourself. |

Sources: the GitLab advisory database entry for CVE-2026-25645 and the Vulert entry for CVE-2026-59890, read on 2026-10-23.

## Not covered (be aware)

- **No live-tenant testing.** Connectors were exercised only with mocks.
- **`pytest` itself was never run.** It could not be installed here. All 135 tests passed under a small stand-in runner that supports the pytest features used. Run the real thing in CI.
- **No `bandit` or `pip-audit` run** (no package index access from the audit environment).
- **No dependency hash pinning or lock file.** The installers fetch the newest allowed versions at install time. In sensitive environments, install from a reviewed internal mirror.
- **The Windows installer has still never been executed.**
- **The GUI** quotes every value and strips quote characters, so it is not affected by VULN-02. It does not yet have the CVE feature.
- **Stage 2 LLM extraction is not built.** If you add it, treat model output as untrusted input.
- The KQL guard is a deny-list plus a shape check, not a parser. Keep the service principal on the least-privilege read roles; the guard is a second layer.

## How this was verified

1. Each finding was reproduced with a standalone script on the 1.0.0 code.
2. Fixes were applied, then the same scripts were re-run.
3. `tests/test_security_regressions.py` was run on 1.1.0 (all pass) and on 1.0.0 (the connector, backend, loader, fetcher, sandbox and Markdown tests fail; the tests that exercise only the new guard module pass trivially there).
4. The full suite (135 tests) passed under the stand-in runner.

## Reporting

Report suspected vulnerabilities privately to the repository owner. Do not open a public issue with a working exploit.
