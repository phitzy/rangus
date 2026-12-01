# rangus

**Passive reconnaissance tool for email discovery and supporting OSINT data.**

Inspired by tools like DNSDumpster, `rangus` focuses on *passive-only* techniques that are useful in day-to-day security work: search-engine dorking for emails, certificate-transparency subdomain discovery, and clean structured output. No active scanning, no intrusive probes.

Built to be practical while clearly demonstrating OSINT methodology, ethical constraints, and solid software engineering practices.

---

## Why this exists

Most recon tools either:
- Do too much (and cross ethical/legal lines), or
- Are web-only and hard to integrate into workflows.

`rangus` aims for the sweet spot: a focused, scriptable CLI that security practitioners can actually run regularly, and that plays well with other tools through pipes and files.

---

## Features

| Area            | What it does                                                         | Status   |
|-----------------|----------------------------------------------------------------------|----------|
| Emails          | Curated dorks against DuckDuckGo HTML, with bot-challenge detection  | Working  |
| Subdomains      | Certificate Transparency (crt.sh) + HackerTarget, merged and deduped | Working  |
| Full recon      | Both modules in one run, one report                                  | Working  |
| Output formats  | Terminal table, JSON, CSV, plain (one result per line)               | Working  |
| Diff mode       | Show only what's new since an earlier report (monitoring)            | Working  |
| Rate limiting   | Randomized polite delay between search requests                      | Working  |
| Proxy support   | Optional HTTP proxy via `Settings.proxy`                             | Config only (no CLI flag yet) |

**Planned:** more keyless passive sources (Wayback Machine, AlienVault OTX, CertSpotter), optional API-key sources, source URLs for each email, first/last-seen dates for subdomains, and CLI flags for proxy and delay settings.

---

## Install

```bash
git clone https://github.com/phitzy/rangus rangus
cd rangus
pip install -e .            # or: pip install -e ".[dev]" for tests and linters
```

Requires Python 3.10+.

---

## Usage

```bash
# Emails for a domain (terminal table)
rangus emails example.com

# Just print the dorks, to run them by hand in a browser
rangus emails example.com --show-dorks

# Subdomains only
rangus subdomains example.com

# Everything, saved as a JSON report
rangus recon example.com -o report.json
```

### Output formats

Every command takes `--format` / `-f`:

| Format  | Use it for                                                        |
|---------|-------------------------------------------------------------------|
| `table` | Reading results in the terminal (default)                         |
| `json`  | Full report with metadata; the format `--diff` reads              |
| `csv`   | Spreadsheets. One row per result, with a `type` column            |
| `plain` | Piping. One subdomain or email per line, nothing else             |

Progress and status messages go to **stderr**, and results go to **stdout**, so piping only passes results along:

```bash
rangus subdomains example.com -f plain -q | sort -u > subs.txt
rangus subdomains example.com -f plain -q | grep -E '^(dev|staging|test)\.'
rangus recon example.com -f csv -o results.csv
```

`--json` still works as a shortcut for `--format json`.

`-o FILE` writes the full results in the chosen format. With `--format table`, the file is saved as JSON.

### Monitoring with `--diff`

`--diff FILE` compares this run with an earlier JSON report and shows **only what's new**. It also prints a summary of what's new and what's gone to stderr.

Point `--diff` and `-o` at the same file to get a simple monitoring loop:

```bash
rangus subdomains example.com -f plain -q --diff state/example.json -o state/example.json
```

- **First run:** the file doesn't exist yet, so every result counts as new and the baseline is created.
- **Every later run:** prints only subdomains that weren't in the baseline, then saves the full current results as the new baseline.
- The baseline file is always saved as JSON, even when stdout uses `-f plain` or `-f csv`.

Put that in a cron job, and any output means something new appeared.

A few details:
- Only the sections a command actually ran are compared. `rangus subdomains --diff` never reports saved emails as gone.
- In `recon`, if a module fails or is blocked, its results from the baseline are carried over into the saved report (with a note). That way the next run doesn't report them all as new again.
- "Gone" can mean a host really disappeared, or that a source was down or rate-limited on this run. Treat it as a hint, not a fact.
- A `--diff` file for a different target, or one that isn't a rangus JSON report, is rejected with exit code 1.

### Exit codes

| Code | Meaning                                                         |
|------|-----------------------------------------------------------------|
| 0    | Success (including "no results")                                |
| 1    | Error (e.g. invalid domain) or bad `--diff` file                |
| 2    | `emails`: the search engine blocked the run before any results  |

---

## How it works

**Emails.** `rangus` builds a short list of dorks (`site:example.com "@example.com"`, `site:example.com filetype:pdf ...`, and so on) and sends them to DuckDuckGo's HTML endpoint with a randomized 2–5 second delay between queries. DuckDuckGo is used instead of Google because it tolerates light automated use better. Each page is checked for a bot challenge first. If the run is blocked before finding anything, it stops and says so instead of reporting a false "no results". Emails are pulled out of the HTML (handling search-term highlighting, HTML entities and simple `[at]`/`[dot]` obfuscation) and kept only if they belong to the target domain or its subdomains. Use `--debug DIR` to save every raw results page for inspection.

**Subdomains.** crt.sh (Certificate Transparency logs) and HackerTarget's hostsearch are queried, wildcard entries are normalized, names outside the target are dropped, and the results are merged.

Custom dork templates can be set in `rangus.core.config.Settings.dork_templates`.

---

## Design principles

1. **Passive only.** Never send traffic that could be considered active reconnaissance against the target. All requests go to third-party sources (search engines, CT logs), never to the target itself.
2. **Usable daily.** Clean CLI, sensible defaults, machine-readable output, pipe-friendly stdout.
3. **Transparent.** Every dork and data source is documented and configurable.
4. **Ethical by default.** Clear warnings, rate limiting, and documentation of legal considerations.
5. **Well engineered.** Modular architecture, type hints, tests that never touch the network.

---

## Project structure

```
rangus/
├── src/rangus/
│   ├── __init__.py
│   ├── __main__.py          # python -m rangus
│   ├── cli.py               # Typer CLI: emails / subdomains / recon
│   ├── core/
│   │   ├── models.py        # Pydantic models: EmailResult, SubdomainResult, ReconReport
│   │   └── config.py        # Settings & defaults (delays, proxy, dork templates)
│   ├── modules/
│   │   ├── emails.py        # Dork-based email discovery (DuckDuckGo)
│   │   └── subdomains.py    # crt.sh + HackerTarget subdomain discovery
│   └── utils/
│       ├── dorks.py         # Dork templates & query builder
│       ├── email_extract.py # Email extraction from search-result HTML
│       ├── http.py          # Shared HTTP client (retries, headers, proxy)
│       ├── rate_limit.py    # Polite pacing
│       ├── output.py        # Table / JSON / CSV / plain formatters
│       └── diff.py          # --diff baseline loading and comparison
├── tests/                   # pytest; all network calls are stubbed
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Development

```bash
pip install -e ".[dev]"
pytest          # unit + CLI tests, no network needed
ruff check src tests
mypy src
```

---

## Ethical & legal notes

- This tool uses only publicly available information and search-engine results.
- Automated searching can still trigger rate limits or CAPTCHAs. The tool is designed to be polite and to stop when it is blocked.
- Always make sure you have authorization (or are operating within legal OSINT boundaries) before using results against any organization.
- Do not use this tool to harass, spam, or violate terms of service.

The author is not responsible for misuse.

---

## License

MIT (see LICENSE)