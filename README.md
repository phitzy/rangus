# rangus

**Passive reconnaissance tool for email discovery and supporting OSINT data.**

Inspired by tools like DNSDumpster, `rangus` focuses on *passive-only* techniques that are useful in day-to-day security work: email discovery from certificate logs, archived pages and (Google) dorking, subdomain discovery, and clean structured output. No active scanning, no intrusive probes.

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
| Emails          | CT-log identities + Wayback-archived contact pages + DuckDuckGo dorks; manual Google dorking via `--show-dorks` / `--import` | Working  |
| Subdomains      | 5 keyless sources (crt.sh, CertSpotter, HackerTarget, subdomain.center, urlscan.io) + 4 optional keyed ones, queried in parallel and deduped | Working  |
| Full recon      | Both modules in one run, one report                                  | Working  |
| Output formats  | Terminal table, JSON, CSV, plain (one result per line)               | Working  |
| Diff mode       | Show only what's new since an earlier report (monitoring)            | Working  |
| Monitor         | Scheduled multi-target recon from a TOML config, optional webhook    | Working  |
| Rate limiting   | Randomized polite delay between search requests                      | Working  |
| API keys        | Optional extra sources (VirusTotal, SecurityTrails, Chaos, OTX, Hunter.io, urlscan.io); keys kept in the OS credential store | Working  |
| Proxy support   | Optional HTTP proxy via `Settings.proxy`                             | Config only (no CLI flag yet) |

**Planned:** a `dns` module (live/stale hosts, mail security records), Wayback Machine URLs, first/last-seen dates for subdomains, and CLI flags for proxy and delay settings.

---

## Install

```bash
git clone https://github.com/phitzy/rangus rangus
cd rangus
pip install -e .            # or: pip install -e ".[dev]" for tests and linters
```

Requires Python 3.12+.

---

## Usage

```bash
# Emails for a domain (terminal table)
rangus emails example.com

# Google dorking by hand: print Google links, save the result pages, extract
rangus emails example.com --show-dorks
rangus emails example.com --import saved-pages/

# Subdomains only
rangus subdomains example.com

# Everything, saved as a JSON report
rangus recon example.com -o report.json

# Check rangus's version
rangus --version
```

### Short names and flags

Each command has short aliases, and the most common options have one-letter flags:

| Command      | Aliases    |     | Option          | Short |
|--------------|------------|-----|-----------------|-------|
| `recon`      | `r`        |     | `--json`        | `-j`  |
| `subdomains` | `s`, `sub` |     | `--diff`        | `-d`  |
| `emails`     | `e`, `em`  |     | `--max-dorks`   | `-n`  |
| `monitor`    | `m`        |     | `--show-dorks`  | `-s`  |

```bash
rangus s example.com -j -d state.json -o state.json
rangus e example.com -s
```

Domains are normalized, so `Example.com.`, `https://example.com/about` and `example.com` all mean the same target.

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
- If every subdomain source fails, `subdomains` exits with code 1 instead of saving an empty baseline (in `recon`, the previous subdomains are carried over).

### Scheduled monitoring with `rangus monitor`

`rangus monitor` runs recon over a list of targets from a TOML file and shows **only what's new** for each one. Every target keeps its own baseline in `state_dir`.

```bash
rangus monitor --init               # write a commented starter ./rangus.toml
rangus monitor                      # run every target in ./rangus.toml once
rangus monitor ~/recon/clients.toml # or point it at any other config file
```

```toml
[defaults]
modules   = ["subdomains"]     # "subdomains" and/or "emails" (emails get blocked faster)
state_dir = "~/.rangus/state"  # relative paths are resolved against the config's folder
webhook   = ""                 # optional Discord / Slack webhook URL
limit     = 40
max_dorks = 3

[[target]]
domain = "example.com"

[[target]]
domain    = "example.org"
modules   = ["subdomains", "emails"]   # any [defaults] key except state_dir can be overridden
webhook   = "https://discord.com/api/webhooks/..."
```

- New results go to stdout in any `--format` (`plain` for piping, `json` gives one report per target), and the per-target summaries go to stderr.
- A target that fails (a source is down, or its state file is broken) is reported but doesn't stop the other targets. A module that failed keeps its previous results, so an outage never makes everything look new on the next run.
- **Webhook:** posts a short message when a target has new results. The first run posts a single "started monitoring" message instead of listing everything.
- `--exit-code` exits with `3` when something new was found, for scripts that act on changes.
- Unknown keys in the config (typos like `limt`) are rejected, not ignored.

**Scheduling** is left to the OS, so rangus never needs to keep a process running in the background:

```bash
# cron: every 6 hours
0 */6 * * * rangus monitor ~/rangus.toml -f plain -q >> ~/rangus-new.txt

# Windows Task Scheduler: every 6 hours
schtasks /create /sc hourly /mo 6 /tn rangus /tr "rangus monitor C:
angus
angus.toml -q"
```

You can also use `--every 6h` (also `30m`, `1d`, or plain seconds; minimum 60s) to keep it running in the foreground. The config is re-read before each run, so you can add targets without restarting.

### Optional API keys

Everything works without keys. Adding a key switches on an extra source; sources without a key are skipped automatically (and listed as such in the progress output).

| Service          | Adds                          | Free tier (as of writing) |
|------------------|-------------------------------|---------------------------|
| `virustotal`     | Subdomains                    | Yes, 4 requests/min       |
| `securitytrails` | Subdomains                    | Limited                   |
| `chaos`          | Subdomains (ProjectDiscovery) | Yes                       |
| `otx`            | Subdomains (passive DNS)      | Yes                       |
| `urlscan`        | Higher urlscan.io rate limits | Yes (works without a key too) |
| `hunter`         | Emails (Hunter.io)            | Yes, 10 results per search |

```bash
rangus keys list                  # what's configured, where it comes from (masked), sign-up links
rangus keys set virustotal        # prompts for the key; input is hidden
rangus keys delete virustotal
```

**How keys are kept safe:**
- `rangus keys set` stores the key in your **OS credential store** (Windows Credential Manager, macOS Keychain, Secret Service on Linux), encrypted for your user account. It never writes keys to a plain file.
- Keys are never accepted as command-line arguments, where they would end up in shell history and process lists. Use the hidden prompt, or `--stdin` from a script: `vault read ... | rangus keys set chaos --stdin`.
- Keys are sent in request headers, not URLs, and anything key-like in an error message (`?api_key=...`) is masked before it's printed or saved in a report.
- Keys are only ever shown masked (`••••abcd`).

**Other ways to provide a key** (looked up in this order; the first one found wins):
1. An environment variable, `RANGUS_<SERVICE>_KEY` (for example `RANGUS_VIRUSTOTAL_KEY`). Good for CI and servers without a credential store.
2. The `[keys]` table of a `monitor` config, for that run only. Use `"env:VARIABLE"` to read the key from the environment, so the secret stays out of the file:
   ```toml
   [keys]
   virustotal = "env:VT_API_KEY"
   ```
   A plain-text key also works there, but then anyone who can read the file can read the key.
3. The OS credential store (`rangus keys set`).

### Exit codes

| Code | Meaning                                                         |
|------|-----------------------------------------------------------------|
| 0    | Success (including "no results")                                |
| 1    | Error (e.g. invalid domain, every subdomain source down, `-o` not writable) or bad `--diff` file |
| 2    | `emails`: nothing found by any source and DuckDuckGo was blocked |
| 3    | `monitor --exit-code`: something new was found                  |

---

## How it works

**Emails.** Three automatic sources, all passive and keyless. When two sources find the same address, it's credited to the first one in this order:

| Source       | What it reads | Notes |
|--------------|---------------|-------|
| `certs`      | Email identities on Certificate Transparency certificates (crt.sh) | Shares the crt.sh download with the subdomain module, so `recon` fetches it once |
| `wayback`    | The newest archived copy of ~20 contact-type pages (`/contact`, `/about`, `/team`, `/people`, `/privacy`, `security.txt`, ...) | Read from the Wayback Machine, never from the target. Each result's `url` is the snapshot |
| `duckduckgo` | The dorks below, against DuckDuckGo's HTML endpoint | Runs last and only until `--limit` is reached. DuckDuckGo often answers with a CAPTCHA; that's detected and reported, never treated as "no results" |

Pick sources with `--sources certs,wayback` (default: all three). If everything comes back empty *and* DuckDuckGo was blocked, the command exits with code 2 rather than claiming there are no emails.

**Google dorking.** Automated Google searching isn't viable: plain HTTP requests get a block page, automated queries break Google's terms, and the official Custom Search JSON API is closed to new customers and shuts down on 1 January 2027. So rangus does the parts a browser can't:

1. `rangus emails example.com --show-dorks` prints each dork with a ready-to-click Google link, including Google-only dorks (`intext:`, `intitle:`, `OR` groups, GitHub / Pastebin).
2. Open the links in your browser and save each results page (Ctrl+S, "Webpage, Complete" or "Single File") into one folder.
3. `rangus emails example.com --import that-folder/` extracts the addresses (`.html`, `.htm`, `.mhtml`, `.mht`, `.txt`; folders are searched recursively). Pages recognized as Google results are tagged `source=google` with the query as `dork`.

Every source uses the same extractor. It rejoins addresses split by search-term highlighting (`jane@<em>example</em>.com`), decodes HTML entities, undoes simple `[at]`/`[dot]` obfuscation, catches addresses that only appear in `mailto:` links, and keeps only addresses on the target domain or its subdomains. Use `--debug DIR` to save every raw DuckDuckGo page for inspection.

**Subdomains.** Five keyless sources are queried at the same time: crt.sh and CertSpotter (two independent views of the Certificate Transparency logs), HackerTarget's hostsearch (DNS data), subdomain.center (an aggregated dataset) and urlscan.io (hosts seen in public website scans). Wildcard entries are normalized, anything that isn't a hostname under the target is dropped, and the results are merged. Each subdomain is credited to the first source in that order that found it. Sources with an API key configured (VirusTotal, SecurityTrails, Chaos, AlienVault OTX; see *Optional API keys*) run alongside them and are credited after the keyless ones. A source that is down or rate-limited is skipped, and the run only fails if every source fails.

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
│   ├── cli.py               # Typer CLI: emails / subdomains / recon / monitor
│   ├── monitor.py           # TOML config, per-target baselines, webhook
│   ├── core/
│   │   ├── models.py        # Pydantic models: EmailResult, SubdomainResult, ReconReport
│   │   ├── config.py        # Settings & defaults (delays, proxy, dork templates)
│   │   └── keys.py          # Optional API keys: OS credential store, env vars, config
│   ├── modules/
│   │   ├── emails.py        # Email discovery: CT logs, Wayback, DuckDuckGo, saved Google pages
│   │   ├── recon.py         # Runs several modules into one report (recon + monitor)
│   │   └── subdomains.py    # Subdomain discovery: 5 keyless + 4 optional keyed sources
│   └── utils/
│       ├── domain.py        # Domain normalization & host matching
│       ├── dorks.py         # Dork templates & query builder
│       ├── email_extract.py # Email extraction from search-result HTML
│       ├── saved_pages.py   # Reading browser-saved pages (.html / .mhtml) for --import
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