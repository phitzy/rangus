# rangus

**Passive reconnaissance tool for email discovery and supporting OSINT data.**

Inspired by tools like DNSDumpster, `rangus` focuses on *passive-only* techniques that are useful in day-to-day security work: Google dorking for emails, certificate-transparency subdomain discovery, and clean structured output. No active scanning, no intrusive probes.

Built to be practical while clearly demonstrating OSINT methodology, ethical constraints, and solid software engineering practices.

---

## Why this exists

Most recon tools either:
- Do too much (and cross ethical/legal lines), or
- Are web-only and hard to integrate into workflows.

`rangus` aims for the sweet spot: a focused, scriptable, resume-quality CLI that security practitioners can actually run regularly.

### Core capabilities (v0.1 roadmap)

| Module          | Technique                          | Status   |
|-----------------|------------------------------------|----------|
| Emails          | Google dorks + result parsing      | Planned  |
| Subdomains      | Certificate Transparency (crt.sh)  | Planned  |
| Output          | Rich terminal + JSON/CSV           | Planned  |
| Rate limiting   | Polite request pacing + proxies    | Planned  |
| Deduplication   | Across modules                     | Planned  |

Future ideas (post-v0.1): additional passive sources, basic DNS record enrichment from public data, related domain discovery.

---

## Design principles

1. **Passive only** — never send traffic that could be considered active reconnaissance against the target.
2. **Usable daily** — clean CLI, sensible defaults, machine-readable output.
3. **Transparent** — every dork and data source is documented and configurable.
4. **Ethical by default** — clear warnings, rate limiting, and documentation of legal considerations.
5. **Resume-grade** — modular architecture, type hints, tests, and professional documentation.

---

## Project structure

```
rangus/
├── src/rangus/
│   ├── __init__.py
│   ├── __main__.py          # python -m rangus
│   ├── cli.py               # Typer/Click CLI entrypoint
│   ├── core/
│   │   ├── models.py        # Shared data models (EmailResult, Subdomain, etc.)
│   │   └── config.py        # Configuration & defaults
│   ├── modules/
│   │   ├── emails.py        # Google-dork email harvester
│   │   └── subdomains.py    # Passive subdomain discovery
│   └── utils/
│       ├── dorks.py         # Dork templates & query builders
│       ├── http.py          # Shared HTTP client (retries, headers, proxies)
│       ├── rate_limit.py    # Polite pacing
│       └── output.py        # Terminal + JSON/CSV formatters
├── tests/
├── docs/
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Quick start (once implemented)

```bash
# Install in editable mode
pip install -e .

# Basic email recon
rangus emails example.com

# Subdomains only
rangus subdomains example.com

# Full passive pass + JSON output
rangus recon example.com --json -o results.json
```

---

## Ethical & legal notes

- This tool uses only publicly available information and search-engine results.
- Google dorking can still trigger rate limits or CAPTCHAs; the tool is designed to be polite.
- Always ensure you have authorization (or are operating within legal OSINT boundaries) before using results against any organization.
- Do not use this tool to harass, spam, or violate terms of service.

The author is not responsible for misuse.

---

## Development status

Early skeleton. Core modules and first working email + subdomain collectors are the next milestones.

---

## License

MIT (see LICENSE)
