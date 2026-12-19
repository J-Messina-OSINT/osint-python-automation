# Start Here: Python Automation for OSINT

**Repeatable, OPSEC-safe Python automation for open-source collection, chain-of-custody hashing, indicator hygiene, and structured reporting.**

**Ecosystem:** [Start Here: OSINT](https://github.com/J-Messina-OSINT/osint-start-here) *(Foundations Hub)* | `osint-python-automation` *(Automation Spoke)* | [Slavic OSINT](https://github.com/J-Messina-OSINT/slavic-osint-start-here) *(Language Spoke)* | [Distributed RF OSINT](https://github.com/J-Messina-OSINT/distributed-rf-osint) *(RF/SDR Spoke)* | [Russian Dark-Web CTI](https://github.com/J-Messina-OSINT/ru-darkweb-cti) *(CTI Flagship)*

**Publication:** Long-form walkthroughs and tradecraft essays live on **[Signal & Source](https://jmessinaosint.substack.com/)**.

---

## Why This Repo Exists

Most OSINT tutorials jump straight into brittle web scrapers that hammer targets, leak local DNS, hardcode API keys, and dump messy text files with no timestamps or hashes. This repository teaches **defensive, production-grade scripting habits** built specifically for intelligence analysts:

1. **OPSEC Networking First:** Enforce timeouts, rate limits, jitter, `.env` credential hygiene, and `socks5h://` remote DNS resolution before sending a single request.
2. **Automated Chain of Custody:** Hash every raw artifact (`SHA-256`), stamp it in ISO-8601 UTC, and lock down manifests automatically.
3. **Indicator & Data Hygiene:** Extract, deduplicate, and defang (`hxxp://`, `[.]`) IOCs cleanly so reports never contain live clickable links.
4. **Structured Output:** Turn messy passive lookups and JSONL logs directly into clean BLUF Markdown briefs.

---

## Modules

| Module | Focus | Key Skills |
| :--- | :--- | :--- |
| [`01-opsec-networking/`](./01-opsec-networking) | Transport & Secret Hygiene | Retries, rate limiting, `socks5h://` checks, `.env` loading |
| [`02-evidence-and-hashing/`](./02-evidence-and-hashing) | Evidence Preservation | Automated `SHA-256` manifests, UTC timestamps, immutable captures |
| [`03-parsing-and-ioc-hygiene/`](./03-parsing-and-ioc-hygiene) | Triage & Sanitization | Regex IOC extraction, defanging/refanging, JSONL deduplication |
| [`04-enrichment-and-reporting/`](./04-enrichment-and-reporting) | Passive Lookups & Output | Passive `crt.sh` parsing, automated BLUF Markdown generation |
| [`fixtures/`](./fixtures) | Offline Testing | Synthetic RFC 2606 / RFC 5737 artifacts to run every script locally |

---

## Quick Start

Most scripts rely exclusively on Python 3.10+ standard libraries. Optional networking packages are listed in `requirements.txt`.

```bash
git clone [https://github.com/J-Messina-OSINT/osint-python-automation.git](https://github.com/J-Messina-OSINT/osint-python-automation.git)
cd osint-python-automation
python 03-parsing-and-ioc-hygiene/ioc_defang_extract.py fixtures/sample_raw_notes.txt
```

---

## Operational Boundaries

* **Passive Only:** Scripts are designed for passive lookups, local file processing, and authorized API queries—never active scanning, brute-forcing, or bypassing authentication.
* **No Secrets in Git:** API keys, proxy credentials, and raw operational captures belong in `.env` and `raw_data/` (blocked via `.gitignore`).

---

## License

Released under the [MIT License](./LICENSE).
