<div align="center">

<img src="src/sentinel/gui/assets/sentinel.png" width="96" alt="">

# SENTINEL

**Find suspicious activity in logs and network captures, on your own computer.**

[![CI](https://github.com/mabddev/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/mabddev/sentinel/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#install)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

![Detections page listing attacks found in the demo evidence](docs/images/detections.png)

</div>

SENTINEL is a desktop app for security analysis. Open a log or packet capture and it is scanned for attacks straight away, with each finding tied to its evidence and a MITRE ATT&CK technique. Analysis runs offline. Nothing is sent to an outside service unless you ask for it.

## Try it in a minute

Install SENTINEL, open **Detections**, and choose **Load demo evidence**. It creates harmless sample logs and a capture of a staged attack, then shows what it finds.

## Features

| | |
|---|---|
| **Detections** | 26 rules for logs and captures: brute force, web attacks, reverse shells, port scans, beaconing, DNS tunnelling, and more. Filter, review, export to CSV, and adjust the sensitivity. |
| **Log Analyzer** | Reads JSON, CSV, syslog, plain text, Windows Event XML, and `.gz` files, plus `.evtx` with the optional `python-evtx` package. Every file is recorded with its SHA-256. |
| **Network Forensics** | Built-in PCAP and PCAPNG reader for conversations, DNS, web requests, and TLS server names. |
| **AI Assistant** | Reads your findings, logs, captures, and tool results to answer questions, and opens the right page for you. Works with OpenAI, Google Gemini, Anthropic Claude, Groq, Mistral, DeepSeek, OpenRouter, or fully offline with Ollama and LM Studio. |
| **Threat Intelligence** | VirusTotal lookups for IP addresses, domains, links, and file hashes, one or many at a time. Offline matching against your own indicator and Tor relay lists. |
| **Tool Center** | Forms for 25 command-line tools such as Nmap, TShark, YARA, Suricata, and Volatility. Save presets, options, and favorites, or add your own tools. |
| **Investigations** | Groups related findings, builds a timeline, and exports HTML, PDF, or JSON reports. |
| **Hash Intelligence** | Identifies hash formats and runs authorized Hashcat audits. |
| **Configuration Builder** | Creates firewall and SSH configurations, with a preview, backup, and rollback. |

| Dashboard | Tool Center |
|---|---|
| ![Dashboard with counts and the most serious findings](docs/images/dashboard.png) | ![Tool Center with a tool form and its results](docs/images/tool-center.png) |

## Install

You need [Python 3.9 or newer](https://www.python.org/downloads/). SENTINEL is installed in its own environment, without administrator rights.

```sh
git clone https://github.com/mabddev/sentinel.git
cd sentinel
```

**Windows:** double-click `install.bat`, or run `.\install.ps1` in PowerShell. SENTINEL then appears in the Start menu.

**Linux and macOS:** run `./install.sh`. On Linux, SENTINEL also appears in the application menu.

You can also start it from a new terminal with `sentinel`. To remove it, run the installer again with `-Uninstall` on Windows or `--uninstall` elsewhere; your data is kept.

## API keys

VirusTotal and cloud AI providers need your own key. Paste it into the app, which forgets it when closed, or set an environment variable to keep it:

| Service | Variable |
|---|---|
| VirusTotal | `SENTINEL_VT_KEY` |
| OpenAI or compatible | `SENTINEL_OPENAI_KEY` |
| Google Gemini | `GEMINI_API_KEY` |
| Anthropic Claude | `ANTHROPIC_API_KEY` |
| Groq, Mistral, DeepSeek, OpenRouter | `GROQ_API_KEY`, `MISTRAL_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY` |

## Privacy and safety

- Evidence files are only read, never changed.
- Lookups and AI questions are sent only after you tick a consent box. IP addresses, names, and secrets are hidden from the AI unless you turn that off.
- The AI assistant asks before opening a new file. It can fill in a tool or a lookup, but only you can start it.
- Files are never uploaded to VirusTotal, only their SHA-256.
- API keys are never written to disk.
- Findings are leads to check, not proof of an attack. Only scan systems you are authorized to test.

## Development

```sh
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

The code is in `src/sentinel`: `gui` for the pages, `modules` for parsing, detection, and integrations, and `core` for storage, settings, and background jobs. See [CONTRIBUTING.md](CONTRIBUTING.md) to take part, [SECURITY.md](SECURITY.md) to report a vulnerability, and [CHANGELOG.md](CHANGELOG.md) for what has changed.

## License

[MIT](LICENSE)
