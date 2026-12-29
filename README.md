<div align="center">

<img src="src/sentinel/gui/assets/sentinel.png" width="96" alt="">

# SENTINEL

**Find attacks in logs, network traffic, and your running computer, and see how they happened.**

[![CI](https://github.com/mabddev/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/mabddev/sentinel/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#install)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**[Open the web app](https://mabddev.github.io/sentinel/app/)** · [Website](https://mabddev.github.io/sentinel/) · [Install the desktop app](#install)

![Detections page listing attacks found in the demo evidence](docs/images/detections.png)

</div>

SENTINEL is an app for security analysis, complete on your computer or in your browser. Open a log or packet capture and it is scanned for attacks straight away, with each finding tied to its evidence and a MITRE ATT&CK technique. Related findings are joined into one attack story, from the first scan to the last step.

## Try it in a minute

Open the [web app](https://mabddev.github.io/sentinel/app/), or install SENTINEL, and choose **Try the demo**. It creates harmless sample logs and a capture of a staged attack, then shows what it finds. To check your own files, drop them on the window.

## Features

The web app has the detections, attack story, event search, network view, and reports. It runs entirely in your browser, so files stay on your computer. The desktop app has everything:

| | |
|---|---|
| **Detections** | 39 built-in rules for logs and captures: brute force, web attacks, password theft, code injection, stolen administrator rights, reverse shells, port scans, beaconing, DNS tunnelling, and more. Over 1,000 [Sigma](https://github.com/SigmaHQ/sigma) rules are added on first start. Write your own rules, and ignore what is normal for you. |
| **Attack story** | Shows one attack step by step on a timeline: who came in, how, and what they did next. |
| **Live Monitor** | Watches this computer's event logs or any log file, and alerts you when an attack appears. |
| **Log Analyzer** | Reads Windows event logs (`.evtx` and XML), syslog, web server logs, JSON, CSV, plain text, and `.gz` files, piece by piece so that large files fit. Every file is recorded with its SHA-256. |
| **Network Forensics** | Built-in PCAP and PCAPNG reader for conversations, DNS, web requests, and TLS server names. |
| **AI Assistant** | Reads your findings, logs, captures, and tool results to answer questions, and opens the right page for you. Works with OpenAI, Google Gemini, Anthropic Claude, Groq, Mistral, DeepSeek, OpenRouter, or on your own computer with Ollama and LM Studio. |
| **Threat Intelligence** | Look up any address, domain, link, or file hash without an account. Paste text to pull out the addresses, domains, and hashes in it, with the likely hash format. Tor relays and five threat lists are downloaded for you and compared with your evidence. VirusTotal works with your own key. |
| **Tool Center** | Forms for 25 command-line tools such as Nmap, TShark, YARA, Suricata, Volatility, and Hashcat. Save presets, options, and favorites, or add your own tools. |
| **Investigations** | Groups related findings, builds a timeline, and exports HTML, PDF, or JSON reports. |
| **Configuration Builder** | Creates firewall and SSH configurations, with a preview, backup, and rollback. |

| Attack story | Dashboard |
|---|---|
| ![Timeline that shows one attack step by step](docs/images/attack-story.png) | ![Dashboard with the most serious findings and charts](docs/images/dashboard.png) |

## How well does it detect?

Measured with the current code and the default settings, on public recordings:

| Test | Built-in rules | With Sigma rules |
|---|---|---|
| Attack recordings flagged, of 121 held back while the rules were written | 60% | 72% |
| High or critical alerts on three clean Windows computers | 10 in 174,196 events | 13 in 112,111 events |

The attacks come from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES): 279 recordings, most of them of a single technique in a few events. The clean logs are the Windows 7, Windows 10, and Windows Server 2022 sets of [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), using up to 25,000 events per file for the built-in rules and 12,000 with Sigma. Most of those alerts were real changes, such as a cleared log. One was a false alarm in a built-in rule, which has since been fixed. The recordings held back are not looked at, but the rate has been checked after each round of work. Expect different numbers on your own logs.

## Install

**Windows, without Python:** download the `.msi` file from [Releases](https://github.com/mabddev/sentinel/releases) and open it. Windows may warn that the publisher is unknown, because the file is not signed.

**From source:** you need [Python 3.10 or newer](https://www.python.org/downloads/) (3.9 works too). SENTINEL is installed in its own environment, without administrator rights.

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
- SENTINEL downloads public threat lists and rules. You can turn that off in Settings.
- A lookup sends only the value you look up. VirusTotal and AI questions are sent only after you tick a consent box.
- The AI sees labels such as `IP-1` in place of addresses and names, unless you turn that off. Passwords and keys it recognizes are always hidden.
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
