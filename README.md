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

## Check your own computer or server

In the desktop app, choose **Check this computer**. SENTINEL looks at running programs, everything that starts by itself, open connections, accounts, protection settings, recent downloads, website folders, and the logs of the last 7 days, including Apache, nginx, and IIS. Choose **Remember as clean** on a computer you trust, and later checks also report what has changed. Nothing on the computer is changed.

A server without a desktop can be checked from a terminal. On Linux:

```sh
sudo "$(command -v sentinel)" --check-computer --report report.html
```

On Windows, in a PowerShell window that runs as administrator (without the setup file, the command is `sentinel`):

```powershell
& "$env:LOCALAPPDATA\Programs\SENTINEL\sentinel-cli.exe" --check-computer --report report.html
```

It also flags files that are probably malware, by comparing their hashes with known-malware lists and by looking for signs such as a program disguised as a document. It is not an antivirus and removes nothing.

## Try it in a minute

Open the [web app](https://mabddev.github.io/sentinel/app/), or install SENTINEL, and choose **Try the demo**. It creates harmless sample logs and a capture of a staged attack, then shows what it finds. To check your own files, drop them on the window.

## Features

The web app has the detections, attack story, event search, network view, and reports. It runs entirely in your browser, so files stay on your computer. The desktop app has everything:

| | |
|---|---|
| **Detections** | 46 built-in rules for logs and captures: brute force, web attacks, password theft, code injection, stolen administrator rights, reverse shells, port scans, beaconing, DNS tunnelling, and more. Over 3,000 free rules of the [Sigma](https://github.com/SigmaHQ/sigma) and [Hayabusa](https://github.com/Yamato-Security/hayabusa-rules) projects are added on first start. Each finding says what to do next, with commands for Windows and Linux to check and copy; SENTINEL never runs them. **Explain this** says in plain words what happened, why it matters, and what to do. Write your own rules, and ignore what is normal for you. |
| **Attack story** | Shows one attack step by step on a timeline: who came in, how, and what they did next. |
| **Live Monitor** | Watches this computer's logs or any log file, and alerts you when an attack appears. On Linux it follows the systemd journal, syslog, audit, web server, and login records. |
| **Search** | One box (Ctrl+K) finds an address, user, file, or domain in findings, events, and captures. Filters understand `user:root -cron after:2026-01-15`, and you can save them. In the lists of findings and events you can also type a question, such as "who failed to log in yesterday?". |
| **Log Analyzer** | Reads Windows event logs (`.evtx` and XML), syslog, the systemd journal, `auditd`, `wtmp` and `btmp` login records, Apache, nginx, IIS, Windows firewall, and Zeek logs, JSON, CSV, and plain text, also compressed (`.gz`, `.xz`, `.bz2`), plus Suricata alerts (`eve.json`) and Nmap results (`-oX`), piece by piece so that large files fit. A reader written in Rust makes this several times faster. Lists who logged in from where, and shows text hidden in Base64. |
| **Network Forensics** | Built-in PCAP and PCAPNG reader for conversations, DNS, web requests, and TLS server names. |
| **AI Assistant** | Reads your findings, logs, and captures to answer questions, and opens the right page for you. It can also explain a finding, sum up a check, or write a search. Works with OpenAI, Google Gemini, Anthropic Claude, or Ollama on your own computer. You can add any other service with an OpenAI-compatible address. |
| **Threat Intelligence** | Look up any address, domain, link, or file hash without an account. Paste text to pull out the addresses, domains, and hashes in it, with the likely hash format. Tor relays and five threat lists are downloaded for you and compared with your evidence. VirusTotal works with your own key. |
| **Investigations** | Groups related findings, builds a timeline, and exports HTML, PDF, or JSON reports with your notes. **Verify evidence** checks by SHA-256 that no file has changed, and a record that shows tampering lists what was done. |
| **Configuration Builder** | Creates firewall and SSH configurations, with a preview, backup, and rollback. |

| Attack story | Dashboard |
|---|---|
| ![Timeline that shows one attack step by step](docs/images/attack-story.png) | ![Dashboard with the most serious findings and charts](docs/images/dashboard.png) |

## How well does it detect?

SENTINEL was tested on public recordings of real attack techniques that were held back while its rules were written:

| Tool | Attack recordings flagged, of 121 | As high or critical |
|---|---|---|
| **SENTINEL with community rules** (added on first start) | **89%** | **73%** |
| Hayabusa | 87% | 64% |
| Chainsaw | 79% | 60% |
| SENTINEL with only its own rules | 69% | 52% |

On three clean Windows computers with 1.16 million events, SENTINEL reported 38 high or critical findings, Hayabusa 75 alerts, and Chainsaw 306. SENTINEL joins repeated events into one finding, which keeps its number low. A finding is a lead to check, not proof.

The recordings are from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES). They cover Windows only, and most show a single technique in a few events, so expect different numbers on your own logs. [All results, how they were measured, and what SENTINEL misses](docs/DETECTION.md).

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
| A provider you add | The variable you choose |

## Privacy and safety

- Evidence files are only read, never changed.
- SENTINEL downloads public threat lists and rules. You can turn that off in Settings.
- A lookup sends only the value you look up. VirusTotal and AI questions are sent only after you tick a consent box.
- The AI sees labels such as `IP-1` in place of addresses and names, unless you turn that off. Passwords and keys it recognizes are always hidden.
- The AI assistant asks before opening a new file. It can fill in a lookup, but only you can start it.
- Files are never uploaded to VirusTotal, only their SHA-256.
- **Check this computer** sends the SHA-1 hashes of unknown programs, never the files or their names, to the [Malware Hash Registry](https://www.team-cymru.com/mhr) of Team Cymru. You can turn that off in Settings, or with `--no-lookups`, which a check with `sudo` needs because it uses the settings of root.
- API keys are never written to disk.
- Commands for the next steps are only shown. Check them before you run one.
- Findings are leads to check, not proof of an attack.

## Development

```sh
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

The code is in `src/sentinel`: `gui` for the pages, `modules` for parsing, detection, and integrations, and `core` for storage, settings, and background jobs. `reader` is the fast log reader in Rust; `pip install ./reader` builds it, and everything works without it. See [CONTRIBUTING.md](CONTRIBUTING.md) to take part, [SECURITY.md](SECURITY.md) to report a vulnerability, and [CHANGELOG.md](CHANGELOG.md) for what has changed.

## License

[MIT](LICENSE)
