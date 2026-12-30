# How well SENTINEL detects, and what it misses

## Attack recordings

[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) has 279 Windows recordings, most of them of one technique in a few events. The table shows how many each tool flagged. Hayabusa 4.7.0 and Chainsaw 2.18.3 ran with the rules they are released with.

| Recordings flagged | Any severity | Medium or higher | High or critical |
|---|---|---|---|
| **121 held back while SENTINEL's rules were written** | | | |
| SENTINEL, built-in rules | 61% | 60% | 47% |
| **SENTINEL with community rules** | **88%** | **84%** | **71%** |
| Hayabusa | 87% | 83% | 64% |
| Chainsaw | 79% | 78% | 60% |
| **All 279** | | | |
| SENTINEL, built-in rules | 76% | 75% | 61% |
| **SENTINEL with community rules** | **92%** | **89%** | **77%** |
| Hayabusa | 84% | 79% | 60% |
| Chainsaw | 76% | 73% | 57% |

The community rules are over 3,000 free rules of the Sigma and Hayabusa projects, which SENTINEL downloads on first start. With them, it finds about as much as Hayabusa on the recordings held back, and marks more of them as high or critical. Much of that is the work of the people who write those rules. "Any severity" leaves out events that a tool only calls informational.

Read this with care:

- The other 158 recordings were used to write SENTINEL's rules, so the held-back group is the fair test. Its files are not looked at, but its rate has been checked after each round of work.
- The recordings are public, so the authors of the other rules may have used them too.
- "Flagged" means that a tool reported something in the file, not that it named the right technique.

## False alarms

The logs of three clean computers, from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), show how much a tool reports when there was no attack. All events were read. The table counts high and critical alerts, and in brackets how many different rules raised them.

| Clean computer | Events read by SENTINEL | SENTINEL with community rules | Hayabusa | Chainsaw |
|---|---|---|---|---|
| Windows 7 | 130,028 | 12 (11) | 25 (7) | 7 (2) |
| Windows Server 2022 | 242,133 | 6 (6) | 7 (4) | 7 (5) |
| Windows 10 | 784,156 | 19 (13) | 43 (7) | 292 (8) |

SENTINEL joins repeated events into one finding, which keeps its number low, so compare the numbers in brackets too. Several of its findings are real changes that happen to be harmless here, such as a cleared log or a new administrator. It also reports medium and low findings, 224 on these three computers together; filter by severity to start with the serious ones.

These computers record little of what Sysmon can show, so expect more false alarms where Sysmon is installed. SENTINEL's own rules were adjusted after looking at these logs.

## By type of attack

How many of the 279 recordings SENTINEL flags. This includes the ones used to write its rules, so expect less on new attacks.

| Type | Recordings | Built-in rules | With community rules |
|---|---|---|---|
| Privilege escalation | 66 | 54 | 66 |
| Lateral movement | 47 | 35 | 40 |
| Credential access | 39 | 30 | 37 |
| Defense evasion | 36 | 25 | 32 |
| Execution | 34 | 28 | 32 |
| Persistence | 22 | 14 | 20 |
| Discovery | 11 | 6 | 8 |
| Command and control | 7 | 5 | 5 |
| Malware and other | 17 | 14 | 16 |

The weakest types are discovery, command and control, and lateral movement.

## What it misses

- **Actions that were not logged.** Windows does not record command lines, PowerShell scripts, or file access unless you turn that on. No finding is not proof of safety.
- **Memory.** Malware that only lives in memory needs other tools, such as Volatility.
- **Most malware files.** The check of a computer or folder flags files on known-malware lists and a few clear signs, such as a program disguised as a document. It is not an antivirus: new malware can pass, and nothing is removed.
- **A computer that is already under control.** An attacker with administrator rights can hide programs and files from every check that runs on that computer.
- **What visitors send to a website.** Web server logs hold addresses, not the content of forms.
- **Encrypted traffic.** SENTINEL sees who talked, when, and how much, but not what was said.
- **Attacks that look like normal work.** A stolen password used at the usual hour from the usual place leaves few traces. So does copying files inside the network, or listing users and shares.
- **Short histories.** Unusual logins are reported only for users with at least 20 logins on 5 days in the same log. Unusual programs need 200 program starts on 5 days.
- **Linux attacks have no such test yet.** The Linux and web rules are checked with made-up attacks and ordinary public logs, not with a large set of recorded attacks.

## Which tool when

Hayabusa and Chainsaw are made for searching many Windows event logs quickly from the command line. SENTINEL also reads Linux, web server, and network evidence, joins findings into one story, explains them, and suggests what to do. They work well together.
