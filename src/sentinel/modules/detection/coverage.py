"""Says openly what SENTINEL does not find, so nobody trusts a quiet result too much."""

MISSED = (
    ("No finding is not proof of safety", "SENTINEL only sees what was logged or captured. If a system did not record an action, no tool can find it there."),
    ("Logging that is off by default", "Windows does not record command lines, PowerShell scripts, or file access unless you turn that on. Sysmon shows much more."),
    ("Memory", "Malware that only lives in memory needs other tools, such as Volatility."),
    ("Most malware files", "The check of a computer or folder flags known malware and a few clear signs. It is not an antivirus: new malware can pass, and nothing is removed."),
    ("Encrypted traffic", "In HTTPS and SSH traffic, SENTINEL sees who talked, when, and how much, but not what was said."),
    ("Attacks that look like normal work", "A stolen password used at the usual hour from the usual place, or an administrator who misuses their rights, leaves few traces."),
    ("Discovery and copying files", "Listing users, shares, and files, and copying them inside the network, looks like everyday administration. Many cases are not reported."),
    ("New or rare techniques", "Rules describe known behaviour. The community rules add many more; download them on the Rules tab."),
    ("Learning needs history", "Logins at unusual hours or from new networks are only reported for users with at least 20 logins on 5 days in the same log."),
)
