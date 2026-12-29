# Security Policy

## Reporting a vulnerability
If you discover a security issue in SENTINEL (for example, command injection in a tool adapter, unsafe configuration application, XSS in exported HTML reports, or accidental secret exposure), please report it privately rather than opening a public issue with exploit details.

- Use GitHub **Security Advisories** ("Report a vulnerability") on https://github.com/mabddev/sentinel/security/advisories.
- Include the affected version (`sentinel --version`), platform, and a minimal synthetic reproduction.

## Security design commitments
- Original evidence files are opened read-only and never modified.
- External CLI tool adapters pass argument arrays to `subprocess` without shell interpolation.
- Active scans (Nmap) and password audits (Hashcat) require explicit user authorization.
- Hash audit plaintexts are redacted by default.
- Configuration changes always preview, validate, back up existing files, and require explicit confirmation.
- Exported HTML reports escape dynamic content.
- API keys are kept in memory or read from environment variables, never written to disk, and not passed to external tools.
- VirusTotal lookups and AI requests require explicit consent.
- The AI assistant treats evidence as untrusted. It can read imported data and open pages, but it asks before importing a file and cannot start tools or lookups.
