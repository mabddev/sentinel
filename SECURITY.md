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
- API keys are never persisted in `settings.json` and AI features require explicit consent before sending references.
