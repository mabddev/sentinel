# Security Policy

## Reporting a vulnerability
If you discover a security issue in SENTINEL (for example, unsafe configuration application, XSS in exported HTML reports, or accidental secret exposure), please report it privately rather than opening a public issue with exploit details.

- Use GitHub **Security Advisories** ("Report a vulnerability") on https://github.com/mabddev/sentinel/security/advisories.
- Include the affected version (`sentinel --version`), platform, and a minimal synthetic reproduction.

## Security design commitments
- Original evidence files are opened read-only and never modified.
- Configuration changes always preview, validate, back up existing files, and require explicit confirmation.
- Exported HTML reports escape dynamic content.
- API keys are kept in memory or read from environment variables, never written to disk, and not passed to other programs.
- VirusTotal lookups and AI requests require explicit consent.
- Checking this computer sends SHA-1 hashes of unknown programs to Team Cymru, unless this is turned off. Files and their names are never sent. The check only reads and removes nothing.
- Suggested commands are never run. Values from logs are put into them only if they are valid addresses or plain account names.
- The activity record is chained with SHA-256, so changed or removed entries show. Someone who can write to the database could rebuild the whole chain, so keep an exported report as well.
- The AI assistant treats evidence as untrusted. It can read imported data and open pages, but it asks before importing a file and cannot start lookups.
