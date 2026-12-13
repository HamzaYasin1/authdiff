# Security Policy & Authorized Use

## Authorized Testing Only
`authdiff` is built for developers, security engineers, and authorized penetration testers to verify authorization boundaries on **applications they own or have explicit written permission to test**.

Do **not** run `authdiff` against third-party websites, banks, or APIs without explicit authorization or an active Bug Bounty / Vulnerability Disclosure Policy (VDP) whose scope covers automated replay testing.

## Reporting a Vulnerability in AuthDiff
If you discover a security issue in `authdiff` itself (for example, credential leakage in logs/reports or parser vulnerabilities):

1. Do **not** open a public GitHub issue with exploit details.
2. Report it privately using GitHub Private Vulnerability Reporting (Security Advisories) on the repository.
3. Include reproduction steps and affected version. We aim to acknowledge reports within 48 hours.
