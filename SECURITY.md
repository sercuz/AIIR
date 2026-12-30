# Security policy

The training lab stays local. Only the dedicated Edge routes described in sensor/README.md are designed for external exposure through a trusted proxy. Report security issues privately via the repository Security tab if private reporting is enabled. If unavailable, request a private channel from the maintainer without publishing details. Include affected version, impact and synthetic reproduction steps only.

Do not expose the development server, forward ports or use real credentials. Other local processes can reach it. Use a disposable single-user environment. Protect the state directory, key, exports and browser history. The keyed audit chain detects edits under an intact key but cannot establish completeness after truncation. Report exports are snapshots. The database has no retention limit. See docs/field-guide.md for recovery.
