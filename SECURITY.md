# Security notes

This tool detects selected suspicious patterns. A pass is not proof of safety,
and a finding is not proof of malicious intent. New obfuscation techniques,
different launch mechanisms, symlinks, submodules, LFS objects, and compromised
toolchains can fall outside the inspection scope.

If you find a suspected infection, preserve evidence privately. Do not open the
project in an auto-running editor, install its dependencies, run its tests, or
execute/decode its payload with dynamic evaluation. A known-clean copy of this
scanner can inspect Git objects without checking out proposed files.

For tool bugs, provide a minimal **inert** reproduction. Never post credentials,
private repository names, personal details, full audit logs, or executable
malware in public issues. Use the hosting provider's private vulnerability
reporting if it is enabled; otherwise report the generic bug without sensitive
evidence. This project is not an incident-response inbox.

Code similarity, commit author text, domains, and accounts are investigative
leads. They do not establish the real-world identity of an attacker. Accounts
and infrastructure may belong to victims. Use authorized audit/security logs
and corroborated evidence with the provider or an incident-response team.
