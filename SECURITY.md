# Security Policy

## Reporting a Vulnerability

Because **Krait** operates with elevated system privileges (`kraitd`) and parses untrusted binaries, archives, and live process memory, we take security reports very seriously.

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (Security tab → *Report a vulnerability*).

When submitting a report, please include:
* Affected component (`krait-engine`, `kraitd`, `krait-ipc`, `krait-platform`, `app`, or signature updater)
* Target operating system and architecture (Windows / macOS / Linux)
* Step-by-step reproduction details or proof-of-concept
* Potential impact (e.g., privilege escalation, IPC bypass, parser crash/DoS, quarantine escape)

### Response Targets
* **Acknowledgment:** within 72 hours
* **Triage & Assessment:** within 7 days
* **Coordinated Disclosure:** once a fix and release are available

---

## Reporting False Positives or Missed Threats

* **False Positives:** Please use the **False Positive Report** issue template and include the file's `SHA-256` hash, triggered rule/evidence items, and vendor/download source. **Never upload live malware samples directly to public issues.**
* **Detection Rule Suggestions:** Open a Feature Request or Pull Request referencing benign test fixtures or public threat-intelligence hashes (e.g., MalwareBazaar).
