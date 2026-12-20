# Security

AI Red vs Blue Arena is a **simulation**. It does not attack, scan, or connect to any real system.

- No network calls at runtime; the demo is fully static.
- No credentials, tokens, or API keys anywhere in the repository.
- All indicators use RFC 5737 documentation IP ranges and RFC 2606 reserved domains.
- Sigma rules are generated as text for learning and tuning; review and baseline them before any production use.
- Containment actions are recommendations inside the simulation, never executed.

If you find a real secret or unsafe content in this repository, please open an issue.
