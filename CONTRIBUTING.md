# Contributing to Shadow AI Detector

Thank you for your interest in improving Shadow AI Detector. This document covers the process for contributing code, reports, and domain updates.

## Reporting Issues

- **Bugs** — Open an issue with: OS, Python version, steps to reproduce, and relevant log output (redact any hostnames/IPs).
- **Feature requests** — Open an issue with a clear use case. Keep scope narrow — this tool detects shadow AI usage, it is not a general network monitor.

## Adding AI Domains

The curated domain list lives in `config/ai_endpoints.json`. To add a new AI provider:

1. Add the API and console domains to the `"ai_domains"` array.
2. Verify the domain is active and owned by the AI provider (check `whois` and the provider's docs).
3. Open a pull request with the added domains and a link to the provider's official domain documentation.

Guidelines:

- Only add domains for **public AI services** (LLM APIs, chat interfaces, model hosting).
- Do not add generic cloud platforms (AWS, Azure, GCP) unless the subdomain is exclusively AI (e.g., `generativelanguage.googleapis.com` qualifies; `googleapis.com` does not).
- Use the bare registered domain, not subdomains — the suffix-matching logic in `_suffix_match()` catches all subdomains automatically.

## Development Setup

```bash
git clone https://github.com/xplpex/Shadow-AI-Detect.git
cd shadow-ai-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Code Style

- Python 3.11+ — use f-strings, `|` union types, and modern stdlib features where appropriate.
- Follow the existing project patterns: module docstrings, `load_dotenv()` at import time, `os.getenv()` with defaults.
- Keep functions focused. Each module has a single responsibility.
- No type stubs or `py.typed` — this is a runtime tool, not a library.

## Pull Request Process

1. **Branch from main** — use a descriptive name: `feat/deepseek-domains`, `fix/dns-timestamp`.
2. **Test manually** — run the detector and verify your change with real traffic. There is no automated test suite; manual verification is required.
3. **One concern per PR** — mixing domain additions with code changes makes review harder.
4. **No secrets in code** — all configuration goes through `config/.env` or `os.getenv()`. Never hardcode API keys, passwords, or internal hostnames.
5. **Update documentation** — if your PR changes behavior, flags, or the config surface, update `README.md` and `CLAUDE.md` accordingly.

## Adding New Monitors

The project uses a simple event-driven pattern. Each monitor:

1. Calls `emit_event(event_dict)` when it detects something.
2. The event dict must include `"type"` and `"timestamp"` (Unix float).
3. Wire the monitor into `main.py` by creating a thread with `emit_event=handle_event`.

The pipeline `handle_event -> enrich_event -> log_event` handles everything downstream. Your monitor only needs to produce events.

## Ollama Prompt Changes

Prompts live in `config/ollama_prompts.py`. If you modify `SYSTEM_PROMPT` or `USER_PROMPT_TEMPLATE`:

- Keep the system prompt under the SOC-analyst persona — it should assess risk, not prescribe remediation.
- The user prompt template must remain compatible with `_build_user_prompt()` in `src/ollama_analyzer.py`.
- Test with several event types (DNS and TCP) before submitting.