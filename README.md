# Shadow AI Detector

Real-time network monitor that detects unsanctioned AI service usage on your infrastructure. Sniffs DNS queries and polls TCP connections against a curated list of AI endpoints, then enriches each alert with an AI-generated SOC narrative via Ollama.

## How It Works

1. **DNS Monitor** — Sniffs UDP port 53 via Scapy and flags queries matching known AI domains (`config/ai_endpoints.json`).
2. **TCP Monitor** — Polls `psutil` for ESTABLISHED connections to public IPs, resolves processes and reverse DNS, and deduplicates over a 5-minute window.
3. **Ollama Enrichment** — Sends each event to a local Ollama model (cloud-routed) which produces a 2–3 sentence SOC risk narrative.
4. **Logging** — Events are written as NDJSON to `logs/shadow_ai.log` with colored risk-level output to stderr.
5. **Elastic Stack** — Filebeat ships the NDJSON log into Elasticsearch; Kibana provides dashboards and search.

## Project Structure

```
shadow-ai-detector/
├── main.py                      # Entry point — starts both monitors in threads
├── requirements.txt             # Python dependencies
├── docker-compose.yml           # Elasticsearch 8 + Kibana + Filebeat
├── filebeat.yml                 # Filebeat input → Elasticsearch output
├── CLAUDE.md                    # AI assistant instructions
├── .gitignore
├── config/
│   ├── .env                     # Environment variables (secrets — never commit)
│   ├── ai_endpoints.json       # Curated list of AI service domains
│   └── ollama_prompts.py        # System + user prompt templates
├── src/
│   ├── dns_monitor.py           # Scapy-based DNS sniffer
│   ├── tcp_monitor.py           # psutil-based TCP connection poller
│   ├── ollama_analyzer.py       # Ollama enrichment with TTL-LRU cache
│   └── logger.py                # NDJSON file logger + colored console output
└── logs/
    └── shadow_ai.log            # NDJSON event log (gitignored)
```

## Detected AI Services

The domain list in `config/ai_endpoints.json` covers 22 endpoints across 11 providers:

| Provider | Domains |
|----------|---------|
| OpenAI | `api.openai.com`, `chat.openai.com`, `platform.openai.com` |
| Anthropic | `api.anthropic.com`, `console.anthropic.com` |
| Google | `generativelanguage.googleapis.com`, `ai.google.dev` |
| Mistral | `api.mistral.ai`, `chat.mistral.ai` |
| Perplexity | `api.perplexity.ai` |
| Groq | `api.groq.com`, `console.groq.com` |
| Cohere | `api.cohere.ai`, `dashboard.cohere.com` |
| Hugging Face | `api-inference.huggingface.co`, `huggingface.co` |
| Together | `api.together.xyz` |
| DeepSeek | `api.deepseek.com`, `chat.deepseek.com` |
| Replicate | `api.replicate.com`, `replicate.com` |
| xAI | `api.x.ai`, `grok.x.ai` |

## Risk Classification

Events are automatically classified when no explicit `risk_level` is present:

| Level | Condition | Console Color |
|-------|-----------|---------------|
| **CRITICAL** | TCP connection with no identified process | Red |
| **HIGH** | TCP connection with a known process | Yellow |
| **MEDIUM** | DNS query (default) | Blue |

## Key Code

### Event pipeline (`main.py`)

Every detected event flows through enrichment then logging:

```python
def handle_event(event):
    """Pipeline: enrich with Ollama, then log."""
    enrich_event(event)
    log_event(event)
```

### DNS detection (`src/dns_monitor.py`)

Suffix-matching against the AI domain list so subdomains like `oai-proxy.openai.com` are caught:

```python
def _suffix_match(qname, ai_domains):
    """Return the matching AI domain if qname ends with it, else None."""
    for domain in ai_domains:
        if qname == domain or qname.endswith("." + domain):
            return domain
    return None
```

### TCP deduplication (`src/tcp_monitor.py`)

5-minute dedup window prevents alert fatigue from persistent connections:

```python
def _should_emit(self, key, now):
    if key in self._dedup and self._dedup[key] > now:
        return False
    self._dedup[key] = now + self.dedup_ttl
    return True
```

### Ollama enrichment (`src/ollama_analyzer.py`)

TTL-LRU cache avoids redundant LLM calls for identical endpoint + user + process tuples:

```python
def enrich_event(event):
    """Add threat_narrative to event via Ollama, using TTL-LRU cache."""
    now = time.time()
    key = _cache_key(event)

    cached = _cache.get(key, now)
    if cached is not None:
        event["threat_narrative"] = cached
        return event

    try:
        response = _client.chat(
            model=OLLAMA_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": _build_user_prompt(event)},
            ],
        )
        narrative = response["message"]["content"].strip()
    except KeyError as exc:
        logger.error("Ollama response missing expected key %s: %r", exc, response)
        narrative = "Analysis unavailable — Ollama response malformed."
    except Exception as exc:
        logger.error("Ollama enrichment failed: %s", exc)
        narrative = "Analysis unavailable — Ollama call failed."

    _cache.put(key, narrative, now)
    event["threat_narrative"] = narrative
    return event
```

### SOC prompt template (`config/ollama_prompts.py`)

```python
SYSTEM_PROMPT = (
    "You are a SOC analyst triaging shadow-AI alerts. "
    "Given a network event showing a host connecting to a known AI service, "
    "produce a concise 2-3 sentence risk narrative. Cover: what the AI service is, "
    "whether the process is expected, and the likely business risk (data exfiltration, "
    "unvetted model output, compliance violation). "
    "Do not suggest remediation — only assess risk."
)
```

## Installation

### Prerequisites

- Python 3.11+
- [Ollama](https://ollama.com) signed in via `ollama signin` (cloud routing enabled)
- Docker & Docker Compose (for the Elastic Stack)
- Root/sudo access (required for Scapy packet capture)

### 1. Clone and set up Python

```bash
git clone https://github.com/xplpex/Shadow-AI-Detect.git
cd shadow-ai-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Dependencies pulled from `requirements.txt`:

| Package | Minimum Version | Purpose |
|---------|----------------|---------|
| `scapy` | 2.5.0 | Raw packet capture for DNS sniffing |
| `psutil` | 5.9.0 | Process-aware TCP connection polling |
| `ollama` | 0.4.0 | Ollama SDK for LLM enrichment |
| `python-dotenv` | 1.0.0 | `.env` file loading |

### 2. Configure

Copy the example env and fill in real values:

```bash
cp config/.env config/.env    # then edit with your settings
```

Key variables in `config/.env`:

| Variable | Default | Description |
|----------|---------|-------------|
| `OLLAMA_HOST` | `http://localhost:11434` | Ollama API endpoint |
| `OLLAMA_MODEL` | `glm-5.1:cloud` | Model for narrative generation |
| `LOG_FILE` | `logs/shadow_ai.log` | NDJSON output path |
| `DNS_INTERFACE` | `eth0` | Network interface for DNS capture |
| `ES_HOST` | `http://localhost:9200` | Elasticsearch host |
| `KIBANA_HOST` | `http://localhost:5601` | Kibana host |

### 3. Start the Elastic Stack

```bash
docker compose up -d
```

This launches Elasticsearch (9200), Kibana (5601), and Filebeat. Filebeat reads `logs/shadow_ai.log` and ships it to Elasticsearch.

### 4. Run the detector

```bash
# Full mode (DNS + TCP) — requires root for packet capture
sudo .venv/bin/python3 main.py

# TCP only — no root needed
python3 src/tcp_monitor.py
```

### 5. View events

```bash
# Live NDJSON log
tail -f logs/shadow_ai.log | python3 -m json.tool

# Kibana dashboard
open http://localhost:5601
```

## Sample Output

Console (stderr) shows color-coded risk lines with narratives:

```
[HIGH] 2026-04-13T14:22:01.483721+00:00 TCP 104.18.6.192:443 (api.openai.com) proc=python3.11 user=kali
  Connection to OpenAI's API from a python3.11 process under user kali. This suggests programmatic use of the OpenAI API, potentially sending proprietary data or code to an external model. High risk of data exfiltration or unvetted model output entering internal workflows.

[MEDIUM] 2026-04-13T14:22:03.119284+00:00 DNS query to chat.openai.com (matched: api.openai.com)
  DNS resolution for OpenAI's chat interface from an internal host. No process context is available, making it difficult to determine intent. Moderate risk of unsanctioned employee use of ChatGPT.
```

NDJSON written to the log file:

```json
{"type":"tcp_connection","timestamp":1744549321.48,"remote_ip":"104.18.6.192","remote_port":443,"hostname":"api.openai.com","pid":8421,"process_name":"python3.11","username":"kali","exe":"/usr/bin/python3.11","cmdline":"python3.11 my_script.py","TimeGenerated":"2026-04-13T14:22:01.483721+00:00","risk_level":"HIGH","threat_narrative":"Connection to OpenAI's API..."}
```

## Architecture

```
  Network Traffic                System State
       |                              |
  ┌────▼─────┐               ┌───────▼───────┐
  │   Scapy   │               │    psutil     │
  │ DNS sniff │               │  TCP polling  │
  └────┬──────┘               └───────┬──────┘
       │                              │
       └──────────┬───────────────────┘
                  │ event dict
           ┌──────▼──────┐
           │   Ollama    │
           │ Enrichment  │  TTL-LRU cache
           └──────┬──────┘
                  │ event + threat_narrative
           ┌──────▼──────┐
           │   Logger    │
           │  NDJSON +   │
           │  console    │
           └──────┬──────┘
                  │
          ┌───────▼───────┐
          │   Filebeat    │
          └───────┬───────┘
                  │
          ┌───────▼───────┐
          │Elasticsearch 8│
          └───────┬───────┘
                  │
          ┌───────▼───────┐
          │    Kibana     │
          └───────────────┘
```

## License

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.