<div align="center">

# Shadow AI Detector

**Real-time network monitor that catches unauthorized AI usage in your environment**

[![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python&logoColor=white)](https://python.org)
[![Elastic](https://img.shields.io/badge/ELK-8.13-005571?logo=elastic&logoColor=white)](https://elastic.co)
[![Ollama](https://img.shields.io/badge/Ollama-Local_LLM-black?logo=ollama)](https://ollama.com)
[![Kali Linux](https://img.shields.io/badge/Kali_Linux-Tested-557C94?logo=kalilinux&logoColor=white)](https://kali.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)


</div>

---

## What is Shadow AI?

**Shadow AI** is when employees use tools like ChatGPT, Gemini, Claude, or Copilot **without IT approval** — silently exfiltrating sensitive corporate data through AI prompts without realizing it.

This project detects it in real time.

---

## ⚡ Features

- 🌐 **DNS Sniffer** — Intercepts DNS queries to AI endpoints before TCP connection (requires root)
- 🔌 **TCP Monitor** — Correlates active connections with process name, user, PID, and command line via `psutil`
- 🤖 **AI-Powered Narratives** — Uses a local Ollama LLM to generate SOC-analyst-grade threat narratives per event
- 📊 **ELK Stack Integration** — Ships all events via Filebeat → Elasticsearch → Kibana dashboard
- 🚨 **Risk Classification** — CRITICAL / HIGH / MEDIUM tiers per AI endpoint
- 🔁 **Dedup Cache** — 5-minute deduplication to prevent alert fatigue

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     NETWORK LAYER                        │
│   DNS Query (UDP/53)        TCP Connection (ESTABLISHED) │
└────────────┬───────────────────────────┬────────────────┘
             │                           │
      dns_monitor.py              tcp_monitor.py
      (Scapy sniffer)         (psutil + reverse DNS)
             │                           │
             └────────────┬──────────────┘
                          │ emit_event()
                   ollama_analyzer.py
                  (LLM threat narrative)
                          │
                    logger.py
                  (NDJSON → logs/)
                          │
                       Filebeat
                          │
                    Elasticsearch
                          │
                       Kibana
                  (Discover + Alerts)
```

---

## Detected Endpoints

| Provider | Endpoint | Risk Level |
|---|---|---|
| OpenAI | `api.openai.com` | 🔴 CRITICAL |
| Anthropic | `api.anthropic.com` | 🔴 CRITICAL |
| Google Gemini | `generativelanguage.googleapis.com` | 🔴 CRITICAL |
| DeepSeek | `api.deepseek.com` | 🔴 CRITICAL |
| xAI Grok | `api.x.ai` | 🔴 CRITICAL |
| Mistral | `api.mistral.ai` | 🟡 HIGH |
| Perplexity | `api.perplexity.ai` | 🟡 HIGH |
| Groq | `api.groq.com` | 🟡 HIGH |
| Hugging Face | `huggingface.co` | 🟠 MEDIUM |
| Cohere | `api.cohere.ai` | 🟠 MEDIUM |
| Together AI | `api.together.xyz` | 🟠 MEDIUM |
| Replicate | `api.replicate.com` | 🟠 MEDIUM |

---

## Quick Start

### Prerequisites

- Kali Linux (or any Debian-based distro)
- Python 3.11+
- Docker + Docker Compose
- Ollama (with `ollama signin` for cloud models, or any local model)

### 1 — Clone & Install

```bash
git clone https://github.com/xplpex/Shadow-AI-Detect.git
cd Shadow-AI-Detect

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2 — Configure

```bash
cp config/.env.example config/.env
nano config/.env
```

```dotenv
OLLAMA_HOST=http://localhost:11434
OLLAMA_MODEL=llama3.2:3b
AGENT_HOSTNAME=your-hostname
LOG_FILE=logs/shadow_ai.log
POLL_INTERVAL=30
```

### 3 — Start ELK Stack

```bash
docker compose up -d
sleep 45
curl http://localhost:9200
```

### 4 — Run the Detector

```bash
# Full mode (DNS + TCP) — requires root
sudo .venv/bin/python3 main.py

# TCP only — no root required
python3 src/tcp_monitor.py
```

### 5 — Open Kibana

```
http://localhost:5601
```

Analytics → Discover → Create Data View → `shadow-ai-*` → `@timestamp`

---

## 📸 Expected Results

Once running, here is what you should see across the terminal and Kibana:

### 1 — Terminal: Live HIGH/CRITICAL Alerts with AI Threat Narratives
> The detector fires alerts in real time with AI-generated SOC narratives per event.

![Terminal showing HIGH and CRITICAL alerts with Ollama-generated threat narratives](warnings.PNG)

---

### 2 — Terminal: Triggering Detections Manually
> Using `curl` against OpenAI, Anthropic, and Gemini APIs from Kali — all caught instantly.

![curl commands hitting OpenAI, Anthropic and Gemini APIs being detected in terminal](tentativa.PNG)

---

### 3 — Kibana: SIEM Document with `threat_narrative` Field
> Each event is enriched with `matched_ai_endpoint`, `risk_level`, `process_user`, and a full AI narrative.

![Kibana Discover document detail showing risk_level CRITICAL, matched_ai_endpoint and threat_narrative field](ElasticCriticallama.PNG)

---

### 4 — Kibana: Events Timeline (57 captured events)
> The Discover view shows the full event timeline across all detected AI endpoint connections.

![Kibana Discover showing 57 events timeline across multiple AI endpoints on April 13 2026](Elastic%20Eventos.PNG)

---

### 5 — Terminal: Multi-User Multi-Endpoint Detection (25 events)
> Detection working across multiple users (`gabriel`, `root`, `developer`, `kali`), processes, and AI providers simultaneously.

![Terminal showing 25 events with CRITICAL HIGH MEDIUM across DeepSeek, Anthropic, Mistral, HuggingFace and more](Eventos%20e%20logs.PNG)

---

## 📸 Sample Output

```
[CRITICAL] 2026-04-13T06:15:05Z TCP api.openai.com (kali-lab) proc=python3 user=gabriel
  A python3 process on the kali-lab host was observed connecting to an external AI
  service, which is highly unexpected for an offensive security machine utilizing
  automated scripting. This behavior poses a severe risk of sensitive data exfiltration,
  as proprietary code or internal vulnerability data could be piped directly to an
  unmonitored third-party model.
```

---

## 🗂️ Project Structure

```
shadow-ai-detector/
├── main.py
├── src/
│   ├── dns_monitor.py
│   ├── tcp_monitor.py
│   ├── ollama_analyzer.py
│   └── logger.py
├── config/
│   ├── .env
│   ├── ai_endpoints.json
│   └── ollama_prompts.py
├── logs/
│   └── shadow_ai.log
├── docker-compose.yml
├── filebeat.yml
└── requirements.txt
```

---

## 🛡️ Blue Team Use Cases

- **SOC Monitoring** — Continuous detection of Shadow AI usage across endpoints
- **DLP Complement** — Catches AI-based exfiltration that bypasses traditional DLP
- **Incident Response** — Correlates AI usage with users, processes, and timelines
- **Compliance** — Evidence collection for NIST AI RMF, ISO 27001, GDPR audits
- **Threat Hunting** — Baseline normal AI usage and hunt for anomalies

---

## ⚠️ Disclaimer

This tool is intended for **authorized security monitoring only**. Use exclusively on networks and systems you own or have explicit written permission to monitor.

---

## 👤 Author

**Gabriel Magela Reis** — Security Analyst

---

<div align="center">
Thank you for reading till here. 🎯
</div>
