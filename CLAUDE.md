# Shadow AI Detector

## Stack
- Python 3.11, Scapy, psutil, ollama SDK
- Ollama via CLOUD (signed in via `ollama signin`) — model: glm-5.1:cloud
- Elasticsearch 8 + Kibana + Filebeat via Docker
- Logs: NDJSON to logs/shadow_ai.log

## Structure
src/dns_monitor.py, src/tcp_monitor.py, src/ollama_analyzer.py, src/logger.py
config/.env, config/ai_endpoints.json, config/ollama_prompts.py
main.py, docker-compose.yml, filebeat.yml

## Key commands
- Run: sudo .venv/bin/python3 main.py
- TCP only (no root): python3 src/tcp_monitor.py
- Docker: docker compose up -d
- Logs: tail -f logs/shadow_ai.log | python3 -m json.tool

## Rules
- Ollama host is http://localhost:11434 (cloud routes transparently)
- All events are NDJSON (one JSON per line) in LOG_FILE
- Never hardcode credentials — use config/.env
