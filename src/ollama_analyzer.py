"""Ollama-based event enrichment — adds threat_narrative to detected events."""

import os
import time
from collections import OrderedDict
from functools import lru_cache

import logging

import ollama
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

from config.ollama_prompts import SYSTEM_PROMPT, USER_PROMPT_TEMPLATE

load_dotenv()

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "glm-5.1:cloud")
CACHE_TTL = 300  # 5 minutes

_client = ollama.Client(host=OLLAMA_HOST)


class _TTLCache:
    """OrderedDict-based LRU cache with per-entry TTL."""

    def __init__(self, ttl=CACHE_TTL, maxsize=256):
        self.ttl = ttl
        self.maxsize = maxsize
        self._store = OrderedDict()

    def _evict(self, now):
        expired = [k for k, (_, exp) in self._store.items() if exp <= now]
        for k in expired:
            del self._store[k]

    def get(self, key, now):
        self._evict(now)
        if key in self._store:
            value, _ = self._store[key]
            self._store.move_to_end(key)  # LRU refresh
            return value
        return None

    def put(self, key, value, now):
        self._evict(now)
        self._store[key] = (value, now + self.ttl)
        self._store.move_to_end(key)
        if len(self._store) > self.maxsize:
            self._store.popitem(last=False)  # evict oldest


_cache = _TTLCache()


def _cache_key(event):
    """Key on endpoint + user + process so identical contexts share narratives."""
    if event.get("type") == "dns_query":
        endpoint = event.get("domain", "")
    else:
        endpoint = event.get("remote_ip", "")
    user = event.get("username", "")
    proc = event.get("process_name", "")
    return (endpoint, user, proc)


def _build_user_prompt(event):
    if event.get("type") == "dns_query":
        endpoint_line = f"domain:      {event.get('domain', 'unknown')} (matched: {event.get('matched_rule', 'unknown')})"
    else:
        parts = [f"remote_ip:   {event.get('remote_ip', 'unknown')}:{event.get('remote_port', '')}"]
        if event.get("hostname"):
            parts.append(f"hostname:    {event['hostname']}")
        endpoint_line = "\n  ".join(parts)

    if event.get("process_name"):
        proc_parts = [f"process:     {event['process_name']}"]
        if event.get("username"):
            proc_parts.append(f"user:        {event['username']}")
        if event.get("exe"):
            proc_parts.append(f"exe:         {event['exe']}")
        if event.get("cmdline"):
            proc_parts.append(f"cmdline:     {event['cmdline']}")
        process_line = "\n  ".join(proc_parts)
    else:
        process_line = "process:     unknown"

    return USER_PROMPT_TEMPLATE.format(
        type=event.get("type", "unknown"),
        timestamp=event.get("timestamp", 0),
        endpoint_line=endpoint_line,
        process_line=process_line,
    )


def warmup():
    """Prime the Ollama connection and ensure the model is loaded."""
    _client.chat(
        model=OLLAMA_MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Warmup — respond with OK."},
        ],
    )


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