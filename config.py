"""Shared configuration — reads from environment variables with sensible defaults.

All Python scripts import get_db() / get_client() from here instead of
hard-coding MongoClient("mongodb://127.0.0.1:27017")["misp"].

Environment variables (all optional):
    MONGO_URI       MongoDB connection URI   (default: mongodb://127.0.0.1:27017)
    MONGO_DB        Database name            (default: misp)
    OLLAMA_URL      Ollama API base URL      (default: http://localhost:11434)
    OLLAMA_MODEL    Ollama model name        (default: qwen3:8b)
    OLLAMA_VIA_SSH  SSH host for Ollama      (default: unset — direct HTTP)
"""

import os

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://127.0.0.1:27017")
MONGO_DB = os.environ.get("MONGO_DB", "misp")

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3:8b")
OLLAMA_VIA_SSH = os.environ.get("OLLAMA_VIA_SSH", None)


def get_client():
    """Return a MongoClient using the configured URI."""
    from pymongo import MongoClient
    return MongoClient(MONGO_URI)


def get_db():
    """Return the configured database (MongoClient[db_name])."""
    return get_client()[MONGO_DB]
