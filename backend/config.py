import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import TypeAdapter

from schemas import KnowledgeBaseItem

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
KB_JSON_PATH = BASE_DIR / "rag_samples" / "knowledge_base.json"
KB_MATRIX_PATH = BASE_DIR / "rag_samples" / "knowledge_base_vectors.npy"

KB_ADAPTER = TypeAdapter(list[KnowledgeBaseItem])

LLM_MODEL = os.getenv("LLM_MODEL", "qwen2.5-coder:7b")
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "embeddinggemma")
RERANKER_MODEL = os.getenv(
    "RERANKER_MODEL",
    str(BASE_DIR.parent / "models" / "reranker"),
)
OLLAMA_BASE_URL = (
    os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
)

SIMILARITY_THRESHOLD = float(os.getenv("SIMILARITY_THRESHOLD", "0.50"))
RRF_K = int(os.getenv("RRF_K", "60"))
TOP_K_RETRIEVAL = int(os.getenv("TOP_K_RETRIEVAL", "12"))
TOP_K_RERANK = int(os.getenv("TOP_K_RERANK", "3"))

FUNCTION_SPLIT_LINE_THRESHOLD = int(
    os.getenv("FUNCTION_SPLIT_LINE_THRESHOLD", "70")
)
EMBED_CONCURRENCY = int(os.getenv("EMBED_CONCURRENCY", "4"))
LLM_CONCURRENCY = int(os.getenv("LLM_CONCURRENCY", "2"))

FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")
