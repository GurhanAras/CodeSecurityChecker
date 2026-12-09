# Code Security Checker

Offline static code security analysis tool for C, JavaScript, and PHP powered by hybrid RAG and local Ollama LLMs.

- **Group No:** 13
- **Members:** Gürhan Aras (23118080039), Bekir Esen (23118080701), Yasin Alihan Demir (191180753)
- **License:** MIT License

---

## Project Structure & Deliverables

- `rag.zip`: Source code archive including the knowledge base (`knowledge_base.json`) and application files.
- `backend/rag_samples/knowledge_base.json`: Reference dataset containing both vulnerable and safe code samples.
- `models/reranker/`: Target directory for the Cross-Encoder reranker model downloaded from GitHub **Releases**.
- `README.md`: Guide covering RAG embedding, setup, and sample execution on Ollama and Ubuntu WSL.

---

## Supported Languages & Vulnerability Coverage

The RAG knowledge base (`backend/rag_samples/knowledge_base.json`, **665 samples**) includes both vulnerable and safe code samples across three languages:

| Language | Samples | Covered Topics | CWEs |
| --- | :---: | --- | --- |
| **C** | 325 | Buffer Overflows, Command Injection, Memory Safety, Null Pointer Dereference | CWE-78, CWE-119, CWE-120, CWE-125, CWE-126, CWE-127, CWE-401, CWE-415, CWE-416, CWE-476, CWE-908 |
| **JavaScript** | 200 | Code Injection, Cross-Site Request Forgery, Cross-Site Scripting (XSS), Improper Authentication, Missing Authentication for Critical Function, NoSQL Injection, OS Command Injection, Path Traversal, SQL Injection, Server-Side Request Forgery | CWE-22, CWE-78, CWE-79, CWE-89, CWE-94, CWE-287, CWE-306, CWE-352, CWE-918, CWE-943 |
| **PHP** | 140 | Authentication & Session Management, Cross-Site Request Forgery, Cross-Site Scripting, OS Command Injection, Path Traversal, SQL Injection, Server-Side Request Forgery | CWE-22, CWE-78, CWE-79, CWE-89, CWE-287, CWE-352, CWE-918 |

---

## Setup (Linux / Ubuntu WSL)

### 1. Ollama Models

* Start the Ollama service and pull the required embedding and code analysis models:

```bash
ollama pull embeddinggemma
ollama pull qwen2.5-coder:7b
```

### 2. Cross-Encoder Reranker Model Setup

* Download reranker-model.zip from the repository's  **Releases** section directly into the **project root directory**.
* Ensure unzip is installed (on Ubuntu / WSL):

```bash
sudo apt update && sudo apt install -y unzip
```

* From the **project root directory**, extract `reranker-model.zip` into `models/reranker/` and remove the archive:

```bash
mkdir -p models/reranker && unzip -q reranker-model.zip -d models/reranker && rm reranker-model.zip
```

* If extraction created a nested reranker-model/ subfolder, move the files directly into models/reranker/:

```bash
if [ -d "models/reranker/reranker-model" ]; then
  mv models/reranker/reranker-model/* models/reranker/
  rmdir models/reranker/reranker-model
fi
```

### 3. Python 3.14 Virtual Environment (`venv`)

* Create and activate a Python 3.14 virtual environment from the **project root directory**, then install the dependencies:

```bash
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## Running the Application

### 1. Backend (FastAPI)

* **From the project root directory**, activate `.venv` and start the API server:

```bash
source .venv/bin/activate
cd backend
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

**Note:** On startup, the application automatically vectorizes the RAG samples in `backend/rag_samples/knowledge_base.json` (if not already cached) and saves the embeddings to `backend/rag_samples/knowledge_base_vectors.npy`.

### 2. Frontend (Vite / React)

* In a **second terminal from the project root**, move into frontend/ and start the dev server:

```bash
cd frontend
npm install
npm run dev
```

* Open the application in your browser at http://localhost:5173 (or the URL printed in the terminal).
