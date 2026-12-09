import { useState } from "react";
import "./App.css";

const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export default function App() {
  const [language, setLanguage] = useState("js");
  const [code, setCode] = useState("");
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleLanguageChange = (nextLang) => {
    setLanguage(nextLang);
    setReport(null);
    setError("");
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!code.trim()) {
      setError("Please enter code to analyze.");
      return;
    }

    setLoading(true);
    setError("");
    setReport(null);

    const payload = {
      language,
      code_snippet: code.split("\n"),
    };

    try {
      const res = await fetch(`${API_BASE}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      setReport(data);
    } catch (err) {
      setError(err.message || "Could not connect to the server.");
    } finally {
      setLoading(false);
    }
  };

  const vulnerableLines = new Set(
    (report?.findings || []).map((f) => f.vulnerable_line)
  );
  const codeLines = code.split("\n");

  return (
    <div className="container">
      <header className="header">
        <h1>Local Code Security Checker</h1>
        <p>Local static code security analysis powered by RAG + Ollama</p>
      </header>

      <form className="editor-card" onSubmit={handleAnalyze}>
        <div className="toolbar">
          <div className="lang-group">
            {["c", "js", "php"].map((lang) => (
              <button
                key={lang}
                type="button"
                className={`lang-btn ${language === lang ? "active" : ""}`}
                onClick={() => handleLanguageChange(lang)}
              >
                {lang.toUpperCase()}
              </button>
            ))}
          </div>

          <div className="actions">
            <button type="submit" className="primary-btn" disabled={loading}>
              {loading ? "Analyzing..." : "Analyze"}
            </button>
          </div>
        </div>

        <textarea
          className="code-input"
          value={code}
          onChange={(e) => setCode(e.target.value)}
          placeholder="Paste your code here..."
          spellCheck={false}
          rows={14}
        />
      </form>

      {error && <div className="alert error">{error}</div>}

      {report && (
        <section className="results">
          <div className={`status-banner ${report.vulnerable ? "danger" : "safe"}`}>
            {report.vulnerable
              ? `${report.findings.length} ${
                  report.findings.length === 1 ? "vulnerability" : "vulnerabilities"
                } detected`
              : "No obvious vulnerabilities detected"}
          </div>

          {report.findings.length > 0 && (
            <div className="grid">
              <div className="panel">
                <h2>Code View</h2>
                <pre className="code-preview">
                  {codeLines.map((line, i) => {
                    const lineNo = i + 1;
                    const isVuln = vulnerableLines.has(lineNo);
                    return (
                      <div
                        key={lineNo}
                        className={`code-line ${isVuln ? "vuln-line" : ""}`}
                      >
                        <span className="line-no">{lineNo}</span>
                        <span className="line-text">{line || " "}</span>
                      </div>
                    );
                  })}
                </pre>
              </div>

              <div className="panel">
                <h2>Findings</h2>
                <div className="findings-list">
                  {report.findings.map((f, idx) => (
                    <div key={idx} className="finding-card">
                      <div className="finding-head">
                        <span className="badge type">{f.vulnerability_type}</span>
                        {f.cwe && <span className="badge cwe">{f.cwe}</span>}
                        <span className="badge line">Line {f.vulnerable_line}</span>
                      </div>
                      <p className="explanation">{f.explanation}</p>
                      <div className="fix-box">
                        <strong>Suggested Fix:</strong>
                        <code>{f.fix}</code>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {report.matched_examples?.length > 0 && (
            <div className="panel">
              <h2>Reference Code Patterns (Includes Vulnerable &amp; Safe Examples — For Comparison Only)</h2>
              <div className="examples-list">
                {report.matched_examples.map((ex) => (
                  <div key={ex.id} className="example-chip">
                    <span className={`badge ${ex.is_vulnerable === false ? "safe" : "type"}`}>
                      {ex.is_vulnerable === false ? "SAFE" : "VULN"}
                    </span>
                    <span className="ex-id">{ex.id}</span>
                    <span>{ex.lecture_topic}</span>
                    {ex.cwe && <span className="badge cwe">{ex.cwe}</span>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
