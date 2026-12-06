import re
from dataclasses import dataclass

C_SINKS: dict[str, str] = {
    # Command / Process execution
    "popen": "shell execution; check for untrusted command input (CWE-78)",
    "system": "shell execution; check for untrusted command input (CWE-78)",
    "execl": "process execution; verify path and arguments (CWE-78)",
    "execle": "process execution; verify path and arguments (CWE-78)",
    "execlp": "process execution; verify path and arguments (CWE-78)",
    "execv": "process execution; verify path and arguments (CWE-78)",
    "execvp": "process execution; verify path and arguments (CWE-78)",
    "execve": "process execution; verify path and arguments (CWE-78)",
    "posix_spawn": "process spawn; verify path and arguments (CWE-78)",
    "posix_spawnp": "process spawn; verify path and arguments (CWE-78)",
    # Buffer / String / Format operations
    "strcpy": "unbounded copy; verify destination capacity (CWE-120)",
    "strncpy": "check null-termination and destination bounds (CWE-120)",
    "strcat": "unbounded append; verify combined length against capacity (CWE-120)",
    "strncat": "verify remaining buffer space and null-termination (CWE-120)",
    "sprintf": "unbounded format write; verify destination capacity (CWE-120)",
    "vsprintf": "unbounded format write; verify destination capacity (CWE-120)",
    "snprintf": "check return value for truncation or negative error (CWE-120)",
    "gets": "always unbounded input read (CWE-120)",
    "scanf": "verify explicit width limits on string specifiers (CWE-120)",
    "fscanf": "verify explicit width limits on string specifiers (CWE-120)",
    "sscanf": "verify explicit width limits on string specifiers (CWE-120)",
    "memcpy": "verify copy length against source/destination bounds (CWE-120 / CWE-125)",
    "memmove": "verify copy length against source/destination bounds (CWE-120 / CWE-125)",
    "printf": "verify format string is constant, not untrusted input (CWE-134)",
    "fprintf": "verify format string is constant, not untrusted input (CWE-134)",
    "syslog": "verify format string is constant, not untrusted input (CWE-134)",
    # Memory lifecycle & environment
    "malloc": "check NULL return, integer overflow in size, and error-path leaks (CWE-476 / CWE-190 / CWE-401)",
    "calloc": "check NULL return and error-path leaks (CWE-476 / CWE-401)",
    "realloc": "check NULL return without overwriting original pointer, and size overflow (CWE-401 / CWE-190)",
    "free": "check for use-after-free or double-free (CWE-416 / CWE-415)",
    "alloca": "stack allocation; verify size is bounded (CWE-770 / CWE-119)",
    "getenv": "can return NULL; verify NULL check before use (CWE-476)",
    "fopen": "check path validation and NULL return handling (CWE-22 / CWE-476)",
}

JS_SINKS: dict[str, str] = {
    # Code execution
    "eval": "dynamic code execution; check untrusted input (CWE-94)",
    "Function": "dynamic code execution via Function constructor (CWE-94)",
    "vm.runInContext": "dynamic script execution; check untrusted input (CWE-94)",
    "vm.runInNewContext": "dynamic script execution; check untrusted input (CWE-94)",
    # XSS / HTML output
    "innerHTML": "DOM HTML sink; check for unescaped untrusted data (CWE-79)",
    "outerHTML": "DOM HTML sink; check for unescaped untrusted data (CWE-79)",
    "insertAdjacentHTML": "DOM HTML sink; check for unescaped untrusted data (CWE-79)",
    "document.write": "DOM HTML sink; check for unescaped untrusted data (CWE-79)",
    "dangerouslySetInnerHTML": "React raw HTML sink; check sanitization (CWE-79)",
    "res.send": "HTTP response; check for unescaped HTML output (CWE-79)",
    # Command execution
    "exec": "shell execution; check for interpolated untrusted input (CWE-78)",
    "execSync": "shell execution; check for interpolated untrusted input (CWE-78)",
    "spawn": "process spawn; check shell option and untrusted arguments (CWE-78)",
    "spawnSync": "process spawn; check shell option and untrusted arguments (CWE-78)",
    # Path traversal / Filesystem
    "path.join": "path construction; verify containment within base directory (CWE-22)",
    "path.resolve": "path construction; verify containment within base directory (CWE-22)",
    "fs.readFile": "filesystem read; verify base-directory containment (CWE-22)",
    "fs.readFileSync": "filesystem read; verify base-directory containment (CWE-22)",
    "fs.writeFile": "filesystem write; verify base-directory containment (CWE-22)",
    "fs.writeFileSync": "filesystem write; verify base-directory containment (CWE-22)",
    "fs.stat": "filesystem access; verify base-directory containment (CWE-22)",
    "fs.unlink": "filesystem delete; verify base-directory containment (CWE-22)",
    "fs.createReadStream": "filesystem stream; verify base-directory containment (CWE-22)",
    "res.sendFile": "file response; verify base-directory containment (CWE-22)",
    "res.download": "file download; verify base-directory containment (CWE-22)",
    # SQL / NoSQL
    "db.query": "SQL query; verify parameterized bindings (CWE-89)",
    "pool.query": "SQL query; verify parameterized bindings (CWE-89)",
    "sequelize.query": "raw SQL query; verify parameterized bindings (CWE-89)",
    "findOne": "NoSQL query; check for unvalidated objects or query operators (CWE-943)",
    "updateOne": "NoSQL query; check for unvalidated objects or query operators (CWE-943)",
    "deleteOne": "NoSQL query; check for unvalidated objects or query operators (CWE-943)",
    "findOneAndUpdate": "NoSQL query; check for unvalidated objects or query operators (CWE-943)",
    "$where": "NoSQL server-side JS evaluation; check untrusted input (CWE-943)",
    # SSRF / Outbound HTTP
    "fetch": "outbound HTTP request; check host allowlist and private-IP blocking (CWE-918)",
    "axios": "outbound HTTP request; check host allowlist and private-IP blocking (CWE-918)",
    "http.get": "outbound HTTP request; check host allowlist and private-IP blocking (CWE-918)",
    "https.get": "outbound HTTP request; check host allowlist and private-IP blocking (CWE-918)",
    "http.request": "outbound HTTP request; check host allowlist and private-IP blocking (CWE-918)",
    "https.request": "outbound HTTP request; check host allowlist and private-IP blocking (CWE-918)",
    # Auth / Session / CSRF
    "jwt.decode": "decodes JWT without verifying signature (CWE-287)",
    "base64url": "manual token decoding; verify cryptographic signature and expiry (CWE-287)",
    "req.headers.authorization": "auth header parsing; verify token signature and expiry (CWE-287)",
    "req.cookies": "cookie-based auth/state; check session validation and CSRF protection (CWE-287 / CWE-352)",
    "res.cookie": "cookie creation; check HttpOnly, Secure, and SameSite flags (CWE-614 / CWE-1004)",
    "router.post": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
    "router.put": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
    "router.patch": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
    "router.delete": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
    "app.post": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
    "app.put": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
    "app.patch": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
    "app.delete": "state-changing route; verify authentication and CSRF protection (CWE-306 / CWE-352)",
}

PHP_SINKS: dict[str, str] = {
    # SQL
    "mysqli_query": "SQL execution; verify prepared statements are used (CWE-89)",
    "pg_query": "SQL execution; verify parameterized queries are used (CWE-89)",
    "->query": "SQL execution; verify prepared statements are used (CWE-89)",
    "->exec": "SQL execution; verify prepared statements are used (CWE-89)",
    # XSS / HTML output
    "echo": "HTTP/HTML output; check for unescaped untrusted input (CWE-79)",
    "print": "HTTP/HTML output; check for unescaped untrusted input (CWE-79)",
    # Auth / Session / CSRF / Serialization
    "$_SESSION": "session handling; check auth validation, session fixation, and CSRF protection (CWE-287 / CWE-352)",
    "session_start": "session-authenticated endpoint; verify anti-CSRF token on state-changing requests (CWE-352)",
    "$_COOKIE": "untrusted client cookie; do not trust directly for identity (CWE-287)",
    "setcookie": "cookie creation; check HttpOnly, Secure, and SameSite flags (CWE-287 / CWE-614)",
    "session_id": "manual session ID handling; check for session fixation (CWE-287 / CWE-384)",
    "unserialize": "deserialization of untrusted data; check input source (CWE-502)",
    # Command / Code execution
    "shell_exec": "shell execution; check untrusted input (CWE-78)",
    "passthru": "shell execution; check untrusted input (CWE-78)",
    "exec": "shell execution; check untrusted input (CWE-78)",
    "system": "shell execution; check untrusted input (CWE-78)",
    "proc_open": "process execution; check untrusted command or arguments (CWE-78)",
    "popen": "process execution; check untrusted command (CWE-78)",
    "eval": "dynamic code execution; check untrusted input (CWE-94 / CWE-95)",
    # File inclusion / Path traversal
    "include": "file inclusion; check for untrusted path input (CWE-98 / CWE-22)",
    "require": "file inclusion; check for untrusted path input (CWE-98 / CWE-22)",
    "include_once": "file inclusion; check for untrusted path input (CWE-98 / CWE-22)",
    "require_once": "file inclusion; check for untrusted path input (CWE-98 / CWE-22)",
    "file_get_contents": "file/URL read; check path traversal or SSRF (CWE-22 / CWE-918)",
    "readfile": "file read; verify base-directory containment (CWE-22)",
    "fopen": "file/URL open; verify base-directory containment or host allowlist (CWE-22 / CWE-918)",
    "fpassthru": "file stream output; verify base-directory containment (CWE-22)",
    # SSRF / Outbound HTTP
    "curl_init": "outbound HTTP request; check host allowlist, private-IP blocking, and redirects (CWE-918)",
    "curl_exec": "outbound HTTP execution; verify target URL allowlist and redirect restrictions (CWE-918)",
}

ALL_SINKS: dict[str, str] = {**C_SINKS, **PHP_SINKS, **JS_SINKS}


def _compile_pattern(sinks: dict[str, str]) -> re.Pattern[str]:
    ordered = sorted(sinks.keys(), key=len, reverse=True)
    parts: list[str] = []
    for s in ordered:
        escaped = re.escape(s)
        prefix = r"(?<![A-Za-z0-9_])" if (s[0].isalnum() or s[0] in "_$") else ""
        parts.append(f"{prefix}{escaped}(?![A-Za-z0-9_])")
    return re.compile("(" + "|".join(parts) + ")")


_PATTERNS: dict[str, tuple[re.Pattern[str], dict[str, str]]] = {
    "c": (_compile_pattern(C_SINKS), C_SINKS),
    "js": (_compile_pattern(JS_SINKS), JS_SINKS),
    "javascript": (_compile_pattern(JS_SINKS), JS_SINKS),
    "php": (_compile_pattern(PHP_SINKS), PHP_SINKS),
    "all": (_compile_pattern(ALL_SINKS), ALL_SINKS),
}


@dataclass(slots=True)
class SinkHit:
    line: int
    symbol: str
    snippet: str


def detect_dangerous_sinks(
    code_snippet: str,
    language: str | None = None,
) -> list[SinkHit]:
    key = language.lower().strip() if language else "all"
    pattern, notes = _PATTERNS.get(key, _PATTERNS["all"])

    hits: list[SinkHit] = []
    for idx, line in enumerate(code_snippet.splitlines(), start=1):
        seen_on_line: set[str] = set()
        for match in pattern.finditer(line):
            symbol = match.group(1)
            if symbol in seen_on_line:
                continue
            seen_on_line.add(symbol)
            snippet = line.strip()
            note = notes.get(symbol)
            if note:
                snippet = f"{snippet}  // NOTE: {note}"
            hits.append(SinkHit(line=idx, symbol=symbol, snippet=snippet))
    return hits
    