from sinks import detect_dangerous_sinks


def format_numbered_lines(
    lines: list[str],
    start_line: int,
    end_line: int,
) -> str:
    safe_start = max(1, start_line)
    safe_end = min(len(lines), end_line)
    return "\n".join(
        f"{line_no}: {lines[line_no - 1]}"
        for line_no in range(safe_start, safe_end + 1)
    )


def format_sink_hints(
    lines: list[str],
    start_line: int,
    end_line: int,
    language: str | None = None,
) -> str:
    hits = [
        hit
        for hit in detect_dangerous_sinks("\n".join(lines), language=language)
        if start_line <= hit.line <= end_line
    ]
    if not hits:
        return "No prominent dangerous function or API calls detected."
    return "\n".join(
        f"- Line {hit.line} (`{hit.symbol}`): {hit.snippet}" for hit in hits
    )


def _get_c_rules() -> str:
    return """2. Only report real vulnerabilities supported by the actual code. Respect valid guards, bounds/length checks, validation checks, and pointer nullifications (`= NULL`) already present in the code, and flag `strcpy`, `strcat`, `sprintf`, buffer copies, loops, indexing, command execution, or resource operations whenever input/source length, count, command inputs, or resource states are not verified against destination buffer capacity (`sizeof`, `MAX_*`, or buffer length) or proper guards—even when null checks, `memset`, or `free`/`= NULL` cleanup are also present. Do NOT assume bounded or read-only calls (`snprintf(dst, sizeof(dst)/cap, ...)`, `fgets`, `fread` bounded by buffer size, `strcmp`, `strncmp`) are `buffer_overflow` unless the size argument demonstrably exceeds the destination capacity. When a bounded `snprintf` formats a command passed to `popen`/`system`, do not default to `buffer_overflow`; only report `command_injection` (`CWE-78`) at the `popen`/`system` line if untrusted input reaches it without proper validation or sanitization.
3. Trace resource and pointer lifecycles across both direct calls and helper/wrapper functions (such as `release_*`, `free_*`, `destroy_*`, `close_*`, `dispose_*`, or any helper shown in `Related Call Sites / Struct Context` that deallocates or closes a resource). If a helper frees or releases a pointer/handle, treat that pointer/handle as freed/invalid after the call unless reinitialized to a valid allocation; flag any subsequent read, write, or second release as a vulnerability (`use_after_free`, `double_free`, or `dangling_pointer`).
4. Check all early exit, error, and loop-control branches (`return`, `continue`, `goto`, error paths) for allocated memory or open resources (`malloc`, `calloc`, `realloc`, `strdup`, structs holding allocated fields, or acquired handles). If an allocation or resource is not freed/released along an early return or `continue` path and ownership is not transferred (for example to an out-parameter or returned structure), report `memory_leak` (`CWE-401`). Also check `malloc` allocations whose struct fields or variables are read before initialization (since `malloc` does not zero memory) and report `uninitialized_memory_read` (`CWE-908`).
5. Set `vulnerability_type` to a concise snake_case category (e.g., buffer_overflow, integer_overflow, command_injection, null_pointer_dereference, dangling_pointer, use_after_free, double_free, uninitialized_memory_read, memory_leak).
6. Set `cwe` to the relevant CWE ID (e.g., CWE-119, CWE-190, CWE-78, CWE-476, CWE-416, CWE-415, CWE-908, CWE-401) if applicable, or `null` if unknown."""


def _get_js_rules() -> str:
    return """2. Only report real vulnerabilities supported by the actual code. Respect valid guards already present (parameterized queries, strict allowlists, proper HTML escaping/DOMPurify/textContent, schema/type validation, resolved base-directory containment checks, explicit CSRF token/Origin checks, verified JWT/session lookups, and caller authentication checks). Do NOT treat `trim()`, `slice()`, length caps, newline/null-byte stripping, `stats.isFile()`, file-size checks, or cookie-based auth middleware alone as valid XSS, path traversal, or CSRF protection.
3. Trace untrusted input (`req.body`, `req.query`, `req.params`, `req.headers`, `req.cookies`, `window.location.*`, `URLSearchParams`, `document.cookie`, or helper-parsed/function-argument fields) to dangerous sinks:
- `xss` (`CWE-79`): Unescaped untrusted data interpolated into HTML strings or assigned to `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, or returned in HTML responses without HTML-entity escaping or `textContent`.
  - `path_traversal` (`CWE-22`): User-controlled file paths, names, or segments passed to `path.join` / `path.resolve` and then to `fs.*` (`readFile`, `stat`, `open`, `unlink`, `createReadStream`, etc.) or `res.sendFile` without verifying that the resolved path stays strictly inside the intended base directory (e.g., `baseDir + path.sep`).
  - `command_injection` (`CWE-78`): Untrusted input interpolated into shell commands passed to `child_process.exec`, `execSync`, or `spawn(..., { shell: true })` without strict allowlisting or argument-array execution (`execFile`/`spawn` without a shell).
  - `sql_injection` (`CWE-89`): String concatenation or template literals building dynamic `WHERE`, `ORDER BY`, `LIKE`, or `IN` SQL clauses without parameterized bindings or strict allowlists.
  - `nosql_injection` (`CWE-943`): Passing unvalidated user objects or query operators (`$ne`, `$gt`, `$regex`, `$where`) directly into MongoDB/NoSQL filters.
  - `code_injection` (`CWE-94`): Untrusted input reaching `eval`, `new Function`, dynamic template compilation, or expression/script execution.
  - `ssrf` (`CWE-918`): User-controlled URLs, hosts, or webhook targets passed to `fetch`, `axios`, or HTTP clients without host allowlisting, private-IP blocking, or redirect validation.
4. Check request authentication, session, and state-change controls even when sink hints are empty:
- `csrf` (`CWE-352`): State-changing handlers (`POST`, `PUT`, `DELETE`, settings/billing/account mutations) authenticated via cookies (`cookieParser`, `req.cookies`) without explicit anti-CSRF token or `Origin`/`Referer` validation. Cookie authentication does NOT prevent CSRF; flag the route registration line.
  - `improper_authentication` (`CWE-287`): Weak or bypassable authentication logic, unverified JWT/token signatures or expiry (including manually splitting a JWT and `Buffer.from(..., 'base64'/'base64url')` + `JSON.parse` without cryptographic signature verification), missing passkey/step-up verification, or trusting a raw client cookie/header directly for identity.
  - `missing_authentication` (`CWE-306`): Critical operations (log deletion, password reset, data export, license/quota updates, webhook/key management, queue purge) executing without authenticating the caller.
5. Set `vulnerability_type` to a concise snake_case category (e.g., xss, path_traversal, command_injection, sql_injection, nosql_injection, code_injection, ssrf, csrf, improper_authentication, missing_authentication).
6. Set `cwe` to the relevant CWE ID (e.g., CWE-79, CWE-22, CWE-78, CWE-89, CWE-943, CWE-94, CWE-918, CWE-352, CWE-287, CWE-306) if applicable, or `null` if unknown."""


def _get_php_rules() -> str:
    return """2. Only report real vulnerabilities supported by the actual code. Respect valid guards already present (prepared statements with bound parameters, strict allowlists, `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`, `realpath()` base-directory containment checks, explicit CSRF token validation with `hash_equals`, `password_verify`, `session_regenerate_id(true)`, and verified authentication/authorization checks). Do NOT treat `trim()`, `addslashes()`, `str_replace('..', '', ...)`, `filter_var(..., FILTER_VALIDATE_URL)` alone, scheme-only (`https://`) checks, unpinned DNS checks with `CURLOPT_FOLLOWLOCATION`, or `$_SESSION` checks without an anti-CSRF token as valid protection.
3. Trace untrusted input (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER`, `$_FILES`, `php://input`, or function arguments) to dangerous sinks:
- `sql_injection` (`CWE-89`): Concatenating or interpolating untrusted input into SQL queries passed to `mysqli_query`, `pg_query`, `$pdo->query`, or `$pdo->exec` instead of using prepared statements. Do NOT report `sql_injection` on parameterized prepared statements (`prepare` + bound parameters).
  - `command_injection` (`CWE-78`): Untrusted input reaching `shell_exec`, `exec`, `system`, `passthru`, `popen`, or `proc_open` without strict allowlisting or `escapeshellarg`.
  - `xss` (`CWE-79`): Echoing or printing unescaped untrusted input into HTML responses, attributes, or script blocks without context-appropriate escaping (`htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`).
  - `path_traversal` (`CWE-22`): Untrusted paths or segments passed to `include`, `require`, `file_get_contents`, `readfile`, `fopen`, or `fpassthru` without `realpath()` base-directory containment checks.
  - `ssrf` (`CWE-918`): User-controlled URLs, hosts, ports, or paths passed to `curl_init`/`curl_exec`, `file_get_contents`, or `fopen` without strict host allowlisting, private/reserved IP blocking, DNS pinning, and redirect restrictions.
  - `code_injection` (`CWE-94`): Untrusted input reaching `eval` or `unserialize` (`CWE-502`).
4. Check authentication, session, and state-change controls:
- `csrf` (`CWE-352`): State-changing actions (database `INSERT`/`UPDATE`/`DELETE`, settings/billing/access/key mutations) authenticated via `$_SESSION` cookies without verifying an anti-CSRF token.
  - `auth_session` / `improper_authentication` (`CWE-287`): Trusting raw `$_COOKIE` or request fields for identity/role, decoding/splitting JWTs (`explode('.', ...)` + `base64_decode` + `json_decode`) without cryptographic signature and expiration verification (including when extracted claims such as `sub` or user ID are used for account lookup, session/auth state, or access decisions), loose (`==`) credential/token comparisons, missing `password_verify`, accepting client-supplied `session_id`, or failing to regenerate session IDs after login.
  - `missing_authentication` (`CWE-306`): Privileged/state-changing actions executing without verifying `$_SESSION` authentication state.
6. Set `cwe` to the relevant CWE ID (e.g., CWE-89, CWE-78, CWE-79, CWE-22, CWE-918, CWE-352, CWE-287, CWE-306, CWE-94, CWE-502) if applicable, or `null` if unknown."""


def build_analysis_prompt(
    language: str,
    target_numbered_code: str,
    context_text: str,
    sink_hints: str,
    extra_context: str = "",
) -> str:
    extra_block = (
        f"\nRelated Call Sites / Struct Context:\n{extra_context}\n"
        if extra_context
        else ""
    )

    lang = language.lower().strip()
    if lang in ("js", "javascript"):
        lang_rules = _get_js_rules()
        reasoning_rule = (
            "9. In `reasoning`, trace untrusted input flows, sink guards, and "
            "authentication/CSRF checks on relevant operations before concluding "
            "that no vulnerability exists; only populate `findings` when a real, "
            "unguarded vulnerability remains."
        )
    elif lang == "php":
        lang_rules = _get_php_rules()
        reasoning_rule = (
            "9. In `reasoning`, trace untrusted input flows (`$_GET`/`$_POST`/`$_COOKIE`/`php://input`), "
            "SQL/command/HTML/file/outbound-HTTP sink guards, and `$_SESSION`/authentication/CSRF checks "
            "before concluding that no vulnerability exists; only populate `findings` when a real, "
            "unguarded vulnerability remains."
        )
    else:
        lang_rules = _get_c_rules()
        reasoning_rule = (
            "9. In `reasoning`, check both destination buffer capacity/bounds and "
            "resource/pointer lifecycle (`malloc`/`free`/`= NULL`) or input validation "
            "on relevant operations before concluding that no vulnerability exists; "
            "only populate `findings` when a real, unguarded vulnerability remains."
        )

    return f"""You are a senior application security and static code analysis expert.
Inspect the numbered {language.upper()} code line by line and report real security vulnerabilities.

Rules:
1. Set `vulnerable_line` to the EXACT 1-based line number shown in the numbered target code.
{lang_rules}
7. Keep `explanation` and `fix` concise, accurate, and grounded strictly in the target code. Point `vulnerable_line` to the root-cause line where the unguarded operation occurs rather than a caller/wrapper line or a line that already has explicit guards. In `fix`, never repeat the vulnerable line unchanged; provide a concrete guard, validation/auth check, or safer alternative. Do not invent APIs or functions not relevant to the actual issue. Never mention functions or variables that do not exist in the target code.
8. Reference examples are only patterns to check against, NOT confirmed vulnerabilities in the target code; many real-world snippets using these APIs are safe when properly guarded. Items with `"is_vulnerable": false` (`"vulnerable_line": 0`) are SAFE reference implementations showing proper guards. Assume the target code is SAFE unless you can prove a real vulnerability and missing or bypassable guard; if the target code already enforces equivalent guards or checks, do not report it and return `findings: []`.
{reasoning_rule}

Deterministically Detected Sink Hints:
{sink_hints}
{extra_block}

Reference Code Patterns (Includes Both Vulnerable and Safe Examples — For Comparison Only):
{context_text}

Target Code to Analyze:
{target_numbered_code}"""
