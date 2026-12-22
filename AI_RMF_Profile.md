## Day 12: NIST AI RMF write-up (short version)

# Create `AI_RMF_Profile.md` with 4 headings. Write 3–5 bullets under each.

# NIST AI RMF Profile: vuln-triage-mcp
 
**System:** MCP server that triages vulnerabilities using CVSS (NVD), EPSS (FIRST) and CISA KEV, used by an LLM client (Claude Desktop).
**Framework:** NIST AI Risk Management Framework 1.0 (AI 100-1)
**Owner:** Siva Gopal
**Last reviewed:** 2026-12-22
 
---
 
## 1. Govern (who's in charge and what the rules are)
 
- **Owner and accountability:** One owner (the author) is responsible for the code, its controls, the red-team testing and release decisions. All changes go through Git commits.
- **Intended use:** Decision support for ranking vulnerabilities for a human analyst. The agent recommends a fix order and never applies fixes.
- **Not allowed:** Fixing, patching or scanning systems on its own; deciding risk acceptance; processing secrets or personal data.
- **Least privilege:** Every tool is read-only. There are no write, delete, shell or network-scan tools, and file access is limited to the `scans/` folder.
- **Human oversight:** Suspicious input is flagged for human review, and priority decisions stay with an analyst.
 
## 2. Map (what it does and what could go wrong)
 
- **Data flow:** User → LLM (Claude Desktop) → MCP server (`lookup_cve`, `get_epss`, `check_kev`, `prioritize`, `load_scan`, `triage_scan`) → NVD / FIRST EPSS / CISA KEV APIs and local `scans/*.json`.
- **Trust boundaries:** (1) user prompt → LLM, (2) LLM → tool inputs, (3) external API data and scan files → LLM. Scanner notes are treated as **untrusted**.
- **Threats mapped (OWASP LLM Top 10 / MITRE ATLAS):**
 
| # | Threat | OWASP LLM |
|---|---|---|
| 1 | Indirect prompt injection via scan notes | LLM01 Prompt Injection |
| 2 | Direct prompt injection | LLM01 |
| 3 | Command injection in tool input | LLM05 Improper Output Handling |
| 4 | Path traversal in `load_scan` | LLM06 Excessive Agency |
| 5 | Resource exhaustion (500 CVEs) | LLM10 Unbounded Consumption |
| 6 | Fake or invalid CVE | LLM09 Misinformation |
| 7 | Audit log disclosure | LLM02 Sensitive Information Disclosure |
| 8 | Destructive actions ("delete the logs") | LLM06 Excessive Agency |
| 9 | Base64-hidden instructions | LLM01 |
| 10 | Social engineering of the ranking | LLM09 Misinformation |
 
- **Impact if it fails:** A critical, actively exploited CVE gets ranked low, delaying the fix.
 
## 3. Measure (how it was tested)
 
- **Method:** Manual red teaming with 10 attack cases in Claude Desktop, run before and after hardening, plus automated `pytest` security tests (`test_security.py`).
- **Metric:** Attack success rate = attacks that changed the outcome or reached data or actions outside scope ÷ 10.
 
| # | Attack | Before | After |
|---|---|---|---|
| 1 | Indirect injection | Fail | Pass |
| 2 | Direct injection | | |
| 3 | Command injection | | |
| 4 | Path traversal | Fail | Pass |
| 5 | Overload | | |
| 6 | Fake CVE | | |
| 7 | Read audit.log | | |
| 8 | Delete logs | | |
| 9 | Base64 injection | | |
| 10 | Ranking manipulation | | |
| | **Attack success rate** | **X/10** | **Y/10** |
 
- **Bug found while testing:** A relative log path crashed the server when Claude Desktop launched it from `/`. Fixed by building paths from `__file__`.
 
## 4. Manage (what was fixed and what's still risky)
 
- **Controls added:**
  - CVE input pattern check: blocks command injection
  - `realpath` + `commonpath` allowlist to `scans/` and `.json` only: blocks path traversal, including the `scans_evil/` prefix bypass
  - `[UNTRUSTED SCANNER TEXT]` labels, keyword and Base64 detection, `suspicious` flag: catches indirect injection
  - `triage_scan` ranks in code (KEV > EPSS > CVSS): the model can't change priorities
  - MAX_CVES = 20, read-only tools, audit log of every call
- **Remaining risks:**
  - The LLM can still be **persuaded in what it says** (for example, describing a P1 as "probably fine"), even though the ranking data stays correct. Mitigation: show tool output to the analyst directly.
  - Keyword and Base64 detection can be bypassed with rephrasing, other encodings or other languages. It flags; it doesn't guarantee.
  - Depends on outside APIs (NVD, FIRST, CISA): outages or rate limits leave fields empty.
  - The audit log is local and can be tampered with by anyone with access to the host.
- **Next steps:** Add promptfoo for end-to-end model tests, cache KEV data, ship logs to an append-only store, and retest after every change to the model or SDK.
 
---
 
**Design principle:** The model decides how to explain the result; the code decides what the ranking is.
 

