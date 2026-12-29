# Penetration Test Report

## Summary

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 0 |
| Medium | 1 |
| Low | 1 |
| Info | 0 |

## Findings

### 1. SQL injection in login form

- **Severity:** Critical (9.8)
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **CWE:** CWE-89
- **Asset:** demo.example.com/login

**Description:** User input is placed directly into a SQL query.

**Remediation:** Use parameterized queries.

### 2. Reflected XSS in search

- **Severity:** Medium (6.1)
- **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
- **CWE:** CWE-79
- **Asset:** demo.example.com/search

**Description:** The search term is returned without encoding.

**Remediation:** Encode output for its context.

### 3. Session cookie without Secure flag

- **Severity:** Low (3.1)
- **Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`
- **CWE:** CWE-614
- **Asset:** demo.example.com

**Description:** The session cookie can be sent over plain HTTP.

**Remediation:** Set the Secure flag on session cookies.
