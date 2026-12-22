# ts-sast-engine

A standalone, CLI-driven Static Application Security Testing (SAST) engine built with [`ts-morph`](https://ts-morph.com/) to detect security vulnerabilities across TypeScript and JavaScript codebases.

Designed to live in its own repository—completely separate from the target projects it scans—so it can run locally or in CI/CD pipelines without polluting target dependencies or git history.

---

## Supported Rules

| CWE         | Vulnerability                                                                                 |
| :---------- | :-------------------------------------------------------------------------------------------- |
| **CWE-22**  | Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)                  |
| **CWE-78**  | Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)      |
| **CWE-89**  | Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)            |
| **CWE-95**  | Improper Neutralization of Directives in Dynamically Evaluated Code (`eval` / Code Injection) |
| **CWE-328** | Use of Weak Hash                                                                              |
| **CWE-798** | Use of Hard-coded Credentials                                                                 |

---

## Features

- **Isolated by design:** Runs against external repositories without being installed inside the target project.
- **AST-based analysis:** Uses `ts-morph` traversal (`SyntaxKind`, `.asKind()` runtime narrowing, parenthesized expression unwrapping, and recursive logical-chain flattening) instead of brittle regex or raw child-index lookups.
- **CI/CD friendly:** Outputs structured JSON findings with deterministic exit codes for pipeline gating.

---

## Requirements

- **Node.js** 18+ (20+ recommended)
- **npm**

---

## Installation & Build

```bash
git clone <your-repo-url>
cd ts-sast-engine
npm install
npm run build
```

## Usage

```bash
# Scan a repository
npm run start /abs/path/to/project-repo/src

# Using -- (recommended if passing CLI flags)
npm run start -- /abs/path/to/project-repo/src
```

You can also invoke the compiled entry point directly

```bash
node dist/index.js -- /abs/path/to/project-repo/src
```

## Project Structure

```text
ts-sast/
├── src/
│   ├── helpers/   # common utility functions
│   ├── rules/     # CWE independent checker functions
│   ├── services/  # Engine & Expression classes
│   ├── types/     # Type definitions & interfaces
│   └── index.ts   # Main app entry point
└── README.md
```
