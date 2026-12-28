# policy-gate

[![CI](https://github.com/Senku-exe/policy-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Senku-exe/policy-gate/actions/workflows/ci.yml)
[![Security](https://github.com/Senku-exe/policy-gate/actions/workflows/security.yml/badge.svg)](https://github.com/Senku-exe/policy-gate/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=flat-square)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-34d399?style=flat-square)](pyproject.toml)

**Deterministic CI governance and GitHub Actions security policy gate** with `CODEOWNERS` validation, script-injection detection, SHA-pinning enforcement, SARIF 2.1.0 output, and a 0–100 compliance scorecard.

## Install

```bash
pip install git+https://github.com/Senku-exe/policy-gate.git
```

## Usage

```bash
policy-gate check .
policy-gate check . --format markdown --min-score 90 --step-summary
policy-gate check . --format sarif
```

## Rules

| Rule | Severity | Description |
| :--- | :---: | :--- |
| `POL-001` | warning | Missing top-level `permissions:` block |
| `POL-002` | error | Forbidden `permissions: write-all` |
| `POL-003` | error | `pull_request_target` trigger hazard |
| `POL-004` | error | Untrusted expression interpolated inside `run:` |
| `POL-005` | warning | Third-party Action not SHA-pinned |
| `POL-006` | warning | Missing `timeout-minutes:` safeguard |
| `POL-007/008` | warning | Missing or malformed `CODEOWNERS` |
| `POL-009` | warning | Missing `LICENSE`, `README.md`, `SECURITY.md`, or `dependabot.yml` |
