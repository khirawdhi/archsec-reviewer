# ArchSec Reviewer

Trace how data reaches privileged operations in a system design. This Python CLI turns a YAML architecture into a security review with prioritized paths, supporting evidence and checks for engineers.

[Example architecture](examples/rag-system.yaml) · [Sample report](reports/rag-security-review.md) · [Run locally](#installation)

## Example review

**Where is a refund authorized?** In the customer support example, the design assumes backend authorization. The declared flows connect the model to the refund tool. [Path AP-006](reports/rag-security-review.md#ap-006) shows how a customer request reaches that operation.

The sample report identifies two findings and seven modeled paths. Use the paths to decide what to verify. For the refund tool, check that the backend independently verifies who requested the refund and whether they can perform it. A modeled path alone cannot establish exploitability.

## Features

- Models components, assets, trust zones and data flows
- Detects flow-specific security risks
- Discovers and prioritizes multi-hop attack paths
- Explains findings using architecture evidence
- Exports Markdown, JSON, Mermaid and SARIF
- Publishes SARIF findings to GitHub Code Scanning

## Installation

```bash
git clone https://github.com/khirawdhi/archsec-reviewer.git
cd archsec-reviewer

python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
archsec-review \
  --input examples/rag-system.yaml \
  --output reports/rag-security-review.md
```

Select another output format with:

```bash
archsec-review \
  --input examples/rag-system.yaml \
  --output reports/rag-security-review.sarif \
  --format sarif
```

Supported formats:

| Format | Purpose |
|---|---|
| `markdown` | Human-readable security review |
| `json` | Machine-readable review |
| `mermaid` | Architecture and attack-path diagram |
| `sarif` | GitHub Code Scanning integration |

Use `--attack-path-cutoff` to limit the maximum attack-path depth.

## Analysis

Current rules identify:

- User input reaching an LLM
- Retrieved content influencing an LLM
- Model output reaching executable tools
- Unauthenticated or unencrypted trust-boundary crossings
- Multi-hop paths to privileged or sensitive targets

Findings include severity, confidence, evidence, affected components, recommended controls and validation steps.

## Quality

- 79 automated tests
- Approximately 95% coverage
- Ruff and strict mypy validation
- CI across Python 3.9–3.13
- Package-build and GitHub Code Scanning workflows

## Scope

ArchSec Reviewer analyzes declared architecture relationships. It does not inspect source code, prove exploitability or replace human security judgment.

## License

MIT
