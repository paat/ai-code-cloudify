# AI Code Cloudify

AI-powered code anonymization tool for cloud readiness.

## Features

- **Secret Detection**: Uses local LLM (llama.cpp) to detect hard-coded secrets
- **AST-based Transformation**: Safe code modification using tree-sitter
- **Multi-language Support**: Python, JavaScript/TypeScript, PHP
- **Environment Variable Extraction**: Generates `.env` file with original values
- **Audit Logging**: Full audit trail with redacted values

## Installation

```bash
pip install -e .
```

## Usage

```bash
# Analyze repository (dry-run)
cloudify scan /path/to/repo

# Transform code and extract secrets
cloudify apply /path/to/repo

# Generate report from audit log
cloudify report cloudify-output/cloudify_audit.json --format html
```

## Requirements

- Python 3.10+
- Local llama.cpp server running
- Qwen3-Coder or similar model with 32k context

## Options

```
--llm-url       LLM server URL (default: http://127.0.0.1:8080)
--context-size  Context window size (default: 32768)
--dry-run       Analyze without modifying files
--backup        Create .bak files before modification
--verbose       Enable verbose output
```
