# CLAUDE.md - AI Code Cloudify

## Project Overview

AI-powered code anonymization tool that detects hard-coded secrets in source code and transforms them to use environment variables. Uses local llama.cpp server with Qwen3-Coder model for semantic secret detection.

## Quick Reference

```bash
# Venv location
source /mnt/data/venvs/ai-code-cloudify/bin/activate

# Install in dev mode
pip install -e .

# Run CLI
cloudify scan /path/to/repo
cloudify apply /path/to/repo --dry-run
cloudify report cloudify-output/cloudify_audit.json --format html
```

## Architecture

```
LLM (Detection Oracle)     AST Parser (Transformation)
        │                           │
        ▼                           ▼
   Identifies secrets      Modifies code safely
   via JSON output         No hallucination risk
```

**Key Principle**: LLM identifies secrets semantically; deterministic AST parsers (tree-sitter) perform actual code modification.

## Project Structure

```
src/cloudify/
├── cli/
│   ├── main.py          # Typer CLI: scan, apply, report commands
│   └── progress.py      # Rich progress bars and report generation
├── core/
│   ├── config.py        # Configuration dataclasses, language detection
│   ├── errors.py        # Exception hierarchy
│   ├── file_walker.py   # .gitignore-aware file discovery
│   ├── registry.py      # Secret deduplication + collision resolution
│   └── orchestrator.py  # Main pipeline coordinator
├── context/
│   ├── token_counter.py # Hybrid token estimation + budget calculator
│   └── chunker.py       # Semantic code chunking with tree-sitter
├── llm/
│   ├── client.py        # OpenAI-compatible API client
│   └── grammar.py       # GBNF grammar + system/user prompts
├── transform/
│   ├── patcher.py       # Language-agnostic transformation coordinator
│   └── languages/
│       ├── php.py       # getenv('VAR')
│       ├── python.py    # os.getenv("VAR") + import injection
│       └── javascript.py # process.env.VAR
└── artifacts/
    ├── env_generator.py # .env and .env.example generation
    └── audit_log.py     # JSON audit log with redacted values
```

## Key Components

### SecretRegistry (`core/registry.py`)
- Hash-based deduplication: same secret value → same env var name
- Collision resolution: `API_KEY` → `API_KEY_2` if name already used for different value
- `format_for_prompt()`: generates context for LLM to maintain consistency

### Token Budget (`context/token_counter.py`)
- 32k context split: system prompt (~800) + registry context (~500-3000) + code chunk (~24000) + output reserve (~2000)
- Hybrid counting: fast heuristic (chars/ratio) + accurate API tokenization when needed

### Transformers (`transform/languages/`)
All transformers implement:
- `get_env_replacement(env_var_name)` → language-specific env access
- `transform(content, secrets)` → returns (new_content, applied_secrets)
- `inject_import(content)` → adds required imports if needed
- `validate_syntax(content)` → verifies transformed code is valid

### LLM Client (`llm/client.py`)
- Connects to llama.cpp OpenAI-compatible API
- Uses GBNF grammar to constrain output to valid JSON
- Returns structured `LLMResponse` with detected secrets

## Configuration

Default LLM settings (from `llama_config.json` in dashboard project):
- Model: Qwen3-Coder-30B-A3B-Instruct
- Context: 32768 tokens
- URL: http://127.0.0.1:8080

## Testing Components

```python
# Test PHP transformer
from cloudify.transform.languages.php import PHPTransformer
t = PHPTransformer()
t.transform('<?php $key = "secret";', [{'line_number': 1, 'original_value': 'secret', 'env_var': 'KEY'}])

# Test registry deduplication
from cloudify.core.registry import SecretRegistry, SecretCandidate, SecretSource
r = SecretRegistry()
# Same value → same env var; same name different value → collision resolved
```

## Common Tasks

### Adding a New Language Transformer

1. Create `src/cloudify/transform/languages/{lang}.py`
2. Implement `LanguageTransformer` protocol (see `patcher.py`)
3. Register in `Patcher._register_transformers()`
4. Add extension mapping in `core/config.py` LANGUAGE_MAP

### Modifying LLM Prompts

Edit `src/cloudify/llm/grammar.py`:
- `SYSTEM_PROMPT`: Instructions for secret detection
- `USER_PROMPT_TEMPLATE`: Code submission format
- `SECRETS_GRAMMAR`: GBNF grammar for JSON output

### Adjusting Token Budget

Edit `src/cloudify/core/config.py` ContextConfig:
- `system_prompt_reserve`: tokens for system prompt
- `output_reserve`: tokens for LLM response
- `target_chunk_tokens`: ideal chunk size
- `min_confidence`: threshold for accepting detections (default 0.7)

## Output Artifacts

- `.env`: Real secret values (NEVER commit)
- `.env.example`: Placeholder values (safe to commit)
- `cloudify_audit.json`: Full audit log with redacted values, statistics, collision records
