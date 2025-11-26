"""GBNF grammar definitions for structured LLM output."""

# GBNF Grammar for secret extraction
# Forces LLM to output valid JSON array of secret objects
# Based on official llama.cpp json.gbnf syntax
# NOTE: Must be single-line rules (no line continuations) for compatibility
SECRET_EXTRACTION_GRAMMAR = r'''root ::= "[" ws (secret ("," ws secret)*)? "]" ws
secret ::= "{" ws "\"line_number\"" ws ":" ws number "," ws "\"column_start\"" ws ":" ws number "," ws "\"column_end\"" ws ":" ws number "," ws "\"original_value\"" ws ":" ws string "," ws "\"suggested_env_var\"" ws ":" ws envvar "," ws "\"confidence\"" ws ":" ws confidence "}" ws
string ::= "\"" ([^"\\] | "\\" ["\\/bfnrt])* "\"" ws
envvar ::= "\"" [A-Z0-9_]+ "\"" ws
number ::= [0-9]+
confidence ::= "0" ("." [0-9]+)? | "1" ("." "0"+)?
ws ::= [ \t\n]*'''

# Simplified grammar (more permissive, for fallback)
SECRET_EXTRACTION_GRAMMAR_SIMPLE = r'''
root   ::= "[" space items? "]" space
items  ::= object ("," space object)*
object ::= "{" space members "}" space
members ::= pair ("," space pair)*
pair   ::= string space ":" space value
string ::= "\"" [^"]* "\""
value  ::= string | number | "true" | "false" | "null"
number ::= "-"? [0-9]+ ("." [0-9]+)?
space  ::= [ \t\n]*
'''

# System prompt for secret detection
SYSTEM_PROMPT = """You are a security architect identifying hard-coded secrets in code.

IDENTIFY these types of sensitive values:
- API keys, tokens, secrets (patterns like sk_live_*, AKIA*, etc.)
- Database credentials and connection strings
- Internal URLs, IPs, and hostnames (not public APIs)
- Encryption keys, certificates, private keys
- PII: real email addresses, phone numbers, names
- Passwords and passphrases

DO NOT FLAG:
- Language defaults (timeout=30, retries=3, port=8080)
- Placeholder values ("YOUR_KEY_HERE", "example.com", "localhost")
- Public API URLs (https://api.github.com, https://api.stripe.com)
- Version strings, semantic versions
- Empty strings, None/null values
- Boolean flags and enum values
- Standard configuration keys

{registry_context}

OUTPUT RULES:
1. Return ONLY a JSON array - no explanation text
2. Use EXACT existing env var names for matching values
3. For NEW secrets, suggest UPPER_SNAKE_CASE names describing purpose
4. line_number must be 1-indexed (first line = 1)
5. confidence should be 0.0-1.0 (0.9+ for obvious secrets, 0.7-0.9 for likely, <0.7 for uncertain)
"""

USER_PROMPT_TEMPLATE = """Analyze this code for hard-coded secrets:

File: {file_path}
Language: {language}
Lines: {start_line}-{end_line}

```{language}
{code_content}
```

Return JSON array of found secrets. Empty array [] if none found.
Schema: [{{"line_number": int, "column_start": int, "column_end": int, "original_value": str, "suggested_env_var": str, "confidence": float}}]"""


def build_system_prompt(registry_context: str = "") -> str:
    """Build system prompt with optional registry context."""
    return SYSTEM_PROMPT.format(registry_context=registry_context)


def build_user_prompt(
    code_content: str,
    file_path: str,
    language: str,
    start_line: int,
    end_line: int,
) -> str:
    """Build user prompt for a code chunk."""
    # Add line numbers to code
    lines = code_content.splitlines()
    numbered_lines = []
    for i, line in enumerate(lines):
        line_num = start_line + i
        numbered_lines.append(f"{line_num:4d} | {line}")

    numbered_code = "\n".join(numbered_lines)

    return USER_PROMPT_TEMPLATE.format(
        file_path=file_path,
        language=language,
        start_line=start_line,
        end_line=end_line,
        code_content=numbered_code,
    )
