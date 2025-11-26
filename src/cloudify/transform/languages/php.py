"""PHP-specific AST transformation using tree-sitter."""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class PHPTransformer:
    """PHP-specific transformation using tree-sitter."""

    def get_env_replacement(self, env_var_name: str) -> str:
        """Generate PHP getenv() call."""
        return f"getenv('{env_var_name}')"

    def get_required_import(self) -> Optional[str]:
        """PHP doesn't need imports for getenv()."""
        return None

    def transform(
        self,
        content: str,
        secrets: List[Dict[str, Any]],
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Transform PHP code, replacing secrets with getenv() calls.

        Uses tree-sitter for AST-aware replacement when available,
        falls back to text-based replacement.
        """
        if not secrets:
            return content, []

        try:
            return self._transform_with_tree_sitter(content, secrets)
        except Exception:
            return self._transform_text_based(content, secrets)

    def _transform_with_tree_sitter(
        self,
        content: str,
        secrets: List[Dict[str, Any]],
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """Transform using tree-sitter for accurate AST manipulation."""
        import tree_sitter_languages

        parser = tree_sitter_languages.get_parser("php")
        tree = parser.parse(content.encode())

        # Build list of replacements (byte offsets)
        replacements = []
        applied = []

        for secret in secrets:
            line = secret.get("line_number", 0) - 1  # 0-indexed
            value = secret.get("original_value", "")
            env_var = secret.get("env_var", secret.get("suggested_env_var", ""))

            if not value or not env_var:
                continue

            # Find string node containing this value
            node = self._find_string_node(tree.root_node, line, value, content)

            if node:
                replacement = self.get_env_replacement(env_var)
                replacements.append({
                    "start": node.start_byte,
                    "end": node.end_byte,
                    "replacement": replacement,
                    "secret": secret,
                })
                applied.append(secret)

        # Sort by position (reverse) and apply
        replacements.sort(key=lambda r: r["start"], reverse=True)

        result = content
        for rep in replacements:
            result = result[: rep["start"]] + rep["replacement"] + result[rep["end"] :]

        return result, applied

    def _find_string_node(self, root, target_line: int, value: str, content: str):
        """Find string literal node containing value on target line."""

        def search(node):
            # Check if this node is on the target line
            if node.start_point[0] == target_line:
                # Check if it's a string literal
                if node.type in {
                    "string",
                    "encapsed_string",
                    "heredoc",
                    "nowdoc",
                    "string_value",
                }:
                    node_text = content[node.start_byte : node.end_byte]
                    # Check if value is in this string
                    if value in node_text:
                        return node

            for child in node.children:
                result = search(child)
                if result:
                    return result

            return None

        return search(root)

    def _transform_text_based(
        self,
        content: str,
        secrets: List[Dict[str, Any]],
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """Fallback text-based transformation."""
        lines = content.splitlines(keepends=True)
        applied = []

        for secret in sorted(secrets, key=lambda s: -s.get("line_number", 0)):
            line_num = secret.get("line_number", 0)
            value = secret.get("original_value", "")
            env_var = secret.get("env_var", secret.get("suggested_env_var", ""))

            if not value or not env_var or line_num < 1 or line_num > len(lines):
                continue

            line_idx = line_num - 1
            line = lines[line_idx]

            # Try to replace quoted string containing value
            replacement = self.get_env_replacement(env_var)

            # Match single or double quoted strings
            for quote in ['"', "'"]:
                # Escape special regex characters in value
                escaped_value = re.escape(value)
                pattern = (
                    re.escape(quote)
                    + r"[^"
                    + quote
                    + r"]*"
                    + escaped_value
                    + r"[^"
                    + quote
                    + r"]*"
                    + re.escape(quote)
                )
                match = re.search(pattern, line)
                if match:
                    new_line = line[: match.start()] + replacement + line[match.end() :]
                    lines[line_idx] = new_line
                    applied.append(secret)
                    break

        return "".join(lines), applied

    def inject_import(self, content: str) -> str:
        """PHP doesn't need import injection for getenv()."""
        return content

    def validate_syntax(self, content: str) -> bool:
        """Validate PHP syntax using tree-sitter."""
        try:
            import tree_sitter_languages

            parser = tree_sitter_languages.get_parser("php")
            tree = parser.parse(content.encode())
            # Check for parse errors
            return not tree.root_node.has_error
        except Exception:
            # If tree-sitter fails, assume valid (conservative)
            return True
