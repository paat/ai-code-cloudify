"""JavaScript/TypeScript transformation using tree-sitter."""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class JavaScriptTransformer:
    """JavaScript/TypeScript transformation using tree-sitter."""

    def get_env_replacement(self, env_var_name: str) -> str:
        """Generate process.env access."""
        return f"process.env.{env_var_name}"

    def get_required_import(self) -> Optional[str]:
        """JS doesn't need imports for process.env."""
        return None

    def transform(
        self,
        content: str,
        secrets: List[Dict[str, Any]],
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Transform JavaScript/TypeScript code.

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
        """Transform using tree-sitter."""
        import tree_sitter_languages

        # Try JavaScript first, then TypeScript
        parser = None
        for lang in ["javascript", "typescript"]:
            try:
                parser = tree_sitter_languages.get_parser(lang)
                tree = parser.parse(content.encode())
                if not tree.root_node.has_error:
                    break
            except Exception:
                continue

        if not parser:
            raise RuntimeError("Could not parse as JS/TS")

        tree = parser.parse(content.encode())

        # Build list of replacements
        replacements = []
        applied = []

        for secret in secrets:
            line = secret.get("line_number", 0) - 1
            value = secret.get("original_value", "")
            env_var = secret.get("env_var", secret.get("suggested_env_var", ""))

            if not value or not env_var:
                continue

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

        # Apply replacements in reverse order
        replacements.sort(key=lambda r: r["start"], reverse=True)

        result = content
        for rep in replacements:
            result = result[: rep["start"]] + rep["replacement"] + result[rep["end"] :]

        return result, applied

    def _find_string_node(self, root, target_line: int, value: str, content: str):
        """Find string literal node containing value."""

        def search(node):
            if node.start_point[0] == target_line:
                if node.type in {"string", "template_string", "string_fragment"}:
                    node_text = content[node.start_byte : node.end_byte]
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

            replacement = self.get_env_replacement(env_var)

            # Match quoted strings and template literals
            for quote in ['"', "'", "`"]:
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
        """JS doesn't need import injection."""
        return content

    def validate_syntax(self, content: str) -> bool:
        """Validate JS/TS syntax using tree-sitter."""
        try:
            import tree_sitter_languages

            for lang in ["javascript", "typescript"]:
                try:
                    parser = tree_sitter_languages.get_parser(lang)
                    tree = parser.parse(content.encode())
                    if not tree.root_node.has_error:
                        return True
                except Exception:
                    continue
            return False
        except Exception:
            return True
