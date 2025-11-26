"""Python-specific AST transformation using tree-sitter."""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class PythonTransformer:
    """Python-specific transformation using tree-sitter."""

    def get_env_replacement(self, env_var_name: str) -> str:
        """Generate Python os.getenv() call."""
        return f'os.getenv("{env_var_name}")'

    def get_required_import(self) -> Optional[str]:
        """Python needs 'import os'."""
        return "import os"

    def transform(
        self,
        content: str,
        secrets: List[Dict[str, Any]],
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Transform Python code, replacing secrets with os.getenv() calls.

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

        parser = tree_sitter_languages.get_parser("python")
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
                if node.type in {"string", "concatenated_string"}:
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
                pattern = re.escape(quote) + r"[^" + quote + r"]*" + re.escape(value) + r"[^" + quote + r"]*" + re.escape(quote)
                match = re.search(pattern, line)
                if match:
                    new_line = line[: match.start()] + replacement + line[match.end() :]
                    lines[line_idx] = new_line
                    applied.append(secret)
                    break

        return "".join(lines), applied

    def inject_import(self, content: str) -> str:
        """Inject 'import os' if not present."""
        # Check if import already exists
        if re.search(r"^\s*import\s+os\b", content, re.MULTILINE):
            return content
        if re.search(r"^\s*from\s+os\s+import", content, re.MULTILINE):
            return content

        # Find best location for import
        lines = content.splitlines(keepends=True)

        # Skip shebang and docstrings
        insert_idx = 0
        in_docstring = False

        for i, line in enumerate(lines):
            stripped = line.strip()

            # Skip shebang
            if i == 0 and stripped.startswith("#!"):
                insert_idx = 1
                continue

            # Skip module docstring
            if not in_docstring and stripped.startswith(('"""', "'''")):
                if stripped.count('"""') == 2 or stripped.count("'''") == 2:
                    # Single line docstring
                    insert_idx = i + 1
                else:
                    in_docstring = True
                continue

            if in_docstring:
                if '"""' in stripped or "'''" in stripped:
                    in_docstring = False
                    insert_idx = i + 1
                continue

            # Stop at first non-import, non-comment line
            if stripped and not stripped.startswith(("#", "import ", "from ")):
                break

            # Place after existing imports
            if stripped.startswith(("import ", "from ")):
                insert_idx = i + 1

        # Insert import
        lines.insert(insert_idx, "import os\n")
        return "".join(lines)

    def validate_syntax(self, content: str) -> bool:
        """Validate Python syntax."""
        try:
            compile(content, "<string>", "exec")
            return True
        except SyntaxError:
            return False
