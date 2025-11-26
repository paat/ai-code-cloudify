"""Language-agnostic AST patcher coordinator."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple

from cloudify.core.config import get_language
from cloudify.core.errors import TransformError, ValidationError


class LanguageTransformer(Protocol):
    """Protocol for language-specific transformers."""

    def get_env_replacement(self, env_var_name: str) -> str:
        """Generate environment variable access code."""
        ...

    def transform(
        self,
        content: str,
        secrets: List[Dict[str, Any]],
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """Transform code, returning new content and applied changes."""
        ...

    def get_required_import(self) -> Optional[str]:
        """Get import statement needed for env var access."""
        ...

    def inject_import(self, content: str) -> str:
        """Inject required import if not present."""
        ...

    def validate_syntax(self, content: str) -> bool:
        """Validate syntax of transformed code."""
        ...


@dataclass
class TransformResult:
    """Result of a file transformation."""

    original_path: Path
    new_content: str
    applied_secrets: List[Dict[str, Any]]
    backup_path: Optional[Path] = None
    error: Optional[str] = None

    @property
    def success(self) -> bool:
        return self.error is None and len(self.applied_secrets) > 0


class Patcher:
    """Coordinates language-specific transformations."""

    def __init__(self) -> None:
        self._transformers: Dict[str, LanguageTransformer] = {}
        self._register_transformers()

    def _register_transformers(self) -> None:
        """Register available language transformers."""
        try:
            from cloudify.transform.languages.python import PythonTransformer

            self._transformers["python"] = PythonTransformer()
        except ImportError:
            pass

        try:
            from cloudify.transform.languages.javascript import JavaScriptTransformer

            self._transformers["javascript"] = JavaScriptTransformer()
            self._transformers["typescript"] = JavaScriptTransformer()
        except ImportError:
            pass

        try:
            from cloudify.transform.languages.php import PHPTransformer

            self._transformers["php"] = PHPTransformer()
        except ImportError:
            pass

        try:
            from cloudify.transform.languages.go import GoTransformer

            self._transformers["go"] = GoTransformer()
        except ImportError:
            pass

    def get_transformer(self, language: str) -> Optional[LanguageTransformer]:
        """Get transformer for a language."""
        return self._transformers.get(language)

    def supports_language(self, language: str) -> bool:
        """Check if language is supported for transformation."""
        return language in self._transformers

    def transform_file(
        self,
        file_path: Path,
        secrets: List[Dict[str, Any]],
        backup: bool = True,
    ) -> TransformResult:
        """
        Transform a file by replacing secrets with env var references.

        Args:
            file_path: Path to the file
            secrets: List of secrets to replace
            backup: Whether to create a backup

        Returns:
            TransformResult with transformation details
        """
        # Detect language
        language = get_language(file_path)
        if not language:
            return TransformResult(
                original_path=file_path,
                new_content="",
                applied_secrets=[],
                error=f"Unsupported file type: {file_path.suffix}",
            )

        # Get transformer
        transformer = self.get_transformer(language)
        if not transformer:
            return TransformResult(
                original_path=file_path,
                new_content="",
                applied_secrets=[],
                error=f"No transformer available for {language}",
            )

        # Read file
        try:
            content = file_path.read_text()
        except Exception as e:
            return TransformResult(
                original_path=file_path,
                new_content="",
                applied_secrets=[],
                error=f"Failed to read file: {e}",
            )

        # Transform
        try:
            new_content, applied = transformer.transform(content, secrets)
        except Exception as e:
            return TransformResult(
                original_path=file_path,
                new_content="",
                applied_secrets=[],
                error=f"Transform failed: {e}",
            )

        if not applied:
            return TransformResult(
                original_path=file_path,
                new_content=content,
                applied_secrets=[],
            )

        # Inject import if needed
        try:
            new_content = transformer.inject_import(new_content)
        except Exception as e:
            return TransformResult(
                original_path=file_path,
                new_content="",
                applied_secrets=[],
                error=f"Failed to inject import: {e}",
            )

        # Validate syntax
        if not transformer.validate_syntax(new_content):
            return TransformResult(
                original_path=file_path,
                new_content="",
                applied_secrets=[],
                error="Syntax validation failed after transformation",
            )

        # Create backup
        backup_path = None
        if backup:
            backup_path = file_path.with_suffix(file_path.suffix + ".bak")

        return TransformResult(
            original_path=file_path,
            new_content=new_content,
            applied_secrets=applied,
            backup_path=backup_path,
        )

    def apply_transform(
        self,
        result: TransformResult,
        dry_run: bool = False,
    ) -> bool:
        """
        Apply a transformation result to disk.

        Args:
            result: TransformResult from transform_file
            dry_run: If True, don't actually write files

        Returns:
            True if successful
        """
        if not result.success:
            return False

        if dry_run:
            return True

        try:
            # Create backup if requested
            if result.backup_path:
                original_content = result.original_path.read_text()
                result.backup_path.write_text(original_content)

            # Write new content
            result.original_path.write_text(result.new_content)
            return True

        except Exception:
            return False
