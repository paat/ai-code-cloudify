"""Configuration dataclasses for cloudify."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Set, Optional


@dataclass
class LLMConfig:
    """Configuration for LLM integration."""

    url: str = "http://127.0.0.1:8080"
    context_size: int = 32768
    temperature: float = 0.1
    timeout: int = 120
    max_tokens: int = 2000
    use_grammar: bool = True


@dataclass
class ScanningConfig:
    """Configuration for file scanning."""

    max_file_size_mb: float = 5.0
    respect_gitignore: bool = True
    include_extensions: Set[str] = field(
        default_factory=lambda: {
            # Code
            ".py",
            ".js",
            ".ts",
            ".jsx",
            ".tsx",
            ".php",
            ".java",
            ".go",
            ".rs",
            ".cs",
            ".c",
            ".cpp",
            ".h",
            ".rb",
            ".swift",
            ".kt",
            # Config
            ".yaml",
            ".yml",
            ".json",
            ".toml",
            ".ini",
            ".cfg",
            ".env.example",
            ".env.sample",
        }
    )
    exclude_dirs: Set[str] = field(
        default_factory=lambda: {
            "node_modules",
            "vendor",
            "venv",
            ".venv",
            "__pycache__",
            ".git",
            "dist",
            "build",
            ".tox",
            "target",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
        }
    )


@dataclass
class OutputConfig:
    """Configuration for output artifacts."""

    backup: bool = True
    env_file: str = ".env"
    audit_log: str = "cloudify_audit.json"
    env_example: str = ".env.example"


@dataclass
class ContextConfig:
    """Configuration for context management."""

    # Token budget allocation
    system_prompt_reserve: int = 800
    output_reserve: int = 2000
    min_code_content: int = 1000

    # Chunking
    target_chunk_tokens: int = 24000
    max_chunk_tokens: int = 28000
    overlap_lines: int = 10

    # Confidence threshold
    min_confidence: float = 0.7


@dataclass
class CloudifyConfig:
    """Main configuration for cloudify."""

    target_dir: Path = field(default_factory=Path.cwd)
    output_dir: Path = field(default_factory=lambda: Path("./cloudify-output"))
    dry_run: bool = False
    verbose: bool = False

    llm: LLMConfig = field(default_factory=LLMConfig)
    scanning: ScanningConfig = field(default_factory=ScanningConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    context: ContextConfig = field(default_factory=ContextConfig)

    @classmethod
    def from_args(
        cls,
        target_dir: Path,
        output_dir: Path,
        llm_url: str,
        context_size: int,
        dry_run: bool = False,
        backup: bool = True,
        verbose: bool = False,
        use_grammar: bool = True,
    ) -> "CloudifyConfig":
        """Create config from CLI arguments."""
        return cls(
            target_dir=target_dir.resolve(),
            output_dir=output_dir.resolve(),
            dry_run=dry_run,
            verbose=verbose,
            llm=LLMConfig(url=llm_url, context_size=context_size, use_grammar=use_grammar),
            output=OutputConfig(backup=backup),
        )


# Language detection mapping (extension -> tree-sitter language name)
LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".php": "php",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".cs": "c_sharp",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".rb": "ruby",
}


def get_language(file_path: Path) -> Optional[str]:
    """Get tree-sitter language name from file extension."""
    return LANGUAGE_MAP.get(file_path.suffix.lower())
