"""File traversal with .gitignore support."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional, Set

import pathspec

from cloudify.core.config import ScanningConfig, get_language


@dataclass
class FileInfo:
    """Metadata about a traversed file."""

    path: Path
    relative_path: Path
    size_bytes: int
    extension: str
    language: Optional[str] = None
    is_binary: bool = False
    skip_reason: Optional[str] = None


class FileWalker:
    """Traverses repository respecting .gitignore patterns."""

    def __init__(self, root: Path, config: Optional[ScanningConfig] = None):
        self.root = root.resolve()
        self.config = config or ScanningConfig()
        self._gitignore_spec: Optional[pathspec.PathSpec] = None
        self._load_gitignore_patterns()

    def _load_gitignore_patterns(self) -> None:
        """Load and compile all .gitignore patterns."""
        if not self.config.respect_gitignore:
            return

        patterns: list[str] = []

        # Always ignore .git directory
        patterns.append(".git/")
        patterns.append(".git/**")

        # Load root .gitignore
        gitignore_path = self.root / ".gitignore"
        if gitignore_path.exists():
            try:
                content = gitignore_path.read_text()
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        patterns.append(line)
            except Exception:
                pass  # Ignore read errors

        # Load nested .gitignore files (common in monorepos)
        for nested in self.root.rglob(".gitignore"):
            if nested == gitignore_path:
                continue
            try:
                relative_dir = nested.parent.relative_to(self.root)
                content = nested.read_text()
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        # Prefix with relative directory
                        patterns.append(f"{relative_dir}/{line}")
            except Exception:
                pass

        if patterns:
            self._gitignore_spec = pathspec.PathSpec.from_lines(
                pathspec.patterns.GitWildMatchPattern, patterns
            )

    def _is_binary(self, path: Path) -> bool:
        """Detect binary files by checking for null bytes."""
        try:
            with open(path, "rb") as f:
                chunk = f.read(8192)
                return b"\x00" in chunk
        except IOError:
            return True

    def _should_skip(self, path: Path) -> Optional[str]:
        """Determine if file should be skipped and why."""
        try:
            relative = path.relative_to(self.root)
        except ValueError:
            return "outside_root"

        relative_str = str(relative)

        # Check gitignore
        if self._gitignore_spec and self._gitignore_spec.match_file(relative_str):
            return "gitignore"

        # Check excluded directories
        for part in relative.parts:
            if part in self.config.exclude_dirs:
                return f"excluded_dir:{part}"

        # Check hidden files/directories (skip .env.example etc)
        for part in relative.parts[:-1]:  # Don't check filename itself
            if part.startswith(".") and part not in {".env.example", ".env.sample"}:
                return "hidden_directory"

        # Check extension
        ext = path.suffix.lower()
        if ext not in self.config.include_extensions:
            return f"extension:{ext or 'none'}"

        # Check file size
        try:
            size_bytes = path.stat().st_size
            size_mb = size_bytes / (1024 * 1024)
            if size_mb > self.config.max_file_size_mb:
                return f"size:{size_mb:.1f}MB"
        except OSError:
            return "stat_error"

        # Check binary
        if self._is_binary(path):
            return "binary"

        return None

    def walk(self) -> Iterator[FileInfo]:
        """Yield FileInfo for each file (including skipped ones)."""
        for path in sorted(self.root.rglob("*")):
            if not path.is_file():
                continue

            try:
                relative = path.relative_to(self.root)
                size_bytes = path.stat().st_size
            except (ValueError, OSError):
                continue

            skip_reason = self._should_skip(path)
            language = get_language(path) if not skip_reason else None

            yield FileInfo(
                path=path,
                relative_path=relative,
                size_bytes=size_bytes,
                extension=path.suffix.lower(),
                language=language,
                is_binary=skip_reason == "binary",
                skip_reason=skip_reason,
            )

    def processable_files(self) -> Iterator[FileInfo]:
        """Yield only files that should be processed."""
        for file_info in self.walk():
            if file_info.skip_reason is None:
                yield file_info

    def count_processable(self) -> int:
        """Count processable files (for progress bar)."""
        return sum(1 for _ in self.processable_files())

    def get_summary(self) -> dict[str, int]:
        """Get summary of file counts by category."""
        summary: dict[str, int] = {
            "total": 0,
            "processable": 0,
            "skipped_gitignore": 0,
            "skipped_extension": 0,
            "skipped_size": 0,
            "skipped_binary": 0,
            "skipped_excluded_dir": 0,
            "skipped_other": 0,
        }

        for file_info in self.walk():
            summary["total"] += 1

            if file_info.skip_reason is None:
                summary["processable"] += 1
            elif file_info.skip_reason == "gitignore":
                summary["skipped_gitignore"] += 1
            elif file_info.skip_reason.startswith("extension:"):
                summary["skipped_extension"] += 1
            elif file_info.skip_reason.startswith("size:"):
                summary["skipped_size"] += 1
            elif file_info.skip_reason == "binary":
                summary["skipped_binary"] += 1
            elif file_info.skip_reason.startswith("excluded_dir:"):
                summary["skipped_excluded_dir"] += 1
            else:
                summary["skipped_other"] += 1

        return summary
