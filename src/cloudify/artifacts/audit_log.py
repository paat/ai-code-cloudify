"""Audit log generation for anonymization runs."""

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from cloudify.core.registry import CollisionRecord, SecretMapping, SecretRegistry


@dataclass
class AuditSummary:
    """High-level statistics about the scan."""

    files_scanned: int = 0
    files_skipped: int = 0
    files_modified: int = 0
    secrets_found: int = 0
    unique_secrets: int = 0
    time_sec: float = 0.0
    llm_calls: int = 0
    llm_tokens_used: int = 0


@dataclass
class AuditFileEntry:
    """Record of a file that was processed."""

    path: str
    status: str  # "scanned", "modified", "skipped", "error"
    skip_reason: Optional[str] = None
    secrets_count: int = 0
    error_message: Optional[str] = None


@dataclass
class AuditSecretMapping:
    """
    Individual secret mapping record.

    NOTE: original_value is REDACTED for security.
    The real value is only in the .env file.
    """

    file: str
    line: int
    column_start: int
    column_end: int
    original_value: str  # "***REDACTED***" or masked
    value_preview: str  # First few chars + "..." + last few chars
    env_var: str
    confidence: float
    detection_source: str  # "regex", "llm_semantic", "hybrid"


@dataclass
class AuditCollision:
    """Record of naming collision and resolution."""

    original_suggestion: str
    resolved_name: str
    reason: str


@dataclass
class AuditLog:
    """Complete audit log for anonymization run."""

    version: str = "1.0.0"
    generated_at: str = field(
        default_factory=lambda: datetime.utcnow().isoformat() + "Z"
    )
    tool_version: str = "0.1.0"

    # Configuration used
    config: Dict[str, Any] = field(default_factory=dict)

    # Summary statistics
    summary: AuditSummary = field(default_factory=AuditSummary)

    # Per-file records
    files: List[AuditFileEntry] = field(default_factory=list)

    # Secret mappings (redacted values)
    mappings: List[AuditSecretMapping] = field(default_factory=list)

    # Collision resolutions
    collisions: List[AuditCollision] = field(default_factory=list)

    # Warnings and errors
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "version": self.version,
            "generated_at": self.generated_at,
            "tool_version": self.tool_version,
            "config": self.config,
            "summary": asdict(self.summary),
            "files": [asdict(f) for f in self.files],
            "mappings": [asdict(m) for m in self.mappings],
            "collisions": [asdict(c) for c in self.collisions],
            "warnings": self.warnings,
            "errors": self.errors,
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize to JSON string."""
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def save(self, path: Path) -> None:
        """Save to file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json())

    @classmethod
    def load(cls, path: Path) -> "AuditLog":
        """Load from file."""
        data = json.loads(path.read_text())

        # Reconstruct nested dataclasses
        summary = AuditSummary(**data.get("summary", {}))
        files = [AuditFileEntry(**f) for f in data.get("files", [])]
        mappings = [AuditSecretMapping(**m) for m in data.get("mappings", [])]
        collisions = [AuditCollision(**c) for c in data.get("collisions", [])]

        return cls(
            version=data.get("version", "1.0.0"),
            generated_at=data.get("generated_at", ""),
            tool_version=data.get("tool_version", "0.1.0"),
            config=data.get("config", {}),
            summary=summary,
            files=files,
            mappings=mappings,
            collisions=collisions,
            warnings=data.get("warnings", []),
            errors=data.get("errors", []),
        )


class AuditLogBuilder:
    """Builder for constructing audit logs during processing."""

    def __init__(self) -> None:
        self.log = AuditLog()
        self._start_time: Optional[datetime] = None

    def start(self) -> None:
        """Mark start of processing."""
        self._start_time = datetime.utcnow()
        self.log.generated_at = self._start_time.isoformat() + "Z"

    def finish(self) -> None:
        """Mark end of processing and calculate duration."""
        if self._start_time:
            elapsed = datetime.utcnow() - self._start_time
            self.log.summary.time_sec = elapsed.total_seconds()

    def set_config(self, config: Dict[str, Any]) -> None:
        """Set configuration used for the run."""
        self.log.config = config

    def add_file_scanned(self, path: str, secrets_count: int = 0) -> None:
        """Record a scanned file."""
        status = "modified" if secrets_count > 0 else "scanned"
        self.log.files.append(
            AuditFileEntry(
                path=path,
                status=status,
                secrets_count=secrets_count,
            )
        )
        self.log.summary.files_scanned += 1
        if secrets_count > 0:
            self.log.summary.files_modified += 1

    def add_file_skipped(self, path: str, reason: str) -> None:
        """Record a skipped file."""
        self.log.files.append(
            AuditFileEntry(
                path=path,
                status="skipped",
                skip_reason=reason,
            )
        )
        self.log.summary.files_skipped += 1

    def add_file_error(self, path: str, error: str) -> None:
        """Record a file processing error."""
        self.log.files.append(
            AuditFileEntry(
                path=path,
                status="error",
                error_message=error,
            )
        )
        self.log.errors.append(f"{path}: {error}")

    def add_secret_from_mapping(
        self,
        mapping: SecretMapping,
        detection_source: str = "llm_semantic",
    ) -> None:
        """Add a secret mapping to the log (redacted)."""
        for occurrence in mapping.occurrences:
            self.log.mappings.append(
                AuditSecretMapping(
                    file=occurrence.file_path,
                    line=occurrence.line_number,
                    column_start=occurrence.column_start,
                    column_end=occurrence.column_end,
                    original_value="***REDACTED***",
                    value_preview=mapping.value_preview,
                    env_var=mapping.env_var_name,
                    confidence=occurrence.confidence,
                    detection_source=detection_source,
                )
            )
            self.log.summary.secrets_found += 1

        self.log.summary.unique_secrets = len(
            set(m.env_var for m in self.log.mappings)
        )

    def add_collision(self, collision: CollisionRecord) -> None:
        """Record a naming collision resolution."""
        self.log.collisions.append(
            AuditCollision(
                original_suggestion=collision.original_suggestion,
                resolved_name=collision.resolved_name,
                reason=collision.reason,
            )
        )

    def add_collisions_from_registry(self, registry: SecretRegistry) -> None:
        """Add all collisions from registry."""
        for collision in registry.all_collisions():
            self.add_collision(collision)

    def add_warning(self, message: str) -> None:
        """Add a warning message."""
        self.log.warnings.append(message)

    def add_error(self, message: str) -> None:
        """Add an error message."""
        self.log.errors.append(message)

    def record_llm_call(self, tokens_used: int = 0) -> None:
        """Record an LLM API call."""
        self.log.summary.llm_calls += 1
        self.log.summary.llm_tokens_used += tokens_used

    def build(self) -> AuditLog:
        """Build and return the final audit log."""
        self.finish()
        return self.log
