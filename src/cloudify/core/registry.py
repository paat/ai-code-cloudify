"""Secret registry with deduplication and collision resolution."""

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set


class SecretSource(Enum):
    """How the secret was detected."""

    REGEX = "regex"
    LLM_SEMANTIC = "llm_semantic"
    HYBRID = "hybrid"


@dataclass
class SecretOccurrence:
    """A single occurrence of a secret in code."""

    file_path: str
    line_number: int
    column_start: int
    column_end: int
    confidence: float
    source: SecretSource


@dataclass
class SecretCandidate:
    """A potential secret identified in code."""

    file_path: str
    line_number: int
    column_start: int
    column_end: int
    original_value: str
    suggested_name: str
    confidence: float
    source: SecretSource
    context_snippet: str = ""


@dataclass
class SecretMapping:
    """A confirmed secret with its environment variable assignment."""

    env_var_name: str
    original_value: str
    value_hash: str  # SHA-256 for secure comparison
    occurrences: List[SecretOccurrence] = field(default_factory=list)
    first_suggested_name: str = ""

    @classmethod
    def from_candidate(cls, env_var_name: str, candidate: SecretCandidate) -> "SecretMapping":
        """Create mapping from a candidate."""
        return cls(
            env_var_name=env_var_name,
            original_value=candidate.original_value,
            value_hash=hashlib.sha256(candidate.original_value.encode()).hexdigest(),
            first_suggested_name=candidate.suggested_name,
            occurrences=[
                SecretOccurrence(
                    file_path=candidate.file_path,
                    line_number=candidate.line_number,
                    column_start=candidate.column_start,
                    column_end=candidate.column_end,
                    confidence=candidate.confidence,
                    source=candidate.source,
                )
            ],
        )

    def add_occurrence(self, candidate: SecretCandidate) -> None:
        """Add another occurrence of this secret."""
        self.occurrences.append(
            SecretOccurrence(
                file_path=candidate.file_path,
                line_number=candidate.line_number,
                column_start=candidate.column_start,
                column_end=candidate.column_end,
                confidence=candidate.confidence,
                source=candidate.source,
            )
        )

    @property
    def value_preview(self) -> str:
        """Get redacted preview of value for display."""
        val = self.original_value
        if len(val) <= 8:
            return "*" * len(val)
        return f"{val[:3]}...{val[-3:]}"


@dataclass
class CollisionRecord:
    """Record of a naming collision and its resolution."""

    original_suggestion: str
    resolved_name: str
    reason: str


class SecretRegistry:
    """
    Central registry maintaining consistent env var naming within a run.

    Key invariants:
    1. Same value -> Same env var name (deduplication)
    2. Same name suggestion for different values -> Disambiguation
    """

    def __init__(self) -> None:
        # Primary index: value_hash -> SecretMapping
        self._by_value: Dict[str, SecretMapping] = {}

        # Secondary index: env_var_name -> value_hash
        self._by_name: Dict[str, str] = {}

        # Track all names ever used
        self._used_names: Set[str] = set()

        # Track collisions for audit log
        self._collisions: List[CollisionRecord] = []

    def _normalize_name(self, name: str) -> str:
        """Ensure name is valid env var format (UPPER_SNAKE_CASE)."""
        # Remove invalid characters
        name = re.sub(r"[^a-zA-Z0-9_]", "_", name)
        # Collapse multiple underscores
        name = re.sub(r"_+", "_", name)
        # Strip leading/trailing underscores
        name = name.strip("_")
        # Convert to uppercase
        name = name.upper()

        # Ensure doesn't start with number
        if name and name[0].isdigit():
            name = "VAR_" + name

        return name or "UNNAMED_SECRET"

    def _resolve_collision(self, base_name: str, candidate: SecretCandidate) -> str:
        """Generate unique name when collision detected."""
        counter = 2
        new_name = f"{base_name}_{counter}"
        while new_name in self._used_names:
            counter += 1
            new_name = f"{base_name}_{counter}"

        self._collisions.append(
            CollisionRecord(
                original_suggestion=base_name,
                resolved_name=new_name,
                reason="Name already assigned to different value",
            )
        )

        return new_name

    def register(self, candidate: SecretCandidate) -> SecretMapping:
        """
        Register a secret candidate. Returns the mapping to use.

        Algorithm:
        1. Hash value -> if exists, return existing mapping (dedup)
        2. Check suggested name -> if collision, resolve
        3. Create new mapping
        """
        value_hash = hashlib.sha256(candidate.original_value.encode()).hexdigest()

        # Case 1: Value already seen - reuse existing mapping
        if value_hash in self._by_value:
            mapping = self._by_value[value_hash]
            mapping.add_occurrence(candidate)
            return mapping

        # Case 2: New value - check for name collision
        suggested_name = self._normalize_name(candidate.suggested_name)

        if suggested_name in self._used_names:
            # Check if it's actually the same value (shouldn't happen due to Case 1)
            existing_hash = self._by_name.get(suggested_name)
            if existing_hash != value_hash:
                # True collision: different value, same suggested name
                suggested_name = self._resolve_collision(suggested_name, candidate)

        # Case 3: Create new mapping
        mapping = SecretMapping.from_candidate(suggested_name, candidate)

        self._by_value[value_hash] = mapping
        self._by_name[suggested_name] = value_hash
        self._used_names.add(suggested_name)

        return mapping

    def lookup_by_value(self, value: str) -> Optional[SecretMapping]:
        """Look up existing mapping for a value."""
        value_hash = hashlib.sha256(value.encode()).hexdigest()
        return self._by_value.get(value_hash)

    def lookup_by_name(self, name: str) -> Optional[SecretMapping]:
        """Look up mapping by env var name."""
        value_hash = self._by_name.get(name)
        if value_hash:
            return self._by_value.get(value_hash)
        return None

    def all_mappings(self) -> List[SecretMapping]:
        """Return all registered mappings."""
        return list(self._by_value.values())

    def all_collisions(self) -> List[CollisionRecord]:
        """Return all collision records."""
        return list(self._collisions)

    @property
    def unique_secrets_count(self) -> int:
        """Number of unique secrets."""
        return len(self._by_value)

    @property
    def total_occurrences_count(self) -> int:
        """Total number of secret occurrences."""
        return sum(len(m.occurrences) for m in self._by_value.values())

    def format_for_prompt(self, max_entries: int = 50) -> str:
        """
        Format registry as compact context for LLM prompt injection.

        Design goals:
        - Minimize token usage
        - Clearly communicate existing mappings
        - Enable LLM to recognize duplicate values
        """
        if not self._by_value:
            return "No environment variables have been assigned yet."

        lines = ["## Existing Environment Variables (reuse these names for same values):"]

        mappings = sorted(self._by_value.values(), key=lambda m: m.env_var_name)[:max_entries]

        for mapping in mappings:
            # Show truncated value for recognition
            val = mapping.original_value
            if len(val) > 16:
                preview = f"{val[:8]}...{val[-4:]}"
            else:
                preview = val

            # Escape special characters
            preview = preview.replace("\n", "\\n").replace('"', '\\"')
            lines.append(f'  {mapping.env_var_name}: "{preview}"')

        if len(self._by_value) > max_entries:
            lines.append(f"  ... and {len(self._by_value) - max_entries} more")

        lines.append("")
        lines.append("If you find a value matching an existing mapping, use the SAME env var name.")
        lines.append("For NEW secrets, suggest a unique name not in the list above.")

        return "\n".join(lines)
