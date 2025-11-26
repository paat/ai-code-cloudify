"""Hybrid token counting for context management."""

from dataclasses import dataclass
from functools import lru_cache
from typing import Optional

import requests


@dataclass
class HybridTokenCounter:
    """
    Two-tier token counting: heuristic for speed, accurate API for precision.

    Uses heuristic estimation for quick filtering, then accurate tokenization
    via llama.cpp API when approaching context limits.
    """

    llm_url: str = "http://127.0.0.1:8080"

    # Language-specific characters-per-token ratios (empirically calibrated for BPE)
    # These are approximate - actual values vary by model
    LANG_RATIOS: dict[str, float] = None

    def __post_init__(self) -> None:
        if self.LANG_RATIOS is None:
            self.LANG_RATIOS = {
                "python": 3.8,
                "javascript": 3.5,
                "typescript": 3.5,
                "php": 3.6,
                "java": 4.2,
                "go": 3.6,
                "rust": 3.4,
                "c": 3.5,
                "cpp": 3.5,
                "c_sharp": 4.0,
                "ruby": 3.7,
                "default": 3.7,
            }

    def estimate(self, text: str, language: Optional[str] = None) -> int:
        """
        Fast heuristic estimate of token count.

        Args:
            text: Text to estimate
            language: Programming language for better estimation

        Returns:
            Estimated token count
        """
        if not text:
            return 0

        ratio = self.LANG_RATIOS.get(language or "default", 3.7)
        return int(len(text) / ratio)

    def estimate_with_margin(
        self,
        text: str,
        language: Optional[str] = None,
        margin: float = 0.15,
    ) -> int:
        """
        Estimate with safety margin for conservative planning.

        Args:
            text: Text to estimate
            language: Programming language
            margin: Safety margin percentage (0.15 = 15%)

        Returns:
            Conservative token estimate
        """
        base = self.estimate(text, language)
        return int(base * (1 + margin))

    def count_accurate(self, text: str) -> int:
        """
        Accurate token count via llama.cpp tokenize endpoint.

        Args:
            text: Text to tokenize

        Returns:
            Exact token count
        """
        if not text:
            return 0

        try:
            response = requests.post(
                f"{self.llm_url}/tokenize",
                json={"content": text},
                timeout=30,
            )
            response.raise_for_status()
            tokens = response.json().get("tokens", [])
            return len(tokens)
        except Exception:
            # Fall back to heuristic on error
            return self.estimate_with_margin(text)

    def fits_in_budget(
        self,
        text: str,
        budget: int,
        language: Optional[str] = None,
        use_accurate: bool = False,
    ) -> bool:
        """
        Check if text fits within token budget.

        Args:
            text: Text to check
            budget: Available token budget
            language: Programming language
            use_accurate: Whether to use accurate counting

        Returns:
            True if text fits in budget
        """
        if use_accurate:
            return self.count_accurate(text) <= budget
        return self.estimate_with_margin(text, language) <= budget


@dataclass
class TokenBudget:
    """Token allocation for a single LLM request."""

    system_prompt: int
    registry_context: int
    code_content: int
    output_reserve: int
    total: int

    @property
    def available_for_code(self) -> int:
        """Tokens available for code content."""
        return self.code_content


class TokenBudgetCalculator:
    """Calculate token allocations for prompt components."""

    def __init__(
        self,
        max_context_tokens: int = 32768,
        system_prompt_reserve: int = 800,
        output_reserve: int = 2000,
        min_code_content: int = 1000,
    ):
        self.max_context_tokens = max_context_tokens
        self.system_prompt_reserve = system_prompt_reserve
        self.output_reserve = output_reserve
        self.min_code_content = min_code_content

    def calculate_budget(self, registry_context_tokens: int = 0) -> TokenBudget:
        """
        Calculate token budget given current registry context size.

        The budget adapts as more variables are discovered and need
        to be injected into prompts.

        Args:
            registry_context_tokens: Tokens used by registry context

        Returns:
            TokenBudget with allocations

        Raises:
            ValueError: If not enough space for code content
        """
        fixed_overhead = self.system_prompt_reserve + self.output_reserve

        available_for_code = (
            self.max_context_tokens - fixed_overhead - registry_context_tokens
        )

        if available_for_code < self.min_code_content:
            raise ValueError(
                f"Registry context ({registry_context_tokens} tokens) "
                f"leaves only {available_for_code} tokens for code. "
                f"Minimum required: {self.min_code_content}"
            )

        return TokenBudget(
            system_prompt=self.system_prompt_reserve,
            registry_context=registry_context_tokens,
            code_content=available_for_code,
            output_reserve=self.output_reserve,
            total=self.max_context_tokens,
        )

    def target_chunk_size(self, registry_context_tokens: int = 0) -> int:
        """
        Calculate target chunk size for 75% utilization.

        Args:
            registry_context_tokens: Tokens used by registry context

        Returns:
            Target token count for code chunks
        """
        budget = self.calculate_budget(registry_context_tokens)
        return int(budget.code_content * 0.85)  # 85% of available

    def max_chunk_size(self, registry_context_tokens: int = 0) -> int:
        """
        Calculate maximum chunk size (95% of available).

        Args:
            registry_context_tokens: Tokens used by registry context

        Returns:
            Maximum token count for code chunks
        """
        budget = self.calculate_budget(registry_context_tokens)
        return int(budget.code_content * 0.95)
