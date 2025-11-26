"""LLM client for llama.cpp server (OpenAI-compatible API)."""

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import requests

from cloudify.core.errors import LLMConnectionError, LLMResponseError, LLMTimeoutError
from cloudify.llm.grammar import (
    SECRET_EXTRACTION_GRAMMAR,
    build_system_prompt,
    build_user_prompt,
)


@dataclass
class LLMResponse:
    """Response from LLM analysis."""

    secrets: List[Dict[str, Any]]
    tokens_used: int
    raw_response: str


class LlamaClient:
    """OpenAI-compatible client for llama.cpp server."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        timeout: int = 120,
        temperature: float = 0.1,
        max_tokens: int = 2000,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.temperature = temperature
        self.max_tokens = max_tokens

    def health_check(self) -> bool:
        """Check if the server is healthy and ready."""
        try:
            response = requests.get(f"{self.base_url}/health", timeout=5)
            if response.status_code == 200:
                data = response.json()
                return data.get("status") == "ok"
            return response.status_code == 200
        except requests.exceptions.RequestException:
            return False

    def tokenize(self, text: str) -> List[int]:
        """Tokenize text using the server's tokenizer."""
        try:
            response = requests.post(
                f"{self.base_url}/tokenize",
                json={"content": text},
                timeout=30,
            )
            response.raise_for_status()
            return response.json().get("tokens", [])
        except requests.exceptions.RequestException as e:
            raise LLMConnectionError(f"Tokenization failed: {e}")

    def count_tokens(self, text: str) -> int:
        """Count tokens in text."""
        return len(self.tokenize(text))

    def analyze_chunk(
        self,
        code_content: str,
        file_path: str,
        language: str,
        start_line: int,
        end_line: int,
        registry_context: str = "",
        use_grammar: bool = True,
    ) -> LLMResponse:
        """
        Analyze a code chunk for secrets.

        Args:
            code_content: The code to analyze
            file_path: Path to the file being analyzed
            language: Programming language
            start_line: Starting line number (1-indexed)
            end_line: Ending line number
            registry_context: Formatted registry context to inject
            use_grammar: Whether to use GBNF grammar constraint

        Returns:
            LLMResponse with detected secrets
        """
        system_prompt = build_system_prompt(registry_context)
        user_prompt = build_user_prompt(
            code_content=code_content,
            file_path=file_path,
            language=language,
            start_line=start_line,
            end_line=end_line,
        )

        request_body: Dict[str, Any] = {
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": False,
        }

        # Add grammar constraint if enabled
        if use_grammar:
            request_body["grammar"] = SECRET_EXTRACTION_GRAMMAR

        try:
            response = requests.post(
                f"{self.base_url}/v1/chat/completions",
                json=request_body,
                timeout=self.timeout,
            )
            response.raise_for_status()

        except requests.exceptions.Timeout:
            raise LLMTimeoutError(f"Request timed out after {self.timeout}s")
        except requests.exceptions.ConnectionError as e:
            raise LLMConnectionError(f"Cannot connect to LLM server: {e}")
        except requests.exceptions.HTTPError as e:
            raise LLMResponseError(f"HTTP error: {e}")

        try:
            data = response.json()
        except json.JSONDecodeError as e:
            raise LLMResponseError(f"Invalid JSON response: {e}")

        # Extract response content
        choices = data.get("choices", [])
        if not choices:
            raise LLMResponseError("No choices in response")

        content = choices[0].get("message", {}).get("content", "")
        tokens_used = data.get("usage", {}).get("total_tokens", 0)

        # Parse JSON from response
        secrets = self._parse_secrets(content)

        return LLMResponse(
            secrets=secrets,
            tokens_used=tokens_used,
            raw_response=content,
        )

    def _parse_secrets(self, content: str) -> List[Dict[str, Any]]:
        """Parse secrets from LLM response."""
        content = content.strip()

        # Try direct JSON parse
        try:
            result = json.loads(content)
            if isinstance(result, list):
                return self._validate_secrets(result)
        except json.JSONDecodeError:
            pass

        # Try to extract JSON from markdown code blocks
        if "```" in content:
            import re

            matches = re.findall(r"```(?:json)?\s*([\s\S]*?)```", content)
            for match in matches:
                try:
                    result = json.loads(match.strip())
                    if isinstance(result, list):
                        return self._validate_secrets(result)
                except json.JSONDecodeError:
                    continue

        # Try to find array in content
        import re

        array_match = re.search(r"\[[\s\S]*\]", content)
        if array_match:
            try:
                result = json.loads(array_match.group())
                if isinstance(result, list):
                    return self._validate_secrets(result)
            except json.JSONDecodeError:
                pass

        # Return empty if nothing found
        return []

    def _validate_secrets(self, secrets: List[Any]) -> List[Dict[str, Any]]:
        """Validate and normalize secret entries."""
        validated = []

        for secret in secrets:
            if not isinstance(secret, dict):
                continue

            # Check required fields
            required = ["line_number", "original_value", "suggested_env_var"]
            if not all(k in secret for k in required):
                continue

            # Normalize entry
            entry = {
                "line_number": int(secret.get("line_number", 0)),
                "column_start": int(secret.get("column_start", 0)),
                "column_end": int(secret.get("column_end", 0)),
                "original_value": str(secret.get("original_value", "")),
                "suggested_env_var": str(secret.get("suggested_env_var", "")),
                "confidence": float(secret.get("confidence", 0.8)),
            }

            # Skip if value is empty
            if not entry["original_value"]:
                continue

            validated.append(entry)

        return validated


def create_client(
    url: str = "http://127.0.0.1:8080",
    timeout: int = 120,
    temperature: float = 0.1,
    max_tokens: int = 2000,
) -> LlamaClient:
    """Create a configured LLM client."""
    return LlamaClient(
        base_url=url,
        timeout=timeout,
        temperature=temperature,
        max_tokens=max_tokens,
    )
