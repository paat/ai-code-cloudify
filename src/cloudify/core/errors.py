"""Exception hierarchy for cloudify."""

from enum import Enum
from typing import Optional


class ErrorSeverity(Enum):
    """Severity levels for errors."""

    WARNING = "warning"  # Continue processing
    ERROR = "error"  # Skip current item, continue
    FATAL = "fatal"  # Stop processing


class CloudifyError(Exception):
    """Base exception for all cloudify errors."""

    severity: ErrorSeverity = ErrorSeverity.ERROR

    def __init__(self, message: str, file_path: Optional[str] = None):
        self.message = message
        self.file_path = file_path
        super().__init__(message)

    def __str__(self) -> str:
        if self.file_path:
            return f"{self.file_path}: {self.message}"
        return self.message


class LLMConnectionError(CloudifyError):
    """Cannot connect to LLM server."""

    severity = ErrorSeverity.FATAL


class LLMResponseError(CloudifyError):
    """Invalid response from LLM."""

    severity = ErrorSeverity.ERROR


class LLMTimeoutError(CloudifyError):
    """LLM request timed out."""

    severity = ErrorSeverity.ERROR


class ParseError(CloudifyError):
    """Failed to parse source file."""

    severity = ErrorSeverity.ERROR


class TransformError(CloudifyError):
    """Failed to transform source file."""

    severity = ErrorSeverity.ERROR


class ValidationError(CloudifyError):
    """Validation failed after transformation."""

    severity = ErrorSeverity.ERROR


class FileAccessError(CloudifyError):
    """Cannot read/write file."""

    severity = ErrorSeverity.ERROR


class ConfigurationError(CloudifyError):
    """Invalid configuration."""

    severity = ErrorSeverity.FATAL


class ContextBudgetExceededError(CloudifyError):
    """Context budget cannot accommodate required content."""

    severity = ErrorSeverity.ERROR

    def __init__(self, required: int, available: int, component: str):
        self.required = required
        self.available = available
        self.component = component
        super().__init__(
            f"{component} requires {required} tokens but only {available} available"
        )


class ErrorCollector:
    """Collects errors during processing for audit log."""

    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.fatal_error: Optional[CloudifyError] = None

    def handle(self, error: CloudifyError) -> bool:
        """
        Handle an error. Returns True if processing should continue.
        """
        if error.severity == ErrorSeverity.WARNING:
            self.warnings.append(str(error))
            return True
        elif error.severity == ErrorSeverity.ERROR:
            self.errors.append(str(error))
            return True
        else:  # FATAL
            self.fatal_error = error
            return False

    def has_fatal(self) -> bool:
        """Check if a fatal error occurred."""
        return self.fatal_error is not None

    def has_errors(self) -> bool:
        """Check if any errors occurred."""
        return len(self.errors) > 0 or self.has_fatal()
