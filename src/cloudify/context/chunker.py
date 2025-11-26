"""Code chunking with semantic awareness via tree-sitter."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List, Optional, Set

from cloudify.context.token_counter import HybridTokenCounter


@dataclass
class CodeChunk:
    """A chunk of code with metadata for context preservation."""

    content: str
    start_line: int  # 1-indexed, inclusive
    end_line: int  # 1-indexed, inclusive
    file_path: str
    language: str

    # Chunk position
    chunk_index: int = 0
    total_chunks: int = 1

    # Overlap tracking
    overlap_start_lines: int = 0
    overlap_end_lines: int = 0

    # Token information
    estimated_tokens: int = 0

    @property
    def line_count(self) -> int:
        """Number of lines in chunk."""
        return self.end_line - self.start_line + 1


@dataclass
class ChunkerConfig:
    """Configuration for code chunking."""

    # Token targets
    target_chunk_tokens: int = 24000
    max_chunk_tokens: int = 28000
    min_chunk_tokens: int = 500

    # Line-based chunking
    max_lines_per_chunk: int = 500
    overlap_lines: int = 10

    # Languages with tree-sitter support
    semantic_languages: Set[str] = field(
        default_factory=lambda: {
            "python",
            "javascript",
            "typescript",
            "php",
            "java",
            "go",
            "rust",
            "c",
            "cpp",
            "c_sharp",
            "ruby",
        }
    )


class CodeChunker:
    """
    Splits code into chunks for LLM analysis.

    Uses semantic boundaries (functions, classes) when possible,
    falls back to line-based chunking for unsupported languages.
    """

    def __init__(
        self,
        token_counter: HybridTokenCounter,
        config: Optional[ChunkerConfig] = None,
    ):
        self.token_counter = token_counter
        self.config = config or ChunkerConfig()

    def chunk_file(
        self,
        content: str,
        file_path: str,
        language: str,
    ) -> Iterator[CodeChunk]:
        """
        Split file content into chunks.

        Args:
            content: File content
            file_path: Path to file
            language: Programming language

        Yields:
            CodeChunk objects
        """
        if not content.strip():
            return

        # Estimate total tokens
        total_tokens = self.token_counter.estimate(content, language)

        # If file fits in one chunk, return as-is
        if total_tokens <= self.config.target_chunk_tokens:
            lines = content.splitlines()
            yield CodeChunk(
                content=content,
                start_line=1,
                end_line=len(lines),
                file_path=file_path,
                language=language,
                chunk_index=0,
                total_chunks=1,
                estimated_tokens=total_tokens,
            )
            return

        # Try semantic chunking for supported languages
        if language in self.config.semantic_languages:
            try:
                chunks = list(self._semantic_chunk(content, file_path, language))
                if chunks:
                    yield from chunks
                    return
            except Exception:
                pass  # Fall through to line-based

        # Fall back to line-based chunking
        yield from self._line_based_chunk(content, file_path, language)

    def _line_based_chunk(
        self,
        content: str,
        file_path: str,
        language: str,
    ) -> Iterator[CodeChunk]:
        """
        Simple line-based chunking with overlap.

        Splits at approximate token boundaries while maintaining
        line integrity and adding overlap for context.
        """
        lines = content.splitlines(keepends=True)
        total_lines = len(lines)

        if total_lines == 0:
            return

        # Calculate approximate lines per chunk
        avg_line_tokens = self.token_counter.estimate(content, language) / max(
            total_lines, 1
        )
        lines_per_chunk = int(self.config.target_chunk_tokens / max(avg_line_tokens, 1))
        lines_per_chunk = min(lines_per_chunk, self.config.max_lines_per_chunk)
        lines_per_chunk = max(lines_per_chunk, 50)  # At least 50 lines

        # Calculate number of chunks
        overlap = self.config.overlap_lines
        effective_chunk_size = lines_per_chunk - overlap
        num_chunks = max(1, (total_lines + effective_chunk_size - 1) // effective_chunk_size)

        for i in range(num_chunks):
            # Calculate line range
            start_idx = i * effective_chunk_size
            end_idx = min(start_idx + lines_per_chunk, total_lines)

            # Add overlap from previous chunk
            overlap_start = max(0, start_idx - overlap) if i > 0 else start_idx
            # Add overlap for next chunk
            overlap_end = min(end_idx + overlap, total_lines) if i < num_chunks - 1 else end_idx

            chunk_lines = lines[overlap_start:overlap_end]
            chunk_content = "".join(chunk_lines)

            estimated_tokens = self.token_counter.estimate(chunk_content, language)

            yield CodeChunk(
                content=chunk_content,
                start_line=overlap_start + 1,  # 1-indexed
                end_line=overlap_end,
                file_path=file_path,
                language=language,
                chunk_index=i,
                total_chunks=num_chunks,
                overlap_start_lines=start_idx - overlap_start,
                overlap_end_lines=overlap_end - end_idx,
                estimated_tokens=estimated_tokens,
            )

    def _semantic_chunk(
        self,
        content: str,
        file_path: str,
        language: str,
    ) -> Iterator[CodeChunk]:
        """
        Semantic chunking using tree-sitter AST.

        Groups code by semantic units (functions, classes) to maintain
        context integrity.
        """
        try:
            import tree_sitter_languages
        except ImportError:
            # tree-sitter not available, fall back to line-based
            yield from self._line_based_chunk(content, file_path, language)
            return

        try:
            parser = tree_sitter_languages.get_parser(language)
            tree = parser.parse(content.encode())
        except Exception:
            yield from self._line_based_chunk(content, file_path, language)
            return

        # Extract top-level nodes that define semantic boundaries
        boundary_types = self._get_boundary_types(language)
        units = self._extract_semantic_units(tree.root_node, content, boundary_types)

        if not units:
            yield from self._line_based_chunk(content, file_path, language)
            return

        # Group units into chunks
        yield from self._group_units(units, file_path, language)

    def _get_boundary_types(self, language: str) -> Set[str]:
        """Get AST node types that define semantic boundaries."""
        boundaries = {
            "python": {
                "function_definition",
                "async_function_definition",
                "class_definition",
            },
            "javascript": {
                "function_declaration",
                "class_declaration",
                "arrow_function",
                "method_definition",
            },
            "typescript": {
                "function_declaration",
                "class_declaration",
                "interface_declaration",
                "type_alias_declaration",
            },
            "php": {
                "function_definition",
                "class_declaration",
                "method_declaration",
                "trait_declaration",
            },
            "java": {
                "method_declaration",
                "class_declaration",
                "interface_declaration",
            },
            "go": {
                "function_declaration",
                "method_declaration",
                "type_declaration",
            },
            "rust": {
                "function_item",
                "impl_item",
                "struct_item",
                "enum_item",
            },
            "c_sharp": {
                "method_declaration",
                "class_declaration",
                "interface_declaration",
            },
        }
        return boundaries.get(language, set())

    def _extract_semantic_units(
        self,
        root_node,
        content: str,
        boundary_types: Set[str],
    ) -> List[dict]:
        """Extract semantic units from AST."""
        units = []

        def visit(node):
            if node.type in boundary_types:
                start_line = node.start_point[0] + 1  # 1-indexed
                end_line = node.end_point[0] + 1
                unit_content = content[node.start_byte : node.end_byte]

                units.append(
                    {
                        "type": node.type,
                        "start_line": start_line,
                        "end_line": end_line,
                        "content": unit_content,
                        "start_byte": node.start_byte,
                        "end_byte": node.end_byte,
                    }
                )

            for child in node.children:
                visit(child)

        visit(root_node)
        return sorted(units, key=lambda u: u["start_line"])

    def _group_units(
        self,
        units: List[dict],
        file_path: str,
        language: str,
    ) -> Iterator[CodeChunk]:
        """Group semantic units into appropriately sized chunks."""
        if not units:
            return

        current_units: List[dict] = []
        current_tokens = 0
        chunk_index = 0

        for unit in units:
            unit_tokens = self.token_counter.estimate(unit["content"], language)

            # If adding this unit exceeds target and we have units, yield current chunk
            if (
                current_tokens + unit_tokens > self.config.target_chunk_tokens
                and current_units
            ):
                yield self._build_chunk(
                    current_units, file_path, language, chunk_index
                )
                chunk_index += 1
                current_units = []
                current_tokens = 0

            # Handle units larger than max chunk size
            if unit_tokens > self.config.max_chunk_tokens:
                # Yield current units first
                if current_units:
                    yield self._build_chunk(
                        current_units, file_path, language, chunk_index
                    )
                    chunk_index += 1
                    current_units = []
                    current_tokens = 0

                # Split large unit using line-based chunking
                for sub_chunk in self._line_based_chunk(
                    unit["content"], file_path, language
                ):
                    sub_chunk.start_line = unit["start_line"] + sub_chunk.start_line - 1
                    sub_chunk.end_line = unit["start_line"] + sub_chunk.end_line - 1
                    sub_chunk.chunk_index = chunk_index
                    yield sub_chunk
                    chunk_index += 1
            else:
                current_units.append(unit)
                current_tokens += unit_tokens

        # Yield remaining units
        if current_units:
            yield self._build_chunk(current_units, file_path, language, chunk_index)

    def _build_chunk(
        self,
        units: List[dict],
        file_path: str,
        language: str,
        chunk_index: int,
    ) -> CodeChunk:
        """Build a CodeChunk from semantic units."""
        # Combine unit contents
        content = "\n\n".join(u["content"] for u in units)

        return CodeChunk(
            content=content,
            start_line=units[0]["start_line"],
            end_line=units[-1]["end_line"],
            file_path=file_path,
            language=language,
            chunk_index=chunk_index,
            total_chunks=0,  # Will be updated later
            estimated_tokens=self.token_counter.estimate(content, language),
        )
