"""Main orchestrator that ties all components together."""

from pathlib import Path
from typing import List, Optional

from rich.console import Console

from cloudify.artifacts.audit_log import AuditLogBuilder
from cloudify.artifacts.env_generator import EnvGenerator
from cloudify.cli.progress import ProgressReporter
from cloudify.context.chunker import CodeChunker
from cloudify.context.token_counter import HybridTokenCounter, TokenBudgetCalculator
from cloudify.core.config import CloudifyConfig, get_language
from cloudify.core.errors import CloudifyError, ErrorCollector, LLMConnectionError
from cloudify.core.file_walker import FileInfo, FileWalker
from cloudify.core.registry import SecretCandidate, SecretRegistry, SecretSource
from cloudify.llm.client import LlamaClient
from cloudify.transform.patcher import Patcher

console = Console()


class Orchestrator:
    """
    Main orchestrator for the anonymization pipeline.

    Coordinates:
    1. File discovery and filtering
    2. Code chunking for context management
    3. LLM analysis for secret detection
    4. AST transformation for code modification
    5. Artifact generation (.env, audit log)
    """

    def __init__(self, config: CloudifyConfig):
        self.config = config
        self.error_collector = ErrorCollector()

        # Initialize components
        self.token_counter = HybridTokenCounter(llm_url=config.llm.url)
        self.budget_calculator = TokenBudgetCalculator(
            max_context_tokens=config.llm.context_size,
            system_prompt_reserve=config.context.system_prompt_reserve,
            output_reserve=config.context.output_reserve,
            min_code_content=config.context.min_code_content,
        )
        self.chunker = CodeChunker(token_counter=self.token_counter)
        self.llm_client = LlamaClient(
            base_url=config.llm.url,
            timeout=config.llm.timeout,
            temperature=config.llm.temperature,
            max_tokens=config.llm.max_tokens,
        )
        self.registry = SecretRegistry()
        self.patcher = Patcher()
        self.audit_builder = AuditLogBuilder()

        # Progress reporter
        self.progress = ProgressReporter(verbose=config.verbose)

    def run(self) -> bool:
        """
        Run the complete anonymization pipeline.

        Returns:
            True if successful, False if errors occurred
        """
        self.audit_builder.start()
        self.audit_builder.set_config(
            {
                "target_dir": str(self.config.target_dir),
                "output_dir": str(self.config.output_dir),
                "llm_url": self.config.llm.url,
                "context_size": self.config.llm.context_size,
                "dry_run": self.config.dry_run,
            }
        )

        # Check LLM server
        if not self._check_llm_server():
            return False

        # Discover files
        file_walker = FileWalker(self.config.target_dir, self.config.scanning)
        files = list(file_walker.processable_files())

        if not files:
            console.print("[yellow]No files found to process[/yellow]")
            return True

        console.print(f"Found [cyan]{len(files)}[/cyan] files to analyze")

        # Process files
        with self.progress.file_scan_progress(len(files)) as progress:
            for file_info in files:
                self._process_file(file_info)
                progress.update_file(str(file_info.relative_path))

        # Generate artifacts
        self._generate_artifacts()

        # Print summary
        self.progress.print_summary()

        # Check for errors
        if self.error_collector.has_fatal():
            console.print(
                f"[red]Fatal error:[/red] {self.error_collector.fatal_error}"
            )
            return False

        if self.error_collector.has_errors():
            console.print(
                f"[yellow]Completed with {len(self.error_collector.errors)} errors[/yellow]"
            )

        return True

    def _check_llm_server(self) -> bool:
        """Check if LLM server is available."""
        console.print(f"Checking LLM server at [cyan]{self.config.llm.url}[/cyan]...")

        if not self.llm_client.health_check():
            error = LLMConnectionError(
                f"Cannot connect to LLM server at {self.config.llm.url}"
            )
            self.error_collector.handle(error)
            console.print(f"[red]Error:[/red] {error}")
            return False

        console.print("[green]LLM server is ready[/green]")
        return True

    def _process_file(self, file_info: FileInfo) -> None:
        """Process a single file."""
        file_path = file_info.path
        language = file_info.language

        if not language:
            self.audit_builder.add_file_skipped(
                str(file_info.relative_path), "unsupported_language"
            )
            return

        try:
            content = file_path.read_text()
        except Exception as e:
            self.audit_builder.add_file_error(str(file_info.relative_path), str(e))
            self.progress.report_error(str(e), str(file_info.relative_path))
            return

        # Chunk the file
        chunks = list(
            self.chunker.chunk_file(
                content=content,
                file_path=str(file_info.relative_path),
                language=language,
            )
        )

        # Analyze each chunk
        file_secrets: List[dict] = []

        for chunk in chunks:
            try:
                secrets = self._analyze_chunk(chunk, language)
                file_secrets.extend(secrets)
            except CloudifyError as e:
                if not self.error_collector.handle(e):
                    return  # Fatal error
                self.progress.report_error(str(e), str(file_info.relative_path))

        if not file_secrets:
            self.audit_builder.add_file_scanned(str(file_info.relative_path), 0)
            return

        # Register secrets and apply transformations
        secrets_for_transform = []

        for secret in file_secrets:
            # Filter by confidence
            if secret.get("confidence", 0) < self.config.context.min_confidence:
                continue

            # Register in registry
            candidate = SecretCandidate(
                file_path=str(file_info.relative_path),
                line_number=secret.get("line_number", 0),
                column_start=secret.get("column_start", 0),
                column_end=secret.get("column_end", 0),
                original_value=secret.get("original_value", ""),
                suggested_name=secret.get("suggested_env_var", ""),
                confidence=secret.get("confidence", 0.8),
                source=SecretSource.LLM_SEMANTIC,
            )

            mapping = self.registry.register(candidate)
            secret["env_var"] = mapping.env_var_name

            self.progress.found_secret(
                mapping.env_var_name,
                str(file_info.relative_path),
                secret.get("line_number", 0),
            )

            secrets_for_transform.append(secret)

        # Transform file if not dry-run
        if secrets_for_transform and not self.config.dry_run:
            result = self.patcher.transform_file(
                file_path=file_path,
                secrets=secrets_for_transform,
                backup=self.config.output.backup,
            )

            if result.success:
                self.patcher.apply_transform(result, dry_run=False)

        self.audit_builder.add_file_scanned(
            str(file_info.relative_path), len(secrets_for_transform)
        )

    def _analyze_chunk(self, chunk, language: str) -> List[dict]:
        """Analyze a code chunk using LLM."""
        # Get registry context for prompt
        registry_context = self.registry.format_for_prompt()
        registry_tokens = self.token_counter.estimate(registry_context)

        # Check budget
        try:
            budget = self.budget_calculator.calculate_budget(registry_tokens)
        except ValueError as e:
            self.audit_builder.add_warning(f"Budget exceeded: {e}")
            return []

        # Call LLM
        self.progress.llm_call()

        response = self.llm_client.analyze_chunk(
            code_content=chunk.content,
            file_path=chunk.file_path,
            language=language,
            start_line=chunk.start_line,
            end_line=chunk.end_line,
            registry_context=registry_context,
            use_grammar=self.config.llm.use_grammar,
        )

        self.audit_builder.record_llm_call(response.tokens_used)

        return response.secrets

    def _generate_artifacts(self) -> None:
        """Generate output artifacts."""
        output_dir = self.config.output_dir
        output_dir.mkdir(parents=True, exist_ok=True)

        # Generate .env file
        if self.registry.unique_secrets_count > 0:
            env_generator = EnvGenerator()
            env_path = output_dir / self.config.output.env_file
            env_generator.generate(
                registry=self.registry,
                output_path=env_path,
                project_root=self.config.target_dir,
            )
            console.print(f"Generated [cyan]{env_path}[/cyan]")

            # Generate .env.example
            example_path = output_dir / self.config.output.env_example
            env_generator.generate_example(
                registry=self.registry,
                output_path=example_path,
            )
            console.print(f"Generated [cyan]{example_path}[/cyan]")

        # Add mappings to audit log
        for mapping in self.registry.all_mappings():
            self.audit_builder.add_secret_from_mapping(mapping)

        # Add collisions to audit log
        self.audit_builder.add_collisions_from_registry(self.registry)

        # Add warnings from error collector
        for warning in self.error_collector.warnings:
            self.audit_builder.add_warning(warning)

        # Save audit log
        audit_log = self.audit_builder.build()
        audit_path = output_dir / self.config.output.audit_log
        audit_log.save(audit_path)
        console.print(f"Generated [cyan]{audit_path}[/cyan]")
