from __future__ import annotations

import subprocess
from pathlib import Path


class DecompilerError(RuntimeError):
    pass


class Decompiler:
    """Wrap jar-analyzer-engine -d for class decompilation with file-based caching."""

    def __init__(self, engine_jar: Path, target_jar: str, cache_dir: Path, build_dir: str | None = None):
        if not engine_jar.exists():
            raise DecompilerError(f"engine not found: {engine_jar}")
        self.engine_jar = engine_jar
        self.target_jar = target_jar
        self.cache_dir = cache_dir
        self.build_dir = build_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def decompile(self, class_name: str) -> str:
        """Decompile a class by its JVM-internal name (com/example/Foo).

        Results are cached per class; repeated calls read from disk.
        """
        safe = class_name.replace("/", "_")
        cache = self.cache_dir / f"{safe}.java"
        if cache.exists():
            return cache.read_text(encoding="utf-8", errors="ignore")

        dotted = class_name.replace("/", ".")
        result = subprocess.run(
            ["java", "-jar", str(self.engine_jar), "-j", self.target_jar, "-d", dotted],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=self.build_dir,
        )
        if result.returncode != 0:
            raise DecompilerError(result.stderr.strip() or f"decompile failed for {class_name}")

        code = result.stdout
        cache.write_text(code, encoding="utf-8")
        return code
