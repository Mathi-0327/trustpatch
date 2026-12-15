"""Sandboxed subprocess runner for static analyzers (never executes user code)."""

import asyncio
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

T = TypeVar("T")

_ANALYZER_SEMAPHORE = asyncio.Semaphore(4)


@dataclass(slots=True)
class SubprocessOutcome:
    """Result of a sandboxed analyzer subprocess execution."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int


def _scrubbed_env() -> dict[str, str]:
    """Build a minimal environment without API keys, secrets, or proxy settings."""
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "PYTHONIOENCODING": "utf-8",
    }
    if os.name == "nt":
        for win_key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
            val = os.environ.get(win_key)
            if val:
                env[win_key] = val
    else:
        env["HOME"] = "/tmp"  # noqa: S108  # nosec B108 - isolated per-process tmpfs home
        env["TMPDIR"] = "/tmp"  # noqa: S108  # nosec B108
    return env


def _posix_rlimits() -> None:
    """Apply resource limits inside POSIX child analyzer processes."""
    if sys.platform == "win32":
        return
    import resource  # noqa: PLC0415

    cpu_limit = 30
    mem_limit = 512 * 1024 * 1024
    fsize_limit = 5 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
    try:
        resource.setrlimit(resource.RLIMIT_AS, (mem_limit, mem_limit))
    except (ValueError, OSError):
        pass
    resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_limit, fsize_limit))


async def run_sandboxed_subprocess(
    cmd: list[str],
    cwd: Path,
    timeout_seconds: int = 30,
) -> SubprocessOutcome:
    """Execute an analyzer command without a shell, under timeout and concurrency cap."""
    start = time.perf_counter()
    preexec = _posix_rlimits if sys.platform != "win32" else None

    async with _ANALYZER_SEMAPHORE:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(cwd),
            env=_scrubbed_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            preexec_fn=preexec,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(),
                timeout=float(timeout_seconds),
            )
            elapsed = int((time.perf_counter() - start) * 1000)
            return SubprocessOutcome(
                returncode=proc.returncode if proc.returncode is not None else 1,
                stdout=stdout_b.decode("utf-8", errors="replace"),
                stderr=stderr_b.decode("utf-8", errors="replace"),
                timed_out=False,
                duration_ms=elapsed,
            )
        except TimeoutError:
            proc.kill()
            await proc.wait()
            elapsed = int((time.perf_counter() - start) * 1000)
            return SubprocessOutcome(
                returncode=-1,
                stdout="",
                stderr="Analyzer timed out",
                timed_out=True,
                duration_ms=elapsed,
            )


async def with_private_temp_file(
    source_code: str,
    extension: str,
    fn: Callable[[Path], Awaitable[T]],
) -> T:
    """Write submitted code to a private 0700 temp dir as submission.<ext> and clean up."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="tp_"))
    try:
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError:
            pass
        safe_ext = extension if extension.startswith(".") else f".{extension}"
        target_file = tmp_dir / f"submission{safe_ext}"
        target_file.write_text(source_code, encoding="utf-8", newline="\n")
        try:
            os.chmod(target_file, 0o600)
        except OSError:
            pass
        return await fn(target_file)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
