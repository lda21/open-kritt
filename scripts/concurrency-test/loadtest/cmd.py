"""Subprocess wrapper so every external command can be faked in tests."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Optional, Sequence


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str


class CommandRunner:
    """Runs argv lists without a shell. Output is returned, never echoed."""

    def run(self, argv: Sequence[str], *, input_text: Optional[str] = None, timeout: float = 60.0) -> Result:
        try:
            proc = subprocess.run(
                list(argv),
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return Result(127, "", f"{type(exc).__name__}")
        return Result(proc.returncode, proc.stdout, proc.stderr)

    def popen_lines(self, argv: Sequence[str]):
        """Start a long-running command whose stdout is read line by line."""

        return subprocess.Popen(list(argv), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
