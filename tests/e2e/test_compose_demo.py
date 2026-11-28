"""End-to-end Compose smoke test.

Run with ``PEPPERTRAP_E2E=1 pytest -m e2e``.  Docker and the Compose plugin
must be available.  The test is skipped by default so the normal unit and
integration suite stays fast.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.e2e]

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(
    os.environ.get("PEPPERTRAP_E2E") != "1",
    reason="set PEPPERTRAP_E2E=1 to run the Compose smoke test",
)
def test_compose_demo_triggers_misuse_alert() -> None:
    subprocess.run(
        [sys.executable, "scripts/bootstrap_demo.py", "--non-interactive"],
        cwd=ROOT,
        check=True,
    )
    try:
        subprocess.run(
            ["docker", "compose", "up", "-d", "--build", "--wait", "--wait-timeout", "240"],
            cwd=ROOT,
            check=True,
        )
        subprocess.run(
            ["docker", "compose", "--profile", "demo", "run", "--rm", "demo"],
            cwd=ROOT,
            check=True,
        )
        result = subprocess.run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "detector",
                "python",
                "-m",
                "services.detector.cli",
                "list",
                "--status",
                "active",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "bait_misuse" in result.stdout
    finally:
        subprocess.run(["docker", "compose", "down", "-v"], cwd=ROOT, check=False)
