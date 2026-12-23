from __future__ import annotations

from pathlib import Path

import pytest

from verifymcp.policy import CompiledPolicy, load_policy

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def policy(tmp_path: Path) -> CompiledPolicy:
    return load_policy(PROJECT_ROOT / "policies" / "default.yaml", workspace_root=tmp_path)


@pytest.fixture
def audit_dir(tmp_path: Path) -> Path:
    return tmp_path / "audit"
