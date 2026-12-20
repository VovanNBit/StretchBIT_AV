from pathlib import Path
import re

import pytest

from dev_tools.decompiler import build_native_bridge as bridge


def test_bridge_build_rejects_output_outside_isolated_build_root(tmp_path, monkeypatch):
    monkeypatch.setattr(bridge, "ROOT", tmp_path)
    target = tmp_path / "tools/bin/rizin"
    with pytest.raises(ValueError, match="below this checkout"):
        bridge.build(target, "prepare")
    assert not target.exists()


def test_bridge_source_and_dependency_revisions_are_immutable():
    commits = [bridge.RIZIN, bridge.PLUGIN, bridge.GHIDRA]
    commits.extend(commit for _, commit in bridge.WRAP_PINS.values())
    assert all(re.fullmatch(r"[a-f0-9]{40}", commit) for commit in commits)


def test_bridge_build_tools_have_exact_versions_and_wheel_hashes():
    path = Path(bridge.__file__).with_name("native_bridge_requirements.txt")
    requirements = [line for line in path.read_text().splitlines() if line and not line.startswith("#")]
    assert len(requirements) == 6
    assert all(re.fullmatch(r"[\w.-]+==[\w.]+ --hash=sha256:[a-f0-9]{64}", line) for line in requirements)
