from __future__ import annotations

from pathlib import Path

from oci_emergency_patcher.publish_guard import main


def test_publish_guard_blocks_runtime_data(tmp_path: Path):
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "scan.json").write_text("{}", encoding="utf-8")

    assert main(["--root", str(tmp_path)]) == 1


def test_publish_guard_allows_source_without_ocids(tmp_path: Path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "tool.py").write_text("print('ok')\n", encoding="utf-8")

    assert main(["--root", str(tmp_path)]) == 0
