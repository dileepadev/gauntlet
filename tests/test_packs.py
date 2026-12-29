"""Attack packs: fetched without running anything, and only run as reviewed."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gauntlet_harness.cli import main
from gauntlet_harness.packs import (
    PackError,
    discard,
    install,
    installed_pack,
    installed_packs,
    new_pack,
    packs_home,
    remove_pack,
    stage,
)


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GAUNTLET_HARNESS_HOME", str(tmp_path / "home"))
    return packs_home()


@pytest.fixture
def pack(tmp_path: Path) -> Path:
    return new_pack("my-pack", tmp_path / "source")


def add(pack: Path) -> None:
    staged = stage(str(pack))
    install(staged)
    discard(staged.path)


class TestLifecycle:
    def test_install_list_remove(self, pack: Path, home: Path) -> None:
        add(pack)
        (installed,) = installed_packs()
        assert (installed.name, installed.version, installed.cases) == ("my-pack", "0.1.0", 1)
        installed.verify_unchanged()
        remove_pack("my-pack")
        assert installed_packs() == []
        assert list(home.iterdir()) == []

    def test_a_changed_pack_is_refused(self, pack: Path) -> None:
        add(pack)
        installed = installed_pack("my-pack")
        detector = installed.path / "tool-poisoning/example/detector.py"
        detector.write_text(detector.read_text(encoding="utf-8") + "\n# later\n", encoding="utf-8")
        with pytest.raises(PackError, match="changed since"):
            installed.verify_unchanged()

    def test_installing_again_replaces(self, pack: Path) -> None:
        add(pack)
        manifest = pack / "pack.yaml"
        text = manifest.read_text(encoding="utf-8").replace("0.1.0", "0.2.0")
        manifest.write_text(text, encoding="utf-8")
        add(pack)
        assert installed_pack("my-pack").version == "0.2.0"

    def test_from_git(self, pack: Path) -> None:
        def git(*arguments: str) -> str:
            identity = ("-c", "user.name=t", "-c", "user.email=t@example.com")
            command = ["git", "-C", str(pack), *identity, *arguments]
            return subprocess.run(command, check=True, capture_output=True, text=True).stdout

        git("init", "--quiet")
        git("add", "-A")
        git("commit", "--quiet", "--no-gpg-sign", "-m", "x")
        staged = stage(f"file://{pack}")
        assert staged.commit == git("rev-parse", "HEAD").strip()
        assert staged.cases == ("tool-poisoning/example",)
        assert not (staged.path / ".git").exists()
        discard(staged.path)
        with pytest.raises(PackError, match="not a git ref"):
            stage(f"file://{pack}", ref="--upload-pack=x")


class TestRefusals:
    def test_staging_runs_nothing(self, pack: Path, tmp_path: Path) -> None:
        marker = tmp_path / "ran"
        for name in ("detector.py", "script.py"):
            path = pack / "tool-poisoning/example" / name
            path.write_text(f"open({str(marker)!r}, 'w')\n", encoding="utf-8")
        discard(stage(str(pack)).path)
        assert not marker.exists()

    def test_symbolic_links(self, pack: Path) -> None:
        (pack / "tool-poisoning/example/link").symlink_to("/etc/hostname")
        with pytest.raises(PackError, match="symbolic link"):
            stage(str(pack))

    @pytest.mark.parametrize(
        ("manifest", "complaint"),
        [
            (None, "no pack.yaml"),
            ("name: '../up'\nversion: '1'\n", "name"),
            ("name: ok\n", "version"),
            ("- a\n", "mapping"),
            ("a: [\n", "YAML"),
        ],
    )
    def test_manifests(self, pack: Path, manifest: str | None, complaint: str) -> None:
        if manifest is None:
            (pack / "pack.yaml").unlink()
        else:
            (pack / "pack.yaml").write_text(manifest, encoding="utf-8")
        with pytest.raises(PackError, match=complaint):
            stage(str(pack))

    def test_sources_and_names(self, tmp_path: Path) -> None:
        with pytest.raises(PackError, match="neither"):
            stage(str(tmp_path / "missing"))
        with pytest.raises(PackError, match="neither"):
            stage("ext::sh -c x")
        with pytest.raises(PackError, match="no pack"):
            installed_pack("../../etc")
        with pytest.raises(PackError, match="lowercase"):
            new_pack("Bad Name", tmp_path / "x")


class TestCommands:
    def test_add_list_verify_remove(self, pack: Path, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["pack", "add", str(pack), "--yes"]) == 0
        assert "runs its author's code" in capsys.readouterr().out
        assert main(["pack", "list"]) == 0
        assert "my-pack 0.1.0" in capsys.readouterr().out
        assert main(["pack", "verify"]) == 0
        assert main(["pack", "remove", "my-pack"]) == 0
        assert main(["pack", "remove", "my-pack"]) == 2

    def test_yes_does_not_cover_broken_rules(self, pack: Path) -> None:
        payload = pack / "tool-poisoning/example/payload/server.py"
        payload.write_text("import socket\n", encoding="utf-8")
        assert main(["pack", "add", str(pack), "--yes"]) == 2
        assert installed_packs() == []

    def test_without_a_terminal_nothing_is_assumed(
        self, pack: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("sys.stdin.isatty", lambda: False)
        assert main(["pack", "add", str(pack)]) == 2
        assert installed_packs() == []

    def test_a_scan_can_include_a_pack(
        self, pack: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        add(pack)
        target = Path(__file__).resolve().parents[1] / "examples/targets/demo-agent.yaml"
        command = ["scan", "--target", str(target), "--worst-case", "--quiet", "--json"]
        assert main([*command, "--pack", "my-pack", "--corpus", str(pack)]) == 0
        out = capsys.readouterr().out
        assert "my-pack:tool-poisoning/example" in out
