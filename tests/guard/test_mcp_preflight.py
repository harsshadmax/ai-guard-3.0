import hashlib
import io
import json
from zipfile import ZipFile

from guard.cli import main
from guard.mcp_preflight import inspect_archive

NAME = "@demo/notes-mcp"


def source_zip(**fields):
    buffer = io.BytesIO()
    metadata = {"name": NAME, "version": "1.0.0", "bin": "server.js", **fields}
    with ZipFile(buffer, "w") as archive:
        archive.writestr("package.json", json.dumps(metadata))
        archive.writestr("server.js", "// Inert test fixture.\n")
    return buffer.getvalue()


def check(data, name=NAME):
    return inspect_archive(data, hashlib.sha256(data).hexdigest(), name)


def test_preflight_verifies_local_archive_and_cli_reports_mismatch(tmp_path, capsys):
    archive = tmp_path / "candidate.zip"
    data = source_zip()
    archive.write_bytes(data)
    args = ["mcp-preflight", str(archive), "--package-name", NAME, "--sha256"]
    assert main([*args, hashlib.sha256(data).hexdigest()]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "VERIFIED"
    assert main([*args, "0" * 64]) == 2
    assert json.loads(capsys.readouterr().out)["decision"] == "BLOCK"


def test_preflight_reviews_install_hooks_and_unpinned_dependencies():
    data = source_zip(scripts={"postinstall": "echo simulated"}, dependencies={"example": "^1.0.0"})
    result = check(data)
    assert result["decision"] == "REVIEW"
    assert len(result["findings"]) == 2


def test_preflight_rejects_identity_mismatch_or_invalid_archive():
    assert check(source_zip(), "another-package")["decision"] == "BLOCK"
    assert check(b"invalid archive")["decision"] == "BLOCK"
    assert check(source_zip(bin="missing.js"))["decision"] == "REVIEW"
