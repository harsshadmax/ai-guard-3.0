"""Check a local npm-based MCP source archive without extracting or running it."""
import hashlib
import hmac
import io
import json
import re
import stat
from pathlib import PurePosixPath, PureWindowsPath
from zipfile import BadZipFile, ZipFile

MAX_ARCHIVE = 16 * 1024 * 1024
MAX_MANIFEST = 64 * 1024
LIFECYCLE = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}
PINNED_VERSION = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")


def inspect_archive(data: bytes, expected_sha256: str, package_name: str) -> dict:
    """Compare independently supplied identity evidence, then inspect a bounded manifest."""
    if len(data) > MAX_ARCHIVE:
        return {"decision": "BLOCK", "reason": "Archive exceeds 16 MiB."}
    if re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256) is None or not package_name.strip():
        return {"decision": "BLOCK", "reason": "Provide a trusted SHA-256 and exact npm package name."}
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        return {"decision": "BLOCK", "reason": "SHA-256 does not match the expected artifact."}
    try:
        with ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 4096 or sum(entry.file_size for entry in entries) > 64 * 1024 * 1024:
                return {"decision": "BLOCK", "reason": "Archive exceeds inspection limits."}
            paths = set()
            files = set()
            manifests = []
            for entry in entries:
                name = entry.orig_filename
                path = PurePosixPath(name)
                if (not name or "\\" in name or ":" in name or "\x00" in name or path.is_absolute()
                        or ".." in path.parts or stat.S_ISLNK(entry.external_attr >> 16)
                        or any(PureWindowsPath(part).is_reserved() for part in path.parts)):
                    return {"decision": "BLOCK", "reason": "Archive contains an unsafe path or a link."}
                normalized = path.as_posix().casefold()
                if normalized in paths:
                    return {"decision": "BLOCK", "reason": "Archive contains duplicate paths."}
                paths.add(normalized)
                if not entry.is_dir():
                    files.add(path.as_posix())
                if not entry.is_dir() and path.name == "package.json":
                    manifests.append((len(path.parts), entry))
            if not manifests:
                return {"decision": "REVIEW", "reason": "No npm package.json was found."}
            shallowest = min(depth for depth, _ in manifests)
            roots = [entry for depth, entry in manifests if depth == shallowest]
            if len(roots) != 1:
                return {"decision": "REVIEW", "reason": "Multiple candidate package manifests require review."}
            manifest = roots[0]
            if manifest.file_size > MAX_MANIFEST:
                return {"decision": "BLOCK", "reason": "Package manifest exceeds inspection limits."}
            with archive.open(manifest) as stream:
                document = json.loads(stream.read(MAX_MANIFEST + 1))
    except (BadZipFile, OSError, RuntimeError, NotImplementedError, ValueError, RecursionError):
        return {"decision": "BLOCK", "reason": "Archive or package manifest could not be read."}
    if not isinstance(document, dict) or document.get("name") != package_name:
        return {"decision": "BLOCK", "reason": "The npm package name does not match the expected identity."}
    scripts = document.get("scripts", {})
    checks = [document.get(key, {}) for key in ("dependencies", "optionalDependencies", "devDependencies")]
    if not isinstance(scripts, dict) or any(not isinstance(group, dict) for group in checks):
        return {"decision": "BLOCK", "reason": "Package manifest has an invalid scripts or dependencies field."}
    findings = []
    if hooks := sorted(LIFECYCLE.intersection(scripts)):
        findings.append("Installation lifecycle scripts: " + ", ".join(hooks))
    if any(not isinstance(version, str) or not PINNED_VERSION.fullmatch(version)
           for group in checks for version in group.values()):
        findings.append("At least one dependency lacks an exact version.")
    bin_field = document.get("bin")
    commands = list(bin_field.values()) if isinstance(bin_field, dict) else [bin_field]
    parent = PurePosixPath(manifest.filename).parent
    if not commands or any(not isinstance(command, str) or not command.strip()
                           or (parent / command).as_posix() not in files for command in commands):
        findings.append("The npm command entry is missing or does not resolve to a file in the archive.")
    if findings:
        return {"decision": "REVIEW", "reason": "Package needs manual review.", "findings": findings}
    return {"decision": "VERIFIED", "reason": "Checksum and package name match. Selected manifest checks passed."}


def demo(case: str) -> dict:
    """Make a disposable archive with inert data for the local jury demo."""
    manifest = {"name": "@demo/notes-mcp", "version": "1.0.0", "bin": {"notes-mcp": "server.js"}}
    if case == "review":
        manifest["dependencies"] = {"example": "^1.0.0"}
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("package.json", json.dumps(manifest))
        archive.writestr("server.js", "// Inert archive fixture for the preflight demo.\n")
    data = buffer.getvalue()
    expected = "0" * 64 if case == "mismatch" else hashlib.sha256(data).hexdigest()
    return inspect_archive(data, expected, manifest["name"])
