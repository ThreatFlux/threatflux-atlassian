#!/usr/bin/env python3
"""Do not publish an SDK whose security fix exists only in a root Cargo patch.

Checks this checkout's Cargo.toml, or the manifest given as the only argument.
"""
from pathlib import Path
import re
import sys
import tomllib


def blocker(manifest: dict) -> str | None:
    """Say why this workspace manifest must not be released, if it must not."""
    if "fluxencrypt" in manifest.get("patch", {}).get("crates-io", {}):
        return (
            "Registry release blocked: the private RSA remediation currently depends "
            "on a root FluxEncrypt git patch, which does not propagate to published "
            "SDK consumers. Require an authorized fixed stable FluxEncrypt registry "
            "release, remove this temporary patch, and revalidate package verification "
            "before releasing this workspace."
        )
    dependency = manifest.get("workspace", {}).get("dependencies", {}).get("fluxencrypt", "")
    requirement = dependency if isinstance(dependency, str) else dependency.get("version", "")
    version = re.fullmatch(r"[=^~]?(\d+)\.(\d+)\.(\d+)", requirement)
    if version is None or tuple(map(int, version.groups())) < (0, 8, 0):
        return "Registry release blocked: require stable FluxEncrypt 0.8.0 or newer with AWS-LC private operations and patched RSA 0.10 types"
    return None


def main(arguments: list[str]) -> None:
    if len(arguments) > 1:
        sys.exit("Expected at most one manifest path")
    path = Path(arguments[0]) if arguments else Path(__file__).resolve().parents[1] / "Cargo.toml"
    reason = blocker(tomllib.loads(path.read_text(encoding="utf-8")))
    if reason:
        sys.exit(reason)
    print("No temporary FluxEncrypt security patch blocks registry release")


if __name__ == "__main__":
    main(sys.argv[1:])
