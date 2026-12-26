#!/usr/bin/env bash
# Report what is ready for crates.io, and what has to change before `cargo publish` can work.
#
#   scripts/check-publish-ready.sh [--strict]
#
# Read-only and offline: it publishes nothing and changes no file. For every workspace crate it checks
# the metadata, the versions of internal dependencies, files that are compiled in from outside of the
# crate (they are not in the package), and `cargo package --list`. It does not check whether the crate
# names are free, and it does not build the packages.
#
# Exits 1 if the audit itself fails. With `--strict` it also exits 1 if anything is left to do.
set -euo pipefail

strict=0
case "${1:-}" in
  "") ;;
  --strict) strict=1 ;;
  *) echo "usage: scripts/check-publish-ready.sh [--strict]" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "check-publish-ready: python3 is required" >&2; exit 1; }

STRICT="$strict" exec python3 -I - <<'PY'
import json, os, pathlib, re, subprocess, sys


def cargo(*args):
    result = subprocess.run(["cargo", *args], capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"check-publish-ready: cargo {' '.join(args)} failed:\n{result.stderr.strip()}")
    return result.stdout


metadata = json.loads(
    cargo("metadata", "--format-version", "1", "--no-deps", "--locked", "--offline"))
root = pathlib.Path(metadata["workspace_root"])
crates = {package["name"]: package for package in metadata["packages"]}


def internal(package):
    """Dependencies in this workspace that a published crate would need, without dev-dependencies."""
    return [d for d in package["dependencies"] if d.get("path") and d["kind"] != "dev"]


order = []


def visit(name):
    if name not in order:
        for dependency in sorted(d["name"] for d in internal(crates[name])):
            visit(dependency)
        order.append(name)


for crate in sorted(crates):
    visit(crate)

INCLUDE = re.compile(r'include(?:_str|_bytes)?!\s*\(\s*"([^"]+)"')


def outside_files(directory):
    found = set()
    for source in sorted((directory / "src").rglob("*.rs")):
        for target in INCLUDE.findall(source.read_text(encoding="utf-8")):
            path = pathlib.Path(os.path.normpath(source.parent / target))
            if directory not in path.parents:
                found.add(path.relative_to(root).as_posix())
    return sorted(found)


blocked, private, total = 0, [], 0
print("Publish order (dependencies first):\n")
for position, name in enumerate(order, 1):
    package = crates[name]
    directory = pathlib.Path(package["manifest_path"]).parent
    ready, todo = [], []

    for field in ("description", "license", "repository", "homepage"):
        (ready if package.get(field) else todo).append(
            field if package.get(field) else f"add `{field}` to Cargo.toml")
    readme = package.get("readme")
    if not readme:
        todo.append("add `readme.workspace = true` to Cargo.toml (recommended, not required)")
    elif not (directory / readme).is_file():
        todo.append(f"`readme` names a missing file: {readme}")
    else:
        ready.append("readme")

    unversioned = []
    for dependency in internal(package):
        if dependency["req"] == "*":
            unversioned.append(dependency["name"])
        elif dependency["req"].lstrip("^=") != crates[dependency["name"]]["version"]:
            todo.append(f"dependency {dependency['name']} asks for {dependency['req']}, "
                        f"but the workspace has {crates[dependency['name']]['version']}")
    if unversioned:
        todo.append("add `version` next to `path` in [workspace.dependencies] for: "
                    + ", ".join(sorted(set(unversioned))))

    outside = outside_files(directory)
    if outside:
        todo.append(f"move {len(outside)} compiled-in file(s) into the crate, "
                    "or the package does not build: " + ", ".join(outside))

    files = cargo("package", "--list", "--allow-dirty", "--locked", "--offline", "-p", name)
    ready.append(f"package list ({len(files.splitlines())} files)")

    is_private = package["publish"] == []
    if is_private:
        private.append(name)
    print(f"{position}. {name} {package['version']}: {'NOT READY' if todo else 'ready'}"
          + (", publish = false" if is_private else ""))
    print(f"   ok:   {', '.join(ready)}")
    for item in todo:
        print(f"   todo: {item}")
    total += len(todo)
    blocked += bool(todo)

print(f"\n{len(order) - blocked} of {len(order)} crates are ready, apart from `publish = false`.")
if private:
    print(f"`publish = false` keeps {len(private)} crates private, on purpose. Only when Sean decides to publish, "
          "remove it from [workspace.package] in the root Cargo.toml.")
print("Not checked: free crate names, and a build of the packages (`cargo publish --dry-run`).")
if os.environ["STRICT"] == "1" and (total or private):
    sys.exit(1)
PY
