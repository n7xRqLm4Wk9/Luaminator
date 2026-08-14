from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from tree_sitter import Language, Parser
from tree_sitter_language_pack import PackConfig, configure, downloaded_languages, prefetch

GRAMMARS = ("lua", "luau")


def load_directly(path: Path, name: str) -> tuple[ctypes.CDLL, Language]:
    library = ctypes.CDLL(str(path))
    entrypoint = getattr(library, f"tree_sitter_{name}")
    entrypoint.restype = ctypes.c_void_p
    pointer = entrypoint()
    if not pointer:
        raise RuntimeError(f"{path} returned a null tree-sitter language pointer")
    capsule_new = ctypes.pythonapi.PyCapsule_New
    capsule_new.restype = ctypes.py_object
    capsule_new.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
    capsule = capsule_new(pointer, b"tree_sitter.Language", None)
    return library, Language(capsule)


def verify_grammar(path: Path, name: str) -> dict[str, str | int]:
    if not path.is_file() or path.stat().st_size < 10_000:
        raise RuntimeError(f"grammar binary is missing or unexpectedly small: {path}")
    library, language = load_directly(path, name)
    fixture = b"local value = 1\nreturn value\n"
    if name == "luau":
        fixture = b"--!strict\nlocal value: number = 1\nvalue += 1\nreturn value\n"
    tree = Parser(language).parse(fixture)
    if tree.root_node.has_error:
        raise RuntimeError(f"grammar {name!r} failed its build-time parse fixture")
    del library  # Language data is static; this keeps linting explicit about the verification handle.
    return {
        "name": name,
        "filename": path.name,
        "size": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def prefetch_into_cache(cache: Path) -> set[str]:
    # The language pack writes its release manifest and compressed bundle relative to cwd.
    # Keep those transient ~22 MiB artifacts out of the project and final Docker image.
    with tempfile.TemporaryDirectory(prefix="lurith-grammar-download-") as scratch, contextlib.chdir(scratch):
        configure(PackConfig(cache_dir=str(cache)))
        prefetch(list(GRAMMARS))
        return set(downloaded_languages())


def main() -> int:
    parser = argparse.ArgumentParser(description="Download and verify Lua/Luau grammars during image build.")
    parser.add_argument(
        "--cache-dir",
        default=os.getenv("LURITH_TS_GRAMMAR_DIR", "/opt/lurith/tree-sitter"),
    )
    args = parser.parse_args()
    cache = Path(args.cache_dir).resolve()
    cache.mkdir(parents=True, exist_ok=True)

    downloaded = prefetch_into_cache(cache)
    missing = set(GRAMMARS) - downloaded
    if missing:
        raise RuntimeError(f"language pack did not cache required grammars: {', '.join(sorted(missing))}")

    records = [verify_grammar(cache / f"libtree_sitter_{name}.so", name) for name in GRAMMARS]
    manifest = {
        "format": 1,
        "python": sys.version.split()[0],
        "grammars": records,
    }
    (cache / "lurith-grammars.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Baked and verified grammars in {cache}: {', '.join(GRAMMARS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
