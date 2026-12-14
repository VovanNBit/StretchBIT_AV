"""Явное получение закреплённых исходников декодеров. Build сам ничего не скачивает."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent / "native/analysis/third_party"
PINS = {
    "zydis": ("zyantific/zydis", "4.1.1", "a2278f1d254e492f6a6b39f6cb5d1f5d515659dc"),
    "zycore": ("zyantific/zycore-c", "zydis-submodule", "0b2432ced0884fd152b471d97ecf0258ff4d859f"),
    "capstone": ("capstone-engine/capstone", "5.0.9", "022575848782a4801fd150fdbc927effcbca0864"),
}


def fetch(name, repo, version, commit):
    out = ROOT / name
    if out.exists():
        raise FileExistsError(f"Не перезаписывать vendored dependency: {out}")
    url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"
    with urllib.request.urlopen(url, timeout=90) as response:
        archive = response.read(64 * 1024**2 + 1)
    if len(archive) > 64 * 1024**2:
        raise ValueError("Dependency archive limit")
    tree_url = f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1"
    with urllib.request.urlopen(tree_url, timeout=90) as response:
        tree = json.load(response)
    if tree.get("truncated"):
        raise ValueError("Truncated upstream tree")
    blobs = {e["path"]: e["sha"] for e in tree["tree"] if e["type"] == "blob"}
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            relative = PurePosixPath(member.name).parts[1:]
            if not member.isfile() or not relative:
                continue
            path = PurePosixPath(*relative)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Unsafe dependency path")
            text = str(path)
            notice = path.name.upper().startswith(("LICENSE", "COPYING", "AUTHORS"))
            if name == "capstone":
                chosen = (text.startswith(("include/", "arch/X86/")) or
                          text.startswith("arch/") and path.name.endswith("Module.h") or
                          len(path.parts) == 1 and path.suffix in {".c", ".h"} or notice)
            else:
                chosen = text.startswith(("include/", "src/")) or notice
            chosen |= text in {"CMakeLists.txt", "README.md"}
            if not chosen:
                continue
            if member.size > 32 * 1024**2:
                raise ValueError("Dependency file limit")
            data = tar.extractfile(member).read()
            blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            if blobs.get(text) != blob:
                raise ValueError(f"Upstream blob mismatch: {text}")
            target = out / Path(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            files[text] = hashlib.sha256(data).hexdigest()
    manifest = {"project": repo, "version": version, "commit": commit, "archive_url": url,
                "archive_sha256": hashlib.sha256(archive).hexdigest(), "files": files}
    (out / "upstream.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(name, version, commit, "files", len(files), flush=True)


if __name__ == "__main__":
    for key, pin in PINS.items():
        fetch(key, *pin)
