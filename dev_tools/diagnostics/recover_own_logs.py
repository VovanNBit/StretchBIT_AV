"""Сохранить КОПИИ собственных ошибочно изолированных журналов, не меняя карантин.

python -m dev_tools.diagnostics.recover_own_logs             — только перечень
python -m dev_tools.diagnostics.recover_own_logs --export    — отдельные .txt в reports/recovered-logs
Запускать обычным пользователем. Никакого UAC, SYSTEM, whitelist или перезаписи.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
MAX_FILE = 64 * 1024 * 1024


def own_log(root, raw):
    # Только лексика: путь из метаданных не открывается, в том числе UNC/ADS.
    if not isinstance(raw, str):
        return False
    relative = None
    path = Path(os.path.normcase(os.path.abspath(raw)))
    base = Path(os.path.normcase(os.path.abspath(root)))
    try:
        relative = path.relative_to(base).as_posix()
    except ValueError:
        return False
    return relative == "reports/activity/events.jsonl" or bool(re.fullmatch(
        r"logs/(?:app\.log(?:\.\d+)?|crash\.log|service(?:-crash|-stdout)?\.log(?:\.\d+)?)", relative))


def candidates(root=ROOT, *, since=None, until=None):
    import privatefiles
    folder = Path(root) / "quarantine_data"
    privatefiles._check_path(folder)
    rows = []
    for path in sorted(folder.glob("*.json")):
        if not re.fullmatch("[0-9a-f]{32}", path.stem):
            continue
        privatefiles._check_path(path)
        value = json.loads(path.read_text(encoding="utf-8"))
        if since is not None or until is not None:
            try:
                when = datetime.fromisoformat(value.get("quarantined_at", ""))
            except (ValueError, TypeError):
                continue
            if since is not None and when < since or until is not None and when > until:
                continue
        if value.get("id") == path.stem and value.get("status", "quarantined") == "quarantined" and \
                own_log(root, value.get("original_path")):
            rows.append(value)
    return rows


def export(root=ROOT, *, since=None, until=None):
    """Только обычные файловые права вызывающего; оригиналы/статусы/белый список неизменны."""
    import privatefiles
    from quarantine import ENCODING, _xor_stream
    root = Path(root)
    output = root / "reports" / "recovered-logs"
    privatefiles._check_path(output)
    output.mkdir(parents=True, exist_ok=True)
    saved = []
    for row in candidates(root, since=since, until=until):
        source = root / "quarantine_data" / (row["id"] + ".quar")
        privatefiles._check_path(source)
        if source.stat().st_size > MAX_FILE:
            raise ValueError("Журнал превышает лимит безопасного экспорта")
        if row.get("encoding") not in (None, ENCODING):
            raise ValueError("Неизвестный формат карантина")
        destination = output / (row["id"] + ".txt")  # Не .exe и не путь из метаданных.
        fd, temporary = tempfile.mkstemp(prefix=".log-copy-", dir=output)
        temporary = Path(temporary)
        try:
            digest = hashlib.sha256()
            with os.fdopen(fd, "wb") as stream, source.open("rb") as stored:
                if row.get("encoding") == ENCODING:
                    _xor_stream(stored, stream, digest, plain_in=False)
                else:
                    for block in iter(lambda: stored.read(1024 * 1024), b""):
                        stream.write(block)
                        digest.update(block)
                stream.flush()
                os.fsync(stream.fileno())
            if digest.hexdigest() != row.get("sha256"):
                raise ValueError("Хэш журнала не совпал; карантин не изменён")
            # Публикация CREATE_NEW, не replace текущего лога или предыдущего экспорта.
            with destination.open("xb") as target, temporary.open("rb") as stream:
                import shutil
                shutil.copyfileobj(stream, target)
            saved.append(str(destination))
        finally:
            temporary.unlink(missing_ok=True)
    return saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--since", type=datetime.fromisoformat)
    parser.add_argument("--until", type=datetime.fromisoformat)
    args = parser.parse_args()
    if args.export:
        rows = export(since=args.since, until=args.until)
    else:
        rows = [{"id": row["id"], "original_path": row["original_path"]}
                for row in candidates(since=args.since, until=args.until)]
    print(json.dumps(rows, ensure_ascii=True, indent=1))


if __name__ == "__main__":
    main()
