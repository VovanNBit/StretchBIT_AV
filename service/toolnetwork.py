"""Фиксированная локальная диагностика WFP без сетевых проб и чужих VPN-конфигураций."""
import subprocess
import uuid

OPERATIONS = frozenset({"network.wfp"})


def run(operations, job):
    import privatefiles
    import programfiles
    import syscmd
    from recovery import journal
    from service.toolops import _trusted_parent
    from vpn.netdiag import parse_wfp_blocks, TUNNEL_FILTER_RE
    privatefiles.protect_directory(journal.BACKUP_DIR, system_only=True)
    folder = journal.BACKUP_DIR / ("wfp-" + uuid.uuid4().hex)
    programfiles.mkdir(folder)
    target = folder / "filters.xml"
    try:
        _trusted_parent(target)
        result = subprocess.run([syscmd.system_exe("netsh.exe"), "wfp", "show", "filters", f"file={target}"],
                                capture_output=True, timeout=60, creationflags=syscmd.CREATE_NO_WINDOW)
        if result.returncode:
            raise OSError("Windows не предоставила список фильтров WFP")
        if target.stat().st_size > 8 * 1024 * 1024:
            raise OSError("Список фильтров WFP превышает безопасный лимит")
        counts = {}
        for name, count in parse_wfp_blocks(target.read_text(encoding="utf-8", errors="ignore")):
            match = TUNNEL_FILTER_RE.search(name)
            if match:
                # Не экспортировать произвольное имя фильтра с именем профиля/пользователя.
                key = match.group().lower()
                counts[key] = counts.get(key, 0) + count
        return sorted(counts.items())
    finally:
        target.unlink(missing_ok=True)
        folder.rmdir()
