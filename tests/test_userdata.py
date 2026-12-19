"""Профили исходников и сборок, перенос из папки программы и реестра."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

import trustseal
import userdata
import usercontext


def test_config_dir_from_env_in_tests():
    """conftest подменяет папку: тесты не пишут в настоящий %APPDATA%."""
    assert "sbit-config-" in str(userdata.CONFIG_DIR)
    from recovery import journal
    from scanner import exclusions, overrides, whitelist
    from vpn import profiles
    for path in (journal.JOURNAL_DIR, whitelist.WHITELIST_FILE, exclusions.EXCLUSIONS_FILE,
                 overrides.OVERRIDES_FILE, profiles.PROFILES_FILE):
        assert userdata.CONFIG_DIR in path.parents
    # файлы релиза остаются в signatures/ программы (release_overrides подменяет conftest)
    assert exclusions.RELEASE_FILE.parent.name == "signatures"


def test_source_profile_depends_on_project_not_cwd_or_edition(tmp_path, monkeypatch):
    project = tmp_path / "Проект GUI"
    monkeypatch.setattr(userdata, "APP_DIR", project)
    monkeypatch.setattr(usercontext, "local_dir", lambda: tmp_path / "Local")
    monkeypatch.delenv(userdata.ENV)
    monkeypatch.delenv(trustseal.ENV_DIR)
    monkeypatch.setenv("ProgramData", str(tmp_path / "machine"))
    key = hashlib.sha1(os.path.normcase(str(project)).encode("utf-8"), usedforsecurity=False).hexdigest()
    expected = tmp_path / "Local" / "StretchBIT-gui" / key
    assert userdata._config_dir() == expected
    assert trustseal.protected_dir() == tmp_path / "machine" / ("StretchBIT-gui-" + key)
    monkeypatch.chdir(tmp_path)
    assert userdata._config_dir() == expected
    monkeypatch.setattr(userdata, "APP_DIR", tmp_path / "another")
    assert userdata._config_dir() != expected
    assert trustseal.protected_dir().name != "StretchBIT-gui-" + key


@pytest.mark.parametrize("test,suffix", [(True, "-test"), (False, "")])
def test_profile_overrides_only_apply_to_source(tmp_path, monkeypatch, test, suffix):
    from diag import edition
    monkeypatch.setattr(usercontext, "roaming_dir", lambda: tmp_path / "client")
    monkeypatch.setattr(edition, "is_test", lambda: test)
    monkeypatch.setenv(userdata.ENV, str(tmp_path / "custom"))
    monkeypatch.setenv(trustseal.ENV_DIR, str(tmp_path / "seal"))
    monkeypatch.setenv("ProgramData", str(tmp_path / "machine"))
    assert userdata._config_dir() == tmp_path / "custom"
    assert trustseal.protected_dir() == tmp_path / "seal"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert userdata._config_dir() == tmp_path / "client" / ("StretchBitConfiguration" + suffix)
    assert trustseal.protected_dir() == tmp_path / "machine" / ("StretchBIT" + suffix)


def test_gui_settings_survive_restart_without_importing_test_profile(tmp_path):
    """Два независимых запуска QSettings. Все места записи находятся во временной папке."""
    old = tmp_path / "Roaming" / "StretchBitConfiguration-test"
    old.mkdir(parents=True)
    ini = old / "settings.ini"
    ini.write_bytes(b"[general]\ntheme=light\n")
    env = dict(os.environ, PYTHONPATH=str(userdata.APP_DIR), STRETCHBIT_SEAL_DIR=str(tmp_path / "seal"))
    env.pop(userdata.ENV, None)
    env.pop(trustseal.ENV_OFF, None)
    script = """
import sys
from pathlib import Path
import usercontext
base = Path(sys.argv[1])
usercontext.local_dir = lambda: base / "Local"
usercontext.roaming_dir = lambda: base / "Roaming"
import userdata
from ui import settings
from scanner import exclusions, whitelist
from vpn import profiles
from recovery import journal
root = base / "Local" / "StretchBIT-gui" / userdata.source_key()
for path in (userdata.SETTINGS_FILE, userdata.SECURE_SETTINGS_FILE, exclusions.EXCLUSIONS_FILE,
             whitelist.WHITELIST_FILE, profiles.PROFILES_FILE, journal.JOURNAL_DIR):
    assert root in path.parents
userdata.protect_config()
assert Path(settings.store().fileName()) == root / "settings.ini"
if sys.argv[2] == "write":
    assert not settings.store().contains("general/theme")
    settings.set_("general/theme", "dark")
    settings.set_("lock/protection", True)
    settings.store().sync()
else:
    assert settings.get("general/theme") == "dark"
    assert settings.get("lock/protection") is True
"""
    for mode in ("write", "read"):
        subprocess.run([sys.executable, "-B", "-c", script, str(tmp_path), mode],
                       env=env, cwd=tmp_path, check=True, timeout=30)
    assert ini.read_bytes() == b"[general]\ntheme=light\n"
    assert list(old.iterdir()) == [ini]


def test_source_profile_does_not_move_legacy_files_or_import_hkcu(tmp_path, monkeypatch):
    monkeypatch.delenv(userdata.ENV)
    old = tmp_path / "vpn_profiles"
    old.mkdir()
    monkeypatch.setattr(userdata, "CONFIG_DIR", tmp_path / "new")
    monkeypatch.setattr(userdata, "MOVES", ((old, tmp_path / "new" / "vpn_profiles"),))
    monkeypatch.setattr(userdata, "_migrate_registry", lambda: pytest.fail("Обращение к HKCU"))
    assert userdata.migrate() == []
    assert old.is_dir() and not userdata.CONFIG_DIR.exists()


def test_migrate_moves_and_fixes_journal_paths(tmp_path, monkeypatch):
    app, config = tmp_path / "app", tmp_path / "config"
    old_journal = app / "journal"
    (old_journal / "ext_backup" / "abc").mkdir(parents=True)
    backup = str(old_journal / "ext_backup" / "abc")
    (old_journal / "actions.jsonl").write_text(
        json.dumps({"op": "ext_remove", "data": {"backup": backup}}) + "\n", encoding="utf-8")
    (app / "signatures").mkdir()
    (app / "signatures" / "whitelist.json").write_text("{}", encoding="utf-8")
    config.mkdir()
    (config / "exclusions.json").write_text('{"new": 1}', encoding="utf-8")   # уже есть
    (app / "signatures" / "exclusions.json").write_text('{"old": 1}', encoding="utf-8")
    monkeypatch.setattr(userdata, "CONFIG_DIR", config)
    monkeypatch.setattr(userdata, "SETTINGS_FILE", config / "settings.ini")
    monkeypatch.setattr(userdata, "JOURNAL_DIR", config / "journal")
    monkeypatch.setattr(userdata, "_migrate_registry", lambda: False)  # реестр — отдельный тест
    monkeypatch.setattr(userdata, "MOVES", (
        (old_journal, config / "journal"),
        (app / "signatures" / "whitelist.json", config / "whitelist.json"),
        (app / "signatures" / "exclusions.json", config / "exclusions.json"),
        (app / "vpn_profiles", config / "vpn_profiles"),                       # нет — пропуск
    ))
    done = userdata.migrate(force=True)
    assert len(done) == 2
    assert not old_journal.exists() and (config / "whitelist.json").is_file()
    record = json.loads((config / "journal" / "actions.jsonl").read_text(encoding="utf-8"))
    assert record["data"]["backup"] == str(config / "journal" / "ext_backup" / "abc")
    # существующее не перезаписано, старый файл остался на месте
    assert json.loads((config / "exclusions.json").read_text()) == {"new": 1}
    assert (app / "signatures" / "exclusions.json").exists()
    assert userdata.migrate(force=True) == []   # второй раз — нечего переносить


@pytest.mark.skipif(sys.platform != "win32", reason="реестр Windows")
def test_migrate_registry_to_ini(tmp_path, monkeypatch):
    import winreg

    from PySide6.QtCore import QSettings
    old = ("SBITTestMigrate", "myav")   # своя ветка: SBITTest удаляют другие тесты
    reg = QSettings(*old)
    reg.setValue("general/theme", "dark")
    reg.setValue("vpn/socks_port", 2090)
    reg.sync()
    del reg                                   # открытый ключ мешал бы удалению
    try:
        ini = tmp_path / "settings.ini"
        monkeypatch.setattr(userdata, "OLD_REGISTRY", old)
        monkeypatch.setattr(userdata, "SETTINGS_FILE", ini)
        assert userdata._migrate_registry()
        new = QSettings(str(ini), QSettings.Format.IniFormat)
        assert new.value("general/theme") == "dark"
        assert int(new.value("vpn/socks_port")) == 2090
        assert not userdata._migrate_registry()   # ini уже есть
        del new
    finally:
        import gc

        import uninstall
        gc.collect()
        uninstall._delete_tree(winreg.HKEY_CURRENT_USER, r"Software\SBITTestMigrate")


def test_settings_go_to_ini():
    from ui import settings as cfg
    cfg.set_("general/theme", "dark")
    try:
        assert Path(cfg.store().fileName()) == userdata.SETTINGS_FILE
        assert cfg.get("general/theme") == "dark"
    finally:
        cfg.store().remove("general/theme")


def test_migrate_skipped_with_overridden_dir(tmp_path, monkeypatch):
    """Тесты (STRETCHBIT_CONFIG_DIR) не трогают настоящие данные в папке проекта."""
    old = tmp_path / "vpn_profiles"
    old.mkdir()
    monkeypatch.setattr(userdata, "MOVES", ((old, tmp_path / "config" / "vpn_profiles"),))
    assert userdata.migrate() == []
    assert old.is_dir()
