"""Правила YARA качаются заново, только если архив изменился (updater.update_rules, ETag)."""
import io
import urllib.error
import zipfile

import pytest

import updater


def _zip(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("repo-main/rules/a.yar", text)
    return buf.getvalue()


class _Resp:
    def __init__(self, body: bytes, etag: str):
        self.body, self.headers = body, {"ETag": etag}
        self.read_called = False

    def read(self, size: int = -1):
        self.read_called = True
        return self.body if size < 0 else self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setattr(updater, "COMMUNITY_RULES_DIR", tmp_path / "community")
    monkeypatch.setattr(updater, "RULE_SOURCES",
                        {"one": ("https://example.invalid/one.zip", "/rules/")})
    state = {"etag": '"v1"', "body": _zip("rule a { condition: true }"), "seen": [],
             "honor": True, "full": 0}

    def urlopen(req, timeout=0):
        sent = req.headers.get("If-none-match", "")
        state["seen"].append(sent)
        if state["honor"] and sent and sent == state["etag"]:
            raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, None)
        state["full"] += 1
        state["last"] = _Resp(state["body"], state["etag"])
        return state["last"]

    monkeypatch.setattr(updater.urllib.request, "urlopen", urlopen)
    return state


def test_unchanged_archive_not_downloaded(server):
    assert updater.update_rules()
    assert server["seen"] == [""] and server["full"] == 1          # первый раз — без ETag
    assert updater.update_rules()
    assert server["seen"][-1] == '"v1"' and server["full"] == 1    # 304 — не качали
    rules = updater.COMMUNITY_RULES_DIR / "one" / "a.yar"
    assert rules.read_text() == "rule a { condition: true }"


def test_changed_archive_replaces_rules(server):
    updater.update_rules()
    server.update(etag='"v2"', body=_zip("rule b { condition: false }"))
    assert updater.update_rules()
    assert server["full"] == 2
    assert "rule b" in (updater.COMMUNITY_RULES_DIR / "one" / "a.yar").read_text()
    assert updater._load_etags() == {"one": '"v2"'}


def test_server_ignoring_if_none_match(server):
    server["honor"] = False
    updater.update_rules()
    updater.update_rules()            # тот же ETag в ответе 200 — тело не читается
    assert server["full"] == 2 and not server["last"].read_called


def test_missing_rules_folder_downloads_again(server):
    import shutil
    updater.update_rules()
    shutil.rmtree(updater.COMMUNITY_RULES_DIR / "one")
    updater.update_rules()
    assert server["seen"][-1] == "" and server["full"] == 2       # ETag без правил не шлём
    assert (updater.COMMUNITY_RULES_DIR / "one" / "a.yar").exists()


def test_rules_too_large_keeps_previous(server, monkeypatch):
    """Слишком крупное правило — архив отклоняется, прежние правила остаются."""
    monkeypatch.setattr(updater, "MAX_RULE", 30)  # маленький лимит для теста
    updater.update_rules()  # "rule a { condition: true }" — 25 байт, проходит
    big = "rule big { condition: true } /* " + "x" * 100 + " */"
    server.update(etag='"v2"', body=_zip(big))  # больше 100 байт > 30
    updater.update_rules()
    assert (updater.COMMUNITY_RULES_DIR / "one" / "a.yar").read_text() == \
        "rule a { condition: true }"


def test_broken_archive_keeps_previous_rules_and_processes_next_source(server, monkeypatch):
    assert updater.update_rules() is True
    second = ("https://example.invalid/two.zip", "/rules/")
    monkeypatch.setitem(updater.RULE_SOURCES, "two", second)
    good = _zip("rule two { condition: true }")

    def read(url, tag):
        return (good if url == second[0] else b"not a zip"), '"v2"'

    monkeypatch.setattr(updater, "_download_changed", read)
    with updater.collect_issues() as issues:
        assert updater.update_rules() == "partial"
    assert issues == ["YARA (one)"]
    assert updater._load_etags() == {"one": '"v1"', "two": '"v2"'}
    assert "rule a" in (updater.COMMUNITY_RULES_DIR / "one" / "a.yar").read_text()
    assert "rule two" in (updater.COMMUNITY_RULES_DIR / "two" / "a.yar").read_text()
