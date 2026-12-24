"""Подпись поставки, привязка к получателю и запросы без реальной сети и TPM."""
import base64
import hashlib
import json
from urllib.parse import parse_qs

import pytest

import appinfo
import deployment
from dev_tools import build_release, distribution, report_signing
from dev_tools.secret_scan import Scanner, UnsafePackage
from diag import install_key, release, transport
import ed25519

URL = "https://reports.example.org/api/v1/reports/"


@pytest.fixture
def profile(tmp_path):
    folder = tmp_path / "myav-private"
    folder.mkdir()
    (folder / "distribution.json").write_text(json.dumps({"reports_url": URL}))
    for name in distribution.DOCUMENTS:
        (folder / name).write_text(URL)
    return folder


@pytest.mark.parametrize("channel", ["test", "release"])
def test_archive_and_installer_use_same_signed_files(profile, tmp_path, monkeypatch, channel):
    monkeypatch.setattr(build_release, "ROOT", tmp_path)
    monkeypatch.setattr(Scanner, "_pyinstaller", lambda *a: None)
    (tmp_path / "LICENSE").write_text("MIT")
    settings = distribution.load(tmp_path).settings
    scanner = Scanner(tmp_path)
    with pytest.raises(SystemExit):
        report_signing.prepare(tmp_path, settings, scanner)
    public_file = report_signing.provision(tmp_path)
    key = report_signing.read_key(tmp_path)
    assert key not in (profile / report_signing.KEY_FILE).read_bytes()
    assert report_signing.provision(tmp_path) == public_file
    assert report_signing.read_key(tmp_path) == key
    signer = report_signing.prepare(tmp_path, settings, scanner)
    pub = settings["reports_public_key"]
    archive_key = build_release.prepare_archive_key(settings, scanner)
    archive_pub = settings["archive_public_key"]
    assert archive_pub != pub
    assert json.loads(public_file.read_bytes()) == {"issuer": pub, "audience": release.digest(URL.encode())}
    for seed in (key, archive_key):
        for leaked in (seed, seed.hex().encode(), base64.b64encode(seed)):
            with pytest.raises(UnsafePackage):
                scanner.check_bytes(leaked, "test")
    folder = tmp_path / "dist"
    app = folder / "app"
    app.mkdir(parents=True)
    (folder / release.EXE).write_bytes(b"binary")
    (app / "edition.txt").write_text(channel)
    (app / "test.dll").write_bytes(b"library")
    build_release.prepare_archive(folder, archive_key=archive_key, scanner=scanner, signer=signer)
    passport = folder / release.FILE
    assert passport == app / "release.json"
    assert not (folder / "release.json").exists() and not (folder / "archive-files.json").exists()
    raw = passport.read_bytes()
    manifest = app / "archive-files.json"
    signed_files = deployment.parse_manifest(manifest.read_bytes(), archive_pub)["files"]
    assert signed_files[release.FILE] == release.digest(raw)
    assert deployment.MANIFEST not in signed_files
    assert {deployment.MANIFEST, release.FILE}.isdisjoint(json.loads(raw)["files"])
    for seed in (key, archive_key):
        assert seed.hex().encode() not in raw + manifest.read_bytes() and seed.hex() not in str(settings)
    with pytest.raises(ValueError):
        deployment.parse_manifest(manifest.read_bytes(), pub)

    def verify(url=URL, version=appinfo.VERSION, edition=channel, stop=False):
        return release.verify(folder, url, version, edition, pub, lambda: stop)

    signed = verify()
    manifest.unlink()  # Установщик не включает манифест архива.
    (app / "install-mode.json").write_text('{"installed_with_service":true}')
    assert verify() == signed
    with pytest.raises(InterruptedError):
        verify(stop=True)
    for params in [{"edition": "test" if channel == "release" else "release"},
                   {"version": "9.9.9"}, {"url": URL.replace("reports", "other")}]:
        with pytest.raises(ValueError):
            verify(**params)
    for path in (app / "test.dll", app / "edition.txt", folder / release.EXE):
        original = path.read_bytes()
        path.write_bytes(b"altered")
        with pytest.raises(ValueError):
            verify()
        path.write_bytes(original)
    data = json.loads(raw)
    data["files"].pop("app/test.dll")
    passport.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        verify()
    (profile / report_signing.KEY_FILE).unlink()
    with pytest.raises(ValueError):
        report_signing.provision(tmp_path)


def test_software_fallback_and_no_silent_key_replacement(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError
    monkeypatch.setattr(install_key, "_handle", unavailable)
    key = install_key.generate()
    assert ed25519.verify(bytes.fromhex(key["public"]), b"test", bytes.fromhex(install_key.sign(key, b"test")))
    with pytest.raises(OSError):
        install_key.sign({"name": "lost"}, b"test")


def test_signed_transport_binds_exact_request(monkeypatch):
    seed = bytes(range(32))
    public = ed25519.public_key(seed)
    identity = {"seed": seed.hex(), "public": public.hex()}
    client = {"identity": identity, "release_id": "a"*64}
    token = "b"*64
    actions = []
    nonces = []

    def post(body, content_type, key="", proof=None):
        if body == b"action=challenge":
            assert not key and not proof
            nonces.append(f"{len(nonces):064x}")
            return 200, {"nonce": nonces[-1]}
        action = ("upload" if content_type.startswith("multipart") else
                  parse_qs(body.decode())["action"][0])
        actions.append(action)
        assert key == ("" if action == "register" else token)
        assert proof["X-StretchBIT-Nonce"] == nonces[-1]
        scope, data = ("extra+vpn", b"ZIP") if action == "upload" else ("", b"")
        message = "\n".join(["StretchBIT proof v2", "POST", "/api/v1/reports/", action, client["release_id"],
                             public.hex(), hashlib.sha256(key.encode()).hexdigest(), nonces[-1], scope,
                             hashlib.sha256(data).hexdigest()]).encode()
        assert ed25519.verify(public, message, bytes.fromhex(proof["X-StretchBIT-Proof"]))
        assert identity["seed"].encode() not in body
        if action == "register":
            assert parse_qs(body.decode())["public"] == [public.hex()]
            return 201, {"token": token, "expires_in": transport.LIFETIME}
        return (201, {"accepted": True, "duplicate": False}) if action == "upload" else (204, {})

    monkeypatch.setattr(transport, "_post", post)
    client["token"] = transport.register(client, {"release": "m", "signature": "s"}, lambda: True)
    assert transport.upload(client, "vpn", b"ZIP", lambda: True)
    with pytest.raises(transport.DeliveryError):
        transport.upload(client, "vpn", b"ZIP", lambda: False)
    transport.revoke(client)
    assert actions == ["register", "upload", "revoke"] and len(nonces) == 4
