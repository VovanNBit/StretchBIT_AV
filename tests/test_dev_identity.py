"""venv redirector, dev pipe и IDE interrupt: mock, без запуска GUI/службы/SFC."""
import sys
from types import SimpleNamespace as NS

from service import client, devidentity, protocol, winapi


def test_venv_identity_uses_kernel_executable_not_redirector(monkeypatch):
    monkeypatch.setattr(sys, "executable", r"C:\project\.venv\Scripts\python.exe")
    actual = r"C:\Python312\python.exe"
    monkeypatch.setattr(winapi, "process_image", lambda pid: actual)
    assert client.dev_server_check()(999999)
    assert not any(".venv" in path for path in devidentity.images())


def test_other_python_installation_is_not_trusted(monkeypatch):
    own = client.os.getpid()
    monkeypatch.setattr(winapi, "process_image", lambda pid:
                        r"C:\Python312\python.exe" if pid == own else r"C:\other\python.exe")
    assert not client.dev_server_check()(999999)


def test_frozen_client_never_selects_dev_verifier(monkeypatch):
    monkeypatch.setattr(protocol.edition, "is_test", lambda: False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv(protocol.DEV_ENV, "1")
    monkeypatch.setattr(client, "dev_server_check", lambda: (_ for _ in ()).throw(AssertionError()))
    marker = object()
    monkeypatch.setattr(client, "service_server_check", lambda: marker)
    assert client.ServiceClient().verify_server is marker
    assert not protocol.dev_mode()
    assert "sbit-dev-" not in protocol.pipe_name()


def test_development_pipe_does_not_collide_with_installed_service(monkeypatch):
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.delenv(protocol.DEV_ENV, raising=False)
    installed = protocol.pipe_name()
    monkeypatch.setenv(protocol.DEV_ENV, "1")
    assert protocol.pipe_name() != installed and "sbit-dev-" in protocol.pipe_name()
    assert protocol.pipe_name() == protocol.pipe_name()


def test_ide_interrupt_is_not_logged_as_critical(monkeypatch):
    from diag import crash
    calls = []
    monkeypatch.setattr(crash, "log", NS(info=lambda *a: calls.append("interrupt"),
                                      critical=lambda *a: calls.append("critical")))
    crash._excepthook(KeyboardInterrupt, KeyboardInterrupt(), None)
    assert calls == ["interrupt"]
    crash._thread_excepthook(NS(exc_type=KeyboardInterrupt))
    assert calls == ["interrupt"]
