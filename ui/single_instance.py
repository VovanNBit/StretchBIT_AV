import os
import secrets
import sys
import time

from PySide6.QtCore import QObject, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket

MAX_COMMAND = 4096  # байт: больше одной команде не нужно (путь Windows — до 32767, но у нас короче)


def instance_token() -> str:
    """Случайный токен канала в папке конфигурации. Имя канала с этим токеном знает только
    эта учётная запись: чужой процесс не может подключиться и слать команды show/open
    (раньше канал был WorldAccess — достучаться мог кто угодно)."""
    import userdata
    path = userdata.CONFIG_DIR / "instance.token"
    try:
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    except OSError:
        pass
    token = secrets.token_hex(16)
    userdata.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(token, encoding="utf-8")
    os.replace(tmp, path)
    return token


def server_process(socket: QLocalSocket) -> tuple[int, str]:
    """(PID, путь программы) сервера канала, к которому подключён socket (Windows)."""
    if sys.platform != "win32":
        return 0, ""
    from service import winapi
    pid = winapi.server_pid(int(socket.socketDescriptor()))
    return pid, winapi.process_image(pid) if pid else ""


def _same_image(exe: str) -> bool:
    # В venv sys.executable может указывать на перенаправляющий python.exe.
    # Сопоставляем полные пути образов обоих процессов, полученные у Windows.
    from service import winapi
    own = winapi.process_image(os.getpid())
    return bool(own and exe and os.path.normcase(exe) == os.path.normcase(own))


class SingleInstance(QObject):
    """Один экземпляр программы: второй запуск просит первый показать окно или открыть файл."""
    activated = Signal()
    file_received = Signal(str)

    def __init__(self, name: str, token: str | None = None):
        super().__init__()
        self.name = f"{name}-{token}" if token else name  # токен: имя знает только свой пользователь
        self._server: QLocalServer | None = None
        # имя канала заняла чужая программа: (PID, путь). Раньше программа считала, что уже
        # запущена, и молча выходила — любой процесс без прав мог так не дать ей запуститься
        self.squatted: tuple[int, str] | None = None

    def already_running(self, notify: bool = True, wait: float = 0.0,
                        message: bytes = b"show") -> bool:
        """True, если другой экземпляр уже работает.
        wait: сколько секунд ждать, пока он завершится (нужно при перезапуске с повышением).
        message: b"show" или b"open\\n<путь к файлу>"."""
        deadline = time.monotonic() + wait
        while True:
            socket = QLocalSocket()
            socket.connectToServer(self.name)
            if not socket.waitForConnected(300):
                return False
            pid, exe = server_process(socket)
            if sys.platform == "win32" and not _same_image(exe):
                socket.abort()
                self.squatted = (pid, exe or "неизвестная программа")
                return False  # это не мы: запускаемся без защиты от второго экземпляра
            if time.monotonic() >= deadline:
                break
            socket.abort()
            time.sleep(0.15)
        if notify:
            socket.write(message)
            socket.flush()
            socket.waitForBytesWritten(500)
        socket.disconnectFromServer()
        return True

    def listen(self) -> bool:
        """Занимает имя. False, если его уже занял другой экземпляр."""
        QLocalServer.removeServer(self.name)  # остаток аварийно завершённого запуска
        server = QLocalServer(self)
        # доступ для обычных программ: иначе процесс без прав администратора
        # не сможет достучаться до экземпляра, запущенного с повышением
        server.setSocketOptions(QLocalServer.SocketOption.WorldAccessOption)
        if not server.listen(self.name):
            return False
        server.newConnection.connect(self._on_connection)
        self._server = server
        return True

    def release(self) -> None:
        """Освобождает имя сразу, не дожидаясь завершения процесса."""
        if self._server is not None:
            self._server.close()
            self._server = None

    def _on_connection(self):
        while self._server is not None and self._server.hasPendingConnections():
            conn = self._server.nextPendingConnection()
            conn.readyRead.connect(lambda c=conn: self._read(c))
            conn.disconnected.connect(conn.deleteLater)

    def _read(self, conn: QLocalSocket):
        if conn.bytesAvailable() > MAX_COMMAND:  # ненормально большая команда — не читаем
            conn.abort()
            return
        data = bytes(conn.readAll())
        if data.startswith(b"open\n"):
            path = data[5:].decode("utf-8", "replace").strip()
            if path and len(path) <= 32767 and "\x00" not in path:
                self.file_received.emit(path)
        elif data.strip() == b"show":
            self.activated.emit()
