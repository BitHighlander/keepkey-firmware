"""Start isolated integration tests only after the child owns both sockets."""
from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
import time


@contextmanager
def owned_emulator(emulator, state, env, log, port):
    env = dict(env, KEEPKEY_UDP_LOOPBACK="1", KEEPKEY_UDP_PORT=str(port))
    for candidate in (port, port + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as guard:
            guard.bind(("127.0.0.1", candidate))
    marker = (f"Emulator listening on UDP ports {port} (main) and "
              f"{port + 1} (debug); both sockets bound")
    child = subprocess.Popen([str(emulator)], cwd=state, env=env,
                             stdout=log, stderr=subprocess.STDOUT)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("127.0.0.1", port))
            probe.settimeout(0.2)
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    raise RuntimeError("Emulator exited before readiness")
                if marker in Path(log.name).read_text(errors="replace"):
                    probe.send(b"PINGPING")
                    try:
                        if probe.recv(64) == b"PONGPONG" and child.poll() is None:
                            break
                    except socket.timeout:
                        pass
                time.sleep(0.05)
            else:
                raise RuntimeError("Child did not confirm both sockets and respond")
        yield child
        if child.poll() is not None:
            raise RuntimeError("Emulator exited during the suite")
    finally:
        if child.poll() is None:
            child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
