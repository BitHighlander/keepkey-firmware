"""Start isolated integration tests only after the child owns both sockets."""
from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
import time
import xml.etree.ElementTree as ET


def prepare_report(path):
    """Invalidate a prior attempt before launching anything, including the emulator."""
    path = path.absolute()
    if path.suffix != ".xml" or path.is_symlink():
        raise ValueError("Expected a regular .xml report path")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    return path


def pytest_cases(path):
    """Read one pytest suite. A failed or unexecuted case cannot be evidence."""
    root = ET.parse(path).getroot()
    suite = root[0] if root.tag == "testsuites" and len(root) == 1 else root
    cases = suite.findall("testcase")
    skips = sum(c.find("skipped") is not None for c in cases)
    # Pytest 9 also counts successful subtests without separate testcase nodes.
    if (suite.tag != "testsuite" or not cases or list(suite) != cases or
            list(root.iter("testcase")) != cases or
            any(root.find(".//" + tag) is not None for tag in ("failure", "error")) or
            any(suite.get(k) != "0" for k in ("failures", "errors")) or
            suite.get("skipped") != str(skips) or int(suite.get("tests", "-1")) < len(cases) or
            any(c.get("status", "run") != "run" or c.get("result", "completed") != "completed"
                or c.get("disabled", "false") not in ("false", "0") for c in cases)):
        raise RuntimeError("Failed, incomplete or inconsistent pytest report")
    return cases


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
                if marker in Path(log.name).read_text(errors="replace").splitlines():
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
