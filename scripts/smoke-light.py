#!/usr/bin/env python3
"""Native stock Hermes Light smoke: python scripts/smoke-light.py EXE RECEIPT.

Run only on the disposable GitHub-hosted Windows runner. No installation,
firewall changes, update apply, real Hermes backend, or user profile access.
"""

import argparse
import base64
import ctypes as c
from ctypes import wintypes as w
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import cast
from urllib.parse import urlsplit

HOST = "127.0.0.1"
DEVTOOLS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 1 << 20


class SmokeError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise SmokeError(reason)


def eventually(probe, reason, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(0.2)
    raise SmokeError(reason)


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Never print requests, headers, URLs, or application logs.

    def respond(self, code, body):
        payload = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        server = cast(QuietServer, self.server)
        route = urlsplit(self.path).path if self.path.startswith("/") else ""
        if server.role == "proxy":
            return self.respond(403, {"error": "smoke denies forwarding"})
        token = self.headers.get("X-Hermes-Session-Token", "")
        authorized = token == server.token or self.headers.get("Authorization") == f"Bearer {server.token}"
        if route == "/api/health" and authorized:
            with server.lock:
                server.health += 1
            if server.role == "reject":
                return self.respond(401, {"detail": "synthetic authentication rejection"})
            return self.respond(200, {"status": "ok"})
        if not authorized:
            return self.respond(401, {"detail": "synthetic authentication required"})
        resources = {
            "/api/status": {"status": "ok", "version": "0.0.0-smoke", "gateway_shared_with": ["default"]},
            "/api/profiles": {"profiles": [{"name": "default", "active": True}]},
            "/api/sessions": {"sessions": [], "total": 0},
        }
        if route in resources:
            return self.respond(200, resources[route])
        return self.respond(404, {"detail": "not implemented by the smoke fixture"})

    def do_CONNECT(self):
        self.respond(403, {"error": "smoke denies forwarding"})


class QuietServer(ThreadingHTTPServer):
    def __init__(self, role):
        super().__init__((HOST, 0), Fixture)
        self.role = role
        self.lock = threading.Lock()
        self.token = secrets.token_urlsafe(24)
        self.health = 0
        self.url = f"http://{HOST}:{self.server_port}"

    def handle_error(self, request, client_address):
        pass


@contextmanager
def fixture(role):
    with QuietServer(role) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class CDP:
    """Minimal RFC 6455 client for a freshly launched local Electron renderer."""

    def __init__(self, port, url):
        target = urlsplit(url)
        require(target.scheme == "ws" and target.hostname == HOST and target.port == port
                and target.path.startswith("/devtools/page/") and not target.query
                and not target.username and not target.fragment, "invalid CDP target")
        self.sock = socket.create_connection((HOST, port), timeout=8)
        self.stream = self.sock.makefile("rb")
        self.serial = 0
        key = base64.b64encode(secrets.token_bytes(16))
        try:
            self.sock.sendall(
                f"GET {target.path} HTTP/1.1\r\nHost: {HOST}:{port}\r\n".encode()
                + b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                + b"Sec-WebSocket-Key: " + key + b"\r\n\r\n"
            )
            status = self.stream.readline(4096).split()
            require(len(status) >= 2 and status[1] == b"101", "CDP upgrade refused")
            headers = {}
            for _ in range(32):
                line = self.stream.readline(4096)
                if line == b"\r\n":
                    break
                name, _, value = line.partition(b":")
                headers[name.lower()] = value.strip()
            expected = base64.b64encode(hashlib.sha1(key + DEVTOOLS_GUID).digest())
            require(headers.get(b"sec-websocket-accept") == expected, "CDP upgrade not validated")
        except BaseException:
            self.close()
            raise

    def close(self):
        self.stream.close()
        self.sock.close()

    def read(self, size):
        data = self.stream.read(size)
        require(len(data) == size, "CDP socket closed")
        return data

    def send(self, opcode, data):
        length = len(data)
        require(length <= MAX_FRAME, "CDP request too large")
        size = (bytes([length | 128]) if length < 126 else
                b"\xfe" + struct.pack("!H", length) if length < 65536 else
                b"\xff" + struct.pack("!Q", length))
        mask = secrets.token_bytes(4)
        self.sock.sendall(bytes([128 | opcode]) + size + mask
                          + bytes(byte ^ mask[i % 4] for i, byte in enumerate(data)))

    def evaluate(self, expression):
        self.serial += 1
        self.send(1, json.dumps({"id": self.serial, "method": "Runtime.evaluate", "params": {
            "expression": expression, "awaitPromise": True, "returnByValue": True,
        }}).encode())
        message = bytearray()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            first, second = self.read(2)
            opcode = first & 15
            require(not second & 128, "CDP server sent masked response")
            size = second & 127
            if size == 126:
                size = struct.unpack("!H", self.read(2))[0]
            elif size == 127:
                size = struct.unpack("!Q", self.read(8))[0]
            require(size + len(message) <= MAX_FRAME, "CDP response too large")
            body = self.read(size)
            if opcode == 9:
                self.send(10, body)
                continue
            if opcode == 10:
                continue
            require(opcode in (0, 1), "CDP connection closed or invalid frame")
            message.extend(body)
            if not first & 128:
                continue
            reply = json.loads(message)
            message.clear()
            if reply.get("id") != self.serial:
                continue
            result = reply.get("result", {})
            require("error" not in reply and "exceptionDetails" not in result, "renderer evaluation failed")
            return result.get("result", {}).get("value")
        raise SmokeError("CDP response timed out")


def native_x64(exe):
    require(exe.suffix.lower() == ".exe" and exe.is_file(), "expected the unpacked application executable")
    with exe.open("rb") as fp:
        require(fp.read(2) == b"MZ", "not a native Windows executable")
        fp.seek(0x3C)
        offset = int.from_bytes(fp.read(4), "little")
        fp.seek(offset)
        require(fp.read(6) == b"PE\0\0\x64\x86", "expected a Windows AMD64 executable")


def kernel_api():
    dll = getattr(c, "WinDLL")("kernel32", use_last_error=True)
    api = {
        "CreateJobObjectW": (w.HANDLE, (w.LPVOID, w.LPCWSTR)),
        "SetInformationJobObject": (w.BOOL, (w.HANDLE, c.c_int, w.LPVOID, w.DWORD)),
        "AssignProcessToJobObject": (w.BOOL, (w.HANDLE, w.HANDLE)),
        "TerminateJobObject": (w.BOOL, (w.HANDLE, w.UINT)),
        "QueryInformationJobObject": (w.BOOL, (w.HANDLE, c.c_int, w.LPVOID, w.DWORD, w.LPVOID)),
        "CloseHandle": (w.BOOL, (w.HANDLE,)),
        "CreateToolhelp32Snapshot": (w.HANDLE, (w.DWORD, w.DWORD)),
        "Process32FirstW": (w.BOOL, (w.HANDLE, w.LPVOID)),
        "Process32NextW": (w.BOOL, (w.HANDLE, w.LPVOID)),
    }
    for name, (result, arguments) in api.items():
        method = getattr(dll, name)
        method.restype, method.argtypes = result, arguments
    return dll


class JobLimits(c.Structure):
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION (basic limits, I/O counters, sizes).
    _fields_ = [("time", c.c_longlong * 2), ("flags", w.DWORD),
                ("working_set", c.c_size_t * 2), ("active", w.DWORD),
                ("affinity", c.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
                ("io", c.c_ulonglong * 6), ("memory", c.c_size_t * 4)]


class ProcessEntry(c.Structure):
    _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD), ("heap", c.c_size_t),
                ("module", w.DWORD), ("threads", w.DWORD), ("parent", w.DWORD), ("priority", w.LONG),
                ("flags", w.DWORD), ("name", w.WCHAR * 260)]


class JobAccounting(c.Structure):
    _fields_ = [("time", c.c_longlong * 4), ("faults", w.DWORD), ("total", w.DWORD),
                ("active", w.DWORD), ("terminated", w.DWORD)]


def processes(kernel):
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
    require(snapshot not in (None, c.c_void_p(-1).value), "could not snapshot Windows processes")
    try:
        entry = ProcessEntry()
        entry.size = c.sizeof(entry)
        require(kernel.Process32FirstW(snapshot, c.byref(entry)), "process snapshot was empty")
        rows = {}
        while True:
            rows[entry.pid] = (entry.parent, entry.name.casefold())
            if not kernel.Process32NextW(snapshot, c.byref(entry)):
                require(getattr(c, "get_last_error")() == 18, "process snapshot was incomplete")
                return rows
    finally:
        kernel.CloseHandle(snapshot)


def registration_snapshot():
    # Read only; never modify scheduling, service, certificate, or network policy.
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = r"""
$ErrorActionPreference = 'Stop'
$match = '(?i)hermes|nousresearch'
$keys = @(
  Get-ScheduledTask | Where-Object {
    $_.TaskName -match $match -or $_.TaskPath -match $match -or
      (($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ') -match $match
  } | ForEach-Object { 'task:' + $_.TaskPath + $_.TaskName }
  Get-CimInstance Win32_Service | Where-Object {
    $_.Name -match $match -or $_.DisplayName -match $match -or $_.PathName -match $match
  } | ForEach-Object { 'service:' + $_.Name }
)
ConvertTo-Json -Compress -InputObject @($keys | Sort-Object -Unique)
"""
    result = subprocess.run([str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=35, check=False)
    require(result.returncode == 0, "could not read scheduled tasks and services")
    return set(json.loads(result.stdout.decode("utf-8-sig")))


def app_environment(root, proxy):
    # No inherited Hermes overrides, real auth tokens, proxy credentials, or PATH tools.
    allowed = {"systemroot", "windir", "comspec", "pathext", "systemdrive", "number_of_processors",
               "processor_architecture", "processor_level", "processor_identifier", "os"}
    env = {key.upper(): value for key, value in os.environ.items() if key.casefold() in allowed}
    env["PATH"] = str(Path(env["SYSTEMROOT"]) / "System32")
    for key, relative in {
        "HOME": "home", "USERPROFILE": "home", "APPDATA": "roaming", "LOCALAPPDATA": "local",
        "HERMES_HOME": "hermes", "HERMES_DESKTOP_USER_DATA_DIR": "desktop", "TEMP": "temp", "TMP": "temp",
    }.items():
        folder = root / relative
        folder.mkdir(exist_ok=True)
        env[key] = str(folder)
    env.update(HTTP_PROXY=proxy.url, HTTPS_PROXY=proxy.url, ALL_PROXY=proxy.url,
               NO_PROXY=HOST, NODE_USE_ENV_PROXY="1")
    return env


@contextmanager
def launch(exe, root, env, proxy):
    kernel = kernel_api()
    job = kernel.CreateJobObjectW(None, None)
    require(job, "could not allocate Windows process containment")
    app = None
    stop = threading.Event()
    observations = ProcessObservations()
    observer = None
    try:
        limits = JobLimits()
        limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        require(kernel.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits)), "could not set Windows Job limits")
        with socket.socket() as reserved:
            reserved.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE"), 1)
            reserved.bind((HOST, 0))
            port = reserved.getsockname()[1]
            args = [str(exe), f"--user-data-dir={env['HERMES_DESKTOP_USER_DATA_DIR']}",
                    f"--remote-debugging-address={HOST}", f"--remote-debugging-port={port}",
                    "--disable-background-networking", f"--proxy-server={proxy.url}",
                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost"]
            app = subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=0x4)  # CREATE_SUSPENDED: contain before it can spawn.
            process_handle = int(getattr(app, "_handle"))
            require(kernel.AssignProcessToJobObject(job, process_handle), "could not contain the native process")

        def observe():
            try:
                while not stop.is_set():
                    rows = processes(kernel)
                    descendants = {app.pid}
                    while True:
                        next_rows = {pid for pid, (parent, _) in rows.items() if parent in descendants}
                        if next_rows <= descendants:
                            break
                        descendants.update(next_rows)
                    names = {rows[pid][1] for pid in descendants - {app.pid} if pid in rows}
                    observations.samples += 1
                    observations.electron_child |= exe.name.casefold() in names
                    observations.unexpected_children.update(names - {exe.name.casefold(), "conhost.exe"})
                    stop.wait(0.05)
            except Exception:
                observations.monitor_error = True

        observer = threading.Thread(target=observe, daemon=True)
        observer.start()
        resume = getattr(c, "WinDLL")("ntdll").NtResumeProcess
        resume.argtypes, resume.restype = (w.HANDLE,), w.LONG
        require(resume(process_handle) == 0, "could not resume the native process")
        yield app, observations, port
    finally:
        stop.set()
        if observer:
            observer.join()
        try:
            if observer:
                # Wait for the entire tree to release temp profile handles, not only the main process.
                require(kernel.TerminateJobObject(job, 1), "could not terminate the native test process tree")
                accounting = JobAccounting()

                def drained():
                    require(kernel.QueryInformationJobObject(job, 1, c.byref(accounting), c.sizeof(accounting), None),
                            "could not check Windows Job cleanup")
                    return accounting.active == 0

                eventually(drained, "native test process tree did not exit", timeout=15)
        finally:
            kernel.CloseHandle(job)  # also applies kill-on-close after an assertion or interruption
            if app:
                if app.poll() is None:
                    app.kill()  # also releases a suspended root if job assignment failed
                app.wait(timeout=15)


@dataclass
class ProcessObservations:
    samples: int = 0
    electron_child: bool = False
    unexpected_children: set[str] = field(default_factory=set)
    monitor_error: bool = False


def owns_loopback_listener(pid, port):
    """Check Win32's IPv4/IPv6 listener tables before attaching to the reserved port."""
    table = getattr(c, "WinDLL")("iphlpapi").GetExtendedTcpTable
    table.argtypes = (w.LPVOID, c.POINTER(w.DWORD), w.BOOL, w.DWORD, w.DWORD, w.DWORD)
    table.restype = w.DWORD
    owned = False
    for family, row_size, port_at, pid_at, loopback in (
        (socket.AF_INET, 24, 8, 20, socket.inet_pton(socket.AF_INET, HOST)),
        (socket.AF_INET6, 56, 20, 52, socket.inet_pton(socket.AF_INET6, "::1")),
    ):
        size = w.DWORD(32 * 1024)
        for _ in range(3):
            buf = c.create_string_buffer(size.value)
            code = table(buf, c.byref(size), False, family, 3, 0)  # TCP_TABLE_OWNER_PID_LISTENER
            if code != 122:  # ERROR_INSUFFICIENT_BUFFER
                break
        require(code == 0, "could not verify the CDP listener address and owner")
        count = struct.unpack_from("<I", buf)[0]
        for index in range(count):
            row = 4 + row_size * index
            port_value = struct.unpack_from("!H", buf, row + port_at)[0]
            if port_value != port:
                continue
            require(struct.unpack_from("<I", buf, row + pid_at)[0] == pid,
                    "the selected CDP port belongs to another process")
            address_at = row + (4 if family == socket.AF_INET else 0)
            require(buf[address_at:address_at + len(loopback)] == loopback, "CDP listener is not loopback-only")
            owned |= family == socket.AF_INET
    return owned


def open_cdp(app, port):
    def find():
        require(app.poll() is None, "native process exited before the renderer was ready")
        if not owns_loopback_listener(app.pid, port):
            return None
        try:
            conn = HTTPConnection(HOST, port, timeout=1)
            try:
                conn.request("GET", "/json/list")
                res = conn.getresponse()
                if res.status != 200:
                    return None
                targets = json.loads(res.read(MAX_FRAME))
            finally:
                conn.close()
        except (OSError, ValueError, IndexError):
            return None
        for target in targets:
            if target.get("type") == "page" and target.get("url", "").startswith("file://"):
                cdp = CDP(port, target["webSocketDebuggerUrl"])
                try:
                    if cdp.evaluate("Boolean(window.hermesDesktop && document.body)"):
                        return cdp
                except BaseException:
                    cdp.close()
                    raise
                cdp.close()
        return None

    return eventually(find, "no packaged native renderer appeared on loopback CDP")


def scenario(exe, root, proxy, backend):
    env = app_environment(root, proxy)
    data = Path(env["HERMES_DESKTOP_USER_DATA_DIR"])
    (data / "connection.json").write_text(json.dumps({"mode": "remote", "profiles": {}, "remote": {
        "url": backend.url, "authMode": "token", "token": {"encoding": "plain", "value": backend.token},
    }}), encoding="utf-8")
    # Belt and braces for an upstream update regression: even a feed-aware strategy
    # sees a synthetic URL; do not rewrite the packaged install stamp or feed.
    (Path(env["HERMES_HOME"]) / "config.yaml").write_text(
        f"updates:\n  desktop_feed_base_url: {proxy.url}\n", encoding="utf-8")
    with launch(exe, root, env, proxy) as (app, observed, port):
        cdp = open_cdp(app, port)
        try:
            # Observe startup driven by the packaged main/renderer before joining it via IPC.
            def booted():
                return cdp.evaluate("""(async()=>{ const b=await window.hermesDesktop.getBootProgress();
                  return { error:Boolean(b.error), phase:b.phase, retryable:Boolean(b.retryable) }; })()""")

            def terminal_boot():
                boot = booted()
                return boot if backend.health and (boot["error"] or boot["phase"] in ("backend.ready", "ready")) else None

            boot = eventually(terminal_boot, "configured remote never reached an observable startup result")
            route = cdp.evaluate(f"""(async()=>{{try {{const s=await window.hermesDesktop.getConnection();
              return {{ remote:s.mode==='remote', expected:s.baseUrl==={json.dumps(backend.url)}, rejected:false }};
              }} catch (_) {{return {{remote:false,expected:false,rejected:true}};}} }})()""")
            reject = backend.role == "reject"
            if reject:
                require(boot["phase"] == "backend.error" and boot["error"] and not boot["retryable"]
                        and route["rejected"], "configured remote rejection did not terminate without fallback")
            else:
                require(not boot["error"] and route["remote"] and route["expected"] and not route["rejected"],
                        "app did not complete startup against the synthetic remote")
            off = cdp.evaluate("(async()=> (await window.hermesDesktop.userDevice.state()).mode === 'off')()")
            require(off is True, "Execution on this computer was not off on a fresh profile")
            info = cdp.evaluate("""(async()=>{const v=await window.hermesDesktop.getVersion();
              return {light:v.payload==='light'&&v.hermesRuntime?.type==='light',
                      windows:v.platform==='win32'&&Boolean(v.electronVersion)};})()""")
            require(info["light"] and info["windows"], "renderer did not report stock native Windows Light")
            update = cdp.evaluate("""(async()=>{const s=await window.hermesDesktop.updates.check({force:true});
              return {external:s.mechanism==='external', unsupported:s.supported===false, noError:!s.error};})()""")
            require(all(update.values()), "stock Windows Light did not report external-only updates")
            require(app.poll() is None, "native process died during assertions")
            eventually(lambda: observed.electron_child, "no native Electron child was observed", timeout=5)
            time.sleep(0.5)  # sample startup aftermath, including any fallback/installer child
        finally:
            cdp.close()
    require(not observed.monitor_error and observed.samples > 0, "could not monitor the native process tree")
    require(not observed.unexpected_children, "unexpected child image observed (non-Electron/non-console)")
    return {"authenticated_health_requests": backend.health,
            "startup": "rejected_without_local_fallback" if reject else "remote_ready",
            "execution_on_this_computer": "off", "native_electron_child_observed": True,
            "unexpected_children_observed": False, "process_tree_samples": observed.samples,
            "update_check": {"supported": False, "mechanism": "external", "apply_invoked": False}}


def smoke(exe):
    native_x64(exe)
    before = registration_snapshot()
    with tempfile.TemporaryDirectory(prefix="hermes-light-smoke-") as directory, fixture("proxy") as proxy:
        root = Path(directory)
        observations = {}
        for role in ("accept", "reject"):
            child = root / role
            child.mkdir()
            with fixture(role) as backend:
                observations[role] = scenario(exe, child, proxy, backend)
            require(not registration_snapshot() - before, "new Hermes scheduled task or service observed")
            print(f"{role}: native Light assertions passed", flush=True)
    return {"result": "pass", "platform": "windows", "architecture": "x64", "payload": "light",
            "remote_success": observations["accept"], "configured_remote_failure": observations["reject"],
            "new_hermes_scheduled_task_or_service_observed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.environ.get("GITHUB_ACTIONS") != "true":
        parser.exit(2, "Native Light smoke requires the disposable GitHub-hosted Windows runner.\n")
    try:
        require(args.receipt.resolve() != args.exe.resolve(), "receipt must not be the application executable")
        require(not args.receipt.exists(), "receipt path already exists; use a fresh output path")
        report = smoke(args.exe.resolve(strict=True))
        with args.receipt.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    except SmokeError as error:
        parser.exit(1, f"Native Light smoke failed: {error}\n")
    except Exception as error:
        # Do not echo subprocess responses, URLs, on-disk settings, or user paths.
        parser.exit(1, f"Native Light smoke failed: {type(error).__name__}\n")


if __name__ == "__main__":
    main()
