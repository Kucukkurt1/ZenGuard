"""ZenGuard sanal makine oturum yöneticisi.

Yalnız 127.0.0.1 üzerinde dinler. QEMU'yu izole ağla başlatır, misafir ajanla
seri port üzerinden konuşur, süre ve kalp atışı dolunca oturumu tamamen siler.
"""

from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
VM = ROOT / "data" / "vm"
SESSION = VM / "session"
DYNAMIC = ROOT / "data" / "dynamic"
BASE = VM / "windows.qcow2"
TOOLS_ISO = VM / "tools.iso"
TEST_SAMPLES_DIR = VM / "samples"
KEEP_TEST_SAMPLES = VM / "keep-test-samples"
TEST_SAMPLE_FILES = (
    "ag-denemesi.exe",
    "kalicilik-denemesi.exe",
    "tam-senaryo.exe",
    "fatura.pdf.exe",
    "eicar-test.com",
)
EICAR_SAMPLE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
DOCKER = Path(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe")
NOVNC = VM / "noVNC-1.5.0"
QEMU = Path(r"C:\Program Files\qemu\qemu-system-x86_64.exe")
QEMU_IMG = Path(r"C:\Program Files\qemu\qemu-img.exe")
LOG = VM / "control.log"

HOST_PORT = 18766
SERIAL_PORT = 18765
MONITOR_PORT = 4444
VNC_PORT = 5901
WEB_PORT = 6080
GUEST_IP = "10.0.2.15"
GUEST_NET = ipaddress.ip_network("10.0.2.0/24")

PLANS = {"premium": 30, "pro": 60}
EXTENSIONS = (15, 30, 60)
DURATIONS = (60, 180, 300)
HEARTBEAT_LIMIT = 75
MAX_SAMPLE = 50 * 1024 * 1024
RUN_EXTENSIONS = {".exe", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".dll"}
NO_WINDOW = 0x08000000


def log(message: str) -> None:
    line = f"{datetime.now().isoformat(timespec='seconds')} {message}\n"
    try:
        with LOG.open("a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        pass


def utc_epoch(text: str | None) -> float | None:
    if not text:
        return None
    try:
        return datetime.strptime(text[:23], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None


MONITOR_LOCK = threading.Lock()


def use_absolute_mouse() -> bool:
    text = monitor("info mice", 0.4)
    match = re.search(r"Mouse #(\d+):[^\n]*absolute", text, re.IGNORECASE)
    if not match:
        return False
    index = match.group(1)
    if re.search(rf"\* Mouse #{index}\b", text):
        return True
    monitor(f"mouse_set {index}", 0.3)
    return True


def monitor(command: str, wait: float = 0.6) -> str:
    with MONITOR_LOCK:
        return _monitor(command, wait)


def _monitor(command: str, wait: float) -> str:
    try:
        with socket.create_connection(("127.0.0.1", MONITOR_PORT), timeout=3) as sock:
            sock.settimeout(1.5)
            try:
                sock.recv(4096)
            except socket.timeout:
                pass
            sock.sendall(command.encode() + b"\n")
            time.sleep(wait)
            chunks = []
            try:
                while True:
                    data = sock.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                    if b"(qemu)" in data:
                        break
            except socket.timeout:
                pass
            return b"".join(chunks).decode("utf-8", "replace")
    except OSError:
        return ""


def kill(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, creationflags=NO_WINDOW)
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def kill_pid_file(name: str) -> None:
    file = VM / f"{name}.pid"
    if not file.exists():
        return
    try:
        pid = int(file.read_text().strip())
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, creationflags=NO_WINDOW)
    except (OSError, ValueError):
        pass
    file.unlink(missing_ok=True)


def remove_tree(path: Path) -> None:
    for _ in range(10):
        if not path.exists():
            return
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            return
        time.sleep(0.5)


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_name(name: str) -> str:
    base = os.path.basename(name.replace("\\", "/")).strip() or "ornek.exe"
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    stem, ext = os.path.splitext(base)
    return (stem[:40] or "ornek") + ext.lower()[:8]


class Job:
    def __init__(self, name: str, data: bytes, duration: int, job_id: str | None = None) -> None:
        self.id = job_id if job_id and re.fullmatch(r"[a-f0-9]{12}", job_id) else secrets.token_hex(6)
        self.name = safe_name(name)
        self.size = len(data)
        self.sha256 = sha256_of(data)
        self.duration = duration
        self.status = "queued"
        self.error: str | None = None
        self.created = time.time()
        self.started: float | None = None
        self.finished: float | None = None
        self.root_pid: int | None = None
        self.skew = 0.0
        self.events: list[dict] = []
        self.net: list[dict] = []
        self.drops: list[dict] = []
        self.drop_scans: list[dict] = []
        self.ports: list[dict] = []
        self.shots: list[float] = []
        self.dir = SESSION / f"job-{self.id}"
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "sample.bin").write_bytes(data)

    def brief(self) -> dict:
        now = time.time()
        remaining = None
        if self.status == "running" and self.started:
            remaining = max(0, int(self.started + self.duration - now))
        return {
            "id": self.id,
            "name": self.name,
            "sha256": self.sha256,
            "size": self.size,
            "duration": self.duration,
            "status": self.status,
            "error": self.error,
            "created": self.created,
            "started": self.started,
            "finished": self.finished,
            "remaining": remaining,
        }


class Sandbox:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.mode: str | None = None
        self.plan = "premium"
        self.started = 0.0
        self.deadline = 0.0
        self.last_beat = 0.0
        self.qemu: subprocess.Popen | None = None
        self.web: subprocess.Popen | None = None
        self.wiping = False
        self.ended_reason: str | None = None
        self.relaunches: list[float] = []
        self.agent = {"ready": False, "pid": None, "seen": 0.0, "skew": 0.0}
        self.jobs: dict[str, Job] = {}
        self.order: list[str] = []
        self.current: Job | None = None
        self.serial: socket.socket | None = None
        self.serial_lock = threading.Lock()
        self.pcap_path = SESSION / "net.pcap"
        self.pointer_ready = False
        self.dropping = False
        self.drop_id = ""
        self.drop_result: dict | None = None
        self.drop_event = threading.Event()
        self.test_samples_seeded = False
        self.test_samples_seeding = False

    def keep_test_samples(self) -> bool:
        return KEEP_TEST_SAMPLES.exists() or os.environ.get("ZENGUARD_KEEP_TEST_SAMPLES") == "1"

    def _test_sample_bytes(self, name: str) -> bytes | None:
        path = TEST_SAMPLES_DIR / name
        if path.is_file():
            try:
                return path.read_bytes()
            except OSError:
                log(f"deneme dosyası okunamadı {name}")
        if name == "eicar-test.com":
            guest = "/var/lib/zenguard/quarantine/27/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
            script = "import sys; sys.stdout.buffer.write(open(sys.argv[1],'rb').read())"
            for bin_path in (DOCKER, Path("docker")):
                if bin_path != Path("docker") and not bin_path.is_file():
                    continue
                try:
                    out = subprocess.run(
                        [str(bin_path), "exec", "zenguard-backend", "python", "-c", script, guest],
                        capture_output=True,
                        timeout=20,
                        creationflags=NO_WINDOW,
                    )
                    if out.returncode == 0 and out.stdout:
                        return bytes(out.stdout)
                except (OSError, subprocess.TimeoutExpired):
                    continue
            return EICAR_SAMPLE
        return None

    def _seed_test_samples(self) -> None:
        if not self.keep_test_samples():
            return
        with self.lock:
            if self.test_samples_seeded or self.test_samples_seeding or self.mode != "session":
                return
            self.test_samples_seeding = True
        placed = 0
        try:
            for name in TEST_SAMPLE_FILES:
                data = self._test_sample_bytes(name)
                if not data:
                    continue
                with self.lock:
                    busy = self.dropping or (
                        self.current is not None and self.current.status in ("queued", "delivering", "running")
                    )
                if busy:
                    time.sleep(2)
                try:
                    self.deliver(name, data)
                    placed += 1
                except Exception as exc:  # noqa: BLE001
                    log(f"deneme dosyası atlandı {name}: {exc}")
            if placed:
                log(f"deneme dosyaları masaüstüne kondu ({placed})")
                with self.lock:
                    self.test_samples_seeded = True
            else:
                log("deneme dosyaları konamadı, tekrar denenecek")
        finally:
            with self.lock:
                self.test_samples_seeding = False

    def force_seed_test_samples(self) -> dict:
        if self.mode != "session":
            raise RuntimeError("Önce oturum başlatın.")
        if not self.keep_test_samples():
            raise RuntimeError("Test dosyası modu kapalı.")
        with self.lock:
            if self.test_samples_seeded or self.test_samples_seeding:
                return {"ok": True}
        threading.Thread(target=self._seed_test_samples, daemon=True).start()
        return {"ok": True}

    def _wait_and_seed_samples(self) -> None:
        for _ in range(90):
            time.sleep(2)
            with self.lock:
                if self.mode != "session" or self.wiping:
                    return
                ready = self.agent["ready"] and time.time() - self.agent["seen"] < 30
                pending = not self.test_samples_seeded and not self.test_samples_seeding
            if ready and pending:
                self._seed_test_samples()
                with self.lock:
                    if self.test_samples_seeded:
                        return

    # ---------- oturum ----------

    def state(self) -> dict:
        with self.lock:
            now = time.time()
            active = self.mode is not None
            return {
                "active": active,
                "mode": self.mode,
                "plan": self.plan,
                "planMinutes": PLANS.get(self.plan, 30),
                "started": self.started if active else None,
                "deadline": self.deadline if active else None,
                "remaining": max(0, int(self.deadline - now)) if active else 0,
                "running": self.qemu is not None and self.qemu.poll() is None,
                "screen": active and self.web is not None and self.web.poll() is None,
                "agent": self.agent["ready"] and now - self.agent["seen"] < 20,
                "endedReason": self.ended_reason,
                "extensions": list(EXTENSIONS),
                "durations": list(DURATIONS),
                "jobs": [self.jobs[key].brief() for key in reversed(self.order)],
                "current": self.current.id if self.current else None,
                "baseReady": BASE.exists(),
            }

    def start(self, plan: str, prep: bool = False) -> dict:
        with self.lock:
            if self.mode is not None:
                return self.state()
            if not BASE.exists():
                raise RuntimeError("Windows disk imajı yok.")
            remove_tree(SESSION)
            SESSION.mkdir(parents=True, exist_ok=True)
            self.plan = plan if plan in PLANS else "premium"
            self.mode = "prep" if prep else "session"
            self.started = time.time()
            minutes = 120 if prep else PLANS[self.plan]
            self.deadline = self.started + minutes * 60
            self.last_beat = time.time()
            self.ended_reason = None
            self.relaunches = []
            self.jobs = {}
            self.order = []
            self.current = None
            self.agent = {"ready": False, "pid": None, "seen": 0.0, "skew": 0.0}
            self.pointer_ready = False
            self.test_samples_seeded = False
            self.test_samples_seeding = False
            if not prep:
                result = subprocess.run(
                    [str(QEMU_IMG), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(BASE), str(SESSION / "disk.qcow2")],
                    capture_output=True,
                    text=True,
                    creationflags=NO_WINDOW,
                )
                if result.returncode != 0:
                    self.mode = None
                    raise RuntimeError(f"Geçici disk oluşturulamadı: {result.stderr.strip()}")
            self._launch_qemu()
            self._launch_web()
            log(f"oturum başladı mode={self.mode} plan={self.plan}")
            if not prep and self.keep_test_samples():
                threading.Thread(target=self._wait_and_seed_samples, daemon=True).start()
            return self.state()

    def extend(self, minutes: int) -> dict:
        with self.lock:
            if self.mode != "session":
                raise RuntimeError("Açık oturum yok.")
            if minutes not in EXTENSIONS:
                raise RuntimeError("Geçersiz süre.")
            self.deadline += minutes * 60
            log(f"süre uzatıldı +{minutes}dk")
            return self.state()

    def beat(self) -> None:
        with self.lock:
            self.last_beat = time.time()

    def wipe(self, reason: str) -> dict:
        with self.lock:
            if self.wiping:
                return self.state()
            self.wiping = True
            mode = self.mode
            asked = mode == "prep" and self.send_agent({"op": "shutdown"})
            self.mode = None
        try:
            if self.qemu is not None and self.qemu.poll() is None:
                if mode == "prep":
                    if not asked:
                        monitor("system_powerdown", 0.3)
                    try:
                        self.qemu.wait(timeout=90)
                    except subprocess.TimeoutExpired:
                        pass
                else:
                    monitor("quit", 0.3)
                    try:
                        self.qemu.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        pass
            kill(self.qemu)
            kill(self.web)
            kill_pid_file("qemu")
            kill_pid_file("websockify")
            self._close_serial()
            remove_tree(SESSION)
            with self.lock:
                self.qemu = None
                self.web = None
                self.jobs = {}
                self.order = []
                self.current = None
                self.agent = {"ready": False, "pid": None, "seen": 0.0, "skew": 0.0}
                self.ended_reason = reason
                self.started = 0.0
                self.deadline = 0.0
            log(f"oturum silindi: {reason}")
        finally:
            with self.lock:
                self.wiping = False
        return self.state()

    # ---------- süreçler ----------

    def _qemu_args(self) -> list[str]:
        disk = BASE if self.mode == "prep" else SESSION / "disk.qcow2"
        cdrom = "if=ide,index=2,media=cdrom"
        if self.mode == "prep" and TOOLS_ISO.exists():
            cdrom += f",file={TOOLS_ISO}"
        return [
            str(QEMU),
            "-machine", "pc,accel=whpx,usb=on",
            "-cpu", "host",
            "-m", "4096",
            "-smp", "4",
            "-rtc", "base=localtime",
            "-display", "none",
            "-device", "VGA,xres=1280,yres=720",
            "-device", "qemu-xhci,id=xhci",
            "-device", "usb-tablet,bus=xhci.0",
            "-vnc", f"127.0.0.1:{VNC_PORT - 5900},lossy=on",
            "-netdev", "user,id=n0,restrict=on,ipv6=off",
            "-device", "e1000,netdev=n0,mac=52:54:00:12:34:56",
            "-object", f"filter-dump,id=f0,netdev=n0,file={self.pcap_path}",
            "-chardev", f"socket,id=ag,host=127.0.0.1,port={SERIAL_PORT},server=on,wait=off",
            "-serial", "chardev:ag",
            "-drive", f"file={disk},format=qcow2,if=ide,index=0",
            "-drive", cdrom,
            "-boot", "c",
            "-no-reboot",
            "-name", "zenguard",
            "-monitor", f"tcp:127.0.0.1:{MONITOR_PORT},server,nowait",
        ]

    def _launch_qemu(self) -> None:
        err = open(VM / "qemu-err.log", "ab")
        self.qemu = subprocess.Popen(self._qemu_args(), stdout=err, stderr=err, creationflags=NO_WINDOW)
        (VM / "qemu.pid").write_text(str(self.qemu.pid))
        log(f"qemu pid={self.qemu.pid}")

    def _launch_web(self) -> None:
        if self.web is not None and self.web.poll() is None:
            return
        kill_pid_file("websockify")
        out = open(VM / "websockify.log", "ab")
        self.web = subprocess.Popen(
            [sys.executable, "-m", "websockify", "--web", str(NOVNC), f"0.0.0.0:{WEB_PORT}", f"127.0.0.1:{VNC_PORT}"],
            stdout=out,
            stderr=out,
            creationflags=NO_WINDOW,
        )
        (VM / "websockify.pid").write_text(str(self.web.pid))

    def watchdog(self) -> None:
        while True:
            time.sleep(2)
            try:
                reason = None
                relaunch = False
                with self.lock:
                    if self.mode is None or self.wiping:
                        continue
                    now = time.time()
                    if now > self.deadline:
                        reason = "Süre doldu. Makine silindi."
                    elif self.mode == "session" and now - self.last_beat > HEARTBEAT_LIMIT:
                        reason = "Sayfa kapandı. Makine silindi."
                    elif self.qemu is not None and self.qemu.poll() is not None:
                        if self.mode == "prep":
                            reason = "Hazırlık bitti."
                        else:
                            self.relaunches = [t for t in self.relaunches if now - t < 120] + [now]
                            if len(self.relaunches) > 6:
                                reason = "Makine sürekli kapandı. Silindi."
                            else:
                                relaunch = True
                if reason:
                    self.wipe(reason)
                elif relaunch:
                    log("qemu kapandı, yeniden açılıyor")
                    self._close_serial()
                    with self.lock:
                        self.pointer_ready = False
                        self._launch_qemu()
                with self.lock:
                    if self.mode is not None and (self.web is None or self.web.poll() is not None):
                        self._launch_web()
                    need_pointer = self.mode is not None and not self.pointer_ready
                if need_pointer and use_absolute_mouse():
                    with self.lock:
                        self.pointer_ready = True
                        log("fare mutlak konuma alındı")
                seed_now = False
                with self.lock:
                    if (
                        self.mode == "session"
                        and self.keep_test_samples()
                        and not self.test_samples_seeded
                        and not self.test_samples_seeding
                        and self.agent["ready"]
                        and not self.dropping
                        and (self.current is None or self.current.status not in ("queued", "delivering", "running"))
                    ):
                        seed_now = True
                if seed_now:
                    threading.Thread(target=self._seed_test_samples, daemon=True).start()
            except Exception:  # noqa: BLE001
                log("watchdog hata " + traceback.format_exc())

    # ---------- seri ajan kanalı ----------

    def _close_serial(self) -> None:
        with self.serial_lock:
            if self.serial is not None:
                try:
                    self.serial.close()
                except OSError:
                    pass
                self.serial = None

    def send_agent(self, message: dict) -> bool:
        data = (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
        with self.serial_lock:
            if self.serial is None:
                return False
            try:
                self.serial.sendall(data)
                return True
            except OSError:
                return False

    def serial_loop(self) -> None:
        while True:
            if self.mode is None or self.qemu is None or self.qemu.poll() is not None:
                time.sleep(1)
                continue
            try:
                sock = socket.create_connection(("127.0.0.1", SERIAL_PORT), timeout=3)
            except OSError:
                time.sleep(1)
                continue
            sock.settimeout(1)
            with self.serial_lock:
                self.serial = sock
            buffer = b""
            try:
                while self.mode is not None:
                    try:
                        data = sock.recv(65536)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    buffer += data
                    while b"\n" in buffer:
                        line, buffer = buffer.split(b"\n", 1)
                        line = line.strip().lstrip(b"\x00")
                        if line:
                            self._handle_agent(line)
            except OSError:
                pass
            finally:
                self._close_serial()
            time.sleep(1)

    def _handle_agent(self, raw: bytes) -> None:
        try:
            message = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return
        if not isinstance(message, dict):
            return
        op = message.get("op")
        now = time.time()
        with self.lock:
            guest_now = utc_epoch(message.get("now"))
            if guest_now:
                self.agent["skew"] = now - guest_now
            self.agent["seen"] = now
            if op == "hello":
                if not self.agent["ready"]:
                    log(f"ajan hazır pid={message.get('pid')}")
                ver = message.get("ver")
                if ver and self.agent.get("ver") != ver:
                    self.agent["ver"] = ver
                    log(f"ajan v{ver}")
                self.agent["ready"] = True
                self.agent["pid"] = message.get("pid")
                return
            if self.drop_id and str(message.get("id", "")) == self.drop_id and op in ("copied", "err"):
                self.drop_result = message
                self.drop_event.set()
                return
            if op == "local":
                self.accept_local(message)
                return
            job = self.jobs.get(str(message.get("job", "")))
            if job is None:
                return
            if op == "started":
                job.root_pid = message.get("pid")
                job.started = now
                job.skew = self.agent["skew"]
                job.status = "running"
            elif op == "evs":
                for item in message.get("list", [])[:500]:
                    if isinstance(item, dict):
                        job.events.append(item)
            elif op == "net":
                for item in message.get("list", [])[:500]:
                    if isinstance(item, dict):
                        item["seen"] = now
                        job.net.append(item)
            elif op == "ports":
                job.ports = [item for item in message.get("list", [])[:300] if isinstance(item, dict)]
            elif op == "drop":
                record = {k: message.get(k) for k in ("path", "sha256", "size")}
                raw = message.get("data")
                sha = str(record.get("sha256") or "")
                if isinstance(raw, str) and re.fullmatch(r"[a-f0-9]{64}", sha):
                    try:
                        blob = base64.b64decode(raw, validate=False)
                        folder = job.dir / "drops"
                        folder.mkdir(parents=True, exist_ok=True)
                        (folder / f"{sha}.bin").write_bytes(blob)
                        record["saved"] = True
                    except Exception:  # noqa: BLE001
                        record["saved"] = False
                job.drops.append(record)
            elif op == "done":
                job.finished = now
                if job.status == "running":
                    job.status = "done"
            elif op == "err":
                job.error = str(message.get("msg", "Ajan hatası"))[:300]
                job.status = "failed"
                job.finished = now

    # ---------- analiz işleri ----------

    def submit(self, name: str, data: bytes, duration: int) -> dict:
        with self.lock:
            if self.mode != "session":
                raise RuntimeError("Önce oturum başlatın.")
            if self.dropping:
                raise RuntimeError("Dosya aktarımı bitmeden analiz başlatılamaz.")
            if self.current is not None and self.current.status in ("queued", "delivering", "running"):
                raise RuntimeError("Bir analiz zaten sürüyor.")
            if not data or len(data) > MAX_SAMPLE:
                raise RuntimeError("Dosya boş ya da 50 MiB sınırını aşıyor.")
            ext = os.path.splitext(safe_name(name))[1]
            if ext not in RUN_EXTENSIONS:
                raise RuntimeError("Bu dosya türü çalıştırılamaz.")
            if duration not in DURATIONS:
                duration = DURATIONS[0]
            if not self.agent["ready"]:
                raise RuntimeError("Makine içindeki ajan henüz hazır değil. Windows açılınca tekrar deneyin.")
            job = Job(name, data, duration)
            self.jobs[job.id] = job
            self.order.append(job.id)
            self.current = job
        threading.Thread(target=self._run_job, args=(job,), daemon=True).start()
        return job.brief()

    def deliver(self, name: str, data: bytes) -> dict:
        with self.lock:
            if self.mode != "session":
                raise RuntimeError("Önce oturum başlatın.")
            if self.dropping:
                raise RuntimeError("Bir dosya zaten aktarılıyor.")
            if self.current is not None and self.current.status in ("queued", "delivering", "running"):
                raise RuntimeError("Analiz sürerken dosya bırakılamaz.")
            if not data or len(data) > MAX_SAMPLE:
                raise RuntimeError("Dosya boş ya da 50 MiB sınırını aşıyor.")
            if not self.agent["ready"]:
                raise RuntimeError("Makine içindeki ajan henüz hazır değil. Windows açılınca tekrar deneyin.")
            self.dropping = True
            token = secrets.token_hex(4)
            self.drop_id = token
            self.drop_result = None
            self.drop_event.clear()
            held = Job(name, data, DURATIONS[0])
        try:
            iso = held.dir / "sample.iso"
            self._build_iso(held, iso)
            monitor("eject -f ide1-cd0", 0.5)
            out = monitor(f"change ide1-cd0 {iso.as_posix()}", 0.8)
            if "could not" in out.lower() or "error:" in out.lower():
                raise RuntimeError("Dosya makineye takılamadı.")
            time.sleep(1.5)
            if not self.send_agent({"op": "copy", "id": token, "name": held.name}):
                raise RuntimeError("Ajan kanalı kapalı.")
            if not self.drop_event.wait(40):
                raise RuntimeError("Ajan dosyayı masaüstüne koymadı.")
            result = self.drop_result or {}
            if result.get("op") == "err":
                raise RuntimeError(str(result.get("msg") or "Dosya kopyalanamadı."))
            return {"name": held.name, "path": result.get("path") or ""}
        finally:
            monitor("eject -f ide1-cd0", 0.4)
            with self.lock:
                self.dropping = False
                self.drop_id = ""

    def accept_local(self, message: dict) -> None:
        with self.lock:
            if self.mode != "session":
                return
            if self.current is not None and self.current.status in ("queued", "delivering", "running"):
                return
            job_id = str(message.get("job", ""))
            if not re.fullmatch(r"[a-f0-9]{12}", job_id) or job_id in self.jobs:
                return
            name = str(message.get("name") or "program.exe")
            payload = f"local:{name}:{message.get('pid')}".encode()
            job = Job(name, payload, 60, job_id)
            job.root_pid = int(message.get("pid") or 0) or None
            job.started = time.time()
            job.status = "running"
            self.jobs[job.id] = job
            self.order.append(job.id)
            self.current = job
        threading.Thread(target=self._follow, args=(job,), daemon=True).start()

    def _follow(self, job: Job) -> None:
        shot = 0
        end = (job.started or time.time()) + job.duration + 15
        while job.status == "running" and time.time() < end and self.mode == "session":
            self._screenshot(job, shot)
            shot += 1
            time.sleep(4)
        if job.status == "running":
            job.status = "done"
            job.finished = time.time()
        try:
            if job.status == "done":
                self._persist(job)
        except Exception:  # noqa: BLE001
            log("rapor yazılamadı " + traceback.format_exc())

    def _run_job(self, job: Job) -> None:
        try:
            job.status = "delivering"
            iso = job.dir / "sample.iso"
            self._build_iso(job, iso)
            monitor("eject -f ide1-cd0", 0.5)
            out = monitor(f"change ide1-cd0 {iso.as_posix()}", 0.8)
            if "could not" in out.lower() or "error:" in out.lower():
                raise RuntimeError("Dosya makineye takılamadı.")
            time.sleep(2)
            if not self.send_agent({"op": "run", "job": job.id, "name": job.name, "duration": job.duration}):
                raise RuntimeError("Ajan kanalı kapalı.")
            limit = time.time() + 45
            while job.status == "delivering" and time.time() < limit:
                time.sleep(0.5)
            if job.status == "delivering":
                raise RuntimeError("Ajan dosyayı çalıştırmadı.")
            shot = 0
            end = (job.started or time.time()) + job.duration + 25
            while job.status == "running" and time.time() < end and self.mode == "session":
                self._screenshot(job, shot)
                shot += 1
                for _ in range(8):
                    if job.status != "running":
                        break
                    time.sleep(0.5)
            if job.status == "running":
                job.status = "done"
                job.finished = time.time()
            self._screenshot(job, shot)
        except Exception as exc:  # noqa: BLE001
            job.status = "failed"
            job.error = str(exc)
            job.finished = time.time()
            log("iş hata " + traceback.format_exc())
        finally:
            monitor("eject -f ide1-cd0", 0.4)
            try:
                if job.status == "done":
                    self._persist(job)
            except Exception:  # noqa: BLE001
                log("rapor yazılamadı " + traceback.format_exc())

    def _build_iso(self, job: Job, iso: Path) -> None:
        import pycdlib

        cd = pycdlib.PyCdlib()
        cd.new(joliet=3, vol_ident="ZGSAMPLE")
        _stem, ext = os.path.splitext(job.name)
        iso_name = "/SAMPLE" + (ext.upper()[:4] if ext else ".BIN") + ";1"
        cd.add_file(str(job.dir / "sample.bin"), iso_name, joliet_path="/" + job.name)
        cd.write(str(iso))
        cd.close()

    def _screenshot(self, job: Job, index: int) -> None:
        ppm = job.dir / "shot.ppm"
        monitor(f"screendump {ppm.as_posix()}", 0.8)
        if not ppm.exists():
            return
        try:
            from PIL import Image

            with Image.open(ppm) as image:
                width = 960
                height = int(image.height * width / max(1, image.width))
                image.convert("RGB").resize((width, height)).save(job.dir / f"shot-{index}.jpg", quality=72)
            job.shots.append(time.time())
        except Exception:  # noqa: BLE001
            pass
        finally:
            ppm.unlink(missing_ok=True)

    # ---------- rapor ----------

    def report(self, job_id: str) -> dict | None:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None:
                return None
            events = list(job.events)
            net = list(job.net)
            ports = list(job.ports)
            drops = list(job.drops)
            shots = list(job.shots)
        flows, dns_wire = self._flows(job)
        data = summarize(job, events, net, ports, drops, shots, flows, dns_wire)
        data["drops"] = list(job.drop_scans or drops)
        return data

    def _flows(self, job: Job) -> tuple[list[dict], list[dict]]:
        if not job.started or not self.pcap_path.exists():
            return [], []
        start = job.started - 2
        end = (job.finished or time.time()) + 2
        packets = read_pcap(self.pcap_path, start, end)
        return build_flows(packets)

    def pcap(self, job_id: str) -> bytes | None:
        with self.lock:
            job = self.jobs.get(job_id)
        if job is None or not job.started or not self.pcap_path.exists():
            return None
        start = job.started - 2
        end = (job.finished or time.time()) + 2
        return slice_pcap(self.pcap_path, start, end)

    def shot(self, job_id: str, index: int) -> bytes | None:
        with self.lock:
            job = self.jobs.get(job_id)
        if job is None:
            return None
        file = job.dir / f"shot-{index}.jpg"
        return file.read_bytes() if file.exists() else None

    def _scan_job_drops(self, job: Job) -> None:
        scans = []
        for drop in list(job.drops):
            item = {
                "path": drop.get("path"),
                "sha256": drop.get("sha256"),
                "size": drop.get("size"),
                "scan": None,
            }
            sha = str(drop.get("sha256") or "")
            blob = job.dir / "drops" / f"{sha}.bin"
            if blob.exists():
                item["scan"] = scan_dropped_file(blob, base_name(drop.get("path")))
            scans.append(item)
        job.drop_scans = scans

    def _persist(self, job: Job) -> None:
        self._scan_job_drops(job)
        data = self.report(job.id)
        if data is None:
            return
        DYNAMIC.mkdir(parents=True, exist_ok=True)
        shot_dir = DYNAMIC / job.sha256
        if shot_dir.exists():
            shutil.rmtree(shot_dir, ignore_errors=True)
        shot_dir.mkdir(parents=True, exist_ok=True)
        kept = []
        for index, shot in enumerate(data.get("shots") or []):
            src = job.dir / f"shot-{index}.jpg"
            if src.exists():
                shutil.copy2(src, shot_dir / f"shot-{index}.jpg")
                kept.append(shot)
        data["shots"] = kept
        data["savedAt"] = time.time()
        (DYNAMIC / f"{job.sha256}.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


# ---------- pcap ----------


def read_pcap(path: Path, start: float, end: float) -> list[tuple[float, bytes]]:
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if len(raw) < 24:
        return []
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return []
    out = []
    offset = 24
    while offset + 16 <= len(raw):
        sec, usec, incl, _orig = struct.unpack(endian + "IIII", raw[offset : offset + 16])
        body = raw[offset + 16 : offset + 16 + incl]
        if len(body) < incl:
            break
        offset += 16 + incl
        ts = sec + usec / 1e6
        if start <= ts <= end:
            out.append((ts, body))
    return out


def slice_pcap(path: Path, start: float, end: float) -> bytes:
    raw = path.read_bytes()
    header = raw[:24]
    endian = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    out = io.BytesIO()
    out.write(header)
    offset = 24
    while offset + 16 <= len(raw):
        sec, usec, incl, _orig = struct.unpack(endian + "IIII", raw[offset : offset + 16])
        record = raw[offset : offset + 16 + incl]
        if len(record) < 16 + incl:
            break
        offset += 16 + incl
        ts = sec + usec / 1e6
        if start <= ts <= end:
            out.write(record)
    return out.getvalue()


def dns_name(payload: bytes) -> tuple[str, int] | None:
    if len(payload) < 17:
        return None
    labels = []
    index = 12
    try:
        while payload[index] != 0:
            length = payload[index]
            if length & 0xC0:
                return None
            labels.append(payload[index + 1 : index + 1 + length].decode("ascii", "replace"))
            index += length + 1
        qtype = struct.unpack(">H", payload[index + 1 : index + 3])[0]
    except (IndexError, struct.error):
        return None
    return ".".join(labels), qtype


def build_flows(packets: list[tuple[float, bytes]]) -> tuple[list[dict], list[dict]]:
    flows: dict[tuple, dict] = {}
    dns: list[dict] = []
    for ts, frame in packets:
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        body = ip[ihl:]
        if proto not in (6, 17) or len(body) < 8:
            continue
        sport, dport = struct.unpack(">HH", body[:4])
        if proto == 17 and (sport in (67, 68) or dport in (67, 68)):
            continue
        outbound = src == GUEST_IP
        key = (proto, src, sport, dst, dport) if outbound else (proto, dst, dport, src, sport)
        flow = flows.get(key)
        if flow is None:
            flow = {
                "t": ts,
                "proto": "TCP" if proto == 6 else "UDP",
                "src": key[1],
                "sport": key[2],
                "dst": key[3],
                "dport": key[4],
                "out": 0,
                "in": 0,
                "bytes": 0,
                "syn": False,
                "reset": False,
                "replied": False,
            }
            flows[key] = flow
        flow["bytes"] += len(frame)
        if outbound:
            flow["out"] += 1
        else:
            flow["in"] += 1
            flow["replied"] = True
        if proto == 6 and len(body) >= 14:
            flags = body[13]
            if outbound and flags & 0x02:
                flow["syn"] = True
            if not outbound and flags & 0x04:
                flow["reset"] = True
        if proto == 17 and dport == 53 and outbound:
            parsed = dns_name(body[8:])
            if parsed:
                dns.append({"t": ts, "name": parsed[0], "qtype": parsed[1], "server": dst})
    result = []
    for flow in sorted(flows.values(), key=lambda item: item["t"]):
        external = not is_internal(flow["dst"])
        if flow["proto"] == "TCP":
            if flow["reset"] or not flow["replied"]:
                flow["state"] = "Engellendi"
            else:
                flow["state"] = "Yanıtlandı"
        else:
            flow["state"] = "Yanıtsız" if not flow["replied"] else "Yanıtlandı"
        flow["external"] = external
        result.append(flow)
    return result, dns


def is_internal(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    return ip in GUEST_NET or ip.is_loopback or ip.is_multicast or ip.is_link_local or address == "255.255.255.255"


# ---------- özet ----------

SHELLS = ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe")
PERSIST_KEYS = ("\\currentversion\\run", "\\currentversion\\runonce", "\\winlogon", "\\currentcontrolset\\services\\", "\\image file execution options", "\\currentversion\\policies\\explorer\\run", "\\shell\\open\\command")
NOISE_KEYS = ("\\services\\bam\\", "\\notifications\\data\\", "\\shell\\bags", "\\explorer\\featureusage", "\\internet settings\\connections")
EXEC_EXT = (".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk")
EVASION = ("set-mppreference", "disablerealtimemonitoring", "add-mppreference", "netsh advfirewall", "wevtutil cl", "bcdedit", "vssadmin delete", "shadowcopy delete", "wbadmin delete")


def clean_answer(value: str | None) -> str:
    parts = []
    for part in str(value or "").split(";"):
        part = part.strip().replace("::ffff:", "")
        if part and part != "-" and not part.startswith("type:"):
            parts.append(part)
    return ", ".join(parts)


def base_name(path: str | None) -> str:
    if not path:
        return "?"
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def scan_dropped_file(path: Path, name: str) -> dict:
    script = (
        "import json,sys\n"
        "from app.engines.scan import scan_bytes\n"
        "payload=open(sys.argv[1],'rb').read()\n"
        "result=scan_bytes(payload, filename=sys.argv[2])\n"
        "clam=result.engines.get('clamav') or {}\n"
        "yara=result.engines.get('yara') or {}\n"
        "print(json.dumps({"
        "'clamav': clam.get('status'),"
        "'classification': clam.get('classification'),"
        "'signature': clam.get('signature'),"
        "'yara': [item.get('rule') for item in (yara.get('matches') or [])]"
        "}, ensure_ascii=False))\n"
    )
    remote = f"/tmp/zg-drop-{path.stem}.bin"
    try:
        copied = subprocess.run(
            [str(DOCKER), "cp", str(path), f"zenguard-backend:{remote}"],
            capture_output=True,
            timeout=20,
            creationflags=NO_WINDOW,
        )
        if copied.returncode != 0:
            return {"error": "Dosya tarama motoruna aktarılamadı."}
        out = subprocess.run(
            [str(DOCKER), "exec", "zenguard-backend", "python", "-c", script, remote, name],
            capture_output=True,
            timeout=60,
            creationflags=NO_WINDOW,
        )
        if out.returncode != 0 or not out.stdout:
            err = (out.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            return {"error": err[-1][:180] if err else "Tarama başarısız."}
        return json.loads(out.stdout.decode("utf-8"))
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return {"error": str(exc)[:180]}
    finally:
        subprocess.run(
            [str(DOCKER), "exec", "zenguard-backend", "rm", "-f", remote],
            capture_output=True,
            timeout=10,
            creationflags=NO_WINDOW,
        )


def summarize(job: Job, events, net, ports, drops, shots, flows, dns_wire) -> dict:
    skew = job.skew or 0.0
    t0 = job.started or job.created

    def at(event: dict) -> float:
        value = utc_epoch(event.get("UtcTime"))
        return (value + skew) if value else t0

    processes: dict[int, dict] = {}
    if job.root_pid:
        processes[int(job.root_pid)] = {
            "pid": int(job.root_pid),
            "ppid": None,
            "image": job.name,
            "cmd": job.name,
            "t": t0,
            "end": None,
            "sha256": job.sha256,
            "user": None,
        }
    timeline: list[dict] = []
    network: list[dict] = []
    dns: list[dict] = []
    files: list[dict] = []
    registry: list[dict] = []

    for event in sorted(events, key=lambda item: item.get("rid", 0)):
        eid = int(event.get("id", 0))
        pid = int(event.get("ProcessId") or 0)
        when = at(event)
        image = event.get("Image")
        if eid == 1:
            sha = None
            for part in str(event.get("Hashes", "")).split(","):
                if part.upper().startswith("SHA256="):
                    sha = part.split("=", 1)[1].lower()
            node = processes.get(pid) or {}
            node.update(
                {
                    "pid": pid,
                    "ppid": int(event.get("ParentProcessId") or 0) or node.get("ppid"),
                    "image": image or node.get("image"),
                    "cmd": (event.get("CommandLine") or "")[:600],
                    "t": node.get("t", when) if pid == job.root_pid else when,
                    "end": None,
                    "sha256": sha or node.get("sha256"),
                    "user": event.get("User"),
                }
            )
            processes[pid] = node
            timeline.append({"t": when, "kind": "process", "text": f"Süreç başladı: {base_name(image)}", "detail": node["cmd"], "pid": pid})
        elif eid == 5:
            if pid in processes:
                processes[pid]["end"] = when
            timeline.append({"t": when, "kind": "process", "text": f"Süreç bitti: {base_name(image)}", "detail": "", "pid": pid})
        elif eid == 3:
            destination = str(event.get("DestinationIp") or "")
            item = {
                "fake": destination == GUEST_IP or destination.startswith("127."),
                "t": when,
                "pid": pid,
                "image": base_name(image),
                "proto": (event.get("Protocol") or "").upper(),
                "src": event.get("SourceIp"),
                "sport": event.get("SourcePort"),
                "dst": event.get("DestinationIp"),
                "dport": event.get("DestinationPort"),
                "host": "" if is_internal(destination) else (event.get("DestinationHostname") or ""),
                "source": "sysmon",
                "count": 1,
            }
            same = next((row for row in network if (row["pid"], row["proto"], row["dst"], row["dport"]) == (pid, item["proto"], item["dst"], item["dport"])), None)
            if same:
                same["count"] += 1
                continue
            network.append(item)
            timeline.append({"t": when, "kind": "network", "text": f"Bağlantı: {item['dst']}:{item['dport']}", "detail": f"{item['image']} {item['proto']}", "pid": pid})
        elif eid == 22:
            name = event.get("QueryName") or ""
            answer = clean_answer(event.get("QueryResults"))
            existing = next((row for row in dns if row["name"] == name and row["pid"] == pid), None)
            if existing:
                existing["answer"] = existing["answer"] or answer
                continue
            item = {"t": when, "pid": pid, "image": base_name(image), "name": name, "answer": answer}
            dns.append(item)
            timeline.append({"t": when, "kind": "dns", "text": f"DNS sorgusu: {name}", "detail": item["image"], "pid": pid})
        elif eid in (11, 23, 26):
            action = "Oluşturdu" if eid == 11 else "Sildi"
            item = {"t": when, "pid": pid, "image": base_name(image), "action": action, "path": event.get("TargetFilename")}
            files.append(item)
            timeline.append({"t": when, "kind": "file", "text": f"Dosya {action.lower()}: {base_name(item['path'])}", "detail": item["path"], "pid": pid})
        elif eid in (12, 13, 14):
            if event.get("EventType") == "CreateKey" or any(mark in (event.get("TargetObject") or "").lower() for mark in NOISE_KEYS):
                continue
            item = {
                "t": when,
                "pid": pid,
                "image": base_name(image),
                "type": event.get("EventType") or "",
                "key": event.get("TargetObject") or "",
                "value": (event.get("Details") or event.get("NewName") or "")[:300],
            }
            item["persistence"] = any(mark in item["key"].lower() for mark in PERSIST_KEYS)
            registry.append(item)
            label = "Kayıt defteri (kalıcılık)" if item["persistence"] else "Kayıt defteri"
            timeline.append({"t": when, "kind": "registry", "text": f"{label}: {item['type']}", "detail": item["key"], "pid": pid})

    tree = set(processes)
    http: list[dict] = []
    services: list[dict] = []
    names_by_port: dict[str, str] = {}
    for item in net:
        kind = item.get("kind")
        name = item.get("host") or item.get("sni")
        if name and item.get("from"):
            names_by_port[str(item["from"]).rsplit(":", 1)[-1]] = name
        when = (utc_epoch(item.get("now")) + skew) if utc_epoch(item.get("now")) else item.get("seen", t0)
        if kind == "dns":
            answer = item.get("answer") or ""
            owner = item.get("pid")
            matches = [row for row in dns if row["name"] == item.get("name")]
            for row in matches:
                row["served"] = row.get("served") or answer
            direct = None
            if owner is None:
                direct = next((row for row in network if row["fake"] and str(row["dport"]) == "53" and abs(row["t"] - when) < 5), None)
                if direct:
                    owner = direct["pid"]
                    item["image"] = direct["image"]
            if not matches and owner in tree:
                row = {"t": when, "pid": owner, "image": item.get("image") or "?", "name": item.get("name"), "answer": answer, "served": answer}
                dns.append(row)
                timeline.append({"t": when, "kind": "dns", "text": f"DNS sorgusu: {row['name']}", "detail": row["image"], "pid": owner})
        elif kind == "http":
            row = {
                "t": when,
                "method": item.get("method"),
                "host": item.get("host") or "",
                "path": item.get("path") or "/",
                "port": item.get("port"),
                "ua": item.get("ua") or "",
                "pid": item.get("pid"),
                "image": item.get("image") or "?",
                "body": item.get("bytes"),
            }
            http.append(row)
            timeline.append({"t": when, "kind": "http", "text": f"HTTP {row['method']} {row['host']}{row['path']}", "detail": row["ua"], "pid": row["pid"]})
        else:
            row = {
                "t": when,
                "port": item.get("port"),
                "sni": item.get("sni") or "",
                "preview": item.get("preview") or "",
                "bytes": item.get("bytes"),
                "pid": item.get("pid"),
                "image": item.get("image") or "?",
                "kind": kind,
            }
            services.append(row)
            label = f"TLS {row['sni']}" if kind == "tls" else f"TCP :{row['port']}"
            timeline.append({"t": when, "kind": "network", "text": f"Sahte sunucuya bağlandı: {label}", "detail": row["preview"][:80], "pid": row["pid"]})

    for row in network:
        if row["fake"] and not row["host"]:
            row["host"] = names_by_port.get(str(row["sport"]), "")

    for item in dns_wire:
        timeline.append({"t": item["t"], "kind": "dns", "text": f"Ağda DNS sorgusu: {item['name']}", "detail": item["server"], "pid": None})
    for flow in flows:
        if flow["external"]:
            timeline.append(
                {
                    "t": flow["t"],
                    "kind": "network",
                    "text": f"Dış adres denemesi: {flow['dst']}:{flow['dport']} ({flow['state'].lower()})",
                    "detail": flow["proto"],
                    "pid": None,
                }
            )

    timeline.sort(key=lambda item: item["t"])
    for item in timeline:
        item["rel"] = round(item["t"] - t0, 1)

    behaviors: list[dict] = []

    mitre_map = {
        "shell": ("T1059", "Komut ve betik yorumlayıcısı"),
        "evasion": ("T1562.001", "Güvenlik aracını kapatma"),
        "persist": ("T1547.001", "Açılış kaydı, Run anahtarı"),
        "registry": ("T1112", "Kayıt defterini değiştirme"),
        "drop": ("T1105", "Dosya bırakma"),
        "mass": ("T1485", "Çok sayıda dosya yazma"),
        "external": ("T1071", "Uygulama katmanı protokolü"),
        "dns": ("T1071.004", "DNS"),
        "http": ("T1071.001", "Web protokolü"),
        "tls": ("T1071.001", "Web protokolü"),
        "listen": ("T1571", "Alışılmadık port"),
    }

    def add(key: str, points: int, title: str, detail: str) -> None:
        if not any(row["key"] == key for row in behaviors):
            code, technique = mitre_map.get(key, ("", ""))
            behaviors.append({"key": key, "points": points, "title": title, "detail": detail, "mitre": code, "mitreTitle": technique})

    children = [node for node in processes.values() if node["pid"] != job.root_pid]
    for node in children:
        name = base_name(node.get("image")).lower()
        if name in SHELLS:
            add("shell", 24, "Komut satırı açtı", f"{base_name(node.get('image'))}: {node.get('cmd', '')[:160]}")
    all_cmds = " ".join((node.get("cmd") or "").lower() for node in processes.values())
    for mark in EVASION:
        if mark in all_cmds:
            add("evasion", 36, "Güvenlik ayarına dokundu", mark)
            break
    persist = [row for row in registry if row["persistence"]]
    startup = [row for row in files if row["action"] == "Oluşturdu" and "\\start menu\\programs\\startup" in (row["path"] or "").lower()]
    if persist or startup:
        if persist:
            row = persist[0]
            detail = row["key"]
            if row.get("value"):
                detail = f"{detail} = {row['value']}"
        else:
            detail = startup[0]["path"]
        add("persist", 48, "Açılışa kayıt ekledi", detail)
    other_reg = [row for row in registry if not row["persistence"]]
    if other_reg:
        add("registry", 16, "Kayıt defterine yazdı", f"{len(other_reg)} değer")
    dropped = [row for row in files if row["action"] == "Oluşturdu" and (row["path"] or "").lower().endswith(EXEC_EXT)]
    if dropped:
        add("drop", 30, "Çalıştırılabilir dosya yazdı", "; ".join(row["path"] for row in dropped[:4]))
    if len([row for row in files if row["action"] == "Oluşturdu"]) > 60:
        add("mass", 32, "Kısa sürede çok dosya yazdı", f"{len(files)} dosya olayı")
    external_flows = [flow for flow in flows if flow["external"]]
    if external_flows or [row for row in network if row["dst"] and not is_internal(str(row["dst"]))]:
        targets = ", ".join(sorted({f"{f['dst']}:{f['dport']} ({f['state']})" for f in external_flows}))[:220]
        add("external", 26, "Dış adrese çıkmayı denedi", targets or "Sysmon bağlantısı")
    domains = sorted({row["name"] for row in dns if row.get("name") and not row["name"].endswith(".arpa")})
    if domains:
        add("dns", 18, "Alan adı sordu", ", ".join(domains[:6]))
    if http:
        add("http", 24, "HTTP isteği attı", "; ".join(f"{row['method']} {row['host']}{row['path']}" for row in http[:3]))
    tls = [row for row in services if row.get("kind") == "tls" and row.get("sni")]
    if tls:
        add("tls", 22, "TLS bağlantısı açtı", ", ".join(sorted({row["sni"] for row in tls})[:4]))
    listening = [row for row in ports if str(row.get("state", "")).lower() == "listen"]
    if listening:
        add("listen", 22, "Port dinlemeye başladı", ", ".join(f"{row.get('proto')}:{row.get('lport')}" for row in listening[:6]))

    score = min(100, sum(row["points"] for row in behaviors))
    bits = [row["title"].lower() for row in behaviors]
    if bits:
        summary = "Bu çalıştırmada: " + ", ".join(bits) + "."
    else:
        summary = "Bu çalıştırmada puan yazılacak bir iz yok."

    ips = sorted({flow["dst"] for flow in external_flows} | {str(row["dst"]) for row in network if row["dst"] and not is_internal(str(row["dst"]))})
    urls = sorted({f"http://{row['host']}{row['path']}" for row in http if row["host"]})
    hashes = [{"name": job.name, "sha256": job.sha256, "kind": "Örnek"}]
    for node in children:
        if node.get("sha256"):
            hashes.append({"name": base_name(node.get("image")), "sha256": node["sha256"], "kind": "Süreç"})
    for drop in drops:
        if drop.get("sha256"):
            hashes.append({"name": base_name(drop.get("path")), "sha256": drop["sha256"], "kind": "Bırakılan dosya"})

    proc_list = sorted(processes.values(), key=lambda node: node["t"])
    for node in proc_list:
        node["name"] = base_name(node.get("image"))
        node["rel"] = round(node["t"] - t0, 1)

    return {
        "job": job.brief(),
        "score": score,
        "summary": summary,
        "behaviors": behaviors,
        "processes": proc_list,
        "network": sorted(network, key=lambda row: row["t"]),
        "flows": flows,
        "dns": sorted(dns, key=lambda row: row["t"]),
        "http": http,
        "services": services,
        "files": files,
        "registry": registry,
        "ports": ports,
        "timeline": timeline[-600:],
        "iocs": {"domains": domains, "ips": ips, "urls": urls, "hashes": hashes},
        "shots": [{"n": index, "rel": round(ts - t0, 1)} for index, ts in enumerate(shots)],
        "counts": {
            "events": len(events),
            "processes": len(proc_list),
            "network": len(network) + len(flows),
            "dns": len(dns),
            "http": len(http),
            "files": len(files),
            "registry": len(registry),
        },
    }


# ---------- host API ----------

SANDBOX = Sandbox()


class Handler(BaseHTTPRequestHandler):
    server_version = "ZenGuardControl/1"

    def log_message(self, *_args) -> None:  # noqa: D401
        return

    def _json(self, status: int, body: dict) -> None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _bytes(self, data: bytes, kind: str, name: str | None = None) -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if name:
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_SAMPLE + 1024:
            raise RuntimeError("Dosya 50 MiB sınırını aşıyor.")
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        parts = [part for part in url.path.split("/") if part]
        try:
            if parts == ["state"]:
                if parse_qs(url.query).get("beat"):
                    SANDBOX.beat()
                self._json(200, SANDBOX.state())
            elif len(parts) == 2 and parts[0] == "job":
                data = SANDBOX.report(parts[1])
                self._json(200, data) if data else self._json(404, {"error": "Yok"})
            elif len(parts) == 3 and parts[0] == "job" and parts[2] == "pcap":
                data = SANDBOX.pcap(parts[1])
                self._bytes(data, "application/vnd.tcpdump.pcap", f"zenguard-{parts[1]}.pcap") if data else self._json(404, {"error": "Yok"})
            elif len(parts) == 4 and parts[0] == "job" and parts[2] == "shot":
                data = SANDBOX.shot(parts[1], int(parts[3]))
                self._bytes(data, "image/jpeg") if data else self._json(404, {"error": "Yok"})
            else:
                self._json(404, {"error": "Yok"})
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"error": str(exc)})

    def do_POST(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        query = parse_qs(url.query)
        try:
            if url.path == "/session/start":
                body = json.loads(self._body() or b"{}")
                self._json(200, SANDBOX.start(str(body.get("plan", "premium")), prep=bool(body.get("prep"))))
            elif url.path == "/session/extend":
                body = json.loads(self._body() or b"{}")
                self._json(200, SANDBOX.extend(int(body.get("minutes", 0))))
            elif url.path == "/session/end":
                self._json(200, SANDBOX.wipe("Çıkış yapıldı. Makine silindi."))
            elif url.path == "/job":
                name = query.get("name", ["ornek.exe"])[0]
                duration = int(query.get("duration", ["60"])[0])
                self._json(200, SANDBOX.submit(name, self._body(), duration))
            elif url.path == "/file":
                name = query.get("name", ["dosya.bin"])[0]
                self._json(200, SANDBOX.deliver(name, self._body()))
            elif url.path == "/session/seed-test-samples":
                self._json(200, SANDBOX.force_seed_test_samples())
            else:
                self._json(404, {"error": "Yok"})
        except RuntimeError as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            log("api hata " + traceback.format_exc())
            self._json(500, {"error": str(exc)})


def cleanup_leftovers() -> None:
    kill_pid_file("qemu")
    kill_pid_file("websockify")
    remove_tree(SESSION)
    for name in ("want-running",):
        (VM / name).unlink(missing_ok=True)


class HostServer(ThreadingHTTPServer):
    allow_reuse_address = False


def main() -> None:
    VM.mkdir(parents=True, exist_ok=True)
    try:
        server = HostServer(("127.0.0.1", HOST_PORT), Handler)
    except OSError:
        return
    cleanup_leftovers()
    (VM / "control.pid").write_text(str(os.getpid()))
    log("kontrol başladı")
    threading.Thread(target=SANDBOX.watchdog, daemon=True).start()
    threading.Thread(target=SANDBOX.serial_loop, daemon=True).start()
    server.serve_forever()


if __name__ == "__main__":
    main()
