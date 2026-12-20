"""Single-command launcher for the Phishing URL Detection System (LINKCHECK).

Starts both the FastAPI backend and Next.js frontend concurrently, waits for
readiness, streams prefixed logs, and shuts both services down cleanly on Ctrl+C.

Usage:
    python3 main.py
    python3 main.py --no-browser
    python3 main.py --backend-port 8000 --frontend-port 3000
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIR = ROOT_DIR / "frontend"


def _find_backend_python() -> Path:
    candidates = (
        BACKEND_DIR / ".venv" / "bin" / "python",
        BACKEND_DIR / ".venv" / "Scripts" / "python.exe",
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return Path(sys.executable)


def _is_port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def _stream_output(prefix: str, pipe, stop_event: threading.Event) -> None:
    try:
        for raw_line in iter(pipe.readline, ""):
            if stop_event.is_set() and not raw_line:
                break
            line = raw_line.rstrip("\r\n")
            if line:
                print(f"[{prefix}] {line}", flush=True)
    finally:
        pipe.close()


def _wait_for_http(url: str, timeout_seconds: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if 200 <= resp.status < 500:
                    return True
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            time.sleep(0.4)
    return False


def _terminate_process(proc: subprocess.Popen[str] | None, name: str) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        else:
            proc.terminate()
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        print(f"[launcher] Force-stopping {name}...", flush=True)
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
        proc.wait(timeout=3.0)
    except ProcessLookupError:
        pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the LINKCHECK FastAPI backend and Next.js frontend together."
    )
    parser.add_argument(
        "--backend-port",
        type=int,
        default=8000,
        help="Port for the FastAPI backend (default: 8000).",
    )
    parser.add_argument(
        "--frontend-port",
        type=int,
        default=3000,
        help="Port for the Next.js frontend (default: 3000).",
    )
    parser.add_argument(
        "--no-reload",
        action="store_true",
        help="Disable uvicorn auto-reload on backend file changes.",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the dashboard in your default browser.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    backend_python = _find_backend_python()
    npm_bin = shutil.which("npm")

    if not BACKEND_DIR.is_dir() or not FRONTEND_DIR.is_dir():
        print(
            "Error: Run main.py from the project root containing 'backend/' and 'frontend/'.",
            file=sys.stderr,
        )
        return 1

    if npm_bin is None:
        print(
            "Error: 'npm' was not found in PATH. Install Node.js (v20+) to run the frontend.",
            file=sys.stderr,
        )
        return 1

    if not (FRONTEND_DIR / "node_modules").is_dir():
        print(
            "Error: frontend/node_modules is missing. Run 'cd frontend && npm install' first.",
            file=sys.stderr,
        )
        return 1

    if _is_port_in_use("127.0.0.1", args.backend_port):
        print(
            f"Error: Port {args.backend_port} is already in use. "
            "Stop the existing process or pass --backend-port.",
            file=sys.stderr,
        )
        return 1

    if _is_port_in_use("127.0.0.1", args.frontend_port):
        print(
            f"Error: Port {args.frontend_port} is already in use. "
            "Stop the existing process or pass --frontend-port.",
            file=sys.stderr,
        )
        return 1

    api_url = f"http://127.0.0.1:{args.backend_port}"
    dashboard_url = f"http://localhost:{args.frontend_port}"

    backend_cmd = [
        str(backend_python),
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(args.backend_port),
    ]
    if not args.no_reload:
        backend_cmd.append("--reload")

    frontend_cmd = [
        npm_bin,
        "run",
        "dev",
        "--",
        "--port",
        str(args.frontend_port),
    ]

    backend_env = {
        **os.environ,
        "CORS_ORIGINS": (
            f"http://localhost:{args.frontend_port},"
            f"http://127.0.0.1:{args.frontend_port}"
        ),
    }
    frontend_env = {
        **os.environ,
        "NEXT_PUBLIC_API_BASE_URL": api_url,
    }

    stop_event = threading.Event()
    backend_proc: subprocess.Popen[str] | None = None
    frontend_proc: subprocess.Popen[str] | None = None
    popen_kwargs: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "bufsize": 1,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    def _handle_sigterm(_signum: int, _frame) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_sigterm)

    print("[launcher] Starting FastAPI backend and Next.js frontend...", flush=True)

    try:
        backend_proc = subprocess.Popen(
            backend_cmd,
            cwd=BACKEND_DIR,
            env=backend_env,
            **popen_kwargs,
        )
        frontend_proc = subprocess.Popen(
            frontend_cmd,
            cwd=FRONTEND_DIR,
            env=frontend_env,
            **popen_kwargs,
        )

        threads = [
            threading.Thread(
                target=_stream_output,
                args=("backend", backend_proc.stdout, stop_event),
                daemon=True,
            ),
            threading.Thread(
                target=_stream_output,
                args=("frontend", frontend_proc.stdout, stop_event),
                daemon=True,
            ),
        ]
        for t in threads:
            t.start()

        backend_ready = _wait_for_http(f"{api_url}/api/v1/health", timeout_seconds=25.0)
        frontend_ready = _wait_for_http(
            f"http://127.0.0.1:{args.frontend_port}", timeout_seconds=35.0
        )

        if not backend_ready or not frontend_ready:
            print(
                "[launcher] One or more services did not become ready in time. Shutting down.",
                file=sys.stderr,
                flush=True,
            )
            return 1

        print("\n" + "=" * 64, flush=True)
        print("LINKCHECK (Phishing URL Detection System) is running!", flush=True)
        print(f"  Dashboard UI : {dashboard_url}", flush=True)
        print(f"  API Health   : {api_url}/api/v1/health", flush=True)
        print(f"  Swagger Docs : {api_url}/docs", flush=True)
        print("  Press Ctrl+C to stop both services.", flush=True)
        print("=" * 64 + "\n", flush=True)

        if not args.no_browser:
            webbrowser.open(dashboard_url)

        while True:
            if backend_proc.poll() is not None:
                print(
                    f"[launcher] Backend exited unexpectedly with code {backend_proc.returncode}.",
                    file=sys.stderr,
                    flush=True,
                )
                return backend_proc.returncode or 1
            if frontend_proc.poll() is not None:
                print(
                    f"[launcher] Frontend exited unexpectedly with code {frontend_proc.returncode}.",
                    file=sys.stderr,
                    flush=True,
                )
                return frontend_proc.returncode or 1
            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\n[launcher] Stopping backend and frontend...", flush=True)
        return 0
    finally:
        stop_event.set()
        _terminate_process(frontend_proc, "frontend")
        _terminate_process(backend_proc, "backend")
        print("[launcher] All services stopped.", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
