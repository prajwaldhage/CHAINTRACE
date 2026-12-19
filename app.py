"""Launch ChainTrace from the project environment or reuse the running server."""

import json
import subprocess
import sys
from http.client import HTTPConnection, HTTPException
from pathlib import Path

ROOT = Path(__file__).resolve().parent
__all__ = ["app"]
HOST = "127.0.0.1"
PORT = 8795
URL = f"http://{HOST}:{PORT}/"


def running():
    connection = HTTPConnection(HOST, PORT, timeout=3)
    try:
        connection.request("GET", "/openapi.json")
        response = connection.getresponse()
        info = json.loads(response.read()).get("info", {})
        return response.status == 200 and info.get("title") == "ChainTrace"
    except (OSError, HTTPException, ValueError, AttributeError):
        return False
    finally:
        connection.close()


def main():
    if running():
        print(f"ChainTrace is already running. Open {URL}")
        return 0

    env = ROOT / ".venv"
    python = env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    if python.is_file() and Path(sys.prefix).resolve() != env.resolve():
        return subprocess.call([str(python), str(Path(__file__).resolve())], cwd=ROOT)

    if not (ROOT / "frontend/out/index.html").is_file():
        raise SystemExit(
            "Dashboard build missing. Run .\\start.ps1 -Rebuild in PowerShell."
        )
    try:
        import uvicorn

        from backend.main import app
    except ModuleNotFoundError as exc:
        raise SystemExit(
            f"Missing {exc.name}. Run .\\start.ps1 -Rebuild in PowerShell."
        ) from exc

    uvicorn.run(app, host="0.0.0.0", port=PORT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
else:
    from backend.main import app
