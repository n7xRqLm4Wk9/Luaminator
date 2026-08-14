from __future__ import annotations

import os
import sys
from pathlib import Path

_APP_UID = 10_001
_APP_GID = 10_001


def _prepare_data_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        for root, directories, files in os.walk(path, followlinks=False):
            root_path = Path(root)
            os.chown(root_path, _APP_UID, _APP_GID, follow_symlinks=False)
            for name in (*directories, *files):
                os.chown(root_path / name, _APP_UID, _APP_GID, follow_symlinks=False)
        os.chmod(path, 0o700)
        os.setgroups([])
        os.setgid(_APP_GID)
        os.setuid(_APP_UID)
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        raise SystemExit(f"Persistent data directory is not writable by the application user: {path}")


def main() -> None:
    _prepare_data_directory(Path(os.getenv("LURITH_DATA_DIR", "/data")))
    command = sys.argv[1:] or [sys.executable, "bot.py"]
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
