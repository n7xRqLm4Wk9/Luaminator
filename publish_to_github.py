from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
EXCLUDED_NAMES = {
    ".download.lock",
    ".env",
    ".git",
    ".ruff_cache",
    ".tree-sitter",
    ".venv",
    "__pycache__",
    "benchmark-results",
    "bundles",
    "data",
    "logs",
    "node_modules",
    "runs",
}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".zip"}


def run(command: list[str], *, cwd: Path | None = None, capture: bool = False) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    return completed.stdout.strip() if capture else ""


def require_command(name: str) -> None:
    if shutil.which(name) is None:
        raise SystemExit(f"Missing required command: {name}. See PUBLISHING.md for installation instructions.")


def ensure_github_login() -> None:
    status = subprocess.run(["gh", "auth", "status"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if status.returncode != 0:
        print("GitHub login is required. A browser window/code will be opened by GitHub CLI.")
        run(["gh", "auth", "login", "--web", "--git-protocol", "https"])
    run(["gh", "auth", "setup-git"])


def ensure_repository(repository: str, visibility: str | None) -> None:
    exists = (
        subprocess.run(
            ["gh", "repo", "view", repository],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )
    if exists:
        return
    if visibility is None:
        raise SystemExit(
            f"GitHub repository {repository!r} does not exist or is inaccessible. "
            "Add --create private or --create public to create it."
        )
    run(["gh", "repo", "create", repository, f"--{visibility}"])


def should_exclude(path: Path) -> bool:
    return path.name in EXCLUDED_NAMES or path.suffix.lower() in EXCLUDED_SUFFIXES


def ignored_children(_: str, names: list[str]) -> list[str]:
    return [name for name in names if name in EXCLUDED_NAMES]


def replace_checkout(source: Path, checkout: Path) -> None:
    for child in checkout.iterdir():
        if child.name == ".git":
            continue
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()

    for child in source.iterdir():
        if should_exclude(child):
            continue
        destination = checkout / child.name
        if child.is_dir():
            shutil.copytree(child, destination, ignore=ignored_children)
        else:
            shutil.copy2(child, destination)


def configure_identity(checkout: Path) -> None:
    login = run(["gh", "api", "user", "--jq", ".login"], capture=True)
    user_id = run(["gh", "api", "user", "--jq", ".id"], capture=True)
    run(["git", "config", "user.name", login], cwd=checkout)
    run(["git", "config", "user.email", f"{user_id}+{login}@users.noreply.github.com"], cwd=checkout)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Replace a GitHub repository with this Lurith project, commit, and push."
    )
    parser.add_argument("repository", help="GitHub repository in owner/name form")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--message", default="Release Lurith 4.2.3")
    parser.add_argument("--create", choices=("private", "public"), help="Create the repository if missing")
    parser.add_argument("--yes", action="store_true", help="Skip the repository replacement confirmation")
    args = parser.parse_args()

    if not REPOSITORY_PATTERN.fullmatch(args.repository):
        parser.error("repository must use owner/name format")
    require_command("git")
    require_command("gh")
    ensure_github_login()
    ensure_repository(args.repository, args.create)

    if not args.yes:
        print(f"This will replace tracked contents on {args.repository}:{args.branch} with Lurith.")
        confirmation = input(f"Type {args.repository} to continue: ").strip()
        if confirmation != args.repository:
            raise SystemExit("Cancelled without changing GitHub.")

    source = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="lurith-publish-") as directory:
        checkout = Path(directory, "repository")
        run(["git", "clone", f"https://github.com/{args.repository}.git", str(checkout)])
        replace_checkout(source, checkout)
        run(["git", "checkout", "-B", args.branch], cwd=checkout)
        configure_identity(checkout)
        run(["git", "add", "--all"], cwd=checkout)
        changed = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=checkout).returncode != 0
        if not changed:
            print("GitHub is already up to date; no commit was created.")
            return 0
        run(["git", "commit", "-m", args.message], cwd=checkout)
        run(["git", "push", "--set-upstream", "origin", args.branch], cwd=checkout)

    print(f"Published Lurith 4.2.3 to https://github.com/{args.repository}/tree/{args.branch}")
    print("Publish complete. Deploy the new commit with fly deploy --ha=false when you are ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
