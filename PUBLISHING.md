# Publish Lurith to GitHub automatically

The included publisher replaces a repository's tracked contents, commits, and pushes. It never reads `.env`, `data/`, caches, virtual environments, or ZIP files.

## 1. Install Git and GitHub CLI

### Windows

```powershell
winget install --id Git.Git -e
winget install --id GitHub.cli -e
```

### macOS

```bash
brew install git gh
```

### Ubuntu/Debian

Install Git normally, then install GitHub CLI from the official instructions:

- https://cli.github.com/

Do not paste a GitHub token into chat or source files. `gh auth login --web` uses GitHub's browser/device authorization.

## 2. Open the release folder

Open a terminal in the `Lurith-4.2.3` folder.

## 3. Run one command

Existing repository:

```bash
python publish_to_github.py YOUR_GITHUB_NAME/YOUR_REPOSITORY --yes
```

Create a missing private repository and publish:

```bash
python publish_to_github.py YOUR_GITHUB_NAME/lurith --create private --yes
```

The first run opens GitHub authentication in your browser. After authorization, the script:

1. Clones the target repository into a temporary directory.
2. Preserves the repository's `.git` metadata.
3. Replaces tracked contents with the current Lurith project.
4. Excludes credentials and generated files.
5. Creates a commit named `Release Lurith 4.2.3`.
6. Pushes `main`.

Publishing does not expose or modify Fly secrets. Deploy the new commit with `fly deploy --ha=false`, or configure a separate trusted CI workflow whose `FLY_API_TOKEN` exists only as a repository secret.

## Safety

- The script intentionally replaces files in the selected branch. It asks you to type the repository name unless `--yes` is used.
- Protected branches can reject the push. In that case, publish to another branch with `--branch lurith-update` and open a pull request.
- Keep `DISCORD_TOKEN` only in Fly Secrets. Never add a real `.env` file to GitHub.
