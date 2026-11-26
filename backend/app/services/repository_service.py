"""Validating submitted repositories and checking them out for scanning."""

import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

from app.core import config


class RepositoryError(Exception):
    """The repository location is invalid or could not be checked out."""


def is_remote(location):
    return location.startswith("https://")


def normalise_location(location):
    """Validate a submitted repository location and return its canonical form.

    Only https:// URLs are accepted for remote repositories. Other
    schemes (file://, ssh://, git://, ext::) are rejected because they
    can read server files or run commands during cloning.
    """

    location = location.strip()

    if is_remote(location):
        parsed = urlparse(location)

        if not parsed.hostname or not parsed.path.strip("/"):
            raise RepositoryError("The repository URL is incomplete.")

        if parsed.username or parsed.password:
            raise RepositoryError(
                "Do not include credentials in the repository URL."
            )

        return location.rstrip("/")

    if config.ALLOW_LOCAL_REPOSITORIES:
        path = Path(location).expanduser().resolve()

        if not path.is_dir():
            raise RepositoryError(f"Local repository not found: {location}")

        return str(path)

    raise RepositoryError(
        "Only https:// Git repository URLs are supported."
    )


def repository_name(location):
    """Derive a display name, e.g. 'owner/project' from a GitHub URL."""

    if is_remote(location):
        path = urlparse(location).path.strip("/")
        return path.removesuffix(".git") or location

    return Path(location).name or location


def clone_repository(url, destination):
    """Clone a remote repository (full history, so Gitleaks can scan it)."""

    environment = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",     # never wait for a password prompt
        "GIT_ALLOW_PROTOCOL": "https",  # also applies to submodules/redirects
    }

    try:
        result = subprocess.run(
            ["git", "clone", "--quiet", "--", url, str(destination)],
            capture_output=True,
            text=True,
            timeout=config.CLONE_TIMEOUT_SECONDS,
            env=environment
        )

    except FileNotFoundError:
        raise RepositoryError("Git is not installed on the server.")

    except subprocess.TimeoutExpired:
        raise RepositoryError("Cloning the repository timed out.")

    if result.returncode != 0:
        message = result.stderr.strip() or "unknown error"
        raise RepositoryError(
            f"Could not clone the repository: {message}"
        )


def get_commit_sha(repository_path):
    """Return the checked-out commit, or None if this is not a Git repository."""

    if not (Path(repository_path) / ".git").exists():
        return None

    result = subprocess.run(
        ["git", "-C", str(repository_path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        return None

    return result.stdout.strip() or None


@contextmanager
def checkout_repository(location):
    """Yield a local path to the repository's files.

    Remote repositories are cloned into a temporary directory, which
    is deleted afterwards.
    """

    if not is_remote(location):
        yield Path(location)
        return

    temporary_directory = tempfile.mkdtemp(prefix="auditor-")

    try:
        destination = Path(temporary_directory) / "repository"
        clone_repository(location, destination)
        yield destination
    finally:
        shutil.rmtree(temporary_directory, ignore_errors=True)
