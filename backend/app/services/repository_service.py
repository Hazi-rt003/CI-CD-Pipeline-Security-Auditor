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


GIT_ENVIRONMENT = {
    "GIT_TERMINAL_PROMPT": "0",     # never wait for a password prompt
    "GIT_ALLOW_PROTOCOL": "https",  # also applies to submodules/redirects
}


def run_git(arguments, timeout, input=None, offline=False):
    """Run a Git command, raising RepositoryError if it fails."""

    environment = {**os.environ, **GIT_ENVIRONMENT}

    if offline:
        # Never download skipped files on demand.
        environment["GIT_NO_LAZY_FETCH"] = "1"

    try:
        result = subprocess.run(
            ["git", *arguments],
            input=input,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment
        )

    except FileNotFoundError:
        raise RepositoryError("Git is not installed on the server.")

    except subprocess.TimeoutExpired:
        raise RepositoryError(
            f"Cloning the repository timed out after {timeout} seconds. "
            "The repository may be very large or the network slow; "
            "increase CLONE_TIMEOUT_SECONDS in backend/.env to allow "
            "more time."
        )

    if result.returncode != 0:
        message = result.stderr.strip() or "unknown error"
        raise RepositoryError(f"Could not clone the repository: {message}")

    return result.stdout


def escape_sparse_pattern(path):
    """Escape a file path for use as an exact sparse-checkout pattern."""

    escaped = "".join(
        "\\" + character if character in "\\*?[]!#" else character
        for character in path
    )

    return "/" + escaped


#: Dependency manifests and lockfiles are always downloaded, however
#: large, because OSV-Scanner needs them.
DEPENDENCY_FILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
    "pnpm-lock.yaml", "bun.lock", "composer.lock", "Gemfile.lock",
    "Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "Cargo.lock",
    "go.mod", "go.sum", "pubspec.lock", "mix.lock", "packages.lock.json",
    "gradle.lockfile", "pom.xml", "conan.lock", "renv.lock",
}


def is_dependency_file(path):
    name = path.rsplit("/", 1)[-1]

    return (
        name in DEPENDENCY_FILES
        or (name.startswith("requirements") and name.endswith(".txt"))
    )


def skipped_files(repository):
    """Files in the latest commit whose content was not downloaded
    because it is larger than CLONE_MAX_FILE_SIZE (dependency files
    excluded: those are fetched during checkout)."""

    tree = run_git(
        ["-C", str(repository), "ls-tree", "-r", "-z", "HEAD"],
        timeout=60
    )

    paths_by_object = {}

    for entry in tree.split("\0"):
        if not entry:
            continue

        metadata, path = entry.split("\t", 1)
        _, object_type, object_id = metadata.split()

        if object_type == "blob" and not is_dependency_file(path):
            paths_by_object.setdefault(object_id, []).append(path)

    if not paths_by_object:
        return []

    status = run_git(
        ["-C", str(repository), "cat-file", "--batch-check"],
        timeout=60,
        input="\n".join(paths_by_object) + "\n",
        offline=True
    )

    return [
        path
        for line in status.splitlines()
        if line.endswith(" missing")
        for path in paths_by_object.get(line.split()[0], [])
    ]


def clone_repository(url, destination):
    """Clone a remote repository quickly enough to scan on slow networks.

    Only the last CLONE_DEPTH commits are fetched, and files larger than
    CLONE_MAX_FILE_SIZE are left out of both the history and the
    checked-out files.
    """

    timeout = config.CLONE_TIMEOUT_SECONDS
    arguments = ["clone", "--quiet", "--no-checkout", "--no-tags"]

    if config.CLONE_DEPTH > 0:
        arguments.append(f"--depth={config.CLONE_DEPTH}")

    if config.CLONE_MAX_FILE_SIZE:
        arguments.append(f"--filter=blob:limit={config.CLONE_MAX_FILE_SIZE}")

    run_git([*arguments, "--", url, str(destination)], timeout=timeout)

    # An empty repository has no commit to check out.
    try:
        run_git(["-C", str(destination), "rev-parse", "--verify", "HEAD"],
                timeout=30)
    except RepositoryError:
        return

    large_files = skipped_files(destination)

    if large_files:
        # Check out everything except the files that were not downloaded.
        patterns = ["/*"] + [
            "!" + escape_sparse_pattern(path) for path in large_files
        ]
        run_git(
            ["-C", str(destination), "sparse-checkout", "set", "--no-cone",
             "--stdin"],
            timeout=60,
            input="\n".join(patterns) + "\n"
        )

    # Downloads any large dependency files; everything else is local.
    run_git(["-C", str(destination), "checkout", "--quiet"],
            timeout=timeout)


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
