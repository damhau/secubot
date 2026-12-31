"""Looks at a repository's files to propose a setup. Nothing from the repository is run."""

import io
import logging
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

from secubot.onboard.analyse import RepoFacts, analyse

from secubot_console.core.exceptions import ConflictError

logger = logging.getLogger(__name__)

MAX_ARCHIVE = 300 * 1024 * 1024
MAX_FILES = 60_000
MAX_READ = 2 * 1024 * 1024
MAX_TOTAL = 100 * 1024 * 1024
# Only these are read; for the others it's enough that they exist.
READ = {".json", ".toml", ".yml", ".yaml", ".txt", ".mod", ".work", ".lock", ".cfg"}


def _unpack(archive: bytes, root: Path) -> None:
    count = total = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            # GitHub puts everything in one directory named after the commit.
            parts = PurePosixPath(member.name).parts[1:]
            if not member.isfile() or not parts:
                continue
            count += 1
            if count > MAX_FILES:
                raise ConflictError("This repository has too many files to check here.")
            if ".." in parts:
                continue
            target = root.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            content = b""
            if target.suffix in READ and member.size <= MAX_READ and total < MAX_TOTAL:
                found = tar.extractfile(member)
                content = found.read() if found else b""
                total += len(content)
            target.write_bytes(content)


def examine(archive: bytes) -> RepoFacts:
    with tempfile.TemporaryDirectory(prefix="secubot-connect-") as folder:
        root = Path(folder)
        try:
            _unpack(archive, root)
        except (tarfile.TarError, OSError) as e:
            logger.warning("connect.archive.invalid", extra={"error": type(e).__name__})
            raise ConflictError("The repository's files couldn't be read.") from e
        return analyse(root)
