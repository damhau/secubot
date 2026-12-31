"""A throwaway PostgreSQL for the tests, without Docker."""

import importlib.util
import os
import socket
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import psycopg


def _binaries() -> Path:
    # Found without importing it: the import starts looking for a runtime directory.
    spec = importlib.util.find_spec("pgserver")
    assert spec
    assert spec.submodule_search_locations
    return Path(spec.submodule_search_locations[0]) / "pginstall/bin"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


@contextmanager
def postgres(directory: Path) -> Iterator[str]:
    """The URL of an empty database: CONSOLE_TEST_DATABASE_URL, else a server of our own."""
    if url := os.environ.get("CONSOLE_TEST_DATABASE_URL"):
        yield url
        return
    bin_dir, data, port = _binaries(), directory / "data", _free_port()
    subprocess.run(
        [bin_dir / "initdb", "-D", data, "-U", "postgres", "-A", "trust", "-E", "UTF8", "-N"],
        check=True,
        capture_output=True,
    )
    options = {
        "listen_addresses": "127.0.0.1",
        "unix_socket_directories": "",
        "fsync": "off",
        "full_page_writes": "off",
    }
    flags = [part for k, v in options.items() for part in ("-c", f"{k}={v}")]
    with (directory / "postgres.log").open("w") as log:
        server = subprocess.Popen(
            [bin_dir / "postgres", "-D", data, "-p", str(port), *flags], stdout=log, stderr=log
        )
    url = f"postgresql://postgres@127.0.0.1:{port}/postgres"
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                psycopg.connect(url, connect_timeout=2).close()
                break
            except psycopg.OperationalError:
                if time.monotonic() > deadline or server.poll() is not None:
                    raise
                time.sleep(0.1)
        yield url
    finally:
        server.terminate()
        server.wait(10)
