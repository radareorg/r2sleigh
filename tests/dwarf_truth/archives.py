"""Download a pinned source archive (doc/adr-dwarf-truth.md, "Corpus").

The bytes are accepted only when their sha256 is the pin, so nothing here can change what is graded: the harness
fingerprint (``grade.harness``) leaves this module and the URLs out.
"""

from __future__ import annotations

import hashlib
import http.client
import shutil
import time
import urllib.error
import urllib.request
from pathlib import Path

# A network error or a 5xx/429 is tried this many times per URL, with a 1s then 2s pause.
TRIES = 3


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: Path, opener=urllib.request.urlopen, pause=time.sleep) -> str:
    """The sha256 of ``url``'s body, written to ``dest``."""
    for attempt in range(TRIES):
        try:
            with opener(url, timeout=300) as response, dest.open("wb") as out:
                shutil.copyfileobj(response, out)
            return sha256(dest)
        except urllib.error.HTTPError as error:
            if (error.code < 500 and error.code != 429) or attempt + 1 == TRIES:
                raise
        except (OSError, http.client.HTTPException):
            if attempt + 1 == TRIES:
                raise
        pause(2 ** attempt)
    raise AssertionError("unreachable")


def ensure(name: str, source: dict, archive: Path, opener=urllib.request.urlopen, pause=time.sleep) -> None:
    """``archive`` holds the pinned bytes, from the first of ``source["urls"]`` that serves them; else a refusal
    naming every URL and what it gave."""
    if archive.exists() and sha256(archive) == source["sha256"]:
        return
    archive.parent.mkdir(parents=True, exist_ok=True)
    partial = archive.with_suffix(".part")
    tried = []
    for url in source["urls"]:
        try:
            got = download(url, partial, opener, pause)
        except (OSError, http.client.HTTPException) as error:
            tried.append(f"{url} failed: {error}")
            continue
        if got == source["sha256"]:
            partial.rename(archive)
            return
        tried.append(f"{url} has sha256 {got}")
    partial.unlink(missing_ok=True)
    raise RuntimeError(f"{name}: no URL serves the pinned sha256 {source['sha256']}: " + "; ".join(tried))
