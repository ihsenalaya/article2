#!/usr/bin/env python3
"""Offline verification by default. Explicit --fetch downloads only the pinned Qwen files."""
import argparse, fcntl, hashlib, http.client, json, os, shutil, signal, stat, sys, time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

PIN = "aac1be163899c63430dfec7ce091e5c7f143f08a0cc252625c185e75bd621092"
REV = "a09a35458c702b33eeacc393d103063234e8bc28"
NAME = "Qwen/Qwen2.5-7B-Instruct"
CHUNK, WINDOW, RESERVE = 1 << 20, 128 << 20, 2 << 30


class Halt(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Halt(reason)


def emit(**data):
    print(json.dumps(data, sort_keys=True), flush=True)


def entries(path):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PIN, "R3 manifest digest mismatch")
    m = json.loads(raw)["model"]
    require((m["name"], m["revision"]) == (NAME, REV), "wrong model")
    files = m["files"]
    require(len(files) == len({x["name"] for x in files}) == 12, "invalid manifest")
    require(sum("sha256" in x for x in files) == 4, "incomplete shard inventory")
    return sorted(files, key=lambda x: x["size"])


class Deadline:
    def __init__(self, end):
        self.end = end
        self.limit = time.clock_gettime(time.CLOCK_BOOTTIME) + (end - time.time())
        self.remaining()

    def remaining(self):
        left = min(self.end - time.time(), self.limit - time.clock_gettime(time.CLOCK_BOOTTIME))
        require(left > 0, "deadline expired")
        return left

    def arm(self):
        def stop(*_):
            raise Halt("deadline expired")
        signal.signal(signal.SIGALRM, stop)
        signal.setitimer(signal.ITIMER_REAL, self.remaining())


def permitted(url):
    p = urlsplit(url)
    host = p.hostname or ""
    return (p.scheme == "https" and p.port in (None, 443) and p.username is None and
            p.password is None and not p.fragment and
            (host == "huggingface.co" or host.endswith((".huggingface.co", ".hf.co"))))


class Restricted(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, url):
        require(permitted(url), "untrusted redirect")
        return super().redirect_request(req, fp, code, msg, headers, url)


def folder(path, create):
    require(path.is_absolute() and path.resolve() == path, "absolute non-symlink path required")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and not (s.st_mode & 0o077),
            "private directory required")


def length(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1
            and not (s.st_mode & 0o022), "unsafe cache file")
    return s.st_size


def check_file(path, entry, deadline):
    require(length(path) == entry["size"], "incorrect file size")
    sha = hashlib.sha256()
    blob = hashlib.sha1(b"blob " + str(entry["size"]).encode() + b"\0") if "sha256" not in entry else None
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "unknown file")
        while True:
            deadline.remaining()
            data = f.read(CHUNK)
            if not data:
                break
            sha.update(data)
            if blob:
                blob.update(data)
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, k) == getattr(after, k) for k in fields), "file changed")
    if blob:
        require(blob.hexdigest() == entry["git_blob"], "Git blob mismatch")
    else:
        require(sha.hexdigest() == entry["sha256"], "weight SHA-256 mismatch")
    return sha.hexdigest()


def receive(entry, pos, output, deadline, opener):
    size = entry["size"]
    end = min(size, pos + WINDOW) - 1
    url = f'https://huggingface.co/{NAME}/resolve/{REV}/{entry["name"]}'
    headers = {"Accept-Encoding": "identity"}
    if pos or end + 1 < size:
        headers["Range"] = f"bytes={pos}-{end}"
    with opener.open(Request(url, headers=headers), timeout=min(20, deadline.remaining())) as resp:
        require(permitted(resp.geturl()), "unexpected transfer origin")
        require(resp.headers.get("Content-Encoding", "identity").lower() == "identity", "encoded response")
        if resp.status == 206:
            require(resp.headers.get("Content-Range") == f"bytes {pos}-{end}/{size}", "invalid range response")
        else:
            require(pos == 0 and resp.status == 200 and not resp.headers.get("Content-Range"),
                    "missing resume range")
            end = size - 1
        left = end - pos + 1
        require(resp.headers.get("Content-Length", str(left)) == str(left), "invalid length header")
        while left:
            deadline.remaining()
            chunk = resp.read(min(left, CHUNK))
            if not chunk:
                raise http.client.IncompleteRead(b"", left)
            require(len(chunk) <= left and output.write(chunk) == len(chunk), "invalid transfer")
            left -= len(chunk)
        require(not resp.read(1), "trailing bytes")


def transfer(part, entry, deadline, opener):
    failures = 0
    size = entry["size"]
    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(part, flags, 0o600), "ab", buffering=0) as f:
        require(length(part) == f.tell() <= size, "bad partial size")
        while f.tell() < size:
            deadline.remaining()
            require(shutil.disk_usage(part.parent).free >= min(WINDOW, size-f.tell()) + RESERVE,
                    "free space below reserve")
            try:
                receive(entry, f.tell(), f, deadline, opener)
            except HTTPError as exc:
                exc.close()
                require(exc.code in (408, 429, 500, 502, 503, 504), "HTTP request rejected")
            except (TimeoutError, ConnectionError, URLError, http.client.IncompleteRead):
                pass
            else:
                os.fsync(f.fileno())
                emit(file=entry["name"], bytes=f.tell(), expected=size)
                continue
            os.fsync(f.fileno())
            failures += 1
            require(failures <= 3, "retry limit")
            time.sleep(min(deadline.remaining(), 2 ** (failures - 1)))
        os.fsync(f.fileno())


def stage(root, files, deadline, fetch=False, opener=None):
    folder(root, fetch)
    model, parts = root / "model", root / ".parts"
    names = {e["name"] for e in files}
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Halt("cache in use") from None
        folder(model, fetch)
        require({p.name for p in model.iterdir()} <= names, "unexpected model files")
        if fetch:
            folder(parts, True)
            need = 0
            for e in files:
                p = model / e["name"]
                if length(p) is None:
                    n = length(parts / (p.name + ".part")) or 0
                    require(n <= e["size"], "oversize partial file")
                    need += e["size"] - n
            if need:
                require(shutil.disk_usage(root).free >= need + RESERVE, "insufficient space")
            if opener is None:
                opener = build_opener(ProxyHandler({}), Restricted())
        observations = {}
        for e in files:
            deadline.remaining()
            path = model / e["name"]
            cached = length(path) is not None
            if not cached:
                require(fetch, "missing file in offline mode")
                part = parts / (path.name + ".part")
                transfer(part, e, deadline, opener)
                sha = check_file(part, e, deadline)
                deadline.remaining()
                require(length(path) is None, "destination appeared")
                os.replace(part, path)
                for d in (model, parts):
                    parent = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.fsync(parent)
                    finally:
                        os.close(parent)
            else:
                sha = check_file(path, e, deadline)
            observations[path.name] = path.lstat()
            emit(file=path.name, bytes=e["size"], sha256=sha, cached=cached, verified=True)
        require({p.name for p in model.iterdir()} == names, "incomplete model")
        for name, old in observations.items():
            current = (model / name).lstat()
            require((old.st_ino, old.st_ctime_ns, old.st_size) ==
                    (current.st_ino, current.st_ctime_ns, current.st_size), "model changed")
        deadline.remaining()
        return sum(e["size"] for e in files)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--deadline-utc", type=int, required=True, help="absolute Unix seconds")
    parser.add_argument("--fetch", action="store_true", help="explicitly enable public pinned downloads")
    args = parser.parse_args()
    os.umask(0o077)
    deadline = Deadline(args.deadline_utc)
    deadline.arm()
    files = entries(Path(__file__).with_name("inputs.json"))
    total = stage(args.root, files, deadline, args.fetch)
    emit(complete=True, model=NAME, revision=REV, bytes=total, files=len(files), shards=4)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never include redirect URLs, which can carry signed query data.
        emit(complete=False, error=str(exc) if isinstance(exc, Halt) else type(exc).__name__)
        sys.exit(1)
