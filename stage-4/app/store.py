"""Durable storage: checksummed append-only journal + atomic snapshots.

Layout in DATA_DIR:
  snapshot.json   {"seq": N, "doc": <export document>}   (atomically replaced)
  journal.log     one line per committed entry: "<crc32 hex> <json>\\n", each with "s": seq

A request's entry is written and fsync'ed *before* the HTTP response is sent.  On load a torn
or corrupt tail is truncated.  Entries with seq <= snapshot seq are ignored, so a crash between
writing a snapshot and truncating the journal is harmless.
"""
import json
import os
import zlib

SNAPSHOT = "snapshot.json"
JOURNAL = "journal.log"


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _sync(fd):
    if hasattr(os, "fdatasync"):
        os.fdatasync(fd)
    else:
        os.fsync(fd)


class Store(object):
    def __init__(self, data_dir):
        self.dir = data_dir
        os.makedirs(self.dir, exist_ok=True)
        self.snap_path = os.path.join(self.dir, SNAPSHOT)
        self.jour_path = os.path.join(self.dir, JOURNAL)
        self.seq = 0
        self.fd = None
        self.size = 0
        self.entries_since_snapshot = 0

    # ------------------------------------------------------------------ load
    def load(self):
        """Return (snapshot_doc_or_None, [entries]) and open the journal for appending."""
        doc = None
        for stale in (self.snap_path + ".tmp", self.jour_path + ".tmp"):
            try:
                os.remove(stale)
            except OSError:
                pass
        if os.path.exists(self.snap_path):
            with open(self.snap_path, "rb") as f:
                snap = json.loads(f.read().decode("utf-8"))
            self.seq = snap["seq"]
            doc = snap["doc"]
        entries = []
        good = 0
        if os.path.exists(self.jour_path):
            with open(self.jour_path, "rb") as f:
                data = f.read()
            pos = 0
            n = len(data)
            while pos < n:
                nl = data.find(b"\n", pos)
                if nl < 0:
                    break
                line = data[pos:nl]
                if len(line) < 10 or line[8:9] != b" ":
                    break
                payload = line[9:]
                try:
                    if int(line[:8], 16) != zlib.crc32(payload):
                        break
                    entry = json.loads(payload.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    break
                pos = nl + 1
                good = pos
                if entry["s"] > self.seq:
                    self.seq = entry["s"]
                    entries.append(entry)
            if good != n:
                with open(self.jour_path, "r+b") as f:
                    f.truncate(good)
                    f.flush()
                    os.fsync(f.fileno())
        self._open_journal()
        self.entries_since_snapshot = len(entries)
        return doc, entries

    def _open_journal(self):
        if self.fd is not None:
            os.close(self.fd)
        existed = os.path.exists(self.jour_path)
        self.fd = os.open(self.jour_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o644)
        self.size = os.fstat(self.fd).st_size
        if not existed:
            _fsync_dir(self.dir)

    # ---------------------------------------------------------------- append
    def append(self, entry):
        """Durably append; raises on failure (caller must then not apply the entry)."""
        entry["s"] = self.seq + 1
        payload = json.dumps(entry, separators=(",", ":")).encode("utf-8")
        data = ("%08x " % zlib.crc32(payload)).encode("ascii") + payload + b"\n"
        try:
            view = memoryview(data)
            while view:
                written = os.write(self.fd, view)
                view = view[written:]
            _sync(self.fd)
        except OSError:
            try:
                os.ftruncate(self.fd, self.size)
            except OSError:
                pass
            del entry["s"]
            raise
        self.seq += 1
        self.size += len(data)
        self.entries_since_snapshot += 1

    # -------------------------------------------------------------- snapshot
    def write_snapshot(self, doc):
        """Atomically persist `doc` at the current seq and start an empty journal."""
        tmp = self.snap_path + ".tmp"
        payload = json.dumps({"seq": self.seq, "doc": doc}, separators=(",", ":")).encode("utf-8")
        with open(tmp, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.snap_path)
        _fsync_dir(self.dir)
        jtmp = self.jour_path + ".tmp"
        with open(jtmp, "wb") as f:
            f.flush()
            os.fsync(f.fileno())
        if self.fd is not None:  # an open file cannot be replaced on every platform
            os.close(self.fd)
            self.fd = None
        try:
            os.replace(jtmp, self.jour_path)
            _fsync_dir(self.dir)
        finally:
            self._open_journal()
        self.entries_since_snapshot = 0
