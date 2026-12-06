"""A crash-safe, append-only reservation ledger for signing indices.

The rule from RFC 8554 s9.2 and SP 800-208: update and persist the state
*before* releasing a signature. hbs-guard reserves whole blocks of indices for a
signer and fsyncs the reservation before returning, so a crash can waste
indices but can never hand the same index out twice. Each line is chained to the
previous one by SHA-256 so edits and truncation are detectable.
"""
import fcntl, hashlib, json, os, time


class LedgerError(RuntimeError):
    pass


class Ledger:
    def __init__(self, path):
        self.path = path

    def _read(self):
        if not os.path.exists(self.path):
            return []
        out, prev = [], "0" * 64
        with open(self.path) as f:
            for i, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                h = rec.pop("hash")
                if rec.get("prev") != prev or _h(rec) != h:
                    raise LedgerError(f"ledger integrity broken at line {i}")
                rec["hash"] = h
                prev = h
                out.append(rec)
        return out

    def verify(self):
        return len(self._read())

    def state(self, key_id):
        recs = [r for r in self._read() if r["key_id"] == key_id]
        if not recs or recs[0]["op"] != "init":
            raise LedgerError(f"key {key_id} is not initialised")
        total = recs[0]["total"]
        nxt = max((r["end"] for r in recs if r["op"] == "reserve"), default=0)
        retired = any(r["op"] == "retire" for r in recs)
        blocks = [(r["start"], r["end"], r["signer"]) for r in recs if r["op"] == "reserve"]
        return {"key_id": key_id, "total": total, "next": nxt, "remaining": 0 if retired else total - nxt,
                "retired": retired, "blocks": blocks}

    def _append(self, rec):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            recs = self._read()
            rec = rec(recs) if callable(rec) else rec
            rec["prev"] = recs[-1]["hash"] if recs else "0" * 64
            rec["ts"] = int(time.time())
            rec["hash"] = _h({k: v for k, v in rec.items()})
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
            os.fsync(fd)
            return rec
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def init(self, key_id, height=None, total=None, levels=1):
        if total is None:
            if height is None:
                raise LedgerError("give height or total")
            total = 2 ** (height * levels) if isinstance(height, int) else None

        def build(recs):
            if any(r["key_id"] == key_id and r["op"] == "init" for r in recs):
                raise LedgerError(f"key {key_id} already initialised")
            return {"op": "init", "key_id": key_id, "total": int(total)}
        return self._append(build)

    def reserve(self, key_id, signer, count):
        if count <= 0:
            raise LedgerError("count must be positive")

        def build(recs):
            mine = [r for r in recs if r["key_id"] == key_id]
            if not mine or mine[0]["op"] != "init":
                raise LedgerError(f"key {key_id} is not initialised")
            if any(r["op"] == "retire" for r in mine):
                raise LedgerError(f"key {key_id} is retired")
            start = max((r["end"] for r in mine if r["op"] == "reserve"), default=0)
            if start + count > mine[0]["total"]:
                raise LedgerError(f"key {key_id} exhausted: {mine[0]['total'] - start} indices left")
            return {"op": "reserve", "key_id": key_id, "signer": signer, "start": start, "end": start + count}
        return self._append(build)

    def retire(self, key_id, reason=""):
        self.state(key_id)
        return self._append({"op": "retire", "key_id": key_id, "reason": reason})

    def check(self, key_id, signer, index):
        """Was this index reserved for this signer? Use before releasing a signature."""
        for s, e, who in self.state(key_id)["blocks"]:
            if s <= index < e:
                return who == signer
        return False


def _h(rec):
    return hashlib.sha256(json.dumps({k: v for k, v in rec.items() if k != "hash"}, sort_keys=True).encode()).hexdigest()
