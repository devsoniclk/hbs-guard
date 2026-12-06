"""hbs-guard: catch one-time key reuse in stateful hash-based signatures."""
import argparse, csv, json, sys
from .audit import audit
from .ledger import Ledger, LedgerError


def _records(path):
    fh = sys.stdin if path == "-" else open(path)
    with fh:
        if path.endswith(".csv"):
            rows = list(csv.DictReader(fh))
        else:
            rows = [json.loads(l) for l in fh if l.strip()]
    for i, r in enumerate(rows, 1):
        yield {"key_id": r.get("key_id", "default"), "sig": bytes.fromhex(r["sig"].strip()),
               "ref": r.get("ref") or f"line {i}", "msg_hash": r.get("msg_hash", "")}


def main(argv=None):
    p = argparse.ArgumentParser(prog="hbs-guard", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="scan signatures for one-time key reuse")
    a.add_argument("file", help="JSONL or CSV with key_id, sig (hex), optional ref, msg_hash; - for stdin")
    a.add_argument("--scheme", choices=["hss", "lms", "xmss", "xmssmt"], default="hss")
    a.add_argument("--height", type=int, help="total tree height (XMSS^MT)")
    a.add_argument("--json", action="store_true")
    for name, hlp in [("init", "register a key"), ("reserve", "reserve a block of indices"),
                      ("status", "show remaining indices"), ("retire", "retire a key"), ("verify", "check ledger chain")]:
        s = sub.add_parser(name, help=hlp)
        s.add_argument("--ledger", default="hbs-ledger.jsonl")
        if name != "verify":
            s.add_argument("key_id")
        if name == "init":
            s.add_argument("--height", type=int, help="tree height per level")
            s.add_argument("--levels", type=int, default=1)
            s.add_argument("--total", type=int)
        if name == "reserve":
            s.add_argument("--signer", required=True)
            s.add_argument("--count", type=int, required=True)
        if name == "retire":
            s.add_argument("--reason", default="")
    x = p.parse_args(argv)
    try:
        if x.cmd == "audit":
            r = audit(_records(x.file), x.scheme, x.height)
            if x.json:
                print(json.dumps(r, indent=2))
            else:
                print(f"{r['parsed']}/{r['signatures']} signatures parsed, {r['critical']} critical findings")
                for f in r["findings"]:
                    print(f"  {f['severity'].upper():8} key {f['key_id']} level {f['level']} subtree {f['subtree']} "
                          f"index {f['index']}: {f['detail']} ({', '.join(f['refs'])})")
                for e in r["errors"]:
                    print(f"  PARSE    {e['ref']}: {e['error']}")
                for k, u in r["usage"].items():
                    print(f"  key {k}: {u['signatures']} signatures, highest top-level index {u['max_index']}")
            return 1 if r["critical"] else 0
        L = Ledger(x.ledger)
        if x.cmd == "verify":
            print(f"ok: {L.verify()} records, chain intact"); return 0
        if x.cmd == "init":
            L.init(x.key_id, x.height, x.total, x.levels)
        elif x.cmd == "reserve":
            r = L.reserve(x.key_id, x.signer, x.count)
            print(json.dumps({"key_id": x.key_id, "signer": x.signer, "start": r["start"], "end": r["end"]}))
            return 0
        elif x.cmd == "retire":
            L.retire(x.key_id, x.reason)
        s = L.state(x.key_id)
        print(f"{s['key_id']}: {s['remaining']} of {s['total']} indices remaining"
              f"{' (retired)' if s['retired'] else ''}, {len(s['blocks'])} blocks reserved")
        return 0
    except (LedgerError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr); return 2


if __name__ == "__main__":
    sys.exit(main())
