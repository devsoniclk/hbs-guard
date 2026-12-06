"""Find one-time key reuse across a set of signatures.

Reuse of an LM-OTS / WOTS+ one-time key on two different messages lets an
attacker forge signatures (see RFC 8554 s7, RFC 8391 s1.2 and NIST SP 800-208
s8). The same index with byte-identical signature data is reported as a benign
duplicate (the same signature seen twice)."""
import hashlib
from .parse import parse_hss, parse_lms, xmss_index, ParseError


def _fp(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode() if isinstance(p, str) else p)
    return h.hexdigest()[:16]


def audit(records, scheme="hss", height=None):
    """records: iterable of dicts with key_id, sig (bytes), optional ref, optional msg_hash.

    Returns dict with findings (list), counts and per-key usage."""
    seen = {}          # (key_id, level, path, q) -> (fingerprint, ref, msg)
    findings, usage, errors, n = [], {}, [], 0
    for r in records:
        n += 1
        kid, sig, ref = r["key_id"], r["sig"], r.get("ref", f"#{n}")
        try:
            if scheme == "hss":
                levels = parse_hss(sig)
                path = ""
                slots = []
                for i, lv in enumerate(levels):
                    payload = lv.get("child_pub", "") if i < len(levels) - 1 else r.get("msg_hash", "")
                    slots.append((i, path, lv["q"], _fp(lv["C"], lv["ots_sig"]), payload, lv["height"]))
                    path += f"/{lv['q']}"
            elif scheme == "lms":
                lv, end = parse_lms(sig)
                if end != len(sig):
                    raise ParseError("trailing bytes; is this an HSS signature? use --scheme hss")
                slots = [(0, "", lv["q"], _fp(lv["C"], lv["ots_sig"]), r.get("msg_hash", ""), lv["height"])]
            elif scheme in ("xmss", "xmssmt"):
                q = xmss_index(sig, height, mt=scheme == "xmssmt")
                k = 4 if scheme == "xmss" else (height + 7) // 8
                slots = [(0, "", q, _fp(sig[k:]), r.get("msg_hash", ""), height)]
            else:
                raise ValueError(f"unknown scheme {scheme}")
        except ParseError as e:
            errors.append({"ref": ref, "key_id": kid, "error": str(e)})
            continue
        u = usage.setdefault(kid, {"signatures": 0, "max_index": -1, "height": slots[-1][5]})
        u["signatures"] += 1
        u["max_index"] = max(u["max_index"], slots[0][2])
        for level, path, q, fp, payload, _h in slots:
            key = (kid, level, path, q)
            if key in seen:
                pfp, pref, ppay = seen[key]
                if pfp == fp and (not payload or not ppay or payload == ppay):
                    if level < len(slots) - 1:
                        continue   # upper levels legitimately repeat in every signature of a subtree
                    findings.append({"severity": "info", "kind": "duplicate", "key_id": kid, "level": level,
                                     "subtree": path or "/", "index": q, "refs": [pref, ref],
                                     "detail": "identical signature seen twice"})
                else:
                    detail = ("different child public keys signed with one OTS key" if level < len(slots) - 1
                              else "two different signatures under one OTS key")
                    findings.append({"severity": "critical", "kind": "ots_reuse", "key_id": kid, "level": level,
                                     "subtree": path or "/", "index": q, "refs": [pref, ref], "detail": detail})
            else:
                seen[key] = (fp, ref, payload)
    crit = sum(f["severity"] == "critical" for f in findings)
    return {"signatures": n, "parsed": n - len(errors), "critical": crit, "findings": findings,
            "errors": errors, "usage": usage}
