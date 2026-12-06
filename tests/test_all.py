import json, os, struct, tempfile, unittest
from hbs_guard import audit, parse_hss, parse_lms, Ledger
from hbs_guard.ledger import LedgerError


def lms_sig(q, ots=4, lms=5, fill=b"\x01"):
    n, p = {4: (32, 34), 8: (24, 26)}[ots]
    m, h = {5: (32, 5), 10: (24, 5)}[lms]
    return (struct.pack(">II", q, ots) + fill * n + fill * (p * n) + struct.pack(">I", lms) + b"\x00" * (h * m))


def lms_pub(lms=5, ots=4, tag=b"\x09"):
    return struct.pack(">II", lms, ots) + tag * 16 + tag * 32


def hss(top_q, bot_q, child=b"\x09", fill=b"\x01"):
    return struct.pack(">I", 1) + lms_sig(top_q) + lms_pub(tag=child) + lms_sig(bot_q, fill=fill)


class Parse(unittest.TestCase):
    def test_lms(self):
        info, end = parse_lms(lms_sig(7))
        self.assertEqual((info["q"], info["height"]), (7, 5))
        self.assertEqual(end, len(lms_sig(7)))

    def test_sha256_192(self):
        info, _ = parse_lms(lms_sig(3, ots=8, lms=10))
        self.assertEqual(info["q"], 3)

    def test_hss_levels(self):
        lv = parse_hss(hss(2, 5))
        self.assertEqual([l["q"] for l in lv], [2, 5])

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_lms(lms_sig(32))

    def test_trailing(self):
        with self.assertRaises(ValueError):
            parse_hss(hss(1, 1) + b"x")


class Audit(unittest.TestCase):
    def rec(self, sig, ref):
        return {"key_id": "k", "sig": sig, "ref": ref}

    def test_clean(self):
        r = audit([self.rec(hss(0, i), str(i)) for i in range(5)])
        self.assertEqual(r["critical"], 0)

    def test_bottom_reuse(self):
        r = audit([self.rec(hss(0, 3, fill=b"\x01"), "a"), self.rec(hss(0, 3, fill=b"\x02"), "b")])
        self.assertEqual(r["critical"], 1)
        self.assertEqual(r["findings"][0]["level"], 1)

    def test_duplicate_is_info(self):
        r = audit([self.rec(hss(0, 3), "a"), self.rec(hss(0, 3), "b")])
        self.assertEqual(r["critical"], 0)
        self.assertEqual(r["findings"][0]["kind"], "duplicate")

    def test_top_level_signs_two_children(self):
        # e.g. a restored backup regenerates a different child tree under the same top index
        r = audit([self.rec(hss(4, 0, child=b"\x09"), "a"), self.rec(hss(4, 0, child=b"\x0a"), "b")])
        self.assertTrue(any(f["level"] == 0 and f["severity"] == "critical" for f in r["findings"]))

    def test_same_bottom_index_different_subtrees_ok(self):
        r = audit([self.rec(hss(0, 3), "a"), self.rec(hss(1, 3, fill=b"\x02"), "b")])
        self.assertEqual(r["critical"], 0)

    def test_xmss(self):
        s1 = struct.pack(">I", 9) + b"\x01" * 100
        s2 = struct.pack(">I", 9) + b"\x02" * 100
        self.assertEqual(audit([self.rec(s1, "a"), self.rec(s2, "b")], scheme="xmss")["critical"], 1)

    def test_xmssmt(self):
        s1 = (9).to_bytes(3, "big") + b"\x01" * 50
        s2 = (9).to_bytes(3, "big") + b"\x02" * 50
        self.assertEqual(audit([self.rec(s1, "a"), self.rec(s2, "b")], scheme="xmssmt", height=20)["critical"], 1)


class LedgerT(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.p = os.path.join(self.d, "l.jsonl"); self.L = Ledger(self.p)

    def test_blocks_disjoint(self):
        self.L.init("k", height=5)
        a = self.L.reserve("k", "hsm-a", 10); b = self.L.reserve("k", "hsm-b", 10)
        self.assertEqual((a["start"], a["end"], b["start"], b["end"]), (0, 10, 10, 20))
        self.assertTrue(self.L.check("k", "hsm-b", 15)); self.assertFalse(self.L.check("k", "hsm-a", 15))
        self.assertEqual(self.L.state("k")["remaining"], 12)

    def test_exhaustion(self):
        self.L.init("k", total=8); self.L.reserve("k", "a", 8)
        with self.assertRaises(LedgerError):
            self.L.reserve("k", "a", 1)

    def test_retired(self):
        self.L.init("k", total=8); self.L.retire("k", "compromised")
        with self.assertRaises(LedgerError):
            self.L.reserve("k", "a", 1)

    def test_tamper_detected(self):
        self.L.init("k", total=100); self.L.reserve("k", "a", 10); self.L.reserve("k", "b", 10)
        lines = open(self.p).read().splitlines()
        rec = json.loads(lines[1]); rec["end"] = 5; lines[1] = json.dumps(rec)
        open(self.p, "w").write("\n".join(lines) + "\n")
        with self.assertRaises(LedgerError):
            self.L.reserve("k", "c", 1)

    def test_truncation_detected_by_rollback(self):
        # Rolling back the file (e.g. restoring an old backup) is the classic HBS failure.
        self.L.init("k", total=100); self.L.reserve("k", "a", 10)
        snapshot = open(self.p).read()
        self.L.reserve("k", "a", 10)
        open(self.p, "w").write(snapshot)
        nxt = self.L.reserve("k", "b", 1)["start"]
        self.assertEqual(nxt, 10)  # documents the limit: a rolled-back ledger cannot know; see README


if __name__ == "__main__":
    unittest.main()
