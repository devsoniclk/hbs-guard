# hbs-guard

State safety for stateful hash-based signatures: LMS and HSS (RFC 8554, RFC 9858 / NIST SP 800-208) and XMSS / XMSS^MT (RFC 8391).

These schemes are the post-quantum signatures already approved for firmware and code signing (CNSA 2.0 names LMS and XMSS), but they have one catastrophic failure: sign two different messages with the same one-time key index and an attacker can forge signatures. Restored backups, cloned HSMs and failover replicas are how it happens in practice (see RFC 10033 / draft-ietf-pquip-hbs-state).

hbs-guard does two things.

**Audit.** Feed it every signature a key has produced (from logs, release archives or a transparency log). It parses the index straight out of each signature and reports any one-time key used twice, at every HSS level, including the subtle case where a top-level key signs two different child trees.

```
hbs-guard audit signatures.jsonl --scheme hss        # exits 1 on any critical finding
hbs-guard audit sigs.csv --scheme xmssmt --height 40
```

Input lines: `{"key_id": "...", "sig": "<hex>", "ref": "release-1.2", "msg_hash": "<optional>"}`.

**Ledger.** Hand out disjoint blocks of indices to each signer from an append-only, hash-chained, fsynced ledger, so a crash can waste indices but never hand one out twice.

```
hbs-guard init fw-root --height 10 --levels 2
hbs-guard reserve fw-root --signer hsm-a --count 1000   # {"start": 0, "end": 1000}
hbs-guard status fw-root
hbs-guard verify
```

## Install

```bash
pip install "git+https://github.com/devsoniclk/hbs-guard.git"
```

## Limits

A ledger file that is rolled back to an old copy cannot know it was rolled back. Keep the ledger on storage with its own monotonic protection (an HSM counter, a transparency log, or write-once storage) and run `audit` regularly as the safety net. The parser checks structure and indices; it does not verify signatures cryptographically.

## Related work

Educational demos show the reuse attack (for example crypto-lab-lms-ledger), and IACR ePrint 2026/1321 studies mitigations. We could not find a tool that audits real signature sets for index reuse across LMS, HSS, XMSS and XMSS^MT.

MIT licensed. No dependencies.
