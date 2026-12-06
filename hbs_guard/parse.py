"""Parse signature indices from raw signatures.

LMS / HSS: RFC 8554, with SHA-256/192 and SHAKE parameter sets from RFC 9858
(NIST SP 800-208). XMSS: RFC 8391 (index is the first 4 bytes). XMSS^MT: the
index is the first ceil(h/8) bytes, big endian.
"""
import struct

# LM-OTS typecode -> (n, p)
LMOTS = {1: (32, 265), 2: (32, 133), 3: (32, 67), 4: (32, 34),
         5: (24, 200), 6: (24, 101), 7: (24, 51), 8: (24, 26),
         9: (32, 265), 10: (32, 133), 11: (32, 67), 12: (32, 34),
         13: (24, 200), 14: (24, 101), 15: (24, 51), 16: (24, 26)}
# LMS typecode -> (m, h)
LMS = {5: (32, 5), 6: (32, 10), 7: (32, 15), 8: (32, 20), 9: (32, 25),
       10: (24, 5), 11: (24, 10), 12: (24, 15), 13: (24, 20), 14: (24, 25),
       15: (32, 5), 16: (32, 10), 17: (32, 15), 18: (32, 20), 19: (32, 25),
       20: (24, 5), 21: (24, 10), 22: (24, 15), 23: (24, 20), 24: (24, 25)}


class ParseError(ValueError):
    pass


def _u32(b, off):
    if off + 4 > len(b):
        raise ParseError("truncated signature")
    return struct.unpack(">I", b[off:off + 4])[0], off + 4


def parse_lms(sig, off=0):
    """Parse one LMS signature starting at off. Returns (info, new_offset)."""
    q, o = _u32(sig, off)
    ots, o = _u32(sig, o)
    if ots not in LMOTS:
        raise ParseError(f"unknown LM-OTS type {ots}")
    n, p = LMOTS[ots]
    c = sig[o:o + n]
    ots_end = o + n + p * n
    lt, o2 = _u32(sig, ots_end)
    if lt not in LMS:
        raise ParseError(f"unknown LMS type {lt}")
    m, h = LMS[lt]
    if q >= 2 ** h:
        raise ParseError(f"index q={q} outside tree of height {h}")
    end = o2 + h * m
    if end > len(sig):
        raise ParseError("truncated signature")
    return {"q": q, "ots_type": ots, "lms_type": lt, "height": h, "C": c.hex(),
            "ots_sig": sig[off + 4:ots_end].hex()}, end


def _lms_pub_len(pub, off):
    lt, o = _u32(pub, off)
    if lt not in LMS:
        raise ParseError(f"unknown LMS type {lt} in public key")
    m, _ = LMS[lt]
    return 4 + 4 + 16 + m


def parse_hss(sig):
    """Parse an HSS signature (RFC 8554 s6.2). Returns a list of levels, top first.

    Each level carries its LMS index q and a fingerprint of the LM-OTS signature, plus
    the child public key it signs (for levels above the bottom)."""
    nspk, o = _u32(sig, 0)
    if nspk > 7:
        raise ParseError("Nspk > 7 is not allowed")
    levels = []
    for _ in range(nspk):
        info, o = parse_lms(sig, o)
        plen = _lms_pub_len(sig, o)
        info["child_pub"] = sig[o:o + plen].hex()
        o += plen
        levels.append(info)
    info, o = parse_lms(sig, o)
    if o != len(sig):
        raise ParseError(f"{len(sig) - o} trailing bytes after signature")
    levels.append(info)
    return levels


def xmss_index(sig, height=None, mt=False):
    if not mt:
        return _u32(sig, 0)[0]
    if not height:
        raise ParseError("XMSS^MT needs --height to know the index length")
    k = (height + 7) // 8
    if len(sig) < k:
        raise ParseError("truncated signature")
    return int.from_bytes(sig[:k], "big")
