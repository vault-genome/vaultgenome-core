#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A second reader of key shares (ADR 0042).

It does again, with nothing of the product, what `internal/genome/keyshare`
does: Shamir's sharing over the scalars of NIST P-384 with Pedersen's
commitments, and the re-dealing of a sharing by its holders to a new set
(decision 8). The standard library only; the curve, the hash to the curve
(RFC 9380, P384_XMD:SHA-384_SSWU_RO_) and the field are written out here,
slowly and plainly, so that whoever checks the product's arithmetic can
read what it is checked against. Nothing here runs in constant time: it is
for vectors and for records, not for keys in use.

    python3 -I reader.py --vectors internal/genome/keyshare/testdata/vectors.json

For every case of the file it derives the second generator from its label,
deals the shares and the commitments again from the key and the
coefficients the case gives, and requires them equal to the case's; checks
every share against the commitments; gives the key back from every
threshold-sized set of shares; and requires a share with one bit changed to
fail its check.

For every re-dealing of the file it deals each dealer's share again from
that share and the fresh coefficients the file gives, and requires the
dealer's commitments and the sub-shares equal to the file's; checks every
sub-share against the dealer's commitments and the commitment the old
sharing has for the dealer's share, and requires one with a bit changed to
fail; computes the commitments of the new sharing from the dealers', and
requires them equal to the file's, their first equal to the old first, and
the sharing another one; joins each member's sub-shares, and requires the
new shares equal to the file's; gives the key back from every
threshold-sized set of the new shares; and requires every share of the old
sharing to fail against the new commitments.

Exit 0 when all of it holds; 1 otherwise, with the first difference named.
"""
import argparse, hashlib, itertools, json, sys

# ---- NIST P-384 (SP 800-186, §3.2.1.4) ---------------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
A = P - 3
B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
G = (0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
     0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F)
INF = None  # the point at infinity


def on_curve(pt):
    if pt is INF:
        return True
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def add(p1, p2):
    if p1 is INF:
        return p2
    if p2 is INF:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return INF
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def mul(k, pt):
    acc = INF
    for bit in bin(k % N)[2:]:
        acc = add(acc, acc)
        if bit == "1":
            acc = add(acc, pt)
    return acc


def compress(pt):
    x, y = pt
    return bytes([2 + (y & 1)]) + x.to_bytes(48, "big")


def decompress(b):
    if len(b) != 49 or b[0] not in (2, 3):
        raise ValueError("not a compressed point of P-384")
    x = int.from_bytes(b[1:], "big")
    if x >= P:
        raise ValueError("a coordinate that is not reduced")
    y2 = (x * x * x + A * x + B) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("not a point of P-384")
    if y & 1 != b[0] & 1:
        y = P - y
    return (x, y)


# ---- RFC 9380: hash to the curve, suite P384_XMD:SHA-384_SSWU_RO_ -------------
def expand_message_xmd(msg, dst, n):
    b_in_bytes, s_in_bytes = 48, 128
    ell = -(-n // b_in_bytes)
    if ell > 255 or n > 65535 or len(dst) > 255:
        raise ValueError("expand_message_xmd: a length out of range")
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha384(bytes(s_in_bytes) + msg + n.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    bi = hashlib.sha384(b0 + b"\x01" + dst_prime).digest()
    out = bi
    for i in range(2, ell + 1):
        bi = hashlib.sha384(bytes(x ^ y for x, y in zip(b0, bi)) + bytes([i]) + dst_prime).digest()
        out += bi
    return out[:n]


def hash_to_field(msg, dst, count):
    L = 72
    uniform = expand_message_xmd(msg, dst, count * L)
    return [int.from_bytes(uniform[i * L:(i + 1) * L], "big") % P for i in range(count)]


def map_to_curve(u):
    Z = P - 12
    inv0 = lambda v: 0 if v % P == 0 else pow(v, -1, P)
    g = lambda x: (x * x * x + A * x + B) % P
    zu2 = Z * u * u % P
    tv1 = inv0(zu2 * zu2 + zu2)
    x1 = (-B * inv0(A)) * (1 + tv1) % P
    if tv1 == 0:
        x1 = B * inv0(Z * A) % P
    gx1 = g(x1)
    x2 = zu2 * x1 % P
    gx2 = g(x2)
    x, y = x1, pow(gx1, (P + 1) // 4, P)
    if y * y % P != gx1:
        x, y = x2, pow(gx2, (P + 1) // 4, P)
    if (u & 1) != (y & 1):
        y = P - y
    return (x, y)


def hash_to_curve(msg, dst):
    u0, u1 = hash_to_field(msg, dst, 2)
    return add(map_to_curve(u0), map_to_curve(u1))


# ---- the sharing ----------------------------------------------------------------
SCHEME = "shamir-pedersen-p384-v1"
H_DST = b"VAULT-GENOME-KEYSHARE-V01-with-P384_XMD:SHA-384_SSWU_RO_"
H_LABEL = b"the second generator of the Pedersen commitments of shamir-pedersen-p384-v1"


MIN_THRESHOLD, MAX_SHARES = 2, 255
SCALAR_SIZE = 48
SHARE_SIZE = 4 + 2 * SCALAR_SIZE        # the index, then the two values
SUB_SHARE_SIZE = 8 + 2 * SCALAR_SIZE    # the dealer, the index, then the two values
SUB_SHARE_AAD_LABEL = b"vault-genome key-sub-share v1\x00"


def share_bytes(i, s, t):
    """A share as it is written: its index in four bytes, big-endian, then its two values in 48 each."""
    return i.to_bytes(4, "big") + s.to_bytes(SCALAR_SIZE, "big") + t.to_bytes(SCALAR_SIZE, "big")


def sub_share_bytes(dealer, i, s, t):
    """A sub-share as it is written: the dealer's index, then the share it is at the member's index."""
    return dealer.to_bytes(4, "big") + share_bytes(i, s, t)


def parse_share(b):
    """The index and the two values of a share's bytes; None for what is no share: another length, an index
    outside 1 to 255, a value not below the group's order."""
    if len(b) != SHARE_SIZE:
        return None
    i = int.from_bytes(b[:4], "big")
    s, t = int.from_bytes(b[4:4 + SCALAR_SIZE], "big"), int.from_bytes(b[4 + SCALAR_SIZE:], "big")
    if not 1 <= i <= MAX_SHARES or s >= N or t >= N:
        return None
    return i, s, t


def parse_sub_share(b):
    """The dealer and the share of a sub-share's bytes; None for what is none, the dealer held as an index is."""
    if len(b) != SUB_SHARE_SIZE:
        return None
    dealer = int.from_bytes(b[:4], "big")
    share = parse_share(b[4:])
    if not 1 <= dealer <= MAX_SHARES or share is None:
        return None
    return (dealer,) + share


def spoilt_encodings(b, head):
    """What a parser must refuse of a good encoding b whose first head bytes are indices: one byte short or
    long, each index 0 and 256, and a value at the group's order."""
    out = [b[:-1], b + b"\x00"]
    for at in range(0, head, 4):
        for idx in (0, MAX_SHARES + 1):
            out.append(b[:at] + idx.to_bytes(4, "big") + b[at + 4:])
    out.append(b[:head] + N.to_bytes(SCALAR_SIZE, "big") + b[head + SCALAR_SIZE:])
    return out


def dealing_id(dealer, fresh):
    """A dealing's ID: its dealer and its fresh commitments, each with its length (keyshare.Dealing.ID)."""
    h = hashlib.sha256(b"vault-genome key-dealing v1\x00" + SCHEME.encode() + b"\x00")
    h.update(dealer.to_bytes(4, "big"))
    h.update(len(fresh).to_bytes(4, "big"))
    for e in fresh:
        h.update(len(e).to_bytes(4, "big"))
        h.update(e)
    return h.hexdigest()


def sub_share_aad(v):
    """What a sub-share's envelope is bound under: the re-dealing, the key, the sharing, the dealing, then the
    dealer and the member in four bytes each (escrow.SubShareContext)."""
    return (SUB_SHARE_AAD_LABEL + v["redealing"].encode() + b"\x00" + v["key_id"].encode() + b"\x00"
            + v["sharing"].encode() + b"\x00" + v["dealing"].encode() + b"\x00"
            + v["dealer"].to_bytes(4, "big") + v["member"].to_bytes(4, "big"))


def commit(s, t, H):
    return add(mul(s, G), mul(t, H))


def deal(f, g, n, H):
    """Shares and commitments of the sharing whose polynomials have the coefficients f and g."""
    ev = lambda c, x: sum(cj * pow(x, j, N) for j, cj in enumerate(c)) % N
    commitments = [commit(fj, gj, H) for fj, gj in zip(f, g)]
    shares = [(i, ev(f, i), ev(g, i)) for i in range(1, n + 1)]
    return shares, commitments


def check(share, commitments, H):
    i, s, t = share
    want = INF
    for j, e in enumerate(commitments):
        want = add(want, mul(pow(i, j, N), e))
    return commit(s, t, H) == want


def combine(shares):
    """The values at zero of the two polynomials through the shares."""
    k = t = 0
    for i, s, tt in shares:
        w = 1
        for l, _, _ in shares:
            if l != i:
                w = w * l % N * pow(l - i, -1, N) % N
        k, t = (k + w * s) % N, (t + w * tt) % N
    return k, t


def sharing_id(commitments):
    h = hashlib.sha256(b"vault-genome key-sharing v1\x00" + SCHEME.encode() + b"\x00" + bytes([len(commitments)]))
    for e in commitments:
        h.update(compress(e))
    return h.hexdigest()


def verify_case(case, H):
    name = case["name"]
    k_thr, n = case["threshold"], case["shares"]
    key = int(case["key"], 16)
    f = [int(x, 16) for x in case["f"]]
    g = [int(x, 16) for x in case["g"]]
    if not MIN_THRESHOLD <= k_thr <= n <= MAX_SHARES:
        return f"{name}: {k_thr} of {n}: a threshold is {MIN_THRESHOLD} at the least, the shares no fewer and at most {MAX_SHARES}"
    if f[0] != key or len(f) != k_thr or len(g) != k_thr:
        return f"{name}: the coefficients do not fit the key and the threshold"
    shares, commitments = deal(f, g, n, H)
    if [compress(e).hex() for e in commitments] != case["commitments"]:
        return f"{name}: the commitments differ"
    if sharing_id(commitments) != case["sharing"]:
        return f"{name}: the sharing's ID differs"
    listed = [(s["index"], int(s["s"], 16), int(s["t"], 16)) for s in case["dealt"]]
    if shares != listed:
        return f"{name}: the shares differ"
    for sh, v in zip(listed, case["dealt"]):
        b = share_bytes(*sh)
        if b.hex() != v["bytes"] or parse_share(b) != sh:
            return f"{name}: the bytes of the share with index {sh[0]} differ"
        if any(parse_share(bad) is not None for bad in spoilt_encodings(b, 4)):
            return f"{name}: what is no share is read as the share with index {sh[0]}"
    read = [decompress(bytes.fromhex(e)) for e in case["commitments"]]
    for sh in listed:
        if not check(sh, read, H):
            return f"{name}: the share with index {sh[0]} does not check"
        i, s, t = sh
        if check((i, s ^ 1, t), read, H) or check((i, s, t ^ 1), read, H):
            return f"{name}: a spoiled share with index {i} checks"
    for subset in itertools.combinations(listed, k_thr):
        k, t = combine(subset)
        if k != key or k >> 256:
            return f"{name}: shares {[s[0] for s in subset]} do not give the key"
        if commit(k, t, H) != read[0]:
            return f"{name}: shares {[s[0] for s in subset]} do not open the first commitment"
    if k_thr > 2:
        for subset in itertools.combinations(listed, k_thr - 1):
            if combine(subset)[0] == key:
                return f"{name}: fewer shares than the threshold interpolate to the key"
    return None


def expected(commitments, i):
    """The commitment a sharing has for the share with index i: the sum of i^j·E_j."""
    want = INF
    for j, e in enumerate(commitments):
        want = add(want, mul(pow(i, j, N), e))
    return want


def weights(xs):
    """The interpolation weights at zero of the distinct points xs."""
    ws = []
    for i in xs:
        w = 1
        for l in xs:
            if l != i:
                w = w * l % N * pow(l - i, -1, N) % N
        ws.append(w)
    return ws


def verify_redealing(r, cases, H):
    name = r["name"]
    base = cases.get(r["of"])
    if base is None:
        return f"{name}: no case named {r['of']!r} to deal anew"
    key = int(base["key"], 16)
    old = [decompress(bytes.fromhex(e)) for e in base["commitments"]]
    old_shares = {s["index"]: (int(s["s"], 16), int(s["t"], 16)) for s in base["dealt"]}
    thr, members = r["threshold"], r["members"]
    dealers = [d["dealer"] for d in r["dealings"]]
    if len(set(dealers)) != len(dealers) or len(dealers) < base["threshold"] or any(i not in old_shares for i in dealers):
        return f"{name}: the dealers {dealers} are not {base['threshold']} or more different holders of the sharing"
    if thr < 2 or len(members) < thr or len(set(members)) != len(members) or any(not 1 <= j <= 255 for j in members):
        return f"{name}: the new set {members} with the threshold {thr} is not a set a key is dealt to"
    ev = lambda c, x: sum(cj * pow(x, j, N) for j, cj in enumerate(c)) % N
    ws = weights(dealers)
    held = []                       # for each dealing, the commitments its sub-shares are held to
    dealt = {j: [] for j in members}
    for d in r["dealings"]:
        i = d["dealer"]
        f = [old_shares[i][0]] + [int(x, 16) for x in d["f"]]
        g = [old_shares[i][1]] + [int(x, 16) for x in d["g"]]
        if len(f) != thr or len(g) != thr:
            return f"{name}: the dealing of share {i} has not the coefficients of the threshold {thr}"
        if [compress(commit(fj, gj, H)).hex() for fj, gj in zip(f[1:], g[1:])] != d["fresh"]:
            return f"{name}: the commitments of the dealing of share {i} differ"
        if dealing_id(i, [bytes.fromhex(e) for e in d["fresh"]]) != d["id"]:
            return f"{name}: the ID of the dealing of share {i} differs"
        # the commitment to the constant terms is not the dealer's to give: it is computed from the old sharing
        cm = [expected(old, i)] + [decompress(bytes.fromhex(e)) for e in d["fresh"]]
        if cm[0] != commit(f[0], g[0], H):
            return f"{name}: share {i} does not open the commitment the old sharing has for it"
        listed = [(s["index"], int(s["s"], 16), int(s["t"], 16)) for s in d["dealt"]]
        if listed != [(j, ev(f, j), ev(g, j)) for j in members]:
            return f"{name}: the sub-shares of share {i} differ"
        for (j, s, t), v in zip(listed, d["dealt"]):
            b = sub_share_bytes(i, j, s, t)
            if b.hex() != v["bytes"] or parse_sub_share(b) != (i, j, s, t):
                return f"{name}: the bytes of the sub-share of share {i} for index {j} differ"
            if any(parse_sub_share(bad) is not None for bad in spoilt_encodings(b, 8)):
                return f"{name}: what is no sub-share is read as that of share {i} for index {j}"
        for j, s, t in listed:
            if not check((j, s, t), cm, H):
                return f"{name}: the sub-share of share {i} for index {j} does not check"
            if check((j, s ^ 1, t), cm, H) or check((j, s, t ^ 1), cm, H):
                return f"{name}: a spoiled sub-share of share {i} for index {j} checks"
            dealt[j].append((s, t))
        held.append(cm)
    new = []
    for m in range(thr):
        acc = INF
        for w, cm in zip(ws, held):
            acc = add(acc, mul(w, cm[m]))
        new.append(acc)
    if [compress(e).hex() for e in new] != r["commitments"]:
        return f"{name}: the commitments of the new sharing differ"
    if new[0] != old[0]:
        return f"{name}: the first commitment of the new sharing is not the old one"
    if sharing_id(new) != r["sharing"] or r["sharing"] == base["sharing"]:
        return f"{name}: the new sharing's ID differs, or is the old one's"
    joined = [(j, sum(w * st[0] for w, st in zip(ws, dealt[j])) % N, sum(w * st[1] for w, st in zip(ws, dealt[j])) % N)
              for j in members]
    if joined != [(s["index"], int(s["s"], 16), int(s["t"], 16)) for s in r["joined"]]:
        return f"{name}: the new shares differ"
    for sh, v in zip(joined, r["joined"]):
        if share_bytes(*sh).hex() != v["bytes"]:
            return f"{name}: the bytes of the new share with index {sh[0]} differ"
    for sh in joined:
        if not check(sh, new, H):
            return f"{name}: the new share with index {sh[0]} does not check"
    for subset in itertools.combinations(joined, thr):
        k, t = combine(subset)
        if k != key or commit(k, t, H) != new[0]:
            return f"{name}: the new shares {[s[0] for s in subset]} do not give the key"
    if thr > 2:
        for subset in itertools.combinations(joined, thr - 1):
            if combine(subset)[0] == key:
                return f"{name}: fewer new shares than the threshold interpolate to the key"
    for i, (s, t) in old_shares.items():
        if check((i, s, t), new, H):
            return f"{name}: the old share with index {i} checks against the new commitments"
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vectors", required=True, help="the vectors file of internal/genome/keyshare")
    ap.add_argument("--aad-vectors", help="the AAD vectors file of internal/genome/escrow (sub-share envelopes)")
    args = ap.parse_args()
    with open(args.vectors, encoding="utf-8") as fh:
        doc = json.load(fh)
    if doc.get("scheme") != SCHEME:
        print(f"FAIL: the file is of scheme {doc.get('scheme')!r}, this reader knows {SCHEME!r}")
        return 1
    if not on_curve(G) or mul(N, G) is not INF:
        print("FAIL: the curve's parameters")
        return 1
    H = hash_to_curve(H_LABEL, H_DST)
    if compress(H).hex() != doc["second_generator"]:
        print("FAIL: the second generator is not the hash of its label")
        return 1
    for case in doc["cases"]:
        err = verify_case(case, H)
        if err:
            print("FAIL:", err)
            return 1
    cases = {case["name"]: case for case in doc["cases"]}
    for r in doc["redealings"]:
        err = verify_redealing(r, cases, H)
        if err:
            print("FAIL:", err)
            return 1
    aads = ""
    if args.aad_vectors:
        with open(args.aad_vectors, encoding="utf-8") as fh:
            av = json.load(fh)
        if av.get("label", "").encode() != SUB_SHARE_AAD_LABEL:
            print(f"FAIL: the AAD vectors are under the label {av.get('label')!r}")
            return 1
        for n, v in enumerate(av["vectors"]):
            if not (1 <= v["dealer"] <= MAX_SHARES and 1 <= v["member"] <= MAX_SHARES):
                print(f"FAIL: AAD vector {n}: a dealer or a member outside 1 to {MAX_SHARES}")
                return 1
            if sub_share_aad(v).hex() != v["aad"]:
                print(f"FAIL: AAD vector {n}: the AAD differs")
                return 1
        aads = f"; {len(av['vectors'])} sub-share AADs agree"
    print(f"OK: {len(doc['cases'])} cases and {len(doc['redealings'])} re-dealings; the second generator, "
          "the commitments, the shares, the sub-shares and the keys agree, and the bytes of every share and "
          f"sub-share and the ID of every dealing{aads}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
