"""Seal: check seals, certificates, batch receipts, Merkle proofs and log checkpoints in Python.

Needs only the `cryptography` package. Checking works offline with the published public keys.
Payload seals (the hidden text products put in their own PDFs) are not supported here; file seals, JWS seals,
sidecar certificates and batch receipts are.
"""
import base64
import hashlib
import json
import re
import zlib
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

__version__ = "0.1.2"
FILE_MARK = b"EXTRAFEMI-SEAL-V2 "
DEFAULT_SITE = "https://seal.extrafemi.com"


# ---- encodings ----
def b64u_decode(s):
    s = s.replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def b64u_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _num(x):
    """A number the way ECMAScript writes it (RFC 8785)."""
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, int):
        return str(x)
    if x == int(x) and abs(x) < 1e21:
        return str(int(x))
    r = repr(x)
    m = re.match(r"^(-?[0-9.]+)e([+-])0*([0-9]+)$", r)
    return f"{m.group(1)}e{m.group(2)}{m.group(3)}" if m else r


def canonicalize(v):
    """RFC 8785 JSON Canonicalization Scheme."""
    if v is None:
        return "null"
    if isinstance(v, (bool, int, float)):
        return _num(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(canonicalize(x) for x in v) + "]"
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonicalize(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"


# ---- JWS seals ----
def parse_jws(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Not a JWS.")
    return {
        "header": json.loads(b64u_decode(parts[0])),
        "payload": json.loads(b64u_decode(parts[1])),
        "signing_input": (parts[0] + "." + parts[1]).encode(),
        "sig": b64u_decode(parts[2]),
    }


def verify_jws(token, jwk):
    """True if the compact JWS is a valid EdDSA signature by this public JWK."""
    try:
        p = parse_jws(token)
        if p["header"].get("alg") != "EdDSA":
            return False
        Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"])).verify(p["sig"], p["signing_input"])
        return True
    except (InvalidSignature, ValueError, KeyError, json.JSONDecodeError):
        return False


def seal_from_jws(token):
    """The seal as a dict. Every field comes from the signed payload."""
    p = parse_jws(token)
    pl = p["payload"]
    seal = {"v": 3, "jws": token, "p": pl.get("p"), "id": pl.get("id"), "h": pl.get("h"), "t": pl.get("t"),
            "kid": p["header"].get("kid"), "by": pl.get("by", ""), "k": pl.get("k")}
    if "n" in pl:
        seal["n"] = pl["n"]
    return seal


_HASH = re.compile(r"^[a-f0-9]{64}$")
_ID = re.compile(r"^[A-Za-z0-9:_.-]{3,80}$")
_PRODUCTS = ("fieldstone", "whetstone", "inkstone", "signsecure", "touchstone", "keystone", "wakafire", "timer")
_SYSTEM = ("seal",)


def _valid_shape(s):
    return (isinstance(s, dict) and s.get("v") == 3 and bool(_ID.match(str(s.get("id") or ""))) and bool(_HASH.match(str(s.get("h") or "")))
            and (s.get("p") in _PRODUCTS or s.get("p") in _SYSTEM or s.get("p") == "user") and s.get("k") in ("file", "payload", "batch")
            and isinstance(s.get("by"), str) and isinstance(s.get("t"), str))


def _ts(t):
    return datetime.fromisoformat(t.replace("Z", "+00:00")).astimezone(timezone.utc)


def _resolve(token, keys):
    """-> (seal, signature_ok) or a result dict when it can go no further."""
    try:
        seal = seal_from_jws(token)
    except (ValueError, json.JSONDecodeError):
        return {"status": "altered", "message": "The seal in this document is damaged."}
    if not _valid_shape(seal):
        return {"status": "altered", "message": "The seal in this document is damaged."}
    key = next((k for k in keys if k.get("kid") == seal["kid"]), None)
    if key is None:
        return {"status": "unknown-key", "message": "This seal was made with a key we do not recognise.", "seal": seal}
    if key.get("notAfter") and _ts(seal["t"]) > _ts(key["notAfter"]):
        return {"status": "altered", "message": "This seal says it was made after its signing key was withdrawn.", "seal": seal}
    return seal, verify_jws(token, key["jwk"])


def _finish(seal, checks, lookup, note=""):
    if lookup:
        try:
            r = lookup(seal["p"], seal["id"])
            if r:
                if not r.get("registered"):
                    checks["registry"] = "unregistered"
                elif r.get("h") != seal["h"]:
                    return {"status": "altered", "message": "The registry holds a different hash for this seal.", "seal": seal, "checks": {**checks, "registry": "mismatch"}}
                elif r.get("revoked"):
                    return {"status": "revoked", "message": "The sealer has withdrawn this seal.", "seal": seal, "checks": {**checks, "registry": "revoked"}}
                else:
                    checks["registry"] = "registered"
        except Exception:  # offline: the signature and content checks still stand
            pass
    tail = " The registry has no record of it, so treat it with care." if checks["registry"] == "unregistered" else (" The registry could not be reached." if checks["registry"] == "unchecked" else "")
    return {"status": "genuine", "message": "The seal is genuine and the sealed content is unchanged." + note + tail, "seal": seal, "checks": checks}


def read_file_seal(data):
    """The seal appended to a file (PDF, Word, image, video...), or None. -> {"seal": jws, "len": n, "at": offset}"""
    at = data.rfind(FILE_MARK)
    if at < 0:
        return None
    m = re.match(rb"[A-Za-z0-9_-]+", data[at + len(FILE_MARK): at + len(FILE_MARK) + 400000])
    if not m:
        return None
    try:
        obj = json.loads(b64u_decode(m.group(0).decode()))
        return {"seal": obj["seal"], "len": obj["len"], "at": at, "token": m.group(0)}
    except (ValueError, KeyError, json.JSONDecodeError):
        return {"seal": None, "len": 0, "at": at, "token": b""}


def _le(n, size):
    return int(n).to_bytes(size, "little")


def _zip_with_seal(orig, line):
    """The ZIP a genuine seal makes from `orig`: a new stored entry, the old central directory, a new entry, a new end record."""
    eocd = -1
    for i in range(len(orig) - 22, max(0, len(orig) - 22 - 65535) - 1, -1):
        if orig[i:i + 4] == b"PK\x05\x06":
            eocd = i
            break
    if eocd < 0:
        raise ValueError("no central directory")
    count = int.from_bytes(orig[eocd + 10:eocd + 12], "little")
    cd_size = int.from_bytes(orig[eocd + 12:eocd + 16], "little")
    cd_off = int.from_bytes(orig[eocd + 16:eocd + 20], "little")
    old_cd = orig[cd_off:cd_off + cd_size]
    name = b"customXml/extrafemi-seal.xml"
    data = b'<?xml version="1.0" encoding="UTF-8"?><seal xmlns="https://seal.extrafemi.com/ns/1.0/">' + line.strip() + b"</seal>"
    crc = zlib.crc32(data) & 0xFFFFFFFF
    local = b"PK\x03\x04" + _le(20, 2) + _le(0, 2) + _le(0, 2) + _le(0, 2) + _le(0x21, 2) + _le(crc, 4) + _le(len(data), 4) + _le(len(data), 4) + _le(len(name), 2) + _le(0, 2) + name + data
    cd_entry = b"PK\x01\x02" + _le(20, 2) + _le(20, 2) + _le(0, 2) + _le(0, 2) + _le(0, 2) + _le(0x21, 2) + _le(crc, 4) + _le(len(data), 4) + _le(len(data), 4) + _le(len(name), 2) + _le(0, 2) + _le(0, 2) + _le(0, 2) + _le(0, 2) + _le(0, 4) + _le(len(orig), 4) + name
    end = b"PK\x05\x06" + _le(0, 2) + _le(0, 2) + _le(count + 1, 2) + _le(count + 1, 2) + _le(len(old_cd) + len(cd_entry), 4) + _le(len(orig) + len(local), 4) + _le(0, 2)
    return orig + local + old_cd + cd_entry + end


_SEAL_OBJ = rb"\d+ 0 obj\n<< /Type /ExtrafemiSeal /Length \d+ >>\nstream\n" + re.escape(FILE_MARK) + rb"[A-Za-z0-9_-]+\nendstream\nendobj\n"
_CATALOG_OBJ = rb"\d+ \d+ obj\n<<(?:(?!obj|stream)[\s\S])*>>\nendobj\n"
_PDF_SEAL_OBJECTS = re.compile(rb"\A\n?(?:" + _SEAL_OBJ + _CATALOG_OBJ + rb"|" + _CATALOG_OBJ + _SEAL_OBJ + rb")")
_PDF_XREF_TABLE = re.compile(rb"xref\n(?:\d+ \d+\n(?:\d{10} \d{5} [nf] \n)+)+trailer\n<<(?:[^<>]|<[0-9A-Fa-f]*>)*>>\nstartxref\n\d+\n%%EOF\n\Z")
_PDF_XREF_STREAM = re.compile(rb"\d+ 0 obj\n<< /Type /XRef [^<>]*?/Length (\d+)[^<>]*>>\nstream\n")
_PDF_XREF_END = re.compile(rb"\nendstream\nendobj\nstartxref\n\d+\n%%EOF\n\Z")


def _pdf_seal_revision_only(rest):
    """True if `rest` is exactly the update a seal appends (the seal stream, the catalog, a cross reference) and nothing else."""
    m = _PDF_SEAL_OBJECTS.match(rest)
    if not m:
        return False
    tail = rest[m.end():]
    if _PDF_XREF_TABLE.match(tail):
        return True
    x = _PDF_XREF_STREAM.match(tail)
    return bool(x) and _PDF_XREF_END.match(tail[x.end() + int(x.group(1)):]) is not None


def _ends_as_issued(data, found):
    """True only if the file ends exactly as a genuine seal left it. Anything added afterwards can change what a page shows.
    The JavaScript library rebuilds a PDF's appended update with a PDF parser; this library cannot, so it accepts a PDF only
    when the appended update has exactly the shape a seal writes (a seal stream, the catalog, a cross reference) and nothing
    follows it. A PDF that also carries a document time stamp is reported as added here: check it with the JavaScript library."""
    n = found["len"]
    orig, line = data[:n], FILE_MARK + found["token"] + b"\n"
    try:
        if orig[:5] == b"%PDF-":
            return _pdf_seal_revision_only(data[n:])
        if orig[:2] == b"PK" and orig[2:3] in (b"\x03", b"\x05"):
            return data == _zip_with_seal(orig, line)
        if orig[4:8] == b"ftyp":
            payload = line
            size = 8 + 16 + len(payload)
            return data == orig + size.to_bytes(4, "big") + b"uuid" + b"ExtrafemiSeal-v2" + payload
        if orig[:4] == b"\x89PNG" or orig[:3] == b"\xff\xd8\xff" or orig[:4] == b"GIF8":
            return data == orig + b"\n" + line
    except (ValueError, IndexError):
        pass
    return False


def scan(data, keys, lookup=None):
    """Check the seal inside a file. status: genuine, added (sealed original intact, file added to since), altered, revoked, unknown-key, no-seal."""
    found = read_file_seal(data)
    if not found:
        return {"status": "no-seal", "message": "This file carries no seal inside it."}
    if not isinstance(found["seal"], str):
        return {"status": "altered", "message": "The seal in this document is damaged."}
    r = _resolve(found["seal"], keys)
    if isinstance(r, dict):
        return r
    seal, ok = r
    checks = {"signature": ok, "content": None, "registry": "unchecked"}
    if seal["k"] != "file":
        return {"status": "altered", "message": "The seal in this document is damaged.", "seal": seal}
    if not ok:
        return {"status": "altered", "message": "The signature does not match. The seal was changed or forged.", "seal": seal, "checks": checks}
    n = found["len"]
    if not (isinstance(n, int) and 0 < n <= len(data)):
        return {"status": "altered", "message": "The seal does not fit this file. The document was changed after it was sealed.", "seal": seal, "checks": checks}
    checks["content"] = sha256_hex(data[:n]) == seal["h"]
    if not checks["content"]:
        return {"status": "altered", "message": "The document no longer matches what was sealed. It was changed after it was sealed.", "seal": seal, "checks": checks}
    res = _finish(seal, checks, lookup)
    if res["status"] == "genuine" and not _ends_as_issued(data, found):
        return {"status": "added", "message": "The sealed original is inside this file and unchanged, but the file has been added to or re-saved since it was sealed (or carries a document time stamp, which this library cannot check). Anything added can change what a page shows, so this is not the copy that was issued.", "seal": seal, "checks": checks}
    return res


def scan_sidecar(data, sidecar, keys, lookup=None):
    """Check a file against its .seal.json certificate."""
    if not isinstance(sidecar, dict) or sidecar.get("type") != "extrafemi-seal-sidecar" or not isinstance(sidecar.get("seal"), str):
        return {"status": "unreadable", "message": "That is not a seal certificate."}
    r = _resolve(sidecar["seal"], keys)
    if isinstance(r, dict):
        return r
    seal, ok = r
    checks = {"signature": ok, "content": None, "registry": "unchecked"}
    if seal["k"] != "file":
        return {"status": "altered", "message": "This certificate is not for a single file.", "seal": seal}
    if not ok:
        return {"status": "altered", "message": "The signature does not match. The certificate was changed or forged.", "seal": seal, "checks": checks}
    checks["content"] = sha256_hex(data) == seal["h"]
    if not checks["content"]:
        return {"status": "altered", "message": "This file is not the one the certificate was made for.", "seal": seal, "checks": checks}
    return _finish(seal, checks, lookup)


# ---- Merkle trees (RFC 9162) ----
def leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).hexdigest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def _is_pow2(n):
    return n > 0 and (n & (n - 1)) == 0


def verify_inclusion(leaf, index, size, path, root):
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = node_hash(p, r)
            if (fn & 1) == 0:
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(size1, size2, path, root1, root2):
    if size1 > size2 or size1 == 0:
        return False
    if size1 == size2:
        return len(path) == 0 and root1 == root2
    proof = ([root1] + list(path)) if _is_pow2(size1) else list(path)
    if not proof:
        return False
    fn, sn = size1 - 1, size2 - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root1 and sr == root2


def verify_batch_receipt(receipt, keys):
    """A batch receipt {seal, index, size, h, path}: was this item in the sealed batch? -> {"ok": bool, ...}"""
    try:
        seal = seal_from_jws(receipt["seal"])
        if seal["k"] != "batch" or seal.get("n") != receipt["size"]:
            return {"ok": False, "reason": "This seal is not a batch of that size."}
        key = next((k for k in keys if k.get("kid") == seal["kid"]), None)
        if key is None:
            return {"ok": False, "reason": "Unknown key."}
        if not verify_jws(receipt["seal"], key["jwk"]):
            return {"ok": False, "reason": "The seal signature is not valid."}
        leaf = leaf_hash(bytes.fromhex(receipt["h"]))
        if verify_inclusion(leaf, receipt["index"], receipt["size"], receipt["path"], seal["h"]):
            return {"ok": True, "seal": seal}
        return {"ok": False, "reason": "This item is not in the sealed batch.", "seal": seal}
    except Exception:
        return {"ok": False, "reason": "This receipt could not be read."}


# ---- signed notes: log checkpoints and witness cosignatures (C2SP) ----
_SIG_LINE = re.compile("^\u2014 (\\S+) (\\S+)$")


def _split_note(note):
    at = note.rfind("\n\n")
    if at < 0:
        return None
    return note[: at + 1], [l for l in note[at + 2:].split("\n") if l]


def _key_hash(name, pub, alg):
    return hashlib.sha256(name.encode() + b"\n" + bytes([alg]) + pub).digest()[:4]


def verify_note(note, name, pub):
    """A log checkpoint signed by the log key. -> {"origin", "size", "root"} or None. `pub` is the raw 32 byte key."""
    sp = _split_note(note)
    if not sp:
        return None
    body, lines = sp
    want = _key_hash(name, pub, 1)
    for line in lines:
        m = _SIG_LINE.match(line)
        if not m or m.group(1) != name:
            continue
        try:
            raw = base64.b64decode(m.group(2))
        except ValueError:
            continue
        if len(raw) != 68 or raw[:4] != want:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(raw[4:], body.encode())
        except InvalidSignature:
            continue
        origin, size, root = body.rstrip("\n").split("\n")
        return {"origin": origin, "size": int(size), "root": base64.b64decode(root).hex()}
    return None


def verify_cosignatures(note, witnesses):
    """witnesses: [{"name", "pub"}] (raw keys). -> [{"name", "time"}] for the cosignatures that verify."""
    sp = _split_note(note)
    if not sp:
        return []
    body, lines = sp
    out = []
    for w in witnesses:
        want = _key_hash(w["name"], w["pub"], 4)
        for line in lines:
            m = _SIG_LINE.match(line)
            if not m or m.group(1) != w["name"]:
                continue
            try:
                raw = base64.b64decode(m.group(2))
            except ValueError:
                continue
            if len(raw) != 76 or raw[:4] != want:
                continue
            t = int.from_bytes(raw[4:12], "big")
            try:
                Ed25519PublicKey.from_public_bytes(w["pub"]).verify(raw[12:], f"cosignature/v1\ntime {t}\n{body}".encode())
            except InvalidSignature:
                continue
            out.append({"name": w["name"], "time": t})
            break
    return out


# ---- keys shipped with this release (work offline) ----
def builtin_keys():
    """The seal keys that were current when this version was released. Newer keys need fetch_keys()."""
    from .keys import SEAL_KEYS
    return list(SEAL_KEYS)


def builtin_keys_sha256():
    """SHA 256 of the keys document the registry served at release. That document is sealed in the public log: look the hash up with by_hash()."""
    from .keys import KEYS_SHA256
    return KEYS_SHA256


# ---- the registry (needs the network) ----
def _get_json(url):
    import urllib.request
    with urllib.request.urlopen(url, timeout=15) as r:  # nosec - fixed https endpoints
        return json.loads(r.read())


def fetch_keys(site=DEFAULT_SITE):
    return _get_json(site + "/.well-known/seal-keys.json")["keys"]


def make_lookup(site=DEFAULT_SITE):
    return lambda p, i: _get_json(f"{site}/v1/lookup?p={p}&id={i}")


def by_hash(h, site=DEFAULT_SITE):
    """Every seal over a file fingerprint, for any file type."""
    return _get_json(f"{site}/v1/by-hash?h={h}")["seals"]


def verify_file(path, site=DEFAULT_SITE, offline_keys=None):
    """Convenience: check a file on disk. With offline_keys (for example builtin_keys()) it never touches the network."""
    with open(path, "rb") as fh:
        data = fh.read()
    keys = offline_keys or fetch_keys(site)
    return scan(data, keys, None if offline_keys else make_lookup(site))
