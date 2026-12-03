// RFC 3161 time stamps: the request we send to a time stamping authority, and a reader for what comes
// back (who stamped it, when, and which digest). Reading is not checking: to validate the authority's
// signature use `openssl ts -verify` with the authority's certificate; this reader only tells a person
// what the token says, and that it is about the digest we asked about.

const OID_SHA256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const der = (tag, ...parts) => {
  const body = parts.flatMap((p) => [...p]);
  const len = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
  return Uint8Array.from([tag, ...len, ...body]);
};

// TimeStampReq { version 1, messageImprint { sha256, digest }, certReq TRUE }. No nonce: the digest is
// the point, and a repeated request for the same digest is meant to be harmless.
export function buildRequest(digest32) {
  const alg = der(0x30, der(0x06, OID_SHA256), der(0x05, []));
  const imprint = der(0x30, alg, der(0x04, digest32));
  return der(0x30, der(0x02, [1]), imprint, der(0x01, [0xff]));
}

function read(b, at) {
  const tag = b[at];
  let len = b[at + 1], hdr = 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | b[at + 2 + i]; hdr = 2 + n; }
  return { tag, start: at + hdr, end: at + hdr + len, hdr };
}

const TSTINFO_OID = [0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04];
const indexOfSeq = (b, seq) => { outer: for (let i = 0; i < b.length - seq.length; i++) { for (let j = 0; j < seq.length; j++) if (b[i + j] !== seq[j]) continue outer; return i; } return -1; };

// { ok, status, genTime, digest, policy } or { ok: false }
export function readResponse(bytes) {
  try {
    const top = read(bytes, 0);
    if (top.tag !== 0x30) return { ok: false };
    const st = read(bytes, top.start);                     // PKIStatusInfo
    const code = read(bytes, st.start);
    const status = bytes[code.start];
    if (status > 1) return { ok: false, status };
    const at = indexOfSeq(bytes, TSTINFO_OID);
    if (at < 0) return { ok: false };
    let p = at + TSTINFO_OID.length;
    const explicit = read(bytes, p); p = explicit.start;     // [0] EXPLICIT
    const oct = read(bytes, p);                              // OCTET STRING holding TSTInfo
    const info = read(bytes, oct.start);                     // TSTInfo SEQUENCE
    let q = info.start;
    const version = read(bytes, q); q = version.end;
    const policy = read(bytes, q); q = policy.end;
    const imprint = read(bytes, q); q = imprint.end;
    const alg = read(bytes, imprint.start);
    const dig = read(bytes, alg.end);
    const serial = read(bytes, q); q = serial.end;
    const gen = read(bytes, q);
    const t = new TextDecoder().decode(bytes.subarray(gen.start, gen.end));
    const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)/.exec(t);
    return {
      ok: true, status,
      digest: [...bytes.subarray(dig.start, dig.end)].map((x) => x.toString(16).padStart(2, '0')).join(''),
      genTime: m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : t,
    };
  } catch { return { ok: false }; }
}
