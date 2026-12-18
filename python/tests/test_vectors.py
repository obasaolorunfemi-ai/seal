"""Tests against vectors/vectors.json, which the JavaScript library produced.  python3 -m unittest discover python/tests"""
import base64
import json
import os
import unittest

import extrafemi_seal as s

V = json.load(open(os.path.join(os.path.dirname(__file__), "..", "..", "vectors", "vectors.json")))
KEYS = V["keys"]
unb = base64.b64decode


class Vectors(unittest.TestCase):
    def test_files(self):
        for c in V["cases"]:
            with self.subTest(c["name"]):
                data = unb(c["file"])
                r = s.scan_sidecar(data, c["sidecar"], KEYS) if "sidecar" in c else s.scan(data, KEYS)
                self.assertEqual(r["status"], c["expect"]["status"], r.get("message"))
                if "id" in c["expect"]:
                    self.assertEqual(r["seal"]["id"], c["expect"]["id"])
                    self.assertEqual(r["seal"]["h"], c["expect"]["h"] if "h" in c["expect"] else r["seal"]["h"])
                if "by" in c["expect"]:
                    self.assertEqual(r["seal"]["by"], c["expect"]["by"])

    def test_additions_are_not_genuine(self):
        n = 0
        for c in V["cases"]:
            if "sidecar" in c or c["expect"]["status"] != "genuine":
                continue
            with self.subTest(c["name"]):
                r = s.scan(unb(c["file"]) + b"\n%added later\n", KEYS)
                self.assertEqual(r["status"], "added", r.get("message"))
                n += 1
        self.assertGreater(n, 0)

    def test_registry_states(self):
        c = next(c for c in V["cases"] if c["name"] == "pdf sealed")
        data = unb(c["file"])
        seal = s.scan(data, KEYS)["seal"]
        self.assertEqual(s.scan(data, KEYS, lambda p, i: {"registered": True, "h": seal["h"], "revoked": True})["status"], "revoked")
        self.assertEqual(s.scan(data, KEYS, lambda p, i: {"registered": True, "h": "0" * 64, "revoked": False})["status"], "altered")
        self.assertEqual(s.scan(data, KEYS, lambda p, i: {"registered": False})["checks"]["registry"], "unregistered")
        self.assertEqual(s.scan(data, KEYS, lambda p, i: {"registered": True, "h": seal["h"], "revoked": False})["checks"]["registry"], "registered")

    def test_jws(self):
        j = V["jws"]
        self.assertTrue(s.verify_jws(j["token"], KEYS[0]["jwk"]))
        self.assertFalse(s.verify_jws(j["token"], KEYS[1]["jwk"]))
        self.assertFalse(s.verify_jws(j["tampered"], KEYS[0]["jwk"]))
        self.assertEqual(s.parse_jws(j["token"])["payload"], j["payload"])
        self.assertEqual(s.canonicalize(json.loads('{"b":[1,{"z":null,"a":"\u00e9"}],"a":1e21}')), j["canonicalExpected"])
        self.assertEqual(s.canonicalize({"\r": 1, "1": 2, "\u00f6": 3, "\u20ac": 4, "\ufb33": 5}), '{"\\r":1,"1":2,"\u00f6":3,"\u20ac":4,"\ufb33":5}')

    def test_batch(self):
        for r in V["batch"]["receipts"]:
            self.assertTrue(s.verify_batch_receipt(r, KEYS)["ok"])
        for r in V["batch"]["bad"]:
            self.assertFalse(s.verify_batch_receipt(r, KEYS)["ok"])

    def test_merkle(self):
        for p in V["merkle"]["inclusion"]:
            self.assertTrue(s.verify_inclusion(p["leaf"], p["index"], p["size"], p["path"], p["root"]))
            self.assertFalse(s.verify_inclusion(s.leaf_hash(b"x"), p["index"], p["size"], p["path"], p["root"]))
        for p in V["merkle"]["consistency"]:
            self.assertTrue(s.verify_consistency(p["size1"], p["size2"], p["path"], p["root1"], p["root2"]))
            if p["size1"] != p["size2"]:
                self.assertFalse(s.verify_consistency(p["size1"], p["size2"], p["path"], s.leaf_hash(b"x"), p["root2"]))

    def test_notes(self):
        n = V["notes"]
        pub = unb(n["logKey"])
        got = s.verify_note(n["note"], n["name"], pub)
        self.assertEqual((got["size"], got["root"], got["origin"]), (n["size"], n["root"], "vectors.example/log"))
        self.assertIsNone(s.verify_note(n["tampered"], n["name"], pub))
        self.assertIsNone(s.verify_note(n["note"], "other.example", pub))
        w = [{"name": n["witness"]["name"], "pub": unb(n["witness"]["key"])}]
        co = s.verify_cosignatures(n["cosigned"], w)
        self.assertEqual(co, [{"name": "witness.example", "time": n["cosignTime"]}])
        self.assertEqual(s.verify_cosignatures(n["note"], w), [])
        self.assertEqual(s.verify_cosignatures(n["cosigned"], [{"name": "witness.example", "pub": pub}]), [])


class BuiltIn(unittest.TestCase):
    def test_builtin_keys(self):
        keys = s.builtin_keys()
        self.assertTrue(len(keys) >= 1 and all(k.get("purpose", "seal") == "seal" for k in keys))
        self.assertEqual(len(s.builtin_keys_sha256()), 64)
        self.assertEqual(s.scan(b"nothing sealed here", keys)["status"], "no-seal")


if __name__ == "__main__":
    unittest.main()
