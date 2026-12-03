# extrafemi-seal (Python)

Check seals made by [Seal](https://seal.extrafemi.com) in Python, offline if you hold the public keys.

```python
import extrafemi_seal as seal

keys = seal.fetch_keys()                       # current keys from the registry, or seal.builtin_keys() to stay offline
result = seal.scan(open("contract.pdf", "rb").read(), keys, seal.make_lookup())
print(result["status"], result["message"])      # genuine, altered, revoked, unknown-key or no-seal

seal.scan_sidecar(data, json.load(open("photo.jpg.seal.json")), keys)   # a file with its certificate
seal.verify_batch_receipt(receipt, keys)                                # was an item in a sealed batch?
seal.verify_note(checkpoint_text, "seal.extrafemi.com", log_public_key) # a log checkpoint
```

Works for file seals in PDF, Word, Excel, EPUB, ZIP, PNG, JPEG, GIF and MP4, for sidecar certificates and batch
receipts. Not yet: the hidden text seals products put in their own PDFs. Tested against vectors made by the
JavaScript library (`python3 -m unittest discover tests`). Needs `cryptography`.
