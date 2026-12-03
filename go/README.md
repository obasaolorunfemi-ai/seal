# Seal for Go

Check seals made by [Seal](https://seal.extrafemi.com) with the Go standard library only. Works offline with the public keys.

```go
import seal "github.com/obasaolorunfemi-ai/seal/go"

keys := seal.BuiltinKeys // the keys at release; or load https://seal.extrafemi.com/.well-known/seal-keys.json
data, _ := os.ReadFile("contract.pdf")
r := seal.Scan(data, keys, nil)          // nil lookup stays offline
fmt.Println(r.Status, r.Message)           // genuine, altered, revoked, unknown-key or no-seal

seal.ScanSidecar(data, sidecar, keys, nil) // a file with its .seal.json certificate
ok, _, why := seal.VerifyBatchReceipt(receipt, keys)
seal.VerifyNote(checkpoint, "seal.extrafemi.com", logPublicKey)
```

Works for file seals in PDF, Word, Excel, EPUB, ZIP, PNG, JPEG, GIF and MP4, sidecar certificates and batch receipts. Not yet: the hidden text seals products put in their own PDFs. Tested against vectors made by the JavaScript library (`go test ./...`).
