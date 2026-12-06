# GOST provider assessment harness

This is a **test-only separate Go module**, not an application provider. Its
GPL/AGPL/permissive dependencies are absent from the root module and Standard
binary. Do not move these imports into production code. No provider has passed
the project's registration gate; see [the assessment](../../docs/V2_KUZNYECHIK_MGM.md).

Versions are fixed in `go.mod`, authenticated by `go.sum`; `provider-lock.json`
also records source revisions and module checksums returned by Go. A null
Origin for the older RU-WireGuard archive means the Go proxy metadata did not
include that field; its pseudo-version and checksum remain fixed.

On Windows amd64, with Go 1.26.4 and GCC available on PATH:

```powershell
.\assessments\gost\run.ps1
```

The script runs the local observation suite and upstream cipher/MGM suites
with `-race -count=1`. Committed text files are the actual Windows run results;
rerunning replaces them. `go test ./...` from the repository root intentionally
does **not** enter this nested module. No test uses real vault records or keys.

The local suite checks RFC 7801 sections 5.4/5.5 and both Kuznyechik examples
in RFC 9058 A.1, published ciphertext/tag bytes, invalid key lengths, wrong key, every single-bit
change in ciphertext/tag/AAD and allowed nonce bits, truncated tags, high-bit
and short nonces, empty plaintext with AAD, empty AAD with plaintext, and
partial/block boundary lengths. Both-empty Seal is forbidden by RFC 9058 4.1.

**PASS means observations match this assessment, not provider approval.** Two
known limitations are explicit expectations with `KNOWN` log lines:

- maxyotka accepts both-empty Seal (a protocol nonconformance).
- RU-WireGuard Open panics for a ciphertext shorter than its tag (API limitation).

All other tested authentication changes must return an error and no plaintext.
Each provider instance is used serially: `-race` is not a concurrency-safety
guarantee for AEAD instances. Functional tests do not measure side channels,
prove constant-time code generation, constitute independent review, establish
certification, or settle distribution licensing obligations.
