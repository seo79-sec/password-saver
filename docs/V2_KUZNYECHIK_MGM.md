# Kuznyechik-MGM provider assessment — 2026-12-06

## Decision

**Blocked: no GOST Lab engine registration or Windows EXE in this change.**
The five evaluated Go providers compile and execute on Windows amd64 and
match the published cipher/MGM examples. None supplies the evidence required
by [the engine's registration gate](V2_CRYPTO_ARCHITECTURE.md#algorithm-extension-point):
an independently reviewed implementation with an acceptable side-channel
and licensing assessment. The concrete source blockers below remain even
when known-answer tests pass. This is the assessment deliverable allowed by
the task, not a finished vault edition or a claim that no suitable provider
exists anywhere.

The starting point was the project's
[previous assessment, fe97611](https://github.com/seo79-sec/password-saver/commit/fe976117f89645a901cf8225fce2d90d00a81223):
table lookups, licensing obligations and missing implementation review.
This reassessment adds native Windows execution, a separate reproducible
test module, and Tarantool's experimental CT block-cipher path. Production
code, root dependencies, AES format, registry and profiles are unchanged.

## Exact candidates, licenses and platform results

Sources below link to immutable revisions. Full revisions and Go module
checksums are in [provider-lock.json](../assessments/gost/provider-lock.json)
and [go.sum](../assessments/gost/go.sum).

| Source / tested version | Relevant license evidence | Windows x64 result |
| --- | --- | --- |
| [krotos139/go-gostcrypto](https://github.com/krotos139/go-gostcrypto/tree/ca966a116b6851a729140efbec758d53cd65382d), **v1.0.0** | [MIT LICENSE](https://github.com/krotos139/go-gostcrypto/blob/ca966a116b6851a729140efbec758d53cd65382d/LICENSE); source SPDX MIT | Native cipher + MGM tests pass |
| [maxyotka/gost-crypto](https://github.com/maxyotka/gost-crypto/tree/2e89d5ca6c4d80fc7e5910086fe5d8dfffffafda), **v1.0.0** | [AGPL-3.0 LICENSE](https://github.com/maxyotka/gost-crypto/blob/2e89d5ca6c4d80fc7e5910086fe5d8dfffffafda/LICENSE); separate commercial terms advertised, not obtained | Native cipher + MGM tests pass; both-empty nonconformance reproduced |
| [pedroalbanese/gogost](https://github.com/pedroalbanese/gogost/tree/44a1f1ec2524a739e2fb8032aab96371052124ef), **v0.0.0-20250117160715-44a1f1ec2524** | [MGM file's GPL version 3 notice](https://github.com/pedroalbanese/gogost/blob/44a1f1ec2524a739e2fb8032aab96371052124ef/mgm/mode.go#L1-L14) | Native cipher + MGM tests pass |
| [bi-zone/ruwireguard-go](https://github.com/bi-zone/ruwireguard-go/tree/0de9ac51051e), **v0.0.0-20201222151552-0de9ac51051e** | Root MIT does **not** describe all components: [crypto/mgm/mgm.go has GPL version 3 notice](https://github.com/bi-zone/ruwireguard-go/blob/0de9ac51051e/crypto/mgm/mgm.go#L1-L15); GOSThopper has its own distribution notice | Native GOSThopper amd64 + MGM work; short-ciphertext panic reproduced |
| [tarantool/go-gostcrypto](https://github.com/tarantool/go-gostcrypto/tree/a3a7eebedb34439ea92ae269514eec3efc81558a), **v0.1.0** | [BSD-2-Clause LICENSE](https://github.com/tarantool/go-gostcrypto/blob/a3a7eebedb34439ea92ae269514eec3efc81558a/LICENSE) | Native table and `NewCipherCT` paths + MGM pass |

Permissive licenses still require their notices. GPL/AGPL distribution
obligations need a project distribution/license decision; this assessment
does not declare them inherently incompatible or supply legal approval.
Candidate dependencies are confined to `assessments/gost`, outside the root
module and Standard executable. No candidate library code is vendored.

## Implementation and review blockers

- **krotos139:** [S transformation, line 157](https://github.com/krotos139/go-gostcrypto/blob/ca966a116b6851a729140efbec758d53cd65382d/gost3412/kuznyechik/kuznyechik.go#L157)
  indexes `pi` with cipher state. Its README threat model acknowledges cache
  leakage. MIT is a favorable license starting point, not security approval.
  Upstream has intermediate cipher/KAT, roundtrip, nonce, parameter, length,
  in-place and tamper tests. An independent audit covering this exact
  cipher/MGM implementation was not identified in the reviewed materials.
- **maxyotka:** [fused lookup, line 60](https://github.com/maxyotka/gost-crypto/blob/2e89d5ca6c4d80fc7e5910086fe5d8dfffffafda/gost341215/kuznechik.go#L60)
  indexes a table by secret state. MGM's both-empty Seal is additionally
  inconsistent with RFC 9058 section 4.1 (recorded by the harness).
  Upstream includes KAT, roundtrip, empty-one-side, AAD and ciphertext-tamper
  tests. These do not resolve the timing or AGPL distribution questions.
  Independent implementation audit evidence was not identified.
- **pedroalbanese:** [S transformation, lines 150–165](https://github.com/pedroalbanese/gogost/blob/44a1f1ec2524a739e2fb8032aab96371052124ef/gost3412128/cipher.go#L150-L165)
  uses secret-indexed `pi`. Tests cover cipher transforms, round keys,
  encrypt/decrypt vectors and MGM vectors/roundtrips. The older GoGOST lineage
  and passing tests do not establish independently reviewed constant-time
  behavior; no audit report for this pinned fork was identified. GPL
  obligations remain a separate distribution decision.
- **RU-WireGuard:** [amd64 encryption, lines 20–26](https://github.com/bi-zone/ruwireguard-go/blob/0de9ac51051e/crypto/gosthopper/docipher_amd64.s#L20-L26)
  extracts key-mixed bytes to address lookup tables. MGM uses variable-time
  `math/big`; Open panics on short ciphertext. The pinned README explicitly
  calls the implementation experimental and unaudited. The upstream
  GOSThopper package reports no test files; MGM has vector and symmetry
  tests. Our harness independently exercises the assembly cipher. A working
  crypto package does not imply the complete WireGuard application builds
  or runs on Windows; that application was not tested.
- **Tarantool:** its [security document](https://github.com/tarantool/go-gostcrypto/blob/a3a7eebedb34439ea92ae269514eec3efc81558a/kuznyechik/SECURITY.md)
  distinguishes the table cipher from experimental `NewCipherCT`. The latter
  is worth further review, but it does not make the **combined AEAD**
  constant-time. In [MGM, lines 377–378](https://github.com/tarantool/go-gostcrypto/blob/a3a7eebedb34439ea92ae269514eec3efc81558a/mgm/mgm.go#L377-L378),
  `x = H_i = E_K(Z_i)` enters `gfMul`. Its accumulator depends on that secret,
  and [lines 290–302](https://github.com/tarantool/go-gostcrypto/blob/a3a7eebedb34439ea92ae269514eec3efc81558a/mgm/mgm.go#L290-L302)
  branch on accumulator overflow. This source-level dependency is a blocker;
  no exploit or timing measurement is claimed here. Upstream offers KAT,
  boundary/overlap tests, fuzz/parity and CT-check tooling. Maintainer CT
  checks for the block cipher are not an independent review of MGM.
  No independent audit of this pinned combined AEAD was identified.

Review scope: the pinned modules' relevant source, licenses, tests, security
documents and public repository materials, plus searches for public audit
reports on 2026-12-06. “Not identified” is an evidence gap, not proof that
no private review exists. Local co-resident timing/cache observation remains
relevant to the password-vault threat model. KATs cannot accept that risk
implicitly. No new cipher, finite-field mode or local patch to a provider
has been implemented to work around these blockers.

## RFC and negative checks

[RFC 7801 sections 5.4/5.5](https://www.rfc-editor.org/rfc/rfc7801.html#section-5.4)
encryption/decryption and **both** Kuznyechik examples from
[RFC 9058 A.1](https://www.rfc-editor.org/rfc/rfc9058.html#appendix-A.1)
are checked against fixed published outputs. All six paths (five providers,
Tarantool twice) pass. This establishes compatibility for those examples,
including the empty-plaintext example, not certification or security.

The harness also checks every single-bit mutation of ciphertext/tag, AAD
and valid-shaped nonce in A.1.1; wrong key; invalid key lengths; ciphertext shorter than the tag;
empty AAD with nonempty plaintext and vice versa; block boundaries;
nonce size and forbidden high bit. Reported sizes are 32-byte key input,
16-byte block, 16-byte nonce and full 16-byte tag.

Known limitations are **explicit recorded expectations**, not silently
waived conformance failures: maxyotka's both-empty acceptance and RU-WireGuard's
short-ciphertext panic emit `KNOWN` lines. Each AEAD instance is used serially;
`-race` does not certify concurrent reuse, constant-time behavior or wipe
guarantees. See [harness instructions](../assessments/gost/README.md).

## Reproduction and actual results

Executed natively on Windows amd64: Go **1.26.4**, Wails **v2.12.0**,
npm **11.20.0**, GCC **16.2.0** from `C:\w64devkit\bin` for the race runtime. No Linux-only
cross-compilation is presented as Windows execution.

From the repository root, with Go, npm, Wails and GCC on PATH:

```powershell
.\assessments\gost\run.ps1
cd frontend
npm ci
npm run build
cd ..
go test ./...
wails build -platform windows/amd64 -o password-saver-standard.exe
Get-FileHash build\bin\password-saver-standard.exe -Algorithm SHA256
```

Passed commands/results:

- [Local `go test -race -count=1 -v ./...`](../assessments/gost/results-windows-amd64.txt),
  run in the nested assessment module.
- [Upstream targeted cipher/MGM `go test -race -count=1`](../assessments/gost/upstream-windows-amd64.txt),
  all ten selected packages; GOSThopper has no upstream test files.
- [Root `go test ./...`](../assessments/gost/standard-tests-windows-amd64.txt)
  with built frontend, including Standard AES roundtrips and explicit
  rejection of the unregistered example ID `kuznyechik-mgm`. This example
  string does not allocate or register a GOST container format.
- Frontend `npm ci`, `npm run build`, and the Standard Wails Windows build.
- [Standard production dependency check](../assessments/gost/standard-dependency-check.txt):
  `go list -deps -tags 'desktop,production' .` contains none of the five
  assessed provider modules.

Standard artifact (not a GOST build):

```text
C:\Users\artem\.codex\.chatgpt-projects\g-p-6afcccf88aa48191acc904ae204cef45\password-saver-gost\build\bin\password-saver-standard.exe
SHA-256 72903e5e9d2b4a9cbe20e9ff18395f572ff35a2929bb6bff31b09b14108caec8
```

Application source baseline: `987740a3911da2198f2727ac5838216aef25815c`
(current `origin/main` at branch creation, PR #70 included). The assessment
adds docs/tests only; no application cryptographic code was changed.
The EXE is a local verification artifact, not a published release.

**Not performed:** GOST vault creation/save/reopen, GOST UI/profile isolation,
simultaneous Standard/GOST launch or GOST Windows build. Those depend on a
provider passing the gate. There is no GOST EXE or GOST vault to hash or
claim tested. Standard remains AES-256-GCM. Before a future integration:
resolve the specific AEAD side channels, obtain independent implementation
review and a distribution-license decision, then implement the edition-only
adapter/ID/nonce policy, separate profile and all requested native vault tests.
