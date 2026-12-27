# Monitory Evidence Checker

[Monitory Evidence Checker](https://github.com/Scraping-Industries/monitory-evidence-checker) is an open-source, local verifier for Monitory evidence. It accepts individual `.monitory` files, evidence-history ZIP archives, and extracted `monitory-evidence-history.jsonl` files. Nothing is uploaded.

It verifies:

- scan, manifest, media, and history integrity using SHA-256
- Post-quantum ML-DSA-65 signatures for new evidence and Ed25519 signatures for legacy evidence, against pinned Monitory public keys
- Classical RFC 3161 timestamps, nonces, certificates, and capture-time relationships
- signed history boundaries, record counts, scanner IDs, targets, and scan values

Missing or delayed timestamps are reported without hiding which signature and integrity checks still pass. A timestamp proves when evidence existed, not what the monitored source showed. Evidence-only archives can be verified without media, but the checker reports that the media was not supplied.

## Run

Download `monitory-evidence-checker.html` from the [latest release](https://github.com/Scraping-Industries/monitory-evidence-checker/releases/latest), open it in a browser, and drop in an evidence file. It is a single page that works offline, and its security policy blocks network requests.

## Build

Use Go 1.26 or newer. The page contains this verifier compiled to WebAssembly:

```sh
go run build_page.go
```

It is written to `dist/monitory-evidence-checker.html`.

For automated checks, build the command-line version. It outputs JSON and exits non-zero when integrity checks fail:

```sh
go build -trimpath -o monitory-verifier .
monitory-verifier capture.monitory
```

The Monitory public-key fingerprints and known FreeTSA certificate fingerprints are pinned in the source. Keep previous Monitory fingerprints there during key rotation. For local builds you can trust more keys via `MONITORY_TRUSTED_SIGNING_KEY_FINGERPRINTS` on the command line.

The verifier accepts version 1 (Ed25519) and version 2 (ML-DSA-65) evidence records. History ZIPs may contain both. A new history boundary uses ML-DSA-65 independently of the algorithms used by its individual records.

## Monitory signing key

New evidence is signed with the ML-DSA-65 key in [`evidence-signing-key.pem`](evidence-signing-key.pem), also published at <https://monitory.me/evidence-signing-key.pem>. Its SHA-256 fingerprint is:

```text
4fa44649f6091cadd922b1911b644a18d5e35b4cd323f6c218c47bb65959d6ac
```

To recompute it:

```sh
openssl pkey -pubin -in evidence-signing-key.pem -outform DER | openssl dgst -sha256
```

## License

MIT
