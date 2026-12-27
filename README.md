# Monitory Evidence Checker

[Monitory Evidence Checker](https://github.com/Scraping-Industries/monitory-evidence-checker) is an open-source, local verifier for Monitory evidence. It accepts individual `.monitory` files, evidence-history ZIP archives, and extracted `monitory-evidence-history.jsonl` files. Nothing is uploaded.

It verifies:

- scan, manifest, media, and history integrity using SHA-256
- Post-quantum ML-DSA-65 signatures for new evidence and Ed25519 signatures for legacy evidence, against pinned Monitory public keys
- Classical RFC 3161 timestamps, nonces, certificates, and capture-time relationships
- signed history boundaries, record counts, scanner IDs, targets, and scan values

Missing or delayed timestamps are reported without hiding which signature and integrity checks still pass. A timestamp proves when evidence existed, not what the monitored source showed. Evidence-only archives can be verified without media, but the checker reports that the media was not supplied.

## Run

Download a build from the [latest release](https://github.com/Scraping-Industries/monitory-evidence-checker/releases/latest), open it, and drop in an evidence file.

For automated checks, pass a path. The verifier outputs JSON and exits non-zero when integrity checks fail:

```sh
monitory-verifier capture.monitory
```

## Build

Use Go 1.26 or newer. The legacy production Monitory public-key fingerprint and known FreeTSA certificate fingerprints are pinned in the source:

```sh
go build -trimpath -o monitory-verifier .
```

Official releases must set the repository variable `MONITORY_SIGNING_KEY_FINGERPRINTS` to the production ML-DSA-65 public-key fingerprint from `/api/evidenceCapabilities`. Keep previous production fingerprints in this comma-separated list during key rotation. For local builds you can supply the same public fingerprints via `MONITORY_TRUSTED_SIGNING_KEY_FINGERPRINTS`.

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
