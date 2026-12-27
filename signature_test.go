package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestEvidenceSignatureVersions(t *testing.T) {
	digest := sum([]byte("test manifest"))
	publicKey, privateKey, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := asn1.Marshal(struct {
		Algorithm algorithmIdentifier
		PublicKey asn1.BitString
	}{
		algorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		asn1.BitString{Bytes: publicKey.Bytes(), BitLength: mldsa65.PublicKeySize * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(privateKey, digest, nil, true, signed); err != nil {
		t.Fatal(err)
	}
	pq := signature{"ml-dsa-65", base64.StdEncoding.EncodeToString(publicDER),
		hex.EncodeToString(sum(publicDER)), base64.StdEncoding.EncodeToString(signed)}

	legacyKey, legacyPrivateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	legacyDER, err := x509.MarshalPKIXPublicKey(legacyKey)
	if err != nil {
		t.Fatal(err)
	}
	legacy := signature{"ed25519", base64.StdEncoding.EncodeToString(legacyDER),
		hex.EncodeToString(sum(legacyDER)), base64.StdEncoding.EncodeToString(ed25519.Sign(legacyPrivateKey, digest))}

	t.Setenv("MONITORY_TRUSTED_SIGNING_KEY_FINGERPRINTS", "")
	if verifyMonitorySignature(&pq, digest, 2) == "" {
		t.Fatal("accepted an unpinned ML-DSA-65 key")
	}
	t.Setenv("MONITORY_TRUSTED_SIGNING_KEY_FINGERPRINTS", pq.KeyFingerprint+","+legacy.KeyFingerprint)
	for _, tc := range []struct {
		sig     *signature
		version int
	}{
		{&pq, 2},
		{&legacy, 1},
	} {
		if detail := verifyMonitorySignature(tc.sig, digest, tc.version); detail != "" {
			t.Fatal(detail)
		}
		if verifyMonitorySignature(tc.sig, digest, 3-tc.version) == "" {
			t.Fatal("accepted a signature for the wrong evidence version")
		}
		if verifyMonitorySignature(tc.sig, sum([]byte("altered manifest")), tc.version) == "" {
			t.Fatal("accepted an altered manifest")
		}
	}
}
