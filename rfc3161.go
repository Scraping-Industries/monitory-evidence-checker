package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

var (
	oidSignedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentTypeAttr = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSAEncryption   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
)

// SHA-256 fingerprints of the full certificates returned by FreeTSA. The CMS
// signer identifier determines which certificate must verify the signature.
const defaultTrustedTSACertificateFingerprints = "8bfb0305bb64e2571ca507552ef3245cb1c2fee8728e0ff8689225081ea13467,aaeb619d11a63f75d06d104a926b85c76f8276bd9eae616e82d0db5cc5ff149d,32e841a95cc1164101ffde41298ef2fc75c1c4372ef095e88a6bbd47dfb191fc,a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"

// Can be replaced at build time during a TSA rotation. Keep previous values in
// the comma-separated list so receipts created under an older key still work.
var trustedTSACertificateFingerprints = defaultTrustedTSACertificateFingerprints

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type messageImprint struct {
	HashAlgorithm algorithmIdentifier
	HashedMessage []byte
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type pkiStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

type timestampResponse struct {
	Status pkiStatusInfo
	Token  contentInfo `asn1:"optional"`
}

type encapsulatedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"tag:0,optional"`
	CRLs             asn1.RawValue `asn1:"tag:1,optional"`
	SignerInfos      asn1.RawValue
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    algorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"tag:0,optional"`
	SignatureAlgorithm algorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"tag:1,optional"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type parsedTSTInfo struct {
	Imprint messageImprint
	Time    time.Time
	Nonce   *big.Int
}

type parsedTSRequest struct {
	Imprint messageImprint
	Nonce   *big.Int
}

func trustedTSAKeys() map[string]bool {
	values := trustedTSACertificateFingerprints
	if runtimeValue := os.Getenv("MONITORY_TRUSTED_TSA_CERT_FINGERPRINTS"); runtimeValue != "" {
		values += "," + runtimeValue
	}
	trusted := make(map[string]bool)
	for _, value := range strings.Split(values, ",") {
		value = strings.ToLower(strings.TrimSpace(value))
		if len(value) == 64 {
			trusted[value] = true
		}
	}
	return trusted
}

func sequenceBytes(der []byte) ([]byte, error) {
	var sequence asn1.RawValue
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 || sequence.Class != 0 || sequence.Tag != asn1.TagSequence {
		return nil, errors.New("invalid DER sequence")
	}
	return sequence.Bytes, nil
}

func take(input *[]byte, target any) (asn1.RawValue, error) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(*input, &raw)
	if err != nil {
		return raw, err
	}
	if target != nil {
		if trailing, decodeErr := asn1.Unmarshal(raw.FullBytes, target); decodeErr != nil || len(trailing) != 0 {
			if decodeErr != nil {
				return raw, decodeErr
			}
			return raw, errors.New("unexpected DER trailing data")
		}
	}
	*input = rest
	return raw, nil
}

func parseTSRequest(der []byte) (parsedTSRequest, error) {
	content, err := sequenceBytes(der)
	if err != nil {
		return parsedTSRequest{}, err
	}
	var version int
	if _, err = take(&content, &version); err != nil || version != 1 {
		return parsedTSRequest{}, errors.New("unsupported timestamp request version")
	}
	var imprint messageImprint
	if _, err = take(&content, &imprint); err != nil {
		return parsedTSRequest{}, errors.New("invalid request message imprint")
	}
	result := parsedTSRequest{Imprint: imprint}
	for len(content) > 0 {
		var raw asn1.RawValue
		rest, decodeErr := asn1.Unmarshal(content, &raw)
		if decodeErr != nil {
			return parsedTSRequest{}, decodeErr
		}
		content = rest
		if raw.Class == 0 && raw.Tag == asn1.TagInteger {
			var nonce *big.Int
			if trailing, decodeErr := asn1.Unmarshal(raw.FullBytes, &nonce); decodeErr != nil || len(trailing) != 0 {
				return parsedTSRequest{}, errors.New("invalid request nonce")
			}
			result.Nonce = nonce
		}
	}
	return result, nil
}

func parseTSTInfo(der []byte) (parsedTSTInfo, error) {
	content, err := sequenceBytes(der)
	if err != nil {
		return parsedTSTInfo{}, err
	}
	var version int
	if _, err = take(&content, &version); err != nil || version != 1 {
		return parsedTSTInfo{}, errors.New("unsupported timestamp token version")
	}
	var policy asn1.ObjectIdentifier
	if _, err = take(&content, &policy); err != nil {
		return parsedTSTInfo{}, errors.New("invalid timestamp policy")
	}
	var imprint messageImprint
	if _, err = take(&content, &imprint); err != nil {
		return parsedTSTInfo{}, errors.New("invalid timestamp message imprint")
	}
	var serial *big.Int
	if _, err = take(&content, &serial); err != nil {
		return parsedTSTInfo{}, errors.New("invalid timestamp serial number")
	}
	var generatedAt time.Time
	if _, err = take(&content, &generatedAt); err != nil {
		return parsedTSTInfo{}, errors.New("invalid timestamp generation time")
	}
	result := parsedTSTInfo{Imprint: imprint, Time: generatedAt}
	for len(content) > 0 {
		var raw asn1.RawValue
		rest, decodeErr := asn1.Unmarshal(content, &raw)
		if decodeErr != nil {
			return parsedTSTInfo{}, decodeErr
		}
		content = rest
		if raw.Class == 0 && raw.Tag == asn1.TagInteger {
			var nonce *big.Int
			if trailing, decodeErr := asn1.Unmarshal(raw.FullBytes, &nonce); decodeErr != nil || len(trailing) != 0 {
				return parsedTSTInfo{}, errors.New("invalid timestamp nonce")
			}
			result.Nonce = nonce
		}
	}
	return result, nil
}

func certificatesFromSignedData(raw asn1.RawValue) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	content := raw.Bytes
	for len(content) > 0 {
		var choice asn1.RawValue
		rest, err := asn1.Unmarshal(content, &choice)
		if err != nil {
			return nil, err
		}
		content = rest
		if choice.Class != 0 || choice.Tag != asn1.TagSequence {
			continue
		}
		certificate, err := x509.ParseCertificate(choice.FullBytes)
		if err == nil {
			certificates = append(certificates, certificate)
		}
	}
	return certificates, nil
}

func signerCertificate(info signerInfo, certificates []*x509.Certificate) *x509.Certificate {
	if info.SID.Class == 0 && info.SID.Tag == asn1.TagSequence {
		var sid issuerAndSerial
		if trailing, err := asn1.Unmarshal(info.SID.FullBytes, &sid); err == nil && len(trailing) == 0 {
			for _, certificate := range certificates {
				if certificate.SerialNumber.Cmp(sid.Serial) == 0 && bytes.Equal(certificate.RawIssuer, sid.Issuer.FullBytes) {
					return certificate
				}
			}
		}
	}
	if info.SID.Class == 2 && info.SID.Tag == 0 {
		for _, certificate := range certificates {
			if bytes.Equal(certificate.SubjectKeyId, info.SID.Bytes) {
				return certificate
			}
		}
	}
	return nil
}

func digestForOID(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidSHA512):
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported digest algorithm %s", oid.String())
	}
}

func signatureAlgorithm(signatureOID, digestOID asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	switch {
	case signatureOID.Equal(oidECDSAWithSHA256):
		return x509.ECDSAWithSHA256, nil
	case signatureOID.Equal(oidECDSAWithSHA384):
		return x509.ECDSAWithSHA384, nil
	case signatureOID.Equal(oidECDSAWithSHA512):
		return x509.ECDSAWithSHA512, nil
	case signatureOID.Equal(oidSHA256WithRSA):
		return x509.SHA256WithRSA, nil
	case signatureOID.Equal(oidSHA384WithRSA):
		return x509.SHA384WithRSA, nil
	case signatureOID.Equal(oidSHA512WithRSA):
		return x509.SHA512WithRSA, nil
	case signatureOID.Equal(oidRSAEncryption) && digestOID.Equal(oidSHA256):
		return x509.SHA256WithRSA, nil
	case signatureOID.Equal(oidRSAEncryption) && digestOID.Equal(oidSHA384):
		return x509.SHA384WithRSA, nil
	case signatureOID.Equal(oidRSAEncryption) && digestOID.Equal(oidSHA512):
		return x509.SHA512WithRSA, nil
	default:
		return x509.UnknownSignatureAlgorithm, fmt.Errorf("unsupported signature algorithm %s", signatureOID.String())
	}
}

func verifySignedAttributes(info signerInfo, content []byte) ([]byte, error) {
	if len(info.SignedAttrs.FullBytes) == 0 {
		return nil, errors.New("timestamp token has no signed attributes")
	}
	hashAlgorithm, err := digestForOID(info.DigestAlgorithm.Algorithm)
	if err != nil || !hashAlgorithm.Available() {
		return nil, errors.New("timestamp digest algorithm is unavailable")
	}
	digest := hashAlgorithm.New()
	_, _ = digest.Write(content)
	wantDigest := digest.Sum(nil)
	var hasContentType, hasDigest bool
	attributes := info.SignedAttrs.Bytes
	for len(attributes) > 0 {
		var attribute cmsAttribute
		rest, decodeErr := asn1.Unmarshal(attributes, &attribute)
		if decodeErr != nil {
			return nil, decodeErr
		}
		attributes = rest
		switch {
		case attribute.Type.Equal(oidContentTypeAttr):
			var contentType asn1.ObjectIdentifier
			_, decodeErr = asn1.Unmarshal(attribute.Values.Bytes, &contentType)
			hasContentType = decodeErr == nil && contentType.Equal(oidTSTInfo)
		case attribute.Type.Equal(oidMessageDigest):
			var signedDigest []byte
			_, decodeErr = asn1.Unmarshal(attribute.Values.Bytes, &signedDigest)
			hasDigest = decodeErr == nil && bytes.Equal(signedDigest, wantDigest)
		}
	}
	if !hasContentType || !hasDigest {
		return nil, errors.New("timestamp signed attributes do not bind the token content")
	}
	// CMS signs the DER SET OF encoding, while the field is transported with
	// the context-specific [0] tag. Both tags have the same encoded length.
	signed := append([]byte(nil), info.SignedAttrs.FullBytes...)
	signed[0] = 0x31
	return signed, nil
}

func verifyRFC3161(requestDER, responseDER, expectedRoot []byte) (time.Time, string, error) {
	request, err := parseTSRequest(requestDER)
	if err != nil || !request.Imprint.HashAlgorithm.Algorithm.Equal(oidSHA256) || !bytes.Equal(request.Imprint.HashedMessage, expectedRoot) {
		return time.Time{}, "", errors.New("request does not contain the expected SHA-256 root")
	}

	var response timestampResponse
	if trailing, decodeErr := asn1.Unmarshal(responseDER, &response); decodeErr != nil || len(trailing) != 0 {
		return time.Time{}, "", errors.New("timestamp response is not valid DER")
	}
	if response.Status.Status != 0 && response.Status.Status != 1 {
		return time.Time{}, "", fmt.Errorf("timestamp authority returned status %d", response.Status.Status)
	}
	if !response.Token.ContentType.Equal(oidSignedData) {
		return time.Time{}, "", errors.New("timestamp response does not contain CMS SignedData")
	}

	var signed signedData
	if trailing, decodeErr := asn1.Unmarshal(response.Token.Content.Bytes, &signed); decodeErr != nil || len(trailing) != 0 {
		return time.Time{}, "", errors.New("timestamp SignedData is invalid")
	}
	if !signed.EncapContentInfo.ContentType.Equal(oidTSTInfo) {
		return time.Time{}, "", errors.New("timestamp token has the wrong content type")
	}
	var tstDER []byte
	if trailing, decodeErr := asn1.Unmarshal(signed.EncapContentInfo.Content.Bytes, &tstDER); decodeErr != nil || len(trailing) != 0 {
		return time.Time{}, "", errors.New("timestamp token content is invalid")
	}
	tst, err := parseTSTInfo(tstDER)
	if err != nil || !tst.Imprint.HashAlgorithm.Algorithm.Equal(oidSHA256) || !bytes.Equal(tst.Imprint.HashedMessage, expectedRoot) {
		return time.Time{}, "", errors.New("timestamp token does not contain the expected SHA-256 root")
	}
	if (request.Nonce == nil) != (tst.Nonce == nil) || (request.Nonce != nil && request.Nonce.Cmp(tst.Nonce) != 0) {
		return time.Time{}, "", errors.New("timestamp response nonce does not match the request")
	}

	certificates, err := certificatesFromSignedData(signed.Certificates)
	if err != nil || len(certificates) == 0 {
		return time.Time{}, "", errors.New("timestamp response has no signing certificate")
	}
	trusted := trustedTSAKeys()
	if len(trusted) == 0 {
		return time.Time{}, "", errors.New("the timestamp signer is not recognized by this verifier")
	}

	signerBytes := signed.SignerInfos.Bytes
	for len(signerBytes) > 0 {
		var info signerInfo
		rest, decodeErr := asn1.Unmarshal(signerBytes, &info)
		if decodeErr != nil {
			return time.Time{}, "", errors.New("timestamp signer information is invalid")
		}
		signerBytes = rest
		certificate := signerCertificate(info, certificates)
		if certificate == nil {
			continue
		}
		fingerprint := hex.EncodeToString(sum(certificate.Raw))
		if !trusted[fingerprint] {
			continue
		}
		if tst.Time.Before(certificate.NotBefore) || tst.Time.After(certificate.NotAfter) {
			return time.Time{}, "", errors.New("TSA certificate was not valid at the stated time")
		}
		hasTimestampUsage := false
		for _, usage := range certificate.ExtKeyUsage {
			if usage == x509.ExtKeyUsageTimeStamping {
				hasTimestampUsage = true
			}
		}
		if !hasTimestampUsage || len(certificate.ExtKeyUsage) != 1 {
			return time.Time{}, "", errors.New("TSA certificate is not restricted to timestamp signing")
		}
		extendedUsageCritical := false
		for _, extension := range certificate.Extensions {
			if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
				extendedUsageCritical = extension.Critical
			}
		}
		if !extendedUsageCritical {
			return time.Time{}, "", errors.New("TSA timestamping usage is not marked critical")
		}
		if certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return time.Time{}, "", errors.New("TSA certificate does not permit digital signatures")
		}
		signedAttributes, verifyErr := verifySignedAttributes(info, tstDER)
		if verifyErr != nil {
			return time.Time{}, "", verifyErr
		}
		algorithm, verifyErr := signatureAlgorithm(info.SignatureAlgorithm.Algorithm, info.DigestAlgorithm.Algorithm)
		if verifyErr != nil {
			return time.Time{}, "", verifyErr
		}
		if verifyErr = certificate.CheckSignature(algorithm, signedAttributes, info.Signature); verifyErr != nil {
			return time.Time{}, "", errors.New("TSA cryptographic signature is invalid")
		}
		return tst.Time, fingerprint, nil
	}
	return time.Time{}, "", errors.New("the timestamp signer is not trusted")
}
