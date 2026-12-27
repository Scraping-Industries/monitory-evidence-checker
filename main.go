package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

//go:embed web/*
var site embed.FS

type signature struct {
	Algorithm      string `json:"algorithm"`
	PublicKey      string `json:"publicKey"`
	KeyFingerprint string `json:"keyFingerprint"`
	Value          string `json:"value"`
}

type stamp struct {
	Status        string  `json:"status"`
	Provider      *string `json:"provider"`
	ProviderURL   *string `json:"providerUrl"`
	TimestampedAt *string `json:"timestampedAt"`
	Request       *string `json:"request"`
	Receipt       *string `json:"receipt"`
}

type record struct {
	ID              string     `json:"id"`
	Manifest        string     `json:"manifest"`
	ManifestHash    string     `json:"manifestHash"`
	Payload         string     `json:"payload"`
	PayloadEncoding string     `json:"payloadEncoding"`
	Signature       *signature `json:"signature"`
}

type pack struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Record    record `json:"record"`
	Timestamp *stamp `json:"timestamp"`
}

type manifest struct {
	Version              int     `json:"version"`
	CapturedAt           string  `json:"capturedAt"`
	Module               string  `json:"module"`
	PayloadHash          string  `json:"payloadHash"`
	PreviousManifestHash *string `json:"previousManifestHash"`
	ResultID             string  `json:"resultId"`
	ScannerID            string  `json:"scannerId"`
	Sequence             int     `json:"sequence"`
}

type scannerIdentity struct {
	ID     string         `json:"id"`
	Module string         `json:"module"`
	Target map[string]any `json:"target,omitempty"`
}

type scanRecord struct {
	ID            string `json:"id"`
	CapturedAt    string `json:"capturedAt"`
	IsChange      bool   `json:"isChange"`
	IsError       bool   `json:"isError"`
	ChangedFields any    `json:"changedFields,omitempty"`
	State         any    `json:"state,omitempty"`
	Items         any    `json:"items,omitempty"`
}

type scan struct {
	Format  string          `json:"format"`
	Version int             `json:"version,omitempty"`
	Scanner scannerIdentity `json:"scanner"`
	Scan    scanRecord      `json:"scan"`
}

type check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type result struct {
	Valid           bool            `json:"valid"`
	Checks          []check         `json:"checks"`
	Manifest        manifest        `json:"manifest"`
	Scan            scan            `json:"scan"`
	Timestamp       *stamp          `json:"timestamp"`
	Archive         bool            `json:"archive,omitempty"`
	RecordCount     int             `json:"recordCount,omitempty"`
	FirstCapturedAt string          `json:"firstCapturedAt,omitempty"`
	LastCapturedAt  string          `json:"lastCapturedAt,omitempty"`
	ScannerID       string          `json:"scannerId,omitempty"`
	Module          string          `json:"module,omitempty"`
	Scanner         scannerIdentity `json:"scanner,omitempty"`
	Records         []recordResult  `json:"records,omitempty"`
	Failures        []string        `json:"failures,omitempty"`
	MediaExpected   int             `json:"mediaExpected,omitempty"`
	MediaFiles      int             `json:"mediaFiles,omitempty"`
	MediaVerified   int             `json:"mediaVerified,omitempty"`
	MediaIncluded   bool            `json:"mediaIncluded,omitempty"`
	expectedMedia   []string
}

type recordResult struct {
	Valid    bool            `json:"valid"`
	Manifest manifest        `json:"manifest"`
	Scanner  scannerIdentity `json:"scanner"`
	Scan     scanRecord      `json:"scan"`
	Checks   []check         `json:"checks"`
}

type historyHeader struct {
	Format        string             `json:"format"`
	Version       int                `json:"version"`
	ExportedAt    string             `json:"exportedAt"`
	RecordCount   int                `json:"recordCount"`
	MediaIncluded bool               `json:"mediaIncluded,omitempty"`
	Commitment    *historyCommitment `json:"commitment,omitempty"`
	Scanner       struct {
		ID     string         `json:"id"`
		Module string         `json:"module"`
		Target map[string]any `json:"target,omitempty"`
	} `json:"scanner"`
}

type historyCommitment struct {
	Manifest     string     `json:"manifest"`
	ManifestHash string     `json:"manifestHash"`
	Signature    *signature `json:"signature"`
}

type historyCommitmentManifest struct {
	Format            string `json:"format"`
	Version           int    `json:"version"`
	ScannerID         string `json:"scannerId"`
	Module            string `json:"module"`
	ExportedAt        string `json:"exportedAt"`
	RecordCount       int    `json:"recordCount"`
	FirstSequence     int    `json:"firstSequence"`
	FirstManifestHash string `json:"firstManifestHash"`
	LastSequence      int    `json:"lastSequence"`
	LastManifestHash  string `json:"lastManifestHash"`
	MediaIncluded     bool   `json:"mediaIncluded"`
}

const (
	historyEntryName      = "monitory-evidence-history.jsonl"
	mediaIndexEntryName   = "monitory-media-index.jsonl"
	maxEvidenceFileBytes  = int64(128 << 20)
	maxArchiveFileBytes   = int64(8 << 30)
	maxArchiveRecordBytes = 256 << 20
	maxMediaFileBytes     = int64(512 << 20)
	maxReportedFailures   = 25
	maxTimestampClockLead = 5 * time.Minute
	captureTimeWindow     = 15 * time.Minute
)

type mediaIndexHeader struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	MediaCount int    `json:"mediaCount"`
}

type mediaIndexRecord struct {
	Hash     string `json:"hash"`
	MimeType string `json:"mimeType"`
	Size     int64  `json:"size"`
	Path     string `json:"path"`
}

// The current Monitory public signing-key fingerprint is pinned here so a
// verifier built directly from the reviewed source has the same trust root as
// an official release. Release builds may replace it with:
// -ldflags "-X main.trustedMonitoryKeyFingerprints=<sha256>[,<sha256>...]"
// Multiple values support deliberate key rotation and old evidence histories.
const legacyMonitoryKeyFingerprint = "0119a1654ac41bb7f73978bed8d272cd7eea68b296429d398bd7f95a23836bdf"

var trustedMonitoryKeyFingerprints = "4fa44649f6091cadd922b1911b644a18d5e35b4cd323f6c218c47bb65959d6ac"

func trustedMonitoryKeys() map[string]bool {
	values := legacyMonitoryKeyFingerprint + "," + trustedMonitoryKeyFingerprints
	if runtimeValue := os.Getenv("MONITORY_TRUSTED_SIGNING_KEY_FINGERPRINTS"); runtimeValue != "" {
		if values != "" {
			values += ","
		}
		values += runtimeValue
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

func evidenceSignatureAlgorithm(version int) string {
	if version == 2 {
		return "ml-dsa-65"
	}
	return "ed25519"
}

func signatureLabel(version int) string {
	if version == 2 {
		return "ML-DSA-65 (post-quantum)"
	}
	return "Ed25519 (legacy)"
}

func verifyMLDSA65(publicDER, digest, signed []byte) bool {
	var spki struct {
		Algorithm algorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(publicDER, &spki)
	oidMLDSA65 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	if err != nil || len(rest) != 0 || !spki.Algorithm.Algorithm.Equal(oidMLDSA65) ||
		len(spki.Algorithm.Parameters.FullBytes) != 0 || spki.PublicKey.BitLength != mldsa65.PublicKeySize*8 ||
		len(signed) != mldsa65.SignatureSize {
		return false
	}
	var key mldsa65.PublicKey
	return key.UnmarshalBinary(spki.PublicKey.Bytes) == nil && mldsa65.Verify(&key, digest, nil, signed)
}

func verifyMonitorySignature(value *signature, digest []byte, version int) string {
	if value == nil {
		return "This record does not include a Monitory signature"
	}
	if value.Algorithm != evidenceSignatureAlgorithm(version) {
		return "The evidence version requires " + signatureLabel(version)
	}
	pubDER, publicKeyErr := base64.StdEncoding.DecodeString(value.PublicKey)
	signed, signatureErr := base64.StdEncoding.DecodeString(value.Value)
	if publicKeyErr != nil || signatureErr != nil {
		return "The digital signature is invalid"
	}
	fingerprint := hex.EncodeToString(sum(pubDER))
	if value.KeyFingerprint == "" || !strings.EqualFold(value.KeyFingerprint, fingerprint) {
		return "The signature key fingerprint is missing or does not match its public key"
	}
	trusted := trustedMonitoryKeys()
	if !trusted[fingerprint] {
		return "The signature key is not a trusted Monitory key"
	}
	if version == 2 {
		if !verifyMLDSA65(pubDER, digest, signed) {
			return "The ML-DSA-65 signature is invalid"
		}
		return ""
	}
	key, err := x509.ParsePKIXPublicKey(pubDER)
	publicKey, ok := key.(ed25519.PublicKey)
	if err != nil || !ok || !ed25519.Verify(publicKey, digest, signed) {
		return "The Ed25519 signature is invalid"
	}
	return ""
}

func evidenceTimestampImprint(p pack, digest []byte) []byte {
	if p.Version == 1 || p.Record.Signature == nil {
		return digest
	}
	key, _ := base64.StdEncoding.DecodeString(p.Record.Signature.PublicKey)
	signed, _ := base64.StdEncoding.DecodeString(p.Record.Signature.Value)
	imprint := sha256.New()
	imprint.Write([]byte("monitory-evidence-timestamp-v2\x00"))
	imprint.Write(digest)
	imprint.Write(sum(key))
	imprint.Write(sum(signed))
	return imprint.Sum(nil)
}

func captureTimeRelation(capturedAt string, timestampTime time.Time) (string, string) {
	captured, err := time.Parse(time.RFC3339Nano, capturedAt)
	if err != nil {
		return "fail", "The signed capturedAt value is not a valid RFC 3339 timestamp"
	}
	delay := timestampTime.Sub(captured)
	if delay < -maxTimestampClockLead {
		return "fail", fmt.Sprintf("The independent timestamp is %s before capturedAt, which is not chronologically credible", (-delay).Round(time.Second))
	}
	if delay < 0 {
		return "pass", fmt.Sprintf("The authority timestamp is %s before capturedAt, within the allowed five-minute clock tolerance. It confirms when this signed capture-time claim existed, but the authority did not observe the monitored source", (-delay).Round(time.Second))
	}
	if delay <= captureTimeWindow {
		return "pass", fmt.Sprintf("The authority timestamp is %s after capturedAt. It independently confirms that this signed capture-time claim existed by then, but the authority did not observe the monitored source", delay.Round(time.Second))
	}
	return "warn", fmt.Sprintf("The timestamp receipt is valid, but it was issued %s after capturedAt. It proves the signed evidence existed by the authority time, but the delay is too long to independently support the claimed capture time", delay.Round(time.Second))
}

func sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func isSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && value == strings.ToLower(value)
}

func collectBlobHashes(value any, hashes map[string]bool) {
	switch typed := value.(type) {
	case string:
		if strings.HasPrefix(typed, "blob:") {
			hash := strings.TrimPrefix(typed, "blob:")
			if isSHA256(hash) {
				hashes[hash] = true
			}
		}
	case []any:
		for _, item := range typed {
			collectBlobHashes(item, hashes)
		}
	case map[string]any:
		for _, item := range typed {
			collectBlobHashes(item, hashes)
		}
	}
}

func scanMediaHashes(scan scanRecord) []string {
	hashes := make(map[string]bool)
	collectBlobHashes(scan.State, hashes)
	collectBlobHashes(scan.ChangedFields, hashes)
	collectBlobHashes(scan.Items, hashes)
	values := make([]string, 0, len(hashes))
	for hash := range hashes {
		values = append(values, hash)
	}
	sort.Strings(values)
	return values
}

func add(out *result, name, status, detail string) {
	out.Checks = append(out.Checks, check{Name: name, Status: status, Detail: detail})
	if status == "fail" {
		out.Valid = false
	}
}

func verify(data []byte) result {
	out := result{Valid: true}
	var p pack
	if json.Unmarshal(data, &p) != nil || p.Format != "monitory-evidence" || (p.Version != 1 && p.Version != 2) {
		add(&out, "File format", "fail", "This is not a supported Monitory evidence file")
		return out
	}
	add(&out, "File format", "pass", "This is a supported Monitory evidence file and its records can be read by the verifier")

	mh := sum([]byte(p.Record.Manifest))
	if hex.EncodeToString(mh) == p.Record.ManifestHash {
		add(&out, "Manifest", "pass", "The record summary matches its stored fingerprint; changing its scanner, capture time or data reference would break this check")
	} else {
		add(&out, "Manifest", "fail", "The manifest was changed")
	}
	manifestReadable := json.Unmarshal([]byte(p.Record.Manifest), &out.Manifest) == nil
	if !manifestReadable {
		add(&out, "Manifest data", "fail", "The manifest cannot be read")
	} else if out.Manifest.Version != p.Version {
		add(&out, "Manifest data", "fail", "The signed manifest version does not match the evidence file version")
	} else if _, err := time.Parse(time.RFC3339Nano, out.Manifest.CapturedAt); err != nil {
		add(&out, "Capture time", "fail", "The signed capturedAt value is not a valid RFC 3339 timestamp")
	}

	zipped, err := base64.StdEncoding.DecodeString(p.Record.Payload)
	if err != nil {
		add(&out, "Payload", "fail", "The payload is not valid base64")
		return out
	}
	zr, err := gzip.NewReader(bytes.NewReader(zipped))
	if err != nil {
		add(&out, "Payload", "fail", "The payload is not valid gzip data")
		return out
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 128<<20))
	zr.Close()
	if err != nil {
		add(&out, "Payload", "fail", "The payload could not be read")
		return out
	}
	if hex.EncodeToString(sum(raw)) == out.Manifest.PayloadHash {
		add(&out, "Scan payload", "pass", "The scan values produce the exact fingerprint recorded in the manifest, so the supplied contents have not been edited")
	} else {
		add(&out, "Scan payload", "fail", "The captured data was changed")
	}
	if json.Unmarshal(raw, &out.Scan) != nil {
		add(&out, "Scan data", "fail", "The captured data cannot be read")
	} else if out.Scan.Scan.ID != out.Manifest.ResultID ||
		out.Scan.Scanner.ID != out.Manifest.ScannerID ||
		out.Scan.Scanner.Module != out.Manifest.Module ||
		out.Scan.Scan.CapturedAt != out.Manifest.CapturedAt {
		out.Scanner = out.Scan.Scanner
		add(&out, "Scan binding", "fail", "The scanner, result or capture time does not match the signed manifest")
	} else {
		out.Scanner = out.Scan.Scanner
		add(&out, "Scan binding", "pass", "The scanner ID, platform, result ID and capture time all belong to this evidence record")
	}

	if detail := verifyMonitorySignature(p.Record.Signature, mh, p.Version); detail != "" {
		add(&out, "Monitory signature", "fail", detail)
	} else {
		add(&out, "Monitory signature", "pass", "Monitory's "+signatureLabel(p.Version)+" signature is valid and matches a pinned public key")
	}

	if p.Timestamp == nil {
		add(&out, "Independent timestamp", "warn", "No timestamp information is attached. The scan contents and Monitory signature still pass, but no outside authority confirms when this proof existed")
		return out
	}
	out.Timestamp = p.Timestamp
	var requestOK, receiptOK bool
	var timestampTime time.Time
	var timestampErr error
	if p.Timestamp.Request != nil {
		request, err := base64.StdEncoding.DecodeString(*p.Timestamp.Request)
		requestOK = err == nil
		if requestOK && p.Timestamp.Receipt != nil {
			receipt, decodeErr := base64.StdEncoding.DecodeString(*p.Timestamp.Receipt)
			if decodeErr == nil {
				timestampTime, _, timestampErr = verifyRFC3161(request, receipt, evidenceTimestampImprint(p, mh))
				receiptOK = timestampErr == nil
			}
		}
	}
	if p.Timestamp.Status == "timestamped" && requestOK && receiptOK {
		add(&out, "Timestamp receipt", "pass", fmt.Sprintf("An independent timestamp authority signed this exact evidence proof at %s. Its signature, certificate, evidence fingerprint and unique request code all match. The authority received only the fingerprint, not the scan contents", timestampTime.UTC().Format("2 Jan 2006 at 15:04:05 UTC")))
		status, detail := captureTimeRelation(out.Manifest.CapturedAt, timestampTime)
		add(&out, "Capture time relation", status, detail)
	} else if p.Timestamp.Status == "timestamped" {
		detail := "The RFC 3161 signature, certificate, nonce or submitted hash is invalid"
		if timestampErr != nil {
			detail += ": " + timestampErr.Error()
		}
		add(&out, "Timestamp receipt", "fail", detail)
	} else {
		switch p.Timestamp.Status {
		case "retry":
			add(&out, "Timestamp receipt", "warn", "The timestamp authority request did not complete and is scheduled to retry. The scan contents and Monitory signature still pass; independent proof of when the scan existed remains unavailable until a valid receipt is returned")
		case "pending":
			add(&out, "Timestamp receipt", "warn", "The timestamp request is still waiting to complete. The scan contents and Monitory signature still pass; independent proof of when the scan existed is not available yet")
		default:
			add(&out, "Timestamp receipt", "warn", "The evidence has no completed timestamp receipt. The scan contents and Monitory signature still pass; independent proof of when the scan existed is not available yet")
		}
	}
	return out
}

func statusFor(checks []check, name string) string {
	for _, item := range checks {
		if item.Name == name {
			return item.Status
		}
	}
	return ""
}

func appendFailure(out *result, detail string) {
	if len(out.Failures) < maxReportedFailures {
		out.Failures = append(out.Failures, detail)
	}
}

func readHistoryCommitment(header historyHeader) (historyCommitmentManifest, string) {
	var manifest historyCommitmentManifest
	if header.Commitment == nil {
		return manifest, "The archive has no signed history boundary, so removal of records from the end cannot be ruled out"
	}
	digest := sum([]byte(header.Commitment.Manifest))
	if !strings.EqualFold(hex.EncodeToString(digest), header.Commitment.ManifestHash) {
		return manifest, "The signed history boundary manifest was changed"
	}
	if json.Unmarshal([]byte(header.Commitment.Manifest), &manifest) != nil ||
		manifest.Format != "monitory-evidence-history-commitment" || (manifest.Version != 1 && manifest.Version != 2) {
		return manifest, "The signed history boundary cannot be read"
	}
	if detail := verifyMonitorySignature(header.Commitment.Signature, digest, manifest.Version); detail != "" {
		return manifest, "The signed history boundary is invalid: " + detail
	}
	if manifest.RecordCount < 1 || manifest.FirstSequence < 1 || manifest.LastSequence < manifest.FirstSequence ||
		!isSHA256(manifest.FirstManifestHash) || !isSHA256(manifest.LastManifestHash) {
		return manifest, "The signed history boundary contains invalid record limits"
	}
	if _, err := time.Parse(time.RFC3339Nano, manifest.ExportedAt); err != nil {
		return manifest, "The signed history boundary has an invalid export time"
	}
	if manifest.ScannerID != header.Scanner.ID || manifest.Module != header.Scanner.Module ||
		manifest.ExportedAt != header.ExportedAt || manifest.RecordCount != header.RecordCount ||
		manifest.MediaIncluded != header.MediaIncluded {
		return manifest, "The archive header does not match its signed history boundary"
	}
	return manifest, ""
}

func verifyHistory(reader io.Reader) result {
	out := result{Valid: true, Archive: true}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), maxArchiveRecordBytes)
	if !scanner.Scan() {
		add(&out, "Archive format", "fail", "The evidence archive is empty")
		return out
	}

	var header historyHeader
	if json.Unmarshal(scanner.Bytes(), &header) != nil || header.Format != "monitory-evidence-history" || (header.Version != 1 && header.Version != 2) {
		add(&out, "Archive format", "fail", "This is not a supported Monitory evidence history")
		return out
	}
	out.ScannerID = header.Scanner.ID
	out.Module = header.Scanner.Module
	out.MediaIncluded = header.MediaIncluded
	out.Scanner = scannerIdentity{ID: header.Scanner.ID, Module: header.Scanner.Module, Target: header.Scanner.Target}
	add(&out, "Archive format", "pass", "This is a supported Monitory evidence history and its records can be checked one by one")
	committedBoundary, boundaryFailure := readHistoryCommitment(header)

	recordsOK := true
	chainOK := true
	signaturesOK := true
	timestamped := 0
	timestampNotes := 0
	timestampWaiting := 0
	timestampRetrying := 0
	timestampUnavailable := 0
	captureTimeNotes := 0
	captureTimeFailures := 0
	previousHash := ""
	expectedSequence := 1
	firstSequence := 0
	firstManifestHash := ""
	lastSequence := 0
	lastManifestHash := ""
	expectedMedia := make(map[string]bool)

	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		out.RecordCount++
		var p pack
		if json.Unmarshal(line, &p) != nil {
			recordsOK = false
			chainOK = false
			appendFailure(&out, fmt.Sprintf("Record %d is not valid JSON", out.RecordCount))
			out.Records = append(out.Records, recordResult{
				Valid:  false,
				Checks: []check{{Name: "Record format", Status: "fail", Detail: "This record is not valid JSON"}},
			})
			continue
		}

		one := verify(line)
		recordChainOK := true
		if !one.Valid {
			recordsOK = false
			appendFailure(&out, fmt.Sprintf("Record %d failed an integrity check", out.RecordCount))
		}
		if out.RecordCount == 1 {
			out.FirstCapturedAt = one.Manifest.CapturedAt
			out.Scanner = one.Scan.Scanner
		}
		out.LastCapturedAt = one.Manifest.CapturedAt
		for _, hash := range scanMediaHashes(one.Scan.Scan) {
			expectedMedia[hash] = true
		}

		manifestHash := hex.EncodeToString(sum([]byte(p.Record.Manifest)))
		if out.RecordCount == 1 {
			firstSequence = one.Manifest.Sequence
			firstManifestHash = manifestHash
		}
		lastSequence = one.Manifest.Sequence
		lastManifestHash = manifestHash
		if one.Manifest.Sequence != expectedSequence {
			chainOK = false
			recordChainOK = false
			appendFailure(&out, fmt.Sprintf("Expected sequence %d but found %d", expectedSequence, one.Manifest.Sequence))
		}
		if expectedSequence == 1 {
			if one.Manifest.PreviousManifestHash != nil {
				chainOK = false
				recordChainOK = false
				appendFailure(&out, "The first record unexpectedly references an earlier manifest")
			}
		} else if one.Manifest.PreviousManifestHash == nil || *one.Manifest.PreviousManifestHash != previousHash {
			chainOK = false
			recordChainOK = false
			appendFailure(&out, fmt.Sprintf("Record %d does not link to the previous record", one.Manifest.Sequence))
		}
		if one.Manifest.ScannerID != header.Scanner.ID || one.Manifest.Module != header.Scanner.Module {
			chainOK = false
			recordChainOK = false
			appendFailure(&out, fmt.Sprintf("Record %d belongs to a different scanner", one.Manifest.Sequence))
		}
		previousHash = manifestHash
		expectedSequence = one.Manifest.Sequence + 1

		if statusFor(one.Checks, "Monitory signature") != "pass" {
			signaturesOK = false
		}

		if p.Timestamp == nil {
			timestampNotes++
			timestampUnavailable++
		} else {
			switch statusFor(one.Checks, "Timestamp receipt") {
			case "pass":
				timestamped++
			case "warn", "":
				timestampNotes++
				switch p.Timestamp.Status {
				case "retry":
					timestampRetrying++
				case "pending":
					timestampWaiting++
				default:
					timestampUnavailable++
				}
			}
		}
		switch statusFor(one.Checks, "Capture time relation") {
		case "warn":
			captureTimeNotes++
		case "fail":
			captureTimeFailures++
		}

		recordChecks := append([]check(nil), one.Checks...)
		if recordChainOK {
			recordChecks = append(recordChecks, check{Name: "History link", Status: "pass", Detail: "This record links to the preceding supplied scan and appears in the expected scanner sequence"})
		} else {
			recordChecks = append(recordChecks, check{Name: "History link", Status: "fail", Detail: "This record is not in the expected scanner sequence"})
		}
		out.Records = append(out.Records, recordResult{
			Valid:    one.Valid && recordChainOK,
			Manifest: one.Manifest,
			Scanner:  one.Scan.Scanner,
			Scan:     one.Scan.Scan,
			Checks:   recordChecks,
		})
	}

	if err := scanner.Err(); err != nil {
		add(&out, "Archive reading", "fail", "The archive contains an unreadable or oversized evidence record")
		return out
	}
	if out.RecordCount == 0 {
		recordsOK = false
	}
	if out.RecordCount != header.RecordCount {
		recordsOK = false
		appendFailure(&out, fmt.Sprintf("Archive declares %d records but contains %d", header.RecordCount, out.RecordCount))
	}
	out.expectedMedia = make([]string, 0, len(expectedMedia))
	for hash := range expectedMedia {
		out.expectedMedia = append(out.expectedMedia, hash)
	}
	sort.Strings(out.expectedMedia)
	out.MediaExpected = len(out.expectedMedia)
	if recordsOK {
		add(&out, "Evidence records", "pass", fmt.Sprintf("All %d supplied records were opened and checked individually; their recorded scan values match their evidence", out.RecordCount))
	} else {
		add(&out, "Evidence records", "fail", "One or more records are missing, unreadable or invalid")
	}
	if chainOK {
		add(&out, "History links", "pass", fmt.Sprintf("All %d supplied records link continuously in sequence; editing, inserting or reordering a supplied record would break a signed link", out.RecordCount))
	} else {
		add(&out, "History links", "fail", "The record sequence or a link between supplied records is broken")
	}
	if boundaryFailure == "" {
		if committedBoundary.FirstSequence != firstSequence || committedBoundary.FirstManifestHash != firstManifestHash ||
			committedBoundary.LastSequence != lastSequence || committedBoundary.LastManifestHash != lastManifestHash ||
			committedBoundary.RecordCount != out.RecordCount {
			boundaryFailure = "The supplied first record, last record or record count does not match the signed history boundary"
		}
	}
	if boundaryFailure != "" {
		appendFailure(&out, boundaryFailure)
		add(&out, "Signed history boundary", "fail", boundaryFailure)
	} else {
		add(&out, "Signed history boundary", "pass", fmt.Sprintf("Monitory signed this export using %s as records %d through %d with %d records. Removing records from either end or changing the declared count breaks this check", signatureLabel(committedBoundary.Version), firstSequence, lastSequence, out.RecordCount))
	}
	if timestampNotes > 0 {
		reasons := make([]string, 0, 4)
		if timestampRetrying > 0 {
			reasons = append(reasons, fmt.Sprintf("%d are retrying because the timestamp authority did not complete the request.", timestampRetrying))
		}
		if timestampWaiting > 0 {
			reasons = append(reasons, fmt.Sprintf("%d are still waiting for a timestamp receipt.", timestampWaiting))
		}
		if timestampUnavailable > 0 {
			reasons = append(reasons, fmt.Sprintf("%d do not include a signed reason for the missing receipt.", timestampUnavailable))
		}
		add(&out, "Independent timestamps", "warn", fmt.Sprintf("%d supplied records have no completed independent timestamp. %s Those scans are marked in the list below. Their contents, Monitory signatures and history links still passed, but the verifier cannot independently confirm when those scans existed", timestampNotes, strings.Join(reasons, " ")))
	} else if timestamped > 0 {
		add(&out, "Independent timestamps", "pass", fmt.Sprintf("All %d supplied records have timestamp receipts whose authority signature, certificate and evidence fingerprint were verified", timestamped))
	}
	if captureTimeFailures > 0 {
		add(&out, "Capture time relation", "fail", fmt.Sprintf("%d records have an independent timestamp that is materially earlier than their signed capturedAt value", captureTimeFailures))
	} else if captureTimeNotes > 0 {
		add(&out, "Capture time relation", "warn", fmt.Sprintf("%d records were timestamped more than fifteen minutes after capturedAt. Their receipts prove existence by the later authority time but do not independently support the claimed capture time", captureTimeNotes))
	} else if timestamped > 0 {
		add(&out, "Capture time relation", "pass", fmt.Sprintf("All %d completed authority timestamps are chronologically consistent with their signed capturedAt values and were issued within fifteen minutes", timestamped))
	}
	if !signaturesOK {
		add(&out, "Monitory signatures", "fail", "One or more records do not have a valid signature from a trusted Monitory key")
	} else if out.RecordCount > 0 {
		add(&out, "Monitory signatures", "pass", fmt.Sprintf("All %d supplied records have valid digital signatures from a Monitory public key pinned in this verifier", out.RecordCount))
	}
	return out
}

func verifyPath(path string) result {
	file, err := os.Open(path)
	if err != nil {
		out := result{Valid: false}
		add(&out, "File", "fail", "The evidence file could not be opened")
		return out
	}
	var magic [4]byte
	_, _ = io.ReadFull(file, magic[:])
	_ = file.Close()
	if bytes.Equal(magic[:], []byte{'P', 'K', 0x03, 0x04}) {
		return verifyArchivePath(path)
	}
	if isRawHistoryPath(path) {
		return verifyRawHistoryPath(path)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxEvidenceFileBytes {
		out := result{Valid: false}
		add(&out, "File", "fail", "The evidence file is too large")
		return out
	}
	data, err := os.ReadFile(path)
	if err != nil {
		out := result{Valid: false}
		add(&out, "File", "fail", "The evidence file could not be read")
		return out
	}
	return verify(data)
}

func isRawHistoryPath(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4<<10), 1<<20)
	if !scanner.Scan() {
		return false
	}
	var header historyHeader
	return json.Unmarshal(scanner.Bytes(), &header) == nil &&
		header.Format == "monitory-evidence-history" && (header.Version == 1 || header.Version == 2)
}

func verifyRawHistoryPath(path string) result {
	out := result{Valid: false, Archive: true}
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxArchiveFileBytes {
		add(&out, "Archive size", "fail", "The evidence history is too large")
		return out
	}
	file, err := os.Open(path)
	if err != nil {
		add(&out, "Archive format", "fail", "The evidence history could not be opened")
		return out
	}
	defer file.Close()
	return verifyHistory(io.LimitReader(file, maxArchiveFileBytes+1))
}

func parseMediaIndex(entry *zip.File) (mediaIndexHeader, map[string]mediaIndexRecord, error) {
	if entry.UncompressedSize64 > uint64(maxArchiveRecordBytes) {
		return mediaIndexHeader{}, nil, fmt.Errorf("the media index is too large")
	}
	reader, err := entry.Open()
	if err != nil {
		return mediaIndexHeader{}, nil, err
	}
	defer reader.Close()
	scanner := bufio.NewScanner(io.LimitReader(reader, int64(maxArchiveRecordBytes)+1))
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	if !scanner.Scan() {
		return mediaIndexHeader{}, nil, fmt.Errorf("the media index is empty")
	}
	var header mediaIndexHeader
	if json.Unmarshal(scanner.Bytes(), &header) != nil || header.Format != "monitory-media-index" || header.Version != 1 {
		return mediaIndexHeader{}, nil, fmt.Errorf("the media index format is invalid")
	}
	records := make(map[string]mediaIndexRecord)
	for scanner.Scan() {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var record mediaIndexRecord
		if json.Unmarshal(scanner.Bytes(), &record) != nil || !isSHA256(record.Hash) || record.Size < 0 || !strings.HasPrefix(record.Path, "media/") {
			return mediaIndexHeader{}, nil, fmt.Errorf("the media index contains an invalid record")
		}
		name := strings.TrimPrefix(record.Path, "media/")
		if strings.Contains(name, "/") || !strings.HasPrefix(name, record.Hash+".") {
			return mediaIndexHeader{}, nil, fmt.Errorf("the media index contains an unsafe filename")
		}
		if _, exists := records[record.Path]; exists {
			return mediaIndexHeader{}, nil, fmt.Errorf("the media index contains a duplicate path")
		}
		records[record.Path] = record
	}
	if err := scanner.Err(); err != nil {
		return mediaIndexHeader{}, nil, err
	}
	if header.MediaCount != len(records) {
		return mediaIndexHeader{}, nil, fmt.Errorf("the media index count does not match its records")
	}
	return header, records, nil
}

func verifyArchiveMedia(files []*zip.File, out *result) {
	var indexEntry *zip.File
	fileByPath := make(map[string]*zip.File)
	for _, entry := range files {
		if entry.Name == mediaIndexEntryName {
			indexEntry = entry
		}
		if strings.HasPrefix(entry.Name, "media/") && !strings.HasSuffix(entry.Name, "/") {
			fileByPath[entry.Name] = entry
		}
	}

	if indexEntry == nil {
		if out.MediaIncluded {
			add(out, "Media files", "fail", "The archive declares included media but its media index is missing")
		} else if out.MediaExpected > 0 {
			add(out, "Media files", "warn", fmt.Sprintf("The signed scans reference %d media files, but this evidence-only archive does not include their bytes. Use the evidence and content download to verify them", out.MediaExpected))
		}
		return
	}

	_, indexed, err := parseMediaIndex(indexEntry)
	if err != nil {
		add(out, "Media files", "fail", "The included media index could not be verified: "+err.Error())
		return
	}
	out.MediaFiles = len(indexed)
	problems := false
	validHashes := make(map[string]bool)
	for path, record := range indexed {
		entry := fileByPath[path]
		if entry == nil {
			problems = true
			appendFailure(out, fmt.Sprintf("Media file %s is missing", record.Hash))
			continue
		}
		if entry.UncompressedSize64 > uint64(maxMediaFileBytes) || int64(entry.UncompressedSize64) != record.Size {
			problems = true
			appendFailure(out, fmt.Sprintf("Media file %s has an unexpected size", record.Hash))
			continue
		}
		reader, openErr := entry.Open()
		if openErr != nil {
			problems = true
			appendFailure(out, fmt.Sprintf("Media file %s could not be opened", record.Hash))
			continue
		}
		hasher := sha256.New()
		written, copyErr := io.Copy(hasher, io.LimitReader(reader, maxMediaFileBytes+1))
		_ = reader.Close()
		actual := hex.EncodeToString(hasher.Sum(nil))
		if copyErr != nil || written != record.Size || actual != record.Hash {
			problems = true
			appendFailure(out, fmt.Sprintf("Media file %s does not match its SHA-256 hash", record.Hash))
			continue
		}
		validHashes[record.Hash] = true
		out.MediaVerified++
	}
	for path := range fileByPath {
		if _, indexedFile := indexed[path]; !indexedFile {
			problems = true
			appendFailure(out, fmt.Sprintf("Media entry %s is not listed in the media index", path))
		}
	}
	missingSigned := 0
	for _, hash := range out.expectedMedia {
		if !validHashes[hash] {
			missingSigned++
			problems = true
			appendFailure(out, fmt.Sprintf("Signed media %s is missing or altered", hash))
		}
	}

	for index := range out.Records {
		hashes := scanMediaHashes(out.Records[index].Scan)
		if len(hashes) == 0 {
			continue
		}
		verified := 0
		for _, hash := range hashes {
			if validHashes[hash] {
				verified++
			}
		}
		if verified == len(hashes) {
			out.Records[index].Checks = append(out.Records[index].Checks, check{Name: "Media files", Status: "pass", Detail: fmt.Sprintf("All %d media files referenced by this signed scan match their SHA-256 hashes", verified)})
		} else {
			out.Records[index].Valid = false
			out.Records[index].Checks = append(out.Records[index].Checks, check{Name: "Media files", Status: "fail", Detail: fmt.Sprintf("%d of %d signed media files are missing or altered", len(hashes)-verified, len(hashes))})
		}
	}

	if problems {
		add(out, "Media files", "fail", fmt.Sprintf("Media verification failed. %d files were verified and %d signed media references are missing or altered", out.MediaVerified, missingSigned))
		return
	}
	add(out, "Media files", "pass", fmt.Sprintf("All %d included media files match their SHA-256 hashes, including every file referenced by the signed scans", out.MediaVerified))
	if out.MediaFiles > out.MediaExpected {
		add(out, "Media attribution", "warn", fmt.Sprintf("%d included media files are not referenced by the supplied signed scans. Their file hashes are valid, but this evidence history does not establish which scan collected them", out.MediaFiles-out.MediaExpected))
	}
}

func verifyArchivePath(path string) result {
	archive, err := zip.OpenReader(path)
	if err != nil {
		out := result{Valid: false, Archive: true}
		add(&out, "Archive format", "fail", "The ZIP archive could not be read")
		return out
	}
	defer archive.Close()
	for _, entry := range archive.File {
		if entry.Name != historyEntryName {
			continue
		}
		if entry.UncompressedSize64 > uint64(maxArchiveFileBytes) {
			out := result{Valid: false, Archive: true}
			add(&out, "Archive size", "fail", "The evidence history is too large")
			return out
		}
		reader, err := entry.Open()
		if err != nil {
			out := result{Valid: false, Archive: true}
			add(&out, "Archive format", "fail", "The evidence history could not be opened")
			return out
		}
		out := verifyHistory(io.LimitReader(reader, maxArchiveFileBytes+1))
		_ = reader.Close()
		verifyArchiveMedia(archive.File, &out)
		return out
	}
	out := result{Valid: false, Archive: true}
	add(&out, "Archive format", "fail", "The ZIP does not contain a Monitory evidence history")
	return out
}

func open(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func main() {
	if len(os.Args) == 2 {
		out := verifyPath(os.Args[1])
		_ = json.NewEncoder(os.Stdout).Encode(out)
		if !out.Valid {
			os.Exit(1)
		}
		return
	}
	mux := http.NewServeMux()
	web, _ := fs.Sub(site, "web")
	mux.Handle("/", http.FileServer(http.FS(web)))
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		temp, err := os.CreateTemp("", "monitory-evidence-*")
		if err != nil {
			http.Error(w, "could not prepare verification", http.StatusInternalServerError)
			return
		}
		path := temp.Name()
		defer os.Remove(path)
		_, err = io.Copy(temp, http.MaxBytesReader(w, r.Body, maxArchiveFileBytes))
		closeErr := temp.Close()
		if err != nil || closeErr != nil {
			http.Error(w, "file is too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(verifyPath(path))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	url := "http://" + ln.Addr().String()
	fmt.Println("Monitory Evidence Verifier")
	fmt.Println(url)
	go func() {
		time.Sleep(300 * time.Millisecond)
		open(url)
	}()
	log.Fatal(http.Serve(ln, mux))
}
