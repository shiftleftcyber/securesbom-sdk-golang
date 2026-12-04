// Copyright 2025 ShiftLeftCyber Inc and Contributors
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package securesbom

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// Key types accepted by GenerateKeyWithOptions.
const (
	// KeyTypeSigning keys sign SBOMs and digests (the default).
	KeyTypeSigning = "signing"
	// KeyTypeAttestation keys sign attestations only.
	KeyTypeAttestation = "attestation"
)

// Predicate signature modes for SignAttestation.
const (
	// PredicateSignatureNone adds no SBOM-level signature: the attestation
	// signature covers the SBOM. This is the API default.
	PredicateSignatureNone = "none"
	// PredicateSignatureEmbedded embeds an SBOM signature (CycloneDX, AI-SBOM).
	PredicateSignatureEmbedded = "embedded"
	// PredicateSignatureDetached returns a separate SBOM signature (CycloneDX, SPDX).
	PredicateSignatureDetached = "detached"
)

// Attestation media and payload types (profile securesbom-attestation-v1).
const (
	AttestationMediaType   = "application/vnd.dsse.envelope.v1+json"
	AttestationPayloadType = "application/vnd.in-toto+json"
	InTotoStatementType    = "https://in-toto.io/Statement/v1"
)

// Verification result codes returned when an attestation does not verify.
// VerifyAttestation reports these as VerifyAttestationResult{Verified: false};
// any other API error is returned as an error.
const (
	AttestationCodeInvalidEnvelope           = "invalid_envelope"
	AttestationCodeKeyMismatch               = "key_mismatch"
	AttestationCodeSignatureInvalid          = "signature_invalid"
	AttestationCodePayloadNotCanonical       = "payload_not_canonical"
	AttestationCodeInvalidStatement          = "invalid_statement"
	AttestationCodeUnsupportedPredicateType  = "unsupported_predicate_type"
	AttestationCodeSubjectMismatch           = "subject_mismatch"
	AttestationCodePredicateSignatureInvalid = "predicate_signature_invalid"
)

var attestationFailureCodes = map[string]bool{
	AttestationCodeInvalidEnvelope:           true,
	AttestationCodeKeyMismatch:               true,
	AttestationCodeSignatureInvalid:          true,
	AttestationCodePayloadNotCanonical:       true,
	AttestationCodeInvalidStatement:          true,
	AttestationCodeUnsupportedPredicateType:  true,
	AttestationCodeSubjectMismatch:           true,
	AttestationCodePredicateSignatureInvalid: true,
}

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// AttestationSubject identifies an artifact the SBOM describes.
type AttestationSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// SHA256 returns the subject's sha256 digest, or "".
func (s AttestationSubject) SHA256() string {
	return s.Digest["sha256"]
}

// NewSHA256Subject returns a subject with a lowercase hex sha256 digest.
func NewSHA256Subject(name, sha256Hex string) AttestationSubject {
	return AttestationSubject{Name: name, Digest: map[string]string{"sha256": strings.ToLower(strings.TrimSpace(sha256Hex))}}
}

// DSSESignature is one signature in a DSSE envelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope is a signed attestation: a base64 in-toto Statement plus its
// signatures. Store and distribute it exactly as returned.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// AttestationStatement is the decoded in-toto Statement inside an envelope.
type AttestationStatement struct {
	Type          string               `json:"_type"`
	Subject       []AttestationSubject `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     json.RawMessage      `json:"predicate"`
}

// DecodeStatement decodes the envelope payload. It does not verify anything.
func (e DSSEEnvelope) DecodeStatement() (*AttestationStatement, error) {
	raw, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("attestation payload is not valid base64: %w", err)
	}
	var st AttestationStatement
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("attestation payload is not a JSON statement: %w", err)
	}
	return &st, nil
}

// SignAttestationRequest is the input to SignAttestation.
type SignAttestationRequest struct {
	// KeyID must be an attestation key (KeyTypeAttestation).
	KeyID string `json:"key_id"`
	// Subject lists the artifacts the SBOM describes (1 to 64), each with a
	// lowercase hex sha256 digest. See NewSHA256Subject and SHA256File.
	Subject []AttestationSubject `json:"subject"`
	// SBOM is the unsigned CycloneDX, SPDX or AI-SBOM document: a map, a
	// json.RawMessage, []byte of JSON, or *SBOM.
	SBOM interface{} `json:"sbom"`
	// PredicateSignature is optional: "" or PredicateSignatureNone (default),
	// PredicateSignatureEmbedded or PredicateSignatureDetached.
	PredicateSignature string `json:"predicate_signature,omitempty"`
}

// PredicateSignatureInfo reports the SBOM-level signature mode. Value holds
// the detached signature in detached mode.
type PredicateSignatureInfo struct {
	Mode  string `json:"mode"`
	Value string `json:"value,omitempty"`
}

// SignAttestationResponse is the result of SignAttestation.
type SignAttestationResponse struct {
	Attestation        DSSEEnvelope           `json:"attestation"`
	MediaType          string                 `json:"media_type"`
	PredicateType      string                 `json:"predicate_type"`
	PredicateSignature PredicateSignatureInfo `json:"predicate_signature"`
	Subject            []AttestationSubject   `json:"subject"`
	KeyID              string                 `json:"key_id"`
	Algorithm          string                 `json:"algorithm"`
	// StatementSHA256 is the hex SHA-256 of the signed payload bytes.
	StatementSHA256 string `json:"statement_sha256"`
}

// VerifyAttestationRequest is the input to VerifyAttestation.
type VerifyAttestationRequest struct {
	// KeyID is the producer's attestation key. A different signer fails
	// with AttestationCodeKeyMismatch.
	KeyID string
	// Attestation is the envelope: DSSEEnvelope, *DSSEEnvelope,
	// json.RawMessage, []byte or string of JSON. A full SignAttestationResponse
	// (or its JSON) is also accepted; its envelope is used.
	Attestation interface{}
	// ExpectedSHA256 is the hex sha256 of the artifact the caller is about to
	// use, computed by the caller. Never copy it from the attestation.
	ExpectedSHA256 string
	// PredicateSignature optionally carries a detached SBOM signature.
	PredicateSignature string
}

// AttestationChecks reports each verification check: "valid", or
// "not_present" for a predicate signature that was not requested.
type AttestationChecks struct {
	Signature          string `json:"signature"`
	PayloadCanonical   string `json:"payload_canonical"`
	SubjectMatch       string `json:"subject_match"`
	PredicateSignature string `json:"predicate_signature"`
}

// VerifyAttestationResult is the result of VerifyAttestation. When Verified
// is false, Code names the first check that failed.
type VerifyAttestationResult struct {
	Verified        bool                `json:"verified"`
	Code            string              `json:"code,omitempty"`
	Message         string              `json:"message,omitempty"`
	KeyID           string              `json:"key_id,omitempty"`
	Algorithm       string              `json:"algorithm,omitempty"`
	KeyType         string              `json:"key_type,omitempty"`
	PredicateType   string              `json:"predicate_type,omitempty"`
	MatchedSubject  *AttestationSubject `json:"matched_subject,omitempty"`
	Checks          *AttestationChecks  `json:"checks,omitempty"`
	StatementSHA256 string              `json:"statement_sha256,omitempty"`
}

type verifyAttestationAPIRequest struct {
	KeyID              string            `json:"key_id"`
	Attestation        json.RawMessage   `json:"attestation"`
	ExpectedDigest     map[string]string `json:"expected_digest"`
	PredicateSignature string            `json:"predicate_signature,omitempty"`
}

// SHA256Hex returns the lowercase hex SHA-256 of everything read from r.
func SHA256Hex(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SHA256File returns the lowercase hex SHA-256 of a file, for use as an
// attestation subject digest or an expected digest.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	return SHA256Hex(f)
}

// SignAttestation signs an SBOM together with the digests of the artifacts it
// describes, returning a DSSE envelope (POST /api/v2/attestations/sign).
func (c *Client) SignAttestation(ctx context.Context, req SignAttestationRequest) (*SignAttestationResponse, error) {
	if req.KeyID == "" {
		return nil, fmt.Errorf("keyID is required")
	}
	if len(req.Subject) == 0 {
		return nil, fmt.Errorf("at least one subject is required")
	}
	for i, s := range req.Subject {
		if strings.TrimSpace(s.Name) == "" {
			return nil, fmt.Errorf("subject[%d].name is required", i)
		}
		if !sha256HexPattern.MatchString(s.SHA256()) {
			return nil, fmt.Errorf("subject[%d].digest.sha256 must be 64 lowercase hex characters", i)
		}
	}
	if req.SBOM == nil {
		return nil, fmt.Errorf("sbom is required")
	}
	switch req.PredicateSignature {
	case "", PredicateSignatureNone, PredicateSignatureEmbedded, PredicateSignatureDetached:
	default:
		return nil, fmt.Errorf("predicate signature must be %q, %q or %q", PredicateSignatureNone, PredicateSignatureEmbedded, PredicateSignatureDetached)
	}

	sbom, err := attestationJSON(req.SBOM, "sbom")
	if err != nil {
		return nil, err
	}
	body := req
	body.SBOM = sbom

	endpoint := API_VERSION_V2 + API_ENDPOINT_ATTESTATIONS + "/sign"
	resp, err := c.doRequest(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return nil, fmt.Errorf("failed to sign attestation: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var result SignAttestationResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode attestation sign response: %w", err)
	}
	return &result, nil
}

// VerifyAttestation verifies an attestation against the producer's key and
// the caller's own artifact digest (POST /api/v2/attestations/verify).
//
// A verification failure (bad signature, wrong artifact, wrong key, ...) is
// not an error: it returns a result with Verified false and Code set. Errors
// are reserved for invalid requests, authentication, missing keys and
// transport failures.
func (c *Client) VerifyAttestation(ctx context.Context, req VerifyAttestationRequest) (*VerifyAttestationResult, error) {
	if req.KeyID == "" {
		return nil, fmt.Errorf("keyID is required")
	}
	if req.Attestation == nil {
		return nil, fmt.Errorf("attestation is required")
	}
	expected := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))
	if !sha256HexPattern.MatchString(expected) {
		return nil, fmt.Errorf("expected sha256 must be 64 hex characters computed from the artifact")
	}
	envelope, err := attestationEnvelopeJSON(req.Attestation)
	if err != nil {
		return nil, err
	}

	body := verifyAttestationAPIRequest{
		KeyID:              req.KeyID,
		Attestation:        envelope,
		ExpectedDigest:     map[string]string{"sha256": expected},
		PredicateSignature: req.PredicateSignature,
	}

	endpoint := API_VERSION_V2 + API_ENDPOINT_ATTESTATIONS + "/verify"
	resp, err := c.doRequest(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest && attestationFailureCodes[apiErr.Code] {
			return &VerifyAttestationResult{
				Verified: false,
				Code:     apiErr.Code,
				Message:  apiErr.Message,
				KeyID:    req.KeyID,
			}, nil
		}
		return nil, fmt.Errorf("failed to verify attestation: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var result VerifyAttestationResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode attestation verify response: %w", err)
	}
	return &result, nil
}

// attestationJSON converts an SBOM argument to raw JSON.
func attestationJSON(v interface{}, field string) (json.RawMessage, error) {
	var raw []byte
	switch t := v.(type) {
	case json.RawMessage:
		raw = t
	case []byte:
		raw = t
	case string:
		raw = []byte(t)
	case *SBOM:
		if t == nil {
			return nil, fmt.Errorf("%s is required", field)
		}
		return attestationJSON(t.Data(), field)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("failed to encode %s: %w", field, err)
		}
		raw = b
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("%s is not valid JSON", field)
	}
	return json.RawMessage(raw), nil
}

// attestationEnvelopeJSON accepts an envelope in any supported form and
// returns the envelope JSON, unwrapping a full sign response if given one.
func attestationEnvelopeJSON(v interface{}) (json.RawMessage, error) {
	switch t := v.(type) {
	case DSSEEnvelope:
		return json.Marshal(t)
	case *DSSEEnvelope:
		if t == nil {
			return nil, fmt.Errorf("attestation is required")
		}
		return json.Marshal(t)
	case SignAttestationResponse:
		return json.Marshal(t.Attestation)
	case *SignAttestationResponse:
		if t == nil {
			return nil, fmt.Errorf("attestation is required")
		}
		return json.Marshal(t.Attestation)
	}
	raw, err := attestationJSON(v, "attestation")
	if err != nil {
		return nil, err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("attestation must be a JSON object")
	}
	if inner, ok := probe["attestation"]; ok {
		if _, hasPayload := probe["payload"]; !hasPayload {
			return inner, nil
		}
	}
	return raw, nil
}
