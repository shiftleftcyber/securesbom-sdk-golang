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
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testDigest     = "a3f5c1d2e4b6a7980f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778"
	testAttKeyID   = "18b9c0d9-947c-47cf-b1e6-ad548cdb7d85"
	testStatement  = `{"_type":"https://in-toto.io/Statement/v1","predicate":{"bomFormat":"CycloneDX"},"predicateType":"https://cyclonedx.org/bom","subject":[{"digest":{"sha256":"` + testDigest + `"},"name":"registry.example.com/app"}]}`
	testStatementH = "d1e8b6b8a6e3f1c4d0f00c7f0e7f1a9a2b0c3d4e5f60718293a4b5c6d7e8f901"
)

func testEnvelope() DSSEEnvelope {
	return DSSEEnvelope{
		PayloadType: AttestationPayloadType,
		Payload:     base64.StdEncoding.EncodeToString([]byte(testStatement)),
		Signatures:  []DSSESignature{{KeyID: testAttKeyID, Sig: "MEYCIQ=="}},
	}
}

func newMockClient(do func(req *http.Request) (*http.Response, error)) *Client {
	return &Client{
		config:     &Config{APIKey: "test-key", BaseURL: "https://api.example.com", UserAgent: UserAgent},
		httpClient: &MockHTTPClient{DoFunc: do},
	}
}

func readJSONBody(t *testing.T, req *http.Request) map[string]json.RawMessage {
	t.Helper()
	b, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("body is not JSON: %v: %s", err, b)
	}
	return m
}

func TestSignAttestation_SendsRequestAndDecodesResponse(t *testing.T) {
	var gotURL string
	var body map[string]json.RawMessage
	client := newMockClient(func(req *http.Request) (*http.Response, error) {
		gotURL = req.URL.String()
		body = readJSONBody(t, req)
		return createMockResponse(200, SignAttestationResponse{
			Attestation:        testEnvelope(),
			MediaType:          AttestationMediaType,
			PredicateType:      "https://cyclonedx.org/bom",
			PredicateSignature: PredicateSignatureInfo{Mode: PredicateSignatureNone},
			Subject:            []AttestationSubject{NewSHA256Subject("registry.example.com/app", testDigest)},
			KeyID:              testAttKeyID,
			Algorithm:          "ES256",
			StatementSHA256:    testStatementH,
		}), nil
	})

	res, err := client.SignAttestation(context.Background(), SignAttestationRequest{
		KeyID:   testAttKeyID,
		Subject: []AttestationSubject{NewSHA256Subject("registry.example.com/app", strings.ToUpper(testDigest))},
		SBOM:    map[string]interface{}{"bomFormat": "CycloneDX", "specVersion": "1.6"},
	})
	if err != nil {
		t.Fatalf("SignAttestation: %v", err)
	}
	if gotURL != "https://api.example.com/api/v2/attestations/sign" {
		t.Fatalf("URL = %q", gotURL)
	}
	if string(body["key_id"]) != `"`+testAttKeyID+`"` {
		t.Fatalf("key_id = %s", body["key_id"])
	}
	if !strings.Contains(string(body["subject"]), testDigest) {
		t.Fatalf("subject digest not lowercased/sent: %s", body["subject"])
	}
	if string(body["sbom"]) != `{"bomFormat":"CycloneDX","specVersion":"1.6"}` {
		t.Fatalf("sbom = %s", body["sbom"])
	}
	if _, ok := body["predicate_signature"]; ok {
		t.Fatalf("predicate_signature should be omitted when unset")
	}
	if res.KeyID != testAttKeyID || res.Attestation.Signatures[0].KeyID != testAttKeyID || res.PredicateSignature.Mode != PredicateSignatureNone {
		t.Fatalf("unexpected response: %+v", res)
	}
	st, err := res.Attestation.DecodeStatement()
	if err != nil {
		t.Fatalf("DecodeStatement: %v", err)
	}
	if st.Type != InTotoStatementType || st.Subject[0].SHA256() != testDigest || st.PredicateType != "https://cyclonedx.org/bom" {
		t.Fatalf("unexpected statement: %+v", st)
	}
}

func TestSignAttestation_SBOMForms(t *testing.T) {
	sbomJSON := `{"bomFormat":"CycloneDX"}`
	for name, sbom := range map[string]interface{}{
		"raw":   json.RawMessage(sbomJSON),
		"bytes": []byte(sbomJSON),
		"sbom":  NewSBOM(map[string]interface{}{"bomFormat": "CycloneDX"}),
	} {
		t.Run(name, func(t *testing.T) {
			var got json.RawMessage
			client := newMockClient(func(req *http.Request) (*http.Response, error) {
				got = readJSONBody(t, req)["sbom"]
				return createMockResponse(200, SignAttestationResponse{}), nil
			})
			_, err := client.SignAttestation(context.Background(), SignAttestationRequest{
				KeyID: testAttKeyID, Subject: []AttestationSubject{NewSHA256Subject("app", testDigest)},
				SBOM: sbom, PredicateSignature: PredicateSignatureEmbedded,
			})
			if err != nil {
				t.Fatalf("SignAttestation: %v", err)
			}
			if string(got) != sbomJSON {
				t.Fatalf("sbom = %s", got)
			}
		})
	}
}

func TestSignAttestation_ValidatesInput(t *testing.T) {
	good := SignAttestationRequest{KeyID: testAttKeyID, Subject: []AttestationSubject{NewSHA256Subject("app", testDigest)}, SBOM: map[string]string{"a": "b"}}
	cases := map[string]func(r *SignAttestationRequest){
		"no key":        func(r *SignAttestationRequest) { r.KeyID = "" },
		"no subject":    func(r *SignAttestationRequest) { r.Subject = nil },
		"no name":       func(r *SignAttestationRequest) { r.Subject = []AttestationSubject{NewSHA256Subject(" ", testDigest)} },
		"short digest":  func(r *SignAttestationRequest) { r.Subject = []AttestationSubject{NewSHA256Subject("app", "abc")} },
		"no sbom":       func(r *SignAttestationRequest) { r.SBOM = nil },
		"invalid json":  func(r *SignAttestationRequest) { r.SBOM = []byte("{nope") },
		"bad predicate": func(r *SignAttestationRequest) { r.PredicateSignature = "both" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			req := good
			mutate(&req)
			client := newMockClient(func(*http.Request) (*http.Response, error) {
				t.Fatal("no request expected")
				return nil, nil
			})
			if _, err := client.SignAttestation(context.Background(), req); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestSignAttestation_KeyPurposeMismatchIsAPIError(t *testing.T) {
	client := newMockClient(func(*http.Request) (*http.Response, error) {
		return createMockResponse(403, map[string]string{"code": "key_purpose_mismatch", "message": "key cannot sign attestations"}), nil
	})
	_, err := client.SignAttestation(context.Background(), SignAttestationRequest{
		KeyID: "signing-key", Subject: []AttestationSubject{NewSHA256Subject("app", testDigest)}, SBOM: map[string]string{"a": "b"},
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 403 || apiErr.Code != "key_purpose_mismatch" {
		t.Fatalf("expected APIError 403 key_purpose_mismatch, got %v", err)
	}
}

func TestVerifyAttestation_Verified(t *testing.T) {
	var body map[string]json.RawMessage
	var gotURL string
	client := newMockClient(func(req *http.Request) (*http.Response, error) {
		gotURL = req.URL.String()
		body = readJSONBody(t, req)
		return createMockResponse(200, map[string]interface{}{
			"verified": true, "key_id": testAttKeyID, "algorithm": "ES256", "key_type": "attestation",
			"predicate_type":   "https://cyclonedx.org/bom",
			"matched_subject":  NewSHA256Subject("registry.example.com/app", testDigest),
			"checks":           AttestationChecks{"valid", "valid", "valid", "not_present"},
			"statement_sha256": testStatementH,
		}), nil
	})

	res, err := client.VerifyAttestation(context.Background(), VerifyAttestationRequest{
		KeyID: testAttKeyID, Attestation: testEnvelope(), ExpectedSHA256: " " + strings.ToUpper(testDigest) + " ",
	})
	if err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}
	if gotURL != "https://api.example.com/api/v2/attestations/verify" {
		t.Fatalf("URL = %q", gotURL)
	}
	if string(body["expected_digest"]) != `{"sha256":"`+testDigest+`"}` {
		t.Fatalf("expected_digest = %s", body["expected_digest"])
	}
	var env DSSEEnvelope
	if err := json.Unmarshal(body["attestation"], &env); err != nil || env.Payload != testEnvelope().Payload {
		t.Fatalf("attestation not sent as an object: %s", body["attestation"])
	}
	if !res.Verified || res.KeyType != "attestation" || res.Checks.PredicateSignature != "not_present" || res.MatchedSubject.SHA256() != testDigest || res.Code != "" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestVerifyAttestation_AcceptsEnvelopeForms(t *testing.T) {
	env := testEnvelope()
	envJSON, _ := json.Marshal(env)
	signResp, _ := json.Marshal(SignAttestationResponse{Attestation: env, KeyID: testAttKeyID})
	forms := map[string]interface{}{
		"struct":            env,
		"pointer":           &env,
		"raw":               json.RawMessage(envJSON),
		"string":            string(envJSON),
		"sign response":     SignAttestationResponse{Attestation: env},
		"sign response ptr": &SignAttestationResponse{Attestation: env},
		"sign response raw": signResp,
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			var got DSSEEnvelope
			client := newMockClient(func(req *http.Request) (*http.Response, error) {
				_ = json.Unmarshal(readJSONBody(t, req)["attestation"], &got)
				return createMockResponse(200, map[string]bool{"verified": true}), nil
			})
			if _, err := client.VerifyAttestation(context.Background(), VerifyAttestationRequest{KeyID: testAttKeyID, Attestation: form, ExpectedSHA256: testDigest}); err != nil {
				t.Fatalf("VerifyAttestation: %v", err)
			}
			if got.Payload != env.Payload || got.PayloadType != AttestationPayloadType {
				t.Fatalf("envelope not forwarded: %+v", got)
			}
		})
	}
}

func TestVerifyAttestation_FailureCodesAreResults(t *testing.T) {
	for _, code := range []string{"subject_mismatch", "signature_invalid", "key_mismatch", "payload_not_canonical", "invalid_envelope", "predicate_signature_invalid"} {
		t.Run(code, func(t *testing.T) {
			client := newMockClient(func(*http.Request) (*http.Response, error) {
				return createMockResponse(400, map[string]string{"code": code, "message": "verification failed"}), nil
			})
			res, err := client.VerifyAttestation(context.Background(), VerifyAttestationRequest{KeyID: testAttKeyID, Attestation: testEnvelope(), ExpectedSHA256: testDigest})
			if err != nil {
				t.Fatalf("expected a result, got error %v", err)
			}
			if res.Verified || res.Code != code || res.Message != "verification failed" || res.KeyID != testAttKeyID {
				t.Fatalf("unexpected result: %+v", res)
			}
		})
	}
}

func TestVerifyAttestation_RequestErrorsAreErrors(t *testing.T) {
	cases := map[string]*http.Response{
		"invalid body": createMockResponse(400, map[string]string{"code": "invalid_body", "message": "bad"}),
		"missing key":  createMockResponse(404, map[string]string{"code": "key_not_found", "message": "Key not found"}),
		"unauthorized": createMockResponse(401, map[string]string{"message": "unauthorized"}),
		"server error": createMockResponse(500, map[string]string{"code": "internal_error", "message": "boom"}),
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			client := newMockClient(func(*http.Request) (*http.Response, error) { return resp, nil })
			res, err := client.VerifyAttestation(context.Background(), VerifyAttestationRequest{KeyID: testAttKeyID, Attestation: testEnvelope(), ExpectedSHA256: testDigest})
			if err == nil {
				t.Fatalf("expected error, got %+v", res)
			}
		})
	}
}

func TestVerifyAttestation_ValidatesInput(t *testing.T) {
	cases := map[string]VerifyAttestationRequest{
		"no key":           {Attestation: testEnvelope(), ExpectedSHA256: testDigest},
		"no attestation":   {KeyID: testAttKeyID, ExpectedSHA256: testDigest},
		"no digest":        {KeyID: testAttKeyID, Attestation: testEnvelope()},
		"bad digest":       {KeyID: testAttKeyID, Attestation: testEnvelope(), ExpectedSHA256: "sha256:" + testDigest},
		"not json":         {KeyID: testAttKeyID, Attestation: "nope", ExpectedSHA256: testDigest},
		"json not object":  {KeyID: testAttKeyID, Attestation: `"quoted"`, ExpectedSHA256: testDigest},
		"nil envelope ptr": {KeyID: testAttKeyID, Attestation: (*DSSEEnvelope)(nil), ExpectedSHA256: testDigest},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			client := newMockClient(func(*http.Request) (*http.Response, error) {
				t.Fatal("no request expected")
				return nil, nil
			})
			if _, err := client.VerifyAttestation(context.Background(), req); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestSHA256File(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact.bin")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SHA256File(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("SHA256File = %s", got)
	}
	if _, err := SHA256File(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestDecodeStatement_Errors(t *testing.T) {
	if _, err := (DSSEEnvelope{Payload: "%%%"}).DecodeStatement(); err == nil {
		t.Fatal("expected base64 error")
	}
	if _, err := (DSSEEnvelope{Payload: base64.StdEncoding.EncodeToString([]byte("nope"))}).DecodeStatement(); err == nil {
		t.Fatal("expected JSON error")
	}
}

func TestGenerateKeyWithOptions(t *testing.T) {
	var body map[string]json.RawMessage
	client := newMockClient(func(req *http.Request) (*http.Response, error) {
		body = readJSONBody(t, req)
		return createMockResponse(201, map[string]interface{}{
			"id": "new-key", "created_at": time.Now(), "algorithm": "ES256", "key_type": "attestation", "public_key": "pem",
		}), nil
	})
	res, err := client.GenerateKeyWithOptions(context.Background(), GenerateKeyOptions{KeyType: KeyTypeAttestation})
	if err != nil {
		t.Fatalf("GenerateKeyWithOptions: %v", err)
	}
	if string(body["key_type"]) != `"attestation"` || body["backend"] != nil || body["protection_level"] != nil {
		t.Fatalf("unexpected request body: %v", body)
	}
	if res.KeyType != KeyTypeAttestation || res.ID != "new-key" {
		t.Fatalf("unexpected response: %+v", res)
	}

	if _, err := client.GenerateKeyWithOptions(context.Background(), GenerateKeyOptions{KeyType: "demo"}); err == nil {
		t.Fatal("expected error for unsupported key type")
	}
}

func TestRetryingClient_AttestationMethods(t *testing.T) {
	calls := 0
	base := newMockClient(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return createMockResponse(503, map[string]string{"message": "unavailable"}), nil
		}
		return createMockResponse(200, map[string]interface{}{"verified": true}), nil
	})
	rc := WithRetryingClient(base, RetryConfig{MaxAttempts: 2, InitialWait: time.Millisecond, MaxWait: time.Millisecond, Multiplier: 1})
	res, err := rc.VerifyAttestation(context.Background(), VerifyAttestationRequest{KeyID: testAttKeyID, Attestation: testEnvelope(), ExpectedSHA256: testDigest})
	if err != nil || !res.Verified || calls != 2 {
		t.Fatalf("res=%+v err=%v calls=%d", res, err, calls)
	}
	var _ ClientInterface = rc
	var _ ClientInterface = base
}
