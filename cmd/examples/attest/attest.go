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

// Package main demonstrates SBOM attestations with the SecureSBOM SDK: signing
// an SBOM together with the digest of the artifact it describes, and
// verifying that attestation against the artifact you actually have.
//
// Usage:
//
//	attest sign   -key-id ATT_KEY -sbom sbom.json -subject-name app.jar -artifact app.jar -output app.att.json
//	attest verify -key-id ATT_KEY -attestation app.att.json -artifact app.jar
//
// Environment variables:
//
//	SECURE_SBOM_API_KEY  - Your API key (required)
//	SECURE_SBOM_BASE_URL - Custom API endpoint (optional)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shiftleftcyber/securesbom-sdk-golang/v2/pkg/securesbom"
)

// Exit codes: 0 verified/signed, 1 not verified, 2 usage or request error.
const (
	exitOK          = 0
	exitNotVerified = 1
	exitError       = 2
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(exitError)
	}
	switch os.Args[1] {
	case "sign":
		os.Exit(runSign(os.Args[2:]))
	case "verify":
		os.Exit(runVerify(os.Args[2:]))
	case "help", "-h", "-help", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(exitError)
	}
}

type commonFlags struct {
	apiKey  *string
	baseURL *string
	timeout *time.Duration
	retries *int
	quiet   *bool
}

func addCommonFlags(fs *flag.FlagSet) commonFlags {
	return commonFlags{
		apiKey:  fs.String("api-key", "", "API key (or set SECURE_SBOM_API_KEY)"),
		baseURL: fs.String("base-url", "", "API base URL (or set SECURE_SBOM_BASE_URL)"),
		timeout: fs.Duration("timeout", 30*time.Second, "Request timeout"),
		retries: fs.Int("retries", 3, "Number of retry attempts"),
		quiet:   fs.Bool("quiet", false, "Suppress progress output"),
	}
}

func runSign(args []string) int {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyID := fs.String("key-id", "", "Attestation key ID (required)")
	sbomPath := fs.String("sbom", "", "Path to the unsigned SBOM ('-' for stdin)")
	subjectName := fs.String("subject-name", "", "Artifact name, such as an image reference or file name (required)")
	subjectDigest := fs.String("subject-digest", "", "Artifact sha256 as 64 hex characters")
	artifact := fs.String("artifact", "", "Artifact file to hash for the subject digest (instead of -subject-digest)")
	predicate := fs.String("predicate-signature", "", "Optional extra SBOM signature: none (default), embedded or detached")
	output := fs.String("output", "", "Write the attestation envelope here (default: stdout)")
	responsePath := fs.String("response", "", "Also write the full sign response (JSON) here")
	common := addCommonFlags(fs)
	_ = fs.Parse(args)

	if *keyID == "" || *subjectName == "" {
		return fail("-key-id and -subject-name are required")
	}
	digest, err := resolveDigest(*subjectDigest, *artifact)
	if err != nil {
		return fail(err.Error())
	}
	sbom, err := loadSBOM(*sbomPath)
	if err != nil {
		return fail(fmt.Sprintf("loading SBOM: %v", err))
	}
	client, err := createClient(common)
	if err != nil {
		return fail(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), *common.timeout+10*time.Second)
	defer cancel()

	progress(common, "Signing attestation for %s (sha256 %s) with key %s...\n", *subjectName, digest, *keyID)
	res, err := client.SignAttestation(ctx, securesbom.SignAttestationRequest{
		KeyID:              *keyID,
		Subject:            []securesbom.AttestationSubject{securesbom.NewSHA256Subject(*subjectName, digest)},
		SBOM:               sbom,
		PredicateSignature: *predicate,
	})
	if err != nil {
		return fail(fmt.Sprintf("signing attestation: %v", describe(err)))
	}

	if err := writeJSON(*output, res.Attestation); err != nil {
		return fail(err.Error())
	}
	if *responsePath != "" {
		if err := writeJSON(*responsePath, res); err != nil {
			return fail(err.Error())
		}
	}
	progress(common, "✓ Attestation signed\n  predicate type:   %s\n  SBOM signature:   %s\n  statement_sha256: %s\n",
		res.PredicateType, res.PredicateSignature.Mode, res.StatementSHA256)
	if res.PredicateSignature.Mode == securesbom.PredicateSignatureDetached {
		progress(common, "  Keep the detached SBOM signature (in -response) with the attestation; verify needs it.\n")
	}
	return exitOK
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	keyID := fs.String("key-id", "", "Producer's attestation key ID (required)")
	attPath := fs.String("attestation", "", "Attestation envelope or full sign response JSON ('-' for stdin)")
	expected := fs.String("expected-digest", "", "sha256 of the artifact you are about to use, 64 hex characters")
	artifact := fs.String("artifact", "", "Artifact file to hash for the expected digest (instead of -expected-digest)")
	predicate := fs.String("predicate-signature", "", "Detached SBOM signature, if the attestation used detached mode")
	format := fs.String("format", "text", "Output format: text or json")
	common := addCommonFlags(fs)
	_ = fs.Parse(args)

	if *keyID == "" || *attPath == "" {
		return fail("-key-id and -attestation are required")
	}
	if *format != "text" && *format != "json" {
		return fail("-format must be text or json")
	}
	digest, err := resolveDigest(*expected, *artifact)
	if err != nil {
		return fail(err.Error())
	}
	att, err := readInput(*attPath)
	if err != nil {
		return fail(fmt.Sprintf("reading attestation: %v", err))
	}
	client, err := createClient(common)
	if err != nil {
		return fail(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), *common.timeout+10*time.Second)
	defer cancel()

	progress(common, "Verifying attestation against sha256 %s with key %s...\n", digest, *keyID)
	res, err := client.VerifyAttestation(ctx, securesbom.VerifyAttestationRequest{
		KeyID:              *keyID,
		Attestation:        json.RawMessage(att),
		ExpectedSHA256:     digest,
		PredicateSignature: *predicate,
	})
	if err != nil {
		return fail(fmt.Sprintf("verifying attestation: %v", describe(err)))
	}

	if *format == "json" {
		_ = writeJSON("", res)
	} else {
		printVerifyText(res)
	}
	if !res.Verified {
		return exitNotVerified
	}
	return exitOK
}

// resolveDigest returns a lowercase sha256 hex digest from exactly one of a
// literal value or a file to hash.
func resolveDigest(value, artifact string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "sha256:")))
	switch {
	case value != "" && artifact != "":
		return "", errors.New("use either a digest or -artifact, not both")
	case artifact != "":
		d, err := securesbom.SHA256File(artifact)
		if err != nil {
			return "", fmt.Errorf("hashing %s: %w", artifact, err)
		}
		return d, nil
	case value == "":
		return "", errors.New("a sha256 digest or -artifact is required")
	case len(value) != 64 || strings.Trim(value, "0123456789abcdef") != "":
		return "", errors.New("the digest must be 64 hex characters (a sha256)")
	}
	return value, nil
}

func printVerifyText(res *securesbom.VerifyAttestationResult) {
	if !res.Verified {
		fmt.Printf("✗ Not verified: %s\n", res.Code)
		if res.Message != "" {
			fmt.Printf("  %s\n", res.Message)
		}
		return
	}
	fmt.Printf("✓ Verified\n")
	if res.MatchedSubject != nil {
		fmt.Printf("  artifact:            %s (sha256 %s)\n", res.MatchedSubject.Name, res.MatchedSubject.SHA256())
	}
	fmt.Printf("  key:                 %s (%s, %s)\n", res.KeyID, res.KeyType, res.Algorithm)
	fmt.Printf("  predicate type:      %s\n", res.PredicateType)
	if res.Checks != nil {
		fmt.Printf("  signature:           %s\n", res.Checks.Signature)
		fmt.Printf("  payload canonical:   %s\n", res.Checks.PayloadCanonical)
		fmt.Printf("  subject match:       %s\n", res.Checks.SubjectMatch)
		fmt.Printf("  predicate signature: %s\n", res.Checks.PredicateSignature)
	}
	fmt.Printf("  statement_sha256:    %s\n", res.StatementSHA256)
}

func describe(err error) string {
	var apiErr *securesbom.APIError
	if errors.As(err, &apiErr) && apiErr.Code != "" {
		return fmt.Sprintf("%v (code %s)", err, apiErr.Code)
	}
	return err.Error()
}

func createClient(c commonFlags) (securesbom.ClientInterface, error) {
	builder := securesbom.NewConfigBuilder().WithTimeout(*c.timeout).FromEnv()
	if *c.apiKey != "" {
		builder = builder.WithAPIKey(*c.apiKey)
	}
	if *c.baseURL != "" {
		builder = builder.WithBaseURL(*c.baseURL)
	}
	client, err := builder.BuildClient()
	if err != nil {
		return nil, fmt.Errorf("creating client: %w", err)
	}
	if *c.retries > 0 {
		return securesbom.WithRetryingClient(client, securesbom.RetryConfig{
			MaxAttempts: *c.retries,
			InitialWait: time.Second,
			MaxWait:     10 * time.Second,
			Multiplier:  2.0,
		}), nil
	}
	return client, nil
}

func loadSBOM(path string) (*securesbom.SBOM, error) {
	if path == "" || path == "-" {
		return securesbom.LoadSBOMFromReader(os.Stdin)
	}
	return securesbom.LoadSBOMFromFile(path)
}

func readInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func writeJSON(path string, v interface{}) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding output: %w", err)
	}
	data = append(data, '\n')
	if path == "" || path == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

func progress(c commonFlags, format string, args ...interface{}) {
	if !*c.quiet {
		fmt.Fprintf(os.Stderr, format, args...)
	}
}

func fail(msg string) int {
	fmt.Fprintf(os.Stderr, "Error: %s\n", msg)
	return exitError
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `SecureSBOM SDK Attestation Example

Sign an SBOM together with the digest of the artifact it describes, and verify
that attestation against the artifact you actually have.

USAGE:
  attest sign   -key-id KEY -sbom FILE -subject-name NAME (-artifact FILE | -subject-digest SHA256) [options]
  attest verify -key-id KEY -attestation FILE (-artifact FILE | -expected-digest SHA256) [options]

SIGN OPTIONS:
  -key-id string               Attestation key ID (create one with: keymgmt generate -key-type attestation)
  -sbom string                 Unsigned SBOM file ('-' for stdin)
  -subject-name string         Artifact name, such as an image reference or file name
  -artifact string             Artifact file to hash for the subject digest
  -subject-digest string       Artifact sha256 (instead of -artifact)
  -predicate-signature string  none (default), embedded or detached
  -output string               Attestation envelope output (default: stdout)
  -response string             Also write the full sign response here

VERIFY OPTIONS:
  -key-id string               Producer's attestation key ID
  -attestation string          Attestation envelope or full sign response ('-' for stdin)
  -artifact string             Artifact file to hash for the expected digest
  -expected-digest string      Artifact sha256 you computed (instead of -artifact)
  -predicate-signature string  Detached SBOM signature, for detached mode only
  -format string               text (default) or json

COMMON OPTIONS:
  -api-key string    API key (or set SECURE_SBOM_API_KEY)
  -base-url string   API base URL (or set SECURE_SBOM_BASE_URL)
  -timeout duration  Request timeout (default: 30s)
  -retries int       Number of retry attempts (default: 3)
  -quiet             Suppress progress output

EXIT CODES:
  0  signed, or verified
  1  not verified (wrong artifact, changed attestation, different signer, ...)
  2  usage or request error

EXAMPLES:
  attest sign -key-id $ATT_KEY -sbom app.cdx.json -subject-name app.jar -artifact target/app.jar -output app.att.json
  attest verify -key-id $ATT_KEY -attestation app.att.json -artifact target/app.jar

`)
}
