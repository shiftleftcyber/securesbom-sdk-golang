# SecureSBOM Go SDK

[![Go Version](https://img.shields.io/github/go-mod/go-version/shiftleftcyber/securesbom-sdk-golang)](https://go.dev/)
[![License](https://img.shields.io/github/license/shiftleftcyber/securesbom-sdk-golang)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/shiftleftcyber/securesbom-sdk-golang)](https://goreportcard.com/report/github.com/shiftleftcyber/securesbom-sdk-golang)
[![GoDoc](https://pkg.go.dev/badge/github.com/shiftleftcyber/securesbom-sdk-golang)](https://pkg.go.dev/github.com/shiftleftcyber/securesbom-sdk-golang)
<!--
[![codecov](https://codecov.io/gh/shiftleftcyber/securesbom-sdk-golang/branch/main/graph/badge.svg)](https://codecov.io/gh/shiftleftcyber/securesbom-sdk-golang)-->

A Go SDK for cryptographically signing and verifying Software Bill of Materials
(SBOM) documents using the ShiftLeftCyber SecureSBOM API.

## Features

- **Sign SBOMs**: Cryptographically sign SBOM documents for authenticity
and integrity

- **Sign Digests**: Create detached signatures from precomputed digests

- **Verify Signatures**: Validate signed SBOMs to ensure they haven
been tampered with

- **Sign and Verify Attestations**: Bind an SBOM to the exact artifact it
describes, then verify it against the artifact you have

- **Key Management**: Generate, list, and retrieve signing and attestation keys

- **Production Ready**: Comprehensive error handling and testing

## Installation

```bash
go get github.com/shiftleftcyber/securesbom-sdk-golang
```

## Quick Start

### API Key

Get your API key from [ShiftLeftCyber](https://shiftleftcyber.io/contactus).

### Basic Usage

```go
package main

import (
    "context"
    "fmt"
    "log"
    "time"

    "github.com/shiftleftcyber/securesbom-sdk-golang/pkg/securesbom"
)

func main() {
    // Create client
    client := securesbom.NewConfigBuilder().
        WithAPIKey("your-api-key").
        WithTimeout(30 * time.Second).
        FromEnv()

    if signBaseURL != "" {
        config = config.WithBaseURL(signBaseURL)
    }

    baseClient, err := config.BuildClient()
    if err != nil {
        return nil, err
    }

    ctx := context.Background()

    // Load SBOM
    sbom, err := securesbom.LoadSBOMFromFile("sbom.json")
    if err != nil {
        log.Fatal(err)
    }

    // Sign SBOM
    result, err := client.SignSBOM(ctx, "your-key-id", sbom.Data())
    if err != nil {
        log.Fatal(err)
    }

    fmt.Printf("SBOM signed successfully\n")
}
```

## Usage Examples

### Signing an SBOM

```go
// Create client with retry logic
baseClient, _ := securesbom.NewConfigBuilder().
    WithAPIKey("your-api-key").
    FromEnv().
    BuildClient()

client := securesbom.WithRetryingClient(baseClient, securesbom.RetryConfig{
    MaxAttempts: 3,
    InitialWait: 1 * time.Second,
    MaxWait:     10 * time.Second,
    Multiplier:  2.0,
})

// Load and sign SBOM
sbom, _ := securesbom.LoadSBOMFromFile("sbom.json")
result, err := client.SignSBOM(ctx, "key-123", sbom.Data())
if err != nil {
    log.Fatal(err)
}

// Save signed SBOM
signedData, _ := json.Marshal(result)
os.WriteFile("signed-sbom.json", signedData, 0644)
```

### Signing a Digest

```go
client, _ := securesbom.NewConfigBuilder().
    WithAPIKey("your-api-key").
    FromEnv().
    BuildClient()

result, err := client.SignDigest(ctx, securesbom.SignDigestRequest{
    DigestB64:     "base64-encoded-digest",
    HashAlgorithm: "sha256",
    KeyID:         "key-123",
})
if err != nil {
    log.Fatal(err)
}

fmt.Printf("%s %s\n", result.SignatureAlgorithm, result.Signature)
```

### Verifying a Signed SBOM

```go
client, _ := securesbom.NewConfigBuilder().
    WithAPIKey("your-api-key").
    FromEnv().
    BuildClient()

// Load signed SBOM
signedSBOM, _ := securesbom.LoadSBOMFromFile("signed-sbom.json")

// Verify signature
result, err := client.VerifySBOM(ctx, "key-123", signedSBOM.Data())
if err != nil {
    log.Fatal(err)
}

if result.Valid {
    fmt.Println("✓ Signature is valid")
} else {
    fmt.Println("✗ Signature is invalid:", result.Message)
    os.Exit(1)
}
```

### Signing and Verifying an Attestation

An attestation signs the SBOM together with the SHA-256 digest of the
artifact it describes. Verification checks the signature and that the
artifact you are about to use is the one that was signed. Attestations need
an attestation key (`GenerateKeyWithOptions` with `KeyTypeAttestation`); a
standard signing key is rejected with `key_purpose_mismatch`.

```go
// Producer: sign the SBOM for this exact artifact
digest, _ := securesbom.SHA256File("target/app.jar")
sbom, _ := securesbom.LoadSBOMFromFile("app.cdx.json")

signed, err := client.SignAttestation(ctx, securesbom.SignAttestationRequest{
    KeyID:   "attestation-key-id",
    Subject: []securesbom.AttestationSubject{securesbom.NewSHA256Subject("app.jar", digest)},
    SBOM:    sbom,
    // PredicateSignature: securesbom.PredicateSignatureEmbedded, // optional; default is none
})
if err != nil {
    log.Fatal(err)
}
// Publish signed.Attestation (the DSSE envelope) next to the artifact.

// Consumer: verify against the digest of the artifact YOU have
expected, _ := securesbom.SHA256File("downloaded/app.jar")
result, err := client.VerifyAttestation(ctx, securesbom.VerifyAttestationRequest{
    KeyID:          "attestation-key-id",
    Attestation:    signed.Attestation,
    ExpectedSHA256: expected,
})
if err != nil {
    log.Fatal(err) // request, auth or key errors
}
if !result.Verified {
    // e.g. subject_mismatch, signature_invalid, key_mismatch
    log.Fatalf("attestation not verified: %s", result.Code)
}
```

A failed verification is a result (`Verified: false` with a `Code`), not an
error, so you can gate on it. Never take the expected digest from the
attestation itself.

### Key Management

```go
client, _ := securesbom.NewConfigBuilder().
    WithAPIKey("your-api-key").
    BuildClient()

// List all keys
keys, err := client.ListKeys(ctx)
if err != nil {
    log.Fatal(err)
}

for _, key := range keys.Keys {
    fmt.Printf("Key: %s (created: %s)\n", key.ID, key.CreatedAt)
}

// Generate new key
newKey, err := client.GenerateKey(ctx)
if err != nil {
    log.Fatal(err)
}
fmt.Printf("New key ID: %s\n", newKey.ID)

// Generate an attestation key
attKey, err := client.GenerateKeyWithOptions(ctx, securesbom.GenerateKeyOptions{
    KeyType: securesbom.KeyTypeAttestation,
})
if err != nil {
    log.Fatal(err)
}
fmt.Printf("Attestation key ID: %s (%s)\n", attKey.ID, attKey.KeyType)

// Get public key
publicKey, err := client.GetPublicKey(ctx, newKey.ID)
if err != nil {
    log.Fatal(err)
}
fmt.Println(publicKey)
```

### Using Environment Variables

```go
// Set environment variables
// SECURE_SBOM_API_KEY=your-api-key

client, err := securesbom.NewConfigBuilder().
    FromEnv().
    BuildClient()
```

## Command Line Examples

The SDK includes example CLI applications demonstrating real-world usage.

### Install Examples

```bash
# Clone repository
git clone https://github.com/shiftleftcyber/securesbom-sdk-golang.git
cd securesbom-sdk-golang

# Build examples
make build-examples

# Or install to $GOPATH/bin
make install-examples
```

### Sign and Verify a CycloneDX SBOM

```bash
export SECURE_SBOM_API_KEY="your-api-key"
export SECURE_SBOM_SIGNING_KEY_ID="my-key-123"

# Sign from file
./bin/sign -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom samples/cdx/sbomex-cdx.json -output output.json

# Verify the CycloneDX signing response directly.
# The SDK unwraps the signed_sbom object before calling verification.
./bin/verify -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom output.json

# Verify a detached CycloneDX signature response.
# The SDK attaches the signed_sbom signature object before calling verification.
./bin/sign -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom samples/cdx/sbomex-cdx.json -detached -output signed.cdx.detached.json
./bin/verify -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom samples/cdx/sbomex-cdx.json -signature signed.cdx.detached.json
```

### Sign and Verify a SPDX SBOM

```bash
# Verify and show result
./bin/sign -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom samples/spdx/sbom-tool/sbomex-spdx.json -output output.json

# Verify using the original SBOM and signature from the detached response object
./bin/verify -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom samples/spdx/sbom-tool/sbomex-spdx.json -signature $(cat output.json | jq -r .signature_b64)

# Or pass the detached signing response JSON directly as the signature argument.
# The SDK extracts signature_b64 before calling verification.
./bin/verify -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom samples/spdx/sbom-tool/sbomex-spdx.json -signature "$(cat output.json)"

# Or pass the detached signing response file path.
./bin/verify -key-id ${SECURE_SBOM_SIGNING_KEY_ID} -sbom samples/spdx/sbom-tool/sbomex-spdx.json -signature output.json
```

### Sign a Digest

```bash
export SECURE_SBOM_API_KEY="your-api-key"

./bin/digest -key-id my-key-123 -hash-algorithm sha256 -digest Zm9vYmFy
```

### Run End-to-End Smoke Tests

The repository includes a smoke-test script that builds the example binaries and
runs the main SecureSBOM workflows against the sample SBOMs:

- CycloneDX embedded signing and verification
- CycloneDX detached signing and verification
- SPDX detached signing and verification
- SPDX verification with raw `signature_b64`, detached JSON, and detached JSON file
- Digest signing and offline verification for a sample SBOM
- Health check and public-key lookup

```bash
export SECURE_SBOM_API_KEY="your-api-key"
export SECURE_SBOM_SIGNING_KEY_ID="my-key-123"

scripts/smoke-test-securesbom.sh
```

The script keeps running when an individual use case fails and prints a pass/fail
summary at the end. Setup problems such as missing environment variables,
missing sample files, or missing local tools still stop the run.

Digest verification uses `securesbom-verifier` so it exercises the same offline
verification logic as that project. By default, the script expects the verifier
checkout at `../securesbom-verifier` relative to this repository.

Useful options:

```bash
# Keep generated files for inspection
KEEP_SMOKE_OUTPUT=1 scripts/smoke-test-securesbom.sh

# Write generated files to a known directory
OUT_DIR=/tmp/securesbom-smoke KEEP_SMOKE_OUTPUT=1 scripts/smoke-test-securesbom.sh

# Reuse existing binaries instead of rebuilding examples
SKIP_BUILD=1 scripts/smoke-test-securesbom.sh

# Use a specific securesbom-verifier checkout
SECURESBOM_VERIFIER_DIR=/path/to/securesbom-verifier scripts/smoke-test-securesbom.sh

# Use a prebuilt sbom-offline-verification binary
SECURESBOM_VERIFIER_BIN=/path/to/sbom-offline-verification scripts/smoke-test-securesbom.sh
```

### Check API Health

```bash
export SECURE_SBOM_API_KEY="your-api-key"

# Call the explicit health-check endpoint
./bin/healthcheck

# Check a custom API endpoint
./bin/healthcheck -base-url https://custom.api.example.com
```

### Sign and Verify an Attestation

```bash
# Create an attestation key once
./bin/keymgmt generate -key-type attestation

# Sign the SBOM for the exact artifact it describes
./bin/attest sign -key-id $ATT_KEY_ID -sbom app.cdx.json \
  -subject-name app.jar -artifact target/app.jar -output app.att.json

# Verify against the artifact you have (exit code 1 when not verified)
./bin/attest verify -key-id $ATT_KEY_ID -attestation app.att.json -artifact target/app.jar
```

### Manage Keys

```bash
# List all keys
./bin/keymgmt list

# Generate new key
./bin/keymgmt generate

# Generate an attestation key
./bin/keymgmt generate -key-type attestation

# Get public key
./bin/keymgmt public my-key-123 -output public.pem
```

## Configuration

### Configuration Builder

The SDK uses a builder pattern for flexible configuration:

```go
config := securesbom.NewConfigBuilder().
    WithAPIKey("api-key").           // Required
    WithTimeout(30 * time.Second).   // Optional (default: 30s)
    WithUserAgent("my-app/1.0").     // Optional
    FromEnv().                        // Load from environment
    Build()
```

### Retry Configuration

Add automatic retries with bounded exponential backoff:

```go
retryConfig := securesbom.RetryConfig{
    MaxAttempts: 3,                    // Number of retry attempts
    InitialWait: 1 * time.Second,      // Initial wait time
    MaxWait:     10 * time.Second,     // Maximum wait time
    Multiplier:  2.0,                  // Backoff multiplier
}

retryingClient := securesbom.WithRetryingClient(baseClient, retryConfig)
```

Retries are only attempted for transient request failures, HTTP `429`, and
server-side `5xx` responses. Client and authorization failures such as `400`,
`401`, `403`, and `404` are returned without retrying. When a rate-limit
response includes `Retry-After` or `X-RateLimit-Reset`, the SDK uses that value
up to `MaxWait`.

Security note: retry and error handling fail closed for authentication and
authorization failures, bound retry attempts and waits to reduce denial-of-service
risk, expose operation/status/request ID metadata for repudiation-safe
diagnostics, and keep API keys, full URLs, raw network errors, and stack traces
out of default error strings.

### Environment Variables

- `SECURE_SBOM_API_KEY` - Your API key

## API Reference

### Client Methods

```go
type ClientInterface interface {
    // Health check
    HealthCheck(ctx context.Context) error

    // Key management
    ListKeys(ctx context.Context) (*KeyListResponse, error)
    GenerateKey(ctx context.Context) (*GeneratedKey, error)
    GenerateKeyWithOptions(ctx context.Context, opts GenerateKeyOptions) (*GenerateKeyCMDResponse, error)
    GetPublicKey(ctx context.Context, keyID string) (string, error)

    // SBOM operations
    SignSBOM(ctx context.Context, keyID string, sbom interface{}) (*SignResult, error)
    VerifySBOM(ctx context.Context, keyID string, signedSBOM interface{}) (*VerifyResult, error)

    // Attestations
    SignAttestation(ctx context.Context, req SignAttestationRequest) (*SignAttestationResponse, error)
    VerifyAttestation(ctx context.Context, req VerifyAttestationRequest) (*VerifyAttestationResult, error)
}
```

### SBOM Utilities

```go
// Load SBOM from various sources
sbom, err := securesbom.LoadSBOMFromFile("path/to/sbom.json")
sbom, err := securesbom.LoadSBOMFromReader(reader)

// Create SBOM from data
sbom := securesbom.NewSBOM(data)

// Write SBOM
err = sbom.WriteToFile("output.json")
err = sbom.WriteToWriter(writer)
str := sbom.String()
```

## Error Handling

The SDK provides structured error types:

```go
result, err := client.SignSBOM(ctx, keyID, sbom)
if err != nil {
    if apiErr, ok := err.(*securesbom.APIError); ok {
        fmt.Printf("%s failed with status %d: %s\n", apiErr.Operation, apiErr.StatusCode, apiErr.Message)
        fmt.Printf("kind=%s retry_exhausted=%t attempts=%d request_id=%s\n",
            apiErr.Kind, apiErr.RetryExhausted, apiErr.Attempts, apiErr.RequestID)
        if apiErr.Temporary() {
            // Retryable transient failure
        }
    }
    return err
}
```

## Testing

```bash
# Run all tests
make test

# Run tests with coverage
make coverage

# Run only SDK tests (not examples)
make test-sdk

# Run short tests
make test-short
```

## Development

```bash
# Install development tools
make dev-setup

# Format code
make fmt

# Run linters
make lint

# Run all checks
make check

# Build examples
make build
```

## CI/CD

The project includes GitHub Actions workflows for:

- Pull Request validation (tests, lint, build)
- Main branch builds (artifacts published)
- Release automation (cross-platform binaries, documentation)

## Contributing

Contributions are welcome! Please:

1. Fork the repository
1. Create a feature branch (`git checkout -b feature/amazing-feature`)
1. Make your changes
1. Run tests and linting (`make check`)
1. Commit your changes (`git commit -m 'Add amazing feature'`)
1. Push to the branch (`git push origin feature/amazing-feature`)
1. Open a Pull Request

## License

This project is licensed under the Apache-2.0 License -
see the [LICENSE](LICENSE) file for details.

## Support

- Documentation: [https://pkg.go.dev/github.com/shiftleftcyber/securesbom-sdk-golang](https://pkg.go.dev/github.com/shiftleftcyber/securesbom-sdk-golang)
- Issues: [GitHub Issues](https://github.com/shiftleftcyber/securesbom-sdk-golang/issues)
- Contact: [ShiftLeftCyber](https://shiftleftcyber.io/contactus)

## Acknowledgments

Built by [ShiftLeftCyber](https://shiftleftcyber.io) for securing
software supply chains.
