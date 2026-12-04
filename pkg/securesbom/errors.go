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

import "time"

const (
	ErrorKindRequest         = "request"
	ErrorKindResponse        = "response"
	ErrorKindRateLimit       = "rate_limit"
	ErrorKindAuthorization   = "authorization"
	ErrorKindRetryExhausted  = "retry_exhausted"
	ErrorKindInputValidation = "input_validation"
)

// APIError represents an error response from the API
type APIError struct {
	StatusCode int `json:"status_code"`
	// Code is the API's machine-readable error code, when it returns one
	// (for example "key_purpose_mismatch" or "subject_mismatch").
	Code           string        `json:"code,omitempty"`
	Message        string        `json:"message"`
	Details        string        `json:"details,omitempty"`
	RequestID      string        `json:"request_id,omitempty"`
	Operation      string        `json:"operation,omitempty"`
	Kind           string        `json:"kind,omitempty"`
	RetryAfter     time.Duration `json:"-"`
	RetryExhausted bool          `json:"retry_exhausted,omitempty"`
	Attempts       int           `json:"attempts,omitempty"`
}

// APIErrorResponse represents error responses from the API
type APIErrorResponse struct {
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// RetryExhaustedError reports a retryable operation that failed all configured attempts.
type RetryExhaustedError struct {
	Operation string
	Attempts  int
	Err       error
}
