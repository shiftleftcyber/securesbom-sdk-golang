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
	"net/http"
)

const (
	API_VERSION               = "/api/v1"
	API_VERSION_V2            = "/api/v2"
	API_ENDPOINT_HEALTHCHECK  = "/infra/healthcheck"
	API_ENDPOINT_KEYS         = "/keys"
	API_ENDPOINT_SBOM         = "/sbom"
	API_ENDPOING_DIGEST       = "/digest"
	API_ENDPOINT_ATTESTATIONS = "/attestations"

	DEFAULT_SECURE_SBOM_BASE_URL = "https://secure-sbom-api-prod-gateway-dhncnyq8.uc.gateway.dev"

	HTTP_METHOD_GET  = http.MethodGet
	HTTP_METHOD_POST = http.MethodPost
)
