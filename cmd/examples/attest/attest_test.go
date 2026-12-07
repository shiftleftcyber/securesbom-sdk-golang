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

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const helloSHA = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

func TestResolveDigest(t *testing.T) {
	file := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(file, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, value, artifact, want string
		wantErr                     bool
	}{
		{name: "literal", value: helloSHA, want: helloSHA},
		{name: "uppercase with prefix", value: " sha256:" + strings.ToUpper(helloSHA) + " ", want: helloSHA},
		{name: "artifact", artifact: file, want: helloSHA},
		{name: "both", value: helloSHA, artifact: file, wantErr: true},
		{name: "neither", wantErr: true},
		{name: "short", value: "abc", wantErr: true},
		{name: "not hex", value: strings.Repeat("z", 64), wantErr: true},
		{name: "missing file", artifact: filepath.Join(t.TempDir(), "nope"), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveDigest(tc.value, tc.artifact)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
