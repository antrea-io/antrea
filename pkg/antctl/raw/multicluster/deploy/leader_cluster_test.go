// Copyright 2023 Antrea Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLeaderValidateAndComplete(t *testing.T) {
	setEmbeddedManifests(t, nil, nil)
	filename := filepath.Join(t.TempDir(), "manifest.yml")
	require.NoError(t, os.WriteFile(filename, []byte("manifest"), 0600))
	tests := []struct {
		name            string
		namespace       string
		version         string
		filename        string
		checksum        string
		expectedVersion string
		expectedErr     string
	}{
		{
			name:        "empty namespace",
			version:     "v2.4.0",
			expectedErr: "namespace must be specified",
		},
		{
			name:            "explicit version",
			namespace:       "default",
			version:         "2.4.0",
			expectedVersion: "v2.4.0",
		},
		{
			name:        "missing version and manifest",
			namespace:   "default",
			expectedErr: "this antctl has no embedded manifests",
		},
		{
			name:      "local manifest without version",
			namespace: "default",
			filename:  filename,
		},
		{
			name:            "local manifest ignores version",
			namespace:       "default",
			version:         "main",
			filename:        filename,
			expectedVersion: "main",
		},
		{
			name:        "missing local manifest",
			namespace:   "default",
			filename:    filename + ".missing",
			expectedErr: filename + ".missing",
		},
		{
			name:            "explicit checksum",
			namespace:       "default",
			version:         "v2.4.0",
			checksum:        strings.Repeat("a", 64),
			expectedVersion: "v2.4.0",
		},
		{
			name:        "invalid checksum",
			namespace:   "default",
			version:     "v2.4.0",
			checksum:    "invalid",
			expectedErr: "invalid --manifest-sha256",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := &leaderClusterOptions{
				namespace:      tt.namespace,
				antreaVersion:  tt.version,
				filename:       tt.filename,
				manifestSHA256: tt.checksum,
			}
			err := opts.validateAndComplete()
			if tt.expectedErr != "" {
				require.ErrorContains(t, err, tt.expectedErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedVersion, opts.antreaVersion)
		})
	}
}

func TestNewLeaderClusterCmd(t *testing.T) {
	cmd := NewLeaderClusterCmd()
	assert.Equal(t, "leadercluster", cmd.Use)
	for _, flag := range []string{"namespace", "antrea-version", "manifest-file", "manifest-sha256"} {
		assert.NotNil(t, cmd.Flags().Lookup(flag))
	}
}

func TestNewLeaderClusterCmdEmbeddedDefault(t *testing.T) {
	setEmbeddedManifests(t, []byte("leader"), []byte("member"))
	cmd := NewLeaderClusterCmd()
	assert.Equal(t, "v2.8.0", cmd.Flags().Lookup("antrea-version").DefValue)
}
