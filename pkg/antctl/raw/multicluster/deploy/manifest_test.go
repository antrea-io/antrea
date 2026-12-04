// Copyright 2026 Antrea Authors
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
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	antreaversion "antrea.io/antrea/v2/pkg/version"
)

type manifestRoundTripper func(*http.Request) (*http.Response, error)

func (f manifestRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func setManifestTransport(t *testing.T, f manifestRoundTripper) {
	previous := manifestHTTPClient
	manifestHTTPClient = &http.Client{Transport: f}
	t.Cleanup(func() { manifestHTTPClient = previous })
}

func manifestResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}

func setEmbeddedManifests(t *testing.T, leader, member []byte) {
	oldLeader, oldMember, oldVersion := embeddedLeaderManifest, embeddedMemberManifest, antreaversion.Version
	embeddedLeaderManifest, embeddedMemberManifest = leader, member
	antreaversion.Version = "v2.8.0"
	t.Cleanup(func() {
		embeddedLeaderManifest, embeddedMemberManifest, antreaversion.Version = oldLeader, oldMember, oldVersion
	})
}

func TestValidateManifestOptions(t *testing.T) {
	setEmbeddedManifests(t, nil, nil)
	file := filepath.Join(t.TempDir(), "manifest.yml")
	require.NoError(t, os.WriteFile(file, []byte("manifest"), 0600))
	tests := []struct {
		name, version, filename, checksum, wantVersion string
		wantErr                                        bool
	}{
		{name: "no source", wantErr: true},
		{name: "mutable latest", version: "latest", wantErr: true},
		{name: "mutable branch", version: "main", wantErr: true},
		{name: "incomplete version", version: "2.4", wantErr: true},
		{name: "path", version: "v2.4.0/../main", wantErr: true},
		{name: "query", version: "v2.4.0?tag=main", wantErr: true},
		{name: "build metadata", version: "v2.4.0+build", wantErr: true},
		{name: "normalizes prefix", version: "2.4.0", wantVersion: "v2.4.0"},
		{name: "version prefix", version: "v2.4.0", wantVersion: "v2.4.0"},
		{name: "prerelease", version: "2.4.0-rc.1", wantVersion: "v2.4.0-rc.1"},
		{name: "checksum uppercase", version: "2.4.0", checksum: strings.Repeat("AB", 32), wantVersion: "v2.4.0"},
		{name: "checksum prefix", version: "2.4.0", checksum: "sha256:" + strings.Repeat("ab", 32), wantVersion: "v2.4.0"},
		{name: "prefixed checksum too short", version: "2.4.0", checksum: "sha256:ab", wantErr: true},
		{name: "prefixed checksum nonhex", version: "2.4.0", checksum: "sha256:" + strings.Repeat("z", 64), wantErr: true},
		{name: "checksum wrong algorithm", version: "2.4.0", checksum: "sha512:" + strings.Repeat("ab", 32), wantErr: true},
		{name: "checksum repeated prefix", version: "2.4.0", checksum: "sha256:sha256:" + strings.Repeat("ab", 32), wantErr: true},
		{name: "checksum too short", version: "2.4.0", checksum: "ab", wantErr: true},
		{name: "checksum nonhex", version: "2.4.0", checksum: strings.Repeat("z", 64), wantErr: true},
		{name: "local", filename: file},
		{name: "local ignores version", filename: file, version: "main", wantVersion: "main"},
		{name: "local checks checksum", filename: file, checksum: "invalid", wantErr: true},
		{name: "missing file", filename: file + "missing", wantErr: true},
		{name: "directory", filename: filepath.Dir(file), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			version, err := validateManifestOptions(tt.version, tt.filename, tt.checksum)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantVersion, version)
		})
	}
}

func TestLoadManifestEmbedded(t *testing.T) {
	leader, member := []byte("leader manifest"), []byte("member manifest")
	setEmbeddedManifests(t, leader, member)
	setManifestTransport(t, func(req *http.Request) (*http.Response, error) {
		t.Errorf("unexpected network request %s", req.URL)
		return nil, errors.New("unexpected request")
	})
	for _, tt := range []struct {
		name, role, checksum, wantErr string
		want                          []byte
	}{
		{name: "leader", role: leaderRole, want: leader},
		{name: "member", role: memberRole, want: member},
		{name: "matching checksum", role: memberRole, checksum: fmt.Sprintf("%x", sha256.Sum256(member)), want: member},
		{name: "matching prefixed checksum", role: memberRole, checksum: fmt.Sprintf("sha256:%x", sha256.Sum256(member)), want: member},
		{name: "wrong prefixed checksum", role: memberRole, checksum: "sha256:" + strings.Repeat("0", 64), wantErr: "SHA-256 mismatch"},
		{name: "wrong checksum", role: memberRole, checksum: strings.Repeat("0", 64), wantErr: "SHA-256 mismatch"},
		{name: "invalid role", role: "wrong", wantErr: "invalid role"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			version, err := validateManifestOptions("", "", tt.checksum)
			require.NoError(t, err)
			assert.Equal(t, "v2.8.0", version)
			content, err := loadManifest(context.Background(), tt.role, version, "", tt.checksum)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, content)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, content)
		})
	}
}

func TestLoadManifestRequiresChecksum(t *testing.T) {
	setEmbeddedManifests(t, []byte("leader"), []byte("member"))
	setManifestTransport(t, func(req *http.Request) (*http.Response, error) {
		t.Errorf("unexpected network request %s", req.URL)
		return nil, errors.New("unexpected request")
	})
	_, err := loadManifest(context.Background(), memberRole, "v2.4.0", "", "")
	require.ErrorContains(t, err, "provide --manifest-sha256")
	setEmbeddedManifests(t, nil, nil)
	_, err = validateManifestOptions("", "", "")
	require.ErrorContains(t, err, "no embedded manifests")
	_, err = loadManifest(context.Background(), memberRole, "v2.8.0", "", "")
	require.ErrorContains(t, err, "provide --manifest-sha256")
}

func TestLoadManifestExplicitChecksum(t *testing.T) {
	setEmbeddedManifests(t, nil, nil)
	const content = "trusted content\n"
	checksum := fmt.Sprintf("%X", sha256.Sum256([]byte(content)))
	setManifestTransport(t, func(req *http.Request) (*http.Response, error) {
		assert.Equal(t, "https://github.com/antrea-io/antrea/releases/download/v2.3.0/"+memberYAML, req.URL.String())
		return manifestResponse(content), nil
	})
	actual, err := loadManifest(context.Background(), memberRole, "v2.3.0", "", checksum)
	require.NoError(t, err)
	assert.Equal(t, content, string(actual))
}

func TestLoadManifestLocal(t *testing.T) {
	const content = "local content\n"
	file := filepath.Join(t.TempDir(), "local.yml")
	require.NoError(t, os.WriteFile(file, []byte(content), 0600))
	setManifestTransport(t, func(req *http.Request) (*http.Response, error) {
		t.Errorf("unexpected network request %s", req.URL)
		return nil, errors.New("unexpected request")
	})
	for _, checksum := range []string{
		"",
		fmt.Sprintf("%x", sha256.Sum256([]byte(content))),
		fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(content))),
	} {
		actual, err := loadManifest(context.Background(), leaderRole, "", file, checksum)
		require.NoError(t, err)
		assert.Equal(t, content, string(actual))
	}
	_, err := loadManifest(context.Background(), leaderRole, "", file, strings.Repeat("0", 64))
	require.ErrorContains(t, err, "SHA-256 mismatch")
	_, err = loadManifest(context.Background(), leaderRole, "", file+"missing", "")
	require.Error(t, err)
}

type manifestReadCloser struct {
	io.Reader
	closed bool
}

func (r *manifestReadCloser) Close() error { r.closed = true; return nil }

type manifestErrorReader struct{}

func (manifestErrorReader) Read(p []byte) (int, error) { return 0, errors.New("read failed") }

func TestDownloadManifestData(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  int
		body    io.Reader
		limit   int64
		wantErr string
	}{
		{name: "success", status: 200, body: strings.NewReader("abc"), limit: 3},
		{name: "not found", status: 404, body: strings.NewReader("error"), limit: 3, wantErr: "HTTP status 404"},
		{name: "rate limited", status: 403, body: strings.NewReader("error"), limit: 3, wantErr: "HTTP status 403"},
		{name: "server error", status: 500, body: strings.NewReader("error"), limit: 3, wantErr: "HTTP status 500"},
		{name: "too large", status: 200, body: strings.NewReader("abcd"), limit: 3, wantErr: "size limit"},
		{name: "read error", status: 200, body: manifestErrorReader{}, limit: 3, wantErr: "read failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &manifestReadCloser{Reader: tt.body}
			setManifestTransport(t, func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tt.status, Body: body}, nil
			})
			actual, err := downloadManifestData(context.Background(), "https://github.com/manifest", tt.limit)
			assert.True(t, body.closed, "response must be closed on every path")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "abc", string(actual))
		})
	}
	t.Run("nil response with error", func(t *testing.T) {
		setManifestTransport(t, func(req *http.Request) (*http.Response, error) { return nil, errors.New("network down") })
		_, err := downloadManifestData(context.Background(), "https://github.com/manifest", 3)
		require.ErrorContains(t, err, "network down")
	})
	t.Run("cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		setManifestTransport(t, func(req *http.Request) (*http.Response, error) { return nil, req.Context().Err() })
		_, err := downloadManifestData(ctx, "https://github.com/manifest", 3)
		require.ErrorIs(t, err, context.Canceled)
	})
}
