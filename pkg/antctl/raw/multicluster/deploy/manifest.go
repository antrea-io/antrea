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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	antreaversion "antrea.io/antrea/v2/pkg/version"
)

const maxManifestSize = 16 << 20

var manifestHTTPClient = &http.Client{Timeout: 30 * time.Second}

func defaultManifestVersion() string {
	if len(embeddedLeaderManifest) == 0 || len(embeddedMemberManifest) == 0 {
		return ""
	}
	return antreaversion.GetVersion()
}

func validateManifestOptions(version, filename, checksum string) (string, error) {
	if checksum != "" {
		if _, err := parseSHA256(checksum); err != nil {
			return "", fmt.Errorf("invalid --manifest-sha256: %w", err)
		}
	}
	if filename != "" {
		info, err := os.Stat(filename)
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			return "", fmt.Errorf("manifest file %s is a directory", filename)
		}
		return version, nil
	}
	if version == "" {
		version = defaultManifestVersion()
		if version == "" {
			return "", fmt.Errorf("this antctl has no embedded manifests; specify --antrea-version with --manifest-sha256, or --manifest-file")
		}
	}
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	if !semver.IsValid(version) || semver.Canonical(version) != version {
		return "", fmt.Errorf("--antrea-version must be a complete release version such as v2.4.0; use --manifest-file for development manifests")
	}
	return version, nil
}

func parseSHA256(checksum string) ([]byte, error) {
	checksum = strings.TrimPrefix(checksum, "sha256:")
	b, err := hex.DecodeString(checksum)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("expected a SHA-256 checksum of 64 hexadecimal characters with an optional sha256: prefix")
	}
	return b, nil
}

func loadManifest(ctx context.Context, role, version, filename, checksum string) ([]byte, error) {
	var content []byte
	var err error
	if filename != "" {
		content, err = os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
		if checksum == "" {
			return content, nil
		}
	} else {
		var name string
		switch role {
		case leaderRole:
			name = leaderYAML
		case memberRole:
			name = memberYAML
		default:
			return nil, fmt.Errorf("invalid role: %s", role)
		}
		if embeddedVersion := defaultManifestVersion(); embeddedVersion != "" && version == embeddedVersion {
			switch role {
			case leaderRole:
				content = embeddedLeaderManifest
			case memberRole:
				content = embeddedMemberManifest
			}
		} else {
			if checksum == "" {
				return nil, fmt.Errorf("no embedded manifest for version %s; provide --manifest-sha256 from a trusted source or use --manifest-file", version)
			}
			manifestURL := fmt.Sprintf("%s/%s/%s", downloadURL, version, name)
			content, err = downloadManifestData(ctx, manifestURL, maxManifestSize)
			if err != nil {
				return nil, err
			}
		}
		if checksum == "" {
			return content, nil
		}
	}

	expected, err := parseSHA256(checksum)
	if err != nil {
		return nil, err
	}
	actual := sha256.Sum256(content)
	if !bytes.Equal(expected, actual[:]) {
		return nil, fmt.Errorf("manifest SHA-256 mismatch: expected %x, got %x", expected, actual)
	}
	return content, nil
}

func downloadManifestData(ctx context.Context, url string, maxSize int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := manifestHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP status %d", url, resp.StatusCode)
	}
	content, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", url, err)
	}
	if int64(len(content)) > maxSize {
		return nil, fmt.Errorf("download %s exceeds size limit of %d bytes", url, maxSize)
	}
	return content, nil
}
