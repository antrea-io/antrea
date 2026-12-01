// Copyright 2024 Antrea Authors.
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

package sftp

import (
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// getAlgorithmsForHostKey returns the list of supported key algorithms for a given public key. In
// most cases, there is a single algorithm, which matches the key type. This is useful when setting
// the HostKeyCallback in ssh.ClientConfig to accept a fixed host key. The server may support
// multiple key types / key algorithms, and if we use the default value for HostKeyAlgorithms, the
// server may present a key that does not match our HostKeyCallback. When using a fixed host key, it
// makes sense to set HostKeyAlgorithms to the list of algorithms matching that specific key type.
func getAlgorithmsForHostKey(key ssh.PublicKey) []string {
	switch t := key.Type(); t {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	default:
		return []string{t}
	}
}

// HostKeyVerificationWarning describes the effect of opting out of SFTP host key verification.
const HostKeyVerificationWarning = "SFTP server identity will not be verified because insecureSkipHostKeyVerification is true"

// ValidateHostKey checks the SFTP host key and verification settings.
func ValidateHostKey(hostKey []byte, insecureSkipHostKeyVerification bool) error {
	_, err := parseHostKey(hostKey, insecureSkipHostKeyVerification)
	return err
}

// parseHostKey returns a nil key only when verification is explicitly disabled.
func parseHostKey(hostKey []byte, insecureSkipHostKeyVerification bool) (ssh.PublicKey, error) {
	if insecureSkipHostKeyVerification {
		if len(hostKey) != 0 {
			return nil, fmt.Errorf("hostPublicKey must be omitted when insecureSkipHostKeyVerification is true")
		}
		return nil, nil
	}
	if len(hostKey) == 0 {
		return nil, fmt.Errorf("specify hostPublicKey or set insecureSkipHostKeyVerification to true")
	}
	key, err := ssh.ParsePublicKey(hostKey)
	if err != nil {
		return nil, fmt.Errorf("invalid host public key: %w", err)
	}
	return key, nil
}

// GetSSHClientConfig returns an SSH client configuration for SFTP uploads.
// hostKey must contain the server's SSH public key in wire format unless verification is explicitly disabled.
func GetSSHClientConfig(user string, password string, hostKey []byte, insecureSkipHostKeyVerification bool) (*ssh.ClientConfig, error) {
	key, err := parseHostKey(hostKey, insecureSkipHostKeyVerification)
	if err != nil {
		return nil, err
	}
	config := &ssh.ClientConfig{
		User:    user,
		Auth:    []ssh.AuthMethod{ssh.Password(password)},
		Timeout: 1 * time.Second,
	}
	if key == nil {
		config.HostKeyCallback = ssh.InsecureIgnoreHostKey() // #nosec G106: verification was explicitly disabled.
	} else {
		config.HostKeyCallback = ssh.FixedHostKey(key)
		config.HostKeyAlgorithms = getAlgorithmsForHostKey(key)
	}
	return config, nil
}
