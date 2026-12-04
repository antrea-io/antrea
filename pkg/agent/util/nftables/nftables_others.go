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

//go:build !linux

package nftables

import "errors"

// Client is a placeholder on platforms where nftables is not supported.
type Client struct{}

// New returns an error on platforms where nftables is not supported.
func New(enableIPv4, enableIPv6 bool) (*Client, error) {
	return nil, errors.New("nftables is not supported on this platform")
}
