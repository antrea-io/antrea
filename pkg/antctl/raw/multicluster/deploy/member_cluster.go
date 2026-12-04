// Copyright 2022 Antrea Authors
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
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

type memberClusterOptions struct {
	namespace      string
	antreaVersion  string
	manifestSHA256 string
	filename       string
}

var memberClusterOpts *memberClusterOptions

var memberClusterExamples = strings.Trim(`
# Deploy the Antrea Multi-cluster version embedded in antctl
  $ antctl mc deploy membercluster -n <NAMESPACE>
# Deploy another release using a trusted manifest checksum
  $ antctl mc deploy membercluster --antrea-version <ANTREA_VERSION> --manifest-sha256 <SHA256> -n <NAMESPACE>
# Deploy Antrea Multi-cluster using a pre-downloaded manifest
  $ antctl mc deploy membercluster -n <NAMESPACE> -f <PATH_TO_MANIFEST>

The following CRDs will be defined:
- CRDs: ClusterSet, MemberClusterAnnounce, ResourceExport, ResourceImport, ServiceExport, ServiceImport
`, "\n")

func (o *memberClusterOptions) validateAndComplete() error {
	if o.namespace == "" {
		return fmt.Errorf("namespace must be specified")
	}
	version, err := validateManifestOptions(o.antreaVersion, o.filename, o.manifestSHA256)
	if err != nil {
		return err
	}
	o.antreaVersion = version
	return nil
}

func NewMemberClusterCmd() *cobra.Command {
	command := &cobra.Command{
		Use:     "membercluster",
		Args:    cobra.MaximumNArgs(0),
		Short:   "Deploy Antrea Multi-cluster to a member cluster",
		Long:    "Deploy Antrea Multi-cluster to a member cluster in a Namespace",
		Example: memberClusterExamples,
		RunE:    memberClusterRunE,
	}
	o := &memberClusterOptions{}
	memberClusterOpts = o
	command.Flags().StringVarP(&o.namespace, "namespace", "n", "", "Namespace to deploy Antrea Multi-cluster")
	command.Flags().StringVarP(&o.antreaVersion, "antrea-version", "", defaultManifestVersion(),
		"Antrea Multi-cluster release version to deploy; defaults to antctl's own version when manifests are embedded, "+
			"ignored when manifest-file is provided")
	command.Flags().StringVarP(&o.filename, "manifest-file", "f", "", "path to the Antrea Multi-cluster deployment manifest file for member cluster")

	command.Flags().StringVar(&o.manifestSHA256, "manifest-sha256", "",
		"expected manifest SHA-256 as 64 hexadecimal characters with an optional sha256: prefix; "+
			"required for downloaded manifests, "+
			"also verifies embedded manifests and local files when provided")

	return command
}

func memberClusterRunE(cmd *cobra.Command, _ []string) error {
	if err := memberClusterOpts.validateAndComplete(); err != nil {
		return err
	}

	return deploy(cmd, memberRole, memberClusterOpts.antreaVersion, memberClusterOpts.namespace, memberClusterOpts.filename, memberClusterOpts.manifestSHA256)
}
