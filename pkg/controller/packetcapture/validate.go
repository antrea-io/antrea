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

package packetcapture

import (
	"encoding/json"
	"fmt"
	"reflect"

	admv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/apis"
	crdv1alpha1 "antrea.io/antrea/v2/pkg/apis/crd/v1alpha1"
	"antrea.io/antrea/v2/pkg/controller/validation"
	"antrea.io/antrea/v2/pkg/util/sftp"
)

// Validator validates PacketCapture admission requests.
type Validator struct {
	client kubernetes.Interface
	// fileServerAuthNamespace is the Namespace holding the file server authentication Secret
	// (the Antrea Namespace).
	fileServerAuthNamespace string
}

// NewValidator returns a Validator for PacketCapture CRs. fileServerAuthNamespace is the
// Namespace where the file server authentication Secret lives (the Antrea Namespace).
func NewValidator(client kubernetes.Interface, fileServerAuthNamespace string) *Validator {
	return &Validator{
		client:                  client,
		fileServerAuthNamespace: fileServerAuthNamespace,
	}
}

func (v *Validator) Validate(review *admv1.AdmissionReview) *admv1.AdmissionResponse {
	klog.V(2).InfoS("Validating PacketCapture", "request", review.Request)
	var newObj, oldObj crdv1alpha1.PacketCapture
	if review.Request.Object.Raw != nil {
		if err := json.Unmarshal(review.Request.Object.Raw, &newObj); err != nil {
			klog.ErrorS(err, "Error de-serializing current PacketCapture")
			return newAdmissionResponseForErr(err)
		}
	}
	if review.Request.OldObject.Raw != nil {
		if err := json.Unmarshal(review.Request.OldObject.Raw, &oldObj); err != nil {
			klog.ErrorS(err, "Error de-serializing old PacketCapture")
			return newAdmissionResponseForErr(err)
		}
	}

	response := &admv1.AdmissionResponse{Allowed: true}
	if review.Request.Operation != admv1.Create && review.Request.Operation != admv1.Update {
		return response
	}
	fileServer := newObj.Spec.FileServer
	// An unchanged fileServer was already authorized when it was set. Allow unrelated
	// updates, including for legacy resources without host key settings.
	if fileServer == nil || (review.Request.Operation == admv1.Update && reflect.DeepEqual(oldObj.Spec.FileServer, fileServer)) {
		return response
	}
	if err := v.validateFileServer(fileServer, review.Request.UserInfo); err != nil {
		return newAdmissionResponseForErr(err)
	}
	if fileServer.InsecureSkipHostKeyVerification {
		response.Warnings = []string{sftp.HostKeyVerificationWarning}
	}
	return response
}

func (v *Validator) validateFileServer(fileServer *crdv1alpha1.PacketCaptureFileServer, userInfo authenticationv1.UserInfo) error {
	if _, err := sftp.ParseSFTPUploadUrl(fileServer.URL); err != nil {
		return fmt.Errorf("spec.fileServer.url: %w", err)
	}
	if err := sftp.ValidateHostKey(fileServer.HostPublicKey, fileServer.InsecureSkipHostKeyVerification); err != nil {
		return fmt.Errorf("spec.fileServer: %w", err)
	}
	// The agent reads the fixed authentication Secret using its own ServiceAccount.
	// Require the requester to have access to the Secret before the agent can use it
	// to authenticate to a file server of the requester's choosing.
	status, err := validation.AuthorizeSecretGet(v.client, userInfo, v.fileServerAuthNamespace, apis.AntreaPacketCaptureFileServerAuthSecretName)
	if err != nil {
		return fmt.Errorf("failed to authorize access to file server authentication Secret %s/%s: %w", v.fileServerAuthNamespace, apis.AntreaPacketCaptureFileServerAuthSecretName, err)
	}
	if !status.Allowed {
		klog.InfoS("Rejecting PacketCapture: requester cannot read the file server authentication Secret",
			"user", userInfo.Username, "secret", klog.KRef(v.fileServerAuthNamespace, apis.AntreaPacketCaptureFileServerAuthSecretName),
			"reason", status.Reason, "evaluationError", status.EvaluationError)
		return fmt.Errorf("user %q is not authorized to get Secret %s/%s used to authenticate to the file server", userInfo.Username, v.fileServerAuthNamespace, apis.AntreaPacketCaptureFileServerAuthSecretName)
	}
	return nil
}

func newAdmissionResponseForErr(err error) *admv1.AdmissionResponse {
	return &admv1.AdmissionResponse{
		Result: &metav1.Status{
			Message: err.Error(),
		},
	}
}
