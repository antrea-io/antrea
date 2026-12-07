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

package podpolicyrealization

import (
	"context"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	"antrea.io/antrea/v2/pkg/apis/controlplane"
	"antrea.io/antrea/v2/pkg/apis/controlplane/v1beta2"
)

type REST struct {
	querier PodPolicyRealizationQuerier
}

var (
	_ rest.Storage              = &REST{}
	_ rest.Scoper               = &REST{}
	_ rest.Getter               = &REST{}
	_ rest.SingularNameProvider = &REST{}
)

// PodPolicyRealizationQuerier is the interface required by the handler.
type PodPolicyRealizationQuerier interface {
	// GetPodPolicyRealization returns the AppliedToGroups that select the Pod and the internal
	// NetworkPolicies applied to it through those groups, with the Pod's UID. The boolean is false
	// when the Pod has not been processed yet and the caller should retry.
	GetPodPolicyRealization(namespace, name string) (*controlplane.PodPolicyRealization, bool)
}

// NewREST returns a REST object that will work against API services.
func NewREST(querier PodPolicyRealizationQuerier) *REST {
	return &REST{querier}
}

func (r *REST) New() runtime.Object {
	return &controlplane.PodPolicyRealization{}
}

func (r *REST) Destroy() {
}

func (r *REST) Get(ctx context.Context, name string, options *metav1.GetOptions) (runtime.Object, error) {
	ns, ok := request.NamespaceFrom(ctx)
	if !ok || len(ns) == 0 {
		return nil, errors.NewBadRequest("Namespace parameter required.")
	}
	realization, processed := r.querier.GetPodPolicyRealization(ns, name)
	if !processed {
		// NotFound tells the agent to retry. Returning an empty object instead would be
		// indistinguishable from "no policy applies to this Pod", and would let the agent
		// enable the Pod's network before its policies are known.
		return nil, errors.NewNotFound(v1beta2.Resource("podpolicyrealizations"), name)
	}
	return realization, nil
}

func (r *REST) NamespaceScoped() bool {
	return true
}

func (r *REST) GetSingularName() string {
	return "podpolicyrealization"
}
