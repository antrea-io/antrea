// Copyright 2021 Antrea Authors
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

package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"

	admv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/klog/v2"

	crdv1beta1 "antrea.io/antrea/v2/pkg/apis/crd/v1beta1"
	crdv1beta2 "antrea.io/antrea/v2/pkg/apis/crd/v1beta2"
	"antrea.io/antrea/v2/pkg/controller/crdconversion"
	"antrea.io/antrea/v2/pkg/ipam/ipallocator"
	utilip "antrea.io/antrea/v2/pkg/util/ip"
)

type specifiedEgressIP struct {
	value  string
	ip     net.IP
	family corev1.IPFamily
}

func parseSpecifiedEgressIPs(spec *crdv1beta2.EgressSpec) ([]specifiedEgressIP, error) {
	if len(spec.EgressIPs) > 2 {
		return nil, fmt.Errorf("spec.egressIPs must contain at most two addresses, one for each IP family")
	}

	values := spec.EgressIPs
	parsed := make([]specifiedEgressIP, 0, len(values))
	families := sets.New[corev1.IPFamily]()
	for _, value := range values {
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" {
			return nil, fmt.Errorf("IP %s is not valid", value)
		}
		if address.Is4In6() {
			return nil, fmt.Errorf("address %s is IPv4-mapped IPv6; use %s instead", value, address.Unmap())
		}
		family := utilip.IPFamilyForAddress(address)
		if families.Has(family) {
			return nil, fmt.Errorf("spec.egressIPs contains multiple addresses for IP family %s", family)
		}
		families.Insert(family)
		parsed = append(parsed, specifiedEgressIP{value: value, ip: net.IP(address.AsSlice()), family: family})
	}
	return parsed, nil
}

func parseIPFamilies(spec *crdv1beta2.EgressSpec) ([]corev1.IPFamily, error) {
	if len(spec.IPFamilies) > 2 {
		return nil, fmt.Errorf("spec.ipFamilies must contain at most two entries")
	}
	families := sets.New[corev1.IPFamily]()
	for _, family := range spec.IPFamilies {
		switch family {
		case corev1.IPv4Protocol, corev1.IPv6Protocol:
		default:
			return nil, fmt.Errorf("spec.ipFamilies entries must be IPv4 or IPv6")
		}
		if families.Has(family) {
			return nil, fmt.Errorf("spec.ipFamilies contains duplicate IP family %s", family)
		}
		families.Insert(family)
	}
	return spec.IPFamilies, nil
}

func egressIPConfigurationEqual(oldSpec, newSpec *crdv1beta2.EgressSpec) bool {
	return slices.Equal(oldSpec.EgressIPs, newSpec.EgressIPs) &&
		oldSpec.ExternalIPPool == newSpec.ExternalIPPool &&
		slices.Equal(oldSpec.IPFamilies, newSpec.IPFamilies)
}

func (c *EgressController) validateEgressConfiguration(oldEgress, newEgress *crdv1beta2.Egress) error {
	specifiedIPs, err := parseSpecifiedEgressIPs(&newEgress.Spec)
	if err != nil {
		return err
	}
	ipFamilies, err := parseIPFamilies(&newEgress.Spec)
	if err != nil {
		return err
	}
	if len(specifiedIPs) > 0 && len(ipFamilies) > 0 {
		if len(specifiedIPs) != len(ipFamilies) {
			return fmt.Errorf("spec.egressIPs and spec.ipFamilies must contain the same number of entries")
		}
		for i := range specifiedIPs {
			if specifiedIPs[i].family != ipFamilies[i] {
				return fmt.Errorf("spec.egressIPs[%d] has IP family %s which does not match spec.ipFamilies[%d] %s", i, specifiedIPs[i].family, i, ipFamilies[i])
			}
		}
	}
	if newEgress.Spec.ExternalIPPool == "" {
		if len(specifiedIPs) == 0 {
			return fmt.Errorf("an Egress IP or ExternalIPPool must be specified")
		}
		return nil
	}

	// Allow unrelated updates when the referenced pool has already been deleted.
	if egressIPConfigurationEqual(&oldEgress.Spec, &newEgress.Spec) {
		return nil
	}
	poolName := newEgress.Spec.ExternalIPPool
	poolFamilies, err := c.externalIPAllocator.IPPoolIPFamilies(poolName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			// Like v1beta1, automatic allocation may wait for the Pool to be created.
			if len(specifiedIPs) == 0 {
				return nil
			}
			return fmt.Errorf("ExternalIPPool %s does not exist", poolName)
		}
		return fmt.Errorf("failed to determine IP families for ExternalIPPool %s: %w", poolName, err)
	}
	// A Pool may have been recreated with different ranges. Permit clearing the obsolete IP even when no new
	// allocation is currently possible, but do not exempt changes of Pool or families, or requests to clear a valid IP.
	if len(oldEgress.Spec.EgressIPs) > 0 && len(specifiedIPs) == 0 && oldEgress.Spec.ExternalIPPool == poolName {
		oldIPs, err := parseSpecifiedEgressIPs(&oldEgress.Spec)
		if err != nil {
			return err
		}
		var oldFamilies []corev1.IPFamily
		obsolete := false
		for _, ip := range oldIPs {
			oldFamilies = append(oldFamilies, ip.family)
			if !c.externalIPAllocator.IPPoolHasIP(poolName, ip.ip) {
				obsolete = true
			}
		}
		familiesUnchanged := slices.Equal(oldEgress.Spec.IPFamilies, ipFamilies) ||
			len(oldEgress.Spec.IPFamilies) == 0 && slices.Equal(oldFamilies, ipFamilies)
		if obsolete && familiesUnchanged {
			return nil
		}
	}
	if poolFamilies.Len() == 0 {
		// Automatic allocation is retried when IP ranges are added to the Pool.
		if len(specifiedIPs) == 0 {
			return nil
		}
		return fmt.Errorf("ExternalIPPool %s does not contain any IP ranges", poolName)
	}
	for _, family := range ipFamilies {
		if !poolFamilies.Has(family) {
			return fmt.Errorf("IP family %s is not available in ExternalIPPool %s", family, poolName)
		}
	}
	for _, specifiedIP := range specifiedIPs {
		hasIP, err := c.externalIPPoolHasIP(poolName, specifiedIP.ip)
		if err != nil {
			return fmt.Errorf("failed to check IP %s in ExternalIPPool %s: %w", specifiedIP.value, poolName, err)
		}
		if !hasIP {
			return fmt.Errorf("IP %s is not within the IP range", specifiedIP.value)
		}
	}
	return nil
}

func (c *EgressController) externalIPPoolHasIP(poolName string, ip net.IP) (bool, error) {
	if c.externalIPAllocator.IPPoolHasIP(poolName, ip) {
		return true, nil
	}
	// The informer handler may not have initialized or updated the allocator yet.
	// Check a fresh Pool snapshot without modifying allocator state.
	pool, err := c.crdClient.CrdV1beta2().ExternalIPPools().Get(context.TODO(), poolName, metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	for _, ipRange := range pool.Spec.IPRanges {
		allocator, err := func() (*ipallocator.SingleIPAllocator, error) {
			if ipRange.CIDR != "" {
				_, cidr, err := net.ParseCIDR(ipRange.CIDR)
				if err != nil {
					return nil, err
				}
				return ipallocator.NewCIDRAllocator(cidr, nil)
			}
			start, end := net.ParseIP(ipRange.Start), net.ParseIP(ipRange.End)
			if start == nil || end == nil {
				return nil, fmt.Errorf("invalid IP range %s-%s", ipRange.Start, ipRange.End)
			}
			return ipallocator.NewIPRangeAllocator(start, end)
		}()
		if err != nil {
			return false, err
		}
		if allocator.Has(ip) {
			return true, nil
		}
	}
	return false, nil
}

func (c *EgressController) ValidateEgress(review *admv1.AdmissionReview) *admv1.AdmissionResponse {
	var result *metav1.Status
	var msg string
	allowed := true

	klog.V(2).Info("Validating Egress", "request", review.Request)
	if err := crdconversion.ValidateAdmissionRequest(review.Request); err != nil {
		return newAdmissionResponseForErr(err)
	}
	version := review.Request.Resource.Version
	switch version {
	case crdv1beta1.SchemeGroupVersion.Version:
		var newObj, oldObj crdv1beta1.Egress
		if err := decodeAdmissionObjects(review, &newObj, &oldObj); err != nil {
			klog.ErrorS(err, "Error de-serializing v1beta1 Egress")
			return newAdmissionResponseForErr(err)
		}
		allowed, msg = c.validateV1beta1EgressRequest(review.Request.Operation, &oldObj, &newObj)
		if allowed && review.Request.Operation == admv1.Update {
			allowed, msg = c.validateV1beta1EgressProjection(review)
		}
	case crdv1beta2.SchemeGroupVersion.Version:
		var newObj, oldObj crdv1beta2.Egress
		if err := decodeAdmissionObjects(review, &newObj, &oldObj); err != nil {
			klog.ErrorS(err, "Error de-serializing v1beta2 Egress")
			return newAdmissionResponseForErr(err)
		}
		allowed, msg = c.validateV1beta2EgressRequest(review.Request.Operation, &oldObj, &newObj)
	default:
		return newAdmissionResponseForErr(fmt.Errorf("unsupported Egress API version %q", version))
	}

	if msg != "" {
		result = &metav1.Status{
			Message: msg,
		}
	}
	return &admv1.AdmissionResponse{
		Allowed: allowed,
		Result:  result,
	}
}

func decodeAdmissionObjects(review *admv1.AdmissionReview, newObj, oldObj interface{}) error {
	if review.Request.Object.Raw != nil {
		if err := json.Unmarshal(review.Request.Object.Raw, newObj); err != nil {
			return err
		}
	}
	if review.Request.OldObject.Raw != nil {
		if err := json.Unmarshal(review.Request.OldObject.Raw, oldObj); err != nil {
			return err
		}
	}
	return nil
}

func (c *EgressController) validateV1beta1EgressProjection(review *admv1.AdmissionReview) (bool, string) {
	var oldObject, newObject unstructured.Unstructured
	if err := decodeAdmissionObjects(review, &newObject, &oldObject); err != nil {
		return false, err.Error()
	}
	if !crdconversion.IsV1beta2EgressProjection(&oldObject) {
		return true, ""
	}
	oldV2, err := convertV1beta1EgressForValidation(&oldObject)
	if err != nil {
		return false, err.Error()
	}
	newV2, err := convertV1beta1EgressForValidation(&newObject)
	if err != nil {
		return false, err.Error()
	}
	if requiresDualStackEgress(oldV2) {
		// Keep unrelated updates possible for existing dual-stack objects, but reject changes that could discard
		// their hidden IPs. A v1beta2 client must explicitly change the complete IP configuration.
		if !egressIPConfigurationEqual(&oldV2.Spec, &newV2.Spec) {
			return false, "v1beta1 clients cannot change the IP configuration of a dual-stack Egress; use v1beta2"
		}
		return true, ""
	}
	return c.validateV1beta2EgressRequest(review.Request.Operation, oldV2, newV2)
}

func convertV1beta1EgressForValidation(object *unstructured.Unstructured) (*crdv1beta2.Egress, error) {
	if object.GetAPIVersion() == "" {
		object.SetAPIVersion(crdv1beta1.SchemeGroupVersion.String())
	}
	converted, status := crdconversion.ConvertEgress(object, crdv1beta2.SchemeGroupVersion.String())
	if status.Status != metav1.StatusSuccess {
		return nil, fmt.Errorf("failed to convert Egress for validation: %s", status.Message)
	}
	var result crdv1beta2.Egress
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(converted.Object, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func validateBandwidth(name, rate, burst string) (bool, string) {
	if _, err := resource.ParseQuantity(rate); err != nil {
		return false, fmt.Sprintf("Rate %s in Egress %s is invalid: %v", rate, name, err)
	}
	if _, err := resource.ParseQuantity(burst); err != nil {
		return false, fmt.Sprintf("Burst %s in Egress %s is invalid: %v", burst, name, err)
	}
	return true, ""
}

func (c *EgressController) validateV1beta1EgressRequest(operation admv1.Operation, oldEgress, newEgress *crdv1beta1.Egress) (bool, string) {
	if operation == admv1.Delete {
		return true, ""
	}
	if len(newEgress.Spec.EgressIPs) > 0 {
		return false, "spec.egressIPs is not supported yet"
	}
	if len(newEgress.Spec.ExternalIPPools) > 0 {
		return false, "spec.externalIPPools is not supported yet"
	}
	if newEgress.Spec.Bandwidth != nil {
		if allowed, msg := validateBandwidth(newEgress.Name, newEgress.Spec.Bandwidth.Rate, newEgress.Spec.Bandwidth.Burst); !allowed {
			return allowed, msg
		}
	}
	// Preserve the historical v1beta1 behavior: unrelated updates are allowed, and a Pool is checked only when both
	// the singular Egress IP and Pool fields are set and changed.
	if newEgress.Spec.EgressIP == oldEgress.Spec.EgressIP && newEgress.Spec.ExternalIPPool == oldEgress.Spec.ExternalIPPool {
		return true, ""
	}
	if err := c.validateEgressIPOverlap(newEgress.Name, newEgress.Spec.ExternalIPPool, []string{newEgress.Spec.EgressIP}, oldEgress.Spec.EgressIP != newEgress.Spec.EgressIP); err != nil {
		return false, err.Error()
	}
	if newEgress.Spec.EgressIP == "" || newEgress.Spec.ExternalIPPool == "" {
		return true, ""
	}
	ip := net.ParseIP(newEgress.Spec.EgressIP)
	if ip == nil {
		return false, fmt.Sprintf("IP %s is not valid", newEgress.Spec.EgressIP)
	}
	if !c.externalIPAllocator.IPPoolExists(newEgress.Spec.ExternalIPPool) {
		return false, fmt.Sprintf("ExternalIPPool %s does not exist", newEgress.Spec.ExternalIPPool)
	}
	if !c.externalIPAllocator.IPPoolHasIP(newEgress.Spec.ExternalIPPool, ip) {
		return false, fmt.Sprintf("IP %s is not within the IP range", newEgress.Spec.EgressIP)
	}
	return true, ""
}

func (c *EgressController) validateV1beta2EgressRequest(operation admv1.Operation, oldEgress, newEgress *crdv1beta2.Egress) (bool, string) {
	if operation == admv1.Delete {
		return true, ""
	}
	if newEgress.Spec.Bandwidth != nil {
		if allowed, msg := validateBandwidth(newEgress.Name, newEgress.Spec.Bandwidth.Rate, newEgress.Spec.Bandwidth.Burst); !allowed {
			return allowed, msg
		}
	}
	if err := c.validateEgressConfiguration(oldEgress, newEgress); err != nil {
		return false, err.Error()
	}
	ipsChanged := !slices.Equal(oldEgress.Spec.EgressIPs, newEgress.Spec.EgressIPs)
	if ipsChanged || oldEgress.Spec.ExternalIPPool != newEgress.Spec.ExternalIPPool {
		if err := c.validateEgressIPOverlap(newEgress.Name, newEgress.Spec.ExternalIPPool, newEgress.Spec.EgressIPs, ipsChanged); err != nil {
			return false, err.Error()
		}
	}
	return true, ""
}

// validateEgressIPOverlap allows only manually managed Egresses to share an identical IP group.
func (c *EgressController) validateEgressIPOverlap(name, pool string, ips []string, ipsChanged bool) error {
	if !ipsChanged && pool == "" {
		return nil
	}
	requested := sets.New[string]()
	for _, value := range ips {
		if ip := net.ParseIP(value); ip != nil {
			requested.Insert(ip.String())
		}
	}
	conflict, err := c.findEgressIPConflict(name, requested, func(otherPool string, identical bool) bool {
		return pool != "" || otherPool != "" || !identical
	})
	if err != nil {
		return err
	}
	if conflict != nil {
		if pool != "" && pool == conflict.Spec.ExternalIPPool {
			return fmt.Errorf("Egress IPs overlap with Egress %s in ExternalIPPool %s; pool reservations cannot be shared", conflict.Name, pool)
		}
		if pool != "" || conflict.Spec.ExternalIPPool != "" {
			return fmt.Errorf("Egress IPs overlap with Egress %s; IPs managed by an ExternalIPPool cannot be shared", conflict.Name)
		}
		return fmt.Errorf("Egress IPs partially overlap with Egress %s; only identical IP groups may be shared", conflict.Name)
	}
	return nil
}

// findEgressIPConflict checks canonical IPs against other Egresses. A nil isConflict predicate
// requires every requested address to be unused.
func (c *EgressController) findEgressIPConflict(name string, requested sets.Set[string], isConflict func(otherPool string, identical bool) bool) (*crdv1beta2.Egress, error) {
	conflicts := func(egress *crdv1beta2.Egress) bool {
		other := sets.New[string]()
		for _, value := range egress.Spec.EgressIPs {
			if ip := net.ParseIP(value); ip != nil {
				other.Insert(ip.String())
			}
		}
		return requested.Intersection(other).Len() > 0 && (isConflict == nil || isConflict(egress.Spec.ExternalIPPool, requested.Equal(other)))
	}
	for ip := range requested {
		egresses, err := c.egressIndexer.ByIndex(egressIPIndex, ip)
		if err != nil {
			return nil, err
		}
		for _, obj := range egresses {
			existing := obj.(*crdv1beta2.Egress)
			if existing.Name == name || !conflicts(existing) {
				continue
			}
			// Recheck only a potential conflict so stale deletions and edits do not block reuse.
			// Concurrent creates can be absent from the index. Agent reservations reject partial overlaps.
			current, err := c.crdClient.CrdV1beta2().Egresses().Get(context.TODO(), existing.Name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if conflicts(current) {
				return current, nil
			}
		}
	}
	return nil, nil
}

func newAdmissionResponseForErr(err error) *admv1.AdmissionResponse {
	return &admv1.AdmissionResponse{
		Result: &metav1.Status{
			Message: err.Error(),
		},
	}
}
