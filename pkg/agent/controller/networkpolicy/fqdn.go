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

package networkpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"antrea.io/libOpenflow/protocol"
	"antrea.io/ofnet/ofctrl"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/klog/v2"
	"k8s.io/utils/clock"

	"antrea.io/antrea/v2/pkg/agent/openflow"
	"antrea.io/antrea/v2/pkg/agent/types"
	binding "antrea.io/antrea/v2/pkg/ovs/openflow"
	utilsets "antrea.io/antrea/v2/pkg/util/sets"
	dnsutil "antrea.io/antrea/v2/third_party/dns"
)

const (
	kubeDNSServiceHost = "KUBE_DNS_SERVICE_HOST"
	kubeDNSServicePort = "KUBE_DNS_SERVICE_PORT"

	ruleRealizationTimeout = 2 * time.Second
	dnsRequestTimeout      = 10 * time.Second
	// dnsErrorLogBurst and dnsErrorLogInterval allow small bursts of distinct FQDN
	// DNS failures to be logged individually while rate-limiting error storms (e.g.
	// during a cluster DNS outage) to one Error log per interval.
	dnsErrorLogInterval = 10 * time.Second
	dnsErrorLogBurst    = 5
)

// fqdnSelectorItem is a selector that selects FQDNs,
// either by exact name match or by regex pattern.
type fqdnSelectorItem struct {
	matchName  string
	matchRegex string
}

func (fs *fqdnSelectorItem) String() string {
	if fs.matchRegex != "" {
		return "matchRegex:" + fs.matchRegex
	}
	return "matchName:" + fs.matchName
}

// matches knows if a FQDN is selected by a fqdnSelectorItem. The compiled regex of a selector which
// selects FQDNs by wildcard expression is cached in selectorItemToRegex, as every DNS response is
// matched against every fqdnSelectorItem known to the controller.
// fqdnSelectorMutex must have been acquired by the caller.
func (f *fqdnController) matches(selectorItem fqdnSelectorItem, fqdn string) bool {
	if selectorItem.matchRegex == "" {
		return selectorItem.matchName == fqdn
	}
	re, ok := f.selectorItemToRegex[selectorItem]
	if !ok {
		var err error
		// The pattern is built by toRegex from an expression which the antrea-controller validated,
		// hence this is not expected to fail. A nil regex is cached on failure, so that the
		// selector consistently matches no FQDN, without the error being logged again.
		if re, err = regexp.Compile(selectorItem.matchRegex); err != nil {
			klog.ErrorS(err, "Invalid FQDN selector regex, it will not match any FQDN", "fqdnSelector", &selectorItem)
		}
		f.selectorItemToRegex[selectorItem] = re
	}
	return re != nil && re.MatchString(fqdn)
}

// dnsMeta stores the name resolution results of a FQDN,
// including the IP addresses resolved, as well as the
// expirationTime of the records, which is the DNS response
// receiving time plus lowest applicable TTL.
type dnsMeta struct {
	// Key for responseIPs is the string representation of the IP.
	// It helps to quickly identify IP address updates when a
	// new DNS response is received.
	responseIPs map[string]ipWithExpiration
}

type ipWithExpiration struct {
	ip             net.IP
	expirationTime time.Time
}

// subscriber is a entity that subsribes for datapath rule realization
// results of a specific FQDN. It is needed in case of DNS query interception:
// the fqdnController needs to make sure that all fqdn rules that DNS
// query affects is realized, before sending the DNS query back to the
// original requesting client.
type subscriber struct {
	waitCh           chan error
	rulesToSyncCount int
}

// ruleRealizationUpdate is a rule realization result reported by policy
// rule reconciler.
type ruleRealizationUpdate struct {
	ruleId string
	err    error
}

// ruleSyncTracker tracks the realization status of FQDN rules that are
// applied to workloads on this Node.
type ruleSyncTracker struct {
	mutex sync.RWMutex
	// updateCh is the channel used by the rule reconciler to report rule realization status.
	updateCh chan ruleRealizationUpdate
	// ruleToSubscribers keeps track of the subscribers that are currently subscribed
	// to each dirty rule. Once an update of the rule realization status is received,
	// all subscribers for that rule are notified (either an error or success), after
	// which the rule entry is deleted from ruleToSubscribers.
	ruleToSubscribers map[string][]*subscriber
	// dirtyRules is collection of dirty rule IDs to be synced. Once the rule sync is
	// successful, its ID is removed from this set. Otherwise it will stay in the
	// dirtyRules set. This is to ensure that the fqdnController does not send
	// DNS response which has a fqdn rule that previously failed to realize.
	dirtyRules sets.Set[string]
}

type fqdnController struct {
	// ofClient is the Openflow interface.
	ofClient openflow.Client
	// dnsServerAddr stores the coreDNS server address, or the user provided DNS server address.
	dnsServerAddr string
	minTTL        uint32

	// dirtyRuleHandler is a callback that is run upon finding a rule out-of-sync.
	dirtyRuleHandler func(string)
	// A single instance of ruleSyncTracker.
	ruleSyncTracker *ruleSyncTracker
	// fqdnCache tracks the FQDNs this controller knows about: the IPs they resolve
	// to, the fqdnSelectorItems which select them, and the DNS query which refreshes
	// each of them once its records expire. It bounds the number of tracked FQDNs,
	// globally and per selector, evicting the least recently used ones.
	fqdnCache *fqdnCache
	// idAllocator provides interfaces to allocateForRule and release uint32 id.
	idAllocator *idAllocator

	fqdnRuleToPodsMutex sync.Mutex
	// The mapping between FQDN rule IDs and the Pod's ofPort IDs that the rule selects.
	fqdnRuleToSelectedPods map[string]sets.Set[int32]

	// fqdnSelectorMutex serializes the compound updates of selectorItemToRuleIDs,
	// selectorItemToRegex and fqdnCache. The fqdnCache has its own lock, as the
	// workers making DNS queries access it without holding this one; it must always
	// be acquired after this one.
	fqdnSelectorMutex sync.Mutex
	// selectorItemToRegex caches the compiled regex of the fqdnSelectorItems which select FQDNs by
	// wildcard expression (see matches). The compiled regex cannot be stored in fqdnSelectorItem
	// itself, as it is used as a map key and must remain comparable.
	// fqdnSelectorMutex must be acquired for any access to this map.
	selectorItemToRegex map[fqdnSelectorItem]*regexp.Regexp
	// selectorItemToRuleIDs maps each fqdnSelectorItem to the rules that contain the selector.
	selectorItemToRuleIDs map[fqdnSelectorItem]sets.Set[string]
	ipv4Enabled           bool
	ipv6Enabled           bool
	gwPort                uint32
	dnsErrorLogLimiter    *rate.Limiter
	dnsErrorSuppressed    atomic.Int64

	// clock allows injecting a custom (fake) clock in unit tests.
	clock clock.Clock
}

func newFQDNController(client openflow.Client, allocator *idAllocator, dnsServerOverride string, dirtyRuleHandler func(string), v4Enabled, v6Enabled bool, gwPort uint32, clock clock.WithTicker, fqdnCacheMinTTL uint32) (*fqdnController, error) {
	controller := &fqdnController{
		ofClient:               client,
		dirtyRuleHandler:       dirtyRuleHandler,
		ruleSyncTracker:        &ruleSyncTracker{updateCh: make(chan ruleRealizationUpdate, 1), ruleToSubscribers: map[string][]*subscriber{}, dirtyRules: sets.New[string]()},
		idAllocator:            allocator,
		fqdnCache:              newFQDNCache(clock, maxTrackedFQDNs, maxFQDNsPerSelector),
		fqdnRuleToSelectedPods: map[string]sets.Set[int32]{},
		selectorItemToRegex:    map[fqdnSelectorItem]*regexp.Regexp{},
		selectorItemToRuleIDs:  map[fqdnSelectorItem]sets.Set[string]{},
		ipv4Enabled:            v4Enabled,
		ipv6Enabled:            v6Enabled,
		gwPort:                 gwPort,
		dnsErrorLogLimiter:     rate.NewLimiter(rate.Every(dnsErrorLogInterval), dnsErrorLogBurst),
		clock:                  clock,
		minTTL:                 fqdnCacheMinTTL,
	}
	if controller.ofClient != nil {
		if err := controller.ofClient.NewDNSPacketInConjunction(dnsInterceptRuleID); err != nil {
			return nil, fmt.Errorf("failed to install flow for DNS response interception: %w", err)
		}
	}
	if dnsServerOverride != "" {
		klog.InfoS("DNS server override provided by user", "dnsServer", dnsServerOverride)
		controller.dnsServerAddr = dnsServerOverride
	} else {
		host, port := os.Getenv(kubeDNSServiceHost), os.Getenv(kubeDNSServicePort)
		if host == "" || port == "" {
			klog.InfoS("Unable to derive DNS server from the kube-dns Service, will fall back to local resolver and DNS names matching the configured cluster domain suffix are not supported")
			controller.dnsServerAddr = ""
		} else {
			controller.dnsServerAddr = net.JoinHostPort(host, port)
			klog.InfoS("Using kube-dns Service for DNS requests", "dnsServer", controller.dnsServerAddr)
		}
	}
	return controller, nil
}

// fqdnToSelectorItem converts a FQDN expression to a fqdnSelectorItem.
func fqdnToSelectorItem(fqdn string) fqdnSelectorItem {
	fqdn = strings.ToLower(fqdn)
	if strings.Contains(fqdn, "*") {
		return fqdnSelectorItem{
			matchRegex: toRegex(fqdn),
		}
	}
	return fqdnSelectorItem{matchName: fqdn}
}

// toRegex converts a FQDN wildcard expression to the regex pattern used to
// match FQDNs against.
func toRegex(pattern string) string {
	pattern = strings.TrimSpace(pattern)

	// Replace "." as a regex literal, since it's recogized as a separator in FQDN.
	pattern = strings.ReplaceAll(pattern, ".", "[.]")
	// Replace "*" with ".*".
	pattern = strings.ReplaceAll(pattern, "*", ".*")

	// Anchor the regex match expression.
	return "^" + pattern + "$"
}

// dirtyRulesForSelectors marks the rules using each of the given fqdnSelectorItems
// as dirty, so that they are realized again. It is used when the set of FQDNs
// tracked for a selector changed for a reason unrelated to the FQDN being
// resolved, which is the case when tracking a FQDN evicts another one.
// fqdnSelectorMutex must have been acquired by the caller.
func (f *fqdnController) dirtyRulesForSelectors(selectorItems sets.Set[fqdnSelectorItem]) {
	for selectorItem := range selectorItems {
		for ruleID := range f.selectorItemToRuleIDs[selectorItem] {
			klog.V(4).InfoS("Reconciling dirty rule for evicted FQDN addresses", "ruleID", ruleID)
			f.dirtyRuleHandler(ruleID)
		}
	}
}

// getIPsForFQDNSelectors retrieves the current IP addresses cached for FQDNs that
// matches the selection criteria of a v1beta2.FQDN selector.
func (f *fqdnController) getIPsForFQDNSelectors(fqdns []string) []net.IP {
	f.fqdnSelectorMutex.Lock()
	defer f.fqdnSelectorMutex.Unlock()
	var matchedIPs []net.IP
	for _, fqdn := range fqdns {
		fqdnSelectorItem := fqdnToSelectorItem(fqdn)
		if _, ok := f.selectorItemToRuleIDs[fqdnSelectorItem]; !ok {
			klog.ErrorS(nil, "FQDN selector is not known to the controller, cannot get IPs", "fqdnSelector", &fqdnSelectorItem)
			return matchedIPs
		}
		for _, matchedFQDN := range f.fqdnCache.fqdnsFor(fqdnSelectorItem) {
			if dnsMeta, _, resolved := f.fqdnCache.meta(matchedFQDN); resolved {
				for _, ipData := range dnsMeta.responseIPs {
					matchedIPs = append(matchedIPs, ipData.ip)
				}
			}
		}
	}
	return matchedIPs
}

// addFQDNRule adds a new FQDN rule to fqdnSelectorItem mapping, as well as the OFAddresses of
// Pods selected by the FQDN rule.
func (f *fqdnController) addFQDNRule(ruleID string, fqdns []string, podOFAddrs sets.Set[int32]) error {
	f.addFQDNSelector(ruleID, fqdns)
	return f.updateRuleSelectedPods(ruleID, podOFAddrs)
}

func (f *fqdnController) addFQDNSelector(ruleID string, fqdns []string) {
	f.fqdnSelectorMutex.Lock()
	defer f.fqdnSelectorMutex.Unlock()
	// affectedSelectors accumulates the other fqdnSelectorItems which stopped tracking
	// some of their FQDNs because tracking the FQDNs of the selectors being added
	// evicted them.
	affectedSelectors := sets.New[fqdnSelectorItem]()
	for _, fqdn := range fqdns {
		fqdnSelectorItem := fqdnToSelectorItem(fqdn)
		ruleIDs, exists := f.selectorItemToRuleIDs[fqdnSelectorItem]
		if !exists {
			// This is a new fqdnSelectorItem.
			f.selectorItemToRuleIDs[fqdnSelectorItem] = sets.New[string](ruleID)
			// Existing FQDNs in the cache needs to be matched against this fqdnSelectorItem to update the mapping.
			if fqdnSelectorItem.matchRegex != "" {
				// As the selector matches regex, all existing FQDNs can potentially match it.
				// Note that if more than maxFQDNsPerSelector existing FQDNs match the selector,
				// which of them the selector ends up tracking depends on the iteration order.
				// The others will start being tracked for this selector as they are resolved
				// again by the client Pods (see onDNSResponse).
				var matchedFQDNs []string
				for _, resolvedFQDN := range f.fqdnCache.resolvedFQDNs() {
					if f.matches(fqdnSelectorItem, resolvedFQDN) {
						matchedFQDNs = append(matchedFQDNs, resolvedFQDN)
					}
				}
				affectedSelectors = affectedSelectors.Union(f.fqdnCache.trackExisting(matchedFQDNs, fqdnSelectorItem))
			} else {
				// As the selector matches name, only the FQDN of this name matches it.
				affectedSelectors = affectedSelectors.Union(f.fqdnCache.track(fqdnSelectorItem.matchName, fqdnSelectorItem))
				// Trigger a DNS query immediately for the FQDN.
				f.fqdnCache.scheduleNow(fqdnSelectorItem.matchName)
			}
			// The rules using the selectors being added are realized by the caller, so
			// they do not need to be reported as dirty here.
			affectedSelectors.Delete(fqdnSelectorItem)
		} else {
			f.selectorItemToRuleIDs[fqdnSelectorItem] = ruleIDs.Insert(ruleID)
		}
	}
	f.dirtyRulesForSelectors(affectedSelectors)
}

// updateRuleSelectedPods updates the Pod OFAddresses selected by a FQDN rule. Those addresses
// are used to create DNS response interception rules.
func (f *fqdnController) updateRuleSelectedPods(ruleID string, podOFAddrs sets.Set[int32]) error {
	f.fqdnRuleToPodsMutex.Lock()
	defer f.fqdnRuleToPodsMutex.Unlock()
	originalPodSet, newPodSet := sets.Set[int32]{}, sets.Set[int32]{}
	for _, pods := range f.fqdnRuleToSelectedPods {
		utilsets.MergeInt32(originalPodSet, pods)
	}
	f.fqdnRuleToSelectedPods[ruleID] = podOFAddrs
	for _, pods := range f.fqdnRuleToSelectedPods {
		utilsets.MergeInt32(newPodSet, pods)
	}
	addedPods, removedPods := newPodSet.Difference(originalPodSet), originalPodSet.Difference(newPodSet)
	if len(addedPods) > 0 {
		var addedOFAddrs []types.Address
		for port := range addedPods {
			addedOFAddrs = append(addedOFAddrs, openflow.NewOFPortAddress(port))
		}
		if err := f.ofClient.AddAddressToDNSConjunction(dnsInterceptRuleID, addedOFAddrs); err != nil {
			return err
		}
	}
	if len(removedPods) > 0 {
		var removedOFAddrs []types.Address
		for port := range removedPods {
			removedOFAddrs = append(removedOFAddrs, openflow.NewOFPortAddress(port))
		}
		if err := f.ofClient.DeleteAddressFromDNSConjunction(dnsInterceptRuleID, removedOFAddrs); err != nil {
			return err
		}
	}
	return nil
}

// deleteFQDNRule handles a FQDN policy rule delete event.
func (f *fqdnController) deleteFQDNRule(ruleID string, fqdns []string) error {
	f.deleteFQDNSelector(ruleID, fqdns)
	return f.deleteRuleSelectedPods(ruleID)
}

func (f *fqdnController) deleteFQDNSelector(ruleID string, fqdns []string) {
	// No need to lock the mutex if fqdns is empty.
	if len(fqdns) == 0 {
		return
	}
	f.fqdnSelectorMutex.Lock()
	defer f.fqdnSelectorMutex.Unlock()
	for _, fqdn := range fqdns {
		fqdnSelectorItem := fqdnToSelectorItem(fqdn)
		ruleIDs, exists := f.selectorItemToRuleIDs[fqdnSelectorItem]
		if exists && ruleIDs.Has(ruleID) {
			remainingRules := ruleIDs.Delete(ruleID)
			if len(remainingRules) > 0 {
				f.selectorItemToRuleIDs[fqdnSelectorItem] = remainingRules
			} else {
				f.cleanupFQDNSelectorItem(fqdnSelectorItem)
			}
		}
	}
}

// cleanupFQDNSelectorItem handles a fqdnSelectorItem delete event.
func (f *fqdnController) cleanupFQDNSelectorItem(fs fqdnSelectorItem) {
	// The FQDNs which no other fqdnSelectorItem selects stop being tracked, and the
	// DNS queries scheduled for them are cancelled.
	f.fqdnCache.untrackSelector(fs)
	delete(f.selectorItemToRegex, fs)
	delete(f.selectorItemToRuleIDs, fs)
}

// deleteRuleSelectedPods removes the Pod OFAddresses selected by a FQDN rule.
func (f *fqdnController) deleteRuleSelectedPods(ruleID string) error {
	f.fqdnRuleToPodsMutex.Lock()
	defer f.fqdnRuleToPodsMutex.Unlock()
	if _, exists := f.fqdnRuleToSelectedPods[ruleID]; !exists {
		return nil
	}
	originalPodSet, newPodSet := sets.Set[int32]{}, sets.Set[int32]{}
	for _, pods := range f.fqdnRuleToSelectedPods {
		utilsets.MergeInt32(originalPodSet, pods)
	}
	delete(f.fqdnRuleToSelectedPods, ruleID)
	for _, pods := range f.fqdnRuleToSelectedPods {
		utilsets.MergeInt32(newPodSet, pods)
	}
	removedPods := originalPodSet.Difference(newPodSet)
	if len(removedPods) > 0 {
		var removedOFAddrs []types.Address
		for port := range removedPods {
			removedOFAddrs = append(removedOFAddrs, openflow.NewOFPortAddress(port))
		}
		if err := f.ofClient.DeleteAddressFromDNSConjunction(dnsInterceptRuleID, removedOFAddrs); err != nil {
			return err
		}
	}
	return nil
}

func (f *fqdnController) onDNSResponse(
	fqdn string,
	newIPsWithExpiration map[string]ipWithExpiration,
	waitCh chan error,
) {
	if len(newIPsWithExpiration) == 0 {
		klog.V(4).InfoS("FQDN was not resolved to any addresses, skip updating DNS cache", "fqdn", fqdn)
		if waitCh != nil {
			waitCh <- nil
		}
		return
	}

	addressUpdate := false
	currentTime := f.clock.Now()
	ipWithExpirationMap := make(map[string]ipWithExpiration)

	// timeToRequery sets the interval for sending a new DNS query for the FQDN,
	// based on the shortest expiration time of cached IPs.
	var timeToRequery *time.Time

	updateIPWithExpiration := func(ip string, ipMeta ipWithExpiration) {
		ipWithExpirationMap[ip] = ipMeta
		if timeToRequery == nil || ipMeta.expirationTime.Before(*timeToRequery) {
			timeToRequery = &ipMeta.expirationTime
		}
	}

	f.fqdnSelectorMutex.Lock()
	defer f.fqdnSelectorMutex.Unlock()
	// startedSelecting accumulates the fqdnSelectorItems which started tracking this
	// FQDN while this response was processed, and evictedFromSelectors the ones which
	// stopped tracking another FQDN because tracking this one evicted it. The rules
	// using either must be realized again, but only the former are allowed to hold the
	// DNS response: see the end of this function.
	startedSelecting, evictedFromSelectors := sets.New[fqdnSelectorItem](), sets.New[fqdnSelectorItem]()
	cachedDNSMeta, tracked, resolved := f.fqdnCache.meta(fqdn)
	if resolved {
		if waitCh != nil {
			// A non-nil waitCh means this resolution was initiated by a client Pod, which is the
			// only signal the fqdnController has that the FQDN is actually in use. Re-evaluate the
			// fqdnSelectorItems matching the FQDN: this refreshes its recency for the ones which
			// already track it, so that a name in use is not evicted as least-recently-used, and
			// it starts tracking the FQDN again for the ones which previously evicted it.
			// Re-tracking is required because a FQDN can be evicted from one fqdnSelectorItem
			// while another one keeps it in the cache: all its subsequent resolutions then
			// take this branch, which would otherwise never consider it for the first selector
			// again, permanently excluding it from the rules using that selector.
			// Resolutions initiated by the fqdnController itself (re-queries after TTL expiration)
			// are deliberately excluded: every tracked FQDN is re-queried whether any Pod uses it
			// or not, hence refreshing recency for them would order the cache by TTL length
			// instead of by usage, and would let FQDNs which no Pod resolves anymore keep
			// themselves tracked, and re-queried, indefinitely.
			for selectorItem := range f.selectorItemToRuleIDs {
				// A fqdnSelectorItem which selects an exact name tracks that one name from the
				// moment it is added, and never reaches maxFQDNsPerSelector, hence it can neither
				// evict the FQDN nor need its recency to be refreshed.
				if selectorItem.matchRegex == "" {
					continue
				}
				if !f.matches(selectorItem, fqdn) {
					continue
				}
				f.trackFQDN(fqdn, selectorItem, startedSelecting, evictedFromSelectors)
			}
		}
		// check for new IPs.
		for newIPStr, newIPMeta := range newIPsWithExpiration {
			if _, exist := cachedDNSMeta.responseIPs[newIPStr]; !exist {
				updateIPWithExpiration(newIPStr, newIPMeta)
				addressUpdate = true
			}
		}

		// check for presence of already cached IPs in the new response.
		for cachedIPStr, cachedIPMeta := range cachedDNSMeta.responseIPs {
			if newIPMeta, exist := newIPsWithExpiration[cachedIPStr]; !exist {
				// The IP was not found in current response.
				if cachedIPMeta.expirationTime.Before(currentTime) {
					// this IP is expired and stale, remove it by not including it but also signal an update to syncRules.
					addressUpdate = true
				} else {
					// It hasn't expired yet, so just retain it with its existing expirationTime.
					updateIPWithExpiration(cachedIPStr, cachedIPMeta)
				}
			} else {
				// The cached IP is included in the current response; update its expiration time to the later of the new and existing values.
				updateIPWithExpiration(cachedIPStr, ipWithExpiration{
					ip:             cachedIPMeta.ip,
					expirationTime: laterOf(newIPMeta.expirationTime, cachedIPMeta.expirationTime),
				})
			}
		}

	} else {
		// No IPs are cached for this FQDN: either it is being encountered for the first
		// time, or it is tracked without having been resolved yet, which is the case of the
		// exact name of a newly added fqdnSelectorItem, whose first DNS query the
		// fqdnController makes itself.
		if waitCh == nil && !tracked {
			// This resolution was initiated by the fqdnController, which only queries the
			// FQDNs it tracks, hence this one stopped being tracked while the query was in
			// flight: it was evicted to honor one of the limits of the fqdnCache. Tracking it
			// again here would resurrect a FQDN which no Pod resolved, which the fqdnController
			// would then keep re-querying, and which would take the place of a FQDN that is
			// actually in use, as tracking it refreshes its recency while the FQDN it evicts
			// keeps the recency it had. Discarding the response leaves this FQDN evicted, which
			// is what setResolved does with the IPs it carries.
			klog.V(4).InfoS("FQDN was evicted while the DNS query for it was in flight, discarding the response", "fqdn", fqdn)
			return
		}
		// Check if it should be tracked by matching it against existing selectorItemToRuleIDs.
		addToCache := false
		for selectorItem := range f.selectorItemToRuleIDs {
			// Only track the FQDN if there is at least one fqdnSelectorItem matching it.
			if f.matches(selectorItem, fqdn) {
				// A FQDN can have multiple selectorItems mapped, hence we do not break the loop upon a match, but
				// keep iterating to create mapping of multiple selectorItems against same FQDN.
				addToCache = true
				f.trackFQDN(fqdn, selectorItem, startedSelecting, evictedFromSelectors)
			}
		}
		if addToCache {
			for ipStr, ipMeta := range newIPsWithExpiration {
				updateIPWithExpiration(ipStr, ipMeta)
			}
			addressUpdate = true
		}
	}

	// ipWithExpirationMap remains empty and timeToRequery is nil only when FQDN doesn't match any selector.
	if len(ipWithExpirationMap) > 0 {
		// This also schedules the DNS query which will refresh the IPs of the FQDN once
		// the first of them expires.
		f.fqdnCache.setResolved(fqdn, dnsMeta{responseIPs: ipWithExpirationMap}, *timeToRequery)
	}
	if len(startedSelecting) > 0 {
		// Some fqdnSelectorItem started tracking this FQDN, so the addresses matching its
		// rules changed. These selectors all select this FQDN now, hence syncDirtyRules
		// picks their rules up on its own, and the client Pod waits for their
		// realization: they are the rules which must let it reach what it just resolved.
		addressUpdate = true
	}
	f.syncDirtyRules(fqdn, waitCh, addressUpdate)
	// The rules of the fqdnSelectorItems which lost a FQDN to an eviction must be
	// realized again as well, as the addresses of that FQDN must stop matching them.
	// The DNS response is deliberately not held on that realization: these rules have
	// nothing to do with the FQDN which was resolved, and once the cache is at its
	// limit an eviction happens for every new name, which would make every such
	// response wait for the realization of unrelated rules.
	f.dirtyRulesForSelectors(evictedFromSelectors.Difference(startedSelecting))
}

// trackFQDN records that selectorItem selects fqdn, and sorts the fqdnSelectorItems
// whose tracked FQDNs changed as a result into the two sets which onDNSResponse
// keeps: selectorItem itself if it just started selecting fqdn, and the selectors
// which stopped tracking another FQDN because tracking this one evicted it.
// fqdnSelectorMutex must have been acquired by the caller.
func (f *fqdnController) trackFQDN(fqdn string, selectorItem fqdnSelectorItem, startedSelecting, evictedFromSelectors sets.Set[fqdnSelectorItem]) {
	for affected := range f.fqdnCache.track(fqdn, selectorItem) {
		// selectorItem is reported as affected if and only if it just started selecting
		// fqdn: had it been selecting it already, refreshing its recency would not have
		// changed the FQDNs tracked for any selector, and nothing would be evicted.
		if affected == selectorItem {
			startedSelecting.Insert(affected)
		} else {
			evictedFromSelectors.Insert(affected)
		}
	}
}

// onDNSResponseMsg handles a DNS response message intercepted.
func (f *fqdnController) onDNSResponseMsg(dnsMsg *dns.Msg, waitCh chan error) {
	fqdn, responseIPs, err := f.parseDNSResponse(dnsMsg)
	if err != nil {
		klog.V(2).InfoS("Failed to parse DNS response")
		if waitCh != nil {
			waitCh <- fmt.Errorf("failed to parse DNS response: %v", err)
		}
		return
	}
	f.onDNSResponse(fqdn, responseIPs, waitCh)
}

// syncDirtyRules triggers rule syncs for rules that are affected by the FQDN of DNS response
// event. Note that if the query is initiated by the client Pod (not by the fqdnController, in
// which case waitCh will not be nil), even when addressUpdate is false, the function will still
// verify if there was any previous rule realization error for the dirty rules. If so, it will
// wait for another attempt of realization of these rules, before forwarding the response to the
// original client.
func (f *fqdnController) syncDirtyRules(fqdn string, waitCh chan error, addressUpdate bool) {
	if waitCh == nil && !addressUpdate {
		// No dirty rules to sync
		return
	}
	dirtyRules := sets.New[string]()
	for _, selectorItem := range f.fqdnCache.selectorsFor(fqdn) {
		utilsets.MergeString(dirtyRules, f.selectorItemToRuleIDs[selectorItem])
	}
	if waitCh == nil {
		if addressUpdate {
			for ruleID := range dirtyRules {
				klog.V(4).InfoS("Reconciling dirty rule for FQDN address updates", "ruleID", ruleID)
				f.dirtyRuleHandler(ruleID)
			}
		}
	} else {
		if !addressUpdate {
			// If there is no address update for this FQDN, and rules selecting this FQDN
			// were all previously realized successfully, then there will be no dirty rules
			// left to be synced. On the contrary, if some rules that select this FQDN are
			// still in the dirtyRules set of the ruleSyncTracker, then only those rules
			// should be retried for reconciliation, and packetOut shall be blocked.
			dirtyRules = f.ruleSyncTracker.getDirtyRules().Intersection(dirtyRules)
		}
		if len(dirtyRules) > 0 {
			klog.V(4).InfoS("Dirty rules blocking packetOut", "dirtyRules", dirtyRules)
			f.ruleSyncTracker.subscribe(waitCh, dirtyRules)
			for r := range dirtyRules {
				f.dirtyRuleHandler(r)
			}
		} else {
			klog.V(4).InfoS("Rules are already synced for this FQDN")
			waitCh <- nil
		}
	}
}

// subscribe registers a subscriber with its dirty rules update events. When the
// ruleSyncTracker receives a rule realization update, it will decrease the
// dirty rule count of each subscriber of that rule by one, if the rule is
// successfully reconciled.
func (rst *ruleSyncTracker) subscribe(waitCh chan error, dirtyRules sets.Set[string]) {
	subscriber := &subscriber{waitCh, len(dirtyRules)}
	rst.mutex.Lock()
	defer rst.mutex.Unlock()
	rst.dirtyRules = rst.dirtyRules.Union(dirtyRules)
	for r := range dirtyRules {
		rst.ruleToSubscribers[r] = append(rst.ruleToSubscribers[r], subscriber)
	}
}

// getDirtyRules retrieves the current dirty rule set of ruleSyncTracker.
func (rst *ruleSyncTracker) getDirtyRules() sets.Set[string] {
	rst.mutex.RLock()
	defer rst.mutex.RUnlock()
	// Must return a copy as the set can be updated in-place by Run func.
	return rst.dirtyRules.Clone()
}

func (rst *ruleSyncTracker) Run(stopCh <-chan struct{}) {
	for {
		select {
		case <-stopCh:
			return
		case update := <-rst.updateCh:
			rst.mutex.Lock()
			if subscribers, ok := rst.ruleToSubscribers[update.ruleId]; ok {
				for _, s := range subscribers {
					if update.err != nil {
						s.waitCh <- fmt.Errorf("failed to realize rule %s in OVS", update.ruleId)
						s.rulesToSyncCount = 0
						continue
					}
					if s.rulesToSyncCount == 0 {
						// This may happen when some other rules in the same subscriber failed to realize.
						// An error should already been pushed to the waitCh of this subscriber.
						continue
					}
					s.rulesToSyncCount--
					if s.rulesToSyncCount == 0 {
						// All dirty rules for that subscriber have been processed successfully.
						s.waitCh <- nil
					}
				}
				delete(rst.ruleToSubscribers, update.ruleId)
			}
			// Only delete the ruleId from dirtyRules if rule realization is successful.
			if update.err == nil {
				rst.dirtyRules.Delete(update.ruleId)
			}
			rst.mutex.Unlock()
		}
	}
}

// notifyRuleUpdate is an interface for the reconciler to notify the ruleSyncTracker of a
// rule realization status.
func (f *fqdnController) notifyRuleUpdate(ruleID string, err error) {
	f.ruleSyncTracker.updateCh <- ruleRealizationUpdate{ruleID, err}
}

func (f *fqdnController) runRuleSyncTracker(stopCh <-chan struct{}) {
	f.ruleSyncTracker.Run(stopCh)
}

// parseDNSResponse returns the FQDN, IP query result and lowest applicable TTL of a DNS response.
func (f *fqdnController) parseDNSResponse(msg *dns.Msg) (string, map[string]ipWithExpiration, error) {
	if len(msg.Question) == 0 {
		return "", nil, fmt.Errorf("invalid DNS message")
	}
	fqdn := strings.ToLower(msg.Question[0].Name)
	responseIPs := map[string]ipWithExpiration{}
	currentTime := f.clock.Now()
	for _, ans := range msg.Answer {
		switch r := ans.(type) {
		case *dns.A:
			if f.ipv4Enabled {
				responseIPs[r.A.String()] = ipWithExpiration{
					ip:             r.A,
					expirationTime: currentTime.Add(time.Duration(max(f.minTTL, r.Header().Ttl)) * time.Second),
				}

			}
		case *dns.AAAA:
			if f.ipv6Enabled {
				responseIPs[r.AAAA.String()] = ipWithExpiration{
					ip:             r.AAAA,
					expirationTime: currentTime.Add(time.Duration(max(f.minTTL, r.Header().Ttl)) * time.Second),
				}
			}
		}
	}
	if len(responseIPs) > 0 {
		klog.V(4).InfoS("Received DNS Packet with valid Answer", "IPs", responseIPs)
	}
	fqdn = strings.TrimSuffix(fqdn, ".")
	return fqdn, responseIPs, nil
}

// worker makes the DNS queries which refresh the IPs of the tracked FQDNs as their
// records expire, until stopCh is closed. Several workers run concurrently; the
// fqdnCache hands a given FQDN to only one of them at a time.
func (f *fqdnController) worker(stopCh <-chan struct{}) {
	for {
		entry, ok := f.fqdnCache.nextDue(stopCh)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), dnsRequestTimeout)
		err := f.makeDNSRequest(ctx, entry.fqdn)
		cancel()
		if err != nil {
			f.logDNSSyncError(entry.fqdn, err)
		}
		// This reschedules the query on failure, and is a no-op if the FQDN stopped
		// being tracked while the query was in flight, in which case the query is simply
		// not made again.
		f.fqdnCache.doneQuerying(entry, err)
	}
}

const dnsEPERMHint = "UDP write rejected locally (EPERM), check DNS Service endpoints or host firewall"

func (f *fqdnController) prepareDNSSyncErrorLog(fqdn string, err error) (bool, []any) {
	keysAndValues := []any{"fqdn", fqdn}
	if errors.Is(err, syscall.EPERM) {
		keysAndValues = append(keysAndValues, "hint", dnsEPERMHint)
	}
	if !f.dnsErrorLogLimiter.AllowN(f.clock.Now(), 1) {
		f.dnsErrorSuppressed.Add(1)
		return false, keysAndValues
	}
	if suppressed := f.dnsErrorSuppressed.Swap(0); suppressed > 0 {
		keysAndValues = append(keysAndValues, "suppressedErrorsSinceLastLog", suppressed)
	}
	return true, keysAndValues
}

func (f *fqdnController) logDNSSyncError(fqdn string, err error) {
	logAtError, keysAndValues := f.prepareDNSSyncErrorLog(fqdn, err)
	if !logAtError {
		klog.V(2).ErrorS(err, "Error syncing FQDN, retrying", keysAndValues...)
		return
	}
	klog.ErrorS(err, "Error syncing FQDN, retrying", keysAndValues...)
}

func (f *fqdnController) lookupIP(ctx context.Context, fqdn string) error {
	const defaultTTL = 600 // 600 seconds, 10 minutes
	resolver := net.DefaultResolver

	var errs []error

	makeResponseIPs := func(ips []net.IP) map[string]ipWithExpiration {
		responseIPs := make(map[string]ipWithExpiration)
		for _, ip := range ips {
			responseIPs[ip.String()] = ipWithExpiration{
				ip:             ip,
				expirationTime: f.clock.Now().Add(time.Duration(defaultTTL) * time.Second),
			}
		}
		return responseIPs
	}

	if f.ipv4Enabled {
		if ips, err := resolver.LookupIP(ctx, "ip4", fqdn); err == nil {
			f.onDNSResponse(fqdn, makeResponseIPs(ips), nil)
		} else {
			errs = append(errs, fmt.Errorf("DNS request failed for IPv4: %w", err))
		}
	}
	if f.ipv6Enabled {
		if ips, err := resolver.LookupIP(ctx, "ip6", fqdn); err == nil {
			f.onDNSResponse(fqdn, makeResponseIPs(ips), nil)
		} else {
			errs = append(errs, fmt.Errorf("DNS request failed for IPv6: %w", err))
		}
	}

	return utilerrors.NewAggregate(errs)
}

// makeDNSRequest makes a proactive query for a FQDN to the coreDNS service.
func (f *fqdnController) makeDNSRequest(ctx context.Context, fqdn string) error {
	if f.dnsServerAddr == "" {
		klog.V(2).InfoS("No DNS server configured, falling back to local resolver")
		return f.lookupIP(ctx, fqdn)
	}
	klog.V(2).InfoS("Making DNS request", "fqdn", fqdn, "dnsServer", f.dnsServerAddr)
	dnsClient := dns.Client{}
	fqdnToQuery := fqdn
	// The FQDN in the DNS request needs to end by a dot
	if fqdn[len(fqdn)-1] != '.' {
		fqdnToQuery = fqdn + "."
	}
	query := func(qtype uint16) (*dns.Msg, error) {
		m := &dns.Msg{}
		m.SetQuestion(fqdnToQuery, qtype)
		r, _, err := dnsClient.ExchangeContext(ctx, m, f.dnsServerAddr)
		if err != nil {
			return nil, err
		}
		return r, nil
	}
	var errs []error
	if f.ipv4Enabled {
		if res, err := query(dns.TypeA); err == nil {
			f.onDNSResponseMsg(res, nil)
		} else {
			errs = append(errs, fmt.Errorf("DNS request failed for IPv4: %w", err))
		}
	}
	if f.ipv6Enabled {
		if res, err := query(dns.TypeAAAA); err == nil {
			f.onDNSResponseMsg(res, nil)
		} else {
			errs = append(errs, fmt.Errorf("DNS request failed for IPv6: %w", err))
		}
	}
	return utilerrors.NewAggregate(errs)
}

// HandlePacketIn implements openflow.PacketInHandler
func (f *fqdnController) HandlePacketIn(pktIn *ofctrl.PacketIn) error {
	klog.V(4).InfoS("Received a packetIn for DNS response")
	waitCh := make(chan error, 1)
	handleUDP := func(udp *protocol.UDP) {
		dnsMsg := dns.Msg{}
		if err := dnsMsg.Unpack(udp.Data); err != nil {
			// A non-DNS response packet or a fragmented DNS response is received. Forward it to the Pod.
			waitCh <- nil
			return
		}
		f.onDNSResponseMsg(&dnsMsg, waitCh)
	}
	handleTCP := func(tcpPkt *protocol.TCP) {
		dnsData, dataLength, err := binding.GetTCPDNSData(tcpPkt)
		if err != nil {
			// The packet doesn't contain a valid DNS length field and data. Forward it to the Pod.
			klog.V(4).InfoS("Unable to get DNS data from the packet, skipping it", "err", err)
			waitCh <- nil
			return
		}
		dnsMsg := dns.Msg{}
		if dataLength > len(dnsData) {
			// This is likely the first fragment containing the length field and partial message of a DNS response.
			// Usually the first fragment contains the question and answer sections, from which we can get FQDN <-> IP
			// mapping. So we try to partially unpack it.
			klog.InfoS("Received a fragmented DNS response, partially unpacking it", "lengthField", dataLength, "actualLength", len(dnsData))
			if err := dnsutil.UnpackDNSMsgPartially(dnsData, &dnsMsg); err != nil {
				klog.InfoS("Unable to unpack the DNS response partially, skipping it", "err", err)
				waitCh <- nil
				return
			}
		} else if err := dnsMsg.Unpack(dnsData); err != nil {
			// This is likely a non-DNS response packet or a non-first-DNS response packet containing partial message.
			// Set verbose level to 2 as normally we are not interested in it.
			klog.V(2).InfoS("Unable to unpack the DNS response, skipping it", "err", err)
			waitCh <- nil
			return
		}
		f.onDNSResponseMsg(&dnsMsg, waitCh)
	}
	go func() {
		ethernetPkt, err := openflow.GetEthernetPacket(pktIn)
		if err != nil {
			// Can't parse the packet. Forward it to the Pod.
			waitCh <- nil
			return
		}
		switch ipPkt := ethernetPkt.Data.(type) {
		case *protocol.IPv4:
			proto := ipPkt.Protocol
			switch proto {
			case protocol.Type_UDP:
				handleUDP(ipPkt.Data.(*protocol.UDP))
			case protocol.Type_TCP:
				tcpPkt, err := binding.GetTCPPacketFromIPMessage(ipPkt)
				if err != nil {
					// Can't parse the packet. Forward it to the Pod.
					waitCh <- nil
					return
				}
				handleTCP(tcpPkt)
			}
		case *protocol.IPv6:
			proto := ipPkt.NextHeader
			switch proto {
			case protocol.Type_UDP:
				handleUDP(ipPkt.Data.(*protocol.UDP))
			case protocol.Type_TCP:
				tcpPkt, err := binding.GetTCPPacketFromIPMessage(ipPkt)
				if err != nil {
					// Can't parse the packet. Forward it to the Pod.
					waitCh <- nil
					return
				}
				handleTCP(tcpPkt)
			}
		}
	}()
	select {
	case <-time.After(ruleRealizationTimeout):
		return fmt.Errorf("rules not synced within %v for DNS reply, dropping packet", ruleRealizationTimeout)
	case err := <-waitCh:
		if err != nil {
			return fmt.Errorf("error when syncing up rules for DNS reply, dropping packet: %v", err)
		}
		klog.V(2).InfoS("Rule sync is successful or not needed or a non-DNS response packet was received, forwarding the packet to Pod")
		return f.ofClient.ResumePausePacket(pktIn)
	}
}

// laterOf returns the later of the two given time.Time values.
func laterOf(t1, t2 time.Time) time.Time {
	if t1.After(t2) {
		return t1
	}
	return t2
}
