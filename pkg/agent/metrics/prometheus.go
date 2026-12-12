// Copyright 2020 Antrea Authors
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

package metrics

import (
	"k8s.io/component-base/metrics"
	"k8s.io/component-base/metrics/legacyregistry"
	"k8s.io/klog/v2"
)

const (
	metricNamespaceAntrea = "antrea"
	metricSubsystemAgent  = "agent"

	LabelPacketInMeterNetworkPolicy   = "PacketInMeterNetworkPolicy"
	LabelPacketInMeterTraceflow       = "PacketInMeterTraceflow"
	LabelPacketInMeterDNSInterception = "PacketInMeterDNSInterception"
	LabelPacketInMeterIGMP            = "PacketInMeterIGMP"

	// LabelFQDNCacheSelectorLimit and LabelFQDNCacheTotalLimit are the values of the
	// reason label of FQDNCacheEvictionCount: respectively, the limit on the number of
	// domain names tracked for a single FQDN selector, and the limit on the number
	// tracked in total.
	LabelFQDNCacheSelectorLimit = "selector_limit"
	LabelFQDNCacheTotalLimit    = "total_limit"

	// LabelMulticastGroupJoinRejectedPodLimit and LabelMulticastGroupJoinRejectedNodeLimit are the values of the
	// reason label of MulticastGroupJoinRejectedCount: respectively, the limit on the number of
	// multicast groups joined by a single Pod, and the limit on the number joined across the Node.
	LabelMulticastGroupJoinRejectedPodLimit  = "pod_limit"
	LabelMulticastGroupJoinRejectedNodeLimit = "node_limit"
)

var (
	EgressNetworkPolicyRuleCount = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "egress_networkpolicy_rule_count",
			Help:           "Number of egress NetworkPolicy rules on local Node which are managed by the Antrea Agent.",
			StabilityLevel: metrics.STABLE,
		},
	)

	IngressNetworkPolicyRuleCount = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "ingress_networkpolicy_rule_count",
			Help:           "Number of ingress NetworkPolicy rules on local Node which are managed by the Antrea Agent.",
			StabilityLevel: metrics.STABLE,
		},
	)

	PodCount = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "local_pod_count",
			Help:           "Number of Pods on local Node which are managed by the Antrea Agent.",
			StabilityLevel: metrics.STABLE,
		},
	)

	NetworkPolicyCount = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "networkpolicy_count",
			Help:           "Number of NetworkPolicies on local Node which are managed by the Antrea Agent.",
			StabilityLevel: metrics.STABLE,
		},
	)

	FQDNCacheSize = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "fqdn_cache_size",
			Help:           "Number of domain names which the Antrea Agent tracks for the FQDN rules of the NetworkPolicies applied to local Pods.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	FQDNCacheEvictionCount = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Namespace: metricNamespaceAntrea,
			Subsystem: metricSubsystemAgent,
			Name:      "fqdn_cache_eviction_count",
			Help: "Number of domain names which the Antrea Agent stopped tracking to honor its FQDN tracking limits, partitioned by the limit which was reached " +
				"(selector_limit and total_limit). A rule stops matching an evicted domain name until a Pod which it selects resolves that name again.",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"reason"},
	)

	MulticastGroupJoinRejectedCount = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Namespace: metricNamespaceAntrea,
			Subsystem: metricSubsystemAgent,
			Name:      "multicast_group_join_rejected_count",
			Help: "Number of multicast group joins rejected due to limits (one per group in a report), " +
				"including repeated reports, partitioned by reason (pod_limit and node_limit). " +
				"When both limits are exceeded, node_limit is reported.",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"reason"},
	)

	OVSTotalFlowCount = metrics.NewGauge(&metrics.GaugeOpts{
		Namespace:      metricNamespaceAntrea,
		Subsystem:      metricSubsystemAgent,
		Name:           "ovs_total_flow_count",
		Help:           "Total flow count of all OVS flow tables.",
		StabilityLevel: metrics.STABLE,
	},
	)

	OVSFlowCount = metrics.NewGaugeVec(&metrics.GaugeOpts{
		Namespace:      metricNamespaceAntrea,
		Subsystem:      metricSubsystemAgent,
		Name:           "ovs_flow_count",
		Help:           "Flow count for each OVS flow table. The TableID and TableName are used as labels.",
		StabilityLevel: metrics.STABLE,
	}, []string{"table_id", "table_name"})

	OVSFlowOpsCount = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "ovs_flow_ops_count",
			Help:           "Number of OVS flow operations, partitioned by operation type (add, modify and delete).",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"operation"},
	)

	OVSFlowOpsErrorCount = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "ovs_flow_ops_error_count",
			Help:           "Number of OVS flow operation errors, partitioned by operation type (add, modify and delete).",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"operation"},
	)

	OVSFlowOpsLatency = metrics.NewHistogramVec(
		&metrics.HistogramOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "ovs_flow_ops_latency_milliseconds",
			Help:           "The latency of OVS flow operations, partitioned by operation type (add, modify and delete).",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"operation"},
	)

	// OVSMeterPacketDroppedCount is defined as a Gauge and not a Counter, even though this metric is monotonically
	// increasing (only being reset to 0 on restart).  This is because we want to set its value directly using the
	// Set method (using the value provided by OVS), and using Inc / Add is not convenient.
	OVSMeterPacketDroppedCount = metrics.NewGaugeVec(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "ovs_meter_packet_dropped_count",
			Help:           "Number of packets dropped by OVS meter. The value is greater than 0 when the packets exceed the rate-limit.",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"meter_id"},
	)

	TotalConnectionsInConnTrackTable = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "conntrack_total_connection_count",
			Help:           "Number of connections in the conntrack table. This metric gets updated at an interval specified by flowPollInterval, a configuration parameter for the Agent.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	TotalAntreaConnectionsInConnTrackTable = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "conntrack_antrea_connection_count",
			Help:           "Number of connections in the Antrea ZoneID of the conntrack table. This metric gets updated at an interval specified by flowPollInterval, a configuration parameter for the Agent.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	TotalDenyConnections = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "denied_connection_count",
			Help:           "Number of denied connections detected by Flow Exporter deny connections tracking. This metric gets updated when a flow is rejected/dropped by network policy.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	ReconnectionsToFlowCollector = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "flow_collector_reconnection_count",
			Help:           "Number of re-connections between Flow Exporter and flow collector. This metric gets updated whenever the connection is re-established between the Flow Exporter and the flow collector (e.g. the Flow Aggregator).",
			StabilityLevel: metrics.ALPHA,
		},
	)

	MaxConnectionsInConnTrackTable = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "conntrack_max_connection_count",
			Help:           "Size of the conntrack table. This metric gets updated at an interval specified by flowPollInterval, a configuration parameter for the Agent.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	PodPolicyRealizationDuration = metrics.NewHistogram(
		&metrics.HistogramOpts{
			Namespace: metricNamespaceAntrea,
			Subsystem: metricSubsystemAgent,
			Name:      "pod_policy_realization_duration_seconds",
			Help: "Time new Pods waited for the NetworkPolicies that apply to them to be realized before they could start (on Windows Nodes, before their network was enabled). " +
				"On Linux Nodes, only the CNI ADD request that succeeded is measured, not the ones that failed before it. Pods that never start are not measured.",
			StabilityLevel: metrics.ALPHA,
			Buckets:        []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
		},
	)

	PodPolicyRealizationPendingCount = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace: metricNamespaceAntrea,
			Subsystem: metricSubsystemAgent,
			Name:      "pod_policy_realization_pending_count",
			Help: "Number of new local Pods waiting for the NetworkPolicies that apply to them to be realized. " +
				"On Linux Nodes, a Pod is only counted while a CNI ADD request is in progress for it, so the value can drop to zero between retries " +
				"while new Pods cannot start. To detect such Pods, use antrea_agent_pod_policy_realization_timeout_count.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	PodPolicyRealizationTimeoutCount = metrics.NewCounter(
		&metrics.CounterOpts{
			Namespace: metricNamespaceAntrea,
			Subsystem: metricSubsystemAgent,
			Name:      "pod_policy_realization_timeout_count",
			Help: "Number of times a CNI ADD request gave up waiting for the NetworkPolicies of a new Pod to be realized, and failed so that it is retried later (Linux Nodes only). " +
				"A value that keeps increasing means that new Pods cannot start.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	ConntrackPollCycleDuration = metrics.NewHistogram(
		&metrics.HistogramOpts{
			Namespace:      metricNamespaceAntrea,
			Subsystem:      metricSubsystemAgent,
			Name:           "conntrack_poll_cycle_duration_seconds",
			Help:           "Duration of conntrack poll cycles, which includes reading all connections from conntrack and processing them.",
			StabilityLevel: metrics.ALPHA,
			// Buckets for conntrack polling in seconds (10ms to 10s range)
			Buckets: []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		},
	)
)

func InitializePrometheusMetrics() {
	klog.Info("Initializing prometheus metrics")

	InitializePodMetrics()
	InitializeNetworkPolicyMetrics()
	InitializeOVSMetrics()
	InitializeConnectionMetrics()
	InitializeMulticastMetrics()
}

func InitializePodMetrics() {
	if err := legacyregistry.Register(PodCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_local_pod_count")
	}
}

func InitializeNetworkPolicyMetrics() {
	if err := legacyregistry.Register(EgressNetworkPolicyRuleCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_egress_networkpolicy_rule_count")
	}

	if err := legacyregistry.Register(IngressNetworkPolicyRuleCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_ingress_networkpolicy_rule_count")
	}

	if err := legacyregistry.Register(NetworkPolicyCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_networkpolicy_count")
	}

	if err := legacyregistry.Register(FQDNCacheSize); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_fqdn_cache_size")
	}

	if err := legacyregistry.Register(PodPolicyRealizationDuration); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_pod_policy_realization_duration_seconds")
	}

	if err := legacyregistry.Register(PodPolicyRealizationPendingCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_pod_policy_realization_pending_count")
	}

	if err := legacyregistry.Register(PodPolicyRealizationTimeoutCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_pod_policy_realization_timeout_count")
	}

	if err := legacyregistry.Register(FQDNCacheEvictionCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_fqdn_cache_eviction_count")
	}
	// Initialize every series of the counter, so that it is exported as soon as the
	// Agent starts, rather than only once a domain name has been evicted.
	for _, reason := range []string{LabelFQDNCacheSelectorLimit, LabelFQDNCacheTotalLimit} {
		FQDNCacheEvictionCount.WithLabelValues(reason)
	}
}

func InitializeOVSMetrics() {
	if err := legacyregistry.Register(OVSTotalFlowCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_ovs_total_flow_count")
	}
	if err := legacyregistry.Register(OVSFlowCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_ovs_flow_count")
	}

	if err := legacyregistry.Register(OVSFlowOpsCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_ovs_flow_ops_count")
	}
	if err := legacyregistry.Register(OVSFlowOpsErrorCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_ovs_flow_ops_error_count")
	}
	if err := legacyregistry.Register(OVSFlowOpsLatency); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_ovs_flow_ops_latency_milliseconds")
	}
	if err := legacyregistry.Register(OVSMeterPacketDroppedCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_ovs_meter_packet_dropped_count")
	}
	// Initialize OpenFlow operations metrics with label add, modify and delete
	// since those metrics won't come out until observation.
	for _, ops := range []string{"add", "modify", "delete"} {
		OVSFlowOpsCount.WithLabelValues(ops)
		OVSFlowOpsErrorCount.WithLabelValues(ops)
		OVSFlowOpsLatency.WithLabelValues(ops)
	}
	for _, label := range []string{LabelPacketInMeterNetworkPolicy, LabelPacketInMeterTraceflow, LabelPacketInMeterDNSInterception, LabelPacketInMeterIGMP} {
		OVSMeterPacketDroppedCount.WithLabelValues(label)
	}
}

func InitializeConnectionMetrics() {
	if err := legacyregistry.Register(TotalConnectionsInConnTrackTable); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_conntrack_total_connection_count")
	}
	if err := legacyregistry.Register(TotalAntreaConnectionsInConnTrackTable); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_conntrack_antrea_connection_count")
	}
	if err := legacyregistry.Register(TotalDenyConnections); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_denied_connection_count")
	}
	if err := legacyregistry.Register(ReconnectionsToFlowCollector); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_flow_collector_reconnection_count")
	}
	if err := legacyregistry.Register(MaxConnectionsInConnTrackTable); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_conntrack_max_connection_count")
	}
	if err := legacyregistry.Register(ConntrackPollCycleDuration); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_conntrack_poll_cycle_duration_seconds")
	}
}

func InitializeMulticastMetrics() {
	if err := legacyregistry.Register(MulticastGroupJoinRejectedCount); err != nil {
		klog.ErrorS(err, "Failed to register metrics with Prometheus", "metrics", "antrea_agent_multicast_group_join_rejected_count")
	}
	for _, reason := range []string{LabelMulticastGroupJoinRejectedPodLimit, LabelMulticastGroupJoinRejectedNodeLimit} {
		MulticastGroupJoinRejectedCount.WithLabelValues(reason)
	}
}
