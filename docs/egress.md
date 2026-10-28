# Egress

## Table of Contents

<!-- toc -->
- [What is Egress?](#what-is-egress)
- [Prerequisites](#prerequisites)
- [The Egress resource](#the-egress-resource)
  - [AppliedTo](#appliedto)
  - [EgressIPs](#egressips)
  - [ExternalIPPool](#externalippool)
  - [IP family selection](#ip-family-selection)
  - [Bandwidth](#bandwidth)
  - [Upgrade and API version compatibility](#upgrade-and-api-version-compatibility)
- [The ExternalIPPool resource](#the-externalippool-resource)
  - [IPRanges](#ipranges)
  - [Subnets](#subnets)
    - [Upgrade and API version implications](#upgrade-and-api-version-implications)
  - [NodeSelector](#nodeselector)
- [Usage examples](#usage-examples)
  - [Configuring High-Availability Egress](#configuring-high-availability-egress)
  - [Configuring static Egress](#configuring-static-egress)
- [Configuration options](#configuration-options)
- [Securing the memberlist cluster](#securing-the-memberlist-cluster)
  - [Rotating the key](#rotating-the-key)
  - [Enabling encryption when upgrading an existing cluster](#enabling-encryption-when-upgrading-an-existing-cluster)
- [Reverse Path Filtering (rp_filter) Requirements](#reverse-path-filtering-rp_filter-requirements)
  - [Why loose rp_filter is required](#why-loose-rp_filter-is-required)
  - [How Antrea configures rp_filter](#how-antrea-configures-rp_filter)
  - [Platform-specific considerations](#platform-specific-considerations)
- [Egress on Cloud](#egress-on-cloud)
  - [AWS](#aws)
- [Limitations](#limitations)
- [Known issues](#known-issues)
<!-- /toc -->

## What is Egress?

`Egress` is a CRD API that manages external access from the Pods in a cluster.
It supports specifying which egress (SNAT) IP the traffic from the selected Pods
to the external network should use. When a selected Pod accesses the external
network, the egress traffic will be tunneled to the Node that hosts the egress
IP if it's different from the Node that the Pod runs on and will be SNATed to
the egress IP when leaving that Node.

You may be interested in using this capability if any of the following apply:

- A consistent IP address is desired when specific Pods connect to services
  outside of the cluster, for source tracing in audit logs, or for filtering
  by source IP in external firewall, etc.

- You want to force outgoing external connections to leave the cluster via
  certain Nodes, for security controls, or due to network topology restrictions.

This guide demonstrates how to configure `Egress` to achieve the above result.

## Prerequisites

Egress was introduced in v1.0 as an alpha feature, and was graduated to beta in
v1.6, at which time it was enabled by default. Prior to v1.6, a feature gate,
`Egress` must be enabled on the antrea-controller and antrea-agent in the
`antrea-config` ConfigMap like the following options for the feature to work:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: antrea-config
  namespace: kube-system
data:
  antrea-agent.conf: |
    featureGates:
      Egress: true
  antrea-controller.conf: |
    featureGates:
      Egress: true
```

## The Egress resource

Starting with Antrea v2.8.0, the Egress and ExternalIPPool CRDs support the
`v1beta2` API version, which introduces incompatible schema changes from
`v1beta1`. This document describes `v1beta2`. The `v1beta1` API version is
deprecated as of v2.8.0 and remains served for compatibility. See the
[Antrea v2.7 documentation](https://github.com/antrea-io/antrea/blob/release-2.7/docs/egress.md)
for `v1beta1` definitions and configuration examples.

A typical Egress resource example:

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: Egress
metadata:
  name: egress-prod-web
spec:
  appliedTo:
    namespaceSelector:
      matchLabels:
        env: prod
    podSelector:
      matchLabels:
        role: web
  egressIPs: # can be populated by Antrea after assigning an IP from the pool below
  - 10.10.0.8
  externalIPPool: prod-external-ip-pool
status:
  egressNode: node01
  egressIPs:
  - 10.10.0.8
```

A dual-stack Egress uses one IPv4 address and one IPv6 address on the same
Egress Node. Traffic of each IP family uses the corresponding Egress IP for SNAT.

### AppliedTo

The `appliedTo` field specifies the grouping criteria of Pods to which the
Egress applies to. Pods can be selected cluster-wide using `podSelector`. If set
with a `namespaceSelector`, all Pods from Namespaces selected by the
`namespaceSelector` will be selected. Specific Pods from specific Namespaces can
be selected by providing both a `podSelector` and a `namespaceSelector`. Empty
`appliedTo` selects nothing. The field is mandatory.

### EgressIPs

The `egressIPs` field specifies the egress (SNAT) addresses for traffic from the
selected Pods to the external network. Specify one address for single-stack or
one IPv4 address and one IPv6 address in either order for dual-stack. **Each IP
must be reachable from all Nodes.**

- If `egressIPs` is omitted, an `externalIPPool` must be specified for automatic
  allocation (supported since Antrea v1.2). Antrea allocates addresses from the
  pool according to `ipFamilies` and assigns them to a Node matching the pool's
  `nodeSelector`.
- If both `egressIPs` and `externalIPPool` are specified, each address must be
  allocatable from the pool. Antrea assigns the addresses to one Node matching
  the pool's `nodeSelector`.
- If only `egressIPs` is specified, the IP addresses must be manually configured
  on one Node.

Two Egresses cannot share an Egress IP allocated from an ExternalIPPool.
Egresses without an `externalIPPool` can share Egress IPs only if their
`egressIPs` specify the same set of addresses, in any order. The Antrea
admission webhook rejects Egresses that violate these rules. If conflicting
requests are submitted concurrently, both may pass admission. For overlapping
requests from the same pool, only one Egress can reserve a given address. The
Controller sets `IPAllocated=False` on an Egress whose allocation fails, and
Agents do not apply it. For other conflicting claims, such as a manually
configured Egress overlapping with a pool-managed Egress, Agents give priority
to the Egress created first. If the creation timestamps are equal, the Egress
whose name comes first in lexicographic order takes precedence.

**Starting with Antrea v1.2, specifying an `externalIPPool` also enables
automatic failover.** If the Node hosting the Egress IPs fails, another Node selected by
the pool's `nodeSelector` takes over all the addresses, if one is available.
The new Node advertises the addresses using gratuitous ARP for IPv4 and
unsolicited Neighbor Advertisement (NDP) for IPv6, so other hosts and routers
can update their MAC address mappings. Antrea assigns each address to the
`antrea-egress0` dummy interface or, when `EgressSeparateSubnet` is enabled and
the subnet has a non-zero VLAN ID, to the corresponding VLAN sub-interface. This
assignment only determines which interface holds the address. Egress traffic
leaves the Node through the interface chosen by the Node's routing table.

A Pod uses at most one Egress at a time. When multiple Egresses select the same
Pod, Antrea applies one of them without a guaranteed preference. This also
applies when separate IPv4 and IPv6 Egresses select the Pod. Use a single
dual-stack Egress to apply Egress to both IP families.

### ExternalIPPool

The `externalIPPool` field specifies the name of the `ExternalIPPool` from
which the Egress IPs are allocated. The pool's `nodeSelector` determines which
Nodes are eligible to host the addresses. When a hosting Node becomes
unreachable, Antrea moves its Egress IPs to another eligible Node, if one is
available.

You can also omit `externalIPPool`, specify the addresses in `egressIPs`, and
configure them manually on the same Node, preferably on its primary interface.
You are responsible for address assignment and failover in this case.

### IP family selection

The optional `ipFamilies` field specifies the IP families for automatic allocation.
One entry requests a single address of that family. To allocate one IPv4 address
and one IPv6 address, add both `IPv4` and `IPv6` to `ipFamilies`. The following
configuration requests one IPv4 address and one IPv6 address from the dual-stack
`ExternalIPPool` shown in the [Subnets](#subnets) example.

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: Egress
metadata:
  name: egress-prod-web
spec:
  appliedTo:
    namespaceSelector:
      matchLabels:
        env: prod
    podSelector:
      matchLabels:
        role: web
  externalIPPool: dual-stack-pool
  ipFamilies:
  - IPv4
  - IPv6
```

If `egressIPs` is set, `ipFamilies` can be omitted because the IP families are
determined by the addresses. If both fields are set, they must have the same
number of entries, and `egressIPs[i]` must belong to the family `ipFamilies[i]`.
Either IPv4 or IPv6 may come first.

When both `egressIPs` and `ipFamilies` are omitted, Antrea allocates a single
IP from the ExternalIPPool.
For a dual-stack pool, Antrea uses the cluster's primary IP family, determined
by the ClusterIP of the `default/kubernetes` Service. Allocation fails if the
pool has no available address of that family. To request automatic allocation
for a specific family, set `ipFamilies` to `[IPv4]` or `[IPv6]`.

### Bandwidth

The `bandwidth` field enables traffic shaping for an Egress, by limiting the
bandwidth for all egress traffic belonging to this Egress. `rate` specifies
the maximum transmission rate. `burst` specifies the maximum burst size when
traffic exceeds the rate. The user-provided values for `rate` and `burst` must
follow the Kubernetes [Quantity](https://kubernetes.io/docs/reference/kubernetes-api/common-definitions/quantity/) format,
e.g. 300k, 100M, 2G. All backend workloads selected by a rate-limited Egress share the
same bandwidth while sending egress traffic via this Egress. If these limits are exceeded,
the traffic will be dropped.

**Note**: Traffic shaping is currently in alpha version. To use this feature, users should
enable the `EgressTrafficShaping` feature gate. Egresses that use the same set
of Egress IPs share a single bandwidth limit across all their selected workloads
and both IP families. Antrea checks the Egresses in lexicographic order by name,
skips those without `bandwidth`, and uses the first configured bandwidth setting.
Traffic shaping requires OVS datapath support for meters.

An Egress with traffic shaping example:

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: Egress
metadata:
  name: egress-prod-web
spec:
  appliedTo:
    namespaceSelector:
      matchLabels:
        env: prod
    podSelector:
      matchLabels:
        role: web
  egressIPs:
  - 10.10.0.8
  bandwidth:
    rate: 800M
    burst: 2G
status:
  egressNode: node01
  egressIPs:
  - 10.10.0.8
```

### Upgrade and API version compatibility

Upgrade the Antrea Controller and all Agents to v2.8.0 or later before creating
a dual-stack Egress or converting an existing Egress to dual-stack. This applies
to both static IPs and pool allocations, regardless of subnet configuration.
Before rolling back Agents to a version older than v2.8.0, remove dual-stack
Egresses or convert them to single-stack through `v1beta2`. See
[Antrea upgrade and supported version skew](versioning.md#antrea-upgrade-and-supported-version-skew).

Agents update dual-stack Egress status through `v1beta2` to report both IPs.
When an older client reads a dual-stack Egress through the `v1beta1` API,
`spec.egressIP` shows the first address in `spec.egressIPs`, and
`status.egressIP` shows the first address in `status.egressIPs`, when populated.
The `v1beta1` API rejects changes to `spec.egressIP` or `spec.externalIPPool`
on a dual-stack Egress. Use `v1beta2` to update `spec.egressIPs` or
`spec.externalIPPool`. For the effect of Controller outages on status updates
and BGP advertisements, see
[Egress and ExternalIPPool storage migration](versioning.md#egress-and-externalippool-storage-migration).

Antrea adds the `crd.antrea.io/conversion-data` annotation to an Egress or
ExternalIPPool to preserve information that the `v1beta1` API fields cannot
represent. For example, the annotation is present in `v1beta1` to carry a second
address from `spec.egressIPs` or `status.egressIPs`, or the IPv6 subnet of an
ExternalIPPool with both IPv4 and IPv6 subnets. Antrea uses the annotation to
retain this information across `v1beta1` updates. The `v1beta2` API exposes these
values directly in its fields.

When updating a resource, please preserve the annotation exactly as returned by
the API server. For example, edit the object returned by a GET request.
The Antrea admission webhook rejects updates that add, modify, or remove the
annotation. It also rejects create requests that include the annotation, so
remove it when copying a resource to create a new one.

## The ExternalIPPool resource

ExternalIPPool defines one or multiple IP ranges that can be used in the
external network. The IPs in the pool can be allocated to the Egress resources
as the Egress IPs. A typical ExternalIPPool resource example:

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: ExternalIPPool
metadata:
  name: prod-external-ip-pool
spec:
  ipRanges:
  - start: 10.10.0.2
    end: 10.10.0.10
  - cidr: 10.10.1.0/28
  nodeSelector:
    matchLabels:
      network-role: egress-gateway
```

### IPRanges

The `ipRanges` field contains a list of IP ranges representing the available IPs
of this IP pool. Each IP range may consist of a `cidr` or a pair of `start` and
`end` IPs (which are themselves included in the range).

Existing IP ranges cannot be modified or removed, even if none of their
addresses are allocated. When a pool already has ranges, additional ranges
must belong to an IP family it already has. For example, you cannot add an
IPv6 range to a pool that only has IPv4 ranges.

To switch Egresses from a single-stack pool to a dual-stack pool, follow the
pool replacement steps in [Subnets](#subnets). For automatic dual-stack
allocation, set `spec.ipFamilies` to `[IPv4, IPv6]` in the same update that
switches pools and removes `spec.egressIPs`.

To reuse the existing IP ranges, delete the pool and wait for Antrea to clear
`spec.egressIPs` on the Egresses that refer to it. Set `spec.ipFamilies` on
those Egresses to `[IPv4, IPv6]` before recreating the pool with the same name
and both IP families. If the pool has already been recreated, remove
`spec.egressIPs` and set `spec.ipFamilies` in the same update.

When using a CIDR to define an IP range, it is important to keep in mind that
the first IP in the CIDR will be excluded and will never be allocated. This is
because when the CIDR represents a traditional subnet, the first IP is typically
the "network IP". Additionally, for IPv4, the last IP in the CIDR, which
traditionally represents the "broadcast IP", will also be excluded. As a result,
providing a /32 CIDR or a /31 CIDR will yield an empty pool of IP addresses. A
/28 CIDR will yield up to 14 allocatable IP addresses. In the future we may make this
behavior configurable, so that the full CIDR can be used if desired.

Each IP range contributes at most 65,536 candidate addresses to the pool.
The `TOTAL` column of `kubectl get externalippools` reports the sum of the
allocator capacities (used plus free) across all configured ranges. For a CIDR
range, this capacity excludes the first address and the IPv4 broadcast address.
Starting with Antrea v2.8.0, `TOTAL` also excludes configured subnet gateways
within the candidate addresses of CIDR and explicit `start` / `end` ranges.
`TOTAL` can exceed 65,536 when an ExternalIPPool contains multiple ranges.

### Subnets

By default, it's assumed that the IPs allocated from an ExternalIPPool are in
the same subnet as the Node IPs. Starting with Antrea v1.15, IPs can be
allocated from a subnet different from the Node IPs.

The optional `spec.subnets` list contains the subnet attributes
of the IPs in this pool. Specify one entry for a single-stack pool or two
entries, one per IP family, for a dual-stack pool. Each entry has its own
gateway, prefix length, and optional VLAN ID. When configured, the subnets must
cover all IP ranges and match their IP families. When creating a pool, you can
set `ipRanges: []` and define `subnets` before adding ranges.

After the pool is created, `subnets` entries cannot be added or removed, and
their `gateway` and `prefixLength` cannot be changed. Entries may be reordered,
and VLAN IDs may be updated.

The following settings apply when the Egress IPs are in a different subnet from
the Node IPs.

* `gateway` and `prefixLength` are required. Antrea routes Egress traffic through
the gateway for destinations outside the Egress IP's subnet and directly for
destinations within it.

* Optionally, you can specify `vlan` if the underlying network is expecting it.
Once set, Antrea will tag Egress traffic leaving the Egress Node with the
specified VLAN ID. Correspondingly, it's expected that reply traffic towards
these Egress IPs is also tagged with the specified VLAN ID when arriving at the
Egress Node. When a VLAN is specified, Antrea will automatically create and
manage VLAN sub-interfaces on the Node's transport interface, named with an
`antrea-ext.` prefix (e.g. `antrea-ext.10` for VLAN 10). Users should **not**
pre-create VLAN sub-interfaces for Egress purposes, as Antrea only manages
sub-interfaces with the `antrea-ext.` prefix and will ignore any other VLAN
sub-interfaces on the transport interface.

This dual-stack ExternalIPPool uses VLAN 10 for IPv4 and VLAN 20 for IPv6.

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: ExternalIPPool
metadata:
  name: dual-stack-pool
spec:
  ipRanges:
  - start: 10.10.0.2
    end: 10.10.0.10
  - start: "2001:db8:10::2"
    end: "2001:db8:10::10"
  subnets:
  - gateway: 10.10.0.1
    prefixLength: 24
    vlan: 10
  - gateway: "2001:db8:10::1"
    prefixLength: 64
    vlan: 20
  nodeSelector:
    matchLabels:
      network-role: egress-gateway
```

**Note**: Specifying different subnets is enabled by default since Antrea v2.3.
To use this feature with an earlier release, users should enable the `EgressSeparateSubnet`
feature gate. Each Egress Node supports up to 20 distinct subnet configurations.
When a dual-stack Egress uses both subnets from a pool, the Agent creates a
route table for each subnet on the Egress Node unless one already exists.
Each subnet counts separately toward the limit.

**Note**: Antrea reserves the `gateway` IP when it falls in the allocatable
portion of a CIDR or an explicit `start` / `end` range, so it cannot be
allocated to an Egress or Service. Starting with Antrea v2.8.0, `v1beta1` rejects
adding or removing `subnetInfo` after creation and changing its `gateway` or
`prefixLength`. Earlier releases allowed these updates. VLAN IDs can still
be updated.

To change immutable subnet settings, delete and recreate the ExternalIPPool,
or create a replacement with non-overlapping IP ranges and switch resources
to it. When Antrea observes that the pool is gone, it releases allocations,
clears `spec.egressIPs` (`spec.egressIP` in `v1beta1`) even if explicitly
specified, and clears the Service external IP from its status. Recreating
the pool with the same name lets Antrea allocate IPs again, subject to
availability and any explicit requests.

When switching pools, update `spec.externalIPPool` on the Egress and, in the
same update, remove `spec.egressIPs` (`spec.egressIP` in `v1beta1`) or set it
to allocatable IPs from the replacement pool. Antrea writes automatically
allocated IPs to the spec, so changing only the pool can fail validation. For
a Service, change the `service.antrea.io/external-ip-pool` annotation and, if
set, clear `spec.loadBalancerIP` or select an allocatable IP from the new pool.

When upgrading from a version that does not reserve the gateway IP, compare
Egress addresses in `spec.egressIP` and Service addresses in
`status.loadBalancer.ingress[].ip` against their pool's `spec.subnetInfo.gateway`.
If the cluster already serves `v1beta2`, compare the Egress addresses in
`spec.egressIPs` and the Service addresses against their pool's
`spec.subnets[].gateway` values. Before upgrading, change affected Egresses to
use an explicit, available IP other than the gateway.
Requesting automatic allocation on the old version may allocate the gateway
again if it is the lowest free IP.

After upgrading, the Antrea Controller cannot restore an allocation of the
gateway IP. An affected Egress gets an `IPAllocated=False` condition and stops
applying to its Pods. The gateway IP remains in `spec.egressIPs`. To recover,
remove `spec.egressIPs` to request automatic allocation, or replace the gateway
IP with an available IP of the same family. When removing `spec.egressIPs` from
a dual-stack Egress, specify both families in `spec.ipFamilies` in the same
update. Automatic allocation after the upgrade excludes the gateway.
For a single-stack Egress using `v1beta1`, update or clear `spec.egressIP` instead.

For affected Services, see the [Service LoadBalancer upgrade
note](service-loadbalancer.md#gateway-ip-reservation).

#### Upgrade and API version implications

Before creating a pool with both IPv4 and IPv6 subnets, upgrade all Antrea
Agents to v2.8.0 or later. Agents running earlier versions read the pool through `v1beta1`,
which exposes only the IPv4 subnet in `spec.subnetInfo`. When such an Agent configures
an IPv6 Egress IP from that pool, it uses the visible subnet without checking
the address family. IPv6 traffic can lose connectivity as a result.

The `v1beta1` API uses a single `spec.subnetInfo` field and does not support
dual-stack subnet configuration. When a `v1beta1` ExternalIPPool is read through
the `v1beta2` API, that configuration appears as one entry in `spec.subnets`.

A `v1beta2` ExternalIPPool can define both an IPv4 and an IPv6 subnet. When a
`v1beta1` client reads such a pool, `spec.subnetInfo` contains only the IPv4
subnet. Antrea stores the IPv6 subnet in the `crd.antrea.io/conversion-data`
annotation. Do not remove or modify this annotation. A `v1beta1` client can
update the IPv4 subnet's VLAN ID through `spec.subnetInfo.vlan` while preserving
the IPv6 subnet.

### NodeSelector

The `nodeSelector` field specifies which Nodes the IPs in this pool can be
assigned to. It's useful when you want to limit egress traffic to certain Nodes.
The semantics of the selector is the same as those used elsewhere in Kubernetes,
i.e. both `matchLabels` and `matchExpressions` are supported. It can be empty,
which means all Nodes can be selected.

## Usage examples

### Configuring High-Availability Egress

In this example, we will make web apps in different namespaces use different
egress IPs to access the external network.

First, create an `ExternalIPPool` with a list of external routable IPs on the
network.

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: ExternalIPPool
metadata:
  name: external-ip-pool
spec:
  ipRanges:
  - start: 10.10.0.11  # 10.10.0.11-10.10.0.20 can be used as Egress IPs
    end: 10.10.0.20
  nodeSelector: {}     # All Nodes can be Egress Nodes
```

Then create two `Egress` resources, each of which applies to web apps in one
Namespace.

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: Egress
metadata:
  name: egress-prod-web
spec:
  appliedTo:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: prod
    podSelector:
      matchLabels:
        app: web
  externalIPPool: external-ip-pool
---
apiVersion: crd.antrea.io/v1beta2
kind: Egress
metadata:
  name: egress-staging-web
spec:
  appliedTo:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: staging
    podSelector:
      matchLabels:
        app: web
  externalIPPool: external-ip-pool
```

List the `Egress` resource with kubectl. The output shows each Egress gets one
IP from the IP pool and gets one Node assigned as its Egress Node.

```yaml
# kubectl get egress
NAME                 EGRESSIPS        AGE   NODE
egress-prod-web      ["10.10.0.11"]   1m    node-4
egress-staging-web   ["10.10.0.12"]   1m    node-6
```

Now, the packets from the Pods with label `app=web` in the `prod` Namespace to
the external network will be redirected to the `node-4` Node and SNATed to
`10.10.0.11` while the packets from the Pods with label `app=web` in the
`staging` Namespace to the external network will be redirected to the `node-6`
Node and SNATed to `10.10.0.12`.

Finally, if the `node-4` Node powers off, `10.10.0.11` will be re-assigned to
another available Node quickly, and the packets from the Pods with label
`app=web` in the `prod` Namespace will be redirected to the new Node, minimizing
egress connection disruption without manual intervention.

### Configuring static Egress

In this example, we will make Pods in different namespaces use specific Node IPs
(or any IPs that are configured to the interfaces of the Nodes) to access the
external network.

Since the Egress IPs have been configured to the Nodes, we can create `Egress`
resources with specific IPs directly.

```yaml
apiVersion: crd.antrea.io/v1beta2
kind: Egress
metadata:
  name: egress-prod
spec:
  appliedTo:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: prod
  egressIPs:
  - 10.10.0.104   # node-4's IP
---
apiVersion: crd.antrea.io/v1beta2
kind: Egress
metadata:
  name: egress-staging
spec:
  appliedTo:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: staging
  egressIPs:
  - 10.10.0.105   # node-5's IP
```

List the `Egress` resource with kubectl. The output shows `10.10.0.104` is
discovered on `node-4` Node while `10.10.0.105` is discovered on `node-5`.

```yaml
# kubectl get egress
NAME                 EGRESSIPS         AGE   NODE
egress-prod          ["10.10.0.104"]   1m    node-4
egress-staging       ["10.10.0.105"]   1m    node-5
```

Now, the packets from the Pods in the `prod` Namespace to the external
network will be redirected to the `node-4` Node and SNATed to `10.10.0.104`
while the packets from the Pods in the `staging` Namespace to the external
network will be redirected to the `node-5` Node and SNATed to `10.10.0.105`.

In this configuration, if the `node-4` Node powers off, re-configuring
`10.10.0.104` to another Node or updating the `egressIPs` of `egress-prod` to
another Node's IP can recover the egress connection. Antrea will detect the
configuration change and redirect the packets from the Pods in the `prod`
Namespace to the new Node.

## Configuration options

There are several options that can be configured for Egress according to your
case.

- `egress.exceptCIDRs` - A list of CIDR ranges to which outbound Pod traffic
  will not be SNAT'd by Egresses, e.g. `["192.168.0.0/16", "172.16.0.0/12"]`.
  The option was added in Antrea v1.4.0.
- `egress.maxEgressIPsPerNode` - The maximum number of Egress IPs that can be
  assigned to a Node by the Egress scheduler. It's useful when the Node network
  restricts the number of secondary IPs a Node can have, e.g. in AWS EC2. The
  configured value must not be greater than 255. The restriction applies to all
  Nodes in the cluster. If you want to set different capacities for Nodes, the
  `node.antrea.io/max-egress-ips` annotation of Node objects can be used to
  specify different values for different Nodes, taking priority over the value
  configured in the config file. The option and the annotation were added in
  Antrea v1.11.0. A pool-managed dual-stack Egress counts as two IPs, so a
  Node with a limit of `1` is ineligible for its assignment.

## Securing the memberlist cluster

To achieve high availability, the antrea-agents form a cluster using a
gossip-based membership protocol (provided by [memberlist](https://github.com/hashicorp/memberlist),
listening on port 10351 by default). This cluster is used by the Egress and
ServiceExternalIP features to agree on which Node owns each Egress / external IP.

The gossip traffic is authenticated and encrypted with a key shared by all the
antrea-agents, which prevents hosts that are not part of the cluster from joining
the ring, enumerating cluster members, or influencing membership. All the
antrea-agents must use the same key, otherwise they will not be able to form a
single cluster.

Securing the gossip traffic was added in Antrea v2.7.0, and is not backported to
earlier versions: it requires an incompatibility between antrea-agent versions,
which the [versioning documentation](versioning.md) does not allow between patch
versions of the same minor. On earlier versions the gossip traffic is neither
authenticated nor encrypted, and the only mitigation is to restrict access to the
membership port.

The key is stored in the `antrea-memberlist-keys` Secret, in the Antrea Namespace.
antrea-controller creates the Secret with a randomly-generated key if it does not
exist yet, so no action is needed to secure a new installation. An existing key is
never modified, which means that you can also provision the Secret yourself before
installing or upgrading Antrea, and that the key is preserved across upgrades.

antrea-controller also watches the Secret, and writes the same key back if the
Secret is deleted or if the key is removed from it - for example by a GitOps tool
pruning resources it does not know about. This only works for as long as
antrea-controller keeps running: if it is restarted while the Secret is missing,
it has no choice but to generate a new key, which every antrea-agent then has to
apply, temporarily partitioning the membership cluster. Deleting the Secret is
therefore not a supported way to rotate the key, and the procedure below should be
used instead.

An antrea-agent does not join the membership cluster until a key is available,
and until then it does not claim any Egress or ServiceExternalIP IP. The rest of
the agent, including Pod networking, is not affected. `antctl check installation`
reports the state of the key and of the two options described below.

This applies whenever the Secret is missing. On a brand new cluster, it delays
the Egress and ServiceExternalIP features until antrea-controller has created the
Secret, which normally takes a few seconds. It also applies when the
antrea-agents are upgraded before antrea-controller: the upgraded Nodes have no
key until antrea-controller has been upgraded and has created the Secret, and
they do not claim any Egress or ServiceExternalIP IP for that whole period. Refer
to the [Antrea upgrade
documentation](versioning.md#antrea-upgrade-and-supported-version-skew) for the
recommended upgrade order.

Note that this is the case even when both options described below are set to
`false`: an antrea-agent never creates its memberlist instance without a key, so
that the gossip traffic is never left unauthenticated by accident.

To avoid this window altogether, you can create the Secret yourself before
upgrading (adjust `-n kube-system` if Antrea is installed in a different
Namespace):

```bash
kubectl create secret generic antrea-memberlist-keys -n kube-system \
  --from-literal=keys="$(head -c 32 /dev/urandom | base64)"
```

antrea-controller adopts that key instead of generating one, as it never modifies
an existing key. Every antrea-agent then has a key as soon as it starts, no
matter which component is upgraded first, and the Egress and ServiceExternalIP
features are available immediately on each upgraded Node.

### Rotating the key

To rotate the key, replace it in the Secret with a new randomly-generated one
(adjust `-n kube-system` if Antrea is installed in a different Namespace):

```bash
kubectl patch secret antrea-memberlist-keys -n kube-system --type=merge \
  -p "{\"stringData\":{\"keys\":\"$(head -c 32 /dev/urandom | base64)\"}}"
```

Every antrea-agent watches the Secret and applies the new key within seconds,
without restarting. Note however that only a single key is supported at the
moment, so an agent which has not applied the new key yet cannot exchange gossip
traffic with an agent which has. This window is normally very short, but an agent
whose watch is stale, or which cannot reach the API server, keeps using the old
key until it observes the new one. If that lasts long enough for the other Nodes
to consider it dead, the membership cluster is temporarily partitioned, which can
result in the same Egress IP being assigned to two Nodes until it recovers. Rotate
the key at a time when a brief Egress / ServiceExternalIP disruption is
acceptable.

### Enabling encryption when upgrading an existing cluster

The `memberlist.gossipVerifyOutgoing` and `memberlist.gossipVerifyIncoming`
antrea-agent options control whether outgoing gossip traffic is encrypted, and
whether unencrypted incoming gossip traffic is rejected. Both default to `true`.

An antrea-agent which encrypts its traffic cannot be understood by an agent which
does not have a key, and an agent which rejects unencrypted traffic cannot
understand such an agent either. When upgrading from a version of Antrea which did
not secure the gossip traffic, the rolling update of the antrea-agent DaemonSet
therefore partitions the membership cluster until every Node has been upgraded.
The partition resolves on its own, but while it lasts each side of the partition
assigns Egress IPs independently, which can result in the same Egress IP being
assigned to two Nodes.

If that disruption is not acceptable, upgrade in the following steps instead,
waiting for the antrea-agent DaemonSet rolling update to complete each time. Each
step is compatible with the previous one, so the cluster is never partitioned:

1. Upgrade to the new Antrea version with both options set to `false`. Every
   antrea-agent now has the key, but still sends unencrypted traffic and accepts
   it, which keeps it compatible with the Nodes which have not been upgraded yet.
   Make sure that the Secret exists by the time the antrea-agents restart, either
   by creating it beforehand or by upgrading antrea-controller first: as
   described above, an upgraded antrea-agent which cannot get a key does not join
   the membership cluster at all, and claims no Egress or ServiceExternalIP IP
   until the Secret appears. This is a stronger disruption than the partition
   this procedure avoids.
2. Set `gossipVerifyOutgoing` to `true`. Every antrea-agent now encrypts its
   traffic, and agents which are still at step 1 can decrypt it, since they have
   the key.
3. Set `gossipVerifyIncoming` to `true`. Unencrypted gossip traffic is now
   rejected, which is what authenticates the other members of the cluster.

Do not skip step 2: an agent which rejects unencrypted traffic cannot communicate
with an agent which is still sending it.

Note that until step 3 is complete, the gossip traffic is **not** authenticated,
as unencrypted traffic is still accepted.

## Reverse Path Filtering (rp_filter) Requirements

Antrea Egress relies on Linux reverse path filtering (`rp_filter`) being configured
to `2 (loose mode)` on the VLAN sub-interfaces created by Antrea when using
`EgressSeparateSubnet` feature, as well as the Antrea gateway interface (default:
`antrea-gw0`) when traffic mode is hybrid.

### Why loose rp_filter is required

Linux reverse path filtering validates whether the source address of an incoming
packet is reachable via the same interface according to the routing table.

When `rp_filter` is set to:

- `0` (disabled): no source validation is performed.
- `1` (strict): packets are dropped if the return path does not use the same interface.
- `2` (loose): packets are accepted as long as the source is reachable via any interface.

Egress traffic can legitimately violate strict reverse path checks when using
`EgressSeparateSubnet` feature or when traffic mode is hybrid.

### How Antrea configures rp_filter

Antrea uses two complementary mechanisms to ensure correct `rp_filter` settings:

1. **Dynamic configuration by Antrea Agent**
  The Antrea Agent attempts to set `rp_filter=2` on relevant interfaces at runtime
  when Egress-related interfaces (such as VLAN sub-interfaces) are created or updated.

2. **Persistent configuration via optional init container**
  On some Linux distributions used as Kubernetes Nodes, updates to `rp_filter` performed
  by Antrea Agent may not take effect as expected. This can occur when default distribution-
  or administrator-provided sysctl configuration files are automatically re-applied to network
  interfaces when new interfaces are added. In such environments, the `rp_filter` values
  configured by Antrea may be overridden when Antrea-managed interfaces are created.

  To ensure that the required `rp_filter` settings are consistently applied for Antrea
  Egress, an optional init container can be enabled to install an Antrea-specific sysctl
  configuration file and explicitly apply it during startup. This can be done by installing
  Antrea with the following option enabled:

  ```bash
  helm upgrade --install antrea antrea/antrea \
    --namespace kube-system \
    --set antreaSysctlInit.enable=true
  ```

  This approach adds an Antrea-specific sysctl configuration file under `/etc/sysctl.d/`,
  overriding distribution-specific sysctl configurations when Antrea-managed interfaces
  are created.

### Platform-specific considerations

If the `rp_filter` update by Antrea Agent does not take effect on an OpenShift cluster, even
when setting `antreaSysctlInit.enable=true`, please refer to [Known issues](#known-issues)
for a workaround.

## Egress on Cloud

High-Availability Egress requires the Egress IPs to be able to float across
Nodes. When assigning an Egress IP to a Node, Antrea assumes the responsibility
of advertising the Egress IPs to the Node network via the ARP or NDP protocols.
However, cloud networks usually apply SpoofGuard which prevents the Nodes from
using any IP that is not configured for them in the cloud's control plane, or
even don't support multicast and broadcast. These restrictions lead to
High-Availability Egress not being as readily available on some clouds as it is
on on-premise networks, and some custom (i.e., cloud-specific) work is required
in the cloud's control plane to assign the Egress IP as secondary Node IPs.

### AWS

In Amazon VPC, ARP packets never hit the network, and traffic with Egress IP as
source IP or destination IP isn't transmitted arbitrarily unless they are
explicitly authorized (check [AWS VPC Whitepaper](https://docs.aws.amazon.com/whitepapers/latest/logical-separation/vpc-and-accompanying-features.html)
for more information). To authorize an Egress IP, it must be configured as the
secondary IP of the primary network interface of the Egress Node instance. You
can refer to the [AWS doc](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/MultipleIP.html#assignIP-existing)
to assign a secondary IP to a network interface.

If you are using static Egress and managing the assignment of Egress IPs
yourself: you should ensure the Egress IP is assigned as one of the IP
addresses of the primary network interface of the Egress Node instance via
Amazon EC2 console or AWS CLI.

If you are using High-Availability Egress and let Antrea manage the assignment
of Egress IPs: at the moment Antrea can only assign the Egress IP to an Egress
Node at the operating system level (i.e., add the IP to the interface), and you
still need to ensure the Egress IP is assigned to the Node instance via Amazon
EC2 console or AWS CLI. To automate it, you can build a Kubernetes Operator
which watches the Egress API, gets the Egress IP and the Egress Node from the
status fields, and configures the Egress IP as the secondary IP of the primary
network interface of the Egress Node instance via the
[AssignPrivateIpAddresses](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssignPrivateIpAddresses.html)
API.

## Limitations

This feature is currently supported for Nodes running Linux and "encap" / "noEncap"
/ "hybrid" / WireGuard encryption mode. The support for Windows and other traffic
modes will be added in the future.

The previous implementation of Antrea Egress before Antrea v1.7.0 does not work
with the `strictARP` configuration of `kube-proxy` IPVS mode. The `strictARP`
configuration is required by some Service load balancing solutions including:
[Antrea Service external IP management, MetalLB](service-loadbalancer.md#interoperability-with-kube-proxy-ipvs-mode),
and kube-vip. It means Antrea Egress cannot work together with these solutions
in a cluster using `kube-proxy` IPVS. The issue was fixed in Antrea v1.7.0.

## Known issues

To support the `EgressSeparateSubnet` feature, VLAN sub-interfaces will be
created by Antrea Agent on a Node, and the `rp_filter` setting of the VLAN
sub-interfaces should be set to `2`, which configures loose reverse path
filtering. In a vanilla Kubernetes cluster, Antrea Agent will set `rp_filter` to
`2` automatically without user intervention. However, it has been observed that
the `rp_filter` update by Antrea takes no effect on an OpenShift cluster due to
[a known issue](https://github.com/antrea-io/antrea/issues/6546). A workaround
for this issue is to leverage OpenShift Node Tuning Operator to update
`rp_filter` for all interfaces on all Egress Nodes:

```yaml
apiVersion: tuned.openshift.io/v1
kind: Tuned
metadata:
  name: antrea
  namespace: openshift-cluster-node-tuning-operator
spec:
  profile:
  - data: |
      [main]
      summary=Update rp_filter for all
      [sysctl]
      net.ipv4.conf.all.rp_filter=2
    name: openshift-antrea
  recommend:
  - match:
    - label: network-role
      value: egress-gateway
    priority: 10
    profile: openshift-antrea
```

After you apply the above `Tuned` CR named `antrea` in an OpenShift cluster, the
Node Tuning Operator will reconcile the CR and update
`net.ipv4.conf.all.rp_filter` to `2` for all the matched Nodes (e.g. all Nodes
with label `network-role=egress-gateway`). Please refer to the OpenShift
document about [Using the Node Tuning Operator](https://docs.redhat.com/en/documentation/openshift_container_platform/4.16/html/scalability_and_performance/using-node-tuning-operator).
