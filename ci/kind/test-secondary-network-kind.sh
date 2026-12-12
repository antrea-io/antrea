#!/usr/bin/env bash

# Copyright 2024 Antrea Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -eo pipefail

function echoerr {
    >&2 echo "$@"
}

_usage="Usage: $0 [--setup-only|--test-only|--cleanup-only] [--help|-h]
        --setup-only                  Only perform setting up the cluster and run test.
        --test-only                   Only run test on current cluster. Not set up/clean up the cluster.
        --cleanup-only                Only perform cleaning up the cluster.
        --help, -h                    Print this message and exit.
"

function print_usage {
    echoerr -n "$_usage"
}

THIS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
TESTBED_CMD=$THIS_DIR"/kind-setup.sh"
ATTACHMENT_DEFINITION_YAML=$THIS_DIR"/../../test/e2e-secondary-network/infra/network-attachment-definition-crd.yml"
SECONDARY_NETWORKS_YAML=$THIS_DIR"/../../test/e2e-secondary-network/infra/secondary-networks.yml"
ANTREA_NODE_CONFIGS_LINUX_YAML=$THIS_DIR"/../../test/e2e-secondary-network/infra/antrea-node-configs-linux.yml"
ANTREA_NODE_CONFIG_NO_UPLINK_YAML=$THIS_DIR"/../../test/e2e-secondary-network/infra/antrea-node-config-no-uplink.yml"
ANTREA_NODE_CONFIGS_NODEPOOL_YAML=$THIS_DIR"/../../test/e2e-secondary-network/infra/antrea-node-configs-nodepools.yml"
ANTREA_CHART="$THIS_DIR/../../build/charts/antrea"

# JSON for helm --set-json (keep in a single-quoted variable to avoid nested quote/EOF parse issues).
SECONDARY_OVS_BRIDGES_JSON='[{"bridgeName":"br-secondary","physicalInterfaces":["eth1"]}]'

TIMEOUT="5m"
KIND_CLUSTER_NAME="${KIND_CLUSTER_NAME:-kind}"
# Antrea is deployed by this script. Do not deploy it again in the test.
ANTREA_LOG_DIR="${ANTREA_LOG_DIR:-${PWD}/log}"
mkdir -p "$ANTREA_LOG_DIR"
TEST_OPTIONS=(--logs-export-dir="$ANTREA_LOG_DIR" --deploy-antrea=false)
if [[ -n "${KUBECONFIG:-}" ]]; then
  TEST_OPTIONS+=(--kind.kubeconfig="$KUBECONFIG")
fi
# Subnets for extra Docker bridge networks: eth1 (static bridge), eth2 & eth3 (VLAN-tagged bridges).
EXTRA_NETWORKS="20.20.20.0/24 20.20.21.0/24 20.20.22.0/24"

NUM_WORKERS=3
NODEPOOL_LABEL_KEY="antrea.io/node-pool"

setup_only=false
cleanup_only=false
test_only=false

function quit {
  result=$?
  if [[ "$setup_only" == "true" || "$test_only" == "true" ]]; then
    exit $result
  fi
  echoerr "Cleaning testbed"
  $TESTBED_CMD destroy "$KIND_CLUSTER_NAME"
}

function cleanup_stale_kind {
  echoerr "Cleaning up stale kind cluster and Docker networks if any"
  $TESTBED_CMD destroy "$KIND_CLUSTER_NAME" 2>/dev/null || true
}

while [[ $# -gt 0 ]]
do
key="$1"

case $key in
    --setup-only)
    setup_only=true
    shift
    ;;
    --cleanup-only)
    cleanup_only=true
    shift
    ;;
    --test-only)
    test_only=true
    shift
    ;;
    -h|--help)
    print_usage
    exit 0
    ;;
    *)    # unknown option
    echoerr "Unknown option $1"
    exit 1
    ;;
esac
done

if [[ $cleanup_only == "true" ]];then
  $TESTBED_CMD destroy "$KIND_CLUSTER_NAME"
  exit 0
fi

trap "quit" INT EXIT

IMAGE_LIST=("antrea/toolbox:1.5-1" \
            "antrea/antrea-agent-ubuntu:latest" \
            "antrea/antrea-controller-ubuntu:latest")

printf -v IMAGES "%s " "${IMAGE_LIST[@]}"

function setup_cluster {
  args=$1
  echo "creating test bed with args $args"
  eval "timeout 600 $TESTBED_CMD create \"$KIND_CLUSTER_NAME\" --ip-family dual $args"
}

function docker_bridge_for_network {
  local net_name="$1"
  local opt_name nid
  opt_name="$(docker network inspect "$net_name" -f '{{index .Options "com.docker.network.bridge.name"}}' 2>/dev/null || true)"
  if [[ -n "$opt_name" ]]; then
    echo "$opt_name"
    return 0
  fi
  nid="$(docker network inspect "$net_name" -f '{{.Id}}')"
  echo "br-${nid:0:12}"
}

function configure_extra_network_bridges {
  local cluster_name="${KIND_CLUSTER_NAME:-kind}"
  local i=0
  local network br

  for _ in $EXTRA_NETWORKS; do
    network="antrea-${cluster_name}-${i}"
    i=$((i+1))
    if ! docker network inspect "$network" >/dev/null 2>&1; then
      echoerr "Skipping Linux bridge configuration for missing Docker network $network"
      continue
    fi

    br="$(docker_bridge_for_network "$network")"
    # Extra Docker networks are created for secondary-network data traffic with IPv4
    # subnets only, so Docker does not install ip6tables FORWARD rules for their
    # Linux bridges. When bridge-nf-call-ip6tables is enabled on the host, IPv6
    # packets bridged between Kind Nodes, including ICMPv6 Neighbor Discovery, hit
    # the host ip6tables FORWARD chain and can be dropped by the default policy.
    # Add the missing rule explicitly and keep it idempotent for --test-only reruns.
    echo "Allowing IPv6 forwarding from Linux bridge $br for Docker network $network"
    sudo ip6tables -C FORWARD -i "$br" -j ACCEPT 2>/dev/null || \
      sudo ip6tables -A FORWARD -i "$br" -j ACCEPT
  done
}

# List interface names enslaved to a Linux bridge (same view as /sys/class/net/<br>/brif).
function kind_linux_bridge_port_names {
  local br="$1"
  ip link show master "$br" 2>/dev/null | sed -n 's/^[0-9]\+: \([^@[:space:]]\+\)@.*/\1/p'
}

# Apply VLAN configuration to the bridge device and every slave port.
# The first VLAN ID is the PVID (untagged ingress); remaining VLANs are tagged trunks.
# VID 1 is removed unless it is the PVID, since the kernel leaves it as egress-untagged
# by default even after vlan_filtering is enabled.
function kind_bridge_apply_vlans {
  local br="$1"
  shift
  local -a vids=("$@")
  if [[ "${#vids[@]}" -eq 0 ]]; then
    return 0
  fi
  local pvid="${vids[0]}"
  local vid dev self_flag

  for dev in "$br" $(kind_linux_bridge_port_names "$br"); do
    [[ -n "$dev" ]] || continue
    if [[ "$dev" == "$br" ]]; then
      self_flag="self"
    else
      self_flag=""
    fi
    sudo bridge vlan add dev "$dev" vid "$pvid" pvid $self_flag 2>/dev/null || true
    for vid in "${vids[@]}"; do
      [[ "$vid" == "$pvid" ]] && continue
      sudo bridge vlan add dev "$dev" vid "$vid" $self_flag 2>/dev/null || true
    done
    if [[ "$pvid" -ne 1 ]]; then
      sudo bridge vlan del dev "$dev" vid 1 $self_flag 2>/dev/null || true
    fi
  done
}

function warn_test_only_cluster_requirements {
  echoerr "Warning: --test-only reuses the current cluster. If it was not created by this script, it may lack the required extra Docker networks and Node interfaces for secondary network tests, causing the tests to fail."
}

function prepare_cluster_nodes {
  # Allow Pods to schedule on control-plane Nodes for pool testing.
  echo "Removing control-plane NoSchedule taint"
  for n in $(kubectl get nodes -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
    kubectl taint nodes "$n" node-role.kubernetes.io/control-plane:NoSchedule- 2>/dev/null || true
    kubectl taint nodes "$n" node-role.kubernetes.io/master:NoSchedule- 2>/dev/null || true
  done

  echo "Labeling two Nodes with ${NODEPOOL_LABEL_KEY}=pool1 and two with ${NODEPOOL_LABEL_KEY}=pool2"
  mapfile -t _sn_nodes < <(kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | LC_ALL=C sort)
  if [[ "${#_sn_nodes[@]}" -lt 4 ]]; then
    echoerr "Expected at least 4 Nodes for pool labeling, got ${#_sn_nodes[@]}"
    exit 1
  fi
  kubectl label node "${_sn_nodes[0]}" "${NODEPOOL_LABEL_KEY}=pool1" --overwrite
  kubectl label node "${_sn_nodes[1]}" "${NODEPOOL_LABEL_KEY}=pool1" --overwrite
  kubectl label node "${_sn_nodes[2]}" "${NODEPOOL_LABEL_KEY}=pool2" --overwrite
  kubectl label node "${_sn_nodes[3]}" "${NODEPOOL_LABEL_KEY}=pool2" --overwrite
}

function set_secondary_network_static_bridge_config {
  local ovs_bridges_json="$1"

  # AntreaNodeConfig is intentionally used only when the static bridge
  # configuration is empty: static agent configuration has higher precedence.
  # Updating the Helm value rolls both antrea-controller (via ConfigMap
  # checksum) and antrea-agent Pods, so wait for both rollouts before applying
  # or removing an AntreaNodeConfig.
  helm upgrade antrea "$ANTREA_CHART" --namespace kube-system --reuse-values \
    --set-json secondaryNetwork.ovsBridges="$ovs_bridges_json"
  kubectl rollout status --timeout=5m deployment.apps/antrea-controller -n kube-system
  kubectl rollout status --timeout=5m daemonset.apps/antrea-agent -n kube-system
}

function set_antrea_node_config_feature_gate {
  local enabled="$1"

  helm upgrade antrea "$ANTREA_CHART" --namespace kube-system --reuse-values \
    --set featureGates.AntreaNodeConfig="$enabled"
  kubectl rollout status --timeout=5m deployment.apps/antrea-controller -n kube-system
  kubectl rollout status --timeout=5m daemonset.apps/antrea-agent -n kube-system
}

function run_test {
  echo "Deploying Antrea to the kind cluster"
  # Create a secondary OVS bridge with the Node's physical interface on the extra
  # network. Use upgrade --install so --test-only re-runs do not fail when the
  # release already exists.
  helm upgrade --install antrea "$ANTREA_CHART" --namespace kube-system \
     --set featureGates.SecondaryNetwork=true,featureGates.AntreaIPAM=true \
     --set-json secondaryNetwork.ovsBridges="$SECONDARY_OVS_BRIDGES_JSON"

  echo "Waiting for all Nodes to be Ready"
  kubectl wait --for=condition=Ready nodes --all --timeout=10m

  # Wait for antrea-controller start to make sure the IPPool validation webhook is ready.
  kubectl rollout status --timeout=1m deployment.apps/antrea-controller -n kube-system
  # An extra small delay to reduce the possibility of failure in CI.
  sleep 5
  kubectl apply -f "$ATTACHMENT_DEFINITION_YAML"
  kubectl apply -f "$SECONDARY_NETWORKS_YAML"

  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network -run='^(TestVLANNetwork|TestSecondaryInterfaceDisableIPv6RA)$' -provider=kind "${TEST_OPTIONS[@]}"
  run_test_without_antrea_node_config
  run_test_with_antreanodeconfigs
}

# VLAN bridge configuration: configure_extra_networks (kind-setup.sh) has already created
# Docker bridge networks antrea-<cluster>-1 (eth2) and antrea-<cluster>-2 (eth3) and connected
# every Kind node.  This function enables vlan_filtering on the underlying Linux bridges and
# programs per-port VLANs so that the ANC-per-interface allowedVLANs test exercises real
# VLAN filtering.  Requires root (sudo ip link / bridge).
function configure_vlan_bridges {
  local cluster_name="${KIND_CLUSTER_NAME:-kind}"
  local net_eth2="antrea-${cluster_name}-1"
  local net_eth3="antrea-${cluster_name}-2"


  local br_eth2 br_eth3
  br_eth2="$(docker_bridge_for_network "$net_eth2")"
  br_eth3="$(docker_bridge_for_network "$net_eth3")"

  sudo ip link set "$br_eth2" type bridge vlan_filtering 1
  sudo ip link set "$br_eth3" type bridge vlan_filtering 1

  # VLAN IDs from antrea-node-configs-nodepools.yml:
  #   pool1 eth2: 100,101; pool1 eth3: 300
  #   pool2 eth2: 100;     pool2 eth3: 400
  kind_bridge_apply_vlans "$br_eth2" 100 101
  kind_bridge_apply_vlans "$br_eth3" 300 400
}

function run_test_without_antrea_node_config {
  echo "Disabling the AntreaNodeConfig feature gate and verifying the static secondary bridge"
  set_antrea_node_config_feature_gate false
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network \
    -run='^(TestSecondaryOVSBridgeName|TestVLANNetwork)$' -expected-secondary-bridge-name=br-secondary -provider=kind "${TEST_OPTIONS[@]}"

  echo "Re-enabling the AntreaNodeConfig feature gate for AntreaNodeConfig tests"
  set_antrea_node_config_feature_gate true
}

function run_test_with_antreanodeconfigs {
  echo "Start testing AntreaNodeConfig with label selector support"
  echo "Applying AntreaNodeConfig for Linux nodes with a new secondary OVS bridge name br1"
  kubectl apply -f "$ANTREA_NODE_CONFIGS_LINUX_YAML"
  sleep 10

  echo "Verifying static bridge configuration takes precedence over AntreaNodeConfig and traffic still works"
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network \
    -run='^(TestSecondaryOVSBridgeName|TestVLANNetwork|TestAntreaNodeConfigStaticOverride)$' -expected-secondary-bridge-name=br-secondary -provider=kind "${TEST_OPTIONS[@]}"

  echo "Removing the static secondary bridge configuration so AntreaNodeConfig takes effect"
  set_secondary_network_static_bridge_config '[]'
  echo "Verifying AntreaNodeConfig changes the secondary bridge to br1 and VLAN traffic with the AntreaNodeConfig bridge"
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network \
    -run='^(TestSecondaryOVSBridgeName|TestVLANNetwork)$' -expected-secondary-bridge-name=br1 -provider=kind "${TEST_OPTIONS[@]}"

  echo "Modifying multicast-snooping under the same bridge name"
  kubectl patch antreanodeconfig secondary-network-node-pool-all-linux --type=merge -p '{"spec":{"secondaryNetwork":{"ovsBridges":[{"bridgeName":"br1","enableMulticastSnooping":true,"physicalInterfaces":[{"name":"eth1"}]}]}}}'
  sleep 10
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network -run='^TestSecondaryOVSBridgeMulticastSnooping$' -provider=kind "${TEST_OPTIONS[@]}"

  echo "Clean up the previous AntreaNodeConfig"
  kubectl delete -f "$ANTREA_NODE_CONFIGS_LINUX_YAML"
  sleep 10

  echo "Restoring and verifying the static bridge configuration after AntreaNodeConfig deletion"
  set_secondary_network_static_bridge_config "$SECONDARY_OVS_BRIDGES_JSON"
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network -run='^TestVLANNetwork$' -provider=kind "${TEST_OPTIONS[@]}"

  echo "Removing the static secondary bridge configuration for further AntreaNodeConfig tests"
  set_secondary_network_static_bridge_config '[]'
  echo "Verifying AntreaNodeConfig status, drain, failure, and deletion reporting"
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network \
    -run='^TestAntreaNodeConfigStatus$' -provider=kind "${TEST_OPTIONS[@]}"
  echo "Applying AntreaNodeConfig for a secondary OVS bridge without an uplink"
  kubectl apply -f "$ANTREA_NODE_CONFIG_NO_UPLINK_YAML"
  sleep 10
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network \
    -run='^TestVLANNetworkNoUplink$' -provider=kind "${TEST_OPTIONS[@]}"

  echo "Cleaning up the AntreaNodeConfig without an uplink"
  kubectl delete -f "$ANTREA_NODE_CONFIG_NO_UPLINK_YAML"
  sleep 10

  configure_vlan_bridges
  echo "Apply new AntreaNodeConfigs for NodePool 1 and NodePool 2 nodes"
  kubectl apply -f "$ANTREA_NODE_CONFIGS_NODEPOOL_YAML"
  sleep 10
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network \
    -run='^TestNodePoolsVLANNetwork$' -provider=kind "${TEST_OPTIONS[@]}"

  echo "Cleaning up NodePool configurations before testing disabled SecondaryNetwork status"
  kubectl delete -f "$ANTREA_NODE_CONFIGS_NODEPOOL_YAML"
  helm upgrade antrea "$ANTREA_CHART" --namespace kube-system --reuse-values \
    --set featureGates.SecondaryNetwork=false
  kubectl rollout status --timeout=5m deployment.apps/antrea-controller -n kube-system
  kubectl rollout status --timeout=5m daemonset.apps/antrea-agent -n kube-system
  go test -v -timeout="$TIMEOUT" antrea.io/antrea/v2/test/e2e-secondary-network \
    -run='^TestAntreaNodeConfigDisabledStatus$' -provider=kind "${TEST_OPTIONS[@]}"
}

echo "======== Testing Antrea-native secondary network support =========="
if [[ "$test_only" == "false" ]];then
  cleanup_stale_kind
  setup_cluster "--extra-networks \"$EXTRA_NETWORKS\" --images \"$IMAGES\" --num-workers $NUM_WORKERS"
else
  warn_test_only_cluster_requirements
fi
configure_extra_network_bridges
prepare_cluster_nodes
run_test
exit 0
