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

package route

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"k8s.io/utils/ptr"
	"sigs.k8s.io/knftables"

	"antrea.io/antrea/v2/pkg/agent/util/iptables"
)

const (
	// awsConnmarkChain is the iptables nat chain in which the AWS VPC CNI sets the SNAT connection
	// mark. VPC CNI v1.23.0 and later does not have it on Nodes that use nftables.
	awsConnmarkChain = "AWS-CONNMARK-CHAIN-0"
	// awsCNINFTablesTable and awsCNISNATMarkChain are where VPC CNI v1.23.0 and later sets the SNAT
	// connection mark on Nodes that use nftables. The chain returns early for every destination
	// that is not SNATed, then sets the mark.
	awsCNINFTablesTable = "aws-cni"
	awsCNISNATMarkChain = "snat-mark"
	// eksNFTablesTable is the table in which Antrea sets the same mark for connections that enter
	// the host network through the Antrea gateway. The VPC CNI rules match only its own veth
	// interfaces, and the VPC CNI deletes rules it did not create from its chains.
	eksNFTablesTable           = "antrea-eks"
	eksNFTablesPreRoutingChain = "prerouting"
	eksNFTablesSNATMarkChain   = "snat-mark"
)

var (
	// The expressions of the VPC CNI nftables rules, as re-encoded by canonicalJSON.
	awsCNIExemptMatch = regexp.MustCompile(`^\{"left":\{"payload":\{"field":"daddr","protocol":"ip"\}\},"op":"==","right":(?:"([0-9.]+)"|\{"prefix":\{"addr":"([0-9.]+)","len":([0-9]+)\}\})\}$`)
	awsCNISetMark     = regexp.MustCompile(`^\{"key":\{"ct":\{"key":"mark"\}\},"value":\{"\|":\[\{"ct":\{"key":"mark"\}\},([0-9]+)\]\}\}$`)
	// The last rule of a VPC CNI iptables chain, in "iptables -S" output. VPC CNI v1.16.1 and
	// earlier use one chain per exempt destination, each jumping to the next one.
	awsConnmarkSetMark   = regexp.MustCompile(` -j CONNMARK --set-xmark (0x[0-9a-f]+)/(0x[0-9a-f]+)$`)
	awsConnmarkNextChain = regexp.MustCompile(` -j (AWS-CONNMARK-CHAIN-[0-9]+)$`)
)

// listAWSCNISNATMarkChain returns the VPC CNI nftables chain as "nft --json" output. found is
// false when the chain does not exist.
var listAWSCNISNATMarkChain = func(ctx context.Context) (data []byte, found bool, err error) {
	cmd := exec.CommandContext(ctx, "nft", "--json", "list", "chain", "ip", awsCNINFTablesTable, awsCNISNATMarkChain)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && bytes.Contains(stderr.Bytes(), []byte("No such file or directory")) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("error listing nftables chain %s in table ip %s: %w: %s", awsCNISNATMarkChain, awsCNINFTablesTable, err, stderr.String())
	}
	return out, true, nil
}

// canonicalJSON re-encodes JSON with sorted object keys and no spaces.
func canonicalJSON(data []byte) (string, error) {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return "", err
	}
	out, err := json.Marshal(v)
	return string(out), err
}

// parseAWSCNISNATMarkChain returns the exempt destinations and the mark from the output of
// "nft --json list chain" for the VPC CNI chain. The chain must have the rules the VPC CNI
// creates, each optionally starting with a counter, and nothing else:
//
//	ip daddr <CIDR> return        (one or more)
//	ct mark set ct mark | <mark>  (last)
func parseAWSCNISNATMarkChain(data []byte) (cidrs []string, mark uint32, err error) {
	var output struct {
		Nftables []struct {
			Rule *struct {
				Expr []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &output); err != nil {
		return nil, 0, fmt.Errorf("error parsing nftables JSON output: %w", err)
	}
	for _, item := range output.Nftables {
		if item.Rule == nil {
			continue
		}
		if mark != 0 {
			return nil, 0, errors.New("rule after the rule that sets the mark")
		}
		exprs := item.Rule.Expr
		if len(exprs) > 0 && len(exprs[0]) == 1 && exprs[0]["counter"] != nil {
			exprs = exprs[1:]
		}
		var values []string
		for _, e := range exprs {
			for key, raw := range e {
				value, err := canonicalJSON(raw)
				if err != nil {
					return nil, 0, err
				}
				values = append(values, key+"="+value)
			}
		}
		switch {
		case len(values) == 2 && strings.HasPrefix(values[0], "match=") && values[1] == "return=null":
			m := awsCNIExemptMatch.FindStringSubmatch(strings.TrimPrefix(values[0], "match="))
			if m == nil {
				return nil, 0, fmt.Errorf("unexpected rule %v", values)
			}
			cidr := m[1] + "/32"
			if m[1] == "" {
				cidr = m[2] + "/" + m[3]
			}
			ip, ipNet, err := net.ParseCIDR(cidr)
			if err != nil || ip.To4() == nil {
				return nil, 0, fmt.Errorf("invalid IPv4 destination %q", cidr)
			}
			cidrs = append(cidrs, ipNet.String())
		case len(values) == 1 && strings.HasPrefix(values[0], "mangle="):
			m := awsCNISetMark.FindStringSubmatch(strings.TrimPrefix(values[0], "mangle="))
			if m == nil {
				return nil, 0, fmt.Errorf("unexpected rule %v", values)
			}
			v, err := strconv.ParseUint(m[1], 10, 32)
			if err != nil || v == 0 {
				return nil, 0, fmt.Errorf("invalid mark %s", m[1])
			}
			mark = uint32(v)
		default:
			return nil, 0, fmt.Errorf("unexpected rule %v", values)
		}
	}
	// The VPC CNI always exempts the VPC CIDRs. Without them, marking every destination would SNAT
	// traffic within the VPC.
	if len(cidrs) == 0 || mark == 0 {
		return nil, 0, errors.New("missing exempt destinations or the rule that sets the mark")
	}
	return cidrs, mark, nil
}

// parseAWSConnmarkChainRules checks the "iptables -S" output for a VPC CNI iptables chain. Every
// rule returns, except the last one, which sets the mark or jumps to the next chain.
func parseAWSConnmarkChainRules(chain string, rules []string) (next string, mark uint32, err error) {
	var specs []string
	for _, rule := range rules {
		if strings.HasPrefix(rule, "-A ") {
			specs = append(specs, rule)
		}
	}
	for i, rule := range specs {
		if i < len(specs)-1 {
			if !strings.HasSuffix(rule, " -j RETURN") {
				return "", 0, fmt.Errorf("unexpected rule %q in iptables chain %s", rule, chain)
			}
			continue
		}
		if m := awsConnmarkSetMark.FindStringSubmatch(rule); m != nil {
			v, err := strconv.ParseUint(m[1], 0, 32)
			if err != nil || v == 0 || m[1] != m[2] {
				return "", 0, fmt.Errorf("unexpected mark in rule %q in iptables chain %s", rule, chain)
			}
			return "", uint32(v), nil
		}
		if m := awsConnmarkNextChain.FindStringSubmatch(rule); m != nil && m[1] != chain {
			return m[1], 0, nil
		}
	}
	return "", 0, fmt.Errorf("iptables chain %s does not end with the rule that sets the mark", chain)
}

// getAWSConnmarkChainMark returns the mark set by the VPC CNI iptables chains.
func (c *Client) getAWSConnmarkChainMark() (uint32, error) {
	chain := awsConnmarkChain
	for range 64 {
		rules, err := c.iptables.ListRules(iptables.ProtocolIPv4, iptables.NATTable, chain)
		if err != nil {
			return 0, err
		}
		next, mark, err := parseAWSConnmarkChainRules(chain, rules[iptables.ProtocolIPv4])
		if err != nil || next == "" {
			return mark, err
		}
		chain = next
	}
	return 0, fmt.Errorf("too many chains after iptables chain %s", awsConnmarkChain)
}

// eksConnmarkState is where the AWS VPC CNI sets the SNAT connection mark, and the mark.
type eksConnmarkState struct {
	// iptables is true when the VPC CNI sets the mark in awsConnmarkChain, and false when it sets
	// it in nftables, with the destinations it exempts in exemptCIDRs.
	iptables    bool
	exemptCIDRs []string
	// mark is AWS_VPC_K8S_CNI_CONNMARK, or 0 when the state is not known.
	mark uint32
}

// getEKSConnmarkState finds where the AWS VPC CNI sets the SNAT connection mark, and the mark.
// The nftables chain is checked first: during an upgrade to a VPC CNI that uses nftables,
// awsConnmarkChain can remain, flushed, because the Antrea jump rule still uses it. When the VPC
// CNI rules are in neither place, or not as expected, an error is returned: the VPC CNI may not
// have created its rules yet, and AWS_VPC_K8S_CNI_EXTERNALSNAT=true is not supported.
func (c *Client) getEKSConnmarkState(ctx context.Context) (eksConnmarkState, error) {
	data, found, err := listAWSCNISNATMarkChain(ctx)
	if err != nil {
		return eksConnmarkState{}, err
	}
	if found {
		cidrs, mark, err := parseAWSCNISNATMarkChain(data)
		if err != nil {
			return eksConnmarkState{}, fmt.Errorf("unexpected nftables chain %s in table ip %s: %w", awsCNISNATMarkChain, awsCNINFTablesTable, err)
		}
		return eksConnmarkState{exemptCIDRs: cidrs, mark: mark}, nil
	}
	exists, err := c.iptables.ChainExists(iptables.ProtocolIPv4, iptables.NATTable, awsConnmarkChain)
	if err != nil {
		return eksConnmarkState{}, err
	}
	if !exists {
		return eksConnmarkState{}, fmt.Errorf("found neither the nftables chain %s in table ip %s nor the iptables chain %s: the AWS VPC CNI has not created them yet, or AWS_VPC_K8S_CNI_EXTERNALSNAT is true, which is not supported", awsCNISNATMarkChain, awsCNINFTablesTable, awsConnmarkChain)
	}
	mark, err := c.getAWSConnmarkChainMark()
	if err != nil {
		return eksConnmarkState{}, err
	}
	return eksConnmarkState{iptables: true, mark: mark}, nil
}

// syncEKSNFTables sets the VPC CNI SNAT connection mark on Pod-to-external connections from the
// Antrea gateway when the VPC CNI sets that mark in nftables. The exempt destinations are copied
// from the VPC CNI chain on every sync, so they follow the VPC CIDRs and
// AWS_VPC_K8S_CNI_EXCLUDE_SNAT_CIDRS as the VPC CNI sees them. Each sync replaces the table
// contents in one transaction. When the VPC CNI sets the mark in iptables, the table is removed.
// Like the Antrea iptables rules, the table is kept when the Agent stops, so that connections are
// still marked while the Agent restarts.
func (c *Client) syncEKSNFTables(ctx context.Context, state eksConnmarkState) error {
	needed := !state.iptables
	if c.eksNFTables == nil {
		nft, err := knftables.New(knftables.IPv4Family, eksNFTablesTable)
		if err != nil {
			if needed {
				return fmt.Errorf("error creating nftables instance: %w", err)
			}
			// Without nftables, there is no table of ours to remove.
			return nil
		}
		c.eksNFTables = nft
	}

	tx := c.eksNFTables.NewTransaction()
	tx.Add(&knftables.Table{Comment: ptr.To("Antrea: AWS VPC CNI SNAT connection mark")})
	if !needed {
		tx.Delete(&knftables.Table{})
		return c.eksNFTables.Run(ctx, tx)
	}
	tx.Flush(&knftables.Table{})
	// Same hook and priority as the VPC CNI chain. Like it, the chain does not run for a
	// connection that kube-proxy DNATs at a lower priority, because the kernel runs no other
	// nat chain at a hook once one has set up NAT for the connection. AntreaProxy DNATs in OVS,
	// before the gateway.
	tx.Add(&knftables.Chain{
		Name:     eksNFTablesPreRoutingChain,
		Type:     ptr.To(knftables.NATType),
		Hook:     ptr.To(knftables.PreroutingHook),
		Priority: ptr.To(knftables.DNATPriority + "+10"),
	})
	tx.Add(&knftables.Chain{Name: eksNFTablesSNATMarkChain})
	gateway := c.nodeConfig.GatewayConfig.Name
	mark := fmt.Sprintf("%#x", state.mark)
	tx.Add(&knftables.Rule{
		Chain: eksNFTablesPreRoutingChain,
		Rule:  "fib daddr type local return",
	})
	tx.Add(&knftables.Rule{
		Chain: eksNFTablesPreRoutingChain,
		Rule:  knftables.Concat("iifname", gateway, "jump", eksNFTablesSNATMarkChain),
	})
	// Copy the mark to the first packet, which the mangle rule for the gateway has already
	// passed. The order between this chain and the VPC CNI one does not matter.
	tx.Add(&knftables.Rule{
		Chain: eksNFTablesPreRoutingChain,
		Rule:  knftables.Concat("iifname", gateway, "ct mark and", mark, "==", mark, "meta mark set meta mark or", mark),
	})
	for _, cidr := range state.exemptCIDRs {
		tx.Add(&knftables.Rule{
			Chain: eksNFTablesSNATMarkChain,
			Rule:  knftables.Concat("ip daddr", cidr, "return"),
		})
	}
	tx.Add(&knftables.Rule{
		Chain: eksNFTablesSNATMarkChain,
		Rule:  knftables.Concat("ct mark set ct mark or", mark),
	})
	return c.eksNFTables.Run(ctx, tx)
}
