package netengine

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// Is a port closed to everyone? The self-probe cannot tell rules that admit
// SSH from some addresses or interfaces (an allowlist, a mesh) from rules
// that admit it from nowhere (ufw enabled without an SSH rule, a deleted
// allow rule). Reading the rules can: an allowlist has a path that accepts a
// new TCP connection to the port from some source; a lockout has none.
//
// The reading is deliberately lenient: whatever it does not understand
// (sets, maps, negations, service names, rules on other hooks) counts as
// admitting, so it may miss a lockout but never takes an allowlist for one.
// Only IPv4 tables are read: the probe is IPv4.

// RulesAnalyzer reads the firewall rules (Linux).
type RulesAnalyzer interface {
	// PortClosedToAll names the ruleset in which no rule admits a new TCP
	// connection to port from any source, or returns "".
	PortClosedToAll(ctx context.Context, port int) (string, error)
}

// PortClosedToAll implements RulesAnalyzer.
func (e *LinuxEngine) PortClosedToAll(ctx context.Context, port int) (string, error) {
	tables, err := e.rulesTables(ctx, false)
	if err != nil {
		return "", err
	}
	for _, t := range tables {
		kind, name, _ := strings.Cut(t.name, ":")
		switch kind {
		case "iptables", "iptables-nft":
			if name == "filter" && !IptablesAdmits(t.text, port) {
				return t.name, nil
			}
		case "nft":
			if fam, _, _ := strings.Cut(name, " "); (fam == "ip" || fam == "inet") && !NftAdmits(t.text, port) {
				return t.name, nil
			}
		}
	}
	return "", nil
}

// WarnUsers implements UserWarner with wall.
func (e *LinuxEngine) WarnUsers(ctx context.Context, msg string) {
	_, _ = e.run(ctx, 10*time.Second, "wall", msg)
}

// --- iptables ------------------------------------------------------------------

// IptablesAdmits reports whether the filter table (iptables-save format)
// accepts a new TCP connection to port on INPUT from some source.
func IptablesAdmits(text string, port int) bool {
	policy := map[string]string{}
	rules := map[string][]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, ":"):
			f := strings.Fields(strings.TrimPrefix(line, ":"))
			if len(f) >= 2 {
				policy[f[0]] = f[1]
				if _, ok := rules[f[0]]; !ok {
					rules[f[0]] = nil
				}
			}
		case strings.HasPrefix(line, "-A "):
			f := strings.Fields(line)
			if len(f) >= 2 {
				rules[f[1]] = append(rules[f[1]], line)
			}
		}
	}
	if _, ok := rules["INPUT"]; !ok {
		return true
	}
	seen := map[string]bool{}
	var admits func(chain string) bool
	admits = func(chain string) bool {
		if seen[chain] {
			return false
		}
		seen[chain] = true
		for _, r := range rules[chain] {
			if !iptablesRuleMatches(r, port) {
				continue
			}
			target := iptablesTarget(r)
			if target == "ACCEPT" {
				return true
			}
			if _, user := rules[target]; user && target != "" && admits(target) {
				return true
			}
		}
		return chain == "INPUT" && policy["INPUT"] == "ACCEPT"
	}
	return admits("INPUT")
}

func iptablesTarget(rule string) string {
	f := strings.Fields(rule)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "-j" || f[i] == "--jump" || f[i] == "-g" || f[i] == "--goto" {
			return f[i+1]
		}
	}
	return ""
}

// iptablesRuleMatches reports whether a rule can match a new TCP connection
// to port from some outside source.
func iptablesRuleMatches(rule string, port int) bool {
	if strings.Contains(rule, probeExemptTag) {
		return false
	}
	f := strings.Fields(rule)
	hasDport, hasSport := false, false
	for i := 0; i < len(f); i++ {
		neg := i > 0 && f[i-1] == "!"
		val := ""
		if i+1 < len(f) {
			val = f[i+1]
		}
		switch f[i] {
		case "-i", "--in-interface":
			if !neg && (val == "lo" || val == linuxProbeHostName) {
				return false
			}
		case "-p", "--protocol":
			if v := strings.ToLower(val); v != "tcp" && v != "6" && v != "all" && v != "0" {
				if !neg {
					return false
				}
			} else if neg {
				return false
			}
		case "--ctstate", "--state":
			if !neg && !strings.Contains(strings.ToUpper(val), "NEW") {
				return false
			}
		case "--dst-type":
			if !neg && (val == "BROADCAST" || val == "MULTICAST") {
				return false
			}
		case "--dport", "--dports", "--destination-port", "--destination-ports":
			hasDport = true
			if !neg && !portListCovers(val, ",", ":", port) {
				return false
			}
		case "--sport", "--sports", "--source-port", "--source-ports":
			hasSport = true
		}
	}
	// A rule matching only a source port admits replies, not clients.
	return hasDport || !hasSport
}

// portListCovers reports whether a list like "22,80,1000:2000" includes
// port. Anything it cannot read counts as covering it.
func portListCovers(list, sep, rangeSep string, port int) bool {
	for _, item := range strings.Split(list, sep) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(item, rangeSep)
		a, err1 := portNumber(lo)
		b := a
		var err2 error
		if isRange {
			b, err2 = portNumber(hi)
		}
		if err1 != nil || err2 != nil {
			return true
		}
		if port >= a && port <= b {
			return true
		}
	}
	return false
}

var servicePorts = map[string]int{"ssh": 22, "ms-wbt-server": 3389, "rdp": 3389, "http": 80, "https": 443}

func portNumber(s string) (int, error) {
	if p, ok := servicePorts[strings.ToLower(s)]; ok {
		return p, nil
	}
	return strconv.Atoi(s)
}

// --- nftables ------------------------------------------------------------------

type nftChain struct {
	hookInput bool
	policy    string
	rules     []string
}

// NftAdmits reports whether a table (`nft -t list` format) lets a new TCP
// connection to port through every one of its input base chains: a packet
// must pass all of them. A table without one admits.
func NftAdmits(text string, port int) bool {
	chains := map[string]*nftChain{}
	var cur *nftChain
	depth := 0
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		switch {
		case depth == 1 && strings.HasPrefix(t, "chain ") && strings.HasSuffix(t, "{"):
			cur = &nftChain{}
			chains[strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, "chain "), "{"))] = cur
			depth++
			continue
		case strings.HasSuffix(t, "{") && !strings.Contains(t, "}"):
			depth++
			continue
		case t == "}":
			depth--
			if depth <= 1 {
				cur = nil
			}
			continue
		}
		if cur == nil || depth != 2 {
			continue
		}
		if strings.HasPrefix(t, "type ") {
			cur.hookInput = strings.Contains(t, "type filter") && strings.Contains(t, "hook input")
			if _, p, ok := strings.Cut(t, "policy "); ok {
				cur.policy = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(p), ";"))
			}
			continue
		}
		cur.rules = append(cur.rules, t)
	}
	for _, c := range chains {
		if c.hookInput && !nftChainAdmits(chains, c, port, map[*nftChain]bool{}) {
			return false
		}
	}
	return true
}

func nftChainAdmits(chains map[string]*nftChain, c *nftChain, port int, seen map[*nftChain]bool) bool {
	if seen[c] {
		return false
	}
	seen[c] = true
	for _, r := range c.rules {
		if !nftRuleMatches(r, port) {
			continue
		}
		f := strings.Fields(r)
		for i, w := range f {
			switch w {
			case "accept":
				return true
			case "vmap":
				return true // a verdict map: not read, counts as admitting
			case "jump", "goto":
				if i+1 < len(f) {
					if next, ok := chains[strings.Trim(f[i+1], `";`)]; ok && nftChainAdmits(chains, next, port, seen) {
						return true
					}
				}
			}
		}
	}
	return c.hookInput && c.policy == "accept"
}

// nftOtherProtocols are protocol words that make a rule match no TCP.
var nftOtherProtocols = map[string]bool{"udp": true, "udplite": true, "icmp": true, "icmpv6": true, "ipv6-icmp": true, "igmp": true, "sctp": true, "esp": true, "ah": true, "gre": true, "dccp": true}

// nftRuleMatches reports whether a rule can match a new IPv4 TCP connection
// to port from some outside source.
func nftRuleMatches(rule string, port int) bool {
	if strings.Contains(rule, probeExemptTag) {
		return false
	}
	f := strings.Fields(strings.NewReplacer("{", " { ", "}", " } ", ",", " , ").Replace(rule))
	hasDport, hasSport, tcp, other := false, false, false, false
	for i := 0; i < len(f); i++ {
		w := f[i]
		next := ""
		if i+1 < len(f) {
			next = f[i+1]
		}
		switch {
		case w == "ip6", w == "nfproto" && next == "ipv6":
			return false
		case w == "iif" || w == "iifname":
			if v := strings.Trim(next, `"`); v == "lo" || v == linuxProbeHostName {
				return false
			}
		case w == "ct" && next == "state":
			vals, neg := nftValues(f, i+2)
			if !neg && !containsWord(vals, "new") {
				return false
			}
		case w == "tcp":
			tcp = true
		case nftOtherProtocols[w]:
			other = true
		case w == "dport":
			hasDport = true
			vals, neg := nftValues(f, i+1)
			if neg || len(vals) == 0 {
				continue
			}
			covers := false
			for _, v := range vals {
				if strings.HasPrefix(v, "@") || strings.HasPrefix(v, "$") || portListCovers(v, ",", "-", port) {
					covers = true
					break
				}
			}
			if !covers {
				return false
			}
		case w == "sport":
			hasSport = true
		}
	}
	if other && !tcp {
		return false
	}
	return hasDport || !hasSport
}

// nftValues reads the value after f[i]: one word or a { ... } set. neg
// reports a "!=" before it.
func nftValues(f []string, i int) (vals []string, neg bool) {
	if i < len(f) && f[i] == "!=" {
		neg = true
		i++
	}
	if i >= len(f) {
		return nil, neg
	}
	if f[i] != "{" {
		return []string{f[i]}, neg
	}
	for i++; i < len(f) && f[i] != "}"; i++ {
		if f[i] != "," {
			vals = append(vals, f[i])
		}
	}
	return vals, neg
}

func containsWord(vals []string, w string) bool {
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), w) {
				return true
			}
		}
	}
	return false
}
