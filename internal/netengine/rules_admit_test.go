package netengine

import (
	"context"
	"strings"
	"testing"
)

// A ufw host (iptables-save of the filter table), shortened.
const ufwFilter = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:ufw-before-input - [0:0]
:ufw-user-input - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-limit-accept - [0:0]
:ufw-after-input - [0:0]
:ufw-skip-to-policy-input - [0:0]
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-after-input -p tcp -m tcp --dport 139 -j ufw-skip-to-policy-input
-A ufw-skip-to-policy-input -j DROP
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT
%s
COMMIT
`

func TestIptablesAdmits(t *testing.T) {
	cases := []struct {
		name  string
		rules string
		want  bool
	}{
		{"no SSH rule: closed to all", "", false},
		{"allowlist", "-A ufw-user-input -s 203.0.113.7/32 -p tcp -m tcp --dport 22 -j ACCEPT", true},
		{"mesh interface only", "-A ufw-user-input -i wt0 -p tcp -m tcp --dport 22 -j ACCEPT", true},
		{"everything on a mesh interface", "-A ufw-user-input -i tailscale0 -j ACCEPT", true},
		{"range", "-A ufw-user-input -p tcp -m multiport --dports 20:30 -j ACCEPT", true},
		{"other port", "-A ufw-user-input -p tcp -m tcp --dport 2222 -j ACCEPT", false},
		{"udp 22", "-A ufw-user-input -p udp -m udp --dport 22 -j ACCEPT", false},
		{"ufw limit", "-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set\n-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 -j ufw-user-limit\n-A ufw-user-input -p tcp -m tcp --dport 22 -j ufw-user-limit-accept", true},
		{"only NetRiser's own exemption", `-A ufw-user-input -s 198.18.231.2/32 -i nrprobe0 -p tcp -m multiport --dports 22 -m comment --comment netriser-probe -j ACCEPT`, false},
		{"loopback only", "-A ufw-user-input -i lo -p tcp --dport 22 -j ACCEPT", false},
		{"negated port (not read)", "-A ufw-user-input -p tcp ! --dport 25 -j ACCEPT", true},
	}
	for _, c := range cases {
		text := strings.Replace(ufwFilter, "%s", c.rules, 1)
		if got := IptablesAdmits(text, 22); got != c.want {
			t.Errorf("%s: admits %v, want %v", c.name, got, c.want)
		}
	}
	// ufw default allow: the INPUT policy admits.
	open := strings.Replace(strings.Replace(ufwFilter, "%s", "", 1), ":INPUT DROP", ":INPUT ACCEPT", 1)
	if !IptablesAdmits(open, 22) {
		t.Error("policy ACCEPT not read as admitting")
	}
}

func TestNftAdmits(t *testing.T) {
	table := func(input string) string {
		return "table inet filter {\n\tset admins {\n\t\ttype ipv4_addr\n\t}\n\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n" +
			"\t\tct state established,related accept\n\t\tiifname \"lo\" accept\n\t\tudp dport 53 accept\n\t\ticmp type echo-request accept\n" +
			input + "\t}\n\n\tchain ssh_in {\n\t\tip saddr 203.0.113.7 accept\n\t}\n}\n"
	}
	cases := []struct {
		name, rules string
		want        bool
	}{
		{"closed to all", "", false},
		{"allowlist via jump", "\t\ttcp dport 22 jump ssh_in\n", true},
		{"set of ports", "\t\ttcp dport { 80, 22, 443 } accept\n", true},
		{"set without the port", "\t\ttcp dport { 80, 443 } accept\n", false},
		{"named set (not read)", "\t\ttcp dport @ssh_ports accept\n", true},
		{"mesh interface", "\t\tiifname \"nebula1\" accept\n", true},
		{"ipv6 only", "\t\tip6 saddr 2001:db8::/32 tcp dport 22 accept\n", false},
		{"new only", "\t\tct state new tcp dport 22 accept\n", true},
	}
	for _, c := range cases {
		if got := NftAdmits(table(c.rules), 22); got != c.want {
			t.Errorf("%s: admits %v, want %v", c.name, got, c.want)
		}
	}
	// Two base chains: the packet must pass both. A permissive one does not
	// open what the other closes.
	two := table("") + "table inet other {\n\tchain in {\n\t\ttype filter hook input priority 10; policy accept;\n\t}\n}\n"
	for _, tb := range SplitNftTables(two) {
		if tb.Name == "inet filter" && NftAdmits(tb.Text, 22) {
			t.Error("closed table read as admitting")
		}
		if tb.Name == "inet other" && !NftAdmits(tb.Text, 22) {
			t.Error("policy accept read as closed")
		}
	}
	if !NftAdmits("table inet f2b {\n\tchain f2b {\n\t\ttype filter hook input priority -1; policy accept;\n\t\ttcp dport 22 ip saddr @banned reject\n\t}\n}\n", 22) {
		t.Error("a ban list with policy accept read as closed")
	}
}

func TestPortClosedToAll(t *testing.T) {
	f := newBlockerFixture(t)
	closed := strings.Replace(ufwFilter, "%s", "", 1)
	f.r.On("iptables-nft-save", func(ctx context.Context, args []string) (string, error) { return closed, nil })
	f.r.On("nft -s -t list ruleset", func(ctx context.Context, args []string) (string, error) { return "", nil })
	where, err := f.e.PortClosedToAll(context.Background(), 22)
	if err != nil || where != "iptables-nft:filter" {
		t.Fatalf("closed: %q %v", where, err)
	}
	closed = strings.Replace(ufwFilter, "%s", "-A ufw-user-input -s 203.0.113.7/32 -p tcp --dport 22 -j ACCEPT", 1)
	if where, _ := f.e.PortClosedToAll(context.Background(), 22); where != "" {
		t.Fatalf("allowlist read as closed in %s", where)
	}
}
