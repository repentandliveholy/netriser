package netengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// exemptFixture adds live iptables and nft chains that remember the
// exemption rules inserted and removed.
func exemptFixture(t *testing.T) (*blockerFixture, map[string][]string) {
	f := newBlockerFixture(t)
	live := map[string][]string{} // "iptables-nft INPUT" or "nft inet filter input" -> rules
	handle := 100
	f.r.On("iptables-nft -w", func(ctx context.Context, args []string) (string, error) {
		chain := "iptables-nft " + args[2]
		switch args[1] {
		case "-I":
			live[chain] = append([]string{strings.Join(args[4:], " ")}, live[chain]...)
		case "-D":
			rule := strings.Join(args[3:], " ")
			i := slices.Index(live[chain], rule)
			if i < 0 {
				return "iptables: Bad rule (does a matching rule exist in that chain?).", errors.New("exit status 1")
			}
			live[chain] = slices.Delete(live[chain], i, i+1)
		}
		return "", nil
	})
	f.r.On("nft insert rule", func(ctx context.Context, args []string) (string, error) {
		chain := "nft " + strings.Join(args[2:5], " ")
		handle++
		live[chain] = append(live[chain], strings.Join(args[5:], " ")+fmt.Sprintf(" # handle %d", handle))
		return "", nil
	})
	f.r.On("nft -a list chain", func(ctx context.Context, args []string) (string, error) {
		chain := "nft " + strings.Join(args[3:6], " ")
		return "table " + args[3] + " " + args[4] + " {\n\tchain " + args[5] + " {\n\t\t" + strings.Join(live[chain], "\n\t\t") + "\n\t}\n}\n", nil
	})
	f.r.On("nft delete rule", func(ctx context.Context, args []string) (string, error) {
		chain := "nft " + strings.Join(args[2:5], " ")
		live[chain] = slices.DeleteFunc(live[chain], func(r string) bool { return strings.HasSuffix(r, "# handle "+args[6]) })
		return "", nil
	})
	return f, live
}

// The exemption goes into every input and output base chain that filters
// the host (iptables-nft filter, the native nft tables), admits only the
// probe on its veth, and is gone after the second try.
func TestProbeExemptionLifecycle(t *testing.T) {
	f, live := exemptFixture(t)
	var during map[string][]string
	probes := 0
	res := f.e.probeWithExemption(context.Background(), []int{22, 3389}, func(ports []int) []PortProbe {
		probes++
		var out []PortProbe
		for _, p := range ports {
			// 22: an allowlist drops the probe unless exempted; 3389: blocked
			// below the rules.
			out = append(out, PortProbe{Port: p, OK: p == 22 && probes == 2, Error: "timeout"})
		}
		if probes == 2 {
			during = map[string][]string{}
			for k, v := range live {
				during[k] = append([]string(nil), v...)
			}
		}
		return out
	})
	if got := (LocalAccessResult{Probes: res}).Summary(); got != "22 restricted by firewall rules, 3389 timeout" {
		t.Fatalf("summary %q", got)
	}
	if !(LocalAccessResult{Probes: res}).Blocked() || fmt.Sprint((LocalAccessResult{Probes: res}).Restricted()) != "[22]" {
		t.Fatalf("result %+v", res)
	}
	want := map[string]string{
		"iptables-nft INPUT":      "-i nrprobe0 -s 198.18.231.2/32 -p tcp -m multiport --dports 22,3389 -m comment --comment netriser-probe -j ACCEPT",
		"iptables-nft OUTPUT":     "-o nrprobe0 -d 198.18.231.2/32 -p tcp -m multiport --sports 22,3389 -m comment --comment netriser-probe -j ACCEPT",
		"nft inet filter input":   `iifname nrprobe0 ip saddr 198.18.231.2 tcp dport { 22, 3389 } accept comment "netriser-probe"`,
		"nft inet newblock input": `iifname nrprobe0 ip saddr 198.18.231.2 tcp dport { 22, 3389 } accept comment "netriser-probe"`,
	}
	for chain, rule := range want {
		if len(during[chain]) != 1 || !strings.HasPrefix(during[chain][0], rule) {
			t.Errorf("%s during the second try: %q, want %q", chain, during[chain], rule)
		}
	}
	for chain := range during {
		if _, ok := want[chain]; !ok {
			t.Errorf("exemption put into %s", chain)
		}
	}
	for chain, rules := range live {
		if len(rules) != 0 {
			t.Errorf("%s keeps %q after the probe", chain, rules)
		}
	}
}

// A port that passes at once needs no exemption; nothing is inserted.
func TestProbeExemptionOnlyOnFailure(t *testing.T) {
	f, live := exemptFixture(t)
	res := f.e.probeWithExemption(context.Background(), []int{22}, func(ports []int) []PortProbe {
		return []PortProbe{{Port: 22, OK: true}}
	})
	if !res[0].OK || res[0].Restricted || len(live) != 0 {
		t.Fatalf("res %+v, rules %v", res, live)
	}
}

// When the rules cannot be changed, the failure stays a failure and says why.
func TestProbeExemptionFailure(t *testing.T) {
	f, live := exemptFixture(t)
	f.r.On("iptables-nft -w", func(ctx context.Context, args []string) (string, error) {
		return "iptables: Permission denied", errors.New("exit status 4")
	})
	f.r.On("nft insert rule", func(ctx context.Context, args []string) (string, error) {
		return "Error: Could not process rule", errors.New("exit status 1")
	})
	res := f.e.probeWithExemption(context.Background(), []int{22}, func(ports []int) []PortProbe {
		return []PortProbe{{Port: 22, Error: "timeout"}}
	})
	if res[0].Restricted || !strings.Contains(res[0].Error, "could not be bypassed") {
		t.Fatalf("res %+v", res)
	}
	for chain, rules := range live {
		if len(rules) != 0 {
			t.Errorf("%s keeps %q", chain, rules)
		}
	}
}

// An exemption left in a table (a probe interrupted mid-way, or another
// process probing) changes neither the fingerprint nor the working copy.
func TestFingerprintIgnoresProbeExemption(t *testing.T) {
	ipt := SplitIptablesSave(iptFilterGood)[0]
	withIpt := ipt
	withIpt.Text = strings.Replace(ipt.Text, "-A INPUT -i lo -j ACCEPT\n",
		"-A INPUT -s 198.18.231.2/32 -i nrprobe0 -p tcp -m multiport --dports 22 -m comment --comment netriser-probe -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n", 1)
	a, _ := IptablesFingerprint(ipt)
	b, _ := IptablesFingerprint(withIpt)
	if a != b || StripProbeExemption(withIpt.Text) != ipt.Text {
		t.Fatalf("iptables: %s != %s or strip:\n%s", a, b, StripProbeExemption(withIpt.Text))
	}
	nft := SplitNftTables(nftRuleset)[0]
	withNft := nft
	withNft.Text = strings.Replace(nft.Text, "\t\tiifname \"lo\" accept\n",
		"\t\tiifname \"nrprobe0\" ip saddr 198.18.231.2 tcp dport 22 accept comment \"netriser-probe\" # handle 7\n\t\tiifname \"lo\" accept\n", 1)
	if NftFingerprint(nft) != NftFingerprint(withNft) || StripProbeExemption(withNft.Text) != nft.Text {
		t.Fatal("nft fingerprint or strip changed by the exemption")
	}
}

func TestNftBaseChains(t *testing.T) {
	text := `table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state established,related accept
	}
	chain filter_OUTPUT {
		type filter hook output priority filter + 10; policy accept;
	}
	chain filter_IN_public {
		tcp dport 22 accept
	}
	chain mangle_PREROUTING {
		type filter hook prerouting priority mangle + 10; policy accept;
	}
}
`
	got := NftBaseChains(RulesTable{Name: "inet firewalld", Text: text})
	if fmt.Sprint(got) != "map[input:[filter_INPUT] output:[filter_OUTPUT]]" {
		t.Fatalf("got %v", got)
	}
}

func TestParseSSClients(t *testing.T) {
	text := `Recv-Q Send-Q          Local Address:Port              Peer Address:Port Process
0      0             57.128.245.143:22                203.0.113.5:51514
	 cubic wscale:7,7 rto:212 rtt:11.2/4.1 ato:40 mss:1448 lastsnd:2516 lastrcv:2516 lastack:2468 pacing_rate 20.7Mbps
0      36            57.128.245.143:22               198.51.100.9:40000
	 cubic rto:204 lastsnd:4 lastrcv:9000000 lastack:9000000
0      0                  127.0.0.1:22                  127.0.0.1:50000
	 cubic lastsnd:1 lastrcv:1 lastack:1
0      0      [::ffff:100.64.0.1]:22      [::ffff:100.64.0.9]:6000
	 cubic lastrcv:12000 lastack:400
0      0          [2001:db8::1]%eth0:22               [2001:db8::9]:6001
	 cubic lastrcv:3000
0      0             57.128.245.143:3389              203.0.113.6:6002
	 cubic lastrcv:1
0      0             57.128.245.143:22                203.0.113.7:6003
0      0                198.18.231.1:22               198.18.231.2:41000
	 cubic lastrcv:1
`
	got := ParseSSClients(text, []int{22})
	var s []string
	for _, c := range got {
		s = append(s, fmt.Sprintf("%d %s %s", c.Port, c.Peer, c.Idle))
	}
	want := "22 203.0.113.5 2.468s; 22 198.51.100.9 2h30m0s; 22 100.64.0.9 400ms; 22 2001:db8::9 3s"
	if strings.Join(s, "; ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(s, "; "), want)
	}
}

func TestParseSSHLogins(t *testing.T) {
	text := `1764700000.123456 vps sshd-session[812]: Accepted publickey for ann from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:abc
1764700100.000001 vps sshd[900]: Failed password for root from 198.51.100.4 port 4444 ssh2
1764700200.5 vps sshd-session[913]: Accepted password for bob from ::ffff:100.64.0.9 port 40000 ssh2
1764700300.1 vps sshd[920]: Accepted publickey for local from 127.0.0.1 port 5000 ssh2
1764700400.1 vps sshd[921]: Accepted publickey for probe from 198.18.231.2 port 5000 ssh2
1764700500.1 vps sshd[922]: Accepted keyboard-interactive/pam for carol from 2001:db8::9 port 6000 ssh2`
	var got []string
	for _, l := range ParseSSHLogins(text) {
		got = append(got, fmt.Sprintf("%s %s %d", l.User, l.Peer, l.At.Unix()))
	}
	want := "ann 203.0.113.7 1764700000; bob 100.64.0.9 1764700200; carol 2001:db8::9 1764700500"
	if strings.Join(got, "; ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, "; "), want)
	}
}

func TestRecentLoginsReadsTheJournalSince(t *testing.T) {
	f := newBlockerFixture(t)
	since := time.Unix(1764700100, 0)
	var asked []string
	f.r.On("journalctl", func(ctx context.Context, args []string) (string, error) {
		asked = args
		return "1764700000.1 vps sshd[1]: Accepted publickey for old from 203.0.113.7 port 1 ssh2\n" +
			"1764700200.1 vps sshd-session[2]: Accepted publickey for ann from 203.0.113.8 port 2 ssh2\n", nil
	})
	logins, err := f.e.RecentLogins(context.Background(), since)
	if err != nil || len(logins) != 1 || logins[0].User != "ann" {
		t.Fatalf("logins %+v, %v", logins, err)
	}
	if strings.Join(asked[:2], " ") != "--since @1764700100" || !slices.Contains(asked, "sshd-session") {
		t.Fatalf("journalctl %v", asked)
	}
}

func TestLinuxFrontends(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "/etc/ufw"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "/etc/ufw/ufw.conf"), []byte("# comment\nENABLED=yes\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if fe := linuxFrontends(root); len(fe) != 1 || !strings.HasPrefix(fe[0], "ufw") {
		t.Fatalf("frontends %v", fe)
	}
}

// udev may replace the random MAC of the new veth just after it was read
// (MACAddressPolicy=persistent); the host then drops SYNs sent to the old
// one. Reading it again before each retransmission recovers.
func TestRunSelfProbeFollowsHostMACChange(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		oldMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
		newMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 9}
		host := &fakeHostStack{
			t:        t,
			hostMAC:  newMAC,
			ignore:   oldMAC,
			peerMAC:  net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
			target:   net.IPv4(192, 0, 2, 10).To4(),
			behavior: map[int]string{22: "open"},
		}
		var hostNow func() net.HardwareAddr
		if refresh {
			hostNow = func() net.HardwareAddr { return newMAC }
		}
		res := runSelfProbe(context.Background(), host, host.peerMAC, oldMAC, hostNow, host.target, []int{22}, 1500*time.Millisecond)
		if res[0].OK != refresh {
			t.Fatalf("refresh=%v: %+v", refresh, res)
		}
	}
}
