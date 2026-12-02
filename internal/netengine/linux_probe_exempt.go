package netengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// The self-probe's exemption (Linux). The probe's address 198.18.231.2 is a
// stranger to the host's firewall, so on a host whose rules admit SSH only
// from some networks (an allowlist) the probe is dropped although nothing is
// wrong. When a port fails, ProbeLocal asks again with a rule admitting
// only the probe on its veth (-i nrprobe0 -s 198.18.231.2, the access
// ports) at the top of every input and output base chain. A port that then
// answers is restricted by the rules, not blocked by something under them
// (a kernel module, a broken driver, rules on other hooks). The rules exist
// for the few seconds of the second attempt and cannot admit anything from
// outside: nrprobe0 exists only meanwhile and carries only the probe.

// exemptProbe inserts the exemption rules for ports and returns the
// function that removes them again. err reports chains it could not change;
// undo is never nil.
func (e *LinuxEngine) exemptProbe(ctx context.Context, ports []int) (undo func(), err error) {
	tables, err := e.rulesTables(ctx, false)
	if err != nil {
		return func() {}, err
	}
	var undos []func()
	var errs []string
	undo = func() {
		for i := len(undos) - 1; i >= 0; i-- {
			undos[i]()
		}
	}
	for _, t := range tables {
		kind, name, _ := strings.Cut(t.name, ":")
		switch kind {
		case "iptables", "iptables-nft":
			if name != "filter" {
				continue
			}
			save, _ := e.iptablesTools(ctx, kind)
			if save == "" {
				continue
			}
			cmd := strings.TrimSuffix(save, "-save")
			for _, chain := range []string{"INPUT", "OUTPUT"} {
				rule := iptablesExemptRule(chain, ports)
				del := func() {
					// Also removes a copy left by an interrupted probe.
					for i := 0; i < 5; i++ {
						if _, err := e.run(context.Background(), 10*time.Second, cmd, append([]string{"-w", "-D", chain}, rule...)...); err != nil {
							return
						}
					}
				}
				del()
				if out, err := e.run(ctx, 10*time.Second, cmd, append([]string{"-w", "-I", chain, "1"}, rule...)...); err != nil {
					errs = append(errs, fmt.Sprintf("%s %s: %v %s", cmd, chain, err, strings.TrimSpace(out)))
					continue
				}
				undos = append(undos, del)
			}
		case "nft":
			family, table, _ := strings.Cut(name, " ")
			if (family != "ip" && family != "inet") || !nftName.MatchString(table) {
				continue
			}
			for _, hook := range []string{"input", "output"} {
				for _, chain := range NftBaseChains(t.table)[hook] {
					del := func() { e.removeNftExemption(family, table, chain) }
					del()
					args := append([]string{"insert", "rule", family, table, chain}, nftExemptRule(hook, ports)...)
					if out, err := e.run(ctx, 10*time.Second, "nft", args...); err != nil {
						errs = append(errs, fmt.Sprintf("nft %s %s %s: %v %s", family, table, chain, err, strings.TrimSpace(out)))
						continue
					}
					undos = append(undos, del)
				}
			}
		}
	}
	if len(errs) > 0 {
		return undo, errors.New(strings.Join(errs, "; "))
	}
	return undo, nil
}

// removeNftExemption deletes the probe's rules from one chain.
func (e *LinuxEngine) removeNftExemption(family, table, chain string) {
	out, err := e.run(context.Background(), 10*time.Second, "nft", "-a", "list", "chain", family, table, chain)
	if err != nil {
		return
	}
	for _, h := range nftExemptHandles(out) {
		_, _ = e.run(context.Background(), 10*time.Second, "nft", "delete", "rule", family, table, chain, "handle", h)
	}
}

// probeWithExemption runs probe once and, for the ports that failed, again
// with the exemption rules in place: those that pass then are Restricted.
func (e *LinuxEngine) probeWithExemption(ctx context.Context, ports []int, probe func(ports []int) []PortProbe) []PortProbe {
	res := probe(ports)
	var failed []int
	for _, p := range res {
		if !p.OK {
			failed = append(failed, p.Port)
		}
	}
	if len(failed) == 0 || ctx.Err() != nil {
		return res
	}
	undo, err := e.exemptProbe(ctx, failed)
	again := probe(failed)
	undo()
	passed := map[int]bool{}
	for _, p := range again {
		if p.OK {
			passed[p.Port] = true
		}
	}
	for i, p := range res {
		switch {
		case p.OK:
		case passed[p.Port]:
			res[i].Restricted = true
		case err != nil:
			res[i].Error += "; the firewall rules could not be bypassed for a second try: " + err.Error()
		}
	}
	return res
}

// ActiveClients lists established connections to ports from other hosts,
// with the time since their last packet (ss from iproute2).
func (e *LinuxEngine) ActiveClients(ctx context.Context, ports []int) ([]ClientConn, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	args := []string{"-tin", "state", "established", "("}
	for i, p := range ports {
		if i > 0 {
			args = append(args, "or")
		}
		args = append(args, "sport", "=", fmt.Sprintf(":%d", p))
	}
	args = append(args, ")")
	out, err := e.run(ctx, 15*time.Second, "ss", args...)
	if err != nil {
		return nil, fmt.Errorf("ss: %v", err)
	}
	local := localAddrs()
	var res []ClientConn
	for _, c := range ParseSSClients(out, ports) {
		if !local[c.Peer] {
			res = append(res, c)
		}
	}
	return res, nil
}

// localAddrs returns the host's own addresses: a connection from one of
// them comes from the host itself.
func localAddrs() map[string]bool {
	res := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ip := n.IP
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			res[ip.String()] = true
		}
	}
	return res
}

// RecentLogins lists the sshd logins from other hosts since since (from
// the journal; none where there is no journal).
func (e *LinuxEngine) RecentLogins(ctx context.Context, since time.Time) ([]Login, error) {
	out, err := e.run(ctx, 15*time.Second, "journalctl", "--since", fmt.Sprintf("@%d", since.Unix()),
		"-o", "short-unix", "--no-pager", "-q", "-t", "sshd", "-t", "sshd-session")
	if err != nil {
		return nil, fmt.Errorf("journalctl: %v", err)
	}
	local := localAddrs()
	var res []Login
	for _, l := range ParseSSHLogins(out) {
		if !local[l.Peer] && !l.At.Before(since) {
			res = append(res, l)
		}
	}
	return res, nil
}

// FirewallFrontends names the firewall tools in use (see FirewallConfig).
func (e *LinuxEngine) FirewallFrontends() []string { return linuxFrontends(e.fsRoot) }
