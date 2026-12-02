package watchdog

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/repentandliveholy/netriser/internal/canary"
	"github.com/repentandliveholy/netriser/internal/netengine"
)

// guardMockEngine is a Linux host behind iptables-nft with ufw, as the OVH
// VPS of the incident: the self-probe goes over a virtual pair and is tried
// again with the probe exempted from the rules.
type guardMockEngine struct {
	*blockerMockEngine
	// probe: "ok"; "restricted" (only the rules turn the probe away, it
	// passes when exempted); "fail" (it fails even when exempted).
	probe       string
	clients     []netengine.ClientConn
	logins      []netengine.Login
	disabledAll []string
	closedWhere string // PortClosedToAll's answer: "" admits some source
	walls       []string
}

func (m *guardMockEngine) ProbeLocal(ctx context.Context, ip string, ports []int, timeout time.Duration) ([]netengine.PortProbe, error) {
	var out []netengine.PortProbe
	for _, p := range ports {
		switch m.probe {
		case "ok":
			out = append(out, netengine.PortProbe{Port: p, OK: true})
		case "restricted":
			out = append(out, netengine.PortProbe{Port: p, Error: "timeout", Restricted: true})
		default:
			out = append(out, netengine.PortProbe{Port: p, Error: "timeout"})
		}
	}
	return out, nil
}

func (m *guardMockEngine) ActiveClients(ctx context.Context, ports []int) ([]netengine.ClientConn, error) {
	return m.clients, nil
}

func (m *guardMockEngine) RecentLogins(ctx context.Context, since time.Time) ([]netengine.Login, error) {
	var out []netengine.Login
	for _, l := range m.logins {
		if !l.At.Before(since) {
			out = append(out, l)
		}
	}
	return out, nil
}

func (m *guardMockEngine) PortClosedToAll(ctx context.Context, port int) (string, error) {
	return m.closedWhere, nil
}

func (m *guardMockEngine) WarnUsers(ctx context.Context, msg string) { m.walls = append(m.walls, msg) }

func (m *guardMockEngine) FirewallFrontends() []string {
	return []string{"ufw (ufw status shows /etc/ufw/user*.rules)"}
}

// DisableComponent puts back the working (world-open) table or unloads a
// module; either ends the block.
func (m *guardMockEngine) DisableComponent(ctx context.Context, b netengine.Blocker) netengine.ActionResult {
	m.disabledAll = append(m.disabledAll, b.Name)
	for i, c := range m.comps {
		if c.Name == b.Name {
			if c.Kind == netengine.KindRules {
				m.comps[i].Image = "sha256:open"
			} else {
				m.comps[i].Start = netengine.StartDisabled
			}
		}
	}
	m.probe = "ok"
	return netengine.ActionResult{Type: netengine.ActionDisableComponent, Target: b.Name, Status: netengine.ActionExecuted}
}

// setupGuard returns a host that worked with SSH open to the world (the
// snapshot holds that table), an hour later.
func setupGuard(t *testing.T) (*Watchdog, *guardMockEngine, *fakeChecker, *fakeClock, string) {
	t.Helper()
	w, cfg, base, checker := setupBlockerWatchdog(t)
	logFile := filepath.Join(t.TempDir(), "netriser.log")
	w.logger = NewLogger(logFile, false)
	eng := &guardMockEngine{blockerMockEngine: base, probe: "ok"}
	eng.comps = []netengine.Component{
		{Name: "iptables-nft:filter", Kind: netengine.KindRules, Kernel: true, Running: true, Start: netengine.StartAuto, Image: "sha256:open"},
		{Name: "unit:ssh.service", Kind: netengine.KindUnit, Running: true, Start: netengine.StartAuto, Image: "/lib/systemd/system/ssh.service"},
	}
	w.SetEngine(eng)
	w.SetDialer(nil)
	checker.fastResult = canary.HealthResult{Healthy: true, InternetHealthy: true}
	w.RunCheckCycle(context.Background())
	if w.loadSnapshot() == nil {
		t.Fatal("no snapshot taken while the host worked")
	}
	_ = cfg
	clock := w.clock.(*fakeClock)
	clock.currentTime = clock.currentTime.Add(time.Hour)
	return w, eng, checker, clock, logFile
}

// allowlist is the incident: SSH restricted to some addresses, so the
// probe's address is dropped and the filter table changed.
func (m *guardMockEngine) allowlist() {
	m.comps[0].Image = "sha256:allowlist"
	m.probe = "restricted"
}

func runChecks(w *Watchdog, clock *fakeClock, n int, step time.Duration) {
	for i := 0; i < n; i++ {
		w.RunCheckCycle(context.Background())
		clock.currentTime = clock.currentTime.Add(step)
	}
}

func logText(t *testing.T, file string) string {
	data, _ := os.ReadFile(file)
	return string(data)
}

// undoFirewall turns on local_block_undo_firewall with the given grace.
func undoFirewall(w *Watchdog, grace int) {
	w.cfg.LocalBlockUndoFirewall = true
	w.cfg.LocalBlockRulesGraceSec = grace
}

// The incident, with the default settings: the allowlist turns the probe
// away, but it passes when exempted, and firewall changes are only
// reported. Nothing is ever reverted and nothing counts as a block.
func TestAllowlistIsLeftAloneByDefault(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	eng.allowlist()
	runChecks(w, clock, 50, 30*time.Minute) // 25 hours, nobody connected
	if len(eng.disabledAll) != 0 {
		t.Fatalf("reverted the administrator's allowlist: %v", eng.disabledAll)
	}
	state, _ := w.stateMgr.LoadState()
	if state.LocalBlockCount != 0 {
		t.Fatalf("an allowlist counts as a block: %d", state.LocalBlockCount)
	}
	log := logText(t, logFile)
	if strings.Count(log, "Not a block.") != 1 || strings.Contains(log, "RESTORED") || strings.Contains(log, "FAILED") {
		t.Fatalf("log:\n%s", log)
	}
	if scan, _ := w.ScanBlockers(context.Background()); scan.UndoFirewall || len(scan.Candidates) != 0 {
		t.Fatalf("scan: %+v", scan)
	}
}

// With undo on, a login after the change shows new connections get through
// the rules: the change is accepted as deliberate and not suspected again.
func TestAllowlistWithLoginIsAccepted(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	undoFirewall(w, 0)
	eng.allowlist()
	eng.logins = []netengine.Login{{User: "ann", Peer: "203.0.113.7", At: clock.currentTime.Add(30 * time.Second)}}
	runChecks(w, clock, 6, time.Minute)
	if len(eng.disabledAll) != 0 {
		t.Fatalf("reverted an allowlist someone logged in through: %v", eng.disabledAll)
	}
	state, _ := w.stateMgr.LoadState()
	if len(state.AcceptedFirewall) != 1 || !strings.Contains(state.AcceptedFirewall[0].Reason, "ann logged in from 203.0.113.7") || state.LocalBlockCount != 0 {
		t.Fatalf("accepted: %+v, count %d", state.AcceptedFirewall, state.LocalBlockCount)
	}
	if strings.Count(logText(t, logFile), "Firewall change accepted as deliberate") != 1 {
		t.Fatal("acceptance not logged once")
	}
	eng.logins = nil
	runChecks(w, clock, 20, time.Hour)
	if len(eng.disabledAll) != 0 {
		t.Fatalf("an accepted change was reverted later: %v", eng.disabledAll)
	}
}

// With undo on, a session that keeps sending packets means someone is on
// the host: nothing is touched while it lasts. It does not show that new
// connections get through (ufw enable keeps established sessions), so the
// change is not accepted: once the session is gone and nobody logs in, the
// lockout is undone.
func TestLiveSessionHoldsButIsNotAcceptance(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	undoFirewall(w, 0)
	eng.allowlist()
	eng.clients = []netengine.ClientConn{{Port: 22, Peer: "203.0.113.7", Idle: 5 * time.Second}}
	runChecks(w, clock, 12, 5*time.Minute)
	if len(eng.disabledAll) != 0 {
		t.Fatalf("changed something while a client was connected: %v", eng.disabledAll)
	}
	state, _ := w.stateMgr.LoadState()
	if len(state.AcceptedFirewall) != 0 {
		t.Fatalf("a surviving session was taken as acceptance: %+v", state.AcceptedFirewall)
	}
	log := logText(t, logFile)
	if strings.Count(log, "real clients still get in (203.0.113.7 is connected to port 22") != 1 {
		t.Fatalf("hold not logged once:\n%s", log)
	}
	eng.clients = nil
	runChecks(w, clock, 3, 10*time.Minute)
	if strings.Join(eng.disabledAll, ",") != "iptables-nft:filter" {
		t.Fatalf("lockout not undone after the session ended: %v", eng.disabledAll)
	}
}

// A client whose last packet is older than the block proves nothing.
func TestStaleClientIsNoEvidence(t *testing.T) {
	w, eng, _, clock, _ := setupGuard(t)
	undoFirewall(w, 0)
	eng.allowlist()
	eng.clients = []netengine.ClientConn{{Port: 22, Peer: "203.0.113.7", Idle: 3 * time.Hour}}
	eng.logins = []netengine.Login{{User: "ann", Peer: "203.0.113.7", At: clock.currentTime.Add(-2 * time.Hour)}}
	runChecks(w, clock, 3, time.Minute)
	if strings.Join(eng.disabledAll, ",") != "iptables-nft:filter" {
		t.Fatalf("disabled %v, want the changed table put back", eng.disabledAll)
	}
}

// With undo on, a change with nobody getting in waits for the grace
// period, logged once, then is undone loudly and flagged as differing from
// ufw until the administrator reapplies the rules.
func TestUndoFirewallWaitsForGrace(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	undoFirewall(w, 3600)
	eng.allowlist()
	start := clock.currentTime
	for clock.currentTime.Before(start.Add(50 * time.Minute)) {
		runChecks(w, clock, 1, 5*time.Minute)
	}
	if len(eng.disabledAll) != 0 {
		t.Fatalf("undone before the grace period: %v", eng.disabledAll)
	}
	scan, _ := w.ScanBlockers(context.Background())
	if len(scan.Candidates) != 1 || !strings.Contains(scan.Candidates[0].Held, "local_block_rules_grace_sec") {
		t.Fatalf("nr blockers does not show the hold: %+v", scan.Candidates)
	}
	if st, _ := w.StatusReport(context.Background()); st == nil || !strings.Contains(st.FirewallHeld, "iptables-nft:filter") {
		t.Fatalf("nr status does not show the hold: %+v", st)
	}
	runChecks(w, clock, 6, 10*time.Minute)
	if strings.Join(eng.disabledAll, ",") != "iptables-nft:filter" {
		t.Fatalf("after the grace period disabled %v, want the table once", eng.disabledAll)
	}
	log := logText(t, logFile)
	if strings.Count(log, "NOT disabling iptables-nft:filter") != 1 || !strings.Contains(log, "undoing the firewall change iptables-nft:filter (local_block_undo_firewall: true)") ||
		!strings.Contains(log, "differ from the firewall configuration of ufw") {
		t.Fatalf("log:\n%s", log)
	}
	state, _ := w.stateMgr.LoadState()
	if len(state.FirewallDiverged) != 1 || state.FirewallDiverged[0].Image != "sha256:open" {
		t.Fatalf("divergence not recorded: %+v", state.FirewallDiverged)
	}
	if out := w.Status(context.Background()); !strings.Contains(out, "FIREWALL DIFFERS:     iptables-nft:filter") {
		t.Fatalf("status:\n%s", out)
	}
	// The administrator reapplies ufw and logs in again: the change is
	// accepted and the warning goes away.
	eng.comps[0].Image = "sha256:reapplied"
	eng.probe = "restricted"
	clock.currentTime = clock.currentTime.Add(2 * time.Hour)
	eng.logins = []netengine.Login{{User: "ann", Peer: "203.0.113.7", At: clock.currentTime.Add(time.Minute)}}
	runChecks(w, clock, 3, 2*time.Minute)
	state, _ = w.stateMgr.LoadState()
	if len(state.FirewallDiverged) != 0 || len(eng.disabledAll) != 1 {
		t.Fatalf("divergence kept or reverted again after the rules were reapplied: %+v %v", state.FirewallDiverged, eng.disabledAll)
	}
}

// By default a firewall change is never undone automatically, even when
// the probe fails outright; the hold is logged once with the manual undo.
func TestFirewallChangeNotUndoneByDefault(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	eng.comps[0].Image = "sha256:changed"
	eng.probe = "fail"
	runChecks(w, clock, 60, time.Hour)
	if len(eng.disabledAll) != 0 {
		t.Fatalf("disabled %v", eng.disabledAll)
	}
	log := logText(t, logFile)
	if strings.Count(log, "local_block_undo_firewall: false") != 1 || !strings.Contains(log, "If it locked this host out, undo it with: nr blockers disable") {
		t.Fatalf("log:\n%s", log)
	}
}

// A world-open host that is truly blocked (the probe fails even when
// exempted from the rules) by a new unsigned kernel module, with nobody
// getting in, is still fixed at the second check.
func TestTrulyBlockedHostStillRemediated(t *testing.T) {
	w, eng, checker, clock, _ := setupGuard(t)
	eng.comps = append(eng.comps, netengine.Component{Name: "kmod:rfwlinux", Kind: netengine.KindModule, Kernel: true, Running: true, Start: netengine.StartAuto, Image: "ABC123", Untrusted: true})
	eng.probe = "fail"
	checker.fastResult = canary.HealthResult{Healthy: false}
	runChecks(w, clock, 2, time.Minute)
	if strings.Join(eng.disabledAll, ",") != "kmod:rfwlinux" {
		t.Fatalf("disabled %v, want the new module", eng.disabledAll)
	}
}

// The probe fails, but people log in: the host is not cut off, so nothing
// is disabled, not even a new kernel module. When nobody gets in any more,
// recovery goes ahead.
func TestRealLoginsStopAllRecovery(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	eng.comps = append(eng.comps, netengine.Component{Name: "kmod:rfwlinux", Kind: netengine.KindModule, Kernel: true, Running: true, Start: netengine.StartAuto, Image: "ABC123", Untrusted: true})
	eng.probe = "fail"
	eng.logins = []netengine.Login{{User: "ann", Peer: "100.84.172.39", At: clock.currentTime.Add(time.Minute)}}
	runChecks(w, clock, 8, 5*time.Minute)
	if len(eng.disabledAll) != 0 {
		t.Fatalf("disabled %v while people log in", eng.disabledAll)
	}
	if st, _ := w.StatusReport(context.Background()); st == nil || !strings.Contains(st.FirewallHeld, "real clients still get in") {
		t.Fatalf("nr status does not say why: %+v", st)
	}
	if scan, _ := w.ScanBlockers(context.Background()); !strings.Contains(scan.RealAccess, "ann logged in from 100.84.172.39") {
		t.Fatalf("nr blockers does not show the login: %+v", scan)
	}
	if strings.Count(logText(t, logFile), "NOT disabling kmod:rfwlinux") != 1 {
		t.Fatal("hold not logged once")
	}
	// The block outlives the evidence: since it began counts, so move it on.
	state, _ := w.stateMgr.LoadState()
	eng.logins = nil
	state.LocalBlockSince = clock.currentTime
	_ = w.stateMgr.SaveState(state)
	runChecks(w, clock, 3, 10*time.Minute)
	if strings.Join(eng.disabledAll, ",") != "kmod:rfwlinux" {
		t.Fatalf("disabled %v, want the module once nobody gets in", eng.disabledAll)
	}
}

// A hard block with a changed table and a client still getting through:
// nothing is reverted; nr blockers disable still undoes it on request.
func TestHardBlockWithLiveClientHoldsRules(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	undoFirewall(w, 0)
	eng.comps[0].Image = "sha256:changed"
	eng.probe = "fail"
	eng.clients = []netengine.ClientConn{{Port: 22, Peer: "100.64.0.9", Idle: time.Second}}
	runChecks(w, clock, 4, time.Minute)
	if len(eng.disabledAll) != 0 {
		t.Fatalf("reverted rules a client gets through: %v", eng.disabledAll)
	}
	if !strings.Contains(logText(t, logFile), "If it locked this host out, undo it with: nr blockers disable") {
		t.Fatal("hold not logged with the manual undo")
	}
	// The manual command still undoes it on request.
	scan, _ := w.ScanBlockers(context.Background())
	w.DisableBlockers(context.Background(), scan.Candidates)
	if strings.Join(eng.disabledAll, ",") != "iptables-nft:filter" {
		t.Fatalf("nr blockers disable did not undo the held change: %v", eng.disabledAll)
	}
	// Restoring forgets the divergence.
	if _, err := w.RestoreBlockers(context.Background(), []string{"iptables-nft:filter"}); err != nil {
		t.Fatal(err)
	}
	if state, _ := w.stateMgr.LoadState(); len(state.FirewallDiverged) != 0 {
		t.Fatalf("divergence kept after restore: %+v", state.FirewallDiverged)
	}
}

// An allowlist that existed while the host worked (restricted from the
// start) is not a block and changes nothing, even with undo on.
func TestRestrictedFromTheStartIsNotABlock(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	undoFirewall(w, 0)
	eng.probe = "restricted"
	runChecks(w, clock, 10, 10*time.Minute)
	state, _ := w.stateMgr.LoadState()
	if len(eng.disabledAll) != 0 || state.LocalBlockCount != 0 {
		t.Fatalf("disabled %v, block count %d", eng.disabledAll, state.LocalBlockCount)
	}
	if strings.Count(logText(t, logFile), "Not a block.") != 1 {
		t.Fatal("the restriction note is not logged exactly once")
	}
}

// Right after the allowlist appears (before the next snapshot), nr blockers
// lists the changed table as left alone, not as something to disable, so
// nr blockers disable cannot offer to reopen SSH.
func TestScanDoesNotOfferToUndoAnAllowlist(t *testing.T) {
	w, eng, _, _, _ := setupGuard(t)
	eng.allowlist()
	scan, _ := w.ScanBlockers(context.Background())
	if len(scan.Candidates) != 0 || strings.Join(scan.FirewallChanged, ",") != "iptables-nft:filter" {
		t.Fatalf("candidates %+v, changed %v", scan.Candidates, scan.FirewallChanged)
	}
	if len(scan.Access.Restricted()) == 0 || scan.Access.Blocked() {
		t.Fatalf("access %+v", scan.Access)
	}
}

// The OVH state after 1.3.6: a record of the replaced allowlist (without
// PutBack), the world-open table in place and in the snapshot, then the
// administrator reloads ufw. The record is stale: restoring it would load
// the old copy over the current rules, so it is dropped.
func TestStaleRulesRecordFromOlderVersionIsDropped(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	state, _ := w.stateMgr.LoadState()
	state.DisabledComponents = []DisabledComponent{{Name: "iptables-nft:filter", Kernel: true, Image: "sha256:allowlist-1", Reason: "changed since the host last worked", DisabledAt: clock.currentTime.Add(-2 * time.Hour)}}
	_ = w.stateMgr.SaveState(state)
	// Still the world-open table NetRiser put back: the record stays.
	if scan, _ := w.ScanBlockers(context.Background()); len(scan.Disabled) != 1 {
		t.Fatalf("record dropped while the replaced rules are in place: %+v", scan.Disabled)
	}
	eng.comps[0].Image = "sha256:allowlist-2"
	eng.probe = "restricted"
	if scan, _ := w.ScanBlockers(context.Background()); len(scan.Disabled) != 0 {
		t.Fatalf("nr blockers still lists the stale record: %+v", scan.Disabled)
	}
	runChecks(w, clock, 3, 40*time.Minute)
	state, _ = w.stateMgr.LoadState()
	if len(state.DisabledComponents) != 0 || len(eng.disabledAll) != 0 {
		t.Fatalf("stale record kept: %+v, disabled %v", state.DisabledComponents, eng.disabledAll)
	}
	if !strings.Contains(logText(t, logFile), "NetRiser forgets that") {
		t.Fatal("dropping the record is not logged")
	}
}

// New records remember what NetRiser put in place.
func TestDisableRecordsWhatWasPutBack(t *testing.T) {
	w, eng, _, _, _ := setupGuard(t)
	eng.comps[0].Image = "sha256:changed"
	eng.probe = "fail"
	scan, _ := w.ScanBlockers(context.Background())
	w.DisableBlockers(context.Background(), scan.Candidates)
	state, _ := w.stateMgr.LoadState()
	if len(state.DisabledComponents) != 1 || state.DisabledComponents[0].PutBack != "sha256:open" || state.DisabledComponents[0].Image != "sha256:changed" {
		t.Fatalf("record %+v", state.DisabledComponents)
	}
}

// The accident: ufw now admits SSH from nowhere (no allow rule left), with
// the default settings. Everyone logged in is warned at once; nothing is
// touched while the administrator's session is alive; once it is gone and
// nobody got in for local_block_rules_grace_sec, the rules are put back.
func TestClosedToAllIsWarnedAndUndoneByDefault(t *testing.T) {
	w, eng, _, clock, logFile := setupGuard(t)
	if state, _ := w.stateMgr.LoadState(); !slices.Contains(state.PortsAdmitted, 22) {
		t.Fatalf("port 22 open to all not recorded as admitted: %+v", state.PortsAdmitted)
	}
	eng.comps[0].Image = "sha256:closed"
	eng.probe = "restricted"
	eng.closedWhere = "iptables-nft:filter"
	eng.clients = []netengine.ClientConn{{Port: 22, Peer: "203.0.113.7", Idle: 2 * time.Second}}
	runChecks(w, clock, 12, 10*time.Minute) // two hours, session alive
	if len(eng.disabledAll) != 0 {
		t.Fatalf("changed the rules under a live session: %v", eng.disabledAll)
	}
	if len(eng.walls) != 1 || !strings.Contains(eng.walls[0], "port 22 (iptables-nft:filter)") || !strings.Contains(eng.walls[0], "from NOWHERE") {
		t.Fatalf("logged-in users not warned once: %q", eng.walls)
	}
	if scan, _ := w.ScanBlockers(context.Background()); scan.ClosedToAll == "" || len(scan.Candidates) != 1 {
		t.Fatalf("nr blockers does not show the lockout: %+v", scan)
	}
	eng.clients = nil
	runChecks(w, clock, 3, 10*time.Minute)
	if strings.Join(eng.disabledAll, ",") != "iptables-nft:filter" {
		t.Fatalf("lockout not undone after the session ended: %v", eng.disabledAll)
	}
	log := logText(t, logFile)
	if strings.Count(log, "from no source at all; no new SSH or RDP session") != 1 || !strings.Contains(log, "undoing the firewall change iptables-nft:filter (the rules admit port 22") {
		t.Fatalf("log:\n%s", log)
	}
}

// A port the rules never admitted from anywhere while the host worked (SSH
// reached only another way) is no lockout when the rules change later.
func TestClosedFromTheStartIsNotALockout(t *testing.T) {
	w, eng, _, clock, _ := setupGuard(t)
	state, _ := w.stateMgr.LoadState()
	state.PortsAdmitted = nil
	_ = w.stateMgr.SaveState(state)
	eng.probe = "restricted"
	eng.closedWhere = "iptables-nft:filter"
	eng.comps[0].Image = "sha256:other-change"
	runChecks(w, clock, 12, 30*time.Minute)
	if len(eng.disabledAll) != 0 || len(eng.walls) != 0 {
		t.Fatalf("disabled %v, warned %q", eng.disabledAll, eng.walls)
	}
}
