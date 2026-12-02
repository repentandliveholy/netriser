package watchdog

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/repentandliveholy/netriser/internal/netengine"
)

// Local block recovery: see netengine/blockers.go.

const (
	// localBlockChecks consecutive failed self-connections before acting.
	localBlockChecks = 2
	// knownGoodMargin: components first seen less than this before the block
	// started are not trusted; they may have been installed just before it.
	knownGoodMargin = time.Hour
	// snapshotRefresh is how often the working-state snapshot is updated.
	snapshotRefresh = time.Hour
	// selfConnectTimeout limits each connection to the host's own port.
	selfConnectTimeout = 3 * time.Second
	// localCheckHealthyEvery: while the internet checks pass, the host's own
	// ports are tested this often rather than in every check, to keep SSH
	// and RDP logs quiet. During an outage, or once a block was seen, every
	// check tests them.
	localCheckHealthyEvery = 5 * time.Minute
)

// SetDialer replaces the function used to connect to the host's own ports.
func (w *Watchdog) SetDialer(d netengine.DialFunc) { w.dial = d }

func (w *Watchdog) blockerEngine() (netengine.BlockerEngine, bool) {
	be, ok := w.engine.(netengine.BlockerEngine)
	return be, ok && len(w.cfg.AccessPorts) > 0
}

// localAccess connects from the host to its own listening access ports.
// On Linux and macOS the engine sends the connections over a virtual
// Ethernet pair (netengine.LocalProber) and a failing port counts only if
// it passed before (okPorts).
func (w *Watchdog) localAccess(ctx context.Context, be netengine.BlockerEngine, ip string, okPorts []int) netengine.LocalAccessResult {
	listening, err := be.ListeningPorts(ctx)
	if err != nil {
		return netengine.LocalAccessResult{Address: ip}
	}
	prober, ok := be.(netengine.LocalProber)
	if !ok || w.dial != nil {
		return netengine.TestLocalAccess(ctx, ip, w.cfg.AccessPorts, listening, selfConnectTimeout, w.dial)
	}
	res := netengine.LocalAccessResult{Address: ip}
	var ports []int
	for _, p := range w.cfg.AccessPorts {
		if netengine.ListensOn(listening[p], ip) {
			ports = append(ports, p)
		}
	}
	probes, err := prober.ProbeLocal(ctx, ip, ports, selfConnectTimeout)
	if err != nil {
		// Logged once per distinct error, not every check.
		if msg := err.Error(); msg != w.probeErr {
			w.probeErr = msg
			w.logger.Warn("Local access check unavailable: the self-probe over a temporary virtual interface failed: %v", err)
		}
		return res
	}
	for _, p := range probes {
		if !p.OK && !p.Restricted && !slices.Contains(okPorts, p.Port) {
			res.Unproven = append(res.Unproven, p)
			continue
		}
		res.Probes = append(res.Probes, p)
	}
	return res
}

// needsHistory reports whether failing ports count only after passing once.
func needsHistory(be netengine.BlockerEngine) bool {
	_, ok := be.(netengine.LocalProber)
	return ok
}

// checkLocalBlock runs in every check. When the host cannot connect to its
// own listening access ports in localBlockChecks checks in a row, it disables
// the services and drivers that appeared since the host last worked; firewall
// changes only as firewall_guard.go allows. It reports whether that restored
// access, which ends the check cycle.
func (w *Watchdog) checkLocalBlock(ctx context.Context, baseline netengine.Baseline, healthy bool, report *CheckReport) bool {
	be, ok := w.blockerEngine()
	if !ok || !w.cfg.LocalBlockRecovery {
		return false
	}
	state, _ := w.stateMgr.LoadState()
	if state == nil {
		state = &WatchdogState{Version: CurrentStateVersion}
	}
	now := w.clock.Now()
	if healthy && state.LocalBlockCount == 0 && !w.lastLocalCheck.IsZero() &&
		now.Sub(w.lastLocalCheck) < localCheckHealthyEvery && !now.Before(w.lastLocalCheck) {
		return false
	}
	w.lastLocalCheck = now
	res := w.localAccess(ctx, be, baseline.IP, state.LocalPortsOK)
	if needsHistory(be) {
		added := false
		for _, p := range res.Probes {
			if (p.OK || p.Restricted) && !slices.Contains(state.LocalPortsOK, p.Port) {
				state.LocalPortsOK = append(state.LocalPortsOK, p.Port)
				added = true
			}
			if p.OK && !slices.Contains(state.PortsAdmitted, p.Port) {
				state.PortsAdmitted = append(state.PortsAdmitted, p.Port)
				added = true
			}
		}
		if added {
			_ = w.stateMgr.SaveState(state)
		}
	}
	// Only the firewall rules turn the probe away (it passes when exempted):
	// a block only if those rules changed since the host last worked.
	// That is a block only when local_block_undo_firewall lets recovery act
	// on it; otherwise the rules are reported and left alone.
	// Rules that now admit a port from no source at all, where they admitted
	// it from somewhere while the host worked, are a lockout either way.
	rulesBlock, closed := false, ""
	if !res.Blocked() && len(res.Restricted()) > 0 {
		since := state.LocalBlockSince
		if since.IsZero() {
			since = now
		}
		if w.restrictionChanged(ctx, be, since) {
			closed = w.closedToAll(ctx, be, res.Restricted(), state.PortsAdmitted)
			rulesBlock = w.cfg.LocalBlockUndoFirewall || closed != ""
		}
		if !rulesBlock {
			w.noteRestricted(res)
		}
	}
	if !res.Blocked() && !rulesBlock {
		if state.LocalBlockCount > 0 || state.LocalBlockActed || state.LocalBlockHeld != "" || !state.LocalBlockRetryAt.IsZero() {
			if state.LocalBlockCount > 0 || state.LocalBlockActed {
				w.logger.Info("Local access restored: this host accepts connections to its own ports again (%s).", res.Summary())
			}
			state.LocalBlockCount, state.LocalBlockSince, state.LocalBlockActed = 0, time.Time{}, false
			state.LocalBlockRetryAt, state.LocalBlockHeld = time.Time{}, ""
			_ = w.stateMgr.SaveState(state)
		}
		if healthy && res.Tested() {
			w.refreshSnapshot(ctx, be)
		}
		w.remindDivergence()
		return false
	}

	report.LocalBlocked = true
	state.LocalBlockCount++
	if state.LocalBlockCount == 1 {
		state.LocalBlockSince = w.clock.Now()
		if closed != "" {
			w.warnClosed(ctx, be, closed, state.LocalBlockSince)
		} else if res.Blocked() {
			w.logger.Warn("Local access check FAILED: this host cannot connect to its own listening port(s) on %s (%s). Something on the host itself is blocking connections, for example a firewall driver.", res.Address, res.Summary())
		} else {
			w.logger.Warn("Local access check: port(s) on %s are turned away by firewall rules that changed since the host last worked (%s; the self-probe passes when exempted from the rules). Either access was restricted on purpose or the change cut the host off; NetRiser looks for clients still getting in before doing anything.", res.Address, res.Summary())
		}
	}
	act := state.LocalBlockCount >= localBlockChecks && !state.LocalBlockActed && !w.clock.Now().Before(state.LocalBlockRetryAt)
	if act {
		state.LocalBlockActed = true
	}
	if err := w.stateMgr.SaveState(state); err != nil || !act {
		return false
	}

	blockers, snapTime, err := w.findBlockers(ctx, be, state.LocalBlockSince)
	if err != nil {
		w.logger.Warn("Local block: the services and drivers could not be examined: %v. Recording only.", err)
		return false
	}
	if !res.Blocked() {
		// Nothing below the rules blocks: only firewall changes can be the cause.
		blockers = slices.DeleteFunc(blockers, func(b netengine.Blocker) bool { return !b.FirewallChange() })
	}
	if len(blockers) == 0 {
		if snapTime.IsZero() || w.cfg.LocalBlockUntrustedDrivers {
			w.logger.Warn("Local block: nothing (service, driver, firewall rules) is new since this host last worked (%s), and no loaded driver or kernel module lacks a trusted signature. Nothing was disabled; restarting will not help if the cause loads again at startup.", snapshotLabel(snapTime))
		} else {
			w.logger.Warn("Local block: nothing (service, driver, firewall rules) is new since this host last worked (%s). Drivers and kernel modules without a trusted signature were not checked (local_block_untrusted_drivers: false). Nothing was disabled; restarting will not help if the cause loads again at startup.", snapshotLabel(snapTime))
		}
		return false
	}
	// Is the host really cut off? Real clients getting in say it is not.
	if evidence, login := w.realAccess(ctx, be, state.LocalBlockSince, failingPorts(res, w.cfg.AccessPorts)); evidence != "" {
		if login && !res.Blocked() {
			w.acceptFirewall(ctx, be, blockers, evidence+": a new connection got through these rules")
			return false
		}
		for i := range blockers {
			blockers[i].Held = "real clients still get in (" + evidence + "), so the failed self-probe is not a lockout; looked at again in 10 minutes"
		}
		w.holdBlock(blockers, res.Blocked())
		return false
	}
	blockers, held := w.guardFirewall(blockers, state.LocalBlockSince, closed != "")
	if len(held) > 0 {
		w.holdBlock(held, res.Blocked() || closed != "")
	}
	if len(blockers) == 0 {
		return false
	}
	if w.cfg.ObservationMode {
		w.logger.Warn("[Observation] Local block: NetRiser would disable %s.", describeBlockers(blockers))
		return false
	}

	var firewall []string
	for _, b := range blockers {
		if b.FirewallChange() {
			firewall = append(firewall, b.Name)
		}
	}
	if len(firewall) > 0 {
		why := "local_block_undo_firewall: true"
		if closed != "" {
			why = "the rules admit " + closed + " from no source at all"
		}
		w.logger.Recovery("Local block: undoing the firewall change %s (%s): the block began %s and lasted at least local_block_rules_grace_sec (%d s) with no client connecting or logging in.",
			strings.Join(firewall, ", "), why, state.LocalBlockSince.Local().Format("2006-01-02 15:04"), w.cfg.LocalBlockRulesGraceSec)
	}
	w.logger.Recovery("Local block: disabling %s.", describeBlockers(blockers))
	actions := w.DisableBlockers(ctx, blockers)
	report.ActionsTaken = append(report.ActionsTaken, actions...)

	if err := w.clock.Sleep(ctx, 3*time.Second); err != nil {
		return false
	}
	after := w.localAccess(ctx, be, baseline.IP, state.LocalPortsOK)
	if !after.Blocked() && (res.Blocked() || len(after.Restricted()) == 0) {
		w.logger.Recovery("Local access RESTORED by disabling %s (%s). Undo: nr blockers restore all", blockerNames(blockers), after.Summary())
		report.Remediated = true
		if fresh, _ := w.stateMgr.LoadState(); fresh != nil {
			fresh.LocalBlockCount, fresh.LocalBlockSince, fresh.LocalBlockActed = 0, time.Time{}, false
			fresh.LocalBlockRetryAt, fresh.LocalBlockHeld = time.Time{}, ""
			_ = w.stateMgr.SaveState(fresh)
		}
		return true
	}
	if len(held) > 0 {
		w.logger.Warn("Local block remains (%s); the held firewall change %s is looked at again later. No restart: it would not undo rules.", after.Summary(), blockerNames(held))
		return false
	}
	w.rebootForBlockers(ctx, report)
	return false
}

// noteRestricted logs, once per distinct result, that ports admit only some
// sources by the firewall's design.
func (w *Watchdog) noteRestricted(res netengine.LocalAccessResult) {
	note := fmt.Sprint(res.Restricted())
	if note == w.restrictedNote {
		return
	}
	w.restrictedNote = note
	w.logger.Info("Local access: port(s) %v turn away the self-probe's address 198.18.231.2 but accept it when it is exempted from the firewall rules: the rules admit some sources only, and they are as they were while the host worked (or accepted as deliberate). Not a block.", res.Restricted())
}

// restartCommand is how the user restarts this system.
func restartCommand() string {
	if runtime.GOOS == "windows" {
		return "shutdown /r /t 0"
	}
	return "sudo shutdown -r now"
}

// rebootForBlockers restarts the host when disabled drivers stay loaded,
// within the emergency reboot rules (enable_reboot, budget, one per outage).
func (w *Watchdog) rebootForBlockers(ctx context.Context, report *CheckReport) {
	state, _ := w.stateMgr.LoadState()
	if state == nil {
		state = &WatchdogState{Version: CurrentStateVersion}
	}
	allowed, reason := w.rebootTracker.CanReboot(w.cfg.RebootBudgetCount, time.Duration(w.cfg.RebootBudgetWindowSec)*time.Second)
	switch {
	case !w.cfg.EnableReboot:
		allowed, reason = false, "emergency reboot is off (nr reboot on)"
	case state.RebootedInOutage:
		allowed, reason = false, "already rebooted during this outage"
	}
	if !allowed {
		w.logger.Warn("Local block remains: the disabled components are still loaded. Restarting completes the fix (%s): %s", reason, restartCommand())
		report.ActionsTaken = append(report.ActionsTaken, netengine.ActionResult{Type: netengine.ActionReboot, Target: "host", Status: netengine.ActionSkipped,
			Description: "Restart to unload the disabled components skipped: " + reason})
		return
	}
	w.logger.Recovery("Local block remains: the disabled components are still loaded. Restarting the host to unload them; they stay disabled.")
	_ = w.rebootTracker.RecordReboot()
	state.RebootedInOutage = true
	if err := w.stateMgr.SaveState(state); err != nil {
		w.logger.Error("Could not record the reboot in state (%v); not restarting.", err)
		return
	}
	report.ActionsTaken = append(report.ActionsTaken, netengine.ActionResult{Type: netengine.ActionReboot, Target: "host", Status: netengine.ActionExecuted,
		Description: "Restarted the host to unload the disabled components"})
	_ = w.engine.EmergencyReboot(ctx, "unload components that block connections on this host")
}

// protectedComponents is the built-in list, the VPN and overlay services
// NetRiser knows, monitored_services and protected_components.
func (w *Watchdog) protectedComponents() []string {
	out := append([]string{}, netengine.DefaultProtectedComponents...)
	add := func(names []string) {
		for _, n := range names {
			n = strings.NewReplacer("${iface}", "*", "{iface}", "*").Replace(n)
			if n != "" && n != "*" {
				out = append(out, n)
			}
		}
	}
	if runtime.GOOS != "windows" {
		out = append(out, netengine.DefaultProtectedUnixComponents...)
	}
	for _, o := range netengine.BuiltinOverlays() {
		add(o.WindowsServices)
		add(o.LinuxServices)
	}
	for _, o := range w.cfg.Overlays {
		add(o.Services)
	}
	add(w.cfg.MonitoredServices)
	add(w.cfg.ProtectedComponents)
	return out
}

// findBlockers chooses the components to disable for a block that started
// at since. It returns the time of the working-state snapshot used. When the
// snapshot shows nothing new and local_block_untrusted_drivers is on, the
// rule used without a snapshot applies: a component that worked for hours
// may still be a test build that began blocking later.
func (w *Watchdog) findBlockers(ctx context.Context, be netengine.BlockerEngine, since time.Time) ([]netengine.Blocker, time.Time, error) {
	comps, err := be.Components(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	snap := w.loadSnapshot()
	var snapTime time.Time
	if snap != nil {
		snapTime = snap.TakenAt
	}
	if since.IsZero() {
		since = w.clock.Now()
	}
	policy := netengine.BlockerPolicy{Snapshot: snap, KnownGoodBefore: since.Add(-knownGoodMargin), Protected: w.protectedComponents()}
	sigs := map[string]netengine.Signature{}
	blockers, err := selectBlockers(ctx, be, comps, policy, sigs)
	if state, _ := w.stateMgr.LoadStateReadOnly(); state != nil && err == nil {
		blockers = dropAccepted(blockers, state.AcceptedFirewall)
	}
	if err == nil && len(blockers) == 0 && snap != nil && w.cfg.LocalBlockUntrustedDrivers {
		policy.Snapshot = nil
		blockers, err = selectBlockers(ctx, be, comps, policy, sigs)
	}
	return blockers, snapTime, err
}

// selectBlockers checks the signatures SelectBlockers needs (caching them in
// sigs) and returns its choice.
func selectBlockers(ctx context.Context, be netengine.BlockerEngine, comps []netengine.Component, policy netengine.BlockerPolicy, sigs map[string]netengine.Signature) ([]netengine.Blocker, error) {
	check := func(cs []netengine.Component) error {
		var need []netengine.Component
		for _, c := range cs {
			if _, ok := sigs[strings.ToLower(c.Name)]; !ok {
				need = append(need, c)
			}
		}
		if len(need) == 0 {
			return nil
		}
		more, err := be.Signatures(ctx, need)
		for k, v := range more {
			sigs[k] = v
		}
		return err
	}
	if err := check(netengine.BlockerCandidates(comps, policy)); err != nil {
		return nil, err
	}
	blockers := netengine.SelectBlockers(comps, sigs, policy)
	// Services added because they start a chosen driver: check them too, so
	// a Windows service is never disabled.
	var added []netengine.Component
	for _, b := range blockers {
		if _, ok := sigs[strings.ToLower(b.Name)]; !ok {
			added = append(added, b.Component)
		}
	}
	if len(added) > 0 {
		if err := check(added); err != nil {
			return nil, err
		}
		blockers = netengine.SelectBlockers(comps, sigs, policy)
	}
	return blockers, nil
}

// DisableBlockers disables the given components and records them for undo.
func (w *Watchdog) DisableBlockers(ctx context.Context, blockers []netengine.Blocker) []netengine.ActionResult {
	be, ok := w.engine.(netengine.BlockerEngine)
	if !ok {
		return nil
	}
	var actions []netengine.ActionResult
	var done []DisabledComponent
	for _, b := range blockers {
		a := be.DisableComponent(ctx, b)
		w.logger.Recovery("  - %s", a.String())
		actions = append(actions, a)
		if a.Status == netengine.ActionExecuted || a.Status == netengine.ActionPartial {
			done = append(done, DisabledComponent{Name: b.Name, PreviousStart: b.Start, Kernel: b.Kernel, Image: b.Image, Reason: b.Reason, DisabledAt: w.clock.Now()})
		}
	}
	if len(done) == 0 {
		return actions
	}
	state, _ := w.stateMgr.LoadState()
	if state == nil {
		state = &WatchdogState{Version: CurrentStateVersion}
	}
	images := map[string]string{}
	if comps, err := be.Components(ctx); err == nil {
		for _, c := range comps {
			images[strings.ToLower(c.Name)] = c.Image
		}
	}
	for _, d := range done {
		if strings.HasPrefix(d.Image, "sha256:") {
			d.PutBack = images[strings.ToLower(d.Name)]
		}
		known := false
		for i, old := range state.DisabledComponents {
			if strings.EqualFold(old.Name, d.Name) {
				known = true
				state.DisabledComponents[i].PutBack = d.PutBack
				break
			}
		}
		if !known {
			state.DisabledComponents = append(state.DisabledComponents, d)
		}
	}
	var replaced []string
	for _, b := range blockers {
		if b.Kind == netengine.KindRules && slices.ContainsFunc(done, func(d DisabledComponent) bool { return d.Name == b.Name }) {
			replaced = append(replaced, b.Name)
		}
	}
	w.recordDivergence(ctx, be, state, replaced)
	if err := w.stateMgr.SaveState(state); err != nil {
		w.logger.Error("Could not record the disabled components (%v); restore them with: sc config <name> start= demand", err)
	}
	return actions
}

// RestoreBlockers sets disabled components back to their previous start
// type; all of them when names is empty. They start at the next restart of
// Windows (or with sc start).
func (w *Watchdog) RestoreBlockers(ctx context.Context, names []string) ([]netengine.ActionResult, error) {
	be, ok := w.engine.(netengine.BlockerEngine)
	if !ok {
		return nil, fmt.Errorf("not supported on this system")
	}
	state, err := w.stateMgr.LoadState()
	if err != nil || state == nil {
		return nil, fmt.Errorf("state not available: %v", err)
	}
	want := map[string]bool{}
	for _, n := range names {
		want[strings.ToLower(n)] = true
	}
	var actions []netengine.ActionResult
	var keep []DisabledComponent
	for _, d := range state.DisabledComponents {
		if len(want) > 0 && !want[strings.ToLower(d.Name)] {
			keep = append(keep, d)
			continue
		}
		delete(want, strings.ToLower(d.Name))
		a := be.RestoreComponent(ctx, d.Name, d.PreviousStart)
		actions = append(actions, a)
		if a.Status != netengine.ActionExecuted {
			keep = append(keep, d)
		} else {
			state.FirewallDiverged = slices.DeleteFunc(state.FirewallDiverged, func(f FirewallDivergence) bool { return strings.EqualFold(f.Name, d.Name) })
			if runtime.GOOS == "windows" {
				w.logger.Info("Restored %s to %s start (nr blockers restore).", d.Name, netengine.StartName(d.PreviousStart))
			} else {
				w.logger.Info("Restored %s (nr blockers restore): %s", d.Name, a.Description)
			}
		}
	}
	state.DisabledComponents = keep
	if err := w.stateMgr.SaveState(state); err != nil {
		return actions, err
	}
	if len(want) > 0 {
		var missing []string
		for n := range want {
			missing = append(missing, n)
		}
		return actions, fmt.Errorf("not disabled by NetRiser: %s", strings.Join(missing, ", "))
	}
	return actions, nil
}

// BlockerScan is the read-only view behind `nr blockers`.
type BlockerScan struct {
	Supported  bool                        `json:"supported"`
	Access     netengine.LocalAccessResult `json:"local_access"`
	Snapshot   time.Time                   `json:"snapshot,omitempty"`
	Candidates []netengine.Blocker         `json:"would_disable"`
	Disabled   []DisabledComponent         `json:"disabled"`
	Enabled    bool                        `json:"local_block_recovery"`
	Untrusted  bool                        `json:"local_block_untrusted_drivers"`
	// UndoFirewall is local_block_undo_firewall, RulesGraceSec
	// local_block_rules_grace_sec.
	UndoFirewall  bool `json:"local_block_undo_firewall"`
	RulesGraceSec int  `json:"local_block_rules_grace_sec"`
	// ClosedToAll names the access ports the changed rules admit from no
	// source at all (they did while the host worked): a lockout.
	ClosedToAll string `json:"closed_to_all,omitempty"`
	// FirewallChanged names rulesets changed since the snapshot that block
	// nothing (rules admitting some sources only): left alone.
	FirewallChanged []string `json:"firewall_changed,omitempty"`
	// RealAccess describes a client that connected or logged in lately
	// (since the block began), if any: the host is not cut off.
	RealAccess string               `json:"real_access,omitempty"`
	Accepted   []AcceptedFirewall   `json:"accepted_firewall,omitempty"`
	Diverged   []FirewallDivergence `json:"firewall_diverged,omitempty"`
}

// ScanBlockers tests local access and lists what recovery would disable now,
// without changing anything.
func (w *Watchdog) ScanBlockers(ctx context.Context) (*BlockerScan, error) {
	scan := &BlockerScan{Enabled: w.cfg.LocalBlockRecovery, Untrusted: w.cfg.LocalBlockUntrustedDrivers,
		UndoFirewall: w.cfg.LocalBlockUndoFirewall, RulesGraceSec: w.cfg.LocalBlockRulesGraceSec}
	if state, _ := w.stateMgr.LoadStateReadOnly(); state != nil {
		scan.Disabled = state.DisabledComponents
		scan.Accepted = state.AcceptedFirewall
		scan.Diverged = state.FirewallDiverged
	}
	be, ok := w.engine.(netengine.BlockerEngine)
	if !ok {
		return scan, nil
	}
	if comps, err := be.Components(ctx); err == nil {
		images := componentImages(comps)
		snap := w.loadSnapshot()
		scan.Disabled = slices.DeleteFunc(slices.Clone(scan.Disabled), func(d DisabledComponent) bool { return staleRulesRecord(d, images, snap) })
	}
	scan.Supported = true
	baseline, _ := w.engine.DetectBaseline(ctx)
	var okPorts []int
	if state, _ := w.stateMgr.LoadStateReadOnly(); state != nil {
		okPorts = state.LocalPortsOK
	}
	scan.Access = w.localAccess(ctx, be, baseline.IP, okPorts)
	since := w.clock.Now()
	if state, _ := w.stateMgr.LoadStateReadOnly(); state != nil && !state.LocalBlockSince.IsZero() {
		since = state.LocalBlockSince
	}
	blockers, snapTime, err := w.findBlockers(ctx, be, since)
	if !scan.Access.Blocked() && len(scan.Access.Restricted()) > 0 {
		blockers = slices.DeleteFunc(blockers, func(b netengine.Blocker) bool { return !b.FirewallChange() })
	}
	var blockSince time.Time
	if state, _ := w.stateMgr.LoadStateReadOnly(); state != nil {
		blockSince = state.LocalBlockSince
	}
	scan.RealAccess, _ = w.realAccess(ctx, be, blockSince, failingPorts(scan.Access, w.cfg.AccessPorts))
	if !scan.Access.Blocked() && len(scan.Access.Restricted()) > 0 && slices.ContainsFunc(blockers, netengine.Blocker.FirewallChange) {
		var admitted []int
		if state, _ := w.stateMgr.LoadStateReadOnly(); state != nil {
			admitted = state.PortsAdmitted
		}
		scan.ClosedToAll = w.closedToAll(ctx, be, scan.Access.Restricted(), admitted)
	}
	if !scan.Access.Blocked() && !(len(scan.Access.Restricted()) > 0 && (w.cfg.LocalBlockUndoFirewall || scan.ClosedToAll != "")) {
		// Nothing blocks: changed firewall rules are no cause to undo, and
		// nr blockers disable must not offer to.
		blockers = slices.DeleteFunc(blockers, func(b netengine.Blocker) bool {
			if b.FirewallChange() {
				scan.FirewallChanged = append(scan.FirewallChanged, b.Name)
				return true
			}
			return false
		})
	}
	act, held := w.guardFirewall(blockers, blockSince, scan.ClosedToAll != "")
	scan.Snapshot = snapTime
	scan.Candidates = append(act, held...)
	if scan.RealAccess != "" {
		for i := range scan.Candidates {
			scan.Candidates[i].Held = "real clients get in (" + scan.RealAccess + ")"
		}
	}
	return scan, err
}

// --- working-state snapshot --------------------------------------------------

func (w *Watchdog) snapshotPath() string {
	return filepath.Join(w.cfg.StateDir, "components.json")
}

func (w *Watchdog) loadSnapshot() *netengine.ComponentSnapshot {
	data, err := os.ReadFile(w.snapshotPath())
	if err != nil {
		return nil
	}
	var s netengine.ComponentSnapshot
	if json.Unmarshal(data, &s) != nil || s.Components == nil {
		return nil
	}
	return &s
}

// refreshSnapshot records the components of a working host, at most once
// per snapshotRefresh.
func (w *Watchdog) refreshSnapshot(ctx context.Context, be netengine.BlockerEngine) {
	w.refreshSnapshotNow(ctx, be, false)
}

// refreshSnapshotNow is refreshSnapshot; force takes the snapshot even if
// the last one is recent.
func (w *Watchdog) refreshSnapshotNow(ctx context.Context, be netengine.BlockerEngine, force bool) {
	snap := w.loadSnapshot()
	now := w.clock.Now()
	if !force && snap != nil && now.Sub(snap.TakenAt) < snapshotRefresh && !snap.TakenAt.After(now) {
		return
	}
	comps, err := be.Components(ctx)
	if err != nil {
		w.logger.Warn("Working-state snapshot not updated: %v", err)
		return
	}
	if state, _ := w.stateMgr.LoadState(); state != nil {
		changed := w.pruneFirewallRecords(state, comps)
		if ra, ok := be.(netengine.RulesAnalyzer); ok {
			for _, p := range state.LocalPortsOK {
				if slices.Contains(state.PortsAdmitted, p) {
					continue
				}
				if where, err := ra.PortClosedToAll(ctx, p); err == nil && where == "" {
					state.PortsAdmitted = append(state.PortsAdmitted, p)
					changed = true
				}
			}
		}
		if changed {
			_ = w.stateMgr.SaveState(state)
		}
	}
	if saver, ok := be.(netengine.WorkingStateSaver); ok {
		if err := saver.SaveWorkingState(ctx, now); err != nil {
			w.logger.Warn("Working copies of the firewall rules not saved: %v", err)
		}
	}
	if snap == nil {
		snap = &netengine.ComponentSnapshot{}
	}
	netengine.MergeSnapshot(snap, comps, now)
	data, err := json.Marshal(snap)
	if err != nil {
		return
	}
	tmp := w.snapshotPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		w.logger.Warn("Working-state snapshot not saved: %v", err)
		return
	}
	if err := os.Rename(tmp, w.snapshotPath()); err != nil {
		w.logger.Warn("Working-state snapshot not saved: %v", err)
	}
}

func snapshotLabel(t time.Time) string {
	if t.IsZero() {
		return "no snapshot of the working state yet"
	}
	return "working-state snapshot from " + t.Local().Format("2006-01-02 15:04")
}

func blockerNames(bs []netengine.Blocker) string {
	var n []string
	for _, b := range bs {
		n = append(n, b.Name)
	}
	return strings.Join(n, ", ")
}

func describeBlockers(bs []netengine.Blocker) string {
	var parts []string
	for _, b := range bs {
		if b.Unix() {
			parts = append(parts, fmt.Sprintf("%s (%s; %s)", b.Name, b.KindLabel(), b.Reason))
			continue
		}
		signer := b.Sig.Signer
		if signer == "" {
			signer = "unsigned"
		}
		parts = append(parts, fmt.Sprintf("%s (%s, %s; %s)", b.Name, b.KindLabel(), signer, b.Reason))
	}
	return strings.Join(parts, "; ")
}
