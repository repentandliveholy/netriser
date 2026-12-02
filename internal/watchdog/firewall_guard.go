package watchdog

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/repentandliveholy/netriser/internal/netengine"
)

// Before recovery changes anything it asks whether the host is really cut
// off. The self-probe connects from an address no one admits on purpose
// (198.18.231.2), so its failure alone does not prove that: rules that admit
// SSH from a few addresses turn it away too, and the probe itself can fail.
// Real clients are the proof. A login after the probe began failing (a new
// connection got through), or a connection to a failing access port whose
// packets arrived since then, means people reach the host: nothing is
// disabled, and NetRiser looks again later.
//
// Firewall changes (a changed or new ruleset, or a new service that loads
// one) are reported and never undone automatically unless
// local_block_undo_firewall is true; then only after the block lasted
// local_block_rules_grace_sec with no such client. nr blockers disable
// undoes them on request.

// guardRecheck is how often a held block is looked at again.
const guardRecheck = 10 * time.Minute

// realAccess describes real clients that reached this host after since, or
// returns "". login reports that one of them logged in, that is, a new
// connection got through.
func (w *Watchdog) realAccess(ctx context.Context, be netengine.BlockerEngine, since time.Time, ports []int) (evidence string, login bool) {
	cw, ok := be.(netengine.ClientWatcher)
	if !ok {
		return "", false
	}
	now := w.clock.Now()
	if since.IsZero() || since.After(now) {
		since = now.Add(-guardRecheck)
	}
	if logins, err := cw.RecentLogins(ctx, since); err == nil && len(logins) > 0 {
		l := logins[len(logins)-1]
		more := ""
		if len(logins) > 1 {
			more = fmt.Sprintf(" and %d more", len(logins)-1)
		}
		return fmt.Sprintf("%s logged in from %s at %s%s", l.User, l.Peer, l.At.Local().Format("15:04"), more), true
	}
	if len(ports) == 0 {
		return "", false
	}
	clients, err := cw.ActiveClients(ctx, ports)
	if err != nil {
		return "", false
	}
	window := now.Sub(since)
	for _, c := range clients {
		if c.Idle <= window {
			return fmt.Sprintf("%s is connected to port %d and still sending", c.Peer, c.Port), false
		}
	}
	return "", false
}

// guardFirewall splits blockers into those recovery may undo now and the
// firewall changes it leaves (with Held set).
//
// closed reports rules that admit an access port from no source at all
// (they did while the host worked): such a change is undone after the
// grace period even when local_block_undo_firewall is false.
func (w *Watchdog) guardFirewall(blockers []netengine.Blocker, since time.Time, closed bool) (act, held []netengine.Blocker) {
	var fw []netengine.Blocker
	for _, b := range blockers {
		if b.FirewallChange() && !b.ReportOnly {
			fw = append(fw, b)
		} else {
			act = append(act, b)
		}
	}
	if len(fw) == 0 {
		return act, nil
	}
	g := time.Duration(w.cfg.LocalBlockRulesGraceSec) * time.Second
	reason := ""
	switch {
	case !w.cfg.LocalBlockUndoFirewall && !closed:
		reason = "firewall changes are reported, not undone automatically (local_block_undo_firewall: false)"
	case g == 0:
	case since.IsZero():
		reason = fmt.Sprintf("a firewall change is undone automatically only after the block lasts %s with no client connecting or logging in (local_block_rules_grace_sec)", g)
	case w.clock.Now().Before(since.Add(g)):
		reason = fmt.Sprintf("a firewall change is undone automatically only if the block lasts until %s with no client connecting or logging in (local_block_rules_grace_sec: %d)",
			since.Add(g).Local().Format("2006-01-02 15:04"), w.cfg.LocalBlockRulesGraceSec)
	}
	if reason == "" {
		return append(act, fw...), nil
	}
	for i := range fw {
		fw[i].Held = reason
	}
	return act, fw
}

// dropAccepted removes the firewall changes accepted as deliberate, as long
// as they are unchanged.
func dropAccepted(blockers []netengine.Blocker, accepted []AcceptedFirewall) []netengine.Blocker {
	if len(accepted) == 0 {
		return blockers
	}
	var out []netengine.Blocker
	for _, b := range blockers {
		if b.FirewallChange() && slices.ContainsFunc(accepted, func(a AcceptedFirewall) bool {
			return strings.EqualFold(a.Name, b.Name) && a.Image == b.Image
		}) {
			continue
		}
		out = append(out, b)
	}
	return out
}

// acceptFirewall records held firewall changes as deliberate and ends the
// block: the rules admit some sources only, by design.
func (w *Watchdog) acceptFirewall(ctx context.Context, be netengine.BlockerEngine, held []netengine.Blocker, reason string) {
	state, _ := w.stateMgr.LoadState()
	if state == nil {
		state = &WatchdogState{Version: CurrentStateVersion}
	}
	now := w.clock.Now()
	for _, b := range held {
		state.AcceptedFirewall = slices.DeleteFunc(state.AcceptedFirewall, func(a AcceptedFirewall) bool { return strings.EqualFold(a.Name, b.Name) })
		state.AcceptedFirewall = append(state.AcceptedFirewall, AcceptedFirewall{Name: b.Name, Image: b.Image, Reason: reason, At: now})
	}
	state.LocalBlockCount, state.LocalBlockSince, state.LocalBlockActed = 0, time.Time{}, false
	state.LocalBlockRetryAt, state.LocalBlockHeld = time.Time{}, ""
	_ = w.stateMgr.SaveState(state)
	w.logger.Warn("Firewall change accepted as deliberate, not undone: %s. Reason: %s. NetRiser keeps these rules and no longer counts the turned-away self-probe as a block.", blockerNames(held), reason)
	w.refreshSnapshotNow(ctx, be, true)
}

// holdBlock keeps the block open and looks at it again later; each
// distinct hold is logged once. held[0].Held says why.
func (w *Watchdog) holdBlock(held []netengine.Blocker, hardBlock bool) {
	state, _ := w.stateMgr.LoadState()
	if state == nil {
		state = &WatchdogState{Version: CurrentStateVersion}
	}
	state.LocalBlockActed = false
	state.LocalBlockRetryAt = w.clock.Now().Add(guardRecheck)
	note := blockerNames(held) + ": " + held[0].Held
	if state.LocalBlockHeld != note {
		state.LocalBlockHeld = note
		hint := "To undo it now: nr blockers disable"
		if hardBlock {
			hint = "If it locked this host out, undo it with: nr blockers disable"
		}
		w.logger.Warn("Local block: NOT disabling %s: %s. It would disable: %s. %s", blockerNames(held), held[0].Held, describeBlockers(held), hint)
	}
	_ = w.stateMgr.SaveState(state)
}

// restrictionChanged reports whether firewall rules that turn the probe
// away changed since the host last worked (and were not accepted).
func (w *Watchdog) restrictionChanged(ctx context.Context, be netengine.BlockerEngine, since time.Time) bool {
	blockers, _, err := w.findBlockers(ctx, be, since)
	if err != nil {
		return false
	}
	for _, b := range blockers {
		if b.FirewallChange() && !b.ReportOnly {
			return true
		}
	}
	return false
}

// recordDivergence notes rulesets NetRiser replaced: the live rules no
// longer match what the firewall tools show.
func (w *Watchdog) recordDivergence(ctx context.Context, be netengine.BlockerEngine, state *WatchdogState, names []string) {
	if len(names) == 0 {
		return
	}
	var frontends []string
	if fc, ok := be.(netengine.FirewallConfig); ok {
		frontends = fc.FirewallFrontends()
	}
	images := map[string]string{}
	if comps, err := be.Components(ctx); err == nil {
		for _, c := range comps {
			images[strings.ToLower(c.Name)] = c.Image
		}
	}
	now := w.clock.Now()
	for _, n := range names {
		state.FirewallDiverged = slices.DeleteFunc(state.FirewallDiverged, func(d FirewallDivergence) bool { return strings.EqualFold(d.Name, n) })
		state.FirewallDiverged = append(state.FirewallDiverged, FirewallDivergence{Name: n, Image: images[strings.ToLower(n)], At: now, Frontends: frontends})
	}
	state.DivergedRemindedAt = now
	w.logger.Warn("%s", divergenceMessage(state.FirewallDiverged))
}

func divergenceMessage(ds []FirewallDivergence) string {
	var names []string
	var frontends []string
	for _, d := range ds {
		names = append(names, d.Name)
		for _, f := range d.Frontends {
			if !slices.Contains(frontends, f) {
				frontends = append(frontends, f)
			}
		}
	}
	msg := fmt.Sprintf("The live firewall rules %s were replaced by NetRiser (local block recovery) and differ from the firewall configuration", strings.Join(names, ", "))
	if len(frontends) > 0 {
		msg += " of " + strings.Join(frontends, "; ")
	}
	return msg + ". Tools that show the saved rules do not show what is in effect. Put the replaced rules back: nr blockers restore " + strings.Join(names, " ") +
		"; or reload the firewall configuration (ufw reload, firewall-cmd --reload, systemctl reload nftables) to keep it."
}

// pruneFirewallRecords drops accepted changes and divergence records whose
// rules changed since (comps is the current inventory). It reports whether
// state changed.
func (w *Watchdog) pruneFirewallRecords(state *WatchdogState, comps []netengine.Component) bool {
	images := componentImages(comps)
	changed := false
	snap := w.loadSnapshot()
	state.DisabledComponents = slices.DeleteFunc(state.DisabledComponents, func(d DisabledComponent) bool {
		if !staleRulesRecord(d, images, snap) {
			return false
		}
		w.logger.Info("Firewall rules %s changed since NetRiser replaced them on %s; NetRiser forgets that, so nr blockers restore no longer puts back the copy from then over the current rules (the copy stays in rules/ in the state directory).",
			d.Name, d.DisabledAt.Local().Format("2006-01-02 15:04"))
		changed = true
		return true
	})
	state.AcceptedFirewall = slices.DeleteFunc(state.AcceptedFirewall, func(a AcceptedFirewall) bool {
		gone := images[strings.ToLower(a.Name)] != a.Image
		changed = changed || gone
		return gone
	})
	state.FirewallDiverged = slices.DeleteFunc(state.FirewallDiverged, func(d FirewallDivergence) bool {
		if d.Image == "" || images[strings.ToLower(d.Name)] == d.Image {
			return false
		}
		w.logger.Info("Firewall rules %s changed since NetRiser replaced them; they no longer differ from their configuration because of NetRiser.", d.Name)
		changed = true
		return true
	})
	return changed
}

// remindDivergence repeats the divergence warning once a day.
func (w *Watchdog) remindDivergence() {
	state, _ := w.stateMgr.LoadState()
	if state == nil || len(state.FirewallDiverged) == 0 {
		return
	}
	now := w.clock.Now()
	if !state.DivergedRemindedAt.IsZero() && now.Sub(state.DivergedRemindedAt) < 24*time.Hour && !now.Before(state.DivergedRemindedAt) {
		return
	}
	state.DivergedRemindedAt = now
	w.logger.Warn("%s", divergenceMessage(state.FirewallDiverged))
	_ = w.stateMgr.SaveState(state)
}

// failingPorts are the ports that failed or were restricted, else all
// access ports.
func failingPorts(res netengine.LocalAccessResult, all []int) []int {
	var out []int
	for _, p := range res.Probes {
		if !p.OK {
			out = append(out, p.Port)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

func componentImages(comps []netengine.Component) map[string]string {
	images := map[string]string{}
	for _, c := range comps {
		images[strings.ToLower(c.Name)] = c.Image
	}
	return images
}

// staleRulesRecord reports whether a replaced ruleset changed since NetRiser
// replaced it: the live rules are neither what NetRiser left in place nor the
// replaced ones. Records of 1.3.6 lack PutBack; a snapshot taken after the
// replacement holds what was left in place then.
func staleRulesRecord(d DisabledComponent, images map[string]string, snap *netengine.ComponentSnapshot) bool {
	if !strings.HasPrefix(d.Image, "sha256:") {
		return false
	}
	live, ok := images[strings.ToLower(d.Name)]
	if !ok || live == "" {
		return false
	}
	putBack := d.PutBack
	if putBack == "" && snap != nil && snap.TakenAt.After(d.DisabledAt) {
		if e, ok := snap.Components[strings.ToLower(d.Name)]; ok {
			putBack = e.Image
		}
	}
	return putBack != "" && live != putBack && live != d.Image
}

// closedToAll describes the ports among restricted that the rules admitted
// from some source while the host worked and now admit from none, or "".
func (w *Watchdog) closedToAll(ctx context.Context, be netengine.BlockerEngine, restricted, admitted []int) string {
	ra, ok := be.(netengine.RulesAnalyzer)
	if !ok {
		return ""
	}
	var parts []string
	for _, p := range restricted {
		if !slices.Contains(admitted, p) {
			continue
		}
		if where, err := ra.PortClosedToAll(ctx, p); err == nil && where != "" {
			parts = append(parts, fmt.Sprintf("port %d (%s)", p, where))
		}
	}
	return strings.Join(parts, ", ")
}

// warnClosed tells the log and everyone logged in that the firewall now
// admits an access port from nowhere, while they can still fix it.
func (w *Watchdog) warnClosed(ctx context.Context, be netengine.BlockerEngine, closed string, since time.Time) {
	undo := fmt.Sprintf("Unless someone connects or logs in by %s, NetRiser puts back the rules this host last worked with (local_block_rules_grace_sec).",
		since.Add(time.Duration(w.cfg.LocalBlockRulesGraceSec)*time.Second).Local().Format("15:04"))
	w.logger.Warn("Local block: the firewall rules now admit %s from no source at all; no new SSH or RDP session can reach this host from anywhere. Sessions already open usually keep working: fix the rules now. %s To keep them as they are, add the ruleset to protected_components.", closed, undo)
	if uw, ok := be.(netengine.UserWarner); ok {
		uw.WarnUsers(ctx, "NetRiser: the firewall now admits "+closed+" from NOWHERE. Nobody can open a new SSH session to this host. If your session still works, fix the rules now (for example: ufw allow from <your address> to any port 22). "+undo)
	}
}
