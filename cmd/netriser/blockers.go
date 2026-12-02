package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/repentandliveholy/netriser/internal/config"
	"github.com/repentandliveholy/netriser/internal/netengine"
	"github.com/repentandliveholy/netriser/internal/setup"
	"github.com/repentandliveholy/netriser/internal/watchdog"
)

// runBlockers implements `netriser blockers [scan|disable|restore]`.
func runBlockers(ctx context.Context, cfg *config.Config, opts cliOptions) int {
	sub := "scan"
	if len(opts.commands) > 1 {
		sub = strings.ToLower(opts.commands[1])
	}
	w := watchdog.NewWatchdog(cfg, opts.verbose && !opts.jsonOutput)
	w.SetJSONMode(opts.jsonOutput)
	if opts.confPath != "" {
		w.SetConfigPath(opts.confPath)
	}

	switch sub {
	case "scan", "status", "list":
		scan, err := w.ScanBlockers(ctx)
		if opts.jsonOutput {
			data, _ := json.MarshalIndent(scan, "", "  ")
			fmt.Println(string(data))
		} else {
			printBlockerScan(scan)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "Examining services, drivers and rules failed:", err)
			return 1
		}
		return 0

	case "disable":
		if err := cfg.EnsureDirectories(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		lock, err := acquireLockRetry(cfg.LockFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "NetRiser is busy (a check is running); try again in a minute:", err)
			return 1
		}
		defer lock.Unlock()
		scan, err := w.ScanBlockers(ctx)
		printBlockerScan(scan)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Examining services, drivers and rules failed:", err)
			return 1
		}
		if len(scan.Candidates) == 0 {
			return 0
		}
		if !opts.yes {
			ok, asked := confirm("Disable these now? They are kept on disk; undo: nr blockers restore all [Y/n] ")
			if !asked {
				fmt.Fprintln(os.Stderr, "No terminal to confirm; run again with --yes.")
				return 1
			}
			if !ok {
				fmt.Println("Nothing changed.")
				return 0
			}
		}
		for _, a := range w.DisableBlockers(ctx, scan.Candidates) {
			fmt.Println("  " + a.String())
		}
		time.Sleep(3 * time.Second)
		after, _ := w.ScanBlockers(ctx)
		switch {
		case after == nil || !after.Access.Tested():
			fmt.Println("Restart to make sure the disabled components are unloaded: " + restartHint())
		case after.Access.Blocked():
			fmt.Printf("This host still cannot connect to its own ports (%s). Disabled drivers and kernel modules stay loaded until a restart: %s\n", after.Access.Summary(), restartHint())
		default:
			fmt.Printf("Local access works again (%s).\n", after.Access.Summary())
		}
		return 0

	case "restore", "enable", "undo":
		names := opts.commands[2:]
		if len(names) == 0 {
			fmt.Fprintln(os.Stderr, "Usage: netriser blockers restore <name ...|all>")
			return 1
		}
		if len(names) == 1 && strings.EqualFold(names[0], "all") {
			names = nil
		}
		if err := cfg.EnsureDirectories(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		lock, err := acquireLockRetry(cfg.LockFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "NetRiser is busy (a check is running); try again in a minute:", err)
			return 1
		}
		defer lock.Unlock()
		actions, err := w.RestoreBlockers(ctx, names)
		for _, a := range actions {
			fmt.Println("  " + a.String())
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if len(actions) == 0 {
			fmt.Println("Nothing was disabled by NetRiser.")
			return 0
		}
		if runtime.GOOS == "windows" {
			fmt.Println("They start again when Windows restarts (or with: sc start <name>).")
		} else {
			fmt.Println("Rules are loaded again now; services and kernel modules start again at the next restart.")
		}
		fmt.Println("If one of them blocked this host, NetRiser disables it again; to keep it, add it to protected_components.")
		return 0
	}
	fmt.Fprintln(os.Stderr, "Usage: netriser blockers [scan|disable [--yes]|restore <name ...|all>]")
	return 1
}

func printBlockerScan(scan *watchdog.BlockerScan) {
	if scan == nil {
		return
	}
	if !scan.Supported {
		fmt.Println("Local block recovery is not available on this system.")
		return
	}
	switch {
	case !scan.Access.Tested() && len(scan.Access.Unproven) > 0:
		fmt.Printf("Local access:  nothing counted yet on %s (see below)\n", scan.Access.Address)
	case !scan.Access.Tested():
		if runtime.GOOS == "windows" {
			fmt.Println("Local access:  not tested (none of access_ports listens on this host's address)")
		} else {
			fmt.Println("Local access:  not tested (none of access_ports listens on this host's address, or the check needs root: sudo)")
		}
	case scan.Access.Blocked():
		fmt.Printf("Local access:  BLOCKED on %s (%s): something on this host blocks connections\n", scan.Access.Address, scan.Access.Summary())
	case len(scan.Access.Restricted()) > 0:
		fmt.Printf("Local access:  ok on %s (%s): the firewall rules turn away the probe's address 198.18.231.2 but it passes when exempted; they admit some sources only\n", scan.Access.Address, scan.Access.Summary())
	default:
		fmt.Printf("Local access:  ok on %s (%s)\n", scan.Access.Address, scan.Access.Summary())
	}
	if len(scan.Access.Unproven) > 0 {
		u := netengine.LocalAccessResult{Probes: scan.Access.Unproven}
		fmt.Printf("Not counted:   %s (never accepted the self-probe here; a firewall that admits them only from elsewhere is not a block)\n", u.Summary())
	}
	if scan.Snapshot.IsZero() {
		switch runtime.GOOS {
		case "windows":
			fmt.Println("Snapshot:      none yet (taken while the host works); only drivers without a trusted signature are considered")
		case "linux":
			fmt.Println("Snapshot:      none yet (taken while the host works); only unsigned out-of-tree kernel modules are considered")
		default:
			fmt.Println("Snapshot:      none yet (taken while the host works); nothing is chosen before it")
		}
	} else {
		fmt.Printf("Snapshot:      working state from %s\n", scan.Snapshot.Local().Format("2006-01-02 15:04"))
		if scan.Untrusted {
			fmt.Println("Rule:          what is new since then; if nothing is, drivers and kernel modules without a trusted signature")
		} else {
			fmt.Println("Rule:          only what is new since then (local_block_untrusted_drivers: false)")
		}
	}
	switch {
	case !scan.UndoFirewall:
		fmt.Println("Firewall:      rule changes are reported, never undone automatically (local_block_undo_firewall: false)")
	case scan.RulesGraceSec == 0:
		fmt.Println("Firewall:      rule changes are undone at once unless a client is connected or logged in (local_block_undo_firewall: true)")
	default:
		fmt.Printf("Firewall:      rule changes are undone only after a block lasts %s with no client connecting or logging in (local_block_undo_firewall: true)\n", time.Duration(scan.RulesGraceSec)*time.Second)
	}
	if scan.ClosedToAll != "" {
		fmt.Printf("CLOSED TO ALL: the changed firewall rules admit %s from no source at all; unless someone connects or logs in, they are put back after local_block_rules_grace_sec\n", scan.ClosedToAll)
	}
	if scan.RealAccess != "" {
		fmt.Printf("Real clients:  %s; the host is not cut off, nothing is disabled automatically\n", scan.RealAccess)
	}
	if !scan.Enabled {
		fmt.Println("Recovery:      off (local_block_recovery: false); NetRiser only reports")
	}
	if len(scan.Candidates) == 0 {
		fmt.Println("Would disable: nothing")
	} else {
		fmt.Println("Would disable:")
		for _, b := range scan.Candidates {
			start := netengine.StartName(b.Start)
			if b.Unix() && b.Kind != netengine.KindUnit {
				start = "-"
			}
			fmt.Printf("  %-22s %-9s %-9s %s\n", b.Name, b.KindLabel(), start, b.Reason)
			if !b.Unix() {
				signer := b.Sig.Signer
				if signer == "" {
					signer = "unsigned"
				}
				if !b.Sig.Valid && b.Sig.Status != "" {
					signer += ", " + b.Sig.Status
				}
				fmt.Printf("  %-22s signer: %s\n", "", signer)
			}
			if b.Image != "" && !strings.HasPrefix(b.Image, "sha256:") {
				fmt.Printf("  %-22s image:  %s\n", "", b.Image)
			}
			if b.Held != "" {
				fmt.Printf("  %-22s held:   automatic recovery leaves it: %s (nr blockers disable undoes it)\n", "", b.Held)
			}
		}
	}
	if len(scan.FirewallChanged) > 0 {
		fmt.Printf("Rules changed: %s since the snapshot; nothing is blocked, so they are left alone\n", strings.Join(scan.FirewallChanged, ", "))
	}
	for _, a := range scan.Accepted {
		fmt.Printf("Accepted:      %s since %s, kept as deliberate: %s\n", a.Name, a.At.Local().Format("2006-01-02 15:04"), a.Reason)
	}
	for _, d := range scan.Diverged {
		fmt.Printf("FIREWALL DIFFERS: %s was replaced by NetRiser on %s; the live rules differ from the saved configuration", d.Name, d.At.Local().Format("2006-01-02 15:04"))
		if len(d.Frontends) > 0 {
			fmt.Printf(" (%s)", strings.Join(d.Frontends, "; "))
		}
		fmt.Printf(". Put them back: nr blockers restore %s\n", d.Name)
	}
	if len(scan.Disabled) > 0 {
		fmt.Println("Disabled by NetRiser (undo: nr blockers restore all):")
		for _, d := range scan.Disabled {
			if runtime.GOOS == "windows" {
				fmt.Printf("  %-22s was %-9s since %s  %s\n", d.Name, netengine.StartName(d.PreviousStart), d.DisabledAt.Local().Format("2006-01-02 15:04"), d.Reason)
			} else {
				fmt.Printf("  %-22s since %s  %s\n", d.Name, d.DisabledAt.Local().Format("2006-01-02 15:04"), d.Reason)
			}
		}
	}
}

func restartHint() string {
	if runtime.GOOS == "windows" {
		return "shutdown /r /t 0"
	}
	return "sudo shutdown -r now"
}

// confirm asks a yes/no question on the terminal; Enter means yes. asked is
// false when there is no terminal.
func confirm(question string) (ok, asked bool) {
	in, out, closeTerminal, has := setup.Terminal()
	defer closeTerminal()
	if !has {
		return false, false
	}
	fmt.Fprint(out, question)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return false, true
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "", "y", "yes":
		return true, true
	}
	return false, true
}

func acquireLockRetry(path string) (watchdog.FileLock, error) {
	var lastErr error
	for i := 0; i < 30; i++ {
		lock, err := watchdog.AcquireLock(path)
		if err == nil {
			return lock, nil
		}
		lastErr = err
		if !errors.Is(err, watchdog.ErrAlreadyRunning) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	return nil, lastErr
}
