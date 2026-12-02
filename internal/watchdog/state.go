package watchdog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/repentandliveholy/netriser/internal/netengine"
)

const CurrentStateVersion = 1

// ServiceQuarantineRecord tracks a quarantined service, its initial state, and recovery attempts.
type ServiceQuarantineRecord struct {
	Name              string    `json:"name"`
	QuarantinedAt     time.Time `json:"quarantined_at"`
	InitialState      string    `json:"initial_state"`
	Attempts          int       `json:"attempts"`
	NextRetryAfter    time.Time `json:"next_retry_after"`
	ReleaseRetryAfter time.Time `json:"release_retry_after,omitempty"`
	// GaveUp is set after max_restore_attempts restarts that each cut
	// connectivity again; the service is then left stopped.
	GaveUp bool `json:"gave_up,omitempty"`
	// Enforced marks a full-tunnel VPN stopped on a host configured without a
	// full tunnel (full_tunnel: false); it is never restarted automatically.
	Enforced bool `json:"enforced,omitempty"`
}

// WatchdogState represents the consolidated, versioned state of the watchdog.
type WatchdogState struct {
	Version             int                       `json:"version"`
	FailCount           int                       `json:"fail_count"`
	FirstFailedAt       time.Time                 `json:"first_failed_at,omitempty"`
	LastFailedAt        time.Time                 `json:"last_failed_at,omitempty"`
	Baseline            netengine.Baseline        `json:"baseline"`
	QuarantinedServices []ServiceQuarantineRecord `json:"quarantined_services,omitempty"`
	// RebootedInOutage is set by an emergency reboot and cleared when
	// connectivity returns: one reboot per outage. RecoveryPaused is set when
	// the stages after that reboot did not restore access either; NetRiser
	// then only keeps checking.
	RebootedInOutage bool `json:"rebooted_in_outage,omitempty"`
	RecoveryPaused   bool `json:"recovery_paused,omitempty"`
	// ProbesBlocked is set while the internet probes fail but system DNS and
	// the router answer: strong actions are held back until connectivity
	// returns.
	ProbesBlocked bool `json:"probes_blocked,omitempty"`
	// AccessFailCount counts consecutive checks in which the internet worked
	// but no access address answered; AccessActed marks that recovery has
	// acted on this access loss.
	AccessFailCount int  `json:"access_fail_count,omitempty"`
	AccessActed     bool `json:"access_acted,omitempty"`
	// LocalBlockCount counts consecutive checks in which the host could not
	// connect to its own listening access ports; LocalBlockSince is when the
	// first of them ran, LocalBlockActed marks that recovery has acted.
	LocalBlockCount int       `json:"local_block_count,omitempty"`
	LocalBlockSince time.Time `json:"local_block_since,omitempty"`
	LocalBlockActed bool      `json:"local_block_acted,omitempty"`
	// LocalPortsOK lists the access ports that accepted the self-probe at
	// least once (Linux, macOS). A port that never did is filtered by
	// design, not blocked, and is not counted.
	LocalPortsOK []int `json:"local_ports_ok,omitempty"`
	// PortsAdmitted lists the access ports the firewall rules admitted from
	// some source while the host worked. When the rules then change so that
	// one admits no source at all, that is a lockout, not an allowlist.
	PortsAdmitted []int `json:"ports_admitted,omitempty"`
	// DisabledComponents were disabled by local block recovery; nr blockers
	// restore sets them back.
	DisabledComponents []DisabledComponent `json:"disabled_components,omitempty"`
	// LocalBlockRetryAt: firewall changes are held (see firewall_guard.go);
	// the guard looks at them again at this time. LocalBlockHeld is the hold
	// last logged, so it is logged once.
	LocalBlockRetryAt time.Time `json:"local_block_retry_at,omitempty"`
	LocalBlockHeld    string    `json:"local_block_held,omitempty"`
	// AcceptedFirewall are firewall changes recognized as made on purpose
	// (an allowlist): never suspected again while they stay as they are.
	AcceptedFirewall []AcceptedFirewall `json:"accepted_firewall,omitempty"`
	// FirewallDiverged are rulesets NetRiser replaced: the live rules differ
	// from what the firewall tool (ufw, firewalld) shows until the
	// administrator restores or reapplies them.
	FirewallDiverged []FirewallDivergence `json:"firewall_diverged,omitempty"`
	// DivergedRemindedAt: the last log reminder about FirewallDiverged.
	DivergedRemindedAt time.Time `json:"diverged_reminded_at,omitempty"`
}

// AcceptedFirewall is a ruleset or firewall service with the exact content
// (Image) the guard accepted as deliberate.
type AcceptedFirewall struct {
	Name   string    `json:"name"`
	Image  string    `json:"image"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// FirewallDivergence records a ruleset NetRiser loaded (Image: its
// fingerprint afterwards) while a firewall tool keeps its own saved copy.
type FirewallDivergence struct {
	Name      string    `json:"name"`
	Image     string    `json:"image,omitempty"`
	At        time.Time `json:"at"`
	Frontends []string  `json:"frontends,omitempty"`
}

// DisabledComponent is a service or driver disabled by local block recovery.
type DisabledComponent struct {
	Name          string    `json:"name"`
	PreviousStart int       `json:"previous_start"`
	Kernel        bool      `json:"kernel,omitempty"`
	Image         string    `json:"image,omitempty"`
	Reason        string    `json:"reason"`
	DisabledAt    time.Time `json:"disabled_at"`
	// PutBack is the fingerprint of the ruleset NetRiser left in place of a
	// replaced one (rulesets only). When the live rules differ from it, they
	// changed since, and restoring the old copy would overwrite them.
	PutBack string `json:"put_back,omitempty"`
}

type StateManager struct {
	stateDir string
}

func NewStateManager(stateDir string) *StateManager {
	return &StateManager{stateDir: stateDir}
}

func (s *StateManager) stateFile() string {
	return filepath.Join(s.stateDir, "watchdog_state.json")
}

// LoadState reads and parses the versioned state, migrating legacy state files if needed.
func (s *StateManager) LoadState() (*WatchdogState, error) {
	if s.stateDir == "" {
		return &WatchdogState{Version: CurrentStateVersion}, nil
	}

	filePath := s.stateFile()
	data, err := os.ReadFile(filePath)
	if err == nil {
		var state WatchdogState
		if err := json.Unmarshal(data, &state); err != nil {
			// Corrupted state file -> create backup and return clean state
			backup := filePath + fmt.Sprintf(".corrupt.%d", time.Now().Unix())
			_ = os.Rename(filePath, backup)
			return &WatchdogState{Version: CurrentStateVersion}, fmt.Errorf("corrupted state file (backed up to %s): %w", backup, err)
		}
		return &state, nil
	}

	if os.IsNotExist(err) {
		// Migrate legacy files if present
		return s.migrateLegacyState()
	}

	return nil, err
}

// LoadStateReadOnly reads the state strictly without creating directories, writing backups, or saving migrations.
func (s *StateManager) LoadStateReadOnly() (*WatchdogState, error) {
	if s.stateDir == "" {
		return &WatchdogState{Version: CurrentStateVersion}, nil
	}

	filePath := s.stateFile()
	data, err := os.ReadFile(filePath)
	if err == nil {
		var state WatchdogState
		if err := json.Unmarshal(data, &state); err != nil {
			return &WatchdogState{Version: CurrentStateVersion}, fmt.Errorf("corrupted state file: %w", err)
		}
		return &state, nil
	}

	if os.IsNotExist(err) {
		// Read legacy files in memory without saving or mutating disk
		state := &WatchdogState{Version: CurrentStateVersion}
		if data, rErr := os.ReadFile(filepath.Join(s.stateDir, "fail_count")); rErr == nil {
			if val, pErr := strconv.Atoi(strings.TrimSpace(string(data))); pErr == nil && val >= 0 {
				state.FailCount = val
			}
		}
		if b, rErr := netengine.LoadSavedBaseline(s.stateDir); rErr == nil && b.IsValid() {
			state.Baseline = b
		}
		return state, nil
	}

	return nil, err
}

func (s *StateManager) migrateLegacyState() (*WatchdogState, error) {
	state := &WatchdogState{Version: CurrentStateVersion}

	// 1. Legacy fail_count
	if data, err := os.ReadFile(filepath.Join(s.stateDir, "fail_count")); err == nil {
		if val, pErr := strconv.Atoi(strings.TrimSpace(string(data))); pErr == nil && val >= 0 {
			state.FailCount = val
		}
	}

	// 2. Legacy baseline.json
	if b, err := netengine.LoadSavedBaseline(s.stateDir); err == nil && b.IsValid() {
		state.Baseline = b
	}

	// 3. Legacy quarantined_services
	if data, err := os.ReadFile(filepath.Join(s.stateDir, "quarantined_services")); err == nil {
		words := strings.Fields(string(data))
		retryAfter := time.Time{}
		if rData, rErr := os.ReadFile(filepath.Join(s.stateDir, "quarantine_retry_after")); rErr == nil {
			if sec, sErr := strconv.ParseInt(strings.TrimSpace(string(rData)), 10, 64); sErr == nil {
				retryAfter = time.Unix(sec, 0)
			}
		}

		for _, w := range words {
			w = strings.Trim(w, ",:; \t\n\r")
			if w != "" {
				state.QuarantinedServices = append(state.QuarantinedServices, ServiceQuarantineRecord{
					Name:           w,
					QuarantinedAt:  time.Now(),
					InitialState:   "active",
					Attempts:       1,
					NextRetryAfter: retryAfter,
				})
			}
		}
	}

	// Save migrated consolidated state
	_ = s.SaveState(state)
	return state, nil
}

// SaveState atomically writes the state using a temp file and rename.
func (s *StateManager) SaveState(state *WatchdogState) error {
	if s.stateDir == "" {
		return nil
	}
	if err := os.MkdirAll(s.stateDir, 0750); err != nil {
		return fmt.Errorf("failed to create state dir: %w", err)
	}

	state.Version = CurrentStateVersion
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	target := s.stateFile()
	tmpFile := fmt.Sprintf("%s.tmp.%d", target, time.Now().UnixNano())

	if err := os.WriteFile(tmpFile, data, 0640); err != nil {
		_ = os.Remove(tmpFile)
		return fmt.Errorf("failed to write temp state file: %w", err)
	}

	// Atomic replace
	if err := os.Rename(tmpFile, target); err != nil {
		_ = os.Remove(tmpFile)
		return fmt.Errorf("failed to atomic replace state file: %w", err)
	}

	return nil
}
