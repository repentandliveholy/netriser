//go:build linux || darwin

package netengine

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// lockProbe serializes self-probes between processes: each creates and
// removes the same virtual pair. It waits up to 15 seconds (or the context)
// and then goes ahead. It returns the unlock function.
func lockProbe(ctx context.Context) func() {
	var f *os.File
	for _, dir := range []string{"/run", "/var/run"} {
		var err error
		if f, err = os.OpenFile(dir+"/netriser-probe.lock", os.O_CREATE|os.O_RDWR, 0600); err == nil {
			break
		}
	}
	if f == nil {
		return func() {}
	}
	end := time.Now().Add(15 * time.Second)
	for {
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				f.Close()
			}
		}
		if time.Now().After(end) || ctx.Err() != nil {
			f.Close()
			return func() {}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// interfaceMAC returns a function reading the current MAC of an interface.
func interfaceMAC(name string) func() net.HardwareAddr {
	return func() net.HardwareAddr {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			return nil
		}
		return ifc.HardwareAddr
	}
}

// randomMAC returns a locally administered unicast MAC address.
func randomMAC() net.HardwareAddr {
	m := make(net.HardwareAddr, 6)
	_, _ = rand.Read(m)
	m[0] = (m[0] | 0x02) &^ 0x01
	return m
}
