//go:build windows

package main

import (
	"errors"
	"fmt"
	"time"
)

// m.mu orders changes to process ownership, user preferences and WFP. Never
// accept paths, adapter IDs or server exceptions from /killswitch requests.
func (m *CoreManager) applyKillSwitch(req killSwitchRequest, enable bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.killSwitch == nil {
		return errors.New("Kill Switch unavailable")
	}
	if m.scope.StrictServer != nil && (!enable || req.AllowLan) {
		return errors.New("disconnect strict privacy before changing protection")
	}
	if !enable {
		m.killSwitch.Disable(func(s string) { m.AddLog("KILLSWITCH", s) })
		m.bootstrapDNS = nil
		m.protectionVerified = false
		return nil
	}
	previous, wasEnabled := m.scope, m.killSwitch.IsEnabled()
	m.scope.AllowLan = req.AllowLan
	m.scope.BootstrapDns = append([]string(nil), req.BootstrapDns...)
	if err := m.installScopeLocked(); err != nil {
		m.scope = previous
		if !wasEnabled {
			m.killSwitch.Disable(nil)
		} else if restore := m.installScopeLocked(); restore != nil {
			m.AddLog("KILLSWITCH", "Could not confirm previous policy: "+restore.Error())
		}
		return err
	}
	m.bootstrapDNS = m.scope.BootstrapDns
	return nil
}

func (m *CoreManager) bindScopeLocked(tun string) error {
	m.scope.TunInterface = tun
	if m.killSwitch == nil || !m.killSwitch.IsEnabled() {
		if m.scope.StrictServer != nil {
			return errors.New("strict privacy requires active WFP")
		}
		return nil
	}
	m.scope.AllowLan = m.scope.StrictServer == nil && m.killSwitch.Status().AllowLan
	return m.installScopeLocked()
}

func (m *CoreManager) installScopeLocked() error {
	m.protectionVerified = false
	if err := m.killSwitch.Enable(m.scope, func(s string) { m.AddLog("KILLSWITCH", s) }); err != nil {
		return err
	}
	if !m.killSwitch.verified(m.scope.TunInterface) {
		return errors.New("Windows did not confirm the expected WFP filters or tunnel interface")
	}
	m.protectionVerified = m.scope.TunInterface != ""
	return nil
}

// Remove launch-only exceptions on stop, cancellation, crash or failed start.
// Keep the existing block filters installed throughout the atomic replacement.
func (m *CoreManager) clearScopeLocked() {
	old := m.scope
	m.scope = KillSwitchConfig{}
	m.protectionVerified = false
	if len(old.CorePaths) == 0 && len(old.ServerEndpoints) == 0 && old.TunInterface == "" {
		return
	}
	if err := m.bindScopeLocked(""); err != nil {
		// A failed transaction leaves the previous filters in force.
		// Retry once without ever disabling the deny rules.
		if retry := m.bindScopeLocked(""); retry != nil {
			m.AddLog("KILLSWITCH", "Could not revoke WFP exceptions: "+retry.Error())
		}
	}
}

// Validate inside the service even while the GUI is in the tray. A route
// transition has one retry, missing protection has no grace period.
func (m *CoreManager) watchNative(run uint64, done <-chan struct{}, dual, protected bool) {
	stopNotices := subscribeNativeChanges()
	defer stopNotices()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	missed := false
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			routeErr := verifyNativeRouteFamily(dual)
			if !m.inspectNative(run, protected, missed, routeErr) {
				return
			}
			missed = routeErr != nil
		}
	}
}

// A stale tick that raced with a server switch must not stop the next run.
func (m *CoreManager) inspectNative(run uint64, protected, missed bool, routeErr error) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runID != run || m.nativeSession == "" {
		return false
	}
	err := m.checkProtectionLocked(protected)
	routeFailure := err == nil && missed && routeErr != nil
	if err == nil && missed {
		err = routeErr
	}
	if err != nil {
		m.lastError = fmt.Sprintf("Xray Native TUN: %v", err)
		session := m.nativeSession
		m.stopProcessesLocked()
		if routeFailure {
			m.recoverableSession = session
		}
		m.AddLog("SERVICE", m.lastError)
		return false
	}
	return true
}

func (m *CoreManager) checkProtectionLocked(required bool) error {
	if !required {
		return nil
	}
	if m.killSwitch == nil || !m.killSwitch.IsEnabled() {
		return errors.New("Kill Switch stopped")
	}
	if !m.killSwitch.verified(m.activeTunName) {
		m.protectionVerified = false
		return errors.New("Kill Switch verification failed")
	}
	return nil
}
