package siem

import "testing"

func TestIsAlert(t *testing.T) {
	for _, e := range []string{"login_success", "ssh_command", "telnet_command", "captured_payload",
		"breadcrumb_used", "sandbox_started", "sandbox_fs_changes", "egress_blocked"} {
		if !IsAlert(e) {
			t.Errorf("%s should be an alert", e)
		}
	}
	for _, e := range []string{"connection", "client_disconnected", "service_started", "smb_negotiate", "firewall_ready", ""} {
		if IsAlert(e) {
			t.Errorf("%s should not be an alert", e)
		}
	}
}
