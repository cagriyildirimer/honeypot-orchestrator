package tcp

import (
	"fmt"
	"strings"

	"honeypot-orchestrator/backend/internal/services"
)

// checkLogin applies the shared credential policy to one password attempt
// and logs it: login_attempt always, breadcrumb_used when the password is
// one we planted (the strongest signal that a person is at the keyboard).
func checkLogin(b *services.BaseTCPService, service, profile, srcIP string, srcPort int, username, password string) services.LoginDecision {
	d := services.Credentials().Check(username, password)
	outcome := "Access Denied"
	if d.Accepted {
		outcome = "Accepted"
	}
	fields := map[string]interface{}{
		"src_ip":   srcIP,
		"src_port": srcPort,
		"profile":  profile,
		"username": username,
		"password": password,
		"accepted": d.Accepted,
		"summary":  fmt.Sprintf("%s login attempt for username='%s' password='%s' (%s)", service, username, password, outcome),
	}
	if d.Reason != "" {
		fields["accept_reason"] = d.Reason
	}
	b.LogEvent("login_attempt", fields)
	if d.Breadcrumb != nil {
		logBreadcrumbUse(b, service, profile, srcIP, srcPort, *d.Breadcrumb)
	}
	return d
}

// noteBreadcrumb flags a planted credential seen by a decoy that never
// accepts logins (MSSQL, LDAP), so the use is still visible.
func noteBreadcrumb(b *services.BaseTCPService, service, profile, srcIP string, srcPort int, username, password string) {
	if d := services.Credentials().Check(username, password); d.Breadcrumb != nil {
		logBreadcrumbUse(b, service, profile, srcIP, srcPort, *d.Breadcrumb)
	}
}

func logBreadcrumbUse(b *services.BaseTCPService, service, profile, srcIP string, srcPort int, bc services.Breadcrumb) {
	b.LogEvent("breadcrumb_used", map[string]interface{}{
		"src_ip":      srcIP,
		"src_port":    srcPort,
		"profile":     profile,
		"username":    bc.Username,
		"bait":        bc.Where,
		"bait_target": bc.Host,
		"summary":     fmt.Sprintf("Planted credential for '%s' used on %s (bait: %s)", bc.Username, service, bc.Where),
	})
}

// ldapBindUser reduces a bind DN or UPN ("cn=deploy,dc=corp", "deploy@corp",
// "CORP\\deploy") to the bare account name.
func ldapBindUser(dn string) string {
	u := dn
	if i := strings.IndexByte(u, ','); i >= 0 {
		u = u[:i]
	}
	if i := strings.IndexByte(u, '='); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.IndexByte(u, '@'); i >= 0 {
		u = u[:i]
	}
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		u = u[i+1:]
	}
	return strings.TrimSpace(u)
}
