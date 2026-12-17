package services

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"sync"
)

// Login policy for every decoy that asks for a password.
//
// The old rule ("any password works on the second try") let every bot in
// and was a known honeypot tell: try a random password twice and you are
// in. The policy here behaves like a real host: a fixed set of credentials
// works, every time, on every service, and anything else fails, every time.
//
//   - Breadcrumbs are credentials planted inside the decoys (shell history,
//     config files, FTP backups). Nobody can guess them, so a login with one
//     means someone read our bait and came back with it: a person, usually
//     moving laterally. They always work and are flagged.
//   - Weak credentials are a short, deliberate list an opportunistic human
//     might guess. HONEYPOT_LOGIN_POLICY=breadcrumb turns them off, so only
//     breadcrumbs open a session (no bots at all, internal-network mode).
//     HONEYPOT_WEAK_CREDENTIALS="user:pass,user:pass" replaces the list.

// Breadcrumb is a planted credential and where it was planted.
type Breadcrumb struct {
	Username string
	Password string
	Where    string // human-readable bait location
	Host     string // host the bait points at
}

// LoginDecision says whether a credential opens a session, and why.
type LoginDecision struct {
	Accepted   bool
	Reason     string // "breadcrumb", "weak" or ""
	Breadcrumb *Breadcrumb
}

// CredentialPolicy decides logins. It is safe for concurrent use.
type CredentialPolicy struct {
	mu          sync.RWMutex
	allowWeak   bool
	weak        map[string]string // username -> password
	breadcrumbs []Breadcrumb
}

// DefaultWeakCredentials are accepted unless the policy is breadcrumb-only.
// They are deliberately not the first entries of common bot wordlists
// (root/root, root/123456, admin/admin), which keeps most spray-and-pray
// bots out while a person trying a few plausible passwords can get in.
var DefaultWeakCredentials = map[string]string{
	"root":   "P@ssw0rd2023",
	"ubuntu": "ubuntu@123",
	"admin":  "Admin@2023",
}

// breadcrumbSlots are the planted accounts; passwords derive from the seed.
var breadcrumbSlots = []Breadcrumb{
	{Username: "deploy", Where: "/root/.bash_history (sshpass to the app server)", Host: "192.168.1.31"},
	{Username: "svc_backup", Where: "/var/www/html/.env and FTP backup config", Host: "192.168.1.240"},
	{Username: "dbadmin", Where: "/home/ubuntu/notes.txt (database admin)", Host: "192.168.1.35"},
}

// NewCredentialPolicy derives breadcrumb passwords from seed (keep it
// stable across restarts and nodes, or planted bait stops matching).
func NewCredentialPolicy(seed string, allowWeak bool, weak map[string]string) *CredentialPolicy {
	p := &CredentialPolicy{allowWeak: allowWeak, weak: map[string]string{}}
	for k, v := range weak {
		p.weak[k] = v
	}
	for _, b := range breadcrumbSlots {
		b.Password = derivePassword(seed, b.Username)
		p.breadcrumbs = append(p.breadcrumbs, b)
	}
	return p
}

// derivePassword makes a plausible human-made password: Word + digits + symbol.
func derivePassword(seed, user string) string {
	m := hmac.New(sha256.New, []byte(seed))
	m.Write([]byte("breadcrumb:" + user))
	sum := m.Sum(nil)
	words := []string{"Summer", "Winter", "Falcon", "Orion", "Copper", "Harbor", "Maple", "Atlas", "Nova", "Cedar", "Delta", "Granite"}
	symbols := "!@#$%*"
	return words[int(sum[0])%len(words)] + hex.EncodeToString(sum[1:3])[:3] + string(symbols[int(sum[3])%len(symbols)]) + strings.ToUpper(hex.EncodeToString(sum[4:5]))
}

// Check decides one login attempt.
func (p *CredentialPolicy) Check(username, password string) LoginDecision {
	if p == nil || username == "" || password == "" {
		return LoginDecision{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for i := range p.breadcrumbs {
		b := p.breadcrumbs[i]
		if hmac.Equal([]byte(b.Username), []byte(username)) && hmac.Equal([]byte(b.Password), []byte(password)) {
			return LoginDecision{Accepted: true, Reason: "breadcrumb", Breadcrumb: &b}
		}
	}
	if p.allowWeak {
		if want, ok := p.weak[username]; ok && want == password {
			return LoginDecision{Accepted: true, Reason: "weak"}
		}
	}
	return LoginDecision{}
}

// Breadcrumb returns the planted credential for username.
func (p *CredentialPolicy) Breadcrumb(username string) (Breadcrumb, bool) {
	if p == nil {
		return Breadcrumb{}, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, b := range p.breadcrumbs {
		if b.Username == username {
			return b, true
		}
	}
	return Breadcrumb{}, false
}

// Breadcrumbs lists every planted credential.
func (p *CredentialPolicy) Breadcrumbs() []Breadcrumb {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]Breadcrumb(nil), p.breadcrumbs...)
}

var (
	credMu      sync.RWMutex
	credentials = NewCredentialPolicy(randomSeed(), true, DefaultWeakCredentials)
)

// Credentials is the process-wide policy used by the decoys.
func Credentials() *CredentialPolicy {
	credMu.RLock()
	defer credMu.RUnlock()
	return credentials
}

// SetCredentials installs the policy; call before decoys start.
func SetCredentials(p *CredentialPolicy) {
	credMu.Lock()
	credentials = p
	credMu.Unlock()
}

// PolicyFromEnv builds the policy from seed and the HONEYPOT_LOGIN_POLICY /
// HONEYPOT_WEAK_CREDENTIALS environment variables.
func PolicyFromEnv(seed string) *CredentialPolicy {
	allowWeak := !strings.EqualFold(strings.TrimSpace(os.Getenv("HONEYPOT_LOGIN_POLICY")), "breadcrumb")
	weak := DefaultWeakCredentials
	if raw := strings.TrimSpace(os.Getenv("HONEYPOT_WEAK_CREDENTIALS")); raw != "" {
		weak = map[string]string{}
		for _, pair := range strings.Split(raw, ",") {
			if i := strings.IndexByte(pair, ':'); i > 0 && i < len(pair)-1 {
				weak[strings.TrimSpace(pair[:i])] = pair[i+1:]
			}
		}
	}
	return NewCredentialPolicy(seed, allowWeak, weak)
}

func randomSeed() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewBreadcrumbSeed returns a fresh random seed for first-time setup.
func NewBreadcrumbSeed() string { return randomSeed() }
