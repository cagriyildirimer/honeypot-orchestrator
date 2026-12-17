package tcp

import (
	"testing"

	"honeypot-orchestrator/backend/internal/services"
)

func TestCredentialPolicy(t *testing.T) {
	p := services.NewCredentialPolicy("seed-a", true, map[string]string{"root": "Weak#1"})
	if d := p.Check("root", "Weak#1"); !d.Accepted || d.Reason != "weak" {
		t.Fatalf("weak cred: %+v", d)
	}
	// The old tell: any password on a retry. It must fail every time.
	for i := 0; i < 3; i++ {
		if p.Check("root", "random-guess").Accepted {
			t.Fatal("unknown password accepted")
		}
	}
	bc, ok := p.Breadcrumb("deploy")
	if !ok || len(bc.Password) < 8 {
		t.Fatalf("breadcrumb: %+v", bc)
	}
	if d := p.Check("deploy", bc.Password); !d.Accepted || d.Reason != "breadcrumb" || d.Breadcrumb == nil {
		t.Fatalf("breadcrumb login: %+v", d)
	}
	// Stable for a seed, different across seeds.
	again, _ := services.NewCredentialPolicy("seed-a", false, nil).Breadcrumb("deploy")
	other, _ := services.NewCredentialPolicy("seed-b", false, nil).Breadcrumb("deploy")
	if again.Password != bc.Password || other.Password == bc.Password {
		t.Fatalf("derivation not stable/seeded: %q %q %q", bc.Password, again.Password, other.Password)
	}
	strict := services.NewCredentialPolicy("seed-a", false, map[string]string{"root": "Weak#1"})
	if strict.Check("root", "Weak#1").Accepted || !strict.Check("deploy", bc.Password).Accepted {
		t.Fatal("breadcrumb-only mode wrong")
	}
}

func TestLdapBindUser(t *testing.T) {
	for in, want := range map[string]string{"cn=deploy,dc=corp,dc=local": "deploy", "deploy@corp.local": "deploy", `CORP\deploy`: "deploy", "deploy": "deploy"} {
		if got := ldapBindUser(in); got != want {
			t.Errorf("ldapBindUser(%q) = %q", in, got)
		}
	}
}
