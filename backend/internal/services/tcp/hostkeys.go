package tcp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"golang.org/x/crypto/ssh"
)

// SSH host keys. A real server keeps its keys for years; a decoy whose key
// changes on every restart trips "REMOTE HOST IDENTIFICATION HAS CHANGED"
// for returning visitors and is an easy honeypot tell. Keys are kept under
// HONEYPOT_STATE_DIR/ssh (one set per decoy service) and, like OpenSSH on
// Ubuntu, there are three: RSA 3072, ECDSA P-256 and Ed25519.

var (
	hostKeyMu    sync.Mutex
	hostKeyCache = map[string][]ssh.Signer{}
	safeKeyName  = regexp.MustCompile(`[^A-Za-z0-9_.-]`)
)

func stateDir() string {
	if d := os.Getenv("HONEYPOT_STATE_DIR"); d != "" {
		return d
	}
	return "/app/state"
}

// sshHostKeys returns the persistent host keys of a decoy service.
func sshHostKeys(service string) ([]ssh.Signer, error) {
	hostKeyMu.Lock()
	defer hostKeyMu.Unlock()
	if s, ok := hostKeyCache[service]; ok {
		return s, nil
	}
	dir := filepath.Join(stateDir(), "ssh")
	persist := os.MkdirAll(dir, 0700) == nil
	var signers []ssh.Signer
	for _, kind := range []string{"rsa", "ecdsa", "ed25519"} {
		path := filepath.Join(dir, safeKeyName.ReplaceAllString(service, "_")+"_"+kind+".pem")
		key, err := loadHostKey(path)
		if err != nil {
			if key, err = generateHostKey(kind); err != nil {
				return nil, err
			}
			if persist {
				if werr := saveHostKey(path, key); werr != nil {
					log.Printf("[SSH] host key not persisted (%v); it will change on restart\n", werr)
				}
			}
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			return nil, err
		}
		signers = append(signers, signer)
	}
	hostKeyCache[service] = signers
	return signers, nil
}

func loadHostKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: not PEM", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: not a signing key", path)
	}
	return s, nil
}

func generateHostKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "ecdsa":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
}

func saveHostKey(path string, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
