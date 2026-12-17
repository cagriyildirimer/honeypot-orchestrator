package tcp

import (
	"fmt"
	"path"
	"strings"
	"time"

	"honeypot-orchestrator/backend/internal/services"
)

type ftpFile struct {
	name    string
	content string
	mtime   time.Time
	bait    bool // carries a planted credential
}

// ftpFiles is the FTP home directory. backup.conf carries the svc_backup
// breadcrumb; its use anywhere else is logged as breadcrumb_used.
func ftpFiles() []ftpFile {
	bc, _ := services.Credentials().Breadcrumb("svc_backup")
	return []ftpFile{
		{name: "backup.conf", bait: true, mtime: time.Date(2023, 11, 2, 3, 15, 0, 0, time.UTC), content: fmt.Sprintf(
			"# nightly rsync to backup host\r\nBACKUP_HOST=%s\r\nBACKUP_USER=%s\r\nBACKUP_PASS=%s\r\nBACKUP_PATHS=\"/var/www /etc/nginx /root\"\r\nRETENTION_DAYS=14\r\n",
			bc.Host, bc.Username, bc.Password)},
		{name: "notes.txt", mtime: time.Date(2023, 10, 19, 9, 2, 0, 0, time.UTC), content: "- renew TLS cert before Jan\r\n- move backups off this box\r\n- ask Mehmet about the VPN account\r\n"},
		{name: "todo.txt", mtime: time.Date(2023, 10, 20, 16, 40, 0, 0, time.UTC), content: "1. rotate web panel passwords\r\n2. take SQL Server backups\r\n3. close unused ports\r\n"},
	}
}

func ftpLookup(arg string) (ftpFile, bool) {
	name := path.Base(strings.ReplaceAll(strings.TrimSpace(arg), "\\", "/"))
	for _, f := range ftpFiles() {
		if strings.EqualFold(f.name, name) {
			return f, true
		}
	}
	return ftpFile{}, false
}

// ftpListing renders LIST output the way vsftpd does.
func ftpListing() string {
	var sb strings.Builder
	for _, f := range ftpFiles() {
		fmt.Fprintf(&sb, "-rw-r--r--    1 1000     1000     %8d %s %s\r\n", len(f.content), f.mtime.Format("Jan 02  2006"), f.name)
	}
	return sb.String()
}
