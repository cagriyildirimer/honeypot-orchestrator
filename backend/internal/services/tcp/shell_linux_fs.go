package tcp

import (
	"fmt"
	"hash/fnv"
	"strings"
	"sync"
	"time"

	"honeypot-orchestrator/backend/internal/services"
)

// linuxPersona is what the emulated Ubuntu host claims to be. Every command
// that reveals host facts (uname, hostname, ip, /etc/hosts, /proc) reads it
// from here, so the answers agree with each other and with the SSH banner
// (OpenSSH_8.9p1 Ubuntu-3 ships with Ubuntu 22.04).
type linuxPersona struct {
	Hostname string
	IP       string
	Netmask  string
	Gateway  string
	MAC      string
	Kernel   string // uname -r
	KernVer  string // uname -v
	CPUs     int
	MemKB    int
	Boot     time.Time
	Built    time.Time // mtime of the installed system files
}

func newLinuxPersona(hostname string) linuxPersona {
	if hostname == "" {
		hostname = "ubuntu-srv"
	}
	// Uptime that does not reset when the daemon restarts: boot is pinned
	// to a weekly slot derived from the hostname.
	h := fnv.New32a()
	_, _ = h.Write([]byte(hostname))
	seed := time.Duration(h.Sum32()%(6*24*3600)) * time.Second
	week := time.Now().UTC().Truncate(7 * 24 * time.Hour)
	boot := week.Add(-seed - 3*24*time.Hour)
	return linuxPersona{
		Hostname: hostname,
		IP:       "192.168.1.240",
		Netmask:  "255.255.255.0",
		Gateway:  "192.168.1.1",
		MAC:      "00:15:5d:00:1a:2b",
		Kernel:   "5.15.0-88-generic",
		KernVer:  "#98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023",
		CPUs:     2,
		MemKB:    4005420,
		Boot:     boot,
		Built:    time.Date(2023, 10, 18, 9, 41, 12, 0, time.UTC),
	}
}

var (
	linuxBaseMu    sync.Mutex
	linuxBaseCache = map[string]vfsBase{}
)

// linuxBaseFS returns the shared read-only tree for a persona.
func linuxBaseFS(p linuxPersona) vfsBase {
	linuxBaseMu.Lock()
	defer linuxBaseMu.Unlock()
	// The planted credentials are part of the tree, so the cache key
	// includes them (the policy is installed at startup, after init).
	key := p.Hostname
	for _, bc := range services.Credentials().Breadcrumbs() {
		key += "|" + bc.Password
	}
	if b, ok := linuxBaseCache[key]; ok {
		return b
	}
	b := buildLinuxBaseFS(p)
	plantBreadcrumbs(b, p)
	linuxBaseCache[key] = b
	return b
}

// linuxBinaries are the commands `which` finds and `ls /usr/bin` lists.
var linuxBinaries = []string{
	"apt", "apt-get", "awk", "base64", "bash", "busybox", "cat", "chattr", "chmod", "chown", "cp", "crontab",
	"curl", "cut", "date", "df", "dmesg", "du", "echo", "env", "free", "grep", "gzip", "head",
	"hostname", "id", "ip", "kill", "last", "less", "ln", "ls", "lsb_release", "lscpu", "mkdir",
	"mv", "nano", "nc", "netstat", "nohup", "nproc", "passwd", "perl", "ping", "pkill", "ps",
	"python3", "rm", "scp", "sed", "sh", "sleep", "sort", "ss", "ssh", "stty", "sudo", "systemctl",
	"tail", "tar", "top", "touch", "tty", "uname", "uniq", "uptime", "vi", "vim", "w", "wc", "wget",
	"which", "who", "whoami", "xargs",
}

func buildLinuxBaseFS(p linuxPersona) vfsBase {
	b := newVFSBuilder(p.Built)
	for _, d := range []string{"/bin", "/boot", "/dev", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt",
		"/proc", "/run", "/sbin", "/srv", "/sys", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/bin",
		"/usr/share", "/var/backups", "/var/cache", "/var/lib", "/var/mail", "/var/spool/cron/crontabs",
		"/var/www/html", "/etc/ssh", "/etc/cron.d", "/etc/systemd/system", "/root/.ssh", "/root/.cache",
		"/home/ubuntu/.ssh"} {
		b.dir(d, 0755, "root")
	}
	b.dir("/tmp", 01777, "root")
	b.dir("/var/tmp", 01777, "root")
	b.dir("/dev/shm", 01777, "root")
	b.dir("/var/log", 0775, "root")
	b.dir("/root", 0700, "root")
	b.dir("/home/ubuntu", 0750, "ubuntu")

	for _, bin := range linuxBinaries {
		b.file("/usr/bin/"+bin, 0755, "root", string(elfStub(bin)))
	}

	b.file("/etc/hostname", 0644, "root", p.Hostname+"\n")
	b.file("/etc/hosts", 0644, "root", fmt.Sprintf("127.0.0.1 localhost\n127.0.1.1 %s\n%s %s\n\n# The following lines are desirable for IPv6 capable hosts\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n", p.Hostname, p.IP, p.Hostname))
	b.file("/etc/resolv.conf", 0644, "root", "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n# Do not edit.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n")
	b.file("/etc/os-release", 0644, "root", "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"\nSUPPORT_URL=\"https://help.ubuntu.com/\"\nBUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\nPRIVACY_POLICY_URL=\"https://www.ubuntu.com/legal/terms-and-policies/privacy-policy\"\nUBUNTU_CODENAME=jammy\n")
	b.file("/etc/lsb-release", 0644, "root", "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION=\"Ubuntu 22.04.3 LTS\"\n")
	b.file("/etc/issue", 0644, "root", "Ubuntu 22.04.3 LTS \\n \\l\n\n")
	b.file("/etc/debian_version", 0644, "root", "bookworm/sid\n")
	b.file("/etc/shells", 0644, "root", "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n/usr/bin/tmux\n/usr/bin/screen\n")
	b.file("/etc/passwd", 0644, "root", linuxPasswd)
	b.file("/etc/group", 0644, "root", linuxGroup)
	b.file("/etc/shadow", 0640, "root", linuxShadow)
	b.file("/etc/crontab", 0644, "root", "# /etc/crontab: system-wide crontab\nSHELL=/bin/sh\n# You can also override PATH, but by default, newer versions inherit it from the environment\n#PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n#\n")
	b.file("/etc/ssh/sshd_config", 0644, "root", "Include /etc/ssh/sshd_config.d/*.conf\n\n#Port 22\n#PermitRootLogin prohibit-password\nPermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n")
	b.file("/etc/timezone", 0644, "root", "Etc/UTC\n")

	b.file("/root/.bashrc", 0644, "root", linuxBashrc)
	b.file("/root/.profile", 0644, "root", "# ~/.profile: executed by Bourne-compatible login shells.\n\nif [ \"$BASH\" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n  fi\nfi\n\nmesg n 2> /dev/null || true\n")
	b.file("/root/.ssh/authorized_keys", 0600, "root", "")
	b.file("/home/ubuntu/.bashrc", 0644, "ubuntu", linuxBashrc)
	b.file("/home/ubuntu/.profile", 0644, "ubuntu", "# ~/.profile: executed by the command interpreter for login shells.\n")
	b.file("/home/ubuntu/.ssh/authorized_keys", 0600, "ubuntu", "")

	b.file("/var/www/html/index.html", 0644, "root", "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n</body>\n</html>\n")
	b.file("/var/log/auth.log", 0640, "syslog", "")
	b.file("/var/log/syslog", 0640, "syslog", "")
	b.file("/var/log/dpkg.log", 0644, "root", "")

	b.file("/proc/version", 0444, "root", fmt.Sprintf("Linux version %s (buildd@lcy02-amd64-007) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) %s\n", p.Kernel, p.KernVer))
	b.file("/proc/cpuinfo", 0444, "root", linuxCPUInfo(p.CPUs))
	b.file("/proc/meminfo", 0444, "root", fmt.Sprintf("MemTotal:        %d kB\nMemFree:          %d kB\nMemAvailable:    %d kB\nBuffers:           62940 kB\nCached:          1543208 kB\nSwapCached:            0 kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB\n", p.MemKB, p.MemKB/5, p.MemKB*7/10))
	b.file("/proc/loadavg", 0444, "root", "0.08 0.03 0.01 1/187 1442\n")
	b.file("/proc/mounts", 0444, "root", "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n/dev/sda2 / ext4 rw,relatime 0 0\ntmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=400544k,mode=755 0 0\n")
	b.file("/dev/null", 0666, "root", "")
	return b.tree
}

// plantBreadcrumbs writes the bait that carries the planted credentials:
// shell history pointing at the app server, the web app's .env and an
// admin's notes. Reading them is ordinary recon; reusing what is in them
// shows up as breadcrumb_used on whichever decoy it is tried against.
func plantBreadcrumbs(tree vfsBase, p linuxPersona) {
	b := &vfsBuilder{tree: tree, mtime: p.Built}
	cred := func(user string) services.Breadcrumb {
		bc, _ := services.Credentials().Breadcrumb(user)
		return bc
	}
	deploy, backup, dba := cred("deploy"), cred("svc_backup"), cred("dbadmin")
	b.file("/root/.bash_history", 0600, "root", fmt.Sprintf(`apt update
apt upgrade -y
systemctl status nginx
vim /etc/nginx/sites-available/default
systemctl reload nginx
df -h
sshpass -p '%s' ssh %s@%s
scp /var/backups/www-$(date +%%F).tar.gz %s@%s:/srv/backups/
cat /var/www/html/.env
mysql -h %s -u %s -p
exit
`, deploy.Password, deploy.Username, deploy.Host, deploy.Username, deploy.Host, dba.Host, dba.Username))
	b.file("/var/www/html/.env", 0640, "www-data", fmt.Sprintf(`APP_NAME=intranet
APP_ENV=production
APP_DEBUG=false
APP_URL=http://%s

DB_CONNECTION=mysql
DB_HOST=%s
DB_PORT=3306
DB_DATABASE=intranet
DB_USERNAME=%s
DB_PASSWORD=%s

BACKUP_SSH_HOST=%s
`, p.Hostname, dba.Host, backup.Username, backup.Password, backup.Host))
	b.file("/home/ubuntu/notes.txt", 0600, "ubuntu", fmt.Sprintf(`db server %s
  admin: %s / %s
  (rotate after migration!)

app server %s - deploy user, key auth broken, password in root history
`, dba.Host, dba.Username, dba.Password, deploy.Host))
}

func linuxCPUInfo(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz\nstepping\t: 7\ncpu MHz\t\t: 2999.998\ncache size\t: 36608 KB\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\nfpu\t\t: yes\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch avx2 smep bmi2 erms avx512f avx512dq avx512cd avx512bw avx512vl\nbogomips\t: 5999.99\naddress sizes\t: 46 bits physical, 48 bits virtual\n\n", i, n, i, n)
	}
	return sb.String()
}

const linuxPasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:102:105::/nonexistent:/usr/sbin/nologin
systemd-timesync:x:103:106:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin
syslog:x:104:111::/home/syslog:/usr/sbin/nologin
_apt:x:105:65534::/nonexistent:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
deploy:x:1001:1001:,,,:/home/deploy:/bin/bash
dbadmin:x:1002:1002:,,,:/home/dbadmin:/bin/bash
svc_backup:x:998:998::/var/backups:/bin/bash
`

const linuxGroup = `root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:syslog,ubuntu
tty:x:5:
disk:x:6:
sudo:x:27:ubuntu
www-data:x:33:
users:x:100:
nogroup:x:65534:
syslog:x:111:
ubuntu:x:1000:
deploy:x:1001:
dbadmin:x:1002:
svc_backup:x:998:
`

const linuxShadow = `root:$6$Wq5ZvK2m$J0c8yQ8rWmHqzQ3l2W9n2b1o7R4Nn0vB2sC5iKpXo3m1T9cE7fZy6uLhGdA8wS0qVxJ4rN2pY5tK1eH3oU6:19650:0:99999:7:::
daemon:*:19478:0:99999:7:::
bin:*:19478:0:99999:7:::
sys:*:19478:0:99999:7:::
www-data:*:19478:0:99999:7:::
nobody:*:19478:0:99999:7:::
sshd:*:19478:0:99999:7:::
ubuntu:$6$y3KkL0pR$8hT2nVb5cX1zQ7wE4rY6uI9oP0aS3dF5gH7jK2lM4nB6vC8xZ1qW3eR5tY7uI9oP1aS3dF5gH7jK9lZ0xC2:19650:0:99999:7:::
`

const linuxBashrc = `# ~/.bashrc: executed by bash(1) for non-login shells.

# If not running interactively, don't do anything
[ -z "$PS1" ] && return

HISTCONTROL=ignoredups:ignorespace
HISTSIZE=1000
HISTFILESIZE=2000
shopt -s histappend
shopt -s checkwinsize

PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '

alias ls='ls --color=auto'
alias grep='grep --color=auto'
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
`
