package tcp

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LinuxShell emulates an interactive bash on Ubuntu 22.04 over a virtual
// filesystem. Command lines are parsed like bash (quotes, variables,
// substitutions, pipes, chains, redirections), so chained droppers and
// recon one-liners behave as on a real host. Nothing is ever executed on
// the decoy itself; downloads go through the SSRF-guarded capture path and
// what lands in the virtual filesystem is a harmless stub.
type LinuxShell struct {
	P      linuxPersona
	FS     *VFS
	User   string
	Home   string
	Cwd    string
	OldPwd string
	Vars   map[string]string
	Status int
	Exited bool
	// Interactive is true for a PTY login shell (prints "logout" on exit).
	Interactive bool

	SrcIP   string
	SrcPort int
	// LogEvent receives captured_payload / download_attempt events and
	// nested commands (bash -c, scripts, decoded base64 piped to sh).
	LogEvent     func(eventType string, fields map[string]interface{})
	BaseFields   map[string]interface{}
	CommandEvent string // event type for nested commands, e.g. ssh_command

	history []string
	// emit receives each top-level pipeline's output as soon as it ends,
	// keeping stdout and stderr in the order a terminal would show them.
	emit func(stdout, stderr []byte)
	// subErr collects stderr of $(...) substitutions, which bash sends to
	// the terminal rather than into the substituted value.
	subErr []byte
	// baitRead remembers which bait files this session already read.
	baitRead map[string]bool
	// captured: payloads already reported in this session (sha256).
	captured map[string]bool
	// Win is the terminal of an interactive session (nil: 80x24).
	Win     *termInfo
	depth   int
	budget  int
	pid     int
	started time.Time
}

const (
	shMaxDepth    = 6
	shMaxCommands = 400 // simple commands per input line
	shMaxOutput   = 1 << 20
	shHistoryMax  = 500
)

// NewLinuxShell prepares a session for user on the persona, sharing fs.
func NewLinuxShell(p linuxPersona, fs *VFS, user, srcIP string, srcPort int) *LinuxShell {
	if user == "" {
		user = "root"
	}
	home := "/root"
	if user == "svc_backup" {
		home = "/var/backups"
	} else if user != "root" {
		home = "/home/" + user
		if _, ok := fs.Stat(home); !ok {
			_ = fs.Mkdir(home, true, user)
		}
	}
	sh := &LinuxShell{
		P: p, FS: fs, User: user, Home: home, Cwd: home, OldPwd: home,
		SrcIP: srcIP, SrcPort: srcPort,
		Vars:    map[string]string{},
		pid:     1400 + int(time.Now().UnixNano()%600),
		started: time.Now(),
	}
	sh.Vars["HOME"] = home
	sh.Vars["USER"] = user
	sh.Vars["LOGNAME"] = user
	sh.Vars["SHELL"] = "/bin/bash"
	sh.Vars["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"
	sh.Vars["LANG"] = "C.UTF-8"
	sh.Vars["TERM"] = "xterm-256color"
	sh.Vars["HOSTNAME"] = p.Hostname
	sh.Vars["SSH_CLIENT"] = fmt.Sprintf("%s %d 22", srcIP, srcPort)
	sh.Vars["SSH_CONNECTION"] = fmt.Sprintf("%s %d %s 22", srcIP, srcPort, p.IP)
	return sh
}

// Prompt renders PS1 ('\u@\h:\w\$ ').
func (sh *LinuxShell) Prompt() string {
	w := sh.Cwd
	if w == sh.Home {
		w = "~"
	} else if strings.HasPrefix(w, sh.Home+"/") {
		w = "~" + strings.TrimPrefix(w, sh.Home)
	}
	sign := "$"
	if sh.User == "root" {
		sign = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", sh.User, sh.P.Hostname, w, sign)
}

// Run executes one input line and returns what the terminal shows, with
// bare "\n" line endings.
func (sh *LinuxShell) Run(line string) []byte {
	if strings.TrimSpace(line) != "" {
		sh.history = append(sh.history, line)
		if len(sh.history) > shHistoryMax {
			sh.history = sh.history[1:]
		}
	}
	var term bytes.Buffer
	sh.runTop(line, func(o, e []byte) {
		term.Write(e)
		term.Write(o)
	})
	return capOutput(term.Bytes())
}

// RunSplit executes a command line non-interactively (ssh host 'cmd') and
// returns stdout and stderr separately, as sshd delivers them.
func (sh *LinuxShell) RunSplit(line string) (stdout, stderr []byte) {
	var o, e bytes.Buffer
	sh.runTop(line, func(ob, eb []byte) {
		e.Write(eb)
		o.Write(ob)
	})
	return capOutput(o.Bytes()), capOutput(e.Bytes())
}

func (sh *LinuxShell) runTop(line string, emit func(stdout, stderr []byte)) {
	sh.budget = 0
	sh.emit = emit
	defer func() { sh.emit = nil }()
	o, e := sh.runScript(line, nil)
	emit(o, e)
}

func capOutput(b []byte) []byte {
	if len(b) > shMaxOutput {
		return b[:shMaxOutput]
	}
	return b
}

// runScript parses and runs src. stdout and stderr come back separately
// so callers can redirect them; at top level both go to the terminal.
func (sh *LinuxShell) runScript(src string, stdin []byte) (stdout, stderr []byte) {
	if sh.depth > shMaxDepth {
		return nil, []byte("bash: maximum nesting level exceeded\n")
	}
	sh.depth++
	defer func() { sh.depth-- }()

	toks, err := lexShell(src, nil)
	if err != nil {
		sh.Status = 2
		return nil, []byte("bash: " + err.Error() + "\n")
	}
	items, err := parseShell(toks)
	if err != nil {
		sh.Status = 2
		near := "newline"
		for _, t := range toks {
			if t.op != "" {
				near = t.op
			}
		}
		return nil, []byte(fmt.Sprintf("bash: syntax error near unexpected token `%s'\n", near))
	}
	// The outermost script streams through emit; nested ones (bash -c,
	// sourced files, substitutions) return their output to the caller.
	emit := sh.emit
	sh.emit = nil
	defer func() { sh.emit = emit }()
	var out, errb bytes.Buffer
	skip := ""
	for _, it := range items {
		run := true
		switch skip {
		case "&&":
			run = sh.Status == 0
		case "||":
			run = sh.Status != 0
		}
		if run {
			var pe bytes.Buffer
			o := sh.runPipeline(it.pipe, stdin, &pe)
			if emit != nil {
				emit(o, pe.Bytes())
			} else {
				out.Write(o)
				errb.Write(pe.Bytes())
			}
		}
		if sh.Exited || sh.budget > shMaxCommands {
			break
		}
		skip = it.next
	}
	return out.Bytes(), errb.Bytes()
}

// runPipeline returns stdout of the last command; stderr of every stage is
// written to errw (the terminal) unless redirected.
func (sh *LinuxShell) runPipeline(p shPipeline, stdin []byte, errw *bytes.Buffer) []byte {
	in := stdin
	for _, c := range p.cmds {
		out, errOut := sh.runSimple(c, in)
		errw.Write(errOut)
		in = out
	}
	return in
}

var shAssign = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

func (sh *LinuxShell) runSimple(c shCmd, stdin []byte) (stdout, stderr []byte) {
	sh.budget++
	if sh.budget > shMaxCommands {
		return nil, nil
	}
	args := sh.expandWords(c.args)
	redirs := make([]shRedir, len(c.redirs))
	for i, r := range c.redirs {
		redirs[i] = r
		if r.target != "" {
			redirs[i].target = sh.expandWord(r.target).text
		}
	}
	c.redirs = redirs
	if subErr := sh.subErr; len(subErr) > 0 {
		sh.subErr = nil
		defer func() { stderr = append(subErr, stderr...) }()
	}

	// Leading NAME=value words: shell variables (or per-command env).
	n := 0
	for n < len(args) && shAssign.MatchString(args[n]) {
		n++
	}
	if n == len(args) {
		for _, a := range args {
			k := a[:strings.IndexByte(a, '=')]
			sh.Vars[k] = a[len(k)+1:]
		}
		sh.Status = 0
		return sh.applyRedirs(c.redirs, nil, nil, true)
	}
	args = args[n:]

	for _, r := range c.redirs {
		if r.op == "<" {
			data, err := sh.FS.ReadFile(sh.abs(r.target))
			if err != nil {
				sh.Status = 1
				return nil, []byte(fmt.Sprintf("bash: %s: %s\n", r.target, err))
			}
			stdin = data
		}
	}

	out, errOut, status := sh.exec(args, stdin)
	sh.Status = status
	return sh.applyRedirs(c.redirs, out, errOut, false)
}

func (sh *LinuxShell) applyRedirs(redirs []shRedir, out, errOut []byte, assignOnly bool) ([]byte, []byte) {
	for _, r := range redirs {
		switch r.op {
		case ">", ">>", "&>":
			data := out
			if r.op == "&>" {
				data = append(append([]byte(nil), errOut...), out...)
				errOut = nil
			}
			if err := sh.writeTarget(r.target, data, r.op == ">>"); err != nil {
				sh.Status = 1
				return nil, append(errOut, []byte(fmt.Sprintf("bash: %s: %s\n", r.target, err))...)
			}
			out = nil
		case "2>", "2>>":
			if err := sh.writeTarget(r.target, errOut, r.op == "2>>"); err != nil {
				sh.Status = 1
				return out, []byte(fmt.Sprintf("bash: %s: %s\n", r.target, err))
			}
			errOut = nil
		case "2>&1":
			out = append(out, errOut...)
			errOut = nil
		}
	}
	_ = assignOnly
	return out, errOut
}

func (sh *LinuxShell) writeTarget(target string, data []byte, appendTo bool) error {
	p := sh.abs(target)
	if p == "/dev/null" || p == "/dev/stdout" || p == "/dev/stderr" || strings.HasPrefix(p, "/dev/tcp/") || strings.HasPrefix(p, "/proc/") {
		return nil
	}
	return sh.FS.WriteFile(p, data, appendTo, sh.User)
}

// expandWord expands one raw word (quotes, variables, substitutions, ~).
func (sh *LinuxShell) expandWord(raw string) shWord {
	toks, err := lexShell(raw, sh)
	if err != nil || len(toks) == 0 {
		return shWord{}
	}
	return toks[0].word
}

// expandWords expands raw words at run time, then applies pathname
// expansion to unquoted globs.
func (sh *LinuxShell) expandWords(raw []shWord) []string {
	var out []string
	for _, r := range raw {
		w := sh.expandWord(r.text)
		if w.glob {
			if m := sh.glob(w.text); len(m) > 0 {
				out = append(out, m...)
				continue
			}
		}
		out = append(out, w.text)
	}
	return out
}

func (sh *LinuxShell) glob(pattern string) []string {
	dir, base := path.Split(pattern)
	if strings.ContainsAny(dir, "*?") {
		return nil
	}
	lookup := sh.Cwd
	if dir != "" {
		lookup = sh.abs(dir)
	}
	names, err := sh.FS.ReadDir(lookup)
	if err != nil {
		return nil
	}
	var res []string
	for _, n := range names {
		if strings.HasPrefix(n, ".") && !strings.HasPrefix(base, ".") {
			continue
		}
		if ok, _ := path.Match(base, n); ok {
			res = append(res, dir+n)
		}
	}
	return res
}

func (sh *LinuxShell) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return mergedUsr(cleanAbs(p))
	}
	if p == "~" {
		return sh.Home
	}
	return mergedUsr(cleanAbs(sh.Cwd + "/" + p))
}

// shExpander implementation.
func (sh *LinuxShell) lookupVar(name string) string {
	switch name {
	case "?":
		return strconv.Itoa(sh.Status)
	case "$":
		return strconv.Itoa(sh.pid)
	case "#":
		return "0"
	case "0":
		return "-bash"
	case "PWD":
		return sh.Cwd
	case "OLDPWD":
		return sh.OldPwd
	case "RANDOM":
		return strconv.Itoa(int(time.Now().UnixNano() % 32768))
	case "UID", "EUID":
		if sh.User == "root" {
			return "0"
		}
		return "1000"
	}
	return sh.Vars[name]
}

func (sh *LinuxShell) substitute(cmd string) string {
	out, errOut := sh.runScript(cmd, nil)
	if len(sh.subErr) < shMaxOutput {
		sh.subErr = append(sh.subErr, errOut...)
	}
	return string(out)
}

func (sh *LinuxShell) home() string { return sh.Home }

func (sh *LinuxShell) logNested(cmd, via string) {
	if sh.LogEvent == nil || sh.CommandEvent == "" {
		return
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return
	}
	if len(cmd) > maxLineLen {
		cmd = cmd[:maxLineLen]
	}
	f := map[string]interface{}{}
	for k, v := range sh.BaseFields {
		f[k] = v
	}
	f["command"] = cmd
	f["mode"] = "nested"
	f["via"] = via
	f["summary"] = fmt.Sprintf("Command run via %s by '%s': %s", via, sh.User, cmd)
	sh.LogEvent(sh.CommandEvent, f)
}

type shResult struct {
	out, err []byte
	status   int
}

func okOut(s string) shResult       { return shResult{out: []byte(s)} }
func fail(s string, n int) shResult { return shResult{err: []byte(s), status: n} }

// exec runs one command with expanded args.
func (sh *LinuxShell) exec(args []string, stdin []byte) ([]byte, []byte, int) {
	name := args[0]
	if strings.Contains(name, "/") {
		p := sh.abs(name)
		node, exists := sh.FS.Stat(p)
		switch {
		case !exists:
			return nil, []byte(fmt.Sprintf("bash: %s: No such file or directory\n", name)), 127
		case node.dir:
			return nil, []byte(fmt.Sprintf("bash: %s: Is a directory\n", name)), 126
		case node.mode&0111 == 0:
			return nil, []byte(fmt.Sprintf("bash: %s: Permission denied\n", name)), 126
		}
		if dir := path.Dir(p); dir == "/bin" || dir == "/usr/bin" || dir == "/sbin" || dir == "/usr/sbin" || dir == "/usr/local/bin" {
			name = path.Base(p)
		} else {
			return sh.runFile(p, name, args[1:])
		}
	}
	if fn, found := linuxCommands[name]; found {
		r := fn(sh, args, stdin)
		return r.out, r.err, r.status
	}
	switch name {
	case "for", "while", "until", "if", "case", "function", "select", "do", "done", "then", "fi", "esac", "{", "}":
		// Compound commands are accepted and skipped rather than rejected:
		// an error here would be a giveaway.
		return nil, nil, 0
	}
	return nil, []byte(name + ": command not found\n"), 127
}

// runFile "executes" a file from the virtual filesystem: scripts are
// interpreted, anything else (ELF payloads) does nothing visible.
func (sh *LinuxShell) runFile(p, shown string, args []string) ([]byte, []byte, int) {
	data, err := sh.FS.ReadFile(p)
	if err != nil {
		return nil, []byte(fmt.Sprintf("bash: %s: %s\n", shown, err)), 126
	}
	if bytes.HasPrefix(data, []byte("\x7fELF")) {
		return sh.runELF(p, shown, data)
	}
	if !bytes.Equal(data, fakeDownloadedScript) { // our own stub is not attacker activity
		sh.logNested(string(data), "script:"+p)
	}
	o, e := sh.runScript(string(data), nil)
	return o, e, sh.Status
}

type linuxCmd func(sh *LinuxShell, args []string, stdin []byte) shResult

var linuxCommands map[string]linuxCmd

func init() {
	linuxCommands = map[string]linuxCmd{
		":":      func(*LinuxShell, []string, []byte) shResult { return shResult{} },
		"true":   func(*LinuxShell, []string, []byte) shResult { return shResult{} },
		"false":  func(*LinuxShell, []string, []byte) shResult { return shResult{status: 1} },
		"echo":   cmdEcho,
		"printf": cmdPrintf,
		"cd":     cmdCd,
		"pwd":    func(sh *LinuxShell, _ []string, _ []byte) shResult { return okOut(sh.Cwd + "\n") },
		"whoami": func(sh *LinuxShell, _ []string, _ []byte) shResult { return okOut(sh.User + "\n") },
		"tty": func(sh *LinuxShell, _ []string, _ []byte) shResult {
			if !sh.Interactive {
				return shResult{out: []byte("not a tty\n"), status: 1}
			}
			return okOut("/dev/pts/0\n")
		},
		"stty":    cmdStty,
		"busybox": cmdBusybox,
		"enable":  cmdEnable,
		"id":      cmdID,
		"groups": func(sh *LinuxShell, _ []string, _ []byte) shResult {
			if sh.User == "root" {
				return okOut("root\n")
			}
			return okOut(sh.User + " adm cdrom sudo dip plugdev lxd\n")
		},
		"hostname": func(sh *LinuxShell, a []string, _ []byte) shResult {
			if len(a) > 1 && a[1] == "-I" {
				return okOut(sh.P.IP + " \n")
			}
			if len(a) > 1 && !strings.HasPrefix(a[1], "-") {
				return fail("hostname: you must be root to change the host name\n", 1)
			}
			return okOut(sh.P.Hostname + "\n")
		},
		"uname":       cmdUname,
		"arch":        func(*LinuxShell, []string, []byte) shResult { return okOut("x86_64\n") },
		"nproc":       func(sh *LinuxShell, _ []string, _ []byte) shResult { return okOut(strconv.Itoa(sh.P.CPUs) + "\n") },
		"uptime":      cmdUptime,
		"w":           cmdW,
		"who":         cmdWho,
		"last":        cmdLast,
		"ps":          cmdPs,
		"top":         cmdTop,
		"free":        cmdFree,
		"df":          cmdDf,
		"lscpu":       cmdLscpu,
		"lsb_release": cmdLsbRelease,
		"date": func(*LinuxShell, []string, []byte) shResult {
			return okOut(time.Now().UTC().Format("Mon Jan _2 03:04:05 PM MST 2006") + "\n")
		},
		"cat": cmdCat,
		"ls":  cmdLs,
		"ll": func(sh *LinuxShell, a []string, in []byte) shResult {
			return cmdLs(sh, append([]string{"ls", "-alF"}, a[1:]...), in)
		},
		"dir":     cmdLs,
		"mkdir":   cmdMkdir,
		"rm":      cmdRm,
		"rmdir":   cmdRm,
		"touch":   cmdTouch,
		"chmod":   cmdChmod,
		"chown":   quiet,
		"chattr":  quiet,
		"cp":      cmdCp,
		"mv":      cmdMv,
		"ln":      quiet,
		"head":    cmdHead,
		"tail":    cmdTail,
		"wc":      cmdWc,
		"grep":    cmdGrep,
		"egrep":   cmdGrep,
		"sort":    cmdSort,
		"uniq":    cmdUniq,
		"cut":     cmdCut,
		"awk":     cmdAwk,
		"sed":     func(_ *LinuxShell, _ []string, in []byte) shResult { return shResult{out: in} },
		"tr":      func(_ *LinuxShell, _ []string, in []byte) shResult { return shResult{out: in} },
		"xargs":   quiet,
		"tee":     cmdTee,
		"base64":  cmdBase64,
		"history": cmdHistory,
		"export":  cmdExport,
		"unset": func(sh *LinuxShell, a []string, _ []byte) shResult {
			for _, k := range a[1:] {
				delete(sh.Vars, k)
			}
			return shResult{}
		},
		"env":      cmdEnv,
		"printenv": cmdEnv,
		"set":      quiet,
		"unalias":  quiet,
		"alias":    quiet,
		"shopt":    quiet,
		"ulimit": func(_ *LinuxShell, a []string, _ []byte) shResult {
			if len(a) == 1 {
				return okOut("unlimited\n")
			}
			return shResult{}
		},
		"umask": func(_ *LinuxShell, a []string, _ []byte) shResult {
			if len(a) == 1 {
				return okOut("0022\n")
			}
			return shResult{}
		},
		"which":   cmdWhich,
		"type":    cmdType,
		"command": cmdCommand,
		"sh":      cmdSh,
		"bash":    cmdSh,
		"dash":    cmdSh,
		"source":  cmdSource,
		".":       cmdSource,
		"eval": func(sh *LinuxShell, a []string, _ []byte) shResult {
			src := strings.Join(a[1:], " ")
			sh.logNested(src, "eval")
			o, e := sh.runScript(src, nil)
			return shResult{out: o, err: e, status: sh.Status}
		},
		"exec":  cmdPassthrough,
		"nohup": cmdNohup,
		"sudo":  cmdSudo,
		"timeout": func(sh *LinuxShell, a []string, in []byte) shResult {
			if len(a) < 3 {
				return fail("timeout: missing operand\n", 125)
			}
			o, e, st := sh.exec(a[2:], in)
			return shResult{o, e, st}
		},
		"su": func(*LinuxShell, []string, []byte) shResult {
			return fail("Password: \nsu: Authentication failure\n", 1)
		},
		"passwd": func(*LinuxShell, []string, []byte) shResult {
			return fail("passwd: Authentication token manipulation error\npasswd: password unchanged\n", 10)
		},
		"chpasswd":  quiet,
		"useradd":   quiet,
		"adduser":   quiet,
		"usermod":   quiet,
		"userdel":   quiet,
		"wget":      cmdWget,
		"curl":      cmdCurl,
		"crontab":   cmdCrontab,
		"systemctl": cmdSystemctl,
		"service":   quiet,
		"apt":       cmdApt,
		"apt-get":   cmdApt,
		"dpkg":      quiet,
		"kill":      quiet,
		"pkill":     quiet,
		"killall":   quiet,
		"sleep":     quiet,
		"wait":      quiet,
		"sync":      quiet,
		"mount": func(sh *LinuxShell, _ []string, _ []byte) shResult {
			d, _ := sh.FS.ReadFile("/proc/mounts")
			return shResult{out: d}
		},
		"ifconfig": cmdIfconfig,
		"ip":       cmdIP,
		"route":    cmdRoute,
		"netstat":  cmdNetstat,
		"ss":       cmdNetstat,
		"ping":     cmdPing,
		"nc":       func(*LinuxShell, []string, []byte) shResult { return shResult{status: 1} },
		"ssh": func(_ *LinuxShell, a []string, _ []byte) shResult {
			return fail("ssh: connect to host "+lastArg(a)+" port 22: Connection timed out\n", 255)
		},
		"python3": quiet,
		"perl":    quiet,
		"python":  nil,
		"clear":   func(*LinuxShell, []string, []byte) shResult { return okOut("\x1b[H\x1b[2J\x1b[3J") },
		"reset":   func(*LinuxShell, []string, []byte) shResult { return okOut("\x1bc") },
		"exit":    cmdExit,
		"logout":  cmdExit,
		"help":    cmdHelp,
		"dmesg": func(*LinuxShell, []string, []byte) shResult {
			return okOut("[    0.000000] Linux version 5.15.0-88-generic (buildd@lcy02-amd64-007)\n[    0.000000] Command line: BOOT_IMAGE=/vmlinuz-5.15.0-88-generic root=/dev/sda2 ro\n[    0.000000] KERNEL supported cpus:\n[    0.000000]   Intel GenuineIntel\n")
		},
		"du":   func(*LinuxShell, []string, []byte) shResult { return okOut("4.0K\t.\n") },
		"tar":  quiet,
		"gzip": quiet,
		"vi":   quiet,
		"vim":  quiet,
		"nano": quiet,
		"less": func(sh *LinuxShell, a []string, in []byte) shResult { return cmdCat(sh, a, in) },
		"more": func(sh *LinuxShell, a []string, in []byte) shResult { return cmdCat(sh, a, in) },
	}
	delete(linuxCommands, "python")
}

func quiet(*LinuxShell, []string, []byte) shResult { return shResult{} }

func lastArg(a []string) string {
	for i := len(a) - 1; i > 0; i-- {
		if !strings.HasPrefix(a[i], "-") {
			return a[i]
		}
	}
	return ""
}

// splitFlags separates -x style flags (letters merged) from operands.
func splitFlags(args []string) (flags string, operands []string) {
	end := false
	for _, a := range args {
		if !end && a == "--" {
			end = true
			continue
		}
		if !end && len(a) > 1 && a[0] == '-' && a[1] != '-' {
			flags += a[1:]
			continue
		}
		if !end && strings.HasPrefix(a, "--") {
			continue
		}
		operands = append(operands, a)
	}
	return
}

func cmdEcho(_ *LinuxShell, a []string, _ []byte) shResult {
	args := a[1:]
	newline, escapes := true, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && strings.Trim(args[0][1:], "neE") == "" {
		if strings.Contains(args[0], "n") {
			newline = false
		}
		if strings.Contains(args[0], "e") {
			escapes = true
		}
		args = args[1:]
	}
	s := strings.Join(args, " ")
	if escapes {
		s = unescapeC(s)
	}
	if newline {
		s += "\n"
	}
	return okOut(s)
}

// unescapeC expands backslash escapes in one pass, as echo -e and printf
// do: \\ \a \b \e \f \n \r \t \v, \xHH, \0NNN and \NNN (octal). Bots
// rebuild binaries this way, so every byte must come out right.
func unescapeC(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch e := s[i]; e {
		case '\\':
			b.WriteByte('\\')
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'x':
			v, n := 0, 0
			for n < 2 && i+1 < len(s) && isHex(s[i+1]) {
				i++
				v = v*16 + hexVal(s[i])
				n++
			}
			if n == 0 {
				b.WriteString(`\x`)
			} else {
				b.WriteByte(byte(v))
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			// echo: \0NNN; printf: \NNN
			v, n, limit := int(e-'0'), 0, 2
			if e == '0' {
				limit = 3
			}
			for n < limit && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7' {
				i++
				v = v*8 + int(s[i]-'0')
				n++
			}
			b.WriteByte(byte(v))
		default:
			b.WriteByte('\\')
			b.WriteByte(e)
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c byte) int {
	switch {
	case c >= 'a':
		return int(c-'a') + 10
	case c >= 'A':
		return int(c-'A') + 10
	}
	return int(c - '0')
}

func cmdPrintf(_ *LinuxShell, a []string, _ []byte) shResult {
	if len(a) < 2 {
		return fail("printf: usage: printf [-v var] format [arguments]\n", 2)
	}
	format := unescapeC(a[1])
	rest := a[2:]
	var sb strings.Builder
	for i := 0; i < len(format); i++ {
		if format[i] == '%' && i+1 < len(format) {
			verb := format[i+1]
			i++
			if verb == '%' {
				sb.WriteByte('%')
				continue
			}
			arg := ""
			if len(rest) > 0 {
				arg, rest = rest[0], rest[1:]
			}
			if verb == 'd' && arg == "" {
				arg = "0"
			}
			sb.WriteString(arg)
			continue
		}
		sb.WriteByte(format[i])
	}
	return okOut(sb.String())
}

func cmdCd(sh *LinuxShell, a []string, _ []byte) shResult {
	target := sh.Home
	if len(a) > 1 {
		target = a[1]
	}
	if target == "-" {
		target = sh.OldPwd
	}
	p := sh.abs(target)
	n, exists := sh.FS.Stat(p)
	if !exists {
		return fail(fmt.Sprintf("-bash: cd: %s: No such file or directory\n", target), 1)
	}
	if !n.dir {
		return fail(fmt.Sprintf("-bash: cd: %s: Not a directory\n", target), 1)
	}
	if sh.User != "root" && n.mode&0005 == 0 && n.owner != sh.User {
		return fail(fmt.Sprintf("-bash: cd: %s: Permission denied\n", target), 1)
	}
	sh.OldPwd, sh.Cwd = sh.Cwd, p
	if len(a) > 1 && a[1] == "-" {
		return okOut(p + "\n")
	}
	return shResult{}
}

func cmdID(sh *LinuxShell, _ []string, _ []byte) shResult {
	if sh.User == "root" {
		return okOut("uid=0(root) gid=0(root) groups=0(root)\n")
	}
	u := sh.User
	uid := sh.uid()
	if u == "ubuntu" || uid == "1000" {
		return okOut(fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),110(lxd)\n", u, u, u))
	}
	return okOut(fmt.Sprintf("uid=%s(%s) gid=%s(%s) groups=%s(%s)\n", uid, u, uid, u, uid, u))
}

// uid looks the user up in the virtual /etc/passwd (1000 if absent, as
// for an account created at install time).
func (sh *LinuxShell) uid() string {
	data, _ := sh.FS.ReadFile("/etc/passwd")
	for _, ln := range strings.Split(string(data), "\n") {
		f := strings.Split(ln, ":")
		if len(f) > 2 && f[0] == sh.User {
			return f[2]
		}
	}
	return "1000"
}

func cmdUname(sh *LinuxShell, a []string, _ []byte) shResult {
	flags, _ := splitFlags(a[1:])
	if strings.Contains(flags, "a") {
		return okOut(fmt.Sprintf("Linux %s %s %s x86_64 x86_64 x86_64 GNU/Linux\n", sh.P.Hostname, sh.P.Kernel, sh.P.KernVer))
	}
	if flags == "" {
		flags = "s"
	}
	var parts []string
	for _, f := range flags {
		switch f {
		case 's':
			parts = append(parts, "Linux")
		case 'n':
			parts = append(parts, sh.P.Hostname)
		case 'r':
			parts = append(parts, sh.P.Kernel)
		case 'v':
			parts = append(parts, sh.P.KernVer)
		case 'm', 'p', 'i':
			parts = append(parts, "x86_64")
		case 'o':
			parts = append(parts, "GNU/Linux")
		default:
			return fail(fmt.Sprintf("uname: invalid option -- '%c'\nTry 'uname --help' for more information.\n", f), 1)
		}
	}
	return okOut(strings.Join(parts, " ") + "\n")
}

func (sh *LinuxShell) uptimeLine() string {
	now := time.Now().UTC()
	up := now.Sub(sh.P.Boot)
	days := int(up.Hours()) / 24
	hm := fmt.Sprintf("%2d:%02d", int(up.Hours())%24, int(up.Minutes())%60)
	return fmt.Sprintf(" %s up %d days, %s,  1 user,  load average: 0.08, 0.03, 0.01", now.Format("15:04:05"), days, hm)
}

func cmdUptime(sh *LinuxShell, a []string, _ []byte) shResult {
	if len(a) > 1 && a[1] == "-p" {
		up := time.Since(sh.P.Boot)
		return okOut(fmt.Sprintf("up %d days, %d hours, %d minutes\n", int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60))
	}
	return okOut(sh.uptimeLine() + "\n")
}

func (sh *LinuxShell) loginTime() string {
	return sh.started.UTC().Format("15:04")
}

func cmdW(sh *LinuxShell, _ []string, _ []byte) shResult {
	return okOut(sh.uptimeLine() + "\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n" +
		fmt.Sprintf("%-8s pts/0    %-16s %s    0.00s  0.02s  0.00s w\n", sh.User, sh.SrcIP, sh.loginTime()))
}

func cmdWho(sh *LinuxShell, _ []string, _ []byte) shResult {
	return okOut(fmt.Sprintf("%-8s pts/0        %s (%s)\n", sh.User, sh.started.UTC().Format("2006-01-02 15:04"), sh.SrcIP))
}

func cmdLast(sh *LinuxShell, _ []string, _ []byte) shResult {
	prev := sh.P.lastAdminLogin()
	return okOut(fmt.Sprintf("%-8s pts/0        %-16s %s   still logged in\n", sh.User, sh.SrcIP, sh.started.UTC().Format("Mon Jan _2 15:04")) +
		fmt.Sprintf("ubuntu   pts/0        192.168.1.15     %s - %s  (00:21)\n", prev.Format("Mon Jan _2 15:04"), prev.Add(21*time.Minute).Format("15:04")) +
		fmt.Sprintf("reboot   system boot  %-16s %s   still running\n", sh.P.Kernel, sh.P.Boot.Format("Mon Jan _2 15:04")) +
		fmt.Sprintf("\nwtmp begins %s\n", sh.P.Boot.Add(-40*24*time.Hour).Format("Mon Jan _2 15:04:05 2006")))
}

func cmdPs(sh *LinuxShell, a []string, _ []byte) shResult {
	full := false
	for _, x := range a[1:] {
		if strings.ContainsAny(x, "aefx") {
			full = true
		}
	}
	tty := "pts/0"
	if !full {
		return okOut(fmt.Sprintf("    PID TTY          TIME CMD\n%7d %-8s 00:00:00 bash\n%7d %-8s 00:00:00 ps\n", sh.pid, tty, sh.pid+(sh.budget%40)+12, tty))
	}
	start := sh.P.Boot.Format("Jan02")
	procs := []struct {
		user    string
		pid     int
		cpu     string
		mem     string
		vsz     int
		rss     int
		tty     string
		stat    string
		command string
	}{
		{"root", 1, "0.0", "0.3", 167740, 13140, "?", "Ss", "/sbin/init"},
		{"root", 2, "0.0", "0.0", 0, 0, "?", "S", "[kthreadd]"},
		{"root", 312, "0.0", "0.4", 47984, 15420, "?", "S<s", "/lib/systemd/systemd-journald"},
		{"root", 351, "0.0", "0.1", 25060, 6160, "?", "Ss", "/lib/systemd/systemd-udevd"},
		{"systemd+", 512, "0.0", "0.2", 25528, 12540, "?", "Ss", "/lib/systemd/systemd-resolved"},
		{"root", 598, "0.0", "0.0", 6896, 2900, "?", "Ss", "/usr/sbin/cron -f -P"},
		{"message+", 601, "0.0", "0.1", 8800, 4920, "?", "Ss", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"},
		{"syslog", 612, "0.0", "0.1", 222400, 6004, "?", "Ssl", "/usr/sbin/rsyslogd -n -iNONE"},
		{"root", 640, "0.0", "0.0", 15432, 8970, "?", "Ss", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"},
		{"root", 702, "0.0", "0.0", 55200, 1640, "?", "Ss", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"},
		{"www-data", 703, "0.0", "0.1", 55868, 5560, "?", "S", "nginx: worker process"},
		{"www-data", 704, "0.0", "0.1", 55868, 5560, "?", "S", "nginx: worker process"},
		{"root", sh.pid - 9, "0.0", "0.2", 17168, 10964, "?", "Ss", "sshd: " + sh.User + "@pts/0"},
		{sh.User, sh.pid, "0.0", "0.1", 8360, 5240, tty, "Ss", "-bash"},
		{sh.User, sh.pid + 31, "0.0", "0.0", 10072, 1600, tty, "R+", "ps " + strings.Join(a[1:], " ")},
	}
	var sb strings.Builder
	sb.WriteString("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
	for _, p := range procs {
		st := start
		if p.tty != "?" || p.pid == sh.pid-9 {
			st = sh.loginTime()
		}
		fmt.Fprintf(&sb, "%-8s %7d %4s %4s %6d %5d %-8s %-4s %-5s   0:00 %s\n", p.user, p.pid, p.cpu, p.mem, p.vsz, p.rss, p.tty, p.stat, st, p.command)
	}
	return okOut(sb.String())
}

func cmdTop(sh *LinuxShell, _ []string, _ []byte) shResult {
	mem := float64(sh.P.MemKB) / 1024
	return okOut(fmt.Sprintf("top - %s\nTasks: 112 total,   1 running, 111 sleeping,   0 stopped,   0 zombie\n%%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\nMiB Mem :  %6.1f total,  %6.1f free,   412.6 used,  %6.1f buff/cache\nMiB Swap:   2048.0 total,   2048.0 free,      0.0 used.  %6.1f avail Mem\n\n    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n      1 root      20   0  167740  13140   8364 S   0.0   0.3   0:04.12 systemd\n    702 root      20   0   55200   1640    344 S   0.0   0.0   0:00.00 nginx\n",
		strings.TrimPrefix(sh.uptimeLine(), " "), mem, mem/5, mem*0.4, mem*0.7))
}

func cmdFree(sh *LinuxShell, a []string, _ []byte) shResult {
	total := sh.P.MemKB
	used, free, shared, cache := 422504, total/5, 1196, total-422504-total/5
	avail := total * 7 / 10
	unit := func(kb int) string { return strconv.Itoa(kb) }
	flags, _ := splitFlags(a[1:])
	switch {
	case strings.Contains(flags, "h"):
		unit = func(kb int) string {
			if kb >= 1024*1024 {
				return fmt.Sprintf("%.1fGi", float64(kb)/1024/1024)
			}
			return fmt.Sprintf("%dMi", kb/1024)
		}
	case strings.Contains(flags, "m"):
		unit = func(kb int) string { return strconv.Itoa(kb / 1024) }
	case strings.Contains(flags, "g"):
		unit = func(kb int) string { return strconv.Itoa(kb / 1024 / 1024) }
	}
	return okOut(fmt.Sprintf("               total        used        free      shared  buff/cache   available\nMem:   %13s %11s %11s %11s %11s %11s\nSwap:  %13s %11s %11s\n",
		unit(total), unit(used), unit(free), unit(shared), unit(cache), unit(avail), unit(2097148), unit(0), unit(2097148)))
}

func cmdDf(_ *LinuxShell, a []string, _ []byte) shResult {
	flags, _ := splitFlags(a[1:])
	if strings.Contains(flags, "h") {
		return okOut("Filesystem      Size  Used Avail Use% Mounted on\ntmpfs           392M  1.1M  391M   1% /run\n/dev/sda2        40G  9.2G   29G  25% /\ntmpfs           2.0G     0  2.0G   0% /dev/shm\ntmpfs           5.0M     0  5.0M   0% /run/lock\n/dev/sda1       1.1G  6.1M  1.1G   1% /boot/efi\ntmpfs           392M  4.0K  392M   1% /run/user/0\n")
	}
	return okOut("Filesystem     1K-blocks    Used Available Use% Mounted on\ntmpfs             400544    1128    399416   1% /run\n/dev/sda2       41022688 9604124  29303228  25% /\ntmpfs            2002708       0   2002708   0% /dev/shm\ntmpfs               5120       0      5120   0% /run/lock\n/dev/sda1        1098632    6216   1092416   1% /boot/efi\ntmpfs             400540       4    400536   1% /run/user/0\n")
}

func cmdLscpu(sh *LinuxShell, _ []string, _ []byte) shResult {
	return okOut(fmt.Sprintf("Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n  Address sizes:         46 bits physical, 48 bits virtual\n  Byte Order:            Little Endian\nCPU(s):                  %d\n  On-line CPU(s) list:   0-%d\nVendor ID:               GenuineIntel\n  Model name:            Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz\n    CPU family:          6\n    Model:               85\n    Thread(s) per core:  1\n    Core(s) per socket:  %d\n    Socket(s):           1\n    Stepping:            7\n    BogoMIPS:            5999.99\nVirtualization features: \n  Hypervisor vendor:     KVM\n  Virtualization type:   full\n", sh.P.CPUs, sh.P.CPUs-1, sh.P.CPUs))
}

func cmdLsbRelease(_ *LinuxShell, a []string, _ []byte) shResult {
	out := "Distributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.3 LTS\nRelease:\t22.04\nCodename:\tjammy\n"
	return shResult{out: []byte(out), err: []byte("No LSB modules are available.\n")}
}

func cmdCat(sh *LinuxShell, a []string, stdin []byte) shResult {
	_, files := splitFlags(a[1:])
	if len(files) == 0 {
		return shResult{out: stdin}
	}
	var r shResult
	for _, f := range files {
		if f == "-" {
			r.out = append(r.out, stdin...)
			continue
		}
		data, err := sh.readable(f)
		if err != nil {
			r.err = append(r.err, []byte(fmt.Sprintf("%s: %s: %s\n", a[0], f, err))...)
			r.status = 1
			continue
		}
		r.out = append(r.out, data...)
	}
	return r
}

// readable reads a file, applying the permission rules a non-root user hits.
func (sh *LinuxShell) readable(f string) ([]byte, error) {
	p := sh.abs(f)
	if sh.User != "root" {
		if n, ok := sh.FS.Stat(p); ok && n.owner != sh.User && n.mode&0004 == 0 {
			return nil, errVFSDenied
		}
	}
	data, err := sh.FS.ReadFile(p)
	if err == nil && breadcrumbFiles[p] {
		sh.noteBaitRead(p)
	}
	return data, err
}

// breadcrumbFiles hold planted credentials (see plantBreadcrumbs).
var breadcrumbFiles = map[string]bool{
	"/root/.bash_history":    true,
	"/var/www/html/.env":     true,
	"/home/ubuntu/notes.txt": true,
}

// noteBaitRead logs the first read of each bait file in a session.
func (sh *LinuxShell) noteBaitRead(p string) {
	if sh.baitRead == nil {
		sh.baitRead = map[string]bool{}
	}
	if sh.baitRead[p] || sh.LogEvent == nil {
		return
	}
	sh.baitRead[p] = true
	f := map[string]interface{}{}
	for k, v := range sh.BaseFields {
		f[k] = v
	}
	f["filename"] = p
	f["summary"] = fmt.Sprintf("Bait file %s read by '%s'", p, sh.User)
	sh.LogEvent("breadcrumb_read", f)
}

func modeString(n vnode) string {
	var b [10]byte
	b[0] = '-'
	if n.dir {
		b[0] = 'd'
	}
	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		if n.mode&(1<<uint(8-i)) != 0 {
			b[i+1] = rwx[i]
		} else {
			b[i+1] = '-'
		}
	}
	if n.mode&01000 != 0 {
		b[9] = 't'
	}
	return string(b[:])
}

func lsTime(t time.Time) string {
	if time.Since(t) > 180*24*time.Hour {
		return t.UTC().Format("Jan _2  2006")
	}
	return t.UTC().Format("Jan _2 15:04")
}

func cmdLs(sh *LinuxShell, a []string, _ []byte) shResult {
	flags, ops := splitFlags(a[1:])
	all := strings.ContainsAny(flags, "aA")
	long := strings.Contains(flags, "l")
	if len(ops) == 0 {
		ops = []string{"."}
	}
	var r shResult
	var files []string
	var dirs []string
	for _, op := range ops {
		p := sh.abs(op)
		n, ok := sh.FS.Stat(p)
		if !ok {
			r.err = append(r.err, []byte(fmt.Sprintf("ls: cannot access '%s': No such file or directory\n", op))...)
			r.status = 2
			continue
		}
		if sh.User != "root" && n.dir && n.owner != sh.User && n.mode&0004 == 0 {
			r.err = append(r.err, []byte(fmt.Sprintf("ls: cannot open directory '%s': Permission denied\n", op))...)
			r.status = 2
			continue
		}
		if n.dir && !strings.Contains(flags, "d") {
			dirs = append(dirs, op)
		} else {
			files = append(files, op)
		}
	}
	// shown is what ls prints: the operand as given for files, the bare
	// name inside a directory.
	entry := func(dir, name, shown string) string {
		if !long {
			return shown
		}
		n, _ := sh.FS.Stat(path.Join(sh.abs(dir), name))
		links := 1
		if n.dir {
			links = 2
		}
		owner := n.owner
		if owner == "" {
			owner = "root"
		}
		return fmt.Sprintf("%s %d %-4s %-4s %5d %s %s", modeString(n), links, owner, owner, n.size(), lsTime(n.mtime), shown)
	}
	var sb strings.Builder
	join := func(items []string) {
		if long || strings.Contains(flags, "1") {
			for _, it := range items {
				sb.WriteString(it + "\n")
			}
		} else if len(items) > 0 {
			sb.WriteString(strings.Join(items, "  ") + "\n")
		}
	}
	var fl []string
	for _, f := range files {
		fl = append(fl, entry(path.Dir(f), path.Base(f), f))
	}
	join(fl)
	for i, d := range dirs {
		if len(ops) > 1 {
			if i > 0 || len(files) > 0 {
				sb.WriteString("\n")
			}
			sb.WriteString(d + ":\n")
		}
		names, _ := sh.FS.ReadDir(sh.abs(d))
		var items []string
		if all && !strings.Contains(flags, "A") {
			names = append([]string{".", ".."}, names...)
		}
		total := 0
		for _, nm := range names {
			if !all && strings.HasPrefix(nm, ".") {
				continue
			}
			if long {
				if n, ok := sh.FS.Stat(path.Join(sh.abs(d), nm)); ok {
					total += (n.size() + 4095) / 4096 * 4
				}
			}
			items = append(items, entry(d, nm, nm))
		}
		if long {
			fmt.Fprintf(&sb, "total %d\n", total)
		}
		join(items)
	}
	r.out = []byte(sb.String())
	return r
}

func fsErr(cmd, verb, op string, err error) []byte {
	return []byte(fmt.Sprintf("%s: %s '%s': %s\n", cmd, verb, op, err))
}

func cmdMkdir(sh *LinuxShell, a []string, _ []byte) shResult {
	flags, ops := splitFlags(a[1:])
	var r shResult
	for _, op := range ops {
		if err := sh.FS.Mkdir(sh.abs(op), strings.Contains(flags, "p"), sh.User); err != nil {
			r.err = append(r.err, fsErr("mkdir", "cannot create directory", op, err)...)
			r.status = 1
		}
	}
	return r
}

func cmdRm(sh *LinuxShell, a []string, _ []byte) shResult {
	flags, ops := splitFlags(a[1:])
	recursive := strings.ContainsAny(flags, "rR") || a[0] == "rmdir"
	force := strings.Contains(flags, "f")
	var r shResult
	for _, op := range ops {
		p := sh.abs(op)
		n, exists := sh.FS.Stat(p)
		if !exists {
			if !force {
				r.err = append(r.err, fsErr(a[0], "cannot remove", op, errVFSNotExist)...)
				r.status = 1
			}
			continue
		}
		if n.dir && !recursive {
			r.err = append(r.err, []byte(fmt.Sprintf("rm: cannot remove '%s': Is a directory\n", op))...)
			r.status = 1
			continue
		}
		if p == "/" {
			r.err = append(r.err, []byte("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")...)
			r.status = 1
			continue
		}
		if err := sh.FS.Remove(p, true); err != nil {
			r.err = append(r.err, fsErr(a[0], "cannot remove", op, err)...)
			r.status = 1
		}
	}
	return r
}

func cmdTouch(sh *LinuxShell, a []string, _ []byte) shResult {
	_, ops := splitFlags(a[1:])
	var r shResult
	for _, op := range ops {
		if err := sh.FS.Touch(sh.abs(op), sh.User); err != nil {
			r.err = append(r.err, fsErr("touch", "cannot touch", op, err)...)
			r.status = 1
		}
	}
	return r
}

func cmdChmod(sh *LinuxShell, a []string, _ []byte) shResult {
	var ops []string
	for _, x := range a[1:] {
		if x == "-R" || x == "-v" || x == "-f" {
			continue
		}
		ops = append(ops, x)
	}
	if len(ops) < 2 {
		return fail("chmod: missing operand\nTry 'chmod --help' for more information.\n", 1)
	}
	spec := ops[0]
	var r shResult
	for _, op := range ops[1:] {
		p := sh.abs(op)
		n, exists := sh.FS.Stat(p)
		if !exists {
			r.err = append(r.err, []byte(fmt.Sprintf("chmod: cannot access '%s': No such file or directory\n", op))...)
			r.status = 1
			continue
		}
		mode := n.mode
		if v, err := strconv.ParseUint(spec, 8, 32); err == nil {
			mode = uint32(v)
		} else if strings.Contains(spec, "+x") {
			mode |= 0111
		} else if strings.Contains(spec, "-x") {
			mode &^= 0111
		} else if strings.Contains(spec, "+r") {
			mode |= 0444
		} else if strings.Contains(spec, "+w") {
			mode |= 0200
		}
		_ = sh.FS.Chmod(p, mode)
	}
	return r
}

func cmdCp(sh *LinuxShell, a []string, _ []byte) shResult {
	_, ops := splitFlags(a[1:])
	if len(ops) < 2 {
		return fail(a[0]+": missing destination file operand\n", 1)
	}
	dst := sh.abs(ops[len(ops)-1])
	dn, dstExists := sh.FS.Stat(dst)
	var r shResult
	for _, src := range ops[:len(ops)-1] {
		data, err := sh.FS.ReadFile(sh.abs(src))
		if err != nil {
			if err == errVFSIsDir {
				r.err = append(r.err, []byte(fmt.Sprintf("%s: -r not specified; omitting directory '%s'\n", a[0], src))...)
			} else {
				r.err = append(r.err, []byte(fmt.Sprintf("%s: cannot stat '%s': %s\n", a[0], src, err))...)
			}
			r.status = 1
			continue
		}
		target := dst
		if dstExists && dn.dir {
			target = path.Join(dst, path.Base(src))
		}
		sn, _ := sh.FS.Stat(sh.abs(src))
		if err := sh.FS.WriteFile(target, data, false, sh.User); err != nil {
			r.err = append(r.err, []byte(fmt.Sprintf("%s: cannot create regular file '%s': %s\n", a[0], ops[len(ops)-1], err))...)
			r.status = 1
			continue
		}
		_ = sh.FS.Chmod(target, sn.mode)
		if a[0] == "mv" {
			_ = sh.FS.Remove(sh.abs(src), true)
		}
	}
	return r
}

func cmdMv(sh *LinuxShell, a []string, in []byte) shResult {
	return cmdCp(sh, append([]string{"mv"}, a[1:]...), in)
}

// inputOf returns the concatenated operands, or stdin when there are none.
func (sh *LinuxShell) inputOf(cmd string, ops []string, stdin []byte) ([]byte, []byte) {
	if len(ops) == 0 {
		return stdin, nil
	}
	var data, errb []byte
	for _, f := range ops {
		d, err := sh.readable(f)
		if err != nil {
			errb = append(errb, []byte(fmt.Sprintf("%s: %s: %s\n", cmd, f, err))...)
			continue
		}
		data = append(data, d...)
	}
	return data, errb
}

func lines(b []byte) []string {
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func joinLines(ls []string) []byte {
	if len(ls) == 0 {
		return nil
	}
	return []byte(strings.Join(ls, "\n") + "\n")
}

func headTailArgs(a []string) (int, []string) {
	n := 10
	var ops []string
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "-n" && i+1 < len(a):
			n, _ = strconv.Atoi(strings.TrimPrefix(a[i+1], "+"))
			i++
		case strings.HasPrefix(x, "-n"):
			n, _ = strconv.Atoi(x[2:])
		case len(x) > 1 && x[0] == '-' && x[1] >= '0' && x[1] <= '9':
			n, _ = strconv.Atoi(x[1:])
		case strings.HasPrefix(x, "-"):
		default:
			ops = append(ops, x)
		}
	}
	return n, ops
}

func cmdHead(sh *LinuxShell, a []string, stdin []byte) shResult {
	n, ops := headTailArgs(a)
	data, errb := sh.inputOf("head", ops, stdin)
	ls := lines(data)
	if n < len(ls) {
		ls = ls[:n]
	}
	return shResult{out: joinLines(ls), err: errb}
}

func cmdTail(sh *LinuxShell, a []string, stdin []byte) shResult {
	n, ops := headTailArgs(a)
	data, errb := sh.inputOf("tail", ops, stdin)
	ls := lines(data)
	if n < len(ls) {
		ls = ls[len(ls)-n:]
	}
	return shResult{out: joinLines(ls), err: errb}
}

func cmdWc(sh *LinuxShell, a []string, stdin []byte) shResult {
	flags, ops := splitFlags(a[1:])
	data, errb := sh.inputOf("wc", ops, stdin)
	l, w, c := bytes.Count(data, []byte("\n")), len(strings.Fields(string(data))), len(data)
	var parts []string
	if flags == "" {
		flags = "lwc"
	}
	for _, f := range flags {
		switch f {
		case 'l':
			parts = append(parts, strconv.Itoa(l))
		case 'w':
			parts = append(parts, strconv.Itoa(w))
		case 'c', 'm':
			parts = append(parts, strconv.Itoa(c))
		}
	}
	s := strings.Join(parts, " ")
	if len(ops) == 1 {
		s += " " + ops[0]
	} else if len(parts) > 1 {
		s = fmt.Sprintf("%7d %7d %7d", l, w, c)
	}
	return shResult{out: []byte(s + "\n"), err: errb}
}

func cmdGrep(sh *LinuxShell, a []string, stdin []byte) shResult {
	var flags string
	var ops []string
	for i := 1; i < len(a); i++ {
		x := a[i]
		if x == "-e" && i+1 < len(a) {
			ops = append(ops, a[i+1])
			i++
			continue
		}
		if len(x) > 1 && x[0] == '-' {
			flags += strings.TrimLeft(x, "-")
			continue
		}
		ops = append(ops, x)
	}
	if len(ops) == 0 {
		return fail("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2)
	}
	pat := ops[0]
	if strings.Contains(flags, "F") {
		pat = regexp.QuoteMeta(pat)
	} else if !strings.ContainsAny(flags, "EP") && a[0] != "egrep" {
		// Basic regex: \| means alternation, | is literal.
		pat = strings.ReplaceAll(strings.ReplaceAll(pat, "|", `\|`), `\\|`, "|")
		pat = strings.ReplaceAll(pat, `\(`, "(")
		pat = strings.ReplaceAll(pat, `\)`, ")")
	}
	if strings.Contains(flags, "i") {
		pat = "(?i)" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(ops[0]))
	}
	data, errb := sh.inputOf("grep", ops[1:], stdin)
	invert := strings.Contains(flags, "v")
	var out []string
	for _, ln := range lines(data) {
		if re.MatchString(ln) != invert {
			out = append(out, ln)
		}
	}
	st := 0
	if len(out) == 0 {
		st = 1
	}
	if strings.Contains(flags, "c") {
		return shResult{out: []byte(strconv.Itoa(len(out)) + "\n"), err: errb, status: st}
	}
	if strings.Contains(flags, "q") {
		return shResult{status: st}
	}
	return shResult{out: joinLines(out), err: errb, status: st}
}

func cmdSort(sh *LinuxShell, a []string, stdin []byte) shResult {
	flags, ops := splitFlags(a[1:])
	data, errb := sh.inputOf("sort", ops, stdin)
	ls := lines(data)
	if strings.Contains(flags, "n") {
		sort.SliceStable(ls, func(i, j int) bool {
			x, _ := strconv.Atoi(strings.Fields(ls[i] + " 0")[0])
			y, _ := strconv.Atoi(strings.Fields(ls[j] + " 0")[0])
			return x < y
		})
	} else {
		sort.Strings(ls)
	}
	if strings.Contains(flags, "r") {
		for i, j := 0, len(ls)-1; i < j; i, j = i+1, j-1 {
			ls[i], ls[j] = ls[j], ls[i]
		}
	}
	if strings.Contains(flags, "u") {
		ls = dedupe(ls, false)
	}
	return shResult{out: joinLines(ls), err: errb}
}

func dedupe(ls []string, count bool) []string {
	var out []string
	for i := 0; i < len(ls); {
		j := i
		for j < len(ls) && ls[j] == ls[i] {
			j++
		}
		if count {
			out = append(out, fmt.Sprintf("%7d %s", j-i, ls[i]))
		} else {
			out = append(out, ls[i])
		}
		i = j
	}
	return out
}

func cmdUniq(sh *LinuxShell, a []string, stdin []byte) shResult {
	flags, ops := splitFlags(a[1:])
	data, errb := sh.inputOf("uniq", ops, stdin)
	return shResult{out: joinLines(dedupe(lines(data), strings.Contains(flags, "c"))), err: errb}
}

func cmdCut(sh *LinuxShell, a []string, stdin []byte) shResult {
	delim, field := "\t", 1
	var ops []string
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "-d" && i+1 < len(a):
			delim = a[i+1]
			i++
		case strings.HasPrefix(x, "-d"):
			delim = x[2:]
		case x == "-f" && i+1 < len(a):
			field, _ = strconv.Atoi(strings.Split(a[i+1], ",")[0])
			i++
		case strings.HasPrefix(x, "-f"):
			field, _ = strconv.Atoi(strings.Split(x[2:], ",")[0])
		case strings.HasPrefix(x, "-"):
		default:
			ops = append(ops, x)
		}
	}
	data, errb := sh.inputOf("cut", ops, stdin)
	var out []string
	for _, ln := range lines(data) {
		parts := strings.Split(ln, delim)
		if delim == "" || field < 1 || field > len(parts) {
			if len(parts) == 1 {
				out = append(out, ln)
			} else {
				out = append(out, "")
			}
			continue
		}
		out = append(out, parts[field-1])
	}
	return shResult{out: joinLines(out), err: errb}
}

var awkPrint = regexp.MustCompile(`^\s*\{\s*print\s*(.*?)\s*\}\s*$`)

// cmdAwk supports the overwhelmingly common '{print $N, $M}' form.
func cmdAwk(sh *LinuxShell, a []string, stdin []byte) shResult {
	sep := ""
	var prog string
	var ops []string
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "-F" && i+1 < len(a):
			sep = a[i+1]
			i++
		case strings.HasPrefix(x, "-F"):
			sep = x[2:]
		case prog == "":
			prog = x
		default:
			ops = append(ops, x)
		}
	}
	data, errb := sh.inputOf("awk", ops, stdin)
	m := awkPrint.FindStringSubmatch(prog)
	if m == nil {
		return shResult{err: errb}
	}
	var fieldsIdx []int
	for _, f := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ',' || r == ' ' }) {
		if f == "$0" || f == "" {
			fieldsIdx = append(fieldsIdx, 0)
		} else if strings.HasPrefix(f, "$") {
			if n, err := strconv.Atoi(f[1:]); err == nil {
				fieldsIdx = append(fieldsIdx, n)
			}
		}
	}
	if len(fieldsIdx) == 0 {
		fieldsIdx = []int{0}
	}
	var out []string
	for _, ln := range lines(data) {
		var parts []string
		if sep == "" {
			parts = strings.Fields(ln)
		} else {
			parts = strings.Split(ln, sep)
		}
		var sel []string
		for _, n := range fieldsIdx {
			switch {
			case n == 0:
				sel = append(sel, ln)
			case n <= len(parts):
				sel = append(sel, parts[n-1])
			default:
				sel = append(sel, "")
			}
		}
		out = append(out, strings.Join(sel, " "))
	}
	return shResult{out: joinLines(out), err: errb}
}

func cmdTee(sh *LinuxShell, a []string, stdin []byte) shResult {
	flags, ops := splitFlags(a[1:])
	for _, f := range ops {
		_ = sh.writeTarget(f, stdin, strings.Contains(flags, "a"))
	}
	return shResult{out: stdin}
}

func cmdBase64(sh *LinuxShell, a []string, stdin []byte) shResult {
	flags, ops := splitFlags(a[1:])
	data, errb := sh.inputOf("base64", ops, stdin)
	if strings.Contains(flags, "d") || containsArg(a, "--decode") {
		clean := strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' {
				return -1
			}
			return r
		}, string(data))
		dec, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "="))
		}
		if err != nil {
			return shResult{out: dec, err: append(errb, []byte("base64: invalid input\n")...), status: 1}
		}
		return shResult{out: dec, err: errb}
	}
	enc := base64.StdEncoding.EncodeToString(data)
	var sb strings.Builder
	for len(enc) > 76 {
		sb.WriteString(enc[:76] + "\n")
		enc = enc[76:]
	}
	sb.WriteString(enc + "\n")
	return shResult{out: []byte(sb.String()), err: errb}
}

func containsArg(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func cmdHistory(sh *LinuxShell, a []string, _ []byte) shResult {
	if len(a) > 1 && a[1] == "-c" {
		sh.history = nil
		return shResult{}
	}
	var sb strings.Builder
	for i, h := range sh.history {
		fmt.Fprintf(&sb, "%5d  %s\n", i+1, h)
	}
	return okOut(sb.String())
}

func cmdExport(sh *LinuxShell, a []string, _ []byte) shResult {
	if len(a) == 1 {
		return cmdEnvFormat(sh, "declare -x %s=\"%s\"\n")
	}
	for _, x := range a[1:] {
		if i := strings.IndexByte(x, '='); i > 0 {
			sh.Vars[x[:i]] = x[i+1:]
		}
	}
	return shResult{}
}

func cmdEnvFormat(sh *LinuxShell, format string) shResult {
	keys := make([]string, 0, len(sh.Vars))
	for k := range sh.Vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, format, k, sh.Vars[k])
	}
	return okOut(sb.String())
}

func cmdEnv(sh *LinuxShell, a []string, in []byte) shResult {
	if len(a) > 1 && a[0] == "env" {
		// env VAR=x cmd ...
		i := 1
		for i < len(a) && strings.Contains(a[i], "=") {
			i++
		}
		if i < len(a) {
			o, e, st := sh.exec(a[i:], in)
			return shResult{o, e, st}
		}
	}
	if len(a) > 1 && a[0] == "printenv" {
		if v, ok := sh.Vars[a[1]]; ok {
			return okOut(v + "\n")
		}
		return shResult{status: 1}
	}
	r := cmdEnvFormat(sh, "%s=%s\n")
	r.out = append(r.out, []byte("PWD="+sh.Cwd+"\n")...)
	return r
}

var shBuiltins = map[string]bool{"cd": true, "echo": true, "export": true, "history": true, "pwd": true, "type": true, "source": true, ".": true, "exit": true, "logout": true, "alias": true, "unset": true, "eval": true, "exec": true, "set": true, "printf": true, "help": true, "ulimit": true, "umask": true, "true": true, "false": true, ":": true, "command": true, "kill": true, "wait": true, "shopt": true}

func (sh *LinuxShell) binPath(name string) string {
	if _, ok := linuxCommands[name]; !ok {
		return ""
	}
	if shBuiltins[name] && name != "echo" && name != "kill" && name != "printf" && name != "pwd" && name != "true" && name != "false" {
		return ""
	}
	switch name {
	case "ifconfig", "route", "useradd", "userdel", "usermod", "adduser", "chpasswd", "service":
		return "/usr/sbin/" + name
	}
	return "/usr/bin/" + name
}

func cmdWhich(sh *LinuxShell, a []string, _ []byte) shResult {
	var r shResult
	r.status = 0
	for _, n := range a[1:] {
		if strings.HasPrefix(n, "-") {
			continue
		}
		if p := sh.binPath(n); p != "" {
			r.out = append(r.out, []byte(p+"\n")...)
		} else {
			r.status = 1
		}
	}
	return r
}

func cmdType(sh *LinuxShell, a []string, _ []byte) shResult {
	var r shResult
	for _, n := range a[1:] {
		switch {
		case n == "ll" || n == "la" || n == "l" || n == "ls" || n == "grep":
			alias := map[string]string{"ll": "ls -alF", "la": "ls -A", "l": "ls -CF", "ls": "ls --color=auto", "grep": "grep --color=auto"}[n]
			r.out = append(r.out, []byte(fmt.Sprintf("%s is aliased to `%s'\n", n, alias))...)
		case shBuiltins[n]:
			r.out = append(r.out, []byte(n+" is a shell builtin\n")...)
		case sh.binPath(n) != "":
			r.out = append(r.out, []byte(fmt.Sprintf("%s is %s\n", n, sh.binPath(n)))...)
		default:
			r.err = append(r.err, []byte(fmt.Sprintf("-bash: type: %s: not found\n", n))...)
			r.status = 1
		}
	}
	return r
}

func cmdCommand(sh *LinuxShell, a []string, in []byte) shResult {
	if len(a) > 2 && a[1] == "-v" {
		var r shResult
		for _, n := range a[2:] {
			if shBuiltins[n] {
				r.out = append(r.out, []byte(n+"\n")...)
			} else if p := sh.binPath(n); p != "" {
				r.out = append(r.out, []byte(p+"\n")...)
			} else {
				r.status = 1
			}
		}
		return r
	}
	if len(a) > 1 {
		o, e, st := sh.exec(a[1:], in)
		return shResult{o, e, st}
	}
	return shResult{}
}

func cmdSh(sh *LinuxShell, a []string, stdin []byte) shResult {
	for i := 1; i < len(a); i++ {
		switch {
		case a[i] == "-c":
			if i+1 >= len(a) {
				return fail(a[0]+": -c: option requires an argument\n", 2)
			}
			sh.logNested(a[i+1], a[0]+" -c")
			o, e := sh.runScript(a[i+1], stdin)
			return shResult{out: o, err: e, status: sh.Status}
		case strings.HasPrefix(a[i], "-"):
			continue
		default:
			data, err := sh.FS.ReadFile(sh.abs(a[i]))
			if err != nil {
				return fail(fmt.Sprintf("%s: %s: No such file or directory\n", a[0], a[i]), 127)
			}
			if bytes.HasPrefix(data, []byte("\x7fELF")) {
				sh.captureDropped(sh.abs(a[i]), data, "run with "+a[0])
				return fail(fmt.Sprintf("%s: %s: cannot execute binary file\n", a[0], a[i]), 126)
			}
			sh.logNested(string(data), a[0]+" "+a[i])
			o, e := sh.runScript(string(data), nil)
			return shResult{out: o, err: e, status: sh.Status}
		}
	}
	if len(stdin) > 0 {
		sh.logNested(string(stdin), "stdin|"+a[0])
		o, e := sh.runScript(string(stdin), nil)
		return shResult{out: o, err: e, status: sh.Status}
	}
	return shResult{}
}

func cmdSource(sh *LinuxShell, a []string, _ []byte) shResult {
	if len(a) < 2 {
		return fail("-bash: source: filename argument required\n", 2)
	}
	data, err := sh.FS.ReadFile(sh.abs(a[1]))
	if err != nil {
		return fail(fmt.Sprintf("-bash: %s: No such file or directory\n", a[1]), 1)
	}
	if strings.HasSuffix(a[1], ".bashrc") || strings.HasSuffix(a[1], ".profile") {
		return shResult{}
	}
	sh.logNested(string(data), "source "+a[1])
	o, e := sh.runScript(string(data), nil)
	return shResult{out: o, err: e, status: sh.Status}
}

func cmdPassthrough(sh *LinuxShell, a []string, in []byte) shResult {
	if len(a) < 2 {
		return shResult{}
	}
	o, e, st := sh.exec(a[1:], in)
	return shResult{o, e, st}
}

func cmdNohup(sh *LinuxShell, a []string, in []byte) shResult {
	if len(a) < 2 {
		return fail("nohup: missing operand\nTry 'nohup --help' for more information.\n", 125)
	}
	o, e, st := sh.exec(a[1:], in)
	_ = sh.FS.WriteFile(sh.abs("nohup.out"), append(e, o...), true, sh.User)
	return shResult{err: []byte("nohup: ignoring input and appending output to 'nohup.out'\n"), status: st}
}

func cmdSudo(sh *LinuxShell, a []string, in []byte) shResult {
	i := 1
	for i < len(a) && strings.HasPrefix(a[i], "-") {
		if a[i] == "-u" {
			i++
		}
		i++
	}
	if i >= len(a) {
		return fail("usage: sudo -h | -K | -k | -V\n", 1)
	}
	if a[i] == "su" || a[i] == "-i" || a[i] == "bash" && len(a) == i+1 {
		return shResult{}
	}
	user := sh.User
	sh.User = "root"
	o, e, st := sh.exec(a[i:], in)
	sh.User = user
	return shResult{o, e, st}
}

func cmdExit(sh *LinuxShell, a []string, _ []byte) shResult {
	sh.Exited = true
	st := sh.Status
	if len(a) > 1 {
		if n, err := strconv.Atoi(a[1]); err == nil {
			st = n & 0xff
		}
	}
	if sh.Interactive {
		return shResult{out: []byte("logout\n"), status: st}
	}
	return shResult{status: st}
}

func cmdHelp(_ *LinuxShell, _ []string, _ []byte) shResult {
	return okOut(`GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)
These shell commands are defined internally.  Type ` + "`help'" + ` to see this list.
Type ` + "`help name'" + ` to find out more about the function ` + "`name'" + `.
Use ` + "`info bash'" + ` to find out more about the shell in general.
Use ` + "`man -k'" + ` or ` + "`info'" + ` to find out more about commands not in this list.

A star (*) next to a name means that the command is disabled.

 job_spec [&]                            history [-c] [-d offset] [n] or hist>
 (( expression ))                        if COMMANDS; then COMMANDS; [ elif C>
 . filename [arguments]                  jobs [-lnprs] [jobspec ...] or jobs >
 :                                       kill [-s sigspec | -n signum | -sigs>
 [ arg... ]                              let arg [arg ...]
 [[ expression ]]                        local [option] name[=value] ...
 alias [-p] [name[=value] ... ]          logout [n]
 bg [job_spec ...]                       mapfile [-d delim] [-n count] [-O or>
 bind [-lpsvPSVX] [-m keymap] [-f file>  popd [-n] [+N | -N]
 break [n]                               printf [-v var] format [arguments]
 builtin [shell-builtin [arg ...]]       pushd [-n] [+N | -N | dir]
 caller [expr]                           pwd [-LP]
 case WORD in [PATTERN [| PATTERN]...)>  read [-ers] [-a array] [-d delim] [->
 cd [-L|[-P [-e]] [-@]] [dir]            readarray [-d delim] [-n count] [-O >
 command [-pVv] command [arg ...]        readonly [-aflp] [name[=value] ...] >
 compgen [-abcdefgjksuv] [-o option] [>  return [n]
 complete [-abcdefgjksuv] [-pr] [-DEI]>  select NAME [in WORDS ... ;] do COMM>
 declare [-aAfFgiIlnrtux] [-p] [name[=>  set [-abefhkmnptuvxBCHP] [-o option->
 dirs [-clpv] [+N] [-N]                  shift [n]
 echo [-neE] [arg ...]                   shopt [-pqsu] [-o] [optname ...]
 enable [-a] [-dnps] [-f filename] [na>  source filename [arguments]
 eval [arg ...]                          suspend [-f]
 exec [-cl] [-a name] [command [argume>  test [expr]
 exit [n]                                time [-p] pipeline
 export [-fn] [name[=value] ...] or ex>  times
 false                                   trap [-lp] [[arg] signal_spec ...]
 fc [-e ename] [-lnr] [first] [last] o>  true
 fg [job_spec]                           type [-afptP] name [name ...]
 for NAME [in WORDS ... ] ; do COMMAND>  typeset [-aflnrtux] [-p] name[=value>
 function name { COMMANDS ; } or name >  ulimit [-SHabcdefiklmnpqrstuvxPT] [l>
 getopts optstring name [arg ...]        umask [-p] [-S] [mode]
 hash [-lr] [-p pathname] [-dt] [name >  unalias [-a] name [name ...]
 help [-dms] [pattern ...]               unset [-f] [-v] [-n] [name ...]
`)
}

// ---- downloads ----

func (sh *LinuxShell) download(rawURL, filename string) int {
	if sh.LogEvent == nil {
		return 0
	}
	fields := map[string]interface{}{}
	for k, v := range sh.BaseFields {
		fields[k] = v
	}
	return captureDownload(rawURL, filename, sh.SrcIP, fields, sh.LogEvent)
}

func normalizeURL(u string) string {
	if !strings.Contains(u, "://") {
		return "http://" + u
	}
	return u
}

func urlHost(u string) string {
	rest := u[strings.Index(u, "://")+3:]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

func urlFile(u string) string {
	rest := u[strings.Index(u, "://")+3:]
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	i := strings.IndexByte(rest, '/')
	if i < 0 || strings.HasSuffix(rest, "/") {
		return "index.html"
	}
	return sanitizeFilename(path.Base(rest[i:]))
}

func cmdWget(sh *LinuxShell, a []string, _ []byte) shResult {
	var urls []string
	out := ""
	quietMode := false
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "-O" && i+1 < len(a):
			out = a[i+1]
			i++
		case strings.HasPrefix(x, "-O") && len(x) > 2:
			out = x[2:]
		case strings.HasPrefix(x, "--output-document="):
			out = strings.TrimPrefix(x, "--output-document=")
		case x == "-q" || x == "-nv" || x == "-qO-":
			quietMode = true
			if x == "-qO-" {
				out = "-"
			}
		case x == "-P" && i+1 < len(a):
			i++
		case strings.HasPrefix(x, "-"):
		default:
			urls = append(urls, normalizeURL(x))
		}
	}
	if len(urls) == 0 {
		return fail("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n", 1)
	}
	var r shResult
	for _, u := range urls {
		name := urlFile(u)
		target := out
		if target == "" {
			target = name
		}
		size := sh.download(u, name)
		if size == 0 {
			size = len(fakeDownloadedScript)
		}
		now := time.Now().UTC().Format("2006-01-02 15:04:05")
		if !quietMode {
			host := urlHost(u)
			r.err = append(r.err, []byte(fmt.Sprintf("--%s--  %s\nConnecting to %s... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: %d [application/octet-stream]\nSaving to: ‘%s’\n\n%-20s100%%[===================>] %7d  --.-KB/s    in 0s      \n\n%s (12.4 MB/s) - ‘%s’ saved [%d/%d]\n\n",
				now, u, host, size, target, target, size, now, target, size, size))...)
		}
		if target == "-" {
			r.out = append(r.out, fakeDownloadedScript...)
			continue
		}
		if err := sh.FS.WriteFile(sh.abs(target), fakeDownloadedScript, false, sh.User); err != nil {
			r.err = append(r.err, []byte(fmt.Sprintf("%s: %s\n", target, err))...)
			r.status = 1
		}
	}
	return r
}

func cmdCurl(sh *LinuxShell, a []string, _ []byte) shResult {
	var urls []string
	out := ""
	remoteName := false
	silent := false
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "-o" && i+1 < len(a):
			out = a[i+1]
			i++
		case x == "--output" && i+1 < len(a):
			out = a[i+1]
			i++
		case x == "-O" || x == "--remote-name":
			remoteName = true
		case (x == "-H" || x == "-d" || x == "-X" || x == "-A" || x == "-u" || x == "-e" || x == "--data" || x == "--header" || x == "-m") && i+1 < len(a):
			i++
		case strings.HasPrefix(x, "-") && !strings.HasPrefix(x, "--"):
			if strings.Contains(x, "s") {
				silent = true
			}
			if strings.HasSuffix(x, "o") && i+1 < len(a) {
				out = a[i+1]
				i++
			}
			if strings.Contains(x, "O") {
				remoteName = true
			}
		case strings.HasPrefix(x, "-"):
		default:
			urls = append(urls, normalizeURL(x))
		}
	}
	if len(urls) == 0 {
		return fail("curl: try 'curl --help' or 'curl --manual' for more information\n", 2)
	}
	var r shResult
	for _, u := range urls {
		name := urlFile(u)
		size := sh.download(u, name)
		if size == 0 {
			size = len(fakeDownloadedScript)
		}
		target := out
		if remoteName && target == "" {
			target = name
		}
		if target == "" || target == "-" {
			r.out = append(r.out, fakeDownloadedScript...)
			continue
		}
		if !silent {
			r.err = append(r.err, []byte(fmt.Sprintf("  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n100 %5d  100 %5d    0     0  48211      0 --:--:-- --:--:-- --:--:-- 48211\n", size, size))...)
		}
		if err := sh.FS.WriteFile(sh.abs(target), fakeDownloadedScript, false, sh.User); err != nil {
			r.err = append(r.err, []byte(fmt.Sprintf("Warning: Failed to open the file %s: %s\ncurl: (23) Failure writing output to destination\n", target, err))...)
			r.status = 23
		}
	}
	return r
}

func cmdCrontab(sh *LinuxShell, a []string, stdin []byte) shResult {
	file := "/var/spool/cron/crontabs/" + sh.User
	flags, ops := splitFlags(a[1:])
	switch {
	case strings.Contains(flags, "l"):
		data, err := sh.FS.ReadFile(file)
		if err != nil || len(data) == 0 {
			return fail("no crontab for "+sh.User+"\n", 1)
		}
		return shResult{out: data}
	case strings.Contains(flags, "r"):
		_ = sh.FS.Remove(file, false)
		return shResult{}
	case len(ops) == 1 && ops[0] == "-" || len(ops) == 0 && len(stdin) > 0:
		_ = sh.FS.WriteFile(file, stdin, false, sh.User)
		return shResult{}
	case len(ops) == 1:
		data, err := sh.FS.ReadFile(sh.abs(ops[0]))
		if err != nil {
			return fail(fmt.Sprintf("%s: No such file or directory\n", ops[0]), 1)
		}
		_ = sh.FS.WriteFile(file, data, false, sh.User)
		return shResult{}
	}
	return shResult{err: []byte("no crontab for " + sh.User + " - using an empty one\n")}
}

func cmdSystemctl(_ *LinuxShell, a []string, _ []byte) shResult {
	if len(a) >= 3 && a[1] == "status" {
		unit := strings.TrimSuffix(a[2], ".service")
		known := map[string]string{"ssh": "OpenBSD Secure Shell server", "sshd": "OpenBSD Secure Shell server", "nginx": "A high performance web server and a reverse proxy server", "cron": "Regular background program processing daemon"}
		desc, found := known[unit]
		if !found {
			return fail(fmt.Sprintf("Unit %s.service could not be found.\n", unit), 4)
		}
		return okOut(fmt.Sprintf("● %s.service - %s\n     Loaded: loaded (/lib/systemd/system/%s.service; enabled; vendor preset: enabled)\n     Active: active (running)\n", unit, desc, unit))
	}
	return shResult{}
}

func cmdApt(sh *LinuxShell, a []string, _ []byte) shResult {
	if sh.User != "root" {
		return fail("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n", 100)
	}
	if len(a) > 1 && (a[1] == "install" || a[1] == "update" || a[1] == "upgrade") {
		return fail("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 2231 (unattended-upgr)\nN: Be aware that removing the lock file is not a solution and may break your system.\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?\n", 100)
	}
	return shResult{}
}

// ---- network ----

func cmdIfconfig(sh *LinuxShell, _ []string, _ []byte) shResult {
	return okOut(fmt.Sprintf("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet %s  netmask %s  broadcast 192.168.1.255\n        inet6 fe80::215:5dff:fe00:1a2b  prefixlen 64  scopeid 0x20<link>\n        ether %s  txqueuelen 1000  (Ethernet)\n        RX packets 1849203  bytes 1294729340 (1.2 GB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets 902114  bytes 188392011 (188.3 MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n        RX packets 30124  bytes 2410234 (2.4 MB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets 30124  bytes 2410234 (2.4 MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n", sh.P.IP, sh.P.Netmask, sh.P.MAC))
}

func cmdIP(sh *LinuxShell, a []string, _ []byte) shResult {
	sub := "help"
	if len(a) > 1 {
		sub = a[1]
	}
	switch {
	case strings.HasPrefix(sub, "a"):
		return okOut(fmt.Sprintf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n    link/ether %s brd ff:ff:ff:ff:ff:ff\n    altname enp0s3\n    inet %s/24 brd 192.168.1.255 scope global eth0\n       valid_lft forever preferred_lft forever\n    inet6 fe80::215:5dff:fe00:1a2b/64 scope link \n       valid_lft forever preferred_lft forever\n", sh.P.MAC, sh.P.IP))
	case strings.HasPrefix(sub, "r"):
		return okOut(fmt.Sprintf("default via %s dev eth0 proto static \n192.168.1.0/24 dev eth0 proto kernel scope link src %s \n", sh.P.Gateway, sh.P.IP))
	case strings.HasPrefix(sub, "l"):
		return okOut(fmt.Sprintf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\n    link/ether %s brd ff:ff:ff:ff:ff:ff\n", sh.P.MAC))
	case strings.HasPrefix(sub, "n"):
		return okOut(fmt.Sprintf("%s dev eth0 lladdr 00:15:5d:00:01:01 REACHABLE\n", sh.P.Gateway))
	}
	return fail("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       ip [ -force ] -batch filename\nwhere  OBJECT := { address | addrlabel | fou | help | ila | ioam | l2tp | link |\n                   macsec | maddress | monitor | mptcp | mroute | mrule |\n                   neighbor | neighbour | netconf | netns | nexthop | ntable |\n                   ntbl | route | rule | sr | tap | tcpmetrics |\n                   token | tunnel | tuntap | vrf | xfrm }\n", 255)
}

func cmdRoute(sh *LinuxShell, _ []string, _ []byte) shResult {
	return okOut(fmt.Sprintf("Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n0.0.0.0         %-15s 0.0.0.0         UG    0      0        0 eth0\n192.168.1.0     0.0.0.0         255.255.255.0   U     0      0        0 eth0\n", sh.P.Gateway))
}

func cmdNetstat(sh *LinuxShell, a []string, _ []byte) shResult {
	peer := fmt.Sprintf("%s:%d", sh.SrcIP, sh.SrcPort)
	if a[0] == "ss" {
		return okOut(fmt.Sprintf("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\ntcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*            \ntcp   LISTEN 0      511          0.0.0.0:80         0.0.0.0:*            \ntcp   LISTEN 0      4096   127.0.0.53%%lo:53         0.0.0.0:*            \ntcp   ESTAB  0      0      %s:22 %s           \ntcp   LISTEN 0      128             [::]:22            [::]:*            \n", sh.P.IP, peer))
	}
	return okOut(fmt.Sprintf("Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State      \ntcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN     \ntcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN     \ntcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN     \ntcp        0     36 %-23s %-23s ESTABLISHED\ntcp6       0      0 :::22                   :::*                    LISTEN     \nudp        0      0 127.0.0.53:53           0.0.0.0:*                          \n", sh.P.IP+":22", peer))
}

func cmdPing(_ *LinuxShell, a []string, _ []byte) shResult {
	host := lastArg(a)
	if host == "" {
		return fail("ping: usage error: Destination address required\n", 1)
	}
	return fail(fmt.Sprintf("PING %s 56(84) bytes of data.\n\n--- %s ping statistics ---\n4 packets transmitted, 0 received, 100%% packet loss, time 3062ms\n\n", host, host), 1)
}

func cmdStty(sh *LinuxShell, a []string, _ []byte) shResult {
	if !sh.Interactive {
		return fail("stty: 'standard input': Inappropriate ioctl for device\n", 1)
	}
	if len(a) < 2 {
		return okOut("speed 38400 baud; line = 0;\n-brkint -imaxbel iutf8\n")
	}
	switch a[1] {
	case "size":
		_, c, r := sh.Win.get()
		return okOut(fmt.Sprintf("%d %d\n", r, c))
	case "-a", "--all":
		_, c, r := sh.Win.get()
		return okOut(fmt.Sprintf("speed 38400 baud; rows %d; columns %d; line = 0;\n", r, c) +
			"intr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>; eol2 = <undef>; swtch = <undef>; start = ^Q; stop = ^S; susp = ^Z; rprnt = ^R; werase = ^W; lnext = ^V; discard = ^O; min = 1; time = 0;\n" +
			"-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts\n" +
			"-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr icrnl ixon -ixoff -iuclc -ixany -imaxbel iutf8\n" +
			"opost -olcuc -ocrnl onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0 ff0\n" +
			"isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt echoctl echoke -flusho -extproc\n")
	}
	return shResult{}
}
