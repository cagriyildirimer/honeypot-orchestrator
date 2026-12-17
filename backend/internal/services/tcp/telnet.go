package tcp

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/profiles"
	"honeypot-orchestrator/backend/internal/services"
)

type TelnetHoneypot struct {
	baseService    *services.BaseTCPService
	profile        services.ProfileHolder
	virtualFiles   map[string]map[string][]byte // maps srcIP -> (filename -> content)
	virtualFilesMu sync.Mutex
}

func NewTelnetHoneypot(
	name string,
	host string,
	port int,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
	initialProfile *profiles.HoneypotProfile,
) *TelnetHoneypot {
	t := &TelnetHoneypot{
		virtualFiles: make(map[string]map[string][]byte),
	}
	t.profile.Store(initialProfile)

	t.baseService = services.NewBaseTCPService(name, host, port, el, ds, t.handleClient)
	return t
}

func (t *TelnetHoneypot) addVirtualFile(srcIP string, filename string, content []byte) {
	t.virtualFilesMu.Lock()
	defer t.virtualFilesMu.Unlock()
	if t.virtualFiles[srcIP] == nil {
		t.virtualFiles[srcIP] = make(map[string][]byte)
	}
	t.virtualFiles[srcIP][filename] = content
}

func (t *TelnetHoneypot) getVirtualFileContent(srcIP string, filename string) ([]byte, bool) {
	t.virtualFilesMu.Lock()
	defer t.virtualFilesMu.Unlock()
	if userFiles, ok := t.virtualFiles[srcIP]; ok {
		if content, ok := userFiles[filename]; ok {
			return content, true
		}
	}
	return nil, false
}

func (t *TelnetHoneypot) Name() string {
	return t.baseService.Name()
}

func (t *TelnetHoneypot) Port() int {
	return t.baseService.Port()
}

func (t *TelnetHoneypot) Proto() string {
	return t.baseService.Proto()
}

func (t *TelnetHoneypot) IsRunning() bool {
	return t.baseService.IsRunning()
}

func (t *TelnetHoneypot) Start(ctx context.Context) error {
	return t.baseService.Start(ctx)
}

func (t *TelnetHoneypot) Stop() error {
	return t.baseService.Stop()
}

func (t *TelnetHoneypot) SetProfile(prof *profiles.HoneypotProfile) {
	t.profile.Store(prof)
}

func (t *TelnetHoneypot) handleClient(ctx context.Context, conn net.Conn) error {
	// Line-mode telnet clients echo locally, so typed input is part of what
	// the attacker saw; the recording says so in its header.
	rec := services.NewTTYRecorder(80, 24, "", true)
	sess := t.baseService.SessionForConn(conn)
	title := "telnet"
	defer func() { t.baseService.SaveRecording(sess, rec, 0, title) }()
	rawConn := conn
	conn = &recordedConn{Conn: conn, rec: rec}

	remoteAddr := conn.RemoteAddr()
	tcpAddr, ok := remoteAddr.(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("remote address is not TCP")
	}
	srcIP := tcpAddr.IP.String()
	srcPort := tcpAddr.Port

	t.baseService.LogEvent("connection", map[string]interface{}{
		"src_ip":   srcIP,
		"src_port": srcPort,
	})

	reader := bufio.NewReader(conn)
	telnetProf := t.profile.Load().Telnet

	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(telnetProf.Banner)); err != nil {
		return err
	}

	// Like login(1): three tries per connection, then the line drops.
	loginPrompt := telnetProf.Banner
	if i := strings.LastIndex(loginPrompt, "\n"); i >= 0 {
		loginPrompt = loginPrompt[i+1:]
	}
	for try := 0; try < 3; try++ {
		if try > 0 {
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write([]byte(telnetProf.LoginFailedResponse + loginPrompt)); err != nil {
				return err
			}
		}
		conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		usernameLine, err := readLimitedLine(reader, maxLineLen)
		if err != nil {
			return err
		}
		username := strings.TrimSpace(usernameLine)

		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(telnetProf.PasswordPrompt)); err != nil {
			return err
		}
		conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		passwordLine, err := readLimitedLine(reader, maxLineLen)
		if err != nil {
			return err
		}
		password := strings.TrimSpace(passwordLine)

		if d := checkLogin(t.baseService, "Telnet", t.profile.Load().Name, srcIP, srcPort, username, password); d.Accepted {
			t.baseService.LogEvent("login_success", map[string]interface{}{
				"src_ip":   srcIP,
				"src_port": srcPort,
				"profile":  t.profile.Load().Name,
				"username": username,
				"password": password,
				"summary":  fmt.Sprintf("Telnet Authentication succeeded for user '%s'", username),
			})
			prof := t.profile.Load()
			if !strings.Contains(prof.Name, "windows") && sandboxConfig().Wants(d.Breadcrumb != nil) {
				sessionID := ""
				if sess != nil {
					sessionID = sess.ID
				}
				var ok bool
				if reader, ok = t.runSandbox(conn, rawConn, rec, reader, prof, username, srcIP, srcPort, sessionID); ok {
					title = "telnet sandbox shell"
					return nil
				}
			}
			t.runTelnetShell(conn, reader, username, srcIP, srcPort)
			return nil
		}
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte(telnetProf.LoginFailedResponse))
	return nil
}

// runSandbox gives a selected telnet login a real bash in a sandbox. When
// none can be opened it returns false and a reader for the emulated shell
// (the client is back in line mode).
func (t *TelnetHoneypot) runSandbox(conn, rawConn net.Conn, rec *services.TTYRecorder, reader *bufio.Reader,
	prof *profiles.HoneypotProfile, username, srcIP string, srcPort int, sessionID string) (*bufio.Reader, bool) {
	tio := newTelnetIO(reader, rawConn, conn)
	// The input goroutine may still deliver a NAWS after the session
	// ended: never send on the closed channel.
	resizeCh := make(chan [2]int, 8)
	var resizeMu sync.Mutex
	resizeClosed := false
	defer func() {
		resizeMu.Lock()
		resizeClosed = true
		close(resizeCh)
		resizeMu.Unlock()
	}()
	// Record what the attacker typed, not the telnet commands around it.
	rc, _ := conn.(*recordedConn)
	if rc != nil {
		rc.skipInput.Store(true)
		tio.record = rec.Input
	}
	tio.startCharMode(rawConn, 1500*time.Millisecond)
	cols, rows, term := tio.cols, tio.rows, tio.term
	if cols <= 0 || rows <= 0 {
		cols, rows = 80, 24
	}
	if term == "" || term == "unknown" {
		term = "xterm"
	}
	rec.SetLocalEcho(false)
	rec.SetSize(cols, rows, term)
	tio.onResize = func(c, r int) {
		rec.Resize(c, r)
		resizeMu.Lock()
		defer resizeMu.Unlock()
		if resizeClosed {
			return
		}
		select {
		case resizeCh <- [2]int{c, r}:
		default:
		}
	}
	tgt := sandboxTarget{
		in: tio, out: tio, errOut: tio,
		finish:      func(int) { _ = rawConn.Close() },
		recordInput: rec.Input,
		cmdEvent:    "telnet_command",
		service:     t.baseService,
		profile:     prof,
		resize:      resizeCh,
		user:        username, srcIP: srcIP, srcPort: srcPort, sessionID: sessionID,
		term: term, cols: cols, rows: rows, tty: true,
	}
	if runSandbox(tgt) {
		return reader, true
	}
	tio.stopCharMode()
	rec.SetLocalEcho(true)
	if rc != nil {
		tio.record = nil
		rc.skipInput.Store(false)
	}
	return bufio.NewReader(tio), false
}

func (t *TelnetHoneypot) runTelnetShell(conn net.Conn, reader *bufio.Reader, username string, srcIP string, srcPort int) {
	isWindows := strings.Contains(t.profile.Load().Name, "windows")
	if !isWindows {
		t.runLinuxShell(conn, reader, username, srcIP, srcPort)
		return
	}

	var welcome string
	if isWindows {
		welcome = "\r\nMicrosoft Windows [Version 10.0.17763.379]\r\n(c) 2018 Microsoft Corporation. Tüm hakları saklıdır.\r\n\r\n"
	} else {
		welcome = fmt.Sprintf("\r\nWelcome to Ubuntu 22.04 LTS (GNU/Linux 5.15.0-88-generic x86_64)\r\n\r\nLast login: Wed Jun  3 10:14:22 2026 from %s\r\n", srcIP)
	}

	_, _ = conn.Write([]byte(welcome))

	currentDir := "/root"
	if username != "root" {
		currentDir = "/home/" + username
	}
	if isWindows {
		currentDir = "C:\\Users\\" + username
	}

	for {
		var prompt string
		if isWindows {
			prompt = fmt.Sprintf("%s>", currentDir)
		} else {
			suffix := "$ "
			if username == "root" {
				suffix = "# "
			}
			prompt = fmt.Sprintf("%s@ubuntu-srv:%s%s", username, currentDir, suffix)
		}

		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte(prompt))

		conn.SetReadDeadline(time.Now().Add(300 * time.Second))
		line, err := readLimitedLine(reader, maxLineLen)
		if err != nil {
			break
		}

		cmd := strings.TrimSpace(line)
		if cmd == "" {
			continue
		}

		t.baseService.LogEvent("telnet_command", map[string]interface{}{
			"src_ip":   srcIP,
			"src_port": srcPort,
			"profile":  t.profile.Load().Name,
			"username": username,
			"command":  cmd,
			"summary":  fmt.Sprintf("Telnet command executed by '%s': %s", username, cmd),
		})

		parts := strings.SplitN(cmd, " ", 2)
		baseCmd := strings.ToLower(parts[0])
		arg := ""
		if len(parts) > 1 {
			arg = parts[1]
		}

		if baseCmd == "exit" || baseCmd == "quit" {
			_, _ = conn.Write([]byte("logout\r\n"))
			break
		}

		response := t.executeMockCommand(conn, baseCmd, arg, username, &currentDir, isWindows, srcIP, srcPort)
		if response != "" {
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Write([]byte(response))
		}
	}
}

// runLinuxShell is the Ubuntu bash behind a telnet login.
func (t *TelnetHoneypot) runLinuxShell(conn net.Conn, reader *bufio.Reader, username, srcIP string, srcPort int) {
	prof := t.profile.Load()
	sh := newSessionShell(prof, username, srcIP, srcPort, t.baseService.LogEvent, "telnet_command")
	sh.Interactive = true
	write := func(b []byte) {
		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write(b)
	}
	write(crlf([]byte(linuxMOTD(sh.P))))
	for !sh.Exited {
		write([]byte(sh.Prompt()))
		conn.SetReadDeadline(time.Now().Add(300 * time.Second))
		line, err := readLimitedLine(reader, maxLineLen)
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		if cmd == "" {
			continue
		}
		t.baseService.LogEvent("telnet_command", map[string]interface{}{
			"src_ip":   srcIP,
			"src_port": srcPort,
			"profile":  prof.Name,
			"username": username,
			"command":  cmd,
			"cwd":      sh.Cwd,
			"summary":  fmt.Sprintf("Telnet command executed by '%s': %s", username, cmd),
		})
		write(crlf(sh.Run(cmd)))
	}
}

func (t *TelnetHoneypot) executeMockCommand(conn net.Conn, baseCmd, arg, username string, currentDir *string, isWindows bool, srcIP string, srcPort int) string {
	if isWindows {
		switch baseCmd {
		case "whoami":
			return fmt.Sprintf("win-srv2019\\%s\r\n", username)
		case "cd":
			if arg == "" {
				return fmt.Sprintf("%s\r\n", *currentDir)
			}
			if strings.ToLower(arg) == "c:" || strings.ToLower(arg) == "c:\\" || strings.ToLower(arg) == "c:/" {
				*currentDir = "C:"
				return ""
			}
			targetDir := ResolveWindowsPath(*currentDir, arg)
			*currentDir = targetDir
			return ""
		case "dir", "ls":
			var filesList []string
			filesList = []string{
				"2026-06-03  10:15             120 notes.txt",
				"2026-06-03  10:15             150 todo.txt",
			}
			t.virtualFilesMu.Lock()
			if userFiles, ok := t.virtualFiles[srcIP]; ok {
				for name, content := range userFiles {
					filesList = append(filesList, fmt.Sprintf("2026-07-14  09:15           %5d %s", len(content), name))
				}
			}
			t.virtualFilesMu.Unlock()
			return fmt.Sprintf(" Directory of %s\r\n\r\n%s\r\n               %d File(s)\r\n               0 Dir(s)  42,919,203,840 bytes free\r\n", *currentDir, strings.Join(filesList, "\r\n"), len(filesList))
		case "type", "cat":
			if arg == "" {
				return "The syntax of the command is incorrect.\r\n"
			}
			if content, ok := t.getVirtualFileContent(srcIP, arg); ok {
				return string(content) + "\r\n"
			}
			return GetMockFileContent(arg)
		case "ipconfig":
			return "\r\nWindows IP Configuration\r\n\r\nEthernet adapter Ethernet0:\r\n\r\n   Connection-specific DNS Suffix  . : corp.local\r\n   IPv4 Address. . . . . . . . . . . : 192.168.1.240\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n   Default Gateway . . . . . . . . . : 192.168.1.1\r\n"
		case "systeminfo":
			return "Host Name:                 WIN-SRV2019\r\nOS Name:                   Microsoft Windows Server 2019 Standard\r\nOS Version:                10.0.17763 N/A Build 17763\r\nOS Manufacturer:           Microsoft Corporation\r\nOS Configuration:          Member Server\r\nOS Build Type:             Multiprocessor Free\r\nSystem Manufacturer:       VMware, Inc.\r\nSystem Model:              VMware Virtual Platform\r\nSystem Type:               x64-based PC\r\nProcessor(s):              1 Processor(s) Installed.\r\nBIOS Version:              VMware, Inc. VMW71.00V.13989454.B64.1906190538, 6/19/2019\r\nWindows Directory:         C:\\Windows\r\nSystem Directory:          C:\\Windows\\system32\r\nBoot Device:               \\Device\\HarddiskVolume1\r\nSystem Locale:             en-us;English (United States)\r\n"
		case "help":
			return windowsCmdHelp
		default:
			return fmt.Sprintf("'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", baseCmd)
		}
	}
	return ""
}

func init() {
	services.Registry["telnet"] = func(name, host string, port int, el *logger.EventLogger, ds *defense.DefenseSystem, prof *profiles.HoneypotProfile) services.HoneypotService {
		return NewTelnetHoneypot(name, host, port, el, ds, prof)
	}
}

func (s *TelnetHoneypot) PortNameHost() string {
	return s.baseService.PortNameHost()
}
