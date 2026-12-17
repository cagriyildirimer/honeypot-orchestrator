package tcp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/profiles"
	"honeypot-orchestrator/backend/internal/services"
)

const (
	sshHandshakeTimeout = 30 * time.Second
	sshIdleTimeout      = 300 * time.Second
	sshMaxSession       = time.Hour
	sshMaxChannels      = 4
)

type SSHHoneypot struct {
	baseService    *services.BaseTCPService
	profile        services.ProfileHolder
	config         *ssh.ServerConfig
	attempts       map[string]int
	attemptsMu     sync.Mutex
	virtualFiles   map[string]map[string][]byte // maps srcIP -> (filename -> content)
	virtualFilesMu sync.Mutex
}

func NewSSHHoneypot(
	name string,
	host string,
	port int,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
	initialProfile *profiles.HoneypotProfile,
) *SSHHoneypot {
	s := &SSHHoneypot{
		attempts:     make(map[string]int),
		virtualFiles: make(map[string]map[string][]byte),
	}
	s.profile.Store(initialProfile)

	s.baseService = services.NewBaseTCPService(name, host, port, el, ds, s.handleRawConn)
	return s
}

func (s *SSHHoneypot) addVirtualFile(srcIP string, filename string, content []byte) {
	s.virtualFilesMu.Lock()
	defer s.virtualFilesMu.Unlock()
	if s.virtualFiles[srcIP] == nil {
		s.virtualFiles[srcIP] = make(map[string][]byte)
	}
	s.virtualFiles[srcIP][filename] = content
}

func (s *SSHHoneypot) getVirtualFileContent(srcIP string, filename string) ([]byte, bool) {
	s.virtualFilesMu.Lock()
	defer s.virtualFilesMu.Unlock()
	if userFiles, ok := s.virtualFiles[srcIP]; ok {
		if content, ok := userFiles[filename]; ok {
			return content, true
		}
	}
	return nil, false
}

func (s *SSHHoneypot) Name() string {
	return s.baseService.Name()
}

func (s *SSHHoneypot) Port() int {
	return s.baseService.Port()
}

func (s *SSHHoneypot) IsRunning() bool {
	return s.baseService.IsRunning()
}

func (s *SSHHoneypot) Start(ctx context.Context) error {
	// Dynamically generate RSA key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return err
	}

	bannerStr := s.profile.Load().SSH.Banner
	version := "OpenSSH_8.9p1 Ubuntu-3"
	if strings.HasPrefix(bannerStr, "SSH-2.0-") {
		version = strings.TrimSpace(bannerStr[8:])
	} else {
		version = strings.TrimSpace(bannerStr)
	}

	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			srcIP, srcPortStr, _ := net.SplitHostPort(conn.RemoteAddr().String())
			var srcPort int
			fmt.Sscanf(srcPortStr, "%d", &srcPort)
			s.attemptsMu.Lock()
			s.attempts[srcIP]++
			count := s.attempts[srcIP]
			s.attemptsMu.Unlock()

			passStr := string(password)
			// Allow authentication on 2nd attempt if non-empty
			accepted := count >= 2 && len(strings.TrimSpace(conn.User())) > 0 && len(strings.TrimSpace(passStr)) > 0
			outcome := "Access Denied"
			if accepted {
				outcome = "Accepted"
			}
			s.baseService.LogEvent("login_attempt", map[string]interface{}{
				"src_ip":   srcIP,
				"src_port": srcPort,
				"profile":  s.profile.Load().Name,
				"username": conn.User(),
				"password": passStr,
				"accepted": accepted,
				"summary":  fmt.Sprintf("SSH Login attempted for username='%s' password='%s' (%s)", conn.User(), passStr, outcome),
			})

			if accepted {
				// The accepted password is carried to login_success.
				return &ssh.Permissions{Extensions: map[string]string{"password": passStr}}, nil
			}

			return nil, fmt.Errorf("password rejected")
		},
		ServerVersion: "SSH-2.0-" + version,
	}
	config.AddHostKey(signer)
	s.config = config

	return s.baseService.Start(ctx)
}

func (s *SSHHoneypot) Stop() error {
	return s.baseService.Stop()
}

func (s *SSHHoneypot) Proto() string {
	return s.baseService.Proto()
}

func (s *SSHHoneypot) SetProfile(prof *profiles.HoneypotProfile) {
	s.profile.Store(prof)
}

func (s *SSHHoneypot) handleRawConn(ctx context.Context, conn net.Conn) error {
	srcIP, srcPortStr, _ := net.SplitHostPort(conn.RemoteAddr().String())
	var srcPort int
	fmt.Sscanf(srcPortStr, "%d", &srcPort)

	s.baseService.LogEvent("connection", map[string]interface{}{
		"src_ip":   srcIP,
		"src_port": srcPort,
	})

	// D-13: a client that never finishes the handshake must not hold the
	// socket forever. After authentication the same wrapper enforces an
	// idle timeout and a maximum session length.
	start := time.Now()
	cc := newCaptureConn(conn)
	dc := newDeadlineConn(cc, sshIdleTimeout, start.Add(sshHandshakeTimeout))
	sshConn, chans, reqs, err := ssh.NewServerConn(dc, s.config)
	// The client's version and KEXINIT are sent before authentication, so
	// they are known even when the handshake or every login failed.
	s.logClientFingerprint(conn, cc.captured(), srcIP, srcPort)
	if err != nil {
		s.baseService.LogEvent("client_disconnected", map[string]interface{}{
			"src_ip":   srcIP,
			"src_port": srcPort,
		})
		return err
	}
	dc.setAbsolute(start.Add(sshMaxSession))
	defer sshConn.Close()

	password := ""
	if sshConn.Permissions != nil {
		password = sshConn.Permissions.Extensions["password"]
	}
	if sess := s.baseService.SessionForConn(conn); sess != nil {
		sess.SetAttr("username", sshConn.User())
	}
	s.baseService.LogEvent("login_success", map[string]interface{}{
		"src_ip":   srcIP,
		"src_port": srcPort,
		"profile":  s.profile.Load().Name,
		"username": sshConn.User(),
		"password": password,
		"summary":  fmt.Sprintf("SSH Authentication succeeded for user '%s'", sshConn.User()),
	})

	go ssh.DiscardRequests(reqs)

	// The session must be captured now: recordings are saved when a
	// channel ends, which can be after the connection was unregistered.
	sess := s.baseService.SessionForConn(conn)
	var openChannels atomic.Int32
	chanIdx := 0
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		if openChannels.Add(1) > sshMaxChannels {
			openChannels.Add(-1)
			newChan.Reject(ssh.ResourceShortage, "too many open channels")
			continue
		}

		channel, requests, err := newChan.Accept()
		if err != nil {
			openChannels.Add(-1)
			continue
		}

		chanIdx++
		go func(ch ssh.Channel, reqs <-chan *ssh.Request, idx int) {
			defer openChannels.Add(-1)
			// Everything the attacker types and sees on this channel is
			// recorded for keystroke-level replay.
			rec := services.NewTTYRecorder(80, 24, "", false)
			rch := &recordedChannel{Channel: ch, rec: rec}
			started := false
			for req := range reqs {
				ok := false
				switch req.Type {
				case "pty-req":
					ok = true
					if pr, err := parsePtyRequest(req.Payload); err == nil {
						rec.SetSize(int(pr.Columns), int(pr.Rows), sanitizeSSHField(pr.Term))
					}
				case "window-change":
					ok = true
					if wc, err := parseWindowChange(req.Payload); err == nil {
						rec.Resize(int(wc.Columns), int(wc.Rows))
					}
				case "shell", "exec":
					// Only one shell or command per channel; a second one
					// would race the first for the same input stream.
					ok = !started
				}
				req.Reply(ok, nil)
				if !ok || started || (req.Type != "shell" && req.Type != "exec") {
					continue
				}
				started = true
				if req.Type == "shell" {
					go func() {
						s.handleSession(rch, sshConn.User(), srcIP, srcPort)
						s.baseService.SaveRecording(sess, rec, idx, "ssh shell")
					}()
				} else {
					cmd := parseExecCommand(req.Payload)
					go func() {
						s.handleExec(rch, cmd, sshConn.User(), srcIP, srcPort)
						s.baseService.SaveRecording(sess, rec, idx, "ssh exec")
					}()
				}
			}
		}(channel, requests, chanIdx)
	}

	return nil
}

func (s *SSHHoneypot) handleSession(channel ssh.Channel, username string, srcIP string, srcPort int) {
	defer channel.Close()

	isWindows := strings.Contains(s.profile.Load().Name, "windows")

	var welcome string
	if isWindows {
		welcome = "\r\nMicrosoft Windows [Version 10.0.17763.379]\r\n(c) 2018 Microsoft Corporation. Tüm hakları saklıdır.\r\n\r\n"
	} else {
		welcome = fmt.Sprintf("\r\nWelcome to Ubuntu 22.04 LTS (GNU/Linux 5.15.0-88-generic x86_64)\r\n\r\n * Documentation:  https://help.ubuntu.com\r\n * Management:     https://landscape.canonical.com\r\n * Support:        https://ubuntu.com/advantage\r\n\r\nLast login: Wed Jun  3 10:14:22 2026 from %s\r\n", srcIP)
	}

	_, _ = channel.Write([]byte(welcome))

	currentDir := "/root"
	if username != "root" {
		currentDir = "/home/" + username
	}
	if isWindows {
		currentDir = "C:\\Users\\" + username
	}

	reader := bufio.NewReader(channel)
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

		_, _ = channel.Write([]byte(prompt))

		lineBytes, err := readLine(reader, channel)
		if err != nil {
			break
		}

		cmd := strings.TrimSpace(string(lineBytes))
		if cmd == "" {
			continue
		}

		s.baseService.LogEvent("ssh_command", map[string]interface{}{
			"src_ip":   srcIP,
			"src_port": srcPort,
			"profile":  s.profile.Load().Name,
			"username": username,
			"command":  cmd,
			"summary":  fmt.Sprintf("SSH command executed by '%s': %s", username, cmd),
		})

		parts := strings.SplitN(cmd, " ", 2)
		baseCmd := strings.ToLower(parts[0])
		arg := ""
		if len(parts) > 1 {
			arg = parts[1]
		}

		if baseCmd == "exit" || baseCmd == "quit" {
			_, _ = channel.Write([]byte("logout\r\n"))
			break
		}

		response := s.executeMockCommand(channel, baseCmd, arg, username, &currentDir, isWindows, srcIP, srcPort)
		if response != "" {
			_, _ = channel.Write([]byte(response))
		}
	}
}

// readLine reads one interactive line with echo. At most maxLineLen bytes
// are kept; further input up to the newline is consumed but neither stored
// nor echoed (D-13).
func readLine(reader *bufio.Reader, channel ssh.Channel) ([]byte, error) {
	var line []byte
	for {
		b, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		// An interactive client with a PTY sends CR for Enter; scripts and
		// piped input send LF or CRLF. All three end the line (a CRLF pair
		// that arrives in one read counts once).
		if b == '\n' || b == '\r' {
			if b == '\r' && reader.Buffered() > 0 {
				if next, err := reader.Peek(1); err == nil && (next[0] == '\n' || next[0] == 0) {
					_, _ = reader.ReadByte()
				}
			}
			_, _ = channel.Write([]byte{'\r', '\n'})
			break
		}
		if b == 127 || b == 8 { // Backspace
			if len(line) > 0 {
				line = line[:len(line)-1]
				_, _ = channel.Write([]byte{8, ' ', 8})
			}
			continue
		}
		if len(line) >= maxLineLen {
			continue
		}
		line = append(line, b)
		_, _ = channel.Write([]byte{b}) // Echo back
	}
	return line, nil
}

func (s *SSHHoneypot) executeMockCommand(channel ssh.Channel, baseCmd, arg, username string, currentDir *string, isWindows bool, srcIP string, srcPort int) string {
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
			s.virtualFilesMu.Lock()
			if userFiles, ok := s.virtualFiles[srcIP]; ok {
				for name, content := range userFiles {
					filesList = append(filesList, fmt.Sprintf("2026-07-14  09:15           %5d %s", len(content), name))
				}
			}
			s.virtualFilesMu.Unlock()
			return fmt.Sprintf(" Directory of %s\r\n\r\n%s\r\n               %d File(s)\r\n               0 Dir(s)  42,919,203,840 bytes free\r\n", *currentDir, strings.Join(filesList, "\r\n"), len(filesList))
		case "type", "cat":
			if arg == "" {
				return "The syntax of the command is incorrect.\r\n"
			}
			if content, ok := s.getVirtualFileContent(srcIP, arg); ok {
				return string(content) + "\r\n"
			}
			return GetMockFileContent(arg)
		case "ipconfig":
			return "\r\nWindows IP Configuration\r\n\r\nEthernet adapter Ethernet0:\r\n\r\n   Connection-specific DNS Suffix  . : corp.local\r\n   IPv4 Address. . . . . . . . . . . : 192.168.1.240\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n   Default Gateway . . . . . . . . . : 192.168.1.1\r\n"
		case "systeminfo":
			return "Host Name:                 WIN-SRV2019\r\nOS Name:                   Microsoft Windows Server 2019 Standard\r\nOS Version:                10.0.17763 N/A Build 17763\r\nOS Manufacturer:           Microsoft Corporation\r\nOS Configuration:          Member Server\r\nOS Build Type:             Multiprocessor Free\r\nSystem Manufacturer:       VMware, Inc.\r\nSystem Model:              VMware Virtual Platform\r\nSystem Type:               x64-based PC\r\nProcessor(s):              1 Processor(s) Installed.\r\nBIOS Version:              VMware, Inc. VMW71.00V.13989454.B64.1906190538, 6/19/2019\r\nWindows Directory:         C:\\Windows\r\nSystem Directory:          C:\\Windows\\system32\r\nBoot Device:               \\Device\\HarddiskVolume1\r\nSystem Locale:             en-us;English (United States)\r\n"
		case "net":
			if strings.ToLower(arg) == "user" {
				return fmt.Sprintf("\r\nUser accounts for \\\\WIN-SRV2019\r\n\r\n-------------------------------------------------------------------------------\r\nAdministrator            Guest                    DefaultAccount           \r\nWDAGUtilityAccount       %s               \r\nThe command completed successfully.\r\n", username)
			}
			return "The syntax of this command is:\r\n\r\nNET [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\r\n      HELPMSG | LOCALGROUP | PAUSE | SESSION | SHARE | START | STATISTICS |\r\n      STOP | TIME | USE | USER | VIEW ]\r\n"
		case "netstat":
			return fmt.Sprintf("\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State\r\n  TCP    192.168.1.240:22       %s:%d     ESTABLISHED\r\n  TCP    192.168.1.240:3389     0.0.0.0:0              LISTENING\r\n  TCP    192.168.1.240:445      0.0.0.0:0              LISTENING\r\n", srcIP, srcPort)
		case "help":
			return "Supported commands: whoami, cd, dir, ls, type, cat, ipconfig, systeminfo, net user, netstat, help, exit\r\n"
		default:
			return fmt.Sprintf("'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", baseCmd)
		}
	} else {
		// Linux
		switch baseCmd {
		case "whoami":
			return fmt.Sprintf("%s\r\n", username)
		case "id":
			if username == "root" {
				return "uid=0(root) gid=0(root) groups=0(root)\r\n"
			}
			return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s)\r\n", username, username, username)
		case "pwd":
			return fmt.Sprintf("%s\r\n", *currentDir)
		case "cd":
			if arg == "" || arg == "~" {
				if username == "root" {
					*currentDir = "/root"
				} else {
					*currentDir = "/home/" + username
				}
				return ""
			}
			*currentDir = ResolveLinuxPath(*currentDir, arg)
			return ""
		case "ls", "dir":
			if strings.Contains(*currentDir, "etc") {
				return "passwd  group  hosts  resolv.conf\r\n"
			}
			filesList := []string{"Desktop", "Documents", "Downloads", "notes.txt"}
			s.virtualFilesMu.Lock()
			if userFiles, ok := s.virtualFiles[srcIP]; ok {
				for name := range userFiles {
					filesList = append(filesList, name)
				}
			}
			s.virtualFilesMu.Unlock()
			return strings.Join(filesList, "  ") + "\r\n"
		case "cat":
			if arg == "" {
				return ""
			}
			if content, ok := s.getVirtualFileContent(srcIP, arg); ok {
				return string(content) + "\r\n"
			}
			return GetMockFileContent(arg)
		case "wget", "curl":
			return runDownloadCommand(channel, baseCmd, arg, srcIP,
				map[string]interface{}{"src_ip": srcIP, "src_port": srcPort, "profile": s.profile.Load().Name, "username": username},
				s.baseService.LogEvent,
				func(name string, content []byte) { s.addVirtualFile(srcIP, name, content) })
		case "ifconfig", "ip":
			return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n        inet 192.168.1.240  netmask 255.255.255.0  broadcast 192.168.1.255\r\n        ether 00:15:5d:00:1a:2b  txqueuelen 1000  (Ethernet)\r\n"
		case "uname":
			if strings.Contains(arg, "-a") {
				return "Linux ubuntu-srv 5.15.0-88-generic #98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\r\n"
			}
			return "Linux\r\n"
		case "help":
			return "Supported commands: whoami, id, pwd, cd, ls, cat, wget, curl, ifconfig, ip, uname -a, help, exit\r\n"
		default:
			return fmt.Sprintf("bash: %s: command not found\r\n", baseCmd)
		}
	}
}

func init() {
	services.Registry["ssh"] = func(name, host string, port int, el *logger.EventLogger, ds *defense.DefenseSystem, prof *profiles.HoneypotProfile) services.HoneypotService {
		return NewSSHHoneypot(name, host, port, el, ds, prof)
	}
}

func (s *SSHHoneypot) PortNameHost() string {
	return s.baseService.PortNameHost()
}

// logClientFingerprint logs the SSH client identification and HASSH, and
// records them on the session.
func (s *SSHHoneypot) logClientFingerprint(conn net.Conn, hello []byte, srcIP string, srcPort int) {
	fp, ok := parseSSHClientHello(hello)
	if fp.ClientVersion == "" {
		return
	}
	fields := map[string]interface{}{
		"src_ip":         srcIP,
		"src_port":       srcPort,
		"client_version": fp.ClientVersion,
		"summary":        fmt.Sprintf("SSH client %s", fp.ClientVersion),
	}
	if sess := s.baseService.SessionForConn(conn); sess != nil {
		sess.SetAttr("client_version", fp.ClientVersion)
		if ok {
			sess.SetAttr("hassh", fp.HASSH)
		}
	}
	if ok {
		fields["hassh"] = fp.HASSH
		fields["hassh_algorithms"] = fp.HASSHAlgorithms
		fields["summary"] = fmt.Sprintf("SSH client %s (HASSH %s)", fp.ClientVersion, fp.HASSH)
	}
	s.baseService.LogEvent("ssh_client_fingerprint", fields)
}

// handleExec runs a command sent with "ssh host cmd" (no shell). Commands
// separated by ';' run one after the other, like sh -c would.
func (s *SSHHoneypot) handleExec(channel ssh.Channel, cmd, username, srcIP string, srcPort int) {
	defer channel.Close()
	if rc, ok := channel.(*recordedChannel); ok {
		rc.rec.Input([]byte(cmd + "\n"))
	}
	s.baseService.LogEvent("ssh_command", map[string]interface{}{
		"src_ip":   srcIP,
		"src_port": srcPort,
		"profile":  s.profile.Load().Name,
		"username": username,
		"command":  cmd,
		"mode":     "exec",
		"summary":  fmt.Sprintf("SSH exec by '%s': %s", username, cmd),
	})

	isWindows := strings.Contains(s.profile.Load().Name, "windows")
	currentDir := "/root"
	if username != "root" {
		currentDir = "/home/" + username
	}
	if isWindows {
		currentDir = "C:\\Users\\" + username
	}
	for _, part := range strings.Split(cmd, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.SplitN(part, " ", 2)
		arg := ""
		if len(fields) > 1 {
			arg = fields[1]
		}
		if out := s.executeMockCommand(channel, strings.ToLower(fields[0]), arg, username, &currentDir, isWindows, srcIP, srcPort); out != "" {
			_, _ = channel.Write([]byte(out))
		}
	}
	_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
}
