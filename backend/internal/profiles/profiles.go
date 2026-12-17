package profiles

type TelnetProfile struct {
	Banner              string
	PasswordPrompt      string
	LoginFailedResponse string
}

// HTTPProfile picks the web server persona: nginx, iis or fortigate.
type HTTPProfile struct {
	Persona string
}

type FTPProfile struct {
	Banner              string
	UserPromptResponse  string
	LoginFailedResponse string
	QuitResponse        string
	FallbackResponse    string
}

type SSHProfile struct {
	Banner string
}

type SMBProfile struct {
	Hostname      string
	Domain        string
	DNSDomain     string
	NativeOS      string
	NativeLanman  string
	SigningPolicy int
}

// NameResolutionProfile controls the LLMNR / NBT-NS decoys (D-55). Only the
// listed names are answered; every other query is logged and left
// unanswered so production clients on the LAN keep resolving normally.
// Matching is case-insensitive on the first label. The list can be extended
// at runtime with HONEYPOT_NAME_DECOYS (comma separated).
type NameResolutionProfile struct {
	DecoyNames []string
}

type HoneypotProfile struct {
	Name           string
	DisplayName    string
	Services       []string
	Telnet         TelnetProfile
	HTTP           HTTPProfile
	FTP            FTPProfile
	SSH            SSHProfile
	SMB            SMBProfile
	NameResolution NameResolutionProfile
}

var Profiles = map[string]*HoneypotProfile{
	"empty": {
		Name:        "empty",
		DisplayName: "Empty Profile",
		Services:    []string{},
		Telnet: TelnetProfile{
			Banner:              "",
			PasswordPrompt:      "",
			LoginFailedResponse: "",
		},
		FTP: FTPProfile{
			Banner:              "",
			UserPromptResponse:  "",
			LoginFailedResponse: "",
			QuitResponse:        "",
			FallbackResponse:    "",
		},
		SSH: SSHProfile{
			Banner: "",
		},
		SMB: SMBProfile{
			Hostname:      "WORKGROUP",
			Domain:        "WORKGROUP",
			DNSDomain:     "localdomain",
			NativeOS:      "Windows 10 Pro 19042",
			NativeLanman:  "Windows 10 6.3",
			SigningPolicy: 0,
		},
	},
	"linux_server": {
		Name:        "linux_server",
		DisplayName: "Linux Server Profile",
		Services:    []string{"http_linux", "ssh_linux", "ftp_linux", "telnet_linux"},
		HTTP:        HTTPProfile{Persona: "nginx"},
		Telnet: TelnetProfile{
			Banner:              "Ubuntu 22.04.3 LTS\r\nubuntu-srv login: ",
			PasswordPrompt:      "Password: ",
			LoginFailedResponse: "\r\nLogin incorrect\r\n",
		},
		FTP: FTPProfile{
			Banner:              "220 ProFTPD Server (Ubuntu) [127.0.0.1]\r\n",
			UserPromptResponse:  "331 Password required\r\n",
			LoginFailedResponse: "530 Login incorrect\r\n",
			QuitResponse:        "221 Goodbye\r\n",
			FallbackResponse:    "502 Command not implemented\r\n",
		},
		SSH: SSHProfile{
			Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n",
		},
		SMB: SMBProfile{
			Hostname:      "ubuntu-srv",
			Domain:        "WORKGROUP",
			DNSDomain:     "localdomain",
			NativeOS:      "Samba 4.15.13-Ubuntu",
			NativeLanman:  "Samba 4.15.13-Ubuntu",
			SigningPolicy: 1,
		},
		NameResolution: NameResolutionProfile{
			DecoyNames: []string{"ubuntu-srv"},
		},
	},
	"windows_server": {
		Name:        "windows_server",
		DisplayName: "Windows Server Profile",
		Services:    []string{"http_windows", "dns_windows", "netbios_windows", "ldap_windows", "ldaps_windows", "mssql_windows", "rdp_windows", "smb_windows", "llmnr_windows", "nbtnns_windows", "ssh_windows", "rpc_windows", "winrm_windows", "ftp_windows"},
		HTTP:        HTTPProfile{Persona: "iis"},
		Telnet: TelnetProfile{
			Banner:              "Microsoft Telnet Service\r\nlogin: ",
			PasswordPrompt:      "Password: ",
			LoginFailedResponse: "\r\nLogon failure: unknown user name or bad password.\r\n",
		},
		FTP: FTPProfile{
			Banner:              "220 Microsoft FTP Service\r\n",
			UserPromptResponse:  "331 Password required\r\n",
			LoginFailedResponse: "530 User cannot log in.\r\n",
			QuitResponse:        "221 Goodbye.\r\n",
			FallbackResponse:    "500 Syntax error, command unrecognized.\r\n",
		},
		SSH: SSHProfile{
			Banner: "SSH-2.0-OpenSSH_for_Windows_9.5\r\n",
		},
		SMB: SMBProfile{
			Hostname:      "WIN-SRV2019",
			Domain:        "CORP",
			DNSDomain:     "corp.local",
			NativeOS:      "Windows Server 2019 Standard 17763",
			NativeLanman:  "Windows Server 2019 6.3",
			SigningPolicy: 1,
		},
		NameResolution: NameResolutionProfile{
			// The persona host plus the SQL server named in the SMB decoy
			// share (deployment_config.ini), so a follow-up lookup by an
			// attacker who read that file lands on the honeypot.
			DecoyNames: []string{"WIN-SRV2019", "SQL-PROD-01"},
		},
	},
}

func GetProfile(name string) *HoneypotProfile {
	p, ok := Profiles[name]
	if !ok {
		return Profiles["empty"]
	}
	return p
}
