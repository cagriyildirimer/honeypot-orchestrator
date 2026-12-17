package tcp

import (
	"strings"
)

func ResolveWindowsPath(current, target string) string {
	target = strings.ReplaceAll(target, "/", "\\")
	var parts []string
	if strings.HasPrefix(strings.ToLower(target), "c:\\") {
		parts = strings.Split(target, "\\")
	} else if strings.HasPrefix(target, "\\") {
		parts = append([]string{"C:"}, strings.Split(strings.TrimPrefix(target, "\\"), "\\")...)
	} else {
		parts = append(strings.Split(current, "\\"), strings.Split(target, "\\")...)
	}

	var resolved []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "." || p == "" {
			continue
		}
		if p == ".." {
			if len(resolved) > 1 {
				resolved = resolved[:len(resolved)-1]
			}
		} else {
			resolved = append(resolved, p)
		}
	}

	if len(resolved) > 0 && !strings.HasSuffix(resolved[0], ":") {
		resolved[0] = resolved[0] + ":"
	}
	return strings.Join(resolved, "\\")
}

func GetMockFileContent(path string) string {
	pathLower := strings.ToLower(path)
	if strings.HasSuffix(pathLower, "notes.txt") {
		return "Tüm servis entegrasyonlarını tamamlayıp güvenlik duvarı kurallarını gözden geçirin.\r\n"
	}
	if strings.HasSuffix(pathLower, "todo.txt") {
		return "1. Web paneli şifrelerini değiştir\r\n2. SQL Server yedeklerini al\r\n3. Gereksiz portları kapat\r\n"
	}
	if strings.HasSuffix(pathLower, "install_log.txt") {
		return "2026-06-01 10:11:05 [INFO] Installer started.\r\n2026-06-01 10:12:10 [INFO] Files copied successfully.\r\n2026-06-01 10:12:15 [INFO] Installation completed.\r\n"
	}
	if strings.HasSuffix(pathLower, "passwd") {
		return "root:x:0:0:root:/root:/bin/bash\r\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\r\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\r\n"
	}
	if strings.HasSuffix(pathLower, "hosts") {
		return "127.0.0.1 localhost\r\n192.168.1.240 ubuntu-srv\r\n"
	}
	if strings.HasSuffix(pathLower, "resolv.conf") {
		return "nameserver 1.1.1.1\r\nnameserver 8.8.8.8\r\n"
	}
	return "Erişim reddedildi veya dosya okunamıyor.\r\n"
}

// windowsCmdHelp is the start of cmd.exe's HELP output.
const windowsCmdHelp = "For more information on a specific command, type HELP command-name\r\n" +
	"ASSOC          Displays or modifies file extension associations.\r\n" +
	"ATTRIB         Displays or changes file attributes.\r\n" +
	"CD             Displays the name of or changes the current directory.\r\n" +
	"CHDIR          Displays the name of or changes the current directory.\r\n" +
	"CLS            Clears the screen.\r\n" +
	"CMD            Starts a new instance of the Windows command interpreter.\r\n" +
	"COPY           Copies one or more files to another location.\r\n" +
	"DATE           Displays or sets the date.\r\n" +
	"DEL            Deletes one or more files.\r\n" +
	"DIR            Displays a list of files and subdirectories in a directory.\r\n" +
	"ECHO           Displays messages, or turns command echoing on or off.\r\n" +
	"EXIT           Quits the CMD.EXE program (command interpreter).\r\n" +
	"FIND           Searches for a text string in a file or files.\r\n" +
	"MKDIR          Creates a directory.\r\n" +
	"SYSTEMINFO     Displays machine specific properties and configuration.\r\n" +
	"TASKLIST       Displays all currently running tasks including services.\r\n" +
	"TYPE           Displays the contents of a text file.\r\n" +
	"VER            Displays the Windows version.\r\n" +
	"\r\nFor more information on tools see the command-line reference in the online help.\r\n"
