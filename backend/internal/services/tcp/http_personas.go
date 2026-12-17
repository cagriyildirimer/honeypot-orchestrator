package tcp

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot-orchestrator/backend/internal/profiles"
)

// The web server a profile shows. A Linux host answers like Ubuntu's
// nginx, a Windows host like IIS 10; HONEYPOT_HTTP_PERSONA can pick the
// FortiGate SSL-VPN appliance instead (or force any of the three). Request
// logging and payload capture are the same for all of them.

const (
	httpPersonaNginx     = "nginx"
	httpPersonaIIS       = "iis"
	httpPersonaFortiGate = "fortigate"
)

func httpPersonaFor(prof *profiles.HoneypotProfile) string {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("HONEYPOT_HTTP_PERSONA"))); v {
	case httpPersonaNginx, httpPersonaIIS, httpPersonaFortiGate:
		return v
	}
	if prof != nil && prof.HTTP.Persona != "" {
		return prof.HTTP.Persona
	}
	return httpPersonaFortiGate
}

type httpReply struct {
	status  int
	headers [][2]string
	body    []byte
	head    bool // HEAD: headers only, Content-Length of the body
}

func (r httpReply) bytes() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", r.status, http.StatusText(r.status))
	for _, h := range r.headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	b.WriteString("\r\n")
	if !r.head {
		b.Write(r.body)
	}
	return b.Bytes()
}

func httpDate(t time.Time) string { return t.UTC().Format(http.TimeFormat) }

// ---- nginx (Ubuntu 22.04, default site) ----

const nginxVersion = "nginx/1.18.0 (Ubuntu)"

// nginxDefaultPage is /var/www/html/index.html of the Linux persona: the
// HTTP decoy and the shell show the same file.
const nginxDefaultPage = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
    body {
        width: 35em;
        margin: 0 auto;
        font-family: Tahoma, Verdana, Arial, sans-serif;
    }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`

func nginxError(status int, method string) []byte {
	title := fmt.Sprintf("%d %s", status, http.StatusText(status))
	if status == http.StatusMethodNotAllowed {
		title = "405 Not Allowed"
	}
	body := fmt.Sprintf("<html>\r\n<head><title>%s</title></head>\r\n<body>\r\n<center><h1>%s</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n", title, title, nginxVersion)
	return httpReply{status: status, head: method == "HEAD", body: []byte(body), headers: [][2]string{
		{"Server", nginxVersion},
		{"Date", httpDate(time.Now())},
		{"Content-Type", "text/html"},
		{"Content-Length", strconv.Itoa(len(body))},
		{"Connection", "close"},
	}}.bytes()
}

func nginxResponse(method, cleanPath string, prof *profiles.HoneypotProfile) []byte {
	if cleanPath != "/" && cleanPath != "/index.html" {
		return nginxError(http.StatusNotFound, method)
	}
	if method != "GET" && method != "HEAD" {
		return nginxError(http.StatusMethodNotAllowed, method)
	}
	mtime := linuxPersonaFor(prof).Built
	return httpReply{status: http.StatusOK, head: method == "HEAD", body: []byte(nginxDefaultPage), headers: [][2]string{
		{"Server", nginxVersion},
		{"Date", httpDate(time.Now())},
		{"Content-Type", "text/html"},
		{"Content-Length", strconv.Itoa(len(nginxDefaultPage))},
		{"Last-Modified", httpDate(mtime)},
		{"Connection", "close"},
		{"ETag", fmt.Sprintf(`"%x-%x"`, mtime.Unix(), len(nginxDefaultPage))},
		{"Accept-Ranges", "bytes"},
	}}.bytes()
}

// ---- IIS 10 (Windows Server 2019, Default Web Site) ----

const iisServer = "Microsoft-IIS/10.0"

const iisStartPage = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />
<title>IIS Windows Server</title>
<style type="text/css">
<!--
body {
	color:#000000;
	background-color:#0072C6;
	margin:0;
}

#container {
	margin-left:auto;
	margin-right:auto;
	text-align:center;
	}

a img {
	border:none;
}

-->
</style>
</head>
<body>
<div id="container">
<a href="http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409"><img src="iisstart.png" alt="IIS" width="960" height="600" /></a>
</div>
</body>
</html>`

// iisInstalled is when the Default Web Site files were written.
var iisInstalled = time.Date(2019, 9, 7, 8, 21, 4, 0, time.UTC)

var (
	iisPNGOnce sync.Once
	iisPNG     []byte
)

// iisStartPNG is the banner image the start page links to (a missing image
// would be a 404 on the server's own front page).
func iisStartPNG() []byte {
	iisPNGOnce.Do(func() {
		img := image.NewPaletted(image.Rect(0, 0, 960, 600), color.Palette{color.RGBA{0x00, 0x72, 0xc6, 0xff}})
		var b bytes.Buffer
		_ = png.Encode(&b, img)
		iisPNG = b.Bytes()
	})
	return iisPNG
}

func iisError(status int, method, title, detail string, extra ...[2]string) []byte {
	body := `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"/>
<title>` + title + `</title>
<style type="text/css">
<!--
body{margin:0;font-size:.7em;font-family:Verdana, Arial, Helvetica, sans-serif;background:#EEEEEE;}
fieldset{padding:0 15px 10px 15px;} 
h1{font-size:2.4em;margin:0;color:#FFF;}
h2{font-size:1.7em;margin:0;color:#CC0000;} 
h3{font-size:1.2em;margin:10px 0 0 0;color:#000000;} 
#header{width:96%;margin:0 0 0 0;padding:6px 2% 6px 2%;font-family:"trebuchet MS", Verdana, sans-serif;color:#FFF;
background-color:#555555;}
#content{margin:0 0 0 2%;position:relative;}
.content-container{background:#FFF;width:96%;margin-top:8px;padding:10px;position:relative;}
-->
</style>
</head>
<body>
<div id="header"><h1>Server Error</h1></div>
<div id="content">
 <div class="content-container"><fieldset>
  <h2>` + title + `</h2>
  <h3>` + detail + `</h3>
 </fieldset></div>
</div>
</body>
</html>
`
	headers := [][2]string{{"Content-Type", "text/html"}}
	headers = append(headers, extra...)
	headers = append(headers,
		[2]string{"Server", iisServer},
		[2]string{"X-Powered-By", "ASP.NET"},
		[2]string{"Date", httpDate(time.Now())},
		[2]string{"Connection", "close"},
		[2]string{"Content-Length", strconv.Itoa(len(body))},
	)
	return httpReply{status: status, head: method == "HEAD", body: []byte(body), headers: headers}.bytes()
}

func iisResponse(method, cleanPath string) []byte {
	var body []byte
	ctype := "text/html"
	switch strings.ToLower(cleanPath) {
	case "/", "/iisstart.htm":
		body = []byte(iisStartPage)
	case "/iisstart.png":
		body, ctype = iisStartPNG(), "image/png"
	default:
		return iisError(http.StatusNotFound, method, "404 - File or directory not found.",
			"The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.")
	}
	if method != "GET" && method != "HEAD" {
		return iisError(http.StatusMethodNotAllowed, method, "405 - HTTP verb used to access this page is not allowed.",
			"The page you are looking for cannot be displayed because an invalid method (HTTP verb) was used to attempt access.",
			[2]string{"Allow", "GET, HEAD, OPTIONS, TRACE"})
	}
	return httpReply{status: http.StatusOK, head: method == "HEAD", body: body, headers: [][2]string{
		{"Content-Type", ctype},
		{"Last-Modified", httpDate(iisInstalled)},
		{"Accept-Ranges", "bytes"},
		{"ETag", fmt.Sprintf(`"%x:0"`, iisInstalled.Unix()*10000000+116444736000000000)},
		{"Server", iisServer},
		{"X-Powered-By", "ASP.NET"},
		{"Date", httpDate(time.Now())},
		{"Connection", "close"},
		{"Content-Length", strconv.Itoa(len(body))},
	}}.bytes()
}

// httpHeaderTooLarge is each server's answer to an oversized request head.
func httpHeaderTooLarge(persona string) []byte {
	switch persona {
	case httpPersonaNginx:
		body := "<html>\r\n<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>Request Header Or Cookie Too Large</center>\r\n<hr><center>" + nginxVersion + "</center>\r\n</body>\r\n</html>\r\n"
		return httpReply{status: http.StatusBadRequest, body: []byte(body), headers: [][2]string{
			{"Server", nginxVersion}, {"Date", httpDate(time.Now())}, {"Content-Type", "text/html"},
			{"Content-Length", strconv.Itoa(len(body))}, {"Connection", "close"},
		}}.bytes()
	case httpPersonaIIS:
		// Rejected by http.sys before IIS sees it.
		body := "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\"\"http://www.w3.org/TR/html4/strict.dtd\">\r\n<HTML><HEAD><TITLE>Bad Request</TITLE>\r\n<META HTTP-EQUIV=\"Content-Type\" Content=\"text/html; charset=us-ascii\"></HEAD>\r\n<BODY><h2>Bad Request - Header Field Too Long</h2>\r\n<hr><p>HTTP Error 400. A request header field is too long.</p>\r\n</BODY></HTML>\r\n"
		return httpReply{status: http.StatusBadRequest, body: []byte(body), headers: [][2]string{
			{"Content-Type", "text/html; charset=us-ascii"}, {"Server", "Microsoft-HTTPAPI/2.0"},
			{"Date", httpDate(time.Now())}, {"Connection", "close"}, {"Content-Length", strconv.Itoa(len(body))},
		}}.bytes()
	}
	return []byte("HTTP/1.1 400 Bad Request\r\nServer: FortiGate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}
