package sandbox

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// dockerAPI is the Engine API version used (Docker 25+).
const dockerAPI = "/v1.44"

// Docker is a minimal Docker Engine API client over the unix socket: only
// the calls the broker needs, no SDK dependency.
type Docker struct {
	socket string
	http   *http.Client
}

func NewDocker(socket string) *Docker {
	d := &Docker{socket: socket}
	d.http = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dl net.Dialer
				return dl.DialContext(ctx, "unix", socket)
			},
			MaxIdleConns:    8,
			IdleConnTimeout: 30 * time.Second,
		},
	}
	return d
}

type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("docker API %d: %s", e.Status, e.Message) }

func (d *Docker) do(ctx context.Context, method, p string, q url.Values, body interface{}, out interface{}) error {
	var rd io.Reader
	ctype := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		rd, ctype = bytes.NewReader(b), "application/x-tar"
	default:
		buf, err := json.Marshal(b)
		if err != nil {
			return err
		}
		rd, ctype = bytes.NewReader(buf), "application/json"
	}
	u := "http://docker" + dockerAPI + p
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var m struct{ Message string }
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = json.Unmarshal(raw, &m)
		if m.Message == "" {
			m.Message = strings.TrimSpace(string(raw))
		}
		return &apiError{resp.StatusCode, m.Message}
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return nil
}

// ContainerSpec is what the broker asks Docker to create. Only the fields
// used are declared; everything else stays at Docker's defaults.
type containerCreate struct {
	Image           string            `json:"Image"`
	Hostname        string            `json:"Hostname"`
	Cmd             []string          `json:"Cmd"`
	Env             []string          `json:"Env"`
	Labels          map[string]string `json:"Labels"`
	NetworkDisabled bool              `json:"NetworkDisabled"`
	StopTimeout     int               `json:"StopTimeout"`
	HostConfig      hostConfig        `json:"HostConfig"`
}

type ulimit struct {
	Name string `json:"Name"`
	Soft int64  `json:"Soft"`
	Hard int64  `json:"Hard"`
}

type hostConfig struct {
	NetworkMode    string            `json:"NetworkMode"`
	CapDrop        []string          `json:"CapDrop"`
	SecurityOpt    []string          `json:"SecurityOpt"`
	PidsLimit      int64             `json:"PidsLimit"`
	Memory         int64             `json:"Memory"`
	MemorySwap     int64             `json:"MemorySwap"`
	NanoCpus       int64             `json:"NanoCpus"`
	Ulimits        []ulimit          `json:"Ulimits"`
	Runtime        string            `json:"Runtime,omitempty"`
	LogConfig      map[string]string `json:"LogConfig"`
	ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
	Privileged     bool              `json:"Privileged"`
	IpcMode        string            `json:"IpcMode"`
	MaskedPaths    []string          `json:"MaskedPaths,omitempty"`
}

func (d *Docker) createContainer(ctx context.Context, name string, spec containerCreate) (string, error) {
	var out struct{ Id string }
	err := d.do(ctx, http.MethodPost, "/containers/create", url.Values{"name": {name}}, spec, &out)
	return out.Id, err
}

func (d *Docker) startContainer(ctx context.Context, id string) error {
	return d.do(ctx, http.MethodPost, "/containers/"+id+"/start", nil, nil, nil)
}

func (d *Docker) removeContainer(ctx context.Context, id string) error {
	return d.do(ctx, http.MethodDelete, "/containers/"+id, url.Values{"force": {"1"}, "v": {"1"}}, nil, nil)
}

// sizeRw is the container's writable-layer size in bytes.
func (d *Docker) sizeRw(ctx context.Context, id string) (int64, error) {
	var out struct{ SizeRw int64 }
	err := d.do(ctx, http.MethodGet, "/containers/"+id+"/json", url.Values{"size": {"1"}}, nil, &out)
	return out.SizeRw, err
}

func (d *Docker) changes(ctx context.Context, id string) ([]Change, error) {
	var raw []struct {
		Path string
		Kind int
	}
	if err := d.do(ctx, http.MethodGet, "/containers/"+id+"/changes", nil, nil, &raw); err != nil {
		return nil, err
	}
	kinds := map[int]string{0: "modified", 1: "added", 2: "deleted"}
	out := make([]Change, 0, len(raw))
	for _, c := range raw {
		out = append(out, Change{Path: c.Path, Kind: kinds[c.Kind]})
	}
	return out, nil
}

// pathStat describes a path inside a container (archive HEAD).
type pathStat struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Mode uint32 `json:"mode"` // Go os.FileMode bits
}

const (
	modeDir     = 1 << 31
	modeSymlink = 1 << 27
	modeIrreg   = 1 << 19 // os.ModeIrregular
	modeTypeAll = modeDir | modeSymlink | 1<<26 | 1<<25 | 1<<24 | 1<<21 | modeIrreg | 1<<23
)

func (d *Docker) statPath(ctx context.Context, id, p string) (pathStat, error) {
	u := "http://docker" + dockerAPI + "/containers/" + id + "/archive?" + url.Values{"path": {p}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return pathStat{}, err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return pathStat{}, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return pathStat{}, &apiError{resp.StatusCode, "stat " + p}
	}
	var st pathStat
	raw, err := base64.StdEncoding.DecodeString(resp.Header.Get("X-Docker-Container-Path-Stat"))
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(raw, &st)
}

// readFile returns the content of one regular file (at most limit bytes).
func (d *Docker) readFile(ctx context.Context, id, p string, limit int64) ([]byte, error) {
	u := "http://docker" + dockerAPI + "/containers/" + id + "/archive?" + url.Values{"path": {p}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &apiError{resp.StatusCode, "archive " + p}
	}
	tr := tar.NewReader(io.LimitReader(resp.Body, limit+64*1024))
	h, err := tr.Next()
	if err != nil {
		return nil, err
	}
	if h.Typeflag != tar.TypeReg {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	return io.ReadAll(io.LimitReader(tr, limit))
}

// putFiles extracts a tar of files at / in the container.
func (d *Docker) putFiles(ctx context.Context, id string, files []File) error {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now().Add(-72 * time.Hour)
	for _, f := range files {
		ids := Users[f.Owner]
		if err := tw.WriteHeader(&tar.Header{
			Name: strings.TrimPrefix(f.Path, "/"), Mode: int64(f.Mode), Size: int64(len(f.Content)),
			Uid: ids[0], Gid: ids[1], ModTime: now, Typeflag: tar.TypeReg, Format: tar.FormatPAX,
		}); err != nil {
			return err
		}
		if _, err := tw.Write(f.Content); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return d.do(ctx, http.MethodPut, "/containers/"+id+"/archive", url.Values{"path": {"/"}, "noOverwriteDirNonDir": {"true"}}, buf.Bytes(), nil)
}

type execCreate struct {
	AttachStdin  bool     `json:"AttachStdin"`
	AttachStdout bool     `json:"AttachStdout"`
	AttachStderr bool     `json:"AttachStderr"`
	Tty          bool     `json:"Tty"`
	Cmd          []string `json:"Cmd"`
	Env          []string `json:"Env"`
	User         string   `json:"User"`
	WorkingDir   string   `json:"WorkingDir"`
}

func (d *Docker) createExec(ctx context.Context, id string, spec execCreate) (string, error) {
	var out struct{ Id string }
	err := d.do(ctx, http.MethodPost, "/containers/"+id+"/exec", nil, spec, &out)
	return out.Id, err
}

func (d *Docker) resizeExec(ctx context.Context, execID string, cols, rows int) error {
	return d.do(ctx, http.MethodPost, "/exec/"+execID+"/resize",
		url.Values{"w": {fmt.Sprint(cols)}, "h": {fmt.Sprint(rows)}}, nil, nil)
}

func (d *Docker) execExitCode(ctx context.Context, execID string) (int, bool, error) {
	var out struct {
		ExitCode int
		Running  bool
	}
	err := d.do(ctx, http.MethodGet, "/exec/"+execID+"/json", nil, nil, &out)
	return out.ExitCode, out.Running, err
}

// hijacked is the raw stream of a started exec.
type hijacked struct {
	net.Conn
	r *bufio.Reader
}

func (h *hijacked) Read(p []byte) (int, error) { return h.r.Read(p) }

// CloseWrite half-closes stdin so the process sees EOF.
func (h *hijacked) CloseWrite() error {
	if cw, ok := h.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// startExec starts an exec and hijacks the connection for its stdio.
func (d *Docker) startExec(ctx context.Context, execID string, tty bool) (*hijacked, error) {
	var dl net.Dialer
	conn, err := dl.DialContext(ctx, "unix", d.socket)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]bool{"Detach": false, "Tty": tty})
	req := fmt.Sprintf("POST %s/exec/%s/start HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\n"+
		"Connection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: %d\r\n\r\n%s", dockerAPI, execID, len(body), body)
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		conn.Close()
		return nil, &apiError{resp.StatusCode, strings.TrimSpace(string(msg))}
	}
	_ = conn.SetDeadline(time.Time{})
	return &hijacked{Conn: conn, r: br}, nil
}

// listSandboxes returns the ids of containers carrying the sandbox label.
func (d *Docker) listSandboxes(ctx context.Context) ([]string, error) {
	f, _ := json.Marshal(map[string][]string{"label": {sandboxLabel + "=1"}})
	var out []struct{ Id string }
	if err := d.do(ctx, http.MethodGet, "/containers/json", url.Values{"all": {"1"}, "filters": {string(f)}}, nil, &out); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(out))
	for _, c := range out {
		ids = append(ids, c.Id)
	}
	return ids, nil
}

func (d *Docker) imageExists(ctx context.Context, image string) error {
	return d.do(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil, nil, nil)
}
