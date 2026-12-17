package tcp

import (
	"errors"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// Virtual filesystem for the emulated shells. A read-only base tree (built
// once per persona) is shared by every attacker; each attacker IP gets an
// overlay holding what it created, changed or deleted. The overlay survives
// reconnects, so an attacker who comes back finds the files it dropped,
// as on a real host. Nothing here ever touches the real disk.

var (
	errVFSNotExist = errors.New("No such file or directory")
	errVFSIsDir    = errors.New("Is a directory")
	errVFSNotDir   = errors.New("Not a directory")
	errVFSExist    = errors.New("File exists")
	errVFSNotEmpty = errors.New("Directory not empty")
	errVFSFull     = errors.New("No space left on device")
	errVFSDenied   = errors.New("Permission denied")
)

const (
	vfsOverlayMaxBytes = 4 << 20 // per attacker IP
	vfsOverlayMaxNodes = 2000
)

type vnode struct {
	dir   bool
	data  []byte
	mode  uint32 // permission bits, e.g. 0644
	owner string
	mtime time.Time
}

func (n *vnode) size() int {
	if n.dir {
		return 4096
	}
	return len(n.data)
}

// vfsBase is an immutable tree: clean absolute path -> node.
type vfsBase map[string]*vnode

// VFS is the base tree plus one attacker's overlay.
type VFS struct {
	mu      sync.Mutex
	base    vfsBase
	over    map[string]*vnode
	deleted map[string]bool
	used    int
}

func newVFS(base vfsBase) *VFS {
	return &VFS{base: base, over: map[string]*vnode{}, deleted: map[string]bool{}}
}

func cleanAbs(p string) string {
	if p == "" {
		return "/"
	}
	return path.Clean("/" + p)
}

// lookupLocked returns the node at p (overlay first, then base) unless p or
// one of its ancestors was deleted in the overlay.
func (v *VFS) lookupLocked(p string) *vnode {
	p = cleanAbs(p)
	if n, ok := v.over[p]; ok {
		return n
	}
	for q := p; ; q = path.Dir(q) {
		if v.deleted[q] {
			return nil
		}
		if q == "/" {
			break
		}
	}
	return v.base[p]
}

// Stat returns a copy of the node's metadata.
func (v *VFS) Stat(p string) (vnode, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := v.lookupLocked(p)
	if n == nil {
		return vnode{}, false
	}
	return *n, true
}

func (v *VFS) ReadFile(p string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := v.lookupLocked(p)
	if n == nil {
		return nil, errVFSNotExist
	}
	if n.dir {
		return nil, errVFSIsDir
	}
	return append([]byte(nil), n.data...), nil
}

// ReadDir lists the names in directory p, sorted.
func (v *VFS) ReadDir(p string) ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	p = cleanAbs(p)
	n := v.lookupLocked(p)
	if n == nil {
		return nil, errVFSNotExist
	}
	if !n.dir {
		return nil, errVFSNotDir
	}
	seen := map[string]bool{}
	add := func(child string) {
		if path.Dir(child) != p || child == "/" {
			return
		}
		if v.lookupLocked(child) == nil {
			return
		}
		seen[path.Base(child)] = true
	}
	for k := range v.base {
		add(k)
	}
	for k := range v.over {
		add(k)
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	sort.Strings(names)
	return names, nil
}

func (v *VFS) parentDirLocked(p string) error {
	parent := v.lookupLocked(path.Dir(p))
	if parent == nil {
		return errVFSNotExist
	}
	if !parent.dir {
		return errVFSNotDir
	}
	return nil
}

func (v *VFS) chargeLocked(delta int) error {
	if v.used+delta > vfsOverlayMaxBytes || len(v.over) >= vfsOverlayMaxNodes {
		return errVFSFull
	}
	v.used += delta
	return nil
}

// WriteFile creates or replaces (or appends to) a regular file.
func (v *VFS) WriteFile(p string, data []byte, appendTo bool, owner string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	p = cleanAbs(p)
	if err := v.parentDirLocked(p); err != nil {
		return err
	}
	old := v.lookupLocked(p)
	if old != nil && old.dir {
		return errVFSIsDir
	}
	mode := uint32(0644)
	var content []byte
	if old != nil {
		mode = old.mode
		if appendTo {
			content = append(content, old.data...)
		}
	}
	content = append(content, data...)
	delta := len(content)
	if prev, ok := v.over[p]; ok {
		delta -= len(prev.data)
	}
	if err := v.chargeLocked(delta); err != nil {
		return err
	}
	v.over[p] = &vnode{data: content, mode: mode, owner: owner, mtime: time.Now()}
	delete(v.deleted, p)
	return nil
}

func (v *VFS) Mkdir(p string, parents bool, owner string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	p = cleanAbs(p)
	if n := v.lookupLocked(p); n != nil {
		if parents && n.dir {
			return nil
		}
		return errVFSExist
	}
	if parents && p != "/" {
		if v.lookupLocked(path.Dir(p)) == nil {
			v.mu.Unlock()
			err := v.Mkdir(path.Dir(p), true, owner)
			v.mu.Lock()
			if err != nil {
				return err
			}
		}
	}
	if err := v.parentDirLocked(p); err != nil {
		return err
	}
	if err := v.chargeLocked(0); err != nil {
		return err
	}
	v.over[p] = &vnode{dir: true, mode: 0755, owner: owner, mtime: time.Now()}
	delete(v.deleted, p)
	return nil
}

// Remove deletes p; directories need recursive unless empty.
func (v *VFS) Remove(p string, recursive bool) error {
	v.mu.Lock()
	n := v.lookupLocked(p)
	v.mu.Unlock()
	p = cleanAbs(p)
	if n == nil {
		return errVFSNotExist
	}
	if p == "/" {
		return errVFSDenied
	}
	if n.dir {
		children, _ := v.ReadDir(p)
		if len(children) > 0 && !recursive {
			return errVFSNotEmpty
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, node := range v.over {
		if k == p || strings.HasPrefix(k, p+"/") {
			v.used -= len(node.data)
			delete(v.over, k)
		}
	}
	v.deleted[p] = true
	return nil
}

// Chmod sets permission bits (only the overlay copy changes).
func (v *VFS) Chmod(p string, mode uint32) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	p = cleanAbs(p)
	n := v.lookupLocked(p)
	if n == nil {
		return errVFSNotExist
	}
	cp := *n
	cp.mode = mode
	cp.data = append([]byte(nil), n.data...)
	if _, ok := v.over[p]; !ok {
		if err := v.chargeLocked(len(cp.data)); err != nil {
			return err
		}
	}
	v.over[p] = &cp
	return nil
}

// Touch creates an empty file or updates mtime.
func (v *VFS) Touch(p string, owner string) error {
	if n, ok := v.Stat(p); ok {
		if n.dir {
			return nil
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		p = cleanAbs(p)
		cp := n
		cp.mtime = time.Now()
		if _, ok := v.over[p]; !ok {
			if err := v.chargeLocked(len(cp.data)); err != nil {
				return err
			}
		}
		v.over[p] = &cp
		return nil
	}
	return v.WriteFile(p, nil, false, owner)
}

// vfsOverlays keeps one VFS per attacker IP (bounded; the oldest is dropped).
type vfsOverlays struct {
	mu    sync.Mutex
	base  vfsBase
	byIP  map[string]*VFS
	order []string
	max   int
}

func newVFSOverlays(base vfsBase, max int) *vfsOverlays {
	return &vfsOverlays{base: base, byIP: map[string]*VFS{}, max: max}
}

func (o *vfsOverlays) get(ip string) *VFS {
	o.mu.Lock()
	defer o.mu.Unlock()
	if v, ok := o.byIP[ip]; ok {
		return v
	}
	if len(o.order) >= o.max {
		oldest := o.order[0]
		o.order = o.order[1:]
		delete(o.byIP, oldest)
	}
	v := newVFS(o.base)
	o.byIP[ip] = v
	o.order = append(o.order, ip)
	return v
}

// vfsBuilder assembles a base tree.
type vfsBuilder struct {
	tree  vfsBase
	mtime time.Time
}

func newVFSBuilder(mtime time.Time) *vfsBuilder {
	b := &vfsBuilder{tree: vfsBase{}, mtime: mtime}
	b.tree["/"] = &vnode{dir: true, mode: 0755, owner: "root", mtime: mtime}
	return b
}

func (b *vfsBuilder) dir(p string, mode uint32, owner string) {
	p = cleanAbs(p)
	if p != "/" {
		if _, ok := b.tree[path.Dir(p)]; !ok {
			b.dir(path.Dir(p), 0755, "root")
		}
	}
	if _, ok := b.tree[p]; !ok {
		b.tree[p] = &vnode{dir: true, mode: mode, owner: owner, mtime: b.mtime}
	}
}

func (b *vfsBuilder) file(p string, mode uint32, owner, content string) {
	p = cleanAbs(p)
	b.dir(path.Dir(p), 0755, "root")
	b.tree[p] = &vnode{data: []byte(content), mode: mode, owner: owner, mtime: b.mtime}
}
