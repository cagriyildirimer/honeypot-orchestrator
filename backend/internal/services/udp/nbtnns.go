package udp

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/profiles"
	"honeypot-orchestrator/backend/internal/services"
)

type NBTNSSHoneypot struct {
	baseService *services.BaseUDPService
	host        string
	profile     services.ProfileHolder
}

func NewNBTNSSHoneypot(
	name string,
	host string,
	port int,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
	initialProfile *profiles.HoneypotProfile,
) *NBTNSSHoneypot {
	n := &NBTNSSHoneypot{host: host}
	n.profile.Store(initialProfile)
	n.baseService = services.NewBaseUDPService(name, host, port, el, ds, n.handleDatagram)
	return n
}

func (n *NBTNSSHoneypot) Name() string {
	return n.baseService.Name()
}

func (n *NBTNSSHoneypot) Port() int {
	return n.baseService.Port()
}

func (n *NBTNSSHoneypot) IsRunning() bool {
	return n.baseService.IsRunning()
}

func (n *NBTNSSHoneypot) Start(ctx context.Context) error {
	return n.baseService.Start(ctx)
}

func (n *NBTNSSHoneypot) Stop() error {
	return n.baseService.Stop()
}

func (n *NBTNSSHoneypot) Proto() string {
	return n.baseService.Proto()
}

func (n *NBTNSSHoneypot) SetProfile(prof *profiles.HoneypotProfile) {
	n.profile.Store(prof)
}

const (
	nbnsTypeNB     = 0x0020
	nbnsTypeNBSTAT = 0x0021
	// nbnsQueryLen is header(12) + length byte(1) + encoded name(32) +
	// root label(1) + QTYPE(2) + QCLASS(2).
	nbnsQueryLen = 50
)

type nbnsQuery struct {
	name   string // without padding
	suffix byte   // 16th byte (service type: 0x00 workstation, 0x20 server ...)
	qtype  uint16
}

// parseNbnsQuery validates an NBT-NS name query. Responses (R=1), non-query
// opcodes (registration, release, refresh, WACK), QDCOUNT != 1, scoped and
// malformed names are rejected and never answered (D-55).
func parseNbnsQuery(data []byte) (nbnsQuery, bool) {
	if len(data) < nbnsQueryLen {
		return nbnsQuery{}, false
	}
	if data[2]&0x80 != 0 || (data[2]>>3)&0x0F != 0 {
		return nbnsQuery{}, false
	}
	if binary.BigEndian.Uint16(data[4:6]) != 1 {
		return nbnsQuery{}, false
	}
	if data[12] != 32 || data[45] != 0 {
		return nbnsQuery{}, false
	}
	raw, ok := decodeNetbiosName(data[13:45])
	if !ok {
		return nbnsQuery{}, false
	}
	return nbnsQuery{
		name:   strings.TrimRight(string(raw[:15]), " \x00"),
		suffix: raw[15],
		qtype:  binary.BigEndian.Uint16(data[46:48]),
	}, true
}

func (n *NBTNSSHoneypot) handleDatagram(ctx context.Context, data []byte, srcAddr *net.UDPAddr) ([]byte, error) {
	srcIP := srcAddr.IP.String()
	srcPort := srcAddr.Port

	q, ok := parseNbnsQuery(data)
	if !ok || q.name == "" {
		return nil, nil
	}
	prof := n.profile.Load()
	decoy := isDecoyName(prof, q.name)
	suffix := fmt.Sprintf("<%02X>", q.suffix)

	if q.qtype == nbnsTypeNBSTAT {
		// Node status reveals the persona's names but redirects nothing,
		// so it is answered for the wildcard and for decoy names only.
		answered := q.name == "*" || decoy
		n.baseService.LogEvent("netbios_ns_node_status_query", map[string]interface{}{
			"src_ip":     srcIP,
			"src_port":   srcPort,
			"query_name": q.name,
			"suffix":     suffix,
			"answered":   answered,
			"summary":    fmt.Sprintf("NetBIOS NS Node Status query (NBSTAT) from %s", srcIP),
		})
		if !answered {
			return nil, nil
		}
		return buildNetbiosNsNodeStatusResponseFor(data, prof.SMB.Hostname, prof.SMB.Domain), nil
	}

	var respIP net.IP
	answerable := decoy && q.qtype == nbnsTypeNB && (q.suffix == 0x00 || q.suffix == 0x20)
	if answerable {
		respIP = answerIPv4(n.host, srcAddr)
	}
	answered := answerable && respIP != nil

	n.baseService.LogEvent("netbios_ns_query", map[string]interface{}{
		"src_ip":     srcIP,
		"src_port":   srcPort,
		"query_name": q.name,
		"suffix":     suffix,
		"decoy_name": decoy,
		"answered":   answered,
		"summary":    fmt.Sprintf("NetBIOS NS query for %s%s", q.name, suffix),
	})

	if !answered {
		return nil, nil
	}
	return buildNetbiosNsResponse(data, respIP.String()), nil
}

// decodeNetbiosName reverses first-level encoding (RFC 1001 14.1): each
// byte is two characters in 'A'..'P'.
func decodeNetbiosName(encoded []byte) ([]byte, bool) {
	if len(encoded) != 32 {
		return nil, false
	}
	out := make([]byte, 16)
	for i := 0; i < 16; i++ {
		hi, lo := encoded[2*i], encoded[2*i+1]
		if hi < 'A' || hi > 'P' || lo < 'A' || lo > 'P' {
			return nil, false
		}
		out[i] = (hi-'A')<<4 | (lo - 'A')
	}
	return out, true
}

func buildNetbiosNsResponse(queryData []byte, ipAddressStr string) []byte {
	if len(queryData) < 12+34 {
		return nil
	}
	txID := queryData[0:2]
	nameSec := queryData[12 : 12+34]

	ipBytes := net.ParseIP(ipAddressStr).To4()
	if ipBytes == nil {
		return nil
	}

	header := []byte{
		txID[0], txID[1],
		0x85, 0x00,
		0x00, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
	}

	answer := make([]byte, len(nameSec)+12)
	copy(answer[0:len(nameSec)], nameSec)
	offset := len(nameSec)
	answer[offset] = 0x00
	answer[offset+1] = 0x20
	answer[offset+2] = 0x00
	answer[offset+3] = 0x01
	answer[offset+4] = 0x00
	answer[offset+5] = 0x04
	answer[offset+6] = 0x93
	answer[offset+7] = 0xe0
	answer[offset+8] = 0x00
	answer[offset+9] = 0x06
	answer[offset+10] = 0x00
	answer[offset+11] = 0x00
	answer = append(answer, ipBytes...)

	return append(header, answer...)
}

func buildNetbiosNsNodeStatusResponseFor(queryData []byte, hostname, domain string) []byte {
	if len(queryData) < 12+34 {
		return nil
	}
	if hostname == "" {
		hostname = "WIN-SRV2019"
	}
	if domain == "" {
		domain = "WORKGROUP"
	}
	txID := queryData[0:2]
	nameSec := queryData[12 : 12+34]

	header := []byte{
		txID[0], txID[1],
		0x84, 0x00,
		0x00, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
	}

	n1 := padNetbiosName(hostname, 0x00, 0x04, 0x00)
	n2 := padNetbiosName(domain, 0x00, 0x84, 0x00)
	n3 := padNetbiosName(hostname, 0x20, 0x04, 0x00)
	namesPayload := append(n1, n2...)
	namesPayload = append(namesPayload, n3...)

	macAddr := []byte{0x00, 0x15, 0x5d, 0xa1, 0xb2, 0xc3}
	statsPayload := append(macAddr, make([]byte, 40)...)

	dataPayload := append([]byte{0x03}, namesPayload...)
	dataPayload = append(dataPayload, statsPayload...)
	dataLen := len(dataPayload)

	answer := make([]byte, len(nameSec)+10)
	copy(answer[0:len(nameSec)], nameSec)
	offset := len(nameSec)
	answer[offset] = 0x00
	answer[offset+1] = 0x21
	answer[offset+2] = 0x00
	answer[offset+3] = 0x01
	answer[offset+4] = 0x00
	answer[offset+5] = 0x00
	answer[offset+6] = 0x00
	answer[offset+7] = 0x00
	answer[offset+8] = byte(dataLen >> 8)
	answer[offset+9] = byte(dataLen & 0xFF)
	answer = append(answer, dataPayload...)

	return append(header, answer...)
}

func padNetbiosName(name string, suffix byte, flagsHigh, flagsLow byte) []byte {
	buf := make([]byte, 18)
	if len(name) > 15 {
		name = name[:15]
	}
	copy(buf, []byte(strings.ToUpper(name)))
	for i := len(name); i < 15; i++ {
		buf[i] = 0x20
	}
	buf[15] = suffix
	buf[16] = flagsHigh
	buf[17] = flagsLow
	return buf
}

func init() {
	services.Registry["nbtnns"] = func(name, host string, port int, el *logger.EventLogger, ds *defense.DefenseSystem, prof *profiles.HoneypotProfile) services.HoneypotService {
		return NewNBTNSSHoneypot(name, host, port, el, ds, prof)
	}
}

func (s *NBTNSSHoneypot) PortNameHost() string {
	return s.baseService.PortNameHost()
}
