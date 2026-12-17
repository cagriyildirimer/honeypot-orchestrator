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

type LLMNRHoneypot struct {
	baseService *services.BaseUDPService
	host        string
	profile     services.ProfileHolder
}

func NewLLMNRHoneypot(
	name string,
	host string,
	port int,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
	initialProfile *profiles.HoneypotProfile,
) *LLMNRHoneypot {
	l := &LLMNRHoneypot{host: host}
	l.profile.Store(initialProfile)
	l.baseService = services.NewBaseUDPService(name, host, port, el, ds, l.handleDatagram)
	return l
}

func (l *LLMNRHoneypot) Name() string {
	return l.baseService.Name()
}

func (l *LLMNRHoneypot) Port() int {
	return l.baseService.Port()
}

func (l *LLMNRHoneypot) Proto() string {
	return l.baseService.Proto()
}

func (l *LLMNRHoneypot) IsRunning() bool {
	return l.baseService.IsRunning()
}

func (l *LLMNRHoneypot) Start(ctx context.Context) error {
	return l.baseService.Start(ctx)
}

func (l *LLMNRHoneypot) Stop() error {
	return l.baseService.Stop()
}

func (l *LLMNRHoneypot) SetProfile(prof *profiles.HoneypotProfile) {
	l.profile.Store(prof)
}

const (
	llmnrTypeA   = 1
	llmnrTypeANY = 255
)

type llmnrQuery struct {
	name  string
	qtype uint16
}

// parseLLMNRQuery validates the header and returns the single question. It
// returns ok=false for responses (QR=1), non-zero opcodes, QDCOUNT != 1 and
// malformed packets, which are dropped silently (no reflection loops).
func parseLLMNRQuery(data []byte) (llmnrQuery, bool) {
	if len(data) < 12 {
		return llmnrQuery{}, false
	}
	if data[2]&0x80 != 0 || (data[2]>>3)&0x0F != 0 {
		return llmnrQuery{}, false
	}
	if binary.BigEndian.Uint16(data[4:6]) != 1 {
		return llmnrQuery{}, false
	}
	name := parseLLMNRName(data)
	if name == "" {
		return llmnrQuery{}, false
	}
	end := llmnrQuestionEnd(data)
	if end < 0 {
		return llmnrQuery{}, false
	}
	return llmnrQuery{name: name, qtype: binary.BigEndian.Uint16(data[end-4 : end-2])}, true
}

func (l *LLMNRHoneypot) handleDatagram(ctx context.Context, data []byte, srcAddr *net.UDPAddr) ([]byte, error) {
	srcIP := srcAddr.IP.String()
	srcPort := srcAddr.Port

	q, ok := parseLLMNRQuery(data)
	if !ok {
		return nil, nil
	}

	decoy := isDecoyName(l.profile.Load(), q.name)
	answerable := decoy && (q.qtype == llmnrTypeA || q.qtype == llmnrTypeANY)
	var respIP net.IP
	if answerable {
		respIP = answerIPv4(l.host, srcAddr)
	}
	answered := answerable && respIP != nil

	l.baseService.LogEvent("llmnr_query", map[string]interface{}{
		"src_ip":     srcIP,
		"src_port":   srcPort,
		"query_name": q.name,
		"query_type": q.qtype,
		"decoy_name": decoy,
		"answered":   answered,
		"summary":    fmt.Sprintf("LLMNR query for %s", q.name),
	})

	if !answered {
		return nil, nil
	}
	return buildLLMNRResponse(data, respIP.String()), nil
}

func parseLLMNRName(data []byte) string {
	if len(data) < 12 {
		return ""
	}
	offset := 12
	var labels []string
	for offset < len(data) {
		length := int(data[offset])
		if length == 0 {
			break
		}
		if length > 63 { // compression pointers / reserved label types
			return ""
		}
		offset++
		if offset+length > len(data) {
			return ""
		}
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}
	return strings.Join(labels, ".")
}

// llmnrQuestionEnd returns the offset just past QTYPE/QCLASS of the first
// question, or -1 if the packet is truncated.
func llmnrQuestionEnd(data []byte) int {
	if len(data) < 12 {
		return -1
	}
	offset := 12
	for {
		if offset >= len(data) {
			return -1
		}
		length := int(data[offset])
		if length == 0 {
			offset++
			break
		}
		if length > 63 {
			return -1
		}
		offset += length + 1
	}
	if offset+4 > len(data) {
		return -1
	}
	return offset + 4
}

func buildLLMNRResponse(queryData []byte, ipAddrStr string) []byte {
	questionEnd := llmnrQuestionEnd(queryData)
	if questionEnd < 0 {
		return nil
	}
	txID := queryData[0:2]
	questionSec := queryData[12:questionEnd]

	ipBytes := net.ParseIP(ipAddrStr).To4()
	if ipBytes == nil {
		return nil
	}

	header := []byte{
		txID[0], txID[1],
		0x80, 0x00, // flags
		0x00, 0x01, // QDCOUNT
		0x00, 0x01, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}

	answer := []byte{
		0xc0, 0x0c, // name pointer to question name
		0x00, 0x01, // TYPE A
		0x00, 0x01, // CLASS IN
		0x00, 0x00, 0x00, 0x1e, // TTL (30)
		0x00, 0x04, // RDLENGTH (4)
	}
	answer = append(answer, ipBytes...)

	resp := append(header, questionSec...)
	resp = append(resp, answer...)
	return resp
}

func init() {
	services.Registry["llmnr"] = func(name, host string, port int, el *logger.EventLogger, ds *defense.DefenseSystem, prof *profiles.HoneypotProfile) services.HoneypotService {
		return NewLLMNRHoneypot(name, host, port, el, ds, prof)
	}
}

func (s *LLMNRHoneypot) PortNameHost() string {
	return s.baseService.PortNameHost()
}
