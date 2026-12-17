package udp

import (
	"encoding/binary"
	"testing"
)

func llmnrPacket(name string, qtype uint16) []byte {
	p := make([]byte, 12)
	p[0], p[1] = 0x12, 0x34
	p[5] = 1
	p = append(p, byte(len(name)))
	p = append(p, name...)
	p = append(p, 0, 0, 0, 0, 1)
	binary.BigEndian.PutUint16(p[len(p)-4:len(p)-2], qtype)
	return p
}

func TestParseLLMNRQueryValidation(t *testing.T) {
	p := llmnrPacket("WIN-SRV2019", llmnrTypeA)
	q, ok := parseLLMNRQuery(p)
	if !ok || q.name != "WIN-SRV2019" || q.qtype != llmnrTypeA {
		t.Fatalf("query = %#v, ok=%v", q, ok)
	}
	p[2] = 0x80
	if _, ok := parseLLMNRQuery(p); ok {
		t.Fatal("LLMNR response accepted as a query")
	}
}

func TestParseNbnsQueryValidation(t *testing.T) {
	raw := [16]byte{'W', 'I', 'N', '-', 'S', 'R', 'V', '2', '0', '1', '9', ' ', ' ', ' ', ' ', 0x20}
	p := make([]byte, nbnsQueryLen)
	p[5] = 1
	p[12] = 32
	for i, b := range raw {
		p[13+2*i] = 'A' + b>>4
		p[14+2*i] = 'A' + b&0x0f
	}
	p[45] = 0
	binary.BigEndian.PutUint16(p[46:48], nbnsTypeNB)
	binary.BigEndian.PutUint16(p[48:50], 1)

	q, ok := parseNbnsQuery(p)
	if !ok || q.name != "WIN-SRV2019" || q.suffix != 0x20 || q.qtype != nbnsTypeNB {
		t.Fatalf("query = %#v, ok=%v", q, ok)
	}
	p[13] = 'Q'
	if _, ok := parseNbnsQuery(p); ok {
		t.Fatal("invalid first-level encoding accepted")
	}
}
