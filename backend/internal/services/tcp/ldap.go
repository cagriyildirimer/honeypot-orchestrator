package tcp

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"honeypot-orchestrator/backend/internal/defense"
	"honeypot-orchestrator/backend/internal/logger"
	"honeypot-orchestrator/backend/internal/profiles"
	"honeypot-orchestrator/backend/internal/services"
)

type LDAPHoneypot struct {
	baseService *services.BaseTCPService
	profile     services.ProfileHolder
}

func NewLDAPHoneypot(
	name string,
	host string,
	port int,
	el *logger.EventLogger,
	ds *defense.DefenseSystem,
	initialProfile *profiles.HoneypotProfile,
) *LDAPHoneypot {
	l := &LDAPHoneypot{}
	l.profile.Store(initialProfile)
	l.baseService = services.NewBaseTCPService(name, host, port, el, ds, l.handleClient)
	return l
}

func (l *LDAPHoneypot) Name() string {
	return l.baseService.Name()
}

func (l *LDAPHoneypot) Port() int {
	return l.baseService.Port()
}

func (l *LDAPHoneypot) IsRunning() bool {
	return l.baseService.IsRunning()
}

func (l *LDAPHoneypot) Start(ctx context.Context) error {
	return l.baseService.Start(ctx)
}

func (l *LDAPHoneypot) Stop() error {
	return l.baseService.Stop()
}

func (l *LDAPHoneypot) Proto() string {
	return l.baseService.Proto()
}

func (l *LDAPHoneypot) SetProfile(prof *profiles.HoneypotProfile) {
	l.profile.Store(prof)
}

func (l *LDAPHoneypot) handleClient(ctx context.Context, conn net.Conn) error {
	remoteAddr := conn.RemoteAddr()
	tcpAddr, ok := remoteAddr.(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("remote address is not TCP")
	}
	srcIP := tcpAddr.IP.String()
	srcPort := tcpAddr.Port

	l.baseService.LogEvent("connection", map[string]interface{}{
		"src_ip":   srcIP,
		"src_port": srcPort,
	})

	for {
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		packet, err := readLDAPMessage(conn)
		if err != nil {
			break
		}
		handled, err := l.handlePacket(conn, packet, srcIP, srcPort)
		if err != nil || !handled {
			break
		}
	}

	return nil
}

const ldapMaxMessageSize = 4096

// readLDAPMessage reads exactly one BER LDAPMessage from a TCP stream. TCP
// reads do not preserve messages, so a single Conn.Read both rejected valid
// fragmented requests and could merge pipelined requests. Length octets and
// the resulting allocation are bounded before the body is read.
func readLDAPMessage(r io.Reader) ([]byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	if header[0] != 0x30 {
		return nil, fmt.Errorf("invalid LDAP message tag 0x%02x", header[0])
	}

	length := int(header[1])
	if header[1]&0x80 != 0 {
		n := int(header[1] & 0x7f)
		if n == 0 || n > berMaxLengthOctets {
			return nil, fmt.Errorf("invalid LDAP length octet count %d", n)
		}
		lengthBytes := make([]byte, n)
		if _, err := io.ReadFull(r, lengthBytes); err != nil {
			return nil, err
		}
		header = append(header, lengthBytes...)
		length = 0
		for _, b := range lengthBytes {
			if length > ldapMaxMessageSize>>8 {
				return nil, fmt.Errorf("LDAP message exceeds %d bytes", ldapMaxMessageSize)
			}
			length = length<<8 | int(b)
		}
	}
	if length > ldapMaxMessageSize-len(header) {
		return nil, fmt.Errorf("LDAP message exceeds %d bytes", ldapMaxMessageSize)
	}

	packet := make([]byte, len(header)+length)
	copy(packet, header)
	if _, err := io.ReadFull(r, packet[len(header):]); err != nil {
		return nil, err
	}
	return packet, nil
}

func (l *LDAPHoneypot) handlePacket(conn net.Conn, packet []byte, srcIP string, srcPort int) (bool, error) {
	messageID, protocolOp, payload, err := parseLdapMessage(packet)
	if err != nil {
		return false, err
	}

	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	if protocolOp == 0x60 { // Bind Request
		username, password := parseBindRequest(payload)
		l.baseService.LogEvent("login_attempt", map[string]interface{}{
			"src_ip":   srcIP,
			"src_port": srcPort,
			"username": username,
			"password": password,
			"summary":  fmt.Sprintf("LDAP bind attempt for %s", username),
		})
		noteBreadcrumb(l.baseService, "LDAP", "", srcIP, srcPort, ldapBindUser(username), password)

		bindResp := buildBindResponsePayload()
		resp := wrapLdapMessage(messageID, append([]byte{0x61}, append(berLength(len(bindResp)), bindResp...)...))
		_, err = conn.Write(resp)
		return true, err
	}

	if protocolOp == 0x63 { // Search Request
		baseDN, scope := parseSearchRequest(payload)
		l.baseService.LogEvent("ldap_search", map[string]interface{}{
			"src_ip":   srcIP,
			"src_port": srcPort,
			"base_dn":  baseDN,
			"scope":    scope,
			"summary":  fmt.Sprintf("LDAP search under %s", baseDN),
		})

		var responses [][]byte
		if baseDN == "" { // rootDSE
			responses = buildRootDSESearchResponse(messageID, l.profile.Load())
		} else {
			mockEntries := buildADMockEntries(l.profile.Load())
			for _, entry := range mockEntries {
				responses = append(responses, buildSearchEntryResponse(messageID, entry.DN, entry.Attributes))
			}
			donePayload := buildGenericResultPayload(0, "")
			searchDone := wrapLdapMessage(messageID, append([]byte{0x65}, append(berLength(len(donePayload)), donePayload...)...))
			responses = append(responses, searchDone)
		}

		for _, respPacket := range responses {
			if _, err := conn.Write(respPacket); err != nil {
				return false, err
			}
		}
		return true, nil
	}

	if protocolOp == 0x42 { // Unbind Request
		l.baseService.LogEvent("ldap_unbind", map[string]interface{}{
			"src_ip":   srcIP,
			"src_port": srcPort,
			"summary":  "LDAP unbind received.",
		})
		return false, nil
	}

	l.baseService.LogEvent("ldap_operation", map[string]interface{}{
		"src_ip":    srcIP,
		"src_port":  srcPort,
		"operation": fmt.Sprintf("0x%02x", protocolOp),
		"summary":   fmt.Sprintf("Unhandled LDAP op 0x%02x", protocolOp),
	})

	errPayload := buildGenericResultPayload(2, "Protocol error")
	resp := wrapLdapMessage(messageID, append([]byte{0x65}, append(berLength(len(errPayload)), errPayload...)...))
	_, _ = conn.Write(resp)
	return false, nil
}

// berMaxLengthOctets bounds the long-form BER length. Four octets already
// describe 4 GiB, far beyond any LDAP message this decoy accepts.
const berMaxLengthOctets = 4

// readTLV decodes one BER TLV at offset. All lengths come from the network,
// so the long form is limited to 4 octets, the indefinite form is rejected
// and the value must fit in the remaining buffer (S-02).
func readTLV(data []byte, offset int) (byte, int, []byte, int, error) {
	if offset < 0 || offset >= len(data) {
		return 0, 0, nil, 0, fmt.Errorf("missing BER tag")
	}
	tag := data[offset]
	offset++
	if offset >= len(data) {
		return 0, 0, nil, 0, fmt.Errorf("missing BER length")
	}
	firstLength := data[offset]
	offset++

	var length int
	if firstLength&0x80 != 0 {
		size := int(firstLength & 0x7F)
		if size == 0 {
			return 0, 0, nil, 0, fmt.Errorf("indefinite BER length not allowed")
		}
		if size > berMaxLengthOctets {
			return 0, 0, nil, 0, fmt.Errorf("BER length uses %d octets", size)
		}
		if size > len(data)-offset {
			return 0, 0, nil, 0, fmt.Errorf("truncated BER length size")
		}
		var val uint64
		for i := 0; i < size; i++ {
			val = (val << 8) | uint64(data[offset+i])
		}
		if val > uint64(len(data)) {
			return 0, 0, nil, 0, fmt.Errorf("truncated BER payload")
		}
		length = int(val)
		offset += size
	} else {
		length = int(firstLength)
	}

	if length < 0 || length > len(data)-offset {
		return 0, 0, nil, 0, fmt.Errorf("truncated BER payload")
	}
	end := offset + length

	return tag, length, data[offset:end], end, nil
}

func parseLdapMessage(packet []byte) (int, byte, []byte, error) {
	tag, _, body, _, err := readTLV(packet, 0)
	if err != nil {
		return 0, 0, nil, err
	}
	if tag != 0x30 {
		return 0, 0, nil, fmt.Errorf("LDAP packet is not a sequence")
	}

	idTag, _, idBytes, offset, err := readTLV(body, 0)
	if err != nil || idTag != 0x02 {
		return 0, 0, nil, fmt.Errorf("invalid message ID tag")
	}
	// MessageID ::= INTEGER (0 .. 2^31-1): at most 4 content octets, and a
	// leading zero is only needed when the next octet has its top bit set.
	if len(idBytes) == 0 || len(idBytes) > 5 || (len(idBytes) == 5 && idBytes[0] != 0) || idBytes[0]&0x80 != 0 {
		return 0, 0, nil, fmt.Errorf("invalid message ID")
	}

	messageID := 0
	for _, b := range idBytes {
		messageID = (messageID << 8) | int(b)
	}
	if messageID > 0x7FFFFFFF {
		return 0, 0, nil, fmt.Errorf("message ID out of range")
	}

	if offset >= len(body) {
		return 0, 0, nil, fmt.Errorf("missing protocol payload")
	}
	protocolOp := body[offset]
	_, _, protocolPayload, _, err := readTLV(body, offset)
	if err != nil {
		return 0, 0, nil, err
	}

	return messageID, protocolOp, protocolPayload, nil
}

func parseBindRequest(payload []byte) (string, string) {
	versionTag, _, _, offset, err := readTLV(payload, 0)
	if err != nil || versionTag != 0x02 {
		return "", ""
	}
	nameTag, _, nameBytes, offset, err := readTLV(payload, offset)
	if err != nil || nameTag != 0x04 {
		return "", ""
	}
	username := string(nameBytes)
	password := ""

	if offset < len(payload) {
		authTag := payload[offset]
		_, _, authValue, _, err := readTLV(payload, offset)
		if err == nil && authTag == 0x80 {
			password = string(authValue)
		}
	}
	return username, password
}

func parseSearchRequest(payload []byte) (string, string) {
	baseTag, _, baseBytes, offset, err := readTLV(payload, 0)
	if err != nil || baseTag != 0x04 {
		return "", ""
	}
	baseDN := string(baseBytes)

	scopeTag, _, scopeBytes, _, err := readTLV(payload, offset)
	if err != nil || scopeTag != 0x0a {
		return baseDN, "unknown"
	}

	scope := "unknown"
	if len(scopeBytes) == 1 {
		switch scopeBytes[0] {
		case 0x00:
			scope = "baseObject"
		case 0x01:
			scope = "singleLevel"
		case 0x02:
			scope = "wholeSubtree"
		}
	}
	return baseDN, scope
}

func buildBindResponsePayload() []byte {
	return buildGenericResultPayload(49, "80090308: LdapErr: DSID-0C090457, comment: AcceptSecurityContext error, data 52e, v4563")
}

func buildGenericResultPayload(resultCode int, diagMsg string) []byte {
	var payload []byte
	payload = append(payload, berEnumerated(resultCode)...)
	payload = append(payload, berOctetString("")...)
	payload = append(payload, berOctetString(diagMsg)...)
	return payload
}

func buildRootDSESearchResponse(messageID int, profile *profiles.HoneypotProfile) [][]byte {
	currentTime := time.Now().UTC().Format("20060102150405.0Z")
	dnsDomain := profile.SMB.DNSDomain
	var dcParts []string
	for _, part := range strings.Split(dnsDomain, ".") {
		dcParts = append(dcParts, "DC="+part)
	}
	dcSuffix := strings.Join(dcParts, ",")

	attrs := []struct {
		Name   string
		Values []string
	}{
		{"currentTime", []string{currentTime}},
		{"defaultNamingContext", []string{dcSuffix}},
		{"dnsHostName", []string{fmt.Sprintf("%s.%s", strings.ToUpper(profile.SMB.Hostname), dnsDomain)}},
		{"supportedLDAPVersion", []string{"3"}},
	}

	var entryPayload []byte
	entryPayload = append(entryPayload, berOctetString("")...)
	var partials []byte
	for _, attr := range attrs {
		partials = append(partials, buildPartialAttribute(attr.Name, attr.Values)...)
	}
	entryPayload = append(entryPayload, berSequence(partials)...)

	searchEntry := wrapLdapMessage(messageID, append([]byte{0x64}, append(berLength(len(entryPayload)), entryPayload...)...))
	donePayload := buildGenericResultPayload(0, "")
	searchDone := wrapLdapMessage(messageID, append([]byte{0x65}, append(berLength(len(donePayload)), donePayload...)...))

	return [][]byte{searchEntry, searchDone}
}

func buildPartialAttribute(name string, values []string) []byte {
	var valSetBytes []byte
	for _, val := range values {
		valSetBytes = append(valSetBytes, berOctetString(val)...)
	}
	valueSet := append([]byte{0x31}, append(berLength(len(valSetBytes)), valSetBytes...)...)
	return berSequence(append(berOctetString(name), valueSet...))
}

func wrapLdapMessage(messageID int, protocolOp []byte) []byte {
	body := append(berInteger(messageID), protocolOp...)
	return berSequence(body)
}

func berSequence(payload []byte) []byte {
	return append([]byte{0x30}, append(berLength(len(payload)), payload...)...)
}

func berInteger(val int) []byte {
	var encoded []byte
	if val <= 0 { // only non-negative IDs are ever encoded; never index an empty slice
		encoded = []byte{0x00}
	} else {
		temp := val
		for temp > 0 {
			encoded = append([]byte{byte(temp & 0xFF)}, encoded...)
			temp = temp >> 8
		}
		if encoded[0]&0x80 != 0 {
			encoded = append([]byte{0x00}, encoded...)
		}
	}
	return append([]byte{0x02}, append(berLength(len(encoded)), encoded...)...)
}

func berEnumerated(val int) []byte {
	return []byte{0x0A, 0x01, byte(val)}
}

func berOctetString(val string) []byte {
	encoded := []byte(val)
	return append([]byte{0x04}, append(berLength(len(encoded)), encoded...)...)
}

func berLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	var encoded []byte
	temp := length
	for temp > 0 {
		encoded = append([]byte{byte(temp & 0xFF)}, encoded...)
		temp = temp >> 8
	}
	return append([]byte{0x80 | byte(len(encoded))}, encoded...)
}

type ldapMockEntry struct {
	DN         string
	Attributes []struct {
		Name   string
		Values []string
	}
}

func buildADMockEntries(profile *profiles.HoneypotProfile) []ldapMockEntry {
	dnsDomain := profile.SMB.DNSDomain
	var dcParts []string
	for _, part := range strings.Split(dnsDomain, ".") {
		dcParts = append(dcParts, "DC="+part)
	}
	dcSuffix := strings.Join(dcParts, ",")

	makeAttr := func(name string, values []string) struct {
		Name   string
		Values []string
	} {
		return struct {
			Name   string
			Values []string
		}{Name: name, Values: values}
	}

	return []ldapMockEntry{
		{
			DN: fmt.Sprintf("CN=Administrator,CN=Users,%s", dcSuffix),
			Attributes: []struct {
				Name   string
				Values []string
			}{
				makeAttr("objectClass", []string{"top", "person", "organizationalPerson", "user"}),
				makeAttr("cn", []string{"Administrator"}),
				makeAttr("sAMAccountName", []string{"Administrator"}),
				makeAttr("userPrincipalName", []string{fmt.Sprintf("Administrator@%s", dnsDomain)}),
				makeAttr("memberOf", []string{fmt.Sprintf("CN=Domain Admins,CN=Users,%s", dcSuffix), fmt.Sprintf("CN=Enterprise Admins,CN=Users,%s", dcSuffix)}),
				makeAttr("pwdLastSet", []string{"132649032000000000"}),
				makeAttr("userAccountControl", []string{"512"}),
			},
		},
		{
			DN: fmt.Sprintf("CN=cagri,CN=Users,%s", dcSuffix),
			Attributes: []struct {
				Name   string
				Values []string
			}{
				makeAttr("objectClass", []string{"top", "person", "organizationalPerson", "user"}),
				makeAttr("cn", []string{"cagri"}),
				makeAttr("sAMAccountName", []string{"cagri"}),
				makeAttr("userPrincipalName", []string{fmt.Sprintf("cagri@%s", dnsDomain)}),
				makeAttr("memberOf", []string{fmt.Sprintf("CN=Domain Users,CN=Users,%s", dcSuffix)}),
				makeAttr("pwdLastSet", []string{"132849032000000000"}),
				makeAttr("userAccountControl", []string{"512"}),
			},
		},
		{
			DN: fmt.Sprintf("CN=sql_service,CN=Users,%s", dcSuffix),
			Attributes: []struct {
				Name   string
				Values []string
			}{
				makeAttr("objectClass", []string{"top", "person", "organizationalPerson", "user"}),
				makeAttr("cn", []string{"sql_service"}),
				makeAttr("sAMAccountName", []string{"sql_service"}),
				makeAttr("userPrincipalName", []string{fmt.Sprintf("sql_service@%s", dnsDomain)}),
				makeAttr("memberOf", []string{fmt.Sprintf("CN=Domain Users,CN=Users,%s", dcSuffix)}),
				makeAttr("pwdLastSet", []string{"132949032000000000"}),
				makeAttr("servicePrincipalName", []string{fmt.Sprintf("MSSQLSvc/%s.%s:1433", strings.ToUpper(profile.SMB.Hostname), dnsDomain)}),
				makeAttr("userAccountControl", []string{"512"}),
			},
		},
		{
			DN: fmt.Sprintf("CN=%s,OU=Domain Controllers,%s", strings.ToUpper(profile.SMB.Hostname), dcSuffix),
			Attributes: []struct {
				Name   string
				Values []string
			}{
				makeAttr("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"}),
				makeAttr("cn", []string{strings.ToUpper(profile.SMB.Hostname)}),
				makeAttr("sAMAccountName", []string{fmt.Sprintf("%s$", strings.ToUpper(profile.SMB.Hostname))}),
				makeAttr("dnsHostName", []string{fmt.Sprintf("%s.%s", strings.ToUpper(profile.SMB.Hostname), dnsDomain)}),
				makeAttr("userAccountControl", []string{"532480"}),
			},
		},
	}
}

func buildSearchEntryResponse(messageID int, dn string, attributes []struct {
	Name   string
	Values []string
}) []byte {
	var partials []byte
	for _, attr := range attributes {
		partials = append(partials, buildPartialAttribute(attr.Name, attr.Values)...)
	}
	entryPayload := append(berOctetString(dn), berSequence(partials)...)
	return wrapLdapMessage(messageID, append([]byte{0x64}, append(berLength(len(entryPayload)), entryPayload...)...))
}

func init() {
	services.Registry["ldap"] = func(name, host string, port int, el *logger.EventLogger, ds *defense.DefenseSystem, prof *profiles.HoneypotProfile) services.HoneypotService {
		return NewLDAPHoneypot(name, host, port, el, ds, prof)
	}
}

func (s *LDAPHoneypot) PortNameHost() string {
	return s.baseService.PortNameHost()
}
