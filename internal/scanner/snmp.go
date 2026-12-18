package scanner

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"time"
)

// snmp sends one SNMPv2c GET for sysDescr.0 with each well-known default
// community. A reply means the device answers to that community string; a
// reply to "private" usually means it can be reconfigured remotely too.
func (sc *Scanner) snmp(ctx context.Context, ip string, public bool) (Service, []Finding, bool) {
	port := sc.SNMPPort
	svc := Service{Port: port, Proto: "udp", Name: "snmp"}
	var fs []Finding
	found := false
	for _, community := range []string{"public", "private"} {
		if !sc.wait(ctx) {
			break
		}
		descr, err := snmpGetSysDescr(ctx, ip, port, community, sc.S.Timeout())
		if err != nil {
			continue
		}
		found = true
		if svc.Banner == "" {
			svc.Banner = truncate(descr, 512)
			sc.applyFingerprint(&svc, descr)
		}
		f := Finding{Check: "lg-snmp-default-public", Title: `SNMP answers to the default community "public"`, Severity: SevHigh,
			Port: port, Proto: "udp", Evidence: "sysDescr: " + truncate(firstLine(descr), 160),
			Solution: "Change the community string, restrict SNMP to the monitoring server's address, or move to SNMPv3 with authentication."}
		if community == "private" {
			f.Check, f.Title, f.Severity = "lg-snmp-default-private", `SNMP answers to the default community "private"`, SevCritical
			f.Solution = `"private" is commonly read-write: anyone on the network may be able to reconfigure the device. ` + f.Solution
		}
		if public {
			f.Severity = SevCritical
			f.Title += " from the internet"
		}
		fs = append(fs, f)
	}
	return svc, fs, found
}

func snmpGetSysDescr(ctx context.Context, ip string, port int, community string, to time.Duration) (string, error) {
	d := net.Dialer{Timeout: to}
	c, err := d.DialContext(ctx, "udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return "", err
	}
	defer c.Close()
	var idb [4]byte
	_, _ = rand.Read(idb[:])
	reqID := int32(binary.BigEndian.Uint32(idb[:]) & 0x7fffffff)
	if _, err := c.Write(snmpGetRequest(community, reqID)); err != nil {
		return "", err
	}
	_ = c.SetReadDeadline(time.Now().Add(to))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return "", err
	}
	return parseSNMPResponse(buf[:n], reqID)
}

// sysDescr.0 = 1.3.6.1.2.1.1.1.0
var oidSysDescr = []byte{0x2b, 6, 1, 2, 1, 1, 1, 0}

func snmpGetRequest(community string, reqID int32) []byte {
	varbind := tlv(0x30, append(tlv(0x06, oidSysDescr), 0x05, 0x00))
	pdu := tlv(0xa0, cat(berInt(int64(reqID)), berInt(0), berInt(0), tlv(0x30, varbind)))
	return tlv(0x30, cat(berInt(1), tlv(0x04, []byte(community)), pdu))
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func tlv(tag byte, v []byte) []byte {
	out := []byte{tag}
	switch n := len(v); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, v...)
}

func berInt(v int64) []byte {
	b := []byte{byte(v)}
	for v > 0x7f || v < -0x80 {
		v >>= 8
		b = append([]byte{byte(v)}, b...)
	}
	return tlv(0x02, b)
}

var errSNMP = errors.New("snmp: unexpected response")

type berReader struct{ b []byte }

func (r *berReader) next() (tag byte, val []byte, err error) {
	if len(r.b) < 2 {
		return 0, nil, errSNMP
	}
	tag = r.b[0]
	l := int(r.b[1])
	off := 2
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 2 || len(r.b) < 2+nb {
			return 0, nil, errSNMP
		}
		l = 0
		for i := 0; i < nb; i++ {
			l = l<<8 | int(r.b[2+i])
		}
		off += nb
	}
	if len(r.b) < off+l {
		return 0, nil, errSNMP
	}
	val = r.b[off : off+l]
	r.b = r.b[off+l:]
	return tag, val, nil
}

func berToInt(v []byte) int64 {
	var n int64
	for i, b := range v {
		if i == 0 && b&0x80 != 0 {
			n = -1
		}
		n = n<<8 | int64(b)
	}
	return n
}

// parseSNMPResponse checks the request id and error status and returns the
// first varbind's OCTET STRING value.
func parseSNMPResponse(b []byte, reqID int32) (string, error) {
	r := &berReader{b}
	tag, msg, err := r.next()
	if err != nil || tag != 0x30 {
		return "", errSNMP
	}
	m := &berReader{msg}
	if _, _, err := m.next(); err != nil { // version
		return "", errSNMP
	}
	if _, _, err := m.next(); err != nil { // community
		return "", errSNMP
	}
	tag, pdu, err := m.next()
	if err != nil || tag != 0xa2 { // GetResponse
		return "", errSNMP
	}
	p := &berReader{pdu}
	_, id, err := p.next()
	if err != nil || berToInt(id) != int64(reqID) {
		return "", errSNMP
	}
	_, es, err := p.next()
	if err != nil || berToInt(es) != 0 {
		return "", errSNMP
	}
	if _, _, err := p.next(); err != nil { // error index
		return "", errSNMP
	}
	_, vbl, err := p.next()
	if err != nil {
		return "", errSNMP
	}
	_, vb, err := (&berReader{vbl}).next()
	if err != nil {
		return "", errSNMP
	}
	v := &berReader{vb}
	if _, _, err := v.next(); err != nil { // oid
		return "", errSNMP
	}
	tag, val, err := v.next()
	if err != nil || tag != 0x04 {
		return "", errSNMP
	}
	return printable(val), nil
}
