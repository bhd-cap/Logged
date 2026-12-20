package netflow

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func be16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
func be32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }

func TestV5(t *testing.T) {
	var p []byte
	p = be16(p, 5)
	p = be16(p, 1)
	p = be32(p, 100000) // uptime ms
	p = be32(p, 1766059200)
	p = be32(p, 0)
	p = be32(p, 1)
	p = append(p, 0, 0, 0, 0)
	rec := make([]byte, 48)
	copy(rec[0:4], net.ParseIP("10.0.0.1").To4())
	copy(rec[4:8], net.ParseIP("8.8.8.8").To4())
	binary.BigEndian.PutUint32(rec[16:20], 10)
	binary.BigEndian.PutUint32(rec[20:24], 1500)
	binary.BigEndian.PutUint32(rec[24:28], 90000)
	binary.BigEndian.PutUint32(rec[28:32], 95000)
	binary.BigEndian.PutUint16(rec[32:34], 5353)
	binary.BigEndian.PutUint16(rec[34:36], 53)
	rec[38] = 17
	p = append(p, rec...)
	out, err := NewDecoder().Decode(p, "10.0.0.254", time.Now())
	if err != nil || len(out) != 1 {
		t.Fatalf("%v %d", err, len(out))
	}
	r := out[0]
	if r.Src != "10.0.0.1" || r.Dst != "8.8.8.8" || r.DstPort != 53 || r.Bytes != 1500 || r.Proto != 17 {
		t.Fatalf("%+v", r)
	}
	if r.End.Sub(r.Start) != 5*time.Second {
		t.Fatalf("duration %v", r.End.Sub(r.Start))
	}
}

func TestV9TemplateThenData(t *testing.T) {
	d := NewDecoder()
	// header
	hdr := func(count uint16) []byte {
		var p []byte
		p = be16(p, 9)
		p = be16(p, count)
		p = be32(p, 60000)
		p = be32(p, 1766059200)
		p = be32(p, 1)
		p = be32(p, 42) // source id
		return p
	}
	// template flowset: id 256, fields: src4(8,4) dst4(12,4) sport(7,2) dport(11,2) proto(4,1) bytes(1,4) pkts(2,4) first(22,4) last(21,4)
	fields := [][2]uint16{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {1, 4}, {2, 4}, {22, 4}, {21, 4}}
	var tpl []byte
	tpl = be16(tpl, 256)
	tpl = be16(tpl, uint16(len(fields)))
	for _, f := range fields {
		tpl = be16(tpl, f[0])
		tpl = be16(tpl, f[1])
	}
	var fs []byte
	fs = be16(fs, 0)
	fs = be16(fs, uint16(4+len(tpl)))
	fs = append(fs, tpl...)
	if out, _ := d.Decode(append(hdr(1), fs...), "r1", time.Now()); len(out) != 0 {
		t.Fatal("template packet should produce no flows")
	}
	// data
	var rec []byte
	rec = append(rec, net.ParseIP("192.168.1.10").To4()...)
	rec = append(rec, net.ParseIP("203.0.113.5").To4()...)
	rec = be16(rec, 40000)
	rec = be16(rec, 443)
	rec = append(rec, 6)
	rec = be32(rec, 9000)
	rec = be32(rec, 20)
	rec = be32(rec, 50000)
	rec = be32(rec, 59000)
	var ds []byte
	ds = be16(ds, 256)
	pad := (4 - (4+len(rec))%4) % 4
	ds = be16(ds, uint16(4+len(rec)+pad))
	ds = append(ds, rec...)
	ds = append(ds, make([]byte, pad)...)
	out, err := d.Decode(append(hdr(1), ds...), "r1", time.Now())
	if err != nil || len(out) != 1 {
		t.Fatalf("%v %d", err, len(out))
	}
	r := out[0]
	if r.Src != "192.168.1.10" || r.DstPort != 443 || r.Bytes != 9000 || r.Proto != 6 || r.Version != 9 {
		t.Fatalf("%+v", r)
	}
	if r.End.Sub(r.Start) != 9*time.Second {
		t.Fatalf("duration %v", r.End.Sub(r.Start))
	}
	// Unknown exporter → no template
	if out, _ := d.Decode(append(hdr(1), ds...), "r2", time.Now()); len(out) != 0 || d.MissingTemplate == 0 {
		t.Fatalf("expected missing template")
	}
}

func TestIPFIXWithReverseAndVarLen(t *testing.T) {
	d := NewDecoder()
	msg := func(sets ...[]byte) []byte {
		body := []byte{}
		for _, s := range sets {
			body = append(body, s...)
		}
		var p []byte
		p = be16(p, 10)
		p = be16(p, uint16(16+len(body)))
		p = be32(p, 1766059200)
		p = be32(p, 7)
		p = be32(p, 3)
		return append(p, body...)
	}
	// template 300: src4, dst4, dport, proto, octets(8 bytes), startMs, endMs, reverse octets (PEN 29305), varlen field id 82 (interfaceName)
	var tpl []byte
	tpl = be16(tpl, 300)
	tpl = be16(tpl, 9)
	for _, f := range [][2]uint16{{8, 4}, {12, 4}, {11, 2}, {4, 1}, {1, 8}, {152, 8}, {153, 8}} {
		tpl = be16(tpl, f[0])
		tpl = be16(tpl, f[1])
	}
	tpl = be16(tpl, 0x8000|1)
	tpl = be16(tpl, 8)
	tpl = be32(tpl, 29305)
	tpl = be16(tpl, 82)
	tpl = be16(tpl, 0xffff)
	var ts []byte
	ts = be16(ts, 2)
	ts = be16(ts, uint16(4+len(tpl)))
	ts = append(ts, tpl...)

	var rec []byte
	rec = append(rec, net.ParseIP("10.1.1.1").To4()...)
	rec = append(rec, net.ParseIP("10.2.2.2").To4()...)
	rec = be16(rec, 3389)
	rec = append(rec, 6)
	rec = binary.BigEndian.AppendUint64(rec, 123456)
	rec = binary.BigEndian.AppendUint64(rec, 1766059100000)
	rec = binary.BigEndian.AppendUint64(rec, 1766059160000)
	rec = binary.BigEndian.AppendUint64(rec, 654321)
	rec = append(rec, 4)
	rec = append(rec, []byte("eth0")...)
	var ds []byte
	ds = be16(ds, 300)
	ds = be16(ds, uint16(4+len(rec)))
	ds = append(ds, rec...)

	out, err := d.Decode(msg(ts, ds), "fw", time.Now())
	if err != nil || len(out) != 1 {
		t.Fatalf("%v %d", err, len(out))
	}
	r := out[0]
	if r.Bytes != 123456 || r.RevBytes != 654321 || r.DstPort != 3389 || r.End.Sub(r.Start) != time.Minute || r.Version != 10 {
		t.Fatalf("%+v", r)
	}
}
