// Package netflow decodes NetFlow v5, v9 and IPFIX (v10) export packets into
// flow records. Templates (v9/IPFIX) are cached per exporter + domain.
package netflow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/bhd-cap/logged/internal/parse"
)

// Field IDs we understand (shared by v9 and IPFIX).
const (
	fOctets        = 1
	fPackets       = 2
	fProto         = 4
	fTCPFlags      = 6
	fSrcPort       = 7
	fSrcV4         = 8
	fInIf          = 10
	fDstPort       = 11
	fDstV4         = 12
	fOutIf         = 14
	fSrcAS         = 16
	fDstAS         = 17
	fLastSwitched  = 21
	fFirstSwitched = 22
	fOutOctets     = 23
	fOutPackets    = 24
	fSrcV6         = 27
	fDstV6         = 28
	fOctetTotal    = 85
	fPacketTotal   = 86
	fStartSec      = 150
	fEndSec        = 151
	fStartMs       = 152
	fEndMs         = 153
	fInitOctets    = 231 // Cisco NSEL / IPFIX initiatorOctets
	fRespOctets    = 232
	fInitPackets   = 298
	fRespPackets   = 299
	fEventTimeMs   = 323 // observationTimeMilliseconds (ASA NSEL)

	reversePEN = 29305 // RFC 5103 reverse information elements
)

type field struct {
	id     uint16
	length uint16
	pen    uint32
}

type template struct {
	fields []field
	minLen int
}

type tkey struct {
	exporter string
	domain   uint32
	id       uint16
}

// Decoder holds template state. Safe for concurrent use.
type Decoder struct {
	mu        sync.RWMutex
	templates map[tkey]template
	// Stats
	MissingTemplate uint64
}

// NewDecoder returns an empty decoder.
func NewDecoder() *Decoder { return &Decoder{templates: make(map[tkey]template)} }

var errShort = errors.New("netflow: short packet")

// Decode parses one UDP payload.
func (d *Decoder) Decode(pkt []byte, exporter string, recv time.Time) ([]parse.FlowRecord, error) {
	if len(pkt) < 4 {
		return nil, errShort
	}
	switch v := binary.BigEndian.Uint16(pkt[0:2]); v {
	case 5:
		return decodeV5(pkt, exporter)
	case 9:
		return d.decodeV9(pkt, exporter, recv)
	case 10:
		return d.decodeIPFIX(pkt, exporter, recv)
	default:
		return nil, fmt.Errorf("netflow: unsupported version %d", v)
	}
}

func decodeV5(p []byte, exporter string) ([]parse.FlowRecord, error) {
	if len(p) < 24 {
		return nil, errShort
	}
	count := int(binary.BigEndian.Uint16(p[2:4]))
	uptime := binary.BigEndian.Uint32(p[4:8])
	secs := binary.BigEndian.Uint32(p[8:12])
	nsecs := binary.BigEndian.Uint32(p[12:16])
	base := time.Unix(int64(secs), int64(nsecs)).UTC()
	if len(p) < 24+count*48 {
		return nil, errShort
	}
	out := make([]parse.FlowRecord, 0, count)
	for i := 0; i < count; i++ {
		r := p[24+i*48 : 24+(i+1)*48]
		first := binary.BigEndian.Uint32(r[24:28])
		last := binary.BigEndian.Uint32(r[28:32])
		out = append(out, parse.FlowRecord{
			Src:      net.IP(r[0:4]).String(),
			Dst:      net.IP(r[4:8]).String(),
			InIf:     uint32(binary.BigEndian.Uint16(r[12:14])),
			OutIf:    uint32(binary.BigEndian.Uint16(r[14:16])),
			Packets:  uint64(binary.BigEndian.Uint32(r[16:20])),
			Bytes:    uint64(binary.BigEndian.Uint32(r[20:24])),
			Start:    base.Add(-time.Duration(int64(uptime)-int64(first)) * time.Millisecond),
			End:      base.Add(-time.Duration(int64(uptime)-int64(last)) * time.Millisecond),
			SrcPort:  binary.BigEndian.Uint16(r[32:34]),
			DstPort:  binary.BigEndian.Uint16(r[34:36]),
			TCPFlags: r[37],
			Proto:    r[38],
			SrcAS:    uint32(binary.BigEndian.Uint16(r[40:42])),
			DstAS:    uint32(binary.BigEndian.Uint16(r[42:44])),
			Exporter: exporter,
			Version:  5,
		})
	}
	return out, nil
}

func (d *Decoder) decodeV9(p []byte, exporter string, recv time.Time) ([]parse.FlowRecord, error) {
	if len(p) < 20 {
		return nil, errShort
	}
	uptime := binary.BigEndian.Uint32(p[4:8])
	secs := binary.BigEndian.Uint32(p[8:12])
	srcID := binary.BigEndian.Uint32(p[16:20])
	base := time.Unix(int64(secs), 0).UTC()
	ctx := recCtx{base: base, uptime: uptime, exportTime: base, recv: recv, exporter: exporter, version: 9}
	var out []parse.FlowRecord
	off := 20
	for off+4 <= len(p) {
		setID := binary.BigEndian.Uint16(p[off : off+2])
		length := int(binary.BigEndian.Uint16(p[off+2 : off+4]))
		if length < 4 || off+length > len(p) {
			break
		}
		body := p[off+4 : off+length]
		switch {
		case setID == 0:
			d.parseTemplates(body, exporter, srcID, false)
		case setID == 1: // options template: ignored
		case setID >= 256:
			out = append(out, d.parseData(body, tkey{exporter, srcID, setID}, ctx)...)
		}
		off += length
	}
	return out, nil
}

func (d *Decoder) decodeIPFIX(p []byte, exporter string, recv time.Time) ([]parse.FlowRecord, error) {
	if len(p) < 16 {
		return nil, errShort
	}
	msgLen := int(binary.BigEndian.Uint16(p[2:4]))
	if msgLen > len(p) || msgLen < 16 {
		msgLen = len(p)
	}
	export := time.Unix(int64(binary.BigEndian.Uint32(p[4:8])), 0).UTC()
	domain := binary.BigEndian.Uint32(p[12:16])
	ctx := recCtx{exportTime: export, recv: recv, exporter: exporter, version: 10}
	var out []parse.FlowRecord
	off := 16
	for off+4 <= msgLen {
		setID := binary.BigEndian.Uint16(p[off : off+2])
		length := int(binary.BigEndian.Uint16(p[off+2 : off+4]))
		if length < 4 || off+length > msgLen {
			break
		}
		body := p[off+4 : off+length]
		switch {
		case setID == 2:
			d.parseTemplates(body, exporter, domain, true)
		case setID == 3: // options template: ignored
		case setID >= 256:
			out = append(out, d.parseData(body, tkey{exporter, domain, setID}, ctx)...)
		}
		off += length
	}
	return out, nil
}

func (d *Decoder) parseTemplates(b []byte, exporter string, domain uint32, ipfix bool) {
	off := 0
	for off+4 <= len(b) {
		tid := binary.BigEndian.Uint16(b[off : off+2])
		count := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if tid < 256 {
			return // padding
		}
		t := template{fields: make([]field, 0, count)}
		for i := 0; i < count; i++ {
			if off+4 > len(b) {
				return
			}
			f := field{id: binary.BigEndian.Uint16(b[off : off+2]), length: binary.BigEndian.Uint16(b[off+2 : off+4])}
			off += 4
			if ipfix && f.id&0x8000 != 0 {
				if off+4 > len(b) {
					return
				}
				f.id &= 0x7fff
				f.pen = binary.BigEndian.Uint32(b[off : off+4])
				off += 4
			}
			if f.length == 0xffff {
				t.minLen++
			} else {
				t.minLen += int(f.length)
			}
			t.fields = append(t.fields, f)
		}
		d.mu.Lock()
		d.templates[tkey{exporter, domain, tid}] = t
		d.mu.Unlock()
	}
}

type recCtx struct {
	base       time.Time // v9: export time (unix secs)
	uptime     uint32    // v9: sysUptime ms at export
	exportTime time.Time
	recv       time.Time
	exporter   string
	version    uint16
}

func (d *Decoder) parseData(b []byte, k tkey, ctx recCtx) []parse.FlowRecord {
	d.mu.RLock()
	t, ok := d.templates[k]
	d.mu.RUnlock()
	if !ok {
		d.mu.Lock()
		d.MissingTemplate++
		d.mu.Unlock()
		return nil
	}
	if t.minLen == 0 {
		return nil
	}
	var out []parse.FlowRecord
	off := 0
	for off+t.minLen <= len(b) {
		r := parse.FlowRecord{Exporter: ctx.exporter, Version: ctx.version}
		var firstSw, lastSw uint32
		var haveSw bool
		var startAbs, endAbs time.Time
		var eventTime time.Time
		valid := true
		for _, f := range t.fields {
			l := int(f.length)
			if f.length == 0xffff { // IPFIX variable length
				if off >= len(b) {
					valid = false
					break
				}
				l = int(b[off])
				off++
				if l == 255 {
					if off+2 > len(b) {
						valid = false
						break
					}
					l = int(binary.BigEndian.Uint16(b[off : off+2]))
					off += 2
				}
			}
			if off+l > len(b) {
				valid = false
				break
			}
			v := b[off : off+l]
			off += l
			if f.pen == reversePEN {
				switch f.id {
				case fOctets, fOctetTotal:
					r.RevBytes = beUint(v)
				case fPackets, fPacketTotal:
					r.RevPackets = beUint(v)
				}
				continue
			}
			if f.pen != 0 {
				continue
			}
			switch f.id {
			case fOctets, fOctetTotal, fInitOctets:
				if r.Bytes == 0 {
					r.Bytes = beUint(v)
				}
			case fPackets, fPacketTotal, fInitPackets:
				if r.Packets == 0 {
					r.Packets = beUint(v)
				}
			case fRespOctets, fOutOctets:
				r.RevBytes = beUint(v)
			case fRespPackets, fOutPackets:
				r.RevPackets = beUint(v)
			case fProto:
				r.Proto = uint8(beUint(v))
			case fTCPFlags:
				r.TCPFlags = uint8(beUint(v))
			case fSrcPort:
				r.SrcPort = uint16(beUint(v))
			case fDstPort:
				r.DstPort = uint16(beUint(v))
			case fSrcV4, fSrcV6:
				if len(v) == 4 || len(v) == 16 {
					r.Src = net.IP(append([]byte(nil), v...)).String()
				}
			case fDstV4, fDstV6:
				if len(v) == 4 || len(v) == 16 {
					r.Dst = net.IP(append([]byte(nil), v...)).String()
				}
			case fInIf:
				r.InIf = uint32(beUint(v))
			case fOutIf:
				r.OutIf = uint32(beUint(v))
			case fSrcAS:
				r.SrcAS = uint32(beUint(v))
			case fDstAS:
				r.DstAS = uint32(beUint(v))
			case fFirstSwitched:
				firstSw, haveSw = uint32(beUint(v)), true
			case fLastSwitched:
				lastSw = uint32(beUint(v))
			case fStartSec:
				startAbs = time.Unix(int64(beUint(v)), 0)
			case fEndSec:
				endAbs = time.Unix(int64(beUint(v)), 0)
			case fStartMs:
				startAbs = time.UnixMilli(int64(beUint(v)))
			case fEndMs:
				endAbs = time.UnixMilli(int64(beUint(v)))
			case fEventTimeMs:
				eventTime = time.UnixMilli(int64(beUint(v)))
			}
		}
		if !valid {
			break
		}
		switch {
		case !startAbs.IsZero():
			r.Start, r.End = startAbs.UTC(), endAbs.UTC()
		case haveSw && ctx.version == 9:
			r.Start = ctx.base.Add(-time.Duration(int64(ctx.uptime)-int64(firstSw)) * time.Millisecond)
			r.End = ctx.base.Add(-time.Duration(int64(ctx.uptime)-int64(lastSw)) * time.Millisecond)
		case !eventTime.IsZero():
			r.Start, r.End = eventTime.UTC(), eventTime.UTC()
		default:
			r.Start, r.End = ctx.exportTime, ctx.exportTime
		}
		if r.End.IsZero() || r.End.Before(r.Start) {
			r.End = r.Start
		}
		if r.Src != "" && r.Dst != "" {
			out = append(out, r)
		}
	}
	return out
}

func beUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v
}

// Templates returns the number of cached templates (for health output).
func (d *Decoder) Templates() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.templates)
}
