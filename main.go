package main

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var version = "bcnr v0.0.1"

const (
	beaconMinConns    = 5
	beaconMaxJitter   = 0.15
	beaconMaxSizeCV   = 0.30
	beaconMaxSamples  = 1024
	tunnelMinSubs     = 15
	tunnelMinEntropy  = 3.5
	nxdomainMinCount  = 20
	nxdomainMinRatio  = 0.30
	nxdomainMinBases  = 15
	scanWindow        = 60 * time.Second
	scanMinPorts      = 15
	maxScanEvents     = 4096
	sweepWindow       = 60 * time.Second
	sweepMinHosts     = 15
	sweepBurstHosts   = 60
	sweepWebUnansPct  = 60
	sweepLowData      = 1024
	maxSweepEvents    = 4096
	maxConnTrack      = 200000
	httpBareIPMin     = 5
	httpBareIPHigh    = 50
	httpBareIPLargeRx = 100 * 1024
	tlsBareIPMin      = 5
	tlsBareHighBytes  = 1 << 20
	exfilMinBytes     = 100 * 1024
	exfilHighBytes    = 500 * 1024
	exfilMinRatio     = 5.0
	maxSubsPerBase    = 4096
	defaultTop        = 10
)

// ---------- PCAP decoding ----------

type packet struct {
	ts       time.Time
	wireLen  int
	hasIP    bool
	src, dst netip.Addr
	proto    string // TCP, UDP, ICMP, ICMPv6, OTHER
	sport    uint16
	dport    uint16
	tcpFlags uint8
	payload  []byte
}

func readGlobalHeader(r *bufio.Reader) (binary.ByteOrder, bool, uint32, error) {
	var h [24]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, false, 0, fmt.Errorf("read pcap header: %w", err)
	}
	var order binary.ByteOrder
	nano := false
	switch {
	case h[0] == 0xd4 && h[1] == 0xc3 && h[2] == 0xb2 && h[3] == 0xa1:
		order = binary.LittleEndian
	case h[0] == 0xa1 && h[1] == 0xb2 && h[2] == 0xc3 && h[3] == 0xd4:
		order = binary.BigEndian
	case h[0] == 0x4d && h[1] == 0x3c && h[2] == 0xb2 && h[3] == 0xa1:
		order = binary.LittleEndian
		nano = true
	case h[0] == 0xa1 && h[1] == 0xb2 && h[2] == 0x3c && h[3] == 0x4d:
		order = binary.BigEndian
		nano = true
	default:
		return nil, false, 0, fmt.Errorf("not a pcap file (bad magic %x)", h[:4])
	}
	return order, nano, order.Uint32(h[20:24]), nil
}

const maxBlockLen = 64 << 20

func supportedLinkType(lt uint32) bool {
	switch lt {
	case 1, 12, 113, 276:
		return true
	}
	return false
}

func (a *analyzer) handleFrame(buf []byte, linkType uint32, wireLen int, ts time.Time) {
	if p, ok := parseFrame(buf, linkType, wireLen, ts); ok {
		a.AddPacket(p)
		return
	}
	proto := "OTHER"
	if isARPFrame(buf, linkType) {
		proto = "ARP"
	}
	a.AddPacket(&packet{ts: ts, wireLen: wireLen, proto: proto})
}

func isARPFrame(buf []byte, linkType uint32) bool {
	switch linkType {
	case 1:
		if len(buf) < 14 {
			return false
		}
		et := binary.BigEndian.Uint16(buf[12:14])
		off := 14
		for et == 0x8100 || et == 0x88a8 || et == 0x9100 {
			if len(buf) < off+4 {
				return false
			}
			et = binary.BigEndian.Uint16(buf[off+2 : off+4])
			off += 4
		}
		return et == 0x0806
	case 113:
		return len(buf) >= 16 && binary.BigEndian.Uint16(buf[14:16]) == 0x0806
	case 276:
		return len(buf) >= 20 && binary.BigEndian.Uint16(buf[0:2]) == 0x0806
	}
	return false
}

func readCapture(path string, a *analyzer) (uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	magic, err := br.Peek(4)
	if err != nil {
		return 0, fmt.Errorf("read capture header: %w", err)
	}
	if magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a {
		return readPcapNG(br, a)
	}
	return readPcap(br, a)
}

func readPcap(br *bufio.Reader, a *analyzer) (uint32, error) {
	order, nano, linkType, err := readGlobalHeader(br)
	if err != nil {
		return 0, err
	}
	if !supportedLinkType(linkType) {
		return linkType, fmt.Errorf("unsupported link type %d", linkType)
	}
	buf := make([]byte, 0, 65536)
	for {
		var ph [16]byte
		_, err := io.ReadFull(br, ph[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return linkType, fmt.Errorf("truncated packet header: %w", err)
		}
		tsSec := order.Uint32(ph[0:4])
		tsFrac := order.Uint32(ph[4:8])
		incl := order.Uint32(ph[8:12])
		orig := order.Uint32(ph[12:16])
		if incl > 64<<20 {
			return linkType, fmt.Errorf("invalid packet length %d", incl)
		}
		if cap(buf) < int(incl) {
			buf = make([]byte, incl)
		} else {
			buf = buf[:incl]
		}
		if _, err := io.ReadFull(br, buf); err != nil {
			return linkType, fmt.Errorf("truncated packet data: %w", err)
		}
		nsec := int64(tsFrac) * 1000
		if nano {
			nsec = int64(tsFrac)
		}
		ts := time.Unix(int64(tsSec), nsec).UTC()
		wireLen := int(orig)
		if wireLen == 0 {
			wireLen = int(incl)
		}
		a.handleFrame(buf, linkType, wireLen, ts)
	}
	return linkType, nil
}

type pcapngIface struct {
	linkType uint32
	unitsPer uint64 // timestamp ticks per second
}

// tsResolUnits converts an if_tsresol option byte to ticks per second.
// Binary resolutions finer than 2^-30 are clamped; timestamps are nanosecond.
func tsResolUnits(opt byte) uint64 {
	if opt&0x80 != 0 {
		n := int(opt & 0x7f)
		if n > 30 {
			n = 30
		}
		return uint64(1) << uint(n)
	}
	n := int(opt & 0x7f)
	if n > 9 {
		n = 9
	}
	u := uint64(1)
	for i := 0; i < n; i++ {
		u *= 10
	}
	return u
}

func readPcapNG(br *bufio.Reader, a *analyzer) (uint32, error) {
	var order binary.ByteOrder
	var ifs []pcapngIface
	var firstLink uint32
	gotLink := false
	buf := make([]byte, 0, 65536)
	for {
		var head [8]byte
		_, err := io.ReadFull(br, head[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return firstLink, fmt.Errorf("truncated pcapng block header: %w", err)
		}
		isSHB := head[0] == 0x0a && head[1] == 0x0d && head[2] == 0x0d && head[3] == 0x0a
		if isSHB {
			var bom [4]byte
			if _, err := io.ReadFull(br, bom[:]); err != nil {
				return firstLink, fmt.Errorf("truncated pcapng section header: %w", err)
			}
			switch {
			case bom[0] == 0x4d && bom[1] == 0x3c && bom[2] == 0x2b && bom[3] == 0x1a:
				order = binary.LittleEndian
			case bom[0] == 0x1a && bom[1] == 0x2b && bom[2] == 0x3c && bom[3] == 0x4d:
				order = binary.BigEndian
			default:
				return firstLink, fmt.Errorf("invalid pcapng byte-order magic %x", bom)
			}
			blen := int(order.Uint32(head[4:8]))
			if blen < 28 || blen > maxBlockLen || blen%4 != 0 {
				return firstLink, fmt.Errorf("invalid pcapng section header length %d", blen)
			}
			rest := resizeBuf(buf, blen-12)
			buf = rest
			if _, err := io.ReadFull(br, rest); err != nil {
				return firstLink, fmt.Errorf("truncated pcapng section header: %w", err)
			}
			if order.Uint32(rest[len(rest)-4:]) != uint32(blen) {
				return firstLink, fmt.Errorf("pcapng section header length mismatch")
			}
			ifs = nil // a new section resets the interface table
			continue
		}
		if order == nil {
			return firstLink, fmt.Errorf("pcapng block before section header")
		}
		btype := order.Uint32(head[0:4])
		blen := int(order.Uint32(head[4:8]))
		if blen < 12 || blen > maxBlockLen || blen%4 != 0 {
			return firstLink, fmt.Errorf("invalid pcapng block length %d", blen)
		}
		rest := resizeBuf(buf, blen-8)
		buf = rest
		if _, err := io.ReadFull(br, rest); err != nil {
			return firstLink, fmt.Errorf("truncated pcapng block: %w", err)
		}
		if order.Uint32(rest[len(rest)-4:]) != uint32(blen) {
			return firstLink, fmt.Errorf("pcapng block length mismatch")
		}
		body := rest[:len(rest)-4]
		switch btype {
		case 0x00000001: // Interface Description Block
			if len(body) < 8 {
				return firstLink, fmt.Errorf("short pcapng interface block")
			}
			lt := uint32(order.Uint16(body[0:2]))
			if !supportedLinkType(lt) {
				return firstLink, fmt.Errorf("unsupported link type %d", lt)
			}
			if !gotLink {
				firstLink = lt
				gotLink = true
			}
			units := uint64(1_000_000) // default: microseconds
			opts := body[8:]
			for len(opts) >= 4 {
				code := order.Uint16(opts[0:2])
				olen := int(order.Uint16(opts[2:4]))
				opts = opts[4:]
				if code == 0 {
					break
				}
				if olen > len(opts) {
					break
				}
				val := opts[:olen]
				if code == 9 && len(val) >= 1 { // if_tsresol
					units = tsResolUnits(val[0])
				}
				adv := (olen + 3) &^ 3
				if adv > len(opts) {
					break
				}
				opts = opts[adv:]
			}
			ifs = append(ifs, pcapngIface{linkType: lt, unitsPer: units})
		case 0x00000006: // Enhanced Packet Block
			if len(body) < 20 {
				return firstLink, fmt.Errorf("short pcapng packet block")
			}
			iid := int(order.Uint32(body[0:4]))
			if iid < 0 || iid >= len(ifs) {
				return firstLink, fmt.Errorf("pcapng packet references unknown interface %d", iid)
			}
			ifc := ifs[iid]
			capLen := int(order.Uint32(body[12:16]))
			origLen := int(order.Uint32(body[16:20]))
			if capLen > len(body)-20 {
				return firstLink, fmt.Errorf("pcapng packet length %d exceeds block", capLen)
			}
			ticks := uint64(order.Uint32(body[4:8]))<<32 | uint64(order.Uint32(body[8:12]))
			units := ifc.unitsPer
			if units == 0 {
				units = 1_000_000
			}
			sec := ticks / units
			frac := ticks % units
			nsec := frac * 1_000_000_000 / units
			ts := time.Unix(int64(sec), int64(nsec)).UTC()
			wireLen := origLen
			if wireLen == 0 {
				wireLen = capLen
			}
			a.handleFrame(body[20:20+capLen], ifc.linkType, wireLen, ts)
		}
		// Other block types (Name Resolution, Interface Statistics, custom) are skipped.
	}
	return firstLink, nil
}

func resizeBuf(buf []byte, n int) []byte {
	if cap(buf) < n {
		return make([]byte, n)
	}
	return buf[:n]
}

func parseFrame(buf []byte, linkType uint32, wireLen int, ts time.Time) (*packet, bool) {
	p := &packet{ts: ts, wireLen: wireLen, proto: "OTHER"}
	var ip []byte
	var etherType uint16
	switch linkType {
	case 1: // Ethernet
		if len(buf) < 14 {
			return nil, false
		}
		etherType = binary.BigEndian.Uint16(buf[12:14])
		off := 14
		for etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100 {
			if len(buf) < off+4 {
				return nil, false
			}
			etherType = binary.BigEndian.Uint16(buf[off+2 : off+4])
			off += 4
		}
		ip = buf[off:]
	case 113: // Linux SLL
		if len(buf) < 16 {
			return nil, false
		}
		etherType = binary.BigEndian.Uint16(buf[14:16])
		ip = buf[16:]
	case 276: // Linux SLL2
		if len(buf) < 20 {
			return nil, false
		}
		etherType = binary.BigEndian.Uint16(buf[0:2])
		ip = buf[20:]
	case 12: // Raw IP
		if len(buf) < 1 {
			return nil, false
		}
		switch buf[0] >> 4 {
		case 4:
			etherType = 0x0800
		case 6:
			etherType = 0x86dd
		default:
			return nil, false
		}
		ip = buf
	default:
		return nil, false
	}
	switch etherType {
	case 0x0800:
		return parseIPv4Packet(ip, p)
	case 0x86dd:
		return parseIPv6Packet(ip, p)
	default:
		return nil, false
	}
}

func parseIPv4Packet(b []byte, p *packet) (*packet, bool) {
	if len(b) < 20 {
		return nil, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return nil, false
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total < ihl {
		return nil, false
	}
	end := total
	if end > len(b) {
		end = len(b)
	}
	p.src = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	p.dst = netip.AddrFrom4([4]byte{b[16], b[17], b[18], b[19]})
	p.hasIP = true
	frag := binary.BigEndian.Uint16(b[6:8])
	if frag&0x1fff != 0 { // non-first fragment: no L4 header
		return p, true
	}
	parseL4(b[9], b[ihl:end], p)
	return p, true
}

func parseIPv6Packet(b []byte, p *packet) (*packet, bool) {
	if len(b) < 40 {
		return nil, false
	}
	plen := int(binary.BigEndian.Uint16(b[4:6]))
	end := 40 + plen
	if end > len(b) {
		end = len(b)
	}
	var src, dst [16]byte
	copy(src[:], b[8:24])
	copy(dst[:], b[24:40])
	p.src = netip.AddrFrom16(src)
	p.dst = netip.AddrFrom16(dst)
	p.hasIP = true
	next := b[6]
	l4 := b[40:end]
	for i := 0; i < 8; i++ {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, dest opts
			if len(l4) < 2 {
				return p, true
			}
			hl := (int(l4[1]) + 1) * 8
			if hl > len(l4) {
				return p, true
			}
			next = l4[0]
			l4 = l4[hl:]
		case 44: // fragment
			if len(l4) < 8 {
				return p, true
			}
			if binary.BigEndian.Uint16(l4[2:4])&0xfff8 != 0 {
				return p, true
			}
			next = l4[0]
			l4 = l4[8:]
		case 51: // AH
			if len(l4) < 2 {
				return p, true
			}
			hl := (int(l4[1]) + 2) * 4
			if hl > len(l4) {
				return p, true
			}
			next = l4[0]
			l4 = l4[hl:]
		default:
			parseL4(next, l4, p)
			return p, true
		}
	}
	return p, true
}

func parseL4(proto byte, b []byte, p *packet) {
	switch proto {
	case 6:
		if len(b) < 20 {
			return
		}
		doff := int(b[12]>>4) * 4
		if doff < 20 || len(b) < doff {
			return
		}
		p.proto = "TCP"
		p.sport = binary.BigEndian.Uint16(b[0:2])
		p.dport = binary.BigEndian.Uint16(b[2:4])
		p.tcpFlags = b[13]
		p.payload = b[doff:]
	case 17:
		if len(b) < 8 {
			return
		}
		p.proto = "UDP"
		p.sport = binary.BigEndian.Uint16(b[0:2])
		p.dport = binary.BigEndian.Uint16(b[2:4])
		p.payload = b[8:]
	case 1:
		p.proto = "ICMP"
	case 58:
		p.proto = "ICMPv6"
	}
}

// ---------- Analyzer state ----------

type talkKey struct {
	src, dst, proto string
}

type talkStat struct {
	packets, bytes uint64
}

type flowKey struct {
	src, dst, proto string
	dport           uint16
}

type flowStat struct {
	times []time.Time
	sizes []float64
}

type pairKey struct {
	src, dst string
}

type portKey struct {
	src  string
	port uint16
}

type connKey struct {
	src, dst string
	dport    uint16
}

type sweepConn struct {
	bytes  uint64
	rx     uint64 // server->client bytes for this connection
	synAck bool
}

type sweepEvent struct {
	ts   time.Time
	host string
	conn *sweepConn
}

type scanEvent struct {
	ts   time.Time
	port uint16
}

type scanStat struct {
	events []scanEvent
}

type httpBareStat struct {
	count      uint64
	standard   uint64
	nonStdPort uint16
	flows      map[connKey]struct{}
}

type tlsBareStat struct {
	ipSNI       uint64
	noSNI       uint64
	noSNINonStd uint64
	flows       map[connKey]struct{}
}

type mismatchKey struct {
	dstIP   string
	dstPort uint16
	label   string
}

type mismatchStat struct {
	count    int
	evidence string
	noun     string
	filter   string
}

type windowSample[T comparable] struct {
	ts  time.Time
	key T
}

type sweepStat struct {
	events []sweepEvent
}

type exfilKey struct {
	internal, external string
	port               uint16
}

type exfilStat struct {
	out, in uint64
}

type pendingKey struct {
	host string
	id   uint16
}

type pendingQuery struct {
	name, base string
}

type dnsHostStat struct {
	queries, nxdomain uint64
	bases             map[string]uint64
	nxBases           map[string]bool
	qtypes            map[string]uint64
}

type baseStat struct {
	highSubs map[string]float64
	maxEnt   float64
}

type tlsServerStat struct {
	count    uint64
	versions map[string]int
	ja3s     map[string]int
}

type analyzer struct {
	capStart, capEnd time.Time
	packets, bytes   uint64
	protos           map[string]uint64
	talkers          map[talkKey]*talkStat
	flows            map[flowKey]*flowStat

	dnsHosts   map[string]*dnsHostStat
	dnsPending map[pendingKey]pendingQuery
	dnsBases   map[string]*baseStat

	tlsServers map[string]*tlsServerStat
	tlsBareIP  map[string]*tlsBareStat
	httpHosts  map[string]uint64
	httpBareIP map[string]*httpBareStat
	ftpUser    map[flowKey]string

	scanPorts  map[pairKey]*scanStat
	sweepHosts map[portKey]*sweepStat
	conns      map[connKey]*sweepConn
	exfil      map[exfilKey]*exfilStat

	extIPs   map[string]bool
	domains  map[string]bool
	findings map[string]*Finding

	mismatches map[mismatchKey]*mismatchStat
}

func newAnalyzer() *analyzer {
	return &analyzer{
		protos:     map[string]uint64{},
		talkers:    map[talkKey]*talkStat{},
		flows:      map[flowKey]*flowStat{},
		dnsHosts:   map[string]*dnsHostStat{},
		dnsPending: map[pendingKey]pendingQuery{},
		dnsBases:   map[string]*baseStat{},
		tlsServers: map[string]*tlsServerStat{},
		tlsBareIP:  map[string]*tlsBareStat{},
		httpHosts:  map[string]uint64{},
		httpBareIP: map[string]*httpBareStat{},
		ftpUser:    map[flowKey]string{},
		scanPorts:  map[pairKey]*scanStat{},
		sweepHosts: map[portKey]*sweepStat{},
		conns:      map[connKey]*sweepConn{},
		exfil:      map[exfilKey]*exfilStat{},
		extIPs:     map[string]bool{},
		domains:    map[string]bool{},
		findings:   map[string]*Finding{},
		mismatches: map[mismatchKey]*mismatchStat{},
	}
}

// recordMismatch groups port-protocol mismatches by service endpoint and
// protocol label so ephemeral source ports collapse into one finding row.
func (a *analyzer) recordMismatch(p *packet, serviceIP netip.Addr, servicePort uint16, label, noun, evidence, filter string) {
	if p.src.IsLoopback() || p.dst.IsLoopback() || serviceIP.IsLoopback() {
		return
	}
	key := mismatchKey{dstIP: serviceIP.String(), dstPort: servicePort, label: label}
	st := a.mismatches[key]
	if st == nil {
		st = &mismatchStat{evidence: evidence, noun: noun, filter: filter}
		a.mismatches[key] = st
	}
	st.count++
}

func (a *analyzer) addFinding(sev, typ, target, evidence, filter string) {
	key := typ + "|" + target
	if _, exists := a.findings[key]; exists {
		return
	}
	a.findings[key] = &Finding{Severity: sev, Type: typ, Target: target, Evidence: evidence, Filter: filter}
}

func isInternal(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() || a.IsMulticast()
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isExternal(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !isInternal(a) && !cgnatPrefix.Contains(a)
}

func (a *analyzer) AddPacket(p *packet) {
	a.packets++
	a.bytes += uint64(p.wireLen)
	if !p.ts.IsZero() && p.ts.Unix() != 0 {
		if a.capStart.IsZero() || p.ts.Before(a.capStart) {
			a.capStart = p.ts
		}
		if a.capEnd.IsZero() || p.ts.After(a.capEnd) {
			a.capEnd = p.ts
		}
	}
	proto := p.proto
	if proto == "" {
		proto = "OTHER"
	}
	a.protos[proto]++
	if !p.hasIP {
		return
	}
	src := p.src.String()
	dst := p.dst.String()
	if isExternal(p.src) {
		a.extIPs[src] = true
	}
	if isExternal(p.dst) {
		a.extIPs[dst] = true
	}
	tk := talkKey{src: src, dst: dst, proto: proto}
	ts := a.talkers[tk]
	if ts == nil {
		ts = &talkStat{}
		a.talkers[tk] = ts
	}
	ts.packets++
	ts.bytes += uint64(p.wireLen)

	if proto == "TCP" || proto == "UDP" {
		// Connection outcome tracking feeds web-port sweep discounting
		// (established browsing vs unanswered/low-data SYNs).
		if proto == "TCP" {
			fwd := connKey{src: src, dst: dst, dport: p.dport}
			rev := connKey{src: dst, dst: src, dport: p.sport}
			c := a.conns[fwd]
			if c != nil {
				c.bytes += uint64(p.wireLen)
				if p.tcpFlags&0x12 == 0x12 {
					c.synAck = true
				}
			} else if c = a.conns[rev]; c != nil {
				c.bytes += uint64(p.wireLen)
				c.rx += uint64(p.wireLen)
				if p.tcpFlags&0x12 == 0x12 {
					c.synAck = true
				}
			}
			// Port scans / host sweeps count only connection attempts (TCP SYN
			// without ACK); otherwise server responses (e.g. DNS) look like scans.
			if p.tcpFlags&0x02 != 0 && p.tcpFlags&0x10 == 0 {
				if c == nil {
					c = &sweepConn{bytes: uint64(p.wireLen)}
					if len(a.conns) < maxConnTrack {
						a.conns[fwd] = c
					}
				}
				pk := pairKey{src: src, dst: dst}
				ps := a.scanPorts[pk]
				if ps == nil {
					ps = &scanStat{}
					a.scanPorts[pk] = ps
				}
				if len(ps.events) < maxScanEvents {
					ps.events = append(ps.events, scanEvent{ts: p.ts, port: p.dport})
				}
				sk := portKey{src: src, port: p.dport}
				st := a.sweepHosts[sk]
				if st == nil {
					st = &sweepStat{}
					a.sweepHosts[sk] = st
				}
				if len(st.events) < maxSweepEvents {
					st.events = append(st.events, sweepEvent{ts: p.ts, host: dst, conn: c})
				}
			}
		}
		if isInternal(p.src) && isExternal(p.dst) {
			ek := exfilKey{internal: src, external: dst, port: p.dport}
			es := a.exfil[ek]
			if es == nil {
				es = &exfilStat{}
				a.exfil[ek] = es
			}
			es.out += uint64(p.wireLen)
		} else if isExternal(p.src) && isInternal(p.dst) {
			ek := exfilKey{internal: dst, external: src, port: p.sport}
			es := a.exfil[ek]
			if es == nil {
				es = &exfilStat{}
				a.exfil[ek] = es
			}
			es.in += uint64(p.wireLen)
		}
		if proto == "TCP" {
			a.handleTCP(p)
		} else {
			a.handleUDP(p)
		}
	}
}

func (a *analyzer) noteBeaconStart(p *packet) {
	if !isInternal(p.src) || !isExternal(p.dst) {
		return
	}
	key := flowKey{src: p.src.String(), dst: p.dst.String(), proto: p.proto, dport: p.dport}
	fs := a.flows[key]
	if fs == nil {
		fs = &flowStat{}
		a.flows[key] = fs
	}
	if len(fs.times) >= beaconMaxSamples {
		return
	}
	fs.times = append(fs.times, p.ts)
	fs.sizes = append(fs.sizes, float64(p.wireLen))
}

func (a *analyzer) handleUDP(p *packet) {
	if p.sport == 53 || p.dport == 53 {
		a.handleDNS(p.payload, p.src, p.dst)
		return
	}
	a.noteBeaconStart(p)
}

func (a *analyzer) handleTCP(p *packet) {
	payload := p.payload
	if p.tcpFlags&0x02 != 0 && p.tcpFlags&0x10 == 0 { // SYN without ACK
		a.noteBeaconStart(p)
	}
	if len(payload) == 0 {
		return
	}
	if bytes.HasPrefix(payload, []byte("SSH-")) {
		if p.sport != 22 {
			a.recordMismatch(p, p.src, p.sport, "SSH", "connections",
				fmt.Sprintf("SSH banner on port %d", p.sport),
				fmt.Sprintf("tcp.port==%d && tcp contains \"SSH-\"", p.sport))
		}
		return
	}
	if req, ok := parseHTTPRequest(payload); ok {
		a.handleHTTPRequest(p, req)
		return
	}
	if len(payload) >= 6 && payload[0] == 0x16 && payload[1] == 0x03 && payload[5] == 0x01 {
		if hello, ok := parseClientHello(payload); ok {
			a.handleTLS(p, hello)
			return
		}
	}
	if p.sport == 53 || p.dport == 53 {
		msg := payload
		if len(msg) > 2 {
			n := int(binary.BigEndian.Uint16(msg[0:2]))
			if n == len(msg)-2 {
				msg = msg[2:]
			}
		}
		a.handleDNS(msg, p.src, p.dst)
		return
	}
	if p.sport == 21 || p.dport == 21 || bytes.HasPrefix(payload, []byte("USER ")) || bytes.HasPrefix(payload, []byte("PASS ")) {
		a.handleFTP(p)
	}
}

// ---------- Application protocols ----------

func parseHTTPRequest(payload []byte) (*httpRequest, bool) {
	if len(payload) < 8 {
		return nil, false
	}
	limit := len(payload)
	if limit > 8192 {
		limit = 8192
	}
	s := string(payload[:limit])
	lineEnd := strings.Index(s, "\r\n")
	sepLen := 2
	if lineEnd < 0 {
		lineEnd = strings.IndexByte(s, '\n')
		sepLen = 1
	}
	if lineEnd < 0 {
		return nil, false
	}
	parts := strings.Split(s[:lineEnd], " ")
	if len(parts) != 3 || !httpMethods[parts[0]] || !strings.HasPrefix(parts[2], "HTTP/") {
		return nil, false
	}
	req := &httpRequest{method: parts[0], uri: parts[1]}
	rest := s[lineEnd+sepLen:]
	for _, line := range strings.Split(rest, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		switch k {
		case "host":
			req.host = v
		case "authorization":
			if len(v) >= 6 && strings.EqualFold(v[:6], "basic ") {
				req.basicAuth = true
			}
		}
	}
	return req, true
}

type httpRequest struct {
	method, uri, host string
	basicAuth         bool
}

var httpMethods = map[string]bool{
	"GET": true, "POST": true, "HEAD": true, "PUT": true, "DELETE": true,
	"OPTIONS": true, "PATCH": true, "CONNECT": true, "TRACE": true,
}

func (a *analyzer) handleHTTPRequest(p *packet, req *httpRequest) {
	hdrHost := hostOnly(req.host)
	host := hdrHost
	if host == "" {
		host = p.dst.String()
	}
	a.httpHosts[host]++
	if _, err := netip.ParseAddr(host); err != nil && host != "" {
		a.domains[host] = true
	}
	if addr, err := netip.ParseAddr(hdrHost); err == nil && hdrHost != "" {
		if !addr.IsLoopback() && !p.src.IsLoopback() && !p.dst.IsLoopback() {
			st := a.httpBareIP[hdrHost]
			if st == nil {
				st = &httpBareStat{flows: map[connKey]struct{}{}}
				a.httpBareIP[hdrHost] = st
			}
			st.count++
			if p.dport == 80 || p.dport == 8080 {
				st.standard++
			} else if st.nonStdPort == 0 {
				st.nonStdPort = p.dport
			}
			if len(st.flows) < 64 {
				st.flows[connKey{src: p.src.String(), dst: p.dst.String(), dport: p.dport}] = struct{}{}
			}
		}
	}
	if req.basicAuth {
		a.addFinding("HIGH", "CLEARTEXT HTTP BASIC AUTH",
			fmt.Sprintf("%s -> %s", p.src, host),
			fmt.Sprintf("Authorization: Basic on %s %s", req.method, req.uri),
			"http.authorization")
	}
	if p.dport != 80 && p.dport != 8080 {
		a.recordMismatch(p, p.dst, p.dport, "HTTP", "requests",
			fmt.Sprintf("HTTP %s request on port %d", req.method, p.dport),
			fmt.Sprintf("tcp.port==%d && http.request", p.dport))
	}
}

func (a *analyzer) handleFTP(p *packet) {
	s := string(p.payload)
	if len(s) > 2048 {
		s = s[:2048]
	}
	key := flowKey{src: p.src.String(), dst: p.dst.String(), proto: "TCP", dport: p.dport}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, "\r")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "USER "):
			a.ftpUser[key] = strings.TrimSpace(line[5:])
		case strings.HasPrefix(up, "PASS "):
			pass := strings.TrimSpace(line[5:])
			user := a.ftpUser[key]
			if user == "" {
				user = "?"
			}
			a.addFinding("HIGH", "CLEARTEXT FTP CREDENTIALS",
				fmt.Sprintf("%s:%d -> %s:%d", p.src, p.sport, p.dst, p.dport),
				fmt.Sprintf("USER %s PASS %s", user, pass),
				"ftp.request.command")
		}
	}
}

type tlsHello struct {
	sni     string
	version string
	ja3     string
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func ja3Uint16Field(vals []uint16) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		if isGREASE(v) {
			continue
		}
		parts = append(parts, strconv.Itoa(int(v)))
	}
	return strings.Join(parts, "-")
}

func ja3ByteField(vals []byte) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, strconv.Itoa(int(v)))
	}
	return strings.Join(parts, "-")
}

func parseClientHello(payload []byte) (*tlsHello, bool) {
	if len(payload) < 9 {
		return nil, false
	}
	hs := payload[5:]
	if len(hs) < 4 || hs[0] != 0x01 {
		return nil, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen > len(hs)-4 {
		hsLen = len(hs) - 4
	}
	body := hs[4 : 4+hsLen]
	if len(body) < 38 {
		return nil, false
	}
	legacyVer := binary.BigEndian.Uint16(body[0:2])
	pos := 2 + 32
	if pos >= len(body) {
		return nil, false
	}
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return nil, false
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+csLen > len(body) {
		return nil, false
	}
	ciphers := make([]uint16, 0, csLen/2)
	for i := 0; i+1 < csLen; i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(body[pos+i:pos+i+2]))
	}
	pos += csLen
	if pos >= len(body) {
		return nil, false
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos > len(body) {
		return nil, false
	}
	var sni string
	var exts, groups []uint16
	var formats []byte
	maxVer := legacyVer
	if pos+2 <= len(body) {
		extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		end := pos + extTotal
		if end > len(body) {
			end = len(body)
		}
		for pos+4 <= end {
			etype := binary.BigEndian.Uint16(body[pos : pos+2])
			elen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+elen > end {
				break
			}
			edata := body[pos : pos+elen]
			pos += elen
			exts = append(exts, etype)
			switch etype {
			case 0x0000: // SNI
				if len(edata) >= 5 {
					listLen := int(binary.BigEndian.Uint16(edata[0:2]))
					if listLen <= len(edata)-2 {
						q := 2
						for q+3 <= 2+listLen {
							ntype := edata[q]
							nlen := int(binary.BigEndian.Uint16(edata[q+1 : q+3]))
							q += 3
							if q+nlen > 2+listLen {
								break
							}
							if ntype == 0 && sni == "" {
								sni = strings.ToLower(string(edata[q : q+nlen]))
							}
							q += nlen
						}
					}
				}
			case 0x000a: // supported_groups
				if len(edata) >= 2 {
					l := int(binary.BigEndian.Uint16(edata[0:2]))
					if l <= len(edata)-2 {
						for i := 2; i+1 < 2+l; i += 2 {
							groups = append(groups, binary.BigEndian.Uint16(edata[i:i+2]))
						}
					}
				}
			case 0x000b: // ec_point_formats
				if len(edata) >= 1 {
					l := int(edata[0])
					if l <= len(edata)-1 {
						formats = append(formats, edata[1:1+l]...)
					}
				}
			case 0x002b: // supported_versions
				if len(edata) >= 1 {
					l := int(edata[0])
					if l+1 <= len(edata) {
						for i := 1; i+2 <= 1+l && i+2 <= len(edata); i += 2 {
							v := binary.BigEndian.Uint16(edata[i : i+2])
							if isGREASE(v) {
								continue
							}
							if v > maxVer {
								maxVer = v
							}
						}
					}
				}
			}
		}
	}
	ja3Input := fmt.Sprintf("%d,%s,%s,%s,%s", legacyVer, ja3Uint16Field(ciphers), ja3Uint16Field(exts), ja3Uint16Field(groups), ja3ByteField(formats))
	return &tlsHello{
		sni:     sni,
		version: tlsVersionName(maxVer),
		ja3:     fmt.Sprintf("%x", md5.Sum([]byte(ja3Input))),
	}, true
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func (a *analyzer) handleTLS(p *packet, h *tlsHello) {
	key := h.sni
	if key == "" {
		key = "(no SNI)"
	} else {
		a.domains[h.sni] = true
	}
	ts := a.tlsServers[key]
	if ts == nil {
		ts = &tlsServerStat{versions: map[string]int{}, ja3s: map[string]int{}}
		a.tlsServers[key] = ts
	}
	ts.count++
	ts.versions[h.version]++
	ts.ja3s[h.ja3]++
	bare := h.sni == ""
	ipSNI := false
	if !bare {
		if _, err := netip.ParseAddr(h.sni); err == nil {
			bare = true
			ipSNI = true
		}
	}
	if bare && isExternal(p.dst) && !p.src.IsLoopback() {
		st := a.tlsBareIP[p.dst.String()]
		if st == nil {
			st = &tlsBareStat{flows: map[connKey]struct{}{}}
			a.tlsBareIP[p.dst.String()] = st
		}
		if ipSNI {
			st.ipSNI++
		} else {
			st.noSNI++
			if p.dport != 443 {
				st.noSNINonStd++
			}
		}
		if len(st.flows) < 128 {
			st.flows[connKey{src: p.src.String(), dst: p.dst.String(), dport: p.dport}] = struct{}{}
		}
	}
	if p.dport == 80 {
		a.recordMismatch(p, p.dst, p.dport, "TLS", "connections",
			"TLS ClientHello on port 80",
			"tcp.port==80 && tls.handshake.type == 1")
	}
}

// ---------- DNS ----------

type dnsQuestion struct {
	name  string
	qtype uint16
}

type dnsMessage struct {
	id        uint16
	qr        bool
	rcode     int
	questions []dnsQuestion
}

func parseDNS(msg []byte) (*dnsMessage, bool) {
	if len(msg) < 12 {
		return nil, false
	}
	m := &dnsMessage{id: binary.BigEndian.Uint16(msg[0:2])}
	flags := binary.BigEndian.Uint16(msg[2:4])
	m.qr = flags&0x8000 != 0
	m.rcode = int(flags & 0x000f)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	off := 12
	for i := 0; i < qd; i++ {
		name, next, ok := readDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return nil, false
		}
		qtype := binary.BigEndian.Uint16(msg[next : next+2])
		off = next + 4
		m.questions = append(m.questions, dnsQuestion{name: name, qtype: qtype})
		if len(m.questions) >= 16 {
			break
		}
	}
	return m, true
}

func readDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	pos := off
	end := -1
	jumps := 0
	for {
		if pos < 0 || pos >= len(msg) {
			return "", 0, false
		}
		l := int(msg[pos])
		if l == 0 {
			if end == -1 {
				end = pos + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if pos+1 >= len(msg) {
				return "", 0, false
			}
			ptr := ((l & 0x3f) << 8) | int(msg[pos+1])
			if end == -1 {
				end = pos + 2
			}
			jumps++
			if jumps > 64 || ptr >= len(msg) {
				return "", 0, false
			}
			pos = ptr
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, false
		}
		pos++
		if pos+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, strings.ToLower(string(msg[pos:pos+l])))
		pos += l
		if len(labels) > 127 {
			return "", 0, false
		}
	}
	if end == -1 {
		end = pos
	}
	return strings.Join(labels, "."), end, true
}

func (a *analyzer) dnsHost(host string) *dnsHostStat {
	hs := a.dnsHosts[host]
	if hs == nil {
		hs = &dnsHostStat{bases: map[string]uint64{}, nxBases: map[string]bool{}, qtypes: map[string]uint64{}}
		a.dnsHosts[host] = hs
	}
	return hs
}

func (a *analyzer) dnsBase(base string) *baseStat {
	bs := a.dnsBases[base]
	if bs == nil {
		bs = &baseStat{highSubs: map[string]float64{}}
		a.dnsBases[base] = bs
	}
	return bs
}

func (a *analyzer) handleDNS(msg []byte, src, dst netip.Addr) {
	m, ok := parseDNS(msg)
	if !ok || len(m.questions) == 0 {
		return
	}
	host := src.String()
	if m.qr {
		host = dst.String()
	}
	q := m.questions[0]
	name := normalizeDomain(q.name)
	if name == "" {
		return
	}
	if !m.qr {
		hs := a.dnsHost(host)
		hs.queries++
		hs.qtypes[dnsTypeName(q.qtype)]++
		base, sub := splitDomain(name)
		hs.bases[base]++
		bs := a.dnsBase(base)
		if sub != "" {
			ent := labelEntropy(sub)
			if ent > bs.maxEnt {
				bs.maxEnt = ent
			}
			if ent >= tunnelMinEntropy && len(bs.highSubs) < maxSubsPerBase {
				bs.highSubs[sub] = ent
			}
		}
		a.dnsPending[pendingKey{host: host, id: m.id}] = pendingQuery{name: name, base: base}
		a.domains[name] = true
		return
	}
	pk, ok := a.dnsPending[pendingKey{host: host, id: m.id}]
	if !ok {
		return
	}
	delete(a.dnsPending, pendingKey{host: host, id: m.id})
	if m.rcode == 3 {
		hs := a.dnsHost(host)
		hs.nxdomain++
		base := pk.base
		if base == "" {
			base, _ = splitDomain(pk.name)
		}
		hs.nxBases[base] = true
	}
}

var dnsTypeNames = map[uint16]string{
	1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB", 8: "MG",
	9: "MR", 10: "NULL", 11: "WKS", 12: "PTR", 13: "HINFO", 14: "MINFO", 15: "MX",
	16: "TXT", 17: "RP", 18: "AFSDB", 19: "X25", 20: "ISDN", 21: "RT", 22: "NSAP",
	23: "NSAP-PTR", 24: "SIG", 25: "KEY", 27: "GPOS", 28: "AAAA", 29: "LOC",
	31: "EID", 32: "NIMLOC", 33: "SRV", 34: "ATMA", 35: "NAPTR", 36: "KX",
	37: "CERT", 38: "A6", 39: "DNAME", 41: "OPT", 42: "APL", 43: "DS", 44: "SSHFP",
	45: "IPSECKEY", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 49: "DHCID", 50: "NSEC3",
	51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 55: "HIP", 59: "CDS", 60: "CDNSKEY",
	61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD", 64: "SVCB", 65: "HTTPS", 99: "SPF",
	100: "UINFO", 101: "UID", 102: "GID", 103: "UNSPEC", 104: "NID", 105: "L32",
	106: "L64", 107: "LP", 108: "EUI48", 109: "EUI64", 249: "TKEY", 250: "TSIG",
	251: "IXFR", 252: "AXFR", 253: "MAILB", 254: "MAILA", 255: "ANY", 256: "URI",
	257: "CAA", 32768: "TA", 32769: "DLV",
}

func dnsTypeName(t uint16) string {
	if name, ok := dnsTypeNames[t]; ok {
		return name
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func normalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimRight(s, ".")
}

func hostOnly(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return normalizeDomain(host)
}

func splitDomain(name string) (base, sub string) {
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return name, ""
	}
	n := 2
	if len(labels) >= 3 {
		tld := labels[len(labels)-1]
		sld := labels[len(labels)-2]
		if len(tld) == 2 && (sld == "co" || sld == "com" || sld == "org" || sld == "net" || sld == "gov" || sld == "ac" || sld == "edu") {
			n = 3
		}
	}
	base = strings.Join(labels[len(labels)-n:], ".")
	sub = strings.Join(labels[:len(labels)-n], ".")
	return base, sub
}

func labelEntropy(sub string) float64 {
	best := 0.0
	for _, lab := range strings.Split(sub, ".") {
		if e := shannonEntropy(lab); e > best {
			best = e
		}
	}
	return best
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var e float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

// ---------- Report model ----------

type Finding struct {
	Severity string `json:"severity"`
	Type     string `json:"type"`
	Target   string `json:"target"`
	Evidence string `json:"evidence"`
	Filter   string `json:"wireshark_filter"`
}

type Overview struct {
	File            string            `json:"file"`
	LinkType        uint32            `json:"link_type"`
	CaptureStart    string            `json:"capture_start"`
	CaptureEnd      string            `json:"capture_end"`
	DurationSeconds float64           `json:"duration_seconds"`
	Packets         uint64            `json:"packets"`
	Bytes           uint64            `json:"bytes"`
	Protocols       map[string]uint64 `json:"protocols"`
	High            int               `json:"high"`
	Medium          int               `json:"medium"`
	Info            int               `json:"info"`
}

type TalkerRow struct {
	Src     string  `json:"src_ip"`
	Dst     string  `json:"dst_ip"`
	Proto   string  `json:"proto"`
	Packets uint64  `json:"packets"`
	Bytes   uint64  `json:"bytes"`
	Share   float64 `json:"share_percent"`
}

type DNSHostRow struct {
	Host       string  `json:"host"`
	Queries    uint64  `json:"queries"`
	NXDomain   uint64  `json:"nxdomain"`
	Types      string  `json:"qtypes"`
	TopDomain  string  `json:"top_domain"`
	MaxEntropy float64 `json:"max_entropy"`
}

type DNSSummary struct {
	Hosts []DNSHostRow `json:"hosts"`
}

type TLSRow struct {
	SNI         string `json:"sni"`
	Connections uint64 `json:"connections"`
	Version     string `json:"version"`
	JA3         string `json:"ja3"`
}

type TLSSummary struct {
	Servers []TLSRow `json:"servers"`
}

type HTTPRow struct {
	Host     string `json:"host"`
	Requests uint64 `json:"requests"`
}

type HTTPSummary struct {
	Hosts []HTTPRow `json:"hosts"`
}

type IOCSummary struct {
	IPs     []string `json:"ips"`
	Domains []string `json:"domains"`
}

type Report struct {
	Version    string      `json:"version"`
	Overview   Overview    `json:"overview"`
	Findings   []Finding   `json:"findings"`
	TopTalkers []TalkerRow `json:"top_talkers"`
	DNS        DNSSummary  `json:"dns"`
	TLS        TLSSummary  `json:"tls"`
	HTTP       HTTPSummary `json:"http"`
	IOCs       IOCSummary  `json:"iocs"`
}

func (a *analyzer) deriveFindings() {
	for key, fs := range a.flows {
		n := len(fs.times)
		if n < beaconMinConns {
			continue
		}
		sort.Slice(fs.times, func(i, j int) bool { return fs.times[i].Before(fs.times[j]) })
		deltas := make([]float64, 0, n-1)
		for i := 1; i < n; i++ {
			d := fs.times[i].Sub(fs.times[i-1]).Seconds()
			if d < 0 {
				d = 0
			}
			deltas = append(deltas, d)
		}
		mean, sd := meanStd(deltas)
		if mean <= 0 {
			continue
		}
		jitter := sd / mean
		if jitter > beaconMaxJitter {
			continue
		}
		smean, ssd := meanStd(fs.sizes)
		if smean <= 0 {
			continue
		}
		cv := ssd / smean
		if cv > beaconMaxSizeCV {
			continue
		}
		protoLower := strings.ToLower(key.proto)
		target := fmt.Sprintf("%s -> %s:%d (%s)", key.src, key.dst, key.dport, key.proto)
		ev := fmt.Sprintf("%d conns, jitter %.2f, mean interval %.2fs, size cv %.2f", n, jitter, mean, cv)
		filter := fmt.Sprintf("%s==%s && %s==%s && %s.port==%d",
			addrField(key.src), key.src, addrField(key.dst), key.dst, protoLower, key.dport)
		a.addFinding("HIGH", "C2 BEACONING", target, ev, filter)
	}
	for base, bs := range a.dnsBases {
		if len(bs.highSubs) < tunnelMinSubs {
			continue
		}
		maxE := 0.0
		for _, e := range bs.highSubs {
			if e > maxE {
				maxE = e
			}
		}
		ev := fmt.Sprintf("%d distinct high-entropy subdomains (max entropy %.2f)", len(bs.highSubs), maxE)
		filter := fmt.Sprintf("dns.qry.name contains \"%s\"", base)
		a.addFinding("HIGH", "DNS TUNNELING / DGA", base, ev, filter)
	}
	for host, hs := range a.dnsHosts {
		if hs.nxdomain < nxdomainMinCount {
			continue
		}
		ratio := 0.0
		if hs.queries > 0 {
			ratio = float64(hs.nxdomain) / float64(hs.queries)
		}
		if ratio < nxdomainMinRatio && len(hs.nxBases) < nxdomainMinBases {
			continue
		}
		ev := fmt.Sprintf("%d NXDOMAIN / %d queries (%.0f%%), %d distinct base domains", hs.nxdomain, hs.queries, ratio*100, len(hs.nxBases))
		filter := fmt.Sprintf("dns.flags.rcode == 3 && ip.addr == %s", host)
		a.addFinding("MEDIUM", "DNS NXDOMAIN FLOOD", host, ev, filter)
	}
	for pk, st := range a.scanPorts {
		if len(st.events) == 0 {
			continue
		}
		samples := make([]windowSample[uint16], 0, len(st.events))
		for _, e := range st.events {
			samples = append(samples, windowSample[uint16]{ts: e.ts, key: e.port})
		}
		maxPorts := maxWindowDistinct(samples, scanWindow)
		if maxPorts < scanMinPorts {
			continue
		}
		ev := fmt.Sprintf("%d distinct destination ports in %ds window", maxPorts, int(scanWindow/time.Second))
		filter := fmt.Sprintf("%s==%s && %s==%s && tcp.flags.syn==1",
			addrField(pk.src), pk.src, addrField(pk.dst), pk.dst)
		a.addFinding("HIGH", "PORT SCAN", fmt.Sprintf("%s -> %s", pk.src, pk.dst), ev, filter)
	}
	for sk, st := range a.sweepHosts {
		if len(st.events) == 0 {
			continue
		}
		all := maxWindowHosts(st.events, sweepWindow, nil)
		filter := fmt.Sprintf("%s==%s && tcp.port==%d", addrField(sk.src), sk.src, sk.port)
		if sk.port == 80 || sk.port == 443 {
			res := webSweepWindow(st.events, sweepWindow)
			var ev string
			switch {
			case res.burst > 0:
				ev = fmt.Sprintf("%d distinct hosts in %ds window on port %d (web-port burst)", res.burst, int(sweepWindow/time.Second), sk.port)
			case res.ratioTotal > 0:
				pct := res.ratioSusp * 100 / res.ratioTotal
				ev = fmt.Sprintf("%d distinct hosts in %ds window on port %d, %d%% unanswered/low-data SYNs", res.ratioTotal, int(sweepWindow/time.Second), sk.port, pct)
			default:
				continue
			}
			a.addFinding("HIGH", "HOST SWEEP", fmt.Sprintf("%s -> :%d", sk.src, sk.port), ev, filter)
			continue
		}
		if all < sweepMinHosts {
			continue
		}
		ev := fmt.Sprintf("%d distinct hosts in %ds window on port %d", all, int(sweepWindow/time.Second), sk.port)
		a.addFinding("HIGH", "HOST SWEEP", fmt.Sprintf("%s -> :%d", sk.src, sk.port), ev, filter)
	}
	for ip, st := range a.httpBareIP {
		var maxRx uint64
		for k := range st.flows {
			if c := a.conns[k]; c != nil && c.rx > maxRx {
				maxRx = c.rx
			}
		}
		var sev string
		switch {
		case st.nonStdPort != 0 || maxRx >= httpBareIPLargeRx:
			sev = "HIGH"
		case st.standard >= httpBareIPHigh:
			sev = "HIGH"
		case st.standard >= httpBareIPMin:
			sev = "MEDIUM"
		default:
			continue
		}
		ev := fmt.Sprintf("%d cleartext HTTP requests to IP-literal Host", st.count)
		if st.nonStdPort != 0 {
			ev += fmt.Sprintf(" on non-standard port %d", st.nonStdPort)
		}
		if maxRx >= httpBareIPLargeRx {
			ev += fmt.Sprintf(", inbound response %d B", maxRx)
		}
		filter := fmt.Sprintf("http.host == \"%s\"", ip)
		a.addFinding(sev, "HTTP BARE IP", ip, ev, filter)
	}
	for ip, st := range a.tlsBareIP {
		var bareBytes uint64
		for k := range st.flows {
			if c := a.conns[k]; c != nil {
				bareBytes += c.bytes
			}
		}
		ipFlag := st.ipSNI >= tlsBareIPMin
		noSNIFlag := st.noSNI >= tlsBareIPMin && (st.noSNINonStd > 0 || bareBytes >= tlsBareHighBytes)
		if !ipFlag && !noSNIFlag {
			continue
		}
		var ev string
		switch {
		case ipFlag && noSNIFlag:
			ev = fmt.Sprintf("%d TLS connections with IP-literal SNI, %d no-SNI (%d B)", st.ipSNI, st.noSNI, bareBytes)
		case ipFlag:
			ev = fmt.Sprintf("%d TLS connections with IP-literal SNI", st.ipSNI)
		default:
			detail := fmt.Sprintf("%d B total", bareBytes)
			if st.noSNINonStd > 0 {
				detail = fmt.Sprintf("%d on non-standard port", st.noSNINonStd)
			}
			ev = fmt.Sprintf("%d no-SNI TLS connections (%s)", st.noSNI, detail)
		}
		filter := fmt.Sprintf("%s==%s && tls.handshake.type == 1", addrField(ip), ip)
		a.addFinding("MEDIUM", "TLS BARE IP / NO SNI", ip, ev, filter)
	}
	for k, st := range a.mismatches {
		ev := fmt.Sprintf("%s, %d %s", st.evidence, st.count, st.noun)
		target := fmt.Sprintf("%s:%d (%s)", k.dstIP, k.dstPort, k.label)
		a.addFinding("MEDIUM", "PORT-PROTOCOL MISMATCH", target, ev, st.filter)
	}
	for ek, es := range a.exfil {
		if es.out < exfilMinBytes {
			continue
		}
		ratio := float64(es.out) / float64(max(es.in, 1))
		if ratio < exfilMinRatio {
			continue
		}
		sev := "MEDIUM"
		if es.out >= exfilHighBytes {
			sev = "HIGH"
		}
		ev := fmt.Sprintf("%d B out / %d B in (%.1f:1)", es.out, es.in, ratio)
		filter := fmt.Sprintf("%s==%s && %s==%s",
			addrField(ek.internal), ek.internal, addrField(ek.external), ek.external)
		target := fmt.Sprintf("%s -> %s:%d", ek.internal, ek.external, ek.port)
		a.addFinding(sev, "EXFILTRATION", target, ev, filter)
	}
}

func nonBlank(s string) bool {
	return strings.TrimSpace(s) != ""
}

type webSweepResult struct {
	burst      int
	ratioTotal int
	ratioSusp  int
}

func suspiciousSweepEvent(e sweepEvent) bool {
	return e.conn == nil || !e.conn.synAck || e.conn.bytes < sweepLowData
}

// webSweepWindow evaluates standard web ports: flags either a very steep
// host burst or a high share of unanswered/low-data SYNs in the window.
func webSweepWindow(events []sweepEvent, window time.Duration) webSweepResult {
	if len(events) == 0 {
		return webSweepResult{}
	}
	evs := append([]sweepEvent(nil), events...)
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].ts.Before(evs[j].ts) })
	tot := map[string]int{}
	susp := map[string]int{}
	var res webSweepResult
	l := 0
	for _, e := range evs {
		tot[e.host]++
		if suspiciousSweepEvent(e) {
			susp[e.host]++
		}
		for e.ts.Sub(evs[l].ts) > window {
			le := evs[l]
			h := le.host
			tot[h]--
			if tot[h] == 0 {
				delete(tot, h)
			}
			if suspiciousSweepEvent(le) {
				susp[h]--
				if susp[h] == 0 {
					delete(susp, h)
				}
			}
			l++
		}
		dTot, dSusp := len(tot), len(susp)
		if dTot >= sweepBurstHosts && dTot > res.burst {
			res.burst = dTot
		}
		if dTot >= sweepMinHosts && dSusp*100 >= sweepWebUnansPct*dTot {
			if dTot > res.ratioTotal {
				res.ratioTotal, res.ratioSusp = dTot, dSusp
			}
		}
	}
	return res
}

func maxWindowHosts(events []sweepEvent, window time.Duration, include func(sweepEvent) bool) int {
	samples := make([]windowSample[string], 0, len(events))
	for _, e := range events {
		if include == nil || include(e) {
			samples = append(samples, windowSample[string]{ts: e.ts, key: e.host})
		}
	}
	return maxWindowDistinct(samples, window)
}

// maxWindowDistinct returns the largest number of distinct keys seen within
// any sliding window of the given duration.
func maxWindowDistinct[T comparable](samples []windowSample[T], window time.Duration) int {
	if len(samples) == 0 {
		return 0
	}
	evs := append([]windowSample[T](nil), samples...)
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].ts.Before(evs[j].ts) })
	counts := map[T]int{}
	best, l := 0, 0
	for _, e := range evs {
		counts[e.key]++
		for e.ts.Sub(evs[l].ts) > window {
			k := evs[l].key
			counts[k]--
			if counts[k] == 0 {
				delete(counts, k)
			}
			l++
		}
		if len(counts) > best {
			best = len(counts)
		}
	}
	return best
}

func meanStd(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	var sq float64
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(vals)))
}

func addrField(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return "ip.addr"
	}
	return "ipv6.addr"
}

func sevRank(s string) int {
	switch s {
	case "HIGH":
		return 0
	case "MEDIUM":
		return 1
	default:
		return 2
	}
}

func minSevThreshold(s string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return sevRank("INFO"), nil
	case "medium":
		return sevRank("MEDIUM"), nil
	case "high":
		return sevRank("HIGH"), nil
	default:
		return 0, fmt.Errorf("invalid --min-sev %q (want info, medium, or high)", s)
	}
}

func applyMinSev(r *Report, threshold int) {
	filtered := make([]Finding, 0, len(r.Findings))
	high, med, info := 0, 0, 0
	for _, f := range r.Findings {
		if sevRank(f.Severity) > threshold {
			continue
		}
		filtered = append(filtered, f)
		switch f.Severity {
		case "HIGH":
			high++
		case "MEDIUM":
			med++
		case "INFO":
			info++
		}
	}
	r.Findings = filtered
	r.Overview.High, r.Overview.Medium, r.Overview.Info = high, med, info
}

func (a *analyzer) finalize(file string, linkType uint32) *Report {
	a.deriveFindings()

	findings := make([]Finding, 0, len(a.findings))
	for _, f := range a.findings {
		findings = append(findings, *f)
	}
	sort.Slice(findings, func(i, j int) bool {
		ri, rj := sevRank(findings[i].Severity), sevRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].Type != findings[j].Type {
			return findings[i].Type < findings[j].Type
		}
		return findings[i].Target < findings[j].Target
	})
	high, med, info := 0, 0, 0
	for _, f := range findings {
		switch f.Severity {
		case "HIGH":
			high++
		case "MEDIUM":
			med++
		case "INFO":
			info++
		}
	}

	dur := 0.0
	if !a.capStart.IsZero() && !a.capEnd.IsZero() && a.capEnd.After(a.capStart) {
		dur = a.capEnd.Sub(a.capStart).Seconds()
	}
	startStr, endStr := "-", "-"
	if !a.capStart.IsZero() {
		startStr = a.capStart.UTC().Format("2006-01-02 15:04:05.000 UTC")
	}
	if !a.capEnd.IsZero() {
		endStr = a.capEnd.UTC().Format("2006-01-02 15:04:05.000 UTC")
	}

	talkers := make([]TalkerRow, 0, len(a.talkers))
	for k, ts := range a.talkers {
		share := 0.0
		if a.bytes > 0 {
			share = float64(ts.bytes) / float64(a.bytes) * 100
		}
		talkers = append(talkers, TalkerRow{Src: k.src, Dst: k.dst, Proto: k.proto, Packets: ts.packets, Bytes: ts.bytes, Share: share})
	}
	sort.Slice(talkers, func(i, j int) bool {
		if talkers[i].Bytes != talkers[j].Bytes {
			return talkers[i].Bytes > talkers[j].Bytes
		}
		if talkers[i].Packets != talkers[j].Packets {
			return talkers[i].Packets > talkers[j].Packets
		}
		if talkers[i].Src != talkers[j].Src {
			return talkers[i].Src < talkers[j].Src
		}
		if talkers[i].Dst != talkers[j].Dst {
			return talkers[i].Dst < talkers[j].Dst
		}
		return talkers[i].Proto < talkers[j].Proto
	})

	dnsRows := make([]DNSHostRow, 0, len(a.dnsHosts))
	for host, hs := range a.dnsHosts {
		topDomain := "-"
		var bestQ uint64
		for b, q := range hs.bases {
			if q > bestQ || (q == bestQ && (topDomain == "-" || b < topDomain)) {
				bestQ = q
				topDomain = b
			}
		}
		ent := 0.0
		if bs := a.dnsBases[topDomain]; bs != nil {
			ent = bs.maxEnt
		}
		qk := make([]string, 0, len(hs.qtypes))
		for k := range hs.qtypes {
			qk = append(qk, k)
		}
		sort.Strings(qk)
		qparts := make([]string, 0, len(qk))
		for _, k := range qk {
			qparts = append(qparts, fmt.Sprintf("%s=%d", k, hs.qtypes[k]))
		}
		dnsRows = append(dnsRows, DNSHostRow{
			Host: host, Queries: hs.queries, NXDomain: hs.nxdomain,
			Types: strings.Join(qparts, " "), TopDomain: topDomain, MaxEntropy: ent,
		})
	}
	sort.Slice(dnsRows, func(i, j int) bool {
		if dnsRows[i].Queries != dnsRows[j].Queries {
			return dnsRows[i].Queries > dnsRows[j].Queries
		}
		return dnsRows[i].Host < dnsRows[j].Host
	})

	tlsRows := make([]TLSRow, 0, len(a.tlsServers))
	for sni, ts := range a.tlsServers {
		bestVer := "-"
		bestN := -1
		for v, n := range ts.versions {
			if n > bestN || (n == bestN && (bestVer == "-" || v < bestVer)) {
				bestN = n
				bestVer = v
			}
		}
		bestJA3 := "-"
		bestJ := -1
		for j, n := range ts.ja3s {
			if n > bestJ || (n == bestJ && (bestJA3 == "-" || j < bestJA3)) {
				bestJ = n
				bestJA3 = j
			}
		}
		tlsRows = append(tlsRows, TLSRow{SNI: sni, Connections: ts.count, Version: bestVer, JA3: bestJA3})
	}
	sort.Slice(tlsRows, func(i, j int) bool {
		if tlsRows[i].Connections != tlsRows[j].Connections {
			return tlsRows[i].Connections > tlsRows[j].Connections
		}
		return tlsRows[i].SNI < tlsRows[j].SNI
	})

	httpRows := make([]HTTPRow, 0, len(a.httpHosts))
	for host, n := range a.httpHosts {
		httpRows = append(httpRows, HTTPRow{Host: host, Requests: n})
	}
	sort.Slice(httpRows, func(i, j int) bool {
		if httpRows[i].Requests != httpRows[j].Requests {
			return httpRows[i].Requests > httpRows[j].Requests
		}
		return httpRows[i].Host < httpRows[j].Host
	})

	ips := make([]string, 0, len(a.extIPs))
	for ip := range a.extIPs {
		if nonBlank(ip) {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	domains := make([]string, 0, len(a.domains))
	for d := range a.domains {
		if nonBlank(d) {
			domains = append(domains, d)
		}
	}
	sort.Strings(domains)

	return &Report{
		Version: version,
		Overview: Overview{
			File: file, LinkType: linkType, CaptureStart: startStr, CaptureEnd: endStr,
			DurationSeconds: dur, Packets: a.packets, Bytes: a.bytes, Protocols: a.protos,
			High: high, Medium: med, Info: info,
		},
		Findings:   findings,
		TopTalkers: talkers,
		DNS:        DNSSummary{Hosts: dnsRows},
		TLS:        TLSSummary{Servers: tlsRows},
		HTTP:       HTTPSummary{Hosts: httpRows},
		IOCs:       IOCSummary{IPs: ips, Domains: domains},
	}
}

// ---------- Rendering ----------

var sevColor = map[string]string{
	"HIGH":   "\x1b[31;1m",
	"MEDIUM": "\x1b[33m",
	"INFO":   "\x1b[36m",
}

func truncate(s string, maxLen int) string {
	if maxLen <= 0 || utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	r := []rune(s)
	if maxLen <= 3 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-3]) + "..."
}

func printTable(w io.Writer, headers []string, rows [][]string, maxCell int, colorizeSeverity bool) {
	n := len(headers)
	widths := make([]int, n)
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	trunc := make([][]string, len(rows))
	for ri, row := range rows {
		trunc[ri] = make([]string, n)
		for ci := 0; ci < n; ci++ {
			cell := ""
			if ci < len(row) {
				cell = truncate(row[ci], maxCell)
			}
			trunc[ri][ci] = cell
			if l := utf8.RuneCountInString(cell); l > widths[ci] {
				widths[ci] = l
			}
		}
	}
	border := func(left, mid, right string) {
		var b strings.Builder
		b.WriteString(left)
		for i, wd := range widths {
			if i > 0 {
				b.WriteString(mid)
			}
			b.WriteString(strings.Repeat("─", wd+2))
		}
		b.WriteString(right)
		fmt.Fprintln(w, b.String())
	}
	writeRow := func(cells []string, color bool) {
		var b strings.Builder
		b.WriteString("│")
		for i, cell := range cells {
			pad := strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell))
			if color && i == 0 {
				if code, ok := sevColor[cell]; ok {
					b.WriteString(" " + code + cell + "\x1b[0m" + pad + " │")
					continue
				}
			}
			b.WriteString(" " + cell + pad + " │")
		}
		fmt.Fprintln(w, b.String())
	}
	border("┌", "┬", "┐")
	writeRow(headers, false)
	border("├", "┼", "┤")
	for _, row := range trunc {
		writeRow(row, colorizeSeverity)
	}
	border("└", "┴", "┘")
}

func topSlice[T any](s []T, n int) []T {
	if n > 0 && len(s) > n {
		return s[:n]
	}
	return s
}

func linkTypeLabel(lt uint32) string {
	switch lt {
	case 1:
		return "Ethernet (DLT_EN10MB)"
	case 113:
		return "Linux SLL"
	case 276:
		return "Linux SLL2"
	case 12:
		return "Raw IP"
	default:
		return fmt.Sprintf("DLT %d", lt)
	}
}

func stdoutIsTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func renderText(w io.Writer, r *Report, file string, top int, color bool) {
	fmt.Fprintf(w, "%s — %s\n\n", version, file)

	// Capture Overview
	fmt.Fprintln(w, "Capture Overview")
	protoKeys := make([]string, 0, len(r.Overview.Protocols))
	for k := range r.Overview.Protocols {
		protoKeys = append(protoKeys, k)
	}
	sort.Strings(protoKeys)
	parts := make([]string, 0, len(protoKeys))
	for _, k := range protoKeys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, r.Overview.Protocols[k]))
	}
	breakdown := "-"
	if len(parts) > 0 {
		breakdown = strings.Join(parts, " ")
	}
	ovRows := [][]string{
		{"File", file},
		{"Link Type", linkTypeLabel(r.Overview.LinkType)},
		{"Capture Start", r.Overview.CaptureStart},
		{"Capture End", r.Overview.CaptureEnd},
		{"Duration", fmt.Sprintf("%.3fs", r.Overview.DurationSeconds)},
		{"Packets", strconv.FormatUint(r.Overview.Packets, 10)},
		{"Bytes", strconv.FormatUint(r.Overview.Bytes, 10)},
		{"Protocols", breakdown},
		{"Findings", fmt.Sprintf("HIGH=%d MEDIUM=%d INFO=%d", r.Overview.High, r.Overview.Medium, r.Overview.Info)},
	}
	printTable(w, []string{"METRIC", "VALUE"}, ovRows, 64, false)
	fmt.Fprintln(w)

	// Findings Summary
	fmt.Fprintln(w, "Findings Summary")
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "(no findings)")
	} else {
		rows := make([][]string, 0, len(r.Findings))
		for _, f := range topSlice(r.Findings, top) {
			rows = append(rows, []string{f.Severity, f.Type, f.Target, f.Evidence, f.Filter})
		}
		printTable(w, []string{"SEV", "TYPE", "FLOW / TARGET", "EVIDENCE", "WIRESHARK FILTER"}, rows, 48, color)
	}
	fmt.Fprintln(w)

	// Top Talkers
	fmt.Fprintln(w, "Top Talkers")
	if len(r.TopTalkers) == 0 {
		fmt.Fprintln(w, "(no IP traffic)")
	} else {
		rows := make([][]string, 0, len(r.TopTalkers))
		for _, t := range topSlice(r.TopTalkers, top) {
			rows = append(rows, []string{
				t.Src, t.Dst, t.Proto,
				strconv.FormatUint(t.Packets, 10),
				strconv.FormatUint(t.Bytes, 10),
				fmt.Sprintf("%.1f", t.Share),
			})
		}
		printTable(w, []string{"SRC IP", "DST IP", "PROTO", "PACKETS", "BYTES", "SHARE %"}, rows, 28, false)
	}
	fmt.Fprintln(w)

	// DNS Summary
	fmt.Fprintln(w, "DNS Summary")
	if len(r.DNS.Hosts) == 0 {
		fmt.Fprintln(w, "(no DNS traffic)")
	} else {
		rows := make([][]string, 0, len(r.DNS.Hosts))
		for _, d := range topSlice(r.DNS.Hosts, top) {
			ent := "-"
			if d.MaxEntropy > 0 {
				ent = fmt.Sprintf("%.2f", d.MaxEntropy)
			}
			types := d.Types
			if types == "" {
				types = "-"
			}
			rows = append(rows, []string{
				d.Host, strconv.FormatUint(d.Queries, 10), strconv.FormatUint(d.NXDomain, 10),
				types, d.TopDomain, ent,
			})
		}
		printTable(w, []string{"HOST", "QUERIES", "NXDOMAIN", "QTYPES", "TOP DOMAIN", "MAX ENTROPY"}, rows, 32, false)
	}
	fmt.Fprintln(w)

	// TLS Summary
	fmt.Fprintln(w, "TLS Summary")
	if len(r.TLS.Servers) == 0 {
		fmt.Fprintln(w, "(no TLS ClientHello)")
	} else {
		rows := make([][]string, 0, len(r.TLS.Servers))
		for _, s := range topSlice(r.TLS.Servers, top) {
			rows = append(rows, []string{s.SNI, strconv.FormatUint(s.Connections, 10), s.Version, s.JA3})
		}
		printTable(w, []string{"SNI", "CONNECTIONS", "VERSION", "JA3"}, rows, 40, false)
	}
	fmt.Fprintln(w)

	// HTTP Summary
	fmt.Fprintln(w, "HTTP Summary")
	if len(r.HTTP.Hosts) == 0 {
		fmt.Fprintln(w, "(no HTTP requests)")
	} else {
		rows := make([][]string, 0, len(r.HTTP.Hosts))
		for _, h := range topSlice(r.HTTP.Hosts, top) {
			rows = append(rows, []string{h.Host, strconv.FormatUint(h.Requests, 10)})
		}
		printTable(w, []string{"HOST", "REQUESTS"}, rows, 40, false)
	}
	fmt.Fprintln(w)

	// External IOCs
	fmt.Fprintln(w, "External IOCs")
	rows := make([][]string, 0, len(r.IOCs.IPs)+len(r.IOCs.Domains))
	for _, ip := range r.IOCs.IPs {
		if nonBlank(ip) {
			rows = append(rows, []string{"IP", ip})
		}
	}
	for _, d := range r.IOCs.Domains {
		if nonBlank(d) {
			rows = append(rows, []string{"DOMAIN", d})
		}
	}
	if len(rows) == 0 {
		fmt.Fprintln(w, "(none)")
	} else {
		printTable(w, []string{"TYPE", "VALUE"}, topSlice(rows, top), 60, false)
	}
}

func renderIOCs(w io.Writer, r *Report) {
	for _, ip := range r.IOCs.IPs {
		if nonBlank(ip) {
			fmt.Fprintln(w, ip)
		}
	}
	for _, d := range r.IOCs.Domains {
		if nonBlank(d) {
			fmt.Fprintln(w, d)
		}
	}
}

// reorderArgs lets flags appear before or after the capture path.
func reorderArgs(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.IndexByte(name, '=') >= 0 {
				continue
			}
			if (name == "top" || name == "min-sev") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

// ---------- Entry point ----------

func main() {
	var (
		jsonOut     = flag.Bool("json", false, "emit structured JSON output")
		iocsOut     = flag.Bool("iocs", false, "print deduplicated external IPs and domains only")
		noColor     = flag.Bool("no-color", false, "disable ANSI colors")
		top         = flag.Int("top", defaultTop, "max rows shown per table")
		minSev      = flag.String("min-sev", "info", "minimum finding severity to show (info|medium|high)")
		versionFlag = flag.Bool("version", false, "print version")
	)
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: bcnr [flags] <capture.pcap|capture.pcapng>\n\nFlags:\n")
		flag.PrintDefaults()
	}
	os.Args = append([]string{os.Args[0]}, reorderArgs(os.Args[1:])...)
	flag.Parse()
	if *versionFlag {
		fmt.Println(version)
		return
	}
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if *top < 1 {
		*top = defaultTop
	}
	sevThreshold, err := minSevThreshold(*minSev)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bcnr: %v\n", err)
		os.Exit(2)
	}
	file := flag.Arg(0)
	a := newAnalyzer()
	linkType, err := readCapture(file, a)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bcnr: %v\n", err)
		os.Exit(1)
	}
	report := a.finalize(file, linkType)
	applyMinSev(report, sevThreshold)
	switch {
	case *iocsOut:
		renderIOCs(os.Stdout, report)
	case *jsonOut:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "bcnr: %v\n", err)
			os.Exit(1)
		}
	default:
		color := !*noColor && stdoutIsTerminal()
		renderText(os.Stdout, report, file, *top, color)
	}
}
