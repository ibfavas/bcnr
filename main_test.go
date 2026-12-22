package main

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---------- synthetic frame helpers ----------

func testEth(ipPacket []byte) []byte {
	f := make([]byte, 14+len(ipPacket))
	copy(f[0:6], []byte{2, 0, 0, 0, 0, 2})
	copy(f[6:12], []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	copy(f[14:], ipPacket)
	return f
}

func testSLL(ipPacket []byte) []byte {
	f := make([]byte, 16+len(ipPacket))
	binary.BigEndian.PutUint16(f[0:2], 0)
	binary.BigEndian.PutUint16(f[2:4], 1)
	binary.BigEndian.PutUint16(f[4:6], 6)
	copy(f[6:14], []byte{2, 0, 0, 0, 0, 1, 0, 0})
	binary.BigEndian.PutUint16(f[14:16], 0x0800)
	copy(f[16:], ipPacket)
	return f
}

func testIP4(src, dst string, proto byte, payload []byte) []byte {
	h := make([]byte, 20+len(payload))
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(20+len(payload)))
	h[8] = 64
	h[9] = proto
	copy(h[12:16], net.ParseIP(src).To4())
	copy(h[16:20], net.ParseIP(dst).To4())
	copy(h[20:], payload)
	return h
}

func testTCP(sport, dport uint16, flags uint8, payload []byte) []byte {
	h := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	h[12] = 0x50
	h[13] = flags
	copy(h[20:], payload)
	return h
}

func testUDP(sport, dport uint16, payload []byte) []byte {
	h := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	binary.BigEndian.PutUint16(h[4:6], uint16(8+len(payload)))
	copy(h[8:], payload)
	return h
}

func testTCPFrame(src, dst string, sport, dport uint16, flags uint8, payload []byte) []byte {
	return testEth(testIP4(src, dst, 6, testTCP(sport, dport, flags, payload)))
}

func testUDPFrame(src, dst string, sport, dport uint16, payload []byte) []byte {
	return testEth(testIP4(src, dst, 17, testUDP(sport, dport, payload)))
}

func testDNSName(name string) []byte {
	var b []byte
	for _, lab := range strings.Split(name, ".") {
		b = append(b, byte(len(lab)))
		b = append(b, lab...)
	}
	return append(b, 0)
}

func testDNSQuery(id uint16, name string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = append(msg, testDNSName(name)...)
	msg = append(msg, byte(qtype>>8), byte(qtype), 0, 1)
	return msg
}

func testDNSResponse(id uint16, name string, rcode int) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], uint16(0x8180|rcode))
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = append(msg, testDNSName(name)...)
	msg = append(msg, 0, 1, 0, 1)
	return msg
}

type testExt struct {
	typ  uint16
	data []byte
}

func testClientHello(legacy uint16, ciphers []uint16, exts []testExt) []byte {
	var body []byte
	body = append(body, byte(legacy>>8), byte(legacy))
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id len
	body = append(body, byte(len(ciphers)*2>>8), byte(len(ciphers)*2))
	for _, c := range ciphers {
		body = append(body, byte(c>>8), byte(c))
	}
	body = append(body, 1, 0) // compression methods: null
	var extBytes []byte
	for _, e := range exts {
		extBytes = append(extBytes, byte(e.typ>>8), byte(e.typ))
		extBytes = append(extBytes, byte(len(e.data)>>8), byte(len(e.data)))
		extBytes = append(extBytes, e.data...)
	}
	body = append(body, byte(len(extBytes)>>8), byte(len(extBytes)))
	body = append(body, extBytes...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

func testSNIExt(sni string) testExt {
	name := []byte(sni)
	list := append([]byte{0, byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}, name...)
	return testExt{typ: 0x0000, data: list}
}

func testGroupsExt(groups ...uint16) testExt {
	d := []byte{byte(len(groups) * 2 >> 8), byte(len(groups) * 2)}
	for _, g := range groups {
		d = append(d, byte(g>>8), byte(g))
	}
	return testExt{typ: 0x000a, data: d}
}

func testFormatsExt(formats ...byte) testExt {
	d := append([]byte{byte(len(formats))}, formats...)
	return testExt{typ: 0x000b, data: d}
}

func testVersionsExt(vers ...uint16) testExt {
	d := []byte{byte(len(vers) * 2)}
	for _, v := range vers {
		d = append(d, byte(v>>8), byte(v))
	}
	return testExt{typ: 0x002b, data: d}
}

func hasFinding(r *Report, typ string) bool {
	for _, f := range r.Findings {
		if f.Type == typ {
			return true
		}
	}
	return false
}

// ---------- capture writers ----------

func writeClassicPcap(t *testing.T, order binary.ByteOrder, nano bool, linkType uint32, tsSec, tsFrac uint32, frame []byte, origLen int) string {
	t.Helper()
	if origLen == 0 {
		origLen = len(frame)
	}
	h := make([]byte, 24)
	magic := uint32(0xa1b2c3d4)
	if nano {
		magic = 0xa1b23c4d
	}
	order.PutUint32(h[0:4], magic)
	order.PutUint16(h[4:6], 2)
	order.PutUint16(h[6:8], 4)
	order.PutUint32(h[16:20], 65535)
	order.PutUint32(h[20:24], linkType)
	ph := make([]byte, 16)
	order.PutUint32(ph[0:4], tsSec)
	order.PutUint32(ph[4:8], tsFrac)
	order.PutUint32(ph[8:12], uint32(len(frame)))
	order.PutUint32(ph[12:16], uint32(origLen))
	data := append(append(h, ph...), frame...)
	p := filepath.Join(t.TempDir(), "test.pcap")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func ngBlock(order binary.ByteOrder, btype uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	b := make([]byte, 12+len(body))
	order.PutUint32(b[0:4], btype)
	order.PutUint32(b[4:8], uint32(len(b)))
	copy(b[8:], body)
	order.PutUint32(b[len(b)-4:], uint32(len(b)))
	return b
}

func ngSHB(order binary.ByteOrder) []byte {
	body := make([]byte, 16)
	order.PutUint32(body[0:4], 0x1a2b3c4d)
	order.PutUint16(body[4:6], 1)
	order.PutUint16(body[6:8], 0)
	order.PutUint64(body[8:16], ^uint64(0))
	return ngBlock(order, 0x0a0d0d0a, body)
}

func ngIDB(order binary.ByteOrder, linkType uint16, tsresol byte, hasResol bool) []byte {
	body := make([]byte, 8)
	order.PutUint16(body[0:2], linkType)
	order.PutUint32(body[4:8], 65535)
	if hasResol {
		opt := make([]byte, 8)
		order.PutUint16(opt[0:2], 9) // if_tsresol
		order.PutUint16(opt[2:4], 1)
		opt[4] = tsresol
		body = append(body, opt...)
	}
	body = append(body, 0, 0, 0, 0) // opt_endofopt
	return ngBlock(order, 0x00000001, body)
}

func ngEPB(order binary.ByteOrder, iface uint32, ticks uint64, frame []byte, origLen int) []byte {
	body := make([]byte, 20)
	order.PutUint32(body[0:4], iface)
	order.PutUint32(body[4:8], uint32(ticks>>32))
	order.PutUint32(body[8:12], uint32(ticks))
	order.PutUint32(body[12:16], uint32(len(frame)))
	if origLen == 0 {
		origLen = len(frame)
	}
	order.PutUint32(body[16:20], uint32(origLen))
	body = append(body, frame...)
	return ngBlock(order, 0x00000006, body)
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// ---------- tests ----------

func TestClassicPcapVariants(t *testing.T) {
	frame := testTCPFrame("10.0.0.5", "203.0.113.10", 50000, 4444, 0x02, nil)
	const sec = 1700000000
	cases := []struct {
		name  string
		order binary.ByteOrder
		nano  bool
		frac  uint32
		nsec  int64
	}{
		{"LE-micro", binary.LittleEndian, false, 123456, 123456000},
		{"BE-micro", binary.BigEndian, false, 123456, 123456000},
		{"LE-nano", binary.LittleEndian, true, 123456789, 123456789},
		{"BE-nano", binary.BigEndian, true, 123456789, 123456789},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeClassicPcap(t, tc.order, tc.nano, 1, sec, tc.frac, frame, 0)
			a := newAnalyzer()
			lt, err := readCapture(p, a)
			if err != nil {
				t.Fatalf("readCapture: %v", err)
			}
			if lt != 1 || a.packets != 1 || a.bytes != uint64(len(frame)) {
				t.Fatalf("lt=%d packets=%d bytes=%d", lt, a.packets, a.bytes)
			}
			want := time.Unix(sec, tc.nsec).UTC()
			if !a.capStart.Equal(want) {
				t.Fatalf("timestamp = %v, want %v", a.capStart, want)
			}
			r := a.finalize(p, lt)
			if r.Overview.Packets != 1 || r.Overview.Protocols["TCP"] != 1 {
				t.Fatalf("overview = %+v", r.Overview)
			}
		})
	}
}

func TestPcapNG(t *testing.T) {
	frame := testTCPFrame("10.0.0.5", "203.0.113.10", 50000, 4444, 0x02, nil)
	const sec = 1700000000

	t.Run("LE-nano-tsresol", func(t *testing.T) {
		order := binary.LittleEndian
		units := uint64(1_000_000_000)
		ticks := uint64(sec)*units + 123456789
		var data []byte
		data = append(data, ngSHB(order)...)
		data = append(data, ngIDB(order, 1, 9, true)...)
		data = append(data, ngEPB(order, 0, ticks, frame, 0)...)
		p := writeFile(t, "le.pcapng", data)
		a := newAnalyzer()
		lt, err := readCapture(p, a)
		if err != nil {
			t.Fatalf("readCapture: %v", err)
		}
		if lt != 1 || a.packets != 1 {
			t.Fatalf("lt=%d packets=%d", lt, a.packets)
		}
		want := time.Unix(sec, 123456789).UTC()
		if !a.capStart.Equal(want) {
			t.Fatalf("timestamp = %v, want %v", a.capStart, want)
		}
	})

	t.Run("BE-default-micro", func(t *testing.T) {
		order := binary.BigEndian
		units := uint64(1_000_000)
		ticks := uint64(sec)*units + 123456
		var data []byte
		data = append(data, ngSHB(order)...)
		data = append(data, ngIDB(order, 1, 0, false)...)
		data = append(data, ngEPB(order, 0, ticks, frame, 0)...)
		p := writeFile(t, "be.pcapng", data)
		a := newAnalyzer()
		lt, err := readCapture(p, a)
		if err != nil {
			t.Fatalf("readCapture: %v", err)
		}
		if lt != 1 || a.packets != 1 {
			t.Fatalf("lt=%d packets=%d", lt, a.packets)
		}
		want := time.Unix(sec, 123456000).UTC()
		if !a.capStart.Equal(want) {
			t.Fatalf("timestamp = %v, want %v", a.capStart, want)
		}
	})

	t.Run("multiple-interfaces-and-linktype", func(t *testing.T) {
		order := binary.LittleEndian
		sllFrame := testSLL(testIP4("10.0.0.5", "203.0.113.10", 6, testTCP(50000, 4444, 0x02, nil)))
		var data []byte
		data = append(data, ngSHB(order)...)
		data = append(data, ngIDB(order, 1, 6, false)...)  // iface 0: Ethernet, microseconds
		data = append(data, ngIDB(order, 113, 9, true)...) // iface 1: Linux SLL, nanoseconds
		data = append(data, ngEPB(order, 0, uint64(sec)*1_000_000+10, frame, 0)...)
		data = append(data, ngEPB(order, 1, uint64(sec)*1_000_000_000+987654321, sllFrame, 0)...)
		p := writeFile(t, "multi.pcapng", data)
		a := newAnalyzer()
		lt, err := readCapture(p, a)
		if err != nil {
			t.Fatalf("readCapture: %v", err)
		}
		if lt != 1 || a.packets != 2 || a.protos["TCP"] != 2 {
			t.Fatalf("lt=%d packets=%d protos=%v", lt, a.packets, a.protos)
		}
		want := time.Unix(sec, 987654321).UTC()
		if !a.capEnd.Equal(want) {
			t.Fatalf("end timestamp = %v, want %v", a.capEnd, want)
		}
	})

	t.Run("bad-block-length", func(t *testing.T) {
		order := binary.LittleEndian
		data := append(ngSHB(order), ngIDB(order, 1, 0, false)...)
		// EPB whose declared length does not match its trailer
		epb := ngEPB(order, 0, 0, frame, 0)
		order.PutUint32(epb[len(epb)-4:], uint32(len(epb)+4))
		data = append(data, epb...)
		p := writeFile(t, "bad.pcapng", data)
		if _, err := readCapture(p, newAnalyzer()); err == nil {
			t.Fatal("expected error for mismatched block length")
		}
	})
}

func TestMalformedDNSPointerSafety(t *testing.T) {
	// Question name is a pointer to itself (offset 12 -> 0xC00C): must not loop.
	selfPtr := []byte{0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1}
	if _, ok := parseDNS(selfPtr); ok {
		t.Fatal("self-referential pointer must be rejected")
	}
	// Reserved label type bits (0x80) must be rejected.
	reserved := []byte{0, 2, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 'a', 0, 0, 1, 0, 1}
	if _, ok := parseDNS(reserved); ok {
		t.Fatal("reserved label bits must be rejected")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		a := newAnalyzer()
		frame := testUDPFrame("10.0.0.9", "8.8.8.8", 50000, 53, selfPtr)
		a.handleFrame(frame, 1, len(frame), time.Unix(1700000000, 0).UTC())
		r := a.finalize("test.pcap", 1)
		if r.Overview.Packets != 1 {
			t.Errorf("packets = %d", r.Overview.Packets)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("malformed DNS pointer caused hang")
	}
}

func TestBeaconDetection(t *testing.T) {
	frame := testTCPFrame("10.0.0.5", "203.0.113.10", 50000, 4444, 0x02, nil)
	base := time.Unix(1700000000, 0).UTC()

	t.Run("low-jitter-flagged", func(t *testing.T) {
		a := newAnalyzer()
		ts := base
		for i := 0; i < 8; i++ {
			if i > 0 {
				if i%2 == 0 {
					ts = ts.Add(10020 * time.Millisecond)
				} else {
					ts = ts.Add(9980 * time.Millisecond)
				}
			}
			a.handleFrame(frame, 1, len(frame), ts)
		}
		r := a.finalize("test.pcap", 1)
		if !hasFinding(r, "C2 BEACONING") {
			t.Fatalf("expected C2 BEACONING, findings=%v", r.Findings)
		}
	})

	t.Run("high-jitter-not-flagged", func(t *testing.T) {
		a := newAnalyzer()
		ts := base
		deltas := []time.Duration{1 * time.Second, 20 * time.Second, 1 * time.Second, 20 * time.Second, 1 * time.Second, 20 * time.Second, 1 * time.Second}
		a.handleFrame(frame, 1, len(frame), ts)
		for _, d := range deltas {
			ts = ts.Add(d)
			a.handleFrame(frame, 1, len(frame), ts)
		}
		r := a.finalize("test.pcap", 1)
		if hasFinding(r, "C2 BEACONING") {
			t.Fatalf("unexpected C2 BEACONING for irregular timing: %v", r.Findings)
		}
	})
}

func testTunnelLabel(i int) string {
	sum := md5.Sum([]byte(fmt.Sprintf("tunnel-%d", i)))
	s := new(big.Int).SetBytes(sum[:]).Text(36)
	for len(s) < 25 {
		s = "0" + s
	}
	return s
}

func tunnelingFrames(n int) [][]byte {
	var frames [][]byte
	for i := 0; i < n; i++ {
		name := testTunnelLabel(i) + ".tunnel.bad-example.com"
		q := testDNSQuery(uint16(100+i), name, 16)
		frames = append(frames, testUDPFrame("10.0.0.9", "8.8.8.8", uint16(40000+i), 53, q))
	}
	return frames
}

func TestDNSTunnelingEntropy(t *testing.T) {
	if e := shannonEntropy("aaaaaaaa"); e != 0 {
		t.Fatalf("entropy of uniform label = %v, want 0", e)
	}
	label := testTunnelLabel(0)
	if e := shannonEntropy(label); e < tunnelMinEntropy {
		t.Fatalf("fixture label entropy %.2f below threshold %.2f", e, tunnelMinEntropy)
	}

	t.Run("flagged", func(t *testing.T) {
		a := newAnalyzer()
		ts := time.Unix(1700000000, 0).UTC()
		for _, f := range tunnelingFrames(tunnelMinSubs + 1) {
			ts = ts.Add(time.Second)
			a.handleFrame(f, 1, len(f), ts)
		}
		r := a.finalize("test.pcap", 1)
		if !hasFinding(r, "DNS TUNNELING / DGA") {
			t.Fatalf("expected DNS TUNNELING / DGA, findings=%v", r.Findings)
		}
	})

	t.Run("below-threshold", func(t *testing.T) {
		a := newAnalyzer()
		ts := time.Unix(1700000000, 0).UTC()
		for _, f := range tunnelingFrames(tunnelMinSubs - 1) {
			ts = ts.Add(time.Second)
			a.handleFrame(f, 1, len(f), ts)
		}
		r := a.finalize("test.pcap", 1)
		if hasFinding(r, "DNS TUNNELING / DGA") {
			t.Fatalf("unexpected DNS TUNNELING / DGA below threshold: %v", r.Findings)
		}
	})
}

func TestExfilRatio(t *testing.T) {
	outFrame := testTCPFrame("10.0.0.5", "198.51.100.5", 52000, 443, 0x18, make([]byte, 100))
	inFrame := testTCPFrame("198.51.100.5", "10.0.0.5", 443, 52000, 0x18, make([]byte, 100))
	base := time.Unix(1700000000, 0).UTC()

	t.Run("high-ratio medium tier at 200KiB", func(t *testing.T) {
		a := newAnalyzer()
		a.handleFrame(outFrame, 1, 204800, base)
		a.handleFrame(inFrame, 1, 1024, base.Add(time.Second))
		r := a.finalize("test.pcap", 1)
		found := false
		for _, f := range r.Findings {
			if f.Type == "EXFILTRATION" {
				found = true
				if f.Severity != "MEDIUM" {
					t.Fatalf("severity = %s, want MEDIUM for 200 KiB", f.Severity)
				}
			}
		}
		if !found {
			t.Fatalf("expected EXFILTRATION, findings=%v", r.Findings)
		}
	})

	t.Run("high tier at 600KiB", func(t *testing.T) {
		a := newAnalyzer()
		a.handleFrame(outFrame, 1, 600*1024, base)
		a.handleFrame(inFrame, 1, 50*1024, base.Add(time.Second))
		r := a.finalize("test.pcap", 1)
		found := false
		for _, f := range r.Findings {
			if f.Type == "EXFILTRATION" {
				found = true
				if f.Severity != "HIGH" {
					t.Fatalf("severity = %s, want HIGH for 600 KiB", f.Severity)
				}
			}
		}
		if !found {
			t.Fatal("expected EXFILTRATION")
		}
	})

	t.Run("low-ratio-not-flagged", func(t *testing.T) {
		a := newAnalyzer()
		a.handleFrame(outFrame, 1, 204800, base)
		a.handleFrame(inFrame, 1, 100000, base.Add(time.Second))
		r := a.finalize("test.pcap", 1)
		if hasFinding(r, "EXFILTRATION") {
			t.Fatalf("unexpected EXFILTRATION at ratio 2:1: %v", r.Findings)
		}
	})
}

func TestMinSevFilter(t *testing.T) {
	newReport := func() *Report {
		return &Report{
			Findings: []Finding{
				{Severity: "HIGH", Type: "A"},
				{Severity: "MEDIUM", Type: "B"},
				{Severity: "INFO", Type: "C"},
			},
			Overview: Overview{High: 1, Medium: 1, Info: 1},
		}
	}
	cases := []struct {
		min      string
		wantLen  int
		wantHigh int
		wantMed  int
		wantInfo int
	}{
		{"info", 3, 1, 1, 1},
		{"medium", 2, 1, 1, 0},
		{"high", 1, 1, 0, 0},
		{"HIGH", 1, 1, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.min, func(t *testing.T) {
			th, err := minSevThreshold(tc.min)
			if err != nil {
				t.Fatalf("minSevThreshold(%q): %v", tc.min, err)
			}
			r := newReport()
			applyMinSev(r, th)
			if len(r.Findings) != tc.wantLen {
				t.Fatalf("len(findings) = %d, want %d", len(r.Findings), tc.wantLen)
			}
			for _, f := range r.Findings {
				if sevRank(f.Severity) > th {
					t.Fatalf("finding %q passed %q filter", f.Severity, tc.min)
				}
			}
			ov := r.Overview
			if ov.High != tc.wantHigh || ov.Medium != tc.wantMed || ov.Info != tc.wantInfo {
				t.Fatalf("counts = %d/%d/%d, want %d/%d/%d", ov.High, ov.Medium, ov.Info, tc.wantHigh, tc.wantMed, tc.wantInfo)
			}
		})
	}
	if _, err := minSevThreshold("critical"); err == nil {
		t.Fatal("expected error for invalid --min-sev value")
	}
}

func TestJA3(t *testing.T) {
	greaseCipher := uint16(0x0a0a)
	hello := testClientHello(0x0303,
		[]uint16{0x1301, greaseCipher, 0xc02f},
		[]testExt{
			testSNIExt("example.test"),
			{typ: 0x1a1a}, // GREASE extension
			testGroupsExt(0x0a0a, 0x001d, 0x0017),
			testFormatsExt(0),
			testVersionsExt(0x0304, 0x0303),
		},
	)
	got, ok := parseClientHello(hello)
	if !ok {
		t.Fatal("parseClientHello rejected synthetic ClientHello")
	}
	if got.sni != "example.test" {
		t.Fatalf("sni = %q", got.sni)
	}
	if got.version != "TLS 1.3" {
		t.Fatalf("version = %q", got.version)
	}
	const ja3Input = "771,4865-49199,0-10-11-43,29-23,0"
	want := fmt.Sprintf("%x", md5.Sum([]byte(ja3Input)))
	if got.ja3 != want {
		t.Fatalf("ja3 = %s, want %s (input %s)", got.ja3, want, ja3Input)
	}

	// End-to-end: JA3 appears in TLS summary and rendered table.
	a := newAnalyzer()
	frame := testTCPFrame("10.0.0.12", "93.184.216.34", 52400, 443, 0x18, hello)
	a.handleFrame(frame, 1, len(frame), time.Unix(1700000000, 0).UTC())
	r := a.finalize("test.pcap", 1)
	if len(r.TLS.Servers) != 1 {
		t.Fatalf("TLS servers = %d", len(r.TLS.Servers))
	}
	if r.TLS.Servers[0].JA3 != want || r.TLS.Servers[0].Version != "TLS 1.3" {
		t.Fatalf("TLS row = %+v", r.TLS.Servers[0])
	}
	var buf bytes.Buffer
	renderText(&buf, r, "test.pcap", 10, false)
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("rendered table missing JA3 %s", want)
	}
}

func TestTLSVersionSkipsGREASE(t *testing.T) {
	hello := testClientHello(0x0303, []uint16{0x1301},
		[]testExt{testSNIExt("grease.example"), testVersionsExt(0x6a6a, 0x0304, 0x0303)})
	h, ok := parseClientHello(hello)
	if !ok {
		t.Fatal("parseClientHello rejected hello")
	}
	if h.version != "TLS 1.3" {
		t.Fatalf("version = %q, want TLS 1.3 (GREASE 0x6a6a must be ignored)", h.version)
	}
}

func TestPortScanSlidingWindow(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	feed := func(a *analyzer, dst string, port uint16, i int, ts time.Time) {
		f := testTCPFrame("10.0.0.7", dst, uint16(40000+i), port, 0x02, nil)
		a.handleFrame(f, 1, len(f), ts)
	}
	t.Run("burst flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 16; i++ {
			feed(a, "10.0.0.20", uint16(1000+i), i, base.Add(time.Duration(i)*time.Second))
		}
		r := a.finalize("x", 1)
		if !hasFinding(r, "PORT SCAN") {
			t.Fatal("expected PORT SCAN for 16 ports within 60s")
		}
	})
	t.Run("spread-out not flagged", func(t *testing.T) {
		a := newAnalyzer()
		// 16 distinct ports, 5s apart -> 60s window holds at most 13.
		for i := 0; i < 16; i++ {
			feed(a, "10.0.0.20", uint16(1000+i), i, base.Add(time.Duration(i*5)*time.Second))
		}
		if r := a.finalize("x", 1); hasFinding(r, "PORT SCAN") {
			t.Fatal("16 ports spread over 75s must not flag 60s window")
		}
	})
	t.Run("repeated ports across long capture not flagged", func(t *testing.T) {
		a := newAnalyzer()
		// Same 5 ports every 10s for 200s: capture-wide set is 5, per-window 5.
		for round := 0; round < 20; round++ {
			for p := 0; p < 5; p++ {
				feed(a, "10.0.0.20", uint16(1000+p), round*10+p, base.Add(time.Duration(round*10)*time.Second))
			}
		}
		if r := a.finalize("x", 1); hasFinding(r, "PORT SCAN") {
			t.Fatal("long-running traffic to 5 ports must not flag")
		}
	})
}

func TestHostSweepSlidingWindow(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	feedSYN := func(a *analyzer, src, dst string, sport, dport uint16, ts time.Time) {
		f := testTCPFrame(src, dst, sport, dport, 0x02, nil)
		a.handleFrame(f, 1, len(f), ts)
	}
	t.Run("non-web burst flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 1; i <= 20; i++ {
			feedSYN(a, "10.0.0.7", "172.16.0."+strconv.Itoa(i), uint16(40000+i), 445, base.Add(time.Duration(i)*time.Second))
		}
		if r := a.finalize("x", 1); !hasFinding(r, "HOST SWEEP") {
			t.Fatal("expected HOST SWEEP for 20 hosts within 60s on port 445")
		}
	})
	t.Run("non-web spread not flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 1; i <= 20; i++ {
			feedSYN(a, "10.0.0.7", "172.16.0."+strconv.Itoa(i), uint16(40000+i), 445, base.Add(time.Duration(i*5)*time.Second))
		}
		if r := a.finalize("x", 1); hasFinding(r, "HOST SWEEP") {
			t.Fatal("20 hosts spread over 95s must not flag 60s window")
		}
	})
	t.Run("web established browsing not flagged", func(t *testing.T) {
		a := newAnalyzer()
		data := bytes.Repeat([]byte("A"), 1100)
		for i := 1; i <= 20; i++ {
			ext := "203.0.113." + strconv.Itoa(i)
			sport := uint16(40000 + i)
			ts := base.Add(time.Duration(i) * 500 * time.Millisecond)
			feedSYN(a, "10.0.0.5", ext, sport, 443, ts)
			sa := testTCPFrame(ext, "10.0.0.5", 443, sport, 0x12, nil)
			a.handleFrame(sa, 1, len(sa), ts.Add(10*time.Millisecond))
			df := testTCPFrame(ext, "10.0.0.5", 443, sport, 0x18, data)
			a.handleFrame(df, 1, len(df), ts.Add(20*time.Millisecond))
		}
		if r := a.finalize("x", 1); hasFinding(r, "HOST SWEEP") {
			t.Fatal("20 established HTTPS browsing hosts (<30 burst) must not flag")
		}
	})
	t.Run("web low-data unanswered sweep flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 1; i <= 16; i++ {
			feedSYN(a, "10.0.0.5", "203.0.113."+strconv.Itoa(i), uint16(41000+i), 443, base.Add(time.Duration(i)*time.Second))
		}
		if r := a.finalize("x", 1); !hasFinding(r, "HOST SWEEP") {
			t.Fatal("expected HOST SWEEP for 16 unanswered SYNs on 443 within 60s")
		}
	})
	t.Run("web answered 36-host burst not flagged", func(t *testing.T) {
		a := newAnalyzer()
		data := bytes.Repeat([]byte("A"), 1100)
		for i := 1; i <= 36; i++ {
			ext := "198.51.100." + strconv.Itoa(i)
			sport := uint16(40000 + i)
			ts := base.Add(time.Duration(i) * time.Second)
			feedSYN(a, "10.0.0.5", ext, sport, 443, ts)
			sa := testTCPFrame(ext, "10.0.0.5", 443, sport, 0x12, nil)
			a.handleFrame(sa, 1, len(sa), ts.Add(10*time.Millisecond))
			df := testTCPFrame(ext, "10.0.0.5", 443, sport, 0x18, data)
			a.handleFrame(df, 1, len(df), ts.Add(20*time.Millisecond))
		}
		if r := a.finalize("x", 1); hasFinding(r, "HOST SWEEP") {
			t.Fatal("36 answered HTTPS hosts in 60s must not flag (below 60 burst, low unanswered ratio)")
		}
	})
	t.Run("web answered steep burst flagged", func(t *testing.T) {
		a := newAnalyzer()
		data := bytes.Repeat([]byte("A"), 1100)
		for i := 1; i <= 60; i++ {
			ext := "198.18.0." + strconv.Itoa(i)
			sport := uint16(30000 + i)
			ts := base.Add(time.Duration(i) * 500 * time.Millisecond)
			feedSYN(a, "10.0.0.5", ext, sport, 443, ts)
			sa := testTCPFrame(ext, "10.0.0.5", 443, sport, 0x12, nil)
			a.handleFrame(sa, 1, len(sa), ts.Add(10*time.Millisecond))
			df := testTCPFrame(ext, "10.0.0.5", 443, sport, 0x18, data)
			a.handleFrame(df, 1, len(df), ts.Add(20*time.Millisecond))
		}
		if r := a.finalize("x", 1); !hasFinding(r, "HOST SWEEP") {
			t.Fatal("expected HOST SWEEP for 60 answered hosts within 60s (steep burst)")
		}
	})
	t.Run("web fast burst flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 1; i <= 30; i++ {
			feedSYN(a, "10.0.0.5", "203.0.113."+strconv.Itoa(i), uint16(42000+i), 443, base.Add(time.Duration(i)*time.Second))
		}
		if r := a.finalize("x", 1); !hasFinding(r, "HOST SWEEP") {
			t.Fatal("expected HOST SWEEP for 30 unanswered SYNs on 443 within 60s")
		}
	})
}

func TestHTTPBareIPDetector(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	sendReq := func(a *analyzer, host string, i int) {
		req := fmt.Sprintf("GET /p%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: t\r\n\r\n", i, host)
		f := testTCPFrame("10.0.0.12", host, uint16(50000+i), 80, 0x18, []byte(req))
		a.handleFrame(f, 1, len(f), base.Add(time.Duration(i)*time.Second))
	}
	t.Run("medium at 5", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 5; i++ {
			sendReq(a, "203.0.113.5", i)
		}
		r := a.finalize("x", 1)
		found := false
		for _, f := range r.Findings {
			if f.Type == "HTTP BARE IP" && f.Target == "203.0.113.5" {
				found = true
				if f.Severity != "MEDIUM" {
					t.Fatalf("severity = %s, want MEDIUM", f.Severity)
				}
			}
		}
		if !found {
			t.Fatal("expected HTTP BARE IP MEDIUM")
		}
	})
	t.Run("high at 50", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 50; i++ {
			sendReq(a, "203.0.113.6", i)
		}
		r := a.finalize("x", 1)
		found := false
		for _, f := range r.Findings {
			if f.Type == "HTTP BARE IP" && f.Target == "203.0.113.6" {
				found = true
				if f.Severity != "HIGH" {
					t.Fatalf("severity = %s, want HIGH", f.Severity)
				}
			}
		}
		if !found {
			t.Fatal("expected HTTP BARE IP HIGH")
		}
	})
	t.Run("named host not flagged and headers parsed", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 60; i++ {
			sendReq(a, "app.example.org", i)
		}
		r := a.finalize("x", 1)
		if hasFinding(r, "HTTP BARE IP") {
			t.Fatal("named Host must not trigger HTTP BARE IP")
		}
		if len(r.HTTP.Hosts) != 1 || r.HTTP.Hosts[0].Host != "app.example.org" || r.HTTP.Hosts[0].Requests != 60 {
			t.Fatalf("HTTP hosts = %+v, want app.example.org/60", r.HTTP.Hosts)
		}
		if _, err := netip.ParseAddr(r.HTTP.Hosts[0].Host); err == nil {
			t.Fatal("HTTP Host header was not parsed")
		}
	})
	t.Run("authorization basic parsed", func(t *testing.T) {
		payload := []byte("GET /a HTTP/1.1\r\nHost: app.example.org\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n")
		req, ok := parseHTTPRequest(payload)
		if !ok || req.host != "app.example.org" || !req.basicAuth {
			t.Fatalf("parseHTTPRequest = %+v ok=%v", req, ok)
		}
	})
	t.Run("single request non-standard port HIGH", func(t *testing.T) {
		a := newAnalyzer()
		req := "GET /x HTTP/1.1\r\nHost: 203.0.113.20\r\nUser-Agent: t\r\n\r\n"
		f := testTCPFrame("10.0.0.12", "203.0.113.20", 51000, 9000, 0x18, []byte(req))
		a.handleFrame(f, 1, len(f), base)
		r := a.finalize("x", 1)
		got := false
		for _, fn := range r.Findings {
			if fn.Type == "HTTP BARE IP" && fn.Target == "203.0.113.20" {
				got = true
				if fn.Severity != "HIGH" {
					t.Fatalf("severity = %s, want HIGH", fn.Severity)
				}
			}
		}
		if !got {
			t.Fatal("expected HIGH HTTP BARE IP for single request on non-standard port")
		}
	})
	t.Run("single request large inbound response HIGH", func(t *testing.T) {
		a := newAnalyzer()
		syn := testTCPFrame("10.0.0.12", "203.0.113.21", 51001, 80, 0x02, nil)
		a.handleFrame(syn, 1, len(syn), base)
		req := "GET /big HTTP/1.1\r\nHost: 203.0.113.21\r\nUser-Agent: t\r\n\r\n"
		f := testTCPFrame("10.0.0.12", "203.0.113.21", 51001, 80, 0x18, []byte(req))
		a.handleFrame(f, 1, len(f), base.Add(time.Millisecond))
		resp := testTCPFrame("203.0.113.21", "10.0.0.12", 80, 51001, 0x18, bytes.Repeat([]byte("B"), 100))
		a.handleFrame(resp, 1, 120000, base.Add(2*time.Millisecond))
		r := a.finalize("x", 1)
		got := false
		for _, fn := range r.Findings {
			if fn.Type == "HTTP BARE IP" && fn.Target == "203.0.113.21" {
				got = true
				if fn.Severity != "HIGH" {
					t.Fatalf("severity = %s, want HIGH", fn.Severity)
				}
			}
		}
		if !got {
			t.Fatal("expected HIGH HTTP BARE IP for single request with large inbound response")
		}
	})
	t.Run("single standard small request not flagged", func(t *testing.T) {
		a := newAnalyzer()
		sendReq(a, "203.0.113.22", 0)
		if r := a.finalize("x", 1); hasFinding(r, "HTTP BARE IP") {
			t.Fatal("single plain request on port 80 with no large response must not flag")
		}
	})
}

func TestTLSBareIPDetector(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	feed := func(a *analyzer, dst string, hello []byte, i int, port uint16, respBytes int) {
		sport := uint16(52000 + i)
		ts := base.Add(time.Duration(i) * time.Second)
		syn := testTCPFrame("10.0.0.12", dst, sport, port, 0x02, nil)
		a.handleFrame(syn, 1, len(syn), ts)
		f := testTCPFrame("10.0.0.12", dst, sport, port, 0x18, hello)
		a.handleFrame(f, 1, len(f), ts)
		if respBytes > 0 {
			resp := testTCPFrame(dst, "10.0.0.12", port, sport, 0x18, bytes.Repeat([]byte("B"), 100))
			a.handleFrame(resp, 1, respBytes, ts.Add(time.Millisecond))
		}
	}
	noSNI := testClientHello(0x0303, []uint16{0x1301}, nil)
	withSNI := testClientHello(0x0303, []uint16{0x1301}, []testExt{testSNIExt("good.example.net")})
	ipSNI := testClientHello(0x0303, []uint16{0x1301}, []testExt{testSNIExt("203.0.113.7")})
	t.Run("low-volume no SNI on 443 not flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 5; i++ {
			feed(a, "203.0.113.9", noSNI, i, 443, 0)
		}
		if r := a.finalize("x", 1); hasFinding(r, "TLS BARE IP / NO SNI") {
			t.Fatal("5 small no-SNI connections on 443 must not flag")
		}
	})
	t.Run("no SNI on non-standard port flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 5; i++ {
			feed(a, "203.0.113.11", noSNI, i, 8443, 0)
		}
		if r := a.finalize("x", 1); !hasFinding(r, "TLS BARE IP / NO SNI") {
			t.Fatal("expected TLS BARE IP / NO SNI for 5 no-SNI connections on non-standard port")
		}
	})
	t.Run("no SNI high volume on 443 flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 5; i++ {
			feed(a, "203.0.113.12", noSNI, i, 443, 250000)
		}
		if r := a.finalize("x", 1); !hasFinding(r, "TLS BARE IP / NO SNI") {
			t.Fatal("expected TLS BARE IP / NO SNI for high-volume no-SNI connections on 443")
		}
	})
	t.Run("named SNI not flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 8; i++ {
			feed(a, "203.0.113.10", withSNI, i, 443, 0)
		}
		if r := a.finalize("x", 1); hasFinding(r, "TLS BARE IP / NO SNI") {
			t.Fatal("named SNI must not trigger TLS BARE IP / NO SNI")
		}
	})
	t.Run("ip-literal SNI flagged", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 5; i++ {
			feed(a, "203.0.113.7", ipSNI, i, 443, 0)
		}
		if r := a.finalize("x", 1); !hasFinding(r, "TLS BARE IP / NO SNI") {
			t.Fatal("expected TLS BARE IP / NO SNI for IP-literal SNI")
		}
	})
}

func TestIOCsNoBlankEntries(t *testing.T) {
	a := newAnalyzer()
	a.extIPs[""] = true
	a.extIPs["   "] = true
	a.extIPs["203.0.113.9"] = true
	a.domains[""] = true
	a.domains["	"] = true
	a.domains["example.com"] = true
	r := a.finalize("x", 1)
	if len(r.IOCs.IPs) != 1 || r.IOCs.IPs[0] != "203.0.113.9" {
		t.Fatalf("IOC IPs = %q, want only 203.0.113.9", r.IOCs.IPs)
	}
	if len(r.IOCs.Domains) != 1 || r.IOCs.Domains[0] != "example.com" {
		t.Fatalf("IOC domains = %q, want only example.com", r.IOCs.Domains)
	}

	// Hand-built report with blank entries must not render blank table rows.
	rr := &Report{IOCs: IOCSummary{
		IPs:     []string{"", " ", "1.2.3.4"},
		Domains: []string{"", "	", "d.example"},
	}}
	var iocBuf bytes.Buffer
	renderIOCs(&iocBuf, rr)
	if got := strings.Split(strings.TrimSpace(iocBuf.String()), "\n"); len(got) != 2 || got[0] != "1.2.3.4" || got[1] != "d.example" {
		t.Fatalf("renderIOCs lines = %q", got)
	}
	var textBuf bytes.Buffer
	renderText(&textBuf, rr, "x", 10, false)
	text := textBuf.String()
	if strings.Count(text, "│ IP     │") != 1 || strings.Count(text, "│ DOMAIN │") != 1 {
		t.Fatalf("External IOCs table rows wrong:\n%s", text)
	}
}

func TestNXDOMAINThresholds(t *testing.T) {
	src := netip.MustParseAddr("10.0.0.11")
	srv := netip.MustParseAddr("8.8.8.8")
	run := func(total, nx int, nameFn func(i int) string) *Report {
		a := newAnalyzer()
		for i := 0; i < total; i++ {
			name := nameFn(i)
			id := uint16(i + 1)
			a.handleDNS(testDNSQuery(id, name, 1), src, srv)
			rcode := 0
			if i < nx {
				rcode = 3
			}
			a.handleDNS(testDNSResponse(id, name, rcode), srv, src)
		}
		return a.finalize("x", 1)
	}
	t.Run("ratio path", func(t *testing.T) {
		// 20/30 NXDOMAIN, one base domain -> ratio 0.67 triggers
		r := run(30, 20, func(i int) string { return fmt.Sprintf("q%d.example.com", i) })
		if !hasFinding(r, "DNS NXDOMAIN FLOOD") {
			t.Fatal("expected finding via ratio >= 0.30")
		}
	})
	t.Run("distinct bases path", func(t *testing.T) {
		// 20/100 NXDOMAIN (ratio 0.20) but 20 distinct base domains
		r := run(100, 20, func(i int) string { return fmt.Sprintf("n%d.com", i) })
		if !hasFinding(r, "DNS NXDOMAIN FLOOD") {
			t.Fatal("expected finding via >=15 distinct base domains")
		}
	})
	t.Run("neither path", func(t *testing.T) {
		// 20/100 NXDOMAIN, one base -> neither condition
		r := run(100, 20, func(i int) string { return fmt.Sprintf("q%d.noise.com", i) })
		if hasFinding(r, "DNS NXDOMAIN FLOOD") {
			t.Fatal("20/100 NXDOMAIN on one base must not flag")
		}
	})
	t.Run("below count", func(t *testing.T) {
		// 19/19 NXDOMAIN (ratio 1.0) but count < 20
		r := run(19, 19, func(i int) string { return fmt.Sprintf("q%d.example.com", i) })
		if hasFinding(r, "DNS NXDOMAIN FLOOD") {
			t.Fatal("19 NXDOMAIN must not flag")
		}
	})
}

func TestDisplayClassification(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	a := newAnalyzer()
	arp := make([]byte, 14+28)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	a.handleFrame(arp, 1, len(arp), base)
	a.handleFrame(arp, 1, len(arp), base.Add(time.Second))
	r := a.finalize("x", 1)
	if r.Overview.Protocols["ARP"] != 2 || r.Overview.Protocols["OTHER"] != 0 {
		t.Fatalf("protocols = %v, want ARP=2", r.Overview.Protocols)
	}
	want := map[uint16]string{
		1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 12: "PTR",
		15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS",
		44: "SSHFP", 46: "RRSIG", 48: "DNSKEY", 52: "TLSA", 64: "SVCB",
		65: "HTTPS", 99: "SPF", 255: "ANY", 256: "URI", 257: "CAA",
	}
	for code, name := range want {
		if got := dnsTypeName(code); got != name {
			t.Fatalf("dnsTypeName(%d) = %q, want %q", code, got, name)
		}
	}
	if got := dnsTypeName(64000); got != "TYPE64000" {
		t.Fatalf("dnsTypeName(64000) = %q, want TYPE64000", got)
	}
}

func TestIsExternalRanges(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true}, {"203.0.113.1", true},
		{"127.0.0.1", false}, {"::1", false}, {"10.0.0.1", false},
		{"172.16.5.4", false}, {"192.168.1.1", false}, {"169.254.1.1", false},
		{"224.0.0.1", false}, {"fd00::1", false}, {"fe80::1", false},
		{"100.64.0.0", false}, {"100.64.0.1", false}, {"100.100.100.100", false},
		{"100.127.255.255", false}, {"100.63.255.255", true}, {"100.128.0.1", true},
	}
	for _, tc := range cases {
		if got := isExternal(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Fatalf("isExternal(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestLoopbackSuppression(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	t.Run("http bare ip loopback", func(t *testing.T) {
		a := newAnalyzer()
		req := []byte("GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
		for i := 0; i < 60; i++ {
			f := testTCPFrame("127.0.0.1", "127.0.0.1", uint16(40000+i), 9000, 0x18, req)
			a.handleFrame(f, 1, len(f), base.Add(time.Duration(i)*time.Second))
		}
		r := a.finalize("x", 1)
		if hasFinding(r, "HTTP BARE IP") || hasFinding(r, "PORT-PROTOCOL MISMATCH") {
			t.Fatalf("loopback should not produce findings: %+v", r.Findings)
		}
	})
	t.Run("http loopback src to external host", func(t *testing.T) {
		a := newAnalyzer()
		req := []byte("GET /x HTTP/1.1\r\nHost: 203.0.113.5\r\n\r\n")
		for i := 0; i < 6; i++ {
			f := testTCPFrame("127.0.0.1", "203.0.113.5", uint16(40100+i), 80, 0x18, req)
			a.handleFrame(f, 1, len(f), base.Add(time.Duration(i)*time.Second))
		}
		if r := a.finalize("x", 1); hasFinding(r, "HTTP BARE IP") {
			t.Fatalf("loopback source must be skipped: %+v", r.Findings)
		}
	})
	t.Run("http v6 loopback direct", func(t *testing.T) {
		a := newAnalyzer()
		p := &packet{ts: base, wireLen: 100, hasIP: true,
			src: netip.MustParseAddr("::1"), dst: netip.MustParseAddr("::1"),
			proto: "TCP", sport: 43000, dport: 8081}
		a.handleHTTPRequest(p, &httpRequest{method: "GET", uri: "/", host: "::1"})
		if len(a.httpBareIP) != 0 || len(a.mismatches) != 0 {
			t.Fatalf("::1 loopback recorded bare=%v mismatches=%v", a.httpBareIP, a.mismatches)
		}
	})
	t.Run("tls bare ip loopback", func(t *testing.T) {
		a := newAnalyzer()
		noSNI := testClientHello(0x0303, []uint16{0x1301}, nil)
		for i := 0; i < 6; i++ {
			f := testTCPFrame("127.0.0.1", "203.0.113.9", uint16(51000+i), 8443, 0x18, noSNI)
			a.handleFrame(f, 1, len(f), base.Add(time.Duration(i)*time.Second))
		}
		if r := a.finalize("x", 1); hasFinding(r, "TLS BARE IP / NO SNI") {
			t.Fatalf("loopback TLS must be skipped: %+v", r.Findings)
		}
	})
	t.Run("mismatch loopback suppressed", func(t *testing.T) {
		a := newAnalyzer()
		req := []byte("GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
		f := testTCPFrame("127.0.0.1", "127.0.0.1", 42000, 8081, 0x18, req)
		a.handleFrame(f, 1, len(f), base)
		banner := []byte("SSH-2.0-x\r\n")
		f2 := testTCPFrame("127.0.0.1", "127.0.0.1", 443, 52000, 0x18, banner)
		a.handleFrame(f2, 1, len(f2), base.Add(time.Second))
		hello := testClientHello(0x0303, []uint16{0x1301}, nil)
		f3 := testTCPFrame("127.0.0.1", "127.0.0.1", 53000, 80, 0x18, hello)
		a.handleFrame(f3, 1, len(f3), base.Add(2*time.Second))
		if r := a.finalize("x", 1); hasFinding(r, "PORT-PROTOCOL MISMATCH") {
			t.Fatalf("loopback mismatch must be skipped: %+v", r.Findings)
		}
	})
}

func TestMismatchDeduplication(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	t.Run("http grouped by destination and port", func(t *testing.T) {
		a := newAnalyzer()
		for i := 0; i < 3; i++ {
			req := []byte("GET /x HTTP/1.1\r\nHost: 203.0.113.50\r\n\r\n")
			f := testTCPFrame("10.0.0.12", "203.0.113.50", uint16(40000+i), 9000, 0x18, req)
			a.handleFrame(f, 1, len(f), base.Add(time.Duration(i)*time.Second))
		}
		r := a.finalize("x", 1)
		count := 0
		for _, fn := range r.Findings {
			if fn.Type != "PORT-PROTOCOL MISMATCH" {
				continue
			}
			count++
			if fn.Target != "203.0.113.50:9000 (HTTP)" {
				t.Fatalf("target = %q", fn.Target)
			}
			if !strings.Contains(fn.Evidence, "3 requests") {
				t.Fatalf("evidence = %q, want request count 3", fn.Evidence)
			}
		}
		if count != 1 {
			t.Fatalf("mismatch findings = %d, want 1", count)
		}
	})
	t.Run("ssh banner grouped across client ports", func(t *testing.T) {
		a := newAnalyzer()
		banner := []byte("SSH-2.0-OpenSSH_9.3\r\n")
		for i := 0; i < 4; i++ {
			f := testTCPFrame("203.0.113.60", "10.0.0.4", 443, uint16(52000+i), 0x18, banner)
			a.handleFrame(f, 1, len(f), base.Add(time.Duration(i)*time.Second))
		}
		r := a.finalize("x", 1)
		count := 0
		for _, fn := range r.Findings {
			if fn.Type != "PORT-PROTOCOL MISMATCH" {
				continue
			}
			count++
			if fn.Target != "203.0.113.60:443 (SSH)" {
				t.Fatalf("target = %q", fn.Target)
			}
			if !strings.Contains(fn.Evidence, "4 connections") {
				t.Fatalf("evidence = %q, want connection count 4", fn.Evidence)
			}
		}
		if count != 1 {
			t.Fatalf("mismatch findings = %d, want 1", count)
		}
	})
}
