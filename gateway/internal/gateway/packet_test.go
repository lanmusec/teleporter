package gateway

import (
	"encoding/binary"
	"net"
	"testing"
)

// buildIPv4UDP 构造一个最小 IPv4/UDP 包（含正确校验和）。
func buildIPv4UDP(t *testing.T, src, dst net.IP, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	udpLen := 8 + len(payload)
	pkt := make([]byte, 20+udpLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = ipProtoUDP
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	setIPChecksum(pkt[:20])
	h, err := parseIPv4(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if err := recomputeL4Checksum(pkt, h); err != nil {
		t.Fatal(err)
	}
	return pkt
}

func buildIPv4TCP(t *testing.T, src, dst net.IP, flags uint8, opts []byte, payload []byte) []byte {
	t.Helper()
	hdrLen := 20 + len(opts)
	if pad := hdrLen % 4; pad != 0 {
		opts = append(opts, make([]byte, 4-pad)...)
		hdrLen = 20 + len(opts)
	}
	pkt := make([]byte, 20+hdrLen+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = ipProtoTCP
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 12345)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12] = uint8(hdrLen/4) << 4
	tcp[13] = flags
	copy(tcp[20:], opts)
	copy(tcp[hdrLen:], payload)
	setIPChecksum(pkt[:20])
	h, err := parseIPv4(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if err := recomputeL4Checksum(pkt, h); err != nil {
		t.Fatal(err)
	}
	return pkt
}

// verifyChecksums 独立重算 IP/UDP 校验和并验证为零和。
func verifyChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	h, err := parseIPv4(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if sum := foldSum(addBytes(0, pkt[:h.ihl])); sum != 0xffff {
		t.Fatalf("IP checksum invalid: %#x", sum)
	}
	l4 := pkt[h.ihl:]
	var sum uint32
	switch h.proto {
	case ipProtoUDP:
		sum = pseudoHeaderSum(h.src, h.dst, h.proto, uint16(len(l4)))
	case ipProtoTCP:
		sum = pseudoHeaderSum(h.src, h.dst, h.proto, uint16(len(l4)))
	case ipProtoICMP:
		sum = 0
	}
	sum = addBytes(sum, l4)
	if foldSum(sum) != 0xffff {
		t.Fatalf("L4 checksum invalid: %#x", foldSum(sum))
	}
}

func TestParseRejects(t *testing.T) {
	if _, err := parseIPv4([]byte{0x60, 0, 0, 0}); err != errNotIPv4 {
		t.Fatalf("err = %v", err)
	}
	short := make([]byte, 10)
	short[0] = 0x45
	if _, err := parseIPv4(short); err != errNotIPv4 {
		t.Fatalf("err = %v", err)
	}
}

func TestRewriteUDPRoundTrip(t *testing.T) {
	src := net.ParseIP("192.168.1.10")
	dst := net.ParseIP("10.240.2.50")
	pkt := buildIPv4UDP(t, src, dst, 40000, 53, []byte("hello tunnel"))

	// SNAT: 源改写 192.168.1.10 -> 10.240.1.10（host 位保持）
	if err := rewriteAddrs(pkt, net.ParseIP("10.240.1.10"), dst); err != nil {
		t.Fatal(err)
	}
	h, _ := parseIPv4(pkt)
	if net.IP(h.src[:]).String() != "10.240.1.10" {
		t.Fatalf("src = %s", h.src)
	}
	verifyChecksums(t, pkt)

	// DNAT: 目的改写 10.240.2.50 -> 192.168.1.50
	if err := rewriteAddrs(pkt, net.ParseIP("10.240.1.10"), net.ParseIP("192.168.1.50")); err != nil {
		t.Fatal(err)
	}
	h, _ = parseIPv4(pkt)
	if net.IP(h.dst[:]).String() != "192.168.1.50" {
		t.Fatalf("dst = %s", h.dst)
	}
	verifyChecksums(t, pkt)
}

func TestRewriteRejectsFragments(t *testing.T) {
	pkt := buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 1, 2, []byte("x"))
	binary.BigEndian.PutUint16(pkt[6:8], 0x2000) // MF 置位
	if err := rewriteAddrs(pkt, net.ParseIP("10.240.1.10"), net.ParseIP("10.240.2.50")); err != errFragmented {
		t.Fatalf("err = %v, want errFragmented", err)
	}
}

func TestRewriteTCPChecksum(t *testing.T) {
	pkt := buildIPv4TCP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 0x18, nil, []byte("data"))
	if err := rewriteAddrs(pkt, net.ParseIP("10.240.1.10"), net.ParseIP("10.240.2.50")); err != nil {
		t.Fatal(err)
	}
	verifyChecksums(t, pkt)
}

func TestClampTCPMSS(t *testing.T) {
	mssOpt := []byte{2, 4, 0x05, 0xb4} // MSS = 1460
	pkt := buildIPv4TCP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 0x02, mssOpt, nil)

	changed, err := clampTCPMSS(pkt, 1310)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected MSS to be clamped")
	}
	if got := binary.BigEndian.Uint16(pkt[20+22 : 20+24]); got != 1310 {
		t.Fatalf("mss = %d, want 1310", got)
	}
	verifyChecksums(t, pkt)

	// 不放大：已满足限制的 MSS 不改动
	pkt2 := buildIPv4TCP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 0x02, []byte{2, 4, 0x04, 0x00}, nil)
	changed, err = clampTCPMSS(pkt2, 1310)
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v, want unchanged", changed, err)
	}

	// 非 SYN 不改动
	pkt3 := buildIPv4TCP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 0x18, mssOpt, []byte("z"))
	changed, err = clampTCPMSS(pkt3, 1310)
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v, want unchanged for non-SYN", changed, err)
	}
}

func TestClampTCPMSSWithNOPs(t *testing.T) {
	opts := []byte{1, 1, 2, 4, 0x05, 0xb4, 0, 0} // NOP NOP MSS EOL 填充
	pkt := buildIPv4TCP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 0x02, opts, nil)
	changed, err := clampTCPMSS(pkt, 1310)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := binary.BigEndian.Uint16(pkt[20+24 : 20+26]); got != 1310 {
		t.Fatalf("mss = %d, want 1310", got)
	}
	verifyChecksums(t, pkt)
}
