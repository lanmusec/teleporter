package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// 无状态 L3 改写：虚拟地址与真实地址按同掩码映射一一对应
// （192.168.1.50 <-> 10.240.2.50，host 位保持），因此网关无需 conntrack：
// 出网流量把源改写成虚拟地址，入网流量把目的改写成真实地址，回程天然对称。

const (
	ipProtoICMP = 1
	ipProtoTCP  = 6
	ipProtoUDP  = 17
)

var errNotIPv4 = errors.New("not an IPv4 packet")
var errFragmented = errors.New("fragmented packet (unsupported in MVP)")

type ipv4Header struct {
	ihl      int // 字节
	proto    uint8
	src      [4]byte
	dst      [4]byte
	fragment bool
}

func parseIPv4(pkt []byte) (ipv4Header, error) {
	var h ipv4Header
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return h, errNotIPv4
	}
	h.ihl = int(pkt[0]&0x0f) * 4
	if h.ihl < 20 || len(pkt) < h.ihl {
		return h, errNotIPv4
	}
	if frag := binary.BigEndian.Uint16(pkt[6:8]); frag&0x3fff != 0 {
		// MF 或非零片偏移：MVP 直接丢弃（MSS clamp 保障 TCP 不分片）
		h.fragment = true
	}
	h.proto = pkt[9]
	copy(h.src[:], pkt[12:16])
	copy(h.dst[:], pkt[16:20])
	return h, nil
}

// l4Ports 返回源/目的端口（仅 TCP/UDP；其它协议为 0）。
func l4Ports(pkt []byte, h ipv4Header) (sport, dport uint16) {
	if h.proto != ipProtoTCP && h.proto != ipProtoUDP {
		return 0, 0
	}
	l4 := pkt[h.ihl:]
	if len(l4) < 4 {
		return 0, 0
	}
	return binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
}

// rewriteAddrs 就地改写源/目的地址并重算 IP 与 L4 校验和。
func rewriteAddrs(pkt []byte, newSrc, newDst net.IP) error {
	h, err := parseIPv4(pkt)
	if err != nil {
		return err
	}
	if h.fragment {
		return errFragmented
	}
	copy(pkt[12:16], newSrc.To4())
	copy(pkt[16:20], newDst.To4())
	copy(h.src[:], newSrc.To4())
	copy(h.dst[:], newDst.To4())
	setIPChecksum(pkt[:h.ihl])
	if err := recomputeL4Checksum(pkt, h); err != nil {
		return err
	}
	return nil
}

func recomputeL4Checksum(pkt []byte, h ipv4Header) error {
	l4 := pkt[h.ihl:]
	switch h.proto {
	case ipProtoTCP:
		if len(l4) < 20 {
			return fmt.Errorf("short TCP segment")
		}
		l4[16], l4[17] = 0, 0
		sum := pseudoHeaderSum(h.src, h.dst, h.proto, uint16(len(l4)))
		sum = addChecksum(sum, l4)
		binary.BigEndian.PutUint16(l4[16:18], ^foldSum(sum))
	case ipProtoUDP:
		if len(l4) < 8 {
			return fmt.Errorf("short UDP datagram")
		}
		l4[6], l4[7] = 0, 0
		sum := pseudoHeaderSum(h.src, h.dst, h.proto, uint16(len(l4)))
		sum = addChecksum(sum, l4)
		cs := ^foldSum(sum)
		if cs == 0 {
			cs = 0xffff // UDP 校验和 0 表示未启用，用 0xffff 代替
		}
		binary.BigEndian.PutUint16(l4[6:8], cs)
	case ipProtoICMP:
		if len(l4) < 8 {
			return fmt.Errorf("short ICMP message")
		}
		l4[2], l4[3] = 0, 0
		// ICMP 校验和只覆盖 ICMP 报文本身（无伪头部）
		sum := addChecksum(0, l4)
		binary.BigEndian.PutUint16(l4[2:4], ^foldSum(sum))
	default:
		// 其它协议（如 GRE）不含可安全重算的校验和，透传（IP 校验和已更新）
	}
	return nil
}

func setIPChecksum(header []byte) {
	header[10], header[11] = 0, 0
	sum := addChecksum(0, header)
	binary.BigEndian.PutUint16(header[10:12], ^foldSum(sum))
}

func pseudoHeaderSum(src, dst [4]byte, proto uint8, l4len uint16) uint32 {
	var sum uint32
	sum = addBytes(sum, src[:])
	sum = addBytes(sum, dst[:])
	sum += uint32(proto)
	sum += uint32(l4len)
	return sum
}

func addChecksum(sum uint32, b []byte) uint32 {
	return addBytes(sum, b)
}

func addBytes(sum uint32, b []byte) uint32 {
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func foldSum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return uint16(sum)
}

// clampTCPMSS 将 TCP SYN 报文中的 MSS 选项下调到 limit（不放大），
// 返回是否发生修改。
func clampTCPMSS(pkt []byte, limit uint16) (bool, error) {
	h, err := parseIPv4(pkt)
	if err != nil {
		return false, err
	}
	if h.proto != ipProtoTCP || h.fragment {
		return false, nil
	}
	tcp := pkt[h.ihl:]
	if len(tcp) < 20 {
		return false, nil
	}
	flags := tcp[13]
	if flags&0x02 == 0 { // 非 SYN
		return false, nil
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || len(tcp) < dataOff {
		return false, nil
	}
	opts := tcp[20:dataOff]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == 2 && optLen == 4 { // MSS
			mss := binary.BigEndian.Uint16(opts[i+2 : i+4])
			if mss > limit {
				binary.BigEndian.PutUint16(opts[i+2:i+4], limit)
				if err := recomputeL4Checksum(pkt, h); err != nil {
					return false, err
				}
				return true, nil
			}
			return false, nil
		}
		i += optLen
	}
	return false, nil
}
