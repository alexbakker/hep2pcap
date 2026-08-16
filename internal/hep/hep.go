package hep

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

const (
	packetHeaderSize = 6 // 4 magic + 2 length
	chunkHeaderSize  = 6 // 2 vendor + 2 type + 2 length
)

// HEP3 chunk types (vendor 0x0000)
const (
	chunkIPv4Src = 0x0003
	chunkIPv4Dst = 0x0004
	chunkIPv6Src = 0x0005
	chunkIPv6Dst = 0x0006
	chunkSrcPort = 0x0007
	chunkDstPort = 0x0008
	chunkTsSec   = 0x0009
	chunkTsUsec  = 0x000a
	chunkPayload = 0x000f
)

var (
	packetHeaderMagic = []byte{'H', 'E', 'P', '3'}
)

type Message struct {
	Src       netip.AddrPort
	Dst       netip.AddrPort
	Timestamp time.Time
	Payload   []byte
}

func (m *Message) Parse(data []byte) error {
	if len(data) < packetHeaderSize || !bytes.Equal(data[:4], packetHeaderMagic) {
		return fmt.Errorf("not a hep3 packet")
	}

	totalLen := int(binary.BigEndian.Uint16(data[len(packetHeaderMagic):]))
	if totalLen > len(data) {
		return fmt.Errorf("truncated hep3 packet")
	}

	var srcIP, dstIP netip.Addr
	var srcPort, dstPort uint16
	var tsec, tusec uint32
	var payload []byte

	pos := packetHeaderSize
	for pos+chunkHeaderSize <= totalLen {
		chunkType := binary.BigEndian.Uint16(data[pos+2:])
		chunkLen := int(binary.BigEndian.Uint16(data[pos+4:]))
		if chunkLen < chunkHeaderSize || pos+chunkLen > totalLen {
			break
		}

		d := data[pos+chunkHeaderSize : pos+chunkLen]
		n := len(d)

		switch {
		case chunkType == chunkIPv4Src && n == 4:
			srcIP = netip.AddrFrom4([4]byte(d))
		case chunkType == chunkIPv4Dst && n == 4:
			dstIP = netip.AddrFrom4([4]byte(d))
		case chunkType == chunkIPv6Src && n == 16:
			srcIP = netip.AddrFrom16([16]byte(d))
		case chunkType == chunkIPv6Dst && n == 16:
			dstIP = netip.AddrFrom16([16]byte(d))
		case chunkType == chunkSrcPort && n >= 2:
			srcPort = binary.BigEndian.Uint16(d)
		case chunkType == chunkDstPort && n >= 2:
			dstPort = binary.BigEndian.Uint16(d)
		case chunkType == chunkTsSec && n >= 4:
			tsec = binary.BigEndian.Uint32(d)
		case chunkType == chunkTsUsec && n >= 4:
			tusec = binary.BigEndian.Uint32(d)
		case chunkType == chunkPayload:
			payload = append([]byte{}, d...)
		}

		pos += chunkLen
	}

	if payload == nil {
		return fmt.Errorf("no payload in hep packet")
	}

	m.Src = netip.AddrPortFrom(srcIP, srcPort)
	m.Dst = netip.AddrPortFrom(dstIP, dstPort)
	m.Timestamp = time.Unix(int64(tsec), int64(tusec)*1000)
	m.Payload = payload
	return nil
}
