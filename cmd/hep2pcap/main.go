package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/alexbakker/hep2pcap/internal/hep"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func main() {
	inFile := flag.String("if", "", "input pcap file (default: stdin)")
	inUDP := flag.String("iu", "", "listen for HEP packets on UDP (e.g. :9060)")
	outFile := flag.String("o", "", "output pcap file (default: stdout)")
	flag.Parse()

	if *inFile != "" && *inUDP != "" {
		log.Fatal("specify either -if or -iu, not both")
	}

	var err error
	out := os.Stdout
	if *outFile != "" {
		out, err = os.Create(*outFile)
		if err != nil {
			log.Fatalf("create output: %v", err)
		}
		defer out.Close()
	}

	bw := bufio.NewWriterSize(out, 64*1024)
	defer bw.Flush()

	writer := pcapgo.NewWriter(bw)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		log.Fatalf("write pcap header: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var count int
	if *inUDP != "" {
		count, err = listenUDP(ctx, *inUDP, writer)
	} else {
		count, err = readFile(ctx, *inFile, writer)
	}
	if err != nil {
		log.Fatalf("error: %v", err)
	}

	log.Printf("processed %d packets", count)
}

func readFile(ctx context.Context, path string, writer *pcapgo.Writer) (int, error) {
	var err error
	in := os.Stdin
	if path != "" {
		in, err = os.Open(path)
		if err != nil {
			return 0, fmt.Errorf("open input: %v", err)
		}
		defer in.Close()
	}

	reader, err := pcapgo.NewReader(in)
	if err != nil {
		return 0, fmt.Errorf("new pcap reader: %v", err)
	}

	var count int
	src := gopacket.NewPacketSource(reader, reader.LinkType())
	for packet := range src.PacketsCtx(ctx) {
		var hepData []byte
		if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
			hepData = udpLayer.(*layers.UDP).Payload
		} else {
			hepData = packet.Data()
		}

		var msg hep.Message
		if err := msg.Parse(hepData); err != nil {
			log.Printf("skipping bad packet: %v", err)
			continue
		}

		pkt, err := buildPacket(&msg)
		if err != nil {
			log.Printf("build packet: %v", err)
			continue
		}

		ci := gopacket.CaptureInfo{
			Timestamp:     msg.Timestamp,
			CaptureLength: len(pkt),
			Length:        len(pkt),
		}
		if err := writer.WritePacket(ci, pkt); err != nil {
			return count, fmt.Errorf("write packet: %v", err)
		}

		count++
	}

	return count, nil
}

func listenUDP(ctx context.Context, addr string, writer *pcapgo.Writer) (int, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return 0, err
	}
	defer pc.Close()

	log.Printf("listening on %s", addr)

	go func() {
		<-ctx.Done()
		pc.Close()
	}()

	buf := make([]byte, 65535)
	var count int
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return count, nil
			}

			return count, err
		}
		data := buf[:n]

		var msg hep.Message
		if err := msg.Parse(data); err != nil {
			log.Printf("skipping bad packet: %v", err)
			continue
		}

		pkt, err := buildPacket(&msg)
		if err != nil {
			log.Printf("build packet: %v", err)
			continue
		}

		ci := gopacket.CaptureInfo{
			Timestamp:     msg.Timestamp,
			CaptureLength: len(pkt),
			Length:        len(pkt),
		}
		if err := writer.WritePacket(ci, pkt); err != nil {
			return count, fmt.Errorf("write packet: %v", err)
		}

		count++
	}
}

func buildPacket(msg *hep.Message) ([]byte, error) {
	if msg.Src.Addr().Is4() != msg.Dst.Addr().Is4() {
		return nil, fmt.Errorf("src and dst ip versions do not match")
	}

	eth := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 0},
		DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 0},
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(msg.Src.Port()),
		DstPort: layers.UDPPort(msg.Dst.Port()),
	}
	srcIP := msg.Src.Addr().AsSlice()
	dstIP := msg.Dst.Addr().AsSlice()

	var networkLayer gopacket.SerializableLayer
	if msg.Src.Addr().Is4() {
		eth.EthernetType = layers.EthernetTypeIPv4
		ip4 := &layers.IPv4{
			Version:  4,
			TTL:      64,
			Protocol: layers.IPProtocolUDP,
			SrcIP:    srcIP,
			DstIP:    dstIP,
		}
		udp.SetNetworkLayerForChecksum(ip4)
		networkLayer = ip4
	} else {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip6 := &layers.IPv6{
			Version:    6,
			HopLimit:   64,
			NextHeader: layers.IPProtocolUDP,
			SrcIP:      srcIP,
			DstIP:      dstIP,
		}
		udp.SetNetworkLayerForChecksum(ip6)
		networkLayer = ip6
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	payload := gopacket.Payload(msg.Payload)

	if err := gopacket.SerializeLayers(buf, opts, eth, networkLayer, udp, payload); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}
