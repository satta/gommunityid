package gommunityid

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// PcapFlowTuple represents a pair of the FlowTuple for a packet as
// well as its packet metadata (e.g. timestamp).
type PcapFlowTuple struct {
	FlowTuple FlowTuple
	Metadata  *gopacket.PacketMetadata
}

// pcapngMagic is the block type of a pcapng Section Header Block, which
// every pcapng file starts with. It is a palindrome, so byte order does not
// matter.
const pcapngMagic = 0x0A0D0D0A

// packetReader reads raw packets from a pcap or pcapng file and knows which
// link type each of them has.
type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType(ci gopacket.CaptureInfo) layers.LinkType
}

type pcapReader struct {
	*pcapgo.Reader
}

func (r pcapReader) LinkType(gopacket.CaptureInfo) layers.LinkType {
	return r.Reader.LinkType()
}

type pcapngReader struct {
	*pcapgo.NgReader
}

// LinkType returns the link type of the interface the packet was captured
// on, as pcapng files may contain packets from multiple interfaces with
// different link types.
func (r pcapngReader) LinkType(ci gopacket.CaptureInfo) layers.LinkType {
	if iface, err := r.NgReader.Interface(ci.InterfaceIndex); err == nil {
		return iface.LinkType
	}
	return r.NgReader.LinkType()
}

// newPacketReader detects whether r contains a pcap or pcapng file and
// returns a matching reader.
func newPacketReader(r io.Reader) (packetReader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(magic) == pcapngMagic {
		ngr, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, err
		}
		return pcapngReader{ngr}, nil
	}
	pr, err := pcapgo.NewReader(br)
	if err != nil {
		return nil, err
	}
	return pcapReader{pr}, nil
}

// readPacket reads and decodes the next packet from r.
func readPacket(r packetReader) (gopacket.Packet, error) {
	data, ci, err := r.ReadPacketData()
	if err != nil {
		return nil, err
	}
	// Both pcapgo readers return a freshly allocated buffer per packet,
	// so it is safe for the decoded packet to reference it.
	packet := gopacket.NewPacket(data, r.LinkType(ci), gopacket.NoCopy)
	m := packet.Metadata()
	m.CaptureInfo = ci
	m.Truncated = m.Truncated || ci.CaptureLength < ci.Length
	return packet, nil
}

// PcapFlowTupleSource returns, for a given pcap or pcapng file name, a channel
// delivering PcapFlowTuples for each packet in the file. If the file
// cannot be read for some reason, an error is returned as well
// accordingly.
//
// The channel must be drained completely, otherwise the reading goroutine
// and the underlying file are leaked. Use PcapFlowTupleSourceContext to be
// able to stop reading early.
func PcapFlowTupleSource(file string) (<-chan PcapFlowTuple, error) {
	return PcapFlowTupleSourceContext(context.Background(), file)
}

// PcapFlowTupleSourceContext works like PcapFlowTupleSource, but stops
// reading, closes the file and closes the returned channel once ctx is
// done. Reading also stops at the end of the file or on the first read
// error.
func PcapFlowTupleSourceContext(ctx context.Context, file string) (<-chan PcapFlowTuple, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	reader, err := newPacketReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	outChan := make(chan PcapFlowTuple, 64)
	go func() {
		defer close(outChan)
		defer f.Close()
		for {
			packet, err := readPacket(reader)
			if err != nil {
				// io.EOF at the end of the file; any other error means the
				// file is truncated or corrupt and cannot be read further.
				return
			}
			ft, ok := flowTupleFromPacket(packet)
			if !ok {
				continue
			}
			select {
			case outChan <- PcapFlowTuple{
				FlowTuple: ft,
				Metadata:  packet.Metadata(),
			}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return outChan, nil
}

func flowTupleFromPacket(packet gopacket.Packet) (FlowTuple, bool) {
	var src, dst net.IP
	ip4Layer := packet.Layer(layers.LayerTypeIPv4)
	if ip4Layer != nil {
		ip, _ := ip4Layer.(*layers.IPv4)
		src, dst = ip.SrcIP, ip.DstIP
	} else {
		ip6Layer := packet.Layer(layers.LayerTypeIPv6)
		if ip6Layer != nil {
			ip, _ := ip6Layer.(*layers.IPv6)
			src, dst = ip.SrcIP, ip.DstIP
		} else {
			// no IP layer found
			return FlowTuple{}, false
		}
	}

	var srcP, dstP uint16
	var proto uint8

	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer != nil {
		tcp, _ := tcpLayer.(*layers.TCP)
		srcP, dstP = uint16(tcp.SrcPort), uint16(tcp.DstPort)
		proto = ProtoTCP
	}
	udpLayer := packet.Layer(layers.LayerTypeUDP)
	if udpLayer != nil {
		udp, _ := udpLayer.(*layers.UDP)
		srcP, dstP = uint16(udp.SrcPort), uint16(udp.DstPort)
		proto = ProtoUDP
	}
	icmp4Layer := packet.Layer(layers.LayerTypeICMPv4)
	if icmp4Layer != nil {
		icmp4, _ := icmp4Layer.(*layers.ICMPv4)
		srcP, dstP = uint16(icmp4.TypeCode.Type()), uint16(icmp4.TypeCode.Code())
		proto = ProtoICMP
	}
	icmp6Layer := packet.Layer(layers.LayerTypeICMPv6)
	if icmp6Layer != nil {
		icmp6, _ := icmp6Layer.(*layers.ICMPv6)
		srcP, dstP = uint16(icmp6.TypeCode.Type()), uint16(icmp6.TypeCode.Code())
		proto = ProtoICMP6
	}
	sctpLayer := packet.Layer(layers.LayerTypeSCTP)
	if sctpLayer != nil {
		sctp, _ := sctpLayer.(*layers.SCTP)
		srcP, dstP = uint16(sctp.SrcPort), uint16(sctp.DstPort)
		proto = ProtoSCTP
	}
	if proto == 0 {
		return FlowTuple{}, false
	}

	return MakeFlowTuple(src, dst, srcP, dstP, proto), true
}
