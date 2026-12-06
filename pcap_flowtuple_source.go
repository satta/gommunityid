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
// Packets of every IP protocol are reported; for protocols other than TCP,
// UDP, SCTP, ICMP and ICMPv6, ports are 0 and not part of the ID. Packets
// without an IP layer, and packets whose transport header cannot be decoded
// (e.g. IP fragments), are skipped.
//
// For encapsulated traffic (IP-in-IP, 6in4, GRE, VXLAN, Geneve, ...), the
// tuple is taken from the innermost IP header and the transport header
// following it, so the ID identifies the tunnelled flow, not the tunnel.
// The Community ID specification leaves encapsulation undefined; this
// matches what Zeek and Suricata report for the inner connection/flow of a
// decapsulated tunnel. Unlike those tools, no separate tuple is emitted
// for the outer tunnel flow.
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

// flowTupleFromPacket extracts the flow tuple from a decoded packet. For
// encapsulated traffic (e.g. IP-in-IP, GRE, VXLAN), the innermost IP header
// and the transport layer following it are used, so addresses and ports
// always belong to the same header. Packets without an IP layer, as well as
// packets of a port-carrying protocol whose transport header could not be
// decoded (e.g. IP fragments), are skipped.
func flowTupleFromPacket(packet gopacket.Packet) (FlowTuple, bool) {
	var (
		src, dst      net.IP
		srcP, dstP    uint16
		proto         uint8
		haveIP        bool
		haveTransport bool
	)
	for _, layer := range packet.Layers() {
		switch l := layer.(type) {
		case *layers.IPv4:
			src, dst, proto = l.SrcIP, l.DstIP, uint8(l.Protocol)
			srcP, dstP, haveIP, haveTransport = 0, 0, true, false
		case *layers.IPv6:
			src, dst, proto = l.SrcIP, l.DstIP, uint8(l.NextHeader)
			if l.HopByHop != nil {
				proto = uint8(l.HopByHop.NextHeader)
			}
			srcP, dstP, haveIP, haveTransport = 0, 0, true, false
		// Skip over IPv6 extension headers (and IPsec AH, which uses the
		// same format) to find the actual upper-layer protocol.
		case *layers.IPv6HopByHop:
			proto = uint8(l.NextHeader)
		case *layers.IPv6Routing:
			proto = uint8(l.NextHeader)
		case *layers.IPv6Destination:
			proto = uint8(l.NextHeader)
		case *layers.IPv6Fragment:
			proto = uint8(l.NextHeader)
		case *layers.IPSecAH:
			proto = uint8(l.NextHeader)
		case *layers.TCP:
			srcP, dstP, proto, haveTransport = uint16(l.SrcPort), uint16(l.DstPort), ProtoTCP, true
		case *layers.UDP:
			srcP, dstP, proto, haveTransport = uint16(l.SrcPort), uint16(l.DstPort), ProtoUDP, true
		case *layers.SCTP:
			srcP, dstP, proto, haveTransport = uint16(l.SrcPort), uint16(l.DstPort), ProtoSCTP, true
		case *layers.ICMPv4:
			srcP, dstP = uint16(l.TypeCode.Type()), uint16(l.TypeCode.Code())
			proto, haveTransport = ProtoICMP, true
		case *layers.ICMPv6:
			srcP, dstP = uint16(l.TypeCode.Type()), uint16(l.TypeCode.Code())
			proto, haveTransport = ProtoICMP6, true
		}
	}
	if !haveIP || (protoHasPorts(proto) && !haveTransport) {
		return FlowTuple{}, false
	}
	return MakeFlowTuple(src, dst, srcP, dstP, proto), true
}
