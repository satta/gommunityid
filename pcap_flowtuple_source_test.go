package gommunityid

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serializePacket builds an Ethernet frame from the given layers.
func serializePacket(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 6},
		EthernetType: layers.EthernetTypeIPv4,
	}
	if len(ls) > 0 {
		if _, ok := ls[0].(*layers.IPv6); ok {
			eth.EthernetType = layers.EthernetTypeIPv6
		}
	}
	require.NoError(t, gopacket.SerializeLayers(buf, opts, append([]gopacket.SerializableLayer{eth}, ls...)...))
	return buf.Bytes()
}

// writePcap writes the given Ethernet frames to a temporary pcap file and
// returns its path.
func writePcap(t *testing.T, frames [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()
	w := pcapgo.NewWriter(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		ci := gopacket.CaptureInfo{
			Timestamp:     time.Unix(int64(1600000000+i), 0),
			CaptureLength: len(frame),
			Length:        len(frame),
		}
		require.NoError(t, w.WritePacket(ci, frame))
	}
	return path
}

// convertToPcapng rewrites a pcap file as pcapng and returns the new path.
func convertToPcapng(t *testing.T, pcapFile string) string {
	t.Helper()
	in, err := os.Open(pcapFile)
	require.NoError(t, err)
	defer in.Close()
	r, err := pcapgo.NewReader(in)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), filepath.Base(pcapFile)+"ng")
	out, err := os.Create(path)
	require.NoError(t, err)
	defer out.Close()
	w, err := pcapgo.NewNgWriter(out, r.LinkType())
	require.NoError(t, err)
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			break
		}
		require.NoError(t, w.WritePacket(ci, data))
	}
	require.NoError(t, w.Flush())
	return path
}

func udpFrame(t *testing.T, sport, dport uint16) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 2},
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	return serializePacket(t, ip, udp, gopacket.Payload([]byte("x")))
}

func countFlowTuples(t *testing.T, file string) int {
	t.Helper()
	ftChan, err := PcapFlowTupleSource(file)
	require.NoError(t, err)
	i := 0
	for range ftChan {
		i++
	}
	return i
}

func TestPcapFlowTupleSource(t *testing.T) {
	testfiles, err := filepath.Glob("testdata/*.pcap")
	require.NoError(t, err)
	require.NotEmpty(t, testfiles)
	for _, testfile := range testfiles {
		n := countFlowTuples(t, testfile)
		t.Logf("read %s with %d packets", testfile, n)
		assert.Greater(t, n, 0, testfile)
	}
}

func TestPcapFlowTupleSourcePcapng(t *testing.T) {
	testfiles, err := filepath.Glob("testdata/*.pcap")
	require.NoError(t, err)
	cid := CommunityIDv1{}
	for _, testfile := range testfiles {
		var fromPcap []string
		ftChan, err := PcapFlowTupleSource(testfile)
		require.NoError(t, err)
		for ft := range ftChan {
			fromPcap = append(fromPcap, cid.CalcBase64(ft.FlowTuple))
		}

		var fromPcapng []string
		ftChan, err = PcapFlowTupleSource(convertToPcapng(t, testfile))
		require.NoError(t, err)
		for ft := range ftChan {
			fromPcapng = append(fromPcapng, cid.CalcBase64(ft.FlowTuple))
		}

		assert.NotEmpty(t, fromPcapng, testfile)
		assert.Equal(t, fromPcap, fromPcapng, testfile)
	}
}

func TestPcapFlowTupleSourceMissingFile(t *testing.T) {
	_, err := PcapFlowTupleSource("testdata/does-not-exist.pcap")
	assert.Error(t, err)
}

func TestPcapFlowTupleSourceNotAPcap(t *testing.T) {
	_, err := PcapFlowTupleSource("communityid.go")
	assert.Error(t, err)
}

func TestPcapFlowTupleSourceContextCancel(t *testing.T) {
	const nPackets = 2000
	frames := make([][]byte, nPackets)
	for i := range frames {
		frames[i] = udpFrame(t, uint16(1024+i), 53)
	}
	file := writePcap(t, frames)
	require.Equal(t, nPackets, countFlowTuples(t, file))

	ctx, cancel := context.WithCancel(context.Background())
	ftChan, err := PcapFlowTupleSourceContext(ctx, file)
	require.NoError(t, err)
	<-ftChan
	cancel()

	// After cancellation the channel must be closed after at most the
	// buffered items, without reading the rest of the file.
	received := 0
	timeout := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-ftChan:
			if !ok {
				assert.Less(t, received, nPackets/2)
				return
			}
			received++
		case <-timeout:
			t.Fatal("channel not closed after context cancellation")
		}
	}
}
