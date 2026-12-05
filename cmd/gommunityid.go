package main

import (
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"strconv"

	"github.com/satta/gommunityid"
)

// seedFromFlag validates a seed value given on the command line. Seeds are
// 16-bit values; larger values would otherwise silently wrap around.
func seedFromFlag(seed uint) uint16 {
	if seed > math.MaxUint16 {
		log.Fatalf("seed must be between 0 and %d, got %d", math.MaxUint16, seed)
	}
	return uint16(seed)
}

func main() {
	pcapCmd := flag.NewFlagSet("pcap", flag.ExitOnError)
	pcapVersion := pcapCmd.Uint("version", 1, "Community ID version")
	pcapSeed := pcapCmd.Uint("seed", 0, "seed value (default 0)")

	tupleCmd := flag.NewFlagSet("tuple", flag.ExitOnError)
	tupleVersion := tupleCmd.Uint("version", 1, "Community ID version")
	tupleSeed := tupleCmd.Uint("seed", 0, "seed value (default 0)")

	if len(os.Args) < 2 {
		fmt.Println("Usage: gommunityid <pcap|tuple> ...")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "pcap":
		pcapCmd.Parse(os.Args[2:])
		if len(pcapCmd.Args()) == 0 {
			fmt.Println("Usage: gommunityid pcap [options] <pcap-or-pcapng-file>")
			pcapCmd.PrintDefaults()
			os.Exit(1)
		}
		ftChan, err := gommunityid.PcapFlowTupleSource(pcapCmd.Args()[0])
		if err != nil {
			log.Fatal(err)
		}
		cid, err := gommunityid.GetCommunityIDByVersion(*pcapVersion, seedFromFlag(*pcapSeed))
		if err != nil {
			log.Fatal(err)
		}
		for ft := range ftChan {
			communityid := cid.CalcBase64(ft.FlowTuple)
			fmt.Printf("%d%s | %s | %s %s %d %d %d\n",
				ft.Metadata.Timestamp.Unix(),
				ft.Metadata.Timestamp.Format(".000000"),
				communityid,
				ft.FlowTuple.Srcip, ft.FlowTuple.Dstip,
				ft.FlowTuple.Proto,
				ft.FlowTuple.Srcport, ft.FlowTuple.Dstport)
		}
	case "tuple":
		tupleCmd.Parse(os.Args[2:])
		if len(tupleCmd.Args()) != 5 {
			fmt.Println("Usage: gommunityid tuple [options] <proto> <srcip> <dstip> <srcport> <dstport>")
			tupleCmd.PrintDefaults()
			os.Exit(1)
		}
		cid, err := gommunityid.GetCommunityIDByVersion(*tupleVersion, seedFromFlag(*tupleSeed))
		if err != nil {
			log.Fatal(err)
		}
		srcip := net.ParseIP(tupleCmd.Args()[1])
		if srcip == nil {
			log.Fatalf("%s is not a valid IP address", tupleCmd.Args()[1])
		}
		dstip := net.ParseIP(tupleCmd.Args()[2])
		if dstip == nil {
			log.Fatalf("%s is not a valid IP address", tupleCmd.Args()[2])
		}
		srcport, err := strconv.ParseUint(tupleCmd.Args()[3], 10, 16)
		if err != nil {
			log.Fatal(err)
		}
		dstport, err := strconv.ParseUint(tupleCmd.Args()[4], 10, 16)
		if err != nil {
			log.Fatal(err)
		}
		proto, err := strconv.ParseUint(tupleCmd.Args()[0], 10, 8)
		if err != nil {
			log.Fatal(err)
		}
		if (proto == gommunityid.ProtoICMP || proto == gommunityid.ProtoICMP6) &&
			(srcport > math.MaxUint8 || dstport > math.MaxUint8) {
			log.Fatalf("ICMP type and code must be between 0 and %d", math.MaxUint8)
		}
		ft := gommunityid.MakeFlowTuple(srcip, dstip, uint16(srcport), uint16(dstport), uint8(proto))
		communityid := cid.CalcBase64(ft)
		fmt.Printf("%s\n", communityid)
	default:
		fmt.Println("expected 'pcap' or 'tuple' subcommands")
		os.Exit(1)
	}
}
