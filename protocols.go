package gommunityid

// Define protocol number constants.
const (
	ProtoICMP  = 1
	ProtoTCP   = 6
	ProtoUDP   = 17
	ProtoICMP6 = 58
	ProtoSCTP  = 132
)

// protoHasPorts returns true if the given IP protocol carries port numbers
// (or, for ICMP/ICMPv6, port equivalents) that are part of the community
// ID. For all other protocols, only addresses and protocol are hashed.
func protoHasPorts(proto uint8) bool {
	switch proto {
	case ProtoICMP, ProtoTCP, ProtoUDP, ProtoICMP6, ProtoSCTP:
		return true
	}
	return false
}
