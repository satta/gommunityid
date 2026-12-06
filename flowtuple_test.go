package gommunityid

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFlowTupleOrder(t *testing.T) {
	tpl := FlowTuple{
		Srcip:   net.IPv4(1, 2, 3, 4),
		Dstip:   net.IPv4(4, 5, 6, 7),
		Srcport: 1,
		Dstport: 2,
	}
	assert.True(t, tpl.IsOrdered())

	tpl2 := FlowTuple{
		Dstip:   net.IPv4(1, 2, 3, 4),
		Srcip:   net.IPv4(4, 5, 6, 7),
		Srcport: 2,
		Dstport: 1,
	}
	assert.True(t, !tpl2.IsOrdered())

	tplInOrder := tpl2.InOrder()
	assert.Equal(t, tpl, tplInOrder)
	assert.True(t, tplInOrder.IsOrdered())

	tplWasInOrder := tpl.InOrder()
	assert.Equal(t, tpl, tplWasInOrder)
}

func TestFlowTupleOrderMixedIPv4Representations(t *testing.T) {
	a4 := net.IP{10, 0, 0, 1}
	b4 := net.IP{10, 0, 0, 2}
	a16 := net.ParseIP("10.0.0.1")
	b16 := net.ParseIP("10.0.0.2")
	assert.Len(t, a16, net.IPv6len)

	cid := CommunityIDv1{}
	expected := cid.CalcBase64(MakeFlowTupleTCP(a4, b4, 1234, 80))
	for _, ft := range []FlowTuple{
		MakeFlowTupleTCP(a16, b16, 1234, 80),
		MakeFlowTupleTCP(a4, b16, 1234, 80),
		MakeFlowTupleTCP(a16, b4, 1234, 80),
		MakeFlowTupleTCP(b16, a4, 80, 1234),
		MakeFlowTupleTCP(b4, a16, 80, 1234),
	} {
		assert.Equal(t, expected, cid.CalcBase64(ft), "%v", ft)
	}

	assert.True(t, MakeFlowTupleTCP(a4, b16, 1234, 80).IsOrdered())
	assert.False(t, MakeFlowTupleTCP(b16, a4, 80, 1234).IsOrdered())
}
