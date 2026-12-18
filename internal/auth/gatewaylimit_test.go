package auth

import (
	"strconv"
	"testing"
	"time"
)

func TestGatewayLimiterKeys(t *testing.T) {
	t.Parallel()
	g := NewGatewayLimiter()
	now := start
	for range pairMaxFailures - 1 {
		g.FailKey("192.0.2.1", "SHA256:a", now)
	}
	if g.KeyWait("192.0.2.1", "SHA256:a", now) != 0 {
		t.Fatal("blocked before 5 failures")
	}
	g.FailKey("192.0.2.1", "SHA256:a", now)
	if w := g.KeyWait("192.0.2.1", "SHA256:a", now); w != pairFirstBlock {
		t.Errorf("first block = %v", w)
	}
	// Another key, or the same key from another address, isn't blocked,
	// and failed keys alone don't block the address.
	if g.KeyWait("192.0.2.1", "SHA256:b", now) != 0 || g.KeyWait("192.0.2.2", "SHA256:a", now) != 0 ||
		g.AddrWait("192.0.2.1", "192.0.2.0/24", now) != 0 {
		t.Error("the block spread")
	}
	// Further strikes double the block.
	now = now.Add(pairFirstBlock)
	for range pairMaxFailures {
		g.FailKey("192.0.2.1", "SHA256:a", now)
	}
	if w := g.KeyWait("192.0.2.1", "SHA256:a", now); w != 2*pairFirstBlock {
		t.Errorf("second block = %v", w)
	}
}

func TestGatewayLimiterAddress(t *testing.T) {
	t.Parallel()
	g := NewGatewayLimiter()
	now := start
	// 30 failures across failed connections and timeouts hold the
	// address back; failed keys don't count on their own.
	for i := range ipMaxFailures {
		g.FailKey("192.0.2.1", "SHA256:"+strconv.Itoa(i), now)
	}
	for i := range ipMaxFailures / 2 {
		g.FailConn("192.0.2.1", now)
		if i < ipMaxFailures/2-1 {
			g.Stall("192.0.2.1", "192.0.2.0/24", now)
		}
	}
	if g.AddrWait("192.0.2.1", "192.0.2.0/24", now) != 0 {
		t.Fatal("blocked before 30 failures")
	}
	g.Stall("192.0.2.1", "192.0.2.0/24", now)
	if w := g.AddrWait("192.0.2.1", "192.0.2.0/24", now); w != ipBlock {
		t.Errorf("address block = %v", w)
	}
	if g.AddrWait("192.0.2.2", "192.0.2.0/24", now) != 0 {
		t.Error("the network was blocked")
	}
	// Pruning keeps entries until their block and window end.
	g.AddrWait("192.0.2.1", "192.0.2.0/24", now.Add(limiterPruneTick))
	if g.AddrWait("192.0.2.1", "192.0.2.0/24", now.Add(time.Minute)) == 0 {
		t.Error("the block was pruned")
	}
	if g.AddrWait("192.0.2.1", "192.0.2.0/24", now.Add(2*limitWindow)) != 0 {
		t.Error("the block didn't end")
	}
}

func TestGatewayLimiterNetwork(t *testing.T) {
	t.Parallel()
	g := newGatewayLimiter(4)
	now := start
	// A /48 rotating through its /64s is held back by its timeouts.
	for i := range netMaxStalls {
		g.Stall("2001:db8:1:"+strconv.Itoa(i)+"::/64", "2001:db8:1::/48", now)
	}
	if w := g.AddrWait("2001:db8:1:ffff::/64", "2001:db8:1::/48", now); w != ipBlock {
		t.Errorf("network block = %v", w)
	}
	if g.AddrWait("2001:db8:2::/64", "2001:db8:2::/48", now) != 0 {
		t.Error("another network was blocked")
	}
	// Without a network (IPv4), only the addresses count.
	for i := range netMaxStalls {
		g.Stall("192.0.2."+strconv.Itoa(i), "", now)
	}
	if g.AddrWait("192.0.2.200", "", now) != 0 {
		t.Error("an IPv4 network was blocked")
	}
}
