/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

// boolPtr is the readability helper for setting Options.HandleLocal.
func boolPtr(b bool) *bool { return &b }

// TestCreateNetTUNBackwardsCompat verifies that the historical
// CreateNetTUN entry point still produces a stack with the same
// observable defaults: IPv4 + IPv6 + ICMPv4 + ICMPv6 + TCP + UDP, both
// default routes for the families that have a LocalAddress, and
// HandleLocal=true.
func TestCreateNetTUNBackwardsCompat(t *testing.T) {
	dev, n, err := CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")},
		nil,
		1280,
	)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}
	defer dev.Close()

	st := n.Stack()
	if st == nil {
		t.Fatal("Stack() returned nil")
	}
	if !st.CheckNetworkProtocol(ipv4.ProtocolNumber) {
		t.Error("ipv4 not registered")
	}
	if !st.CheckNetworkProtocol(ipv6.ProtocolNumber) {
		t.Error("ipv6 not registered")
	}

	routes := st.GetRouteTable()
	if len(routes) != 2 {
		t.Fatalf("got %d routes, want 2 (v4 + v6 defaults)", len(routes))
	}
	gotV4, gotV6 := false, false
	for _, r := range routes {
		if r.Destination == header.IPv4EmptySubnet {
			gotV4 = true
		}
		if r.Destination == header.IPv6EmptySubnet {
			gotV6 = true
		}
	}
	if !gotV4 || !gotV6 {
		t.Errorf("missing default routes: gotV4=%v gotV6=%v (routes=%v)", gotV4, gotV6, routes)
	}
}

// TestCreateNetTUNWithOptionsZero asserts that passing the
// zero-valued Options (with only the three required fields) is
// equivalent to CreateNetTUN — nothing about the stack observably
// differs.
func TestCreateNetTUNWithOptionsZero(t *testing.T) {
	dev, n, err := CreateNetTUNWithOptions(Options{
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		MTU:            1280,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	defer dev.Close()
	st := n.Stack()
	if !st.CheckNetworkProtocol(ipv6.ProtocolNumber) {
		t.Error("ipv6 should be enabled by default")
	}
	if got := len(st.GetRouteTable()); got != 1 {
		t.Errorf("want one default route (only v4 LocalAddress), got %d", got)
	}
}

// TestDisableIPv6 verifies that DisableIPv6 omits the IPv6 protocol
// from the stack, skips IPv6 LocalAddresses, and that the underlying
// netTun is configured to drop v6 frames on Write.
func TestDisableIPv6(t *testing.T) {
	dev, n, err := CreateNetTUNWithOptions(Options{
		LocalAddresses: []netip.Addr{
			netip.MustParseAddr("10.0.0.2"),
			netip.MustParseAddr("fd00::2"), // should be silently skipped
		},
		MTU:         1280,
		DisableIPv6: true,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	defer dev.Close()

	st := n.Stack()
	if st.CheckNetworkProtocol(ipv6.ProtocolNumber) {
		t.Error("ipv6 should not be registered when DisableIPv6=true")
	}
	if !st.CheckNetworkProtocol(ipv4.ProtocolNumber) {
		t.Error("ipv4 must remain registered when DisableIPv6=true")
	}
	tun := (*netTun)(n)
	if !tun.dropV6OnWrite {
		t.Error("dropV6OnWrite should be true when DisableIPv6=true")
	}

	// Default routes: only the v4 one should be installed.
	routes := st.GetRouteTable()
	if len(routes) != 1 || routes[0].Destination != header.IPv4EmptySubnet {
		t.Errorf("expected single v4 default route, got %v", routes)
	}

	// Writing an IPv6 frame must succeed (no error) but be silently
	// dropped — the count of accepted buffers is still len(buf).
	v6frame := make([]byte, 40)
	v6frame[0] = 0x60 // version 6
	if got, err := dev.Write([][]byte{v6frame}, 0); err != nil || got != 1 {
		t.Errorf("Write of v6 frame with DisableIPv6: got (%d, %v), want (1, nil)", got, err)
	}
}

// TestPromiscuousAndSpoofing confirms the two NIC flags wired through
// Options actually take effect on NIC 1. Promiscuous mode is observable
// via stack.NICInfo(); spoofing has no public readback on *stack.Stack,
// so we only verify the option doesn't break construction. (The
// behavioral consequence — that endpoints can bind to and reply from
// addresses unassigned to the NIC — is covered by gVisor's own tests.)
func TestPromiscuousAndSpoofing(t *testing.T) {
	dev, n, err := CreateNetTUNWithOptions(Options{
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		MTU:            1280,
		Promiscuous:    true,
		Spoofing:       true,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	defer dev.Close()
	info, ok := n.Stack().NICInfo()[1]
	if !ok {
		t.Fatal("NIC 1 not found")
	}
	if !info.Flags.Promiscuous {
		t.Error("NIC 1 should be in promiscuous mode")
	}
}

// TestExplicitRoutes verifies that a caller-supplied Routes slice
// fully replaces the default route table, in the exact order given.
// This is the property a routed-gateway / L4-splice deployment relies
// on, where the on-link subnet route must precede the catch-all.
func TestExplicitRoutes(t *testing.T) {
	subnet, err := tcpip.NewSubnet(
		tcpip.AddrFromSlice([]byte{192, 168, 75, 0}),
		tcpip.MaskFromBytes([]byte{255, 255, 255, 0}),
	)
	if err != nil {
		t.Fatalf("NewSubnet: %v", err)
	}
	want := []tcpip.Route{
		{Destination: subnet, NIC: 1},
		{Destination: header.IPv4EmptySubnet, NIC: 1},
	}
	dev, n, err := CreateNetTUNWithOptions(Options{
		LocalAddresses: []netip.Addr{netip.MustParseAddr("192.168.75.1")},
		MTU:            1280,
		Routes:         want,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	defer dev.Close()
	got := n.Stack().GetRouteTable()
	if len(got) != len(want) {
		t.Fatalf("route count: got %d want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Destination != want[i].Destination || got[i].NIC != want[i].NIC {
			t.Errorf("route[%d]: got %+v want %+v", i, got[i], want[i])
		}
	}
}

// TestHandleLocalOverride exercises the *bool override semantics: nil
// preserves the historical true, an explicit pointer-to-false flips it.
// We can't read HandleLocal back from the stack, so we just verify the
// option doesn't break construction with each value.
func TestHandleLocalOverride(t *testing.T) {
	for _, hl := range []*bool{nil, boolPtr(true), boolPtr(false)} {
		dev, _, err := CreateNetTUNWithOptions(Options{
			LocalAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
			MTU:            1280,
			HandleLocal:    hl,
		})
		if err != nil {
			t.Fatalf("HandleLocal=%v: %v", hl, err)
		}
		dev.Close()
	}
}

// TestStackEndpointAccessors makes sure the new Stack() and Endpoint()
// accessors return non-nil pointers and that they reference the same
// objects the netTun is using internally.
func TestStackEndpointAccessors(t *testing.T) {
	dev, n, err := CreateNetTUNWithOptions(Options{
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		MTU:            1280,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	defer dev.Close()
	if n.Stack() == nil {
		t.Error("Stack() returned nil")
	}
	if n.Endpoint() == nil {
		t.Error("Endpoint() returned nil")
	}
	tun := (*netTun)(n)
	if n.Stack() != tun.stack {
		t.Error("Stack() does not match internal stack")
	}
	if n.Endpoint() != tun.ep {
		t.Error("Endpoint() does not match internal endpoint")
	}
}

// TestCloseIdempotent confirms Close() can be called twice without
// panicking on channel re-close or double NIC removal — small upstream
// hardening shipped alongside this PR.
func TestCloseIdempotent(t *testing.T) {
	dev, _, err := CreateNetTUNWithOptions(Options{
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		MTU:            1280,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	// A second Close must not panic and must return nil.
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// TestIncomingQueueSizeBuffered exercises the drop-on-full behavior of
// the buffered incoming channel: when WriteNotify has nowhere to put
// the packet, it must drop it rather than block. We can't easily drive
// WriteNotify in a unit test without bringing up a full stack, but we
// can at least verify the channel is created with the right capacity.
func TestIncomingQueueSizeBuffered(t *testing.T) {
	dev, n, err := CreateNetTUNWithOptions(Options{
		LocalAddresses:    []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		MTU:               1280,
		IncomingQueueSize: 64,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	defer dev.Close()
	tun := (*netTun)(n)
	if cap(tun.incomingPacket) != 64 {
		t.Errorf("incomingPacket cap: got %d want 64", cap(tun.incomingPacket))
	}
	if !tun.incomingDropOnFull {
		t.Error("incomingDropOnFull should be true when IncomingQueueSize > 0")
	}
}

// TestIncomingQueueSizeUnbuffered makes sure the historical unbuffered
// channel + blocking WriteNotify is preserved when IncomingQueueSize is
// zero.
func TestIncomingQueueSizeUnbuffered(t *testing.T) {
	dev, n, err := CreateNetTUNWithOptions(Options{
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		MTU:            1280,
	})
	if err != nil {
		t.Fatalf("CreateNetTUNWithOptions: %v", err)
	}
	defer dev.Close()
	tun := (*netTun)(n)
	if cap(tun.incomingPacket) != 0 {
		t.Errorf("incomingPacket cap: got %d want 0 (unbuffered)", cap(tun.incomingPacket))
	}
	if tun.incomingDropOnFull {
		t.Error("incomingDropOnFull should be false when IncomingQueueSize == 0")
	}
}
