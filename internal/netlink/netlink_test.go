package netlink

import (
	"syscall"
	"testing"
)

// TestNftChanges checks that a transaction is reported once, by its
// generation, and only if it touched the table.
func TestNftChanges(t *testing.T) {
	msg := func(typ uint16, family byte, name string) syscall.NetlinkMessage {
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: nfnlSubsysNftables<<8 | typ},
			Data: appendAttr([]byte{family, 0, 0, 0}, 1, append([]byte(name), 0))}
	}
	gen := func(g byte) syscall.NetlinkMessage {
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: nfnlSubsysNftables<<8 | nftMsgNewGen},
			Data: appendAttr([]byte{0, 0, 0, 0}, 1, []byte{0, 0, 0, g})}
	}
	match := nftChanges("cfw")
	for i, tc := range []struct {
		m    syscall.NetlinkMessage
		want uint32
	}{
		{msg(0, nfprotoBridge, "cfw"), 0},
		{msg(6, nfprotoBridge, "cfw"), 0},
		{gen(7), 7},
		{gen(8), 0}, // nothing before it
		{msg(6, nfprotoBridge, "other"), 0},
		{msg(6, syscall.AF_INET, "cfw"), 0},
		{gen(9), 0},
		{msg(2, nfprotoBridge, "cfw"), 0},
		{msg(6, syscall.AF_INET, "nat"), 0}, // in the same transaction
		{gen(10), 10},
	} {
		if got := match(tc.m); got != tc.want {
			t.Errorf("message %d: got %d, want %d", i, got, tc.want)
		}
	}
}

func TestParseChain(t *testing.T) {
	be := func(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
	prio := int32(-150)
	b := appendAttr(nil, 4, appendAttr(appendAttr(nil, 1, be(4)), 2, be(uint32(prio))))
	b = appendAttr(appendAttr(b, 5, be(1)), 6, be(2))
	if got, want := parseChain(parseAttrs(b)), (Chain{"postrouting", -150, "accept", 2}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := parseChain(nil); got.Rules == 0 {
		t.Errorf("an empty answer reads as an empty chain: %+v", got)
	}
}

func TestAddrChanges(t *testing.T) {
	msg := func(typ uint16, scope byte, addr ...byte) syscall.NetlinkMessage {
		data := ne.AppendUint32([]byte{syscall.AF_INET, 24, 0, scope}, 2) // ifaddrmsg, index 2
		data = appendAttr(data, syscall.IFA_ADDRESS, addr)
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: typ}, Data: data}
	}
	match := addrChanges()
	for i, tc := range []struct {
		m    syscall.NetlinkMessage
		want bool
	}{
		{msg(syscall.RTM_NEWADDR, 0, 10, 0, 0, 1), true},
		{msg(syscall.RTM_NEWADDR, 0, 10, 0, 0, 1), false}, // lifetimes refreshed
		{msg(syscall.RTM_NEWADDR, 0, 10, 0, 0, 2), true},
		{msg(syscall.RTM_DELADDR, 0, 10, 0, 0, 1), true},
		{msg(syscall.RTM_NEWADDR, 0, 10, 0, 0, 1), true}, // back again
		{msg(syscall.RTM_NEWADDR, syscall.RT_SCOPE_LINK, 169, 254, 0, 1), false},
		{msg(syscall.RTM_NEWADDR, syscall.RT_SCOPE_HOST, 127, 0, 0, 1), false},
		{msg(syscall.RTM_NEWLINK, 0, 10, 0, 0, 3), false},
	} {
		if got := match(tc.m); got != tc.want {
			t.Errorf("message %d: match = %v, want %v", i, got, tc.want)
		}
	}
}
