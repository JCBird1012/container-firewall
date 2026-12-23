// Package netlink has the few rtnetlink and nfnetlink calls cfw needs,
// written against the syscall package.
package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

var ne = binary.NativeEndian

const (
	rtmNewNsid = 88
	rtmGetNsid = 90

	iflaAddress     = 1
	iflaIfname      = 3
	iflaLink        = 5
	iflaMaster      = 10
	iflaLinkinfo    = 18
	iflaInfoKind    = 1
	iflaLinkNetnsid = 37
	iflaTargetNsid  = 46

	netnsaNsid = 1
	netnsaPid  = 2

	nfnlSubsysNftables = 10
	nfnlgrpNftables    = 7
	nfprotoBridge      = 7
	nftMsgGetChain     = 4
	nftMsgGetSet       = 10
	nftMsgNewGen       = 15
	nftMsgGetGen       = 16

	solNetlink   = 270 // not in package syscall
	nlmFDumpIntr = 0x10
)

// errDumpIntr means the kernel's answer may be inconsistent because things
// changed during a dump; asking again fixes it.
var errDumpIntr = errors.New("netlink dump interrupted")

// Link is a network interface.
type Link struct {
	Index     int
	Name      string
	Kind      string // "veth", "bridge", ...
	MAC       net.HardwareAddr
	Master    int // index of the bridge it is attached to, or 0
	Peer      int // IFLA_LINK: for a veth, the peer's index in its namespace
	PeerNetns int // IFLA_LINK_NETNSID, or -1 when the peer is local
}

type attr struct {
	typ  uint16
	data []byte
}

func appendAttr(b []byte, typ uint16, data []byte) []byte {
	l := 4 + len(data)
	b = ne.AppendUint16(b, uint16(l))
	b = ne.AppendUint16(b, typ)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func parseAttrs(b []byte) []attr {
	var out []attr
	for len(b) >= 4 {
		l := int(ne.Uint16(b))
		if l < 4 || l > len(b) {
			break
		}
		out = append(out, attr{ne.Uint16(b[2:]) & 0x3fff, b[4:l]})
		b = b[min((l+3)&^3, len(b)):]
	}
	return out
}

func i32(v int32) []byte { return ne.AppendUint32(nil, uint32(v)) }

// request sends one netlink request and returns the payloads of the replies.
func request(proto int, typ, flags uint16, body []byte) ([][]byte, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, os.NewSyscallError("bind", err)
	}
	msg := ne.AppendUint32(nil, uint32(16+len(body)))
	msg = ne.AppendUint16(msg, typ)
	msg = ne.AppendUint16(msg, flags|syscall.NLM_F_REQUEST)
	msg = ne.AppendUint32(msg, 1)
	msg = ne.AppendUint32(msg, 0)
	msg = append(msg, body...)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, os.NewSyscallError("sendto", err)
	}
	var out [][]byte
	intr := false
	buf := make([]byte, 1<<16)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, os.NewSyscallError("recvfrom", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Flags&nlmFDumpIntr != 0 {
				intr = true
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				if intr {
					return nil, errDumpIntr
				}
				return out, nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, errors.New("netlink: short error")
				}
				if e := -int32(ne.Uint32(m.Data)); e != 0 {
					return nil, syscall.Errno(e)
				}
				return out, nil // ACK
			}
			// m.Data points into buf, which the next read overwrites.
			out = append(out, append([]byte(nil), m.Data...))
			if m.Header.Flags&syscall.NLM_F_MULTI == 0 {
				return out, nil
			}
		}
	}
}

// Links lists interfaces. With nsid >= 0 it lists the namespace that the
// host knows by that ID instead of the host's own.
func Links(nsid int) ([]Link, error) {
	body := make([]byte, syscall.SizeofIfInfomsg)
	if nsid >= 0 {
		body = appendAttr(body, iflaTargetNsid, i32(int32(nsid)))
	}
	msgs, err := request(syscall.NETLINK_ROUTE, syscall.RTM_GETLINK, syscall.NLM_F_DUMP, body)
	for try := 0; errors.Is(err, errDumpIntr) && try < 5; try++ {
		msgs, err = request(syscall.NETLINK_ROUTE, syscall.RTM_GETLINK, syscall.NLM_F_DUMP, body)
	}
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	var links []Link
	for _, m := range msgs {
		if l, ok := parseLink(m); ok {
			links = append(links, l)
		}
	}
	return links, nil
}

func parseLink(m []byte) (Link, bool) {
	if len(m) < syscall.SizeofIfInfomsg {
		return Link{}, false
	}
	l := Link{Index: int(int32(ne.Uint32(m[4:]))), PeerNetns: -1}
	for _, a := range parseAttrs(m[syscall.SizeofIfInfomsg:]) {
		switch a.typ {
		case iflaIfname:
			l.Name = cstr(a.data)
		case iflaAddress:
			l.MAC = net.HardwareAddr(append([]byte(nil), a.data...))
		case iflaMaster:
			l.Master = int(ne.Uint32(a.data))
		case iflaLink:
			l.Peer = int(ne.Uint32(a.data))
		case iflaLinkNetnsid:
			l.PeerNetns = int(int32(ne.Uint32(a.data)))
		case iflaLinkinfo:
			for _, b := range parseAttrs(a.data) {
				if b.typ == iflaInfoKind {
					l.Kind = cstr(b.data)
				}
			}
		}
	}
	return l, true
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// NsidOfPid returns the ID under which the host knows the network namespace
// of process pid, assigning one if needed. Needs only CAP_NET_ADMIN.
func NsidOfPid(pid int) (int, error) {
	get := func() (int, error) {
		body := appendAttr(make([]byte, 4), netnsaPid, ne.AppendUint32(nil, uint32(pid)))
		msgs, err := request(syscall.NETLINK_ROUTE, rtmGetNsid, 0, body)
		if err != nil {
			return -1, err
		}
		for _, m := range msgs {
			for _, a := range parseAttrs(m[min(4, len(m)):]) {
				if a.typ == netnsaNsid && len(a.data) >= 4 {
					return int(int32(ne.Uint32(a.data))), nil
				}
			}
		}
		return -1, errors.New("no nsid in reply")
	}
	id, err := get()
	if err == nil && id < 0 {
		body := appendAttr(make([]byte, 4), netnsaPid, ne.AppendUint32(nil, uint32(pid)))
		body = appendAttr(body, netnsaNsid, i32(-1))
		if _, err = request(syscall.NETLINK_ROUTE, rtmNewNsid, syscall.NLM_F_ACK, body); err == nil {
			id, err = get()
		}
	}
	if err == nil && id < 0 {
		err = errors.New("namespace has no ID")
	}
	if err != nil {
		return -1, fmt.Errorf("netns id of pid %d: %w", pid, err)
	}
	return id, nil
}

// Chain is a bridge-family nftables base chain.
type Chain struct {
	Hook   string
	Prio   int
	Policy string
	Rules  int
}

// nftGet asks for one object of a bridge-family nftables table, whose name
// goes in attribute nameAttr, and returns the attributes of the answer.
func nftGet(msg uint16, table string, nameAttr uint16, name string) ([]attr, error) {
	body := appendAttr([]byte{nfprotoBridge, 0, 0, 0}, 1, append([]byte(table), 0)) // after struct nfgenmsg
	body = appendAttr(body, nameAttr, append([]byte(name), 0))
	msgs, err := request(syscall.NETLINK_NETFILTER, nfnlSubsysNftables<<8|msg, 0, body)
	if err != nil {
		return nil, err
	}
	if len(msgs) == 0 || len(msgs[0]) < 4 {
		return nil, errors.New("netlink: no answer from nftables")
	}
	return parseAttrs(msgs[0][4:]), nil
}

// NftChain reads a base chain. The nft tool reads every rule of every table
// to list a single chain, so this is far cheaper.
func NftChain(table, name string) (Chain, error) {
	as, err := nftGet(nftMsgGetChain, table, 3, name) // NFTA_CHAIN_NAME
	if err != nil {
		return Chain{}, fmt.Errorf("read chain %s: %w", name, err)
	}
	return parseChain(as), nil
}

func parseChain(as []attr) Chain {
	c := Chain{Rules: -1}
	for _, a := range as {
		switch a.typ {
		case 4: // NFTA_CHAIN_HOOK
			for _, h := range parseAttrs(a.data) {
				switch v := be32(h.data); h.typ {
				case 1: // NFTA_HOOK_HOOKNUM
					if hooks := []string{"prerouting", "input", "forward", "output", "postrouting"}; int(v) < len(hooks) {
						c.Hook = hooks[v]
					}
				case 2: // NFTA_HOOK_PRIORITY
					c.Prio = int(int32(v))
				}
			}
		case 5: // NFTA_CHAIN_POLICY
			if c.Policy = "drop"; be32(a.data) == 1 { // NF_ACCEPT
				c.Policy = "accept"
			}
		case 6: // NFTA_CHAIN_USE: its rules, since nothing can jump to a base chain
			c.Rules = int(be32(a.data))
		}
	}
	return c
}

// NftSet fails if the table has no set or map with this name.
func NftSet(table, name string) error {
	if _, err := nftGet(nftMsgGetSet, table, 2, name); err != nil { // NFTA_SET_NAME
		return fmt.Errorf("read set %s: %w", name, err)
	}
	return nil
}

// NftGeneration returns the number of the last change to nftables, of any
// table. It is never 0.
func NftGeneration() (uint32, error) {
	msgs, err := request(syscall.NETLINK_NETFILTER, nfnlSubsysNftables<<8|nftMsgGetGen, 0, make([]byte, 4))
	if err != nil {
		return 0, fmt.Errorf("read the nftables generation: %w", err)
	}
	for _, m := range msgs {
		if g := genID(m); g != 0 {
			return g, nil
		}
	}
	return 0, errors.New("no nftables generation in reply")
}

func genID(m []byte) uint32 {
	for _, a := range parseAttrs(m[min(4, len(m)):]) {
		if a.typ == 1 { // NFTA_GEN_ID
			return be32(a.data)
		}
	}
	return 0
}

func be32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

// WatchNftables calls changed whenever a bridge-family table named table
// changes, with the change's generation, and when notifications were lost,
// with 0. It blocks; it returns only if the socket fails.
func WatchNftables(table string, changed func(gen uint32)) error {
	match, gen := nftChanges(table), uint32(0)
	return watch(syscall.NETLINK_NETFILTER, []int{nfnlgrpNftables}, func() {
		changed(gen)
		gen = 0
	}, func(m syscall.NetlinkMessage) bool {
		gen = match(m)
		return gen != 0
	})
}

// nftChanges returns WatchNftables' match. The kernel announces everything a
// transaction changed, and then its generation: that is returned if any of it
// was in the table, and otherwise 0.
func nftChanges(table string) func(syscall.NetlinkMessage) uint32 {
	hit := false
	return func(m syscall.NetlinkMessage) uint32 {
		t := m.Header.Type
		if t>>8 != nfnlSubsysNftables || len(m.Data) < 4 {
			return 0
		}
		if t&0xff == nftMsgNewGen {
			was := hit
			hit = false
			if was {
				return genID(m.Data)
			}
			return 0
		}
		if hit || m.Data[0] != nfprotoBridge {
			return 0
		}
		for _, a := range parseAttrs(m.Data[4:]) {
			if a.typ == 1 && cstr(a.data) == table {
				hit = true
			}
		}
		return 0
	}
}

// WatchBridges calls changed whenever a bridge appears or disappears, and
// when notifications were lost. It blocks; it returns only if the socket
// fails.
func WatchBridges(changed func()) error {
	seen := map[int]bool{}
	if links, err := Links(-1); err == nil {
		for _, l := range links {
			if l.Kind == "bridge" {
				seen[l.Index] = true
			}
		}
	}
	return watch(syscall.NETLINK_ROUTE, []int{syscall.RTNLGRP_LINK}, changed, func(m syscall.NetlinkMessage) bool {
		t := m.Header.Type
		if t != syscall.RTM_NEWLINK && t != syscall.RTM_DELLINK {
			return false
		}
		l, ok := parseLink(m.Data)
		if !ok || l.Kind != "bridge" {
			return false
		}
		if t == syscall.RTM_DELLINK {
			delete(seen, l.Index)
			return true
		}
		if seen[l.Index] {
			return false
		}
		seen[l.Index] = true
		return true
	})
}

// WatchAddrs calls changed whenever a host address is added or removed,
// leaving out loopback and link-local ones (every new veth gets one), and
// when notifications were lost. It blocks; it returns only if the socket
// fails.
func WatchAddrs(changed func()) error {
	return watch(syscall.NETLINK_ROUTE, []int{syscall.RTNLGRP_IPV4_IFADDR, syscall.RTNLGRP_IPV6_IFADDR}, changed, addrChanges())
}

// addrChanges returns WatchAddrs' match. The kernel announces an address
// again whenever its lifetimes are refreshed, such as on every router
// advertisement, so only addresses it hasn't seen yet count as added.
func addrChanges() func(syscall.NetlinkMessage) bool {
	seen := map[string]bool{}
	return func(m syscall.NetlinkMessage) bool {
		t := m.Header.Type
		// struct ifaddrmsg: family, prefixlen, flags, scope, index (4 bytes).
		if (t != syscall.RTM_NEWADDR && t != syscall.RTM_DELADDR) || len(m.Data) < 8 ||
			m.Data[3] == syscall.RT_SCOPE_LINK || m.Data[3] == syscall.RT_SCOPE_HOST {
			return false
		}
		key := string(m.Data[1:2]) + string(m.Data[4:8]) // prefixlen, index
		for _, a := range parseAttrs(m.Data[8:]) {
			if a.typ == syscall.IFA_ADDRESS || a.typ == syscall.IFA_LOCAL {
				key += string(a.data)
			}
		}
		if t == syscall.RTM_DELADDR {
			delete(seen, key)
			return true
		}
		if seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
}

// watch joins netlink multicast groups and calls changed for every message
// that match accepts, and when messages were lost.
func watch(proto int, groups []int, changed func(), match func(syscall.NetlinkMessage) bool) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer syscall.Close(fd)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, 4<<20)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return os.NewSyscallError("bind", err)
	}
	for _, g := range groups {
		if err := syscall.SetsockoptInt(fd, solNetlink, syscall.NETLINK_ADD_MEMBERSHIP, g); err != nil {
			return os.NewSyscallError("join netlink group", err)
		}
	}
	buf := make([]byte, 1<<16)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err == syscall.ENOBUFS {
			changed() // lost notifications: assume the worst
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return os.NewSyscallError("recvfrom", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			changed()
			continue
		}
		for _, m := range msgs {
			if match(m) {
				changed()
				break
			}
		}
	}
}
