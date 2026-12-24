// Package nft renders cfw's bridge table as nft text, applies it with the
// nft tool, and checks what the kernel holds against what was intended.
package nft

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/JCBird1012/container-firewall/internal/rules"
)

// Table identity and placement. Priority -150 runs after bridge conntrack
// (-200) and before br_netfilter (0), so chains see the addresses a container
// actually sends to, before Docker's NAT (gate test, questions 1 and 2).
const (
	Family   = "bridge"
	Table    = "cfw"
	Priority = -150
)

// Path of the nft tool. Never looked up in $PATH.
var Path = "/usr/sbin/nft"

// Port is one of a container's veths, with the identity it may send as.
type Port struct {
	Ifindex int // host side of the veth
	MAC     net.HardwareAddr
	IPv4    netip.Addr   // invalid if none
	IPv6    netip.Addr   // invalid if none
	Subnet6 netip.Prefix // the on-link IPv6 subnet, if any
}

// Denied marks connections that a container's inbound chain refused. Routed
// traffic (to a published port) is confirmed by conntrack before the bridge
// sees it, so without the mark a refused connection would still be tracked,
// and a reply from the container would count as established.
const Denied = "0x40000000"

// LinkLocal returns the EUI-64 link-local address the kernel derives from mac.
func LinkLocal(mac net.HardwareAddr) netip.Addr {
	b := [16]byte{0: 0xfe, 1: 0x80}
	if len(mac) == 6 {
		copy(b[8:], []byte{mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]})
	}
	return netip.AddrFrom16(b)
}

// Container is everything the table holds for one container.
type Container struct {
	ID      string // full hex ID
	Ports   []Port
	In, Out rules.Allow
	// Open lets everything through but frames sent under another identity,
	// which its peers' rules rely on. In and Out then only record that.
	Open bool
	// Lines to count the new connections of, as cfw check shows them.
	CountIn, CountOut []Counted
}

// Counted is one line of cfw check: its text, and what it allows.
type Counted struct {
	Line  string
	Allow rules.Allow
}

// CounterName names the counter of one line of a container's chain dir ("in"
// or "out"), or of the chain's drops when line is "". Only a hash of the line
// goes into the table.
func CounterName(id, dir, line string) string {
	if line == "" {
		return Key(id) + "_" + dir + "_drop"
	}
	h := sha256.Sum256([]byte(line))
	return Key(id) + "_" + dir + "_" + hex.EncodeToString(h[:8])
}

// counters returns the names of a container's counters.
func counters(c Container) []string {
	var out []string
	for _, d := range []struct {
		dir   string
		lines []Counted
	}{{"out", c.CountOut}, {"in", c.CountIn}} {
		for _, l := range d.lines {
			out = append(out, CounterName(c.ID, d.dir, l.Line))
		}
		if !c.Open {
			out = append(out, CounterName(c.ID, d.dir, ""))
		}
	}
	return out
}

// Key is the container's prefix for chain and set names.
func Key(id string) string { return "c" + id[:16] }

// ValidID reports whether id is safe to use in names.
func ValidID(id string) bool {
	if len(id) < 16 {
		return false
	}
	_, err := hex.DecodeString(id[:16])
	return err == nil && strings.ToLower(id) == id
}

type set struct {
	name, typ string
	interval  bool
	elems     []string
}

// sets returns the named sets a container's own chains use, in a fixed order.
// An allow set that would be empty is left out, as is its rule.
func sets(c Container) []set {
	if c.Open {
		return nil
	}
	var out []set
	k := Key(c.ID)
	for _, s := range append(allowSets(k+"_o", c.Out), allowSets(k+"_i", c.In)...) {
		if len(s.elems) > 0 {
			out = append(out, s)
		}
	}
	return out
}

// portSets returns the maps that lead a container's frames to its chains: by
// port, then by address in one lookup, which only IP packets from its own MAC
// and address, or to its address, pass. It also returns the sets that pin
// what a container sends beside those. Every element names a port, so none
// matches another container's frames.
func portSets(t Ruleset) []set {
	out4 := set{name: "out_by_ip4", typ: "iface_index . ether_addr . ipv4_addr : verdict"}
	out6 := set{name: "out_by_ip6", typ: "iface_index . ether_addr . ipv6_addr : verdict"}
	outPort := set{name: "out_by_port", typ: "iface_index : verdict"}
	in4 := set{name: "in_by_ip4", typ: "iface_index . ipv4_addr : verdict"}
	in6 := set{name: "in_by_ip6", typ: "iface_index . ipv6_addr : verdict"}
	inPort := set{name: "in_by_port", typ: "iface_index : verdict"}
	arp := set{name: "arp_from", typ: "iface_index . ether_addr . ether_addr . ipv4_addr"}
	nd := set{name: "nd_from", typ: "iface_index . ether_addr . ipv6_addr"}
	ndd := set{name: "nd_to", typ: "iface_index . ipv6_addr", interval: true}
	mac := set{name: "open_mac", typ: "iface_index . ether_addr"}
	for _, c := range t.Containers {
		out, in := " : jump "+Key(c.ID)+"_out", " : jump "+Key(c.ID)+"_in"
		for _, p := range c.Ports {
			i := strconv.Itoa(p.Ifindex)
			from := i + " . " + p.MAC.String()
			if p.IPv4.IsValid() {
				ip := " . " + p.IPv4.String()
				out4.elems = append(out4.elems, from+ip+out)
				if !c.Open {
					in4.elems = append(in4.elems, i+ip+in)
				}
				arp.elems = append(arp.elems, from+" . "+p.MAC.String()+ip)
			}
			ll := " . " + LinkLocal(p.MAC).String()
			nd.elems = append(nd.elems, from+ll)
			if p.IPv6.IsValid() {
				ip := " . " + p.IPv6.String()
				out6.elems = append(out6.elems, from+ip+out)
				if !c.Open {
					in6.elems = append(in6.elems, i+ip+in)
				}
				nd.elems = append(nd.elems, from+ip)
			}
			if c.Open {
				out6.elems = append(out6.elems, from+ll+out)
				outPort.elems = append(outPort.elems, i+" : jump open_out")
				inPort.elems = append(inPort.elems, i+" : accept")
				mac.elems = append(mac.elems, from)
				continue
			}
			outPort.elems = append(outPort.elems, i+" : jump filtered_out")
			inPort.elems = append(inPort.elems, i+" : jump filtered_in")
			// Neighbour discovery: to link-local and multicast addresses, or
			// on its own subnet. Never routed beyond the bridge.
			ndd.elems = append(ndd.elems, i+" . fe80::/10", i+" . ff02::/16")
			if p.IPv6.IsValid() && p.Subnet6.IsValid() {
				ndd.elems = append(ndd.elems, i+" . "+rules.PrefixRange(p.Subnet6).String())
			}
		}
	}
	for _, i := range t.Blocked {
		drop := strconv.Itoa(i) + " : drop"
		outPort.elems = append(outPort.elems, drop)
		inPort.elems = append(inPort.elems, drop)
	}
	return []set{outPort, out4, out6, inPort, in4, in6, arp, nd, ndd, mac}
}

// allowSets returns the sets that hold an allow-list, named prefix and a
// suffix, in the order of allowMatch.
func allowSets(prefix string, a rules.Allow) []set {
	any4, any6 := rules.Split(a.Any)
	icmp4, icmp6 := rules.Split(a.ICMP)
	const port = " . inet_proto . inet_service"
	ss := []set{
		{name: prefix + "4", typ: "ipv4_addr", elems: strs(any4, "")},
		{name: prefix + "4p", typ: "ipv4_addr" + port},
		{name: prefix + "6", typ: "ipv6_addr", elems: strs(any6, "")},
		{name: prefix + "6p", typ: "ipv6_addr" + port},
		{name: prefix + "4i", typ: "ipv4_addr", elems: strs(icmp4, "")},
		{name: prefix + "6i", typ: "ipv6_addr", elems: strs(icmp6, "")},
	}
	keys := slices.Collect(maps.Keys(a.Ports))
	slices.SortFunc(keys, func(a, b rules.PortKey) int {
		return int(a.Proto)<<16 + int(a.Port) - int(b.Proto)<<16 - int(b.Port)
	})
	for _, pk := range keys {
		v4, v6 := rules.Split(a.Ports[pk])
		suffix := " . " + rules.ProtoName(pk.Proto) + " . " + strconv.Itoa(int(pk.Port))
		ss[1].elems = append(ss[1].elems, strs(v4, suffix)...)
		ss[3].elems = append(ss[3].elems, strs(v6, suffix)...)
	}
	for i := range ss {
		ss[i].interval = true
	}
	return ss
}

// allowMatch matches a new connection against each of allowSets' sets: the
// first verb is the address field (daddr out, saddr in), the second the set.
// The :icmp sets allow pings: ICMP errors about a connection pass as related
// to it, so an echo request is the only ICMP message they need to start.
var allowMatch = []string{
	"ip %s %s",
	"ip %s . meta l4proto . th dport %s",
	"ip6 %s %s",
	"ip6 %s . meta l4proto . th dport %s",
	"icmp type echo-request ip %s %s",
	"icmpv6 type echo-request ip6 %s %s",
}

// allowRules returns the rules of c's chain dir for new connections: one
// counting rule per kind of address in each counted line, then the accepts.
// Resolve keeps a line's kinds disjoint, so a line counts a packet once.
func allowRules(c Container, dir string) []string {
	field, a, lines := "daddr", c.Out, c.CountOut
	if dir == "in" {
		field, a, lines = "saddr", c.In, c.CountIn
	}
	var out []string
	for _, l := range lines {
		for i, s := range allowSets("", l.Allow) {
			for _, m := range inline(i, field, s.elems) {
				out = append(out, m+" counter name "+CounterName(c.ID, dir, l.Line))
			}
		}
	}
	for i, s := range allowSets(Key(c.ID)+"_"+dir[:1], a) {
		if len(s.elems) > 0 {
			out = append(out, fmt.Sprintf(allowMatch[i], field, "@"+s.name)+" accept")
		}
	}
	return out
}

// inline returns the matches that together cover elems, the elements of
// allowSets' set i, without a named set. Each needs a rule of its own, and a
// packet fits at most one. An address and port, with one protocol or both, is
// matched directly: most lines are that, and with an anonymous set for each,
// a large table takes about twice as long to load and to read back.
func inline(i int, field string, elems []string) []string {
	if len(elems) == 0 {
		return nil
	}
	var out []string
	for _, e := range elems {
		p := strings.Split(e, " . ")
		if len(elems) > 2 || len(p) != 3 || strings.ContainsAny(p[0], "-/") {
			return []string{fmt.Sprintf(allowMatch[i], field, "{ "+strings.Join(elems, ", ")+" }")}
		}
		fam, _, _ := strings.Cut(allowMatch[i], " ")
		out = append(out, fmt.Sprintf("%s %s %s %s dport %s", fam, field, p[0], p[1], p[2]))
	}
	return out
}

func strs(rs []rules.Range, suffix string) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.String() + suffix
	}
	return out
}

// chains returns a container's two chains (docs/how-it-works.md). They only
// see IP packets from or to its own addresses, which portSets' maps check. An
// open container has no in chain.
func chains(c Container) (out, in []string) {
	if c.Open {
		return []string{
			"icmpv6 type nd-neighbor-advert iif . ether saddr . icmpv6 taddr != @nd_from drop",
			"accept",
		}, nil
	}
	// Most packets belong to a connection that was let through before, so
	// that comes first. Conntrack doesn't track neighbour discovery.
	first := []string{
		"ct mark & " + Denied + " != 0 drop",
		"ct state established,related accept",
	}
	out = append(append(slices.Clone(first),
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } goto link_out",
		"ct state != new drop",
	), append(allowRules(c, "out"), "counter name "+CounterName(c.ID, "out", "")+" drop")...)
	in = append(append(slices.Clone(first),
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } goto link_in",
		"ct state != new drop",
	), append(allowRules(c, "in"), "ct mark set ct mark | "+Denied+" counter name "+CounterName(c.ID, "in", "")+" drop")...)
	return out, in
}

// These match what a container sends from its own MAC and address. The ether
// type must be spelled out, though nft list doesn't show it: without it, nft
// checks the type inside a VLAN tag, and a tagged frame would get through.
const (
	ownOut4 = "ether type ip iif . ether saddr . ip saddr vmap @out_by_ip4"
	ownOut6 = "ether type ip6 iif . ether saddr . ip6 saddr vmap @out_by_ip6"
)

// chain is a chain every table has. hook is empty for one that others jump to.
type chain struct {
	name, hook string
	rules      []string
}

var baseChains = []chain{
	{"from_container", "prerouting", []string{
		"iif vmap @out_by_port",
		`iifname "veth*" meta ibrname != @open_bridges counter drop`,
	}},
	{"to_container", "postrouting", []string{
		"oif vmap @in_by_port",
		`oifname "veth*" meta obrname != @open_bridges counter drop`,
	}},
	// Frames the host sends into a bridge: routed, such as to a published
	// port, or its own.
	{"from_host", "output", []string{
		"oif @guarded ip saddr @peers4 counter drop",
		"oif @guarded ip6 saddr @peers6 counter drop",
	}},
	// From and to a filtered container. The bridge floods some frames to
	// every port: those for another container's address must not arrive.
	{"filtered_out", "", []string{ownOut4, ownOut6, "goto link_out"}},
	{"filtered_in", "", []string{
		"ether type ip oif . ip daddr vmap @in_by_ip4",
		"ether type ip6 oif . ip6 daddr vmap @in_by_ip6",
		"goto link_in",
	}},
	// What a filtered container sends beside IP from its own addresses: only
	// ARP and neighbour discovery pass. They pass without rules, so they are
	// held to their plain size and can't carry data: ARP to its 28 bytes (46
	// with padding), ND to 24 bytes and one 8-byte link-layer address option.
	{"link_out", "", []string{
		"ether type arp meta length <= 46 iif . ether saddr . arp saddr ether . arp saddr ip @arp_from accept",
		"icmpv6 type nd-neighbor-solicit ip6 hoplimit 255 ip6 length <= 32 iif . ether saddr . ip6 saddr @nd_from iif . ip6 daddr @nd_to accept",
		"icmpv6 type nd-neighbor-advert ip6 hoplimit 255 ip6 length <= 32 iif . ether saddr . ip6 saddr @nd_from iif . ether saddr . icmpv6 taddr @nd_from iif . ip6 daddr @nd_to accept",
		"drop",
	}},
	{"link_in", "", []string{
		"ether type arp accept",
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
		"drop",
	}},
	// From an open container: anything but ARP and IP under another identity.
	{"open_out", "", []string{
		ownOut4, ownOut6,
		"ether type arp iif . ether saddr . arp saddr ether . arp saddr ip @arp_from accept",
		"ether type { arp, ip, ip6 } drop",
		"iif . ether saddr != @open_mac drop",
		"accept",
	}},
}

// Ruleset is everything cfw's table holds.
type Ruleset struct {
	// Open lists the bridges cfw leaves alone: every bridge but the filtered
	// networks'. A veth on any other bridge is blocked unless a container's
	// chains claim it, so a bridge cfw hasn't seen yet starts out blocked.
	Open []string
	// Blocked lists veths that are always dropped: those of filtered
	// containers on other networks.
	Blocked    []int
	Containers []Container
	// Peers lists the addresses of every container on the filtered networks.
	// A container's frames reach its peers through the bridge, never through
	// the host, so a frame the host sends into a filtered veth from one of
	// these addresses is spoofed: from_host drops it. Otherwise a LAN host could
	// send to a published port as a peer the inbound rules trust.
	Peers []netip.Addr
}

// ValidIfname reports whether name is a safe interface name to write into
// a ruleset.
func ValidIfname(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// peerSets returns the sets from_host checks sources against.
func peerSets(t Ruleset) []set {
	var rs []rules.Range
	for _, a := range t.Peers {
		if a.IsValid() {
			rs = append(rs, rules.AddrRange(a.Unmap()))
		}
	}
	v4, v6 := rules.Split(rules.Normalize(rs))
	var guarded []string // the veths of every container but the open ones
	for _, c := range t.Containers {
		for _, p := range c.Ports {
			if !c.Open {
				guarded = append(guarded, strconv.Itoa(p.Ifindex))
			}
		}
	}
	return []set{
		{name: "peers4", typ: "ipv4_addr", interval: true, elems: strs(v4, "")},
		{name: "peers6", typ: "ipv6_addr", interval: true, elems: strs(v6, "")},
		{name: "guarded", typ: "iface_index", elems: guarded},
	}
}

func openBridges(t Ruleset) set {
	s := set{name: "open_bridges", typ: "ifname"}
	for _, b := range t.Open {
		if ValidIfname(b) {
			s.elems = append(s.elems, `"`+b+`"`)
		}
	}
	return s
}

// baseSets returns the sets and maps every table has.
func baseSets(t Ruleset) []set {
	return slices.Concat([]set{openBridges(t)}, peerSets(t), portSets(t))
}

// Render returns one nft transaction that replaces the whole table. nft
// applies a file atomically, so packets see either the old table or the new
// one, never a gap.
func Render(t Ruleset) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("add table %s %s\ndelete table %s %s\ntable %s %s {\n", Family, Table, Family, Table, Family, Table)
	for _, s := range baseSets(t) {
		writeSet(&b, s)
	}
	for _, ch := range baseChains {
		w("\tchain %s {\n", ch.name)
		if ch.hook != "" {
			w("\t\ttype filter hook %s priority %d; policy accept;\n", ch.hook, Priority)
		}
		for _, r := range ch.rules {
			w("\t\t%s\n", r)
		}
		w("\t}\n")
	}
	for _, c := range t.Containers {
		for _, n := range counters(c) {
			w("\tcounter %s { }\n", n)
		}
		for _, s := range sets(c) {
			writeSet(&b, s)
		}
		out, in := chains(c)
		for _, ch := range []struct {
			dir   string
			rules []string
		}{{"out", out}, {"in", in}} {
			if ch.rules == nil {
				continue
			}
			w("\tchain %s_%s {\n", Key(c.ID), ch.dir)
			for _, r := range ch.rules {
				w("\t\t%s\n", r)
			}
			w("\t}\n")
		}
	}
	w("}\n")
	return b.String()
}

func writeSet(b *strings.Builder, s set) {
	kind := "set"
	if strings.HasSuffix(s.typ, " : verdict") {
		kind = "map"
	}
	fmt.Fprintf(b, "\t%s %s {\n\t\ttype %s\n", kind, s.name, s.typ)
	if s.interval {
		b.WriteString("\t\tflags interval\n")
	} else if len(s.elems) > 0 {
		// Told the size, the kernel uses a hash table it searches faster.
		fmt.Fprintf(b, "\t\tsize %d\n", len(s.elems))
	}
	if len(s.elems) > 0 {
		fmt.Fprintf(b, "\t\telements = { %s }\n", strings.Join(s.elems, ",\n\t\t\t     "))
	}
	b.WriteString("\t}\n")
}

// ErrNoTable means the table doesn't exist.
var ErrNoTable = errors.New("table bridge cfw does not exist")

func run(stdin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, Path, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if strings.Contains(msg, "No such file or directory") && slices.Contains(args, "table") {
			return nil, ErrNoTable
		}
		return nil, fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, msg)
	}
	return out.Bytes(), nil
}

// Apply loads ruleset text as one transaction.
func Apply(text string) error {
	_, err := run(text, "-f", "-")
	return err
}

// Delete removes the table.
func Delete() error {
	_, err := run("", "delete", "table", Family, Table)
	return err
}

// Module is a kernel module the table needs that some kernels are built
// without (Raspberry Pi OS's, for one).
type Module struct {
	Name, Config string
	probe, err   string // a rule that needs it, and nft's error without it
}

var modules = []Module{
	{"nft_meta_bridge", "CONFIG_NFT_BRIDGE_META", `meta ibrname "x"`, "Operation not supported"},
	{"nf_conntrack_bridge", "CONFIG_NF_CONNTRACK_BRIDGE", "ct state new", "Protocol error"},
}

// Missing returns the modules the kernel lacks. nft -c has the kernel check a
// rule that needs each, then discards it, so nothing changes.
func Missing() ([]Module, error) {
	var miss []Module
	for _, m := range modules {
		_, err := run(fmt.Sprintf("table %s cfw_probe { chain c { %s accept; }; }\n", Family, m.probe), "-c", "-f", "-")
		switch {
		case err == nil:
		case strings.Contains(err.Error(), m.err):
			miss = append(miss, m)
		default:
			return nil, err
		}
	}
	return miss, nil
}

// SCTPTracking exists once conntrack is loaded, if it can track SCTP.
var SCTPTracking = "/proc/sys/net/netfilter/nf_conntrack_sctp_timeout_established"

// TracksSCTP reports whether conntrack tells SCTP ports apart. A kernel built
// without CONFIG_NF_CT_PROTO_SCTP tracks SCTP by address alone, so once one
// port is allowed, every other passes as established, both ways.
func TracksSCTP() bool {
	if _, err := os.Stat(SCTPTracking); err == nil {
		return true
	}
	_, _ = Missing() // its rules make the kernel load conntrack
	_, err := os.Stat(SCTPTracking)
	return err == nil
}

// State is the table as the kernel holds it.
type State struct {
	Chains   map[string]Chain
	Sets     map[string][]string // sets and maps: canonical elements, sorted
	Rules    string              // fingerprint of every rule, ignoring counters
	Counters map[string]uint64   // named counters: packets
}

// Chain is one chain's properties.
type Chain struct {
	Hook   string
	Prio   int
	Policy string
	Rules  int
}

// Has reports whether the table has chains for the container with this ID,
// and whether they leave it open.
func (st *State) Has(id string) (has, open bool) {
	_, has = st.Chains[Key(id)+"_out"]
	_, in := st.Chains[Key(id)+"_in"]
	return has, has && !in
}

// List reads the table from the kernel. ifnames maps interface names, which
// nft prints instead of indexes, back to indexes.
func List(ifnames map[string]int) (*State, error) {
	out, err := run("", "-j", "list", "table", Family, Table)
	if err != nil {
		return nil, err
	}
	return parseState(out, ifnames)
}

func parseState(js []byte, ifnames map[string]int) (*State, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		return nil, fmt.Errorf("parse nft json: %w", err)
	}
	st := &State{Chains: map[string]Chain{}, Sets: map[string][]string{}, Counters: map[string]uint64{}}
	h := sha256.New()
	for _, obj := range doc.Nftables {
		switch {
		case obj["chain"] != nil:
			var c struct {
				Name, Hook, Policy string
				Prio               int
			}
			if err := json.Unmarshal(obj["chain"], &c); err != nil {
				return nil, err
			}
			ch := st.Chains[c.Name]
			ch.Hook, ch.Prio, ch.Policy = c.Hook, c.Prio, c.Policy
			st.Chains[c.Name] = ch
		case obj["rule"] != nil:
			var r struct {
				Chain string
				Expr  any
			}
			if err := json.Unmarshal(obj["rule"], &r); err != nil {
				return nil, err
			}
			ch := st.Chains[r.Chain]
			ch.Rules++
			st.Chains[r.Chain] = ch
			b, _ := json.Marshal(stripCounters(r.Expr))
			fmt.Fprintf(h, "%s\x00%s\n", r.Chain, b)
		case obj["set"] != nil || obj["map"] != nil:
			raw := obj["set"]
			if raw == nil {
				raw = obj["map"]
			}
			var s struct {
				Name string
				Elem []any
			}
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, err
			}
			els := []string{}
			for _, e := range s.Elem {
				if n, ok := e.(string); ok && s.Name == "open_bridges" {
					els = append(els, `"`+n+`"`) // interface names, not indexes
				} else {
					els = append(els, canon(e, ifnames))
				}
			}
			slices.Sort(els)
			st.Sets[s.Name] = els
		case obj["counter"] != nil:
			var c struct {
				Name    string
				Packets uint64
			}
			if err := json.Unmarshal(obj["counter"], &c); err != nil {
				return nil, err
			}
			st.Counters[c.Name] = c.Packets
		}
	}
	st.Rules = hex.EncodeToString(h.Sum(nil))
	return st, nil
}

func stripCounters(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if k == "counter" {
				t[k] = nil
			} else {
				t[k] = stripCounters(x)
			}
		}
	case []any:
		for i, x := range t {
			t[i] = stripCounters(x)
		}
	}
	return v
}

// canon renders a JSON set element in the same text form Render writes.
func canon(v any, ifnames map[string]int) string {
	switch t := v.(type) {
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case string:
		if a, err := netip.ParseAddr(t); err == nil {
			return rules.AddrRange(a).String()
		}
		if t == "tcp" || t == "udp" || t == "sctp" {
			return t
		}
		if i, ok := ifnames[t]; ok {
			return strconv.Itoa(i)
		}
		return t
	case []any: // map element: [key, verdict]
		if len(t) == 2 {
			if m, ok := t[1].(map[string]any); ok {
				for verdict, x := range m {
					tm, _ := x.(map[string]any)
					target, _ := tm["target"].(string)
					if target == "" {
						return canon(t[0], ifnames) + " : " + verdict
					}
					return canon(t[0], ifnames) + " : " + verdict + " " + target
				}
			}
		}
	case map[string]any:
		if x, ok := t["elem"]; ok {
			return canon(x.(map[string]any)["val"], ifnames)
		}
		if x, ok := t["concat"].([]any); ok {
			parts := make([]string, len(x))
			for i, p := range x {
				parts[i] = canon(p, ifnames)
			}
			return strings.Join(parts, " . ")
		}
		if x, ok := t["prefix"].(map[string]any); ok {
			a, err := netip.ParseAddr(fmt.Sprint(x["addr"]))
			if err == nil {
				return rules.PrefixRange(netip.PrefixFrom(a, int(x["len"].(float64)))).String()
			}
		}
		if x, ok := t["range"].([]any); ok && len(x) == 2 {
			lo, err1 := netip.ParseAddr(fmt.Sprint(x[0]))
			hi, err2 := netip.ParseAddr(fmt.Sprint(x[1]))
			if err1 == nil && err2 == nil {
				return rules.Range{Lo: lo, Hi: hi}.String()
			}
		}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// Intended returns the state Render(t) should produce, apart from the rule
// fingerprint.
func Intended(t Ruleset) *State {
	st := &State{Chains: map[string]Chain{}, Sets: map[string][]string{}}
	for _, ch := range baseChains {
		c := Chain{Rules: len(ch.rules)}
		if ch.hook != "" {
			c.Hook, c.Prio, c.Policy = ch.hook, Priority, "accept"
		}
		st.Chains[ch.name] = c
	}
	addSets(st, baseSets(t))
	for _, c := range t.Containers {
		addSets(st, sets(c))
		out, in := chains(c)
		st.Chains[Key(c.ID)+"_out"] = Chain{Rules: len(out)}
		if in != nil {
			st.Chains[Key(c.ID)+"_in"] = Chain{Rules: len(in)}
		}
	}
	return st
}

func addSets(st *State, ss []set) {
	for _, s := range ss {
		els := append([]string{}, s.elems...)
		slices.Sort(els)
		st.Sets[s.name] = els
	}
}

// Diff describes how have differs from want, ignoring the rule fingerprint.
// It returns "" when they match.
func Diff(want, have *State) string {
	var d []string
	for name, c := range want.Chains {
		if h, ok := have.Chains[name]; !ok {
			d = append(d, "missing chain "+name)
		} else if h != c {
			d = append(d, fmt.Sprintf("chain %s is %+v, want %+v", name, h, c))
		}
	}
	for name := range have.Chains {
		if _, ok := want.Chains[name]; !ok {
			d = append(d, "unexpected chain "+name)
		}
	}
	for name, els := range want.Sets {
		if h, ok := have.Sets[name]; !ok {
			d = append(d, "missing set "+name)
		} else if !slices.Equal(h, els) {
			d = append(d, fmt.Sprintf("set %s holds %v, want %v", name, h, els))
		}
	}
	for name := range have.Sets {
		if _, ok := want.Sets[name]; !ok {
			d = append(d, "unexpected set "+name)
		}
	}
	slices.Sort(d)
	return strings.Join(d, "; ")
}
