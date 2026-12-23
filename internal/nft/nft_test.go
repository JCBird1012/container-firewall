package nft

import (
	"flag"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/JCBird1012/container-firewall/internal/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

func sample() Ruleset {
	mac, _ := net.ParseMAC("02:42:0a:c9:fa:02")
	mac2, _ := net.ParseMAC("02:42:0a:c9:fb:02")
	env := rules.Env{
		Peers: []rules.Peer{{Name: "p-b-1", Service: "b",
			Addrs: []netip.Addr{netip.MustParseAddr("10.201.250.3"), netip.MustParseAddr("fd00:250::3")}}},
		HostAddrs: []netip.Addr{netip.MustParseAddr("10.0.2.15")},
		Gateways:  []netip.Addr{netip.MustParseAddr("10.201.250.1"), netip.MustParseAddr("fd00:250::1")},
		DNS:       []netip.Addr{netip.MustParseAddr("10.0.2.3")},
	}
	out, _ := rules.Parse("[b]:5432, 10.10.20.20, internet, [2001:db8::/32]:443/tcp, 10.20.0.0/16:icmp")
	in, _ := rules.Parse("[b]:8080/tcp, host:80, lan:icmp")
	anyone, _ := rules.Parse("any")
	// Counted as cfw check shows them: by the other end.
	count := func(es []rules.Entry, out bool, line string, idx ...int) Counted {
		var sel []rules.Entry
		for _, i := range idx {
			sel = append(sel, es[i])
		}
		return Counted{Line: line, Allow: rules.Resolve(sel, env, out)}
	}
	return Ruleset{Open: []string{"docker0", "br-0123456789ab"}, Blocked: []int{14}, Containers: []Container{
		{
			ID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Ports: []Port{
				{Ifindex: 11, MAC: mac, IPv4: netip.MustParseAddr("10.201.250.2"), IPv6: netip.MustParseAddr("fd00:250::2"),
					Subnet6: netip.MustParsePrefix("fd00:250::/64")},
				{Ifindex: 12, MAC: mac2, IPv4: netip.MustParseAddr("10.201.251.2")},
			},
			In: rules.Resolve(in, env, false), Out: rules.Resolve(out, env, true),
			CountOut: []Counted{count(out, true, "[b] 5432", 0), count(out, true, "internet any", 2),
				count(out, true, "2001:db8::/32 443/tcp", 3), count(out, true, "10.20.0.0/16 icmp", 4)},
			CountIn: []Counted{count(in, false, "[b] 8080/tcp", 0), count(in, false, "lan icmp", 2)},
		},
		{
			ID:    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
			Ports: []Port{{Ifindex: 13, MAC: mac, IPv4: netip.MustParseAddr("10.201.250.9")}},
		},
		{
			ID:    "00112233445566770011223344556677001122334455667700112233445566aa",
			Ports: []Port{{Ifindex: 15, MAC: mac2, IPv4: netip.MustParseAddr("10.201.250.10"), IPv6: netip.MustParseAddr("fd00:250::a")}},
			In:    rules.Resolve(anyone, env, false), Out: rules.Resolve(anyone, env, true), Open: true,
		},
	}, Peers: []netip.Addr{
		netip.MustParseAddr("10.201.250.2"), netip.MustParseAddr("fd00:250::2"), netip.MustParseAddr("10.201.251.2"),
		netip.MustParseAddr("10.201.250.9"), netip.MustParseAddr("10.201.250.3"), netip.MustParseAddr("fd00:250::3"),
	}}
}

func TestRenderGolden(t *testing.T) {
	for name, tb := range map[string]Ruleset{"base": {}, "sample": sample()} {
		got := Render(tb)
		path := "testdata/" + name + ".nft"
		if *update {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s: Render differs from %s (run go test -update to accept):\n%s", name, path, got)
		}
		// The generated text must be valid for the real nft, when available.
		if os.Geteuid() == 0 {
			if _, err := os.Stat(Path); err == nil {
				if err := Check(got); err != nil {
					t.Errorf("%s: nft --check: %v", name, err)
				}
			}
		}
	}
}

// TestApplyAndVerify loads the sample into the kernel and reads it back.
// It changes the host's ruleset, so it runs only with CFW_TEST_APPLY=1 on
// a disposable machine.
func TestApplyAndVerify(t *testing.T) {
	if os.Getenv("CFW_TEST_APPLY") != "1" {
		t.Skip("set CFW_TEST_APPLY=1 to load rules into the kernel")
	}
	defer Delete()
	cs := sample()
	if err := Apply(Render(cs)); err != nil {
		t.Fatal(err)
	}
	// nft prints an index as the name of the host interface that has it,
	// as cfw run's callers map back through netlink.
	st, err := List(hostIfnames(t))
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(Intended(cs), st); d != "" {
		t.Fatalf("kernel differs from intent: %s", d)
	}
	// Changing one element must show up as a difference.
	if d := Diff(Intended(Ruleset{Open: cs.Open[1:], Blocked: cs.Blocked, Containers: cs.Containers}), st); d == "" {
		t.Fatal("Diff missed a changed bridge set")
	}
	cs.Containers[0].Out.Any = cs.Containers[0].Out.Any[1:]
	if d := Diff(Intended(cs), st); d == "" {
		t.Fatal("Diff missed a changed set")
	}
	fp := st.Rules
	if err := Apply("add rule bridge cfw from_container accept\n"); err != nil {
		t.Fatal(err)
	}
	st2, _ := List(hostIfnames(t))
	if st2.Rules == fp || Diff(Intended(sample()), st2) == "" {
		t.Fatal("an added rule was not detected")
	}
}

// TestMissingErrors reads nft's errors as a Raspberry Pi OS 6.18 kernel gives
// them, from a stand-in nft, and treats any other failure as an error.
func TestMissingErrors(t *testing.T) {
	defer func(p string) { Path = p }(Path)
	fake := func(script string) {
		Path = t.TempDir() + "/nft"
		if err := os.WriteFile(Path, []byte("#!/bin/sh\nin=$(cat)\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fake(`case "$in" in
*ibrname*) echo 'Error: Could not process rule: Operation not supported' >&2; exit 1;;
*"ct state"*) echo 'Error: Could not process rule: Protocol error' >&2; exit 1;;
esac
`)
	miss, err := Missing()
	if err != nil || len(miss) != 2 || miss[0].Name != "nft_meta_bridge" || miss[1].Name != "nf_conntrack_bridge" {
		t.Fatalf("got %v, %v; want both modules missing", miss, err)
	}
	fake("echo 'Error: Could not process rule: Operation not permitted' >&2; exit 1\n")
	if miss, err := Missing(); err == nil {
		t.Fatalf("got %v and no error for a failure that isn't a missing module", miss)
	}
}

// TestMissing probes the kernel, which must have every module (Debian's and
// Ubuntu's do). It runs with the other kernel tests.
func TestMissing(t *testing.T) {
	if os.Getenv("CFW_TEST_APPLY") != "1" {
		t.Skip("set CFW_TEST_APPLY=1 to probe the kernel")
	}
	miss, err := Missing()
	if err != nil {
		t.Fatal(err)
	}
	if len(miss) > 0 {
		t.Fatalf("kernel lacks %v", miss)
	}
}

func hostIfnames(t *testing.T) map[string]int {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int{}
	for _, i := range ifs {
		m[i.Name] = i.Index
	}
	return m
}

func TestValidID(t *testing.T) {
	for id, ok := range map[string]bool{
		"0123456789abcdef":  true,
		"0123456789abcde":   false,
		"0123456789ABCDEF":  false,
		"0123456789abcdeg0": false,
		"0123456789abcd;f":  false,
	} {
		if ValidID(id) != ok {
			t.Errorf("ValidID(%q) = %v", id, !ok)
		}
	}
}

func TestValidIfname(t *testing.T) {
	for name, ok := range map[string]bool{
		"docker0": true, "br-0123456789ab": true, "cni-podman0": true, "": false,
		"0123456789abcdef": false, `a"b`: false, "a b": false, "a}": false,
	} {
		if ValidIfname(name) != ok {
			t.Errorf("ValidIfname(%q) = %v", name, !ok)
		}
	}
	// Unsafe names are left out, so their bridge stays blocked.
	if r := Render(Ruleset{Open: []string{`x" accept`}}); strings.Contains(r, "accept\"") {
		t.Errorf("unsafe name rendered:\n%s", r)
	}
}

func TestLinkLocal(t *testing.T) {
	mac, _ := net.ParseMAC("02:42:0a:d2:00:05")
	if got := LinkLocal(mac).String(); got != "fe80::42:aff:fed2:5" {
		t.Errorf("LinkLocal = %s", got)
	}
}

// TestChainOrder locks in the ordering a container's chains depend on to be
// safe. A frame a container can put on the wire with CAP_NET_RAW (any
// ethertype, including an 802.1Q/802.1ad VLAN tag, any source MAC or IP) must
// meet a drop before any accept can let it out. nftables reads a VLAN tag's
// TPID as the ether type, so the first rule's ethertype allow-list drops
// tagged and other non-IP frames (verified against nft 1.1.3 in the bridge
// family). If these rules are ever reordered, a crafted frame could escape.
func TestChainOrder(t *testing.T) {
	out, in := chains(sample().Containers[0])
	const ethDrop = "ether type != { arp, ip, ip6 } drop"
	if out[0] != ethDrop || in[0] != ethDrop {
		t.Fatalf("ethertype allow-list is not the first rule of both chains:\nout[0]=%q\nin[0]=%q", out[0], in[0])
	}
	// index reports the index of the first rule containing want, or -1.
	index := func(rules []string, want string) int {
		for i, r := range rules {
			if strings.Contains(r, want) {
				return i
			}
		}
		return -1
	}
	firstAccept := func(rules []string) int {
		for i, r := range rules {
			if strings.HasSuffix(r, " accept") {
				return i
			}
		}
		return len(rules)
	}
	// The out chain pins the source MAC before anything is accepted, so a
	// spoofed sender can't use even the ARP or ND accepts.
	if i := index(out, "ether saddr != @"); i < 0 || i >= firstAccept(out) {
		t.Errorf("out chain does not pin the source MAC (rule %d) before its first accept (rule %d)", i, firstAccept(out))
	}
	// The source-address pins must precede the rules that accept an IP packet
	// by its destination, so a container can't source traffic as a peer. The
	// destination accepts start the rule (the earlier ND accepts match
	// "iif . ip6 daddr" and are gated by their own source set instead).
	firstDstAccept := len(out)
	for i, r := range out {
		if strings.HasPrefix(r, "ip daddr") || strings.HasPrefix(r, "ip6 daddr") ||
			strings.HasPrefix(r, "icmp type echo-request") || strings.HasPrefix(r, "icmpv6 type echo-request") {
			firstDstAccept = i
			break
		}
	}
	for _, pin := range []string{"ip saddr != @", "ip6 saddr != @"} {
		if pi := index(out, pin); pi < 0 || pi > firstDstAccept {
			t.Errorf("out chain's %q pin (rule %d) does not precede the first destination accept (rule %d)", pin, pi, firstDstAccept)
		}
	}
	// Counting rules only count: they must never decide a packet's fate.
	for _, r := range append(slices.Clone(out[:len(out)-1]), in[:len(in)-1]...) {
		if strings.Contains(r, "counter") && (strings.HasSuffix(r, " accept") || strings.HasSuffix(r, " drop")) {
			t.Errorf("counting rule has a verdict: %q", r)
		}
	}
	// A connection refused earlier (its mark set) must be dropped before the
	// established/related accept, in both directions.
	for _, name := range []string{"out", "in"} {
		ch := out
		if name == "in" {
			ch = in
		}
		mark := index(ch, "ct mark & "+Denied+" != 0 drop")
		est := index(ch, "ct state established,related accept")
		if mark < 0 || est < 0 || mark > est {
			t.Errorf("%s chain: refused-mark drop (rule %d) must precede the established accept (rule %d)", name, mark, est)
		}
	}
}

// TestCountingOnly checks that counting changes nothing else: without its
// line counters and the rules that count into them, the table is the one
// rendered without counting. TestChainOrder checks those rules have no verdict.
func TestCountingOnly(t *testing.T) {
	with, without := sample(), sample()
	for i := range without.Containers {
		without.Containers[i].CountIn, without.Containers[i].CountOut = nil, nil
	}
	re := regexp.MustCompile(`(?m)^\t(\t.* counter name |counter )c[0-9a-f]{16}_(in|out)_[0-9a-f]{16}( \{ \})?\n`)
	got := Render(with)
	if n := len(re.FindAllString(got, -1)); n != 6+14 {
		t.Fatalf("found %d line counters and counting rules, want 6+14", n)
	}
	if got, want := re.ReplaceAllString(got, ""), Render(without); got != want {
		t.Errorf("counting changed more than counting:\n%s", got)
	}
}

// TestInline checks which lines are matched without a set, and that a line
// with both protocols still has one rule for each, so it counts a packet once.
func TestInline(t *testing.T) {
	for _, tc := range []struct {
		rule string
		want []string
	}{
		{"10.0.0.2:80/tcp", []string{"ip daddr 10.0.0.2 tcp dport 80"}},
		{"[2001:db8::2]:53/udp", []string{"ip6 daddr 2001:db8::2 udp dport 53"}},
		{"10.0.0.2:53", []string{"ip daddr 10.0.0.2 tcp dport 53", "ip daddr 10.0.0.2 udp dport 53"}},
		{"10.0.0.0/8:80/tcp", []string{"ip daddr . meta l4proto . th dport { 10.0.0.0/8 . tcp . 80 }"}},
		{"10.0.0.2", []string{"ip daddr { 10.0.0.2 }"}},
		{"10.0.0.2:icmp", []string{"icmp type echo-request ip daddr { 10.0.0.2 }"}},
		// A name with several addresses.
		{"[b]:80/tcp", []string{"ip daddr . meta l4proto . th dport { 10.0.0.3 . tcp . 80, 10.0.0.5 . tcp . 80, 10.0.0.7 . tcp . 80 }",
			"ip6 daddr fd00::3 tcp dport 80"}},
	} {
		es, err := rules.Parse(tc.rule)
		if err != nil {
			t.Fatalf("%s: %v", tc.rule, err)
		}
		env := rules.Env{Peers: []rules.Peer{{Name: "b", Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.3"),
			netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("fd00::3")}}}}
		var got []string
		for i, s := range allowSets("", rules.Resolve(es, env, true)) {
			got = append(got, inline(i, "daddr", s.elems)...)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.rule, got, tc.want)
		}
	}
}

// Check validates ruleset text without applying it.
func Check(text string) error {
	_, err := run(text, "--check", "-f", "-")
	return err
}

// TestParseState checks that a real nft listing of the sample (recorded with
// nft 1.1.3: unshare -rn sh -c 'nft -f testdata/sample.nft &&
// nft -j list table bridge cfw') reads back as intended, without root.
func TestParseState(t *testing.T) {
	js, err := os.ReadFile("testdata/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	st, err := parseState(js, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(Intended(sample()), st); d != "" {
		t.Fatalf("listing differs from intent: %s", d)
	}
	for _, n := range counters(sample().Containers[0]) {
		if v, ok := st.Counters[n]; !ok || v != 0 {
			t.Errorf("counter %s reads %d, %v; want 0, true", n, v, ok)
		}
	}
	changed := sample()
	changed.Containers[0].Out.Any = changed.Containers[0].Out.Any[1:]
	if Diff(Intended(changed), st) == "" {
		t.Fatal("Diff missed a changed set")
	}
}
