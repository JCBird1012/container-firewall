package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/JCBird1012/container-firewall/internal/engine"
	"github.com/JCBird1012/container-firewall/internal/netlink"
	"github.com/JCBird1012/container-firewall/internal/nft"
	"github.com/JCBird1012/container-firewall/internal/rules"
)

func TestClassify(t *testing.T) {
	bridge := func(i int, name string) netlink.Link { return netlink.Link{Index: i, Name: name, Kind: "bridge"} }
	w := &world{cfg: rules.Config{Networks: []string{"fw"}}, links: []netlink.Link{
		bridge(1, "docker0"),
		bridge(2, "br-aaaaaaaaaaaa"), // fw
		bridge(3, "br-bbbbbbbbbbbb"), // free
		bridge(4, "br-cccccccccccc"), // created, not listed yet: may become fw
		bridge(5, "virbr0"),          // not Docker's
		{Index: 6, Name: "veth1", Kind: "veth", Master: 2},
	}}
	nets := []engine.Network{
		{ID: "d0", Name: "bridge", Driver: "bridge", Options: map[string]string{"com.docker.network.bridge.name": "docker0"}},
		{ID: "aaaaaaaaaaaa1234", Name: "fw", Driver: "bridge"},
		{ID: "bbbbbbbbbbbb1234", Name: "free", Driver: "bridge"},
	}
	fw, drivers := w.classify(nets)
	if want := []string{"br-bbbbbbbbbbbb", "docker0", "virbr0"}; !slices.Equal(w.open, want) {
		t.Errorf("open = %v, want %v", w.open, want)
	}
	if len(w.unlisted) != 1 || w.unlisted[0].Name != "virbr0" {
		t.Errorf("unlisted = %v, want virbr0 only", w.unlisted)
	}
	if len(fw) != 1 || !fw[2] {
		t.Errorf("filtered bridges = %v, want index 2", fw)
	}
	if w.bridges["fw"] != "br-aaaaaaaaaaaa" || drivers["d0"] != "bridge" {
		t.Errorf("bridges = %v, drivers = %v", w.bridges, drivers)
	}
	if want := map[string]int{"d0": 1, "aaaaaaaaaaaa1234": 2, "bbbbbbbbbbbb1234": 3}; !maps.Equal(w.bridgeOf, want) {
		t.Errorf("bridgeOf = %v, want %v", w.bridgeOf, want)
	}
}

// Podman's bridges aren't named after the network ID.
func TestClassifyPodman(t *testing.T) {
	w := &world{podman: true, cfg: rules.Config{Networks: []string{"fw"}}, links: []netlink.Link{
		{Index: 1, Name: "podman1", Kind: "bridge"},         // fw
		{Index: 2, Name: "podman2", Kind: "bridge"},         // free
		{Index: 3, Name: "br-cccccccccccc", Kind: "bridge"}, // Docker's, on the same host
	}}
	fw, _ := w.classify([]engine.Network{
		{ID: "aaaaaaaaaaaa1234", Name: "fw", Driver: "bridge", Bridge: "podman1"},
		{ID: "bbbbbbbbbbbb1234", Name: "free", Driver: "bridge", Bridge: "podman2"},
	})
	if want := []string{"br-cccccccccccc", "podman2"}; !slices.Equal(w.open, want) {
		t.Errorf("open = %v, want %v", w.open, want)
	}
	if len(fw) != 1 || !fw[1] || w.bridges["fw"] != "podman1" {
		t.Errorf("filtered bridges = %v %v, want podman1", fw, w.bridges)
	}
}

func TestMatchPorts(t *testing.T) {
	mac1, _ := net.ParseMAC("02:42:0a:00:00:02")
	mac2, _ := net.ParseMAC("02:42:0a:01:00:02")
	const nsid = 5
	var info engine.Container
	info.NetworkSettings.Networks = map[string]engine.Endpoint{
		"fw": {NetworkID: "n1", MacAddress: mac1.String(), IPAddress: "10.0.0.2",
			GlobalIPv6Address: "fd00::2", GlobalIPv6PrefixLen: 64},
		"other": {NetworkID: "n2", MacAddress: mac2.String(), IPAddress: "10.1.0.2"},
	}
	// eth0 (2) on fw's bridge (100) through veth 10, eth1 (3) on other's (101)
	// through veth 11.
	fixture := func() ([]netlink.Link, map[int]netlink.Link, map[string]int) {
		inside := []netlink.Link{
			{Index: 1, Name: "lo"},
			{Index: 2, Kind: "veth", MAC: mac1, Peer: 10},
			{Index: 3, Kind: "veth", MAC: mac2, Peer: 11},
		}
		byIndex := map[int]netlink.Link{
			10: {Index: 10, Kind: "veth", Master: 100, PeerNetns: nsid, Peer: 2},
			11: {Index: 11, Kind: "veth", Master: 101, PeerNetns: nsid, Peer: 3},
		}
		return inside, byIndex, map[string]int{"n1": 100, "n2": 101}
	}
	for _, tc := range []struct {
		name  string
		edit  func(inside []netlink.Link, byIndex map[int]netlink.Link, bridgeOf map[string]int)
		fw    int // host veth found for fw, or 0
		other int
	}{
		{"as Docker set it up", func([]netlink.Link, map[int]netlink.Link, map[string]int) {}, 10, 11},
		{"MACs swapped inside", func(in []netlink.Link, _ map[int]netlink.Link, _ map[string]int) {
			in[1].MAC, in[2].MAC = mac2, mac1
		}, 0, 0},
		{"host side on another bridge", func(_ []netlink.Link, h map[int]netlink.Link, _ map[string]int) {
			l := h[10]
			l.Master = 101
			h[10] = l
		}, 0, 11},
		{"network's bridge unknown", func(_ []netlink.Link, _ map[int]netlink.Link, b map[string]int) {
			delete(b, "n1")
		}, 0, 11},
		{"host side not attached", func(_ []netlink.Link, h map[int]netlink.Link, b map[string]int) {
			l := h[10]
			l.Master, b["n1"] = 0, 0
			h[10] = l
		}, 0, 11},
		{"peer in another namespace", func(_ []netlink.Link, h map[int]netlink.Link, _ map[string]int) {
			l := h[10]
			l.PeerNetns = nsid + 1
			h[10] = l
		}, 0, 11},
		{"host side's peer is another link", func(_ []netlink.Link, h map[int]netlink.Link, _ map[string]int) {
			l := h[10]
			l.Peer = 3
			h[10] = l
		}, 0, 11},
		{"host side not a veth", func(_ []netlink.Link, h map[int]netlink.Link, _ map[string]int) {
			l := h[10]
			l.Kind = "dummy"
			h[10] = l
		}, 0, 11},
		{"inside link not a veth", func(in []netlink.Link, _ map[int]netlink.Link, _ map[string]int) {
			in[1].Kind = "macvlan"
		}, 0, 11},
	} {
		inside, byIndex, bridgeOf := fixture()
		tc.edit(inside, byIndex, bridgeOf)
		ports := matchPorts(&info, []string{"fw", "other"}, nsid, inside, byIndex, bridgeOf)
		if got := ports["fw"].Ifindex; got != tc.fw {
			t.Errorf("%s: fw on veth %d, want %d", tc.name, got, tc.fw)
		}
		if got := ports["other"].Ifindex; got != tc.other {
			t.Errorf("%s: other on veth %d, want %d", tc.name, got, tc.other)
		}
	}
	inside, byIndex, bridgeOf := fixture()
	p := matchPorts(&info, []string{"fw"}, nsid, inside, byIndex, bridgeOf)["fw"]
	if p.IPv4.String() != "10.0.0.2" || p.IPv6.String() != "fd00::2" || p.Subnet6.String() != "fd00::/64" || p.MAC.String() != mac1.String() {
		t.Errorf("fw port = %+v", p)
	}
}

func TestComposeService(t *testing.T) {
	labels := map[string]string{serviceLabel: "db", projectLabel: "app"}
	for _, tc := range []struct {
		why    string
		name   string
		labels map[string]string
		want   string
	}{
		{"no labels", "app-db-1", nil, ""},
		{"Compose name", "app-db-1", labels, "db"},
		{"Compose name, scaled", "app-db-12", labels, "db"},
		{"compose run", "app-db-run-25701f9125fe", labels, "db"},
		{"other name", "evil", labels, ""},
		{"another service's name", "app-web-1", labels, ""},
		{"not a number", "app-db-x", labels, ""},
		{"run without an ID", "app-db-run-", labels, ""},
		{"no number", "app-db-", labels, ""},
		{"longer name", "app-db-1-x", labels, ""},
		{"no project label", "-db-1", map[string]string{serviceLabel: "db"}, ""},
	} {
		if got := composeService(tc.name, tc.labels); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.why, got, tc.want)
		}
	}
}

// TestGatherUnreadable checks that a running container Docker can't answer
// about keeps its veths as last read, under the current rules, and that one
// never read stays blocked.
func TestGatherUnreadable(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sock := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			io.WriteString(w, `{"Version":"29.0.0","Components":[{"Name":"Engine"}]}`)
		case "/networks":
			io.WriteString(w, `[{"Id":"aaaaaaaaaaaa1234","Name":"fw","Driver":"bridge"}]`)
		case "/containers/json":
			io.WriteString(w, `[{"Id":"`+id+`"}]`)
		default: // inspect
			http.Error(w, "busy", http.StatusInternalServerError)
		}
	})}
	go srv.Serve(l)
	defer srv.Close()
	dc := engine.New(sock)
	cfg := rules.ParseConfig([]rules.File{{Name: "rules", Text: "network fw\nallow [web] -> internet\n"}})

	old := &ctr{info: &engine.Container{ID: id}, name: "web", ports: []nft.Port{{Ifindex: 11}}}
	w, err := gather(context.Background(), dc, cfg, map[string]*ctr{id: old})
	if err != nil {
		t.Fatal(err)
	}
	if len(w.ctrs) != 1 || len(w.ctrs[0].ports) != 1 || w.ctrs[0].ports[0].Ifindex != 11 || len(w.ctrs[0].out) != 1 || len(w.problems) != 1 {
		t.Errorf("with a previous read: ctrs %+v problems %v, want web on veth 11 with its rule", w.ctrs, w.problems)
	}
	if old.out != nil {
		t.Errorf("the previous read was changed")
	}

	if w, err = gather(context.Background(), dc, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if len(w.ctrs) != 0 || len(w.problems) != 1 {
		t.Errorf("never read: ctrs %+v problems %v, want it left out (blocked)", w.ctrs, w.problems)
	}
}

// TestGatherNoVeth checks that a container whose veth isn't found, as when it
// restarts meanwhile, is read once more, and only once.
func TestGatherNoVeth(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sock := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var lists atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			io.WriteString(w, `{"Version":"29.0.0","Components":[{"Name":"Engine"}]}`)
		case "/networks":
			io.WriteString(w, `[{"Id":"aaaaaaaaaaaa1234","Name":"fw","Driver":"bridge"}]`)
		case "/containers/json":
			lists.Add(1)
			io.WriteString(w, `[{"Id":"`+id+`"}]`)
		default: // inspect
			fmt.Fprintf(w, `{"Id":"%s","Name":"/web","State":{"Running":true,"Pid":%d},"NetworkSettings":{"Networks":{"fw":{"NetworkID":"aaaaaaaaaaaa1234","MacAddress":"02:00:00:00:00:99","IPAddress":"10.0.0.9"}}}}`, id, os.Getpid())
		}
	})}
	go srv.Serve(l)
	defer srv.Close()
	cfg := rules.ParseConfig([]rules.File{{Name: "rules", Text: "network fw\nallow [web] -> internet\n"}})
	w, err := gather(context.Background(), engine.New(sock), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.ctrs) != 1 || !w.ctrs[0].noVeth {
		t.Fatalf("ctrs %+v, want web without a veth", w.ctrs)
	}
	if n := lists.Load(); n != 2 {
		t.Errorf("read %d times, want 2", n)
	}
}

func TestBootRuleset(t *testing.T) {
	dir := t.TempDir()
	rulesPath, rulesDir = filepath.Join(dir, "rules"), filepath.Join(dir, "rules.d")
	activeFile, stateFile = filepath.Join(dir, "rules.json"), filepath.Join(dir, "open-bridges")
	active := func(text string) {
		if _, err := saveActive([]rules.File{{Name: "rules", Text: text}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveOpen([]string{"fw"}, []string{"docker0", "br-bbbbbbbbbbbb"}); err != nil {
		t.Fatal(err)
	}
	if got := bootRuleset().Open; len(got) != 0 {
		t.Errorf("open = %v without active rules, want none", got)
	}
	active("network fw\n")
	// Edited rules that weren't applied don't count.
	if err := os.WriteFile(rulesPath, []byte("network fw\nnetwork two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := bootRuleset().Open; !slices.Equal(got, []string{"docker0", "br-bbbbbbbbbbbb"}) {
		t.Errorf("open = %v, want the recorded bridges", got)
	}
	// A record made for other networks opens nothing.
	active("network fw\nnetwork two\n")
	if got := bootRuleset().Open; len(got) != 0 {
		t.Errorf("open = %v for a record of other networks, want none", got)
	}
}

// TestUpstreamDNS checks which servers the dns target opens: only what the
// host's administrator set, never the container's own resolv.conf.
func TestUpstreamDNS(t *testing.T) {
	dir := t.TempDir()
	hostResolvConf, resolvedConf = filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "resolved.conf")
	daemonJSON = filepath.Join(dir, "daemon.json")
	write := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(resolvedConf, "nameserver 192.168.1.1\nnameserver fe80::1%eth0\n")
	ctr := func(dns []string, networks ...string) *engine.Container {
		c := &engine.Container{}
		c.HostConfig.DNS = dns
		c.NetworkSettings.Networks = map[string]engine.Endpoint{}
		for _, n := range networks {
			c.NetworkSettings.Networks[n] = engine.Endpoint{}
		}
		return c
	}
	for _, tc := range []struct {
		name, resolv string
		ctr          *engine.Container
		daemon       string // daemon.json
		direct, via  string
	}{
		{"--dns wins", "nameserver 10.0.0.53\n", ctr([]string{"9.9.9.9"}, "fw"), `{"dns": ["1.1.1.1"]}`, "[9.9.9.9]", "[]"},
		{"daemon.json next", "nameserver 10.0.0.53\n", ctr(nil, "fw"), `{"dns": ["1.1.1.1", "bad"]}`, "[1.1.1.1]", "[]"},
		{"host resolv.conf last", "nameserver 10.0.0.53\n", ctr(nil, "fw"), `{}`, "[10.0.0.53]", "[]"},
		{"unreadable daemon.json: host resolv.conf", "nameserver 10.0.0.53\n", ctr(nil, "fw"), `{"dns": [`, "[10.0.0.53]", "[]"},
		{"loopback stub: its upstreams, stub via host", "nameserver 127.0.0.53\n", ctr(nil, "fw"), ``, "[192.168.1.1 fe80::1]", "[127.0.0.53]"},
		{"default bridge falls back to Google", "nameserver 127.0.0.1\n", ctr([]string{"127.0.0.1"}, "bridge"), ``, "[8.8.8.8 8.8.4.4]", "[]"},
	} {
		write(hostResolvConf, tc.resolv)
		write(daemonJSON, tc.daemon)
		direct, via := upstreamDNS(tc.ctr, defaultDNS(false))
		if fmt.Sprint(direct) != tc.direct || fmt.Sprint(via) != tc.via {
			t.Errorf("%s: direct %v via host %v, want %s %s", tc.name, direct, via, tc.direct, tc.via)
		}
	}
}

// TestHoldUnlisted checks that a bridge Docker doesn't list stays blocked
// while a filtered network is missing, as it may be that network's.
func TestHoldUnlisted(t *testing.T) {
	br := func(i int, name string) netlink.Link { return netlink.Link{Index: i, Name: name, Kind: "bridge"} }
	world := func(missing bool) *world {
		w := &world{cfg: rules.Config{Networks: []string{"fw"}}, bridges: map[string]string{},
			open: []string{"docker0", "lxcbr0", "virbr1"}, unlisted: []netlink.Link{br(5, "lxcbr0"), br(6, "virbr1")}}
		if !missing {
			w.bridges["fw"] = "br-aaaaaaaaaaaa"
		}
		return w
	}
	w := world(true)
	cleared := w.holdUnlisted(map[int]bool{5: true})
	if !slices.Equal(w.open, []string{"docker0", "lxcbr0"}) || !slices.Equal(w.held, []string{"virbr1"}) {
		t.Errorf("fw missing: open %v held %v, want virbr1 held", w.open, w.held)
	}
	w = world(false)
	cleared = w.holdUnlisted(cleared)
	if len(w.open) != 3 || len(w.held) != 0 || !cleared[6] {
		t.Errorf("fw exists: open %v held %v, want all open", w.open, w.held)
	}
	w = world(true)
	w.unlisted[1].Index = 7 // virbr1 deleted and created again
	if w.holdUnlisted(cleared); !slices.Equal(w.held, []string{"virbr1"}) {
		t.Errorf("a recreated bridge: held %v, want it judged again", w.held)
	}
}

// TestLostSince checks which containers cfw run cuts after a restart: those
// whose sets lost anything, not those that kept or gained.
func TestLostSince(t *testing.T) {
	mac, _ := net.ParseMAC("02:42:0a:c9:fa:02")
	c := func(out ...string) nft.Container {
		var rs []rules.Range
		for _, a := range out {
			rs = append(rs, rules.AddrRange(netip.MustParseAddr(a)))
		}
		return nft.Container{ID: "0123456789abcdef0123456789abcdef", Out: rules.Allow{Any: rules.Normalize(rs)},
			Ports: []nft.Port{{Ifindex: 11, MAC: mac, IPv4: netip.MustParseAddr("10.0.0.2")}}}
	}
	prev := nft.Intended(nft.Ruleset{Containers: []nft.Container{c("1.1.1.1", "2.2.2.2")}})
	for _, tc := range []struct {
		c    nft.Container
		lost bool
	}{
		{c("1.1.1.1", "2.2.2.2"), false},
		{c("1.1.1.1", "2.2.2.2", "3.3.3.3"), false},
		{c("1.1.1.1"), true},
	} {
		if lostSince(prev, tc.c) != tc.lost {
			t.Errorf("out %v: lost = %v, want %v", tc.c.Out.Any, !tc.lost, tc.lost)
		}
	}
	if !lostSince(prev, c()) {
		t.Errorf("losing its last permission, and so its set, doesn't count as a loss")
	}
	open := c()
	open.Open, open.Out.Any = true, rules.Normalize([]rules.Range{rules.PrefixRange(netip.MustParsePrefix("0.0.0.0/0"))})
	if lostSince(prev, open) {
		t.Errorf("a container no longer enforced has lost nothing")
	}
	wasOpen := nft.Intended(nft.Ruleset{Containers: []nft.Container{open}})
	if lostSince(wasOpen, open) {
		t.Errorf("a container still open has lost nothing")
	}
	if !lostSince(wasOpen, c("1.1.1.1")) {
		t.Errorf("a container that was open and is now enforced has lost permissions")
	}
	// As cfw kept them before it left out sets that no rule uses.
	wasOpen.Sets[nft.Key(open.ID)+"_o4"] = []string{"0.0.0.0-255.255.255.255"}
	if lostSince(wasOpen, open) {
		t.Errorf("an open container lost something to an upgrade")
	}
	readdressed := c("1.1.1.1", "2.2.2.2")
	readdressed.Ports = []nft.Port{{Ifindex: 11, MAC: mac, IPv4: netip.MustParseAddr("10.0.0.3")}}
	if !lostSince(prev, readdressed) {
		t.Errorf("a container with another address has lost its old one")
	}
	moved := open
	moved.Ports = []nft.Port{{Ifindex: 11, MAC: mac, IPv4: netip.MustParseAddr("10.0.0.3")}}
	if !lostSince(wasOpen, moved) {
		t.Errorf("an open container with another address has lost its old one")
	}
	other := c()
	other.ID = "fedcba9876543210fedcba9876543210"
	if lostSince(prev, other) {
		t.Errorf("a container new to the table has lost nothing")
	}
}

// TestCutOnce checks that a container coming back with another address costs
// the same few deletions however many peers could reach it, and that a peer
// that lost its permission without moving is still cut from each.
func TestCutOnce(t *testing.T) {
	dir := t.TempDir()
	defer func(p string) { conntrackPath = p }(conntrackPath)
	conntrackPath = filepath.Join(dir, "conntrack")
	if err := os.WriteFile(conntrackPath, []byte("#!/bin/sh\necho \"$*\" >>"+dir+"/log\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}) }
	ctr := func(i, at int, peers ...int) nft.Container {
		var rs []rules.Range
		for _, p := range peers {
			rs = append(rs, rules.AddrRange(addr(p)))
		}
		return nft.Container{ID: fmt.Sprintf("%064x", i), Ports: []nft.Port{{Ifindex: at, IPv4: addr(at)}}, In: rules.Allow{Any: rules.Normalize(rs)}}
	}
	old, next := map[string]nft.Container{}, map[string]nft.Container{}
	add := func(m map[string]nft.Container, c nft.Container) { m[c.ID] = c }
	// 2 and 3 have adjacent addresses, and both restart: 2 moves to 100, and 3
	// is gone. Everyone could be reached by both, and by 4, which stays.
	add(old, ctr(2, 2))
	add(old, ctr(3, 3))
	add(next, ctr(2, 100))
	for i := 10; i < 30; i++ {
		add(old, ctr(i, i, 2, 3, 4))
		add(next, ctr(i, i, 100, 4))
	}
	add(old, ctr(30, 30, 4))
	add(next, ctr(30, 30)) // 4 may no longer reach it

	left := released(old, next)
	slices.SortFunc(left, netip.Addr.Compare)
	if want := []netip.Addr{addr(2), addr(3)}; !slices.Equal(left, want) {
		t.Fatalf("released %v, want %v", left, want)
	}
	r := &runner{pending: map[netip.Addr]bool{}}
	for id, c := range old {
		if n, ok := next[id]; ok {
			r.cutRevoked(c, n, left)
		}
	}
	b, _ := os.ReadFile(dir + "/log")
	got := strings.Split(strings.TrimSpace(string(b)), "\n")
	want := []string{
		"-D -f ipv4 --orig-src 10.0.0.30 --orig-dst 10.0.0.4", "-D -f ipv4 --orig-src 10.0.0.4 --orig-dst 10.0.0.30",
		"-D -f ipv4 --reply-src 10.0.0.30 --reply-dst 10.0.0.4", "-D -f ipv4 --reply-src 10.0.0.4 --reply-dst 10.0.0.30",
	}
	if !slices.Equal(got, want) {
		t.Errorf("deletions:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSaw(t *testing.T) {
	for _, tc := range []struct {
		seen, gen uint32
		want      bool
	}{{0, 0, false}, {0, 5, false}, {5, 5, true}, {5, 4, true}, {5, 6, false}, {2, 1<<32 - 1, true}, {1<<32 - 1, 2, false}} {
		if got := (&runner{seen: tc.seen}).saw(tc.gen); got != tc.want {
			t.Errorf("seen %d: saw(%d) = %v, want %v", tc.seen, tc.gen, got, tc.want)
		}
	}
}

func TestPeerPort(t *testing.T) {
	es, err := rules.Parse("10.118.5.0/24:icmp, 10.118.5.0/24:554, [2001:db8::1]:443/tcp, dns, internet, [db]:5432/udp, [mme]:36412/sctp")
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]string{
		{"10.118.5.0/24", "icmp"}, {"10.118.5.0/24", "554"}, {"2001:db8::1", "443/tcp"},
		{"dns", "53"}, {"internet", "any"}, {"[db]", "5432/udp"}, {"[mme]", "36412/sctp"},
	}
	if len(es) != len(want) {
		t.Fatalf("parsed %d entries, want %d", len(es), len(want))
	}
	for i, e := range es {
		if peer, port := peerPort(e); peer != want[i][0] || port != want[i][1] {
			t.Errorf("peerPort(%s) = %s %s, want %s %s", e, peer, port, want[i][0], want[i][1])
		}
	}
}

// TestSCTPNeedsTracking checks that rules naming SCTP, and only those, are an
// error on a kernel that can't track it, active ones included.
func TestSCTPNeedsTracking(t *testing.T) {
	dir := t.TempDir()
	defer func(a, p, s string) { activeFile, nft.Path, nft.SCTPTracking = a, p, s }(activeFile, nft.Path, nft.SCTPTracking)
	activeFile, nft.Path, nft.SCTPTracking = filepath.Join(dir, "rules.json"), filepath.Join(dir, "nft"), filepath.Join(dir, "sctp")
	files := func(port string) []rules.File {
		return []rules.File{{Name: "r", Text: "network fw\nallow [a] -> [b]:" + port + "\n"}}
	}
	if cfg := parseRules(files("5000")); len(cfg.Errors) != 0 {
		t.Errorf("rules without sctp: %q", cfg.Errors)
	}
	if _, err := saveActive(files("5000/sctp")); err != nil {
		t.Fatal(err)
	}
	if cfg, _, err := loadActive(); err != nil || len(cfg.Errors) != 1 || !strings.HasPrefix(cfg.Errors[0], "r:2: /sctp needs") {
		t.Errorf("without tracking: %q, %v; want one error at r:2", cfg.Errors, err)
	}
	if err := os.WriteFile(nft.SCTPTracking, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if cfg, _, err := loadActive(); err != nil || len(cfg.Errors) != 0 {
		t.Errorf("with tracking: %q, %v", cfg.Errors, err)
	}
}

// TestSharing checks that a rule naming a container that uses a filtered
// container's network says whose rules it gets.
func TestSharing(t *testing.T) {
	const vpnID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg := rules.ParseConfig([]rules.File{{Name: "rules", Text: "network fw\nallow [vpn] -> internet\nallow [app], [sc], [tool], [lone], [nobody] -> internet\n"}})
	w := &world{cfg: cfg, ctrs: []*ctr{{info: &engine.Container{ID: vpnID}, name: "vpn"}}}
	sum := func(name, mode string, labels map[string]string) engine.Summary {
		s := engine.Summary{Names: []string{"/" + name}, Labels: labels}
		s.HostConfig.NetworkMode = mode
		return s
	}
	all := []engine.Summary{
		sum("app", "container:vpn", nil),
		sum("p-sc-1", "container:"+vpnID, map[string]string{serviceLabel: "sc", projectLabel: "p"}),
		sum("tool", "container:"+vpnID[:12], nil),
		sum("lone", "container:elsewhere", nil), // not a filtered container
		sum("vpn2", "default", nil),
	}
	got := w.sharing(all)
	want := map[string]string{"app": "vpn", "sc": "vpn", "tool": "vpn"}
	if !maps.Equal(got, want) {
		t.Errorf("sharing = %v, want %v", got, want)
	}
	w.sharers = got
	u := w.unmatched()
	if len(u) != 5 {
		t.Fatalf("unmatched = %q, want 5 names", u)
	}
	for _, x := range u {
		shared := slices.ContainsFunc([]string{"[app]", "[sc]", "[tool]"}, func(n string) bool { return strings.Contains(x, n+" matches") })
		if hint := strings.Contains(x, "gets [vpn]'s rules; name [vpn] instead"); hint != shared {
			t.Errorf("%q: hint %v, want %v", x, hint, shared)
		}
	}
}

// Trusted and partial networks, and Podman's resolver.
func TestModes(t *testing.T) {
	cfg := rules.ParseConfig([]rules.File{{Name: "r", Text: "network shared partial\nnetwork priv trusted\nenforce [vault]\nallow [web] -> [vault]:80/tcp, [app]:80/tcp\n"}})
	if len(cfg.Errors) > 0 {
		t.Fatal(cfg.Errors)
	}
	mk := func(i int, name string, nets map[string]string) *ctr {
		c := &ctr{name: name, info: &engine.Container{ID: strings.Repeat(fmt.Sprint(i), 64)}, ports: []nft.Port{{Ifindex: i}}, others: []int{i + 10}}
		c.info.NetworkSettings.Networks = map[string]engine.Endpoint{}
		for n, a := range nets {
			c.info.NetworkSettings.Networks[n] = engine.Endpoint{IPAddress: a}
			c.addrs = append(c.addrs, netip.MustParseAddr(a))
		}
		c.setRules(cfg)
		return c
	}
	w := &world{cfg: cfg, ctrs: []*ctr{
		mk(1, "web", map[string]string{"shared": "10.0.0.1"}),
		mk(2, "vault", map[string]string{"shared": "10.0.0.2"}),
		mk(3, "app", map[string]string{"shared": "10.0.0.3", "priv": "10.1.0.3"}),
		mk(4, "redis", map[string]string{"priv": "10.1.0.4"}),
	}}
	rs := w.ruleset()
	if got := []bool{rs.Containers[0].Open, rs.Containers[1].Open, rs.Containers[2].Open, rs.Containers[3].Open}; !slices.Equal(got, []bool{true, false, false, false}) {
		t.Errorf("open = %v, want web only", got)
	}
	if want := []int{12, 13, 14}; !slices.Equal(rs.Blocked, want) {
		t.Errorf("blocked = %v, want %v: not those of the open container", rs.Blocked, want)
	}
	if got := fmt.Sprint(rs.Containers[2].Out.Any, rs.Containers[3].In.Any); got != "[10.1.0.4] [10.1.0.3]" {
		t.Errorf("trusted peers = %s, want only each other's address there", got)
	}
	if got := rs.Containers[1].Out; len(got.Any)+len(got.Ports) != 0 {
		t.Errorf("vault out = %v, want nothing", got)
	}

	// Enforced since it was last read: its other veths must be blocked too.
	cfg.Enforce = append(cfg.Enforce, rules.Enforced{Name: "web"})
	w.ctrs[0].setRules(cfg)
	if rs := w.ruleset(); rs.Containers[0].Open || !slices.Contains(rs.Blocked, 11) {
		t.Errorf("newly enforced: open %v, blocked %v", rs.Containers[0].Open, rs.Blocked)
	}
}
