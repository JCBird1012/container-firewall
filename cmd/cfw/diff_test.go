package main

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/JCBird1012/container-firewall/internal/engine"
	"github.com/JCBird1012/container-firewall/internal/nft"
	"github.com/JCBird1012/container-firewall/internal/rules"
)

// testWorld puts running containers, given as "name@network@address", in a
// world under the rules text. A container counts as filtered only on the
// networks the rules name, as gather sees it.
func testWorld(text string, ctrs ...string) *world {
	cfg := rules.ParseConfig([]rules.File{{Name: "rules", Text: text}})
	w := &world{cfg: cfg}
	for i, s := range ctrs {
		f := strings.Split(s, "@")
		a := netip.MustParseAddr(f[2])
		info := &engine.Container{ID: fmt.Sprintf("%016x", i+1) + strings.Repeat("0", 48)}
		info.NetworkSettings.Networks = map[string]engine.Endpoint{f[1]: {IPAddress: a.String()}}
		filtered := false
		for _, n := range cfg.Networks {
			filtered = filtered || n == f[1]
		}
		if !filtered {
			continue
		}
		c := &ctr{info: info, name: f[0], addrs: []netip.Addr{a}, ports: []nft.Port{{Ifindex: 10 + i, IPv4: a}}}
		c.in, c.out = cfg.For(c.name, "")
		w.ctrs = append(w.ctrs, c)
	}
	return w
}

func TestDiff(t *testing.T) {
	ctrs := []string{"proxy@web@10.0.0.2", "api@web@10.0.0.3", "db@web@10.0.0.4", "metrics@admin@10.1.0.2", "idle@web@10.0.0.5"}
	was := testWorld(`network web
allow internet -> [proxy]:443/tcp
allow [proxy] -> [api]:3000/tcp
allow [api] -> [db]:5432/tcp, 10.10.20.20:8443/tcp
allow 10.10.30.0/24 -> [db]:5432/tcp
`, ctrs...)
	now := testWorld(`network web
network admin
allow internet -> [proxy]:443/tcp
allow [proxy] -> [api]:3000/tcp
allow [api] -> [db]:5432/tcp, 10.10.20.21:8443/tcp
allow [metrics] -> [api]:9100/tcp
allow 10.10.30.0/24 -> [proxy]:22/tcp
`, ctrs...)
	want := `+ network admin

[api]
  + in  [metrics]      9100/tcp
  - out 10.10.20.20    8443/tcp
  + out 10.10.20.21    8443/tcp

[db]
  - in  10.10.30.0/24  5432/tcp

[metrics]
  + out [api]          9100/tcp

[proxy]
  + in  10.10.30.0/24  22/tcp

4 containers change
`
	if got := diff(was, now); got != want {
		t.Errorf("diff =\n%s\nwant\n%s", got, want)
	}

	back := `- network admin

[api]
  - in  [metrics]      9100/tcp
  - out 10.10.20.21    8443/tcp
  + out 10.10.20.20    8443/tcp

[db]
  + in  10.10.30.0/24  5432/tcp

[metrics]
  - out [api]          9100/tcp

[proxy]
  - in  10.10.30.0/24  22/tcp

4 containers change
`
	if got := diff(now, was); got != back {
		t.Errorf("diff back =\n%s\nwant\n%s", got, back)
	}
	if got := diff(now, now); got != "no running container's rules change\n" {
		t.Errorf("no change: %q", got)
	}
	// A container that started between the two reads is no change.
	later := testWorld(`network web
allow [late] -> internet
`, append(ctrs, "late@web@10.0.0.9")...)
	if got := diff(testWorld("network web\nallow [late] -> internet\n", ctrs...), later); got != "no running container's rules change\n" {
		t.Errorf("a container started meanwhile: %q", got)
	}
}

// TestShow checks the container listing of cfw check (rows by peer) and cfw
// stats (rows by peer and port, with counts and drops).
func TestShow(t *testing.T) {
	w := testWorld("network web\nallow [proxy] -> [api]:3000/tcp, [api]:icmp, internet:443/tcp\n",
		"proxy@web@10.0.0.2", "api@web@10.0.0.3")
	w.bridges = map[string]string{"web": "br-web"}
	for _, c := range w.ctrs {
		c.ports = nil
	}
	if got, want := w.show(nil), `network web (bridge br-web)

  [api]
    in     [proxy]     3000/tcp, icmp

  [proxy]
    out    [api]       3000/tcp, icmp
           internet    443/tcp
`; got != want {
		t.Errorf("check:\n%s\nwant:\n%s", got, want)
	}
	api, proxy := w.ctrs[1].info.ID, w.ctrs[0].info.ID
	counts := map[string]uint64{
		nft.CounterName(api, "in", "[proxy] 3000/tcp"): 1532, nft.CounterName(api, "in", ""): 7,
		nft.CounterName(proxy, "out", "internet 443/tcp"): 12, nft.CounterName(proxy, "out", ""): 0,
	}
	if got, want := w.show(counts), `network web (bridge br-web)

  [api]
    in     [proxy]     3000/tcp    1532
           [proxy]     icmp           -
           dropped                    7
    out    dropped                    -

  [proxy]
    in     dropped                    -
    out    [api]       3000/tcp       -
           [api]       icmp           -
           internet    443/tcp       12
           dropped                    0
`; got != want {
		t.Errorf("stats:\n%s\nwant:\n%s", got, want)
	}
}

func TestOnly(t *testing.T) {
	w := testWorld("network web\nnetwork admin\n", "proxy@web@10.0.0.2", "api@web@10.0.0.3", "metrics@admin@10.1.0.2")
	w.ctrs[1].service = "backend"
	if !w.only("backend") || len(w.ctrs) != 1 || w.ctrs[0].name != "api" || !slices.Equal(w.cfg.Networks, []string{"web"}) {
		t.Errorf("only(backend) kept %d containers, networks %v; want api on web", len(w.ctrs), w.cfg.Networks)
	}
	if w.only("nobody") {
		t.Error("only(nobody) matched")
	}
}

// A network's mode changes what its containers may do, even for one that was
// on a trusted network already.
func TestDiffModes(t *testing.T) {
	build := func(text string) *world {
		w := testWorld(text, "app@a@10.0.0.2")
		c := w.ctrs[0]
		c.info.NetworkSettings.Networks["b"] = engine.Endpoint{IPAddress: "10.1.0.2"}
		c.setRules(w.cfg)
		return w
	}
	want := `- network b
+ network b trusted

[app]
  + in  trusted b  any
  + out trusted b  any

1 container changes
`
	if got := diff(build("network a trusted\nnetwork b\n"), build("network a trusted\nnetwork b trusted\n")); got != want {
		t.Errorf("diff =\n%s\nwant\n%s", got, want)
	}
}

func TestEngineSock(t *testing.T) {
	dir := t.TempDir()
	d, p, f := dockerSock, podmanSock, engineFile
	defer func() { dockerSock, podmanSock, engineFile = d, p, f }()
	dockerSock, podmanSock, engineFile = dir+"/docker", dir+"/podman", dir+"/engine"
	check := func(want string) { // "": refused
		t.Helper()
		if s, err := engineSock(); s != want || (err != nil) != (want == "") {
			t.Errorf("got %q, %v, want %q", s, err, want)
		}
	}
	touch := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	touch(podmanSock, "")
	check(podmanSock)
	if err := os.Symlink(podmanSock, dockerSock); err != nil {
		t.Fatal(err)
	}
	check(podmanSock)
	os.Remove(dockerSock)
	touch(dockerSock, "")
	check("")
	defer func() { engineName = "" }()
	engineName = "docker"
	check(dockerSock)
	engineName = "podman"
	check(podmanSock)
	engineName = ""
	touch(engineFile, podmanSock+"\n")
	check(podmanSock)
}
