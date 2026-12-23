package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/JCBird1012/container-firewall/internal/engine"
	"github.com/JCBird1012/container-firewall/internal/netlink"
	"github.com/JCBird1012/container-firewall/internal/nft"
	"github.com/JCBird1012/container-firewall/internal/rules"
)

// ctr is a running container on the filtered networks, as cfw sees it.
type ctr struct {
	info     *engine.Container
	name     string
	service  string // compose service, if any
	in, out  []rules.Entry
	ports    []nft.Port // its veths on the filtered networks
	others   []int      // its veths on other networks, dropped unless open
	open     bool       // not to be filtered: see rules.Config.LeftAlone
	noVeth   bool       // a veth it should have wasn't found
	addrs    []netip.Addr
	gateways []netip.Addr
	dns      []netip.Addr
	errors   []string // things that leave it unprotected or not as configured
	warnings []string
}

// world is one snapshot of everything rules depend on.
type world struct {
	cfg       rules.Config
	podman    bool
	bridges   map[string]string       // filtered network -> its bridge device, for those that exist
	bridgeOf  map[string]int          // bridge network ID -> its bridge's index, for those that exist
	resolvers map[string][]netip.Addr // network -> where Podman's resolver listens
	open      []string
	unlisted  []netlink.Link // bridges in open that Docker doesn't list
	held      []string       // of those, the ones cfw run keeps blocked
	ctrs      []*ctr
	hostAddrs []netip.Addr
	links     []netlink.Link
	byIndex   map[int]netlink.Link // links by index
	unknown   []netlink.Link       // ports of filtered bridges with no container behind them
	sharers   map[string]string    // a name in the rules -> the container whose network it shares
	problems  []string             // containers or networks that couldn't be handled
}

// gather reads Docker and the kernel. It fails only if they can't be read.
// prev holds the containers as last read, by ID: a running container Docker
// can't answer about now keeps its veths and addresses from then, so a slow
// answer never cuts it off.
func gather(ctx context.Context, dc *engine.Client, cfg rules.Config, prev map[string]*ctr) (*world, error) {
	w, err := snapshot(ctx, dc, cfg, prev)
	// A container that restarts keeps its ID, so the links may have been read
	// between its old veth and its new one. Reading again is much cheaper than
	// loading rules without it, and then loading them again.
	if err == nil && slices.ContainsFunc(w.ctrs, func(c *ctr) bool { return c.noVeth }) {
		return snapshot(ctx, dc, cfg, prev)
	}
	return w, err
}

// snapshot is one reading for gather.
func snapshot(ctx context.Context, dc *engine.Client, cfg rules.Config, prev map[string]*ctr) (*world, error) {
	v, err := dc.Version(ctx)
	if err != nil {
		return nil, err
	}
	if engineName != "" && (engineName == "podman") != v.Podman() {
		sock, _ := engineSock()
		return nil, fmt.Errorf("the engine at %s isn't %s", sock, engineName)
	}
	w := &world{cfg: cfg, podman: v.Podman()}
	nets, err := dc.Networks(ctx, v)
	if err != nil {
		return nil, err
	}
	var ids []string
	if slices.ContainsFunc(nets, func(n engine.Network) bool { return slices.Contains(cfg.Networks, n.Name) }) {
		if ids, err = dc.Running(ctx, cfg.Networks); err != nil {
			return nil, err
		}
	}
	// After the container list, so it holds every listed container's veths.
	if w.links, err = netlink.Links(-1); err != nil {
		return nil, err
	}
	w.byIndex = map[int]netlink.Link{}
	for _, l := range w.links {
		w.byIndex[l.Index] = l
	}
	// And the networks again after the links: a bridge in the links whose
	// network was being created is then either listed, or its network is
	// missing, never hidden by a listing older than the bridge.
	if nets, err = dc.Networks(ctx, v); err != nil {
		return nil, err
	}
	fwIndex, drivers := w.classify(nets)
	if w.hostAddrs, err = hostAddrs(); err != nil {
		return nil, err
	}
	dns := defaultDNS(w.podman)
	for _, id := range ids {
		c, err := w.container(ctx, dc, id, drivers, dns)
		var se *engine.StatusError
		switch {
		case err == nil:
		case errors.As(err, &se) && se.Code == 404: // gone since the list
		case prev[id] != nil:
			// Under the current rules, so that what cfw apply revokes goes.
			cp := *prev[id]
			cp.setRules(cfg)
			c = &cp
			w.problems = append(w.problems, fmt.Sprintf("container %s can't be read, so it keeps its veths and addresses as last read: %v", c.name, err))
		default:
			// Leave it out: it stays blocked, and peers don't see it.
			w.problems = append(w.problems, fmt.Sprintf("container %.12s can't be read, so it stays blocked: %v", id, err))
		}
		if c != nil {
			w.ctrs = append(w.ctrs, c)
		}
	}
	slices.SortFunc(w.ctrs, func(a, b *ctr) int { return strings.Compare(a.info.ID, b.info.ID) })
	mapped := map[int]bool{}
	for _, c := range w.ctrs {
		for _, p := range c.ports {
			mapped[p.Ifindex] = true
		}
	}
	for _, l := range w.links {
		if l.Kind == "veth" && fwIndex[l.Master] && !mapped[l.Index] {
			w.unknown = append(w.unknown, l)
		}
	}
	if len(w.unmatched()) > 0 {
		// Only to explain the warning, so a failure here changes nothing.
		if all, err := dc.All(ctx); err == nil {
			w.sharers = w.sharing(all)
		}
	}
	return w, nil
}

// sharing finds the names in the rules that belong to a container sharing
// a filtered container's network (--network container:NAME, or compose's
// network_mode: service:NAME). Such a container has no network of its own,
// so no rule can name it; its traffic gets the other container's rules.
func (w *world) sharing(all []engine.Summary) map[string]string {
	names := w.cfg.Names()
	out := map[string]string{}
	for _, s := range all {
		target, ok := strings.CutPrefix(s.HostConfig.NetworkMode, "container:")
		if !ok || target == "" {
			continue
		}
		i := slices.IndexFunc(w.ctrs, func(c *ctr) bool { return target == c.name || strings.HasPrefix(c.info.ID, target) })
		if i < 0 {
			continue
		}
		for _, n := range s.Names {
			name := strings.TrimPrefix(n, "/")
			if strings.Contains(name, "/") {
				continue // a legacy link's alias
			}
			for _, x := range []string{name, composeService(name, s.Labels)} {
				if _, named := names[x]; named && x != "" {
					out[x] = w.ctrs[i].name
				}
			}
		}
	}
	return out
}

// classify records the filtered networks' bridges and sorts the host's
// bridges: it returns the indexes of the filtered networks' bridges, and puts
// those to leave alone in w.open. It also returns the drivers by network ID.
func (w *world) classify(nets []engine.Network) (fwIndex map[int]bool, drivers map[string]string) {
	w.bridges, drivers = map[string]string{}, map[string]string{}
	w.resolvers = map[string][]netip.Addr{}
	fw, listed := map[string]bool{}, map[string]bool{}
	byName := map[string][]string{} // bridge device -> network IDs
	for _, n := range nets {
		drivers[n.ID] = n.Driver
		for _, s := range n.Subnets {
			if a, err := netip.ParseAddr(s.Gateway); err == nil && n.DNSEnabled {
				w.resolvers[n.Name] = append(w.resolvers[n.Name], a)
			}
		}
		filtered := slices.Contains(w.cfg.Networks, n.Name)
		if n.Driver != "bridge" {
			if filtered {
				w.problems = append(w.problems, fmt.Sprintf("network %s uses the %s driver; cfw can filter only bridge networks", n.Name, n.Driver))
				w.bridges[n.Name] = ""
			}
			continue
		}
		b := n.Bridge
		if b == "" {
			b = n.Options["com.docker.network.bridge.name"]
		}
		if b == "" && len(n.ID) >= 12 {
			b = "br-" + n.ID[:12]
		}
		byName[b] = append(byName[b], n.ID)
		if filtered {
			w.bridges[n.Name], fw[b] = b, true
		} else {
			listed[b] = true
		}
	}
	fwIndex, w.bridgeOf = map[int]bool{}, map[string]int{}
	for _, l := range w.links {
		if l.Kind == "bridge" {
			for _, id := range byName[l.Name] {
				w.bridgeOf[id] = l.Index
			}
		}
		switch {
		case l.Kind != "bridge":
		case fw[l.Name]:
			fwIndex[l.Index] = true
		case !w.podman && !listed[l.Name] && dockerBridge(l.Name):
			// Docker creates a network's bridge before it lists the network,
			// which may be a filtered one: keep it blocked until it is listed.
		case nft.ValidIfname(l.Name):
			// Any other unlisted bridge may also be a filtered network's (with
			// a custom bridge.name) being created: cfw run decides
			// (runner.holdUnlisted).
			w.open = append(w.open, l.Name)
			if !listed[l.Name] {
				w.unlisted = append(w.unlisted, l)
			}
		default:
			w.problems = append(w.problems, fmt.Sprintf("bridge %q has a name cfw can't write into rules, so its veths stay blocked", l.Name))
		}
	}
	slices.Sort(w.open)
	w.open = slices.Compact(w.open)
	return fwIndex, drivers
}

// holdUnlisted keeps blocked the bridges Docker doesn't list while a
// filtered network is missing: one may be that network's (with a custom
// bridge.name), created but not listed yet. Once every filtered network
// exists, no unlisted bridge can be one's, so those seen then are opened for
// good. Bridges are tracked by index, so one deleted and created again under
// the same name is judged again.
//
// cleared holds the bridges found safe before; it returns those now.
func (w *world) holdUnlisted(cleared map[int]bool) map[int]bool {
	missing := len(w.missing()) > 0
	now := map[int]bool{}
	for _, l := range w.unlisted {
		if cleared[l.Index] || !missing {
			now[l.Index] = true
			continue
		}
		w.open = slices.DeleteFunc(w.open, func(o string) bool { return o == l.Name })
		w.held = append(w.held, l.Name)
	}
	return now
}

// dockerBridge reports whether name is the bridge name Docker gives a network
// by default: br- and the start of its ID.
func dockerBridge(name string) bool {
	id, ok := strings.CutPrefix(name, "br-")
	_, err := hex.DecodeString(id)
	return ok && len(id) == 12 && err == nil
}

// missing returns the filtered networks that don't exist.
func (w *world) missing() []string {
	var out []string
	for _, n := range w.cfg.Networks {
		if _, ok := w.bridges[n]; !ok {
			out = append(out, n)
		}
	}
	return out
}

func (w *world) container(ctx context.Context, dc *engine.Client, id string, drivers map[string]string, defaults []string) (*ctr, error) {
	cfg := w.cfg
	info, err := dc.Inspect(ctx, id)
	if err != nil {
		return nil, err
	}
	var filtered, others []string
	for name := range info.NetworkSettings.Networks {
		if slices.Contains(cfg.Networks, name) {
			filtered = append(filtered, name)
		} else {
			others = append(others, name) // reported below
		}
	}
	if !info.State.Running || !nft.ValidID(info.ID) || len(filtered) == 0 {
		return nil, nil
	}
	slices.Sort(filtered)
	slices.Sort(others)
	c := &ctr{info: info, name: strings.TrimPrefix(info.Name, "/")}
	c.service = composeService(c.name, info.Config.Labels)
	// Only worth saying when a rule names the service and the name doesn't
	// match anyway, as with container_name: frigate for service frigate.
	if s := info.Config.Labels[serviceLabel]; c.service == "" && s != "" && s != c.name {
		if _, named := cfg.Names()[s]; named {
			c.warnings = append(c.warnings, fmt.Sprintf("rules naming [%s] don't match it: its compose service label says %s, but it isn't named the way Compose names that service's containers (<project>-%s-<N>), so the label could come from its image; name it [%s] instead", s, s, s, c.name))
		}
	}
	c.setRules(cfg)
	if in, _ := cfg.For(c.name, c.service); c.open && len(in) > 0 {
		c.warnings = append(c.warnings, "rules allow connections to it, but no enforce line names it, so everything can reach it")
	}
	if info.HostConfig.Privileged {
		c.warnings = append(c.warnings, "is privileged: filtered at its veth, but it can escape to the host")
	}
	for _, n := range filtered {
		ep := info.NetworkSettings.Networks[n]
		for _, s := range []string{ep.IPAddress, ep.GlobalIPv6Address} {
			if a, err := netip.ParseAddr(s); err == nil {
				c.addrs = append(c.addrs, a)
			}
		}
		for _, s := range []string{ep.Gateway, ep.IPv6Gateway} {
			if a, err := netip.ParseAddr(s); err == nil {
				c.gateways = append(c.gateways, a)
			}
		}
	}

	ports, err := findPorts(info, append(slices.Clone(filtered), others...), w.byIndex, w.bridgeOf)
	if err != nil {
		c.noVeth = true
		c.errors = append(c.errors, "can't find its veths, so it stays blocked: "+err.Error())
	}
	for _, n := range filtered {
		if p, ok := ports[n]; ok {
			c.ports = append(c.ports, p)
		} else if err == nil {
			c.noVeth = true
			c.errors = append(c.errors, "no veth found on network "+n+", so it stays blocked there")
		}
	}
	for _, n := range others {
		if p, ok := ports[n]; ok {
			c.others = append(c.others, p.Ifindex)
		}
		if c.open {
			continue
		}
		d := drivers[info.NetworkSettings.Networks[n].NetworkID]
		switch _, ok := ports[n]; {
		case d != "bridge":
			c.errors = append(c.errors, fmt.Sprintf("is also on network %s (%s driver), which cfw can't filter: NOT FILTERED there", n, d))
		case ok:
			c.errors = append(c.errors, fmt.Sprintf("is also on network %s, which cfw doesn't filter: all its traffic there is dropped", n))
		case err == nil:
			c.noVeth = true
			c.errors = append(c.errors, fmt.Sprintf("is also on network %s, but its veth there wasn't found: NOT FILTERED there", n))
		}
	}
	if len(c.ports)+len(c.others) > 0 {
		again, err := dc.Inspect(ctx, id)
		if err != nil {
			return nil, err
		}
		if !again.State.Running || again.State.Pid != info.State.Pid || again.State.StartedAt != info.State.StartedAt {
			return nil, nil // it stopped or restarted meanwhile; the next event covers it
		}
	}
	var viaHost []string
	c.dns, viaHost = upstreamDNS(info, defaults)
	if w.podman {
		viaHost = nil // Podman never looks names up from the host
	}
	// On networks with Podman's resolver, containers ask only that.
	var resolvers []netip.Addr
	for name := range info.NetworkSettings.Networks {
		resolvers = append(resolvers, w.resolvers[name]...)
	}
	if len(resolvers) > 0 {
		slices.SortFunc(resolvers, netip.Addr.Compare)
		c.dns = resolvers
	}
	if len(viaHost) > 0 && len(c.out) > 0 && !c.open {
		c.warnings = append(c.warnings, "DNS lookups go through the host's resolver "+strings.Join(viaHost, ", ")+" and can't be filtered")
	}
	if len(c.dns) == 0 && usesDNS(c.out) {
		c.warnings = append(c.warnings, "the dns target has no upstream servers that can be filtered, so it allows nothing")
	}
	if len(c.in)+len(c.out) == 0 {
		c.warnings = append(c.warnings, "no rule mentions it: no network access")
	}
	return c, nil
}

// setRules gives c what cfg says of it.
func (c *ctr) setRules(cfg rules.Config) {
	var on []string
	trusted := false
	for n := range c.info.NetworkSettings.Networks {
		if slices.Contains(cfg.Networks, n) {
			on = append(on, n)
			trusted = trusted || cfg.Modes[n] == rules.Trusted
		}
	}
	c.in, c.out = cfg.For(c.name, c.service)
	c.open = cfg.LeftAlone(c.name, c.service, on)
	switch {
	case c.open:
		c.in, c.out = []rules.Entry{{Zone: rules.ZoneAny}}, []rules.Entry{{Zone: rules.ZoneAny}}
	case trusted:
		// Names are how containers find each other, so lookups come with it.
		c.in = append(c.in, rules.Entry{Zone: rules.ZoneTrusted})
		c.out = append(c.out, rules.Entry{Zone: rules.ZoneTrusted}, rules.Entry{Zone: rules.ZoneDNS})
	}
}

// trustedPeers returns the other containers' addresses on c's trusted networks.
func (w *world) trustedPeers(c *ctr) []netip.Addr {
	var out []netip.Addr
	for n := range c.info.NetworkSettings.Networks {
		if w.cfg.Modes[n] != rules.Trusted {
			continue
		}
		for _, p := range w.ctrs {
			ep, on := p.info.NetworkSettings.Networks[n]
			if !on || p == c {
				continue
			}
			for _, s := range []string{ep.IPAddress, ep.GlobalIPv6Address} {
				if a, err := netip.ParseAddr(s); err == nil {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

const (
	serviceLabel = "com.docker.compose.service"
	projectLabel = "com.docker.compose.project"
)

// composeService returns the container's compose service, or "" unless its
// name confirms it. An image can set the labels with LABEL, and a container
// inherits them, so a hostile image could claim any service's rules. Its name
// is chosen by whoever creates the container, never by the image, so the
// service counts only on a container named the way Compose names one:
// project-service-N, or project-service-run-ID for "compose run".
func composeService(name string, labels map[string]string) string {
	s, p := labels[serviceLabel], labels[projectLabel]
	rest, ok := strings.CutPrefix(name, p+"-"+s+"-")
	if s == "" || p == "" || !ok {
		return ""
	}
	if id, run := strings.CutPrefix(rest, "run-"); run {
		rest = id
		if _, err := hex.DecodeString(rest); err != nil {
			return ""
		}
	} else if strings.Trim(rest, "0123456789") != "" {
		return ""
	}
	if rest == "" {
		return ""
	}
	return s
}

// findPorts finds the host side of the container's veth on each network,
// without entering its namespace: the host reads the container's links
// through the namespace ID it already uses for the veth peers.
func findPorts(info *engine.Container, networks []string, byIndex map[int]netlink.Link, bridgeOf map[string]int) (map[string]nft.Port, error) {
	nsid, err := netlink.NsidOfPid(info.State.Pid)
	if err != nil {
		return nil, err
	}
	inside, err := netlink.Links(nsid)
	if err != nil {
		return nil, err
	}
	return matchPorts(info, networks, nsid, inside, byIndex, bridgeOf), nil
}

// matchPorts pairs each network with the container's link that has the MAC
// Docker gave it there, and that link's veth peer on the host, known as
// namespace nsid. The host side must be on that network's bridge, since the
// container can change its MACs.
func matchPorts(info *engine.Container, networks []string, nsid int, inside []netlink.Link, byIndex map[int]netlink.Link, bridgeOf map[string]int) map[string]nft.Port {
	ports := map[string]nft.Port{}
	for _, name := range networks {
		ep := info.NetworkSettings.Networks[name]
		mac, err := net.ParseMAC(ep.MacAddress)
		if err != nil {
			continue
		}
		for _, l := range inside {
			if l.Kind != "veth" || !bytes.Equal(l.MAC, mac) {
				continue
			}
			h, ok := byIndex[l.Peer]
			if !ok || h.Kind != "veth" || h.Master == 0 || h.Master != bridgeOf[ep.NetworkID] ||
				h.PeerNetns != nsid || h.Peer != l.Index {
				continue
			}
			p := nft.Port{Ifindex: h.Index, MAC: mac}
			p.IPv4, _ = netip.ParseAddr(ep.IPAddress)
			if a, err := netip.ParseAddr(ep.GlobalIPv6Address); err == nil {
				p.IPv6 = a
				p.Subnet6, _ = a.Prefix(ep.GlobalIPv6PrefixLen)
			}
			ports[name] = p
		}
	}
	return ports
}

// defaultDNS returns the servers containers without --dns use: like Docker,
// daemon.json's "dns", else the host's resolv.conf (and the systemd-resolved
// upstreams behind a loopback stub). Podman doesn't read daemon.json.
func defaultDNS(podman bool) []string {
	var daemon struct{ DNS []string }
	if b, err := os.ReadFile(daemonJSON); !podman && err == nil && json.Unmarshal(b, &daemon) == nil && len(daemon.DNS) > 0 {
		return daemon.DNS
	}
	servers := nameservers(hostResolvConf)
	for _, s := range servers {
		if a, err := netip.ParseAddr(s); err == nil && a.IsLoopback() {
			return append(servers, nameservers(resolvedConf)...)
		}
	}
	return servers
}

// upstreamDNS returns the servers a container's lookups go to through its
// own veth, and those Docker reaches from the host instead. It reads only
// what the host's administrator controls, never the container's resolv.conf,
// which the container can write: its --dns option, else defaults (defaultDNS).
func upstreamDNS(info *engine.Container, defaults []string) (direct []netip.Addr, viaHost []string) {
	servers := info.HostConfig.DNS
	if len(servers) == 0 {
		servers = defaults
	}
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		switch {
		case err != nil:
		case a.IsLoopback():
			viaHost = append(viaHost, s)
		default:
			direct = append(direct, a.WithZone(""))
		}
	}
	if _, ok := info.NetworkSettings.Networks["bridge"]; ok {
		// The default bridge has no embedded resolver: Docker drops loopback
		// servers and falls back to Google's when none are left.
		viaHost = nil
		if len(direct) == 0 {
			direct = []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4")}
		}
	}
	return direct, viaHost
}

var (
	daemonJSON     = "/etc/docker/daemon.json"
	hostResolvConf = "/etc/resolv.conf"
	resolvedConf   = "/run/systemd/resolve/resolv.conf"
)

func nameservers(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

func usesDNS(es []rules.Entry) bool {
	for _, e := range es {
		if e.Zone == rules.ZoneDNS {
			return true
		}
	}
	return false
}

func hostAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("host addresses: %w", err)
	}
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && !ip.Unmap().IsLoopback() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// ruleset resolves every container's rules into table contents.
func (w *world) ruleset() nft.Ruleset {
	var peers []rules.Peer
	rs := nft.Ruleset{Open: w.open}
	for _, c := range w.ctrs {
		peers = append(peers, rules.Peer{Name: c.name, Service: c.service, Addrs: c.addrs})
		rs.Peers = append(rs.Peers, c.addrs...)
	}
	for _, c := range w.ctrs {
		if !c.open {
			rs.Blocked = append(rs.Blocked, c.others...)
		}
		if len(c.ports) == 0 {
			continue
		}
		env := rules.Env{Peers: peers, HostAddrs: w.hostAddrs, Gateways: c.gateways, DNS: c.dns, Trusted: w.trustedPeers(c)}
		count := func(es []rules.Entry, out bool) []nft.Counted {
			var cs []nft.Counted
			if c.open {
				return nil
			}
			for _, e := range lines(nil, es) {
				cs = append(cs, nft.Counted{Line: lineKey(e), Allow: rules.Resolve([]rules.Entry{e}, env, out)})
			}
			return cs
		}
		rs.Containers = append(rs.Containers, nft.Container{
			ID: c.info.ID, Ports: c.ports, Open: c.open,
			In: rules.Resolve(c.in, env, false), Out: rules.Resolve(c.out, env, true),
			CountIn: count(c.in, false), CountOut: count(c.out, true),
		})
	}
	return rs
}

// unmatched returns the names in the rules that match no running container
// on the filtered networks, with where each is first used.
func (w *world) unmatched() []string {
	var out []string
	for name, pos := range w.cfg.Names() {
		found := false
		for _, c := range w.ctrs {
			if name == c.name || name == c.service {
				found = true
			}
		}
		switch owner, shares := w.sharers[name]; {
		case found:
		case shares:
			out = append(out, fmt.Sprintf("%s: [%s] matches no running container on the filtered networks: it uses the network of [%s], so it gets [%s]'s rules; name [%s] instead", pos, name, owner, owner, owner))
		default:
			out = append(out, fmt.Sprintf("%s: [%s] matches no running container on the filtered networks", pos, name))
		}
	}
	slices.Sort(out)
	return out
}

// ifnames maps interface names to indexes, to read nft's listings.
func ifnames(links []netlink.Link) map[string]int {
	m := map[string]int{}
	for _, l := range links {
		m[l.Name] = l.Index
	}
	return m
}
