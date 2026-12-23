// Command cfw filters the traffic of the containers on chosen Podman or Docker networks,
// with allow rules from /etc/cfw/rules. See README.md.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/JCBird1012/container-firewall/internal/engine"
	"github.com/JCBird1012/container-firewall/internal/netlink"
	"github.com/JCBird1012/container-firewall/internal/nft"
	"github.com/JCBird1012/container-firewall/internal/rules"
)

var (
	version    = "dev"
	dockerSock = "/var/run/docker.sock"
	podmanSock = "/run/podman/podman.sock"
	systemctl  = "/usr/bin/systemctl"
)

const usage = `usage: cfw <command>

  check [--engine docker|podman] [FILE]
                 check the rules in a specified file or all
  diff [FILE]    show what apply would change
  stats [NAME]   count the connections each rule let start
  apply          apply all rules
  enable [docker|podman]
                 start filtering; name the engine if both are installed
  refresh        update what enable installed, after replacing cfw
  disable        stop filtering
  version        print the version

See https://github.com/JCBird1012/container-firewall.
`

func logf(format string, a ...any) { log.Printf(format, a...) }

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	if cmd == "check" {
		fs.StringVar(&engineName, "engine", "", "")
	}
	_ = fs.Parse(args)
	if cmd == "enable" {
		engineName = fs.Arg(0)
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && !slices.Contains([]string{"check", "diff", "stats", "enable"}, cmd) ||
		!slices.Contains([]string{"", "docker", "podman"}, engineName) {
		fs.Usage()
		os.Exit(2)
	}
	var err error
	switch cmd {
	case "run":
		err = cmdRun()
	case "init":
		err = cmdInit()
	case "check":
		var errs int
		if errs, _, err = cmdCheck(fs.Arg(0), true); err == nil && errs > 0 {
			os.Exit(1)
		}
		if p, e := missing(); err == nil && (e != nil || p != "") {
			os.Exit(1) // printed above
		}
	case "diff":
		err = cmdDiff(fs.Arg(0))
	case "stats":
		err = cmdStats(fs.Arg(0))
	case "enable":
		err = cmdEnable()
	case "refresh":
		err = cmdRefresh()
	case "apply":
		err = cmdApply()
	case "disable":
		err = cmdDisable()
	case "active":
		if !isActive() {
			os.Exit(1)
		}
	case "version":
		fmt.Println(cfwVersion())
	default:
		fs.Usage()
		os.Exit(2)
	}
	if err != nil {
		logf("error: %v", err)
		os.Exit(1)
	}
}

// cmdInit loads the base table if it is missing or damaged. It never touches
// an intact table, so containers keep their rules when Docker restarts.
func cmdInit() error {
	if rootless() {
		return nil
	}
	// docker.service may have no start timeout, so enforce our own.
	t := time.AfterFunc(60*time.Second, func() {
		logf("error: cfw init timed out")
		os.Exit(1)
	})
	defer t.Stop()
	if baseLoaded() {
		return nil
	}
	links, err := netlink.Links(-1)
	if err != nil {
		return err
	}
	st, err := nft.List(ifnames(links))
	if err == nil && baseIntact(st) {
		return nil
	}
	if err != nil && !errors.Is(err, nft.ErrNoTable) {
		return err
	}
	if err == nil {
		logf("warning: the base table is damaged; replacing it, which blocks every container until cfw run fills it in")
	}
	if err := nft.Apply(nft.Render(bootRuleset())); err != nil {
		return err
	}
	// Only the base: cfw run may already have filled the table in again.
	if st, err = nft.List(ifnames(links)); err != nil {
		return err
	}
	if !baseIntact(st) {
		return errors.New("the base table did not load as intended")
	}
	return nil
}

// rootless reports whether this runs in a user namespace of its own, as
// Podman's hook does for a rootless container, which cfw can't filter. Seen
// from the namespace the system runs in, both maps read the same. If they
// can't be read, it is taken not to be, so the container doesn't start.
func rootless() bool {
	own, err1 := os.ReadFile("/proc/self/uid_map")
	system, err2 := os.ReadFile("/proc/1/uid_map")
	return err1 == nil && err2 == nil && !bytes.Equal(own, system)
}

// verify confirms the kernel's table is what rs intends.
func verify(rs nft.Ruleset) (*nft.State, error) {
	links, err := netlink.Links(-1)
	if err != nil {
		return nil, err
	}
	st, err := nft.List(ifnames(links))
	if err != nil {
		return nil, err
	}
	if d := nft.Diff(nft.Intended(rs), st); d != "" {
		return nil, errors.New("the kernel's table differs from what was applied: " + d)
	}
	return st, nil
}

// baseLoaded reports what baseIntact does, by asking the kernel for the base
// alone: Podman's hook runs before every container, and with many containers
// reading the whole table takes longer than starting one. When in doubt it
// returns false, and cmdInit looks closer.
func baseLoaded() bool {
	want := nft.Intended(nft.Ruleset{})
	for name, c := range want.Chains {
		if have, err := netlink.NftChain(nft.Table, name); err != nil || nft.Chain(have) != c {
			return false
		}
	}
	for name := range want.Sets {
		if netlink.NftSet(nft.Table, name) != nil {
			return false
		}
	}
	return true
}

func baseIntact(st *nft.State) bool {
	want := nft.Intended(nft.Ruleset{})
	for name, c := range want.Chains {
		if st.Chains[name] != c {
			return false
		}
	}
	for name := range want.Sets {
		if _, ok := st.Sets[name]; !ok {
			return false
		}
	}
	return true
}

// initLive loads the base table and every running container's rules in one
// transaction, then cuts all tracked connections of the filtered containers
// so that only allowed ones come back.
func initLive() error {
	cfg, hash, err := loadActive()
	if err != nil {
		return err
	}
	if len(cfg.Errors) > 0 { // also when it names no network
		return fmt.Errorf("the active rules in %s have errors, nothing was changed: %s", activeFile, strings.Join(cfg.Errors, "; "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	dc, err := newEngine()
	if err != nil {
		return err
	}
	w, err := gather(ctx, dc, cfg, nil)
	if err != nil {
		return fmt.Errorf("can't read the container engine, nothing was changed: %w", err)
	}
	w.holdUnlisted(nil)
	rs := w.ruleset()
	// Until every connection is cut below, cfw run must not count the rules
	// as confirmed.
	if err := os.Remove(appliedFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := nft.Apply(nft.Render(rs)); err != nil {
		return err
	}
	if _, err := verify(rs); err != nil {
		return err
	}
	if err := saveOpen(cfg.Networks, rs.Open); err != nil {
		return err
	}
	failed := 0
	for _, c := range w.ctrs {
		if c.open {
			continue // connections to filtered ones are cut at those
		}
		for _, a := range c.addrs {
			if err := cutAddr(a); err != nil {
				logf("error: %v", err)
				failed++
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("rules are loaded, but connections of %d addresses could not be cut, so forbidden ones may survive; run it again", failed)
	}
	// Every connection was cut under these rules, so cfw run needn't again.
	if err := writeAtomic(appliedFile, []byte(hash+"\n")); err != nil {
		return err
	}
	logf("loaded rules for %d containers on networks %s and cut their existing connections", len(rs.Containers), strings.Join(cfg.Networks, ", "))
	return nil
}

// cmdCheck prints the rules and what each running container on the filtered
// networks would get. It returns the number of errors in the rules and the
// files it read. With note, it says if the rules differ from the applied ones.
func cmdCheck(file string, note bool) (int, []rules.File, error) {
	files, err := readRules(file)
	if err != nil {
		return 0, nil, err
	}
	cfg := rules.ParseConfig(files)
	if note && file == "" && serviceActive() && !sameAsActive(files) {
		fmt.Println("note: the rules differ from those applied; cfw diff shows how, and cfw apply applies them")
	}
	for _, e := range cfg.Errors {
		fmt.Printf("ERROR %s\n", e)
	}
	if len(cfg.Networks) == 0 {
		return len(cfg.Errors), files, nil
	}
	p, err := missing()
	if err != nil {
		return 0, nil, err
	}
	if p != "" {
		fmt.Printf("ERROR %s\n", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	dc, err := newEngine()
	if err != nil {
		return 0, nil, err
	}
	w, err := gather(ctx, dc, cfg, nil)
	if err != nil {
		return 0, nil, err
	}
	if v, err := dc.Version(ctx); err == nil {
		checkEngineVersion(v)
	}
	// As cfw enable would judge them; a running cfw keeps open those it
	// already opened.
	w.holdUnlisted(nil)
	for _, b := range w.held {
		fmt.Printf("warning: bridge %s, which the engine doesn't list, is blocked until every filtered network exists, since it may be one's\n", b)
	}

	fmt.Print(w.show(nil))
	for _, p := range w.problems {
		fmt.Printf("ERROR %s\n", p)
	}
	if u := w.unmatched(); len(u) > 0 {
		fmt.Println()
		for _, x := range u {
			fmt.Printf("warning %s\n", x)
		}
	}
	if len(w.unknown) > 0 {
		fmt.Println("\nports of filtered networks with no container behind them (blocked):")
		for _, l := range w.unknown {
			fmt.Printf("  %s (index %d)\n", l.Name, l.Index)
		}
	}
	fmt.Printf("\n%d containers, %d errors in the rules\n", len(w.ctrs), len(cfg.Errors))
	return len(cfg.Errors), files, nil
}

// cmdStats shows, for each running container on the filtered networks (or
// those named name), the connections each line of the active rules let
// start, and the attempts none allowed. Changes nothing.
func cmdStats(name string) error {
	st, err := nft.List(nil)
	if errors.Is(err, nft.ErrNoTable) {
		return errors.New("cfw is not enabled, so nothing is counted")
	}
	if err != nil {
		return err
	}
	cfg, _, err := loadActive()
	if err != nil {
		return fmt.Errorf("can't read the active rules: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	dc, err := newEngine()
	if err != nil {
		return err
	}
	w, err := gather(ctx, dc, cfg, nil)
	if err != nil {
		return err
	}
	if name != "" && !w.only(name) {
		return fmt.Errorf("no running container on the filtered networks is named %s", name)
	}
	fmt.Print(w.show(st.Counters))
	return nil
}

// only keeps the containers that [name] would match in the rules, and the
// networks they are on. It reports whether any matched.
func (w *world) only(name string) bool {
	w.ctrs = slices.DeleteFunc(w.ctrs, func(c *ctr) bool { return c.name != name && c.service != name })
	w.cfg.Networks = slices.DeleteFunc(slices.Clone(w.cfg.Networks), func(n string) bool {
		return !slices.ContainsFunc(w.ctrs, func(c *ctr) bool { _, on := c.info.NetworkSettings.Networks[n]; return on })
	})
	return len(w.ctrs) > 0
}

// show lists the containers on each filtered network, by name, each under
// the first network it is on, with their rules. Without counts, as cfw
// check: one row per peer with its ports, and the container's veths, errors
// and warnings. With counts, as cfw stats: one row per peer and port with
// the connections it let start, then the attempts none allowed, or "-" for
// a line not in the table (its container not opened yet).
func (w *world) show(counts map[string]uint64) string {
	type row struct{ dir, peer, ports, count string }
	rows := map[*ctr][]row{}
	var wp, wo, wc int // column widths, the same throughout
	for _, c := range w.ctrs {
		if c.open {
			continue
		}
		for _, x := range []struct {
			dir string
			es  []rules.Entry
		}{{"in", c.in}, {"out", c.out}} {
			dir := x.dir // on the first row only
			add := func(peer, ports, line string) {
				r := row{dir, peer, ports, ""}
				if n, ok := counts[nft.CounterName(c.info.ID, x.dir, line)]; ok {
					r.count = strconv.FormatUint(n, 10)
				} else if counts != nil {
					r.count = "-"
				}
				rows[c] = append(rows[c], r)
				wp, wo, wc = max(wp, len(peer)), max(wo, len(ports)), max(wc, len(r.count))
				dir = ""
			}
			es := lines(nil, x.es)
			if counts != nil {
				for _, e := range es {
					peer, port := peerPort(e)
					add(peer, port, lineKey(e))
				}
				add("dropped", "", "")
				continue
			}
			var peers []string
			ports := map[string][]string{}
			for _, e := range es {
				peer, port := peerPort(e)
				if ports[peer] == nil {
					peers = append(peers, peer)
				}
				ports[peer] = append(ports[peer], port)
			}
			for _, peer := range peers {
				add(peer, strings.Join(ports[peer], ", "), "")
			}
		}
	}

	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	// By name, as the rules name them; w.ctrs stays in ID order.
	byName := slices.SortedFunc(slices.Values(w.ctrs), func(a, b *ctr) int { return strings.Compare(a.name, b.name) })
	shown := map[*ctr]string{} // the network each container is shown under
	for i, n := range w.cfg.Networks {
		if i > 0 {
			p("\n")
		}
		if br, ok := w.bridges[n]; ok {
			mode := ""
			if m := w.cfg.Modes[n]; m != "" {
				mode = ", " + m
			}
			p("network %s (bridge %s%s)\n", n, br, mode)
		} else {
			p("warning: network %s doesn't exist; its containers will be filtered once it does\n", n)
		}
		for _, c := range byName {
			if _, on := c.info.NetworkSettings.Networks[n]; !on {
				continue
			}
			if first, ok := shown[c]; ok {
				p("\n  [%s]: see network %s\n", c.name, first)
				continue
			}
			shown[c] = n
			p("\n  [%s]\n", c.name)
			if c.open {
				p("    not enforced: everything is allowed\n")
			}
			if counts == nil {
				for _, port := range c.ports {
					line := fmt.Sprintf("    port   %s  %s ", w.byIndex[port.Ifindex].Name, port.MAC)
					for _, a := range []netip.Addr{port.IPv4, port.IPv6} {
						if a.IsValid() {
							line += " " + a.String()
						}
					}
					p("%s\n", line)
				}
			}
			for _, r := range rows[c] {
				p("%s\n", strings.TrimRight(fmt.Sprintf("    %-6s %-*s    %-*s    %*s", r.dir, wp, r.peer, wo, r.ports, wc, r.count), " "))
			}
			if counts == nil {
				for _, e := range c.errors {
					p("    ERROR   %s\n", e)
				}
				for _, e := range c.warnings {
					p("    warning %s\n", e)
				}
			}
		}
	}
	return b.String()
}

// peerPort splits an entry into the other end of the connection and the
// port it goes to, which is always the receiver's.
func peerPort(e rules.Entry) (peer, port string) {
	switch {
	case e.IsICMP():
		port = "icmp"
	case e.Zone == rules.ZoneDNS:
		port = "53"
	case e.Port == 0:
		port = "any"
	default:
		port = strconv.Itoa(int(e.Port))
		if len(e.Protos) == 1 {
			port += "/" + rules.ProtoName(e.Protos[0])
		}
	}
	e.Port, e.Protos = 0, nil
	return e.String(), port
}

// missing names what cfw needs that this system lacks, if anything: the
// conntrack tool, or kernel modules.
func missing() (string, error) {
	if _, err := exec.LookPath(conntrackPath); err != nil {
		return "cfw needs " + conntrackPath + "; install conntrack-tools (conntrack on Debian and Ubuntu)", nil
	}
	miss, err := nft.Missing()
	if err != nil || len(miss) == 0 {
		return "", err
	}
	var s []string
	for _, m := range miss {
		s = append(s, m.Name+" ("+m.Config+")")
	}
	return "the kernel lacks " + strings.Join(s, " and ") + ", which cfw needs; Raspberry Pi OS kernels are built without them", nil
}

// checkRules prints what check prints and returns the rules being edited if they
// can be applied: exactly the files it checked, not a later read.
func checkRules() ([]rules.File, error) {
	errs, files, err := cmdCheck("", false)
	if err != nil {
		return nil, err
	}
	if errs > 0 { // also when they name no network
		return nil, fmt.Errorf("the rules have %d errors; nothing was changed", errs)
	}
	return files, nil
}

// preflight checks that cfw can be installed here, and returns this binary's
// path.
func preflight() (string, error) {
	bin, err := ownPath()
	if err != nil {
		return "", err
	}
	if err := checkPackaged(bin); err != nil {
		return "", err
	}
	p, err := missing()
	if err == nil && p != "" {
		err = errors.New(p + "; nothing was changed")
	}
	return bin, err
}

func cmdEnable() error {
	if serviceActive() {
		return errors.New("cfw is already enabled; use cfw apply to apply edited rules")
	}
	bin, err := preflight()
	if err != nil {
		return err
	}
	if !isActive() { // left by an earlier enable that failed
		if err := os.Remove(engineFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	sock, err := engineSock()
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(engineFile); err == nil && strings.TrimSpace(string(old)) != sock {
		return fmt.Errorf("cfw was enabled for the engine at %s; run cfw disable first", strings.TrimSpace(string(old)))
	}
	files, err := checkRules()
	if err != nil {
		return err
	}
	if err := writeAtomic(engineFile, []byte(sock+"\n")); err != nil {
		return err
	}
	if _, err := saveActive(files); err != nil {
		return err
	}
	v, err := engine.New(sock).Version(context.Background())
	if err != nil {
		return err
	}
	if err = initLive(); err == nil {
		err = install(bin, v.Podman())
	}
	if err != nil {
		if _, e := nft.List(nil); errors.Is(e, nft.ErrNoTable) {
			return err
		}
		return fmt.Errorf("%w\ncfw is only partly enabled, and new containers may stay blocked: run cfw enable again, or cfw disable to undo it", err)
	}
	logf("cfw is enabled")
	return nil
}

// cmdRefresh installs this binary's files over those of the one that was
// enabled, and restarts cfw.service. The table and the active rules stay, so
// nothing is unfiltered, and edited rules still wait for cfw apply.
func cmdRefresh() error {
	if !isActive() {
		return errors.New("cfw is not enabled, so there is nothing to refresh")
	}
	bin, err := preflight()
	if err != nil {
		return err
	}
	_, hash, err := loadActive()
	if err != nil {
		return fmt.Errorf("can't read the active rules: %w", err)
	}
	old, _ := os.Stat(appliedFile)
	dc, err := newEngine()
	if err != nil {
		return err
	}
	v, err := dc.Version(context.Background())
	if err != nil {
		return err
	}
	if err := install(bin, v.Podman()); err != nil {
		return err
	}
	if err := systemd("restart", "cfw.service"); err != nil {
		return err
	}
	if err := waitApplied(hash, old); err != nil {
		return err
	}
	logf("cfw is up to date: %s", cfwVersion())
	return nil
}

// cmdApply makes the running cfw apply the edited rules, and waits until it
// has.
func cmdApply() error {
	if !serviceActive() {
		return errors.New("cfw.service is not running; use cfw enable")
	}
	files, err := checkRules()
	if err != nil {
		return err
	}
	if sameAsActive(files) {
		logf("the rules are already the active ones; reapplying")
	}
	// cfw run writes it again once these rules are in force; an old copy
	// must not count as that.
	if err := os.Remove(appliedFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hash, err := saveActive(files)
	if err != nil {
		return err
	}
	if err := systemd("reload", "cfw.service"); err != nil {
		return err
	}
	if err := waitApplied(hash, nil); err != nil {
		return err
	}
	logf("rules applied")
	return nil
}

// waitApplied waits until cfw run has confirmed the rules with this hash, in
// a newer file than old, if there was one.
func waitApplied(hash string, old os.FileInfo) error {
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		fi, err := os.Stat(appliedFile)
		if err == nil && (old == nil || !fi.ModTime().Equal(old.ModTime())) && readApplied() == hash {
			return nil
		}
	}
	return errors.New("cfw run has not confirmed the rules within 30 s; see journalctl -u cfw")
}

func serviceActive() bool {
	return exec.Command(systemctl, "is-active", "-q", "cfw.service").Run() == nil
}

func cmdDisable() error {
	if !isActive() {
		return errors.New("cfw is not enabled")
	}
	if err := uninstall(); err != nil {
		return err
	}
	if err := nft.Delete(); err != nil && !errors.Is(err, nft.ErrNoTable) {
		return err
	}
	if err := os.Remove(engineFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	logf("cfw is disabled; containers are no longer filtered")
	return nil
}

func systemd(args ...string) error {
	out, err := exec.Command(systemctl, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isActive() bool {
	for _, path := range []string{dropIn, hookFile} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	_, err := nft.List(nil)
	return !errors.Is(err, nft.ErrNoTable)
}
