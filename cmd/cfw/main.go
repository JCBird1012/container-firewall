// Command cfw filters the traffic of the containers on chosen Podman or Docker networks,
// with allow rules from /etc/cfw/rules. See README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
	version     = "dev"
	engineSocks = []string{"/var/run/docker.sock", "/run/podman/podman.sock"}
	dropIn      = "/etc/systemd/system/docker.service.d/cfw.conf"
	// Podman has no daemon to hook into: a unit loads the base table at boot,
	// and a hook does before any container starts, however it is started.
	initUnit  = "/etc/systemd/system/cfw-init.service"
	hookFile  = "/etc/containers/oci/hooks.d/cfw.json"
	systemctl = "/usr/bin/systemctl"
)

const initUnitText = `# Written by "cfw enable"; removed by "cfw disable".
[Unit]
Description=cfw: block containers until their rules are loaded
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service nftables.service
Before=podman.socket podman.service podman-restart.service shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/cfw init

[Install]
WantedBy=multi-user.target
RequiredBy=podman.socket podman.service podman-restart.service
`

const hookText = `{
  "version": "1.0.0",
  "hook": { "path": "/usr/sbin/cfw", "args": ["cfw", "init"], "timeout": 60 },
  "when": { "always": true },
  "stages": ["createRuntime"]
}
`

const dropInText = `# Written by "cfw enable"; removed by "cfw disable".
# Loads cfw's base table before Docker starts, so no container is ever
# unfiltered. If it fails, Docker does not start.
[Unit]
After=nftables.service

[Service]
ExecStartPre=/usr/sbin/cfw init
`

const usage = `usage: cfw <command>

  check [FILE]   check the rules in a specified file or all
  diff [FILE]    show what apply would change
  stats [NAME]   count the connections each rule let start
  apply          apply all rules
  enable         start filtering
  disable        stop filtering
  version        print the version

See cfw(8).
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
	_ = fs.Parse(args)
	if fs.NArg() > 1 || fs.NArg() == 1 && cmd != "check" && cmd != "diff" && cmd != "stats" {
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
	case "diff":
		err = cmdDiff(fs.Arg(0))
	case "stats":
		err = cmdStats(fs.Arg(0))
	case "enable":
		err = cmdEnable()
	case "apply":
		err = cmdApply()
	case "disable":
		err = cmdDisable()
	case "active":
		if !isActive() {
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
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
	// docker.service may have no start timeout, so enforce our own.
	t := time.AfterFunc(60*time.Second, func() {
		logf("error: cfw init timed out")
		os.Exit(1)
	})
	defer t.Stop()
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
	w, err := gather(ctx, engine.New(engineSocks...), cfg, nil)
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
	p, err := kernelProblem()
	if err != nil {
		return 0, nil, err
	}
	if p != "" {
		fmt.Printf("ERROR %s\n", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	dc := engine.New(engineSocks...)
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
	w, err := gather(ctx, engine.New(engineSocks...), cfg, nil)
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

// kernelProblem names the modules cfw needs that the kernel lacks, if any.
func kernelProblem() (string, error) {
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

func cmdEnable() error {
	if serviceActive() {
		return errors.New("cfw is already enabled; use cfw apply to apply edited rules")
	}
	p, err := kernelProblem()
	if err != nil {
		return err
	}
	if p != "" {
		return errors.New(p + "; nothing was changed")
	}
	files, err := checkRules()
	if err != nil {
		return err
	}
	if _, err := saveActive(files); err != nil {
		return err
	}
	v, err := engine.New(engineSocks...).Version(context.Background())
	if err != nil {
		return err
	}
	if err := initLive(); err != nil {
		return err
	}
	write := map[string]string{dropIn: dropInText}
	cmds := [][]string{{"daemon-reload"}, {"enable", "--now", "cfw.service"}}
	if v.Podman() {
		write = map[string]string{initUnit: initUnitText, hookFile: hookText}
		cmds = slices.Insert(cmds, 1, []string{"enable", "--now", "cfw-init.service"})
	}
	for path, text := range write {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			return err
		}
	}
	for _, args := range cmds {
		if err := systemd(args...); err != nil {
			return err
		}
	}
	logf("cfw is enabled")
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
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if readApplied() == hash {
			logf("rules applied")
			return nil
		}
	}
	return errors.New("cfw run has not confirmed the new rules within 30 s; see journalctl -u cfw")
}

func serviceActive() bool {
	return exec.Command(systemctl, "is-active", "-q", "cfw.service").Run() == nil
}

func cmdDisable() error {
	if err := systemd("disable", "--now", "cfw.service"); err != nil {
		return err
	}
	if _, err := os.Stat(initUnit); err == nil {
		// Not --now: Podman's units require it, so they would stop too.
		if err := systemd("disable", "cfw-init.service"); err != nil {
			return err
		}
	}
	for _, path := range []string{dropIn, initUnit, hookFile} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := systemd("daemon-reload"); err != nil {
		return err
	}
	if err := nft.Delete(); err != nil && !errors.Is(err, nft.ErrNoTable) {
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
	for _, path := range []string{dropIn, initUnit} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	_, err := nft.List(nil)
	return !errors.Is(err, nft.ErrNoTable)
}
