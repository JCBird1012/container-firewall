package main

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
)

// What cfw enable installs, so that the binary is all there is to distribute.
// A package may ship the units in packagedUnits instead.
var (
	unitDir       = "/etc/systemd/system"
	packagedUnits = "/usr/lib/systemd/system"
	modulesFile   = "/etc/modules-load.d/cfw.conf"

	// Docker: a drop-in loads the base table before the daemon starts.
	dropIn = unitDir + "/docker.service.d/cfw.conf"

	// Podman has no daemon to hook into: a unit loads the base table at boot,
	// and a hook does before any container starts, however it is started.
	// Podman reads only /usr/share for hooks unless told otherwise. The
	// directory is cfw's own, so that no other hook starts running with it.
	hookFile = "/etc/containers/cfw/hooks.d/cfw.json"
	hookConf = "/etc/containers/containers.conf.d/cfw.conf"
)

// The path the installed files use until ownPath replaces it.
const defaultBin = "/usr/sbin/cfw"

//go:embed systemd/cfw.service
var runUnit string

//go:embed systemd/cfw-init.service
var initUnit string

const (
	written = "# Written by \"cfw enable\"; removed by \"cfw disable\".\n"

	modulesText = "nf_conntrack_bridge\nnft_meta_bridge\n"

	dropInText = `# Loads cfw's base table before Docker starts, so no container is ever
# unfiltered. If it fails, Docker does not start.
[Unit]
After=nftables.service

[Service]
ExecStartPre=/usr/sbin/cfw init
`

	hookText = `{
  "version": "1.0.0",
  "hook": { "path": "/usr/sbin/cfw", "args": ["cfw", "init"], "timeout": 60 },
  "when": { "always": true },
  "stages": ["createRuntime"]
}
`

	hookConfText = `[engine]
hooks_dir = ["/etc/containers/cfw/hooks.d", {append=true}]
`
)

// install writes cfw's files, for the binary at bin, and starts its units. It
// can run again over an older version's files.
func install(bin string, podman bool) error {
	write := func(path, text string) error {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		return os.WriteFile(path, []byte(strings.ReplaceAll(text, defaultBin, bin)), 0o644)
	}
	unit := func(name, text string) error {
		path := filepath.Join(unitDir, name)
		if _, err := os.Stat(filepath.Join(packagedUnits, name)); err != nil {
			return write(path, written+text)
		}
		// A copy from before the package would override the package's.
		if b, err := os.ReadFile(path); err == nil && strings.HasPrefix(string(b), written) {
			return os.Remove(path)
		}
		return nil
	}
	errs := []error{write(modulesFile, written+modulesText), unit("cfw.service", runUnit)}
	cmds := [][]string{{"daemon-reload"}}
	// reenable also updates the links of a unit whose place or [Install]
	// section changed.
	if podman {
		conf, _ := os.ReadFile(hookConf)
		errs = append(errs, unit("cfw-init.service", initUnit), write(hookFile, hookText), write(hookConf, written+hookConfText))
		cmds = append(cmds, []string{"reenable", "cfw-init.service"}, []string{"start", "cfw-init.service"})
		if string(conf) != written+hookConfText {
			// Podman's API service reads its configuration only when it
			// starts. Restarting it leaves containers running.
			cmds = append(cmds, []string{"try-restart", "podman.service"})
		}
	} else {
		errs = append(errs, write(dropIn, written+dropInText))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	for _, args := range append(cmds, []string{"reenable", "cfw.service"}, []string{"start", "cfw.service"}) {
		if err := systemd(args...); err != nil {
			return err
		}
	}
	return nil
}

// uninstall stops cfw's units and removes what install wrote.
func uninstall() error {
	exists := func(name string) bool {
		for _, dir := range []string{unitDir, packagedUnits} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				return true
			}
		}
		return false
	}
	if exists("cfw.service") {
		if err := systemd("disable", "--now", "cfw.service"); err != nil {
			return err
		}
	}
	if exists("cfw-init.service") {
		// Not --now: Podman's units require it, so they would stop too.
		if err := systemd("disable", "cfw-init.service"); err != nil {
			return err
		}
	}
	_, err := os.Stat(hookConf)
	podman := err == nil
	for _, path := range []string{dropIn, hookConf, hookFile, modulesFile,
		filepath.Join(unitDir, "cfw.service"), filepath.Join(unitDir, "cfw-init.service")} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Only if empty.
	_ = os.Remove(filepath.Dir(hookFile))
	_ = os.Remove(filepath.Dir(filepath.Dir(hookFile)))
	if err := systemd("daemon-reload"); err != nil {
		return err
	}
	if podman {
		return systemd("try-restart", "podman.service")
	}
	return nil
}

// ownPath returns where this binary is, for the units to run. Root runs it at
// every boot, so nobody else may be able to replace it.
func ownPath() (string, error) {
	bin, err := os.Executable()
	if err == nil {
		bin, err = filepath.EvalSymlinks(bin)
	}
	if err != nil {
		return "", err
	}
	return bin, checkPath(bin, func(p string) (os.FileMode, uint32, error) {
		fi, err := os.Stat(p)
		if err != nil {
			return 0, 0, err
		}
		return fi.Mode(), fi.Sys().(*syscall.Stat_t).Uid, nil
	})
}

func checkPath(bin string, stat func(string) (os.FileMode, uint32, error)) error {
	const move = "; install it first: sudo install -m 0755 %s /usr/local/bin/cfw"
	for _, dir := range []string{"/home/", "/root/", "/run/", "/tmp/", "/var/tmp/", "/var/home/"} {
		if strings.HasPrefix(bin, dir) {
			return fmt.Errorf("cfw can't run as a service from "+dir+move, bin)
		}
	}
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-"
	if strings.ContainsFunc(bin, func(c rune) bool { return !strings.ContainsRune(plain, c) }) {
		return fmt.Errorf("the path has characters systemd would misread"+move, bin)
	}
	for p := bin; ; p = filepath.Dir(p) {
		mode, uid, err := stat(p)
		if err != nil {
			return err
		}
		if uid != 0 || mode.Perm()&0o022 != 0 {
			return fmt.Errorf("root would run %s at every boot, but others can change %s: make it writable by root only (chown root, chmod go-w), or move cfw to a directory that is, such as /usr/sbin", bin, p)
		}
		if p == "/" {
			return nil
		}
	}
}

// cfwVersion is the version set at build time, else the one go install
// recorded.
func cfwVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && version == "dev" && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return version
}
