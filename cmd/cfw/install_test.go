package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckPath(t *testing.T) {
	for _, tc := range []struct {
		bin, odd string // odd: a path with the mode and owner below
		mode     os.FileMode
		uid      uint32
		ok       bool
	}{
		{"/usr/local/bin/cfw", "", 0, 0, true},
		{"/home/me/go/bin/cfw", "", 0, 0, false},
		{"/root/go/bin/cfw", "", 0, 0, false},
		{"/opt/a b/cfw", "", 0, 0, false},
		{"/opt/a\tb/cfw", "", 0, 0, false},
		{"/opt/cfw", "/opt/cfw", 0o755, 1000, false},
		{"/opt/x/cfw", "/opt/x", 0o775, 0, false},
		{"/opt/x/cfw", "/opt", 0o757, 0, false},
	} {
		err := checkPath(tc.bin, func(p string) (os.FileMode, uint32, error) {
			if p == tc.odd {
				return tc.mode, tc.uid, nil
			}
			return 0o755, 0, nil
		})
		if (err == nil) != tc.ok {
			t.Errorf("%s (%s %o %d): %v", tc.bin, tc.odd, tc.mode, tc.uid, err)
		}
	}
}

// install replaces the path in each file, so each must name the default one.
func TestInstalledFiles(t *testing.T) {
	for _, s := range []string{runUnit, initUnit, dropInText, hookText} {
		if strings.Count(s, defaultBin+" ")+strings.Count(s, defaultBin+`"`) != 1 {
			t.Errorf("doesn't run %s once:\n%s", defaultBin, s)
		}
	}
}

func TestCheckPackaged(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func(old string) { packagedUnits = old }(packagedUnits)
	packagedUnits = dir
	bin := dir + "/cfw"
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := checkPackaged(bin); err != nil {
		t.Errorf("no package: %v", err)
	}
	if err := os.WriteFile(dir+"/cfw.service", []byte("[Service]\nExecStart="+dir+"/link run\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkPackaged(bin); err != nil {
		t.Errorf("the package's own binary: %v", err)
	}
	if checkPackaged(dir+"/other") == nil {
		t.Error("another binary than the package's was accepted")
	}
}
