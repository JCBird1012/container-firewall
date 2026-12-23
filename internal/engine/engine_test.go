package engine

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestNetworks(t *testing.T) {
	const (
		dockerVersion = `{"Version":"29.0.0","Components":[{"Name":"Engine"}]}`
		podmanVersion = `{"Version":"6.2.1","Components":[{"Name":"Podman Engine"}]}`
		compat        = `[{"Id":"aaaaaaaaaaaa1234","Name":"fw","Driver":"bridge"}]`
	)
	for _, tc := range []struct {
		name, version, libpod string
		bridge                string
		fails                 bool
	}{
		{"Docker", dockerVersion, "", "", false},
		{"Podman", podmanVersion, `[{"name":"fw","id":"aaaaaaaaaaaa1234","driver":"bridge","network_interface":"podman1"}]`, "podman1", false},
		{"Podman without a bridge name", podmanVersion, `[{"name":"fw","id":"aaaaaaaaaaaa1234","driver":"bridge"}]`, "", true},
		{"Podman without its own API", podmanVersion, "", "", true},
		{"unknown engine", `{"Version":"1"}`, "", "", true},
		{"another engine", `{"Version":"1","Components":[{"Name":"Other"}]}`, "", "", true},
		{"no version", "", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "") // t.TempDir is too long for a socket on macOS
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			sock := filepath.Join(dir, "s")
			l, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			bodies := map[string]string{"/version": tc.version, "/networks": compat, "/v5.0.0/libpod/networks/json": tc.libpod}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if bodies[r.URL.Path] == "" {
					http.Error(w, "no", http.StatusNotFound)
					return
				}
				io.WriteString(w, bodies[r.URL.Path])
			})}
			go srv.Serve(l)
			defer srv.Close()
			c := New(sock)
			var ns []Network
			v, err := c.Version(context.Background())
			if err == nil {
				ns, err = c.Networks(context.Background(), v)
			}
			if tc.fails {
				if err == nil {
					t.Fatalf("got %+v, want an error", ns)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(ns) != 1 || ns[0].Name != "fw" || ns[0].ID != "aaaaaaaaaaaa1234" || ns[0].Bridge != tc.bridge {
				t.Errorf("got %+v, want fw on %q", ns, tc.bridge)
			}
		})
	}
}
