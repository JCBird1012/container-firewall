SBINDIR ?= /usr/sbin
UNITDIR ?= /etc/systemd/system
MODDIR ?= /etc/modules-load.d
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

cfw: FORCE
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $@ ./cmd/cfw

install:
	install -D -m 0755 cfw $(DESTDIR)$(SBINDIR)/cfw
	install -D -m 0644 debian/cfw.service $(DESTDIR)$(UNITDIR)/cfw.service
	install -D -m 0644 debian/modules-load/cfw.conf $(DESTDIR)$(MODDIR)/cfw.conf
	test -e $(DESTDIR)/etc/cfw/rules || install -D -m 0644 debian/rules.conf $(DESTDIR)/etc/cfw/rules
	[ -n "$(DESTDIR)" ] || { modprobe -a nf_conntrack_bridge nft_meta_bridge && systemctl daemon-reload; }

uninstall:
	@! $(SBINDIR)/cfw active || { echo "cfw is active: run 'cfw disable' first" >&2; exit 1; }
	rm -f $(SBINDIR)/cfw $(UNITDIR)/cfw.service $(MODDIR)/cfw.conf
	systemctl daemon-reload

.PHONY: install uninstall FORCE
