#!/bin/bash
# End-to-end tests with Podman, for the features test/integration.sh doesn't
# cover with Docker: bridge discovery, the dns target, trusted and partial
# networks, and protection at boot.
#
#   test/podman.sh        build cfw and run the tests in a disposable container
#
# The container has its own network namespace, Podman and systemd, so nothing
# on this machine is filtered. Restarting it stands in for a reboot: its
# namespace, and so cfw's table, are gone. It needs a rootful Podman, and a
# kernel with nf_conntrack_bridge and nft_meta_bridge loaded or loadable.
set -u
NAME=cfw-podman-test

if [ "${1:-}" != inside ]; then
	cd "$(dirname "$0")/.." || exit 1
	T=$(mktemp -d) || exit 1
	trap 'podman rm -f -t 0 -v $NAME >/dev/null 2>&1; podman rmi -f $NAME >/dev/null 2>&1; rm -rf "$T"' EXIT
	arch=$(podman info --format '{{.Host.Arch}}')
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$T/cfw" ./cmd/cfw || exit 1
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -o "$T/nft.test" ./internal/nft || exit 1
	cp test/podman.sh "$T/"
	cp -r internal/nft/testdata "$T/testdata"
	cat >"$T/Containerfile" <<-'F'
		FROM quay.io/podman/stable:latest
		RUN dnf install -y -q systemd nftables conntrack-tools iproute jq && dnf clean all
		COPY cfw /usr/local/bin/cfw
		COPY podman.sh nft.test /test/
		COPY testdata /test/testdata
		CMD ["/sbin/init"]
	F
	podman build -q -t $NAME "$T" >/dev/null || exit 1
	podman rm -f -t 0 -v $NAME >/dev/null 2>&1
	podman run -d --name $NAME --privileged --systemd=always $NAME >/dev/null || exit 1
	fails=0
	for phase in main boot; do
		if [ $phase = boot ]; then podman restart -t 20 $NAME >/dev/null; fi
		sleep 3
		podman exec $NAME /test/podman.sh inside $phase || fails=1
	done
	exit $fails
fi

I=docker.io/library/busybox:latest
F=0
SRV='mkdir -p /w; echo ok >/w/index.html; httpd -p 80 -h /w; httpd -p 81 -h /w; exec sleep 99999'
say() { printf '\n## %s\n' "$*"; }
ok() { if [ "$1" = "$2" ]; then echo "PASS  $3"; else echo "FAIL  $3: got $1, want $2"; F=$((F + 1)); fi; }
ip4() { podman inspect "$1" | jq -r ".[0].NetworkSettings.Networks[\"$2\"].IPAddress"; }
ip6() { podman inspect "$1" | jq -r ".[0].NetworkSettings.Networks[\"$2\"].GlobalIPv6Address"; }
run() { n=$1; shift; podman run -d --name "$n" "$@" $I sh -c "$SRV" >/dev/null || ok failed started "container $n"; }
get() { if podman exec "$1" wget -q -T 3 -O- "$2" 2>/dev/null | grep -q ok; then echo open; else echo blocked; fi; }
t() { ok "$(get "$2" "$3")" "$1" "$1: ${4:-$2 -> $3}"; }
wait_rules() { for _ in $(seq 40); do nft list table bridge cfw 2>/dev/null | grep -q "jump c" && sleep 1 && return; sleep .5; done; echo "FAIL  rules never loaded"; F=$((F + 1)); }

suite() {
	nginx=$(ip4 nginx shared) vault=$(ip4 vault shared) app=$(ip4 app shared) other=$(ip4 other shared) redis=$(ip4 redis backend)
	say "$1: partial network"
	t open nginx "http://$vault/" "allowed container -> enforced container"
	t open nginx "http://[$(ip6 vault shared)]/" "allowed container -> enforced container, IPv6"
	t blocked nginx "http://$vault:81/" "allowed container -> enforced container, other port"
	t blocked other "http://$vault/" "container left alone -> enforced container"
	t blocked other "http://[$(ip6 vault shared)]/" "container left alone -> enforced container, IPv6"
	t blocked vault "http://$other/" "enforced container -> container left alone"
	t open other "http://$nginx:81/" "container left alone -> container left alone"
	t open other "http://[$(ip6 nginx shared)]/" "container left alone -> container left alone, IPv6"
	t open other "http://nginx/" "container left alone, by name"
	t open other "http://$(ip4 loose elsewhere)/" "container left alone, on its unlisted network"
	say "$1: trusted network"
	t open app "http://$redis/" "inside, by address"
	t open app "http://redis/" "inside, by name"
	t open redis "http://$(ip4 app backend):81/" "inside, other direction and port"
	t open nginx "http://$app/" "allowed from the shared network"
	t blocked other "http://$app/" "not allowed from the shared network"
	t blocked other "http://$redis/" "from outside, routed"
	t blocked redis "http://$HOSTIP:8099/" "inside -> host"
	t open other "http://$HOSTIP:8099/" "control: container left alone -> host"
	say "$1: dns"
	t open named "http://vault2/" "with a dns rule, by name"
	t blocked nameless "http://vault2/" "without a dns rule, by name"
	t open nameless "http://$(ip4 vault2 strict)/" "without a dns rule, by address"
}

HOSTIP=$(ip -4 -j addr show eth0 | jq -r '.[0].addr_info[0].local')

if [ "$2" = main ]; then
	podman --version
	say "generated rulesets load into nft"
	(cd /test && CFW_TEST_APPLY=1 ./nft.test -test.run 'Test' 2>&1 | tail -3)
	systemctl enable -q --now podman.socket podman-restart.service
	podman pull -q $I >/dev/null || exit 1
	podman network create --ipv6 shared >/dev/null
	podman network create backend >/dev/null
	podman network create elsewhere >/dev/null
	podman network create strict >/dev/null
	podman network create --internal inner >/dev/null
	R=--restart=always
	podman run -d --name hostsrv $R --network host $I sh -c 'mkdir -p /w; echo ok >/w/index.html; exec httpd -f -p 8099 -h /w' >/dev/null
	run nginx $R --network shared
	run vault $R --network shared
	run app $R --network shared --network backend
	run other $R --network shared --network elsewhere
	run redis $R --network backend
	run loose $R --network elsewhere
	run vault2 $R --network strict
	run named $R --network strict
	run nameless $R --network strict
	run in1 $R --network inner
	run in2 $R --network inner
	say "controls, without cfw"
	t open other "http://$(ip4 vault shared)/"
	t open vault "http://$(ip4 other shared)/"
	t open redis "http://$HOSTIP:8099/"
	t blocked other "http://$(ip4 redis backend)/" "other -> redis, which Podman isolates"
	mkdir -p /etc/cfw/rules.d
	cat >/etc/cfw/rules <<-R
		network shared partial
		network backend trusted
		network inner trusted
		network strict
		enforce [vault]
		allow [nginx] -> [vault]:80/tcp, [app]:80/tcp
		allow [named] -> [vault2]:80/tcp, dns
		allow [nameless] -> [vault2]:80/tcp
	R
	cfw check | sed 's/^/    /'
	cfw enable || exit 1
	wait_rules; sleep 3
	ok "$(systemctl show -P NRestarts cfw.service) $(systemctl is-active cfw.service)" "0 active" "cfw.service is running"
	suite enabled
	t open in1 "http://in2/" "trusted internal network, by name"

	say "an unfiltered container can't pose as an allowed one"
	N=$(ip4 nginx shared) V=$(ip4 vault shared)
	run spoof --network shared --cap-add NET_ADMIN --cap-add NET_RAW
	sleep 3
	t open spoof "http://$N/" "control: spoof -> nginx, as itself"
	podman stop -t 0 nginx >/dev/null
	podman exec spoof sh -c "ip addr flush dev eth0; ip addr add $N/24 dev eth0"
	t blocked spoof "http://$V/" "spoof -> vault, with nginx's address"
	podman rm -f -t 0 spoof >/dev/null; podman start nginx >/dev/null; sleep 3

	say "enforcing one more container"
	t open other "http://$(ip4 nginx shared)/" "before"
	podman exec -d other sh -c "sleep 300 | nc $(ip4 nginx shared) 81"; sleep 1
	ok "$(conntrack -L 2>/dev/null | grep -c 'ESTABLISHED.*dport=81 ')" 1 "control: a connection is held open"
	sed -i 's/^enforce .*/enforce [vault], [nginx]/' /etc/cfw/rules
	cfw diff | sed 's/^/    /'
	cfw apply 2>&1 | tail -1
	t blocked other "http://$(ip4 nginx shared)/" "after"
	ok "$(conntrack -L 2>/dev/null | grep -c 'ESTABLISHED.*dport=81 ')" 0 "its open connection was cut"
	sed -i 's/^enforce .*/enforce [vault]/' /etc/cfw/rules; cfw apply 2>&1 | tail -1
	t open other "http://$(ip4 nginx shared)/" "reverted"

	say "a bad rules file changes nothing"
	cp /etc/cfw/rules /tmp/good; echo 'enforce vault' >>/etc/cfw/rules
	if cfw apply >/dev/null 2>&1; then ok applied refused "apply"; else ok refused refused "apply"; fi
	cp /tmp/good /etc/cfw/rules

	say "no container starts unprotected"
	systemctl stop cfw.service; nft delete table bridge cfw
	run late --network shared
	ok "$(nft list tables | grep -c 'bridge cfw')" 1 "the hook loaded the table"
	t blocked late "http://$(ip4 vault shared)/" "late -> vault, with cfw.service stopped"
	mv /usr/sbin/nft /usr/sbin/nft.off
	if podman run --rm --network none $I true >/dev/null 2>&1; then ok started refused "container when the table can't be read"; else ok refused refused "container when the table can't be read"; fi
	mv /usr/sbin/nft.off /usr/sbin/nft
	podman rm -f -t 0 late >/dev/null
	systemctl start cfw.service; wait_rules
else
	say "after a reboot"
	for _ in $(seq 60); do [ "$(podman ps -q | wc -l)" -ge 12 ] && break; sleep 1; done
	ok "$(podman ps -q | wc -l)" 12 "containers running"
	ok "$(systemctl is-active cfw-init.service cfw.service podman.socket | sort -u)" active "units"
	ok "$(journalctl -b --no-pager | grep -c 'ordering cycle')" 0 "ordering cycles"
	a=$(systemctl show -P ExecMainExitTimestampMonotonic cfw-init.service) b=$(systemctl show -P ActiveEnterTimestampMonotonic podman.socket)
	ok "$([ "$a" -gt 0 ] && [ "$a" -le "$b" ] && echo yes)" yes "table loaded before Podman's socket opened"
	wait_rules; sleep 3
	suite rebooted
	say "disable"
	cfw disable
	ok "$(systemctl is-active podman.socket)" active "Podman's socket still up"
	ok "$(ls /etc/systemd/system/cfw*.service /etc/containers/oci/hooks.d/cfw.json /etc/containers/containers.conf.d/cfw.conf /etc/modules-load.d/cfw.conf 2>/dev/null | wc -l)" 0 "files left"
	t open other "http://$(ip4 vault shared)/" "everything open again"
	run after --network shared
	t open after "http://$(ip4 vault shared)/" "new containers start"
fi
printf '\n%s failures\n' $F
[ $F = 0 ]
