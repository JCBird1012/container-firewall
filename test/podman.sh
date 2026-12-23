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
		RUN dnf install -y -q systemd nftables conntrack-tools iproute jq util-linux curl moby-engine && dnf clean all
		COPY cfw /usr/local/bin/cfw
		COPY podman.sh nft.test /test/
		COPY testdata /test/testdata
		CMD ["/sbin/init"]
	F
	podman build -q -t $NAME "$T" >/dev/null || exit 1
	podman rm -f -t 0 -v $NAME >/dev/null 2>&1
	podman run -d --name $NAME --privileged --systemd=always -v /var/lib/docker -v /var/lib/containerd $NAME >/dev/null || exit 1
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
	if (cd /test && CFW_TEST_APPLY=1 ./nft.test >/tmp/nft.log 2>&1); then ok pass pass "nft tests"; else tail -20 /tmp/nft.log; ok fail pass "nft tests"; fi
	# The first boot enables it; only the last test here wants it.
	systemctl disable -q --now docker.socket docker.service; rm -f /run/docker.sock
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
		allow 192.0.2.2 -> [pub]:80/tcp
	R
	cfw check | sed 's/^/    /'
	# A hook Podman ignores by default must stay ignored.
	mkdir -p /etc/containers/oci/hooks.d
	echo '{"version":"1.0.0","hook":{"path":"/usr/bin/touch","args":["touch","/tmp/other-hook"]},"when":{"always":true},"stages":["createRuntime"]}' >/etc/containers/oci/hooks.d/other.json

	say "without conntrack, enable changes nothing"
	mv /usr/sbin/conntrack /usr/sbin/conntrack.off
	if cfw enable >/dev/null 2>&1; then ok enabled refused "enable"; else ok refused refused "enable"; fi
	ok "$(nft list tables | grep -c 'bridge cfw')" 0 "tables left"
	cfw check >/dev/null 2>&1; ok $? 1 "check fails"
	mv /usr/sbin/conntrack.off /usr/sbin/conntrack

	say "podman-docker: Docker's socket is Podman's"
	ln -s /run/podman/podman.sock /run/docker.sock
	if cfw enable docker >/dev/null 2>&1; then ok enabled refused "enable docker"; else ok refused refused "enable docker"; fi
	ok "$(nft list tables | grep -c 'bridge cfw')" 0 "tables left"
	rm /run/docker.sock

	say "with both engines, one has to be named"
	touch /run/docker.sock # stays, to show that cfw keeps to Podman
	if cfw enable >/tmp/enable 2>&1; then ok enabled refused "enable"; else ok "$(grep -c 'cfw enable podman' /tmp/enable)" 1 "enable refused, naming the choices"; fi
	ok "$(nft list tables | grep -c 'bridge cfw')" 0 "tables left"
	cfw check --engine podman >/dev/null 2>&1; ok $? 0 "check --engine podman"
	cfw enable podman || exit 1
	wait_rules; sleep 3
	ok "$(systemctl show -P NRestarts cfw.service) $(systemctl is-active cfw.service)" "0 active" "cfw.service is running"
	suite enabled
	ok "$(ls /tmp/other-hook 2>/dev/null)" "" "other hooks run"

	say "published ports"
	ip netns add client; ip link add lan0 type veth peer name lan1 netns client
	ip addr add 192.0.2.1/24 dev lan0; ip link set lan0 up
	ip -n client addr add 192.0.2.2/24 dev lan1; ip -n client addr add 192.0.2.3/24 dev lan1
	ip -n client link set lan1 up; ip -n client route add default via 192.0.2.1
	podman run -d --name pub --network strict -p 8088:80 $I sh -c "$SRV" >/dev/null; sleep 3
	from() { if ip netns exec client curl -s -m 3 --interface "$1" http://192.0.2.1:8088/ | grep -q ok; then echo open; else echo blocked; fi; }
	ok "$(from 192.0.2.2)" open "allowed LAN client"
	ok "$(from 192.0.2.3)" blocked "other LAN client"
	podman rm -f -t 0 pub >/dev/null; ip link del lan0; ip netns del client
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
	cfw apply >/tmp/apply 2>&1; ok $? 0 "cfw apply"
	t blocked other "http://$(ip4 nginx shared)/" "after"
	ok "$(conntrack -L 2>/dev/null | grep -c 'ESTABLISHED.*dport=81 ')" 0 "its open connection was cut"
	sed -i 's/^enforce .*/enforce [vault]/' /etc/cfw/rules; cfw apply >/tmp/apply 2>&1; ok $? 0 "cfw apply"
	t open other "http://$(ip4 nginx shared)/" "reverted"

	say "cfw stats counts each connection once on each line it matches"
	cp /etc/cfw/rules /tmp/good
	NET4=$(podman network inspect shared | jq -r '.[0].subnets[] | select(.subnet | contains(".")).subnet')
	printf 'allow [nginx] -> [vault]:81\nallow %s -> [vault]:80/tcp\n' "$NET4" >>/etc/cfw/rules
	cfw apply >/tmp/apply 2>&1; ok $? 0 "cfw apply"
	V=$(ip4 vault shared) V6=$(ip6 vault shared)
	for u in "$V" "$V" "$V" "[$V6]" "[$V6]" "$V:81" "$V:81" "[$V6]:81"; do get nginx "http://$u/" >/dev/null; done
	podman exec nginx sh -c "echo x | nc -u -w 1 $V 81" >/dev/null 2>&1
	podman exec nginx sh -c "nc -w 1 $V 82 </dev/null" >/dev/null 2>&1
	cfw stats vault | sed 's/^/    /'
	count() { cfw stats vault | grep -F -- "$1 " | grep -E " $2 +[0-9]+$" | awk '{print $NF}'; }
	ok "$(count '[nginx]' 80/tcp)" 5 "IPv4 and IPv6"
	ok "$(count "$NET4" 80/tcp)" 3 "an overlapping line"
	ok "$(count '[nginx]' 81)" 4 "TCP and UDP on one line"
	ok "$([ "$(cfw stats vault | awk '$1 == "dropped" {print $2; exit}')" -gt 0 ] && echo yes)" yes "a refused attempt counts as dropped"
	cp /tmp/good /etc/cfw/rules; cfw apply >/tmp/apply 2>&1; ok $? 0 "cfw apply"

	say "a bad rules file changes nothing"
	cp /etc/cfw/rules /tmp/good; echo 'enforce vault' >>/etc/cfw/rules
	if cfw apply >/dev/null 2>&1; then ok applied refused "apply"; else ok refused refused "apply"; fi
	cp /tmp/good /etc/cfw/rules

	say "changes by others are undone, right after cfw's own too"
	sed -i 's/^enforce .*/enforce [vault], [nginx]/' /etc/cfw/rules; cfw apply >/tmp/apply 2>&1
	nft insert rule bridge cfw from_container accept
	sleep 4
	ok "$(nft list chain bridge cfw from_container | grep -c '^[[:space:]]*accept$')" 0 "added rules left"
	t blocked other "http://$(ip4 vault shared)/" "still filtered"
	cp /tmp/good /etc/cfw/rules; cfw apply >/tmp/apply 2>&1; ok $? 0 "cfw apply"

	say "a container that becomes enforced while cfw.service is down"
	sed -i 's/^enforce .*/enforce [vault], [guarded]/' /etc/cfw/rules; cfw apply >/tmp/apply 2>&1; ok $? 0 "cfw apply"
	conntrack -D -p tcp --dport 81 >/dev/null 2>&1; podman exec -d other sh -c "sleep 300 | nc $(ip4 nginx shared) 81"; sleep 1
	ok "$(conntrack -L 2>/dev/null | grep -c 'ESTABLISHED.*dport=81 ')" 1 "control: a connection is held open"
	systemctl stop cfw.service; podman rename nginx guarded; systemctl start cfw.service; sleep 4
	ok "$(conntrack -L 2>/dev/null | grep -c 'ESTABLISHED.*dport=81 ')" 0 "its open connection was cut"
	podman rename guarded nginx
	cp /tmp/good /etc/cfw/rules; cfw apply >/tmp/apply 2>&1; ok $? 0 "cfw apply"

	say "refresh, after an upgrade"
	U=/etc/systemd/system H=/etc/containers/cfw/hooks.d/cfw.json
	frag() { systemctl show -P FragmentPath "$1"; }
	conntrack -D -p tcp --dport 81 >/dev/null 2>&1; podman exec -d other sh -c "sleep 300 | nc $(ip4 nginx shared) 81"; sleep 1
	echo '# old' >>$U/cfw.service; echo '# old' >>$U/cfw-init.service; sed -i 's/60/61/' $H
	echo 'allow [other] -> [vault]' >>/etc/cfw/rules # not applied
	a=$(systemctl show -P MainPID cfw.service)
	(while sleep .1; do nft list tables | grep -q 'bridge cfw' || echo gone; done) >/tmp/gaps 2>/dev/null & W=$!
	cfw refresh >/tmp/refresh 2>&1; r=$?; sleep 3; kill $W
	ok $r 0 "cfw refresh"
	ok "$(grep -l '# old\|: 61' $U/cfw.service $U/cfw-init.service $H)" "" "outdated files"
	ok "$([ "$a" != "$(systemctl show -P MainPID cfw.service)" ] && echo yes)" yes "cfw.service restarted"
	ok "$(wc -l </tmp/gaps)" 0 "moments without the table"
	ok "$(conntrack -L 2>/dev/null | grep -c 'ESTABLISHED.*dport=81 ')" 1 "open connections kept"
	t blocked other "http://$(ip4 vault shared)/" "still filtered, by the rules last applied"
	cp /tmp/good /etc/cfw/rules
	for u in cfw cfw-init; do grep -v '^# ' $U/$u.service >/usr/lib/systemd/system/$u.service; done
	cfw refresh >/tmp/refresh 2>&1; ok $? 0 "cfw refresh, with units from a package"
	ok "$(frag cfw.service) $(frag cfw-init.service)" "/usr/lib/systemd/system/cfw.service /usr/lib/systemd/system/cfw-init.service" "the package's units are used"
	ok "$(systemctl is-enabled cfw.service cfw-init.service | sort -u) $(systemctl is-active cfw.service cfw-init.service podman.socket | sort -u)" "enabled active" "units"
	cp /usr/local/bin/cfw /usr/sbin/cfw
	if /usr/sbin/cfw refresh >/dev/null 2>&1; then ok refreshed refused "refresh by another cfw than the package's"; else ok refused refused "refresh by another cfw than the package's"; fi
	rm /usr/sbin/cfw
	(echo '# mine'; cat /usr/lib/systemd/system/cfw.service) >$U/cfw.service
	cfw refresh >/tmp/refresh 2>&1; ok $? 0 "cfw refresh, with the administrator's own unit"
	ok "$(head -1 $U/cfw.service)" "# mine" "the administrator's unit is kept"

	say "no container starts unprotected"
	systemctl stop cfw.service; nft delete table bridge cfw
	run late --network shared
	ok "$(nft list tables | grep -c 'bridge cfw')" 1 "the hook loaded the table"
	t blocked late "http://$(ip4 vault shared)/" "late -> vault, with cfw.service stopped"
	h=$(nft -a list table bridge cfw)
	podman run --rm --network none $I true
	ok "$([ "$h" = "$(nft -a list table bridge cfw)" ] && echo same)" same "an intact table is left as it is"
	nft flush chain bridge cfw to_container
	podman run --rm --network none $I true
	ok "$(nft list chain bridge cfw to_container | grep -c 'vmap\|drop')" 2 "the hook repaired a damaged table: rules"
	nft delete table bridge cfw
	podman run --rm --uidmap 0:100000:65536 --network shared $I true
	ok "$(nft list tables | grep -c 'bridge cfw')" 1 "the hook loaded the table, container with a user namespace"
	nft delete table bridge cfw
	loginctl enable-linger podman; sleep 2 # rootless Podman needs a login session
	systemd-run -q --pipe --wait --uid=podman -p PAMName=login -E XDG_RUNTIME_DIR="/run/user/$(id -u podman)" \
		sh -c "cd; podman run --rm --network none $I true" >/tmp/rootless 2>&1 </dev/null
	r=$?; [ $r = 0 ] || tail -5 /tmp/rootless
	ok $r 0 "a rootless container starts"
	mv /usr/sbin/nft /usr/sbin/nft.off
	if podman run --rm --network none $I true >/dev/null 2>&1; then ok started refused "container when the table can't be read"; else ok refused refused "container when the table can't be read"; fi
	mv /usr/sbin/nft.off /usr/sbin/nft
	podman rm -f -t 0 late >/dev/null
	systemctl start cfw.service; wait_rules

	say "Docker on the same host is left alone"
	rm /run/docker.sock; systemctl start docker.service
	podman save $I 2>/dev/null | docker load >/dev/null
	B=$(docker images -q | head -1)
	docker network create dnet >/dev/null
	docker run -d --name dsrv --network dnet "$B" sh -c "$SRV" >/dev/null; sleep 2
	ok "$(docker run --rm --network dnet "$B" wget -q -T 5 -O- http://dsrv/ 2>&1)" ok "Docker container -> Docker container"
	t blocked other "http://$(ip4 vault shared)/" "Podman's stay filtered"
	docker rm -f dsrv >/dev/null; systemctl stop docker.service docker.socket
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
	ok "$(head -1 /etc/systemd/system/cfw.service)" "# mine" "the administrator's unit is kept"
	ok "$(ls /etc/systemd/system/cfw-init.service /etc/containers/cfw /etc/containers/containers.conf.d/cfw.conf /etc/modules-load.d/cfw.conf 2>/dev/null | wc -l)" 0 "files left"
	t open other "http://$(ip4 vault shared)/" "everything open again"
	run after --network shared
	t open after "http://$(ip4 vault shared)/" "new containers start"
fi
printf '\n%s failures\n' $F
[ $F = 0 ]
