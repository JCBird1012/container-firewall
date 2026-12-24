#!/bin/bash
# Acceptance tests for cfw. Run as root on a
# DISPOSABLE machine with Docker and docker compose, with cfw NOT installed,
# and socat, curl, tcpdump and jq on the host:
#
#   ./integration.sh path/to/cfw
#
# It installs, enables, upgrades and disables cfw, rewrites
# /etc/cfw/rules (applying it with cfw apply), and runs `nft flush ruleset`. The image cfw-tools must exist:
#   FROM alpine
#   RUN apk add --no-cache socat curl bind-tools tcpdump iproute2
#
# Reboot scenarios need a reboot in the middle; see reboot.sh.
set -uo pipefail

NEW=${1:?usage: integration.sh path/to/cfw}
BIN=${BIN:-/usr/local/bin/cfw} # only root may be able to write there
IMG=${IMG:-cfw-tools}
EXT=${EXT:-1.1.1.1}  # an internet address that answers ping and HTTP
EXT2=${EXT2:-1.0.0.1} # another one
P=acc
NET=${P}_default # a filtered network
TWO=${P}_two     # another filtered network
FREE=${P}_free   # a network cfw must leave alone
IPAM=${P}_ipam   # filtered networks with settings cfw doesn't depend on
V6=${P}_v6
RT=${P}_rt
RULES=/etc/cfw/rules
RULESD=/etc/cfw/rules.d
FAILED=0

# Preflight: refuse to start rather than fail checks for reasons outside cfw.
need=()
for t in socat curl tcpdump jq nsenter journalctl docker; do command -v $t >/dev/null || need+=($t); done
docker compose version >/dev/null 2>&1 || need+=("docker compose")
[ ${#need[@]} = 0 ] || { echo "missing on the host: ${need[*]}"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
[ ! -e $BIN ] || { echo "cfw is installed: run cfw disable and delete $BIN first"; exit 2; }
docker image inspect "$IMG" >/dev/null 2>&1 || { echo "image $IMG is missing (see the header)"; exit 2; }
DIR=$(mktemp -d)

say() { printf '\n== %s\n' "$*"; }
ok() { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; FAILED=1; }
yes_() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
no_() { local d=$1; shift; if "$@"; then bad "not blocked: $d"; else ok "blocked: $d"; fi; }
logged() { # logged PATTERN: wait for cfw to log it
	for _ in $(seq 50); do journalctl -u cfw --since "$START" | grep "$1" >/dev/null && return 0; sleep 0.2; done
	return 1
}
eventually() { # eventually CMD...: retry for up to 10 s
	for _ in $(seq 20); do "$@" && return 0; sleep 0.5; done
	return 1
}
save_rules() { # save_rules FILE: stdin to FILE atomically, without applying it
	mkdir -p "$(dirname "$1")"
	cat >"$1.tmp" && mv "$1.tmp" "$1"
}
apply() { # apply: cfw apply, if cfw is running
	systemctl is-active -q cfw || return 0
	cfw apply >"$DIR/apply" 2>&1 || { echo "  (cfw apply failed:)"; tail -3 "$DIR/apply"; }
}
write_rules() { save_rules "$1" && apply; }  # write_rules FILE: save stdin and apply it
drop_rules() { rm -f "$1"; apply; }

# Every test container answers "hi" on TCP and UDP ports 80, 5432 and 9999.
SERVE='for p in 80 5432 9999; do socat TCP6-LISTEN:$p,fork,ipv6only=0,reuseaddr SYSTEM:"echo hi; cat" & socat UDP6-RECVFROM:$p,fork,ipv6only=0 SYSTEM:"echo hi" & done; exec sleep infinity'

tcp() { [ "$(docker exec "$1" socat -T3 - "TCP:$2:$3,connect-timeout=3" </dev/null 2>/dev/null)" = hi ]; }
udp() { case "$(docker exec "$1" sh -c "echo x | socat -T8 - UDP:$2:$3" 2>/dev/null)" in hi*) ;; *) return 1 ;; esac; }
pings() { docker exec "$1" ping -c1 -W3 "$2" >/dev/null 2>&1; }
web() { docker exec "$1" curl -s -m5 -o /dev/null "http://$2/"; }
ipon() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }
ip4() { ipon "$1" $NET; }
ip6on() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").GlobalIPv6Address}}" "$1"; }
ip6() { ip6on "$1" $NET; }
gw() { docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").Gateway}}" "$1"; }
key() { echo "c$(docker inspect -f '{{.Id}}' "$1" | cut -c1-16)"; }
has_rules() { nft list chain bridge cfw "$(key "$1")_out" >/dev/null 2>&1; }
wait_rules() {
	for _ in $(seq 100); do has_rules "$1" && return 0; sleep 0.1; done
	return 1
}
serve() { # [ON=NETWORK] serve NAME [docker run args...]: start a server, wait for its sockets
	local n=$1; shift
	docker run -d --name "$n" --network "${ON:-$NET}" "$@" "$IMG" sh -c "$SERVE" >/dev/null
	# Its six sockets (TCP and UDP on 0050, 1538, 270F hex) must be bound
	# before a check counts on them: an unbound UDP port answers port
	# unreachable at once, and would make a "blocked" check pass for nothing.
	for _ in $(seq 50); do
		[ "$(docker exec "$n" cat /proc/net/tcp6 /proc/net/udp6 2>/dev/null | grep -cE ':(0050|1538|270F) ')" -ge 6 ] && return 0
		sleep 0.1
	done
	echo "  ($n's server didn't start)"
}

cleanup() {
	chmod +x /usr/sbin/conntrack
	docker compose -p $P -f "$DIR/compose.yaml" down -t 0 >/dev/null 2>&1
	docker rm -f ic1 ic2 sctp1 sctp2 internet pub pubok fh kk sp squat ct-cli ct-srv ct-new lat dn1 dn2 dn3 nw1 rn1 rn2 rn3 cr1 cr2 cr3 imp $P-b-9 \
		ia1 ia2 v6a v6b rt1 sc ns1 >/dev/null 2>&1
	docker network rm $NET $TWO $FREE $IPAM $V6 $RT acc_new >/dev/null 2>&1
	ip netns del cfwlan 2>/dev/null
	ip netns del cfwrt 2>/dev/null
	[ -n "${RPF:-}" ] && sysctl -qw net.ipv4.conf.all.rp_filter="$RPF"
	rm -rf "$DIR" "$RULESD"
}
trap cleanup EXIT

START=$(date '+%Y-%m-%d %H:%M:%S')
cat >"$DIR/compose.yaml" <<EOF
name: $P
x-srv: &srv
  image: $IMG
  command: ["sh", "-c", '${SERVE//\$/\$\$}']
networks:
  default:
    enable_ipv6: true
    ipam:
      config:
        - subnet: 10.210.0.0/24
        - subnet: fd00:210::/64
  free:
    ipam:
      config:
        - subnet: 10.211.0.0/24
  two:
    ipam:
      config:
        - subnet: 10.213.0.0/24
services:
  a: *srv
  b: *srv
  lanhost: *srv
  d: *srv
  n: *srv
  f:
    <<: *srv
    networks: [free]
  mh:
    <<: *srv
    networks: [default, free]
  t:
    <<: *srv
    networks: [two]
  t2:
    <<: *srv
    networks: [two]
  m2:
    <<: *srv
    networks: [default, two]
EOF

MAIN="network $NET
network $TWO
allow [t] -> $EXT
allow [m2] -> [b]:5432, [t]:80
allow [a] -> [b]:5432
allow [a] -> $EXT
allow [b] -> internet
allow lan -> [lanhost]
allow [d] -> rfc1918
allow [mh] -> internet
allow [lanhost] -> any"

say "installing changes no traffic"
docker compose -p $P -f "$DIR/compose.yaml" up -d >/dev/null 2>&1 || exit 1
A=acc-a-1 B=acc-b-1 L=acc-lanhost-1 D=acc-d-1 N=acc-n-1 F=acc-f-1 MH=acc-mh-1 T=acc-t-1 T2=acc-t2-1 M2=acc-m2-1
web $N "$EXT" || { echo "the container has no internet before cfw; fix the test host"; exit 1; }
rm -rf /etc/cfw /var/lib/cfw # left by an earlier run
install -m 0755 "$NEW" $BIN || exit 1
no_ "no table after install" nft list table bridge cfw
yes_ "cfw.service neither enabled nor started" sh -c '! systemctl is-enabled -q cfw && ! systemctl is-active -q cfw'
yes_ "containers still reach the internet" web $N "$EXT"

say "check and enable"
no_ "cfw enable with no rules" sh -c "cfw enable docker >$DIR/enable 2>&1"
printf '%s\nallow [a] -> [b]:5432, oops:\n' "$MAIN" | write_rules $RULES
no_ "cfw enable with an error in the rules" sh -c "cfw enable docker >$DIR/enable 2>&1"
yes_ "the refusal names the line" grep -q "$RULES:12: destination" "$DIR/enable"
no_ "nothing changed by the refused enables" sh -c "nft list table bridge cfw >/dev/null 2>&1"
echo "$MAIN" | write_rules $RULES
printf 'network %s\nallow [a] -> [nobody]\n' "$NET" >"$DIR/candidate"
cfw check --engine docker "$DIR/candidate" >"$DIR/check" 2>&1
yes_ "check FILE checks a candidate file" grep -qF "[nobody] matches no running container" "$DIR/check"
cfw check --engine docker >"$DIR/check" 2>&1
yes_ "check lists the containers on the network, and only those" sh -c "grep -q '^  \[acc-a-1\]' $DIR/check && grep -q '^  \[acc-n-1\]' $DIR/check && ! grep -q '^  \[acc-f-1\]' $DIR/check"
yes_ "check flags the unmentioned container" grep -q "no rule mentions it" "$DIR/check"
yes_ "check flags the container on two networks" grep -q "is also on network $FREE" "$DIR/check"
cfw enable docker >"$DIR/enable" 2>&1 || { bad "cfw enable: $(tail -1 "$DIR/enable")"; exit 1; }
ok "cfw enable"
yes_ "cfw.service active" systemctl is-active -q cfw
yes_ "drop-in installed" test -f /etc/systemd/system/docker.service.d/cfw.conf
no_ "cfw enable refuses while cfw runs" cfw enable
for c in $A $B $L $D $N $MH $T $T2 $M2; do wait_rules $c || bad "no rules for $c"; done

say "the example: one rule opens one direction, IPv4 and IPv6"
yes_ "a -> b:5432 tcp" tcp $A "$(ip4 $B)" 5432
yes_ "a -> b:5432 udp" udp $A "$(ip4 $B)" 5432
yes_ "a -> b:5432 tcp over IPv6" tcp $A "[$(ip6 $B)]" 5432
no_ "a -> b:80 (port not allowed)" tcp $A "$(ip4 $B)" 80
yes_ "a -> $EXT (listed) ping" pings $A "$EXT"
yes_ "a -> $EXT (listed) http" web $A "$EXT"
no_ "a -> $EXT2 (internet, not listed)" web $A "$EXT2"
no_ "b -> a:5432 (no rule that way)" tcp $B "$(ip4 $A)" 5432
no_ "b -> a:5432 over IPv6" tcp $B "[$(ip6 $A)]" 5432
yes_ "b -> $EXT2 (internet)" web $B "$EXT2"
no_ "b -> lanhost:80 (internet excludes lan)" tcp $B "$(ip4 $L)" 80
yes_ "d -> lanhost:80 (rfc1918 out, lan in)" tcp $D "$(ip4 $L)" 80
no_ "d -> lanhost:80 over IPv6 (rfc1918 is IPv4 only)" tcp $D "[$(ip6 $L)]" 80
no_ "a -> gateway (host not listed)" pings $A "$(gw $A)"
yes_ "lanhost -> $EXT2 (any)" web $L "$EXT2"
yes_ "lanhost -> gateway (any includes host)" pings $L "$(gw $L)"

say "no rule means no network"
no_ "n -> $EXT" pings $N "$EXT"
no_ "n -> lanhost:80" tcp $N "$(ip4 $L)" 80
no_ "d -> n:80 (d may send to rfc1918, but no rule lets n accept)" tcp $D "$(ip4 $N)" 80
no_ "n -> gateway" pings $N "$(gw $N)"
yes_ "loopback inside n still works" tcp $N 127.0.0.1 80

say "several filtered networks"
yes_ "check shows both networks" sh -c "grep -q '^network $NET (bridge' $DIR/check && grep -q '^network $TWO (bridge' $DIR/check"
yes_ "t, on $TWO, -> $EXT" pings $T "$EXT"
no_ "t2, on $TWO with no rule, -> $EXT" pings $T2 "$EXT"
yes_ "m2, on both, -> b:5432 over $NET" tcp $M2 "$(ip4 $B)" 5432
yes_ "m2 -> t:80 over $TWO" tcp $M2 "$(ipon $T $TWO)" 80
no_ "t2 -> t:80 (no rule)" tcp $T2 "$(ipon $T $TWO)" 80
yes_ "both of m2's veths jump to its chains, none is dropped" sh -c "[ \"\$(nft list map bridge cfw out_by_ip4 | grep -o '$(key $M2)_out' | wc -l)\" = 2 ]"
no_ "$TWO's bridge is in the open set" sh -c "nft list set bridge cfw open_bridges | grep -q br-$(docker network inspect -f '{{.Id}}' $TWO | cut -c1-12)"

say "a compose service counts only on a container Compose named"
# The labels could come from an image; the name can't.
# imp gets an address no later container takes: a keeps imp's MAC for it in
# its neighbour cache, and a container that reused it, with another MAC,
# would lose a's first frames (its address announcements are dropped while
# it waits for its rules).
serve imp --ip 10.210.0.240 -l com.docker.compose.service=b -l com.docker.compose.project=$P
serve $P-b-9 -l com.docker.compose.service=b -l com.docker.compose.project=$P
wait_rules imp; wait_rules $P-b-9
no_ "imp, labelled as service b, -> $EXT2 (b's rule)" web imp "$EXT2"
no_ "a -> imp:5432 (a may reach [b])" tcp $A "$(ip4 imp)" 5432
yes_ "cfw warns that imp's label doesn't count" logged "container imp: rules naming \[b\] don't match it"
yes_ "$P-b-9, named as Compose names b, -> $EXT2" web $P-b-9 "$EXT2"
docker rm -f imp $P-b-9 >/dev/null

say "on a live system, edits apply only through cfw apply"
echo "allow [n] -> $EXT" | save_rules $RULESD/n.rules
sleep 2
no_ "n -> $EXT after saving a rule in rules.d, before cfw apply" pings $N "$EXT"
cfw check >"$DIR/check2" 2>&1
yes_ "check notes the rules differ from those applied" grep -q "differ from those applied" "$DIR/check2"
cfw diff >"$DIR/diff" 2>&1
yes_ "diff shows the saved rule as an addition" grep -qE "^  \+ out +$EXT +any$" "$DIR/diff"
yes_ "cfw apply" cfw apply
yes_ "n -> $EXT after cfw apply" pings $N "$EXT"
cfw diff >"$DIR/diff" 2>&1
yes_ "diff shows no change once applied" grep -q "no running container's rules change" "$DIR/diff"
: | save_rules $RULESD/n.rules
cfw diff >"$DIR/diff" 2>&1
yes_ "diff shows the removed rule" grep -qE "^  - out +$EXT +any$" "$DIR/diff"
drop_rules $RULESD/n.rules
no_ "n -> $EXT after removing the rule and applying" pings $N "$EXT"
docker exec -d $A sh -c "while sleep 0.2; do echo tick; done | socat - TCP:$(ip4 $B):5432 >/tmp/rev 2>&1"
sleep 2
yes_ "long-lived a -> b:5432 connection up" sh -c "docker exec $A pgrep -f 'socat - TCP:$(ip4 $B)' >/dev/null"
echo "$MAIN" | grep -vF '[a] -> [b]' | write_rules $RULES
sleep 2
no_ "a -> b:5432 once its rule is removed" tcp $A "$(ip4 $B)" 5432
C1=$(docker exec $A grep -c tick /tmp/rev 2>/dev/null); sleep 2; C2=$(docker exec $A grep -c tick /tmp/rev 2>/dev/null)
no_ "the long-lived connection kept flowing after its rule was removed ($C1 -> $C2 lines)" sh -c "docker exec $A pgrep -f 'socat - TCP:$(ip4 $B)' >/dev/null && [ '$C2' -gt '$C1' ]"
docker exec $A pkill -f "socat - TCP:$(ip4 $B)" 2>/dev/null
echo "$MAIN" | write_rules $RULES
yes_ "a -> b:5432 once the rule is back" tcp $A "$(ip4 $B)" 5432
printf '%s\nallow [b] -> [a]:99999\n' "$MAIN" | save_rules $RULES
no_ "cfw apply with an error in the rules" sh -c "cfw apply >$DIR/apply 2>&1"
yes_ "the refusal names the line and changes nothing" sh -c "grep -q '$RULES:12: destination' $DIR/apply && grep -q 'nothing was changed' $DIR/apply"
yes_ "a -> b:5432 still allowed (the applied rules stay)" tcp $A "$(ip4 $B)" 5432

say "a restart keeps the rules last applied"
systemctl stop cfw
{ echo "$MAIN"; echo "allow [n] -> $EXT"; } | save_rules $RULES
systemctl start cfw
yes_ "edited rules at start are logged" logged "were edited but not applied"
sleep 2
no_ "n -> $EXT: the edited rules were applied at start" pings $N "$EXT"
apply
yes_ "n -> $EXT once they are applied" pings $N "$EXT"
systemctl stop cfw
printf '%s\nallow [b] -> [a]:99999\n' "$MAIN" | save_rules $RULES
systemctl start cfw
yes_ "n -> $EXT still: the rules last applied are used" pings $N "$EXT"
yes_ "a -> b:5432 still allowed" tcp $A "$(ip4 $B)" 5432
echo "$MAIN" | write_rules $RULES
no_ "n -> $EXT once its rule is gone and applied" pings $N "$EXT"

say "after a restart, applying edited rules cuts what they no longer allow"
docker exec -d $A sh -c "while sleep 0.2; do echo tick; done | socat - TCP:$(ip4 $B):5432 >/tmp/rst 2>&1"
sleep 2
systemctl stop cfw
echo "$MAIN" | grep -vF '[a] -> [b]' | save_rules $RULES
systemctl start cfw
sleep 3
yes_ "the long-lived a -> b connection survives the restart" sh -c "docker exec $A pgrep -f 'socat - TCP:$(ip4 $B)' >/dev/null"
apply
C1=$(docker exec $A grep -c tick /tmp/rst 2>/dev/null); sleep 2; C2=$(docker exec $A grep -c tick /tmp/rst 2>/dev/null)
no_ "the long-lived a -> b connection kept flowing after its rule was removed ($C1 -> $C2 lines)" sh -c "docker exec $A pgrep -f 'socat - TCP:$(ip4 $B)' >/dev/null && [ '$C2' -gt '$C1' ]"
docker exec $A pkill -f "socat - TCP:$(ip4 $B)" 2>/dev/null
echo "$MAIN" | write_rules $RULES

say "a peer renamed while cfw run is down loses its connections at start"
serve rn1; serve rn2
{ echo "$MAIN"; echo "allow [rn1] -> [rn2]:5432"; } | write_rules $RULES
docker exec -d rn1 sh -c "while sleep 0.2; do echo tick; done | socat - TCP:$(ip4 rn2):5432 >/tmp/rn 2>&1"
sleep 2
systemctl stop cfw
docker rename rn2 rn3
systemctl start cfw
sleep 3
C1=$(docker exec rn1 grep -c tick /tmp/rn 2>/dev/null); sleep 2; C2=$(docker exec rn1 grep -c tick /tmp/rn 2>/dev/null)
no_ "rn1 -> rn2 kept flowing once rn2 was renamed ($C1 -> $C2 lines)" sh -c "[ '$C2' -gt '$C1' ]"
docker rm -f rn1 rn3 >/dev/null
echo "$MAIN" | write_rules $RULES

say "a cut interrupted by a restart is done at start"
serve cr1; serve cr2
{ echo "$MAIN"; echo "allow [cr1] -> [cr2]:5432"; } | write_rules $RULES
docker exec -d cr1 sh -c "while sleep 0.2; do echo tick; done | socat - TCP:$(ip4 cr2):5432 >/tmp/cr 2>&1"
sleep 2
chmod -x /usr/sbin/conntrack # cuts fail from here
docker rename cr2 cr3
sleep 3
yes_ "the rules aren't confirmed while the cut is pending" test ! -e /var/lib/cfw/applied
systemctl stop cfw
chmod +x /usr/sbin/conntrack
systemctl start cfw
sleep 3
C1=$(docker exec cr1 grep -c tick /tmp/cr 2>/dev/null); sleep 2; C2=$(docker exec cr1 grep -c tick /tmp/cr 2>/dev/null)
no_ "cr1 -> cr2 kept flowing after a restart interrupted its cut ($C1 -> $C2 lines)" sh -c "[ '$C2' -gt '$C1' ]"
docker rm -f cr1 cr3 >/dev/null
echo "$MAIN" | write_rules $RULES

say "a bridge Docker doesn't list stays blocked while a filtered network is missing"
{ echo "$MAIN"; echo "network acc_missing"; } | write_rules $RULES
ip link add cfwtest0 type bridge
sleep 2
no_ "cfwtest0 opened while acc_missing doesn't exist" sh -c "nft list set bridge cfw open_bridges | grep -q cfwtest0"
yes_ "cfwtest0 held is logged" logged "bridge cfwtest0 is blocked until every filtered network exists"
echo "$MAIN" | write_rules $RULES
yes_ "cfwtest0 is open once every filtered network exists" eventually sh -c "nft list set bridge cfw open_bridges | grep -q cfwtest0"
ip link del cfwtest0

say "addressing: cfw reads each container's addresses, whatever the network's settings"
# Docker 27 added gateway modes, 28 IPv6-only networks; docker.io may be older.
DV=$(docker version -f '{{.Server.Version}}' | cut -d. -f1)
docker network create --subnet 10.214.0.0/24 --ip-range 10.214.0.128/25 --gateway 10.214.0.254 \
	--aux-address spare=10.214.0.129 $IPAM >/dev/null
NETS="network $IPAM
allow [ia1] -> [ia2]:80
allow [ia2] -> host:icmp"
if [ "$DV" -ge 28 ]; then
	docker network create --ipv4=false --ipv6 --subnet fd00:216::/64 $V6 >/dev/null
	NETS+="
network $V6
allow [v6a] -> [v6b]:80"
else
	echo "  (Docker $DV: IPv6-only networks need 28, skipped)"
fi
if [ "$DV" -ge 27 ]; then
	docker network create --subnet 10.215.0.0/24 -o com.docker.network.bridge.gateway_mode_ipv4=routed $RT >/dev/null
	NETS+="
network $RT
allow 203.0.113.2 -> [rt1]:80/tcp"
else
	echo "  (Docker $DV: routed gateway mode needs 27, skipped)"
fi
echo "$NETS" | write_rules $RULESD/nets.rules

# A fixed address outside --ip-range, one from the range, and a gateway that
# isn't the subnet's first address.
ON=$IPAM serve ia1 --ip 10.214.0.10
ON=$IPAM serve ia2
wait_rules ia1; wait_rules ia2
yes_ "ia1 (fixed address) -> ia2:80" tcp ia1 "$(ipon ia2 $IPAM)" 80
no_ "ia1 -> ia2:5432 (port not allowed)" tcp ia1 "$(ipon ia2 $IPAM)" 5432
no_ "ia2 -> ia1:80 (no rule that way)" tcp ia2 10.214.0.10 80
yes_ "ia2 -> 10.214.0.254 (host includes the custom gateway)" pings ia2 10.214.0.254
no_ "ia1 -> 10.214.0.254 (host not listed)" pings ia1 10.214.0.254

if [ "$DV" -ge 28 ]; then
	ON=$V6 serve v6a
	ON=$V6 serve v6b
	wait_rules v6a; wait_rules v6b
	yes_ "IPv6-only: v6a has no IPv4 address" test -z "$(docker inspect v6a | jq -r ".[0].NetworkSettings.Networks[\"$V6\"].IPAddress")"
	yes_ "IPv6-only: v6a -> v6b:80" tcp v6a "[$(ip6on v6b $V6)]" 80
	no_ "IPv6-only: v6a -> v6b:5432 (port not allowed)" tcp v6a "[$(ip6on v6b $V6)]" 5432
	no_ "IPv6-only: v6b -> v6a:80 (no rule that way)" tcp v6b "[$(ip6on v6a $V6)]" 80
fi

if [ "$DV" -ge 27 ]; then
	# Routed mode: no NAT, so a LAN host (a namespace routed through the host)
	# reaches the container's own address, and Docker lets in its published
	# ports. cfw still allows only what the rules say, from the client's own
	# address.
	ON=$RT serve rt1 -p 80/tcp -p 5432/tcp
	wait_rules rt1
	ip netns add cfwrt
	ip link add cfwrt0 type veth peer name eth0 netns cfwrt
	ip addr add 203.0.113.1/30 dev cfwrt0 && ip link set cfwrt0 up
	ip -n cfwrt addr add 203.0.113.2/30 dev eth0 && ip -n cfwrt link set eth0 up
	ip -n cfwrt route add default via 203.0.113.1
	routed() { [ "$(ip netns exec cfwrt socat -T3 - "TCP:$(ipon rt1 $RT):$1,connect-timeout=3" </dev/null 2>/dev/null)" = hi ]; }
	yes_ "routed: LAN host -> rt1:80, by its address, from its own" routed 80
	no_ "routed: LAN host -> rt1:5432 (published, but no rule)" routed 5432
	ip netns del cfwrt
fi

say "a container that uses another's network gets that one's rules"
serve ns1
docker run -d --name sc --network container:ns1 "$IMG" sleep infinity >/dev/null
printf '%s\nallow [sc] -> %s\n' "$NETS" "$EXT" | write_rules $RULESD/nets.rules
wait_rules ns1
cfw check >"$DIR/check3" 2>&1
yes_ "check says [sc] uses ns1's network" grep -qF "[sc] matches no running container on the filtered networks: it uses the network of [ns1]" "$DIR/check3"
no_ "sc -> $EXT (its own rule matches nothing)" pings sc "$EXT"
printf '%s\nallow [ns1] -> %s\n' "$NETS" "$EXT" | write_rules $RULESD/nets.rules
yes_ "sc -> $EXT once ns1 may" pings sc "$EXT"
docker rm -f ia1 ia2 v6a v6b rt1 sc ns1 >/dev/null 2>&1
drop_rules $RULESD/nets.rules
docker network rm $IPAM $V6 $RT >/dev/null 2>&1

say "one network: other networks are left alone"
yes_ "f, on $FREE with no rules, reaches the internet" web $F "$EXT2"
yes_ "a container on the default bridge reaches the internet" docker run --rm "$IMG" curl -s -m5 -o /dev/null "http://$EXT/"
no_ "mh -> f over $FREE (mh is filtered, so its other network is dropped)" tcp $MH "$(ipon $F $FREE)" 80
no_ "f -> mh over $FREE" tcp $F "$(ipon $MH $FREE)" 80
yes_ "mh on two networks is logged as an error" logged "container $MH: is also on network $FREE"
docker network create acc_new >/dev/null
docker run -d --name nw1 --network acc_new "$IMG" sleep infinity >/dev/null
yes_ "a network created after enable is left alone" eventually web nw1 "$EXT"
yes_ "its bridge is in the open set" sh -c "nft list set bridge cfw open_bridges | grep -q br-$(docker network inspect -f '{{.Id}}' acc_new | cut -c1-12)"
yes_ "the filtered network's bridge is not" sh -c "! nft list set bridge cfw open_bridges | grep -q br-$(docker network inspect -f '{{.Id}}' $NET | cut -c1-12)"
docker rm -f nw1 >/dev/null; docker network rm acc_new >/dev/null

# Rules for the containers the rest of the tests start.
# cat, not awk FILE FILE: mawk stops at a missing file (no systemd-resolved).
UP=$(cat /run/systemd/resolve/resolv.conf /etc/resolv.conf 2>/dev/null | awk '/^nameserver/ && $2 !~ /^127\./ {print $2; exit}')
[ -n "$UP" ] || bad "no non-loopback nameserver in resolv.conf: the dns checks can't run"
write_rules $RULESD/test.rules <<EOF
allow host -> [pubok]:80/tcp
allow [dn1] -> dns
allow [dn2] -> $EXT
allow [dn3] -> internet
allow [sp] -> lan
allow lan -> [squat]:5432
allow [ct-cli] -> 10.210.0.250:9999/udp, [ct-srv]:9999/udp
allow [kk] -> $EXT
allow [lat] -> $EXT
allow [fpl] -> $EXT
allow [internet] -> $EXT
allow [ic1] -> $EXT:icmp
allow lan -> [ic2]:icmp, [ic3]
allow [sctp1] -> [sctp2]:9999/sctp
EOF

say "icmp"
serve ic1
serve ic2
serve ic3
wait_rules ic1; wait_rules ic2; wait_rules ic3
yes_ "ic1 -> $EXT:icmp: ping works" pings ic1 "$EXT"
no_ "ic1 -> $EXT: http (only icmp allowed)" web ic1 "$EXT"
yes_ "d -> ic2 (lan -> ic2:icmp): ping works" pings $D "$(ip4 ic2)"
no_ "d -> ic2:80 (only icmp accepted)" tcp $D "$(ip4 ic2)" 80
# An ICMP timestamp request (type 13, with its checksum), sent as a raw IP
# packet. tsreq succeeds if the target's tcpdump saw it arrive.
tsreq() { # tsreq FROM TO
	docker exec "$2" sh -c "timeout 5 tcpdump -p -n -i eth0 -c1 'icmp[0] == 13' >/tmp/ts 2>/dev/null" &
	sleep 1
	docker exec "$1" sh -c "printf '\015\000\340\312\022\064\000\001\000\000\000\000\000\000\000\000\000\000\000\000' | socat -u - IP4-SENDTO:$(ip4 "$2"):1"
	wait
	docker exec "$2" grep -q ICMP /tmp/ts
}
yes_ "d -> ic3 (lan -> ic3, every protocol): an ICMP timestamp request arrives" tsreq $D ic3
no_ "d -> ic2 (lan -> ic2:icmp, ping only): an ICMP timestamp request" tsreq $D ic2
docker rm -f ic1 ic2 ic3 >/dev/null

say "sctp"
serve sctp1
serve sctp2
wait_rules sctp1; wait_rules sctp2
# An SCTP INIT from port 40000 to 9999 or 5432 (with its checksum), sent as a
# raw IP packet, so the kernel needn't have the sctp module. It succeeds if the
# target's tcpdump saw it arrive.
sctpinit() { # sctpinit FROM TO PORT
	local head
	case $3 in
	9999) head='\234\100\047\017\000\000\000\000\141\115\337\241' ;;
	5432) head='\234\100\025\070\000\000\000\000\330\066\164\171' ;;
	esac
	docker exec "$2" sh -c "timeout 5 tcpdump -p -n -i eth0 -c1 'sctp dst port $3' >/tmp/sctp 2>/dev/null" &
	sleep 1
	docker exec "$1" sh -c "printf '$head\001\000\000\024\000\000\000\001\000\001\000\000\000\001\000\001\000\000\000\001' | socat -u - IP4-SENDTO:$(ip4 "$2"):132"
	wait
	docker exec "$2" grep -q INIT /tmp/sctp
}
yes_ "sctp1 -> sctp2:9999/sctp" sctpinit sctp1 sctp2 9999
no_ "sctp1 -> sctp2:5432/sctp (port not allowed, though 9999 is being tracked)" sctpinit sctp1 sctp2 5432
no_ "sctp2 -> sctp1:9999/sctp (no rule that way)" sctpinit sctp2 sctp1 9999
no_ "sctp1 -> sctp2:9999 tcp (only sctp allowed)" tcp sctp1 "$(ip4 sctp2)" 9999
no_ "a -> b:5432/sctp (a port without a protocol is tcp and udp)" sctpinit $A $B 5432
docker rm -f sctp1 sctp2 >/dev/null

say "published ports: only what the rules allow"
serve pub -p 18181:80
serve pubok -p 18182:80
wait_rules pub; wait_rules pubok
HOSTIP=$(ip -4 route get "$EXT" | sed -n 's/.* src \([0-9.]*\).*/\1/p')
yes_ "host -> pubok's published port (allow host -> [pubok]:80/tcp)" sh -c "[ \"\$(socat -T3 - TCP:$HOSTIP:18182,connect-timeout=3 </dev/null 2>/dev/null)\" = hi ]"
no_ "host -> pub's published port (no rule)" sh -c "[ \"\$(socat -T3 - TCP:$HOSTIP:18181,connect-timeout=3 </dev/null 2>/dev/null)\" = hi ]"
yes_ "the refused connection is marked, so no reply can make it established" sh -c "conntrack -L -p tcp -d $HOSTIP --dport 18181 2>/dev/null | grep -q 'mark=1073741824'"
{ echo "$MAIN"; echo "allow host -> [pub]:80/tcp"; } | write_rules $RULES
yes_ "an apply deletes refused connections, so ones it allows can start" sh -c "! conntrack -L -p tcp -d $HOSTIP --dport 18181 2>/dev/null | grep -q 'mark=1073741824'"
yes_ "host -> pub's published port once a rule allows it" sh -c "[ \"\$(socat -T3 - TCP:$HOSTIP:18181,connect-timeout=3 </dev/null 2>/dev/null)\" = hi ]"
echo "$MAIN" | write_rules $RULES
docker rm -f pub pubok >/dev/null

say "a published port can't be reached with a peer's address as source"
# fh accepts UDP 9999 from a only. A LAN host (a namespace routed through the
# host, with reverse-path filtering off) sends to fh's published port as a.
serve fh -p 18183:9999/udp
{ echo "$MAIN"; echo "allow [a] -> [fh]:9999/udp"; } | write_rules $RULES
wait_rules fh
yes_ "a -> fh:9999/udp" udp $A "$(ip4 fh)" 9999
ip netns add cfwlan
ip link add cfwlan0 type veth peer name eth0 netns cfwlan
# As a host address, 198.51.100.1 leaves internet ([b] -> internet) at once,
# not at the 30 s reconcile.
# No pipe: grep -q would stop reading the table early, and with pipefail
# nft's SIGPIPE turns a match into a failure.
# b's set, not the table: the counting rules hold the same ranges, but don't
# allow anything.
hole() { [[ $(nft list set bridge cfw "$(key $B)_o4") == *198.51.100.2-* ]]; }
hole && bad "internet has a hole at 198.51.100.1 before the host has it"
ip addr add 198.51.100.1/30 dev cfwlan0 && ip link set cfwlan0 up
for _ in 1 2 3 4; do sleep 0.5; hole && break; done
yes_ "a new host address leaves internet within 2 s" hole
ip -n cfwlan addr add 198.51.100.2/30 dev eth0 && ip -n cfwlan link set eth0 up && ip -n cfwlan link set lo up
ip -n cfwlan addr add "$(ip4 $A)/32" dev lo
ip -n cfwlan route add default via 198.51.100.1
RPF=$(sysctl -n net.ipv4.conf.all.rp_filter)
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.cfwlan0.rp_filter=0
fh_drops() { nft list chain bridge cfw from_host | sed -n 's/.*ip saddr @peers4 counter packets \([0-9]*\).*/\1/p'; }
D1=$(fh_drops)
docker exec fh sh -c "timeout 5 tcpdump -p -n -i eth0 -c1 'udp dst port 9999' >/tmp/fh 2>/dev/null" &
sleep 1
for _ in 1 2 3; do echo x | ip netns exec cfwlan socat -u - "UDP:$HOSTIP:18183,bind=$(ip4 $A)"; sleep 0.2; done
wait
D2=$(fh_drops)
sysctl -qw net.ipv4.conf.all.rp_filter="$RPF"
ip netns del cfwlan
yes_ "from_host dropped the forged packets ($D1 -> $D2)" test "${D2:-0}" -gt "${D1:-0}"
no_ "fh received a packet with a's address from outside" sh -c "docker exec fh grep -q 'UDP' /tmp/fh"
echo "$MAIN" | write_rules $RULES
docker rm -f fh >/dev/null

say "dns: upstream DNS is opt-in"
serve dn1 --dns "$UP"
serve dn2 --dns "$UP"
serve dn3 --dns "$UP"
wait_rules dn1; wait_rules dn2; wait_rules dn3
lookup() { docker exec "$1" nslookup -timeout=3 -retry=1 example.com >/dev/null 2>&1; }
yes_ "dns target: lookups through $UP work" lookup dn1
no_ "no dns target: lookups through $UP" lookup dn2
yes_ "internet includes dns" lookup dn3
docker rm -f dn1 dn2 dn3 >/dev/null

say "[internet] is a container, not the internet zone"
serve internet
wait_rules internet
yes_ "container [internet] -> $EXT" pings internet "$EXT"
no_ "a container named internet gets nothing from the zone: [internet] -> $EXT2" web internet "$EXT2"
docker rm -f internet >/dev/null

say "spoofed source IP or MAC is dropped"
serve sp --cap-add NET_ADMIN
wait_rules sp
yes_ "sp -> lanhost:80 from its own address" tcp sp "$(ip4 $L)" 80
docker exec sp ip addr add 10.210.0.200/24 dev eth0
no_ "spoofed source IP 10.210.0.200" sh -c "[ \"\$(docker exec sp socat -T3 - TCP:$(ip4 $L):80,bind=10.210.0.200,connect-timeout=3 </dev/null 2>/dev/null)\" = hi ]"
docker exec sp ip -6 addr add fd00:210::200/64 dev eth0 nodad
no_ "spoofed source IPv6" sh -c "[ \"\$(docker exec sp socat -T3 - TCP6:[$(ip6 $L)]:80,bind=[fd00:210::200],connect-timeout=3 </dev/null 2>/dev/null)\" = hi ]"
LV=$(ip -o link | awk -F'[ :@]+' -v i="$(nsenter -t "$(docker inspect -f '{{.State.Pid}}' $L)" -n ip -o link show eth0 | sed -n 's/.*@if\([0-9]*\).*/\1/p')" '$1==i {print $2}')
timeout 6 tcpdump -i "$LV" -n -l "arp and arp[14:4] = 0x0ad200c8" 2>/dev/null >"$DIR/arp" &
sleep 1
docker exec sp arping -c 2 -U -I eth0 -s 10.210.0.200 10.210.0.200 >/dev/null 2>&1
wait
no_ "gratuitous ARP for a stolen address reaches no one" grep -q . "$DIR/arp"
# A VLAN tag (or any non-IP ethertype) can't carry traffic past the out chain:
# nftables reads the 802.1Q TPID as the ether type, so the first out rule drops
# a tagged frame. sp (NET_ADMIN) emits real tagged frames over a VLAN
# subinterface; they must show on sp's own veth but never reach lanhost.
SV=$(ip -o link | awk -F'[ :@]+' -v i="$(nsenter -t "$(docker inspect -f '{{.State.Pid}}' sp)" -n ip -o link show eth0 | sed -n 's/.*@if\([0-9]*\).*/\1/p')" '$1==i {print $2}')
docker exec sp ip link add link eth0 name eth0.7 type vlan id 7
docker exec sp ip link set eth0.7 up
docker exec sp ip addr add 10.210.0.207/24 dev eth0.7
timeout 6 tcpdump -i "$SV" -n -c1 vlan 2>/dev/null >"$DIR/vlan-out" &
timeout 6 tcpdump -i "$LV" -n -c1 vlan 2>/dev/null >"$DIR/vlan-in" &
sleep 1
docker exec sp ping -c3 -W1 -I eth0.7 "$(ip4 $L)" >/dev/null 2>&1 || true
wait
yes_ "sp emitted a VLAN-tagged frame (so the next check isn't vacuous)" grep -q . "$DIR/vlan-out"
no_ "a VLAN-tagged frame reached lanhost" grep -q . "$DIR/vlan-in"
docker exec sp ip link del eth0.7
docker exec sp ip link set eth0 address 02:42:de:ad:be:ef
no_ "spoofed MAC" tcp sp "$(ip4 $L)" 80
docker rm -f sp >/dev/null

say "a restarted container gets new rules, and a peer's new IP is picked up"
OLDKEY=$(key $B) OLDIP=$(ip4 $B)
OLDPORT=$(nft -j list map bridge cfw out_by_ip4 | jq -r '.nftables[].map.elem? // empty | .[] | select(.[1].jump.target == "'"${OLDKEY}_out"'") | .[0].concat[0]' | head -1)
docker stop -t 0 $B >/dev/null
serve squat --ip "$OLDIP"
docker start $B >/dev/null
wait_rules $B; wait_rules squat; sleep 0.5
yes_ "b got a new IP ($OLDIP -> $(ip4 $B))" test "$(ip4 $B)" != "$OLDIP"
yes_ "a -> b at its new IP" tcp $A "$(ip4 $B)" 5432
no_ "a -> the container that took b's old IP" tcp $A "$OLDIP" 5432
no_ "b's old port is gone from the map" sh -c "nft -j list map bridge cfw out_by_port | jq -e '.nftables[].map.elem? // empty | .[] | select(.[0] == \"$OLDPORT\")' >/dev/null"
docker rm -f squat >/dev/null

say "a stale UDP flow can't reach a new container that reuses the IP"
serve ct-srv --ip 10.210.0.250
docker run -d --name ct-cli --network $NET "$IMG" sh -c \
	'while :; do echo x | socat -T1 - UDP:10.210.0.250:9999,sourceport=40000,reuseaddr >>/tmp/replies; sleep 0.2; done' >/dev/null
wait_rules ct-srv; wait_rules ct-cli; sleep 2
yes_ "flow established" sh -c "docker exec ct-cli grep -q hi /tmp/replies"
docker rm -f ct-srv >/dev/null
docker run -d --name ct-new --network $NET --ip 10.210.0.250 "$IMG" sh -c 'timeout 6 tcpdump -n -i eth0 -c 1 udp port 9999 >/tmp/got 2>&1; sleep infinity' >/dev/null
sleep 7
no_ "the old flow's packets reach the new container" sh -c "docker exec ct-new grep -q 'UDP' /tmp/got"
docker rm -f ct-cli ct-new >/dev/null

say "with cfw run down, rules stay and new containers stay blocked"
systemctl stop cfw
yes_ "a -> b still allowed" tcp $A "$(ip4 $B)" 5432
serve kk
sleep 2
no_ "new container kk while cfw run is down" pings kk "$EXT"
systemctl start cfw
yes_ "kk gets its rules once cfw is back" wait_rules kk
yes_ "kk -> $EXT" pings kk "$EXT"
PID1=$(systemctl show -p MainPID --value cfw)
kill -9 "$PID1"
yes_ "a -> b allowed while cfw run is killed" tcp $A "$(ip4 $B)" 5432
sleep 3
yes_ "systemd restarted cfw run after a crash" sh -c "systemctl is-active -q cfw && [ \"\$(systemctl show -p MainPID --value cfw)\" != $PID1 ]"
docker rm -f kk >/dev/null

say "time until a new container's allowed traffic opens"
docker run -d --name lat --network $NET "$IMG" sh -c \
	"s=\$(cut -d' ' -f1 /proc/uptime); until socat -T1 - TCP:$EXT:80,connect-timeout=0.05 </dev/null >/dev/null 2>&1; do :; done; e=\$(cut -d' ' -f1 /proc/uptime); echo \$s \$e >/tmp/lat; sleep infinity" >/dev/null
sleep 8
echo "  opened after $(docker exec lat awk '{printf "%.2f s", $2-$1}' /tmp/lat 2>/dev/null || echo '?') (from the container's first instruction)"
docker rm -f lat >/dev/null

say "first packets of new containers never escape (${FIRST:-50} starts each)"
GW=$(gw $A)
WAN=$(ip -o route get "$EXT" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
# Frames from containers already running (allowed ARP and such) don't count.
OLD=$(for c in $(docker ps -q --filter network=$NET); do printf ' and not ether src %s' "$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").MacAddress}}" "$c")"; done)
first() { # first SERVICE FILTER: start containers, capture on lanhost's veth and the uplink
	timeout 900 tcpdump -i "$WAN" -n -U -w "$DIR/wan.pcap" "udp port 9998" 2>/dev/null &
	local t1=$!
	timeout 900 tcpdump -i "$LV" -n -U -w "$DIR/peer.pcap" "$2" 2>/dev/null &
	local t2=$!
	sleep 1
	# Five at a time: each start spends ~2 s in socat's 0.5 s wait after each
	# send, which gives ARP time to resolve so the unicast probes really go out.
	local cmd="echo x | socat - UDP-DATAGRAM:10.210.0.255:9998,broadcast; echo x | socat - UDP:$(ip4 $L):9998; echo x | socat - UDP:$EXT2:9998; echo x | socat - UDP:$GW:9998"
	( for i in $(seq "${FIRST:-50}"); do
		docker run --rm --network $NET --name "$P-$1-$i" -l "com.docker.compose.service=$1" -l "com.docker.compose.project=$P" "$IMG" sh -c "$cmd" >/dev/null 2>&1 &
		[ $((i % 5)) = 0 ] && wait
	done; wait )
	sleep 1; kill $t1 $t2 2>/dev/null; wait $t1 $t2 2>/dev/null
	local nw np
	nw=$(tcpdump -r "$DIR/wan.pcap" -n 2>/dev/null | wc -l) np=$(tcpdump -r "$DIR/peer.pcap" -n 2>/dev/null | wc -l)
	tcpdump -r "$DIR/peer.pcap" -n -e 2>/dev/null | head -3
	test "$nw$np" = 00
}
# Once a container has its chain, ARP and neighbour discovery are allowed for
# it; before that, nothing at all.
yes_ "unmentioned: nothing but ARP and ND escapes" first fpu "not arp and not (icmp6 and (ip6[40] == 135 or ip6[40] == 136)) and not ether src $(cat /sys/class/net/"$LV"/address)$OLD"
yes_ "allow [fpl] -> $EXT: nothing outside its rules escapes" first fpl "udp port 9998"

say "an upgrade drops no allowed connection"
docker exec -d $A sh -c "while sleep 0.2; do echo tick; done | socat - TCP:$(ip4 $B):5432 >/tmp/long 2>&1"
sleep 2
PID1=$(systemctl show -p MainPID --value cfw)
install -m 0755 "$NEW" $BIN && cfw refresh >/dev/null 2>&1
PID2=$(systemctl show -p MainPID --value cfw)
yes_ "cfw.service restarted ($PID1 -> $PID2)" test "$PID1" != "$PID2" -a "$PID2" != 0
yes_ "upgrade kept the edited rules" grep -q "^network $NET" $RULES
C1=$(docker exec $A grep -c tick /tmp/long)
sleep 2
C2=$(docker exec $A grep -c tick /tmp/long)
yes_ "long-lived a -> b connection kept flowing ($C1 -> $C2 lines)" test "$C2" -gt "$C1"
yes_ "the long-lived connection's client is still running" sh -c "docker exec $A pgrep -f 'socat - TCP' >/dev/null"

say "nft flush ruleset is repaired without restarting cfw run"
PID1=$(systemctl show -p MainPID --value cfw)
nft flush ruleset
sleep 1
yes_ "table restored" sh -c "nft list table bridge cfw >/dev/null"
yes_ "a's rules restored" has_rules $A
yes_ "a -> b still allowed" tcp $A "$(ip4 $B)" 5432
no_ "b -> a still blocked" tcp $B "$(ip4 $A)" 5432
yes_ "cfw run was not restarted" test "$(systemctl show -p MainPID --value cfw)" = "$PID1"
yes_ "repair logged" logged "restoring it"

say "a connection opened while the table was gone is cut once it is back"
# b -> a is not allowed. b keeps trying; the second flush, within a second of
# the first repair, is repaired only after a second, so b gets through.
docker exec -d $B sh -c "until (while sleep 0.2; do echo tick; done | socat - TCP:$(ip4 $A):5432,connect-timeout=0.05 >>/tmp/gap 2>/dev/null); do :; done"
sleep 1
nft flush ruleset
sleep 0.3
nft flush ruleset
sleep 3
yes_ "b reached a while the table was gone" sh -c "docker exec $B grep -q tick /tmp/gap"
C1=$(docker exec $B grep -c tick /tmp/gap 2>/dev/null); sleep 2; C2=$(docker exec $B grep -c tick /tmp/gap 2>/dev/null)
no_ "b -> a kept flowing after the repair ($C1 -> $C2 lines)" sh -c "[ '$C2' -gt '$C1' ]"
yes_ "a -> b allowed again after the cut" tcp $A "$(ip4 $B)" 5432

say "Docker restart without cfw run: the boot table"
docker compose -p $P -f "$DIR/compose.yaml" down -t 0 >/dev/null 2>&1
systemctl stop cfw
nft delete table bridge cfw
systemctl restart docker # also restores Docker's own rules, gone with the flush
yes_ "the drop-in's cfw init loaded the table" sh -c "nft list table bridge cfw >/dev/null"
yes_ "it leaves the recorded bridges open" sh -c "nft list set bridge cfw open_bridges | grep -q docker0"
yes_ "a container on the default bridge reaches the internet" docker run --rm "$IMG" curl -s -m5 -o /dev/null "http://$EXT/"

say "disable"
yes_ "cfw disable" cfw disable
no_ "table gone" nft list table bridge cfw
no_ "drop-in gone" test -f /etc/systemd/system/docker.service.d/cfw.conf
docker compose -p $P -f "$DIR/compose.yaml" up -d >/dev/null 2>&1
yes_ "an unmentioned container reaches the internet again" web $N "$EXT"
rm -f $BIN

echo
[ $FAILED = 0 ] && echo "ACCEPTANCE: all checks passed" || echo "ACCEPTANCE: FAILURES"
exit $FAILED
