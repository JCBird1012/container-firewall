# How cfw works

This explains what cfw does inside the host. The rule syntax and day-to-day
use are in the [README](../README.md).

## What cfw does

- Loads a base table that blocks every container before Docker starts
  ([Components](#components), [The base table](#the-base-table)).
- Reads the rules files and keeps a validated copy as the rules in force
  ([Which rules are in force](#which-rules-are-in-force)).
- Watches Docker events, bridges, host addresses and its own table
  ([The `cfw run` loop](#the-cfw-run-loop)).
- Finds each container's veths and addresses, and resolves names and zones
  ([Per-container chains](#per-container-chains), [Resolving rules](#resolving-rules)).
- Leaves networks it doesn't filter open, and remembers them for the next boot
  ([Other networks](#other-networks)).
- Applies the whole table in one transaction and checks the kernel holds it
  ([The `cfw run` loop](#the-cfw-run-loop)).
- Cuts connections the rules no longer allow, and stale ones on reused IPs
  ([The `cfw run` loop](#the-cfw-run-loop)).
- Restores the table if anything else changes it
  ([The `cfw run` loop](#the-cfw-run-loop)).
- Turns on and off with `cfw enable` and `cfw disable`
  ([Enabling and disabling](#enabling-and-disabling)).

## Guarantees

- A container on a filtered network can send or receive nothing outside its
  rules, from its first packet, at boot and while cfw restarts. The two
  exceptions are a root user on the host changing the table (repaired at
  once) and connections that already existed when cfw was enabled (cut by
  `cfw enable`).
- No failure opens anything beyond the rules last applied: new containers
  stay blocked, and others keep the rules they had.
- A rule that can't be parsed or resolved never widens access.
- Editing the rules files changes nothing until the administrator runs
  `cfw apply`, not even after a reboot. Connections the new rules don't allow
  are then cut.
- IPv4 and IPv6 are both covered.
- Networks not named by a `network` line are left as Docker made them.

Out of scope: Swarm, overlay, macvlan and ipvlan networks as filtered
networks; rootless or Snap Docker; filtering by domain name or content;
traffic between two filtered networks, which Docker already isolates; and
anyone with Docker API access or root on the host.

## Components

One static Go binary, `cfw`, with no third-party modules. The kernel enforces
every rule; cfw only manages one nftables table, `bridge cfw`, through the
system's `nft` and `conntrack` tools.

| | `cfw init` | `cfw run` |
|---|---|---|
| **Job** | Load the base table if it is missing or damaged | Keep the table in line with the rules and Docker |
| **Started by** | `ExecStartPre=` in a `docker.service` drop-in, ordered after `nftables.service` | `cfw.service`, after `docker.service`, `Restart=always` |
| **If it fails** | Docker doesn't start | Existing rules stay; new containers stay blocked |

Because `cfw init` runs before every Docker start, at boot or on socket
activation, Docker never runs without the table. It has its own 60-second
timeout and leaves an intact table untouched, so containers keep their rules
when Docker restarts. It asks the kernel for the base chains and sets alone,
since Podman's hook runs it before every container. Nothing removes the table
except `cfw disable`.

The other commands are `cfw check [FILE]` (read-only review),
`cfw diff [FILE]` (what `cfw apply` would change), `cfw stats [NAME]`
(connection counts), `cfw enable`, `cfw apply`, `cfw disable`, `cfw active`
(used by the package's `prerm`) and `cfw version`.

## The base table

Every frame from a container enters its bridge on the container's veth, and
every frame to it leaves on that veth. Two base chains at priority −150,
after bridge conntrack (−200) and before `br_netfilter` (0), therefore see
all container traffic. A third, on the output hook, checks the frames the
host itself sends into a bridge:

```
table bridge cfw {
  set open_bridges { type ifname }          # bridges cfw leaves alone
  set peers4 { type ipv4_addr; flags interval; }  # filtered containers'
  set peers6 { type ipv6_addr; flags interval; }  # addresses
  set guarded { type iface_index }          # filtered containers' veths
  map out_by_port { type iface_index : verdict }  # each container's veths,
  map in_by_port  { type iface_index : verdict }  # and its addresses there
  map out_by_ip4  { type iface_index . ether_addr . ipv4_addr : verdict }
  map out_by_ip6  { type iface_index . ether_addr . ipv6_addr : verdict }
  map in_by_ip4   { type iface_index . ipv4_addr : verdict }
  map in_by_ip6   { type iface_index . ipv6_addr : verdict }

  chain from_container {
    type filter hook prerouting priority -150; policy accept;
    iif vmap @out_by_port
    iifname "veth*" meta ibrname != @open_bridges counter drop
  }
  chain to_container {
    type filter hook postrouting priority -150; policy accept;
    oif vmap @in_by_port
    oifname "veth*" meta obrname != @open_bridges counter drop
  }
  chain from_host {
    type filter hook output priority -150; policy accept;
    oif @guarded ip saddr @peers4 counter drop
    oif @guarded ip6 saddr @peers6 counter drop
  }
  chain filtered_out {                      # from a filtered container
    ether type ip  iif . ether saddr . ip saddr  vmap @out_by_ip4
    ether type ip6 iif . ether saddr . ip6 saddr vmap @out_by_ip6
    goto link_out                           # its ARP and ND, or drop
  }
  chain filtered_in {                       # to a filtered container
    ether type ip  oif . ip daddr  vmap @in_by_ip4
    ether type ip6 oif . ip6 daddr vmap @in_by_ip6
    goto link_in                            # ARP and ND, or drop
  }
}
```

A veth with no entry in the `by_port` maps is dropped unless its bridge is in
`open_bridges`. That is what blocks a new container from its first packet:
Docker attaches the veth before the container runs, and nothing passes until
cfw adds the veth to the maps. A veth not yet on a bridge carries nothing
beyond the host.

The maps are keyed by interface index, not name, so a restarted container
gets a new key and can't inherit old rules. Veths of a filtered container on
an unfiltered network map to `drop`.

Inbound rules trust the source address, which `filtered_out` pins to the
sender's own for every frame a container sends. A frame the host routes into
a bridge, such as one to a published port, carries whatever source its sender
chose. Containers on a filtered network reach each other through the bridge,
never through the host, so `from_host` drops any frame the host sends into a
filtered veth from a container's address. Otherwise a LAN host could send
one-way UDP to a published port as a peer the rules trust.

Because the chains run before Docker's DNAT, outbound rules see the address
the container dials. Inbound rules see the client as it arrives: external
clients of a published port keep their address, and clients through
`docker-proxy` arrive from the network gateway.

## Other networks

cfw can't tell which bridges are filtered until Docker says so, and at boot
Docker isn't running yet. So the table blocks veths on every bridge except
those in `open_bridges`, the bridges cfw knows are not filtered.

While `cfw run` is up, a new bridge named the way Docker names a network's
bridge by default (`br-` and 12 hex digits) stays blocked until Docker lists
its network, since Docker creates the bridge first. A bridge with any other
name may also be a filtered network's (with a custom
`com.docker.network.bridge.name`), so while any filtered network is missing,
bridges Docker doesn't list stay blocked, and cfw logs a warning for each.
Once every filtered network exists, no unlisted bridge can be one's, so those
are opened, for as long as they exist. cfw reads the networks after the
interfaces, so a bridge is never judged by a network listing older than it.

`cfw run` updates the set as bridges and networks come and go, and saves it
in `/var/lib/cfw/open-bridges` with the `network` lines it was made for. At
boot, `cfw init` loads the saved bridges only if those lines match the
current rules; otherwise every bridge stays blocked until `cfw run` starts.

## Per-container chains

For each container on a filtered network, `cfw run` creates chains `c<id>_out`
and `c<id>_in` with their allow sets, and enters the container's veths on
filtered networks, and its addresses there, in the maps (one veth per network,
same chains). cfw finds each veth by the MAC Docker gave the container on that
network, and takes it only if it is on that network's bridge, since the
container may change its MACs.

A frame from a container first goes through `filtered_out`:

1. An IP packet reaches `c<id>_out` only if its port, source MAC and source
   address are together in a map: one lookup, whatever the number of
   containers. The rules name the ethertype, so a frame a container can forge
   with `CAP_NET_RAW` is caught no matter its contents: a VLAN-tagged frame
   (802.1Q or 802.1ad) carries the tag's ethertype (`0x8100`/`0x88a8`), so
   neither rule matches, and it is dropped below. (`nft list` leaves the
   ethertype out, but `nft --debug=netlink list` shows it.)
2. `link_out` accepts the container's own ARP, at most its plain size, and IPv6
   neighbour discovery only from its own MAC and addresses, with hop limit 255,
   at most 32 bytes (one link-layer address option), to link-local, link-local
   multicast (`ff02::/16`) or on-link destinations. So neither is routed or
   carries a payload.
3. It drops everything else.

`c<id>_out`, in order:

1. Drop connections marked as refused (below).
2. Accept `ct state established,related`. Most packets end here, so little
   comes before it.
3. Send neighbour discovery, which conntrack doesn't track, to `link_out`, and
   drop anything else that isn't `new`.
4. Count new connections against each line `cfw stats` shows, without a
   verdict, then accept those matching the outbound allow sets.
5. Count and drop.

Frames to a container go through `filtered_in` and `c<id>_in` the same way,
without the source checks: `link_in` accepts any ARP and any neighbour
discovery with hop limit 255. An IP packet must be addressed to the container,
so frames the bridge floods to every port can't reach the wrong container as
"established". The last rule of `c<id>_in` marks the connection as refused,
then drops it.

Allow sets are per container and per family, and exist only if they hold
something: addresses and ranges for any protocol, address · protocol · port for
port rules, and addresses for `:icmp`, which accept only echo requests: an ICMP
error about a connection passes as `related` to it, so a ping is the only ICMP
message a rule needs to start. Container names are resolved through the Docker
API, never DNS.

Each line `cfw stats` shows (one peer and port) has a named counter,
`c<id>_out_<hash>` or `c<id>_in_<hash>`, where the hash is of the line's text,
and is counted by rules with the line's own addresses inline (matched directly
where there are only one or two, which loads faster), placed before the accepts
so that they see every new connection. A connection that matches overlapping
lines counts on each. The drop rules count into `c<id>_out_drop` and
`c<id>_in_drop`. `cfw stats` reads them from the table and finds a line's
counter by the same hash. Since every change replaces the whole table, the
counts start again from zero.

**Refused connections:** routed traffic to a published port is confirmed by
conntrack before the bridge drops it, so a compromised container could
otherwise answer a refused SYN and have the flow count as established. cfw
sets bit `0x40000000` of the conntrack mark on connections a container's
inbound chain refuses, and drops marked connections both ways. Each time
the table changes, it deletes the marked connections, so ones the new rules
allow can start at once; the rest are refused and marked again.

## Network modes

A container is left alone when every listed network it is on is `partial` and
no `enforce` line names it. Its frames then go through `open_out`, which only
pins its identity: those with another MAC, IP, ARP or neighbour discovery
address are dropped, since other containers' inbound rules trust the source
address, and all else is accepted. Its veths on unlisted networks are not
blocked, and `from_host` doesn't apply to it.

On a `trusted` network, each container may exchange anything with the addresses
the others have there, and use `dns`. These are ordinary allow entries, so
everything beyond the network still needs a rule.

## Podman

- cfw filters one engine, through `/var/run/docker.sock` or
  `/run/podman/podman.sock`. If both exist, `cfw enable` has to be told which.
  It keeps to that one until `cfw disable`.
- Podman's Docker-compatible API leaves out bridge names, so they come from its
  own API. If one is missing, cfw keeps the rules it has instead of guessing.
- `dns` is the gateways of the container's networks that have a resolver.
- Podman has no daemon to hook into. `cfw enable` installs `cfw-init.service`,
  which loads the base table before Podman's units, and an OCI hook that runs
  `cfw init` before each container starts. If the table can't be loaded, the
  container doesn't start. For rootless containers, which cfw can't filter, the
  hook does nothing. If `/proc` is mounted with `hidepid`, it can't tell them
  apart, and rootless containers don't start.

## Resolving rules

- `[name]` is every running container on the filtered networks with that
  container or compose service name, with all its filtered addresses. No
  match resolves to nothing, which `cfw check` reports. The container name
  is chosen by whoever creates the container. The compose service name comes
  from the `com.docker.compose.*` labels, which an image can also set (with
  `LABEL`), so that a hostile image would get another service's rules. cfw
  therefore counts the service only on a container named the way Compose
  names one: `<project>-<service>-<N>`, or `<project>-<service>-run-<id>`,
  as its labels say. Otherwise it ignores the labels, and warns if a rule
  names the service. A container with `container_name:` is matched by that
  name.
- Zones are computed per container. `host` is the host's own addresses plus
  the gateways of the container's filtered networks; `lan`, `rfc1918` and
  `internet` exclude it. `internet` also excludes loopback, link-local,
  multicast, 100.64.0.0/10, unroutable ranges and the IPv6 ranges that embed
  IPv4 (which could otherwise reach `lan` or `host`). `any` is every IPv4
  and IPv6 address, `host` included.
- `dns` is the container's upstream servers on port 53, taken from settings
  the host's administrator controls: the container's `dns:` option, else
  `daemon.json`, else the host's resolv.conf (and, behind a loopback stub,
  the systemd-resolved upstreams). Never the container's own resolv.conf,
  which it can write. Loopback servers are reached by Docker from the host,
  so they can't be filtered and aren't included. On Docker's default
  `bridge` network, which has no embedded resolver, Docker falls back to
  8.8.8.8 and 8.8.4.4 when no other server is left, and so does cfw.
- A container in another's network namespace (`--network container:NAME`)
  sends through that container's veth, so it gets that container's rules.
  A rule naming it matches nothing; when one does, cfw lists the running
  containers to say whose network it uses.

## The `cfw run` loop

A single goroutine handles events one at a time:

1. It reads `GET /events` from `/var/run/docker.sock` (only `GET` endpoints
   are used) and coalesces bursts into one reconcile.
2. It reconciles fully at start, on reconnecting to Docker, on `SIGHUP` (sent
   by `cfw apply` through `systemctl reload`), when a bridge appears or
   disappears, when a host address (other than loopback or link-local) is
   added or removed, every 30 seconds, and 2 seconds after a failure.
3. A reconcile reads the containers on the filtered networks, finds their
   veths, resolves the rules, renders the whole table and applies it as one
   `nft -f` transaction (`add table; delete table; table {...}`). This is
   atomic and repairs any drift.
4. It reads the table back with `nft -j list table` and compares it with what
   was intended.
5. Before a veth new to the rules is opened, the tracked connections of its
   addresses are deleted with `conntrack -D`, so a dead container's
   `established` entry can't reach a new one that reuses the IP. If that
   fails, the container stays blocked and it is retried.
6. Once the new table is in place, connections that lost their permission are
   cut. An address that a container no longer has, because it is gone or came
   back with another, has all its connections cut. If only single peer
   addresses were removed otherwise, only the connections between the container
   and those addresses are cut; for anything wider, all the container's
   connections are, and allowed ones reconnect. If a cut fails, it is retried
   on every reconcile; until then the connection survives, and `cfw apply`
   keeps waiting (up to 30 s).
7. It subscribes to nftables change notifications (`NFNLGRP_NFTABLES`). If the
   table changes or disappears outside cfw, it restores it within a second
   (repairs are at most one per second), and the 30-second reconcile checks it
   too. Each change has a generation number: one no newer than the number read
   before cfw last read the table and found it right, such as cfw's own, needs
   no other look. Connections may have started while the table was gone or
   changed, and would pass as established, so after a repair it cuts every
   container's connections, and allowed ones reconnect. It does the same if it
   starts and finds no table.

`nft` is called by absolute path with the ruleset on stdin. The ruleset holds
only values already parsed into typed form (addresses, prefixes, integers,
hex container IDs, interface indexes), plus the names of the bridges in
`open_bridges`, which are written only if they consist of letters, digits,
`-`, `_` and `.` (at most 15). No other text from the rules files or from
Docker is copied into it.

Veths are found through netlink namespace IDs: `RTM_GETNSID` for the
container's PID (assigning an ID with `RTM_NEWNSID` if it has none), then
`RTM_GETLINK` with `IFLA_TARGET_NETNSID` to read the container's interfaces,
matched to its endpoints by MAC, and their peer indexes on the host. cfw never enters a container's namespace, and checks
the container's identity again afterwards in case the PID was reused.

`cfw.service` runs with `CapabilityBoundingSet=CAP_NET_ADMIN` only,
`RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `NoNewPrivileges=yes`,
`ProtectSystem=strict` (state in `/var/lib/cfw`), a system-call filter and
systemd's other sandboxing options.

## Which rules are in force

- A running `cfw run` never reads the rules files on its own. `cfw apply`
  validates them, refuses if any line has an error, saves them as the active
  rules in `/var/lib/cfw/rules.json`, sends `SIGHUP` to `cfw run`, and waits
  up to 30 seconds for it to confirm through `/var/lib/cfw/applied`. `cfw run`
  confirms only once the table holds the rules and every connection that lost
  its permission is cut. `cfw apply` refuses if `cfw.service` isn't running.
- A rule with `/sctp` is an error if the kernel was built without
  `CONFIG_NF_CT_PROTO_SCTP`, which shows as a missing
  `/proc/sys/net/netfilter/nf_conntrack_sctp_timeout_established`. Such a
  kernel tracks SCTP by address alone, so once one port was allowed, every
  other would pass as established. `cfw run` checks this too: if the kernel
  changed to such a one, it doesn't apply the rules, and after a boot
  containers stay blocked.
- When `cfw run` starts, it uses the active rules, and logs a note if the files
  differ from them.
- Its first apply compares each container's sets with the table it started
  with. A container whose sets lost anything (a peer renamed or readdressed
  while `cfw run` was down), or that was left alone and is now enforced, has
  all its connections cut, and allowed ones reconnect. `cfw run` deletes
  `/var/lib/cfw/applied` before every change to the table and writes it back
  once the cuts it needs are done. If it is missing or names other rules at
  start (an earlier `cfw run` or `cfw enable` stopped before its cuts were
  done), every container's connections are cut, as `cfw enable` does.

## Enabling and disabling

`cfw enable` refuses if `cfw.service` is already running (that is
`cfw apply`'s job), if the rules have errors, or if the kernel lacks
`nft_meta_bridge` or `nf_conntrack_bridge`, which it learns from `nft -c`
(the kernel checks a rule that needs each, then discards it). Otherwise it
saves them as the active rules, loads the base table and every container's rules in one transaction, then deletes the
tracked connections of every filtered container, so forbidden ones are cut
and allowed ones reconnect. It then writes the `docker.service` drop-in and enables and starts
`cfw.service`.

`cfw disable` stops and disables `cfw.service`, removes what it installed, then
deletes the table.

Image builds on a filtered network don't work: their ports have no container
behind them and stay blocked. `cfw run` warns about a port on a filtered
bridge once it has had no container behind it for 10 seconds.

## Failure behaviour

| Event | Result |
|---|---|
| `cfw init` fails | Docker doesn't start |
| `cfw run` is down, or the Docker socket is unavailable | Running containers keep their rules. New containers on filtered networks, and on networks created meanwhile, stay blocked. Peer IP changes aren't picked up. `cfw run` retries |
| Docker can't answer about one running container | It keeps the veths and addresses last read, under the active rules; logged as an error on every reconcile. One cfw run hasn't read yet stays blocked |
| A ruleset is rejected | The previous table stays in force: new containers stay blocked, others keep their previous rules, including permissions being removed. Retried; `cfw apply` reports a timeout |
| Cutting connections fails | A new container stays blocked; a connection that lost its permission survives until a retry succeeds, and `cfw apply` waits for that, reporting a timeout after 30 s |
| The rules files have errors | `cfw apply` and `cfw enable` refuse; the rules last applied are kept |
| Root deletes or changes the table (`nft flush ruleset`, restarting `nftables.service`) | Restored as soon as the change notification arrives; containers are unfiltered for that moment |
| A filtered container is also on an unfiltered bridge network | Its veth there maps to `drop`, unfiltered only until Docker reports the container. Logged as an error on every reconcile. On macvlan, ipvlan or overlay it can't be dropped |
| Privileged container | Filtered at its veth, but can escape to the host |

Docker reports a starting container about a second after its process starts,
and cfw can only open its allowed traffic then. Dropped TCP connection
attempts are retried after about a second.

## Installed files

cfw is one binary. `cfw enable` writes the rest, with the binary's own path in
it, and `cfw disable` removes it:

- `/etc/systemd/system/cfw.service`, and with Podman `cfw-init.service`. If a
  package ships them in `/usr/lib/systemd/system`, those are used instead.
- `/etc/modules-load.d/cfw.conf`
- Docker: `/etc/systemd/system/docker.service.d/cfw.conf`
- Podman: `/etc/containers/cfw/hooks.d/cfw.json`, and
  `/etc/containers/containers.conf.d/cfw.conf`, which has Podman read hooks
  from there. `podman.service` is restarted to pick it up; containers keep
  running.

After the binary is replaced, `cfw refresh` writes these files again and restarts
`cfw.service`. The table stays loaded, so nothing is unfiltered meanwhile, and
edited rules still wait for `cfw apply`.

A package should ship both units from `cmd/cfw/systemd`, with its own path to the
binary, and leave the other files to `cfw enable`: they change how Docker or
Podman starts, so they must exist only while cfw is enabled. cfw
refuses to install itself from another binary than the package's. Its scripts should
run `cfw refresh` after an upgrade if `cfw active` succeeds, and refuse removal
until `cfw disable`.

Root runs the binary at every boot, so `cfw enable` refuses one that another
user could replace, or that is in a home directory.

## Performance

Filtering slows down traffic between containers. These are median results from
a VM with one virtual CPU (AMD EPYC 7543), running 62 containers on a Podman
bridge. With cfw enabled, all 62 were filtered.

| Between two containers | Without cfw | With cfw |
|---|---:|---:|
| Bulk transfer, IPv4 | 20.7 Gbit/s | 17.6 Gbit/s |
| Bulk transfer, IPv6 | 20.9 Gbit/s | 16.8 Gbit/s |
| One-byte round trip, IPv4 | 40 µs | 46 µs |
| One-byte round trip, IPv6 | 39 µs | 48 µs |
| New TCP connection, IPv4 | 260 µs | 302 µs |

The core is maxed out in these tests. On a 1 or 10 Gbit/s network you're more
likely to see slightly higher CPU use than lower speeds. Slower machines, such
as a Raspberry Pi, haven't been measured.

cfw itself never handles a packet, so all of this is the kernel's work. Roughly
half is connection tracking, which is how the kernel recognizes replies to a
connection you allowed. The rest is nftables checking the rules.

Filtering one container costs about as much per packet as filtering all 62.
Once cfw is on, the kernel tracks connections on every bridge. Even on a
network left out of the rules, bulk transfers were about 15% slower.

Running `podman run --rm` with a container that exits immediately took about
0.7 seconds with cfw and 0.5 seconds without it. After `podman restart`
returned, the first successful connection to another container took about
1.2 seconds with cfw and 0.08 seconds without it. An app that connects as
soon as it starts may need to retry.

When nothing changed, `cfw.service` used about 0.4 seconds of CPU time per
minute. Podman's API service used about another second answering its requests.

The rules for 62 filtered containers take about 54 MB of kernel memory. With
only one filtered, it's about 1 MB.

## Tests

- `go test ./...`: rule parsing (malformed input included), zone expansion,
  range arithmetic, and generated rulesets compared with golden files and, as
  root, loaded into the real `nft`.
- `test/gate.sh`: checks the kernel and Docker behaviour cfw depends on
  (`ct state` in a bridge table, the addresses the chains see, first packets
  never escaping, DNS through the veth). At start, `cfw run` warns if
  Docker's major version isn't one this test has passed on.
- `test/integration.sh` and `test/reboot.sh`: end-to-end behaviour, including
  every guarantee above, across reboots and upgrades.

These need root on a disposable machine with Docker; `test/vm.sh` creates
  one.
- `test/podman.sh`: the same for Podman, including a reboot, in a disposable
  container.
