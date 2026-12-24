# Reference

Rule syntax and day-to-day use. [How it works](how-it-works.md) covers the
internals.

## Rules

cfw reads `/etc/cfw/rules`, then `/etc/cfw/rules.d/*.rules` in name order, as
one file. `#` starts a comment that runs to the end of the line, on a line of
its own or after a rule:

```
network web

allow internet -> [reverse-proxy]:80/tcp, [reverse-proxy]:443/tcp
allow [reverse-proxy] -> [web-server]:8080/tcp, [api-gateway]:3000/tcp
allow [reverse-proxy] -> internet:443/tcp, dns   # renew TLS certificates
allow [api-gateway] -> [database]:5432/tcp
allow [api-gateway] -> 10.10.20.20:8443/tcp      # a payment service on the LAN
allow 10.10.30.0/24 -> [database]:5432/tcp       # admins on the office subnet
```

`network` names a Docker network to filter; multiple networks can be filtered. The same
rules apply to containers on all of them. Here:

- Only `reverse-proxy` takes connections from the internet, on TCP 80 and
  443. It forwards them to `web-server` and `api-gateway`, and may reach
  HTTPS servers on the internet and look up names, to renew its
  certificates.
- `api-gateway` takes requests from `reverse-proxy` only. It may query
  `database` and call one service on the LAN, 10.10.20.20, on TCP 8443.
- `database` takes connections from `api-gateway` and from the office subnet
  10.10.30.0/24, on TCP 5432.
- `web-server` and `database` can't open any connection: no rule has them
  as a source.

Every other container on `web` is cut off.

Each rule is `allow SOURCE -> DESTINATION`. Either side may be a
comma-separated list. The destination may end in `:port`, `:port/tcp`,
`:port/udp`, `:port/sctp` or `:icmp`.

| Endpoint | Meaning |
|---|---|
| `[name]` | Running containers on the filtered networks with that container or compose service name: all replicas, all their filtered addresses. A name that matches nothing allows nothing. `[internet]` is a container, not the zone. A service name counts only on containers named the way Compose names them, `<project>-<service>-<N>` (see [how it works](how-it-works.md#resolving-rules)) |
| `10.1.2.3`, `2001:db8::1` | One address. Bracket IPv6 before a port: `[2001:db8::1]:443` |
| `10.0.0.0/8`, `fd00::/8` | A subnet, with host bits zero |
| `10.0.0.5-10.0.0.20`, `fd00::1-fd00::ff` | An inclusive range of one family. Bracket IPv6 before a port: `[fd00::1-fd00::ff]:443`. A range must lie wholly inside or wholly outside each private and special block (those of `lan` and the ones `internet` leaves out), so `9.255.255.0-10.0.0.5` is refused: split it at the edge |
| `internet` | Everything except `lan`, `host`, loopback, link-local, multicast, 100.64.0.0/10, unroutable ranges and IPv6 ranges that embed IPv4 (`::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`). As a destination it includes `dns` |
| `rfc1918` | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, except `host` |
| `lan` | `rfc1918` plus fc00::/7, except `host` |
| `host` | The host's own addresses and the gateways of the container's filtered networks |
| `any` | Every IPv4 and IPv6 address: all the zones above and the ranges `internet` leaves out. `allow [foo] -> any` gives `foo` the outbound access it has without cfw |
| `dns` | Destination only, no port. With Podman, its resolver on the gateways of the container's networks. With Docker, the container's upstream DNS servers on port 53, from its `dns:` option, else `"dns"` in `/etc/docker/daemon.json`, else the host's resolv.conf (never the container's own). Podman networks without a resolver work the same, but ignore `daemon.json` |

- **One side must be a container.** A rule between two containers opens the
  source's outbound and the destination's inbound.
- **Rules are one-way.** Connections go from source to destination; only
  their replies come back.
- **Ports are destination ports.** A port without a protocol means TCP and
  UDP; SCTP needs `/sctp`, and a kernel that can track it (most can).
  `:icmp` means ping: ICMP echo requests (ICMPv6 for IPv6), so
  `allow [foo] -> internet:icmp` lets `foo` ping. ICMP errors about an
  allowed connection, such as "fragmentation needed", always pass. No port
  means every protocol, all ICMP included.
- **Sources are matched as they arrive.** External clients of a published
  port keep their address, so `allow internet -> [bar]:443/tcp` works.
  Clients through `docker-proxy` (`127.0.0.1` publishes, IPv6 clients) arrive
  from the gateway and match `host`. To reach another container, use its
  name, not the host's published port.
- **Edits need `sudo cfw apply`.** It refuses rules with errors; otherwise it
  applies them at once and cuts connections that lost permission. It returns
  once cfw confirms both, or fails after 30 seconds (see `journalctl -u cfw`).
  No container is recreated. `cfw check` says when the files differ from the
  applied rules, and `sudo cfw diff` shows what applying them would change
  for each running container.
- **At start, `cfw.service` uses the rules last applied**, saved in
  `/var/lib/cfw/rules.json`, even if the files were edited since. It cuts the
  connections of containers that lost a permission by Docker changes made
  while it was down, so only allowed ones resume.
- The EC2 metadata service is link-local, so it needs its own rule:
  `allow [foo] -> 169.254.169.254:80/tcp`.

## Network modes

A `network` line may end in a mode:

| Line | Containers on it |
|---|---|
| `network NAME` | All are filtered: blocked unless a rule allows it |
| `network NAME partial` | Only those named in `enforce` lines are filtered |
| `network NAME trusted` | Reach each other freely; anything beyond needs a rule |

### Starting with one container

`partial` lets you move a busy network over one container at a time:

```
network containers partial

enforce [vaultwarden]
allow [nginx] -> [vaultwarden]:80/tcp
```

Only `nginx` can now reach `vaultwarden`, which can't open connections itself.
Every other container works as before, except that it can't send under another
container's address, so none can pose as `nginx`. Being named in an `allow` line
doesn't filter a container; only `enforce` does. Once every container is
enforced, remove `partial`.

- A container is left alone only if every listed network it is on is `partial`.
- While `cfw.service` is stopped, newly started containers stay blocked, even
  ones that would be left alone: cfw hasn't identified them yet.
- Containers that forward traffic for other addresses, such as VPN gateways,
  don't work on a listed network.

### An app's private network

An app and its database often share a network of their own. List it as
`trusted`, or cfw drops the app's traffic there once the app is filtered:

```
network containers
network immich_default trusted

allow [nginx] -> [immich-server]:2283/tcp
allow [immich-machine-learning] -> internet:443/tcp
```

Containers on `immich_default` reach each other on every port, and can look up
names. The internet, the LAN and the host still need a rule.

## Turning it on

Enabling immediately cuts off every container on the filtered networks that
no rule mentions, so review first:

1. Create the networks and attach the containers.
2. Write `/etc/cfw/rules` (see the [examples](example.rules)). Check
   a draft with `sudo cfw check FILE`.
3. Run `sudo cfw check`. It lists rule errors, kernel modules cfw needs but
   can't find, each container with its rules, names that match no
   container, containers also on unfiltered networks, and bridges it will
   block because a filtered network doesn't exist yet.
4. Run `sudo cfw enable`. It refuses rules with errors, or a system without
   the kernel modules and tools cfw needs. Otherwise it loads the table with every
   container's rules in one transaction, cuts the filtered containers' tracked connections so only
   allowed ones resume (a brief interruption), makes the
   base table load before any container starts (with Docker, a
   `docker.service` drop-in; with Podman, `cfw-init.service` and an OCI
   hook), and starts `cfw.service`.

From then on, edit the files, review the change with `sudo cfw diff`, and
run `sudo cfw apply`; `cfw enable` refuses
while cfw is running. `sudo cfw disable`
stops the service, removes what `cfw enable` installed and deletes the table; it is the only
command that opens the containers.

## Operation

- `journalctl -u cfw` shows errors (repeated on every reconcile while they
  last) and warnings (logged once).
- `sudo cfw stats [NAME]` shows, for each container (or those `[NAME]`
  matches), each peer and port the rules in force allow, with the
  connections it let start, and on the `dropped` lines, the attempts none
  allows (a client that retries may count once per try):

  ```
  network web (bridge br-1a2b3c4d5e6f)

    [api-gateway]
      in     [reverse-proxy]    3000/tcp    1532
             dropped                          17
      out    [database]         5432/tcp      88
             10.10.20.20        8443/tcp       3
             dropped                           0
  ```

  The counts start again from zero whenever cfw replaces the table: when
  rules are applied, or a container on the filtered networks starts or stops.
- `sudo nft list table bridge cfw` shows the table. Each container has chains
  `c<id>_out` and `c<id>_in`, and a named counter for each line of
  `cfw stats`. The set `open_bridges` lists the bridges cfw leaves alone.
- cfw uses bit `0x40000000` of the conntrack mark for connections refused by
  a container's inbound rules. Don't use it for anything else.
- If `cfw.service` stops, containers keep their rules, and new containers on
  filtered networks stay blocked until it is back.
- If the table is deleted or changed (`nft flush ruleset`, restarting
  `nftables.service`), the kernel notifies cfw, which restores it at once.

### Multiple networks

A container gets its rules on each filtered network it is on. If it is also
on an unfiltered network, cfw drops its traffic there instead, since it can't
apply the rules (see [Limitations](#limitations) for the exceptions).

A rule between containers works only if they share a listed network. Docker
isolates bridge networks from each other, and so does Podman (tested with
Netavark 2.1).

### Network settings

cfw filters bridge networks only, Docker's default driver; `cfw check`
reports a filtered network that uses another driver (macvlan, ipvlan,
overlay).

cfw reads each container's addresses from Docker, so a filtered bridge
network's addressing doesn't matter: custom subnets, `--ip-range`,
`--gateway`, `--aux-address`, fixed `--ip`, IPv6 and IPv6-only
(`--ipv4=false`) networks all work, whatever IPAM driver assigned the
addresses. `host` includes the network's gateway, wherever it is.

With `com.docker.network.bridge.gateway_mode_ipv4=routed` (or `_ipv6`, or
`nat-unprotected`), clients reach containers at their own addresses, without
NAT. cfw filters that traffic like any other, and sees the client's real
address.

A container that uses another's network (`--network container:NAME`, or
`network_mode: service:NAME` in compose) has no network of its own: its
traffic gets the rules of the container whose network it uses, and rules
naming it match nothing. `cfw check` says which container to name instead.

### How other networks are left alone

At boot, Docker isn't running yet, so cfw can't tell which bridges belong to
filtered networks. It therefore blocks veths on every bridge except those in
`open_bridges`: bridges it knows are not filtered. It keeps that set current
as networks come and go, and saves it in `/var/lib/cfw/open-bridges` so the
table loaded at boot opens the same bridges. As a result:

- A network created while cfw runs is opened within moments. A bridge Docker
  doesn't list (libvirt, LXC) is opened only while every `network` line names
  an existing network; until then it stays blocked and cfw logs a warning.
- While `cfw.service` is down, containers on a newly created network are
  blocked until it is back.
- If the saved set is missing, or was made for other `network` lines, every
  bridge stays blocked at boot until `cfw.service` starts.

## Limitations

- **Filtered containers also on an unlisted network** have their
  traffic on the unfiltered one dropped once cfw sees them, and cfw logs an
  error. In the second or so before Docker reports them, that traffic is not
  filtered. On a macvlan, ipvlan or overlay network, cfw can't drop it at
  all. List their other networks too, as `trusted` if need be.
- **Privileged containers** are filtered at their veth but can escape to the
  host.
- **DNS through a loopback host resolver** (such as systemd-resolved) is
  sent by Docker from the host, where cfw can't filter it, so a container
  without `internet` could tunnel data out through DNS. Set a non-loopback
  upstream (`dns:` in compose or `"dns"` in `daemon.json`). cfw warns about
  each affected container.
- **DNS lookups can carry data out.** With Podman, a container allowed `dns` (or
  on a `trusted` network) can have its resolver forward any name.
- **SCTP with several addresses (multihoming)** is untested. cfw checks each
  pair of addresses as a connection of its own, so a path that the
  destination opens first is dropped unless a rule allows it.
- **Start-up delay.** A container's allowed traffic opens only once Docker
  reports it running, up to about a second after its process starts. TCP
  retries a dropped connection after about a second; apps with short
  timeouts or no retry must cope on their own.
- Root on the host can change the table. cfw repairs it, but containers are
  unfiltered for that moment.
- Anyone with Docker API access can attach containers to the networks or give
  them the names rules expect. They already control the host.
