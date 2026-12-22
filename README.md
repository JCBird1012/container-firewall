# Container Firewall

Per-container firewall rules for Podman and Docker: control what each container
can reach, and what can reach it.

```
network containers

allow [seerr] -> [radarr]:7878/tcp
allow [radarr] -> [qbittorrent]:8080/tcp
allow [radarr] -> internet:443/tcp, dns
```

Everything else on `containers` is blocked. There are no extra networks to
manage, no fixed addresses, and no changes to your Compose files.

- **Rules follow containers by name**, even when their addresses change.
- **One-way and per port**, for IPv4 and IPv6.
- **Enforced in the kernel** with nftables, from a container's first packet.
- **Fails closed**: if `cfw` stops, existing rules stay and new containers are
  blocked.

> [!WARNING]
> Experimental. Podman is tested in a disposable container, not yet in
> production. Docker hasn't been retested since the fork.

## Requirements

- Linux with systemd
- Rootful Podman or Docker, with bridge networks
- `nft` and `conntrack` (usually packaged as `nftables` and `conntrack-tools`)
- The `nf_conntrack_bridge` and `nft_meta_bridge` kernel modules
- Go 1.24 or later, to build

## Install

```sh
make
sudo make install
```

This doesn't filter anything yet.

## Getting started

Start with one container and leave the rest alone. In `/etc/cfw/rules`:

```
network containers partial

enforce [vaultwarden]
allow [nginx] -> [vaultwarden]:80/tcp
```

```sh
sudo cfw check     # review the rules
sudo cfw enable    # start filtering, now and at every boot
```

After editing the rules:

```sh
sudo cfw diff      # see what would change
sudo cfw apply
```

`sudo cfw stats` shows allowed and dropped connections, and `sudo cfw disable`
turns everything off.

If a filtered container also has a private network, such as for its database,
add `network NAME trusted` so it keeps working there.

## Documentation

- [Reference](docs/reference.md): rule syntax, network modes, limitations
- [How it works](docs/how-it-works.md)

## Uninstall

```sh
sudo cfw disable
sudo make uninstall
```

## Development

`go test ./...` runs the unit tests on Linux. `test/podman.sh` runs the
end-to-end tests in a disposable container, and needs rootful Podman.

## License

[MIT](LICENSE). A fork of [dfw](https://github.com/lpaolini/docker-firewall) by
Luca Paolini.
