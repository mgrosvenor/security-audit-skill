# Tunnels, TLS, and Linux Host Networking
Signals: wireguard, wg0\b, wg-quick, allowed_?ips, \[Peer\], \[Interface\], preshared_?key, nft\b, nftables, iptables, ip6tables, tproxy, netlink, rustls, native_tls, openssl, ssl_context, tls_config, danger_accept, setsockopt, bind_to_device, ip_forward, aws_security_group, cidr_blocks, \[Service\], ExecStart, CapabilityBoundingSet
Path signals: (^|/)(wireguard|wg|nftables|iptables|firewall|systemd|tunnels?|tls)/, (^|/)wg[^/]*\.conf$, \.(nft|netdev|network|service|socket|tfvars)$, (^|/)sshd?_config$

#### When to use this file

Reach for this file when the target runs Linux hosts, daemons, or tunnels on the public internet, or holds their configuration: WireGuard and other tunnels, nftables or iptables rules, systemd units, TLS termination and clients, listeners, and the Terraform that exposes them. Use `WEB-PROTOCOL-AND-AUTH.md` for HTTP framing, sessions, and tokens, `CLOUD-AND-DEPLOYMENT.md` for IAM, containers, and cloud control planes, and this file for the path of a packet to a process on a host and the identity that the host gives it.

## Core discipline (include in every agent prompt for this domain)

```
- Follow one packet for each surface: address family, interface, hook, chain, socket, process, and the identity that the process gives the sender. Do it for IPv4 and for IPv6.
- A source address is an identity only while a rule binds it to the interface or the tunnel that proves it.
- Check the state before the rules load, after a reload, and after a failed load, not only the final state.
- Compare each listener and rule with its siblings: the odd one is the candidate.
- A rule set, a security group, or an address that is not in the repository is an open fact, not a control and not a defect.
```

## Tunnel and overlay attack classes (subagent_type: `general`)
Signals: wireguard, wg, wg0, peer, allowedips, allowed_ips, tunnel, presharedkey, preshared_key, endpoint, handshake, postup, tun

**Peer address used as identity without a binding to the tunnel**
WireGuard ties an inner source address to a peer key through `AllowedIPs`, only for packets that arrive through that interface. A service that trusts `10.x` addresses also needs a rule that drops the same source on every other interface. Linux accepts a packet for any local address on any interface, so a socket bound to the tunnel address is not closed to a neighbour on the public link.

**AllowedIPs wider than the peer, or moved between peers**
A range wider than the one host lets that peer send as every address in it and receive their traffic. The same range on two peers belongs to the last one that was set, without an error. Look for code that builds `AllowedIPs` from a request, a database row, or an address allocator that can give out an address again before the old peer is gone.

**Hub that forwards between peers**
`ip_forward` with an accepting forward chain, or `PostUp` rules that accept everything from the interface, let each peer reach each other peer and the networks behind the hub. Find the rule that limits forwarding by source, destination, and port.

**Revocation that does not reach the kernel**
A peer removed from a file or a database stays until the interface is updated (`wg syncconf`, `wg set ... peer ... remove`). `SaveConfig = true` writes the live peers back over the file on shutdown. Trace revocation to the call that changes the interface, and check its error path.

## Packet filter and exposure attack classes (subagent_type: `general`)
Signals: nft, nftables, iptables, ip6tables, chain, ruleset, forward, cidr_blocks, ingress, security_group, docker, ufw, conntrack, masquerade, listen

**One address family filtered**
An `ip` table, `iptables` without `ip6tables`, or a security group with `cidr_blocks` checked and `ipv6_cidr_blocks` not. Compare the two families rule by rule. A process that listens on `[::]` also gets IPv4 clients as `::ffff:a.b.c.d` when the socket is dual-stack; an allowlist on text or on IPv4 ranges then takes the wrong branch.

**Traffic that does not pass the filtered hook**
Published container ports are translated and forwarded, so rules on `INPUT` (and `ufw`) do not see them. In nftables an `accept` ends only its own base chain: a later chain at the same hook can still drop, and a `drop` is final. Routed tunnel traffic needs `forward` rules, not `input` rules.

**Open window or fail-open load**
The base chain has `policy accept`, the network starts before the rules, a flush and a load are two commands, or a script continues after a failed load. One `nft -f` file with the flush in it is atomic; a list of `iptables` commands is not.

**Listener wider than its purpose**
A metrics, debug, admin, or health listener on `0.0.0.0` or `[::]`, or a fallback to the wildcard address when the tunnel interface is not up yet. Find the default of the option, not only the example file.

## TLS and transport identity attack classes (subagent_type: `general`)
Signals: tls, rustls, openssl, ssl, certificate, verify, sni, hostname, starttls, insecure, client_auth, early_data, alpn, reqwest, danger_accept_invalid_certs

**Verification turned off, or half on**
Search for custom verifiers and switches: a rustls `ServerCertVerifier` that returns success (also its signature methods), `danger_accept_invalid_certs`, `danger_accept_invalid_hostnames`, `SslVerifyMode::NONE`, `verify=False`, `CERT_NONE`, `check_hostname = False`, `curl -k`. A chain check without a host name check accepts any valid certificate. In Python, `smtplib`, `imaplib`, `poplib`, and `ftplib` do not verify when no `context` is given. A switch for tests that a production setting or environment variable can turn on is on the path.

**Client certificate accepted but not required, or not mapped**
Optional client authentication completes the handshake with no certificate; the application must then reject. A certificate from the right CA proves only that the CA issued it: find the check that maps the subject or the key to one principal. A public CA as the client CA lets anyone in.

**SNI, Host, and resumption disagree**
Client authentication or a policy chosen by SNI while the request is routed by `Host` or `:authority` lets a client pass one host's handshake and use another host's routes. Check that both names must match, and that a session ticket of one virtual host is not good for another.

**Early data and opportunistic upgrade**
0-RTT data can be replayed: a state-changing request must not run on it. With STARTTLS, a stripped capability must stop the connection, and bytes buffered before the handshake must be discarded.

## Host service and privilege attack classes (subagent_type: `general`)
Signals: systemd, execstart, service, capabilities, cap_net_admin, setuid, sudo, sudoers, sshd, permitrootlogin, socket, unix, credential, environment, root

**Privileged unit that runs or reads what a lower user writes**
A root unit, timer, cron job, or `PostUp` hook that runs a binary, script, or configuration in a directory that the service user can write. `wg-quick` runs `PreUp`, `PostUp`, `PreDown`, and `PostDown` as root in a shell: whoever writes the file, or a value that a template puts in it, has root. A line break in a peer name or a comment can add a line.

**Secrets that other local users can read**
`Environment=` in a unit is visible to local users through systemd; command-line arguments are visible in `/proc`. Private keys written before `chmod`, or with the default umask, are readable for a moment. Check `EnvironmentFile=` modes, and prefer `LoadCredential=`.

**Local socket without a peer check**
An abstract Unix socket has no file permissions, and a loopback TCP port is open to each local user and to a browser page. Find the check of the peer credentials or a token.

**Network administration power behind a small interface**
A daemon with `CAP_NET_ADMIN` that takes interface names, addresses, or rules from an API. Trace each field to netlink or to a command, and check the namespace and the interface it can name.

## More attack classes

**Default route and DNS outside the tunnel**
Signals: allowedips, default_route, dns, resolvconf, killswitch, fwmark, table
`AllowedIPs = 0.0.0.0/0` without `::/0` leaves IPv6 outside the tunnel. Traffic leaves in clear text while the interface is down unless a rule stops it. DNS that the host sends to its old resolver shows the names. Report this when the target promises that traffic stays in the tunnel.

**UDP service that answers more than it gets**
Signals: udp, recv_from, recvfrom, amplification, reflect, quic, retry
A UDP listener on the public internet that sends a larger answer to an address that it did not prove lets others use it for reflection. Check for a cookie, a retry token, or a size limit before the first large answer, and for state kept before the proof.

**Certificate and key renewal path**
Signals: acme, certbot, renew, lego, reload, challenge
Trace who can write the challenge directory or the DNS zone, which user owns the key after renewal, and what the service does when renewal or the reload fails.

**Terraform value that turns a control off**
Signals: variable, ignore_changes, count, for_each, user_data, remote_state, sensitive, provisioner
A variable whose default is open, a `count` that removes the rule, or `ignore_changes` on a rule or policy keeps a manual change. `sensitive = true` hides output only: the value is still in the state and in saved plans. `user_data` is readable by each process that can reach the instance metadata.

## Universal moves (apply across the above)

- Make a table of each listener: address, port, protocol, family, interface, the rule that limits it, the process, and its user. Compare the table with the documented surface.
- For each identity that comes from the network (address, SNI, certificate, header), name the step that proves it and each path that skips the step.
- Read start, reload, failure, and revocation of the same control together.

## Validation rules (apply before reporting ANY finding here)

1. Name the sender's position (internet, same link, tunnel peer, container, local user) and show that the position reaches the socket or the rule. Internet, link, and peer are three different attackers.
2. Read the default at the pinned version of the library, server, or kernel tool. Do not report a protection as absent because the configuration does not name it.
3. Validate rules and configuration only with a parser, a dry run, or a new network namespace inside the sandbox. Do not change the rules, interfaces, or routes of the host, and do not scan or connect to a deployed address.
4. A public address, `0.0.0.0/0` on a port that is meant to be public, a WireGuard UDP port, or a committed public key is not a finding.
5. Use `needs_validation` when the decision is in a cloud firewall, a peer's configuration, or a live rule set that the repository does not hold, and name that object.
