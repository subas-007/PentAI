# 0004. Default-deny egress through a per-flow gateway that tools share

- Status: Accepted
- Date: 2026-12-12
- Deciders: project owner

## Context
Spec §12 and §18 make the egress allowlist the authoritative scope boundary. Command-string checks are defence in depth only, because a shell can be bypassed. Each flow's tools run in containers on the tool engine. Before this change, a flow's network was internal, so tools had no route out at all. Phase 3g needs tools to reach an in-scope target, so egress has to open, but only for addresses the scope has checked.

Docker cannot give a container a default route through another container. A tool also has no `NET_ADMIN`, so it cannot add a route or rules itself. Any design that filters egress inside the tool is therefore unavailable.

## Decision
- **One gateway per flow.** A digest-pinned image built from `deploy/egress-gateway` runs with `NET_ADMIN` as its only added capability, on the flow's bridge. It holds the flow's network namespace.
- **Tools join the gateway's namespace** (`NetworkMode: container:<gateway>`), so every packet a tool sends passes the gateway's nftables rules. Tools keep `cap_drop ALL`, so they cannot change the rules.
- **Default drop.** The output and input chains drop by default. Output reaches only the allowed prefixes, plus replies. The gateway's entrypoint loads all rules in one `nft` transaction and exits unless it succeeds. Its health check passes only once the table exists, and the backend waits for that before any tool runs.
- **The control plane is denied, not the whole host.** The backend's connected networks and the flow bridge's own gateway address are denied, and the engine's firewall drops input from every bridge. The host's own addresses are denied too, from the operator's `DOCKER_HOST_ADDRESSES` (see known limits). The engine answers its TLS API on that address. An allowance that overlaps a denied prefix is refused, and so is a reserved range (`scope.Reserved`), an IPv4-mapped address, or a prefix matching everything.
- **Pinned names.** The backend resolves each host with `scope.PinHost` and allows only the addresses it got. Before every command it re-verifies the pins, and a moved name stops the command with `ErrDrift`.
- **Runtime allowances.** `DockerSandbox.Allow` adds one prefix with `nft add element`, as an argument vector, after the same checks.
- **The flow network is no longer internal.** Its egress is the gateway's to filter, so the isolated-gateway-mode check moves to the gateway.

## Options considered
| Option | Pros | Cons |
|---|---|---|
| A. Route tools through a gateway by default route | Standard topology | Docker cannot set the route, and a tool would need `NET_ADMIN` to add one |
| B. Engine-level rules on the flow bridge (DOCKER-USER) | Outside the tool's namespace | Needs a second control channel into the engine, and the engine is the control plane |
| C. HTTP proxy for tools | Simple | Raw-socket tools such as nmap ignore proxies, so this is not enforcement |
| D. Shared namespace with a gateway that holds the rules (chosen) | Every packet is filtered in one place; tools need no privilege | Tools in one flow share an IP and ports; the flow network stops being internal |

## Consequences
- Tools in one flow share one address and one port space. Callback listeners (`DOCKER_PORTS_BASE`) are deferred, because inbound traffic is dropped until they are designed.
- The gateway image must be loaded into the engine by an operator step, as the tool image is. The driver never pulls.
- The engine answers its API on every address it has, including each flow bridge's gateway address. Its own firewall (`deploy/docker-engine/entrypoint.sh`) drops input from the bridges, so a tool that reaches a bridge address cannot reach the engine. The wrapper refuses to start if the rules are not in place.
- The self-test runs probes, then a listener check. A listener starts on the flow network and an unfiltered container must reach it. A tool must not. A refusal then comes from the gateway, not from nothing listening.
- The embedded DNS resolver is refused. Tools are given pinned addresses, not names.
- Known limit: the control-plane deny covers networks the backend is connected to. An engine on a network the backend is not on must be listed explicitly. This is not handled yet.
- Known limit: `Allow` checks reserved ranges and the control plane, but not the flow's scope. Nothing calls it yet. Phase 4 must gate it on the flow's scope before it is wired to model output.
- Known limit: nothing rate-limits a flow's egress, and allowed traffic is not logged.
- Known limit: the host's addresses are denied only as far as the operator lists them. `DOCKER_HOST_ADDRESSES` must name every address of the machine that runs Docker: its interfaces, its bridge addresses and its own. The backend refuses to start without it. An allowance that overlaps a listed address refuses the flow. A new Docker network or interface on that machine is not in the list until someone adds it, so a scope that covers that new address is not caught. The complete fix is a firewall rule on the machine itself that drops input from the Docker bridges, which is outside PentAGI.
- Known limit: IPv6 is not supported on flow networks. The engine's firewall drops input on IPv4 only, and flow networks are created without IPv6. An IPv6 allowance has no effect in practice.
- Known limit: `Allow` can only add prefixes. There is no way to revoke one. A flow must be closed to change its rules.
- Known limit: the self-test's own containers are unfiltered and run fixed scripts only. They connect to addresses on the flow network and to the bridge address, nothing else.
- Known limit: the startup check for the engine's firewall is a connection that must fail. If nothing listened on that address, the check would also fail to see a missing rule. The engine listens on all its addresses, which the engine's own configuration sets, so the check holds for this deployment.
- Known limit: the engine runs privileged, with no user-namespace remapping and no resource caps beyond the defaults.

**Why:** the spec requires default-deny egress, and Docker gives no native way to put a filter under a tool that lacks privileges. The shared namespace is the smallest design that does.
