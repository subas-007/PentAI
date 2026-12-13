# 0005. A per-flow work volume held by the gateway, and a file tool that works in it

- Status: Accepted
- Date: 2026-12-12
- Deciders: project owner

## Context
Spec §7 asks for a `file` tool that reads, writes, lists and deletes files in the sandbox, and §12 asks for a container that is destroyed at the end of the flow. Each command ran in its own fresh container, so a file one command wrote was gone before the next command ran. The file tool needs state that outlives one command, and it must not weaken the command isolation or the timeouts. A command that outlives its timeout must still be stopped by removing its container.

Three storage options were tested on the engine before the choice:
- A local volume with a tmpfs driver option is capped, owned by the tool user, and tidy. But each container that mounts it gets a new tmpfs, so nothing persists between commands.
- A disk-backed local volume persists, but nothing caps it. A tool could fill the engine's disk.
- A tmpfs volume that a long-lived container holds persists for as long as that container runs. Other containers that inherit its volumes with `volumes-from` see the same files, and the size cap holds.

## Decision
- **Per flow, one work volume.** `pentagi-flow-<id>-work` is a local volume with tmpfs options: 64 MiB, owned by uid and gid 65534, mode 0700. It is labelled with the flow.
- **The gateway holds it at `/work`.** The gateway lives as long as the flow, so the volume does too.
- **Each command inherits it.** A command container uses `volumes-from` the gateway, read-write, and starts in `/work`. Each command keeps its own container, so timeouts and removal work as before.
- **Ownership is checked.** A volume with another flow's label is refused and left alone. Close removes the volume only after the gateway and the network are gone.
- **The file tool runs commands.** Each operation is one command in its own tool container. Every path passes `CleanPath`, and it is quoted for the shell. A write sends its content base64-encoded, capped at 64 KiB. The root of the work volume cannot be written or deleted. A read returns at most 1 MiB.
- **Content IDs are pins.** `ParseImageRef` accepts `sha256:<hex>` as well as `name@sha256:<hex>`. A locally built image has no registry digest, and a content ID names one set of bytes just as a digest does. Tags are still refused.
- **The nmap tool image** is built on the digest-pinned Alpine base with `nmap=7.95-r1` (`deploy/nmap`).

## Options considered
| Option | Pros | Cons |
|---|---|---|
| A. A long-lived container per flow, with commands run inside it | One state for the whole flow | A timed-out command cannot be stopped by removing its container. It needs a PID-level kill, and the kill can miss children |
| B. A disk-backed local volume | Persists between containers | No quota, so a tool can fill the engine's disk |
| C. A tmpfs local volume mounted by each command | Capped, no disk use | Does not persist between commands, as tested |
| D. The gateway holds a tmpfs volume, and commands inherit it (chosen) | Persists for the flow, capped, no disk use, timeouts unchanged | Files live only while the flow is open. The gateway is the one holder, so it cannot be recreated without losing them |

## Consequences
- Up to 64 MiB of memory per open flow is held on the engine host. Files do not survive the flow.
- Each file operation starts a container, which takes about a second.
- `delete` removes files only. Directories are left in place, and deleting one fails with a file error.
- There is no flow storage yet. `storage: flow` needs MinIO, which is not built, so only the sandbox volume exists.
- There is no structured raw output (`raw_ref`) for large reads. A read over 1 MiB is refused.
- Phase 4 must check the flow's scope on every terminal call before it reaches this tool. The gateway enforces the network boundary, but the tool does not yet refuse a target it can see in the command.

## Evidence
The live suite runs the file tool across containers, checks the working directory, and confirms a 70 MiB write fails in the 64 MiB volume. The nmap gate finds an allowed listener open, does not find an unallowed one open, and refuses a name outside the flow. Both pass on the engine, and the engine is left clean.
