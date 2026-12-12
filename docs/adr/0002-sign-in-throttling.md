# 0002. Sign-in throttling per account and address, with a break-glass unlock
- Status: Accepted
- Date: 2026-12-11
- Deciders: project owner

## Context
Spec §13 requires local accounts for the UI, and §18 requires the first-run admin credential to be changed. The sign-in endpoint must resist password guessing without letting one attacker lock the administrator out from every other address. Each Argon2id check allocates 64 MiB, so unbounded concurrent checks are also a memory denial-of-service risk. Responses must not reveal whether an account exists.

## Decision
- **Account and address counter** (`account_ip`): five failures lock one account from one address for 15 minutes. A correct password from that address clears the counter.
- **Address counter** (`ip`): every sign-in and password-change attempt from an address counts. At 50 the address is locked for 15 minutes. Only a lock resets it. An IPv6 address counts against its /64, so changing the low bits does not buy a new bucket.
- **Atomic reserve**: one UPSERT both counts an attempt and refuses a locked subject, so parallel requests cannot each take a guess before the lock lands.
- **Lock-setting attempt**: refused even with the right password. Unknown accounts and locked accounts still run one Argon2id verify against a fixed dummy hash.
- **Database gate**: at most two sign-in requests query the throttle table at once. A request beyond that gets 429 before any query, and it is not counted.
- **Verify slots**: at most four Argon2id checks run at once. Each attempt is counted against its address before it takes a slot, so refused attempts still count. A request with no free slot gets 429 with `Retry-After`.
- **Break-glass**: `pentagi unlock-sign-ins` clears every throttle row and writes an `auth.throttle.cleared` audit row in one transaction, so an unlock that cannot be audited does not happen. It runs only as a command inside the container.

## Options considered
| Option | Pros | Cons |
|---|---|---|
| A. Lock the account from any address | Simple | One attacker can lock the administrator out everywhere |
| B. Limit per address only | The account cannot be locked | Guessing spread across addresses is unlimited per account |
| C. Account-and-address counter plus an address cap (chosen) | The administrator is not locked out from other addresses; guessing is capped per address | Guessing across many addresses is still possible; a shared NAT address shares one bucket |
| D. CAPTCHA or an external rate limiter | Stops bots | Outside Phase 1; belongs at a reverse proxy |

## Consequences
- Positive: failed guesses are capped per account and per address, lock state is atomic under parallel load, and the verify slots bound memory. The main behaviours have tests in `login_test.go` and `change_test.go`; the 429 response and timing equalisation are not asserted there.
- Negative, found on the running stack: the address counter also counts **successful** sign-ins and is not time-windowed. It only resets on a lock. The row for one address stayed at `failed=9` after successful sign-ins, because success clears only the account row. A busy shared address will hit the 15-minute lock after enough normal use.
- Negative: the server keys on the TCP peer address (`clientIP` in `httpapi/server.go`). Behind a reverse proxy, every client shares the proxy's bucket. `TRUSTED_PROXIES` is listed in `.env.example` but not implemented.
- Negative: guessing spread across many addresses is not limited per account. The password policy (12 to 128 characters) and Argon2id are the backstop.
- A refusal for want of a verify slot counts against its address, but writes no `auth.throttle` audit row until the address reaches its cap.
- Pool load: at most six sign-in queries run at once (two at the database gate, then up to four inside verify slots). A flood can still make sign-ins queue on the connection pool, but it cannot run more than six sign-in queries at once.
- Verified on Docker Desktop: a client that reaches the port published on `127.0.0.1` arrives from the Compose bridge gateway, so `clientIP` gives every client one address. Fifty refused attempts from any local process lock the administrator out for 15 minutes. The port is loopback-only, so the attackers are local processes. Without a proxy there is no forwarded header to trust. Before any reverse proxy or remote access, implement `TRUSTED_PROXIES` so the proxy's `X-Forwarded-For` is honoured only from its address.
- Break-glass clears every address's throttles, not only the one that caused the lock. It is an operator action and is audited.
- Follow-up before any proxy or shared-address deployment: make the address counter time-windowed and count only failures; implement `TRUSTED_PROXIES`; consider a high per-account backstop across addresses.
