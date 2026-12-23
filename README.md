# AD Replay

A tiny Active Directory, written from scratch in Python, built to **teach** why
an attack succeeds and why a single defence stops it.

It implements real authentication logic (NTLMv2 at the byte level, plus a
simplified lab Kerberos), runs an attack, changes **exactly one defence**,
re-runs the same attack, and shows **at which step and why** the outcome
changed. On top of that sits a constrained AI attacker and an AI defender,
graded against known ground truth.

> **Lab only.** Everything binds to `127.0.0.1`, every account is fictional, and
> no component can be pointed at another host. Seeded randomness and a controlled
> clock make runs reproducible — safe here, unsafe in production, and marked as
> such in the code.

## Why it is not just another AD lab

Three things together: (1) the protocols are implemented from scratch; (2) the
same attack is replayed with one defence changed; (3) an AI defender's
explanation is checked against the known ground truth.

## What is real and what is simplified

| Part | Fidelity |
|---|---|
| MD4, NTLMv2 (NT hash, NTOWFv2, temp, NTProofStr, messages) | **Byte-exact** vs Microsoft MS-NLMP 4.2.4 vectors, and interoperable with Impacket |
| NTLM over HTTP | Real three-step handshake over a real socket (loopback) |
| Kerberos (AS/TGS/AP) | **Simplified lab model** — not wire-compatible; no ASN.1/PAC. Models the logic (tickets, KDC, session keys). Principal key = NT hash (RC4-HMAC style) |
| AI attacker/defender | Behind a swappable model interface; tested with a fake model only (no spend, no key) |

## Attacks and defences

| Attack | Why it works | A defence that stops it |
|---|---|---|
| Pass the Hash | the NT hash replaces the password from NTOWFv2 onward | Protected Users / rotate password (a *longer* password does **not** help) |
| Pass the Ticket | a TGT is a bearer token | short ticket lifetime (expired ticket rejected) |
| Kerberoasting | the service ticket is sealed with the service account key | strong service password (offline crack fails) |
| Golden Ticket | the krbtgt key signs any forged TGT | rotate krbtgt twice (old key no longer opens it) |

## Install and test

Requires Python 3.12 via [uv](https://docs.astral.sh/uv/).

```
uv run pytest
```

`impacket` is an optional dev dependency used only for an interoperability test;
if it is unavailable (for example quarantined by antivirus), that one test skips
and the rest still run.

## Run the browser UI (stage 2)

```
uv run ad-replay-web
```

Open the printed `http://127.0.0.1:<port>` in a browser. Pick a defence, pick a
seed, and **Re-run**: the two event logs appear side by side with the first
diverging step highlighted and explained.

## Layout

```
src/ad_replay/
  md4.py          from-scratch MD4 (RFC 1320)
  ntlm.py         NTLMv2 calculations + message encode/parse (no network)
  dc.py           user/hash store + constant-time verification + defence policy
  server.py       HTTP NTLM server (loopback)
  client.py       password OR hash-only login (pass-the-hash)
  clock.py        controlled clock (deterministic FILETIME)
  events.py       structured event log + first-difference diff
  scenario.py     seeded pass-the-hash scenarios + replay
  web.py          browser UI (loopback)
  krbcrypto.py    RC4 + HMAC-MD5 seal/unseal (principal key = NT hash)
  kerberos.py     simplified lab KDC/Service (AS/TGS/AP)
  krbscenario.py  Pass-the-Ticket / Kerberoasting / Golden Ticket scenarios
  labtools.py     the single whitelisted scenario tool for the AI attacker
  ai/             swappable model, sandboxed attacker, event-log defender, rule baseline
  scoring.py      grade detectors against ground truth
```

## Measured result

| Metric | Rule-based (baseline) | AI defender |
|---|---|---|
| Attacks correctly identified | 4/4 | not measured |
| Evidence cited and valid | 4/4 | not measured |
| False positives on benign logins | 0/2 | not measured |

Detectors get only what a defender could observe (account, source host, service,
outcome); attacker-side steps and descriptions are removed. The rules were
written for these same six cases, so 4/4 is a baseline to beat, not a claim
about real networks. No real model has been run yet.

## Safety

- Loopback only; fictional accounts; no real credentials in the repo.
- MD4/RC4 are implemented only because the protocols require them — never a
  recommendation to use them for anything real.
- The AI attacker has no shell, network or filesystem tool; it can only run lab
  scenarios. The AI defender sees only the event log and must cite real event
  numbers.
