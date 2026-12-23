# AD Replay

A tiny Active Directory, written from scratch in Python, built to **teach** why
an attack succeeds and why a single defence stops it.

It implements real authentication message formats (starting with NTLMv2), runs
an attack, changes exactly one defence, re-runs the same attack, and shows at
which step and why the outcome changed.

## Safety and scope

- **Lab only.** Everything binds to `127.0.0.1`. There is no option to point any
  component at another host.
- **Fictional accounts only.** No real credentials, passwords, or hashes.
- Seeded randomness and a controlled clock are used so a scenario replays
  identically. That is safe here and dangerous in a real system; it is marked as
  such in the code.

## Requirements

- Python 3.12 (managed by [uv](https://docs.astral.sh/uv/))

## Run the tests

```
uv run pytest
```

## Status

Work in progress. See the stage plan in the project notes.
