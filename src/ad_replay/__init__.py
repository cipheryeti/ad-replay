"""AD Replay — a tiny from-scratch Active Directory for lab use only.

Everything in this package is for a local, educational replay of Active
Directory authentication. All accounts are fictional, all network code binds
to 127.0.0.1 only, and no component accepts a non-local target host.
"""

__version__ = "0.0.1"


def main() -> None:
    print(f"ad-replay {__version__} — lab only, 127.0.0.1 only")
