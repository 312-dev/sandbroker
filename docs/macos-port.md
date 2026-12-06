# macOS port

Superseded (2026-12-06) by Grayson's own macOS build (`sandbroker-1password`, in
`~/dotfiles/setup/macos/sandbroker/` on Graysons-MBP-16): launchd + dscl, a separate exec uid,
per-request grants. That build's code is ahead of this repo (`peer.py`, `grants.py`,
`execd.py`, `svc.py`, `keeperlogin.py` exist only there) and should land here as its home.

One point from this branch's plan still stands as a follow-up: the build keeps each vault's
service-account token as a plaintext file in the broker's tokens directory (0600, broker uid).
The Mac rule is no plaintext secret on disk. Proposed fix: hold the token in the System
keychain, have launchd start the daemon as root, read the token once, and drop to the broker
uid before the socket opens, so the token exists only in memory.

This branch also carries two laptop-only commits (`ed5c9ae` /dev/shm exfiltration gap,
`f72e1a4` store_enabled example) that were never pushed to `master`.
