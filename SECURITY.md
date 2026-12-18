# Security policy

Fleetwing is experimental. There has been no independent protocol audit
or production certification. Only the latest main revision is maintained.
Please use [private vulnerability reporting](https://github.com/forgesworn/fleetwing/security/advisories/new).
Include a revision, platform, expected behaviour and a minimal reproducer
using public fixture data. Never send call media, credentials or real keys.

## Trust boundary

The endpoints and their authenticated key manager are trusted. Relays can
observe sizes, timing, key identifiers and counters. Relays can drop, delay
or reorder frames. An accepted recipient can record or disclose media.
An untrusted page delivering the client code can obtain plaintext.

Ordinary SFrame shares a symmetric key with recipients. Any holder can
produce authenticated media. Signed mode aims to bind each frame to one
pinned device even when a recipient knows the media key. It depends on
independent signing seeds, authentic grants and timely revocation.
Signatures can disclose evidence of authorship to third parties.
Neither mode authenticates a human or establishes group membership.

The application owns key distribution, secure storage, secure randomness,
revocation, failed-open limits, bounded reassembly, replay state lifetime
and protection against denial of service. Limit exposure to compromised
keys through short-lived grants and fresh keys on membership changes.
No forward secrecy or post-compromise recovery is provided by this library
alone. Never seed a grant from a room link or password. Keep diagnostic
errors local. Follow [the protocol](SPEC.md) before integrating.

Independent review should cover the signed transcript and key schedule,
downgrade resistance, concurrent grants, lifecycle and side channels.
Cross-implementation tests cannot establish those properties.
