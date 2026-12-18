# Test material

[The SFrame working group corpus](https://github.com/sframe-wg/sframe/blob/025d568a506937c901af8e7f0a663f39aeaf67ad/test-vectors/test-vectors.json)
is the JSON edition referenced by [RFC 9605 Appendix C](https://www.rfc-editor.org/rfc/rfc9605.html#appendix-C).
The offline subset includes all 289 header encodings in decimal KID,
decimal CTR and hexadecimal wire order, plus both complete GCM cases.
See [the IETF notice](LICENSE-IETF). The parser reads the integers without
floating point conversion. Run `python3 scripts/check-vectors.py` to check
the upstream hash and both files.

`signed-v1.json` and `signed-v1-256.json` are separate ForgeSworn test cases for the experimental
profile. Regenerate it independently of Rust with
`node scripts/signed-vector.mjs --write`. Omit the flag to verify it.
The valid signature over a bad tag exercises the second authentication step.

Suite 5 covers the largest KID, counter 256, binary plaintext and a full
392-byte metadata field. Both fixtures use an epoch above 2^53.

Every key in these files is public test data. Never use one in a call.
