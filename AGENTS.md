# Fleetwing by ForgeSworn

Work on Forge. GitHub mirrors the main branch. Keep personal plans, hostnames,
customer data, keys and call captures outside this repository. Public fixture
keys must stay synthetic. Author TheCryptoDonkey. Original work uses MIT.

Start with README.md, SPEC.md, docs/signed-v1.md and SECURITY.md. Use British
English. Keep standard SFrame and the opt-in signed draft separate. Preserve
the exact domain strings, minimal encodings, replay checks and single-owner
counters. No fallback after a failed check. Use established crypto providers.

Run scripts/verify.sh. See docs/testing.md for cross-language and browser
commands. Changes to the measured sources require fresh measurements before
updating the evidence. Keep raw trials and state the machine. A benchmark is
only evidence for that setup. Generate llms.txt and llms-full.txt with
python3 scripts/discovery.py --write after editing docs. Never publish a
package or create a release as part of a test.
