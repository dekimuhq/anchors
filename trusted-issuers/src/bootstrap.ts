/**
 * BOOTSTRAP_PUBLISHER_KEY — pinned SPKI for the Dekimu publisher key that signs
 * `ar.trusted_issuers.v1` lists.
 *
 * Key 2 (this one), pinned in 2.0.0 on 2026-12-07: list v5 is the first signed by it and
 * links to v4 by `previous_sha256`, so the chain stays continuous. Key 1
 * (`ed25519:1xTV4r0WgqzcrRy-A-JPJBdQPleWUReSxfRO9x9Yifk`, genesis 2026-07-17) is retired: its
 * private seed could not be recovered, so no overlap window was possible. The new seed is
 * sealed to the operator's escrow recipients at creation. See ROTATIONS.md.
 *
 * Rotation policy: each rotation = MAJOR version bump on this package (verifiers on older
 * versions cannot trust a list signed by the new key).
 */
export const BOOTSTRAP_PUBLISHER_KEY = {
  publisher_key: "ed25519:UnqkDPf5JqjrREQ_rGTzvtTKMg2gPiVAf7KEGwrygGU",
  spki_der: new Uint8Array([
    48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0, 82, 122, 164, 12, 247, 249, 38, 168, 235, 68, 68, 63,
    172, 100, 243, 190, 212, 202, 50, 13, 160, 62, 37, 64, 127, 178, 132, 27, 10, 242, 128, 101,
  ]),
} as const;
