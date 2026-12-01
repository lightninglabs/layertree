# Changelog

Versions are those of `spec/layertree.md`. Appendix C
(`spec/channel-leaves.md`) has its own version, given with each entry.
Decisions up to 0.15.2 are in `design/status.md`.

## 0.17.0 (Appendix C 0.7.0)

### Incompatible changes

- **A merge voucher now names the level of its source.** In 0.16.0 and
  earlier, `CLAIM^m` and `CLAIM^hm` raised the target to a signed level. They
  now lower the source to a signed level `Y` and give the difference to the
  target. The message is
  `H(tree_id || body(source) || le64(Y) [|| payment_hash])`. The new tags are
  `LayerTree/voucher-merge-floor` and
  `LayerTree/voucher-merge-floor-hashlock`. The old tags are retired. Old
  vouchers cannot be redeemed in a 0.17.0 tree, and no 0.17.0 rule protects
  a tree that carries the old scripts. An operator with such a tree should
  stop issuing merge vouchers there (7.5.4).
- **`0xC0` lock-time checks reject a negative zero.** `EXIT_K`,
  `EVICT_SUBTREE_h`, `RECLAIM_1` and the reclaim form of `REWRITE_h` change in
  the MID, MIN and CCV `0xC0` tiers that have them, and so do the `DETACH_h`
  scripts that commit to them. Each check grows by 4 bytes. Trees created
  under the new rules have different taptree roots. No FULL script in the
  reference set changed, so `taptree_full_d4` did not move.
- **Go API.** `BuildMerge` takes a level of the source. `tree.VoucherMMsg` takes
  the source and the level. An operator signs merge vouchers for new
  payments with `FloorLedger.SignPaymentVoucher`, those that cover only
  released payments with `SignReplacementVoucher`, and carve vouchers with
  `SignCarveVoucher`. `NewFloorLedger` also needs a `QuietPeriod`, made
  from the party's view of the chain (`Finality`) and a durable
  `WriteStore`. A recipient has its own, and uses its `SignWrite` and
  `ReleasePreimage`. `FloorRecord` has a new `Carved` field,
  which a `FloorStore` must save. `TreeState.Ledger` is a `*FloorLedger`,
  which the co-signed builders consult. `SigningRound.Send` takes a
  `NonceUse`. `JoinOffer.VerifyMember` takes the expected depth.

### Security fixes

- **A merge voucher could pay more than once ([#19](https://github.com/lightninglabs/layertree/issues/19)).** The recipient could
  lower the target, or drain it and put its old body back at a lower amount,
  and redeem the same voucher again. It needed no operator signature. On
  compiled FULL, MID and CCV scripts, a voucher for 50,000 sat paid 110,000.
  0.16.0 required a decrease to raise `seq`, which could not stop it. The new
  rule keeps the record in the source, so nothing done to the target changes
  what a voucher pays. [#38](https://github.com/lightninglabs/layertree/issues/38) has the decision and its alternatives. The
  operator must not raise, move or bring back a body
  it has signed a level for, and must not sign a level for a body it has
  raised (9.5, `FloorLedger`). `SPLIT` and the builders' other carves
  check the claim leaf against the same record.
- **A carve could make a merge voucher overpay.** There were two ways, and
  both worked in the Go builders for FULL, MID and both CCV tiers. Only the
  operator could lose by them.
  - *The leaf a carve creates.* If a carve voucher's claim leaf had the
    source's body, redeeming it put a second copy of the source in the
    tree. The merge voucher also paid from that copy if the leaf beside it
    could be its target. A voucher for 50,000 sat paid 100,000, whichever
    of the two was signed first.
  - *What a carve leaves of its source.* A carve raises `seq` by 1, so it
    could take the source to a body with a merge voucher, at the wrong
    amount. A replacement voucher for a decrease that never confirmed paid
    120,000 sat instead of 50,000. After a co-signed write lowered `seq`,
    a voucher that had already paid 50,000 paid it again.

  For each owner key and nonce, the operator can now sign merge vouchers
  or carve vouchers that create a leaf with them, never both (9.5 rule 4).
  The same goes for merge vouchers over a body and carves that leave it
  (rule 5). A new leaf the operator owns needs a pair of its own (rule 3).
  **Operators must sign carve vouchers with the new
  `FloorLedger.SignCarveVoucher`.** `SignVoucher`, `SignVoucherH` and
  `msg.Voucher.Sign` keep no record. A source that a carve voucher created
  needs a new nonce before it can have merge vouchers, and one that has
  been partly carved needs another body, each by a co-signed write. Rule 3
  is only partly enforced: 9.5 lists what the ledger does not check.
- **Writes of the source that have not settled.** A level computed from a
  decrease that has not confirmed can be redeemed at the old amount, and a
  payment released on the old body is lost if a pending write replaces it.
  9.5 now requires a quiet period, and `QuietPeriod` checks it. During
  one, the operator's `SignPaymentVoucher` and the recipient's
  `ReleasePreimage` refuse. Both also refuse if the source is not in the
  latest final state, or the view of the chain cannot answer. If a write
  cannot be recorded, it is not built or signed. A write that the operator
  builds and never signs also starts a quiet period, until the output it
  would spend has settled. The quiet period also
  covers the write that creates
  the source, and the recipient now checks a final state instead of a
  confirmed one. Both parties have to use these functions with a correct
  view of the chain. The code cannot tell whether a replacement voucher
  covers only released payments. It does not check that a write is signed
  only over a final state, or that a level is 0 or at least `DUST_MIN`.
  After a crash, a recipient must check a payment again unless it knows
  the preimage was sent. 9.5 has the full list.
- **Two versions of one write of the source.** If the operator built two
  writes that create the same new body, a replacement voucher computed
  from one could overpay when the other confirmed. If they gave it
  different amounts, one for 50,000 sat paid 120,000. If they gave it the
  same amount, but a merge came between them, 150,000 sat was paid in
  total when 100,000 was owed. Both worked in the Go builders for FULL,
  MID and both CCV tiers. Only the operator could lose by this. It must
  now sign replacement vouchers before the write, and for each new body,
  must not sign both a replacement voucher and any version other than the
  one it was computed from (9.5). A version is the tree output spent and
  the root it leaves. `FloorLedger` records the versions when they are
  built. It refuses the voucher with `ErrAmbiguous` if there are two, and
  refuses to build another once there is a voucher. A write that is
  rebuilt before then needs another body for the source. `FloorRecord` has
  two new fields, `Version` and `Ambiguous`, which a `FloorStore` has to
  keep.
- **Replacement vouchers over a body with two possible amounts.** Two more
  cases paid 150,000 sat when 100,000 was owed, in the same builders and
  the ledger. In one, the level was computed from a write that lowered the
  source and kept its body, and was redeemed before the write confirmed. In
  the other, a `SPLIT` and a write created the same body. The second needs
  a tree with `SPLIT`, which a pending-leaf tree cannot have (9.6.3). Only
  the operator could lose by either. The claim leaf of a carve now counts
  as a version. A write that lowers a source and keeps its body cannot
  have replacement vouchers, so a write that needs them has to change the
  body (9.5). `SignReplacementVoucher` refuses both with `ErrAmbiguous`,
  as long as the transactions were built with the ledger set, and before
  the voucher is signed. **It cannot refuse a level computed from a
  decrease that keeps the body and has not been built.** A 7.9 rule 8
  transfer is not affected. Once the decrease is final, the operator can
  sign over the body with `SignPaymentVoucher`.
- **Early eviction and reclaim under `0xC0`.** With `evict_after` at 128,
  32,768 or 8,388,608, a witness could give the height as a negative zero,
  which `OP_CHECKLOCKTIMEVERIFY` reads as 0. A miner that ignored
  `MINIMALDATA` could include the spend at any height. On mainnet only
  8,388,608 is still ahead, by about 140 years. `RECLAIM_1` and the
  reclaim form of `REWRITE_h` would have given the pending leaf's value to
  the operator.
- **A negative zero as a merge level.** The new merge scripts need the same
  check on `Y`. Without it, a voucher for 32,768 would empty its source.
- **Exit-key consent ([#17](https://github.com/lightninglabs/layertree/issues/17)).** The option compilers derive `REWRITE_h^x` from
  all the consent options, so no option set can also emit the plain form.
- **Totals above 21 million BTC ([#31](https://github.com/lightninglabs/layertree/issues/31)).** The builders signed transactions whose
  inputs or outputs totalled more than consensus allows. They now refuse
  to.
- **Nonces across a restart ([#33](https://github.com/lightninglabs/layertree/issues/33)).** `SigningRound.Send` records a nonce's use
  in a durable journal before it lets the caller send a signature (C.3.6).
  The file journal locks its file, so a second open of it fails. A journal
  restored from an old backup is not protected.
- **Join proofs ([#20](https://github.com/lightninglabs/layertree/issues/20)).** The depth a joiner expects is now mandatory, so a
  short proof cannot be accepted because the check was left out.

### Specification

- The descendant limit that sizes the exit and HTLC budgets is stated
  correctly ([#24](https://github.com/lightninglabs/layertree/issues/24); 10.5, C.4.4, C.9.5).
- 9.6.3 funds a pending leaf for its whole window before the first voucher.
  The headroom rule of `DUST_MIN` and the one-satoshi top-up that could block
  a merge voucher are gone.
- 10.6 no longer says that BIP-65 makes `NONNEG` unnecessary on
  `evict_after`.

### Verification

- **Lean:** 105 audited theorems, up from 72 in 0.15.2. `Script.lean` states
  what single script checks establish, and gives a counterexample where a
  fix depends on one.
- **Guard removal:** `tools/test_guards.py` removes a check from a compiled
  script and requires a correctly signed attack to succeed, then requires
  the real script to refuse it ([#14](https://github.com/lightninglabs/layertree/issues/14), [#16](https://github.com/lightninglabs/layertree/issues/16), [#18](https://github.com/lightninglabs/layertree/issues/18), the merge level and
  every `0xC0` lock-time check).
- **TLA+ (`formal/tla/`):** merge replay, the floor rule and `chan_id`
  reuse ([#19](https://github.com/lightninglabs/layertree/issues/19), [#30](https://github.com/lightninglabs/layertree/issues/30)). There are 36 configurations. Each safe one is explored
  completely, and each one with a needed rule removed breaks a named
  property.
- **P (`formal/p/`):** time, signing, towers, pinning, sighashes and anchors
  ([#15](https://github.com/lightninglabs/layertree/issues/15), [#23](https://github.com/lightninglabs/layertree/issues/23), [#24](https://github.com/lightninglabs/layertree/issues/24), [#27](https://github.com/lightninglabs/layertree/issues/27), [#28](https://github.com/lightninglabs/layertree/issues/28), [#29](https://github.com/lightninglabs/layertree/issues/29), [#33](https://github.com/lightninglabs/layertree/issues/33)). There are 22 cases.
- **Obligations:** `formal/obligations.json` says who enforces each assumption
  the Lean model makes, who loses if it fails, and the evidence or the risk
  accepted. `formal/check_obligations.py` checks it against the README.
- **References:** the Go code is checked against btcd's consensus rules and a
  second tree implementation, its decoders are fuzzed, and
  `tools/test_options.py` and `tools/test_conformance.py` are new.
  `OP_NOT` and `OP_0NOTEQUAL` in the simulator now read a `0xC0` operand as a
  number, as btcd does ([#36](https://github.com/lightninglabs/layertree/issues/36)).
- **CI:** the Lean step used to pass when `lake build` failed. It now stops
  there. The step that replays the Go-built witnesses could not find its
  input, so it failed every time without checking anything. It now gets an
  absolute path. The new suites, the obligations check, TLC and P run too.

### Known limits

- Nothing proves that the compiled scripts match the model. A shared bug in
  a generator and the simulator could go unnoticed.
- The TLA+ and P models are small. P samples schedules, and neither models
  everything the protocol can do. `formal/obligations.json` records the
  risks this leaves.
- The scripts cannot check which signature hash type a signer used
  ([#26](https://github.com/lightninglabs/layertree/issues/26)).

## 0.16.0 (Appendix C 0.6.0)

Not released: 0.17.0 replaces it. This is the first version of pull request
37. Its fixes for [#17](https://github.com/lightninglabs/layertree/issues/17), [#19](https://github.com/lightninglabs/layertree/issues/19) and [#24](https://github.com/lightninglabs/layertree/issues/24) were incomplete and are finished in
0.17.0.

- **Scripts:** a `NONNEG` check on `seq` in `0xC0` carves ([#14](https://github.com/lightninglabs/layertree/issues/14)), an input 0
  check in CCV ([#16](https://github.com/lightninglabs/layertree/issues/16)), size checks in MIN's rebuilt sighash ([#18](https://github.com/lightninglabs/layertree/issues/18)), and
  minimal encoding of -1 ([#22](https://github.com/lightninglabs/layertree/issues/22)).
- **Trees and proofs:** `Proof.Verify` checks depth and height ([#20](https://github.com/lightninglabs/layertree/issues/20)), trees
  of depth 64 work ([#21](https://github.com/lightninglabs/layertree/issues/21)), and the `0xC0` sparse nonce range is exact
  ([#25](https://github.com/lightninglabs/layertree/issues/25)).
- **Transactions:** duplicate outpoints, bad amounts and oversized MIN
  elements are refused ([#31](https://github.com/lightninglabs/layertree/issues/31)), as are cohorts of height 0 ([#32](https://github.com/lightninglabs/layertree/issues/32)).
- **Channels:** limits on HTLC expiry, state numbers, anchors and epochs
  ([#15](https://github.com/lightninglabs/layertree/issues/15), [#27](https://github.com/lightninglabs/layertree/issues/27), [#29](https://github.com/lightninglabs/layertree/issues/29), [#30](https://github.com/lightninglabs/layertree/issues/30)), rules for multi-input HTLC claims ([#28](https://github.com/lightninglabs/layertree/issues/28)),
  and checks on channel messages and joins ([#33](https://github.com/lightninglabs/layertree/issues/33)).
- **Documented behaviour:** `Follow` across detaches and multi-step spends
  ([#23](https://github.com/lightninglabs/layertree/issues/23)), the signer's hash type ([#26](https://github.com/lightninglabs/layertree/issues/26)), reclaim-form branches ([#34](https://github.com/lightninglabs/layertree/issues/34)), and
  partial vouchers after a detach ([#35](https://github.com/lightninglabs/layertree/issues/35)).
- **Simulator and models:** closer to BIP-341, BIP-441 and BIP-443 ([#36](https://github.com/lightninglabs/layertree/issues/36)).
