# LayerTree: Constant-Size Exit and Eviction for Shared Bitcoin UTXOs

```
Title:    LayerTree
Layer:    Applications (requires consensus changes listed in section 4)
Status:   Draft
Version:  0.17.0
Author:   Olaoluwa Osuntokun
Created:  2026-09-17
License:  BSD-3-Clause
```

## Table of Contents

1. [Abstract](#1-abstract)
2. [Conventions](#2-conventions)
3. [Overview](#3-overview)
4. [Consensus Environment](#4-consensus-environment)
5. [Data Structures](#5-data-structures)
6. [The Tree Output](#6-the-tree-output)
7. [Transitions](#7-transitions)
8. [Reference Scripts](#8-reference-scripts)
9. [Off-Chain Protocol](#9-off-chain-protocol)
10. [Security Considerations](#10-security-considerations)
11. [Cost Analysis](#11-cost-analysis)
12. [Comparison With Related Constructions](#12-comparison-with-related-constructions)
13. [Extensions](#13-extensions)
14. [Test Vectors and Reference Code](#14-test-vectors-and-reference-code)
15. [References](#15-references)

Appendix C. [Channel Leaves](channel-leaves.md) (separate file, normative)

## 1. Abstract

LayerTree is a construction in which a single Bitcoin UTXO (the *tree
output*) holds the pooled balances of many participants, while an off-chain
Merkle-sum tree commits to who owns what. The tree output is a Taproot output
whose internal key commits to the current root of that tree. Every spend of
the tree output is a covenant-enforced *state transition*: the spending
transaction must reproduce a new tree output committing to the correctly
updated root, and must pay out exactly the amounts the transition removes.

The defining property is that any participant can leave, and the operator
can remove any expired participant, with **one transaction whose size does not
depend on the number of participants**. There is no chain of pre-signed
transactions to unroll, no interactive signing round to construct a tree, and
no expiry of the shared UTXO itself. The operator cannot move funds without
the owner's signature, and the sum commitment guarantees the output can
always pay every provable leaf.

The construction requires the Great Script Restoration (BIP-440, BIP-441),
transaction introspection (`OP_TX`), `OP_CHECKSIGFROMSTACK`, and the
elliptic-curve opcodes of the "Elliptic Curve Operations for Bitcoin Script"
draft BIP (`OP_EC_POINT_ADD`, `OP_EC_POINT_MUL`, `OP_EC_POINT_X_COORD`).

Two tree profiles are specified over the same scripts. The **dense**
tree, with operator-assigned positions and constant-size subtree grafting,
is the default profile and the one this document recommends. The
**sparse** key-addressed Merkle-sum tree (a truncated MS-SMT) with
compressed proofs, in which positions are derived from the owner's key, is
retained as the option for key-addressed registries; it costs about 1.8
times as much per exit at `D = 32` (up to 2.8 times at `D = 64`) and cannot graft or sweep cohorts (5.4, 11).

## 2. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in RFC 2119 and RFC 8174 when, and only when, they
appear in all capitals.

Sections and paragraphs marked *(informative)* do not contain requirements.

### 2.1 Notation

* `a || b` denotes byte-string concatenation.
* `le64(n)` denotes the 8-byte little-endian encoding of the unsigned integer
  `n`, which MUST be less than 2^64. `le32(n)` is the 4-byte analogue.
* `enc64(n) = le64(n) || 0x01`, the 9-byte encoding used for sums inside
  node hashes. It is exactly the BIP-441 minimal little-endian encoding of
  `n + 2^64`, so a script produces it from a computed sum with a single
  `OP_ADD` (section 8.2).
* `H_tag(m) = SHA256(SHA256(tag) || SHA256(tag) || m)` is the tagged hash of
  BIP-340. The tag strings used by this document are listed in section 5.1.
* `x(P)` is the 32-byte big-endian x coordinate of the secp256k1 point `P`.
  `lift_x` is as defined in BIP-340. `G` is the generator, `n` the curve
  order.
* `P2TR(k)` is the 34-byte scriptPubKey `OP_1 <32-byte k>`, i.e.
  `0x5120 || k`.
* Stack diagrams are written bottom to top, left to right; the rightmost
  element is the top of the stack. The altstack is written after `|`.
* Script numbers follow BIP-441: arbitrary-length unsigned little-endian,
  with arithmetic results minimally encoded.
* A *node* is a pair `(hash, sum)` with `hash` a 32-byte string and `sum` an
  unsigned integer of satoshis. Its *canonical encoding* is
  `hash || enc64(sum)` (41 bytes), abbreviated `sc`.

### 2.2 Roles

* **Operator**: the party that coordinates joins, allocates positions in the
  tree and holds `OPERATOR_KEY`. The operator has no ability to move or
  freeze participants' funds (section 10.1).
* **Owner**: the party controlling a leaf's `owner_key`.
* **Evictor**: the party controlling a leaf's `evictor_key`, permitted to
  force the leaf on-chain after `evict_after`. Typically the operator.

## 3. Overview

*(This section is informative.)*

### 3.1 The problem

Constructions that let many users share one UTXO (Ark, timeout trees, CTV
trees, channel factories) suffer from *on-chain transaction amplification*: to
leave unilaterally, a user must publish a path of `O(log N)` transactions,
each paying fees, and the interior of the tree must exist as pre-signed or
template-committed transactions. The operator faces the mirror problem: a
single unresponsive user forces the whole tree to be published at expiry.

The original LayerTree sketch ("A Path To Constant Space Exit" in
`design/unified-batching.md`) proposed keeping the tree purely off-chain,
committing to it from a single output, and letting a user exit by presenting
an operator-signed *voucher* plus a Merkle proof directly to the output. It
called for `OP_CAT`, `OP_CHECKSIGFROMSTACK` and elliptic-curve opcodes.

### 3.2 What this document changes

Scrutiny of the sketch against the Great Script Restoration opcode set led to
four changes, detailed in `design/review.md`:

1. **The voucher is not needed for exit.** Once the covenant enforces the
   root commitment, a Merkle proof against the on-chain root *is* the
   authorisation to withdraw the committed amount. Requiring an operator
   signature would only add a way for the operator to block exits.
   Exit is instead authorised by the *owner's* signature over the spending
   transaction, which also stops third parties from forcing a user on-chain.
   Vouchers survive as an optional transition (`CLAIM`, section 7.5) that
   lets a leaf owner pre-authorise a push payment into a new leaf.
2. **Depth is a cost knob, and both tree shapes are specified.** Script has
   no loops, so every proof level is unrolled at 88–134 bytes of script. A
   full 256-level MS-SMT therefore costs about 35 kB of script per exit
   (section 11). The spec keeps the MS-SMT's key-addressed shape as the
   *sparse profile* at a truncated depth (32–64 levels, positions derived
   from `H(owner_key || nonce)`, empty siblings compressed away, direction
   bits derived rather than supplied), and adds a *dense profile* with
   operator-assigned positions that costs about half as much per exit and
   supports grafting whole subtrees of new members in one transaction.
   Non-inclusion proofs are ordinary inclusion proofs of the empty node in
   both profiles.
3. **Sums are committed at every node and re-derived by the verifier.** This
   is what turns "the operator cannot steal" into a theorem (section 10.2):
   the tree output always holds at least the total of every leaf whose
   inclusion proof verifies.
4. **Eviction and cooperative updates are first-class transitions.** The
   operator can evict a leaf after its `evict_after` height, paying it out in
   full; owner and operator together can replace a leaf (splice, lease
   renewal, ownership transfer); the operator can graft an entire pre-built
   subtree of new members in one constant-size transaction.

### 3.3 Architecture in one picture

```
                 tree output  (P2TR, internal key = NUMS + H_state(root)*G)
                        |
        +---------------+----------------+-----------------+
        |               |                |                 |
      EXIT_1          JOIN_h           UPDATE            CLAIM        (tapleaves, v0xC2)
   owner/evictor    operator sig    owner+operator     voucher CSFS
   removes 1 leaf   grafts subtree  replaces 1 leaf   moves value between leaves

   off-chain: binary Merkle-sum tree, depth D, 2^D positions
              dense profile:  positions assigned by the operator
              sparse profile: position = low D bits of H_pos(owner_key || nonce)
              node = (hash, sum);  hash = H_node(lh || le64(ls) || rh || le64(rs))
              leaf = 116-byte record; empty leaf hash = 0x00..00, sum 0
```

Every transition spends the tree output as input 0 (the CCV tier of 4.6
reads the current input's index instead, so its tree input may sit at any
index), recreates it as output 0 with the new root and the new total, and
places any payouts at output 1 onward. Extra inputs (fees, funds being joined) and extra outputs (change,
anchors) are unconstrained. The taptree of transition scripts is constant for
the life of the tree; only the internal key changes with the state. Its
Merkle root, `m`, doubles as the tree identifier.

## 4. Consensus Environment

**Design constraint.** LayerTree proposes no opcodes. It is a composition of
opcodes that already exist or are already proposed by others as general
primitives: the BIP-342 tapscript set, the BIP-441 restorations, `OP_TX`,
`OP_CHECKSIGFROMSTACK` and the elliptic-curve opcodes of the EC ops draft.
Section 4.3 is the complete inventory; `tools/test_scripts.py` fails if any
reference script uses an opcode outside it. Section 4.4 identifies the
irreducible subset. Where this document could have
been made cheaper by a purpose-built opcode (a Merkle-sum step, a taproot
tweak check, a loop), it deliberately is not.

This section lists the consensus rules this document depends on. A
deployment MUST NOT be considered conforming unless all of them are active.
Where a referenced proposal leaves a detail unspecified, the assumption made
here is stated explicitly and marked **[A-n]**; if the eventual specification
differs, the reference scripts in section 8 change mechanically but the
design does not.

### 4.1 Required

1. **BIP-341/342 Taproot and Tapscript**, with script-path spends.
2. **BIP-440 (varops budget)**: per-transaction budget of `10,000 × weight`
   units; cost formulas as specified there.
3. **BIP-441 (tapleaf version 0xC2)**: restored `OP_CAT`, `OP_SUBSTR`,
   `OP_LEFT`, `OP_RIGHT`, `OP_AND`, `OP_DOWNSHIFT`; arbitrary-length unsigned
   integers; 4,000,000-byte stack elements; the modified success rule (a
   single non-zero element). `x n OP_RIGHT` pushes the last `n` bytes of
   `x`, as in the Satoshi client and the simulator. That includes the
   edges: `n = 0` pushes the empty string, and `n >= size(x)` pushes `x`
   unchanged rather than failing. The `R1` branch of the reclaim rules
   (`108 OP_RIGHT` on an empty new element) depends on the out-of-range
   reading, and `OP_LEFT` is its mirror (`n >= size(x)`
   pushes `x`, `n = 0` pushes the empty string). All LayerTree scripts
   are tapleaf version `0xC2`.
4. **`OP_TX`** as in the draft BIP (`rustyrussell/bips`, branch
   `guilt/varops`, `bip-unknown-optx.mediawiki`, version 0.1.0), redefining
   `OP_SUCCESS189` (0xbd). Only the selector bits enumerated in section 8.1
   are used. **[A-1]** Non-collated amounts are pushed as 8-byte
   little-endian strings and scriptPubKeys as raw byte strings, as that draft
   states.
5. **`OP_CHECKSIGFROMSTACK`** as in BIP-348: pops `pk`, `msg`, `sig`; pushes
   1 on success. It is used by `CLAIM` only. **[A-2]** Its 0xC2 varops cost
   equals a signature check (500,000 units), as the "New Opcodes for Tapscript
   v2" draft states.
6. **Elliptic-curve opcodes** as in the draft BIP "Elliptic Curve Operations
   for Bitcoin Script" (Osuntokun; `Roasbeef/bips` branch `ec-ops-bip`,
   bitcoin/bips PR #1945), at commit `8df28249`, which is the revision the
   reference scripts and the simulator assume. Operands are written as
   that draft writes them, top of the stack first: `OP_EC_POINT_ADD` (0xbb;
   `[point2] [point1]` → `point1 + point2`, `point2` on top),
   `OP_EC_POINT_MUL` (0xbc; `[scalar] [point]` → `scalar · point`, the
   scalar on top and the point beneath it; the scalar is 32 bytes
   big-endian reduced mod `n`, and an empty `point` stands for `G`, so
   `<t> OP_0 OP_SWAP OP_EC_POINT_MUL` computes `t·G`, 8.2),
   `OP_EC_POINT_NEGATE` (0xbd, unused here) and `OP_EC_POINT_X_COORD`
   (0xbe; 33-byte point → 32-byte x coordinate). All points are 33-byte
   compressed; the point at infinity is the empty vector.
   Costs are 10, 30, 5 and 1 sigops units respectively (BIP-342 units in
   which `OP_CHECKSIG` is 50); under BIP-440 this is 10,000 varops per unit.
   **[A-3]** The scripts assume these opcodes are available in tapleaf
   version `0xC2` with those costs. **[A-4]** That draft assigns `0xbd` to
   `OP_EC_POINT_NEGATE` and the `OP_TX` draft assigns `0xbd` to `OP_TX`;
   BIP-443 also claims `0xbb`. The final numbering is out of scope here and
   does not affect the design; the reference simulator parks `OP_TX` at
   `0xbf` as a placeholder.
7. **`OP_CHECKCONTRACTVERIFY`** as in BIP-443 at `bitcoin/bips` commit
   `24e96e87`, the revision the CCV tier pins: redefining
   `OP_SUCCESS187` (0xbb), popping `<data> <index> <pk> <taptree>
   <mode>` (bottom to top). The CCV tier (section 4.6) uses only the
   following values: modes `-1` (`CHECK_INPUT`, no amount check), `0`
   (`CHECK_OUTPUT`, assign the input's residual amount), `2` (`DEDUCT`,
   subtract the checked output's amount from the residual); the empty
   buffer for `pk` stands for the BIP-341 `NUMS` point and `0x81` (the
   minimal encoding of `-1`) for the current input's taptree; `<data>` is
   the 32-byte root hash. **[A-6]** The BIP's sigops accounting is still
   TODO upstream; the reference simulator charges one signature check
   (500,000 varops, the cost of the taproot tweaks it performs) per call,
   and parks the opcode at `0xc1` to keep it apart from the `0xbb` the EC
   ops draft claims ([A-4]). A BIP-443 call with empty `<data>` applies
   no data tweak at all (the naked key is used as the internal key);
   LayerTree scripts always supply a non-empty `<data>` for tree outputs,
   and `CHECK_INPUT` with `taptree = -1` binds both the root and the
   taptree in one call. The amount semantics the CCV tier relies on are
   those of the BIP's pseudocode as of `bitcoin/bips` commit `24e96e87`,
   and the reference simulator implements exactly them: the three
   per-output arrays (`output_min_amount`, `output_checked_default`,
   `output_checked_deduct`) are initialised once per transaction and
   shared by every input's script; `residual_input_amount` is set to the
   current input's amount when that input's script starts; mode `0` adds
   the residual to the output's minimum, zeroes the residual and fails at
   once if the output's amount is below the accumulated minimum (the
   check is immediate, not deferred to the end of the transaction, but
   since the minimum only grows the last call decides); mode `2` fails if
   the residual is below the output's amount, then subtracts it; an
   output checked with mode `2` may not be checked again with mode `0` or
   `2`, by any input, in either order; a residual left unassigned at the
   end of an input's script is not checked (it becomes fee); a mode
   outside `-1..2` makes the script succeed. `tools/test_ccv.py` pins each
   of these rules with a direct test of the opcode. The tests cannot see
   the BIP text, so a revision of BIP-443 is caught only when the
   simulator is brought in line with it; the pinned commit above is what
   to diff against, and the tests then show which of the CCV tier's
   arguments (4.6) the revision touches.

8. **BIP-449 `OP_TWEAKADD`** (Rubin, `bip-0449.md`), defined for tapleaf
   `0xC0`: pops `tweak32 pubkey32` and pushes `x(P + t·G)`. The MID and
   MIN tiers of 4.5 use it in place of the EC opcodes; FULL and CCV do
   not. MIN needs only BIP-347 `OP_CAT` and BIP-449, both defined for
   `0xC0`, so it is the one tier whose opcodes are used in the tapleaf
   version their proposals define. Every other tier assumes some opcode
   in a leaf version its proposal does not cover: FULL assumes
   `OP_CHECKSIGFROMSTACK` and the EC opcodes in `0xC2` ([A-2], [A-3]),
   MID assumes `OP_TX` in `0xC0` ([A-5]), and CCV assumes BIP-443 in
   `0xC2` or `OP_TX` in `0xC0` ([A-5], [A-6]).

### 4.2 Not required

* `OP_INTERNALKEY` is not used: the scripts verify the full input
  scriptPubKey instead (section 6.4), which also binds the taptree root.
* `OP_MULTI`, `OP_SEGMENT`, `OP_BYTEREV`, `OP_EC_POINT_NEGATE` are not
  used. Section 13 notes optimisations that would use them if they ship.
* No `OP_CHECKTEMPLATEVERIFY`, `OP_TEMPLATEHASH` or `SIGHASH_ANYPREVOUT`
  is required by the tree itself. `OP_CHECKCONTRACTVERIFY` is not required
  by the three tiers of section 4.5; the CCV tier of section 4.6 is built
  on it. Section 9.8 notes where rebindable signatures help *leaf-level*
  constructions.

### 4.3 Opcode inventory

The reference scripts of section 8 use exactly the following opcodes and no
others. The "source" column names the document that defines each one.

| Source | Opcodes |
|---|---|
| BIP-342 tapscript (unchanged) | `OP_0`…`OP_16` pushes, `OP_DUP`, `OP_2DUP`, `OP_DROP`, `OP_2DROP`, `OP_NIP`, `OP_OVER`, `OP_PICK`, `OP_ROLL`, `OP_ROT`, `OP_SWAP`, `OP_2SWAP`, `OP_TUCK`, `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_IF`, `OP_NOTIF`, `OP_ELSE`, `OP_ENDIF`, `OP_VERIFY`, `OP_EQUAL`, `OP_EQUALVERIFY`, `OP_SIZE`, `OP_SHA256`, `OP_CHECKSIGVERIFY`, `OP_CHECKLOCKTIMEVERIFY` |
| BIP-441 (0xC2 numeric semantics) | `OP_ADD`, `OP_1ADD`, `OP_SUB`, `OP_NOT`, `OP_0NOTEQUAL`, `OP_NUMEQUAL`, `OP_NUMEQUALVERIFY`, `OP_LESSTHANOREQUAL` (arbitrary-length unsigned) |
| BIP-441 (restored) | `OP_CAT`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, `OP_AND`, `OP_DOWNSHIFT` |
| `OP_TX` draft | `OP_TX` (selectors of section 8.1 only) |
| BIP-348 | `OP_CHECKSIGFROMSTACK` (`CLAIM` only) |
| EC ops draft BIP | `OP_EC_POINT_MUL`, `OP_EC_POINT_ADD`, `OP_EC_POINT_X_COORD` |
| BIP-443 (**[A-6]**, 4.1 item 7) | `OP_CHECKCONTRACTVERIFY` (CCV tier only, section 4.6; the CCV tier uses none of the EC ops) |

`OP_AND` and `OP_DOWNSHIFT` are used only by the sparse profile (to read
one bit of the position hash). `OP_EC_POINT_NEGATE`, `OP_INTERNALKEY`,
`OP_MULTI`, `OP_SEGMENT`, `OP_BYTEREV`, `OP_CHECKTEMPLATEVERIFY`,
`OP_TEMPLATEHASH` and `OP_PAIRCOMMIT` are not required by any tier;
`OP_CHECKCONTRACTVERIFY` is used by the CCV tier only (section 4.6),
under assumption **[A-6]**.

### 4.4 Minimal opcode set

*(informative, with measurements)* Section 4.3 lists what the reference
scripts use. This section answers a different question: what is the
smallest subset of the candidate opcodes with which LayerTree can be built
at all, using ordinary script tricks in place of convenience opcodes.

| Need | Reference scripts use | Minimal alternative | Cost of the alternative |
|---|---|---|---|
| Concatenation for hash preimages, `P2TR` construction | `OP_CAT` | none: `OP_CAT` is irreducible (`OP_PAIRCOMMIT` can hash pairs but cannot build the 34-byte scriptPubKey) | — |
| 8-byte satoshi arithmetic | BIP-441 numerics (`OP_ADD`, `OP_SUB`, `OP_NUMEQUAL`, `OP_LESSTHANOREQUAL` on arbitrary length) | none within tapleaf `0xC2`; under 4-byte `CScriptNum` one would split sums into 32-bit limbs with witness-supplied carries | — |
| Padding a computed sum to a fixed width | `2^64 OP_ADD` (`enc64`) | already minimal: no `OP_LEFT`/`OP_RIGHT`; this is why sums are hashed as `enc64` | 0 |
| Field extraction from a leaf or `sc` | `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT` | supply the fields as separate witness elements, check each with `OP_SIZE`, re-join with `OP_CAT` to hash the leaf | ≈ +17 bytes of script per level, +7 witness elements per leaf |
| Reading one bit of the position hash (sparse) | `OP_DOWNSHIFT`, `OP_AND` | supply `dir` bits in the witness; accumulate `acc += dir ? pw : 0`, `pw += pw` with `OP_IF`/`OP_ADD`; check `acc` against the low `D/8` bytes of `H_pos`, which are verified by `CAT`-joining them with the remaining bytes and comparing to the hash | ≈ +6 bytes per level, +1 witness byte per level |
| Taproot output key recomputation | `OP_EC_POINT_MUL`, `OP_EC_POINT_ADD`, `OP_EC_POINT_X_COORD` | BIP-449 `OP_TWEAKADD` (`[tweak32 pubkey32] → x(P + t·G)`), applied twice: once with `NUMS` and the state tweak, once with the resulting key and the TapTweak | −12 bytes per `TREE_SPK`; cost 50 sigops units per use vs 41 |
| Transaction introspection | `OP_TX` | `OP_CHECKSIG` with the generator as public key and a signature whose `s` equals `e + 1`, so that the script must reconstruct the BIP-341 signature message from witness-supplied serialisations of prevouts, amounts, scriptPubKeys and outputs, hash it, and pick the fields it needs from those serialisations with `OP_CAT` and `OP_SIZE` | several hundred witness bytes and about a dozen hashes per introspection; grinding the transaction until `e` has no carry into `s` |
| Signature over an arbitrary message (`CLAIM` vouchers) | `OP_CHECKSIGFROMSTACK` | none; a voucher is not a transaction signature. Drop `CLAIM` if `OP_CHECKSIGFROMSTACK` is unavailable | — |
| Hash lock on a voucher (`CLAIM^h`, 7.5.1) | `OP_SHA256` | already in BIP-342; the hash lock needs no opcode beyond those `CLAIM` uses | — |
| Carving a leaf without a voucher (`SPLIT`, 7.5.2) | none beyond `EXIT` | `SPLIT` authorises with an ordinary transaction signature, so member-to-member payment does not depend on `OP_CHECKSIGFROMSTACK` at all | — |
| Owner/evictor/operator authorisation, lock time, hashing, stack work | BIP-342 | — | — |

Hence the irreducible core is **BIP-342 tapscript, the BIP-441 numeric
semantics (or tapleaf `0xC2` generally), `OP_CAT`, and one EC tweak
primitive**. `OP_TX` is replaceable in principle but not in practice, and
`OP_CHECKSIGFROMSTACK` is needed only for vouchers. Since `SPLIT` (7.5.2)
carves a leaf for another member on an ordinary transaction signature,
losing vouchers costs deferred and third-party redemption, not
member-to-member payment. Every restored splice, bit and shift opcode is a
convenience.

Section 4.5 makes the claim concrete with three complete script tiers.
Two intermediate data points are also measured: `exit_script_min` in
`tools/layertree_scripts.py` keeps the BIP-441 numerics but drops every
splice opcode and the EC point opcodes (`OP_TX` + `OP_TWEAKADD`), costing
2,378 bytes at `D = 16` against 2,101; the MIN tier drops `OP_TX` as well
and pays 3,668.

### 4.5 Opcode tiers

Every transition in this document is specified once, in section 7, and
implemented against four opcode sets: the three tiers below and the CCV
tier of section 4.6. A tree is created for one tier; its tapleaf version
and scripts follow from it. The tree format
(section 5) is the same in every tier, so proofs, roots and off-chain data
are interchangeable, with one numeric cap noted below.

| | **FULL** | **MID** | **MIN** | **CCV** (4.6) |
|---|---|---|---| ---|
| Tapleaf version | `0xC2` (BIP-441) | `0xC0` | `0xC0` | `0xC2` or `0xC0` |
| Numerics | arbitrary length, unsigned | `CScriptNum`, 4-byte operands | `CScriptNum`, 4-byte operands | as FULL (`0xC2`) or as MID (`0xC0`) |
| Beyond BIP-342 | `OP_CAT`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, `OP_AND`, `OP_DOWNSHIFT`; `OP_TX`; `OP_CHECKSIGFROMSTACK`; `OP_EC_POINT_MUL/ADD/X_COORD` | `OP_CAT`; `OP_TX` (assumed in `0xC0`, **[A-5]**); `OP_CHECKSIGFROMSTACK`; `OP_TWEAKADD` | `OP_CAT`; `OP_TWEAKADD` | `OP_CHECKCONTRACTVERIFY` (BIP-443, **[A-6]**); `OP_TX`; with `0xC2` the BIP-441 opcodes FULL uses, with `0xC0` `OP_CAT`; `OP_CHECKSIGFROMSTACK` only for `CLAIM`/`CLAIM^h`. No EC ops, no `OP_TWEAKADD` |
| Introspection | `OP_TX` | `OP_TX` | constructive: the script rebuilds the BIP-341 sighash message over size-checked witness slices and checks a generator-key signature with `OP_CHECKSIG` (sections 4.4, 8.11) | `OP_TX` for the input-0 check (`SEL_CURR_INPUT`) and amounts; scriptPubKeys and the input's state by `OP_CHECKCONTRACTVERIFY` |
| Leaf on the stack | one 116-byte element, fields by `OP_SUBSTR` | seven field elements, rejoined by `OP_CAT` under `OP_SIZE` checks | as MID | as FULL (`0xC2`) or as MID (`0xC0`) |
| Fixed-width numbers | `2^64 OP_ADD` | `PADZ`: witness zero pad `z`, filler `w`, `z||w = 00000000`, `size(x)+size(z) = 4`; `NONNEG` (`OP_DUP OP_DUP OP_ABS OP_EQUALVERIFY`) on every witness-supplied number that enters a sum (a sibling sum, a leaf amount, a joined sum), a comparison with a leaf field (the claim leaf's `evict_after` in 7.5 rule 5), the merge level `Y` (7.5.4 rule 3), a lock-time check (`evict_after`), or `OP_1ADD` (the source leaf's `seq` in 7.5 rule 2), since `CScriptNum` is sign-magnitude and negative values, or a negative zero, otherwise pass `PADZ` (10.6) | as MID | as FULL (`0xC2`) or as MID (`0xC0`) |
| Sum limit per tree | none (< 2^51 by leaf rule) | every sum < 2^31 sat, enforced: `NONNEG` keeps every term non-negative and `PADZ`'s four-byte bound every accumulator below 2^31 | as MID | as FULL (`0xC2`) or as MID (`0xC0`) |
| Payout amount | owner: ≤ leaf amount; evictor: exact | exact for both | exact for both | exact for both (4.6) |
| Sparse positions | bit `k` of `H_pos` by `OP_DOWNSHIFT`/`OP_AND`; `D ≤ 64` typical | witness `dir` bits folded into an accumulator compared with `pos_lo` (first 4 bytes of `H_pos`, supplied split as `pos_lo || pos_hi`); `nonce` chosen so `pos_lo` is a 4-byte minimal positive `CScriptNum` below `2^D`, i.e. `pos_lo` in `[2^23, 2^31)` (`h[3] & 0x80 == 0` and `(h[3] != 0 or h[2] & 0x80 != 0)`, since on `[2^23, 2^24)` the fourth byte `0x00` is the mandatory positive sign-extension byte), so `24 ≤ D ≤ 31` (`Encoding.posLo_valid_depth_iff`) | as MID | as FULL (`0xC2`) or as MID (`0xC0`, `24 ≤ D ≤ 31`) |
| `EXIT_K^t` (tower-delegable exit, 7.2 rule 7) | yes | yes | no (needs `OP_CHECKSIGFROMSTACK`) | yes, both numerics, with `OP_CHECKSIGFROMSTACK` |
| `CLAIM` (vouchers) | yes | yes | no (needs `OP_CHECKSIGFROMSTACK`) | yes, both numerics, with `OP_CHECKSIGFROMSTACK` |
| `CLAIM^h` (hash-locked vouchers, 7.5.1) | yes | yes | no (no `CLAIM`) | yes, both numerics, as `CLAIM` |
| `SPLIT` (owner-authorised carve, 7.5.2) | yes | yes | yes, dense (8.6.2) | yes, both numerics |
| `CLAIM^x`, `CLAIM^hx` (exit-key consent, 7.5.3) | yes | yes (8.6.3) | no (no `CLAIM`) | yes, both numerics (8.6.3) |
| `UPDATE^x` (exit-key consent) | yes | yes | no (no `UPDATE`) | yes, both numerics |
| `EVICT_SUBTREE_h` (cohort sweep, 7.7) | yes | yes, dense; bounded by the 1,000-element stack limit (below) | no | yes, dense, both numerics (`0xC0`: MID's sweep and stack bound, 4.6) |
| `REWRITE_h`, `REWRITE_h^x` (cohort rewrite, 7.9) | yes | yes, dense; bounded by the 1,000-element stack limit (below) | no | yes, dense, both numerics (`0xC0`: MID's machine and stack bound, 4.6) |
| `DETACH_h` (subtree detach, 7.10) | yes | yes, dense (8.10) | no | yes, dense, both numerics (4.6) |
| Channel leaves (Appendix C) | yes | yes (`OP_TX` + `OP_CHECKSIGFROMSTACK`) | no: rebindable signatures need `OP_TX`; MIN trees hold plain leaves only | yes, hosted: the channel scripts of C.3 live in their own outputs and need `OP_TX` + `OP_CHECKSIGFROMSTACK` there (C.7); the tree's scripts need neither, and its exact payouts are what C.6.1 asks |
| `SEQ_FINAL` (non-claimable leaf) | `0xFFFFFFFF` | `0x7FFFFFFF` | `0x7FFFFFFF` (bars `SPLIT`) | `0xFFFFFFFF` (`0xC2`), `0x7FFFFFFF` (`0xC0`) |
| Terminal exit (7.8) | yes | yes | no; output 0 is always the tree output | yes |
| Transaction shape | free (input 0, outputs 0..K constrained) | free | fixed per script: two inputs, outputs `[tree', payouts…, raw extras]` | free (input 0, outputs 0..K constrained, as FULL and MID) |
| Spender work | none | none | grind a free field (fee input `nSequence`) until `e` ends in `0x00`: 256 hashes expected | none |
| Reference | `tools/layertree_scripts.py` | `tools/layertree_mid.py` | `tools/layertree_min.py` | `tools/layertree_ccv.py` |

**[A-5]** The `OP_TX` draft defines the opcode for tapleaf `0xC2`. The MID
tier assumes it is also available (with `CScriptNum` outputs for the
"varint or int" fields) in `0xC0`; if it is not, MID collapses into MIN for
introspection and keeps `OP_CHECKSIGFROMSTACK` for vouchers. MIN is the
only tier that uses every opcode in the tapleaf version its proposal
defines (BIP-347 and BIP-449, both `0xC0`); FULL, MID and CCV each assume
at least one opcode outside its proposal's leaf version (4.1 item 8).

Measured sizes at `D = 16` (dense) and `D = 31/32` (sparse), bytes of
script / witness data:

| transition | FULL D | MID D | MIN D | CCV D | FULL S (32) | MID S (31) | CCV S (32) |
|---|---|---|---|---|---|---|---|
| `EXIT_1` | 2,101 / 902 | 3,371 / 978 | 3,668 / 1,175 | 1,722 / 838 | 5,147 / 326 | 9,406 / 796 | 4,768 / 262 |
| `EXIT_1^t` (7.2 rule 7) | 2,207 / 902 | 3,492 / 978 | — | 1,832 / 838 | 5,253 / 326 | 9,527 / 796 | 4,878 / 262 |
| `JOIN_h` (`h = 2` dense, `h = 0` sparse) | 1,841 / 743 | 2,884 / 794 | — | 1,462 / 679 | 5,131 / 367 | 9,382 / 783 | 4,752 / 303 |
| `JOINK_2` | 3,545 / 1,525 | 5,885 / 1,637 | — | 3,166 / 1,461 | 9,773 / 606 | 18,241 / 1,433 | 9,394 / 542 |
| `UPDATE` | 2,137 / 1,080 | 3,479 / 1,156 | — | 1,766 / 1,016 | 5,347 / 547 | 9,525 / 1,002 | 4,976 / 483 |
| `UPDATE^x` | 2,144 / 1,144 | 3,483 / 1,225 | — | 1,773 / 1,080 | 5,354 / 611 | 9,529 / 1,032 | 4,983 / 547 |
| `CLAIM` | 3,877 / 1,690 | 6,530 / 1,840 | n/a | 3,496 / 1,626 | 9,971 / 688 | 18,600 / 1,551 | 9,590 / 419 |
| `CLAIM^h` | 3,885 / 1,722 | 6,538 / 1,869 | n/a | 3,504 / 1,658 | 9,979 / 515 | 18,608 / 1,446 | 9,598 / 451 |
| `SPLIT` | 3,765 / 1,674 | 6,375 / 1,821 | 6,683 / 2,018 | 3,384 / 1,610 | 9,859 / 483 | 18,445 / 1,420 | 9,478 / 419 |
| `EVICT_SUBTREE_2` (3 of 4 swept) | 2,709 / 1,051 | 4,185 / 1,157 | — | 2,346 / 987 | — | — | — |
| `EVICT_SUBTREE_4` (13 of 16 swept) | 5,281 / 2,129 | 8,041 / 2,417 | — | 4,966 / 2,065 | — | — | — |
| `EVICT_SUBTREE_6` (51 of 64 swept) | 16,097 / 6,455 | 24,425 / 7,461 | — | 15,974 / 6,391 | — | — | — |
| `CLAIM^x` | 3,884 / 1,754 | 6,534 / 1,901 | n/a | 3,503 / 1,690 | 9,978 / 547 | 18,604 / 1,483 | 9,597 / 483 |
| `REWRITE_4` (16 positions, mixed) | 5,784 / 4,099 | 11,556 / 4,436 | — | 5,477 / 4,035 | n/a | n/a | n/a |
| `DETACH_8` | 1,548 / 497 | 2,174 / 534 | — | 979 / 433 | n/a | n/a | n/a |

The same transitions under the CCV tier's `0xC0` numerics (the MID
encoding: seven-element leaves, `PADZ`, `NONNEG`): dense `D = 16`: `EXIT_1`
3,009 / 914, `JOIN_2` 2,519 / 730, `UPDATE` 3,122 / 1,092, `UPDATE^x`
3,126 / 1,156, `CLAIM` 6,163 / 1,773, `CLAIM^h` 6,171 / 1,805, `CLAIM^x`
6,167 / 1,837, `CLAIM^hx` 6,175 / 1,869, `SPLIT`
6,008 / 1,757, `EVICT_SUBTREE_2/4/6` 3,836 / 1,093, 7,740 / 2,353 and
24,316 / 7,397, `REWRITE_4` (16 positions, mixed) 11,263 / 4,372,
`DETACH_8` 1,631 / 470; sparse `D = 31`: `EXIT_1` 9,044 / 732, `JOIN_0`
9,017 / 719, `UPDATE` 9,168 / 905, `UPDATE^x` 9,172 / 969, `CLAIM`
18,233 / 1,350, `CLAIM^h` 18,241 / 1,382, `CLAIM^x` 18,237 / 1,419,
`CLAIM^hx` 18,245 / 1,451, `SPLIT` 18,078 / 1,356. The CCV call saves about 360 bytes of script
over MID at either profile (MID `EXIT_1` at `D = 16`: 3,371 / 978),
because the `TREE_SPK_MIN` recomputation and the spk introspection read
drop out.

The tower-delegable exit `EXIT_1^t` (7.2 rule 7) costs its tier's
`OP_CHECKSIGFROMSTACK` check over the tagged message in place of a
transaction signature check: 110 bytes of script over the exact-payout
`EXIT_1^=` under `0xC2` numerics (the 33-byte `tree_id` push, the 65-byte
tag prefix, the `108 OP_RIGHT` that takes the leaf's body, the message
assembly and the key pick) and 121 under `0xC0`, where the leaf body is
rejoined from its six field elements after `amt8` first. At `D = 16`
(dense) that is 2,207 bytes in FULL beside `EXIT_1` at 2,101 and
`EXIT_1^=` at 2,097, 3,492 in MID beside 3,371 (MID exits are exact
already), 1,832 in CCV beside 1,722 and 3,130 under the CCV tier's `0xC0`
numerics beside 3,009; sparse, 5,253 in FULL (`D = 32`), 9,527 in MID
(`D = 31`), 4,878 in CCV (`D = 32`) and 9,165 under CCV `0xC0` (`D = 31`).
The witness is unchanged: the authorisation occupies the signature's
element. Every tier that has `OP_CHECKSIGFROMSTACK` carries the variant in
both profiles; MIN cannot.

At `D = 4` (dense) and `D = 8` (sparse) the `0xC2` `CLAIM` measures
1,378 / 630 and 3,074 / 419, `CLAIM^h` 1,386 / 662 and 3,082 / 451. The
voucher check costs 112 bytes of script over `SPLIT` under `0xC2`
numerics and 155 under `0xC0`, in every tier: the 33-byte `tree_id` push
is a constant of the script, and the check takes nothing but the two
leaves and the signature from the witness, which is why the CCV tier,
whose witness carries no `m`, runs the same check token for token. The
message binds the source leaf without its amount (7.5): under `0xC2`
that is one `108 OP_RIGHT` over the leaf element, 3 bytes; under `0xC0`
it is one `OP_PICK` and one `OP_CAT` fewer, 4 bytes saved. The
carve rule of 7.5 rule 5 costs 25 bytes under `0xC2` and 64 under
`0xC0`, where it also adds six witness elements and `NONNEG`-checks the
claim leaf's lease number (10.6), and the `DUST_MIN`
floor of 7.5 rule 6 a further 15 and 14 (8.6). The exit-key consent of
`CLAIM^x` and `CLAIM^hx` (7.5.3) costs 7 bytes under `0xC2` numerics
and 4 under `0xC0` in every tier that has `CLAIM`, as `UPDATE^x` over
`UPDATE` in each (one pick of the source leaf's exit key and one
`OP_CHECKSIGVERIFY`, 8.6.3), plus the 64-byte signature in the witness:
at `D = 16` (dense) `CLAIM^x` measures 6,534 beside `CLAIM` at 6,530 in
MID, 3,503 beside 3,496 in CCV and 6,167 beside 6,163 under the CCV
tier's `0xC0` numerics.

The MID `EVICT_SUBTREE_h` (8.7) carries each occupied position as
fourteen witness elements (the ten of a MID leaf, the minimal
`evict_after` with its `PADZ` pad, and a presence flag), each empty
position as one, and each internal node below the subtree root as one
`PADZ` pad pair. With `p` of the `2^h` positions occupied its witness is
`13p + 2^h + 2(2^h − 2) + 9(D − h) + 7` elements, and the prologue pushes
three more before any is consumed, so BIP-342's limit of 1,000 stack plus
altstack elements bounds the sweep: at `D = 16`, `h ≤ 5` fits at any
occupancy (617 elements at the peak of a full 32-leaf sweep) and `h = 6`
fits with at most 54 of its 64 positions occupied (990 at the peak). A
full 64-leaf cohort is swept as two `EVICT_SUBTREE_5` spends. The sums
stay within the tier's 2^31 cap, so the numeric limit binds nothing here.
FULL has no such bound: BIP-441 raises the element limit.

The MID `REWRITE_h` (8.9) carries each position as two slots, the old and
the new element, a slot being the ten elements of a MID leaf plus a
presence flag or one empty element, and two `PADZ` pad pairs per internal
node below the subtree root (the old and the new sum). With `p_o` of the
`2^h` positions occupied before the rewrite, `p_n` after it, `u` of those
unchanged (their new slot is the one-byte marker of 8.9) and `s` owner
signatures (`2s` under `^x`), its witness is `10(p_o + p_n − u) − 7a +
2^(h+1) + s + 4(2^h − 2) + 9(D − h) + 7` elements, where `a` of the new
slots are amount-only slots of four elements (8.9), and the pre-pass peaks four
above it, so the same 1,000-element limit bounds the rewrite: at `D =
16`, `h ≤ 5` fits at any occupancy (966 at the peak of a 32-position
rewrite with every position occupied before and after and every owner
signing), and `h = 6` fits only while `10(p_o + p_n − u) − 7a + s ≤ 523`,
that is a mass exit of at most 47 leaves or a rewrite of at most 24 changed
positions. A full 64-leaf cohort is rewritten as two `REWRITE_5` spends.
Under the CCV tier's `0xC0` numerics (4.6) the witness is one element
shorter than MID's (no `r`, no `m`, but the output-0 mode flag of 4.6
below the pads) and `PROLOGUE_CCV` leaves nothing on the stack, so the bound at `h = 6` is
`10(p_o + p_n − u) − 7a + s ≤ 524` (a mass exit of at most 47 leaves, or
24 changed positions) and `h ≤ 5` fits at any occupancy (965 at the peak
of the full 32-position rewrite, 961 elements before the pre-pass); `h = 6` at any full occupancy is rejected
by the limit, as the suite checks.

The MID premium over FULL is about 60% of script for the dense profile and
83% for the sparse profile (`EXIT_1` at `D = 16` and `D = 31/32`: 3,371
against 2,101 and 9,406 against 5,147); almost all of it is the `PADZ`
gadgets (two per level) and the per-field size checks. MIN adds the sighash reconstruction
(about 300 bytes) on top of MID and removes `OP_TX`. The complete table,
including `EXIT_K`, `EVICT_SUBTREE_h`, both compression encodings and the
`FULL`-numerics-without-splice-opcodes data point, is
`spec/scripts/sizes.md`; per-tier listings for `D = 4` are under
`spec/scripts/`.

*(informative)* The tiers answer different deployment questions. FULL is
what the Great Script Restoration plus the introspection, CSFS and EC-ops
candidates make possible, and is the recommended target. MID is what a
`0xC0`-only soft fork of the LNhance flavour plus `OP_CAT`, `OP_TX` and
`OP_TWEAKADD` would give: everything in this document at roughly 1.6× the
size, with a 21.47 BTC cap per tree. MIN is the existence proof that
`OP_CAT` and one tweak opcode suffice for the covenant itself, at the cost
of vouchers, terminal exits, a fixed transaction shape and a small grinding
step. Member-to-member payment survives in MIN as `SPLIT`. The dashes in
the MIN column mean not built, not impossible: `JOIN_h`, `UPDATE`,
`EXIT_K` and `EVICT_SUBTREE_h` follow the same constructive-sighash
construction (every output the rule constrains is assembled into the
message, the rest is raw witness) but have not been generated or
measured, and `UPDATE^x` follows `UPDATE`. A MIN tree as measured here is
therefore created with its whole membership and only ever shrinks, by
`EXIT_1` and `SPLIT`. CCV (section 4.6) is what BIP-443 adds on top of either numeric
flavour: the same transitions at a smaller script than FULL (1,722 vs
2,101 bytes for `EXIT_1` at `D = 16`) with no EC-ops dependency and `r`
and `m` gone from every witness.

### 4.6 The CCV tier

The CCV tier realises the same transitions as FULL with BIP-443
`OP_CHECKCONTRACTVERIFY` replacing every taproot-key binding. It is a
fourth tree-creation choice, not a replacement: a CCV tree's output key
is the BIP-443 data tweak of `NUMS` by the root hash rather than
`NUMS + H_state(r)·G`, so a CCV tree and a FULL tree with the same root
have different scriptPubKeys (section 6.3).

Three CCV calls per transition, preceded by the six-byte input-0 check
`<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY` (`PROLOGUE_CCV`, enforcing
7.1 rule 1 as FULL and MID do), in place of the scripts' key arithmetic:

* **Authenticate the current state.** After the fold produces the old
  root `oh`, one call `<oh> <-1> <> <-1> <-1> CCV` (data, index, pk,
  taptree, mode; empty pk = `NUMS`, `-1` taptree = the current input's)
  asserts the input commits to `oh` under the same taptree. The
  `os == input amount` equality of the other tiers stays.
* **Commit the next state.** `<nh> <0> <> <-1> <0> CCV` asserts output 0
  carries the new root under the same taptree and assigns the input's
  residual amount to it; `out0.amount == ns` remains one `OP_TX` read
  (rule 5 unchanged). `UPDATE` and `REWRITE_h`, whose net change can be a
  decrease, take the call's mode from a witness flag (below).
* **Constrain a payout.** `<> <k> <exit_key> <> <2> CCV` asserts output
  `k` is a bare P2TR to the leaf's exit key and deducts its amount from
  the residual; the exact-payout comparison remains one `OP_TX` read.

Payouts MUST be exact (spec 7.2 rule 6) for owner exits as well as
evictions; this follows from the assign mode on output 0 and is normative
for the tier: a short payout would strand its difference in the residual
and force output 0 above `ns`, breaking rule 5's equality. Fees are
exogenous, as in MID and MIN.

**Vouchers.** `CLAIM` and `CLAIM^h`, and their exit-consent forms
`CLAIM^x` and `CLAIM^hx` (7.5.3), check the voucher of 7.5 over the
tree's `tree_id` (6.2) exactly as the other tiers do, token for token
(8.6.2): the message never names `m`, so the CCV witness's lack of `m`
costs the tier nothing. The four `CLAIM` forms and the tower-delegable
exit `EXIT_K^t` (7.2 rule 7, whose authorisation is checked the same
way over the same `tree_id`) are the only CCV scripts
that use `OP_CHECKSIGFROMSTACK`; a CCV tree that omits them does not
depend on it, which is why they are tree-creation parameters in this
tier, like `SPLIT` and `UPDATE^x`, rather than members of the default
script set. The exit-key consent of `CLAIM^x` is FULL's check under
`0xC2` numerics and MID's under `0xC0` (8.6.3), run before the voucher
check as in those tiers. `SPLIT` (7.5.2) needs neither `tree_id` nor
`OP_CHECKSIGFROMSTACK`: it is authorised by the source owner's
transaction signature (`OP_CHECKSIGVERIFY`), which commits to the spent
outputs and so to the tree's scriptPubKey. All of them exist in both
numerics (`claim_script_ccv` and `_claim_script_ccv0`, with
`exit_consent` for the `^x` forms, and `split_script_ccv`;
`CCVTreeOptions` carries each as a flag).
`UPDATE^x` (both numerics), terminal exits and every other transition are
unchanged apart from the mode flag below. The `0xC2` `SEQ_FINAL` is FULL's `0xFFFFFFFF` and the `0xC0`
one MID's `0x7FFFFFFF`, since the carve bodies are those tiers'.

The tier needs one `OP_TX` read for 7.1 rule 1 (`SEL_CURR_INPUT` in
`PROLOGUE_CCV`, 6 bytes) and one per constrained amount, so it does not
remove `OP_TX`; it removes the EC ops
draft and `OP_TWEAKADD` from the dependency list. It comes in both
numerics: `0xC2` (BIP-441, the sizes above) and, with the MID tier's
encoding (seven-element leaves, `PADZ`, sums below 2^31 sat, sparse
`24 ≤ D ≤ 31`), `0xC0`; under `0xC0`, `-1` operands to
`OP_CHECKCONTRACTVERIFY` use `OP_1NEGATE` (`0x4f`) to satisfy
`SCRIPT_VERIFY_MINIMALDATA`, whereas under `0xC2` (`0x4f` being an
`OP_SUCCESSx` opcode) they use the 1-byte push `0x01 0x81`. In
`0xC0` the tier covers every transition it covers in `0xC2`. `SPLIT` is
MID's carve body (8.6.2) with `PROLOGUE_CCV` (no `r` or `m` on the
altstack), `CHECK_INPUT` on the
first step's old root and the assign-mode output check in place of
`FINAL`. `EVICT_SUBTREE_h` is the MID tier's element-based sweep (8.7):
the same pre-pass of leaf steps and mirrored post-order hash pass, with
each payout a `CHECK_OUTPUT|DEDUCT` call on the leaf's exit-key element at
the dynamic output index, followed by the exact `OP_TX` amount read. Its
witness is MID's minus `r` and `m` and `PROLOGUE_CCV` leaves nothing on
the stack, so the
1,000-element bound of 4.5 applies with one more position to spare (55 of
64 occupied positions at `h = 6`, `D = 16`).

**`DETACH_h`.** The subtree detach of 7.10 needs a second output check,
and it is one more CCV call: `<R_h> <1> <> <m_h> <2> CCV` asserts output
1 is the CCV tree output (6.3) of a depth-`h` tree at root `R_h` under
the taptree `m_h`, a 32-byte constant of the script, and deducts its
amount from the residual that output 0 then receives; `out1.amount ==
sum_h` is one `OP_TX` read, as every amount check in this tier is. `m_h`
is the parent's option set compiled at depth `h` in the parent's
numerics (7.10 rule 3; the reference generator's `CCVTreeOptions` and
`detached_taptree_root_ccv`), so the detached tree is a CCV tree of the
same numerics whose scriptPubKey is `TREE_SPK_CCV(R_h, m_h)`, and a
voucher issued in the parent redeems in it since both carry `tree_id`.
Under `0xC0` the subtree sum arrives as a minimal number with its `PADZ`
pad, `NONNEG` keeps it non-negative before it enters the fold, and
`le64` of it is compared with output 1's amount as bytes (8.10).

**The output-0 mode flag.** The assign mode forces output 0 to carry at
least the input's residual (its amount less the payouts already deducted),
so it cannot express a transition that removes value without paying it
out, which 7.4 and 7.9 rule 6 leave free for the transaction to spend. The
transitions whose net change can have either sign therefore take the
output-0 mode from one witness flag, the bottom element, in both
numerics: `UPDATE`, `UPDATE^x`, `REWRITE_h`, `REWRITE_h^x` and the reclaim
forms of the rewrite (below). The flag is `0x01` for `DEDUCT` (`<nh> <0>
<> <-1> <2> CCV`, which caps output 0 at the residual and leaves the rest
of the input unassigned) exactly when the new sum `ns` is below the input
amount less the rule-5 payouts the transition deducts, that is, when value
is freed, and empty for assign otherwise (an increase funded by other
inputs, or an equal sum). `MINIMALIF` rejects any other value, and either
choice is safe because the `out0.amount == ns` read pins output 0 in both
modes: a wrong choice fails (`DEDUCT` on an increase leaves output 0 above
the residual, assign on a decrease below it), and a decrease the leaf rules
do not authorise is rejected by the same rules as in the other tiers. A
builder derives the flag from the net change (`rules.ccvModeFlag`). The
fixed-output transitions (`EXIT_K`, `JOIN`, `CLAIM`, `SPLIT`, `DETACH_h`,
`EVICT_SUBTREE_h`) never need it: a join and a claim conserve or add value
and an exit's payout is itself a `DEDUCT` call, so those scripts keep the
assign mode, and `RECLAIM_1`, which only frees value, fixes `DEDUCT`.

**`REWRITE_h`.** The cohort rewrite of 7.9 and its `^x` form exist in
both numerics (8.9). Under `0xC2` the machine is FULL's `POSTORDER2(h)`
and under `0xC0` MID's element-based pre-pass and hash pass, each with
the two tree bindings replaced as in every CCV transition and the exit
payout of 7.9 rule 5 replaced by one `CHECK_OUTPUT|DEDUCT` call on the
old leaf's exit key at the dynamic output index, followed by the exact
`OP_TX` amount read, as the sweep's payout is. Every other rule of 7.9
(the per-position signatures, the amount-only exemption and its
`SEQ_FINAL` stop, the unchanged marker, the amount-only element,
conservation) is decided by the numerics' own `REWRITE_STEP`, token for token, so the `0xC2` form keeps
FULL's `SEQ_FINAL` and the `0xC0` form MID's. The witness is FULL's
(`0xC2`) or MID's (`0xC0`) minus `r` and `m`, and `PROLOGUE_CCV` leaves
nothing on the stack. At
`D = 16` on the mixed 16-position cohort `REWRITE_4` measures 5,477 /
4,035 bytes of script / witness data under `0xC2` beside FULL's 5,784 /
4,099, and 11,263 / 4,372 under `0xC0` beside MID's 11,556 / 4,436: the
CCV payout is 4 bytes longer than either tier's P2TR compare, so the
saving is the fixed part alone (the key arithmetic of `PROLOGUE` and
`FINAL` gone, `PROLOGUE_CCV`, `CHECK_INPUT` and the mode flag in), 371
bytes under `0xC2` and 357 under
`0xC0`, less 4 per position, and the witness loses the 64 bytes of `r`
and `m` (the empty mode flag adds none). Per leaf the rewrite therefore costs what it costs in FULL and
MID to within a few vB (11).
Under `0xC0` the 1,000-element bound of 4.5 applies with one element
to spare against MID (MID's `r` and `m`, less the mode flag) and the
prologue's three pushes: `h ≤ 5`
fits at any occupancy and a full 64-leaf cohort is rewritten as two
`REWRITE_5` spends, as in MID.

**The pending-leaf receive.** `CLAIM^m`, `CLAIM^hm` (7.5.4),
`RECLAIM_1` (7.11) and the reclaim form of `REWRITE_h` (7.9 rule 8)
exist in both numerics. Under `0xC2` the merge and the reclaim are
FULL's script bodies between the two tree bindings and the rewrite is
FULL's machine with the CCV payout; under `0xC0` they are built from
MID's element machinery. A reclaim frees value with no payout, which the
assign mode cannot express: it forces output 0 to carry the input's
whole residual. `RECLAIM_1` therefore commits output 0 with the `DEDUCT`
mode (`<nh> <0> <> <-1> <2> CCV`), which caps output 0 at the residual
and leaves the freed value unassigned, and the `out0.amount == ns` read
pins the amount exactly as before. The reclaim-form rewrite takes the
mode flag described above, as every rewrite does. Two tree inputs with the same state still cannot share output
0 (a second `DEDUCT`, or a `DEDUCT` beside an assign, fails), which
`tools/test_ccv.py` checks. Under `0xC0` the merge's witness supplies
the source leaf's block before the target's, with `src_is_left` setting
only their order inside the pair node. The level `Y` arrives as a
minimal number with its `PADZ` pad, and the target's new amount, which
the script computes, with a pad alone; the reclaim branch
needs the leaf's `evict_after` as a number and pad for
`OP_CHECKLOCKTIMEVERIFY`, so `RECLAIM_1` and each reclaimed position of
the rewrite carry those elements where a signature would go, as
`ea_num z w` bottom to top in CCV0 (MID carries them as `w z ea_num`). The
`0xC0` rewrite keeps MID's bound: `h ≤ 4` at any occupancy, `h = 5` for
cohorts of pending and landing pairs, `h = 6` over the 1,000-element
limit. Amount-only slots (8.9) shorten the witness of a full-cohort
settlement at `h = 5` from 930 to 706 elements (CCV0: 929 to 705), the
transfer's two leaves of every pair being amount-only, and leave `h = 6`
over the limit (1,753 elements before, 1,305 after; CCV0: 1,752 and
1,304), so they do not move the bound.

Output 0 and 7.1 rule 1 under CCV *(informative)*. BIP-443's per-output
amount accumulator (`ccv_min_amount[0]`) alone does not replace 7.1 rule 1
(`input_index == 0`): without the input-0 check, two same-state CCV tree
inputs of amount `S` each running `JOIN_0` (or an amount-only `REWRITE_h`
rule 3 raise) of `+S` on an operator leaf would both compute `ns = 2S ==
ccv_min_amount[0]` and merge into one output while erasing `S` of member
claims; two sibling cohorts detached under the same `m_h` could re-merge by
complementary `JOIN`s; a terminal exit (`nh == E_D`) issues no output-0 CCV
check and would compose freely with another tree input; and spending a tree
at `vin[1]` would bypass outpoint-chain followers expecting input 0 (9.7).
Prepending `PROLOGUE_CCV` (`<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY`,
6 bytes) closes all four cases by pinning every CCV transition to input 0,
just as `PROLOGUE` does in FULL and MID; `tools/test_ccv.py`
(`test_two_trees`) checks these negatives. Reference: `tools/layertree_ccv.py` (both
profiles, both numerics), tests in `tools/test_ccv.py`, Go mirror in
`script/ccv.go`.

### 4.7 Policy assumptions

*(informative)* Relay of `0xC2` script-path spends with witnesses of a few
kilobytes and 116-byte leaf elements is assumed to be standard once
BIP-441 activates. The `0xC0` tiers are subject to today's 80-byte
witness item limit, which only MIN's `extra_outs` element can exceed
(8.11, 10.10). Transitions use exogenous fees (section 9.3); a
Pay-to-Anchor (`OP_1 <0x4e73>`) output at any index ≥ 1 (or ≥ K+1 for a
K-payout transition) is compatible with all scripts in this document.

## 5. Data Structures

### 5.1 Tags and constants

| Name | Value |
|---|---|
| `TAG_LEAF` | `"LayerTree/leaf"` |
| `TAG_NODE` | `"LayerTree/node"` |
| `TAG_STATE` | `"LayerTree/state"` |
| `TAG_VOUCHER` | `"LayerTree/voucher"` (vouchers, 7.5: over `tree_id`, the source leaf's body and the claim leaf) |
| `TAG_VOUCHER_H` | `"LayerTree/voucher-hashlock"` (hash-locked vouchers, 7.5.1) |
| `TAG_EXIT` | `"LayerTree/exit"` (the exit authorisation of `EXIT_K^t`, 7.2 rule 7, over `tree_id` and the leaf's body; distinct from the voucher tags so that neither message can serve as the other) |
| `TAG_VOUCHER_M`, `TAG_VOUCHER_HM` | `"LayerTree/voucher-merge-floor"`, `"LayerTree/voucher-merge-floor-hashlock"` (merge vouchers, 7.5.4: over `tree_id`, the source's body and its new amount). `"LayerTree/voucher-merge"` and `"LayerTree/voucher-merge-hashlock"` are retired and MUST NOT be reused: a voucher under them signs the target's level, which 7.5.4 would read as a lower level of the source |
| `TAG_POS` | `"LayerTree/pos"` (sparse profile positions) |
| `TAG_TREE_ID` | `"LayerTree/tree-id"` (the RECOMMENDED `tree_id` derivation, 6.2) |
| `NUMS` | BIP-341 `H`: x = `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, compressed `02 || x` |
| `EMPTY_LEAF_HASH` | 32 zero bytes |
| `LEAF_LEN` | 116 |
| `SEQ_FINAL` | `0xFFFFFFFF` (FULL), `0x7FFFFFFF` (MID, MIN): the `seq` value that makes a leaf non-claimable (5.2, 7.5) |
| `TAG_CHAN_ID`, `TAG_CHAN_UPD`, `TAG_CHAN_SET` | `"LayerTree/chan/id"`, `"LayerTree/chan/update"`, `"LayerTree/chan/settle"` (Appendix C) |

`H_leaf`, `H_node`, `H_state`, `H_voucher`, `H_voucher_h`, `H_voucher_m`,
`H_voucher_hm`, `H_exit`, `H_pos` denote `H_tag` with the
corresponding tag. The 64-byte tagged-hash prefixes are given in
`spec/test-vectors.json` under `tags`.

`body(leaf)` denotes a leaf's serialisation without its `amount` field:
the 108 bytes from `exit_key` to `seq` (5.2), `leaf[8:116]`. It is what
`H_voucher`, `H_voucher_h` and `H_exit` bind in place of the whole leaf,
so that an amount-only increase by `REWRITE_h` rule 3 (7.9), which needs
no owner signature, voids neither a voucher nor an exit authorisation
(7.5, 7.2 rule 7). Under `0xC2` numerics a script takes it with
`108 OP_RIGHT`; under `0xC0` it is the `OP_CAT` of the six field elements
after `amt8`.

### 5.2 Leaf

A leaf is a fixed-length 116-byte record:

| Offset | Length | Field | Encoding |
|---|---|---|---|
| 0 | 8 | `amount` | `le64`, satoshis |
| 8 | 32 | `exit_key` | x-only public key; on exit the leaf is paid to `P2TR(exit_key)` |
| 40 | 32 | `owner_key` | x-only public key authorising `EXIT`, `UPDATE` and vouchers |
| 72 | 32 | `evictor_key` | x-only public key authorising eviction |
| 104 | 4 | `evict_after` | `le32` block height; eviction is valid only in a transaction with `nLockTime ≥ evict_after` |
| 108 | 4 | `nonce` | `le32`, chosen at creation; with `owner_key` it identifies the leaf and, in the sparse profile, defines its position |
| 112 | 4 | `seq` | `le32`, incremented by each `CLAIM` or `SPLIT` against the leaf; MUST NOT wrap |

Requirements:

* `amount` MUST be greater than 0 and less than 2^51. A leaf written by
  `CLAIM`, `CLAIM^h`, `CLAIM^x`, `CLAIM^hx` or `SPLIT`, and the residual
  those transitions leave in the source position, MUST be at least
  `DUST_MIN` (6.2, 7.5 rule 6); the scripts enforce it. Leaves written by
  the operator-signed transitions (`JOIN`, `UPDATE`, `REWRITE_h`) SHOULD
  be at least `DUST_MIN` too, for the reason 7.8 gives.
* `exit_key`, `owner_key` and `evictor_key` MUST each be the x coordinate of
  a point on secp256k1 (i.e. `lift_x` succeeds).
* `evict_after` MUST be less than 500,000,000. A leaf that MUST NOT be
  evictable SHALL set `evictor_key` to a provably unspendable key; `NUMS` is
  RECOMMENDED.
* No two leaves in a tree SHALL share the same `(owner_key, nonce)`. In the
  sparse profile this is structural (both leaves would need the same
  position). In the dense profile creators MUST choose `nonce` so that it
  holds; a uniformly random 32-bit value is RECOMMENDED, and section 10.3
  explains why it matters for vouchers.
* `leaf_hash = H_leaf(leaf_bytes)`; the leaf's node is `(leaf_hash, amount)`.
* A leaf whose `seq` equals `SEQ_FINAL` for the tree's tier is
  **non-claimable**: `CLAIM` (7.5) and `SPLIT` (7.5.2) compute `seq + 1`
  and fail when the result does not fit in four bytes, which is the case
  exactly for `SEQ_FINAL`. Creators MUST set `seq = SEQ_FINAL` on any
  leaf whose `amount` is not the owner's alone (channel leaves, Appendix
  C.6.5) and MAY set it on any other leaf. The same marker keeps the
  owner's signature on every change to the leaf under `REWRITE_h`: the
  amount-only exemption of 7.9 rule 3 does not reach a leaf whose `seq`
  is `SEQ_FINAL`. `SEQ_FINAL` differs between tiers because MID
  interprets `0xFFFFFFFF` as a negative `CScriptNum` whose successor still
  fits; the reference tests check both values in both tiers.
* `evict_after` is a *deferral* of the evictor's right, not a guarantee to
  the evictor. A leaf that must be force-closable by its evictor at any time
  (a routing channel leaf, Appendix C.6.4) SHALL set `evict_after = 0`.

*(informative)* `exit_key` is deliberately distinct from `owner_key`, so a
hot key can authorise while funds land on a cold key, and so that a channel
leaf (section 9.8, Appendix C) can name its funding output key.

### 5.3 Nodes

The **empty leaf** is the node `E_0 = (EMPTY_LEAF_HASH, 0)`.

The **branch hash** of a left node `L = (lh, ls)` and a right node
`R = (rh, rs)` is

```
H_node(lh || enc64(ls) || rh || enc64(rs))
```

and the parent node is `(H_node(...), ls + rs)`. (`enc64` rather than
`le64` costs one byte per sum and removes the need for any truncation
opcode when a script pads a computed sum; see section 4.5.) The sum of a branch is
*defined* as the sum of its children's sums; it is never an independent
input. Verifiers MUST recompute it.

The **empty node of height h**, `E_h`, is the parent of two copies of
`E_{h-1}`. `E_h` for `0 ≤ h ≤ 32` are listed in the test vectors.

### 5.4 Tree and positions

A LayerTree of **depth D** is a complete binary tree with `2^D` leaf
positions numbered `0 .. 2^D − 1`. The node at height `h` and index `i`
covers positions `[i·2^h, (i+1)·2^h)`. Unoccupied positions hold `E_0`.
`D` is fixed at tree creation (section 6.2). A tree has one of two
**profiles**, also fixed at creation. Dense is the default: implementations
MUST support it, and SHOULD use it unless the deployment needs
key-addressed positions. Sparse is OPTIONAL.

* **Dense (`D`)**: the operator assigns positions. Subtrees of new leaves
  may be grafted at any height (`JOIN_h`) and swept as aligned subtrees
  (`EVICT_SUBTREE_h`). Implementations SHOULD support `D` in the range 8
  to 24.
* **Sparse (`S`)**: a leaf's position is derived from the leaf:

  ```
  pos(leaf) = int_le( H_pos( leaf.owner_key || le32(leaf.nonce) ) ) mod 2^D
  ```

  where `int_le` reads the 32-byte hash as a little-endian integer, so the
  direction bit at level `k` is bit `k` of the hash. Only single-leaf joins
  exist (`JOIN_0`), the root is history-independent (a function of the leaf
  set alone), and non-inclusion of `(owner_key, nonce)` is proven by an
  inclusion proof of `E_0` at its position. A position collision on join is
  detected by that proof and resolved by choosing another `nonce`.
  Implementations that support the sparse profile SHOULD support `D` in
  the range 32 to 64; `D = 256` (the full MS-SMT) is valid but costs
  about 35 kB of script per exit (section 11). The profile buys
  key-addressed positions, a history-independent root and structural
  uniqueness of leaves, at about 1.8 times the dense per-exit cost at `D = 32` (1.7 to 2.8 times
  over `D = 32` to `64`, section 11)
  (`design/tree-comparison.md` has the measured comparison).

The **root** is the node at height `D`, index 0. Its sum is the **total**.

### 5.5 Sibling paths

The sibling path of the node at `(h, i)` is the sequence of `D − h` pairs
`(dir_k, sib_k)` for `k = h .. D−1`, where `sib_k` is the node at
`(k, (i >> (k−h)) XOR 1)` and `dir_k = (i >> (k−h)) AND 1`, i.e. `dir_k = 1`
iff the node on the path is the *right* child at level `k`.

`fold(node, path)` recomputes the root:

```
for (dir, sib) in path (bottom up):
    node = dir ? parent(sib, node) : parent(node, sib)
return node
```

In witnesses of the **dense** profile, each level is supplied as two
elements: `dir` (the empty string for 0, `0x01` for 1, per BIP-342
`MINIMALIF`) and `sc = sib.hash || enc64(sib.sum)` (41 bytes). In the **sparse** profile
only `sc` is supplied, and `sc` MAY be the empty string when the sibling is
the empty node `E_k` of that level (a *compressed* proof); the script derives
`dir` from the leaf and computes `E_k` itself. A non-empty `sc` that is not
exactly 41 bytes MUST be rejected (the scripts enforce this). A compressed
proof for a tree of `N` leaves has about `log2 N` non-empty siblings.

*(informative)* The MS-SMT BIP compresses proofs with a bitmap of empty
levels followed by only the non-empty nodes. That is the RECOMMENDED
**off-chain** wire format between operator and participants (a `ceil(D/8)`
byte bitmap plus `41·(non-empty)` bytes). **On-chain** the empty-element
form is cheaper: with a bitmap each level must extract a bit and
conditionally roll a witness element, which the reference implementation
measured at 276 bytes more script at `D = 32` and 564 more at `D = 64`,
against a saving of `D − ceil(D/8)` witness bytes. Both encodings are
implemented in `tools/layertree_scripts.py` (`COMPRESSION`); the bitmap
variant exists only to make the comparison measurable.

### 5.6 Root binding

The 32-byte value bound into the tree output is `root_hash` only. The total
is NOT committed separately: it is enforced to equal the tree output's amount
at every transition (section 7.1, rule 5), so `total == amount` is an
invariant of any tree output that was created by a valid transition.

## 6. The Tree Output

### 6.1 State key

For a root hash `r`, the **state tweak** is `t = int(H_state(r))`. If
`t = 0` or `t ≥ n` the state is invalid; off-chain implementations MUST
reject such a root when constructing or validating a tree state (probability
below 2^-127; a colliding root can be avoided by changing any leaf's `seq`
or `nonce`).

The **state key** is `P = NUMS + t·G`, and the tree output's BIP-341
*internal key* is `x(P)`. Because nobody knows the discrete logarithm of
`NUMS`, the key path is unspendable: every spend of a tree output is a
script-path spend through one of the transition scripts.

*(informative)* At the unreachable scalar boundaries `t = 0` and `t ≥ n`,
the tiers' on-chain primitives differ slightly: FULL's `OP_EC_POINT_MUL`
reduces scalars modulo `n` (`t = 0` produces the point at infinity, which
fails `OP_EC_POINT_X_COORD`), MID and MIN's `OP_TWEAKADD` rejects `t ≥ n`
and leaves `NUMS` unchanged at `t = 0`, and CCV uses BIP-443's untagged
`sha256(NUMS || r)` tweak (6.3), which rejects scalars `≥ n`. Rejecting
`t = 0` and `t ≥ n` off-chain keeps every tier inside the common domain
`1 ≤ t < n`.

### 6.2 Taptree

A tree's **taptree** contains one tapleaf (version `0xC2`) per supported
transition script, built as specified in section 8 from the tree's
parameters:

* the profile (dense or sparse);
* `D`, the depth;
* `OPERATOR_KEY`, a 32-byte x-only key;
* `DUST_MIN`, the smallest amount a carve may write into a leaf or leave
  in its source (7.5 rule 6), a constant of the `CLAIM` and `SPLIT`
  scripts and never a witness element. It MUST be greater than 0. The
  RECOMMENDED value is 330 sat, the P2TR dust threshold under Bitcoin
  Core's default policy (3,000 sat/kvB over the 110 bytes of a P2TR
  output and the input that spends it): every transition that removes a
  leaf pays it to exactly one P2TR output, and a transaction that pays a
  fee and carries an output below the threshold is one no default node
  relays (7.8). Operators who size cohorts by 11.2 MAY set it higher.
* the set of supported `JOIN` heights (dense) and `EXIT_K` sizes;
* optionally `RECLAIM_KEY`, a 32-byte x-only key of the operator's,
  distinct from `OPERATOR_KEY`. A tree that names it carries `RECLAIM_1`
  (7.11) and compiles every `REWRITE_h` it carries in the reclaim form of
  7.9 rule 8; a leaf whose `evictor_key` equals it is **reclaimable**.
  A tree that names none has no reclaimable leaves and none of these
  scripts;
* `tree_id`, a 32-byte value that every voucher against the tree binds
  (7.5) and that the `CLAIM` scripts carry as a constant (8.6), never as
  a witness element. It MUST be unique per lineage: no two trees share it
  unless one was created from the other by `DETACH_h` (7.10), and a tree
  created by `DETACH_h` MUST inherit its parent's `tree_id`. The
  RECOMMENDED value is `H_tag("LayerTree/tree-id", txid || le32(vout))`
  over the outpoint spent by input 0 of the creation transaction (`txid`
  in internal byte order), which is known before the transaction is built
  and can be spent only once, so it is unique by construction and cannot
  equal any `m`, TapBranch or TapLeaf hash. The tree output's own
  outpoint cannot serve: `m` depends on `tree_id` and the output's
  scriptPubKey on `m`. Inheritance across a detach is safe because a
  detach moves each leaf into exactly one of the two outputs, so a
  voucher's source leaf exists in one tree of the lineage only.

A conforming taptree MUST contain `EXIT_1`. It SHOULD contain at least one
`JOIN_h` (`JOIN_0` in the sparse profile), and MAY contain `UPDATE`, `CLAIM`
and further variants (section 7.6). The parameters and the chosen variants
together are the tree's **option set**; it is fixed at creation and, through
`DETACH_h` (7.10 rule 3), it is the option set of every tree in the
lineage, compiled at each tree's depth. Scripts MUST NOT reference the
taptree's own Merkle root; the scripts receive it from the witness and
verify it (section 6.4), which avoids the circular dependency.

The Merkle root of the taptree, `m`, is the **tree identifier**. Two tree
outputs with the same `m` follow identical rules and differ only in state.
`m` names a rule set rather than a tree: two trees created with the same
parameters share it. Because `tree_id` is a constant of `CLAIM`, two trees
that carry a `CLAIM` script and differ in `tree_id` have different `m` as
well, but what binds a voucher to one tree is `tree_id`, not `m` (10.3).

### 6.3 scriptPubKey

```
TREE_SPK(r, m) = P2TR( x( lift_x(x(NUMS + H_state(r)·G)) + H_TapTweak(x(P) || m)·G ) )
```

i.e. the ordinary BIP-341 output key for internal key `x(P)` and Merkle root
`m`. A **tree output** for state `r` is any output with scriptPubKey
`TREE_SPK(r, m)` and amount equal to the root's sum.

For a CCV-tier tree (section 4.6) the state key is instead the BIP-443
data tweak of `NUMS` by the root hash,

```
TREE_SPK_CCV(r, m) = P2TR( x( lift_x( x(NUMS + sha256(NUMS || r)·G) ) + H_TapTweak(x(P) || m)·G ) )
```

i.e. the output key a `CHECKCONTRACTVERIFY` call with pk = empty (NUMS),
data = `r` and taptree = `m` verifies. The data tweak is an untagged
`sha256(pk || data)` (BIP-443), not `H_state`, so a CCV tree and a FULL
tree with the same root have different scriptPubKeys: the tier is a
tree-creation parameter like the profile and the depth, and the two
encodings MUST NOT be mixed within one tree.

### 6.4 Verifying the current state in script

A transition script receives `r` and `m` in its witness and MUST verify

```
TREE_SPK(r, m) == scriptPubKey of the input being spent
```

using `OP_TX` (`SEL_IN_SPK`, section 8.1). This binds both the claimed root
and the claimed taptree. Binding `m` is security critical: if a spender
could substitute `m'`, the recreated tree output would be governed by scripts
of the spender's choosing (section 10.4).

### 6.5 Creation

A tree is created by any transaction paying `TREE_SPK(r_0, m)` with amount
equal to the sum of `r_0`. `r_0` MAY be the empty root `E_D` (amount 0 is
not a valid output, so in practice the operator seeds the tree with at least
one leaf of its own) or a root over an initial set of leaves whose owners
have verified their inclusion before funding (section 9.2). The outpoint
spent by the transaction's input 0 is what the RECOMMENDED `tree_id`
(6.2) is derived from, so the creator fixes that input before compiling
the scripts.

## 7. Transitions

A **transition** is a script-path spend of a tree output. Each transition
script implements one of the transition types below. This section specifies
the rules each type enforces; section 8 gives scripts that enforce exactly
these rules.

### 7.1 Common rules

For every transition the spending transaction `tx` MUST satisfy:

1. **Position.** The tree output is spent by input 0 of `tx`.
2. **Recreation.** Output 0 of `tx` has scriptPubKey `TREE_SPK(r', m)`,
   where `r'` is the root after the transition and `m` is the taptree root
   verified against the input (section 6.4).
3. **Old-state proof.** The witness demonstrates, by `fold`, that the
   pre-transition node(s) it names are in the tree with root `r` and that
   `fold` yields sum `S` equal to the amount of input 0.
4. **New root.** `r'` is `fold` of the post-transition node(s) over the same
   sibling path(s).
5. **Conservation.** The amount of output 0 equals the sum produced by
   `fold` for `r'`.
6. **Payouts.** Where the transition type specifies payouts, output `1..K`
   have the required scriptPubKey and amount.
7. **Freedom elsewhere.** Inputs `1..` and outputs `K+1..` are unconstrained.

Rule 5 together with rule 3 means the tree output's amount always equals the
recomputed total: value can leave the tree output only through a payout
output (`EXIT`) or a cooperative decrease (`UPDATE`), and can enter only by
being added to output 0 by the spender's other inputs (`JOIN`, `UPDATE`).

*(informative)* Rule 1 ensures two tree outputs cannot be spent by the same
transaction, which would otherwise let both claim output 0. Merging trees is
out of scope.

### 7.2 EXIT

`EXIT` removes one leaf and pays it out.

Witness inputs: sibling path of the leaf position (`D` levels), `leaf`,
`sig`, `is_evict`, `r`, `m`.

Rules:

1. The old node is `(H_leaf(leaf), leaf.amount)`; the new node is `E_0`.
2. Output 1 MUST have scriptPubKey `P2TR(leaf.exit_key)`.
3. If `is_evict` is false (owner exit):
   * `sig` MUST be a valid BIP-340 signature over the BIP-341 signature hash
     of `tx` for input 0 by `leaf.owner_key`, with a hash type that commits
     to all outputs (`SIGHASH_DEFAULT` or `SIGHASH_ALL`, with or without
     `ANYONECANPAY`). This hash-type restriction is an off-chain signer
     obligation, not checked in script (the scripts run `OP_CHECKSIGVERIFY`
     without inspecting signature length or byte 65, 10.7): the covenant
     fixes output 1's script but only bounds
     its amount, so a signature that does not cover outputs would let a
     relayer divert the difference to fees;
   * output 1's amount MUST be less than or equal to `leaf.amount`. The
     difference, if any, is available to the transaction as fee or for other
     outputs; the owner consented to it by signing.
4. If `is_evict` is true (eviction):
   * `sig` MUST be a valid signature over `tx` by `leaf.evictor_key`, with
     the same hash-type requirement;
   * `tx.nLockTime` MUST be at least `leaf.evict_after` and the tree input's
     `nSequence` MUST enable lock-time (`OP_CHECKLOCKTIMEVERIFY` semantics);
   * output 1's amount MUST equal `leaf.amount`.
5. The recomputed total `S` equals input 0's amount, and output 0's amount
   equals `S − leaf.amount` (this follows from `fold` of `E_0`).
6. **Exact-payout variant `EXIT_K^=`.** A tree MAY be created with `EXIT_K`
   scripts in which rule 3's inequality is replaced by equality, so that
   output `i`'s amount MUST equal `leaf.amount` for owner exits as well as
   evictions and all fees are exogenous. The variant is a tree-creation
   parameter; it changes the scripts and therefore `m`, so any party can
   tell from the tree identifier which rule applies. MID and MIN trees are
   always exact (4.5). A tree that hosts channel leaves SHOULD use the
   exact variant (Appendix C.6.1). The reference generator exposes it as
   `exit_script(…, exact=True)`; it is four bytes shorter than `EXIT_K`.
7. **Tower-delegable variant `EXIT_K^t`.** A tree MAY be created with
   `EXIT_K` scripts in which the owner branch of rule 3 checks, with
   `OP_CHECKSIGFROMSTACK`, a BIP-340 signature by `leaf.owner_key` over

   ```
   H_exit( tree_id || body(leaf) )
   ```

   in place of the signature over `tx`. `tree_id` is the tree's creation
   parameter of 6.2, a constant of the script as in `CLAIM`; `body(leaf)`
   is the leaf without its `amount` (5.1), so the authorisation binds the
   leaf's keys, lease, `nonce` and `seq` and not its balance: an
   amount-only increase by `REWRITE_h` rule 3 (7.9), which the operator
   writes without the owner, leaves it valid, and the exit then pays the
   leaf's current amount, while any other change, `seq` included, voids
   it. `H_exit` uses `TAG_EXIT` (5.1), a tag of its own, so that an exit
   authorisation can never be redeemed as a voucher nor a voucher spent
   as an exit. The variant is exact-payout only: output `i`'s amount MUST equal
   `leaf.amount` for owner exits as well as evictions, since no
   transaction signature exists by which the owner could consent to a
   shortfall (the fee-from-payout option of rule 3 is unavailable; fees
   are exogenous). The evict branch (rule 4) is unchanged. In `EXIT_K`
   each owner step carries its own authorisation, and anyone holding
   `K` of them MAY assemble the transaction. Everything else the
   predicate already fixes (the leaf proven against the root, output 0
   under the new root, output `i` as `P2TR(leaf.exit_key)` of exactly
   `leaf.amount`), which is why the signature need not cover the
   transaction. The variant is a tree-creation parameter that replaces
   `EXIT_K` (so it implies `EXIT_K^=`); it changes `m`, and a `DETACH_h`
   child keeps it (7.10 rule 3). `tree_id` is inherited by a detached
   child (6.2), so an authorisation stays valid there, which is intended.
   MIN cannot carry it (no `OP_CHECKSIGFROMSTACK`, 4.5). The reference
   generator exposes it as `exit_script(…, tower=True, tree_id=…)`; it
   is 110 bytes longer than `EXIT_K^=` per step under `0xC2` numerics and
   121 under `0xC0` (8.3, 11).

   Consequences, which hold for whoever holds an authorisation:

   * A published authorisation is a **bearer exit right** on the leaf
     until the leaf changes in any field but its amount. It names no
     transaction, so once an exit
     built on it is outbid (10.5), its holder, or anyone who saw it in
     the exit's witness, can rebuild the exit against the next root. An
     owner who stays in the tree after an outbid exit MUST void the
     authorisation by changing the leaf: an `UPDATE`, or a `SPLIT` of the
     whole balance into a leaf that differs from the old one, with a
     fresh `nonce` (9.4 describes the same move for a lease). A `SPLIT`
     into a byte-identical leaf voids nothing: the source position
     becomes `E_0`, so no `seq` advances, and the authorisation binds the
     leaf bytes. A `SEQ_FINAL` leaf cannot `SPLIT` (7.5 rule 2) and
     `UPDATE` needs the operator, so a channel-leaf owner's only
     unilateral remedy is to exit.
     The harm a stale authorisation can do is bounded, since the exit
     pays `P2TR(leaf.exit_key)` in full: a forced exit of the owner's own
     funds at a time of the holder's choosing and at the holder's fee,
     which still ends a lease or a channel leaf the owner wanted to keep.
   * An identical leaf grafted again later would revive an old
     authorisation, so 9.2 forbids re-joining with an `(owner_key,
     nonce, seq)` the lineage has held before.
   * `REWRITE_h`'s amount-only exemption (7.9 rule 3) changes a plain
     leaf without its owner's signature, and the authorisation survives
     it, since the message leaves the amount out: the tower exits the
     leaf for its raised amount with nothing from the owner (9.7). The
     operator therefore cannot void an authorisation; only the owner
     can, by a change it signs.
   * A cooperative exit (9.3) becomes one message: an operator holding
     the authorisation folds the leaf's exit into any later `EXIT_K^t`
     it builds, as one of its `K` steps, with nothing further from the
     owner.

### 7.3 JOIN

`JOIN_h` grafts a subtree of height `h` into an empty position. `h = 0`
inserts a single leaf. The sparse profile supports `h = 0` only, and its
witness carries the full new leaf (so that the script can derive the
position) instead of `(new_hash, new_sum)`. **`JOINK_K`** applies `K`
single-leaf joins in sequence under one operator signature, exactly as
`EXIT_K` sequences exits (section 7.6); it is the batching primitive of the
sparse profile, whose derived positions cannot be grafted as a subtree.

Witness inputs (dense): sibling path of the node at height `h` (`D − h`
levels), `new_hash` (32 bytes), `new_sum` (8 bytes `le64`), `sig`, `r`,
`m`. Witness inputs (sparse): compressed sibling path (`D` levels),
`new_leaf`, `sig`, `r`, `m`; the old node is `E_0` at `pos(new_leaf)`.

Rules:

1. The old node is `E_h`; the new node is `(new_hash, new_sum)`.
2. `sig` MUST be a valid signature over `tx` by `OPERATOR_KEY`.
3. Output 0's amount equals `S + new_sum`. The additional value MUST be
   supplied by other inputs (or the transaction is invalid by ordinary
   consensus rules).
4. No requirement is placed on the *contents* of the grafted subtree. Each
   prospective member MUST verify their own leaf's inclusion under
   `new_hash` and the subtree's internal sum consistency along their path
   before contributing funds (section 9.2). Section 10.2 explains why this is
   sufficient.

### 7.4 UPDATE

`UPDATE` replaces one leaf with another at the same position, with the
consent of the leaf's owner and the operator.

Witness inputs: sibling path (`D` levels), `old_leaf`, `new_leaf`,
`owner_sig`, `operator_sig`, `r`, `m`.

Rules:

1. Old node `(H_leaf(old_leaf), old_leaf.amount)`; new node
   `(H_leaf(new_leaf), new_leaf.amount)`.
2. `owner_sig` MUST be valid over `tx` by `old_leaf.owner_key`;
   `operator_sig` MUST be valid over `tx` by `OPERATOR_KEY`.
3. Output 0's amount equals `S − old_leaf.amount + new_leaf.amount`. Any
   decrease is free for the transaction to spend (both signers see where it
   goes); any increase MUST be funded by other inputs.
4. `new_leaf` MAY change any field, including `owner_key` (ownership
   transfer), `evict_after` (lease renewal) and `exit_key`. In the sparse
   profile `pos(new_leaf)` MUST equal `pos(old_leaf)` (the script compares
   the two derived position hashes), so `owner_key` and `nonce` are in
   practice fixed; ownership transfer is done by `EXIT`+`JOIN` or `CLAIM`.
5. **Exit-consent variant `UPDATE^x`.** A tree MAY be created with an
   `UPDATE^x` script in place of `UPDATE`. `UPDATE^x` takes one further
   witness input, `exit_sig`, directly above `operator_sig`, which MUST be a
   valid BIP-340 signature over `tx` by `old_leaf.exit_key`, with the same
   hash-type requirement as 7.2 rule 3. Rules 1 to 4 continue to apply, so
   `UPDATE^x` requires three signatures where `UPDATE` requires two. The
   variant is a tree-creation parameter; it changes the scripts and
   therefore `m`, so any party can tell from the tree identifier which rule
   applies. A tree that hosts leaves whose `exit_key` is a key shared with a
   counterparty, in particular channel leaves, SHOULD use it: without it the
   owner and the operator can together splice such a leaf down and strand
   the counterparty's balance (Appendix C.6.6). The reference generators
   expose it as `update_script(…, exit_consent=True)`. It costs 7 bytes over
   `UPDATE` in the FULL tier (one `OP_PICK`, one `OP_SUBSTR` of the
   `exit_key` field and one `OP_CHECKSIGVERIFY`) and 4 bytes in MID, where
   the exit key already arrives as its own witness element; the witness
   grows by the 64-byte signature in both tiers.

### 7.5 CLAIM

`CLAIM` executes a **voucher**: an off-chain, owner-signed instruction to
carve a new leaf out of an existing leaf's balance. It requires neither the
owner's nor the operator's participation at redemption time and is
single-use by construction.

Voucher: `voucher_sig` is a BIP-340 signature by `source_leaf.owner_key`
over

```
H_voucher( tree_id || body(source_leaf) || claim_leaf )
```

where `tree_id` is the tree's creation parameter of 6.2, a constant of
the script and not a witness element, and `body(source_leaf)` is the
source leaf without its `amount` field (5.1). The voucher binds the
source's keys, lease, `nonce` and `seq`, and the claim leaf in full. It
does not bind the source's amount, so that an amount-only increase by
`REWRITE_h` rule 3 (7.9), which the operator can write without the owner,
cannot void an outstanding voucher: rule 2 checks the claim against the
amount the leaf carries at redemption, and `seq`, which every carve
advances, keeps the voucher single-use.

Witness inputs: sibling path of the *claim* position (`D` levels), sibling
path of the *source* position (`D` levels), `source_leaf`, `claim_leaf`,
`voucher_sig`, `r`, `m`.

Rules:

1. `voucher_sig` MUST verify (via `OP_CHECKSIGFROMSTACK`) under
   `source_leaf.owner_key` over the message above, with the script's own
   `tree_id`.
2. **Step 1** (source): old node `(H_leaf(source_leaf), source_leaf.amount)`;
   new node is the leaf `source_leaf'` identical to `source_leaf` except
   `amount' = source_leaf.amount − claim_leaf.amount` (MUST NOT underflow)
   and `seq' = source_leaf.seq + 1` (the script fails if `seq'` does not
   fit in 4 bytes, so a source leaf with `seq = SEQ_FINAL` can never be
   claimed; section 5.2); if `amount' = 0` the new node is `E_0` instead
   (the position becomes empty). In the sparse profile the source position is
   `pos(source_leaf)` and the claim position is `pos(claim_leaf)`. `fold` over the source path MUST yield
   `(r, S)` with `S` equal to input 0's amount; call the folded new root
   `(r_1, S_1)`.
3. **Step 2** (claim): old node `E_0`; new node
   `(H_leaf(claim_leaf), claim_leaf.amount)`. `fold` over the claim path MUST
   yield `(r_1, S_1)`; the folded new root `(r', S')` defines output 0.
4. `S' = S_1 = S`: a `CLAIM` conserves the total. Output 0's amount equals
   `S`.
5. `claim_leaf.evictor_key` MUST equal `source_leaf.evictor_key`, and
   `claim_leaf.evict_after` MUST be no later than
   `source_leaf.evict_after`: nothing carved out of a leaf is harder to
   evict than the leaf itself.
6. `claim_leaf.amount` MUST be at least `DUST_MIN` (6.2), and the
   residual `amount'` of step 1 MUST be either 0 (the position becomes
   `E_0`) or at least `DUST_MIN`.

*(informative)* Rule 5 makes eviction a property of a balance rather than
of one leaf. Without it an owner facing eviction could move its balance
into a fresh leaf with a `NUMS` evictor or a far lease, and any member
could plant a `NUMS` leaf in an empty position of a cohort
and block `EVICT_SUBTREE_h` (7.7) on that cohort for good. The rule is
per balance, not per tree: a leaf the operator admitted as non-evictable
can still carve leaves of the same terms into any empty position, which
10.8 addresses. The check is two field comparisons (8.6); under `0xC0`
numerics the claim leaf's lease arrives as a witness number and is
`NONNEG`-checked before the compare, since a negative `CScriptNum` would
pass it against any source lease and plant a leaf no `OP_CHECKLOCKTIMEVERIFY`
can ever accept (10.6). The Lean model
carries the rule as two hypotheses of `Claim` (`claim_evictable`,
`formal/README.md`).

*(informative)* Rule 6 keeps every leaf a carve writes removable by a
standard transaction. A leaf below the dust threshold can leave the tree
only through a payout output below it, which default policy relays only
in a zero-fee package whose child spends that output, and only the
leaf's owner can sign that child; so a sub-dust leaf would block
`EVICT_SUBTREE_h` on its cohort and `JOIN_h` over every subtree that
contains it for the life of the tree, at a cost to the planter of one
`SPLIT` and one satoshi. The residual case covers the member who splits
all but a satoshi of its own leaf and leaves the rest behind in its
cohort. The floor costs 15 bytes under `0xC2` and 14 under `0xC0` (8.6).
`JOIN`, `UPDATE` and `REWRITE_h` carry no such rule, since the operator
signs each of them and would be squatting its own tree (7.8). The Lean
model states the rule as `Reachable.dust` (`formal/README.md`).

*(informative)* Replay is prevented by step 1 changing the source leaf:
once redeemed, the source position holds `source_leaf'`, whose `seq` has
advanced, so its body differs from `source_leaf`'s and the signed message
no longer verifies against the tree there. Two bookkeeping rules carry
the rest of the argument, and neither is enforced by covenant. The first
is 5.2's rule that no two leaves share `(owner_key, nonce)`, which the
dense profile does not check on chain: the voucher binds the source
leaf's body by content, not position, so two leaves with the same body
would let one voucher be redeemed against each (it is the hypothesis the
Lean model's non-replay theorem takes, `formal/README.md`; in the sparse
profile it holds structurally). The second is 9.6's rule that a source
leaf's `seq` only ever advances: every carve increments it, so no later
state of the leaf has the body a redeemed voucher was signed over, and an
`UPDATE` or `REWRITE_h` that wound it back, which the scripts do not
forbid, would revive them. A change to the amount alone, up or down,
neither voids nor revives anything: every outstanding voucher stays
redeemable against whatever the leaf then holds, which is why 9.6 has an
issuer keep its outstanding sum within the amount rather than rebuild
after a decrease. One case a top-up can trip is rule 6: a voucher for the
whole balance against a leaf topped up by less than `DUST_MIN` leaves a
sub-dust residual and is blocked, not voided, until the residual reaches
the floor or the issuer reissues (`voucher_survives_topup` in the Lean
model states the proviso). One voucher is replayable and harmless: a
self-voucher whose `claim_leaf` equals `source_leaf` for the whole amount
drains the source position and may place the identical leaf back into
it, which leaves the tree unchanged and moves no value
(`self_voucher_fixed` in the Lean model). Honouring a voucher by other
means (for example a `JOIN` of the same `claim_leaf` elsewhere) does
*not* invalidate it; issuers MUST track outstanding vouchers as
liabilities until the source leaf's `seq` has advanced past them
(section 9.6). The voucher binds `tree_id` rather than `m` because `m`
names a rule set that two trees can share, so a voucher over `m` could be
redeemed in both against identical source-leaf bytes (10.3); binding
`tree_id` also lets a voucher survive a `DETACH_h`, which preserves it
(7.10).

#### 7.5.1 CLAIM^h (hash-locked voucher)

`CLAIM^h` is `CLAIM` whose voucher additionally commits to a **payment
hash**, and whose redemption requires the preimage. It is a tree-creation
parameter: a taptree MAY include `CLAIM`, `CLAIM^h`, both or neither, and
the choice is visible in `m`.

Voucher: `voucher_sig` is a BIP-340 signature by `source_leaf.owner_key`
over

```
H_voucher_h( tree_id || body(source_leaf) || claim_leaf || payment_hash )
```

where `payment_hash` is 32 bytes and `body(source_leaf)` is the source
leaf without its `amount`, as in 7.5. The tag differs from `TAG_VOUCHER`, so a
plain voucher and a hash-locked voucher are disjoint instruments: neither
can be redeemed by the other's script whatever the payload.

Witness inputs: as `CLAIM`, with a 32-byte `preimage` inserted between
`voucher_sig` and `r`.

Rules: as 7.5, with rule 1 replaced by

1. `preimage` MUST be exactly 32 bytes, and `voucher_sig` MUST verify (via
   `OP_CHECKSIGFROMSTACK`) under `source_leaf.owner_key` over
   `H_voucher_h( tree_id || body(source_leaf) || claim_leaf || SHA256(preimage) )`.

Rules 2 to 6 of 7.5 are unchanged, so `CLAIM^h` conserves the total, is
single-use, keeps the carve rule and the dust floor and empties a drained
source position exactly as `CLAIM` does.

*(informative)* The script does not compare a witness-supplied payment hash
against the preimage. It computes `SHA256(preimage)` and feeds the result
into the signed message, so a wrong preimage produces a different message
and fails as an invalid signature. This costs one `OP_SHA256` and removes
an equality check and 32 witness bytes. The 32-byte length requirement is
not needed for soundness; it bounds the hashed input and matches BOLT-3
payment preimages, so the same hash can be shared with a channel-leaf HTLC
(Appendix C.4) or with a Lightning invoice.

There is **no on-chain expiry**. Bitcoin script can require that a spend not
happen before a height, not that it happen before one, and the value backing
a voucher never leaves the source leaf, so there is nothing to refund. An
issuer who wants an outstanding voucher, plain or hash-locked, to become
void MUST advance the source leaf's `seq`, which any `CLAIM` or `SPLIT` on
that leaf does, as does an `UPDATE` that raises it. Deadlines in a swap
therefore live in the other leg: the Lightning HTLC's `cltv_expiry` or the
channel-leaf HTLC of Appendix C.4.1.
Section 9.6.1 states the resulting protocol requirements and 10.3 the
residual risks.

#### 7.5.2 SPLIT (owner-authorised carve)

`SPLIT` carves a new leaf out of an existing one on the authority of the
source leaf's **owner**, signing the spending transaction, rather than on
the authority of a voucher. Like `CLAIM^h` it is a tree-creation parameter:
a taptree MAY include any combination of `CLAIM`, `CLAIM^h` and `SPLIT`,
and the choice is visible in `m`.

Witness inputs: as `CLAIM`, with `owner_sig` in place of `voucher_sig`.

Rules: as 7.5, with rule 1 replaced by

1. `owner_sig` MUST be a valid BIP-340 signature under
   `source_leaf.owner_key` over the spending transaction, and MUST commit
   to all outputs (10.7).

Rules 2 to 6 of 7.5 are unchanged: the source leaf's amount falls by the
new leaf's amount, its `seq` advances by one, a drained source position
becomes `E_0`, the new leaf is placed at a position proven empty *after*
the source step, the total is conserved, the new leaf keeps the
source's `evictor_key` and a lease no later than the source's, and
neither the new leaf nor a non-zero residual is below `DUST_MIN`.

*(informative)* `SPLIT` is `CLAIM` with the authorisation swapped, and the
spec states it that way rather than restating the steps because the
implementations share one body. Three consequences follow.

It is not a deferred instrument. A voucher is redeemable later by whoever
holds it, without the issuer; a `SPLIT` is signed against one transaction
and is worthless outside it. The credit risk of 9.6 and the issuer's
bookkeeping obligations therefore do not arise. This is the right shape
when the sender is the party broadcasting and paying the fee, which is the
common case for a member paying a member.

A partial `SPLIT` (`claim_leaf.amount < source_leaf.amount`) advances the
residual source leaf's `seq` by one even though there is no voucher to
retire, so a partial `SPLIT` down and a later top-up cannot restore the
source leaf's old `seq`. By contrast, a full-drain `SPLIT`
(`claim_leaf.amount == source_leaf.amount`) empties the source position to
`E_0` in step 1 and writes `claim_leaf` in step 2 with whatever `nonce` and
`seq` the owner signs, with no operator signature: an owner who full-drains
into a leaf carrying the same `(owner_key, nonce)` and a lower `seq` resets
its own `seq` and revives vouchers or exit authorisations signed for that
body (7.2 rule 7, 9.6, 10.3).

It needs no `OP_CHECKSIGFROMSTACK`. `CLAIM` is excluded from the MIN tier
only because that opcode is unavailable there (4.5); `SPLIT` is not, and
is the first member-to-member transition MIN supports (8.6.2). It costs
6,683 bytes of script at `D = 16`, about 1.8 times `EXIT_1`: the two fold
passes are MID's, and the sighash reconstruction is paid once.

`owner_sig` is the only thing that binds the new leaf to its recipient: the
covenant forces output 0 to commit to *some* new leaf of the right amount,
and only a signature over that output says which. Rule 1's coverage
requirement is therefore what stops a relayer rewriting the recipient
(10.7).

#### 7.5.3 CLAIM^x (exit-key consent)

`CLAIM^x` is `CLAIM` whose redemption additionally requires the consent of
the source leaf's `exit_key`, exactly as `UPDATE^x` (7.4 rule 5) adds that
consent to `UPDATE`. `CLAIM^hx` is the same addition to `CLAIM^h`. Both
are tree-creation parameters: a taptree MAY include any combination of
`CLAIM`, `CLAIM^h`, `CLAIM^x` and `CLAIM^hx`, and the choice is visible in
`m`.

Witness inputs: as `CLAIM` (or `CLAIM^h`), with one further element
`exit_sig` directly below `r`, that is, above `voucher_sig` and, in the
hash-locked form, above `preimage`.

Rules: as 7.5 (or 7.5.1), plus

7. `exit_sig` MUST be a valid BIP-340 signature over `tx` by
   `source_leaf.exit_key`, with the same hash-type requirement as 7.2
   rule 3.

Rules 1 to 6 are unchanged, so `CLAIM^x` conserves the total, is
single-use, advances `seq`, keeps the carve rule and the dust floor and
empties a drained source position exactly as `CLAIM` does; the voucher
is still required, and a transaction signature by the source owner does
not stand in for it.

*(informative)* The variant exists for the **dedicated credit leaf** of
10.3: a source leaf the issuer owns (`owner_key`) whose `exit_key` is the
recipient's. Every voucher against such a leaf pays the same recipient,
so the recipient's own redemptions carry `exit_sig` at no cost, and the
issuer cannot carve the leaf at all, not even with a voucher it signs to
itself, because it does not hold the exit key. With `UPDATE^x` and
`EXIT^=` in the same taptree, `REWRITE_h^x` in place of `REWRITE_h` or
no `REWRITE_h` at all (7.9 rule 7), and a finite lease with the operator
as evictor rather than a `NUMS` evictor (10.3: eviction pays the whole
balance to the recipient's key, while a `NUMS` evictor turns every
voucher against the leaf into a leaf no cohort can sweep), the credit
leaf's balance can only grow or be paid to its recipient, which removes
the voiding race of 10.3 for that leaf; and because the voucher binds the
leaf without its amount (7.5), the issuer's top-ups under `REWRITE_h^x`
rule 3 void nothing either. The reference generators expose the
variant as `claim_script(…, exit_consent=True)` in every tier that has
`CLAIM`: FULL, MID and CCV in both numerics (4.5). It costs 7 bytes over
`CLAIM` or `CLAIM^h` under `0xC2` numerics and 4 under `0xC0`, as
`UPDATE^x` over `UPDATE` in each, and 64 bytes of witness (8.6.3).

#### 7.5.4 CLAIM^m (merge into the sibling)

`CLAIM^m` executes a **merge voucher**: an owner-signed instruction to
lower the source leaf to a stated amount and give the difference to its
*sibling*. `CLAIM^hm` is the same with a payment hash,
as 7.5.1 adds one to `CLAIM`. Both are tree-creation parameters of the
dense profile, visible in `m`. Their purpose is the pending-leaf receive
of `design/pending-receive.md`, where the source is an operator-funded
pending leaf and the sibling is the recipient's own landing leaf; they
are useful wherever a credit leaf's sibling belongs to its recipient.

Voucher: `voucher_sig` is a BIP-340 signature by `source_leaf.owner_key`
over

```
H_voucher_m( tree_id || body(source_leaf) || le64(Y) )
```

or, for `CLAIM^hm`, `H_voucher_hm( … || le64(Y) || payment_hash )`, under
tags of their own (5.1) so that neither form can be redeemed as the
other or as a carve voucher. `Y` is the amount the source is lowered to:
an absolute level, not an amount to move. The target's body and amount
are not part of the message.

Witness inputs: sibling path of the pair (`D − 1` levels, the pair's node
at height 1), the pair's left and right leaves, `src_is_left` (empty or
`0x01`), `Y` (8 bytes), `voucher_sig`, a 32-byte `preimage` for
`CLAIM^hm`, `r`, `m`.

Rules:

1. `voucher_sig` MUST verify (via `OP_CHECKSIGFROMSTACK`) under
   `source_leaf.owner_key` over the message above with the script's own
   `tree_id`, and for `CLAIM^hm` with `SHA256(preimage)`.
2. The target is the source's sibling. `target_leaf.owner_key` and
   `target_leaf.exit_key` MUST both equal `source_leaf.exit_key`; neither
   leaf's `seq` may be `SEQ_FINAL`; in a
   tree that names `RECLAIM_KEY` the target MUST NOT be reclaimable.
3. `d = source_leaf.amount − Y` MUST be at least 1, and `Y` MUST be 0 or
   at least `DUST_MIN`. Under `0xC0` numerics `Y` MUST be the minimal
   encoding of a non-negative number (`NONNEG`, 10.6).
4. The new source leaf is the old one with `amount = Y`, and `Y = 0` makes
   the source position `E_0`. The new target leaf is the old one with
   `amount` raised by `d`. Every other field of both, `seq` included, is
   unchanged.
5. The old pair node folds to `(r, S)` with `S` equal to input 0's amount;
   the new pair node's fold defines output 0, whose amount is `S`.

*(informative)* **The source records what has been paid.** Once the source
holds `Y` or less the voucher moves nothing. Replaying it, or redeeming
an older voucher with a higher level, is refused, and an older voucher
redeemed first leaves the newer one to move the rest. Up to 0.16.0 the
message named the target's level instead, and the record was the target's
amount. The target's owner can change that without the operator: a
partial carve lowers the amount, and a full drain into the same slot
(7.5.2) puts the old body back at any amount. Each time, the same voucher
paid again, and lowering the target before its first redemption enlarged
the draw. The operator signs none of those steps and can check none of
them. The source's amount rises only by a write the operator co-signs
(9.5) or, in a slot the source has left, by a carve of the carver's own
value. So nothing that happens to the target can change what a voucher
pays, and the message does not name the target. Its owner may spend it,
carve it or renew its lease while vouchers are outstanding.

Rule 2 is what makes a merge harmless to the party that did not sign it.
The target is owned by the source's exit key and pays out to it, so value
can move only into a leaf that key controls and exits to itself, and only
into the one leaf at the sibling position, which nobody else can remove
before its lease. Without the position rule a source owner could graft
another leaf the exit key owns and merge part of the source into it
(`design/pending-receive.md`, *Review*). Equal exit keys also mean that
two siblings can merge in both directions only when one key holds all
four roles, so a replayed voucher moves value only between that key's own
leaves (the Lean model's `merge_cycle_overpays`). Rule 4 leaves both
bodies unchanged, so a merge voids no voucher. The `SEQ_FINAL` exclusion
keeps merges away from channel leaves (C.6.5).

The cost is that an amount-only top-up of the source (7.9 rule 3) is paid
out with the rest, which 9.5 forbids the operator to sign. The operator is
the party that would lose by it. The
script is measured in 8.8; it carries one path where `CLAIM` carries
two. In the `0xC0` numerics (MID, CCV0) the
witness supplies the source's block before the target's, `Y` arrives as
a minimal number with a `PADZ` pad (so a `Y` of `2^31` or more cannot
be redeemed there; the signed message still carries `le64(Y)`, so one
voucher serves every tier), and a reclaimed position carries its
lease as a number and pad for `OP_CHECKLOCKTIMEVERIFY` (7.9 rule 8,
7.11).

### 7.6 Composition and variants

Transition types compose by sequencing: a script that applies transitions
`T_1 … T_K` treats the root produced by `T_i` as the current root of
`T_{i+1}`, verifies the old-state proof (rule 3) only for `T_1`, and applies
rules 2 and 5 only to the final root. `CLAIM` is the composition of an
`UPDATE`-like step and a `JOIN_0`-like step with a different authorisation.

**`EXIT_K`** and **`JOINK_K`** apply `K` `EXIT` or single-leaf `JOIN` steps
in order. For `EXIT_K`: Step `i` (1-based) pays
output `i`, is authorised independently (owner or evictor, each with its own
`sig` and `is_evict`), and proves its leaf against the root produced by step
`i − 1` (step 1 against `r`). Steps MUST name distinct positions (a repeated
position fails, since the leaf is `E_0` after step 1). Output 0 receives the
total after all `K` removals. A taptree MAY include `EXIT_K` for any set of
`K`; section 8.3 gives the script.

**Shape-specialised multiproofs.** Sequential composition verifies each
step's full path, so `K` steps cost `K·D` levels even when the positions
share most of their paths. Because script has no loops but a taptree can
hold many leaves, a tree MAY instead include scripts whose *shape* is fixed:
the set of positions they act on is known at script-generation time, the
internal nodes of the union of paths are hashed exactly once each, and every
stack depth is static, so no runtime flags are needed. This document defines
two such shapes, `EVICT_SUBTREE_h` (section 7.7) and `REWRITE_h` (section
7.9); others (sibling pairs, partially filled subtrees) follow the same
construction. A general "any `K` positions" multiproof driven by witness
flags is possible but saves only witness bytes and hashing, not script,
because each unrolled step must carry both branches.

Implementations MAY define further combined scripts provided each component
enforces the rules of its type.

### 7.7 EVICT_SUBTREE_h (cohort sweep)

`EVICT_SUBTREE_h` evicts every remaining leaf of one aligned subtree of
height `h` (`1 ≤ h ≤ D`; `h = 0` MUST NOT be compiled, since a single leaf
is evicted by `EXIT_1`) in a single spend. It is intended for cohorts: the operator
grafts a batch of members into one aligned subtree with a common
`evict_after` (`JOIN_h`), and sweeps the subtree once the lease has
expired.

Witness inputs: sibling path of the subtree root (`D − h` levels), the
`2^h` leaf positions in position order (each either the 116-byte leaf or the
empty string for an empty position), `sig`, `r`, `m`.

Rules:

1. `sig` MUST be a valid signature over `tx` by `OPERATOR_KEY` (hash type
   as in section 7.2).
2. For every non-empty position, in position order: the leaf's
   `evictor_key` MUST equal `OPERATOR_KEY`; `tx.nLockTime` MUST be at least
   its `evict_after`, and the tree input's `nSequence` MUST enable lock time
   (`OP_CHECKLOCKTIMEVERIFY` semantics, as in 7.2 rule 4 and 7.11 rule 2); and the next unused output, starting from output 1,
   MUST pay exactly `leaf.amount` to `P2TR(leaf.exit_key)`.
3. The old node is the subtree root recomputed from the supplied leaves
   (empty positions contribute `E_0`); it MUST `fold` with the path to
   `(r, S)` with `S` equal to input 0's amount.
4. The new node is `E_h`. Output 0 is `(S − subtree sum, TREE_SPK(r', m))`
   per section 7.1, or unconstrained if `r' = E_D` (section 7.8).

A leaf whose `evictor_key` is not `OPERATOR_KEY` blocks the sweep; the
operator MUST remove it with `EXIT` (if it is evictable by some other key
it controls) or wait for its owner. Owners who do not want to be swept with
their cohort set a different evictor at join time.

### 7.8 Terminal transitions

If the post-transition root `r'` equals `E_D` (every position is empty),
rules 7.1.2 and 7.1.5 do not apply: output 0 is unconstrained, and the
transaction MUST still contain an output 0 for the payouts to be numbered
from 1. This lets the last participant leave without creating a zero-value
tree output. `EXIT`, `EVICT_SUBTREE_h`, `REWRITE_h`, `DETACH_h` and `RECLAIM_1` can
produce `E_D`; no other transition can. Scripts MUST take this branch
only when `r' = E_D` exactly; the reference `FINAL` macro compares against
the constant `E_D` of the tree's depth.

Section 5.2 requires `amount > 0`, and 7.5 rule 6 requires every leaf a
carve writes, and every residual it leaves, to be at least `DUST_MIN`
(6.2). Zero and sub-dust leaves are not harmless. Every transition that
removes a leaf pays it to a P2TR output of exactly its amount (7.2 rule
6, 7.7, 7.9 rule 5), and under default policy a transaction that pays a
fee and carries an output below the dust threshold is not relayed, so
such a leaf blocks `EVICT_SUBTREE_h` on its cohort and `JOIN_h` over
every subtree that contains it for as long as it sits there, and its
owner cannot exit it by a standard transaction either. The carve scripts
enforce the floor because any member can run them; `JOIN`, `UPDATE` and
`REWRITE_h` do not, because the operator signs each of them and would be
squatting its own tree. Operators SHOULD NOT co-sign a leaf below
`DUST_MIN`, since the blocked sweeps and grafts are their own. A leaf
that nevertheless exists can be removed only with its
owner's cooperation (an `UPDATE` that raises it, or a `REWRITE_h` the
owner signs) or by a miner that accepts the non-standard removal.

### 7.9 REWRITE_h (cohort rewrite)

`REWRITE_h` replaces the contents of one aligned subtree of height `h`
(`1 ≤ h ≤ D`; `h = 0` MUST NOT be compiled, since a single leaf is updated by
`UPDATE` or removed by `EXIT_1`) in
a single spend, with the consent of every owner whose leaf changes and of
the operator. It is the cohort form of `UPDATE`, and with rule 5 it is
also a mass exit, a cohort join and an intra-cohort settlement: within one
transaction a position can go from a leaf to `E_0` (an exit, paid out),
from `E_0` to a leaf (a join, funded), or from one leaf to another (a
resize, renewal, key rotation or payment). It is a tree-creation
parameter: a taptree MAY include `REWRITE_h` for any set of heights
`1 ≤ h ≤ D`, and the choice is visible in `m`.

Witness inputs: sibling path of the subtree root (`D − h` levels); for
each of the `2^h` positions in position order an **old element**, the
116-byte leaf at that position or the empty string for `E_0`, and a **new
element** of one of four forms:

* the 116-byte leaf;
* the empty string, for `E_0`;
* the one-byte **unchanged marker**, which stands for the old element of
  the same position (any one-byte element in FULL, `0x01` by convention,
  since the script tests the element's size; exactly `0x02` in the MID
  tier, where `0x01` is a slot's presence flag, 8.9);
* the 8-byte **amount-only element** `le64(a)`, which stands for the old
  element with its amount replaced by `a`, that is `new := le64(a) ||
  old[8:]`. It is defined only when the old element is a leaf: an 8-byte
  new element against an empty old element MUST fail. In the MID tier the
  amount-only element is a four-element slot, `amt_num za wa 0x03`, whose
  number is `a` (8.9).

The marker and the amount-only element are expanded into a leaf (or `E_0`)
before anything else reads the new element, so rules 3 to 8, the
exit-consent variant included, are decided on the expanded element and mean
what they meant when the new element was always a leaf or empty. Both forms
are defined for the new element only: an old element MUST be a leaf or
`E_0`. The witness also carries, for every position rule 3 names, `sig_i`,
and `sig_op`, `r`, `m`. Signatures appear only where rules 3 and 7 require
them, so an unchanged position costs its old element, the marker and
nothing else, and a position whose only change is its amount costs its old
element, the 8 bytes and, where rule 3 requires it, the signature.

Rules:

1. The old node is the subtree root recomputed from the old elements
   (empty elements contribute `E_0`); it MUST `fold` with the path to
   `(r, S)` with `S` equal to input 0's amount.
2. The new node is the subtree root recomputed from the new elements, and
   `r'` is its `fold` with the same path.
3. For every position whose new element differs from its old element and
   whose old element is a leaf, `sig_i` MUST be a valid signature over
   `tx` by `old_i.owner_key` (hash type as in 7.2 rule 3), **except** that
   a position whose new element is a leaf identical to the old one in
   every field but `amount`, with `new_i.amount ≥ old_i.amount`, needs no
   signature. The exception MUST NOT apply when `old_i.seq` equals the
   tier's `SEQ_FINAL` (5.2): such a position needs `sig_i` like any other
   change. A position whose old element is `E_0` needs none.
4. `sig_op` MUST be a valid signature over `tx` by `OPERATOR_KEY`.
5. For every position whose old element is a leaf and whose new element
   is `E_0`, in position order, the next unused output starting from
   output 1 MUST pay exactly `old_i.amount` to `P2TR(old_i.exit_key)`.
6. Output 0 is `(S − Σ old amounts + Σ new amounts, TREE_SPK(r', m))` per
   7.1, or unconstrained if `r' = E_D` (7.8). Any decrease is free for the
   transaction to spend; any increase MUST be funded by other inputs.
7. **Exit-consent variant `REWRITE_h^x`.** A tree MAY be created with
   `REWRITE_h^x` in place of `REWRITE_h`. For every position for which
   rule 3 requires `sig_i`, the witness carries one further signature
   `xsig_i`, which MUST be valid over `tx` by `old_i.exit_key`. This is
   `UPDATE^x` (7.4 rule 5) applied to the cohort, and a tree whose taptree
   carries `UPDATE^x` or `CLAIM^x` / `CLAIM^hx` (7.5.3) MUST use
   `REWRITE_h^x` in place of `REWRITE_h` (and `REWRITE_XR_h` in place of
   `REWRITE_R_h` when `RECLAIM_KEY` is set). Compilers MUST derive the form
   from the whole option set: a set with `UPDATE^x`, `CLAIM^x` or
   `CLAIM^hx` compiles `REWRITE_h^x` whatever its `rewrite_x` option says
   (`rewrite_x` only adds consent to a set with none of the three), and no
   set compiles both forms, for the same
   reason `UPDATE^x` replaces `UPDATE` (a plain `REWRITE_h` sibling tapleaf
   in `m` reopens the splice of C.6.6 and the voiding path of 10.3 on-chain),
   and the counterparty verifies the choice from `m`.
8. **Reclaim form.** In a tree that names `RECLAIM_KEY` (6.2) every
   `REWRITE_h` and `REWRITE_h^x` it carries, for `h ≥ 1`, has two further
   exemptions for a position whose old element is a reclaimable leaf;
   positions `2i` and `2i + 1` of the subtree form a **pair**.
   * **Transfer.** At an even position, any new leaf identical to the old
     one in every field but `amount`, with a lower amount, enters the
     transfer branch: it needs no signature and no lock-time check, and the
     odd position of the same pair MUST hold an old leaf that is not
     reclaimable and whose `owner_key` and `exit_key` both equal the
     reclaimable leaf's `exit_key`, with its new element equal to that leaf
     with its `amount` raised by the exact decrease. The odd leaf's `seq`
     MUST NOT be `SEQ_FINAL`, or else its owner signs for it as rule 3
     requires, since the raise passes only through rule 3's exemption.
     Because Transfer requires the even position's new element to remain a
     leaf (`same_body`), it leaves a positive residual on the pending leaf
     (5.2, 9.6.3 rule 1); draining a pending leaf completely to `E_0` before
     its deadline uses `CLAIM^m` or `CLAIM^hm` (7.5.4 rule 4).
   * **Reclaim.** Any other change of a reclaimable leaf, an amount-only
     increase excepted (rule 3) and an even-position same-body decrease
     excepted (which always enters the Transfer branch above, even after
     `old.evict_after`), needs no signature and no payout, and
     requires `tx.nLockTime` to be at least the old leaf's `evict_after`
     (`OP_CHECKLOCKTIMEVERIFY` semantics). It is `RECLAIM_1` (7.11)
     inside the rewrite: the position may be emptied (`E_0`), its value then
     being free for the transaction, or replaced by a leaf whose body
     differs from the old one (so a partial reclaim at an even position
     without a sibling transfer advances `seq` or changes `nonce`).

   No other position gains an exemption. A reclaimable leaf's changes
   other than these take the reclaim branch, so a tree that needs an
   owner-signed change to a pending leaf before its deadline uses
   `UPDATE^x`.

*(informative)* Rule 3's exception is what makes a payment between
members need only the payer's signature: the payee's leaf gains amount and
changes in no other field, so nobody can use the exception to rotate a key
or shorten a lease. The `SEQ_FINAL` exclusion is for leaves whose amount
is not the owner's alone: a channel leaf's `amount` is the capacity its
pre-signed states commit to (C.1.1), and raising it by even one satoshi
makes every update transaction pay a fee it cannot pay beside a zero-value
ephemeral anchor, so no default node relays it (C.2.4). The exclusion
costs 11 bytes per position (8.9). The amount-only element is the encoding
of exactly the changes rule 3 exempts and rule 8 transfers (a top-up, a
payment between members, an R3 settlement): it carries the one thing that
changes and saves 108 bytes of witness, 27 vB, per such position. The
script pays for it in every position whether or not the position uses it,
so it gains where about a tenth of the positions change in their amount
alone under `0xC2` and over half under `0xC0` (8.9 has the figures).
Rule 5 is what makes the rewrite a safe mass exit: an
owner who signs a transaction that empties its position is paid by the
covenant, and the operator cannot use the script to remove a leaf without
paying it, since removal needs that owner's signature and that payout. A
leaf nobody signs for passes through unchanged, so a cohort settles with
only the members whose leaves change taking part. The script has no lease
check: eviction remains `EVICT_SUBTREE_h`'s job. Every tier but MIN
carries the rewrite: FULL and MID as 8.9 lists them, and CCV in both
numerics (4.6), where rule 5's payout is one `CHECK_OUTPUT|DEDUCT` call
and the rest of the step is the numerics' own; the `0xC0` forms share
MID's 1,000-element stack bound (4.5).

The old and new subtrees are both published, so a cohort join by
`REWRITE_h` is grounded by construction where `JOIN_h` (7.3 rule 4) trusts
the joiners to have checked. Spec 13.4's owner multiproof
(`EXIT_SUBTREE_h`) is the special case in which every new element is
either its old element or `E_0`, and is not a separate script.

### 7.10 DETACH_h (subtree detach)

`DETACH_h` moves one aligned subtree of height `h` (`1 ≤ h < D`; `h = 0`
MUST NOT be compiled) into a tree output of
its own. After it the cohort is a LayerTree of depth `h` whose root is the
node the members already hold proofs against, so every later transition
on the cohort pays `h` levels instead of `D`, and the cohort's output
spends independently of the parent's (10.5). It is a tree-creation
parameter and the operator's decision, like `JOIN_h`: it spends nobody's
balance and shortens every member's path. It also fixes the cohort's
supply of empty positions: a cohort detached with none, or one the
operator first fills by `JOIN_0`, leaves every partial-balance voucher
against its leaves unredeemable until a position frees, since 7.5 rule
3 places the claim leaf in an empty position (9.6, 10.1).

Witness inputs: sibling path of the subtree root (`D − h` levels),
`R_h` (32 bytes), `sum_h` (8 bytes `le64`), `sig`, `r`, `m`.

Rules:

1. The old node is `(R_h, sum_h)`; it MUST `fold` with the path to
   `(r, S)` with `S` equal to input 0's amount.
2. The new node is `E_h`. Output 0 is `(S − sum_h, TREE_SPK(r', m))` per
   7.1, or unconstrained if `r' = E_D` (7.8).
3. Output 1 MUST be `(sum_h, TREE_SPK(R_h, m_h))` (`TREE_SPK_CCV(R_h,
   m_h)` in the CCV tier, 6.3), where `m_h` is a
   constant of the script: the tree identifier (6.2) of the tree of depth
   `h` created with the parent's option set, that is the same profile,
   `OPERATOR_KEY`, `tree_id`, `JOIN` heights, `EXIT_K` sizes and variants
   (exact payouts, `UPDATE^x`, the `CLAIM` forms, `SPLIT`, sweeps,
   rewrites and detaches), compiled at depth `h`; a height that does not
   fit depth `h` is dropped and nothing else is. `m_h` is fixed at tree
   creation and therefore committed to by `m`. A creator MUST NOT
   compile `m_h` from a smaller set: a cohort keeps its rules when it is
   detached, which is what lets channel leaves (Appendix C.6.1) and the
   other option-dependent guarantees survive one. The reference
   generator computes it as `detached_taptree_root(h, OPERATOR_KEY,
   tree_id, options)`, where the default options are the six-leaf
   default of the reference `TreeOptions` (`EXIT_1`, `EXIT_2`, `JOIN_0`,
   `JOINK_2`, `UPDATE`, `CLAIM`; the eight-leaf reference set of 6.2 and
   11.1 adds `JOIN_2` and `EVICT_SUBTREE_2`),
   for a MID parent as `layertree_mid.detached_taptree_root` over the
   MID option set (`layertree_mid.TreeOptions`, 8.10), and for a CCV
   parent as `detached_taptree_root_ccv(h, OPERATOR_KEY, numeric,
   options)` over the CCV set of the same numerics (4.6).
4. `sig` MUST be a valid signature over `tx` by `OPERATOR_KEY`.

A member's proof in the detached tree is its proof in the parent truncated
to the lower `h` levels; no member needs new data. The detached tree's
leaves are byte for byte the parent's, so an `EXIT` from it pays the same
`P2TR(exit_key)`, and channel leaves (Appendix C) are unaffected: `chan_id`
binds `tree_id` (C.2.2), which the detached tree inherits, as a
creation-time constant of the channel scripts, not as anything a tree
script re-derives. Vouchers are unaffected for the same reason: they bind
`tree_id`, which the detached tree inherits (6.2) and
whose `CLAIM` scripts carry the same constant, so a voucher issued against
a leaf of the cohort redeems in the detached tree as issued (9.6),
provided the detached tree has an empty position for the claim leaf
when the voucher draws less than the source's whole balance.

*(informative)* Value is conserved across two tree outputs,
`S = (S − sum_h) + sum_h`; the Lean model states the second output
directly (`detach_sound`, `formal/LayerTree/Cohort.lean`) and proves that
a member's path truncated to its lower `h` levels is a valid exit proof
in the detached tree (`detach_member_payable`). The detached tree is a
depth-`h` tree in every respect, including its own `DETACH_h'` scripts
for every `h' < h` the parent carries. Rule 3 is what makes a detach
invisible to a member: the operator can move a cohort to its own output,
and it cannot change the cohort's rules, keys or balances by doing so
(10.1).

### 7.11 RECLAIM_1 (reclaim after a deadline)

`RECLAIM_1` removes a reclaimable leaf (6.2) after its deadline and pays
nothing for it. It is present in a tree exactly when the tree names
`RECLAIM_KEY`.

Witness inputs: sibling path of the leaf position (`D` levels), `leaf`,
`sig`, `r`, `m`.

Rules:

1. `leaf.evictor_key` MUST equal `RECLAIM_KEY`.
2. `tx.nLockTime` MUST be at least `leaf.evict_after`, and the tree input's
   `nSequence` MUST enable lock-time (`OP_CHECKLOCKTIMEVERIFY` semantics).
3. `sig` MUST be a valid signature over `tx` by `RECLAIM_KEY`, with a
   hash type that commits to all outputs (7.2 rule 3).
4. The old node is `(H_leaf(leaf), leaf.amount)` and the new node is
   `E_0`; output 0 is `(S − leaf.amount, TREE_SPK(r', m))` per 7.1, or
   unconstrained if `r' = E_D` (7.8). No output is constrained for the
   leaf's value.

*(informative)* `RECLAIM_1` is the timeout branch of an HTLC that lives
in the tree as a leaf: before the deadline a reclaimable leaf is
protected exactly as a credit leaf is (10.3), and after it the operator
takes back what was never paid. A reclaimable leaf is never swept by
`EVICT_SUBTREE_h`, which requires `OPERATOR_KEY` as the evictor, and an
ordinary eviction of one still pays its exit key. Only a leaf that is
already reclaimable can carve one, since a carve writes its source's
evictor (7.5 rule 5), so the flag reaches a leaf only through a
transition its owner signs or a graft its joiner verifies (9.2). Section
9.6.3 states the receive protocol built on it.

## 8. Reference Scripts

This section specifies scripts that enforce section 7. Conforming
implementations MAY use different scripts provided they enforce the same
rules; however, since `m` identifies a tree and participants must be able to
audit the taptree they join, implementations SHOULD use exactly these
scripts so that `m` can be recomputed from `(D, OPERATOR_KEY, join heights)`
alone.

The scripts are generated by `tools/layertree_scripts.py`, executed
end-to-end against the reference tree by `tools/test_scripts.py`, and listed
in full for `D = 4` under `spec/scripts/`. All pushes of numbers are minimal.

### 8.1 OP_TX selectors used

| Name | Bits | Value | Pushes |
|---|---|---|---|
| `SEL_CURR_INPUT` | `CURR_INPUT_NUMBER` | `0x8000` | current input index (minimal LE number) |
| `SEL_IN_AMOUNT` | `INPUT_AMOUNT \| INPUTSELECT_CURRENT` | `0x10800` | current input's amount (8 bytes LE) |
| `SEL_IN_SPK` | `INPUT_SCRIPTPUBKEY \| INPUTSELECT_CURRENT` | `0x20800` | current input's scriptPubKey |
| `SEL_OUT_SINGLE` | `OUTPUT_AMOUNT \| OUTPUT_SCRIPT \| OUTPUTSELECT_SINGLE` | `0x4300` | pops index; pushes amount (8 bytes LE) then scriptPubKey |
| `SEL_CHAN_UPD` | `COLLATE \| VERSION \| LOCKTIME \| NUM_INPUTS \| INPUT_SEQUENCE(CURRENT) \| OUTPUT_AMOUNT \| OUTPUT_SCRIPT (all outputs)` | `0x0FC7` | one collated hash of the fields a rebindable channel signature covers (Appendix C.2) |
| `SEL_CHAN_SET` | `SEL_CHAN_UPD \| INPUT_AMOUNT(CURRENT)` | `0x30FC7` | as above plus the current input's amount (settlement transactions, Appendix C.2) |

The last two are used only by the channel scripts of Appendix C, never by
the tree scripts. Scripts MUST push selectors as constants. They never construct a selector at
run time, so the `OP_TX` "unknown bit means success" rule cannot be
triggered by a witness.

### 8.2 Macros

**`TAGGED(prefix)`** — `[msg] → [H_tag(msg)]`

```
<prefix64> OP_SWAP OP_CAT OP_SHA256
```

**`PAD8`** — `[n] → [enc64(n)]` for `n < 2^64`. A single addition: the
minimal encoding of `n + 2^64` is `le64(n) || 0x01`. (For `n ≥ 2^64` the
result is either a 9-byte string ending in a byte `≥ 0x02` or 10 or more
bytes, never ending in `0x01` at length 9, see section 10.6.)

```
<2^64> OP_ADD
```

**`LE64`** — `[n] → [le64(n)]`, used only where a raw 8-byte field is
rebuilt (`CLAIM`'s new source amount): `PAD8 OP_8 OP_LEFT`.

**`LEAF_ACC`** — `[leaf] → [H_leaf(leaf) amount]`

```
OP_DUP OP_8 OP_LEFT OP_SWAP TAGGED(TAG_LEAF) OP_SWAP
```

**`TREE_SPK`** — `[r m] → [TREE_SPK(r, m)]`

```
OP_SWAP TAGGED(TAG_STATE)                    # m t
OP_0 OP_SWAP OP_EC_POINT_MUL                 # m t·G          (empty point = G)
<NUMS33> OP_EC_POINT_ADD                     # m P
OP_EC_POINT_X_COORD                          # m x(P)
OP_TUCK OP_SWAP OP_CAT                       # x(P) (x(P)||m)
TAGGED(TapTweak)                             # x(P) t2
OP_0 OP_SWAP OP_EC_POINT_MUL                 # x(P) t2·G
OP_SWAP <0x02> OP_SWAP OP_CAT                # t2·G (02||x(P))
OP_EC_POINT_ADD OP_EC_POINT_X_COORD          # x(Q)
<0x5120> OP_SWAP OP_CAT                      # scriptPubKey
```

`TREE_SPK` is 193 bytes and costs 82 sigops units (820,000 varops).

**`LEAF_POS`** (sparse) — `[leaf] → [leaf pos_hash]`

```
OP_DUP 40 32 OP_SUBSTR OP_OVER 108 OP_4 OP_SUBSTR OP_CAT TAGGED(TAG_POS)
```

**`SPARSE_SETUP`** — `[pos_hash] → [] | … pos_hash E_0.hash`; the two
altstack items are consumed level by level and dropped by `CHECK_OLD` /
`CHECK_PREV` (`SPARSE_TEARDOWN` = `OP_FROMALTSTACK OP_DROP` twice).

```
OP_TOALTSTACK <EMPTY_LEAF_HASH> OP_TOALTSTACK
```

Note `02 || x(P)` is `lift_x(x(P))`, matching BIP-341's use of the even-y
internal key.

**`PROLOGUE`** — witness top `… r m`; leaves `| m r` on the altstack.

```
<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY      # input 0
OP_2DUP TREE_SPK <SEL_IN_SPK> OP_TX OP_EQUALVERIFY  # bind (r, m) to input spk
OP_TOALTSTACK OP_TOALTSTACK                         # | m r
```

**`LEVEL`** — one Merkle-sum level for both accumulators. Before:
`dir sc T oh os nh ns` (the two witness items for this level sit directly
below `T`, the `TAG_NODE` prefix). After: `T oh' os' nh' ns'`. `(oh, os)` is
the pre-transition node, `(nh, ns)` the post-transition node.

```
OP_6 OP_ROLL OP_6 OP_ROLL                # T oh os nh ns dir sc
OP_SIZE 41 OP_EQUALVERIFY                #   sc is exactly hash||enc64(sum)
OP_DUP 32 OP_8 OP_SUBSTR                 # … dir sc ss8   (the raw le64, usable as a number)
OP_DUP OP_TOALTSTACK                     # | ss8
OP_3 OP_ROLL OP_TUCK OP_ADD              # T oh os nh dir sc ns ns'
OP_TOALTSTACK PAD8                       # T oh os nh dir sc ns9      | ss8 ns'
OP_3 OP_ROLL OP_SWAP OP_CAT              # T oh os dir sc nc          (nc = nh||enc64(ns))
OP_OVER OP_SWAP OP_3 OP_PICK             # T oh os dir sc sc nc dir
OP_NOTIF OP_SWAP OP_ENDIF OP_CAT         # T oh os dir sc pre_n       (dir? sc||nc : nc||sc)
OP_5 OP_PICK OP_SWAP OP_CAT OP_SHA256    # T oh os dir sc nh'
OP_TOALTSTACK                            #                            | ss8 ns' nh'
OP_FROMALTSTACK OP_FROMALTSTACK OP_FROMALTSTACK   # T oh os dir sc nh' ns' ss8
OP_5 OP_ROLL OP_TUCK OP_ADD              # T oh dir sc nh' ns' os os'
OP_TOALTSTACK PAD8                       # T oh dir sc nh' ns' os9    | os'
OP_5 OP_ROLL OP_SWAP OP_CAT              # T dir sc nh' ns' oc        (oc = oh||enc64(os))
OP_3 OP_ROLL OP_SWAP OP_4 OP_ROLL        # T nh' ns' sc oc dir
OP_NOTIF OP_SWAP OP_ENDIF OP_CAT         # T nh' ns' pre_o
OP_3 OP_PICK OP_SWAP OP_CAT OP_SHA256    # T nh' ns' oh'
OP_FROMALTSTACK OP_2SWAP                 # T oh' os' nh' ns'
```

`LEVEL` is 88 bytes. `dir` MUST be the empty string or `0x01`; any other
encoding fails `OP_NOTIF` under `MINIMALIF`.

**`LEVEL_S(k)`** (sparse) — before: `sc T oh os nh ns | … pos E_k`; after:
`T oh' os' nh' ns' | … pos E_{k+1}`. It replaces the first two `OP_ROLL`s
of `LEVEL` with the following prologue and then continues from
`OP_SIZE 41 OP_EQUALVERIFY`:

```
OP_5 OP_ROLL                             # T oh os nh ns sc
OP_FROMALTSTACK                          # … sc E_k                 | pos
OP_SWAP OP_SIZE OP_0NOTEQUAL
OP_NOTIF OP_DROP OP_DUP <ENC0> OP_CAT OP_ENDIF    # … E_k sc   (sc := E_k||enc64(0) if empty)
OP_SWAP <ENC0> OP_CAT OP_DUP OP_CAT      # … sc (E_k||enc64(0)||E_k||enc64(0))
OP_6 OP_PICK OP_SWAP OP_CAT OP_SHA256    # … sc E_{k+1}
OP_FROMALTSTACK OP_DUP OP_TOALTSTACK     # … sc E_{k+1} pos         | pos
OP_SWAP OP_TOALTSTACK                    # … sc pos                 | pos E_{k+1}
<k> OP_DOWNSHIFT <0x01> OP_AND OP_0NOTEQUAL   # … sc dir   (bit k of pos)
OP_SWAP                                  # T oh os nh ns dir sc
```

`LEVEL_S` is 135 bytes. Because `dir` is computed, a witness cannot
place a leaf anywhere but at `pos(leaf)`.

**`CHECK_OLD`** — `[T oh os nh ns] | … r → [T nh ns] | …`; requires
`os == amount(input 0)` and `oh == r`. (Sparse: `SPARSE_TEARDOWN` is
inserted before the final `OP_FROMALTSTACK`; likewise in `CHECK_PREV`.)

```
OP_2SWAP <SEL_IN_AMOUNT> OP_TX OP_NUMEQUALVERIFY OP_FROMALTSTACK OP_EQUALVERIFY
```

**`FINAL`** — `[T nh ns] | m → [1]`; requires output 0 to be
`(ns, TREE_SPK(nh, m))` unless `nh = E_D` (section 7.7).

```
OP_ROT OP_DROP                                       # nh ns
OP_OVER <E_D.hash> OP_EQUAL
OP_IF   OP_2DROP OP_FROMALTSTACK OP_DROP OP_1        # terminal: 1
OP_ELSE OP_SWAP OP_FROMALTSTACK TREE_SPK             # ns spk'
        OP_0 <SEL_OUT_SINGLE> OP_TX                  # ns spk' amt0 spk0
        OP_ROT OP_EQUALVERIFY OP_NUMEQUAL            # 1
OP_ENDIF
```

**`CHECK_PREV`** — `[T oh os nh ns] | … nh_p ns_p → [T nh ns]`; requires
`os == ns_p` and `oh == nh_p`. Used between steps of `EXIT_K`.

```
OP_2SWAP OP_FROMALTSTACK OP_NUMEQUALVERIFY OP_FROMALTSTACK OP_EQUALVERIFY
```

### 8.3 EXIT_K

Witness (bottom → top): `block_K … block_1  r  m`, where
`block_i = dir_{D-1} sc_{D-1} … dir_0 sc_0  leaf_i  sig_i  is_evict_i`
(dense) or `block_i = sc_{D-1} … sc_0  leaf_i  sig_i  is_evict_i` (sparse).
Block 1 is nearest the top and is processed first. In the sparse profile
`LEAF_POS SPARSE_SETUP` is inserted before `LEAF_ACC` in `EXIT_BLOCK`, and
`LEVEL_S(k)` replaces `LEVEL`.

```
PROLOGUE                                           # leaf sig is_evict     | m r
EXIT_BLOCK(1)  CHECK_OLD                           # T nh ns               | m
for i in 2..K:
  OP_SWAP OP_TOALTSTACK OP_TOALTSTACK OP_DROP      # leaf sig is_evict     | m nh ns
  EXIT_BLOCK(i)  CHECK_PREV                        # T nh ns               | m
FINAL
```

**`EXIT_BLOCK(i)`** — `[path] leaf sig is_evict → T oh os nh ns` after `D`
levels; pays output `i`:

```
OP_DUP OP_TOALTSTACK                               #                       | … is_evict
OP_IF                                              # -- eviction --
  OP_OVER 104 OP_4 OP_SUBSTR OP_CHECKLOCKTIMEVERIFY OP_DROP
  OP_OVER 72 32 OP_SUBSTR                          # leaf sig evictor_key
OP_ELSE                                            # -- owner exit --
  OP_OVER 40 32 OP_SUBSTR                          # leaf sig owner_key
OP_ENDIF
OP_CHECKSIGVERIFY                                  # leaf
OP_SIZE 116 OP_EQUALVERIFY
<i> <SEL_OUT_SINGLE> OP_TX                        # leaf amt_i spk_i
<0x5120> OP_3 OP_PICK OP_8 32 OP_SUBSTR OP_CAT     # leaf amt_i spk_i P2TR(exit_key)
OP_EQUALVERIFY                                     # leaf amt_i
OP_OVER OP_8 OP_LEFT                               # leaf amt_i leaf.amount
OP_FROMALTSTACK                                    # leaf amt_i leaf.amount is_evict
OP_IF OP_NUMEQUALVERIFY OP_ELSE OP_LESSTHANOREQUAL OP_VERIFY OP_ENDIF
LEAF_ACC                                           # oh os
<TAG_NODE> OP_ROT OP_ROT                           # T oh os
<EMPTY_LEAF_HASH> OP_0                             # T oh os E_0.hash 0
LEVEL × D
```

Size of `EXIT_1`: `693 + 88·D` bytes dense (1,045 at `D = 4`; 2,101 at
`D = 16`) and `≈ 830 + 135·D` bytes sparse (5,147 at `D = 32`). Each further
step adds `~118 + 88·D` (dense) or `~130 + 135·D` (sparse) bytes of script
and `~230 + 42·D` (dense) or `~250 + 41·log2 N` (sparse) bytes of witness
data.

**`EXIT_K^t`** (7.2 rule 7) replaces the authorisation at the head of
`EXIT_BLOCK(i)` with one whose owner branch checks the off-chain
authorisation; the rest of the block is `EXIT_K^=`'s:

```
OP_DUP OP_TOALTSTACK                               #                       | … is_evict
OP_IF                                              # -- eviction --
  OP_OVER 104 OP_4 OP_SUBSTR OP_CHECKLOCKTIMEVERIFY OP_DROP
  OP_OVER 72 32 OP_SUBSTR OP_CHECKSIGVERIFY        # leaf
OP_ELSE                                            # -- owner exit, TOWER_AUTH --
  OP_OVER 108 OP_RIGHT                             # leaf sig body          (LEAF_BODY: the leaf without its amount)
  <tree_id> OP_SWAP OP_CAT                         # leaf sig (tree_id||body)
  <TAG_EXIT> OP_SWAP OP_CAT OP_SHA256              # leaf sig msg
  OP_2 OP_PICK 40 32 OP_SUBSTR                     # leaf sig msg owner_key
  OP_CHECKSIGFROMSTACK OP_VERIFY                   # leaf
OP_ENDIF
```

`<tree_id>` is the 32-byte creation parameter of 6.2 and `<TAG_EXIT>` the
64-byte prefix of `H_exit` (5.1); `108 OP_RIGHT` takes the leaf's body
(5.1), so the message leaves the amount out. Under `0xC0` numerics the
leaf body is first rejoined from its six field elements after `amt8`,
each twelve deep under `sig`, as `VOUCHER_AUTH` does in 8.6.2
(`TOWER_AUTH_MID`, `spec/scripts/structured/MACROS_MID.txt`). Size of
`EXIT_1^t`: `799 + 88·D` bytes dense (1,151 at `D = 4`; 2,207 at
`D = 16`), 110 bytes over `EXIT_1^=` per step; the witness is `EXIT_1`'s,
with the authorisation in the signature's element.

### 8.4 JOIN_h and JOINK_K

Witness: `block_K … block_1  sig  r  m`, with `block_i` =
`dir_{D-1} sc_{D-1} … dir_h sc_h  new_hash  new_sum8` (dense) or
`sc_{D-1} … sc_0  new_leaf` (sparse, `h = 0`); `JOIN_h` is the case
`K = 1`. The operator's signature is checked once, immediately after
`PROLOGUE`; each block then supplies its node (`LEAF_POS SPARSE_SETUP
LEAF_ACC` in the sparse profile) and runs `D − h` levels, chained through
`CHECK_OLD` for the first block and `CHECK_PREV` for the rest, as in
`EXIT_K`.

```
PROLOGUE                                           # new_hash new_sum8 sig  | m r
<OPERATOR_KEY> OP_CHECKSIGVERIFY                   # new_hash new_sum8
OP_SIZE OP_8 OP_EQUALVERIFY
OP_OVER OP_SIZE 32 OP_EQUALVERIFY OP_DROP
<TAG_NODE> OP_ROT OP_ROT                           # T new_hash new_sum8
<E_h.hash> OP_0 OP_2SWAP                           # T E_h.hash 0 new_hash new_sum8
LEVEL × (D − h)
CHECK_OLD FINAL
```

`E_h.hash` is the constant from section 5.3 for the script's height.

### 8.5 UPDATE

Witness: `path(D)  old_leaf  new_leaf  owner_sig  operator_sig  r  m`.
Sparse: after the size checks the script computes `LEAF_POS` of both leaves
and `OP_EQUALVERIFY`s them, then `LEAF_POS SPARSE_SETUP` on `old_leaf`.

```
PROLOGUE                                           # old new osig opsig     | m r
<OPERATOR_KEY> OP_CHECKSIGVERIFY                   # old new osig
OP_2 OP_PICK 40 32 OP_SUBSTR OP_CHECKSIGVERIFY     # old new   (owner of OLD leaf)
OP_SIZE 116 OP_EQUALVERIFY
OP_SWAP OP_SIZE 116 OP_EQUALVERIFY                 # new old
<TAG_NODE> OP_ROT OP_ROT                           # T new old
OP_SWAP LEAF_ACC                                   # T new oh os
OP_ROT LEAF_ACC                                    # T oh os nh ns
LEVEL × D
CHECK_OLD FINAL
```

`UPDATE^x` (7.4 rule 5) takes the witness
`path(D)  old_leaf  new_leaf  owner_sig  operator_sig  exit_sig  r  m` and
adds one line directly after `PROLOGUE`, so that `exit_sig` is the first
witness element consumed:

```
OP_4 OP_PICK OP_8 32 OP_SUBSTR OP_CHECKSIGVERIFY   # exit_key of the OLD leaf
```

The rest of the script is byte for byte the `UPDATE` script above. In MID
the same line is `21 OP_PICK OP_CHECKSIGVERIFY`, picking the `ek` element of
the old leaf directly.

**CCV tier.** Under CCV (4.6, both numerics) `PROLOGUE` is replaced by
`PROLOGUE_CCV` (`<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY`, with no `r`
or `m` in the witness), `CHECK_OLD` is `CHECK_INPUT` and `FINAL` is `FINAL_SEL`, the
mode-selecting form, so the witness has one more element at the very
bottom, the output-0 mode flag `flag`: `path(D)` is preceded by `flag`.
A decrease of the leaf's amount (7.4 leaves it free for the transaction)
needs `flag = 0x01`:

```
OP_ROT OP_DROP                                 # flag nh ns
OP_OVER <E_D> OP_EQUAL OP_IF                   # terminal: no output check
  OP_2DROP OP_DROP OP_1
OP_ELSE
  OP_TOALTSTACK                                # flag nh              | ns
  OP_SWAP OP_IF OP_2 OP_ELSE OP_0 OP_ENDIF     # nh mode
  OP_0 <> <-1> OP_3 OP_ROLL                    # nh 0 <> -1 mode
  OP_CHECKCONTRACTVERIFY                       # output 0, assign or DEDUCT
  OP_FROMALTSTACK
  OP_0 <SEL_OUT_SINGLE> OP_TX OP_DROP OP_NUMEQUALVERIFY
  OP_1
OP_ENDIF
```

This is the `FINAL_SEL` of 4.6 and 8.9, 8 bytes longer than the CCV
`FINAL`; `MINIMALIF` keeps `flag` to empty and `0x01`. Under `0xC0` the
final pads `zf wf` sit above `flag` and the sum is compared as `le64`
bytes (`ccv0FinalSel`). Listings: `spec/scripts/CCV_UPDATE_D4.txt`,
`spec/scripts/CCV_UPDATE_X_D4.txt`.

### 8.6 CLAIM

Witness: `claim_path(D)  source_path(D)  source_leaf  claim_leaf
voucher_sig  r  m` (the claim path is deeper in the stack because it is
consumed second). `<TREE_ID>` is the tree's `tree_id` (6.2), a 33-byte
push, and `<DUST_MIN>` its `DUST_MIN` (330 in the listings), a minimal
number push. The two size checks, the two field comparisons of rule 5 and
the floor of rule 6 on the claim amount are the `CARVE_RULES` macro of
`spec/scripts/structured/`, 25 bytes for rule 5 and 8 for the floor; the
floor on the residual is the `DRAIN_RULE` macro, 7 bytes over the
drained-source branch it extends.
Sparse: `LEAF_POS SPARSE_SETUP` is applied to `source_leaf` before the
first pass and to `claim_leaf` before the second.

Under `0xC0` numerics the raw `le32` `evict_after` fields are not numbers,
so, as the MID `EXIT_1` does for the lock time, the witness supplies the
minimal `evict_after` of the source and of the claim leaf with their
`PADZ` pads (six elements above the seven carve extras), the MID
`CARVE_RULES` checks each pad against the leaf's own field, `NONNEG`-checks
the claim leaf's number (a field of `01 00 00 81` is the negative
`CScriptNum` -16,777,217 with an empty pad, which the compare alone would
accept against any source lease and `OP_CHECKLOCKTIMEVERIFY` would then
reject for good, 10.6), compares the
two numbers, and compares the evictor-key fields by `OP_PICK`: 64 bytes
of script, plus 7 for the floor of rule 6, which compares the claim
block's amount number (bound to its field by `LEAF_JOIN`) against the
constant; `DRAIN_RULE` is the same 7 bytes as under `0xC2`. The owner key
of the source block therefore sits 31 deep under the authorisation
element, and the voucher message's picks move by six.

```
<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY
OP_2DUP TREE_SPK <SEL_IN_SPK> OP_TX OP_EQUALVERIFY  # src claim vsig r m
OP_TOALTSTACK OP_TOALTSTACK                         # src claim vsig         | m r
OP_2 OP_PICK 108 OP_RIGHT                           # src claim vsig body            (LEAF_BODY: src without its amount)
OP_2 OP_PICK OP_CAT                                 # src claim vsig (body||claim)
<TREE_ID> OP_SWAP OP_CAT                            # src claim vsig (tree_id||body||claim)
TAGGED(TAG_VOUCHER)                                 # src claim vsig msg
OP_3 OP_PICK 40 32 OP_SUBSTR                        # src claim vsig msg src.owner_key
OP_CHECKSIGFROMSTACK OP_VERIFY                      # src claim
OP_SIZE 116 OP_EQUALVERIFY
OP_SWAP OP_SIZE 116 OP_EQUALVERIFY OP_SWAP          # src claim
OP_2DUP 72 32 OP_SUBSTR OP_SWAP 72 32 OP_SUBSTR
OP_EQUALVERIFY                                      # claim.evictor_key == src.evictor_key (rule 5)
OP_2DUP 104 OP_4 OP_SUBSTR OP_SWAP 104 OP_4 OP_SUBSTR
OP_LESSTHANOREQUAL OP_VERIFY                        # claim.evict_after <= src.evict_after
<DUST_MIN> OP_OVER OP_8 OP_LEFT OP_LESSTHANOREQUAL OP_VERIFY   # DUST_MIN <= claim.amount (rule 6)
OP_OVER OP_8 OP_LEFT OP_OVER OP_8 OP_LEFT OP_SUB LE64      # src claim le64(src.amt − claim.amt)
OP_2 OP_PICK OP_8 104 OP_SUBSTR OP_CAT              # … || src[8:112]
OP_2 OP_PICK 112 OP_4 OP_SUBSTR OP_1ADD
OP_SIZE OP_4 OP_LESSTHANOREQUAL OP_VERIFY PAD4 OP_CAT   # src claim src'   (seq+1 must fit 4 bytes)
OP_FROMALTSTACK OP_ROT OP_TOALTSTACK OP_TOALTSTACK  # src src'              | m claim r
<TAG_NODE> OP_ROT OP_ROT                            # T src src'
OP_SWAP LEAF_ACC                                    # T src' oh os
OP_ROT LEAF_ACC                                     # T oh os nh ns
OP_DUP OP_NOT OP_IF OP_SWAP OP_DROP <EMPTY_LEAF_HASH> OP_SWAP   # ns == 0 → nh = E_0.hash
OP_ELSE <DUST_MIN> OP_OVER OP_LESSTHANOREQUAL OP_VERIFY OP_ENDIF   # else DUST_MIN <= ns (rule 6)
LEVEL × D                                           # (source path)
CHECK_OLD                                           # T r1 S1               | m claim
OP_FROMALTSTACK OP_2 OP_ROLL OP_2 OP_ROLL           # T claim r1 S1
OP_SWAP OP_TOALTSTACK OP_TOALTSTACK                 # T claim               | m r1 S1
LEAF_ACC                                            # T ch cs
<EMPTY_LEAF_HASH> OP_0 OP_2SWAP                     # T E_0.hash 0 ch cs
LEVEL × D                                           # (claim path)
OP_2SWAP OP_FROMALTSTACK OP_ROT OP_EQUALVERIFY      # T nh2 ns2 os2   (oh2 == r1)
OP_FROMALTSTACK OP_NUMEQUALVERIFY                   # T nh2 ns2       (os2 == S1)
FINAL
```

#### 8.6.1 CLAIM^h

Witness: as 8.6 with a 32-byte `preimage` between `voucher_sig` and `r`.
The preimage is hashed and parked on the altstack immediately, so every
stack depth in the rest of the script is as in `CLAIM`:

```
<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY
OP_2DUP TREE_SPK <SEL_IN_SPK> OP_TX OP_EQUALVERIFY  # src claim vsig pre r m
OP_TOALTSTACK OP_TOALTSTACK                         # src claim vsig pre     | m r
OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 OP_TOALTSTACK   # src claim vsig         | m r phash
OP_2 OP_PICK 108 OP_RIGHT                           # src claim vsig body
OP_2 OP_PICK OP_CAT                                 # src claim vsig (body||claim)
<TREE_ID> OP_SWAP OP_CAT                            # src claim vsig (tree_id||body||claim)
OP_FROMALTSTACK OP_CAT                              # src claim vsig (tree_id||body||claim||phash)
TAGGED(TAG_VOUCHER_H)                               # src claim vsig msg
OP_3 OP_PICK 40 32 OP_SUBSTR                        # src claim vsig msg src.owner_key
OP_CHECKSIGFROMSTACK OP_VERIFY                      # src claim
... as 8.6 from the OP_SIZE 116 check onwards, unchanged ...
```

The MID tier applies the same two insertions to 8.6's MID form. In both
tiers the variant costs 8 bytes of script over `CLAIM` (section 8.8).

#### 8.6.2 SPLIT

Witness: as 8.6 with `owner_sig` in place of `voucher_sig` and no preimage.
No voucher message is rebuilt; the owner's transaction signature is checked
in its place:

```
<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY
OP_2DUP TREE_SPK <SEL_IN_SPK> OP_TX OP_EQUALVERIFY  # src claim osig r m
OP_TOALTSTACK OP_TOALTSTACK                         # src claim osig         | m r
OP_2 OP_PICK 40 32 OP_SUBSTR                        # src claim osig src.owner_key
OP_CHECKSIGVERIFY                                   # src claim
... as 8.6 from the OP_SIZE 116 check onwards, unchanged ...
```

In the MID tier the same two lines replace the thirteen `OP_PICK`s, the
concatenations, the `tree_id` push and the tagged hash that rebuild the
voucher message, so the saving is larger there: 112 bytes in FULL and 155
in MID (section 8.8).

The MIN tier runs the MID authorisation and both steps unchanged and
replaces the four `OP_TX` reads (current input index, input scriptPubKey,
input amount, output 0) with the constructive signature message of 4.4, as
`EXIT_1` does: `TREE_SPK(r, m)` and the folded input amount go into
`sha_scriptpubkeys` and `sha_amounts`, `le64(S') || 0x22 ||
TREE_SPK(r', m)` is the first output in `sha_outputs`, and the message
fixes input index 0. The transaction shape is two inputs (the tree and one
fee input) and outputs `[tree', raw extras]`; the witness gains the nine
raw introspection elements of `EXIT_1` at its bottom. The source owner
signs after the spender has ground the fee input's `nSequence`, since the
signature covers it. Listing: `spec/scripts/MIN_SPLIT_D4.txt`.

In the CCV tier (4.6) the witness of all three carves loses `r` and `m`,
`PROLOGUE_CCV` enforces input 0, the first step's old root is bound by `CHECK_INPUT`
and output 0 by the assign-mode `FINAL`. `SPLIT` keeps the two
authorisation lines above and `CLAIM` the voucher check of 8.6 from
`OP_2 OP_PICK` to `OP_VERIFY`, token for token: neither names `m`. Under
`0xC0` the message is assembled from the leaf elements by thirteen
`OP_PICK`s as in MID, the six of the source body and the seven of the
claim leaf. Listings: `spec/scripts/CCV_CLAIM_D4.txt`,
`CCV_CLAIM_H_D4.txt`, `CCV0_CLAIM_D4.txt`, `CCV0_CLAIM_H_D4.txt`,
`CCV0_SPLIT_D4.txt`.

#### 8.6.3 CLAIM^x and CLAIM^hx

Witness: as 8.6 (or 8.6.1) with `exit_sig` directly below `r`. The
signature is checked first, immediately after the prologue parks `m` and
`r`, so every stack depth in the rest of the script is as in the plain
form:

```
<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY
OP_2DUP TREE_SPK <SEL_IN_SPK> OP_TX OP_EQUALVERIFY  # src claim vsig [pre] xsig r m
OP_TOALTSTACK OP_TOALTSTACK                         # src claim vsig [pre] xsig   | m r
OP_3 OP_PICK OP_8 32 OP_SUBSTR                      # src claim vsig [pre] xsig src.exit_key
OP_CHECKSIGVERIFY                                   # src claim vsig [pre]
... as 8.6 from OP_2 OP_PICK onwards (8.6.1 from OP_SIZE 32 onwards), unchanged ...
```

In `CLAIM^hx` the pick depth is `OP_4`, since the preimage sits between
`voucher_sig` and `exit_sig`. Either form costs 7 bytes over its plain
script (section 8.8), as `UPDATE^x` over `UPDATE`. Listing:
`spec/scripts/CLAIM_X_D4.txt`.

**MID tier.** The source leaf is ten elements, so the exit key is an
element rather than a `SUBSTR`. With the `0xC0` witness of 8.6
(`src(10) claim(10) extras(13) vsig [preimage] xsig r m`) the source
block's `ek` sits 33 deep under `exit_sig`, 34 in `CLAIM^hx`, and the
check is `33 OP_PICK OP_CHECKSIGVERIFY` straight after the prologue: 4
bytes, as `UPDATE^x` over `UPDATE` in this tier (`EXIT_CONSENT_MID(k)`
in `spec/scripts/structured/`). Everything after it is the `0xC0` script
of 8.6 unchanged. Listing: `spec/scripts/MID_CLAIM_X_D4.txt`.

**CCV tier.** Under `0xC2` numerics the check is FULL's, token for
token (`EXIT_CONSENT(3)`, `EXIT_CONSENT(4)` under the hash lock), run
immediately after `PROLOGUE_CCV`; under `0xC0` it is the MID
tier's. The rest is the tier's `CLAIM` or `CLAIM^h` (4.6). Listings:
`spec/scripts/CCV_CLAIM_X_D4.txt`, `spec/scripts/CCV0_CLAIM_X_D4.txt`.

### 8.7 EVICT_SUBTREE_h

Witness: `dir_{D-1} sc_{D-1} … dir_h sc_h  leaf_{2^h−1} … leaf_0  sig  r  m`
(`leaf_0` on top; each `leaf_i` is 116 bytes or empty).

```
PROLOGUE <OPERATOR_KEY> OP_CHECKSIGVERIFY          # …leaves            | m r
OP_1 OP_TOALTSTACK <TAG_NODE>                      # T                  | m r idx
POSTORDER(h)                                       # T oh os            | m r idx
OP_FROMALTSTACK OP_DROP <E_h.hash> OP_0            # T oh os E_h 0
LEVEL × (D − h)
CHECK_OLD FINAL
```

`POSTORDER(h)` is generated recursively: `POSTORDER(0)` is `LEAF_STEP`;
`POSTORDER(k)` is `POSTORDER(k−1) POSTORDER(k−1) HASH_STEP`. The generator
tracks the number of machine elements above `T`, so every `OP_PICK` and
`OP_ROLL` depth is a constant.

**`LEAF_STEP`** — rolls the next leaf element up from below `T` and
converts it to a node, paying it out if non-empty:

```
<d+1> OP_ROLL                                      # … leaf_or_empty
OP_SIZE OP_0NOTEQUAL
OP_IF
  OP_SIZE 116 OP_EQUALVERIFY
  OP_DUP 72 32 OP_SUBSTR <OPERATOR_KEY> OP_EQUALVERIFY
  OP_DUP 104 OP_4 OP_SUBSTR OP_CHECKLOCKTIMEVERIFY OP_DROP
  OP_FROMALTSTACK OP_DUP OP_1ADD OP_TOALTSTACK     # leaf idx           | … idx+1
  <SEL_OUT_SINGLE> OP_TX                           # leaf amt spk
  <0x5120> OP_3 OP_PICK OP_8 32 OP_SUBSTR OP_CAT OP_EQUALVERIFY
  OP_OVER OP_8 OP_LEFT OP_NUMEQUALVERIFY           # leaf   (exact payout)
  LEAF_ACC                                         # oh os
OP_ELSE
  OP_DROP <EMPTY_LEAF_HASH> OP_0                   # E_0
OP_ENDIF
```

**`HASH_STEP`** — `[T … lh ls rh rs] → [T … ph ps]`:

```
OP_2 OP_PICK OP_OVER OP_ADD OP_TOALTSTACK          # lh ls rh rs        | … ps
PAD8 OP_CAT OP_SWAP PAD8 OP_ROT OP_SWAP OP_CAT OP_SWAP OP_CAT   # lh||enc64(ls)||rh||enc64(rs)
<t> OP_PICK OP_SWAP OP_CAT OP_SHA256               # ph
OP_FROMALTSTACK                                    # ph ps
```

The output index is kept on the altstack and passed to `OP_TX` dynamically,
so empty positions consume no output.

In the MID tier a leaf is thirteen witness elements, and rolling each one
up past the machine stack would cost about 40 bytes per position, so the
leaf steps are hoisted into a pre-pass that runs at the top of the stack
before `T` is pushed. Witness: `zf wf zi wi  levels(D − h)  pads  slot_{2^h−1}
… slot_0  sig  r  m`, where a present slot is `leaf(10) ea_num ze we 0x01`
(the exit witness of 8.3 plus a flag) and an empty one is a single empty
element:

```
PROLOGUE <OPERATOR_KEY> OP_CHECKSIGVERIFY OP_1     # … slots idx          | m r
EVICT_LEAF_STEP × 2^h                              # idx                  | m r (s sc) × 2^h
OP_DROP <TAG_NODE>                                 # T
HASH_PASS(h)                                       # T oh os              | m r
<E_h.hash> OP_0  LEVEL_MID × (D − h)  CHECK_OLD FINAL
```

`EVICT_LEAF_STEP` takes the flag (`OP_SWAP OP_IF`, so `MINIMALIF` makes it
exact); for a present leaf it checks `CLTV(NONNEG(ea_num))`, `PADZ(ea_num) ==
evict_after`, `evictor_key == OPERATOR_KEY` and the exact payout to the
next output as in FULL, then parks the node on the altstack as the pair
`(s, sc)` with `sc = H_leaf(leaf) || amount || 0x01`, the 41-byte form a
parent hashes (a leaf's `enc64` is its own amount field, so leaves need no
pad). An empty slot parks `(0, E_0.hash || enc64(0))`. `HASH_PASS(h)` pops
the pairs back last position first and combines them in mirrored
post-order: `[Rsc Rs Lsc Ls] → [psc ps]`, hashing `T || Lsc || Rsc`, with
`psc = ph || ENC64(ps)` taking one `PADZ` pad pair from directly below `T`
for every internal node except the subtree root. The witness lists the pad
pairs so that the first consumed is on top
(`evict_subtree_pad_nodes` in `tools/layertree_mid.py`). Listing:
`spec/scripts/MID_EVICT_SUBTREE_2_D4.txt`; the stack bound is in 4.5.

Every MID macro that takes a number from the witness into a sum
(`LEVEL_MID`'s sibling sum, `LEAF_JOIN`'s amount, the dense join block's
`new_sum`) opens with `NONNEG` (`OP_DUP OP_DUP OP_ABS OP_EQUALVERIFY`,
4.5, 10.6), so that a four-byte `CScriptNum` with its top bit set, which
`PADZ` would otherwise accept as the `le32` of a value in `[2^31, 2^32)`,
cannot enter the fold as a negative number. The MIN tier and the CCV
tier's `0xC0` scripts share these macros. The macro definitions are in
`spec/scripts/structured/MACROS_MID.txt`.

### 8.8 Sizes

Script sizes are `base + 88·levels` (dense) or `base + 135·levels`
(sparse). Witness data (paths, leaves, signatures, `r`, `m`) is
`41·levels + constant` (dense: a 40-byte sibling and a direction element
of one byte or none per level, 129 WU per level with the script) or
`41·(non-empty siblings) + levels + constant` (sparse). Full tables from the
simulator, including varops consumed, are in `spec/scripts/sizes.md`; see
section 11.

### 8.9 REWRITE_h

Witness: `dir_{D-1} sc_{D-1} … dir_h sc_h  block_{2^h−1} … block_0  sig_op
r  m`, with `block_i = [xsig_i] [sig_i] new_i old_i` (`old_0` on top;
each element is 116 bytes or empty, and `new_i` may instead be a one-byte
element, the unchanged marker for "`old_i`" (`0x01` by convention; the step
tests only `OP_SIZE OP_1 OP_EQUAL`, so any one-byte value serves, 7.9), or
an 8-byte element `le64(a)`, the amount-only element for "`old_i` with its
amount replaced by `a`" (the step tests only `OP_SIZE OP_8 OP_EQUAL`);
`sig_i` only where 7.9 rule 3 requires it,
`xsig_i` only under `^x` and only where `sig_i` is present).

```
PROLOGUE <OPERATOR_KEY> OP_CHECKSIGVERIFY          # …blocks            | m r
OP_1 OP_TOALTSTACK                                 #                    | m r idx
<EMPTY_LEAF_HASH> <TAG_LEAF> <TAG_NODE>            # Z L T
POSTORDER2(h)                                      # Z L T oh os nh ns  | m r idx
OP_FROMALTSTACK OP_DROP                            # drop idx
OP_6 OP_ROLL OP_DROP OP_5 OP_ROLL OP_DROP          # T oh os nh ns      (drop Z, L)
LEVEL × (D − h)
CHECK_OLD FINAL
```

`POSTORDER2(h)` is 8.7's `POSTORDER(h)` with `REWRITE_STEP` for
`LEAF_STEP` and `HASH_STEP2` for `HASH_STEP`: every position yields four
machine elements `oh os nh ns` instead of two, and the generator's
machine depth `d` advances by four. The two constants `Z` (`E_0.hash`)
and `L` (the `TAG_LEAF` prefix) are pushed once and picked by every
position; inline they would cost 186 bytes per position.

**`REWRITE_STEP(d)`** — rolls a position's old and new elements up from
below `Z`, applies 7.9 rules 3 and 5, and converts both to nodes:

```
<d+3> OP_ROLL <d+4> OP_ROLL                        # … old new
OP_SIZE OP_1 OP_EQUAL OP_IF OP_DROP OP_DUP OP_ENDIF   # new := old if new is the marker
OP_SIZE OP_8 OP_EQUAL OP_IF OP_OVER 108 OP_RIGHT OP_CAT OP_ENDIF   # new := new || old[8:] if new is amount-only
OP_2DUP OP_EQUAL OP_NOTIF                          # -- changed --
  OP_OVER OP_SIZE OP_NIP OP_0NOTEQUAL OP_IF        # -- old is a leaf --
    OP_DUP OP_SIZE OP_NIP OP_0NOTEQUAL OP_IF       # -- new is a leaf: rewrite --
      OP_2DUP OP_8 108 OP_SUBSTR OP_SWAP OP_8 108 OP_SUBSTR OP_EQUAL   # old new same_rest
      OP_IF OP_2DUP OP_SWAP OP_8 OP_LEFT OP_SWAP OP_8 OP_LEFT OP_LESSTHANOREQUAL
      OP_OVER OP_4 OP_RIGHT <SEQ_FINAL> OP_EQUAL OP_NOT OP_BOOLAND   # … and seq != SEQ_FINAL
      OP_ELSE OP_0 OP_ENDIF                        # old new exempt   (amount-only increase)
      OP_NOTIF OWNER_AUTH(d) OP_ENDIF
    OP_ELSE                                        # -- new is empty: exit --
      OWNER_AUTH(d)
      OP_FROMALTSTACK OP_DUP OP_1ADD OP_TOALTSTACK # old new idx        | … idx+1
      <SEL_OUT_SINGLE> OP_TX                       # old new amt spk
      <0x5120> OP_4 OP_PICK OP_8 32 OP_SUBSTR OP_CAT OP_EQUALVERIFY
      OP_2 OP_PICK OP_8 OP_LEFT OP_NUMEQUALVERIFY  # old new            (exact payout)
    OP_ENDIF
  OP_ENDIF                                         # (old empty: a join, operator only)
OP_ENDIF                                           # (unchanged)
OP_SWAP ELEM_NODE(d+4, d+3)                        # new oh os
OP_ROT  ELEM_NODE(d+5, d+4)                        # oh os nh ns
```

**`OWNER_AUTH(d)`** — `<d+5> OP_ROLL OP_2 OP_PICK 40 32 OP_SUBSTR
OP_CHECKSIGVERIFY`, consuming the next witness element as the old owner's
signature; under `^x` it is followed by `<d+5> OP_ROLL OP_2 OP_PICK OP_8 32
OP_SUBSTR OP_CHECKSIGVERIFY` for the exit key.

**`ELEM_NODE(k_L, k_Z)`** — `[elem] → [h s]`:

```
OP_SIZE OP_0NOTEQUAL
OP_IF   OP_SIZE 116 OP_EQUALVERIFY
        OP_DUP OP_8 OP_LEFT OP_SWAP                # amt leaf
        <k_L> OP_PICK OP_SWAP OP_CAT OP_SHA256 OP_SWAP   # H_leaf(leaf) amt
OP_ELSE OP_DROP <k_Z> OP_PICK OP_0                 # E_0.hash 0
OP_ENDIF
```

**`HASH_STEP2(d)`** — `[T … loh los lnh lns roh ros rnh rns] → [T … poh
pos pnh pns]`: `OP_2SWAP OP_7 OP_ROLL OP_7 OP_ROLL OP_2SWAP HASH_STEP(d)
OP_2SWAP OP_5 OP_ROLL OP_5 OP_ROLL OP_2SWAP HASH_STEP(d − 2)`; the eight
nodes are on top, so only the `HASH_STEP` pick depths vary with `d`.

A one-byte new element is replaced by a copy of the old one before
anything else looks at it, so an unchanged leaf is published once and the
equality test, the exemption and `ELEM_NODE` see two full copies; a full
second copy remains valid, and a one-byte old element fails `ELEM_NODE`'s
size check, which is what confines the marker to the new element (7.9).
The marker costs 7 bytes of script per position and saves 115 bytes of
witness, about 29 vB, per unchanged position. Because the script decides
from the two elements whether to roll a signature, the witness carries
none for an unchanged position, an amount-only increase or a join, and a
witness that supplies one anyway fails: the stray element is consumed as
the next position's old element. The `SEQ_FINAL` test reads the last four
bytes of the new element, which `same_rest` has just shown equal the old
one's `seq`, so the constant is the tier's `SEQ_FINAL` and nothing comes from
the witness; it is 11 bytes per position.

An 8-byte new element is replaced by itself followed by the last 108 bytes
of the old element (`LEAF_BODY`) in the same place, so the rules see two
full leaves that differ in the amount field alone and `same_rest` holds by
construction. Against an empty old element there is no body to append
(`108 OP_RIGHT` returns the empty element unchanged, section 4.1 item 3, so the `OP_CAT` leaves the 8 bytes alone) and `ELEM_NODE`'s size
check rejects the result, which is what makes an amount-only element
against `E_0` fail; as an old element
the 8 bytes fail the same check, and a 7-byte or 9-byte new element is
neither a form of this list nor 116 bytes. The expansion costs 10 bytes of
script per position (2.5 vB) and saves 108 bytes of witness (27 vB) in each
position that uses it, so a rewrite gains once a tenth of its positions
change in their amount alone, as a top-up, a payment between members or an
R3 settlement does. The reclaim form's R3 cross-check (`TRANSFER_CHECK`)
reads the right sibling's new element before the right step has expanded
it, so it takes the same size test: an 8-byte element has its old
element's body by construction and is compared on its first eight bytes,
which costs 8 bytes more in every left step. Listing:
`spec/scripts/REWRITE_2_D8.txt`. Measured sizes are in 11.

**MID tier.** Under `0xC0` numerics the rewrite is built like the MID
sweep (8.7): a pre-pass at the top of the stack reduces every position in
order and parks its two nodes on the altstack, and a hash pass folds them
in mirrored post-order, running `HASH_STEP` twice per internal node (the
old pair first, each taking its `PADZ` pad pair from directly below `T`).
Each position is two slots, the old element and the new element, a slot
being `leaf(10) 0x01` or one empty element, with `sig_i` (and `xsig_i`)
below them as in FULL; the new slot may instead be the single element
`0x02`, the tier's unchanged marker (`0x01` being a slot's presence
flag), in which case the step converts the old slot's node once, parks it
as both the old and the new pair, and runs nothing else for the position,
so an unchanged leaf costs its eleven elements and one more. The new slot
may also be `amt_num za wa 0x03`, the tier's amount-only slot (below).
Otherwise `REWRITE_STEP` has no `OP_SUBSTR`, so it decides
rules 3 and 5 from the leaf's fields before they are re-joined: the old
slot is reduced to `[amt8 rest ek ok fin amt]` and the new slot to
`[amt8 rest amt]`, where `rest` is the six fields after the amount
joined by `OP_CAT` (`leaf[8:]`), `fin` is `seq == SEQ_FINAL`
(`0x7FFFFFFF`, compared as bytes) and `amt` is the amount as a
`NONNEG`-checked number bound to `amt8` by `PADZ`. "Unchanged" is `rest`
and `amt8` equal, the amount-only exemption is `rest` equal, `amt_old ≤
amt_new` and not `fin`, the signature check takes `ok`, and the exit
payout takes `ek` and `amt8`. The `TAG_LEAF` prefix and `E_0`'s 41-byte
node are hoisted as in FULL: they travel with the output index as `[idx L
Z]` on top of the remaining witness, are parked on the altstack while a
position's slots are reduced, and are picked by the node conversion.
The seven field-size checks run on both slots of every position; they
are what pins `seq` to four bytes for the `SEQ_FINAL` comparison and
`ok` and `ek` to 32 bytes for the signature checks, since a 31-byte key
would be an unknown key type that `OP_CHECKSIGVERIFY` accepts. The
witness layout and the stack bound are in 4.5. Listing:
`spec/scripts/MID_REWRITE_2_D4.txt`.

*Amount-only slot.* A new slot `amt_num za wa 0x03` stands for the old leaf
with its amount replaced by the number `amt_num`: four elements of five to
nine bytes in place of the eleven elements of a leaf slot, 116 bytes and
seven elements fewer. It is expanded where the new slot would be reduced,
after the old slot has been, to the same `[amt8 rest amt]` a leaf slot
gives, with `rest` copied from the old slot's `[amt8 rest ek ok fin amt]`,
so every rule below it reads the same three items:

```
OP_6 OP_ROLL OP_DROP                           # amt_num za wa X(6)   (drop the flag 0x03)
OP_8 OP_ROLL OP_8 OP_ROLL OP_8 OP_ROLL         # X amt_num za wa
OP_2 OP_PICK NONNEG OP_TOALTSTACK              # X amt_num za wa      | amt
PADZ <ZERO4> OP_CAT                            # X amt8               (= le64(amt))
OP_5 OP_PICK OP_SIZE OP_0NOTEQUAL OP_VERIFY    # X amt8 rest          (rest copied from X; empty = no old leaf)
OP_FROMALTSTACK                                # X amt8 rest amt
(OP_8 OP_ROLL) × 6                             # amt8 rest amt X
```

This is the cheapest form that is unambiguous, for three reasons. The
slot's leaf fields are the old leaf's, so the only new information is the
amount, and it arrives as the minimal number with the `PADZ` pad that every
MID amount needs; `amt8` is then `le64` of it, derived and not supplied, so
nothing has to be bound to anything. The flag `0x03` sits on top beside
`0x01` (a leaf's presence) and `0x02` (the marker), so the test is a
`PICK`, a one-byte constant and `OP_EQUAL`, and `MINIMALIF` rejects any
other flag at the next `OP_IF`. And the slot is consumed from the same
fixed depth as a leaf slot, below the old slot's reduced block, so the
decision block and the signature rolls are untouched. What costs bytes is
the old slot's block `X` being on top of the new slot: the three amount
elements are rolled above it and `X` is rolled back above the new block,
because the rules read `C_new` below `C_old`. The `OP_SIZE OP_0NOTEQUAL
OP_VERIFY` is what fails an amount-only slot against an empty old slot: an
empty block has no `rest`, and without the check the new node would be
`E_0` beside a non-zero sum. The step grows by 65 bytes in the plain form
(16 vB) and 69 in the reclaim form, whose `X` has two more items, against
116 bytes (29 vB) of witness saved per amount-only position, so under `0xC0`
the encoding gains only where more than about 56% of a rewrite's positions
change in their amount alone. The negative number, the non-minimal number,
the nonzero pad, the missing element and any other flag all fail in the
suites (14).

**CCV tier.** Under `0xC2` numerics the rewrite is this section's
machine with `PROLOGUE` replaced by `PROLOGUE_CCV` (no `r`, no `m`), `CHECK_OLD` and `FINAL`
the CCV tier's (4.6) and the exit payout of `REWRITE_STEP` one
`CHECK_OUTPUT|DEDUCT` call in place of the P2TR compare:

```
OP_FROMALTSTACK OP_DUP OP_1ADD OP_TOALTSTACK   # old new idx          | … idx+1
OP_DUP OP_TOALTSTACK                           # old new idx          | … idx+1 idx
<> OP_SWAP OP_3 OP_PICK OP_8 32 OP_SUBSTR      # old new <> idx ek
<> OP_2 OP_CHECKCONTRACTVERIFY                 # old new              (DEDUCT payout)
OP_FROMALTSTACK <SEL_OUT_SINGLE> OP_TX OP_DROP # old new amt
OP_2 OP_PICK OP_8 OP_LEFT OP_NUMEQUALVERIFY    # old new              (exact payout)
```

The `OWNER_AUTH`, `ELEM_NODE` and `HASH_STEP2` macros and every roll
depth are unchanged, so the `0xC2` `REWRITE_STEP` is FULL's plus 4
bytes. The script ends in `CHECK_OLD` and `FINAL_SEL` (8.5), and the
witness has the output-0 mode flag of 4.6 as its very bottom element
(empty for assign, `0x01` for `DEDUCT` exactly when the new sum is below
the input amount less the payouts), so a rewrite that lowers the tree's
total, which 7.9 rule 6 leaves free for the transaction, is spendable;
the reclaim forms use the same flag. Under `0xC0` numerics the rewrite is the MID machine above with
the same two bindings replaced and `REWRITE_PAY` as a `DEDUCT` call on
the old slot's exit-key element (five deep once the empty data operand
and the index are in place) followed by the byte equality of the `OP_TX`
amount with `amt8` (4 bytes over MID's). Both forms are tree-creation
parameters of `CCVTreeOptions` (`rewrite_heights`, `rewrite_x`), ordered
after `SPLIT` and before `DETACH_h` in the taptree, and a detached child
keeps the heights that fit it (7.10 rule 3). Listings:
`spec/scripts/CCV_REWRITE_2_D8.txt`, `spec/scripts/CCV0_REWRITE_2_D4.txt`.

### 8.10 DETACH_h

Witness: `dir_{D-1} sc_{D-1} … dir_h sc_h  R_h  sum_h8  sig  r  m`. The
script is `JOIN_h` with the roles of the old and new node exchanged and one
output check added:

```
PROLOGUE <OPERATOR_KEY> OP_CHECKSIGVERIFY          # R_h sum8           | m r
OP_SIZE OP_8 OP_EQUALVERIFY
OP_OVER OP_SIZE 32 OP_EQUALVERIFY OP_DROP          # R_h sum8
OP_OVER <m_h> TREE_SPK                             # R_h sum8 TREE_SPK(R_h, m_h)
OP_1 <SEL_OUT_SINGLE> OP_TX                        # R_h sum8 spk1 amt1 spk1'
OP_ROT OP_EQUALVERIFY                              # R_h sum8 amt1
OP_OVER OP_NUMEQUALVERIFY                          # R_h sum8           (output 1 pays sum_h)
<TAG_NODE> OP_ROT OP_ROT                           # T R_h sum8
<E_h.hash> OP_0                                    # T R_h sum8 E_h.hash 0
LEVEL × (D − h)
CHECK_OLD FINAL
```

`m_h` is a 32-byte constant of the script (7.10 rule 3); the reference
generator computes it as `detached_taptree_root(h, OPERATOR_KEY, tree_id,
options)`, `TreeOptions.at_depth(h)` being the parent's option set at
depth `h`. The
script is `JOIN_h` plus 235 bytes, almost all of them the second
`TREE_SPK`. Listing: `spec/scripts/DETACH_2_D8.txt`.

**MID tier.** Output 1's scriptPubKey is recomputed with `TREE_SPK_MIN`
(4.4) under `m_h`, as the prologue recomputes the input's, and the
subtree sum arrives as a minimal number with its `PADZ` pad, as every
number does in this encoding: witness `zf wf zi wi [levels h..D-1] R_h
sum_num zs ws sig r m`. After the operator's signature `NONNEG` checks
the number and parks it, `LE64` turns number and pad into
`le64(sum_h)`, `OP_OVER <m_h> TREE_SPK_MIN OP_1 <SEL_OUT_SINGLE> OP_TX
OP_ROT OP_EQUALVERIFY OP_EQUALVERIFY` pins output 1 to that scriptPubKey
and to that amount as bytes, and the number comes back as the old
node's sum for `LEVEL_MID × (D − h)`, `CHECK_OLD` and `FINAL`. The
script is the MID `JOIN_h` plus 250 bytes, the second `TREE_SPK_MIN`
among them (`DETACH_8` at `D = 16`: 2,174 / 534 bytes against FULL's
1,548 / 497). The witness is `9(D − h) + 11` elements below `sig r m`
and shrinks with `h`, so the 1,000-element bound that caps the MID
sweep and rewrite (4.5) binds nothing here: 86 elements at the peak for
`DETACH_8` at `D = 16`. `m_h` is the parent's MID option set compiled
at depth `h` (`layertree_mid.TreeOptions`, the MID counterpart of
`TreeOptions`, 7.10 rule 3). Listing: `spec/scripts/MID_DETACH_2_D8.txt`.

**CCV tier.** The second `TREE_SPK` becomes one CCV call (4.6): after the
operator's signature and the two size checks, `OP_OVER <1> <> <m_h> <2>
OP_CHECKCONTRACTVERIFY` binds output 1 to the CCV tree output of `R_h`
under `m_h` and deducts its amount, `<1> <SEL_OUT_SINGLE> OP_TX OP_DROP
OP_OVER OP_NUMEQUALVERIFY` pins that amount to `sum_h`, and the rest is
the CCV `JOIN_h` with the old and new node exchanged: `LEVEL × (D − h)`,
`CHECK_OLD_CCV`, `FINAL_CCV`. The witness is `dir_{D-1} sc_{D-1} … dir_h
sc_h R_h sum_h8 sig`, with no `r` and no `m`. The script is the CCV
`JOIN_h` plus 45 bytes, the 32-byte `m_h` among them, against FULL's 235.
Under `0xC0` numerics the witness is `zf wf zi wi [levels] R_h sum_num zs
ws sig`: the sum is a minimal number with its `PADZ` pad, checked by
`NONNEG` before it enters the fold, and its `le64` is compared with
output 1's amount as bytes. Listings: `spec/scripts/CCV_DETACH_2_D8.txt`,
`spec/scripts/CCV0_DETACH_2_D8.txt`.

### 8.11 MIN witness framing and standardness

The MIN tier reconstructs the BIP-341 signature message (`Epoch(0x00) ||
hash_type(0x00) || nVersion || nLockTime || sha_prevouts || sha_amounts ||
sha_scriptpubkeys || sha_sequences || sha_outputs || spend_type(0x02) ||
input_index(0) || tapleaf_hash || key_version(0x00) || codesep_pos(-1)`)
from witness-supplied slices (`sighash_tail` in `tools/layertree_min.py`,
`minSighashTail` in `script/min.go`). To prevent cross-field concatenation
splicing across BIP-341 digest boundaries and enforce the fixed two-input
transaction shape (4.5), the script MUST verify the exact byte length of
every fixed-width witness slice with `OP_SIZE <N> OP_EQUALVERIFY` before
concatenation: `ver` (4 bytes), `lock` (4 bytes), `sha_prevouts` (32 bytes),
`sha_seqs` (32 bytes), `tapleaf` (32 bytes), and `amt_in1` (8 bytes, pinning
`sha_amounts` to two 8-byte input amounts), and MUST verify that the
serialised fee-input scriptPubKey `spk_in1_ser` is a single length-prefixed
script (`spk_in1_ser[0] + 1 == size(spk_in1_ser)`, pinning
`sha_scriptpubkeys` to two inputs). Without these framing checks, variable
lengths let witness slices shift `D_amt`, `D_spk` and `D_out` onto attacker-chosen
fields such as `sha_sequences` and unbind `tx.vout` or `(r, m)`.

*(informative)* Its `EXIT_1` and `SPLIT`
pass every output beyond the ones the script constrains as one raw
element, `extra_outs` (`tools/layertree_min.py`), which the script
concatenates into the output hash. Consensus bounds that element at 520
bytes under tapleaf `0xC0` (and the total concatenated output preimage
`fixed_outs || extra_outs` at 520 bytes per `OP_CAT`). Policy is tighter: Bitcoin Core relays a
`0xC0` tapscript spend only if no witness item exceeds 80 bytes
(`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`, section 15). A serialised P2TR
output is 43 bytes and a Pay-to-Anchor output 13, so one P2TR change
output plus an anchor (56 bytes) fits and two P2TR change outputs (86
bytes) do not: such a MIN transaction is valid but not relayed by default
nodes today. This is a policy limit, not a consensus one; a spender keeps
`extra_outs` under 80 bytes (one change output, an anchor if any), and a
future revision of the generator could split the element per output at
the cost of one `OP_CAT` each. Every other witness element in the `0xC0`
tiers is at most 64 bytes (10.10). The simulator checks consensus limits
(520-byte elements, 1,000 stack elements) and the `MINIMALDATA` rules,
not this standardness rule.

## 9. Off-Chain Protocol

This section specifies the behaviour of operators and participants around
the on-chain transitions. Messages between operator and participants are
transported by any authenticated channel; their encoding is out of scope.

### 9.1 Tree creation

The operator chooses `D`, `OPERATOR_KEY`, `tree_id` and the set of `JOIN`
heights, builds the taptree (section 6.2) and publishes `(D, OPERATOR_KEY,
tree_id, heights, m)`. Participants MUST recompute `m` from the parameters
before treating a tree output as a LayerTree; since `CLAIM` carries
`tree_id`, a wrong `tree_id` fails that check.

### 9.2 Joining

To add participants the operator prepares a `JOIN_h` transaction:

1. The operator chooses an empty position `(h, i)` and builds the subtree
   of new leaves, obtaining `(new_hash, new_sum)`.
2. To each prospective member `U` the operator sends: the unsigned
   transaction, `U`'s leaf, `U`'s sibling path *within the subtree*, the
   sibling path of `(h, i)` in the current tree, `r` and `m`.
3. `U` MUST verify, before signing any input: (a) input 0 spends an
   unspent output with scriptPubKey `TREE_SPK(r, m)` and amount `S`; (b)
   `fold(E_h, path) = (r, S)`; (c) `fold(U.leaf, subtree path)` equals
   `(new_hash, new_sum)`, recomputing every sum, and the subtree path has
   exactly `h` levels, so that the leaf lands at depth `D` (`JOIN_h`
   checks only the slot and the sum, and a leaf grafted shallower sits
   where no transition's `D`-level path can reach it); (d) output 0 is
   `TREE_SPK(r', m)` with amount `S + new_sum`, where `r'` is `fold` of the
   new node; (e) `U`'s leaf fields are as agreed; (f) `U`'s own inputs and
   change are as agreed. `U` then signs its inputs with `SIGHASH_DEFAULT`
   (or `SIGHASH_ALL`).
4. The operator signs input 0 (`OPERATOR_KEY`) and broadcasts.

A member's funds are safe by construction: the only transaction that can
spend `U`'s input is one whose output 0 commits to a root containing `U`'s
leaf. In step 3(e), `U` MUST also verify the field bounds of 5.2 (including
`amount > 0`, `amount < 2^51`, `evict_after < 500,000,000` and, under `0xC0`
sparse profiles, `24 ≤ D ≤ 31` and minimal-positive `pos_lo`) and that the
supplied inclusion proof binds the expected tree depth `D` and leaf height
`0` with no unused high bits set in its position or sparse bitmap. `U` MUST
take `D` from the tree's creation options and never from the offer. `U` MUST
retain the tree's creation option set `TreeOptions` (6.2, 9.1; or
precomputed `(h, m_h, exit_script_h, control_block_h)` for every supported
`DETACH_h` height) alongside its leaf, both paths, `r`, `r'` and the
transaction id, so that it can construct a unilateral exit if its cohort is
later detached (7.10, section 9.7).

A member re-joining a tree it has left, or any tree of the same lineage
(7.10), MUST NOT do so with an `(owner_key, nonce, seq)` it has held
there before, and a fresh `nonce` is RECOMMENDED on every join. In a tree
created with `EXIT_K^t` (7.2 rule 7) an exit authorisation binds
`tree_id` and the leaf's body and nothing else, so a leaf whose body
matches an earlier one's, whatever its amount, revives every
authorisation ever published for it: whoever
kept one could then force the member out again, at the holder's fee and
time, with the member's funds paid to its own `exit_key`. The rule costs
nothing and holds in every tier, so a member need not know which variant
the tree carries.

*(informative)* A self-funded `JOIN_h` is a signing round among the
joiners. Every member signs the same transaction, and its output 0
commits to the subtree holding every new leaf, so the cohort must be
fixed before anyone signs, and a member who withdraws, changes its leaf or
never signs invalidates every other member's signature; the operator then
rebuilds the subtree and collects signatures again, with the abort and
retry exposure of a coinjoin or an Ark round. The covenant itself needs
only the operator's signature (7.3 rule 2); the round is the price of
members funding their own leaves on-chain. An operator-funded graft has
no round: the operator fronts the value and is paid off-chain, as the
next two paragraphs describe.

Because every funder signs with `SIGHASH_DEFAULT` or `SIGHASH_ALL`, a
graft with more than one funder cannot be fee-bumped by replacement
without every funder signing again. Such a graft SHOULD carry an
operator change output or a P2A anchor (4.7), so that the operator can
bump it by CPFP without a new signing round, and funders SHOULD expect
fee bumping by CPFP rather than by replacement.

The operator MAY use `JOIN_0` for a single member and MAY fund leaves
itself (for example when providing liquidity to a channel leaf, or when
selling a leaf to a member who pays off-chain).

A member who pays for its leaf off-chain has no input to sign, so step 3
does not protect it. Such a member MUST, before releasing payment, obtain
the confirmed `JOIN_h` transaction, its leaf and its path in the new tree,
and verify that output 0 is an unspent `TREE_SPK(r', m)` and that
`fold(U.leaf, path) = (r', S')`, recomputing every sum. Paying before the
graft confirms trusts the operator to graft; a hash-locked voucher
(7.5.1, 9.6.1) against a source leaf the operator already holds is the
alternative that the covenant enforces. `design/graft.md` discusses the
funding modes.

### 9.3 Exiting and fees

An owner exits with `EXIT_1` at any time without operator involvement. The
transaction MUST pay fees exogenously (an extra input, or an anchor output
funded by an extra input) or endogenously by setting output 1's amount
below `leaf.amount`. Owners SHOULD prefer the endogenous form when they hold
no other coins.

Owners SHOULD first request a cooperative exit from the operator, who can
fold it into its next transition at lower marginal cost; a unilateral
`EXIT_1` conflicts with any pending operator transaction (section 10.5).

In a tree created with `EXIT_K^t` (7.2 rule 7) the owner's part of an
exit is one off-chain signature over `H_exit(tree_id || body(leaf))`, made
once and in advance. Whoever holds it, a watchtower or the operator, builds the
exact-payout exit with its own fee input and rebuilds it against the new
root if a competing spend confirms first (10.5); the owner need not be
online. A cooperative exit is then one message: the owner hands the
operator the authorisation, and the operator includes the leaf as a step
of the next `EXIT_K^t` it builds. The authorisation stays valid until the
leaf changes, and 7.2 rule 7 says what the owner MUST do when an exit it
no longer wants has been published.

### 9.4 Eviction

After `leaf.evict_after`, the evictor MAY publish `EXIT_1` with `is_evict`
set, a lock time of at least `evict_after`, and output 1 paying exactly
`leaf.amount` to `P2TR(leaf.exit_key)`. The evictor pays fees. Operators
SHOULD notify owners before evicting and SHOULD offer an `UPDATE` extending
`evict_after` instead.

Operators SHOULD organise members into **cohorts**: a batch grafted with
`JOIN_h` into one aligned subtree, sharing an `evict_after`. An expired
cohort is swept with one `EVICT_SUBTREE_h` (section 7.7) at a small
fraction of the per-leaf cost of individual evictions (section 11).
A sweep requires a lock time of at least the `evict_after` of every leaf
in the subtree (7.7 rule 2), so one leaf whose lease runs later holds up
the sweep of its whole cohort until that lease passes, and a leaf with
another evictor blocks it outright. Operators SHOULD therefore require
`evictor_key = OPERATOR_KEY` as a condition of joining a cohort subtree.

A renewal in place blocks the sweep the same way: a member renewed by
`UPDATE` keeps its position, and its cohort cannot be swept until the
new lease passes. Renewal SHOULD therefore relocate the leaf into a
cohort whose lease matches the new one, for example by an `UPDATE` that
renews the lease followed by a `SPLIT` of the whole balance into an
empty position of that cohort (the drained position becomes `E_0` and
the carve keeps the renewed terms, 7.5 rule 5), or by a cooperative exit
and a `JOIN_0` there. Operators SHOULD align leases per cohort.

A member whose own lease is later than a cohort's can also carve a leaf
on its own terms into one of that cohort's empty positions, by `SPLIT`
or a voucher it issues itself. 7.5 rule 5 allows this, since the carve
inherits the carver's lease, and it delays the cohort's sweep until the
carver's lease passes. Operators SHOULD keep cohort subtrees full or
detach them (7.10, 10.8).

### 9.5 Updates

`UPDATE` is used for lease renewal, resizing (splice-in with extra inputs,
splice-out to other outputs), rotating keys, or transferring ownership. Both
signers MUST verify the full transaction and all field bounds of 5.2
(including `evict_after < 500,000,000`) before signing; the covenant
enforces only that the tree output's amount tracks the change in the leaf.

**Floor rule.** A merge voucher pays out everything its source holds above
`Y` (7.5.4), so value added to the source under the same body is paid out
too. In any tree whose taptree carries `CLAIM^m` or `CLAIM^hm`, for each
pair of a `tree_id` and a leaf body:

1. once it has signed a merge voucher over the body, the operator MUST NOT
   co-sign a `JOIN`, `UPDATE` or `REWRITE_h`, in any form, whose new state
   holds a leaf with that body, except at the position that already holds
   it and at no more than its present amount. This covers a top-up, a
   move, and a join that brings the body back, in any output of the
   lineage. Nor may it sign a `SPLIT`, or a carve voucher, whose claim
   leaf has that body: it signs those as the owner of the source, and the
   new leaf would hold its own money;
2. once it has co-signed a write that raises a leaf's amount and keeps its
   body, the operator MUST NOT sign a merge voucher over that body. The
   write may still confirm, and the voucher would pay out the increase.

Three more rules keep a carve from producing a body that a merge voucher
names, whether in its claim leaf or in what it leaves of its source. Rules
3 and 4 apply to each `(owner_key, nonce)` in the lineage, because a carve
raises its source's `seq` and can turn one body into another:

3. the operator MUST give each new leaf it owns an `(owner_key, nonce)`
   that no leaf of the lineage has had before and that no unredeemed
   carve voucher gives its claim leaf. A co-signed write that changes a
   leaf, or replaces it in its slot, MAY keep the pair. The claim leaf of
   a carve is always a new leaf, even if the carve drains its source.
   Including a voucher's claim leaf by `JOIN` or `UPDATE` (9.6) settles
   that voucher and does not make a second leaf, if the voucher can no
   longer be redeemed. Signing the same new leaf again is not a second
   leaf if the two transactions conflict, or if a carve voucher is rebuilt
   under 9.6;
4. the operator MUST NOT sign both a merge voucher over a leaf and a carve
   voucher whose claim leaf has the same `(owner_key, nonce)`, in either
   order. A carve voucher can be redeemed against any later state that
   holds its source, so the operator cannot know that it is spent without
   watching the chain. If a carve voucher created the source, the operator
   MUST change its `nonce` by a co-signed write, under the quiet period
   below, before it signs a merge voucher over it. A source created by a
   co-signed write or a `SPLIT` needs no such change;
5. a carve that takes part of a leaf leaves the same leaf with `seq + 1`.
   For each body, the operator MUST NOT sign both a merge voucher over it
   and a `SPLIT` or carve voucher that would leave its source with that
   body, in either order. The carve could otherwise produce the body at
   an amount the level was not computed from, for example when a
   replacement voucher names the body of a decrease that has not
   confirmed, or after a co-signed write has lowered `seq`. A leaf MAY have
   carve vouchers and merge vouchers over its present body. Once one of
   those carves confirms, the operator MUST write another body by a
   co-signed write, under the quiet period below, before it signs a
   merge voucher over the leaf again.

To add value, the operator writes a new body, for example the same leaf
with a higher `seq`. After a carve voucher over the present body has been
signed, or a partial `SPLIT` of it approved, rule 5 rules out `seq + 1`
for this, even if the carve never confirms. The operator can skip a `seq`
or change the `nonce`. The write needs the owner's signature (and, under
`UPDATE^x` and `REWRITE_h^x`, the exit key's) and voids every voucher over
the old body. Whenever a write that changes a source's body needs
replacement vouchers, whether it adds value or not, the operator MUST
compute them from one version of the write, sign them before it signs
that version, and hand them over before the exit key's holder signs. A
version is the tree output a write spends and the root it leaves. Its fee
and its other inputs and outputs can change without making another
version. Here a carve that creates a body with its claim leaf counts as a
write that creates it. For each new body, the operator MUST NOT sign both
a replacement voucher and any version of a write that creates the body
other than the one the voucher was computed from, in either order. To use
another version, it MUST use another body. A co-signed write that lowers a
source and keeps its body MUST NOT have replacement vouchers, since they
could be redeemed at the old amount before it confirms. If it needs them,
it MUST change the body instead. Once the operator has built one, it MUST
NOT sign replacement vouchers over that body. A 7.9 rule 8 transfer is not
such a write, as it pays the recipient.

The same amount is not enough to make two writes one version. If a merge
confirms between them, the second starts from a smaller source, so the
same new amount needs a higher level. A voucher computed from the first
would pay out the difference. The same amount over the same output is not
enough either: one write can replace the source, and the other can keep it
and create the new body beside it.

The ledger enforces this when a write or a carve is built. It records the
first version that creates or moves each body. It marks the body if
another version is built, or a write that lowers the body's amount where
it stands. It refuses a replacement voucher over a marked body, and by
rule 1 it refuses another version once a voucher is recorded. It cannot
check a level, so it does not stop the operator from computing one from a
decrease that keeps the body and has not been built. A voucher for a new
payment needs no such check, since no other version can confirm after the
quiet period. For a `SPLIT`, which the quiet period does not record, that
also relies on signing writes only over a final state. Otherwise an
unconfirmed chain of writes and `SPLIT`s signed in advance could still
remove the body and create it again at another amount. If a write is
rebuilt over another output or with another root before its replacement
vouchers are signed, for example because a member drops out of a batch,
the source needs another body, for example the next `seq` that rule 5
allows.

**Quiet period.** A level is right for one amount of one body, and a
co-signed write that changes the source may confirm late, lose to another
or be reorganised away. Both parties sign such a write only over a state
of the source that each treats as final (10.11). From then until the spend
of that output is final, the operator MUST NOT sign a merge voucher for a
new payment over the source and the recipient MUST NOT release a preimage
on the pair. The write that creates the source, such as the `JOIN` or the
roll of a pending leaf, starts a quiet period too: no voucher over the
new leaf may be relied on until that write is final. Otherwise a
reorganisation can remove the leaf after the preimage is out.
Replacement vouchers are the exception, since they cover only
payments already released. Without this, a level computed from a decrease
that has not confirmed can be redeemed at the old amount, and a payment
released on the old body is lost when the write confirms. A merge and a
7.9 rule 8 transfer are payments to the recipient, not writes in this
sense.

Each party MUST keep a durable record of the tree output each write
spends, made before it signs the write. It MUST check the record and then
its **latest final state**, in that order, and act on the result before it
signs another write. The latest final state is the tree output whose
creation is final and that no final transaction spends. The operator signs
a merge voucher for a new payment, and the recipient releases a preimage,
only if every output recorded for the source has settled and the source is
in that state. An output has settled once a final transaction spends it,
or conflicts with the transaction that created it or one of that
transaction's ancestors. An older final state is not enough, since a later
write may have changed the source. If the states were checked in the other
order, a write could become final in between, and the party would act on
the source as it was before that write. A party that cannot tell MUST NOT
sign or release.

In `formal/tla/FloorRule.tla`, both parties are safe under these
rules for one source, at most two writes built at a time and
reorganisations of up to two blocks. The operator builds a write, signs
its replacement vouchers and signs the write in separate steps, then the
recipient signs it, and other steps can come between these. The model
starts with the source already final, so it does not cover its creation.
Removing rule 1, the replacement vouchers, the quiet period or the rule on
versions, comparing versions only by their amounts, or letting a
replacement voucher name a body that a write lowers in place, breaks the
safety of at least one party. The model has no carves. Rule 2 is not
needed there if the operator's quiet period starts when it builds a write,
as in the code, but it is if the quiet period starts when the operator
signs. It stays because the record can enforce it without the chain.
Signing writes only over a final state is not needed there either, now
that each new body has one version. It stays because the model covers only
one source, with no other leaves or carves, and a `SPLIT` can need it.

The operator MUST make each record durable before it releases the
signature, and MUST NOT remove one, including on a reorganisation. The
records for rules 1, 2, 4 and 5 do not depend on what has confirmed, so
they need no view of the chain. The five rules protect the operator, and
it signs everything they cover, so only the operator loses by breaking
one. `FloorLedger` in `txn/floors.go` implements rules 1, 2, 4 and 5. An
operator of such a tree MUST sign merge vouchers for new payments with
`SignPaymentVoucher`, those that cover only released payments with
`SignReplacementVoucher`, and its carve vouchers with `SignCarveVoucher`.
These record what they sign first. It MUST also set `TreeState.Ledger`, so
that the builders check the record. `SignVoucher`, `SignVoucherH` and `Voucher.Sign` in `msg` keep no
record and are for other owners. The ledger enforces rule 3 in part. It
refuses a new leaf whose pair has had a merge voucher. In a write, it also
refuses one whose pair another leaf of the new state has, and in a carve,
one whose pair any leaf of the old state has. It does not see other trees
of the lineage, writes or splits that have not confirmed, or a pair whose
leaf left without a merge voucher. It lets a write create a leaf with a
pair that a carve voucher gives its claim leaf, and it does not tell a
second claim leaf with that pair from a rebuilt voucher. Rule 4 bars all
of these last leaves from having merge vouchers. The operator keeps the
rest of rule 3 itself.

`QuietPeriod` in `txn/quiet.go` checks the quiet period for both parties.
Each has its own, with its own store and its own view of what is final,
and one MUST serve everything that signs writes or makes payments for that
party. The operator's ledger cannot be created without one. In a tree
that has merges, with `TreeState.Ledger` set, the operator's `JOIN`,
`UPDATE` and `REWRITE_h` builders record every leaf they change, except
the pair of a 7.9 rule 8 transfer. This includes writes that only the
operator signs, such as a top-up or a roll. They record a write when they
build it, so one that is never signed also starts a quiet period. It lasts
until the output the write would spend has settled. If nothing else spends
that output, the operator can end it by spending the output itself and
waiting until that spend is final. If the output was on a branch that
never confirmed, the operator's view of the chain needs the transactions
that led to it to tell that the branch is dead. `SignPaymentVoucher` refuses
during one. A recipient MUST sign each transaction that changes its source
inside `SignWrite`, and MUST release preimages with `ReleasePreimage`,
which also checks that the voucher is over the source in that state and
is redeemed by the preimage. Each holds one lock from its check to its
signature or release.

The code relies on the caller for the rest. The caller supplies a correct
view of the chain, and checks the source's path to the tree output and
that the tree carries `tree_id`. It uses `SignReplacementVoucher` only for
released payments. A recipient records each payment as released before
it sends the preimage, checks that replacement vouchers cover all of them
before it signs a write, and makes the other checks of 9.6.3 rule 2,
including that `Y` is 0 or at least `DUST_MIN`. If a payment was recorded
as released but its preimage may not have been sent, for example after a
crash, the recipient makes every check again before it sends it. The
payment still counts as released for replacement vouchers.
Nothing stops a party from signing or releasing without these functions.
They do not check that a write is signed only over a final state of its
source, so each party checks that itself. Other transactions, such as
exits, evictions, `RECLAIM_1` and carves, are not recorded unless a
recipient signs them inside `SignWrite`.

### 9.6 Vouchers

A voucher `(tree_id, source_leaf, claim_leaf, voucher_sig)` MAY be issued
by any leaf owner to any recipient. Issuers MUST NOT issue vouchers whose amounts
sum to more than the source leaf's current amount, MUST track each issued
voucher as an outstanding liability until the source leaf's `seq` exceeds
the value at issuance, and MUST rebuild outstanding vouchers (with the new
`seq`) after any transition that changes a field of the source leaf other
than its amount: a `CLAIM` or `SPLIT`, which advance `seq`, or an
`UPDATE` or `REWRITE_h` that rotates a key, renews the lease or changes
`nonce` or `seq`. A change to the amount alone voids nothing, since the
voucher binds the leaf without it (7.5): a top-up by the operator under
7.9 rule 3 leaves every outstanding voucher redeemable, and so does an
`UPDATE` or `REWRITE_h` by which the issuer pays out of the leaf without
advancing `seq`, so after any decrease the issuer MUST either keep the
outstanding sum within the reduced amount or advance `seq` and rebuild.
A `SPLIT` voids every outstanding voucher against its source exactly as a
`CLAIM` does, and also lowers the balance they draw on, so the rebuilt
set MUST fit the reduced amount. An issuer that tops up a leaf against
which a whole-balance voucher is outstanding SHOULD raise it by at least
`DUST_MIN`, since a smaller top-up leaves that voucher a sub-dust
residual and blocks it under 7.5 rule 6 until the residual reaches the
floor. A `DETACH_h` (7.10) of the subtree holding the
source leaf changes nothing: the detached tree inherits `tree_id` and the
leaf is unchanged, so outstanding vouchers redeem there as issued, given
an empty position for the claim leaf (below). Eviction is different. Once the source leaf's `evict_after` has passed,
its evictor can remove it by `EXIT_1` with `is_evict`, `EXIT_K` or
`EVICT_SUBTREE_h` (7.7), paying the whole balance to the source's
`exit_key`; every outstanding voucher against it is then void, although
the issuer did nothing, and the holder's only recourse is the issuer.

A recipient MUST verify `voucher_sig`, MUST check that `tree_id` is the
value the tree's `CLAIM` scripts carry (it is one of the published
creation parameters from which `m` is recomputed, 9.1), MUST verify that
a leaf with the voucher's source body is currently in the tree at some
position (by obtaining and checking a path) and that its amount covers
the voucher, MUST read the source leaf's `evictor_key` and
`evict_after`, and SHOULD treat a voucher whose source lease has passed,
or will pass before a redemption broadcast now can be expected to
confirm under the bound `Delta(q)` of 10.5, as unsecured credit. A
recipient SHOULD require an issuer's lease to run past the recipient's
own redemption deadline plus `Delta(q)`. A source leaf whose
`evictor_key` is `NUMS` or the recipient's own cannot be evicted out
from under the voucher, and one whose `exit_key` is the recipient's
(the credit leaf of 10.3) pays its whole balance to the recipient when
evicted, so for these the lease check is moot.

A voucher that draws less than the source's whole balance needs an empty
position for its claim leaf (7.5 rule 3); a full-balance voucher uses the
drained source position. The operator controls the supply of empty
positions (10.1), so a recipient SHOULD prefer a full-balance voucher,
or SHOULD verify that an empty position exists in the source's cohort
subtree, which is the whole of the tree once that cohort is detached
(7.10), and redeem before it is filled.

The recipient SHOULD treat the voucher as settled only after (a)
redeeming it via `CLAIM`, or (b) the issuer has included `claim_leaf` via `JOIN`/`UPDATE`
and the recipient has verified inclusion. Until then the recipient bears the
risk that the issuer double-issues against the same balance; the covenant
prevents *over*-redemption, not over-issuance (section 10.3).

*(informative)* Vouchers are the LayerTree analogue of Ark's out-of-round
payments and of the original sketch's signed vouchers: an operator that
keeps a funded bond leaf can pay recipients instantly with a voucher that is
independently redeemable if the operator later disappears. The trust
profiles differ in who can undo the payment before it is settled (10.3): the
issuer, by over-issuing, and the source leaf's evictor once the lease has
passed; an amount-only top-up of the source leaf (7.9 rule 3) voids nothing,
since the message does not bind the amount (7.5).

#### 9.6.1 Hash-locked vouchers and exchanges

A hash-locked voucher (7.5.1) carries the obligations of 9.6 and three more.

An issuer MUST treat a hash-locked voucher as an outstanding liability from
the moment it is signed, exactly as a plain one, and MUST NOT assume it is
dead because a deadline in another protocol has passed: the covenant
enforces no deadline. To retire one, the issuer MUST advance the source
leaf's `seq` (7.5.1) and MUST NOT reuse the same `payment_hash` for a new
voucher against the same leaf until it has.

A recipient MUST NOT treat a hash-locked voucher as payment until it holds
both the voucher and a preimage, and SHOULD redeem promptly once it does,
because the issuer can invalidate the voucher at any time by advancing
`seq`.

Redeeming a hash-locked voucher publishes the preimage on-chain. A party
that holds the same `payment_hash` in another contract (a Lightning HTLC, a
channel-leaf HTLC of Appendix C.4.1, a voucher in another tree) MUST assume
the counterparty in that contract learns the preimage as soon as the
`CLAIM^h` transaction is in a block, and MUST size its own deadlines
accordingly. The shared hash orders the two legs; it does not make the
exchange atomic (9.6.2), which is why a redeemer SHOULD settle or secure
its own leg before broadcasting.

*(informative)* The canonical flow buys a leaf with off-chain funds, for a
recipient holding no on-chain Bitcoin. `A` owns a funded leaf and wants
Lightning liquidity; `B` wants a leaf. `A` draws a preimage `R`, sets
`payment_hash = SHA256(R)`, issues `B` a hash-locked voucher for the leaf,
and offers a Lightning invoice with the same hash. `B` checks the source
leaf's lease as 9.6 and 9.6.2 rule 5 require, then pays the invoice; to
settle it `A` releases `R`, which reaches `B` through the payment. `B` now
redeems the voucher. `B` cannot obtain the leaf without paying, and `A`
cannot take the payment without releasing `R`. `A` keeps the credit risk of
9.6 in the window between issuing and redemption, and `B` keeps the risk
that `A` advances `seq` first; neither is removed by the hash lock, which
orders the exchange rather than securing it. Reversing the roles (`B`
generating `R` and being paid over Lightning) swaps which side carries
which risk. Section 13 item 9 composes the same hash with a channel-leaf
HTLC, giving an exchange with no on-chain step on the channel side.

#### 9.6.2 Pairing a voucher with a channel-leaf HTLC

A `CLAIM^h` voucher is a hash-locked cheque, not an HTLC: the value stays
in the source leaf, and until the redemption confirms the issuer can void
the cheque with a conflicting `EXIT` or `SPLIT` of that leaf. Pairing it
with a channel-leaf HTLC (Appendix C.4.1) that names the same
`payment_hash` therefore gives an ordered exchange, not an atomic swap.
The order is fixed: the HTLC resolves first, its preimage enables the
voucher, and the voucher resolves second (rules 1 and 2); the voucher
holder carries the issuer risk of 9.6.1 from the moment it offers the HTLC
until its `CLAIM^h` confirms (rule 4). Both legs apply the same 32-byte
preimage discipline, so a preimage valid for one is valid for the other by
construction.

The two legs are not symmetric, and the asymmetry drives the rules below.
The HTLC leg has a deadline the chain enforces, `cltv_expiry`, after which
the offerer reclaims it. The voucher leg has none (7.5.1): it stays
redeemable until the issuer advances the source leaf's `seq`.

1. The preimage MUST be generated by the party the **HTLC** pays, not the
   party the voucher pays. That party reveals the preimage in order to
   collect the HTLC, and the revelation is what enables the voucher. If the
   voucher holder generated the preimage, it could redeem the voucher and
   never settle the HTLC.
2. The voucher MUST be the second leg to resolve. An HTLC MUST NOT be left
   waiting on a preimage that appears only when a voucher is redeemed
   on-chain, because the voucher has no deadline and the HTLC does: the
   HTLC would expire while the voucher sat unredeemed. Where this ordering
   cannot be arranged, the parties MUST use two HTLCs instead.
3. A voucher issuer MUST NOT advance the source leaf's `seq` from the
   moment an HTLC naming the same `payment_hash` is offered to it until
   either the voucher has been redeemed or that HTLC has failed or timed
   out. Settling the HTLC does not end this obligation: an issuer that
   collects the HTLC and then voids the voucher has been paid for a voucher
   the counterparty can no longer redeem. Once the HTLC has failed or timed
   out, the issuer retires the voucher as 9.6.1 requires.
4. Rule 3 binds the issuer but no script enforces it, so the voucher holder
   carries the issuer risk of 9.6.1 and 10.3 from the moment it offers the
   HTLC until its `CLAIM^h` confirms. It SHOULD therefore redeem as soon as
   it learns the preimage, and SHOULD NOT treat the swap as complete until
   the `CLAIM^h` is buried deeply enough that the issuer cannot replace it
   in a reorganisation with a transition that advances `seq`. The interval
   between learning the preimage and confirmation includes contention for
   the tree output and is governed by the bound of 10.5, not by a constant.
5. The source leaf's evictor can void the voucher without the issuer
   breaking rule 3, by evicting the source once its lease has passed
   (9.6). Before it offers the HTLC, or pays a Lightning invoice on the
   same hash as in 9.6.1, the voucher holder MUST apply the lease check
   of 9.6 to the source leaf, and SHOULD NOT proceed if the lease can
   pass before the latest time its `CLAIM^h` can be expected to confirm,
   that is, the HTLC's `cltv_expiry` plus `Delta(q)` of 10.5.

*(informative)* Under rule 2 the chain sees at most one leg. In the usual
flow the channel HTLC is settled off-chain by exchanging the preimage, and
only the voucher is redeemed on-chain, so a swap between a channel leaf and
a tree balance costs one `CLAIM^h` transaction and nothing else. Section 13
item 9 notes that both legs are specified; their composition is exercised
by `test_swap` in `tools/test_scripts.py`, which settles both with one
preimage. The deadline reasoning above is exercised block by block by
`tools/test_chan.py` (Appendix C.12): the HTLC payee's sweep reveals the
preimage, the voucher redeems second, and a delta one block below the
budget, an HTLC left waiting on the voucher, and an issuer advancing `seq`
each make the honest party's transaction fail.

#### 9.6.3 The pending-leaf receive

A tree that names `RECLAIM_KEY` and carries `CLAIM^hm`, `UPDATE^x`,
`EXIT^=`, `CLAIM^x` in place of `CLAIM`, and `REWRITE_h^x` in place of
`REWRITE_h`, without `SPLIT`, can receive a Lightning payment
atomically into a member's leaf. The recipient MUST compile `m` from the
tree's options and refuse a tree that also has plain `CLAIM`, `CLAIM^h`,
`UPDATE`, `REWRITE_h` or `SPLIT` in any form. With one of these the
operator, as `P`'s owner, can change or empty `P` without the recipient. `design/pending-receive.md` derives the
construction; this section states the obligations.

Each recipient holds one or more **receive pairs** in the dense profile:
a pending leaf `P` at an even position (owner the operator, exit key the
recipient's, evictor `RECLAIM_KEY`, `evict_after` the window's deadline
`T`) and a landing leaf `L` at the odd sibling (owner and exit key the
recipient's, evictor `OPERATOR_KEY`). For each payment the recipient
draws the preimage, the operator issues a `CLAIM^hm` voucher against `P`
whose level `Y` is `P`'s settled level less the payment, and
the recipient releases the preimage only after verifying it. The
**settled level** is `P`'s amount when the pair was funded, less every
payment whose preimage has been released. Then:

1. The operator MUST fund `P` for the whole window before it signs the
   first voucher, since it cannot add to `P` alone afterwards (the floor
   rule of 9.5). Every level `Y` it signs MUST be 0 or at least `DUST_MIN`
   (7.5.4 rule 3). A payment that does not fit needs a new body for `P`
   with replacement vouchers (9.5), another pair, or settlement first.
   Carve vouchers over `P`'s body draw on what a merge leaves, so together
   they MUST NOT exceed the lowest level signed. Redeeming one changes
   `P`'s body and voids its merge vouchers. The operator cannot replace
   them until `P` has another body (9.5 rule 5).
2. Before releasing a preimage the recipient MUST verify, against the
   tree in its latest final state (9.5, 10.11), that `P` is reclaimable and
   is `L`'s sibling, that
   `P.exit_key = L.owner_key = L.exit_key` is its own key, that `L` is
   not reclaimable, that neither `P` nor `L` has `seq = SEQ_FINAL`, that
   the voucher verifies under `P.owner_key` over `tree_id`, the body of
   `P` as it stands in that tree and the level `Y`, that `Y` is at most
   the lower of `P`'s settled level and its confirmed amount, less the
   payment, that `Y` is 0 or at least `DUST_MIN`, that
   `T` is at least `Delta(q) + ε` away (`ε` at least one block, for
   detection and broadcast), and that `L`'s lease runs past
   `T + Delta(q)`. It MUST release one preimage at a time per pair and none
   during a quiet period of `P` (9.5), including the one after `P` is
   created, and it MUST keep a leaf that meets 7.5.4 rule 2 at `L`'s position while it
   relies on a voucher. It MAY change that leaf in any other way.
3. Before `T − Delta(q) − ε` the operator SHOULD lower `P` to the settled
   level, by redeeming a merge voucher it signs itself or by a transfer
   under 7.9 rule 8; if `P` still holds more by then, the recipient
   (or a tower holding the voucher and preimage) MUST redeem the latest
   voucher, acting no later than `T − Delta(q) − ε`, with `ε` at least
   one block for detection and broadcast.
4. The operator MUST NOT fail an inbound HTLC whose merge voucher is
   outstanding until its reclaim of `P` (7.11, or 7.9 rule 8) has
   confirmed, and MUST choose `T` so that the HTLC's expiry is at least
   `T + Delta(q)` plus the time it needs to settle the HTLC from a
   preimage published on-chain.
5. Before `T`, a 7.9 rule 8 Transfer leaves a positive amount in `P`;
   lowering `P` to `E_0` before `T` uses `CLAIM^m` or `CLAIM^hm` with
   `Y = 0` (7.5.4 rule 4).

### 9.7 Data retention and proof maintenance

Every transition publishes, in its witness, the full sibling path(s) it
uses and the pre- and post-transition node(s). Consequently, a participant
or watchtower who holds `(leaf, path, r, outpoint, D, m, TreeOptions)` for
the current tree output can update its state across every spend `tx'` of
`outpoint` (at input 0) from `tx'`'s witness alone:

* **Cohort detach (`DETACH_h`, 7.10).** If `tx'` detaches the aligned
  height-`h` subtree containing the participant's position, the participant's
  host output moves to `vout[1]` of `tx'` at depth `h` under root `R_h` and
  taptree `m_h` compiled from `TreeOptions` at depth `h` (or read from its
  precomputed `(h, m_h, script_h, cb_h)` table, C.9.3), and its path becomes
  the lower `h` entries of `path`. If `tx'` detaches a different cohort, the
  participant stays in `vout[0]` at depth `D` and updates the single
  divergence entry above height `h` from the emptied subtree node `E_h`.
* **Single-step and sequential multi-step transitions (`EXIT_K`, `JOIN_h`,
  `JOINK_K`, `UPDATE`, `CLAIM`, `SPLIT`, `RECLAIM_1`).** The follower folds
  the transition's steps in execution order (`1..K`; source step then claim
  step for `CLAIM` and `SPLIT`): at each step, if the step modifies the
  participant's position it updates `leaf` (or marks it exited), and
  otherwise it replaces the one entry of `path` where the participant's path
  diverges from that step's path by the post-step ancestor node recomputed
  from the witness. Processing all steps sequentially is required because a
  two-step spend (`CLAIM`, `SPLIT`, `EXIT_2`, `JOINK_2`) can update two
  distinct entries along a bystander's path in one transaction.
* **Subtree and pair transitions (`EVICT_SUBTREE_h`, `REWRITE_h`,
  `CLAIM^m`).** If the participant's position lies outside the modified
  subtree (or sibling pair), only the single divergence ancestor above
  height `h` (`1` for `CLAIM^m`) changes, and the witness gives the new
  subtree (or pair) root from which that ancestor is recomputed. If the
  participant's position lies inside a `REWRITE_h` cohort, the follower
  expands the witness's `2^h` new elements against their old elements
  (resolving 1-byte unchanged markers and 8-byte or `0xC0` amount-only
  slots, 7.9) and recomputes the post-rewrite subtree directly, reading both
  its updated `leaf` and its lower `h` path siblings from the published
  subtree while levels `h .. D − 1` are unchanged.
* A participant who joined inside a grafted subtree (`JOIN_h`) initializes
  its `D`-level path by concatenating its `h`-level path within the subtree
  from the join flow (section 9.2) with the `(D − h)`-level graft path.

Participants MUST retain their current leaf, path, and `TreeOptions` (or
precomputed detached taptree roots, scripts, and control blocks) and MUST
process every spend of their current tree output (or obtain a fresh path
from the operator and verify `fold` and depth/height bounds against the
confirmed root). Participants that fall behind can always catch up by
replaying the outpoint chain from the blockchain: no data outside the
blockchain and their own join-time state is required to construct a valid
`EXIT_1` in the parent or any detached child.

A tower holding an exit authorisation (7.2 rule 7) maintains the leaf's
path the same way and needs nothing from the owner to rebuild the exit
against a new root. The leaf itself can change without the owner's
signature in three cases: `REWRITE_h`'s amount-only exemption (7.9 rule 3,
a top-up), a merge (7.5.4) and a reclaim-form transfer (7.9 rule 8, 9.6.3)
each change a leaf's `amount` and advance nothing else, and the
authorisation, which binds the leaf without its amount, survives them; the
tower then builds the exit for the raised amount, which is why it tracks
the leaf's current bytes and not only its path. Every other change to the
leaf carries the owner's signature, so an owner that changes its leaf
hands the tower a fresh authorisation with the new leaf. A tower SHOULD
still watch for changes to the leaf it holds an authorisation for, so
that it notices one the owner made without telling it.

Operators SHOULD serve the full tree to participants on request.

### 9.8 Channel leaves

Payment channels are layered on LayerTree as **channel leaves**: leaves
whose `exit_key` is the taproot output key of a two-party channel between
the owner and a counterparty (normally the operator). The channel exists
off-chain while the leaf is in the tree and its funding output materialises
at the payout output of the transaction that removes the leaf. Because that
outpoint is unknown in advance, channel transactions MUST be authorised by
signatures that do not commit to the prevout; the FULL and MID tiers provide
this with `OP_TX` (collating version, lock time, the current input's
sequence, and all outputs) and `OP_CHECKSIGFROMSTACK`, and the channel MUST
use the update/settlement (LN-Symmetry) state machine rather than penalties.
The MIN tier cannot host channel leaves.

The full specification is Appendix C, `spec/channel-leaves.md`, which
covers the rebindable-signature construction with exact selector values,
the state machine and its lock-time ranges, HTLCs and forwarding between
channel leaves through the operator, opening, splicing (`UPDATE`), closing
and eviction, tier applicability, comparison with Ark and factories, and
security considerations. Rules from Appendix C that bind the tree layer:

* a channel leaf's `amount` MUST equal the channel capacity and payouts to
  it MUST be exact: the owner MUST NOT use the FULL-tier fee-from-payout
  option of 7.2 rule 3, and a tree that hosts channel leaves SHOULD be
  created with the exact-payout `EXIT_K^=` variant (7.2 rule 6) so that
  the rule is enforced by script and visible in `m`; in a tree created
  with `EXIT_K^t` (7.2 rule 7) the owner MUST NOT give the exit
  authorisation of a leaf whose `evict_after` is in the future to the
  counterparty, which would bypass the lease (C.6.4), and SHOULD give it
  only to the tower that holds its latest channel state, together with the
  host tree's `TreeOptions` (or precomputed child scripts and control blocks
  for `DETACH_h`, C.9.3);
* a channel leaf MUST have `seq = SEQ_FINAL` (5.2), so that no voucher can
  be redeemed against the capacity its signed states commit to;
* `evictor_key` SHALL be the counterparty's tree key, so eviction is the
  counterparty's force-close; a channel leaf that forwards or receives
  HTLCs SHALL set `evict_after = 0`, since the counterparty cannot enforce
  an HTLC on-chain before `evict_after`;
* lease renewal in place and splicing are `UPDATE`s co-signed by owner and
  operator; the channel identifier commits to `tree_id` (6.2) and to the
  capacity epoch (`epoch < 2^32 - 1`, never wrapping to `0`), a channel
  reopened after a close to a plain leaf MUST use a fresh `nonce` or
  `P_chan` (C.5.1, C.5.3), and a channel leaf MUST NOT be relocated across
  slots in `REWRITE_h` without advancing `epoch` and rotating `exit_key`
  (C.6.7), so states of one lineage, epoch or funding output cannot be
  replayed against another.

Intra-tree payments between channel leaves are ordinary HTLC or PTLC
forwards through the operator and never touch the tree output; a tree of `N`
channel leaves is a payment hub of `N` channels with one UTXO on-chain.
Routing to and from the public Lightning Network needs no bridging
construction. The "virtual network" of the design notes is this hub.

## 10. Security Considerations

### 10.1 Trust model

| Party | Can | Cannot |
|---|---|---|
| Operator | refuse to co-sign `JOIN`/`UPDATE`; graft new leaves into empty positions (`JOIN_h`), including leaves it funds itself; evict a leaf after its `evict_after` (paying it in full), and with it everything carved out of that leaf (7.5 rule 5); issue vouchers against its own leaves; leave a cohort with no empty position (`JOIN_0` into every gap, or `DETACH_h` of a full cohort), which makes every partial-balance voucher against the cohort's leaves unredeemable until a position frees (7.10, 9.6) | move or reduce any other leaf; delay any other leaf's exit beyond the liveness bound of 10.5 (it can contend for the tree output only by fee, like any other spender, and assumption [C] bounds what that buys); freeze any value other than what it grafts and funds itself (9.2); prevent an owner's `EXIT`; change the taptree; change `evict_after` unilaterally; void an outstanding voucher or exit authorisation by raising the leaf's amount (7.5, 7.2 rule 7; a top-up below `DUST_MIN` blocks a whole-balance voucher until the residual reaches the floor, 10.3) |
| Owner | `EXIT` at any time; co-sign `UPDATE`; issue vouchers against their leaf; carve their leaf by `SPLIT` or a voucher | affect any other leaf; withdraw more than their leaf's amount; carve out a leaf with another evictor or a later lease than their own (7.5 rule 5) |
| Anyone | redeem a valid voucher (`CLAIM`); relay transitions | trigger an owner's exit; create leaves; alter amounts |
| Operator, `DETACH_h` (7.10) | with its signature alone (7.10 rule 4), move an aligned cohort into a tree output of its own, which shortens every member's path and gives the cohort its own exit throughput (10.5) | take value from the cohort or from the parent: output 1 carries exactly the cohort's sum under the cohort's own root and output 0 the remainder (7.10 rules 1 to 3); change the cohort's rules, keys or balances: the child is the parent's option set at depth `h` (rule 3), its leaves are the parent's bytes, and its `tree_id` is inherited, so vouchers and channel states survive |

Custody is never with the operator: the tree output's key path is
unspendable (section 6.1) and every script path requires either a proof
against the committed root plus the affected owner's signature, or the
operator's signature for operations that only *add* value (`JOIN`).

### 10.2 Conservation

**Claim.** Let a tree output have amount `A` and root hash `r`. For any set
of leaves `L_1 … L_k` at distinct positions, each with a sibling path that
`fold`s to `(r, A)` with the sums recomputed at every level, the sum of the
`L_i` amounts is at most `A`.

*Proof sketch.* Consider the union of the `k` paths as a subtree `U` of the
position tree rooted at the root. For every node `v` in `U`, the verifier of
each path through `v` recomputed `v.sum` as the sum of the two children's
sums that were hashed into `v.hash`; since `v.hash` is fixed by `r` through
collision-resistant hashing, both children's `(hash, sum)` pairs are fixed.
Therefore `v.sum = sum(children)` for every `v ∈ U`, and by induction
`A = root.sum ≥ Σ_i L_i.amount` (siblings outside `U` contribute
non-negative sums, since sums are unsigned). ∎

Because rule 7.1.5 ties `A` to the recomputed total at every transition, the
invariant `A = total` holds for every tree output produced by a valid
transition, and every provable leaf can be paid. A leaf whose path does *not*
recompute consistently (an operator-constructed inconsistency) is not
provable and its "owner" was never in the tree; section 9.2 step 3(c)
requires members to detect this before funding.

### 10.3 Vouchers

`CLAIM` prevents over-*redemption* (an underflow fails the script and the
source leaf changes after each redemption) but cannot prevent an issuer from
*over-issuing* vouchers against the same balance. Recipients therefore extend
credit to the issuer until settlement (section 9.6). The comparison with an
Ark out-of-round payment is not one-sided: an Ark transfer is undone only if
sender and server collude, a voucher by its issuer alone (over-issuing) or
by the source's evictor once the lease has passed, until its redemption
confirms; in exchange a redeemed voucher is a leaf whose eviction pays its
holder on-chain, where an expired round forfeits to the operator, and a
credit leaf (7.5.3) removes the issuer's voiding for payments the operator
itself makes. Either way a voucher is strictly better than an unsecured
IOU: the first redeemer is paid by consensus.

A hash-locked voucher (7.5.1) adds ordering, not security. It guarantees
that the holder cannot carve the leaf without the preimage, which is what
lets an off-chain leg be resolved first and the voucher second (9.6.2),
and it leaves both risks of the preceding paragraph exactly where they
were: the issuer can still
over-issue, and can still invalidate an unredeemed voucher by advancing
`seq`. Because the two forms use different tags, a plain voucher cannot be
redeemed under the hash lock and a hash-locked voucher cannot be redeemed
without one; an implementation that reused `TAG_VOUCHER` for both would let
a redeemer strip the hash lock. Redemption publishes the preimage, which
9.6.1 requires holders of the same hash elsewhere to account for.

Eviction voids vouchers too, and it is not the issuer's act. A voucher
binds the source leaf's body, so once the source's lease has passed its
evictor can remove the leaf (`EXIT_1` with `is_evict`, or a cohort sweep
by `EVICT_SUBTREE_h`) and every outstanding voucher against it fails
from then on. The leaf's balance goes to its `exit_key`, which for a
shared bond leaf is the issuer, not the holder, so a holder who has paid
for a voucher is left with the issuer's goodwill. 9.6 therefore has the
holder check the source lease, and an issuer whose vouchers are meant to
be secured SHOULD give its source leaf a lease that runs well past the
vouchers' expected redemption; a `NUMS` evictor also secures them, at
the cost to the operator's sweeps that 10.8 describes.

`SPLIT` (7.5.2) is one more way for an issuer to advance `seq` on a partial
carve and so void its own outstanding vouchers. On partial carves
(`claim_leaf.amount < source_leaf.amount`), the `seq` increment `SPLIT`
shares with `CLAIM` keeps the replay argument below intact. On a full-drain
`SPLIT` (`claim_leaf.amount == source_leaf.amount`), however, step 1 empties
the source slot to `E_0` and step 2 lets the owner write `claim_leaf` at the
same slot (or any empty slot) with any `seq` and zero operator signature,
which can reset `seq` and revive old vouchers or exit authorisations signed
for that `(owner_key, nonce)` (7.2 rule 7, 7.5.2; the loss is solely the
owner's own, and `voucher_no_replay` excludes a carve leaf carrying the
source identity at or below `src.seq`). Beyond full-drain `SPLIT`s, the
replay argument rests on two rules the covenant does not enforce: `UPDATE`
(7.4) and `REWRITE_h` (7.9) write `seq` as the owner and operator agree, so
an owner who lowers its own `seq` with the operator's help can revive a
voucher it issued (9.6 has the issuer never lower `seq`, and the loss is the
issuer's own), and 5.2's rule that no two leaves share `(owner_key, nonce)`
is what makes a redeemed source leaf unique. The formal model states these
as hypotheses of its non-replay theorem (`voucher_no_replay`,
`formal/README.md`).

Both risks disappear for a **dedicated credit leaf**: a source leaf the
issuer owns, whose `exit_key` is one recipient's, in a tree whose taptree
carries `CLAIM^x` (7.5.3) in place of `CLAIM`, `UPDATE^x` (7.4 rule 5) in
place of `UPDATE`, and `EXIT^=` (7.2 rule 6), carries `REWRITE_h^x` (7.9
rule 7) in place of `REWRITE_h` or no `REWRITE_h` at all, and omits `SPLIT`
and `DETACH_h`. Over-issuance against such a leaf has no second
victim, since every voucher pays the same recipient, who can watch the
leaf's amount in the tree. Voiding needs the leaf's body to change (7.5),
and every transition that could change it now requires the exit key:
`CLAIM^x`, `UPDATE^x` and `REWRITE_h^x` by rule, and `EXIT^=` because
leaving pays the whole balance to that key. The one change the issuer can
make alone, an amount-only increase under 7.9 rule 3, leaves the body as
it is and so voids nothing: the recipient's latest voucher redeems
against the raised balance. Eviction also pays the whole balance to the
exit key, so it voids nothing the recipient is owed. Omitting `SPLIT` blocks
an issuer-only carve or full-drain `seq` reset; omitting `DETACH_h` blocks
an operator-only detach of a completely occupied cohort (7.10), which would
otherwise leave zero empty slots in the detached child and freeze every
partial-balance `CLAIM^x` voucher (`claim.amount < src.amount`, 7.5 rule 3,
`Voucher.canRedeem_iff`). If `m` does carry `DETACH_h`, only full-balance
vouchers (`claim.amount == src.amount`, reusing the drained source slot)
remain immune to a full-cohort detach. The recipient's remaining exposure is the issuer's liveness,
that is, a provider that stops issuing, plus one freeze the issuer can
cause and not profit from: a top-up by less than `DUST_MIN` of a leaf
whose latest voucher draws the whole balance leaves a sub-dust residual,
so that voucher fails 7.5 rule 6 until the issuer tops up further or
reissues. The balance is not lost, since every path the issuer can take
alone still pays it to the recipient, but it is frozen at the issuer's
discretion for as long as the issuer leaves it so.

A plain `REWRITE_h` (or plain `CLAIM`, `UPDATE` or `SPLIT`) beside these
variants reopens the voiding path: 7.9
rule 3 asks only for the owner's and the operator's signatures, which
the issuer holds, so the issuer could rewrite the leaf down to 1 sat
and take the rest as the free decrease of 7.9 rule 6. A recipient MUST
therefore verify from `m` that the taptree carries no plain `REWRITE_h`
(`TreeOptions` MUST replace `REWRITE_h` with `REWRITE_h^x`, never co-emitting
both, 7.9 rule 7), no plain `CLAIM` or `UPDATE`, no `SPLIT`, and (unless
relying solely on full-balance vouchers) no `DETACH_h`
before treating a credit leaf as covered by the preceding paragraph.

A credit leaf that receives over Lightning sits behind an inbound HTLC
that pays the issuer, with a voucher that pays the recipient. The issuer
MUST obtain the preimage and settle the inbound HTLC before it issues or
reissues the cumulative voucher for the new running total, which is then
a plain voucher, redeemed under `CLAIM^x`. The reverse order, a
hash-locked voucher issued before the HTLC settles with the preimage held
by the recipient, breaks 9.6.2 rule 1, and on a credit leaf it cannot be
repaired afterwards: if the HTLC fails, 9.6.1 has the issuer retire the
voucher by advancing `seq`, and every transition that could advance a
credit leaf's `seq` needs the recipient's exit key, so the voucher stays
redeemable for a payment that never arrived (`design/audit/channels.md`,
B2). Settling first leaves the recipient exposed to the issuer for one
in-flight payment, the one it has settled and not yet vouched for, which
is the provider that stops issuing of the preceding paragraphs. The
hash-locked form keeps the ordering of 9.6.2, with the preimage drawn by
the issuer as the party the HTLC pays.

A credit leaf's whole amount is the recipient's on every path the issuer
can take alone: `EXIT^=` and eviction pay all of it to the recipient's
exit key, and `UPDATE^x`, `CLAIM^x` and `REWRITE_h^x` need that key to
reduce it. Capital the issuer places in a credit leaf beyond what it has
vouched for is therefore recoverable only with the recipient's consent
(`design/audit/channels.md`, B3). The issuer SHOULD fund a credit leaf
only with what it has already vouched for or is about to, and SHOULD
top it up as credit accrues, either by an amount-only increase under
`REWRITE_h^x`, which 7.9 rule 3 exempts from every signature but the
operator's for a leaf whose `seq` is not `SEQ_FINAL`, or by an
`UPDATE^x` that the recipient signs.

A credit leaf SHOULD carry a finite lease long enough for its purpose,
with the operator as evictor, rather than a `NUMS` evictor. A voucher
binds the claim leaf's bytes and not its position, so the holder of any
voucher against a `NUMS`-evictor leaf can redeem it into an empty
position of any cohort, where the carve inherits the `NUMS` evictor
(7.5 rule 5) and blocks that cohort's sweep for good (10.8). The carves
of a leased credit leaf expire with it, and its eviction costs the
recipient nothing, as above.
`design/receive.md` works through the wallet case this serves.

A voucher commits to `tree_id` (6.2), so it cannot be replayed in another
tree: `tree_id` is unique per lineage by rule, and because every `CLAIM`
script carries it as a constant, a tree with another `tree_id` has no
script that would accept the voucher. `m` alone would not do. It names a
rule set, which two trees created with the same parameters share, so a
voucher bound only to `m` would verify in both against identical
source-leaf bytes, which an owner reusing a key and nonce across trees
produces without noticing. Within a lineage a `DETACH_h` moves each leaf
into exactly one of the two outputs, so a voucher's source leaf exists in
one tree only (7.10). A voucher also commits to the source leaf's body,
every field but the amount with `seq` among them, so it cannot be
replayed after any change to the source leaf other than its amount, and
an amount-only change moves no obligation, since the voucher redeems
against whatever the leaf then holds. It does not commit to the source
*position*: if two leaves with the same body occurred at two positions,
one voucher could be redeemed against both, doubling the issuer's loss. Section 5.2
therefore requires unique `(owner_key, nonce)`; in the dense profile an
issuer MUST additionally check that no duplicate of its source leaf exists
before signing a voucher. In the sparse profile duplicates are impossible.

### 10.4 Binding the taptree

Section 6.4 requires every script to verify `TREE_SPK(r, m)` against the
spent scriptPubKey. If `m` were taken from the witness unverified, a spender
could recreate the tree output under a taptree of their choosing (for
example a single `OP_TRUE` leaf) and drain it in the next transaction. The
reference scripts perform this check first (`PROLOGUE`) and reuse the
verified `m` for output 0. Implementations that replace `PROLOGUE` MUST
preserve this property; using `OP_INTERNALKEY` to check only `r` is
insufficient.

The CCV tier replaces `PROLOGUE` with `PROLOGUE_CCV` (`<SEL_CURR_INPUT>
OP_TX OP_0 OP_NUMEQUALVERIFY`, enforcing 7.1 rule 1): its `CHECK_INPUT`
call binds the old root
to the input under the input's *own* taptree (the `-1` special value), so
the script set is authenticated natively and the witness carries neither
`r` nor `m`. The property is preserved by construction; a CCV-tier
implementation MUST NOT add a witness-supplied taptree operand anywhere
the input or output 0 is checked.

### 10.5 Concurrency, liveness and pinning

All transitions spend the same UTXO, so conflicting transitions are
resolved by fee. An owner's `EXIT_1` conflicts with a pending operator
`JOIN`; either party can replace the other under the replacement rules of
BIP-125 if it pays the required increment. An attacker holding one leaf
can therefore impose a replacement cost on the operator once per leaf per
round. Signatures cover outputs, so a third party cannot alter where an
exit pays.

How long an honest transition can be delayed is not a consequence of
consensus. The chain admits any number of valid conflicting spends of the
tree output, and a corrupt member can produce them without removing a
leaf: a `SPLIT` of its balance back and forth between two positions, or a
voucher to itself redeemed by `CLAIM`; a corrupt operator can do the same
with a `JOIN` and `EXIT` of a leaf it funds. Each confirmed spend
invalidates a pending honest transition, which must be rebuilt against the
new root (9.7); under `EXIT_K^t` (7.2 rule 7) anyone holding the owner's
authorisation can do the rebuilding, so the owner's liveness is not what
the bound below measures. This document therefore states the exit-latency bound as
a policy assumption with two parameters it does not derive:

**[C] (contention).** At most `kappa >= 1` spends of one tree output
confirm per block, and while an honest transition is pending at the
prevailing fee rate at most `beta` conflicting spends confirm ahead of it.

`kappa` is mempool policy, not consensus: 25 under the ancestor and
descendant count limits of Bitcoin Core releases before 31.0 (section 15,
Bitcoin Core policy); at most 64 under cluster mempool, which Bitcoin Core
31.0 (April 2026) shipped in place of the chain limits and which bounds
the size and count of the connected component the tree's chain belongs
to, the old limits remaining only for wallet coin selection; a deployment
MUST assume the lower of what its relay peers enforce. `kappa` can fall to
1: a participant can attach a large unconfirmed descendant (up to about
99 kvB) to a free payout or change output it controls of an `nVersion = 2`
transition, fill Bitcoin Core's 101 kvB descendant or cluster size limit
and block mempool children of `vout[0]` until that transition confirms.
`beta` is economic: it is bounded by the
adversary's fee budget against the honest bid and by nothing else, so
without a bound on it a unilateral exit is a fee auction.

**Pinning consumes `beta`.** The output that carries the descendant has to
be the adversary's, so the pinned transition is normally one the adversary
made, and it spends the tree output ahead of the honest one. Each such
transition MUST be counted in `beta`; `kappa = 1` with `beta = 0` does not
describe the attack. A pin also lasts until the pinned transition confirms
or is replaced. An adversary can give it a low fee rate, and replacing it
costs at least the fees of everything evicted with it plus the relay
increment. `Delta_L` MUST therefore cover the time to confirm or replace
the slowest transition ahead of the honest one, not only the honest one's
own confirmation. For a party that cannot pay for the replacement, `Delta_L`
has no bound and neither does the formula below. Under [C] an
honest transition with `q` honest transitions queued ahead of it takes
effect within

```
Delta(q) = Delta_L · (ceil((beta + q) / kappa) + 1)
```

blocks, where `Delta_L` is the latency of one confirmation, or of one
replacement and confirmation, of any transition counted in the bound. Nothing in the bound depends on the tree's membership `N`, which
a corrupt operator controls by grafting. Appendix C.4.4 consumes
`Delta(q)` as `G_exit`, and the cell "cannot delay" of 10.1 means this
bound and nothing stronger.

*(informative)* Cooperatively (`beta = 0`, `kappa = 25`, `Delta_L = 1`)
a tree drains 25 single-leaf exits per block, so 10,000 leaves leaving at
once take about 400 blocks; `EXIT_K` raises the rate only for parties who
cooperate. That throughput is a cooperative-case figure, not a guarantee.
TRUC (BIP-431) is not an option for transitions, since it caps an
unconfirmed chain at two transactions and the chain is the throughput.
Descendant pinning enters [C] through `kappa`, `beta` and `Delta_L` as
above. Pinning by a low-fee-rate ancestor on the fee input is outside what
[C] models. Policy (package relay, anchors) mitigates both; the scripts
do not.

Operators SHOULD size each tree by exit throughput rather than by depth,
and SHOULD shard a deployment into several trees when the time to drain
one at `kappa` leaves per block would exceed the time-sensitive
commitments its leaves carry (for channel leaves, Appendix C.9.5 gives the
rule). Operators SHOULD honour cooperative exit requests promptly
(removing the incentive to contend), MAY chain several transitions off one
confirmed output within the chain limit, and SHOULD use anchor outputs so
that either party can bump fees.

`DETACH_h` (7.10) is sharding on demand. A detached cohort spends its own
output, so its transitions form their own unconfirmed chain and `kappa`
applies to it separately: an operator that detaches `k` cohorts raises the
deployment's cooperative exit throughput to about `kappa · (k + 1)` leaves
per block. Operators SHOULD detach a cohort when its leaves become
time-sensitive, for instance channel leaves whose HTLC deadlines are near,
rather than size every tree for the worst case in advance.

### 10.6 Integer encodings and truncation

* Amounts and sums are unsigned. `OP_SUB` underflow fails the script, which
  is what makes over-claims and negative balances impossible.
* Under `0xC0` numerics (MID, MIN, CCV with `0xC0`) `CScriptNum` is
  sign-magnitude: a four-byte operand with its top bit set is negative,
  and `PADZ` alone would accept the `le32` of a value in `[2^31, 2^32)` as
  that negative number, so a leaf amount, a joined sum or a sibling sum of
  `2^31 + 2^24` would enter the fold as `-2^24` and commit a node whose
  sum exceeds the tree output by that much. The `NONNEG` check (`OP_DUP
  OP_DUP OP_ABS OP_EQUALVERIFY`, 4.5) MUST guard every witness-supplied
  number that enters a sum; it compares the operand with its own
  re-encoded absolute value, so it also rejects a negative zero and every
  non-minimal encoding without relying on the `MINIMALDATA` policy.
  Accumulated sums are then non-negative, and `PADZ`'s four-byte bound
  keeps each below `2^31`. `NONNEG` MUST also guard a witness-supplied
  number that is compared with a leaf field: the carve rule of 7.5 rule
  5 compares the claim leaf's `evict_after` with the source's, and a claim
  field of `01 00 00 81` is the negative `CScriptNum` -16,777,217 with an
  empty `PADZ` pad, which the compare alone accepts against any source
  lease. The leaf it plants keeps its evictor and can never be evicted,
  since `OP_CHECKLOCKTIMEVERIFY` fails on the negative operand (8.6).
  `NONNEG` MUST likewise guard `seq_num` in `0xC0` `carve_source` (`CLAIM`,
  `CLAIM^h`, `CLAIM^x`, `CLAIM^hx`, `SPLIT`) before `PADZ` and `OP_1ADD`:
  without it, any `src.seq` whose `le32` encoding has trailing zero bytes
  and bit 7 set on its top non-zero byte (such as `src.seq = 129`,
  `le32(129) = 81 00 00 00`, or `src.seq = 130`, `82 00 00 00`) matches a
  negative `CScriptNum` (`0x81 = -1` or `0x82 = -2` with a 3-byte zero pad),
  letting `OP_1ADD` reset `new_src.seq` to `0` or decrement `130` back to
  `129` while preserving `body(src)`'s keys and `nonce`, reviving spent
  vouchers (`Encoding.padz_scriptNum_neg_seq`, `Encoding.padz_scriptNum_nonneg`).
  `NONNEG` MUST guard the level `Y` of `CLAIM^m` and `CLAIM^hm` too, for
  negative zero: the bytes `00 80` are the number 0 and, padded, the
  `le32` of 32,768, so without it a voucher that leaves 32,768 sat in the
  source could be redeemed as one that leaves nothing. `MINIMALDATA`
  rejects those bytes, but it is relay policy and a miner can include
  them. The `DUST_MIN` rule stops a negative `Y` but allows zero
  (`Script.mergeStep_negative_zero_drains`, `tools/test_guards.py`).
  `NONNEG` MUST guard `evict_after` before `OP_CHECKLOCKTIMEVERIFY` as
  well (`EXIT_K`, `EVICT_SUBTREE_h`, `RECLAIM_1`, the reclaim branch of
  `REWRITE_h` rule 8). BIP-65 rejects negative operands but not a negative
  zero, and below 500,000,000 three heights have one: 128 (`80`), 32,768
  (`00 80`) and 8,388,608 (`00 00 80`). Up to 0.16.0 the scripts used
  `PADZ` alone here. A witness with one of those encodings passed the
  lock-time check as 0 and still matched the leaf's field. So, if a miner
  included the transaction in spite of `MINIMALDATA`, a leaf with one of
  those deadlines could be evicted or reclaimed at any time. `0xC2`
  numbers are unsigned and are not affected
  (`script/numeric_test.go`, `tools/test_guards.py`).
* `PAD8` (`<2^64> OP_ADD`) produces either a 9-byte string ending in a high
  byte `>= 0x02` (for `2^64 <= n < 255 * 2^64`) or a string of 10 or more
  bytes (for `n >= 255 * 2^64`), never `le64(m) || 0x01`, so the hash
  preimage differs from any honestly built node and the proof fails; in
  addition every sum is monotone non-decreasing up the path and the final
  sum MUST equal an 8-byte transaction amount (`CHECK_OLD`, `FINAL`).
  `LE64` truncates. In `CLAIM` its input is a difference of two 8-byte
  amounts. In `CLAIM^m` and `CLAIM^hm` it is the target's new amount,
  which is at most the old pair's sum and so at most the input amount
  (7.5.4 rule 5). Neither can reach 2^64.
* `sc` elements MUST be exactly 41 bytes and leaves exactly 116 bytes; the
  scripts check both, so no field can be shifted.
* `evict_after` is compared by `OP_CHECKLOCKTIMEVERIFY`, which also fails if
  the lock-time types differ; since `evict_after < 500,000,000`, eviction
  transactions MUST use height-based `nLockTime`. Because `JOIN`, `UPDATE`
  and `REWRITE_h` do not check `evict_after < 500,000,000` in script,
  off-chain join and update validators MUST enforce `evict_after <
  500,000,000` (5.2, 9.2, 9.5).

### 10.7 Signature coverage

Owner, evictor and operator signatures are ordinary `OP_CHECKSIG(VERIFY)`
over the transaction: the reference scripts do not inspect signature length
or byte 65 (`hash_type`), so hash-type coverage is a signer-side requirement
rather than a consensus check. `EXIT` signatures MUST use `SIGHASH_DEFAULT` or
`SIGHASH_ALL` (section 7.2): with `SIGHASH_NONE` or `SIGHASH_SINGLE` the
payout amount, which the covenant only bounds from above for owner exits,
could be lowered by anyone relaying the transaction. `ANYONECANPAY` is
harmless and useful for adding a fee input later. `SPLIT` signatures carry
the same requirement (7.5.2) for a stronger reason: output 0 is the only
place the new leaf's contents reach the signature, so a signature that
skipped it would let a relayer substitute its own leaf for the recipient's.
`JOIN`, `UPDATE`, `CLAIM^x`, `REWRITE_h` and `RECLAIM_1` signers MUST
likewise use `SIGHASH_DEFAULT` or `SIGHASH_ALL` (with `SIGHASH_DEFAULT`
RECOMMENDED whenever all inputs are known at signing); change outputs
are never constrained by script.

Leaf keys are checked by `lift_x` at signature verification; a leaf with an
invalid `owner_key` can never `EXIT` and an invalid `exit_key` pays to an
unspendable output. Joining members MUST check their own keys (section 9.2)
and operators SHOULD validate all leaf keys before grafting.

### 10.8 Eviction

Eviction pays the leaf in full to `exit_key`; it cannot shortchange or
redirect the leaf. It does void every outstanding voucher against the
evicted leaf, and a cohort sweep (7.7) voids every voucher against every
leaf it removes: the holders are not paid by the eviction, and the
issuer, not the evictor, owes them (9.6, 10.3). Its cost to the owner is
loss of the off-chain position and, for channel leaves, a forced
on-chain channel. `evict_after` bounds when this
can happen and is renewable only with the owner's signature (`UPDATE`).
Owners SHOULD treat `evict_after` as a lease expiry and renew ahead of it.

Carves preserve it. A leaf created by `CLAIM` or `SPLIT` keeps the
source's `evictor_key` and a lease no later than the source's (7.5 rule
5), so eviction holds per balance: no sequence of carves takes value out
from under a lease, and a member of an evictable cohort cannot block the
cohort's sweep (7.7) for good by planting a non-evictable leaf in one of
its empty positions. A member whose lease is later than the cohort's can
still delay the sweep until its own lease passes, by carving a leaf on
its own terms into an empty position of the cohort, and a member renewed
in place delays it the same way (9.4). What the rule does not reach is a leaf the operator admitted
as non-evictable, with a `NUMS` evictor or a far `evict_after`: it can
carve leaves of the same terms into any empty position, including a
cohort's. Nor is the carver always the leaf's owner: a voucher binds the
claim leaf's bytes and not its position, so whoever redeems a voucher
against such a leaf chooses the empty position its carve lands in, and
a credit leaf (10.3) has as many such redeemers as it issues vouchers.
An operator that relies on `EVICT_SUBTREE_h` SHOULD therefore admit
such leaves only where that is acceptable, SHOULD prefer a finite
`evict_after` to a `NUMS` evictor, since a finite lease still ends, and
a credit leaf SHOULD carry such a lease (10.3). It SHOULD also keep
cohort subtrees full or detach them (7.10): a full subtree has no empty
position to carve into, and a detached child can be carved into only
by its own members.

### 10.9 Data availability

Section 9.7 shows that all data needed to exit is on-chain except a
participant's own leaf and join-time path. An operator that withholds data
can therefore inconvenience but not trap participants. Participants that
lose their join-time data cannot reconstruct their subtree path unless the
operator (or another member of the same subtree) provides it; backups are
REQUIRED for unilateral safety.

### 10.10 Resource limits

At `D = 16` (dense) an `EXIT_1` consumes about 2.48M varops against a
budget of roughly 40M for a transaction of its weight (section 11): 1.64M
for the two `TREE_SPK` evaluations (82 sigops units each), 0.5M for the
signature, and about 0.3M for hashing and stack work. The sparse profile at
`D = 32` uses 3.07M against a budget of about 65M for its weight (4.7%),
and the 256-level tree 9.3M against about 376M (2.5%): the fraction falls
with depth because the budget scales with transaction weight. Stack depth
peaks at 42 elements (`CLAIM`: 75; sparse `EXIT_2`: 80) against a limit
of 32,768 (1,000 in the `0xC0` tiers, 4.5).

Element sizes, measured on the reference witnesses: in FULL and in CCV
under `0xC2` the largest witness element is the 116-byte leaf, with
everything else at most 64 bytes (a signature; a sibling is 40 bytes);
in MID, MIN and CCV under `0xC0` the leaf travels as seven field elements
and no witness element exceeds 64 bytes, except MIN's raw `extra_outs`
(8.11). The largest elements built during execution are the voucher
message of `CLAIM` (328 bytes, 360 bytes for `CLAIM^h`), the tagged node
preimage (144 bytes) and, in MIN, the reconstructed sighash message (276
bytes), all under the 520-byte element limit of `0xC0`. The
policy-relevant size is Bitcoin Core's 80-byte standardness cap on `0xC0`
tapscript witness items (section 15): the `0xC0` tiers stay under it
except as 8.11 describes, and the 116-byte leaf of the `0xC2` tiers
relies on the relay assumption of 4.7, since no standardness rule for
`0xC2` exists yet.

### 10.11 Reorganisations

A `JOIN` that is reorganised out leaves members with signed transactions
that spend their inputs into a now-invalid tree state; those inputs remain
theirs. Members SHOULD wait for their usual confirmation depth before
treating a leaf as final. Vouchers, paths and roots are all keyed by
`(txid, r)` and MUST be rolled back with the chain.

### 10.12 OP_TX forward compatibility

Undefined selector bits make `OP_TX` succeed immediately. The reference
scripts push only constant selectors composed of defined bits and never
compute a selector from witness data, so this rule cannot be triggered.
Implementers MUST NOT parameterise selectors from the witness.

## 11. Cost Analysis

*(informative)* Figures are measured by executing the reference scripts in
the simulator (`tools/gen_listings.py` → `spec/scripts/sizes.md`) and
priced on one transaction model. `spec/fee-analysis.md`
(`tools/fee_analysis.py`) and the paper use the same model unchanged, so
a figure that appears in more than one place is the same figure:

* **Measured witness (WU).** The script, the witness elements and a
  129-byte control block, one weight unit per byte. The control block is
  for the reference script set of 6.2, eight tapleaves and so taptree
  depth 3; 11.1 prices a larger set. The sweeps, rewrites, detach and
  variants priced below would need 16 to 32 leaves in one taptree, 8 to
  16 vB more on every spend.
* **Skeleton.** 946 WU: the tree input (41 vB), a P2WPKH fee input (41 vB
  plus 108 WU of witness), the tree output (43 vB), one P2TR payout
  (43 vB), a P2WPKH change output (31 vB), version, lock time and counts
  (10 vB), and the segwit marker and flag (2 WU). Each further payout
  adds 172 WU (43 vB). A transition with no payout (`JOIN`, `UPDATE`,
  `CLAIM`, `SPLIT`, the update case of `REWRITE_h`) is priced without one,
  774 WU; `DETACH_h` uses the slot for its second tree output. The
  FULL-tier endogenous fee form (9.3) drops the fee input and change,
  550 WU.
* **Virtual bytes.** `vB = ceil(WU / 4)`, rounded once per transaction;
  per-leaf figures divide that by the leaves that leave or change.
* **Excluded.** The witness item count and the per-item length prefixes
  (one byte per element below 253 bytes, three for the script).
  `spec/scripts/weights.md` (`tools/measure_weight.py`) serialises the
  transaction each test builds and measures what the model leaves out:
  on a dense `D = 16` `EXIT_1` it is 42 WU (10.5 vB) in FULL with 39
  witness items, 40 WU (10 vB) in CCV, but 170 WU (42.5 vB) in MID and
  179 WU (44.75 vB) in MIN, whose witnesses carry each level's sibling as
  several small elements (over 160 items); a MID sweep at `h = 6` has
  about 950 items, 955 WU of prefixes. Measured against the model, the
  owner `EXIT_1` rows are FULL dense 1,030 vB (model 1,020), FULL sparse
  `D = 32` 1,648 (1,637), MID dense 1,399 (1,356), MID sparse `D = 31`
  2,897 (2,820), MIN dense 1,525 (1,480), CCV dense 919 (909) and CCV
  sparse 1,537 (1,527). The prefixes are omitted the same way from every
  row here, in `spec/fee-analysis.md` and in the paper, so the
  comparisons between rows stand; the absolute figures are about 1% low
  in FULL and CCV and about 3% low in MID and MIN. The transaction-tree
  baseline below is a model, not a measurement, and carries no such term.

| profile | D | positions | EXIT_1 script | EXIT_1 witness data | total witness (WU) | approx. tx weight (WU) | approx. vbytes |
|---|---|---|---|---|---|---|---|
| dense | 8 | 256 | 1,397 | 574 | 2,100 | 3,046 | 762 |
| dense | 12 | 4,096 | 1,749 | 738 | 2,616 | 3,562 | 891 |
| dense | 16 | 65,536 | 2,101 | 902 | 3,132 | 4,078 | 1,020 |
| dense | 20 | 1,048,576 | 2,453 | 1,066 | 3,648 | 4,594 | 1,149 |
| dense, minimal inventory | 16 | 65,536 | 2,378 | 886 | 3,393 | 4,339 | 1,085 |
| dense, `EVICT_SUBTREE_4` (13 leaves swept) | 16 | 65,536 | 5,281 | 2,129 | 7,539 | 10,549 | 2,638 (203 per leaf) |
| dense, `EVICT_SUBTREE_6` (51 leaves swept) | 16 | 65,536 | 16,097 | 6,455 | 22,681 | 32,227 | 8,057 (158 per leaf) |
| sparse | 32 | 2^32 | 5,147 | 244 + 41·k | 6,176 (N = 2^16, measured) | 7,122 | 1,781 |
| sparse | 64 | 2^64 | 9,499 | 244 + 41·k | ≈ 10,530 (N = 2^16) | ≈ 11,470 | ≈ 2,870 |
| sparse | 256 | 2^256 | 35,611 | 203 + 41·k | ≈ 36,600 (N = 2^16) | ≈ 37,550 | ≈ 9,390 |
| dense, CCV tier | 16 | 65,536 | 1,722 | 838 | 2,689 | 3,635 | 909 |
| sparse, CCV tier | 32 | 2^32 | 4,768 | 180 + 41·k | ≈ 5,730 (N = 2^16) | ≈ 6,680 | ≈ 1,670 |

Sparse witness sizes are a formula in `k`, the number of non-empty
siblings on the path, which is about `log2 N` for `N` members; the
measured figures in `spec/scripts/sizes.md` (326, 285 and 262 bytes) are
on a six-leaf tree with `k = 2`, and the totals here take `k = 16`. The
`D = 32` row at `N = 2^16` is measured: `test_exit_sparse_large` in
`tools/test_scripts.py` builds a sparse tree of 65,536 real leaves, whose
member's path has `k = 16` and a 900-byte witness, and runs the exit in
the simulator (the six-leaf exit is 1,637 vB at the same depth).

The CCV-tier rows (section 4.6) replace the `TREE_SPK` recomputations
with `OP_CHECKCONTRACTVERIFY` calls: about 380 script bytes and 64
witness bytes saved per `EXIT_1` against FULL at `D = 16`, and no EC-ops
dependency. The `r` and `m` witness elements are gone entirely. Each CCV
call charges one sigcheck-equivalent (500,000 varops, [A-6]); an
`EXIT_1` makes two calls, within the same budget headroom as the FULL
tier's two `TREE_SPK` recomputations. A CCV `CLAIM` at `D = 16` (dense)
measures 3,496 / 1,626 bytes against FULL's 3,877 / 1,690; with `CLAIM^h`,
the exit-consent forms `CLAIM^x` and `CLAIM^hx` (7.5.3; 3,503 / 1,690 and
3,511 / 1,722) and the tower-delegable `EXIT_K^t` (7.2 rule 7; 1,832 /
838 at `D = 16`) it is one of the CCV scripts that need
`OP_CHECKSIGFROMSTACK` (4.6). The MID `CLAIM^x` measures 6,534 / 1,901
against its `CLAIM` at 6,530 / 1,840 (8.6.3).

The transaction weight column adds the 946 WU skeleton of the model
above. In the dense profile each level costs 129 WU regardless of
occupancy: 88 of script and 41 of witness (a 40-byte sibling node and a
direction element of one byte or none), which is the slope of the table
(516 WU per four levels); the two length prefixes those elements carry on
the wire are among the excluded bytes above. In the sparse profile each
level costs 135 WU of script plus 1 WU for an empty sibling or 42 WU for a
non-empty one, so witness data grows with `log2 N` rather than with `D`.
The minimal-inventory row (section 4.4) shows the price of doing without
the restored splice opcodes and the EC point opcodes: about 260 WU per
exit.

The sparse profile at `D = 32` costs about 1.75 times the dense profile at
`D = 16` per exit (1,781 against 1,020 vB at `N = 2^16`; 1.7 to 2.8 times
over `D = 32` to `64`), which is why dense is the default profile (5.4).
What sparse buys is key-addressed positions: no slot allocation, a
history-independent root, and structural uniqueness of leaves. The full
256-level MS-SMT costs about 17 times the dense script and 9 times the
dense transaction and is not recommended; truncating positions to 32–64
bits loses nothing but the ability to use a raw key as the position.

For comparison, a unilateral exit from a radix-2 Ark or CTV tree of `2^D`
leaves publishes `D` transactions, modelled at 150 vB each (one key-path
P2TR input and two P2TR outputs), plus a 111 vB claim of the leaf (the
same model as `spec/fee-analysis.md`), and waits out a relative timelock
at the leaf, while the operator must publish the whole tree to reclaim
expired leaves. LayerTree pays a fixed cost of about 2,000 WU, or 500 vB
(the EC-heavy prologue, the leaf, the signature and the transaction
skeleton), plus 129 WU per level, about 32 vB, so it breaks even near
`D = 3` (8 leaves) and is about 2.5 times cheaper at `D = 16` (1,020
against 2,511 vB, about 60% smaller); the gap widens with size. The model
ignores the leaf's timelock and the separate fee of each tree
transaction, which favours the tree, and the sharing of a tree's interior
transactions among exits in the same round, which favours it the other
way. The trade-off is that LayerTree requires the larger opcode set of
section 4, whereas CTV-based trees need only a template opcode.

`EXIT_2` at `D = 16` (dense) uses 3,747 bytes of script and 1,741 of
witness data (5,617 WU in total), i.e. a second exit in the same transaction
costs about 2,490 WU against roughly 4,080 WU for a separate transaction;
in the sparse profile at `D = 32` the second exit costs about 4,996 WU.
Batching `K` exits scales linearly with no per-step EC overhead; each step
adds one signature check.

Joins batch the same way. `JOINK_2` measures 3,545 bytes of script and
1,525 of witness data at `D = 16` (dense), so a second single-leaf join in
the same transaction costs about 2,230 WU against 3,920 WU for its own
transaction; in the sparse profile at `D = 32` the figures are 9,773 and
606 bytes, about 4,880 WU per additional join against 6,580 WU standalone.
One operator signature covers the whole batch. The sparse profile's
per-leaf join cost therefore stays at roughly 5 kWU however many leaves are
batched, whereas a dense graft (`JOIN_h`) adds any number of leaves for a
constant 2 kWU; this is the decisive difference between the profiles for
bulk onboarding (see the 16M-leaf comparison in `design/review.md`, F14).

Shape-specialised multiproofs change the picture for *removals* in the same
way grafting does for additions. `EVICT_SUBTREE_h` (section 7.7) hashes the
subtree's internal nodes once and checks one signature:

| script | positions | leaves swept | script | witness | witness per leaf (WU) | tx vB per leaf | sequential equivalent |
|---|---|---|---|---|---|---|---|
| `EVICT_SUBTREE_2` | 4 | 3 | 2,709 | 1,051 | ≈ 1,300 | 432 | `EXIT_4`: 7,039 B script |
| `EVICT_SUBTREE_4` | 16 | 13 | 5,281 | 2,129 | ≈ 580 | 203 | `EXIT_16`: 26,791 B script |
| `EVICT_SUBTREE_6` | 64 | 51 | 16,097 | 6,455 | ≈ 445 | 158 | `EXIT_64`: 105,847 B script |

(`D = 16`; every fifth position already empty, 1, 3 and 13 of 4, 16 and
64. The witness
column is script plus witness elements plus control block, the
transaction column prices the whole transaction on the model above with
one payout per leaf.) Per-leaf witness falls from about 2.5 kWU
(sequential) or 4 kWU (standalone) to about 0.45 kWU, and at the
transaction level from 1,020 vB (standalone `EXIT_1`) or 842 vB (per exit
in `EXIT_2`) to 203 and 158 vB; the script grows only with the subtree,
not with `D` per leaf. This is why cohorts SHOULD be grafted into aligned
subtrees with a common lease expiry: the operator can then both add a
cohort in one constant-shape transaction and remove it in one
transaction per cohort.

The MID tier's sweep (8.7) measures 4,185 / 1,157, 8,041 / 2,417 and
24,425 / 7,461 bytes of script / witness data for `h = 2, 4, 6` on the
same cohorts, about 1.5 times FULL's script and 1.1 to 1.2 times its
witness: about 620 WU of witness per leaf at `h = 6` against FULL's 445.
A full 32-leaf `EVICT_SUBTREE_5` measures 13,449 / 4,907 bytes (about
570 WU per leaf). The 1,000-element stack limit caps a MID sweep at
`D = 16` to 54 occupied positions (4.5), so a full 64-leaf cohort takes
two `EVICT_SUBTREE_5` spends.

`REWRITE_h` (section 7.9) runs the same fold over two subtrees and is the
members' counterpart: a mass exit, a batched `UPDATE` and an intra-cohort
settlement at once. Measured at `D = 16` with every position occupied
(`exit`: every leaf leaves; `update`: every key rotated; `mixed`: the
scenario of `tools/test_scripts.py`, with exits, joins, rotations,
renewals and payments, three of every seven positions empty or joining):

| script | positions | scenario | script | witness | owner sigs | tx vB | per-leaf vB |
|---|---|---|---|---|---|---|---|
| `REWRITE_2` | 4 | exit | 2,843 | 1,423 | 4 | 1,465 | 366 |
| `REWRITE_4` | 16 | exit | 5,784 | 3,501 | 16 | 3,235 | 202 |
| `REWRITE_6` | 64 | exit | 18,236 | 12,059 | 64 | 10,552 | 165 |
| `REWRITE_6` | 64 | update | 18,236 | 19,483 | 64 | 9,656 | 151 per changed leaf |
| `REWRITE_6` | 64 | mixed (51 changed, 9 exits) | 18,236 | 14,104 | 36 | 8,698 | 171 per changed leaf, 136 per position |

The transaction column prices the whole transaction on the model above:
the skeleton with one payout per exiting leaf and none in the update
case; the per-leaf column divides it by the leaves that leave or change.
The marginal costs are what the design turns on: at `h = 6` each
position costs 261 bytes of script (its `REWRITE_STEP` and its share of
the `HASH_STEP2`s) and 234 bytes of witness for two leaf elements, or
118 when the new element is the unchanged marker (8.9), or 124 when it
is an 8-byte amount-only element; an owner
signature adds 16 vB, and an exit adds the 43-byte output and drops the
117-byte new element, so an unchanged leaf costs about 95 vB, a changed
leaf about 140 vB and an exiting leaf about 154 vB. The marker's 7 bytes
of script per position cost a changed or exiting leaf about 2 vB and
save an unchanged one 29, and the amount-only element's 10 bytes cost
every position another 2.5 vB and save one that changes in its amount
alone 27 (the two leaves of a payment, 54). Sixty-four owners who leave
together therefore
pay about what the operator pays to sweep them (`EVICT_SUBTREE_6`: 158
vB per leaf), and a cohort that rewrites every balance pays about 151 vB
per leaf against 1,030 vB for an `UPDATE` each (3,346 WU of witness on
the skeleton without a payout). `REWRITE_h^x` adds the 65-byte exit-key
signature, 16 vB, to every signed position (`REWRITE_X_4`, mixed: 6,082
/ 4,675 bytes).

The amount-only element (7.9, 8.9) is measured on the operator's top-up of
every balance of the 64-position cohort, where every position changes in
its amount alone and none needs a signature: the FULL rewrite carries
15,387 bytes of witness as 116-byte leaves and 8,475 as 8-byte elements,
8,632 vB against 6,904 on the model above, 135 vB per leaf against 108.
The CCV rewrite measures 15,323 and 8,411 bytes. Under `0xC0` the
32-position cohort measures 8,739 and 5,027 bytes in MID and 8,675 and
4,963 in CCV, 3,712 fewer in each. The saving is exactly 108 bytes a
position under `0xC2` and 116 under `0xC0`; the expansion that buys it
costs 10 bytes of script a position under `0xC2` and 65 under `0xC0`,
which is where 8.9's break-even comes from.

The MID tier's rewrite (8.9) measures 5,047 / 1,642 and 11,556 / 4,436
bytes of script / witness data for `REWRITE_2` and `REWRITE_4` on the
same mixed cohorts (`REWRITE_X_4`: 11,716 / 5,012), about twice
FULL's script and 1.1 times its witness: each position costs about 542
bytes of script, most of it the two slot joins with their fourteen
field-size checks and the marker branch, and about 246 bytes of witness
for its two eleven-element slots, 124 when the new slot is the marker.
At `h = 5`, the largest height a full cohort fits under the stack limit
(4.5), a 32-leaf mass exit measures 20,522 / 6,851 (8,445 vB on the
model above, 264 vB per leaf against FULL's 202 at `h = 4` and 165 at
`h = 6`) and a rewrite of every balance 20,522 / 10,787 (8,053 vB, 252
per changed leaf against FULL's 151 at `h = 6`).

The CCV tier's rewrite (4.6, 8.9) is each numerics' machine with the
exit payout as one `CHECK_OUTPUT|DEDUCT` call, 4 bytes longer than the
P2TR compare it replaces, and the fixed part 371 bytes shorter under
`0xC2` and 357 under `0xC0` (the key arithmetic of `PROLOGUE` and
`FINAL` gone, `PROLOGUE_CCV` and the output-0 mode flag of 4.6 added), with `r` and
`m` gone from the witness. Under `0xC2`
`REWRITE_2/4/6` measure 2,488 / 1,464, 5,477 / 4,035 and 18,121 /
14,040 bytes on the mixed cohorts (`REWRITE_X_4` 5,775 / 4,611), and the
per-leaf figures are FULL's to within a few vB: 340, 196 and 164 vB per
exiting leaf at `h = 2, 4, 6` (1,360, 3,143 and 10,507 vB), 150 per
changed leaf for a rewrite of every balance at `h = 6` (9,611 vB), 170
per changed leaf and 135 per position on the mixed cohort (8,653 vB).
Under `0xC0` it is MID's rewrite less the same: `REWRITE_2/4` 4,706 /
1,578 and 11,263 / 4,372 (`REWRITE_X_4` 11,423 / 4,948), and at `h =
5`, the largest height a full cohort fits under the stack limit here as
in MID (4.5), a 32-leaf mass exit 20,293 / 6,787 (8,372 vB, 262 per
leaf against MID's 264) and a rewrite of every balance 20,293 / 10,723
(7,980 vB, 249 per changed leaf against MID's 252).

`DETACH_h` (section 7.10) caches the shared path across transactions. At
`D = 16`, `h = 8` it costs 1,548 bytes of script and 497 of witness,
2,174 WU with the control block and 780 vB on the model above (the
skeleton's payout slot is its second tree output), and every later
`EXIT_1` from the detached tree costs the depth-8 figure of the table
above, 762 vB instead of 1,020, so it pays for itself at the fourth exit;
a cohort of 256 that all leave alone saves about a quarter. Its larger
effect is on throughput (10.5), not bytes. Under CCV the same detach
measures 979 / 433 bytes (`0xC2`) and 1,631 / 470 (`0xC0`), 622 and
794 vB on the model, and the exits from the detached tree cost the CCV
depth-8 figures; under MID it measures 2,174 / 534 bytes (8.10), 946 vB
on the model, and the exits from the detached tree cost the MID depth-8
figure.

Varops usage is 5.6–7.7% of budget for the dense profile (`D = 20` to
`D = 8`) and 2.5–4.7% for the sparse profile (`D = 256` to `D = 32`),
falling with depth because the BIP-440 budget is `10,000 × weight`; the EC operations (82 sigops units per `TREE_SPK`) and the
signature dominate at small depths, hashing at large ones.

### 11.1 Script-set size and the control block

*(informative)* The taptree holds one tapleaf per *compiled script*, and
because tapscript has no loops, each parameter choice compiles to different
bytes and therefore occupies its own leaf. The script set is the cross
product of transition type and parameter: one leaf per `K` in `EXIT_K` and
`JOINK_K`, one per height `h` in `JOIN_h` and `EVICT_SUBTREE_h`, plus the
single-shape transitions and any variants of 7.4 rule 5, 7.5.1 and 7.5.2.
The reference set of 6.2 is eight leaves:

```
EXIT_1  EXIT_2  JOIN_0  JOIN_2  JOINK_2  UPDATE  CLAIM  EVICT_SUBTREE_2
```

A script-path spend reveals one leaf and its Merkle path, so the control
block is `33 + 32·ceil(log2(leaves))` bytes and is paid on **every** spend,
including an `EXIT_1` that never touches a batched script:

| leaves | taptree depth | control block | vB, against the reference set |
|---|---|---|---|
| ≤ 2 | 1 | 65 B | −16 |
| ≤ 4 | 2 | 97 B | −8 |
| ≤ 8 | 3 | 129 B | 0 |
| ≤ 16 | 4 | 161 B | +8 |
| ≤ 32 | 5 | 193 B | +16 |
| ≤ 64 | 6 | 225 B | +24 |

Each doubling of the script set therefore adds 8 vB to every transition,
about 0.8% of a dense `D = 16` exit. The asymmetry runs the other way:
a batch size that is *absent* forces the fallback of `K` separate
transactions at full price, where `EXIT_2` costs 842 vB per leaf against
1,020 vB standalone and `EVICT_SUBTREE_6` costs 158 vB per leaf. Missing a
useful shape costs hundreds of virtual bytes per leaf; carrying an unused
one costs eight.

A creator is therefore better served by a generous set of powers of two
than by a minimal one. Two constraints bound it in practice, and neither is
the control block: every script in the set must be generated and audited,
and `m` is the tree's identity (6.2), so the set is fixed at creation.
Extending it later means creating a new tree and moving every member,
which is why 9.1 has participants recompute `m` from the published
parameters, making the supported shapes part of what they verify.

### 11.2 Exit economics at various fee rates

*(informative)* `spec/fee-analysis.md`, generated by `tools/fee_analysis.py`
from the measured sizes, converts the table above into fees and break-even
balances at 1 to 250 sat/vB. Headlines, FULL dense `D = 16` (1,020 vB):

| fee rate | exit fee | balance for fee ≤ 1% | balance for fee ≤ 10% |
|---|---|---|---|
| 2 sat/vB | 2,040 sat | 204,000 sat | 20,400 sat |
| 10 sat/vB | 10,200 sat | 1,020,000 sat | 102,000 sat |
| 50 sat/vB | 51,000 sat | 5,100,000 sat | 510,000 sat |
| 250 sat/vB | 255,000 sat | 25,500,000 sat | 2,550,000 sat |

Depth moves the cost little (762 vB at `D = 8`, 1,149 vB at `D = 20`);
tier and profile move it more (MID +33%, MIN +45% on the model; +36% and
+48% on the serialised transactions of `spec/scripts/weights.md`; sparse
1.7 to 2.8 times at `N = 2^16`): one tier step costs as much as 10 to 14 levels of
depth. The FULL-tier endogenous fee option saves a constant 99 vB.
Batching lowers the cost of a second exit in the same transaction to
665 vB (its marginal weight rounded on its own; `EXIT_2` is 1,684 vB in
all, 842 per exit), and cohort sweeps lower eviction to 203 vB per leaf
(`EVICT_SUBTREE_4`) and 158 vB per leaf (`EVICT_SUBTREE_6`), which is
what keeps small leaves evictable at high fee rates; operators SHOULD size
cohorts and minimum leaf amounts so that a sweep stays below about 10% of
the smallest leaf at the fee-rate tail they intend to survive. Dust (330
sat) is never the binding constraint on an exit's fee for `D ≥ 8`; the
fee is. It binds elsewhere: `DUST_MIN` (6.2, 7.5 rule 6) keeps every
carved leaf and residual at or above the threshold, so that the
transaction removing it stays relayable (7.8); an operator's minimum leaf
amount is the larger of the two.

## 12. Comparison With Related Constructions

*(informative)*

| Property | LayerTree | Ark (rounds + VTXO tree) | Timeout trees | CTV/CCV trees (MATT-style) |
|---|---|---|---|---|
| Unilateral exit cost | 1 tx, `O(1)` in `N`, `O(D)` bytes | `O(log N)` txs | `O(log N)` txs | `O(log N)` txs |
| Operator eviction of one leaf | 1 tx after `evict_after`; carves inherit the lease, so it holds per balance (7.5 rule 5) | not possible; whole tree expires | not possible; whole tree expires | not possible |
| Interactive tree signing | none (covenant enforces root) | all round participants (or CTV) | all participants | none |
| Shared UTXO expiry | none; per-leaf leases | per round | per tree | per design |
| Operator liquidity | none required (self-funded joins); optional for vouchers | must front the new round | must front | varies |
| Batch join | `O(1)` tx for any subtree | per round | per tree | per tree |
| Off-chain payments | channel leaves (LN, Appendix C) or vouchers | OOR + rounds | channels | varies |
| Hosted channel: materialise funding | 1 tx, `O(1)` in `N` | unroll `O(log N)` txs | factory publish `O(log N)` txs | `O(log N)` txs |
| Opcodes | GSR + OP_TX + CSFS + EC ops BIP | none (pre-signed) or CTV | none or CTV | CTV/CCV (+CAT) |

Relative to the original LayerTree sketch: the exit no longer needs the
operator's voucher (so the operator cannot withhold exits); the MS-SMT
survives as the sparse profile with its depth truncated to 32–64 levels and
its proofs compressed, alongside a dense profile that is about half the cost
per exit and supports subtree grafting; and eviction, cooperative update
and single-use vouchers are added. The sketch's "signed events drive an on-chain state
machine" model survives as `CLAIM`, and its "the contract can accept many
exits in a batch" as `EXIT_K` (section 13).

## 13. Extensions

*(informative)* None of the following is required for conformance.

1. **Larger `K`.** `EXIT_K` (section 8.3) is defined for any `K`; the
   reference taptree includes `K ∈ {1, 2}`. Larger `K` suits operator-driven
   batch evictions and cooperative mass exits.
2. **Higher radix.** A radix-4 sum tree halves the number of levels at the
   cost of three 41-byte siblings per level. Measured in the dense FULL
   tier (`tools/experiments/radix4.py`), a radix-4 level is 146 bytes of
   script and 123 of witness against 88 and 41, so at `D = 16` an exit
   saves about 240 bytes of script and adds about 330 of witness, a net
   loss; radix 8 is worse. The sparse profile may gain from radix 4
   because most of its siblings are empty; `design/tree-comparison.md` has the
   analysis.
3. **Smaller `LEVEL`.** With `OP_MULTI OP_CAT` the four concatenations per
   level collapse to two; keeping `ZERO8` on the stack replaces the 9-byte
   push in `PAD8` with a 2-byte `OP_PICK`. Together these save roughly 25%.
4. **More multiproof shapes.** The owner-authorised mass exit within a
   subtree is now built as `REWRITE_h` (7.9, 8.9), which also covers
   cohort joins, batched updates and intra-cohort settlement; the entry is
   kept so the numbering stays stable. The `POSTORDER` generator of 8.7
   extends likewise to sibling pairs (the `CLAIM` of a dedicated credit
   leaf and its reserved claim slot, `design/receive.md`) and to subtrees
   with a fixed pattern of empties. A runtime-shaped multiproof (a stack
   machine driven by witness flags) is also expressible but does not reduce
   script size.
5. **Aggregate node keys.** Storing a MuSig2 aggregate of all owner keys in
   each node (72-byte `sc`) allows a "replace subtree" transition authorised
   by one aggregate signature, giving Ark-style cooperative round updates
   for whole cohorts in one signature. This reintroduces interactive nonce
   coordination and is left for a separate document.
6. **Hash-locked vouchers.** Now specified as 7.5.1 (`CLAIM^h`), with the
   protocol in 9.6.1 and the security analysis in 10.3; the entry is kept so
   the numbering stays stable. It enables ordered exchanges (9.6.1, not
   atomic swaps) between trees, into Lightning, or with on-chain funds,
   and third-party liquidity provision: any leaf owner can service such an
   exchange by issuing a voucher.
7. **Nesting.** A leaf's `exit_key` may be the output key of another
   LayerTree, giving hierarchical trees with constant-size exit at each
   level.
8. **`OP_INTERNALKEY` fast path.** Where only `r` must be checked (never
   for output construction), `OP_INTERNALKEY` saves one `OP_TX` and one
   `TREE_SPK`; see the caveat in section 10.4.
9. **Vouchers and channel HTLCs share a hash.** Now specified as 9.6.2: a
   `CLAIM^h` voucher (7.5.1) and a channel-leaf HTLC (Appendix C.4.1) that
   name the same payment hash give an ordered exchange between the credit
   instrument and the settlement instrument (HTLC first, voucher second,
   issuer risk on the voucher holder until its `CLAIM^h` confirms), with
   one leg on-chain at most.
   The entry is kept so the numbering stays stable.
10. **`UPDATE` with `exit_key` consent.** Now specified as 7.4 rule 5
   (`UPDATE^x`); the entry is kept so the numbering stays stable.
11. **A `CLAIM` that credits an existing leaf.** A partial-balance
   voucher (`CLAIM`) needs an empty position, whose supply the operator
   controls (10.1, 9.6). The merge claim `CLAIM^m` (7.5.4, with the
   hash-locked `CLAIM^hm`) is the form whose second step is an
   amount-only increase of a leaf the recipient already holds, here the
   source's sibling, so it needs no empty position; it reuses the
   exemption test of `REWRITE_h`'s step (7.9 rule 3) and is built in
   FULL, MID and CCV (spec 0.14.0). What is still not specified is the
   general form that credits any existing leaf the voucher names, rather
   than the source's sibling, and the sibling-pair claim of item 4 and
   `design/receive.md` that folds both positions under one path
   (`design/audit/protocol.md`, A5).
12. **A native Merkle-sum opcode.** *(informative, measurement only)* One
    opcode that verifies a Merkle-sum path and returns the root with one
    leaf replaced would collapse the unrolled fold that is most of every
    script above: `EXIT_1` measures 252 bytes of script at any depth and
    225 of witness on the simulator's six-leaf tree, about 388 vB on the
    model of section 11; the witness carries one 40-byte sibling per
    occupied level, so a full dense depth-16 tree costs about 520 vB
    (the simulator's model: depth 16, 16 occupied levels), against
    1,722 / 838 (909 vB) for CCV and 2,101 / 902 (1,020 vB) for FULL, and
    the sparse profile stops costing more than the dense one. The scaling
    page and `design/native-opcodes.md` use a different model, a
    key-addressed tree at depth 64 with 65,536 members, in which the same
    exit is 541 vB (`381 + 10k`, `k` the occupied levels). `design/native-opcodes.md` specifies the
    hypothetical semantics and `tools/layertree_msu.py` measures them
    behind the simulator's `hypothetical=True` flag (244 checks,
    `tools/test_msu.py`). It is not a tier and never enters
    `all_scripts()` or the golden vectors: this document composes opcodes
    that have been proposed and proposes none.

## 14. Test Vectors and Reference Code

* `spec/test-vectors.json` — tag prefixes, `NUMS`, empty nodes `E_0 … E_32`,
  a depth-4 example tree (leaves, root, internal key, creation outpoint
  and `tree_id`, output key, scriptPubKey, all paths), and one worked
  vector for each transition type including the voucher messages over
  `tree_id`. Regenerate with `python3 tools/layertree_ref.py`.
* `tools/layertree_ref.py` — data structures, transitions and taproot
  derivation.
* `tools/layertree_scripts.py` — the scripts of section 8 as assembler
  token lists.
* `tools/script_sim.py` — a tapscript `0xC2` subset interpreter modelling
  BIP-441 numerics, `OP_TX`, `OP_CHECKSIGFROMSTACK` and the assumed EC
  opcodes, with BIP-440 varops accounting.
* `tools/layertree_mid.py`, `tools/layertree_min.py` — the MID and MIN
  tier generators (section 4.5) with their witness helpers; `tools/test_mid.py`
  and `tools/test_min.py` execute them under tapleaf-`0xC0` semantics
  (including the `MINIMALDATA` policy checks that caught two non-minimal
  operands during development), 1,459 and 70 checks respectively; the MID
  checks include `SEQ_FINAL` (`0x7FFFFFFF`) and negative-`seq_num` carve
  rejection under `NONNEG` (10.6: `seq = 129` and `seq = 130` with negative
  `CScriptNum` witnesses fail, as does `0xFFFFFFFF`), the voucher
  binding of `CLAIM` and `CLAIM^h` (a wrong signer, a voucher signed for
  another `tree_id` and a voucher over `m` all fail; a voucher signed
  before an amount-only top-up of the source redeems afterwards, for its
  own amount or for more than the balance at issuance, while an
  over-claim against the new balance and a voucher against a source
  whose `exit_key`, `evictor_key`, `evict_after` or `seq` changed fail),
  the body binding end to end (`REWRITE_2` topping up a cohort with the
  operator's signature alone, then `CLAIM` and `EXIT_1^t` on a voucher
  and an authorisation signed before it, including a whole-balance
  voucher whose residual is the top-up; a whole-balance voucher after a
  sub-dust top-up fails under 7.5 rule 6), the
  `UPDATE^x`, `CLAIM^h` and `SPLIT` variants of 7.4 rule 5, 7.5.1 and
  7.5.2 in both profiles, the exit-consent `CLAIM^x` and `CLAIM^hx` of
  7.5.3 in both profiles with the FULL suite's credit-leaf cases (the
  recipient's redemption with the voucher and its exit-key signature
  succeeds, as does the recipient consenting to a drain; an `exit_sig`
  by the operator, a garbage or absent `exit_sig`, the plain `CLAIM`
  given the `CLAIM^x` witness, no voucher or a transaction signature in
  its place, a voucher by the wrong signer or for another `tree_id`, an
  over-claim, the redeemed voucher replayed, the operator draining the
  leaf with a voucher to itself and, under the hash lock, a wrong or
  short preimage all fail), the credit leaf end to end (a tree carrying
  `UPDATE^x`, `CLAIM^x` and `REWRITE_2^x`: the operator tops the leaf up
  by an amount-only rewrite with its signature alone, cannot rotate its
  exit key without the recipient and cannot redeem its own voucher,
  while the recipient redeems the latest cumulative voucher, signed
  before the top-up, for more than the balance at issuance, after which
  the earlier one is void), `DETACH_2` at `D = 8` and `16` and
  `DETACH_8` at `D = 16` (7.10, 8.10) under a parent created with
  `CLAIM` and `UPDATE^x` on top of the reference set, with the CCV
  suite's cases (the detach conserves the total, `m_h` is the parent's
  set at depth `h` and differs from the reference set's, the truncated
  path exits from the child and a voucher issued in the parent redeems
  there) and its negatives, plus output 1 under the CCV-tier key, under
  the `m_h` of a child that does not inherit `tree_id`, the host
  remainder off by one, a 31-byte `R_h` and a forged path over the
  non-empty subtree, all rejected, the tower-delegable `EXIT_K^t` of 7.2 rule 7
  (dense at `D = 16`, sparse at `D = 31`, with the FULL suite's cases
  over the seven-element leaf), the dense `JOIN_2` negatives (occupied slot,
  no operator signature), a stale `JOINK_2` second path, and the MID
  `SPLIT` with the negatives of the FULL suite below, the carve rule of
  7.5 rule 5 (another evictor key or a later `evict_after` fails under
  `CLAIM` and `SPLIT`, and the cohort case of the FULL suite under the MID
  sweep), the dust floor of 7.5 rule 6 (a claim or split of one satoshi,
  of zero satoshis or one leaving a one-satoshi residual fails under
  `CLAIM` and `SPLIT` in both profiles, while exactly `DUST_MIN` and the
  whole balance succeed), and the cohort
  sweep `EVICT_SUBTREE_2/4/6` at `D = 16` with the FULL suite's negatives
  (a sweep before lease expiry, a shortchanged leaf, a non-evictable
  leaf) plus an occupied position presented as empty, a malformed node
  pad, a missing operator signature and a wrong `m`, a full 32-leaf
  `EVICT_SUBTREE_5`, and a full 64-leaf `EVICT_SUBTREE_6` rejected by the
  stack limit (4.5), and the sign rules of `NONNEG` (4.5, 10.6): a
  `JOIN_2` whose `new_sum`, a `JOIN_0` whose leaf amount and a `SPLIT`
  whose claim leaf amount is `2^31 + 2^24` (the negative `CScriptNum`
  `-2^24`), an `EXIT_1` whose sibling sum is, each with output 0 at the
  total the signed fold would reach, and an eviction of a leaf whose
  `evict_after` is `2^31 + 2^24` at lock time 0 (BIP-65 rejects a
  negative operand) all fail; these are the cases the byte-level audit
  of `design/audit/script.md` found accepted. The carve rule's own
  `NONNEG` (7.5 rule 5, 10.6): a `CLAIM` or `SPLIT` whose claim leaf's
  `evict_after` field is `01 00 00 81` (the negative `CScriptNum`
  -16,777,217 with an empty pad) fails, a carve at the largest valid
  lease, 499,999,999, off a source at the same lease succeeds, and the
  eviction of the leaf the carve would have planted fails at lock time
  0 and at 499,999,999. The MIN checks cover `EXIT_1` and the dense `SPLIT` at
  `D = 4` and `16`: a split and a full drain succeed, and one signed by the
  operator or the recipient, an over-split, an occupied destination, a
  stale root, a recipient swapped under the owner's signature, a leaf with
  another evictor key or a later `evict_after` than the source (7.5 rule
  5), a split of one satoshi, of zero satoshis or one leaving a
  one-satoshi residual (7.5 rule 6; exactly `DUST_MIN` succeeds), an
  underfunded tree output, a wrong `e31`, each of the nine raw
  introspection pieces substituted, a claim leaf of amount
  `2^31 + 2^24` (`NONNEG`) and a claim leaf whose `evict_after` field is
  `01 00 00 81` (the carve rule's `NONNEG`) all fail. The MID checks also cover the cohort
  rewrite `REWRITE_2` and `REWRITE_4` with `REWRITE_4^x` at `D = 16`
  (7.9, 8.9) on the FULL suite's mixed cohort with the FULL suite's
  negatives (a changed leaf without its owner's signature, a key rotation
  disguised as an amount increase, a `SEQ_FINAL` leaf, `0x7FFFFFFF` here,
  raised by one satoshi without its owner's signature while the same
  raise signed succeeds and a leaf with `seq = 0xFFFFFFFF`, which is not
  MID's `SEQ_FINAL`, keeps the exemption, a shortchanged exit payout, an exit
  paid to the wrong key, a missing operator signature, output 0 off by
  one in either direction, a stale path, a forged old leaf and, under
  `^x`, a missing or wrongly keyed exit signature; the unchanged leaf's
  new slot is the one-byte `0x02` marker, a full second slot also passes,
  and the marker as an old slot or in place of a changed leaf fails) plus an amount
  decrease, an exit-key change and an exit each without the owner's
  signature, a spurious signature where none is due, an old leaf whose
  amount field and number disagree, a malformed node pad, a wrong `m` and
  an occupied position presented as empty, all rejected; the four-element
  amount-only slot of 8.9 over the same plan as FULL's (seven elements
  saved per amount-only position, and a negative, a non-minimal or
  mis-padded amount, a missing element, the flag `0x04`, an amount-only
  slot against an empty or as an old slot, an unsigned decrease and a
  `SEQ_FINAL` raise without its owner all rejected) and the reclaim
  form's R3 transfer, top-up and settlement-with-roll encoded with it; a 32-position
  `REWRITE_5` with every position occupied before and after the rewrite
  (every key rotated, 32 signatures, 966 elements at the peak) and one in
  which all 32 leave succeed, and `REWRITE_6` on the mixed cohort and as
  a 64-leaf mass exit are rejected by the stack limit (4.5), as is a
  64-position settlement of pending and landing pairs even with every
  leaf an amount-only slot (1,305 elements), while the 32-position one
  needs 706 elements with amount-only slots and 930 without.
* `tools/layertree_ccv.py` — the CCV-tier generators (section 4.6) for
  both profiles; `tools/test_ccv.py` executes them end to end (see its
  bullet below).
* `tools/test_scripts.py` — executes every FULL-tier script in both profiles (dense
  at `D = 4` and `16`, sparse at `D = 8` and `32`) against the reference
  tree, including negative cases (forged leaf, stale
  root, attacker-chosen `m`, unconserved amount, underfunded join, join over
  an occupied position, early eviction, evictor shortchange, unsigned update,
  voucher replay, over-claim, wrong voucher signer, a voucher signed for
  another `tree_id`, a voucher over `m` in place of `tree_id`, a voucher
  against a source whose `exit_key`, `owner_key`, `evictor_key`,
  `evict_after`, `nonce` or `seq` changed, an over-claim against a
  topped-up source, stale
  second path in `EXIT_2`, shortchanged second evictee, non-terminal exit
  taking the terminal branch) and positive cases for a `CLAIM` that drains
  its source, for a voucher signed before an amount-only top-up of its
  source (redeemed for its own amount and for more than the balance at
  issuance), for the body binding end to end at `D = 4` and `16`
  (`REWRITE_2` tops up a cohort with the operator's signature alone,
  then a voucher and an `EXIT_1^t` authorisation signed before it redeem
  and exit against the topped-up leaves, the voucher also for the whole
  balance at issuance; an over-claim against the new balance, a payout
  of the old amount and a whole-balance voucher after a sub-dust top-up
  fail, the last under 7.5 rule 6)
  and for the terminal exit; sparse-specific cases cover a wrongly
  compressed sibling, a join at an occupied derived position and an update
  that would move a leaf; the bitmap-compressed sparse variant and the
  minimal-inventory `EXIT_1` (including a shifted field boundary), batched
  joins (`JOINK_2`, including a stale second path and an underfunded batch)
  and cohort sweeps (`EVICT_SUBTREE_2/4/6`, including a sweep before lease
  expiry, a shortchanged leaf and a non-evictable leaf) are exercised as
  well, together with the channel-leaf rules (a `CLAIM` against
  `seq = SEQ_FINAL` fails while the two neighbouring values succeed; the
  exact-payout `EXIT_1^=` variant rejects an owner shortfall and accepts an
  exact owner exit and an eviction), the tower-delegable `EXIT_K^t`
  variant of 7.2 rule 7 (dense at `D = 4` and `16`, sparse at `D = 8`: a
  tower exits the leaf on the owner's off-chain authorisation with its own
  fee input, the same authorisation is rebuilt against a new root after a
  competing spend, a fresh one over a changed leaf succeeds, and an
  authorisation under the voucher tag, for another `tree_id`, by another
  owner, for the leaf before its `seq` advanced, a transaction signature
  or an empty element in the owner branch, a payout below or above the
  amount, a stack authorisation in the evict branch and an early eviction
  all fail; an authorisation survives an amount-only top-up of the leaf
  and the exit then pays the new amount, while one for the leaf before
  its `exit_key`, `evictor_key`, `evict_after` or `nonce` changed fails;
  the evict branch still works; `EXIT_2^t` runs on two
  authorisations and on one authorisation plus an eviction, and rejects
  one owner's authorisation presented for the other; `TreeOptions
  tower=True` compiles the variant in `EXIT_K`'s place, implies exact
  payouts and keeps it in a detached child) and the exit-consent `UPDATE^x` variant
  of 7.4 rule 5 (dense at `D = 4` and `16`, sparse at `D = 8`: a spend
  carrying all three signatures succeeds, and one whose `exit_sig` is by the
  wrong key, is garbage, is absent, or that drops the owner signature,
  fails) and the hash-locked `CLAIM^h` variant of 7.5.1 (dense at `D = 4` and
  `16`, sparse at `D = 8`: redemption with the correct preimage succeeds,
  and a wrong preimage, a preimage that is not 32 bytes, an absent preimage,
  a plain voucher signature under the hash lock, a hash-locked signature
  under plain `CLAIM`, a voucher reused for a different claim leaf, an
  over-claim, a wrong signer, a voucher for another `tree_id` and a
  voucher over `m` all fail) and the swap of 9.6.2 (one 32-byte
  preimage settling both a `CLAIM^h` and an `HTLC_SUCCESS` output of
  Appendix C.4.1, with `HTLC_SUCCESS` rejecting a wrong preimage, a
  short preimage and the offerer's signature, and `HTLC_TIMEOUT` rejecting
  a spend before `cltv_expiry` and one by the recipient) and the
  owner-authorised `SPLIT` of 7.5.2 (dense at `D = 4` and `16`, sparse at
  `D = 8`: a split signed by the source owner succeeds, and one signed by
  the operator, by the recipient, with a garbage signature, with a voucher
  signature in place of a transaction signature, over-splitting, into an
  occupied position, against a stale root, or reused for a transaction
  that swaps in a different recipient all fail, as does a split into a
  leaf with another evictor key or a later `evict_after` than the source,
  7.5 rule 5, which `CLAIM` and `CLAIM^h` reject as well, and a split of
  one satoshi, of zero satoshis or one leaving a one-satoshi residual,
  7.5 rule 6, which `CLAIM` rejects as well, while a split of exactly
  `DUST_MIN` and one of the whole balance succeed), the carve rule
  against the cohort sweep (dense at `D = 4` and `16`: a member of an
  evictable cohort cannot plant a `DUST_MIN` leaf with a `NUMS` evictor
  or a later lease in the cohort's empty position by `SPLIT`, a carve
  that keeps the member's terms lands there and `EVICT_SUBTREE_2` sweeps
  the cohort with it, and a member admitted with a `NUMS` evictor can
  still block the sweep with its own `DUST_MIN` leaf, the residual 10.8
  states) and the exit-consent
  `CLAIM^x` and `CLAIM^hx` of 7.5.3 (dense at `D = 4` and `16`, sparse at
  `D = 8`, against a dedicated credit leaf whose owner is the operator and
  whose exit key is the recipient's: the recipient's redemption with the
  voucher and its exit-key signature succeeds, and an `exit_sig` by the
  operator, a garbage or absent `exit_sig`, a witness without the voucher,
  a transaction signature in place of the voucher, the operator draining
  the leaf with a voucher to itself and, under the hash lock, a wrong
  preimage all fail), the sibling-sum binding regression test (dense at
  `D = 4` and `16`, sparse at `D = 8` and `32`: at every level, a proof
  element that keeps the sibling's hash and inflates or deflates its
  declared sum is rejected even when input 0 and output 0 are made to
  match the forged total, because `H_node` commits to both children's
  sums; the sparse cases include an explicitly supplied empty sibling
  with a non-zero sum), the cohort rewrite `REWRITE_h` of 7.9 (`h = 2`
  and `4` at `D = 16`, and `REWRITE_4^x`, each on a mixed cohort of
  exits, an unchanged leaf, a key rotation, an amount-only increase, a
  payer, a lease renewal, a join into an empty position and an empty
  position left alone: the rewrite succeeds with signatures only from
  the owners rule 3 names, and a changed leaf without its owner's
  signature, a key rotation disguised as an amount increase, a
  `SEQ_FINAL` leaf raised by one satoshi without its owner's signature
  (the same raise signed succeeds), a shortchanged exit payout, an exit paid to the wrong key, a missing
  operator signature, output 0 off by one in either direction, a stale
  path, a forged old leaf and, under `^x`, a missing or wrongly keyed
  exit signature all fail; the unchanged leaf is supplied once, as its
  old element and the one-byte marker, a witness that supplies it twice
  in full also passes, and the marker as an old element, a 2-byte new
  element and the marker in place of a changed leaf all fail) and
  `DETACH_8` at `D = 16` (7.10: the detach
  succeeds and conserves the total across the two tree outputs, a
  member's old path truncated to its lower eight levels is the detached
  tree's own path for that leaf, an `EXIT_1` from the detached tree with
  it succeeds, a voucher issued while the source leaf sat in the parent
  redeems in the detached tree, which inherits `tree_id`, and output 1
  under the wrong `m_h`, output 1 shortchanged, a missing operator
  signature, output 0 keeping the subtree and an inflated subtree sum all
  fail), `DETACH_2` at `D = 8` and `DETACH_8` at `D = 16` under a parent
  created with options (exact payouts, `CLAIM^h`, `DETACH_h`; 7.10 rule
  3: the detach succeeds with output 1 under the parent's option set
  compiled at depth `h`, fails with output 1 under the reference set's
  `m_h`, and in the detached tree, whose identifier is that option set at
  depth `h`, a channel leaf's `EXIT_1^=` pays its capacity exactly and
  rejects a shortfall), and the negatives the byte-level audit of
  `design/audit/script.md` added (`test_audit_negatives` at `D = 8`: a
  non-minimal `is_evict` or `dir`, a leaf or sibling of the wrong length,
  a sibling whose `enc64` suffix is not `0x01`, a payout at the wrong
  output index, `EXIT_2` naming one position twice, an `EXIT_1^=` payout
  one sat over the leaf, `new_hash` and `new_sum` of the wrong length,
  and for `REWRITE_2` an `exit_key` change, an amount decrease or an
  amount increase with a nonce change without the owner's signature, a
  spurious signature, swapped old and new elements and a 1-byte old
  element,
  and for `EVICT_SUBTREE_2` an occupied position presented as empty,
  swapped positions, payouts out of order and an empty position supplied
  as 116 zero bytes, all rejected; and the 8-byte amount-only element of
  7.9 over a plan of an amount raised with no signature, an amount lowered
  with the owner's, an unchanged leaf and an empty position left empty,
  at `D = 4` and `16`, with and without `^x`: the plan passes, the witness
  is 108 bytes shorter per amount-only position, and an unsigned decrease,
  an amount other than the one output 0 commits, a 7-byte and a 9-byte
  new element, an 8-byte element against an empty old element, an
  amount-only old element and a `SEQ_FINAL` raise without its owner all
  fail, the same raise signed and an amount-only decrease beside an exit
  succeed; the reclaim form's R3 transfer encoded with two amount-only
  elements passes and its unbalanced, right-hand and ordinary-leaf variants
  fail), 1,680 checks in total (including the `OP_LEFT` and `OP_RIGHT` edge cases and the exit of a member of a sparse tree of 65,536 real leaves). Run: `python3 tools/test_scripts.py`; `--subtree` adds the
  `h = 6` sweep and rewrite, `--rewrite` prints the size table of 11.
* `tools/test_ccv.py` — executes every CCV-tier script in both profiles
  and both numerics: `0xC2` at dense `D = 4`/`16` and sparse `D = 8`/`32`,
  and `0xC0` at dense `D = 4`/`16` and sparse `D = 31` (the MID tier's
  `24 ≤ D ≤ 31` limit applies, 4.5), 4,459 checks in total: the positive owner,
  evictor and terminal exits, subtree and single-leaf joins, batched
  joins, `UPDATE` and `EXIT_2`, cohort sweeps (`EVICT_SUBTREE_1/2` at
  `D = 4` and `EVICT_SUBTREE_2/4/6` at `D = 16`, in both numerics, over
  FULL's cohorts with the FULL suite's negatives plus a missing operator
  signature, output 0 under a wrong taptree and a payout to a tweaked
  exit key; this suite caught a `0xC2` leaf step that handed the whole
  leaf to `OP_CHECKCONTRACTVERIFY` as its key, which the earlier sweep of
  two empty positions never reached), and
  negatives for the CCV-specific failure modes (output 0 under a wrong
  taptree, output 0 with the FULL-tier key, a payout to a tweaked rather
  than bare exit key, output 0 underfunded and overfunded, a payout above
  the leaf caught by the exact-payout equality and one above the tree
  total caught by the CCV residual check) and the shared failure modes
  (forged leaf, wrong-root proofs, early eviction, evictor shortchange,
  missing operator or owner signatures, stale second paths); two tree
  inputs carrying one state, which cannot share output 0 or deduct one
  payout twice (4.6); the `UPDATE^x` variant in both numerics (exit
  signature by the wrong key, garbage or absent, owner signature absent),
  the tower-delegable `EXIT_K^t` of 7.2 rule 7 in both numerics (`0xC2`
  at dense `D = 4`/`16` and sparse `D = 8`, `0xC0` at dense `D = 4`/`16`
  and sparse `D = 31`, with the FULL suite's cases, `CCVTreeOptions
  tower=True` compiling it in `EXIT_K`'s place and a detached child
  keeping it)
  and `SPLIT` in `0xC2` at dense `D = 4`/`16` and sparse `D = 8` and in
  `0xC0` at dense `D = 4`/`16` and sparse `D = 31` (signed
  by the operator, by the recipient, with garbage or a voucher signature,
  over-splitting, into an occupied position, with output 0 below `ns`,
  with another evictor key or a later `evict_after` than the source (7.5
  rule 5), of one satoshi, of zero satoshis or leaving a one-satoshi
  residual (7.5 rule 6; exactly `DUST_MIN` and the whole balance
  succeed), or against a stale root, all fail, and in `0xC0` a recipient
  swapped under the owner's signature and a claim leaf whose
  `evict_after` field is `01 00 00 81` (the carve rule's `NONNEG`, 10.6)
  as well); the carve rule against
  the cohort sweep in both numerics at `D = 16`, as in the FULL suite;
  `CLAIM` and `CLAIM^h` with the
  voucher of 7.5 over `tree_id` in `0xC2` at dense `D = 4`/`16` and sparse
  `D = 8`/`32` and in `0xC0` at dense `D = 4`/`16` and sparse `D = 31`
  (redemption succeeds; a redeemed voucher replayed against the advanced
  source, a voucher reused for another claim leaf, an over-claim, a wrong
  signer, a voucher signed for another `tree_id`, a voucher over `m`
  (the FULL message), output 0 below `ns`, a claim leaf with another
  evictor key or a later `evict_after` than the source (7.5 rule 5), in
  `0xC0` a claim leaf whose `evict_after` field is `01 00 00 81` (the
  carve rule's `NONNEG`, 10.6), a
  claim of one satoshi, of zero satoshis or one leaving a one-satoshi
  residual (7.5 rule 6; exactly `DUST_MIN` succeeds), and
  the cross-form, wrong, short or absent preimage cases of the FULL suite
  all fail); `CLAIM^x` and `CLAIM^hx` (7.5.3) in both numerics at the
  same depths with the credit-leaf cases of the FULL and MID suites
  (the recipient's redemption succeeds and the operator's, with its own
  exit signature or its own voucher, fails, with the other negatives
  above); the negatives of the byte-level audit
  (`test_audit_negatives_ccv` at `D = 8`: in `0xC2` output 0 over-funded
  by one sat, the tree output and the payout swapped and a payout to the
  exit key under a taptree, and in `0xC0` a `JOIN_2` whose `new_sum` is
  `2^31 + 2^24`, the `NONNEG` case of 4.5); `DETACH_2` at `D = 8` and
  `DETACH_8` at `D = 16` in both numerics (7.10, 4.6), under a parent
  created with `CLAIM` and `UPDATE^x` on top of the reference set: the
  detach succeeds and conserves the total across the two tree outputs,
  `m_h` is that option set compiled at depth `h` and differs from the
  reference set's, the detached tree carries the parent's set less the
  heights that do not fit and its root is the detached node, a member's
  old path truncated to its lower `h` levels is the detached tree's own
  path and an `EXIT_1` from it with that path succeeds, in `0xC2` a
  voucher issued while the source sat in the parent redeems in the
  detached tree, and output 1 under the reference set's `m_h`, under the
  parent's own taptree or under the FULL-tier key, output 1 shortchanged
  or overfunded, a missing operator signature, output 0 keeping the
  subtree, an inflated subtree sum, the two tree outputs swapped and, in
  `0xC0`, a malformed sum pad all fail; the cohort rewrite `REWRITE_h`
  of 7.9 in both numerics (4.6, 8.9: `h = 2` at `D = 4` and `h = 2`
  and `4` at `D = 16`, with `REWRITE_4^x`, on the FULL suite's mixed
  cohort, compiled through `CCVTreeOptions`; the rewrite succeeds with
  signatures only from the owners rule 3 names, the unchanged leaf is
  supplied once as the marker or twice in full, and a changed leaf
  without its owner's signature, a key rotation disguised as an amount
  increase, an amount decrease or an exit-key change by the operator
  alone, a `SEQ_FINAL` leaf raised by one satoshi without its owner
  (the same raise signed succeeds, and the other numerics' `SEQ_FINAL`
  is an ordinary `seq` here), a spurious signature, a shortchanged exit,
  an exit paid to the wrong key or to the exit key under a taptree, an
  exit without its owner, a missing operator signature, output 0 off by
  one either way or under a wrong taptree or the FULL-tier key, a stale
  path, a forged old leaf, an occupied position presented as empty, the
  marker as an old element or in place of a changed leaf, in `0xC2` a
  2-byte new element and in `0xC0` a leaf whose amount field and number
  disagree, a malformed node pad and a joined leaf of `2^31 + 2^24` sat
  supplied as a negative number with every accumulator encoded the same
  signed way (the `NONNEG` on the new slot) all fail, and under `^x` a
  missing or wrongly keyed exit signature fails; under `0xC2` the full
  64-position `REWRITE_6` as a mass exit and as a rewrite of every
  balance, and under `0xC0` the full 32-position `REWRITE_5` in both
  shapes with `REWRITE_6` at full occupancy rejected by the
  1,000-element stack limit, 4.5), the amount-only top-up of a cohort by
  the operator alone in both numerics (a `CLAIM` and an `EXIT_1^t` on a
  voucher and an authorisation signed before it redeem and exit
  afterwards, including a whole-balance voucher whose residual is the
  top-up; an over-claim, a payout of the old amount and a whole-balance
  voucher after a sub-dust top-up fail) and the credit leaf of 10.3 in
  both numerics (`REWRITE_2^x` by the operator alone, then `CLAIM^x` by
  the recipient on the vouchers signed before it; the operator's own
  redemption and exit-key move fail); the amount-only element of 7.9 in
  both numerics (the 8-byte element under `0xC2`, the four-element slot
  under `0xC0`, over FULL's amount-only plan at `h = 2` and `4` with and
  without `^x`, with the negatives of FULL's and MID's suites, and the
  reclaim form's transfer, top-up and settlement-with-roll encoded with it);
  the output-0 mode flag of 4.6
  (`UPDATE`, `UPDATE^x` and `REWRITE_h`, `REWRITE_h^x` at `h = 1, 2` in
  both numerics: a net decrease, an exit with a decrease, an offset and
  an exit with an increase each spend under the flag the rule calls for,
  the decrease with the freed value paid to another output, and fail
  under the other flag, under a flag other than empty or `0x01`, without
  the owner's signature and with output 0 off its new sum by one); and
  one direct opcode test
  for each BIP-443 amount rule of 4.1 item 7 (**[A-6]**). Run:
  `python3 tools/test_ccv.py`.
* `spec/scripts/` — annotated listings for `D = 4` (dense), `D = 8`
  (sparse), the MID and MIN tiers, the cohort scripts at `D = 8`
  (`EVICT_SUBTREE_2`, `REWRITE_2`, `DETACH_2`), and the size table
  covering both profiles, both compression encodings and all tiers.
  `spec/scripts/structured/` holds the same scripts collapsed into the
  named macros of section 8 (one call per line, with `MACROS_*.txt`
  defining each macro per tier), produced by `tools/gen_structured.py`
  and verified to expand to the same bytes.
* `spec/golden.json` — compiled scripts for every tier, the `tree_id`
  vector they are built over, the taptree root of the FULL `D = 4` set, a
  BIP-341 sighash vector and the tree scriptPubKey vector, produced by
  `tools/gen_golden.py` and consumed by the Go tests.
  The tree-creation variants have their own keys, `UPDATE_X`, `CLAIM_H` and
  `SPLIT` under `FULL/D/D4`, `FULL/S/D8`, `MID/D/D4` and `MID/S/D8`,
  `EVICT_SUBTREE_1` and `EVICT_SUBTREE_2` under `MID/D/D4`, the CCV
  tier's `0xC0` scripts under `CCV0/D/D4` (the reference set `EXIT_1`,
  `EXIT_2`, `JOIN_0`, `JOIN_2`, `JOINK_2`, `UPDATE`, with `UPDATE_X`,
  `EVICT_SUBTREE_1/2`, `SPLIT` and `DETACH_2`) and `CCV0/S/D8` (`EXIT_1`,
  `JOIN_0`, `JOINK_2`, `UPDATE`, `SPLIT`), `DETACH_2` under `CCV/D/D4`
  (both detaches over the reference option set at depth 2, whose `m_h`
  the Go `CCVTreeOptions` reproduces), `CLAIM` and `CLAIM_H` under `CCV/D/D4`,
  `CCV/S/D8`, `CCV0/D/D4` and `CCV0/S/D8` (every tier's `CLAIM` scripts
  are built over the `tree_id` vector, which fixes the RECOMMENDED
  derivation),
  `CLAIM_X` and `CLAIM_HX` under `FULL/D/D4`, `FULL/S/D8`, `MID/D/D4`,
  `MID/S/D8`, `CCV/D/D4`, `CCV/S/D8`, `CCV0/D/D4` and `CCV0/S/D8`,
  `DETACH_2` and `DETACH_2_HOST` under `MID/D/D4` (over the MID
  reference set at depth 2 and over a parent created with `EXIT_K^t`,
  `CLAIM^h` and `DETACH_2`, whose `m_h` the Go `MidTreeOptions`
  reproduces),
  `REWRITE_2`, `REWRITE_X_2`, `DETACH_2`, `EXIT_1_EXACT` (7.2 rule 6)
  and `DETACH_2_HOST` (the `DETACH_2` of a parent created with exact
  payouts, `CLAIM^h` and `DETACH_2`, whose `m_h` is that option set at
  depth 2) under `FULL/D/D4`, `REWRITE_2` and `REWRITE_X_2` under
  `CCV/D/D4` and `CCV0/D/D4` (7.9 in both CCV numerics), and
  `UPDATE_X` and `SPLIT` under `CCV/D/D4` and `CCV/S/D8`, and `SPLIT`
  under `MIN/D/D4`; being parameters rather than members of the
  reference script set, all are
  excluded from the `FULL/D/D4` taptree root, which therefore does not move
  when a variant is added.
* `tools/test_options.py` — compiles every option set in each tier that
  has the options and requires that no set with a consent option also has
  a script that skips the exit key's consent (516 checks).
* `tools/test_guards.py` — removes one check at a time from a compiled
  script. The attack the check stops, complete and correctly signed, must
  succeed without it and fail against the script as compiled: `NONNEG` on
  `seq`, on the merge level and before every `0xC0` lock-time check, the
  input 0 prologue and MIN's size checks (1,113 checks).
* `tools/test_conformance.py` — compares the reference code with
  independent versions of its rules: the positions `0xC0` can use, the
  reclaim form's branches, number and opcode edges, and BIP-341's hash
  types (675 checks).
* `formal/tla/` and `formal/p/` — TLA+ models of merge vouchers, the
  source's co-signed writes (9.5) and `chan_id` reuse, and P models of
  time, signing, towers, pinning, sighashes and anchors. Each has a
  `check.py` that runs every case. A case with a needed rule removed must
  break the property named for it.
* `formal/obligations.json` — who enforces each assumption of the Lean
  model, who loses if it fails, and the evidence or the risk accepted;
  `formal/check_obligations.py` checks it.
* `formal/` — a Lean 4 model of sections 5, 7 and 10.2 (core library only,
  `lake build`): the tree, `fold` and the transition rules as relations,
  with machine-checked proofs of completeness (`fold_path`), update
  correctness (`fold_setSub`), conservation (`Steps.sum`), binding
  (`fold_sound`, `root_inj`), payability (`payable`), no inflation on exit,
  and the soundness of `JOIN`, `UPDATE` and `CLAIM`, plus the encoding
  lemmas behind `enc64` and `SEQ_FINAL`. `formal/README.md` maps spec
  sections to theorem names and lists the hash assumptions. The tapscript
  bytecode is not modelled; its correspondence to the rules rests on the
  executable tests above.
* `design/p-model.md` — a design note for model-checking the off-chain
  protocol (sections 9, 10.5, Appendix C) in P.
* `spec/channel-leaves.md` — Appendix C: payment channels hosted in leaves
  (normative for implementations that host channels; the tree layer is
  unaffected by it).
* `spec/fee-analysis.md`, `tools/fee_analysis.py` — exit and eviction cost
  at fee rates from 1 to 250 sat/vB (section 11.2).
* Go implementation (module `github.com/roasbeef/layertree`, packages
  `tree`, `script`, `txn`, `msg`): built on btcd, lnd and taproot-assets;
  every generated script is compared byte for byte with the Python output,
  and the BIP-341 signature hash computed by `txscript` is compared with the
  Python simulator's, which is what makes the MIN tier's constructive
  introspection testable. `txn` builds, signs and verifies every
  transition of every tier end to end against the tier's real taptree
  and tree output, one builder per transition selected by the option
  set's tier: 427 cases (105 FULL, 104 MID, 8 MIN, 104 CCV, 106 CCV0,
  four of them negatives the simulator must reject), each pinned to the
  simulator's signature hash, and
  `tools/replay_txn_dump.py` runs every signed Go witness through
  `script_sim.Interp` in CI, so a builder that drifts from a script fails
  the build.

The simulator is a design-validation tool, not consensus code; its `OP_TX`
and signature-hash models are simplified as documented in its header.

## 15. References

* BIP-340, BIP-341, BIP-342, Schnorr signatures, Taproot, Tapscript.
* BIP-440, Varops Budget For Script Runtime Constraint (Russell, Moik).
* BIP-441, Restoration of disabled script (Tapleaf 0xC2) (Russell, Moik).
* BIP-348, `OP_CHECKSIGFROMSTACK` (Black, Rubin).
* BIP-349, `OP_INTERNALKEY` (Black, Rubin).
* Draft "OP_TX" and "New Opcodes for Tapscript v2" (Russell, Moik),
  `https://github.com/rustyrussell/bips/pull/1`.
* Draft "Elliptic Curve Operations for Bitcoin Script" (Osuntokun),
  `https://github.com/Roasbeef/bips/blob/ec-ops-bip/bips-ec-ops.md`,
  bitcoin/bips PR #1945; the scripts assume commit `8df28249` (4.1).
* "[0/4] A Bitcoin Scripting Proposal BIP Quartet", bitcoindev,
  `https://groups.google.com/g/bitcoindev/c/GisTcPb8Jco/m/8znWcWwKAQAJ`.
* BIP-443, `OP_CHECKCONTRACTVERIFY` (Ingala), pinned at `bitcoin/bips`
  commit `24e96e87` (4.1): the data-tweaked internal key used here follows
  the same pattern.
* BIP-449, `OP_TWEAKADD` (Rubin), `bip-0449.md`.
* Bitcoin Core mempool policy: the ancestor and descendant count limits
  (`src/policy/policy.h`, `DEFAULT_ANCESTOR_LIMIT` and
  `DEFAULT_DESCENDANT_LIMIT`, 25, deprecated since 31.0), the cluster
  limit of 64 that replaced them in 31.0, and the 80-byte tapscript
  witness item limit (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`),
  `https://github.com/bitcoin/bitcoin/blob/v31.1/src/policy/policy.h`.
* Cluster mempool (Wuille, Daftuar, Zhao), Delving Bitcoin,
  `https://delvingbitcoin.org/t/an-overview-of-the-cluster-mempool-proposal/393`.
* BIP-125, Opt-in Full Replace-by-Fee Signaling; BIP-431, Topology
  Restrictions for Pinning (TRUC).
* Merkle Sum Sparse Merkle Trees, Taproot Assets BIP draft (Osuntokun).
* Ark protocol documentation (Ark Labs; Second).
* `design/unified-batching.md`, the essay in which LayerTree was first
  described; `design/review.md`, the scrutiny that produced this document.
