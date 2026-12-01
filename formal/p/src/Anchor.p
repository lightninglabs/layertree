// What a settlement can leave to its keyless anchor (C.3.4; issue 29).
//
// The peer proposes any split of the capacity, malformed ones included. What
// the outputs leave over goes to an anchor anyone can spend, so it is bounded
// by what trimming can honestly produce.

type tSplit = (u: int, v: int, htlcs: seq[int]);
type tAnchorGuards = (dustCap: bool, anchorCap: bool);

event eOpenChan: int;
event eSplit: tSplit;
event eSettlementSigned: (anchor: int, capacity: int);

// The protocol's constants, scaled: capacity, the largest dust floor a channel
// may have, and the most outputs one state may trim.
fun CAPACITY(): int { return 40; }
fun MAX_DUST(): int { return 5; }
fun MAX_TRIMMED(): int { return 2; }

spec AnchorIsTrimmedDust observes eSettlementSigned {
  start state Watching {
    on eSettlementSigned do (s: (anchor: int, capacity: int)) {
      assert s.anchor >= 0, "the outputs exceed the capacity";
      assert s.anchor <= MAX_TRIMMED() * (MAX_DUST() - 1),
        format("{0} of {1} left to anyone", s.anchor, s.capacity);
    }
  }
}

machine SettlementSigner {
  var g: tAnchorGuards; var dust: int; var isOpen: bool;
  start state Validating {
    entry (guards: tAnchorGuards) { g = guards; }
    on eOpenChan do (d: int) {
      if (isOpen || d < 2 || d >= CAPACITY()) { return; }
      if (g.dustCap && d > MAX_DUST()) { return; }
      dust = d;
      isOpen = true;
    }
    on eSplit do (s: tSplit) {
      var anchor: int; var h: int;
      if (!isOpen) { return; }
      if (s.u != 0 && s.u < dust || s.v != 0 && s.v < dust) { return; }
      anchor = CAPACITY() - s.u - s.v;
      foreach (h in s.htlcs) {
        if (h < dust) { return; }
        anchor = anchor - h;
      }
      if (anchor < 0) { return; }
      if (g.anchorCap && anchor > MAX_TRIMMED() * (dust - 1)) { return; }
      announce eSettlementSigned, (anchor = anchor, capacity = CAPACITY());
    }
  }
}

machine SplitPeer {
  start state Proposing {
    entry (signer: machine) {
      var tries: int; var i: int; var s: tSplit; var left: int;
      send signer, eOpenChan, choose(CAPACITY());
      send signer, eOpenChan, choose(MAX_DUST()) + 1;
      while (tries < 20) {
        s = default(tSplit);
        left = CAPACITY();
        if ($) {                                 // close to an honest split
          s.u = choose(left + 1);
          s.v = left - s.u - choose(12);
          if (s.v < 0) { s.v = 0; }
        } else {                                 // anything at all
          s.u = choose(left + 1);
          s.v = choose(left + 1);
          i = choose(3);
          while (i > 0) { s.htlcs += (0, choose(10)); i = i - 1; }
        }
        send signer, eSplit, s;
        tries = tries + 1;
      }
    }
  }
}

fun StartAnchor(g: tAnchorGuards) {
  var signer: machine;
  signer = new SettlementSigner(g);
  new SplitPeer(signer);
}
machine AnchorSafe { start state I { entry { StartAnchor((dustCap = true, anchorCap = true)); } } }
machine AnchorNoDustCap { start state I { entry { StartAnchor((dustCap = false, anchorCap = true)); } } }
machine AnchorNoAnchorCap { start state I { entry { StartAnchor((dustCap = true, anchorCap = false)); } } }

module AnchorModule = { SettlementSigner, SplitPeer };
test tcAnchorSafe [main=AnchorSafe]: assert AnchorIsTrimmedDust in (union AnchorModule, { AnchorSafe });
test failAnchorNoDustCap [main=AnchorNoDustCap]: assert AnchorIsTrimmedDust in (union AnchorModule, { AnchorNoDustCap });
test failAnchorNoAnchorCap [main=AnchorNoAnchorCap]: assert AnchorIsTrimmedDust in (union AnchorModule, { AnchorNoAnchorCap });
