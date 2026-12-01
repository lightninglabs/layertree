// Exit contention and descendant pinning (10.5, C.4.4; issue 24).
//
// An adversary can put one of its transitions at the front of the chain of
// spends and hang a large child off it. The child fills the descendant size
// limit, so no honest spend fits behind it. The transition's own fee rate is
// low, so it stays unconfirmed until it has been pending for `stall` blocks,
// or until an honest member replaces it. A replacement must pay for the
// transition and its child, plus the relay increment.
//
// Sizes are in kvB and fees in units of one exit's fee. With no pin, one block
// takes KAPPA honest exits. The model asks whether every exit that admission
// allowed is confirmed by the deadline.

event eMine;
event eDeadline: (left: int, height: int);

type tPinCfg = (
  g: int,            // G_exit, the blocks before the deadline
  q: int,            // honest exits queued
  beta: int,         // transitions the adversary can afford
  stall: int,        // blocks a pin lasts if nobody replaces it
  delta: int,        // the Delta_L that admission assumed
  purse: int         // what one member can pay for a replacement
);

fun LIMIT(): int { return 101; }
fun EXIT_SIZE(): int { return 1; }
fun CHILD_SIZE(): int { return 100; }
fun CHILD_FEE(): int { return 50; }
fun KAPPA(): int { return 3; }

spec ExitsMeetDeadline observes eDeadline {
  start state Watching {
    on eDeadline do (d: (left: int, height: int)) {
      assert d.left == 0, format("{0} admitted exits unconfirmed at block {1}", d.left, d.height);
    }
  }
}

machine Mempool {
  var c: tPinCfg; var height: int;
  var pinned: bool; var age: int; var packageSize: int; var packageFee: int;
  start state Mining {
    entry (cfg: tPinCfg) { c = cfg; send this, eMine; }
    on eMine do {
      if (height == c.g) {
        announce eDeadline, (left = c.q, height = height);
        return;
      }
      Contend();
      Block();
      send this, eMine;
    }
  }

  fun Contend() {
    if (!pinned && c.beta > 0 && $) {
      c.beta = c.beta - 1;                       // every pin is one of beta
      pinned = true;
      age = 0;
      packageSize = EXIT_SIZE() + CHILD_SIZE();
      packageFee = 1 + CHILD_FEE();
    }
    // BIP-125 rule 3 and rule 4: pay for what is evicted, and one more.
    if (pinned && c.q > 0 && c.purse >= packageFee + 1 && age + 1 >= c.delta) {
      pinned = false;
    }
  }

  fun Block() {
    var room: int;
    height = height + 1;
    if (pinned) {
      age = age + 1;
      // An exit fits behind the pin only if the size limit leaves room.
      assert packageSize + EXIT_SIZE() > LIMIT(), "the child does not fill the limit";
      if (age >= c.stall) { pinned = false; }    // the pin itself confirms
      return;
    }
    room = KAPPA();
    // Worst case under kappa = 1: the members chain nothing.
    if ($) { room = 1; }
    if (c.q > room) { c.q = c.q - room; } else { c.q = 0; }
  }
}

// C.4.4: beta + q <= G_exit / Delta_L - 1. Admission takes the beta and the
// Delta_L it assumes, which a removed guard gets wrong.
fun Admit(g: int, beta: int, delta: int): int {
  var q: int;
  q = g / delta - 1 - beta;
  if (q < 0) { return 0; }
  return q;
}

fun StartPin(g: int, beta: int, counted: int, stall: int, delta: int, purse: int) {
  var cfg: tPinCfg;
  cfg = (g = g, q = Admit(g, counted, delta), beta = beta, stall = stall, delta = delta, purse = purse);
  new Mempool(cfg);
}
// Every pin counted, and Delta_L covers how long one lasts.
machine PinSafe { start state I { entry { StartPin(12, 2, 2, 3, 3, 0); } } }
// A pin would outlast Delta_L, but the members can pay to replace it.
machine PinReplaced { start state I { entry { StartPin(12, 2, 2, 12, 3, 52); } } }
machine PinBetaZero { start state I { entry { StartPin(12, 4, 0, 1, 1, 0); } } }
machine PinShortDelta { start state I { entry { StartPin(12, 2, 2, 5, 1, 0); } } }
// The same as PinReplaced, with one unit less than a replacement costs.
machine PinPoor { start state I { entry { StartPin(12, 2, 2, 12, 3, 51); } } }

module PinModule = { Mempool };
test tcPinSafe [main=PinSafe]: assert ExitsMeetDeadline in (union PinModule, { PinSafe });
test tcPinReplaced [main=PinReplaced]: assert ExitsMeetDeadline in (union PinModule, { PinReplaced });
test failPinBetaZero [main=PinBetaZero]: assert ExitsMeetDeadline in (union PinModule, { PinBetaZero });
test failPinShortDelta [main=PinShortDelta]: assert ExitsMeetDeadline in (union PinModule, { PinShortDelta });
test failPinPoor [main=PinPoor]: assert ExitsMeetDeadline in (union PinModule, { PinPoor });
