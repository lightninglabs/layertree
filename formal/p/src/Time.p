// Lock-time domains (C.3.5; issues 15 and 27).
//
// A lock time below S is a block height, and one at or above S is a time. The
// chain keeps both clocks and they advance independently, so a value from one
// is never compared with the other. S stands for 500,000,000. Median time past
// starts just above it, which keeps every number small.

event eTick: (height: int, mtp: int);
event eNextTick;
event eAddHtlc: int;
event eProposeState: (n: int, mtp: int);
event eSweep: int;

event eTimeoutConfirmed: (cltv: int, height: int, accepted: int);
event eStateSigned: (n: int, mtp: int);

type tTimeGuards = (heightOnly: bool, sequential: bool, finalNow: bool);

fun S(): int { return 1000; }

// BIP-65 and BIP-113: the operand and nLockTime share a domain, and the lock
// time has passed on that domain's clock.
fun Mature(lock: int, height: int, mtp: int): bool {
  if (lock < S()) { return lock <= height; }
  return lock < mtp;
}

spec NoEarlyTimeout observes eTimeoutConfirmed {
  start state Watching {
    on eTimeoutConfirmed do (t: (cltv: int, height: int, accepted: int)) {
      // The receiver forwarded on the strength of cltv as a height.
      assert t.height >= t.cltv,
        format("HTLC accepted at {0} with cltv {1} timed out at height {2}", t.accepted, t.cltv, t.height);
    }
  }
}

spec LatestStateIsFinal observes eStateSigned {
  start state Watching {
    on eStateSigned do (s: (n: int, mtp: int)) {
      assert Mature(S() + s.n, 0, s.mtp),
        format("state {0} cannot be broadcast at median time {1}", s.n, s.mtp);
    }
  }
}

machine Clock {
  var height: int; var mtp: int; var users: seq[machine]; var left: int;
  start state Ticking {
    entry (cfg: (users: seq[machine])) {
      users = cfg.users; height = 10; mtp = S() + 4; left = 6;
      send this, eNextTick;
    }
    on eNextTick do {
      var u: machine;
      height = height + 1;
      if ($) { mtp = mtp + 1; }          // time can stand still over a block
      foreach (u in users) { send u, eTick, (height = height, mtp = mtp); }
      left = left - 1;
      if (left > 0) { send this, eNextTick; }
    }
  }
}

// The honest party. It checks a proposal with the latest tick it has seen,
// which may be behind the chain.
machine TimeParty {
  var g: tTimeGuards; var height: int; var mtp: int; var n: int;
  var htlcs: map[int, int];
  start state Open {
    entry (guards: tTimeGuards) { g = guards; height = 10; mtp = S() + 4; }
    on eTick do (t: (height: int, mtp: int)) { height = t.height; mtp = t.mtp; }
    on eAddHtlc do (cltv: int) {
      if (g.heightOnly && cltv >= S()) { return; }
      if (cltv < height + 2) { return; }          // the C.4.4 budget
      htlcs[cltv] = height;
    }
    on eSweep do (cltv: int) {
      if (cltv in htlcs && Mature(cltv, height, mtp)) {
        announce eTimeoutConfirmed, (cltv = cltv, height = height, accepted = htlcs[cltv]);
        htlcs -= (cltv);
      }
    }
    on eProposeState do (p: (n: int, mtp: int)) {
      if (g.sequential && p.n != n + 1) { return; }
      if (!g.sequential && p.n <= n) { return; }
      if (g.finalNow && S() + p.n >= mtp) { return; }
      n = p.n;
      announce eStateSigned, (n = n, mtp = mtp);
    }
  }
}

machine TimePeer {
  var party: machine; var last: int;
  start state Attacking {
    entry (p: machine) { party = p; }
    on eTick do (t: (height: int, mtp: int)) {
      var cltv: int;
      if ($) { cltv = t.height + choose(5); } else { cltv = S() + choose(4); }
      send party, eAddHtlc, cltv;
      send party, eSweep, cltv;
      last = last + 1;
      if ($) { send party, eProposeState, (n = last, mtp = t.mtp); }
      else { send party, eProposeState, (n = choose(12) + 1, mtp = t.mtp); }
    }
  }
}

fun StartTime(g: tTimeGuards) {
  var party: machine; var peer: machine; var users: seq[machine];
  party = new TimeParty(g);
  peer = new TimePeer(party);
  users += (0, party);
  users += (1, peer);
  new Clock((users = users,));
}
machine TimeSafe { start state I { entry { StartTime((heightOnly = true, sequential = true, finalNow = true)); } } }
machine TimeNoHeightOnly { start state I { entry { StartTime((heightOnly = false, sequential = true, finalNow = true)); } } }
// The two state rules overlap, so each is removed with the other present and
// then both together.
machine TimeNoFinalCheck { start state I { entry { StartTime((heightOnly = true, sequential = true, finalNow = false)); } } }
machine TimeNoSequence { start state I { entry { StartTime((heightOnly = true, sequential = false, finalNow = true)); } } }
machine TimeNoStateRules { start state I { entry { StartTime((heightOnly = true, sequential = false, finalNow = false)); } } }

module TimeModule = { Clock, TimeParty, TimePeer };
test tcTimeSafe [main=TimeSafe]: assert NoEarlyTimeout, LatestStateIsFinal in (union TimeModule, { TimeSafe });
test tcTimeNoSequence [main=TimeNoSequence]: assert NoEarlyTimeout, LatestStateIsFinal in (union TimeModule, { TimeNoSequence });
test failTimeNoHeightOnly [main=TimeNoHeightOnly]: assert NoEarlyTimeout, LatestStateIsFinal in (union TimeModule, { TimeNoHeightOnly });
test failTimeNoFinalCheck [main=TimeNoFinalCheck]: assert NoEarlyTimeout, LatestStateIsFinal in (union TimeModule, { TimeNoFinalCheck });
test failTimeNoStateRules [main=TimeNoStateRules]: assert NoEarlyTimeout, LatestStateIsFinal in (union TimeModule, { TimeNoStateRules });
