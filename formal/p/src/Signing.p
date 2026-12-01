// Nonce use across crashes (C.3.6; issue 33).
//
// The signer keeps its working state in memory and its journal on a disk, and
// a crash can fall between any two messages. A crash loses the signer's memory
// and every write the disk has not yet made durable. The peer asks for
// signatures over different sessions with the same nonce, and repeats itself.

enum tJournal { BEFORE_RELEASE, AFTER_RELEASE, MEMORY_ONLY }

event eSignReq: (nonce: int, session: int);
event eWrite: (from: machine, nonce: int, session: int, boot: int);
event eWritten: (nonce: int, session: int, boot: int);
event eLoad: (from: machine, boot: int);
event eLoaded: (bound: map[int, int], boot: int);
event eCrash;
event eReleased: (nonce: int, session: int);

spec NonceSignsOnce observes eReleased {
  var used: map[int, int];
  start state Watching {
    on eReleased do (r: (nonce: int, session: int)) {
      assert !(r.nonce in used) || used[r.nonce] == r.session,
        format("nonce {0} signed sessions {1} and {2}", r.nonce, used[r.nonce], r.session);
      used[r.nonce] = r.session;
    }
  }
}

machine Disk {
  var bound: map[int, int]; var boot: int;
  start state Serving {
    on eWrite do (w: (from: machine, nonce: int, session: int, boot: int)) {
      if (w.boot < boot) { return; }             // lost in the crash
      if (!(w.nonce in bound)) { bound[w.nonce] = w.session; }
      if (bound[w.nonce] == w.session) {
        send w.from, eWritten, (nonce = w.nonce, session = w.session, boot = w.boot);
      }
    }
    on eLoad do (l: (from: machine, boot: int)) {
      boot = l.boot;
      send l.from, eLoaded, (bound = bound, boot = boot);
    }
    on eCrash do { boot = boot + 1; }
  }
}

machine Signer {
  var mode: tJournal; var disk: machine; var bound: map[int, int]; var boot: int;
  start state Init {
    entry (cfg: (mode: tJournal, disk: machine)) { mode = cfg.mode; disk = cfg.disk; goto Ready; }
    defer eSignReq, eCrash;
  }
  state Ready {
    on eSignReq do (r: (nonce: int, session: int)) {
      if (r.nonce in bound && bound[r.nonce] != r.session) { return; }
      bound[r.nonce] = r.session;
      if (mode != BEFORE_RELEASE) { announce eReleased, r; }
      if (mode != MEMORY_ONLY) {
        send disk, eWrite, (from = this, nonce = r.nonce, session = r.session, boot = boot);
      }
    }
    on eWritten do (w: (nonce: int, session: int, boot: int)) {
      if (w.boot == boot && mode == BEFORE_RELEASE) {
        announce eReleased, (nonce = w.nonce, session = w.session);
      }
    }
    on eCrash do {
      bound = default(map[int, int]);
      boot = boot + 1;
      goto Restarting;
    }
    ignore eLoaded;
  }
  state Restarting {
    entry { send disk, eLoad, (from = this, boot = boot); }
    on eLoaded do (l: (bound: map[int, int], boot: int)) {
      if (l.boot != boot) { return; }
      bound = l.bound;
      goto Ready;
    }
    defer eSignReq, eCrash;
    ignore eWritten;
  }
}

machine SigningPeer {
  start state Asking {
    entry (signer: machine) {
      var i: int;
      while (i < 6) {
        send signer, eSignReq, (nonce = choose(2), session = choose(3));
        i = i + 1;
      }
    }
  }
}

machine Crasher {
  start state Crashing {
    entry (cfg: (signer: machine, disk: machine)) {
      var i: int;
      while (i < 2) {
        // One host: the crash reaches both, in either order.
        if ($) { send cfg.signer, eCrash; send cfg.disk, eCrash; }
        else { send cfg.disk, eCrash; send cfg.signer, eCrash; }
        i = i + 1;
      }
    }
  }
}

fun StartSigning(mode: tJournal) {
  var disk: machine; var signer: machine;
  disk = new Disk();
  signer = new Signer((mode = mode, disk = disk));
  new SigningPeer(signer);
  new Crasher((signer = signer, disk = disk));
}
machine SigningSafe { start state I { entry { StartSigning(BEFORE_RELEASE); } } }
machine SigningLate { start state I { entry { StartSigning(AFTER_RELEASE); } } }
machine SigningMemory { start state I { entry { StartSigning(MEMORY_ONLY); } } }

module SigningModule = { Disk, Signer, SigningPeer, Crasher };
test tcSigningSafe [main=SigningSafe]: assert NonceSignsOnce in (union SigningModule, { SigningSafe });
test failSigningLate [main=SigningLate]: assert NonceSignsOnce in (union SigningModule, { SigningLate });
test failSigningMemory [main=SigningMemory]: assert NonceSignsOnce in (union SigningModule, { SigningMemory });
