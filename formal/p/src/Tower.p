// A tower exits for an offline owner (9.7, C.9.3; issue 23).
//
// The tree has depth 3 and the owner's leaf is in it. The operator makes any
// sequence of transitions, then goes silent, and the tower has to build an
// EXIT_1^t from what it was given and what the chain published.
//
// A taptree root is an opaque token. The only way to learn the one for a
// detached height is to have been given it: nothing here computes m_h from m.
// Each sibling on the path carries a version, and an exit is valid only if
// every version, the depth, the outpoint and the taptree match the chain's.

type tOut = (tx: int, vout: int);
type tTree = (depth: int, root: int, utxo: tOut, path: seq[int]);
// One confirmed spend. steps lists the path level each sequential step
// changes, with the sibling's new version. detach is the cohort's height, or
// 0, and covers says whether the owner's leaf is in it.
type tSpend = (tx: int, spends: tOut, steps: seq[(level: int, ver: int)], detach: int, covers: bool);
type tTowerGuards = (options: bool, everyStep: bool, followDetach: bool);

event eSpend: tSpend;
event eOwnerNeedsExit;
event eExitAttempt: tTree;
event eOperatorMove;
event eExitResult: (ok: bool, why: string);

spec TowerCanExit observes eExitResult {
  start state Watching {
    on eExitResult do (r: (ok: bool, why: string)) {
      assert r.ok, format("the tower cannot exit: {0}", r.why);
    }
  }
}

// The token for the taptree of a tree of this depth. Only the code that stands
// for the chain, and the code that provisions the tower, may call it.
fun TaptreeToken(depth: int): int { return 700 + depth * 31; }

fun StartingTree(): tTree {
  var path: seq[int]; var i: int;
  while (i < 3) { path += (i, 0); i = i + 1; }
  return (depth = 3, root = TaptreeToken(3), utxo = (tx = 0, vout = 0), path = path);
}

machine TreeChain {
  var t: tTree; var txs: int; var vers: int; var tower: machine; var moves: int;
  start state Running {
    entry (tw: machine) { tower = tw; t = StartingTree(); moves = 5; send this, eOperatorMove; }
    on eOperatorMove do {
      if (moves == 0) { send tower, eOwnerNeedsExit; return; }
      moves = moves - 1;
      Move();
      send this, eOperatorMove;
    }
    on eExitAttempt do (a: tTree) {
      var why: string;
      if (a.utxo != t.utxo) { why = "wrong outpoint"; }
      else if (a.depth != t.depth) { why = "wrong depth"; }
      else if (a.root != t.root) { why = "unknown taptree"; }
      else if (a.path != t.path) { why = "stale path"; }
      announce eExitResult, (ok = why == "", why = why);
    }
  }

  fun Move() {
    var s: tSpend; var n: int; var h: int; var i: int; var level: int; var cut: seq[int];
    txs = txs + 1;
    s.tx = txs; s.spends = t.utxo;
    if (t.depth > 1 && $) {                      // DETACH_h, 1 <= h < depth
      h = choose(t.depth - 1) + 1;
      s.detach = h;
      s.covers = $;
      if (s.covers) {
        while (i < h) { cut += (i, t.path[i]); i = i + 1; }
        t = (depth = h, root = TaptreeToken(h), utxo = (tx = txs, vout = 1), path = cut);
      } else {                                   // another cohort is emptied
        vers = vers + 1;
        level = h + choose(t.depth - h);
        t.path[level] = vers;
        s.steps += (0, (level = level, ver = vers));
        t.utxo = (tx = txs, vout = 0);
      }
    } else {                                     // one step, or two (CLAIM, SPLIT, EXIT_2)
      n = choose(2) + 1;
      while (i < n) {
        vers = vers + 1;
        level = choose(t.depth);
        t.path[level] = vers;
        s.steps += (i, (level = level, ver = vers));
        i = i + 1;
      }
      t.utxo = (tx = txs, vout = 0);
    }
    send tower, eSpend, s;
  }
}

machine Tower {
  var g: tTowerGuards; var t: tTree; var known: map[int, int]; var chain: machine;
  start state Init {
    entry (cfg: (g: tTowerGuards, start_: tTree, known: map[int, int])) {
      g = cfg.g; t = cfg.start_; known = cfg.known;
      goto Following;
    }
  }
  state Following {
    on eSpend do (s: tSpend) {
      var i: int; var cut: seq[int];
      if (s.spends != t.utxo) { return; }
      if (s.detach > 0 && s.covers && g.followDetach) {
        while (i < s.detach) { cut += (i, t.path[i]); i = i + 1; }
        t.path = cut;
        t.depth = s.detach;
        t.utxo = (tx = s.tx, vout = 1);
        if (s.detach in known) { t.root = known[s.detach]; } else { t.root = 0; }
        return;
      }
      while (i < sizeof(s.steps)) {
        if (g.everyStep || i == 0) { t.path[s.steps[i].level] = s.steps[i].ver; }
        i = i + 1;
      }
      t.utxo = (tx = s.tx, vout = 0);
    }
    on eOwnerNeedsExit do { send chain, eExitAttempt, t; }
    on eSetChain do (c: machine) { chain = c; }
  }
}
event eSetChain: machine;

fun StartTower(g: tTowerGuards) {
  var known: map[int, int]; var h: int; var tower: machine; var chain: machine;
  // What the owner hands over: the tree as it is, and, when it provisions
  // the option set, the taptree of every height a cohort can be detached at.
  if (g.options) {
    h = 1;
    while (h < 3) { known[h] = TaptreeToken(h); h = h + 1; }
  }
  tower = new Tower((g = g, start_ = StartingTree(), known = known));
  chain = new TreeChain(tower);
  send tower, eSetChain, chain;
}
machine TowerSafe { start state I { entry { StartTower((options = true, everyStep = true, followDetach = true)); } } }
machine TowerNoOptions { start state I { entry { StartTower((options = false, everyStep = true, followDetach = true)); } } }
machine TowerOneStep { start state I { entry { StartTower((options = true, everyStep = false, followDetach = true)); } } }
machine TowerNoDetach { start state I { entry { StartTower((options = true, everyStep = true, followDetach = false)); } } }

module TowerModule = { TreeChain, Tower };
test tcTowerSafe [main=TowerSafe]: assert TowerCanExit in (union TowerModule, { TowerSafe });
test failTowerNoOptions [main=TowerNoOptions]: assert TowerCanExit in (union TowerModule, { TowerNoOptions });
test failTowerOneStep [main=TowerOneStep]: assert TowerCanExit in (union TowerModule, { TowerOneStep });
test failTowerNoDetach [main=TowerNoDetach]: assert TowerCanExit in (union TowerModule, { TowerNoDetach });
