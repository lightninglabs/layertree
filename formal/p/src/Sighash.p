// What a pre-signed claim commits to (C.2.5; issue 28).
//
// A signature is a token that lists exactly the fields its selector covers.
// It verifies at an input when those fields, and nothing else, match. The
// parties pre-sign a claim over two HTLC outputs, and a third party then
// builds any two-input transaction it likes from outputs that exist.

type tCoin = (id: int, amt: int, spk: int);
// CURRENT commits to the signed input alone, as SEL_CHAN_SET does. ALL
// commits to every input in order and to the input's own index.
type tPresig = (all: bool, count: int, index: int, own: (amt: int, spk: int),
                ins: seq[(amt: int, spk: int)], outAmt: int);

event eClaimTx: seq[tCoin];
event eClaimAccepted: (spent: int, paid: int, same: bool);

spec ClaimSpendsWhatWasSigned observes eClaimAccepted {
  start state Watching {
    on eClaimAccepted do (a: (spent: int, paid: int, same: bool)) {
      assert a.same, format("claim of {0} accepted over other inputs worth {1}", a.paid, a.spent);
    }
  }
}

fun Shape(c: tCoin): (amt: int, spk: int) { return (amt = c.amt, spk = c.spk); }

fun PresignOver(coins: seq[tCoin], index: int, all: bool, outAmt: int): tPresig {
  var ins: seq[(amt: int, spk: int)]; var i: int;
  while (i < sizeof(coins)) { ins += (i, Shape(coins[i])); i = i + 1; }
  return (all = all, count = sizeof(coins), index = index, own = ins[index], ins = ins, outAmt = outAmt);
}

fun SigVerifies(s: tPresig, tx: seq[tCoin], index: int, outAmt: int): bool {
  var i: int;
  if (sizeof(tx) != s.count || outAmt != s.outAmt) { return false; }
  if (!s.all) { return Shape(tx[index]) == s.own; }
  if (index != s.index) { return false; }
  while (i < sizeof(tx)) {
    if (Shape(tx[i]) != s.ins[i]) { return false; }
    i = i + 1;
  }
  return true;
}

// Accepts a claim whose inputs each carry a valid pre-signature, or are the
// broadcaster's own and need none.
machine ClaimChain {
  var sigs: seq[tPresig]; var signed: seq[tCoin]; var mine: int;
  start state Running {
    entry (cfg: (all: bool, signed: seq[tCoin], mine: int)) {
      var i: int;
      signed = cfg.signed; mine = cfg.mine;
      while (i < sizeof(signed)) {
        sigs += (i, PresignOver(signed, i, cfg.all, 11));
        i = i + 1;
      }
    }
    on eClaimTx do (tx: seq[tCoin]) {
      var i: int; var j: int; var ok: bool; var spent: int; var same: bool; var presigned: int;
      same = true;
      while (i < sizeof(tx)) {
        ok = tx[i].id == mine;
        j = 0;
        while (j < sizeof(sigs)) {
          if (tx[i].id != mine && SigVerifies(sigs[j], tx, i, 11)) { ok = true; }
          j = j + 1;
        }
        if (!ok) { return; }
        if (tx[i].id != mine) { presigned = presigned + 1; }
        // Twin shards have one shape, so two claims of one value differ
        // only in which is spent. What must hold is the shape of each input.
        if (Shape(tx[i]) != Shape(signed[i])) { same = false; }
        spent = spent + tx[i].amt;
        i = i + 1;
      }
      if (presigned > 0) { announce eClaimAccepted, (spent = spent, paid = 11, same = same); }
    }
  }
}

machine Broadcaster {
  start state Building {
    entry (cfg: (chain: machine, coins: seq[tCoin])) {
      var tries: int; var a: int; var b: int; var tx: seq[tCoin];
      while (tries < 12) {
        a = choose(sizeof(cfg.coins));
        b = choose(sizeof(cfg.coins));
        if (a != b) {
          tx = default(seq[tCoin]);
          tx += (0, cfg.coins[a]);
          tx += (1, cfg.coins[b]);
          send cfg.chain, eClaimTx, tx;
        }
        tries = tries + 1;
      }
    }
  }
}

// Two shards of one payment with the same shape (ids 1 and 2), a small HTLC
// (id 3) and an output of the broadcaster's own (id 4).
fun StartSighash(all: bool) {
  var coins: seq[tCoin]; var signed: seq[tCoin]; var chain: machine;
  coins += (0, (id = 1, amt = 10, spk = 1));
  coins += (1, (id = 2, amt = 10, spk = 1));
  coins += (2, (id = 3, amt = 1, spk = 3));
  coins += (3, (id = 4, amt = 10, spk = 4));
  signed += (0, coins[0]);
  signed += (1, coins[2]);
  chain = new ClaimChain((all = all, signed = signed, mine = 4));
  new Broadcaster((chain = chain, coins = coins));
}
machine SighashSafe { start state I { entry { StartSighash(true); } } }
machine SighashCurrentOnly { start state I { entry { StartSighash(false); } } }

module SighashModule = { ClaimChain, Broadcaster };
test tcSighashSafe [main=SighashSafe]: assert ClaimSpendsWhatWasSigned in (union SighashModule, { SighashSafe });
test failSighashCurrentOnly [main=SighashCurrentOnly]: assert ClaimSpendsWhatWasSigned in (union SighashModule, { SighashCurrentOnly });
