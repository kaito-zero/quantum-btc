// Three nodes, an L2 from start to freeze, and a shadow state that says what
// each of them should hold after every block.
use quantum_btc::block::Block;
use quantum_btc::l2::proof::{Exodus, Moved, UpdateKind};
use quantum_btc::l2::rules::{plain, FORCE_BOND};
use quantum_btc::l2::state::FORCE_WINDOW;
use quantum_btc::l2::testkit::*;
use quantum_btc::l2::{Destination, Kind};
use quantum_btc::transaction::{OutPoint, Transaction, TxOut};
use quantum_btc::wallet::QuantumWallet;
use base64::Engine;
use qbtc_l2_merkle_air::batch::*;
use qbtc_l2_merkle_air::qbtc_l2_state::{hash::Hasher, keytree::Signer, state::*, wots::Wots};
use qbtc_l2_merkle_air::verifier::{digest_to_bytes, prove_exits};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const FEE: u64 = 8_000_000;

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

struct Node { dir: String, port: u16, child: Option<Child>, hostile: bool }

impl Node {
    fn start(&mut self, args: &[&str]) {
        let bin = std::env::var("NODE_BIN").unwrap();
        std::fs::create_dir_all(&self.dir).unwrap();
        let log = std::fs::OpenOptions::new().create(true).append(true).open(format!("{}/out.log", self.dir)).unwrap();
        let mut command = Command::new(bin);
        if self.hostile { command.env("L2NET_HOSTILE", "1"); }
        let child = command.current_dir(&self.dir)
            .args(["--datadir", "data", "--port", &self.port.to_string()]).args(args)
            .stdin(Stdio::piped()).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap();
        self.child = Some(child);
        let t = Instant::now();
        while self.try_rpc("getblockcount", json!([])).is_err() {
            assert!(t.elapsed() < Duration::from_secs(60), "node {} did not start", self.port);
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    fn stop(&mut self, kill: bool) {
        let mut c = self.child.take().unwrap();
        if kill { c.kill().unwrap(); } else {
            Command::new("kill").args(["-INT", &c.id().to_string()]).status().unwrap();
        }
        c.wait().unwrap();
    }
    fn cli(&mut self, line: &str) {
        let c = self.child.as_mut().unwrap();
        writeln!(c.stdin.as_mut().unwrap(), "{line}").unwrap();
        c.stdin.as_mut().unwrap().flush().unwrap();
    }
    fn http(&self, path: &str, body: &str, auth: bool) -> Result<String, String> {
        let port = self.port + 4001;
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
        let mut head = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", body.len());
        if auth {
            let cookie = std::fs::read(format!("{}/data/.cookie", self.dir)).map_err(|e| e.to_string())?;
            head += &format!("Authorization: Basic {}\r\n", base64::engine::general_purpose::STANDARD.encode(cookie));
        }
        s.write_all((head + "\r\n" + body).as_bytes()).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).map_err(|e| e.to_string())?;
        let out = String::from_utf8_lossy(&out).to_string();
        let (head, body) = out.split_once("\r\n\r\n").ok_or("no body")?;
        if !head.starts_with("HTTP/1.1 200") { return Err(format!("{head} {body}")); }
        assert!(!head.to_lowercase().contains("transfer-encoding: chunked"));
        Ok(body.to_string())
    }
    fn try_rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let r = self.http("/", &json!({"jsonrpc":"1.0","id":1,"method":method,"params":params}).to_string(), true)?;
        let v: Value = serde_json::from_str(&r).map_err(|e| e.to_string())?;
        if v["error"].is_null() { Ok(v["result"].clone()) } else { Err(v["error"]["message"].to_string()) }
    }
    fn rpc(&self, method: &str) -> Value { self.try_rpc(method, json!([])).unwrap() }
    fn tip(&self) -> String { self.rpc("getbestblockhash").as_str().unwrap().into() }
    fn pool(&self) -> Vec<String> { serde_json::from_value(self.rpc("getrawmempool")).unwrap() }
}

struct Net { nodes: Vec<Node>, shadow: Chain, coins: Vec<([u8; 32], OutPoint, u64, u64)>, last: Option<Block> }

impl Net {
    fn up(&self) -> impl Iterator<Item = &Node> { self.nodes.iter().filter(|n| n.child.is_some()) }
    fn connect(&mut self) {
        let ports: Vec<u16> = self.up().map(|n| n.port).collect();
        for n in self.nodes.iter_mut().filter(|n| n.child.is_some()) {
            let own = n.port;
            for p in ports.iter().filter(|p| **p > own) { n.cli(&format!("connect 127.0.0.1 {p}")); }
        }
        std::thread::sleep(Duration::from_secs(4));
    }
    fn wait(&self, what: &str, f: impl Fn(&Node) -> bool) {
        let t = Instant::now();
        while !self.up().all(&f) {
            if t.elapsed() > Duration::from_secs(90) {
                for n in self.up() { println!("  node {}: height {} pool {:?} {}", n.port, n.rpc("getblockcount"), n.pool(), n.rpc("getl2info")); }
                panic!("timed out: {what}");
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    /// Give a transaction to one node; every node has to get it.
    fn send(&self, node: usize, tx: &Transaction, what: &str) {
        let t = Instant::now();
        let raw = hex(&bincode::serialize(tx).unwrap());
        let id = self.nodes[node].try_rpc("sendrawtransaction", json!([raw])).unwrap_or_else(|e| panic!("{what}: {e}"));
        let id = id.as_str().unwrap().to_string();
        assert_eq!(id, hex(&tx.calculate_id()));
        let sent = t.elapsed();
        self.wait(what, |n| n.pool().contains(&id));
        println!("  {what}: {} KB, accepted by node {node} in {} ms, on every node after {} ms", raw.len() / 2048, sent.as_millis(), t.elapsed().as_millis());
    }
    fn refused(&self, node: usize, tx: &Transaction, reason: &str) {
        let raw = hex(&bincode::serialize(tx).unwrap());
        let e = self.nodes[node].try_rpc("sendrawtransaction", json!([raw])).unwrap_err();
        assert!(e.contains(reason), "expected {reason}, got {e}");
        println!("  refused as it should be: {e}");
    }
    fn block(&self, node: usize, to: &Key, keep: impl Fn(&Transaction) -> bool) -> Block {
        let body = json!({"miner_address": QuantumWallet::encode_qbtc_address(&to.hash)}).to_string();
        let t: Value = serde_json::from_str(&self.nodes[node].http("/api/get_block_template", &body, false).unwrap()).unwrap();
        let mut txs: Vec<Transaction> = serde_json::from_value(t["transactions"].clone()).unwrap();
        let first = txs.remove(0);
        let all = txs.len();
        txs.retain(|t| keep(t));
        let mut coinbase = first;
        if txs.len() != all { coinbase.outputs[0].value = 5_000_000_000.min(coinbase.outputs[0].value); }
        txs.insert(0, coinbase);
        let prev = hex(&[]) + t["previous_hash"].as_str().unwrap();
        let prev: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&prev[2 * i..2 * i + 2], 16).unwrap()).collect();
        let mut b = Block::new(prev.try_into().unwrap(), txs, t["target"].as_u64().unwrap(), 0);
        // Blocks here come faster than one a second. Count up from the past, so
        // that the node's own miner, which uses the clock, still fits in.
        b.header.timestamp = self.last.as_ref().map_or(b.header.timestamp - 3_000, |l| l.header.timestamp + 1);
        while u64::from_be_bytes(b.calculate_hash()[..8].try_into().unwrap()) > b.header.target { b.header.nonce += 1; }
        b
    }
    fn submit(&self, node: usize, b: &Block) -> Result<(), String> {
        let r: Value = serde_json::from_str(&self.nodes[node].http("/api/submit_block", &json!({"block": b}).to_string(), false).unwrap()).unwrap();
        if r["success"] == json!(true) { Ok(()) } else { Err(r["message"].to_string()) }
    }
    fn follow(&mut self, b: &Block) {
        let h = self.shadow.height + 1;
        self.shadow.state.process_block_with(b, h, false, true, START).unwrap_or_else(|e| panic!("shadow: {e}"));
        self.shadow.height = h;
        let c = &b.transactions[0];
        self.coins.push((c.outputs[0].public_key_hash, op(c, 0), c.outputs[0].value, h));
        self.last = Some(b.clone());
    }
    fn agree(&self) {
        let tip = hex(&self.last.as_ref().unwrap().calculate_hash());
        self.wait("same tip", |n| n.tip() == tip);
        for n in self.up() { self.matches(n); }
    }
    fn matches(&self, n: &Node) {
        let i = n.rpc("getl2info");
        let Some(m) = &self.shadow.state.l2.meta else { assert_eq!(i["started"], json!(false)); return };
        assert_eq!(i["root"], json!(hex(&m.root)));
        assert_eq!((&i["batch_no"], &i["next_index"], &i["frozen_at"]), (&json!(m.batch_no), &json!(m.next_index), &json!(m.frozen_at)));
        assert_eq!(i["pool"]["txid"], json!(hex(&m.pool.tx_hash)));
        assert_eq!(i["pool_sats"], json!(self.shadow.pool_value()));
        let force: Vec<Value> = m.force.iter().map(|(a, f)| json!([a, f.counter, f.deadline])).collect();
        let theirs: Vec<Value> = i["force"].as_array().unwrap().iter().map(|f| json!([f["account"], f["counter"], f["deadline"]])).collect();
        assert_eq!(force, theirs);
        assert_eq!(i["recent_roots"].as_array().unwrap().len(), m.window.len());
        let claimed: Vec<bool> = (0..5).map(|a| self.shadow.state.l2.is_claimed(a)).collect();
        assert_eq!(n.try_rpc("getl2claimed", json!([[0, 1, 2, 3, 4]])).unwrap(), json!(claimed));
    }
    /// Mine on one node and wait for the others. Returns how many transactions
    /// went in.
    fn mine(&mut self, node: usize, to: &Key) -> usize {
        let b = self.block(node, to, |_| true);
        self.submit(node, &b).unwrap();
        self.follow(&b);
        self.agree();
        b.transactions.len() - 1
    }
    fn coin(&mut self, k: &Key) -> (OutPoint, u64) {
        let h = self.shadow.height;
        let at = self.coins.iter().position(|c| c.0 == k.hash && c.3 + 2 <= h + 1).expect("no mature coin");
        let c = self.coins.remove(at);
        (c.1, c.2)
    }
    /// Pay for a draft with a real coin, giving the change back.
    fn fund(&mut self, d: &mut Draft, k: &Key) {
        let (coin, value) = self.coin(k);
        let out = match &d.first { First::Ticket { value, .. } => *value, _ => 0 };
        d.inputs = vec![(coin, Some(k.clone()))];
        d.rest = vec![plain(value - out - FEE, k.hash)];
    }
}

fn dest(owner: &Key, auth: &[u8; 32]) -> Destination {
    Destination::New { owner_pkh: owner.hash, auth_root: core::array::from_fn(|i| u32::from_le_bytes(auth[4 * i..4 * i + 4].try_into().unwrap())) }
}

fn main() {
    let base = std::env::args().nth(1).unwrap();
    let nodes = (0..3).map(|i| Node { dir: format!("{base}/n{i}"), port: 18000 + 10 * i, child: None, hostile: false }).collect();
    let mut shadow = Chain::new();
    shadow.height = 0;
    let g = Block::genesis();
    shadow.state.process_block_with(&g, 0, true, true, START).unwrap();
    let mut net = Net { nodes, shadow, coins: vec![], last: None };
    for n in &mut net.nodes { n.start(&[]); }
    net.connect();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match std::env::args().nth(2).as_deref() {
        Some("load") => load(&mut net),
        Some("hostile") => hostile(&mut net),
        _ => run(&mut net),
    }));
    for n in net.nodes.iter_mut().filter(|n| n.child.is_some()) { n.stop(true); }
    if r.is_err() { std::process::exit(1); }
    println!("ALL STEPS PASSED");
}

fn run(net: &mut Net) {
    let h = Hasher::new();
    let (operator, alice, bob) = (key(1), key(2), key(3));
    let signer = Signer::new(&h, Wots::W4, root_of(3), 4);
    let mut dummy = Chain::new();

    println!("1. first blocks, mined on one node and followed by the others");
    for (i, k) in [&bob, &bob, &alice, &alice, &operator, &alice, &bob, &operator, &alice, &bob, &operator, &alice, &operator, &alice, &operator, &bob, &operator].iter().enumerate() {
        net.mine(i % 3, k);
    }
    println!("  height {}", net.shadow.height);

    println!("2. the L2 starts");
    let mut d = genesis(&mut dummy, &operator);
    net.fund(&mut d, &operator);
    net.send(1, &d.build(), "genesis");
    assert_eq!(net.mine(2, &operator), 1);

    println!("3. two deposits open accounts");
    let expiry = net.shadow.height + 200;
    let mut a = deposit(&mut dummy, &alice, dest(&alice, &digest_to_bytes(&signer.root())), 1_000_000_000, expiry);
    let mut b = deposit(&mut dummy, &bob, dest(&bob, &[7; 32]), 2_000_000_000, expiry);
    net.fund(&mut a, &alice);
    net.fund(&mut b, &bob);
    let (ta, tb) = (a.build(), b.build());
    net.send(0, &ta, "deposit A");
    net.send(2, &tb, "deposit B");
    assert_eq!(net.mine(0, &operator), 2);
    let mut tree = rollup_genesis(&h, 30, operator.hash, root_of(9)).unwrap();
    let list = [(1, 1_000_000_000, signer.root(), &alice), (2, 2_000_000_000, root_of(7), &bob)]
        .map(|(index, amount, auth_root, o)| Opening { index, amount, auth_root, owner: o.hash });
    let (coin, value) = net.coin(&operator);
    let rest = vec![plain(value - FEE, operator.hash)];
    let seg = prove_openings(&mut tree, &h, &list, &payouts(&rest));
    let mut d = batch(&net.shadow, &[(&a, op(&ta, 0)), (&b, op(&tb, 0))], vec![seg], None, rest);
    d.inputs.push((coin, Some(operator.clone())));
    let good = d.build();
    net.refused(1, &edit(&d, |d| d.rest[0].value -= 1), "does not verify");
    net.send(2, &good, "batch 1");
    assert_eq!(net.mine(1, &operator), 1);
    let mut opened = StateTree::new(&h, 30);
    (0..3).for_each(|i| opened.set(&h, i, tree.account(i)));

    println!("4. a forced exit filed twice, and another deposit");
    let mut f = force(&mut dummy, &tree, 2, &bob);
    let mut f2 = f.clone();
    net.fund(&mut f, &bob);
    net.fund(&mut f2, &bob);
    let mut more = deposit(&mut dummy, &alice, Destination::Existing { index: 1 }, 40_000_000, net.shadow.height + 200);
    net.fund(&mut more, &alice);
    let tm = more.build();
    net.send(0, &f.build(), "forced exit");
    net.send(1, &f2.build(), "the same again");
    net.send(2, &tm, "deposit");
    assert_eq!(net.mine(2, &operator), 2, "one of the two forced exits");
    net.wait("the other one is dropped", |n| n.pool().is_empty());
    let mined = net.last.clone().unwrap();
    let f = if mined.transactions.iter().any(|t| t.calculate_id() == f.build().calculate_id()) { f } else { f2 };
    let tf = f.build();

    println!("5. one batch sweeps, transfers and pays the forced exit");
    let (coin, value) = net.coin(&operator);
    let rest = vec![plain(2_010_000_000, bob.hash), plain(FORCE_BOND, bob.hash), plain(value + 60 - FEE, operator.hash)];
    let p = payouts(&rest);
    let transfer = Transfer { sender_id: 1, recipient_id: 2, amount: 10_000_000, fee: 60, nonce: 0 };
    let segs = vec![
        prove_deposits(&mut tree, &h, &[(1, 40_000_000)], &p),
        prove_transfers(&mut tree, &h, &[(&signer, transfer)], &p),
        prove_live_exits(&mut tree, &h, &[2], &p),
    ];
    let mut d = batch(&net.shadow, &[(&f, op(&tf, 0)), (&more, op(&tm, 0))], segs, None, rest);
    d.inputs.push((coin, Some(operator.clone())));
    net.send(0, &d.build(), "batch 2");
    assert_eq!(net.mine(1, &operator), 1);

    println!("6. a stale forced exit, answered with its bond");
    let mut s = force(&mut dummy, &opened, 2, &bob);
    net.fund(&mut s, &bob);
    let ts = s.build();
    net.send(1, &ts, "stale forced exit");
    assert_eq!(net.mine(0, &operator), 1);
    let (records, log, proof) = prove_exits(&tree, &[2]);
    let (coin, value) = net.coin(&operator);
    let moved = Some(Moved { log_height: log as u8, records, proof });
    let mut d = batch(&net.shadow, &[(&s, op(&ts, 0))], vec![], moved, vec![plain(value + FORCE_BOND - FEE, operator.hash)]);
    d.inputs.push((coin, Some(operator.clone())));
    net.send(2, &d.build(), "batch 3");
    assert_eq!(net.mine(2, &operator), 1);

    println!("7. a deposit that expires before it is mined leaves every mempool");
    let mut e = deposit(&mut dummy, &alice, Destination::Existing { index: 1 }, 5_000_000, net.shadow.height + 1);
    net.fund(&mut e, &alice);
    net.send(0, &e.build(), "short deposit");
    let empty = net.block(1, &operator, |_| false);
    net.submit(1, &empty).unwrap();
    net.follow(&empty);
    net.agree();
    net.wait("expired deposit is dropped", |n| n.pool().is_empty());
    net.refused(2, &e.build(), "expiry out of range");
    assert_eq!(net.mine(0, &operator), 0);

    println!("8. a node is killed and restarted, and one reads the chain again");
    net.nodes[1].stop(true);
    net.nodes[1].start(&[]);
    net.agree();
    net.nodes[2].stop(false);
    net.nodes[2].start(&["--rescan"]);
    net.agree();
    net.connect();

    println!("9. two branches: one node files a forced exit alone, the others go on without it");
    let mut last = force(&mut dummy, &tree, 1, &alice);
    net.fund(&mut last, &alice);
    let tl = last.build();
    net.nodes[0].stop(false);
    net.nodes[1].stop(false);
    let raw = hex(&bincode::serialize(&tl).unwrap());
    net.nodes[2].try_rpc("sendrawtransaction", json!([raw])).unwrap();
    let lone = net.block(2, &operator, |_| true);
    assert_eq!(lone.transactions.len(), 2);
    net.submit(2, &lone).unwrap();
    assert_eq!(net.nodes[2].rpc("getl2info")["force"].as_array().unwrap().len(), 1);
    assert_eq!(net.nodes[2].tip(), hex(&lone.calculate_hash()));
    net.nodes[2].stop(false);
    net.nodes[0].start(&[]);
    net.nodes[1].start(&[]);
    net.connect();
    net.mine(0, &operator);
    net.mine(1, &operator);
    net.nodes[2].start(&[]);
    net.connect();
    // The longer branch has to be announced for the third node to look.
    let b = net.block(0, &operator, |_| true);
    net.submit(0, &b).unwrap();
    net.follow(&b);
    net.agree();
    println!("  node 2 moved to the longer branch, at height {}", net.shadow.height);
    let id = hex(&tl.calculate_id());
    assert!(net.nodes[2].pool().contains(&id), "the forced exit returned to the mempool");
    // Only node 2 has it. It goes into the next block that node makes.
    assert_eq!(net.mine(2, &operator), 1);

    println!("10. nobody answers it, and the L2 freezes");
    let mut late = deposit(&mut dummy, &bob, Destination::Existing { index: 1 }, 50_000_000, net.shadow.height + 300);
    net.mine(0, &bob); net.mine(1, &alice); net.mine(1, &bob);
    net.fund(&mut late, &bob);
    let td = late.build();
    net.send(0, &td, "deposit nobody sweeps");
    assert_eq!(net.mine(1, &operator), 1);
    let mut i = 0;
    while net.shadow.meta().frozen_at.is_none() {
        i += 1;
        assert!(i <= FORCE_WINDOW + 1);
        net.mine(i as usize % 3, &operator);
    }
    println!("  frozen at {}", net.shadow.meta().frozen_at.unwrap());

    println!("11. Alice leaves on her own, and the tickets are refunded");
    let (records, log, proof) = prove_exits(&tree, &[1]);
    let balance = records[0].balance;
    let exodus = Exodus { root: digest_to_bytes(&tree.root()), records, proof };
    let (coin, value) = net.coin(&alice);
    let leave = Draft {
        inputs: vec![(net.shadow.meta().pool.clone(), None), (coin, Some(alice.clone()))],
        first: First::Pool { value: net.shadow.pool_value() - balance, root: exodus.root, batch_no: net.shadow.meta().batch_no, frozen: true },
        rest: vec![plain(balance, alice.hash), plain(value - FEE, alice.hash)],
        envelope: envelope(Kind::Exodus, log as u8, exodus.to_payload()),
    };
    net.send(0, &leave.build(), "exodus");
    let back = |t: &Draft, at: OutPoint, value: u64, k: &Key| edit(&refund(t, &at, value, k), |d| d.rest = vec![TxOut { value: value - 60_000, public_key_hash: k.hash, recovery: None }]);
    net.send(1, &back(&last, op(&tl, 0), FORCE_BOND, &alice), "bond refund");
    net.send(2, &back(&late, op(&td, 0), 50_000_000, &bob), "deposit refund");
    println!("12. the node's own miner puts all three into its block");
    let before = net.nodes[1].rpc("getblockcount").as_u64().unwrap();
    let line = format!("mine {}", QuantumWallet::encode_qbtc_address(&operator.hash));
    net.nodes[1].cli(&line);
    net.wait("the built-in miner's block", |n| n.rpc("getblockcount").as_u64().unwrap() == before + 1 && n.pool().is_empty());
    let state = |n: &Node| (n.tip(), n.rpc("getl2info"), n.try_rpc("getl2claimed", json!([[0, 1, 2]])).unwrap());
    let end = state(&net.nodes[1]);
    assert_eq!((&end.1["pool_sats"], &end.2), (&json!(0), &json!([false, true, false])));
    net.wait("the same end state", |n| state(n) == end);

    println!("13. a node reads the whole chain again and ends in the same state");
    net.nodes[0].stop(false);
    net.nodes[0].start(&["--rescan"]);
    assert_eq!(state(&net.nodes[0]), end);
    println!("  final height {}", before + 1);
    let _ = UpdateKind::Deposit;
}

fn many(net: &mut Net, k: &Key, n: usize, each: u64) {
    let (coin, value) = net.coin(k);
    let mut outputs = vec![plain(each, k.hash); n];
    outputs.push(plain(value - each * n as u64 - FEE, k.hash));
    let mut tx = Transaction { inputs: vec![], outputs, witnesses: vec![] };
    tx.inputs.push(quantum_btc::transaction::TxIn { previous_output_hash: coin.tx_hash, vout: coin.vout });
    let sig = quantum_btc::crypto::ml_dsa::sign_message(&tx.calculate_id(), &k.secret);
    tx.witnesses.push(quantum_btc::transaction::TxWitness { signature: sig, public_key: k.public.clone() });
    net.send(0, &tx, "coins to spend");
    assert_eq!(net.mine(0, k), 1);
    for v in 0..n as u32 { net.coins.push((k.hash, op(&tx, v), each, 0)); }
}

/// Batches as large as this machine can prove.
fn load(net: &mut Net) {
    const USERS: u32 = 100;
    const SENT: u32 = 48;
    let h = Hasher::new();
    let operator = key(1);
    let owners: Vec<Key> = (0..USERS as u8).map(|i| key(10 + i)).collect();
    let signer = Signer::new(&h, Wots::W4, root_of(3), 64);
    let mut dummy = Chain::new();
    for i in 0..8 { net.mine(i % 3, &operator); }
    let mut g = genesis(&mut dummy, &operator);
    net.fund(&mut g, &operator);
    net.send(1, &g.build(), "genesis");
    assert_eq!(net.mine(2, &operator), 1);
    let left = std::mem::take(&mut net.coins);
    net.coins = left;
    many(net, &operator, USERS as usize, 30_000_000);
    let small: Vec<_> = net.coins.split_off(net.coins.len() - USERS as usize);

    let t = Instant::now();
    let expiry = net.shadow.height + 200;
    let mut drafts = Vec::new();
    for (i, (_, at, value, _)) in small.iter().enumerate() {
        let auth = if i == 0 { digest_to_bytes(&signer.root()) } else { [7; 32] };
        let mut d = deposit(&mut dummy, &operator, dest(&owners[i], &auth), 20_000_000, expiry);
        d.inputs = vec![(at.clone(), Some(operator.clone()))];
        d.rest = vec![plain(value - 20_000_000 - 200_000, operator.hash)];
        let raw = hex(&bincode::serialize(&d.build()).unwrap());
        net.nodes[i % 3].try_rpc("sendrawtransaction", json!([raw])).unwrap();
        drafts.push(d);
    }
    net.wait("every deposit on every node", |n| n.pool().len() == USERS as usize);
    println!("  {USERS} deposits on every node after {} ms", t.elapsed().as_millis());
    let t = Instant::now();
    assert_eq!(net.mine(1, &operator), USERS as usize);
    println!("  mined and followed in {} ms", t.elapsed().as_millis());

    let mut tree = rollup_genesis(&h, 30, operator.hash, root_of(9)).unwrap();
    let list: Vec<Opening> = (0..USERS as usize).map(|i| Opening {
        index: i as u32 + 1, amount: 20_000_000, owner: owners[i].hash,
        auth_root: if i == 0 { signer.root() } else { root_of(7) },
    }).collect();
    let sent: Vec<Transfer> = (0..SENT).map(|n| Transfer { sender_id: 1, recipient_id: 2 + n, amount: 10_000, fee: 100, nonce: n }).collect();
    let (coin, value) = net.coin(&operator);
    let rest = vec![plain(value + 100 * SENT as u64 - 2 * FEE, operator.hash)];
    let p = payouts(&rest);
    let t = Instant::now();
    let segs = vec![
        prove_openings(&mut tree, &h, &list, &p),
        prove_transfers(&mut tree, &h, &sent.iter().map(|t| (&signer, *t)).collect::<Vec<_>>(), &p),
    ];
    println!("  {USERS} openings and {SENT} transfers proven in {:.1} s", t.elapsed().as_secs_f64());
    let shown: Vec<(&Draft, OutPoint)> = drafts.iter().map(|d| (d, op(&d.build(), 0))).collect();
    let mut b = batch(&net.shadow, &shown, segs, None, rest);
    b.inputs.push((coin, Some(operator.clone())));
    net.send(0, &b.build(), "the batch");
    let t = Instant::now();
    assert_eq!(net.mine(2, &operator), 1);
    println!("  mined and followed in {} ms", t.elapsed().as_millis());

    let mut last = force(&mut dummy, &tree, 1, &owners[0]);
    let (coin, value) = net.coin(&operator);
    // The owner has to sign, so give the first user a coin.
    let mut tx = Transaction { inputs: vec![], outputs: vec![plain(value - FEE, owners[0].hash)], witnesses: vec![] };
    tx.inputs.push(quantum_btc::transaction::TxIn { previous_output_hash: coin.tx_hash, vout: coin.vout });
    let sig = quantum_btc::crypto::ml_dsa::sign_message(&tx.calculate_id(), &operator.secret);
    tx.witnesses.push(quantum_btc::transaction::TxWitness { signature: sig, public_key: operator.public.clone() });
    net.send(0, &tx, "a coin for the first user");
    net.mine(0, &operator);
    net.coins.push((owners[0].hash, op(&tx, 0), value - FEE, 0));
    net.fund(&mut last, &owners[0]);
    net.send(1, &last.build(), "forced exit");
    net.mine(1, &operator);
    while net.shadow.meta().frozen_at.is_none() { net.mine(0, &operator); }
    let all: Vec<u32> = (1..=USERS).collect();
    let t = Instant::now();
    let (records, log, proof) = prove_exits(&tree, &all);
    println!("  {USERS} exits proven in {:.1} s", t.elapsed().as_secs_f64());
    let total: u64 = records.iter().map(|r| r.balance).sum();
    let mut rest: Vec<TxOut> = records.iter().map(|r| plain(r.balance, r.owner)).collect();
    let (coin, value) = net.coin(&operator);
    rest.push(plain(value - FEE, operator.hash));
    let exodus = Exodus { root: digest_to_bytes(&tree.root()), records, proof };
    let d = Draft {
        inputs: vec![(net.shadow.meta().pool.clone(), None), (coin, Some(operator.clone()))],
        first: First::Pool { value: net.shadow.pool_value() - total, root: exodus.root, batch_no: net.shadow.meta().batch_no, frozen: true },
        rest,
        envelope: envelope(Kind::Exodus, log as u8, exodus.to_payload()),
    };
    net.send(2, &d.build(), "everyone leaves at once");
    assert_eq!(net.mine(0, &operator), 1);
    assert_eq!(net.shadow.pool_value(), 0);
}

/// Node 2 skips every proof check and passes on what it gets.
fn hostile(net: &mut Net) {
    let h = Hasher::new();
    let operator = key(1);
    let mut dummy = Chain::new();
    for i in 0..8 { net.mine(i % 3, &operator); }
    let mut g = genesis(&mut dummy, &operator);
    net.fund(&mut g, &operator);
    net.send(1, &g.build(), "genesis");
    net.mine(1, &operator);
    let mut a = deposit(&mut dummy, &operator, Destination::Existing { index: 0 }, 1_000_000_000, net.shadow.height + 200);
    net.fund(&mut a, &operator);
    let ta = a.build();
    net.send(0, &ta, "deposit");
    net.mine(0, &operator);

    // A batch that credits the deposit, made to claim a pool of the same size and
    // another state, with a proof that does not go with it.
    let mut tree = rollup_genesis(&h, 30, operator.hash, root_of(9)).unwrap();
    let (coin, value) = net.coin(&operator);
    let rest = vec![plain(value - FEE, operator.hash)];
    let seg = prove_deposits(&mut tree, &h, &[(0, 1_000_000_000)], &payouts(&rest));
    let mut good = batch(&net.shadow, &[(&a, op(&ta, 0))], vec![seg], None, rest);
    good.inputs.push((coin, Some(operator.clone())));
    let mut thief = tree.account(0);
    thief.l1_owner_pkh = [0x66; 32];
    let mut false_tree = StateTree::new(&h, 30);
    false_tree.set(&h, 0, thief);
    let mut bad = good.clone();
    let mut payload = quantum_btc::l2::proof::Batch::from_payload(&good.envelope.payload).unwrap();
    payload.segments[0].new_root = false_tree.root();
    bad.envelope.payload = payload.to_payload();
    let First::Pool { root, .. } = &mut bad.first else { unreachable!() };
    *root = digest_to_bytes(&false_tree.root());
    let bad = bad.build();
    net.refused(0, &bad, "does not verify");

    let restart = |net: &mut Net| {
        net.nodes[2].stop(false);
        // A new identity, as an attacker would take after a ban.
        let _ = std::fs::remove_file(format!("{}/data/vault/network_identity.bin", net.nodes[2].dir));
        net.nodes[2].hostile = true;
        net.nodes[2].start(&[]);
        net.connect();
    };
    let log = |net: &Net, i: usize| std::fs::read_to_string(format!("{}/out.log", net.nodes[i].dir)).unwrap();
    let count = |net: &Net, what: &str| (0..2).map(|i| log(net, i).matches(what).count()).collect::<Vec<_>>();

    println!("  the hostile node relays a batch that gives the pool to a stranger");
    restart(net);
    let raw = hex(&bincode::serialize(&bad).unwrap());
    net.nodes[2].try_rpc("sendrawtransaction", json!([raw])).unwrap();
    std::thread::sleep(Duration::from_secs(8));
    println!("  proof refused {:?}, peer banned {:?}", count(net, "L2: proof does not verify"), count(net, "Peer banned"));
    assert!(net.nodes[..2].iter().all(|n| n.pool().is_empty()));
    assert!(count(net, "Peer banned").iter().sum::<usize>() >= 1);

    println!("  it comes back and mines the batch into a block");
    restart(net);
    net.nodes[2].try_rpc("sendrawtransaction", json!([raw])).unwrap();
    let b = net.block(2, &operator, |_| true);
    assert_eq!(b.transactions.len(), 2);
    net.submit(2, &b).unwrap();
    assert_eq!(net.nodes[2].tip(), hex(&b.calculate_hash()), "the hostile node believes its own block");
    std::thread::sleep(Duration::from_secs(8));
    let tip = hex(&net.last.as_ref().unwrap().calculate_hash());
    for i in 0..2 {
        assert_eq!(net.nodes[i].tip(), tip, "node {i} left the honest chain");
        net.matches(&net.nodes[i]);
    }
    println!("  honest nodes stay where they were; blocks refused {:?}", count(net, "proof does not verify"));
    net.refused(0, &bad, "does not verify");

    println!("  the honest nodes go on without it");
    net.nodes[2].stop(true);
    net.send(1, &good.build(), "the real batch");
    assert_eq!(net.mine(0, &operator), 1);
    net.mine(1, &operator);

    println!("  the hostile node, honest again, reads the chain and follows");
    let _ = std::fs::remove_file(format!("{}/data/vault/network_identity.bin", net.nodes[2].dir));
    net.nodes[2].hostile = false;
    net.nodes[2].start(&[]);
    net.connect();
    net.mine(0, &operator);
}
