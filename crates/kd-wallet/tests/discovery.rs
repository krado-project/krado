//! Public-node discovery, fallback and the tip cross-check (07 §7.10, D136) against fake
//! public nodes: in-process nodes behind URLs, some on other branches, behind, or down.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use kd_core::types::{Tx, Witness};
use kd_wallet::discovery::{Connector, Discovery, NodeList, Verdict};
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::{Wallet, WalletError};

type Net = Arc<Mutex<HashMap<String, (Shared, Vec<String>)>>>;

/// A fake public node: the in-process node behind `url` in `net`, answering also
/// `get_public_nodes`; every request fails once `url` is removed from `net` (the node is down).
struct Public {
    net: Net,
    url: String,
    /// A reported tip whose recent bodies are not available yet.
    through: Option<u64>,
}

impl Public {
    fn get(&self) -> kd_wallet::Result<(InProc, Vec<String>)> {
        let n = self.net.lock().unwrap();
        let (node, peers) = n
            .get(&self.url)
            .ok_or_else(|| WalletError::Node(format!("connect {}: refused", self.url)))?;
        Ok((InProc(node.clone()), peers.clone()))
    }
}

impl NodeClient for Public {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        self.get()?.0.tip()
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let count = self.through.map_or(count, |h| {
            count.min(h.checked_sub(from).map_or(0, |diff| diff.saturating_add(1)))
        });
        if count == 0 {
            return Ok(Vec::new());
        }
        self.get()?.0.blocks(from, count)
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        self.get()?.0.f_min(height)
    }
    fn send_raw_transaction(&self, tx: &Tx, w: &Witness) -> kd_wallet::Result<kd_core::ids::Id> {
        self.get()?.0.send_raw_transaction(tx, w)
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        self.get()?.0.mempool()
    }
    fn public_nodes(&self) -> kd_wallet::Result<Vec<String>> {
        Ok(self.get()?.1)
    }
}

/// The key fingerprint advertised for node `i` (D162).
fn fp(i: u8) -> kd_tls::Fingerprint {
    kd_tls::Fingerprint([i; 32])
}

fn url(i: u8) -> String {
    format!("https://203.0.113.{i}:38481#{}", fp(i))
}

/// A connector over the fake network: unknown URLs are down.
fn connector(net: &Net) -> Connector {
    connector_through(net, None)
}

fn connector_through(net: &Net, through: Option<u64>) -> Connector {
    let net = Arc::clone(net);
    Box::new(move |u: &str, _proxy: Option<&str>| {
        let c = Public {
            net: Arc::clone(&net),
            url: u.to_string(),
            through,
        };
        c.get()?;
        Ok(Box::new(c) as Box<dyn NodeClient + Send>)
    })
}

fn tip(n: &Shared) -> (u64, kd_core::ids::Id) {
    let n = n.lock().unwrap();
    (n.state().tip().height, n.state().tip().id)
}

/// Three nodes on one chain of `len` blocks.
fn same_chain(len: usize) -> (Shared, Shared, Shared) {
    let a = new_node();
    mine(&a, BURN, len);
    let (b, c) = (new_node(), new_node());
    copy_blocks(&a, &b, 1, len as u64);
    copy_blocks(&a, &c, 1, len as u64);
    (a, b, c)
}

fn setup(nodes: &[(u8, &Shared)]) -> (Net, NodeList) {
    let net: Net = Arc::default();
    let mut list = NodeList::new("devnet");
    for (i, n) in nodes {
        net.lock()
            .unwrap()
            .insert(url(*i), ((*n).clone(), Vec::new()));
        assert!(list.add(&url(*i)));
    }
    (net, list)
}

/// A wallet that starts on the node behind `url(first)`.
fn start(net: &Net, list: NodeList, first: u8) -> (Discovery, Wallet) {
    let mut d = Discovery::new(list, None, connector(net));
    d.set_clock(|| 1_000_000);
    let node = net.lock().unwrap()[&url(first)].0.clone();
    let (w, _) = wallet(&node);
    d.set_current(&url(first));
    (d, w)
}

fn verdict(c: &kd_wallet::discovery::CrossCheck, i: u8) -> Verdict {
    c.nodes
        .iter()
        .find(|n| n.url == url(i))
        .map(|n| n.verdict.clone())
        .unwrap()
}

#[test]
fn three_nodes_agree() {
    let (a, b, c) = same_chain(6);
    let (net, mut list) = setup(&[(1, &a), (2, &b), (3, &c)]);
    list.mark_failed(&url(2));
    list.mark_failed(&url(2));
    let (mut d, mut w) = start(&net, list, 1);
    let out = d.sync(&mut w).unwrap();
    let check = out.check.expect("a first sync cross-checks");
    assert_eq!(
        d.list()
            .nodes()
            .iter()
            .find(|n| n.url == url(2))
            .unwrap()
            .fails,
        0
    );
    assert_eq!(check.summary(), "3 nodes agree");
    assert!(check.warnings().is_empty());
    assert_eq!(out.node, url(1));
    assert_eq!(w.synced_height().unwrap(), Some(6));
    // Within the interval and on the same node: no second check.
    mine(&a, BURN, 1);
    copy_blocks(&a, &b, 7, 7);
    let out = d.sync(&mut w).unwrap();
    assert!(out.check.is_none());
    assert_eq!(w.synced_height().unwrap(), Some(7));
}

#[test]
fn incomplete_public_sources_preserve_the_prefix_without_a_conflicting_vote() {
    let (a, b, _) = same_chain(6);
    let (net, mut list) = setup(&[(1, &a), (2, &b)]);
    let first = url(1);
    let second = url(2);
    list.mark_failed(&second);
    let mut connect = connector_through(&net, Some(2));
    let (mut w, _) = wallet(&a);
    w.set_node(connect(&first, None).unwrap());
    let mut d = Discovery::new(list, None, connect);
    d.set_current(&first);
    let out = d.sync(&mut w).unwrap();
    let check = out.check.unwrap();
    assert_eq!(out.node, first);
    assert_eq!(out.report.height, 2);
    assert_eq!(w.synced_height().unwrap(), Some(2));
    assert_eq!(verdict(&check, 1), Verdict::Incomplete);
    assert_eq!(verdict(&check, 2), Verdict::Incomplete);
    assert_eq!(check.agreeing(), 0);
    assert!(check.warnings().is_empty());
    assert_eq!(
        d.list()
            .nodes()
            .iter()
            .find(|n| n.url == second)
            .unwrap()
            .fails,
        1
    );
}

#[test]
fn partial_replacement_keeps_the_checked_branch_and_does_not_charge_a_failure() {
    let (a, replacement, _) = same_chain(4);
    mine(&a, BURN, 4);
    mine(&replacement, [9; 52], 6);
    let (net, mut list) = setup(&[(2, &replacement)]);
    let alternate = url(2);
    list.mark_failed(&alternate);
    let mut connect = connector_through(&net, Some(5));
    let (mut w, _) = wallet(&a);
    w.sync().unwrap();
    w.set_node(connect(&alternate, None).unwrap());
    assert!(matches!(w.sync(), Err(WalletError::IncompleteBranch(_))));

    let mut d = Discovery::new(list, None, connect);
    d.set_current(&alternate);
    let out = d.sync(&mut w).unwrap();
    let check = out.check.unwrap();
    assert_eq!(out.node, alternate);
    assert_eq!(verdict(&check, 2), Verdict::Incomplete);
    assert_eq!(out.report.height, 8);
    assert_eq!(w.block_id(8).unwrap(), Some(tip(&a).1));
    assert_eq!(d.list().nodes()[0].fails, 1);
}

#[test]
fn cross_check_uses_the_tip_seen_by_the_scan_after_a_reorg() {
    let (a, old, updated) = same_chain(4);
    mine(&a, BURN, 4);
    mine(&old, [9; 52], 2);
    mine(&updated, [8; 52], 6);
    let (net, list) = setup(&[(1, &a), (2, &old)]);
    let alternate = url(2);
    let mut opens = 0;
    let mut connect = connector(&net);
    let replace_in = Arc::clone(&net);
    let watched = alternate.clone();
    let mut d = Discovery::new(
        list,
        None,
        Box::new(move |u, proxy| {
            if u == watched.as_str() {
                opens += 1;
                if opens == 2 {
                    replace_in.lock().unwrap().get_mut(u).unwrap().0 = Arc::clone(&updated);
                }
            }
            connect(u, proxy)
        }),
    );
    d.set_current(&url(1));
    let (mut w, _) = wallet(&a);
    let out = d.sync(&mut w).unwrap();
    let check = out.check.unwrap();
    let current = net.lock().unwrap()[&alternate].0.clone();
    assert_eq!(out.node, alternate);
    assert_eq!(verdict(&check, 2), Verdict::Agrees);
    assert_eq!(check.nodes[1].tip, Some(tip(&current)));
    assert_eq!(w.block_id(10).unwrap(), Some(tip(&current).1));
}

#[test]
fn choosing_a_reachable_node_does_not_clear_chain_failures_until_scan() {
    let (a, _, _) = same_chain(3);
    let (net, mut list) = setup(&[(1, &a)]);
    let node = url(1);
    list.mark_failed(&node);
    list.mark_failed(&node);
    let mut d = Discovery::new(list, None, connector(&net));
    let (picked, client) = d.choose().unwrap();
    assert_eq!(picked, node);
    assert_eq!(d.list().nodes()[0].fails, 2);
    let (mut w, _) = wallet(&a);
    w.set_node(client);
    let check = d.sync(&mut w).unwrap().check.unwrap();
    assert_eq!(verdict(&check, 1), Verdict::Agrees);
    assert_eq!(d.list().nodes()[0].fails, 0);
}

#[test]
fn unavailable_probe_does_not_consume_an_answer_slot() {
    let (a, b, c) = same_chain(6);
    let (net, list) = setup(&[(1, &a), (2, &b), (3, &c), (4, &b), (5, &c)]);
    let mut connect = connector(&net);
    // Fail the first alternative regardless of the sampled order.
    let mut first = true;
    let mut d = Discovery::new(
        list,
        None,
        Box::new(move |url, proxy| {
            if std::mem::take(&mut first) {
                Err(WalletError::Node("first alternative did not answer".into()))
            } else {
                connect(url, proxy)
            }
        }),
    );
    d.set_current(&url(1));
    let (mut w, _) = wallet(&a);
    let check = d.sync(&mut w).unwrap().check.unwrap();
    assert_eq!(check.nodes.len(), 4, "stop after the two answers");
    assert_eq!(check.nodes[1].verdict, Verdict::Unreachable);
    assert_eq!(check.answered(), 3);
    assert_eq!(check.summary(), "3 nodes agree");
    assert_eq!(check.chosen, url(1));
}

#[test]
fn unavailable_probes_stay_within_the_attempt_budget() {
    let (a, _, _) = same_chain(3);
    let (net, mut list) = setup(&[(1, &a)]);
    for i in 2..20 {
        assert!(list.add(&url(i)));
    }
    let (mut d, mut w) = start(&net, list, 1);
    let check = d.sync(&mut w).unwrap().check.unwrap();
    assert_eq!(check.nodes.len(), kd_wallet::discovery::MAX_TRIES);
    assert_eq!(check.answered(), 1);
    assert!(
        check.nodes[1..]
            .iter()
            .all(|n| n.verdict == Verdict::Unreachable)
    );
}

/// A node that serves a branch with less work is named and never used; the wallet stays on
/// the chain with the most work, whichever node it started with.
#[test]
fn a_minority_branch_is_detected_and_not_followed() {
    for first in [1u8, 3] {
        let (a, b, _) = same_chain(4);
        // Node 3 forks after block 4 and has fewer blocks than the others' branch.
        let m = new_node();
        copy_blocks(&a, &m, 1, 4);
        mine(&a, BURN, 4);
        copy_blocks(&a, &b, 5, 8);
        mine(&m, [9; 52], 2);
        let (net, list) = setup(&[(1, &a), (2, &b), (3, &m)]);
        let (mut d, mut w) = start(&net, list, first);
        let out = d.sync(&mut w).unwrap();
        let check = out.check.unwrap();
        assert_eq!(verdict(&check, 3), Verdict::Conflicting, "start at {first}");
        assert_eq!(verdict(&check, 1), Verdict::Agrees);
        assert_eq!(check.summary(), "2 of 3 nodes agree");
        assert_eq!(check.warnings().len(), 1);
        assert!(check.warnings()[0].contains("203.0.113.3"));
        assert_ne!(out.node, url(3));
        assert_ne!(d.current(), Some(url(3).as_str()));
        assert_eq!(w.synced_height().unwrap(), Some(8));
        assert_eq!(w.block_id(8).unwrap(), Some(tip(&a).1));
    }
}

/// A node far behind (it hides newer blocks) is reported as stale; the wallet syncs to the tip
/// from the others.
#[test]
fn a_stale_node_is_reported() {
    let (a, b, _) = same_chain(3);
    let s = new_node();
    copy_blocks(&a, &s, 1, 3);
    mine(&a, BURN, 5);
    copy_blocks(&a, &b, 4, 8);
    let (net, list) = setup(&[(1, &s), (2, &a), (3, &b)]);
    let (mut d, mut w) = start(&net, list, 1);
    let out = d.sync(&mut w).unwrap();
    let check = out.check.unwrap();
    assert_eq!(verdict(&check, 1), Verdict::Behind(5));
    assert!(check.warnings()[0].contains("5 blocks behind"));
    assert_ne!(out.node, url(1));
    assert_eq!(w.synced_height().unwrap(), Some(8));
}

/// Nodes that are down are skipped (and a discovered one forgotten after 3 failures); the
/// node in use hands out more endpoints, and only well-formed ones are kept.
#[test]
fn fallback_and_discovery() {
    let (a, b, _) = same_chain(3);
    let (net, mut list) = setup(&[(1, &a)]);
    for i in [50u8, 51, 52] {
        assert!(list.add(&url(i))); // down
    }
    net.lock().unwrap().get_mut(&url(1)).unwrap().1 = vec![
        format!("203.0.113.2:38481#{}", fp(2)),
        format!("evil.example.com:1#{}", fp(7)),
        // No fingerprint (the D136 form before D162): dropped.
        "203.0.113.9:38481".into(),
        format!("{}.onion:38481#{}", "b".repeat(56), fp(8)),
    ];
    net.lock().unwrap().insert(url(2), (b.clone(), Vec::new()));
    let mut d = Discovery::new(list, None, connector(&net));
    d.set_clock(|| 1_000_000);
    let (u, client) = d.choose().unwrap();
    assert_eq!(u, url(1), "the only node that answers");
    let mut w = with_mock_pow(
        Wallet::create(None, "", cfg(), client, "", Some(0))
            .unwrap()
            .0,
    );
    let out = d.sync(&mut w).unwrap();
    assert_eq!(w.synced_height().unwrap(), Some(3));
    // Discovery added node 2 and the onion endpoint (unusable without a proxy), not the DNS
    // name; node 2 took part in the cross-check.
    let urls: Vec<&str> = d.list().nodes().iter().map(|n| n.url.as_str()).collect();
    assert!(urls.contains(&url(2).as_str()));
    assert!(
        urls.iter()
            .any(|u| u.ends_with(&format!(".onion:38481#{}", fp(8))))
    );
    assert!(!urls.iter().any(|u| u.contains("example")));
    assert!(!urls.iter().any(|u| u.contains("203.0.113.9")));
    assert!(
        d.list()
            .usable(false)
            .iter()
            .all(|n| !n.url.contains(".onion"))
    );
    assert!(out.check.unwrap().agreeing() >= 1);
    // The node in use goes down: the wallet falls back to the other one.
    net.lock().unwrap().remove(&url(1));
    mine(&b, BURN, 1);
    let out = d.sync(&mut w).unwrap();
    assert_eq!(out.node, url(2));
    assert_eq!(w.synced_height().unwrap(), Some(4));
    // Down nodes are forgotten after three failures.
    for _ in 0..3 {
        let _ = d.choose();
    }
    let urls: Vec<String> = d.list().nodes().iter().map(|n| n.url.clone()).collect();
    for i in [50u8, 51, 52] {
        assert!(!urls.contains(&url(i)), "{i} still listed");
    }
}

/// Without any known node, or with onion nodes only and no proxy, the wallet says so.
#[test]
fn no_usable_node_is_explained() {
    let net: Net = Arc::default();
    let mut d = Discovery::new(NodeList::new("mainnet"), None, connector(&net));
    let e = d.choose().map(|_| ()).unwrap_err().to_string();
    assert!(e.contains("bootstrap list"), "{e}");
    let mut list = NodeList::new("mainnet");
    assert!(list.add(&format!("{}.onion:18481#{}", "c".repeat(56), fp(3))));
    let mut d = Discovery::new(list, None, connector(&net));
    let e = d.choose().map(|_| ()).unwrap_err().to_string();
    assert!(e.contains("start Tor"), "{e}");
}
