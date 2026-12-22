//! Who owns each peer resource on the TAP link, between peer events and the
//! kernel's asynchronous answers.
//!
//! The link itself, its address and its route are configured once, before the
//! radio loop starts, so their ownership is decided by the setup result. A
//! peer's permanent neighbour entry and its `to fe80::peer/128` rule are added
//! and removed *while* the loop runs, through the non-blocking control queue
//! in [`super`]. That means there is always a moment where a resource is
//! requested but not yet confirmed, and possibly a peer that goes away before
//! its add is acknowledged.
//!
//! This module is that state machine and nothing else: no sockets, so it is
//! host-testable. The rules it enforces:
//!
//! - an add the kernel accepted is ours ([`Asset::Ours`]) and must be deleted;
//! - an add the kernel refused with `EEXIST` is foreign ([`Asset::Foreign`])
//!   and is never deleted (finding 1);
//! - a failed add rolls back everything that add's transaction created, so a
//!   neighbour added for a rule that could not be added is removed again
//!   (finding 3);
//! - a failed delete stays owned ([`Asset::DeleteFailed`]) and is retried at
//!   close, never silently forgotten (finding 4);
//! - a neighbour and a rule are only requested one after the other, so a
//!   peer's rule never exists without its neighbour.

use owly_awdl::MacAddr;

/// Peers whose neighbour and rule state is tracked. Above this, peers are
/// counted as overflow and get no link-level entries; the node's own peer
/// table is independently bounded, so this only bounds MAC randomisation.
pub const MAX_PEERS: usize = 64;

/// What this session knows about one resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Asset {
    /// Not present, or confirmed removed.
    #[default]
    Absent,
    /// A request for it is in flight; ownership is not known yet.
    Pending,
    /// This session created it; it must be removed at close.
    Ours,
    /// It already existed (`EEXIST`); it is not ours and is left alone.
    Foreign,
    /// A delete is in flight.
    Deleting,
    /// A delete was refused; it is still ours and close retries it.
    DeleteFailed,
}

/// The kernel's answer to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ack {
    /// Accepted.
    Ok,
    /// `EEXIST`: the entry already exists.
    Exists,
    /// `ENOENT`/`ESRCH`: the entry was already gone.
    Missing,
    /// Any other error, or an answer that never came.
    Failed,
}

/// One netlink request this link may send for a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Add the peer's permanent neighbour entry.
    NeighAdd(MacAddr),
    /// Add the peer's `to <addr>/128 lookup TABLE pref RULE_PRIORITY` rule.
    RuleAdd(MacAddr),
    /// Delete that rule.
    RuleDel(MacAddr),
    /// Delete the neighbour entry.
    NeighDel(MacAddr),
}

impl Op {
    /// The peer this request is about.
    pub fn mac(self) -> MacAddr {
        match self {
            Op::NeighAdd(m) | Op::RuleAdd(m) | Op::RuleDel(m) | Op::NeighDel(m) => m,
        }
    }
}

/// One peer's state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// The node currently reports the peer valid. A failed transaction clears
    /// this so its resources are rolled back instead of retried in a loop;
    /// the next `peer up` event starts a new transaction.
    pub wanted: bool,
    /// The permanent neighbour entry.
    pub neigh: Asset,
    /// The destination rule.
    pub rule: Asset,
}

/// The ownership book: a bounded peer table plus the failure counters the
/// session summary reports.
#[derive(Debug, Default)]
pub struct Book {
    peers: Vec<(MacAddr, Peer)>,
    /// Peers seen but not tracked because the table was full.
    pub overflow: u64,
    /// Requests the kernel refused, and transactions they rolled back.
    pub errors: u64,
    /// Service calls that had to leave requests waiting because the control
    /// queue was full. They stay wanted and are retried, so this is
    /// congestion rather than loss.
    pub dropped: u64,
    /// Requests that got no answer within the control timeout.
    pub timeouts: u64,
    /// Rules the kernel said already existed (`EEXIST`); left alone.
    pub foreign: u64,
}

impl Book {
    /// Records that the node reports `mac` up.
    pub fn up(&mut self, mac: MacAddr) {
        if let Some((_, p)) = self.peers.iter_mut().find(|(m, _)| *m == mac) {
            p.wanted = true;
            // A delete that failed left the entry in place: it is still ours.
            if p.neigh == Asset::DeleteFailed {
                p.neigh = Asset::Ours;
            }
            if p.rule == Asset::DeleteFailed {
                p.rule = Asset::Ours;
            }
            return;
        }
        if self.peers.len() >= MAX_PEERS {
            self.overflow += 1;
            return;
        }
        self.peers.push((
            mac,
            Peer {
                wanted: true,
                ..Peer::default()
            },
        ));
    }

    /// Records that the node reports `mac` down. Its resources are removed
    /// only if this session created them.
    pub fn down(&mut self, mac: MacAddr) {
        if let Some((_, p)) = self.peers.iter_mut().find(|(m, _)| *m == mac) {
            p.wanted = false;
        }
    }

    /// The next requests to send, at most `cap`: neighbours before rules on
    /// the way up, rules before neighbours on the way down.
    ///
    /// Also forgets peers with nothing left to do, so MAC randomisation cannot
    /// fill the table permanently.
    pub fn wanted(&mut self, cap: usize) -> Vec<Op> {
        self.peers.retain(|(_, p)| {
            p.wanted
                || p.neigh != Asset::Absent
                || !matches!(p.rule, Asset::Absent | Asset::Foreign)
        });
        let mut out = Vec::new();
        for (mac, p) in &self.peers {
            if out.len() >= cap {
                break;
            }
            if p.wanted {
                if p.neigh == Asset::Absent {
                    out.push(Op::NeighAdd(*mac));
                } else if p.rule == Asset::Absent && matches!(p.neigh, Asset::Ours | Asset::Foreign)
                {
                    out.push(Op::RuleAdd(*mac));
                }
            } else if p.rule == Asset::Ours {
                out.push(Op::RuleDel(*mac));
            } else if matches!(p.rule, Asset::Absent | Asset::Foreign) && p.neigh == Asset::Ours {
                out.push(Op::NeighDel(*mac));
            }
        }
        out
    }

    /// Records that `op` was handed to the kernel (the request is in flight).
    pub fn sent(&mut self, op: Op) {
        if let Some((_, p)) = self.peers.iter_mut().find(|(m, _)| *m == op.mac()) {
            match op {
                Op::NeighAdd(_) => p.neigh = Asset::Pending,
                Op::RuleAdd(_) => p.rule = Asset::Pending,
                Op::RuleDel(_) => p.rule = Asset::Deleting,
                Op::NeighDel(_) => p.neigh = Asset::Deleting,
            }
        }
    }

    /// Applies the kernel's answer to `op`. A failed add marks the peer's
    /// transaction failed and drops `wanted`, so the next [`Book::wanted`]
    /// rolls back the resources that transaction did create.
    pub fn acked(&mut self, op: Op, ack: Ack) {
        let Some(i) = self.peers.iter().position(|(m, _)| *m == op.mac()) else {
            return;
        };
        let p = &mut self.peers[i].1;
        match (op, ack) {
            // A neighbour entry is on a link this session created, so an
            // existing one is ours to manage; ours to delete at close.
            (Op::NeighAdd(_), Ack::Ok | Ack::Exists) => p.neigh = Asset::Ours,
            (Op::NeighAdd(_), Ack::Missing) => p.neigh = Asset::Absent,
            (Op::NeighAdd(_), Ack::Failed) => {
                p.neigh = Asset::Absent;
                self.fail(i);
            }
            // An identical rule that already existed is someone else's: leave
            // it alone (finding 1). The neighbour already added for this
            // transaction is rolled back on the way down.
            (Op::RuleAdd(_), Ack::Ok) => p.rule = Asset::Ours,
            (Op::RuleAdd(_), Ack::Exists) => {
                if p.rule != Asset::Foreign {
                    p.rule = Asset::Foreign;
                    self.foreign += 1;
                }
            }
            (Op::RuleAdd(_), Ack::Missing) => p.rule = Asset::Absent,
            (Op::RuleAdd(_), Ack::Failed) => {
                p.rule = Asset::Absent;
                self.fail(i);
            }
            (Op::RuleDel(_), Ack::Ok | Ack::Missing) => p.rule = Asset::Absent,
            (Op::RuleDel(_), Ack::Exists | Ack::Failed) => {
                p.rule = Asset::DeleteFailed;
                self.errors += 1;
            }
            (Op::NeighDel(_), Ack::Ok | Ack::Missing) => p.neigh = Asset::Absent,
            (Op::NeighDel(_), Ack::Exists | Ack::Failed) => {
                p.neigh = Asset::DeleteFailed;
                self.errors += 1;
            }
        }
    }

    /// A request got no answer within the control timeout. The kernel may
    /// have carried it out; since the startup sweep removed every entry with
    /// our signature, anything that exists now is ours, so keep ownership and
    /// let close try to delete it.
    pub fn timed_out(&mut self, op: Op) {
        self.timeouts += 1;
        self.errors += 1;
        if let Some((_, p)) = self.peers.iter_mut().find(|(m, _)| *m == op.mac()) {
            match op {
                Op::NeighAdd(_) => p.neigh = Asset::Ours,
                Op::RuleAdd(_) => p.rule = Asset::Ours,
                // A delete that got no answer may or may not have happened;
                // keep ownership and let close retry it (not the loop, which
                // would hammer a silent kernel).
                Op::NeighDel(_) => p.neigh = Asset::DeleteFailed,
                Op::RuleDel(_) => p.rule = Asset::DeleteFailed,
            }
        }
    }

    /// A transaction failed: clear `wanted` so the next [`Book::wanted`]
    /// rolls back whatever it created, rather than retrying in a loop.
    fn fail(&mut self, i: usize) {
        self.peers[i].1.wanted = false;
        self.errors += 1;
    }

    /// Every delete still needed for resources this session owns, rules
    /// before neighbours. Pending entries are included: close resolves the
    /// outstanding requests first, and anything still pending is conservative
    /// ownership (see [`Book::timed_out`]).
    pub fn cleanup(&self) -> Vec<Op> {
        let mut out = Vec::new();
        for (mac, p) in &self.peers {
            if owns_delete(p.rule) {
                out.push(Op::RuleDel(*mac));
            }
            if owns_delete(p.neigh) {
                out.push(Op::NeighDel(*mac));
            }
        }
        out
    }

    /// Applies the answer to one close-time delete; true when it is gone.
    pub fn cleaned(&mut self, op: Op, ack: Ack) -> bool {
        let Some((_, p)) = self.peers.iter_mut().find(|(m, _)| *m == op.mac()) else {
            return true;
        };
        let asset = if matches!(op, Op::NeighDel(_)) {
            &mut p.neigh
        } else {
            &mut p.rule
        };
        match ack {
            Ack::Ok | Ack::Missing => {
                *asset = Asset::Absent;
                true
            }
            // `EEXIST` on a delete is not a success; keep the ownership.
            Ack::Exists | Ack::Failed => {
                *asset = Asset::DeleteFailed;
                self.errors += 1;
                false
            }
        }
    }

    /// The state of one peer, for tests and diagnostics.
    pub fn state(&self, mac: MacAddr) -> Option<Peer> {
        self.peers.iter().find(|(m, _)| *m == mac).map(|(_, p)| *p)
    }
}

fn owns_delete(a: Asset) -> bool {
    matches!(
        a,
        Asset::Ours | Asset::Pending | Asset::Deleting | Asset::DeleteFailed
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(n: u8) -> MacAddr {
        MacAddr([0x02, 0, 0, 0, 0, n])
    }

    /// Up, then acknowledge each request in order until the book is quiet.
    fn add_peer(b: &mut Book, m: MacAddr, rule: Ack) {
        b.up(m);
        let ops = b.wanted(8);
        assert_eq!(ops, vec![Op::NeighAdd(m)]);
        b.sent(ops[0]);
        b.acked(ops[0], Ack::Ok);
        let ops = b.wanted(8);
        assert_eq!(ops, vec![Op::RuleAdd(m)]);
        b.sent(ops[0]);
        b.acked(ops[0], rule);
    }

    #[test]
    fn an_existing_rule_is_foreign_and_never_deleted() {
        let mut b = Book::default();
        add_peer(&mut b, mac(1), Ack::Exists);
        assert_eq!(b.state(mac(1)).unwrap().rule, Asset::Foreign);
        assert_eq!(b.state(mac(1)).unwrap().neigh, Asset::Ours);

        b.down(mac(1));
        // The rule is not ours, so only the neighbour goes.
        assert_eq!(b.wanted(8), vec![Op::NeighDel(mac(1))]);
        b.sent(Op::NeighDel(mac(1)));
        b.acked(Op::NeighDel(mac(1)), Ack::Ok);
        assert!(b.cleanup().is_empty());
        assert_eq!(b.foreign, 1);
        assert_eq!(b.errors, 0);
    }

    #[test]
    fn a_failed_rule_rolls_back_the_neighbour_it_shares_a_transaction_with() {
        let mut b = Book::default();
        add_peer(&mut b, mac(2), Ack::Failed);
        let p = b.state(mac(2)).unwrap();
        assert_eq!((p.neigh, p.rule), (Asset::Ours, Asset::Absent));
        assert!(!p.wanted);
        assert_eq!(b.errors, 1);

        // The rollback is a normal delete, not another transaction.
        assert_eq!(b.wanted(8), vec![Op::NeighDel(mac(2))]);
        b.sent(Op::NeighDel(mac(2)));
        b.acked(Op::NeighDel(mac(2)), Ack::Ok);
        assert_eq!(b.wanted(8), Vec::new());
        assert_eq!(b.state(mac(2)), None);
        assert!(b.cleanup().is_empty());
    }

    #[test]
    fn a_failed_neighbour_add_leaves_nothing_to_roll_back() {
        let mut b = Book::default();
        b.up(mac(3));
        b.sent(Op::NeighAdd(mac(3)));
        b.acked(Op::NeighAdd(mac(3)), Ack::Failed);
        assert!(b.cleanup().is_empty());
        assert_eq!(b.wanted(8), Vec::new());
    }

    #[test]
    fn a_failed_delete_keeps_ownership_for_close() {
        let mut b = Book::default();
        add_peer(&mut b, mac(4), Ack::Ok);
        b.down(mac(4));
        assert_eq!(b.wanted(8), vec![Op::RuleDel(mac(4))]);
        b.sent(Op::RuleDel(mac(4)));
        b.acked(Op::RuleDel(mac(4)), Ack::Failed);
        assert_eq!(b.state(mac(4)).unwrap().rule, Asset::DeleteFailed);

        // Not retried in a loop, and the neighbour waits for the rule so a
        // rule never points at an address with no neighbour.
        assert_eq!(b.wanted(8), Vec::new());
        assert_eq!(b.cleanup(), vec![Op::RuleDel(mac(4)), Op::NeighDel(mac(4))]);
        assert!(b.cleaned(Op::RuleDel(mac(4)), Ack::Ok));
        assert!(!b.cleaned(Op::NeighDel(mac(4)), Ack::Failed));
        // The failed neighbour delete stays owned and is reported.
        assert_eq!(b.cleanup(), vec![Op::NeighDel(mac(4))]);
        assert_eq!(b.errors, 2);
        assert!(b.cleaned(Op::NeighDel(mac(4)), Ack::Ok));
        assert!(b.cleanup().is_empty());
    }

    #[test]
    fn a_peer_that_goes_away_before_its_rule_is_acknowledged_is_cleaned_up() {
        let mut b = Book::default();
        b.up(mac(5));
        b.sent(Op::NeighAdd(mac(5)));
        b.acked(Op::NeighAdd(mac(5)), Ack::Ok);
        b.sent(Op::RuleAdd(mac(5)));
        b.down(mac(5));
        // The in-flight add is not duplicated; its ack decides.
        assert_eq!(b.wanted(8), Vec::new());
        b.acked(Op::RuleAdd(mac(5)), Ack::Ok);
        assert_eq!(b.wanted(8), vec![Op::RuleDel(mac(5))]);
        b.sent(Op::RuleDel(mac(5)));
        b.acked(Op::RuleDel(mac(5)), Ack::Ok);
        assert_eq!(b.wanted(8), vec![Op::NeighDel(mac(5))]);
    }

    #[test]
    fn a_timed_out_request_keeps_conservative_ownership() {
        let mut b = Book::default();
        b.up(mac(6));
        b.sent(Op::NeighAdd(mac(6)));
        b.timed_out(Op::NeighAdd(mac(6)));
        assert_eq!(b.state(mac(6)).unwrap().neigh, Asset::Ours);
        assert_eq!(b.timeouts, 1);
        assert_eq!(b.cleanup(), vec![Op::NeighDel(mac(6))]);
    }

    #[test]
    fn a_timed_out_delete_waits_for_close_instead_of_hammering() {
        let mut b = Book::default();
        add_peer(&mut b, mac(8), Ack::Ok);
        b.down(mac(8));
        b.sent(Op::RuleDel(mac(8)));
        b.timed_out(Op::RuleDel(mac(8)));
        assert_eq!(b.state(mac(8)).unwrap().rule, Asset::DeleteFailed);
        // No new delete per loop iteration while the kernel is silent.
        assert_eq!(b.wanted(8), Vec::new());
        assert_eq!(b.cleanup(), vec![Op::RuleDel(mac(8)), Op::NeighDel(mac(8))]);
    }

    #[test]
    fn the_peer_table_is_bounded_and_over_flow_is_counted() {
        let mut b = Book::default();
        for n in 0..(MAX_PEERS as u8 + 3) {
            b.up(mac(n));
        }
        assert_eq!(b.overflow, 3);
        b.up(mac(0));
        assert_eq!(b.overflow, 3, "an existing peer is not overflow");
    }

    #[test]
    fn a_quiet_peer_is_forgotten_so_slots_come_back() {
        let mut b = Book::default();
        add_peer(&mut b, mac(7), Ack::Ok);
        b.down(mac(7));
        b.sent(Op::RuleDel(mac(7)));
        b.acked(Op::RuleDel(mac(7)), Ack::Ok);
        b.sent(Op::NeighDel(mac(7)));
        b.acked(Op::NeighDel(mac(7)), Ack::Ok);
        assert_eq!(b.wanted(8), Vec::new());
        assert_eq!(b.state(mac(7)), None);
    }
}
