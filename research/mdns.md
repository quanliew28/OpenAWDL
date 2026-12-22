# mDNS / DNS-SD over `awdl0` (Phase 6)

Status: the test tools and the multicast routing are implemented and cross
compile for Android; no hardware run has happened yet, so the capability
matrix's mDNS row stays **UNVERIFIED**. This note records what the node does
with multicast, why the Android routing is scoped to `awdl0`, how to drive
the macOS side, and what AirDrop discovery records a receiver must publish.

Code: `crates/awdl-lab/src/mdns.rs` (messages and sockets),
`crates/awdl-lab/src/netif.rs` (the multicast rule and route),
`tools/macos/awdl-mdns.c` (the macOS DNS-SD client).

## 1. The node side (no change needed)

`awdl-lab` already carries multicast; the mDNS tools only feed the TAP.

- **Outbound.** `session::host_burst` reads an IPv6 packet from the TAP and
  hands it to `Input::Outbound` (`crates/awdl-lab/src/session.rs:490-515`).
  `owly-awdl` queues it by the packet's link-layer address:
  `node::enqueue` sends a multicast destination to the `multicast` queue and
  a unicast one to the peer queue (`owly-awdl/src/node.rs:539-558`). For a
  TAP frame, `Ipv6Packet::from_ethernet` has already copied the Ethernet
  destination (`33:33:00:00:00:fb` for `ff02::fb`); a host without a TAP
  derives the same group MAC with `Ipv6Packet::from_ip`
  (`owly-awdl/src/ip.rs:50-63`). Multicast needs no entry in the peer table.
- **Scheduling.** The session constructs the node with `Presence::Fixed`
  (`session.rs:314-320`). A fixed-presence node advertises its channel in
  every slot and may send multicast in any slot, clear of the 3 TU unicast
  guard; otherwise AWDL-16 keeps multicast to slots 0 and 10 with a 16 TU
  guard (`owly-awdl/src/node.rs:758-774`). The queue is bounded
  (`MULTICAST_QUEUE`) and expired packets are counted
  (`node.rs:544-557`, `node.rs:648-652`). If a send fails or is too late for
  the slot, the session holds the frame and retries when
  `Node::send_wait` says the group may go (`session.rs:568-595`,
  `session.rs:655-701`).
- **Counters.** `Stats::tx_multicast` increments per transmitted group frame
  (`node.rs:775-789`), and `Stats::delivered` per packet handed to the host
  (`node.rs:479-535`). The session prints both as `node stats: ...` and also
  logs `netif: ... outbound N delivered M`.
- **Inbound.** `node::rx_data` accepts an IPv6 data frame whose destination
  is our MAC or any group MAC (`node.rs:457-491`) and emits
  `Action::Deliver` once the transmitter is a valid or known peer
  (`node.rs:492-516`). `session::dispatch` hands that packet to
  `Tap::deliver`, which writes the Ethernet frame into the TAP
  (`session.rs:623-628`, `netif.rs:344-371`).
- **The TAP itself.** A TAP created with `IFF_TAP` gets `ether_setup`, hence
  `IFF_BROADCAST | IFF_MULTICAST`
  (<https://github.com/torvalds/linux/blob/v6.6/net/ethernet/eth.c#L357-L368>),
  so no `IFF_ALLMULTI` is needed. The kernel writes every frame we hand it
  to the IPv6 stack; a UDP socket receives `ff02::fb` only after joining
  that group on the interface. `IFF_MULTI_QUEUE` is a TUN multi-queue
  option and does not apply to this single-descriptor TAP.

The tools bind `[::]:5353` with `SO_BINDTODEVICE=awdl0`, join `ff02::fb`
with `IPV6_JOIN_GROUP` (the `IPV6_ADD_MEMBERSHIP` spelling on bionic), set
`IPV6_MULTICAST_IF=awdl0`, hops 255, loop off, and drop received packets
whose scope names another interface (`mdns::same_link`,
`mdns.rs:536-541`).

## 2. Android routing for a socket on `awdl0`

Two mechanisms exist; both are scoped to the link.

1. **The kernel's own route, which already works.** When a TAP comes up with
   IPv6, `addrconf_add_mroute` installs `ff00::/8 dev awdl0` in the **local**
   table (`RT6_TABLE_LOCAL`, metric 256, `RTN_MULTICAST`)
   (<https://github.com/torvalds/linux/blob/v6.6/net/ipv6/addrconf.c#L2483-L2497>).
   A socket with `SO_BINDTODEVICE=awdl0` sets `flowi6_oif`; the lookup then
   matches that route because `RT6_LOOKUP_F_IFACE` is set
   (`net/ipv6/route.c:2618-2645`). IPv6's `IPV6_MULTICAST_IF` sets the same
   output interface when the socket is not bound (`net/ipv6/udp.c:1450-1465`,
   `1539-1543`). netd flushes the kernel-default rules at startup but
   deliberately keeps priority 0, the `lookup local` rule
   (`system/netd/server/RouteController.cpp`, `flushRules()`:
   "Don't touch rules at priority 0"), so the local route survives.
2. **OpenAWDL's explicit entry, belt and braces.** `netif.rs` adds
   `ff00::/8 dev awdl0` to table 100 and an
   `ip -6 rule add pref 4900 oif awdl0 lookup 100`. A rule's `oif` is matched
   against the packet's output interface (`net/core/fib_rules.c:268`), which
   only a socket that selected `awdl0` has, so Android's own mDNS stack and
   every other app keep their routes. Priority 4900 is ahead of netd's
   fwmark rules and its priority-32000 `unreachable` rule, and falls through
   harmlessly when table 100 has no match. Both entries go through the
   TAP's ownership model: they are added with `NLM_F_EXCL`, an `EEXIST` is
   recorded `Foreign` and left alone, and `Tap::cleanup` deletes only what
   this session added. A SIGKILL leaves them, so the startup sweep and
   `awdl-lab netif-cleanup` remove stale copies by their exact signatures
   (`sweep_oif_rules`, `sweep_mroutes` in `netif.rs`).

No broad `ff00::/8` rule is installed: a destination-based rule would divert
other apps' mDNS to `awdl0`; the `oif` rule cannot match them.

## 3. macOS: mDNSResponder needs the AWDL flag

`dns-sd` has no option for AWDL. mDNSResponder considers the AWDL interface
for a browse or registration only when the client passes
`kDNSServiceFlagsIncludeAWDL` (`0x100000`, with
`kDNSServiceInterfaceIndexAny`) — see `dns_sd.h` and Apple's comment
"Include AWDL interface when kDNSServiceInterfaceIndexAny is specified".
`tools/macos/awdl-mdns.c` is a public-API client (no root, no private
entitlement) that does exactly that:

```sh
cc -O2 -o /tmp/awdl-mdns tools/macos/awdl-mdns.c
/tmp/awdl-mdns browse _openawdl-test._tcp --seconds 120
/tmp/awdl-mdns register "Mac test" _openawdl-test._tcp 23456 --seconds 300 -- ver=1
```

It prints PTR from the browse callback, then SRV/TXT from a resolve and
AAAA/A from `DNSServiceGetAddrInfo`, each with the interface index and name;
by default only `awdl0` results are shown (`--all` shows all interfaces).
This was run on the development Mac: a registration was browsed back with
`if=13(awdl0)` and `AAAA fe80::…` (redacted), i.e. the flag does put
the records on AWDL.

## 4. AirDrop discovery records

Public sources:

- OpenDrop, `opendrop/config.py` and `opendrop/server.py`
  (<https://github.com/seemoo-lab/opendrop>): receiver flags recovered from
  `sharingd`, Apple's default `0x3fb`, the "valid node needs PIPELINING or
  MIXED_TYPES" rule, service name `<12 hex>._airdrop._tcp.local.`, TXT
  `flags=<decimal>`, AAAA the interface address, SRV port 8771 (Apple
  receivers listen on 8770).
- Stute et al., "A Billion Open Interfaces for Eve and Mallory", USENIX
  Security 2019, Figure 2 and §3
  (<https://www.usenix.org/system/files/sec19-stute.pdf>): PTR
  `<instance>`, SRV `<host>.local:8770`, AAAA `fe80::…`, then TLS
  `/Discover`.
- Owly `docs/SPEC.md` MDNS-1…MDNS-7 and `owly-airdrop/src/proto/mdns.rs`
  (the revision this repo pins, `b611c30`): record shapes, TTLs (120 s for
  SRV/AAAA, 4500 s for PTR/TXT), `RECEIVER_FLAGS = 0x089`, and the
  announcement burst needed when the radio does not carry the records in
  its Service Response TLV.

A receiver must publish, on the AWDL interface only:

| Record | Value |
|---|---|
| PTR | `_airdrop._tcp.local.` → `<12 lowercase hex>._airdrop._tcp.local.` |
| SRV | `0 0 <port> <host>.local.`; Apple's port is 8770, OpenDrop's 8771; the SRV wins |
| TXT | exactly `flags=<decimal>`; at least `0x04` (Pipelining) or `0x08` (MixedTypes); minimal useful `0x089` |
| AAAA | the `awdl0` link-local address, not `en0` |

Known flag bits (OpenDrop `AirDropReceiverFlags`, recovered from
`sharingd`; Owly SPEC MDNS-4): `0x001` URL sharing, `0x002` DVZip, `0x004`
pipelining, `0x008` mixed file types, `0x040` Iris, `0x080` Discover
support, `0x200` asset bundle. Apple's macOS default is `0x3fb`; OpenDrop
publishes `0x88` (MixedTypes | Discover); Owly's minimal receiver publishes
`0x089` (adds URL sharing). Apple devices publish the `flags` TXT key;
further TXT keys are not defined and OpenDrop reproduces none.

`mdns-advertise --airdrop` publishes this record set through Owly's
`owly_airdrop::proto::mdns::Service` (instance derived from the link-local
address as Owly's receiver does, port 8770, flags 0x089 by default,
`--flags` to override), so the AirDrop receiver can sit behind it. The AAAA
must be the address the TLS listener is bound to. Publishing the records is
not sufficient for a sender's share sheet: after discovery the sender opens
TLS to the SRV port and POSTs `/Discover`, and lists the receiver only if
that succeeds. "Everyone for 10 minutes" is a receiver-side mode; the
sender still has to find the records and complete `/Discover`. BLE wake-up
is out of scope, so an idle Apple receiver may not activate AWDL.

## 5. Hardware steps

Prerequisites: the phone on patched kernel 0002 (`monitor.sh` checks), Mac
Wi-Fi on with AirDrop/AWDL active, and both machines on 5745 MHz.

Build and push once:

```sh
ANDROID_NDK_HOME=$HOME/Library/Android/sdk/ndk/28.2.13676358 \
  tools/lab/monitor.sh SERIAL 5745 10 node-tx-data   # builds and pushes, then exits
```

### A. Android advertises, Mac browses

Terminal 1 (the AWDL link; keeps running for the whole test):

```sh
NETIF=1 ANDROID_NDK_HOME=$HOME/Library/Android/sdk/ndk/28.2.13676358 \
  tools/lab/monitor.sh SERIAL 5745 180 node-tx-data
```

Terminal 2, after Terminal 1 has printed `netif: awdl0 up ...`:

```sh
adb -s SERIAL shell su -c "'/data/local/tmp/awdl-lab mdns-advertise --ifname awdl0 --seconds 150'"
```

Mac:

```sh
cc -O2 -o /tmp/awdl-mdns tools/macos/awdl-mdns.c
/tmp/awdl-mdns browse _openawdl-test._tcp --seconds 150
```

Pass: the Mac prints a PTR, then SRV port 12345, TXT (`ver=1`) and an AAAA
equal to the phone's `awdl0` `fe80::` address, all with `if=<n>(awdl0)`
within about a minute; Terminal 1's `node stats` shows `tx_multicast`
growing and its final `netif:` line shows `delivered` growing. Failure modes
to record: no PTR (routing or the Mac did not include AWDL), PTR but no SRV
(phone did not deliver the query to the socket), or wrong AAAA (address
taken from another interface).

AirDrop variant: run `mdns-advertise --airdrop --seconds 300` instead and
browse `_airdrop._tcp`; expect one 12-hex instance with
`TXT flags=137 (0x89)`. With the AirDrop receiver running on port 8770, a
Mac in "Everyone for 10 minutes" should list the phone only after
`/Discover` succeeds.

### B. Mac advertises, Android browses

Terminal 1: the same `NETIF=1 ... node-tx-data` session.

Mac:

```sh
/tmp/awdl-mdns register "Mac test" _openawdl-test._tcp 23456 --seconds 180 -- ver=1
```

Terminal 2 (phone):

```sh
adb -s SERIAL shell su -c "'/data/local/tmp/awdl-lab mdns-browse --ifname awdl0 --seconds 150'"
```

Pass: the phone prints the PTR instance `Mac test`, an SRV to the Mac's
`<host>.local.:23456`, TXT `ver=1` and AAAA equal to the Mac's `awdl0`
`fe80::` address, each with
`scope=<awdl0 ifindex>` (check with `ip -6 addr show dev awdl0` in another
phone shell). `mdns-browse` also prints its query/response/malformed
summary; malformed should be 0.

## 6. Tests run here

`cargo test` (host): mDNS build/parse round trips for PTR/SRV/TXT/AAAA and
queries, legacy/QU answers, AirDrop records decoded by Owly's own parser,
truncated every-prefix and malformed-pointer packets, oversized input and
TXT/label records, wrong-interface scope rejection, and the `/proc/net/if_inet6`
parser. `netif.rs` tests encode the new multicast route, the `oif` rule and
their delete requests. `session.rs` tests a host multicast packet becoming a
group data frame and a received group data frame reaching the host.
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and the
`aarch64-linux-android` release build pass.

## 7. Remaining risks

- Android already runs an mDNS daemon on 5353. The tool uses
  `SO_REUSEPORT` and `SO_BINDTODEVICE`; Linux multicast delivery clones to
  every matching socket, but unicast (QU/legacy) answers can be selected
  onto one reuseport socket, so a Mac's QU answer may go to the daemon. The
  normal mDNS browse path is multicast (QM) and is unaffected.
- The node drops group data from a transmitter that is not yet a valid
  peer; a Mac sends MIFs, so its first response may be lost and is recovered
  by the 5 s browse interval and the advertiser's bursts of three
  announcements every 10 s.
- `mdns-advertise`/`mdns-browse` are separate processes from `mon-session`;
  they need the session's `awdl0` to exist and can only be started once it
  is up. The TAP, multicast rule and route still belong to the session.
- No hardware run yet: all on-air behaviour above is unverified.

## 8. Implementation report

Modified files:

- `crates/awdl-lab/src/mdns.rs` (new): message/record code, the `awdl0`
  socket, `mdns-advertise` and `mdns-browse`.
- `crates/awdl-lab/src/netif.rs`: `oif awdl0` rule and table-100 `ff00::/8`
  route, added with `NLM_F_EXCL` through the ownership assets, deleted by
  `Tap::cleanup`, and swept by `sweep_oif_rules`/`sweep_mroutes` at startup
  and in `netif-cleanup`; tests.
- `crates/awdl-lab/src/args.rs`, `lab.rs`, `main.rs`: the two commands and
  `--airdrop`.
- `crates/awdl-lab/src/session.rs`: multicast path tests.
- `crates/awdl-lab/Cargo.toml`, `Cargo.lock`: `simple-dns` and
  `owly-airdrop` (sans-IO, pinned to the same owly revision).
- `tools/macos/awdl-mdns.c` (new): AWDL DNS-SD client.
- `research/mdns.md` (new): this note.

Gates, all passing:

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                       # 107 + 13 + 11 tests, 0 failed, 1 ignored
sh tools/lab/test-monitor.sh     # all cases passed
sh tools/lab/test-bench.sh       # all cases passed
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=... cargo build --release \
  --target aarch64-linux-android -p awdl-lab
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=... cargo clippy \
  --target aarch64-linux-android -p awdl-lab -- -D warnings
cc -O2 -Wall -Wextra -o /tmp/awdl-mdns tools/macos/awdl-mdns.c
```

The routing "transaction" tests are the netlink request-encoding tests in
`netif.rs` (`netlink_multicast_route_is_scoped_to_the_link_in_our_table`,
`netlink_oif_rule_only_matches_sockets_on_the_link`,
`multicast_delete_requests_carry_the_same_key`); this host is macOS, so
there is no netns to apply them to. The helper was exercised on the
development Mac (register + browse, AWDL interface 13) but not against a
phone.


