# Upstream projects

Revisions reviewed on 2026-12-09. Licences read from the files themselves.

| Project | Revision | Licence | Role for OpenAWDL |
|---|---|---|---|
| [t4t5/owly](https://github.com/t4t5/owly) | `b611c3024924cf9fa20a048dfeaaafd3ce1e39c2` (2026-12-08) | MIT (except `crates/omdrop-owl/omdrop-awdl`: GPL-2.0-only) | **Dependency** for the AWDL protocol (`owly-awdl`, `no_std`, on crates.io) and possibly AirDrop (`owly-airdrop`) |
| [seemoo-lab/owl](https://github.com/seemoo-lab/owl) | `0ee3263f944ea721c355f826aa90d636d012a512` | GPL-3.0-or-later | Reference only; no code copied |
| [seemoo-lab/opendrop](https://github.com/seemoo-lab/opendrop) | `11fe7ba7861093b302bc0637e8cb10adf2d29337` | GPL-3.0-or-later | Reference only; no code copied |
| [leofungwai/oneplus13-mosey-research](https://github.com/leofungwai/oneplus13-mosey-research) | `7832cdc` (2026-09-08) | MIT | OxygenOS 16 Mosey findings |
| [spiral009/aviumui-wlan-tools](https://github.com/spiral009/aviumui-wlan-tools) | `2285277` (2026-05-27) | none | Monitor-mode claims (unverified) |
| [Hipuu/OnePlus13-KernelBuilder](https://github.com/Hipuu/OnePlus13-KernelBuilder) | `dd31d5a` (2026-12-08) | none | Management-TX patch claims (unverified) |
| [FeelLiao/mosey-bada](https://github.com/FeelLiao/mosey-bada) | `718f321` (2026-06-14) | none | Commits proprietary binaries and firmware; not used |
| [thelok1s/mosey-extended](https://github.com/thelok1s/mosey-extended) | `7656696` (2026-06-09) | GPL-2.0 | Commits proprietary binaries; not used |
| [DanielNappa/ring-around-the-mosey](https://github.com/DanielNappa/ring-around-the-mosey) | `33261e4` (2026-02-28) | Apache-2.0 | Pixel 9 watchdog; not relevant |

Repositories without a licence, or that redistribute proprietary binaries,
are cited for their claims only; nothing is taken from them.

## Reuse decision: Owly

OpenAWDL does not reimplement AWDL. `owly-awdl` already provides frames,
TLVs, synchronisation, election, channel sequences, the IPv6 data path and a
peer table, sans-IO, with fuzz targets. Its radio boundary is two traits in
`crates/owly-awdl/src/driver.rs`:

- `Air { recv() -> Received, send(Frame) -> Result<(), Frame> }`
- `Netif { recv, deliver, peer_up, peer_down }`

An OpenAWDL radio backend for Android is an implementation of `Air` (and
`Netif` over TUN). `owly-radio` targets mac80211 drivers on Linux and does not
fit qcacld. The dependency is added when the first `Air` implementation
exists, not before. Owly's channel model (one channel, no hopping) is a known
limitation for interoperability with iPhones that hop.

## Academic references

- M. Stute, D. Kreitschmann, M. Hollick. *One Billion Apples' Secret Sauce:
  Recipe for the Apple Wireless Direct Link Ad hoc Protocol.* MobiCom 2018.
  doi:10.1145/3241539.3241566, arXiv:1808.03156. AW = 16 TU; 16-slot channel
  sequence; social channels 6/44/149; data LLC/SNAP `aa aa 03 00 17 f2 08 00`.
- M. Stute et al. *A Billion Open Interfaces for Eve and Mallory: MitM, DoS,
  and Tracking Attacks on iOS and macOS Through Apple Wireless Direct Link.*
  USENIX Security 2019.
- A. Heinrich et al. *PrivateDrop: Practical Privacy-Preserving
  Authentication for Apple AirDrop.* USENIX Security 2021.
- M. Stute. *Availability by Design.* Dissertation, TU Darmstadt, 2020.

Only the first paper has been read in full for this project.
