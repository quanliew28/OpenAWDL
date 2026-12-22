# AirDrop application protocol (Phase 6)

Status: the protocol code and CLI are in `crates/awdl-airdrop` (Phase 6;
browse/send workflow added in Phase 7). The radio path is unchanged: this is
the application layer that runs over the working `awdl0` IPv6 link. Hardware
results are in the [capability matrix](capability-matrix.md).

## 1. What we reused and why

The AirDrop application layer already exists in Owly as **`owly-airdrop`**
(MIT), in the same repository and at the same commit this repo already pins
for `owly-awdl`:

- <https://github.com/t4t5/owly>, commit
  `b611c3024924cf9fa20a048dfeaaafd3ce1e39c2` (2026-12-08, "Add JSON output
  for desktop integrations (#128)").
- `crates/owly-airdrop`, version 0.5.0, licence MIT
  (`LICENSE` in the repository; package `license.workspace = true`).
- Its `proto` module is sans-IO: binary plists, HTTP/1.1 framing, odc/newc
  CPIO, gzip and DVZip, the `/Discover`, `/Ask` and `/Upload` messages, and
  the extraction rules. Its `driver` module adds tokio + rustls sockets and a
  staging directory. `mdns` is an optional feature and is not used here.
- The wire format is specified normatively in
  <https://github.com/t4t5/owly/blob/b611c30/docs/SPEC.md> (requirement IDs
  such as `SEC-1`, `ASK-3`, `UP-7`, `MDNS-4`).

Reusing it avoids copying GPL code and avoids a second protocol stack. We
wrote our own small receiver driver on top of `owly_airdrop::proto` and
`owly_airdrop::driver::{tls,staging}` because the upstream driver exposes no
upload progress, no per-file SHA-256 and no user cancellation. The protocol
decoding and the archive safety rules are still upstream code.

## 2. OpenDrop (seemoo-lab/opendrop)

Repository: <https://github.com/seemoo-lab/opendrop>. **GPL-3.0** (not copied
into this MIT repo). Last release 0.13.0 (2021-04-29); the application code
was last changed in 2021 (`cbc7ca46`, "Bump version"), and the repository's
last commit is `11fe7ba7861093b302bc0637e8cb10adf2d29337` (2026-08-17,
README only).

### Endpoints and bodies

OpenDrop uses one HTTPS connection for `/Discover`, `/Ask` and `/Upload`
(`opendrop/client.py` `send_POST`), with `Content-Type:
application/octet-stream`, `Connection: keep-alive`, `User-Agent:
AirDrop/1.0`:

- `POST /Discover` body: an empty binary plist, or one with
  `SenderRecordData` if a validation record is configured
  (`client.py`, `send_discover`).
- `POST /Ask` body: `SenderComputerName`, `BundleID
  ("com.apple.finder")`, `SenderModelName`, `SenderID` (12 hex digits),
  `ConvertMediaFormats`, optional `SenderRecordData` and `FileIcon`; then
  either `Files` (each entry has `FileName`, `FileType` UTI,
  `FileBomPath` `./<name>`, `FileIsDirectory`, `ConvertMediaFormats`) or
  `Items` for a URL share (`send_ask`).
- `POST /Upload` body: a gzip-compressed CPIO archive with
  `Content-Type: application/x-cpio`, sent chunked. OpenDrop builds it with
  `libarchive` (`client.py`, `send_upload`; the code has a TODO about
  buffering the whole archive in memory).
- The receiver answers `/Discover` with `ReceiverComputerName`,
  `ReceiverModelName`, `ReceiverMediaCapabilities` (UTF-8 JSON, `{"Version":
  1}` and deliberately no codecs so Apple sends JPEG rather than HEIC) and
  optionally `ReceiverRecordData`; `/Ask` with `ReceiverModelName` and
  `ReceiverComputerName` (`server.py`, `handle_discover`, `handle_ask`).
- `/Upload` checks only `Content-Type: application/x-cpio`, accepts chunked
  encoding, and extracts with `libarchive.extract_entries(..., 0)` into the
  current directory (`server.py`, `handle_upload`). It has no consent, size
  limit or entry-type check. This is one reason not to base a secure
  receiver on it.

OpenDrop's default server port is **8771** (`config.py` `server_port=8771`),
while Apple's `_airdrop._tcp` senders normally use **8770** (Owly's
`owly-cli/src/airdrop.rs` uses `AIRDROP_PORT = 8770` for Apple receivers and
`RECEIVE_PORT = 8771` for its own). With mDNS the SRV record decides; our
receiver defaults to 8770 and takes `--port`.

### TLS and identity

`config.py` generates a self-signed RSA-2048 certificate on first run with
`openssl req -x509 -days 365 -subj /CN=<computer name>`, stored in
`~/.opendrop/keys/{certificate,key}.pem`. The SSL context disables TLS 1.0,
loads Apple's root CA, but sets `verify_mode = ssl.CERT_NONE` ("we accept
self-signed certificates as does Apple"). It does not generate an Apple
identity or validation record; contacts-only needs credentials extracted
from a Mac with `seemoo-lab/airdrop-keychain-extractor`.

On macOS, `HTTPSConnectionAWDL` appends `%<interface>` to an IPv6 host and
sets `SOL_SOCKET` option `0x1104` for `awdl0`; affected builds also need a
recent `libarchive`. See `client.py`, `HTTPSConnectionAWDL`.

### Known limitations with current Apple OSes

- No BLE wake-up. Apple devices start AWDL/AirDrop after a BLE advert, so an
  idle receiver may never appear even in Everyone mode
  (`README.md`, "Current Limitations/TODOs"). Owly has a BLE advert; this
  task deliberately does not (radio/BLE is out of scope).
- No peer authentication, and it accepts any file without a prompt
  (`README.md`; `server.py`).
- One file per transfer (`README.md`).
- Its receiver accepts only `application/x-cpio`. iOS 18 sends
  `application/x-dvzip` (`opendrop-rs/docs/airdrop-protocol.md`; Owly SPEC
  `UP-1b`), and current iPhone `/Discover` and `/Ask` may be chunked
  without `Content-Length`. Stock OpenDrop does not implement DVZip, so
  current iOS-to-OpenDrop uploads are not a reliable reference.
- Issue <https://github.com/seemoo-lab/opendrop/issues/119> (2024-2025)
  records modern iOS/macOS failures; OpenDrop itself is unchanged since
  2021/2024 apart from README edits.
- macOS Sequoia/Tahoe AirDrop bugs are separate; they are not a protocol
  change we can fix from userspace.

## 3. Owly and other implementations

- **Owly** (`t4t5/owly`, MIT): `owly-awdl` (link), `owly-airdrop`
  (application), `owly-radio`, `owlyd`, `owly-cli`. This is what we reuse.
  The latest commit `b611c30` is the same one already pinned by
  `awdl-lab`, so there is no second Owly version in the tree.
- **opendrop-rs / luftlift-rs** (`ayourtch-llm/opendrop-rs`, and the
  `alexfrih/airdropd` packaging): Rust, **GPL-3.0** because it is derived
  from owl/opendrop. It reports receive-from-iOS-18 hardware validation and
  documents the chunked/DVZip quirks; useful reading, not reusable here.
- **AirDrop-for-Everything** (`BenItBuhner/AirDrop-for-Everything`, MIT,
  October 2026, five commits): a synchronous Rust core with similar
  hardening (filename rules, `create_new`, limits, consent). Too young and
  a second stack; not reused.
- **GoOpenDrop** (`bodaay/GoOpenDrop`, GPL-3.0, archived 2026-01-06) and
  **GoDrop** (`Binozo/GoDrop`, GPL-3.0, README says macOS Ventura/iOS 15
  only): not reusable and less current.

## 4. What this branch adds

New crate `crates/awdl-airdrop` (library + binary), depending on
`owly-airdrop` at the pinned revision:

- `src/addr.rs`: IPv6 with `%zone`, interface index lookup
  (`if_nametoindex`), and link-local address discovery for `--iface`.
- `src/receiver.rs`: TLS server on one scoped address. It runs the upstream
  `proto::receiver::Connection` and our staging/atomic-move module, and adds:
  - `/Discover` for Everyone mode (the upstream state machine);
  - an `/Ask` prompt with the sender shown as an *unverified display name*,
    whether a sender record was present (and that it is not verified), file
    names, UTIs and sizes;
  - accept/reject per request, with a 15 s timeout (upstream `ASK-2`);
  - a per-request allow list: an acceptance authorizes exactly the listed
    destinations and sizes, and the upload is tied to that connection's
    accepted `/Ask` (and its `TransferID` when present). Unlisted files are
    refused by the upstream rules; a listed file that arrives larger than its
    declared size is aborted as soon as it exceeds it, and a shorter one is
    aborted at end-of-file;
  - streaming extraction with progress;
  - SHA-256 per extracted file;
  - Ctrl-C/SIGTERM cancellation (watch channel), a bounded `JoinSet` of
    connection tasks, and a bounded shutdown that drops incomplete staging;
  - one shared `storage::Budget` across all transfers: reservations are
    checked and incremented under one lock against the destination's current
    free space (`statvfs`) minus a 64 MiB safety margin, so two concurrent
    uploads cannot claim the same bytes; releases happen on completion or
    failure;
  - `max_upload_body` (compressed body) and uncompressed `max_total` limits,
    entry-count, name/path length checks, and the upstream `SEC-1`/`SEC-2`
    rules: relative paths only, no `..`, no symlinks/hardlinks/devices/FIFOs/
    sockets, no duplicate entries, only entries the `/Ask` listed, and
    rename-on-collision instead of overwrite. Nothing is executed and no
    executable bit is set.
- `src/staging.rs`: our staging directory and final move. The move is an
  atomic no-replace operation: `renameat2(RENAME_NOREPLACE)` on Linux and
  Android, falling back to `linkat` + `unlinkat` (which also fails on an
  existing target) only for regular files when the syscall/filesystem returns
  `ENOSYS`, `EINVAL` or `EOPNOTSUPP`; `renamex_np(RENAME_EXCL)` on macOS. On
  a platform with neither, it refuses. This replaces the upstream driver's
  macOS/Android check-then-rename fallback.
- `src/storage.rs`: the shared budget described above.
- `src/consent.rs`: the consent policy. Production receiving is interactive:
  accepting one prompt authorizes that request's listed files and sizes. The
  only automatic path is `--lab-auto-accept HASH`, a lab-only switch that
  accepts exactly one `/Ask` whose canonical SHA-256 matches. The hash is over
  the transfer id, file names, archive paths, directory flags and sizes (and
  URLs for a link share), never over the sender's unauthenticated display
  name, record or other request text. The CLI prints a warning when armed.
  The old name/file/URL matching `--accept-once-for` is gone.
- `src/sender.rs`: `/Discover`, `/Ask`, `/Upload` of one or more files
  through Owly's sans-IO `proto::sender::Transfer` and its archive builder,
  with progress, per-file SHA-256, Ctrl-C cancellation, a per-phase timeout,
  and gzip or DVZip (default DVZip; `--gzip` forces the legacy CPIO/gzip
  shape).
- `src/main.rs`: the CLI and argument parsing.

TLS: `Identity::load_or_generate` makes a self-signed P-256 certificate on
first use (key mode 0600) in `$XDG_STATE_HOME/awdl-airdrop` or
`~/.local/state/awdl-airdrop`; rustls with ring, TLS 1.2/1.3 only. As Apple
and OpenDrop do, the receiver asks for no client certificate and the sender
checks no chain or hostname; the handshake signature is still verified. No
Apple identity is generated and no contact is impersonated.

## 5. Tests and gates

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$HOME/Library/Android/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android30-clang \
  cargo build --release --target aarch64-linux-android -p awdl-lab
# also builds the new binary for Android:
CC_aarch64_linux_android=$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER \
  cargo build --release --target aarch64-linux-android -p awdl-airdrop
```

`crates/awdl-airdrop/tests/protocol.rs` covers the gzip CPIO round trip,
every unsafe entry (absolute, `..`, embedded `..`, backslash, empty/dot
components, control and bidi characters, symlink, hard link, char/block
device, FIFO, socket, directory with data, unlisted, duplicate), the same
unsafe entries through the stream unpacker, entry and byte limits, filename
collision names, malformed plists (XML, wrong magic, truncated, random bytes,
wrong types, both `Files` and `Items`), malformed HTTP, and that `/Upload`
needs an accepted `/Ask` on the same connection. `tests/loopback.rs` runs a
real TLS transfer on `[::1]`: no file is written before `accept`, a declined
transfer writes nothing, an oversized upload is refused, and the receiver's
SHA-256 matches the sender's. `tests/security.rs` adds adversarial TLS tests:
oversized/malformed HTTP and plists, upload without `/Ask`, upload after a
decline, a file larger than the size the `/Ask` listed, an extra file, a
listed file missing from the archive, a decompression bomb, two uploads with
the same name landing at `same.txt` and `same (1).txt`, two uploads racing one
shared budget (the second gets 503), a destination collision, and cancellation
mid-upload leaving no staging.
`src/storage.rs` and `src/staging.rs` unit tests cover the reservation race,
atomic no-replace moves, symlink targets, executable bits and concurrent
same-name moves.

## 6. Send workflow (Phase 7)

Status: hardware results are in the [capability matrix](capability-matrix.md).

### 6.1 What the sender did before

Phase 6's `awdl-airdrop send` connected to a caller-supplied `--addr` and a
default port 8770, ran `/Discover`, then `/Ask` and `/Upload` of one file
through `owly_airdrop::driver::sender::Sender`. It did not browse, did not
learn the receiver's SRV port or TXT flags, had no per-phase timeout, and
mapped every non-delivery to exit 1.

### 6.2 What Owly's sender driver expects

Audit of `owly-airdrop` at `b611c30`:

- `/Discover`: one TLS connection, `POST /Discover` with an empty binary
  plist; a 200 and a plist with `ReceiverComputerName` (required) and
  optional `ReceiverModelName`/`ReceiverRecordData` (`proto/sender.rs`
  `discover_request`, `parse_discover_response`).
- `/Ask`: `SenderComputerName`, `SenderModelName`, `SenderID` (12 hex),
  `BundleID` `com.apple.finder`, and `Files`/`Items`. `ask_request` always
  sets `sender_record: None`. The driver can present a client certificate
  via `Sender::with_client_identity` (tests only); `Sender::new`, which the
  CLI used, presents none, as OpenDrop does in Everyone mode.
- `/Upload`: the archive is compressed to a temporary file first and sent
  with `Content-Length` (not chunked) and `Content-Type:
  application/x-dvzip` or `application/x-cpio`. DVZip unless the receiver's
  TXT flags have `SupportsPipelining`/`SupportsMixedTypes` but not
  `SupportsDVZip` (`driver/sender.rs` `compressor`, `upload_head`).
- Timeouts are hard-coded (connect/discover 10 s, ask 20 s, write 30 s,
  upload response 60 s), and an unanswered `/Ask` is `Outcome::Declined`.
  Our send loop replaces those timers (§6.3), so the 20 s `/Ask` timer does
  not cut off the Mac's prompt.

### 6.3 What this branch adds

- `crates/awdl-mdns` (new, shared with `awdl-lab`): the `simple-dns` codec,
  the `SO_BINDTODEVICE`/`ff02::fb` socket and a sans-IO PTR -> SRV -> AAAA
  resolver. A receiver is emitted only when all three arrive; the port is
  the SRV port and only a link-local AAAA is accepted. `awdl-lab`'s
  `mdns-advertise` path and `mdns-browse` output are unchanged.
- `awdl-airdrop browse [--iface awdl0] [--seconds N] [--discover]
  [--timeout N]`: lists instance, SRV host, scoped address, port and TXT
  flags; `--discover` adds the receiver's computer name and model.
- `awdl-airdrop send --iface awdl0 (--peer INSTANCE | --peer-name NAME |
  --any | --addr ADDR --port N)
  [--wait-for-peer N] [--timeout N] [--ask-timeout N] [--gzip] FILE...`:
  - `--peer INSTANCE` matches the current mDNS instance label. The Mac
    changes that label on every BLE wake (seen: `74301981c1d8`,
    `fa1b5a324436`, `65aa3c3f7386`) and withdraws the record after some
    minutes, so it is the brittle selector.
  - `--peer-name NAME` is the durable one: it resolves every receiver seen
    during `--wait-for-peer`, asks each `/Discover`, and keeps the ones whose
    `ReceiverComputerName` equals `NAME` exactly and case-sensitively.
  - `--any` succeeds only if exactly one receiver resolves; with more than
    one it lists them and exits 3. `--addr` still requires `--port` (there
    is no assumed 8770).
  - Names are unauthenticated: `/Discover` and `/Ask` names are what the
    receiver says about itself, so `--peer-name`/`--any` choose a sender-side
    target; they are not consent, identity verification or contact matching.
  - `--wait-for-peer N` keeps browsing for the BLE-woken receiver; the BLE
    advertiser is started separately and this tool does not touch it. Every
    receiver seen is resolved and asked `/Discover`, and the chosen target
    is re-resolved again immediately before `/Discover` (for `--peer-name`
    that refresh includes the `/Discover` match), so an earlier browse is
    never trusted for the transfer.
  - one TLS connection for `/Discover`, another for `/Ask` + `/Upload`;
    progress; Ctrl-C; a per-phase `--timeout` (resolve, connect, /Discover,
    upload, upload response) and a separate `--ask-timeout` (default 120 s,
    max 600 s) for the human prompt; SHA-256 per file before `/Ask` and on
    delivery.
  - exit codes: 0 delivered, 2 declined (an explicit HTTP status from the
    receiver), 3 not found/unreachable or ambiguous, 4 protocol, 5
    cancelled, 6 timeout (including waiting for acceptance).
- Option values that are empty or start with `--` are rejected, so an empty
  `$PEER` cannot turn `--peer --wait-for-peer 60` into a peer named
  `--wait-for-peer`.
- The send loop runs Owly's sans-IO `Transfer` itself (as the receiver
  already did), so a silent `/Ask` is a timeout rather than a decline and
  Ctrl-C is prompt.

### 6.4 Tests

`crates/awdl-mdns` covers canned packets: multiple instances, missing
SRV/AAAA, the SRV port, wrong interface scope, malformed packets, duplicate
announcements and a non-link-local AAAA.
`crates/awdl-airdrop/tests/loopback.rs` covers declined -> no upload,
cancellation, timeout, unreachable-receiver text, and 57 B, 1 KiB, 100 KiB,
1 MiB and 10 MiB loopback transfers with matching SHA-256; 100 MiB is
`#[ignore]`. `main.rs` tests the exit-code mapping, the `--ask-timeout`
default (120 s) and cap (600 s), selector exclusivity, `--any` with zero,
one and two receivers, exact case-sensitive `--peer-name` matching, and the
rejection of empty or option-looking option values.

### 6.5 Hardware steps

Preconditions as in §7: phone booted into the patched kernel, `awdl0` up
with its link-local address and the table-100/rule-4900 setup; Mac on the
same fixed channel; Mac AirDrop "Everyone for 10 minutes"; the BLE advertiser's
advertiser started on the phone (separately) so the Mac publishes its
`_airdrop._tcp` record.

```sh
# 1. Browse while the Mac's AirDrop pane is awake. Expect one receiver:
#    instance, awdl-....local, [fe80::...%awdl0]:<SRV port>, flags=0x89.
awdl-airdrop browse --iface awdl0 --seconds 20 --discover

# 2. Send the 57-byte smoke test by the Mac's /Discover name. The port is
#    taken from the SRV record; do not pass 8770. --peer-name survives the
#    instance label changing on every BLE wake; an empty name is rejected.
printf 'hello air\n' > /data/local/tmp/hello.txt
awdl-airdrop send --iface awdl0 --peer-name "MacBook Pro" \
  --wait-for-peer 60 --timeout 30 --ask-timeout 120 /data/local/tmp/hello.txt

# Or, when exactly one receiver is awake (otherwise it lists them and exits 3):
awdl-airdrop send --iface awdl0 --any \
  --wait-for-peer 60 --timeout 30 --ask-timeout 120 /data/local/tmp/hello.txt

# 3. Send larger files in one transfer, then the 10 MiB one.
awdl-airdrop send --iface awdl0 --peer-name "MacBook Pro" \
  --timeout 120 /data/local/tmp/1k.bin /data/local/tmp/100k.bin \
  /data/local/tmp/1m.bin /data/local/tmp/10m.bin
```

Expected Mac prompt: "OpenAWDL would like to send you ...", Accept. On the
phone the sender prints `receiver: "..."`, `accepted; uploading`, progress,
and `delivered: <path> (<n> bytes) sha256 <hex>` per file. A decline is exit
2; a Mac with no listener (BLE not seen) is exit 3, either `receiver ...
not found` or a `/Discover` "receiver unreachable".

Verify on the Mac in `~/Downloads`:

```sh
shasum -a 256 ~/Downloads/hello.txt
# compare with the sender's "sha256:" line for the same file
```

If `browse` sees nothing, confirm the Mac's AirDrop pane is open, the BLE
advertiser is running, the channel matches, and
`awdl-lab mdns-browse --ifname awdl0 --service _airdrop._tcp` shows the
Mac's record. If `send --peer` times out at resolve, the record is not
visible; if `/Discover` is refused, the Mac's AWDL has not opened its TCP
listener yet.

## 7. Runbook (Mac set to "Everyone for 10 minutes")

Preconditions: the phone is booted into the patched kernel and `awdl0` is up
with its link-local address and the table-100/rule-4900 setup from
`awdl-lab mon-session --netif`; the Mac is on the same fixed channel; the
Mac's AirDrop is "Everyone for 10 minutes"; the mDNS responder
advertises `_airdrop._tcp` pointing at the phone's `awdl0` link-local
address and TCP port 8770 (flags should include `SUPPORTS_MIXED_TYPES`
`0x08` and `SUPPORTS_DISCOVER_MAYBE` `0x80`; `0x089` is Owly's default).

Build and push the binary (the ordinary `cargo build --release --target
aarch64-linux-android -p awdl-airdrop` with the NDK clang linker and `CC` as
above), then on the phone:

```sh
# Receive. --iface finds the awdl0 link-local address and its scope index.
awdl-airdrop receive --iface awdl0 --port 8770 \
  --dir /data/local/tmp/airdrop-in --name OpenAWDL

# Or, if another process owns mDNS, the same command with an explicit
# address: --addr fe80::...%awdl0 --port 8770
```

On the Mac: open Finder -> AirDrop, wait for "OpenAWDL" in the share sheet,
choose a small file, send it. On the phone you should see `discovered by
...`, then `unverified display name "..."` with the file and its size, the
`sender record: present/absent; not verified` line, and `accept? [y/N]`.
Press `y`; the log prints progress, `sha256 <hex>  <name>`, and the saved
path. Anything other than `y` (or 15 s of silence) declines. `--once` exits
after one transfer and returns 0 only if it completed; a decline or failure
returns nonzero.

Lab-only non-interactive test (never for a real receiver): the receiver
prints the canonical `/Ask` hash over the full file list and sizes. Run it
once interactively, copy that hash, then:

```sh
awdl-airdrop receive --iface awdl0 --port 8770 \
  --dir /data/local/tmp/airdrop-in --lab-auto-accept 7616f53a...
```

There is no way to auto-accept by sender name, file name or request text.
The switch prints a warning and accepts exactly that one request.

Sending from the phone to the Mac. With mDNS, prefer the Mac's `/Discover`
name (the instance label changes on every BLE wake; see §6.5):

```sh
awdl-airdrop browse --iface awdl0 --seconds 20 --discover
awdl-airdrop send --iface awdl0 --peer-name "MacBook Pro" --timeout 60 \
  /data/local/tmp/hello.txt
# or, when exactly one receiver is awake: --any
```

Without mDNS, use the Mac's `awdl0` link-local address from `ifconfig
awdl0` and the receiver's port explicitly:

```sh
awdl-airdrop send --iface awdl0 --to fe80::... --port 8770 \
  /data/local/tmp/hello.txt
# or: --addr fe80::...%awdl0 --port 8770
```

The sender prints each file's SHA-256 before `/Ask`, the receiver name and
model from `/Discover`, upload progress, and `delivered: <path> (<n> bytes)
sha256 <hex>` per file. `--timeout` bounds each phase except the prompt;
`--ask-timeout` (default 120 s, max 600 s) bounds the wait for the Mac user
to accept. An explicit decline is exit 2; a prompt that times out is exit 6.
Ctrl-C exits 5.

### What to expect if macOS rejects the unsigned sender record

We send no `SenderRecordData` and no client certificate. This is what
OpenDrop does in Everyone mode. A Mac in **Everyone** mode should still list
us and accept; an unsigned record is not required. If the Mac is in
**Contacts Only**, it will not offer us (or may answer `/Discover` with no
`ReceiverComputerName` and `/Ask` with 401); there is no supported bypass
and this tool will not impersonate a contact. A 401 may also be our own
decline. If the Mac never answers `/Discover`, first open the AirDrop pane
so its AWDL is awake and check the `_airdrop._tcp` record/port; a Mac
with the pane closed and no BLE advert is the expected failure, not a
protocol error. Sequoia/Tahoe AirDrop bugs are environmental; retest with a
small file and both devices awake.

## 7. Receiver security hardening (Phase 7)

The protocol core is still Owly at `b611c30`; these are the gaps found there
and what this crate does about them. Upstream is unmodified (it is a cargo git
dependency).

### 7.1 Consent and request binding

- The old `--accept-once-for` matched unauthenticated sender names, file names,
  URLs and request text. It is removed. `--lab-auto-accept HASH` is lab-only,
  prints a warning, and matches one canonical SHA-256 over the transfer id, the
  full file list, archive paths, directory flags and sizes (and URLs for a link
  share); sender display fields and `SenderRecordData` are not in the hash.
  Production receiving always prompts.
- Upstream already binds `/Upload` to `slots.ask` on the same `Connection`
  (`owly-airdrop/src/proto/receiver.rs:558`) and checks the `TransferID`
  header when the `/Ask` carried one (`:577`); it also refuses a second
  `/Upload` (`:562`). Our tests exercise cross-connection, no-`/Ask` and
  post-decline uploads.
- Gap: upstream's `Allowed` carries only path and directory flag
  (`proto/archive/extract.rs:184`), so an accepted 4-byte file could be
  uploaded as 4 GiB. This crate builds an exact map from the accepted `/Ask`
  (`receiver.rs` `Accepted`) and aborts a file as soon as it writes more than
  its declared size, or at end-of-file if it is shorter; an archive that omits
  a listed regular file is refused before the move. A listed directory or an
  unknown size cannot be size-bound; such a transfer reserves the whole budget
  and is still bounded by `extract.max_total` and the entry limits.
- The prompt shows `unverified display name`, whether a sender record was
  present, and that Everyone mode does not verify it.

### 7.2 Storage budget

`storage.rs` owns one `Budget` per receiver. A reservation is checked and
incremented under one mutex against both the configured aggregate cap and the
destination's current `statvfs` free bytes minus `SAFETY_MARGIN` (64 MiB), so
two concurrent uploads cannot both claim the same free space. Tiny transfers
reserve their declared total plus one 64 KiB decompression block of slack;
unknown-size/directory transfers reserve the whole budget (serialising those).
The `Reservation` releases on completion or failure. The compressed
`/Upload` body is bounded by `max_upload_body` (set to the same effective
budget in the CLI); the decompressed stream is bounded by upstream
`extract.max_total` plus a header allowance (`proto/archive/mod.rs:94` and
`:155`). Entry count is upstream `max_entries` plus the `/Ask` list check;
names/paths are limited to 255 bytes per component and 1024 bytes total by
upstream `extract.rs:18` and re-checked in `staging.rs`/`receiver.rs`.

### 7.3 Filesystem safety and the final move

Upstream refuses traversal/absolute/backslash/control/bidi paths, symlinks,
hard links, devices, FIFOs, sockets, directory entries with data, unlisted
entries and duplicates (`proto/archive/extract.rs:212` onward), and caps
decompressed output (`proto/archive/mod.rs:155`). We keep those rules and
re-check the path length again.

The gap is the final move. Upstream `driver/staging.rs:133` enables
`renameat2(RENAME_NOREPLACE)` only for `cfg(target_os = "linux")`; Android's
`target_os` is `android`, and macOS uses the same branch, so both fall through
to `symlink_metadata` + `rename` (`:141-147`), which is a check-then-rename
race. Our `staging.rs` replaces only that move:

- Linux and Android: `libc::renameat2(..., RENAME_NOREPLACE)`; on `ENOSYS`,
  `EINVAL` or `EOPNOTSUPP`, a regular file falls back to `linkat` + `unlinkat`
  (hard-link creation itself fails with `EEXIST` on an existing target; a
  directory refuses because it cannot be hard-linked).
- macOS: `libc::renamex_np(..., RENAME_EXCL)`.
- Any other platform: refuse with `Unsupported`, never a check-then-rename.

Collisions still get the upstream-style `name (n)` suffix, and a partial
multi-item move is rolled back best-effort. Staging is a fresh
`tempfile::TempDir` inside the destination; files are created with
`create_new` and mode 0644. Dropping staging removes it, so cancellation or
failure leaves no partial file; no executable bit is ever set and nothing is
executed.

### 7.4 Connection lifecycle and protocol limits

Every connection is a task in a `JoinSet`; a semaphore caps concurrency at
`max_connections`. On SIGINT/SIGTERM, `--once` completion or the frontend
dropping the event receiver, `run_until` stops accepting, drops the listener,
signals tasks, waits `SHUTDOWN_DEADLINE` (5 s), aborts stragglers and returns
a `RunSummary`. The CLI waits for that summary, drains the bounded event
channel so tasks cannot block on a full queue, and exits 130/143 for
SIGINT/SIGTERM or 1 for `--once` without a completed transfer. `--once`
returns 0 only after a `Received` event.

HTTP/plist limits remain upstream: head 16 KiB and 64 headers
(`proto/http.rs:194`, `:229`), one framing header and strict chunk sizes
(`:263`, `:500`), body `max_upload_body` (`:335`), chunk-line 1 KiB and
trailer bounded by the head limit (`:299`, `:435`), plist size/depth limits
(`proto/plist.rs`), and the buffered-input cap while a prompt is up
(`proto/receiver.rs:332`). Timeouts: TLS handshake 10 s, `/Ask` 15 s (ASK-2),
body drain 2 s, idle 60 s, and an upload rate floor of 32 KiB per 30 s. The
event channel is bounded (64); connection tasks never accumulate an unbounded
queue.

### 7.5 TLS limits in Everyone mode

TLS is unchanged from Phase 6: TLS 1.2/1.3 only, self-signed P-256 receiver
certificate, no client certificate required or verified, and no server
hostname/chain check (`driver/tls.rs:1`). Handshake signatures are verified,
so a peer must hold the key for the certificate it shows, but in Everyone mode
that certificate is not tied to a person: the sender's display name, model
and `SenderRecordData` are unauthenticated. This crate treats them as display
data only. Per-connection binding stops cross-connection and replayed
`/Upload`s, but it cannot stop an attacker who opens their own connection and
asks for consent. Only the interactive user (or the lab hash switch) decides.

### 7.6 Hardware re-validation (needs the phone and a Mac)

Preconditions are the same as §6: the phone is on the patched kernel with
`awdl0` up and the Phase 6 table-100/rule-4900 setup; the Mac is on the same
channel in "Everyone for 10 minutes"; mDNS advertises `_airdrop._tcp` at the
phone's `awdl0` link-local address and port 8770. Build and push the Phase 7
binary first:

```sh
B=$HOME/Library/Android/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/darwin-x86_64/bin
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$B/aarch64-linux-android30-clang \
CC_aarch64_linux_android=$B/aarch64-linux-android30-clang \
AR_aarch64_linux_android=$B/llvm-ar \
  cargo build --release --target aarch64-linux-android -p awdl-airdrop
adb push target/aarch64-linux-android/release/awdl-airdrop /data/local/tmp/
adb shell chmod 755 /data/local/tmp/awdl-airdrop
adb shell rm -rf /data/local/tmp/airdrop-in
```

1. **Mac Finder -> Android, explicit accept (must succeed).** On the phone
   (a TTY is required for the prompt):

   ```sh
   adb shell -t /data/local/tmp/awdl-airdrop receive --iface awdl0 --port 8770 \
     --dir /data/local/tmp/airdrop-in --name OpenAWDL --once
   ```

   Send one small file from Finder -> AirDrop. Expect `discovered by ...`,
   then `unverified display name "..."`, `sender record: present` or
   `absent; not verified; Everyone mode accepts any sender`, the file and its
   size, and `accept? [y/N]`. Type `y`. Expect progress, `sha256 <hex>
   <name>`, the saved path, `stopped: 1 completed, 0 failed`, and `echo $?`
   = 0. On the host, `shasum -a 256` of the Mac file must equal the printed
   SHA-256 and the phone-side file.

2. **One decline (must write nothing and exit nonzero).** Repeat with another
   file and type `n` (or wait 15 s). Expect no progress and no saved path;
   `stopped: 0 completed, 0 failed`; `echo $?` = 1 (a `--once` decline is not
   success). Check `adb shell ls -A /data/local/tmp/airdrop-in` is empty.

3. **One cancel mid-upload (must leave no staging).** Send a larger file
   (tens of MiB so the upload lasts) without `--once`:

   ```sh
   adb shell -t /data/local/tmp/awdl-airdrop receive --iface awdl0 --port 8770 \
     --dir /data/local/tmp/airdrop-in --name OpenAWDL
   ```

   Accept, wait until the progress line moves past a few MiB, then Ctrl-C in
   the adb shell. Expect `cancelling`, `stopped: ...`, and exit status 130.
   Check:

   ```sh
   adb shell 'find /data/local/tmp/airdrop-in -name ".awdl-staging-*" -print'
   adb shell 'ls -A /data/local/tmp/airdrop-in'
   ```

   Both must show no staging directory and no partial destination file.

Optional checks: send the same file again to confirm the second copy is
`saved` as `name (1).ext` with the original untouched; run with
`--max-bytes 1M` and send a larger file to confirm the upload is refused and
no file is left. The lab-only hash switch can be checked without a TTY by
copying the `/Ask sha256` line from an interactive run into
`--lab-auto-accept`; a mismatch must decline.

## 8. Remaining risks

- No hardware run yet. The application flow is validated only on loopback;
  the first real transfer should be a small text file.
- No BLE in this crate: wake-up is not implemented. mDNS browsing is in
  `awdl-mdns`; without a receiver's `_airdrop._tcp` record only an explicit
  `--addr --port` send works.
- Apple may change `/Ask` fields or require a record for some UI paths;
  iOS 18's chunked bodies and DVZip are handled by Owly, but this is not
  independently hardware-tested here.
- The Phase 6 bulk-TCP observation (`busy`/`no_ack` during 2 MB transfers)
  may show up as slow or stalled large uploads; our receiver rate-limits
  trickle uploads and has an idle timeout, but it cannot fix the radio.
- The final move is atomic no-replace on Linux, Android and macOS (see 7.3);
  if a platform/filesystem offers no supported primitive the receiver refuses
  the move rather than claim safety. Collision suffixes are chosen under the
  same atomic loop.
- Everyone mode is unauthenticated. The `unverified display name` and sender
  record are not proof of identity, and the TLS certificate is self-signed and
  not checked. Use Contacts Only on the Mac if identity matters; this tool does
  not impersonate a contact.
- macOS may require a socket bound to `awdl0` for TCP; our scoped bind sets
  `sin6_scope_id`, which is enough on Android/Linux. If the tool is run on
  macOS itself and TCP is refused, that platform may additionally need
  `IPV6_BOUND_IF`; this is not implemented.
