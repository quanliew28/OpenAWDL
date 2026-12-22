//! Opt-in, reversible nl80211 experiments for AWDL feasibility research.
//!
//! Unlike `awdl-probe`, this tool changes device state: it creates and
//! deletes an ADHOC interface, joins an IBSS and transmits AWDL action
//! frames. Run it only on a device whose owner approved active tests, and
//! always finish with `teardown`.

mod args;
// Sample windows and the held-frame queue: used by the live session on
// Linux/Android, but compiled here so their unit tests run anywhere.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod bound;
mod clock;
mod describe;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod lab;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod mdns;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod metric;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod monitor;
// The `awdl0` TAP link and its routing; its pure framing and netlink
// encoding are compiled here too so their tests run on any host.
mod netif;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod pacer;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod pcap;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod session;
// The app backend's protocol and lifecycle run on any Unix host so their
// tests do; the device session inside is Linux/Android only.
#[cfg(unix)]
mod serve;
#[cfg(unix)]
mod tcpbench;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod timing;
// The ICMPv6 trace hooks run in the session on every host; off by default.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod trace;

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let command = match args::parse(&argv) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}\n\n{}", args::USAGE);
            std::process::exit(2);
        }
    };
    if let args::Command::Pcap { file, examples } = &command {
        match std::fs::read(file)
            .map_err(|e| format!("{file}: {e}"))
            .and_then(|b| pcap::parse(&b))
        {
            Ok(frames) => {
                pcap::summarise(&frames, *examples);
                match timing::analyse(&frames) {
                    Ok(lines) => lines.iter().for_each(|l| println!("timing: {l}")),
                    Err(e) => println!("timing: {e}"),
                }
                return;
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
    // The Android backend owns its own runtime and talks only on the pipes.
    if let args::Command::Serve { root, ifname } = &command {
        #[cfg(unix)]
        {
            if let Err(e) = serve::run(std::path::Path::new(root), ifname) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(unix))]
        {
            let _ = (root, ifname);
            eprintln!("serve runs only on Unix hosts");
            std::process::exit(1);
        }
    }
    // tcp-bench runs on the host too; it needs no nl80211.
    if let args::Command::TcpBench(bench) = &command {
        #[cfg(unix)]
        {
            if let Err(e) = tcpbench::run(bench) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(unix))]
        {
            let _ = bench;
            eprintln!("tcp-bench runs only on Unix hosts");
            std::process::exit(1);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = lab::run(command) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = command;
        eprintln!("awdl-lab runs only on Linux and Android (nl80211)");
        std::process::exit(1);
    }
}
