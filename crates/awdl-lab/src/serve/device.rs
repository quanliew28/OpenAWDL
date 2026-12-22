//! The privileged device session behind `awdl-lab serve`: Android Wi-Fi off,
//! `con_mode=4` (global monitor), the TAP `awdl0`, and the existing
//! `monitor::session_with_stop` loop.
//!
//! Only the backend runs in the `su` process; the session thread owns the
//! kernel state and the TAP. Every step that changes state is undone on stop,
//! on stdin EOF, on SIGTERM, and on a failed start.

use tokio::sync::mpsc;

/// What a session start produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The monitor channel, in MHz.
    pub freq: u32,
    /// The TAP the app's AirDrop receiver binds on.
    pub ifname: String,
}

/// A platform session. The protocol tests use a fake; the device uses the
/// real one.
pub trait SessionBackend: Send {
    /// Starts a session; `ended` receives its final result if it leaves on
    /// its own (an error or a removal).
    fn start(
        &mut self,
        freq: u32,
        ended: mpsc::UnboundedSender<Result<(), String>>,
    ) -> Result<Started, String>;
    /// Stops the session if it is running, restoring Wi-Fi and `con_mode`.
    fn stop(&mut self) -> Result<(), String>;
    /// Whether a session is active.
    fn running(&self) -> bool;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod real {
    use super::{SessionBackend, Started};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use awdl_nl80211::ops::IFTYPE_MONITOR;
    use tokio::sync::mpsc;

    use crate::monitor::{self, MonOpts};

    /// How long the driver gets to create the monitor interface.
    const MONITOR_WAIT: Duration = Duration::from_secs(20);
    /// Wi-Fi off and `con_mode` changes need the driver to settle.
    const SETTLE: Duration = Duration::from_secs(4);
    /// Keep the session loop running until stopped; the app owns when.
    const RUN_FOR: Duration = Duration::from_secs(365 * 24 * 3600);

    pub struct DeviceSession {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
        running: bool,
        freq: u32,
        /// The TAP name the session creates (also the browse interface).
        ifname: String,
        /// Whether Android Wi-Fi was on before the session (restore it so).
        wifi_was_on: bool,
    }

    impl DeviceSession {
        pub fn new(ifname: String) -> DeviceSession {
            DeviceSession {
                stop: Arc::new(AtomicBool::new(false)),
                handle: None,
                running: false,
                freq: 0,
                ifname,
                wifi_was_on: true,
            }
        }
    }

    impl SessionBackend for DeviceSession {
        fn start(
            &mut self,
            freq: u32,
            ended: mpsc::UnboundedSender<Result<(), String>>,
        ) -> Result<Started, String> {
            if self.running {
                return Err("a session is already running".into());
            }
            // SAFETY: geteuid has no preconditions and no failure mode.
            if unsafe { libc::geteuid() } != 0 {
                return Err("the backend is not root; start it with su -c".into());
            }
            self.wifi_was_on = wifi_state().unwrap_or(true);
            if let Err(e) = bring_up() {
                restore(self.wifi_was_on);
                return Err(e);
            }
            let mut client =
                awdl_nl80211::Client::connect().map_err(|e| format!("nl80211: {e}"))?;
            let country = country_code();
            if let Some(cc) = country.as_deref() {
                if let Err(e) = crate::lab::set_country(&mut client, cc) {
                    eprintln!("serve: set-country {cc}: {e} (continuing)");
                }
            } else {
                eprintln!("serve: no country code; the driver default applies");
            }
            let (ifname, ifindex, mac) = match find_monitor() {
                Ok(found) => found,
                Err(e) => {
                    restore(self.wifi_was_on);
                    return Err(e);
                }
            };
            if let Err(e) = crate::lab::set_channel(&mut client, &ifname, freq) {
                restore(self.wifi_was_on);
                return Err(e);
            }
            if let Err(e) = crate::lab::link_up(&ifname) {
                restore(self.wifi_was_on);
                return Err(e);
            }
            if let Err(e) = crate::lab::require_tx_carrier(&ifname) {
                restore(self.wifi_was_on);
                return Err(e);
            }

            self.stop.store(false, Ordering::Relaxed);
            let stop = Arc::clone(&self.stop);
            let tx = ended;
            let tap_name = self.ifname.clone();
            let thread_tap = tap_name.clone();
            let handle = std::thread::Builder::new()
                .name("awdl-session".into())
                .spawn(move || {
                    let result = monitor::session_with_stop(
                        MonOpts {
                            ifindex,
                            monitor_mac: mac,
                            freq,
                            duration: RUN_FOR,
                            tx_name: Some("awdl-lab".into()),
                            data: true,
                            netif: true,
                            netif_name: thread_tap,
                            defer_timer_tx: false,
                            pace_budget: Some(crate::pacer::DEFAULT_DATA_BUDGET),
                            // The default journal and lock directory, shared
                            // with `netif-cleanup`.
                            state_dir: None,
                            trace_icmp: None,
                            keepalive_ms: None,
                            pace_airtime_us: None,
                            pace_backpressure: true,
                            pace_fair: true,
                            pace_legacy: false,
                            pace_aimd: false,
                            presence_share: false,
                            tx_errors_path: None,
                        },
                        &stop,
                        |line| eprintln!("{line}"),
                    );
                    if let Err(e) = &result {
                        eprintln!("serve: session ended: {e}");
                    }
                    let _ = tx.send(result);
                })
                .map_err(|e| format!("spawn session: {e}"))?;
            self.handle = Some(handle);
            self.running = true;
            self.freq = freq;
            Ok(Started {
                freq,
                ifname: tap_name,
            })
        }

        fn stop(&mut self) -> Result<(), String> {
            if !self.running {
                return Ok(());
            }
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            self.running = false;
            restore(self.wifi_was_on);
            Ok(())
        }

        fn running(&self) -> bool {
            self.running
        }
    }

    impl Drop for DeviceSession {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }

    fn run_quiet(program: &str, args: &[&str]) -> Result<(), String> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("{program} {args:?}: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{program} {args:?}: {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    fn output(program: &str, args: &[&str]) -> Option<String> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    /// Android's country, from Wi-Fi if it answers, then the cellular hint.
    fn country_code() -> Option<String> {
        for (program, args) in [
            ("cmd", &["wifi", "get-country-code"][..]),
            ("getprop", &["gsm.operator.iso-country"][..]),
            ("getprop", &["gsm.sim.operator.iso-country"][..]),
        ] {
            if let Some(text) = output(program, args) {
                let text = text.trim().trim_end_matches(',');
                if let Some(cc) = text.rsplit([':', ',']).next() {
                    let cc = cc.trim().to_ascii_uppercase();
                    if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()) {
                        return Some(cc);
                    }
                }
            }
        }
        None
    }

    /// Whether Android Wi-Fi is currently on, for restoring the prior state.
    fn wifi_state() -> Option<bool> {
        if let Some(value) = output("settings", &["get", "global", "wifi_on"]) {
            match value.trim() {
                "1" => return Some(true),
                "0" => return Some(false),
                _ => {}
            }
        }
        let status = output("cmd", &["wifi", "status"])?;
        if status.contains("disabled") {
            Some(false)
        } else if status.contains("enabled") {
            Some(true)
        } else {
            None
        }
    }

    /// Turns Android Wi-Fi off. `cmd` is the supported interface; `svc` is
    /// the fallback when `cmd` refuses a root caller.
    fn wifi(enabled: bool) -> Result<(), String> {
        let state = if enabled { "enabled" } else { "disabled" };
        match run_quiet("cmd", &["wifi", "set-wifi-enabled", state]) {
            Ok(()) => Ok(()),
            Err(first) => {
                let action = if enabled { "enable" } else { "disable" };
                run_quiet("svc", &["wifi", action]).map_err(|second| format!("{first}; {second}"))
            }
        }
    }

    fn set_con_mode(mode: u8) -> Result<(), String> {
        std::fs::write("/sys/module/wlan/parameters/con_mode", format!("{mode}\n"))
            .map_err(|e| format!("/sys/module/wlan/parameters/con_mode {mode}: {e}"))
    }

    fn bring_up() -> Result<(), String> {
        if country_code().is_none() {
            eprintln!("serve: no country code; continuing with the driver default");
        }
        wifi(false)?;
        std::thread::sleep(SETTLE);
        set_con_mode(4)?;
        std::thread::sleep(SETTLE);
        eprintln!("serve: Wi-Fi off, con_mode 4, waiting for a monitor interface");
        Ok(())
    }

    /// Finds the monitor interface the driver created. The interface is
    /// brought up by the caller after the channel is set.
    fn find_monitor() -> Result<(String, u32, [u8; 6]), String> {
        let deadline = Instant::now() + MONITOR_WAIT;
        loop {
            let mut client =
                awdl_nl80211::Client::connect().map_err(|e| format!("nl80211: {e}"))?;
            if let Ok(interfaces) = crate::lab::interfaces(&mut client) {
                for iface in interfaces {
                    if iface.iftype == Some(IFTYPE_MONITOR) {
                        let mac = iface.mac.ok_or("monitor interface has no MAC")?;
                        return Ok((iface.name, iface.ifindex, mac));
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "no MONITOR interface appeared within {} s of con_mode 4",
                    MONITOR_WAIT.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Undoes the kernel-side state the session owns. Wi-Fi goes back to
    /// the state it had before the session, not blindly on.
    fn restore(wifi_was_on: bool) {
        if let Err(e) = set_con_mode(0) {
            eprintln!("serve: restore con_mode: {e}");
        }
        std::thread::sleep(Duration::from_secs(1));
        if let Err(e) = wifi(wifi_was_on) {
            eprintln!("serve: restore Wi-Fi: {e}");
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use real::DeviceSession;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod stub {
    use super::{SessionBackend, Started};
    use tokio::sync::mpsc;

    /// On the host the protocol runs for its tests; device work is absent.
    pub struct DeviceSession;

    impl DeviceSession {
        pub fn new(_ifname: String) -> DeviceSession {
            DeviceSession
        }
    }

    impl SessionBackend for DeviceSession {
        fn start(
            &mut self,
            _freq: u32,
            _ended: mpsc::UnboundedSender<Result<(), String>>,
        ) -> Result<Started, String> {
            Err("session_start needs Android root and the patched kernel".into())
        }

        fn stop(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn running(&self) -> bool {
            false
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub use stub::DeviceSession;
