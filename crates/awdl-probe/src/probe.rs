//! Read-only collectors. Each sends fixed `sh` scripts that only read state.

use crate::model::{Assessment, Capability, Evidence, Observation, Outcome, Status};
use crate::sanitize::redact_macs;
use crate::shell::{Output, Shell};

/// Groups of observations, selectable from the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// Build, kernel, boot state and privilege.
    Device,
    /// Network interfaces, wiphys and diagnostic utilities.
    Interfaces,
    /// Kernel modules, module parameters and driver command strings.
    Driver,
    /// Firmware and driver configuration files.
    Firmware,
    /// Android features, Binder services and the Mosey stack.
    Android,
}

impl Section {
    /// Every section, in report order.
    pub const ALL: [Section; 5] = [
        Self::Device,
        Self::Interfaces,
        Self::Driver,
        Self::Firmware,
        Self::Android,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Interfaces => "interfaces",
            Self::Driver => "driver",
            Self::Firmware => "firmware",
            Self::Android => "android",
        }
    }
}

/// Collects the observations of `section`.
pub fn collect(shell: &dyn Shell, section: Section) -> Vec<Observation> {
    let mut c = Collector {
        shell,
        section: section.name(),
        out: Vec::new(),
    };
    match section {
        Section::Device => c.device(),
        Section::Interfaces => c.interfaces(),
        Section::Driver => c.driver(),
        Section::Firmware => c.firmware(),
        Section::Android => c.android(),
    }
    for o in &mut c.out {
        if let Outcome::Value(v) | Outcome::Failed(v) = &mut o.outcome {
            *v = redact_macs(v);
        }
    }
    c.out
}

/// Build properties that identify the software and hardware, never the unit
/// or its owner (no serial numbers, IMEI, accounts or network names).
const PROPERTIES: &[&str] = &[
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.product.device",
    "ro.soc.manufacturer",
    "ro.soc.model",
    "ro.board.platform",
    "ro.product.cpu.abi",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.display.id",
    "ro.build.version.oplusrom.display",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.vendor.build.fingerprint",
    "ro.build.type",
    "ro.debuggable",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.boot.vbmeta.device_state",
];

/// Module-name fragments that mark a WLAN-related kernel module.
const WLAN_MODULE_HINTS: &[&str] = &["qca_cld", "cnss", "wlan", "cfg80211", "mac80211"];

/// Module parameters whose values are reported; others report readability only.
const REPORTED_PARAMS: &[&str] = &["con_mode", "con_mode_ftm", "con_mode_epping", "fwpath"];

/// qcacld INI keys that bear on AWDL feasibility.
const INI_KEYS: &[&str] = &[
    "monitor_mode_concurrency",
    "local_packet_capture",
    "gNumVdevs",
    "gEnableNanSupport",
    "genable_nan_datapath",
    "gTDLSExternalControl",
    "gEnableTDLSOffChannel",
    "dp_direct_link_enable",
    "gEnablePacketLog",
];

/// Where qcacld configuration may live; globs are expanded on the target.
const INI_PATHS: &str = "/vendor/etc/wifi/WCNSS_qcom_cfg.ini /vendor/etc/wifi/*/WCNSS_qcom_cfg.ini \
                         /odm/vendor/etc/wifi/WCNSS_qcom_cfg.ini /odm/etc/wifi/WCNSS_qcom_cfg.ini \
                         /vendor/firmware/wlan/qca_cld/WCNSS_qcom_cfg.ini";

/// Strings searched for in driver and daemon binaries. `P2P_DEV_ADDR` is a
/// stock qcacld private command and serves as the positive control.
pub const DRIVER_MARKERS: &[&str] = &[
    "P2P_DEV_ADDR",
    "ART_SET_CHAN",
    "ART_BSSID",
    "ART_GET_IF_ADDR",
    "ART_TX_RATE",
    "wonder",
    "awdl",
];

const MOSEY_FFI: &str = "/system_ext/lib64/libmosey_daemon_ffi.so";

const FEATURES: &[&str] = &[
    "android.hardware.wifi",
    "android.hardware.wifi.direct",
    "android.hardware.wifi.aware",
    "android.hardware.wifi.rtt",
    "android.hardware.wifi.passpoint",
];

const SERVICES: &[&str] = &[
    "wifi",
    "wifip2p",
    "wifiaware",
    "wifirtt",
    "nearby",
    "com.google.android.moseyservice.IMoseyService/default",
];

const MOSEY_FILES: &[&str] = &[
    "/system_ext/etc/init/mosey.rc",
    "/system_ext/etc/vintf/manifest/manifest_mosey.xml",
    MOSEY_FFI,
    "/system_ext/priv-app/MoseyApp",
];

const UTILITIES: &[&str] = &["iw", "iwpriv", "tcpdump", "ip", "pm", "service", "getprop"];

struct Collector<'a> {
    shell: &'a dyn Shell,
    section: &'static str,
    out: Vec<Observation>,
}

impl Collector<'_> {
    fn push(&mut self, key: impl Into<String>, outcome: Outcome, source: impl Into<String>) {
        self.out.push(Observation {
            section: self.section,
            key: key.into(),
            outcome,
            source: source.into(),
        });
    }

    /// Runs `script`; on transport failure records it under `key` and returns `None`.
    fn run(&mut self, key: &str, script: &str) -> Option<Output> {
        match self.shell.run(script) {
            Ok(out) => Some(out),
            Err(e) => {
                self.push(key, Outcome::Failed(format!("transport: {e}")), script);
                None
            }
        }
    }

    /// Runs a script that prints one value; empty output means absent.
    fn single(&mut self, key: &str, script: &str) {
        if let Some(out) = self.run(key, script) {
            let outcome = classify(&out);
            self.push(key, outcome, script);
        }
    }

    /// Runs a script printing `name=value` lines and records each listed name.
    fn pairs(&mut self, prefix: &str, names: &[&str], script: &str, source: &str) {
        let Some(out) = self.run(prefix, script) else {
            return;
        };
        if let Some(fail) = failure(&out) {
            self.push(prefix, fail, source);
            return;
        }
        for name in names {
            let value = out
                .stdout
                .lines()
                .find_map(|l| l.strip_prefix(*name)?.strip_prefix('='))
                .map(str::trim)
                .unwrap_or_default();
            let outcome = if value.is_empty() {
                Outcome::Absent
            } else {
                Outcome::Value(value.to_owned())
            };
            self.push(
                format!("{prefix}{name}"),
                outcome,
                source.replace("{}", name),
            );
        }
    }

    fn device(&mut self) {
        let script = format!(
            "for p in {}; do echo \"$p=$(getprop $p)\"; done",
            PROPERTIES.join(" ")
        );
        self.pairs("prop:", PROPERTIES, &script, "getprop {}");
        self.single("kernel_release", "uname -r");
        self.single("uid", "id -u");
        self.single("su_binary", "command -v su || true");
    }

    fn interfaces(&mut self) {
        let script = "for i in /sys/class/net/*; do \
                      if [ -e \"$i/phy80211\" ] || [ -d \"$i/wireless\" ]; then \
                      d=$(readlink \"$i/device/driver\" 2>/dev/null); echo \"${i##*/} ${d##*/}\"; fi; done";
        if let Some(out) = self.run("wireless_netdevs", script) {
            let outcome = match failure(&out) {
                Some(f) => f,
                None => {
                    let list: Vec<String> = out
                        .stdout
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| match l.split_once(' ') {
                            Some((name, drv)) if !drv.is_empty() => {
                                format!("{name} (driver {drv})")
                            }
                            _ => l.trim().to_owned(),
                        })
                        .collect();
                    if list.is_empty() {
                        Outcome::Absent
                    } else {
                        Outcome::Value(list.join(", "))
                    }
                }
            };
            self.push(
                "wireless_netdevs",
                outcome,
                "sysfs: /sys/class/net/*/{phy80211,wireless,device/driver}",
            );
        }
        self.single("wiphys", "ls /sys/class/ieee80211 | tr '\\n' ' '");
        for util in UTILITIES {
            let script = format!("command -v {util} || true");
            if let Some(out) = self.run(util, &script) {
                let outcome = match out.stdout.trim() {
                    "" => Outcome::UtilityUnavailable,
                    path => Outcome::Value(path.to_owned()),
                };
                self.push(format!("utility:{util}"), outcome, script);
            }
        }
    }

    fn driver(&mut self) {
        let Some(out) = self.run("wlan_modules", "cat /proc/modules") else {
            return;
        };
        let modules: Vec<&str> = out
            .stdout
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter(|m| WLAN_MODULE_HINTS.iter().any(|h| m.contains(h)))
            .collect();
        let outcome = match failure(&out) {
            Some(f) => f,
            None if modules.is_empty() => Outcome::Absent,
            None => Outcome::Value(modules.join(", ")),
        };
        self.push("wlan_modules", outcome, "/proc/modules");

        let Some(host) = modules
            .iter()
            .find(|m| m.starts_with("qca_cld"))
            .map(|m| m.to_string())
        else {
            // Older qcacld builds are linked into the kernel as `wlan`.
            let script = "[ -d /sys/module/wlan/parameters ] && echo built-in";
            if let Some(out) = self.run("wlan_builtin", script)
                && out.stdout.contains("built-in")
            {
                self.push(
                    "wlan_driver",
                    Outcome::Value("qcacld built into the kernel as `wlan`".into()),
                    script,
                );
                self.module_params("wlan");
            }
            return;
        };
        self.module_params(&host);
        self.binary_markers(
            "driver_string:",
            &format!(
                "for d in /vendor_dlkm/lib/modules /vendor/lib/modules /odm/lib/modules; do \
                 [ -e \"$d/{host}.ko\" ] && echo \"$d/{host}.ko\" && break; done"
            ),
        );
    }

    fn module_params(&mut self, module: &str) {
        let script = format!(
            "for f in /sys/module/{module}/parameters/*; do \
             if v=$(cat \"$f\" 2>&1); then echo \"${{f##*/}}=ok:$v\"; else echo \"${{f##*/}}=err:$v\"; fi; done"
        );
        let Some(out) = self.run("module_params", &script) else {
            return;
        };
        for line in out.stdout.lines() {
            let Some((name, rest)) = line.split_once('=') else {
                continue;
            };
            let outcome = match rest.split_once(':') {
                Some(("ok", v)) if REPORTED_PARAMS.contains(&name) => {
                    Outcome::Value(v.trim().to_owned())
                }
                Some(("ok", _)) => Outcome::Value("<readable, value not collected>".into()),
                _ if rest.contains("Permission denied") => Outcome::PermissionDenied,
                _ => Outcome::Failed(rest.to_owned()),
            };
            self.push(
                format!("module_param:{name}"),
                outcome,
                format!("cat /sys/module/{module}/parameters/{name}"),
            );
        }
    }

    /// Counts marker strings in the binary whose path `locate` prints.
    fn binary_markers(&mut self, prefix: &str, locate: &str) {
        let Some(out) = self.run(prefix, locate) else {
            return;
        };
        let path = out.stdout.trim().to_owned();
        if path.is_empty() {
            self.push(format!("{prefix}path"), Outcome::Absent, locate);
            return;
        }
        self.push(
            format!("{prefix}path"),
            Outcome::Value(path.clone()),
            locate,
        );
        for marker in DRIVER_MARKERS {
            // `grep -c` prints the count even when it is zero (and exits 1).
            let script = format!("grep -c -a -i -e '{marker}' '{path}'");
            if let Some(out) = self.run(marker, &script) {
                let outcome = match out.stdout.trim().parse::<u64>() {
                    Ok(n) => Outcome::Value(n.to_string()),
                    Err(_) => failure(&out)
                        .unwrap_or_else(|| Outcome::Failed(out.stderr.trim().to_owned())),
                };
                self.push(format!("{prefix}{marker}"), outcome, script);
            }
        }
    }

    fn firmware(&mut self) {
        let list = format!("ls {INI_PATHS} 2>/dev/null");
        let Some(out) = self.run("ini_files", &list) else {
            return;
        };
        let files: Vec<String> = out.stdout.split_whitespace().map(str::to_owned).collect();
        self.push(
            "ini_files",
            if files.is_empty() {
                Outcome::Absent
            } else {
                Outcome::Value(files.join(" "))
            },
            list,
        );
        for file in &files {
            let script = format!("cat '{file}'");
            let Some(out) = self.run(file, &script) else {
                continue;
            };
            if let Some(fail) = failure(&out) {
                self.push(format!("ini:{file}"), fail, script);
                continue;
            }
            let values = parse_ini(&out.stdout);
            for key in INI_KEYS {
                let outcome = values
                    .iter()
                    .find(|(k, _)| k == key)
                    .map_or(Outcome::Absent, |(_, v)| Outcome::Value(v.clone()));
                self.push(format!("ini:{file}:{key}"), outcome, script.clone());
            }
        }
        self.single(
            "board_data_dirs",
            "ls -d /odm/etc/wifi/*/ /vendor/etc/wifi/*/ 2>/dev/null | tr '\\n' ' '",
        );
        self.single("bdf_bin_version", "cat /odm/etc/wifi/bin_version");
        self.single("firmware_dir", "ls /vendor/firmware/wlan");
    }

    fn android(&mut self) {
        if let Some(out) = self.run("features", "pm list features") {
            match failure(&out) {
                Some(f) => self.push("features", f, "pm list features"),
                None => {
                    for f in FEATURES {
                        let declared = out
                            .stdout
                            .lines()
                            .any(|l| l.trim() == format!("feature:{f}"));
                        let outcome = if declared {
                            Outcome::Value("declared".into())
                        } else {
                            Outcome::Absent
                        };
                        self.push(format!("feature:{f}"), outcome, "pm list features");
                    }
                }
            }
        }
        for svc in SERVICES {
            let script = format!("service check {svc}");
            if let Some(out) = self.run(svc, &script) {
                let outcome = match failure(&out) {
                    Some(f) => f,
                    None if out.stdout.contains("not found") => Outcome::Absent,
                    None if out.stdout.contains("found") => Outcome::Value("registered".into()),
                    None => Outcome::Failed(out.stdout.trim().to_owned()),
                };
                self.push(format!("service:{svc}"), outcome, script);
            }
        }
        self.mosey();
    }

    fn mosey(&mut self) {
        const PKG: &str = "com.google.android.mosey";
        let script = format!("pm list packages -e {PKG}; echo --; pm list packages -d {PKG}");
        if let Some(out) = self.run("mosey_package", &script) {
            let line = format!("package:{PKG}");
            let (enabled, disabled) = out.stdout.split_once("--").unwrap_or_default();
            let outcome = match failure(&out) {
                Some(f) => f,
                None if enabled.lines().any(|l| l.trim() == line) => {
                    Outcome::Value("installed, enabled".into())
                }
                None if disabled.lines().any(|l| l.trim() == line) => {
                    Outcome::Value("installed, disabled".into())
                }
                None => Outcome::Absent,
            };
            self.push("mosey:package", outcome, script);
        }
        self.single(
            "mosey:version",
            // awk reads all input: an early-exiting reader makes dumpsys fail with EPIPE.
            &format!("dumpsys package {PKG} | awk -F= '/versionName=/ {{ if (!v) v = $2 }} END {{ print v }}'"),
        );
        for file in MOSEY_FILES {
            let script = format!("[ -e '{file}' ] && echo present");
            if let Some(out) = self.run(file, &script) {
                let outcome = if out.stdout.contains("present") {
                    Outcome::Value("present".into())
                } else {
                    Outcome::Absent
                };
                self.push(format!("mosey:file:{file}"), outcome, script);
            }
        }
        // The daemon binary is listable but not stat-able from the shell domain.
        let script = "ls /system_ext/bin | grep -x mosey_server";
        if let Some(out) = self.run("mosey_server", script) {
            let outcome = match out.stdout.trim() {
                "mosey_server" => Outcome::Value("listed in /system_ext/bin".into()),
                _ => failure(&out).unwrap_or(Outcome::Absent),
            };
            self.push("mosey:file:/system_ext/bin/mosey_server", outcome, script);
        }
        self.single("mosey:init_service_state", "getprop init.svc.mosey_server");
        self.binary_markers(
            "mosey_ffi_string:",
            &format!("[ -r '{MOSEY_FFI}' ] && echo '{MOSEY_FFI}'"),
        );
    }
}

/// Outcome of a single-value command.
fn classify(out: &Output) -> Outcome {
    if let Some(f) = failure(out) {
        return f;
    }
    match out.stdout.trim() {
        "" => Outcome::Absent,
        v => Outcome::Value(v.to_owned()),
    }
}

/// A failure outcome if `out` indicates one, judged from stderr.
fn failure(out: &Output) -> Option<Outcome> {
    let err = out.stderr.trim();
    if err.is_empty() {
        return None;
    }
    Some(
        if err.contains("Permission denied") || err.contains("Operation not permitted") {
            Outcome::PermissionDenied
        } else if err.contains("not found")
            && (err.contains("inaccessible or not found") || err.contains(": not found"))
        {
            Outcome::UtilityUnavailable
        } else if err.contains("No such file or directory") {
            Outcome::Absent
        } else {
            Outcome::Failed(err.lines().next().unwrap_or(err).to_owned())
        },
    )
}

/// `key=value` pairs of a qcacld INI file; later assignments win, as in the driver.
fn parse_ini(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line == "END" {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim().to_owned(), v.trim().to_owned());
        match out.iter_mut().find(|(ek, _)| *ek == k) {
            Some(slot) => slot.1 = v,
            None => out.push((k, v)),
        }
    }
    out
}

/// The wiphy dump as observations, so the report carries the raw facts
/// behind each E2 assessment.
pub fn wiphy_observations(list: &[crate::nl80211::Wiphy]) -> Vec<Observation> {
    use crate::nl80211::{command_name, ext_feature_names, iftype_name};
    let names = |set: &std::collections::BTreeSet<u16>| {
        set.iter()
            .map(|t| iftype_name(*t))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut out = Vec::new();
    for w in list {
        let phy = w
            .name
            .clone()
            .unwrap_or_else(|| format!("wiphy{}", w.index));
        let mut add = |key: &str, value: String| {
            out.push(Observation {
                section: "nl80211",
                key: format!("{phy}:{key}"),
                outcome: if value.is_empty() {
                    Outcome::Absent
                } else {
                    Outcome::Value(value)
                },
                source: "NL80211_CMD_GET_WIPHY (split dump)".into(),
            })
        };
        add("iftypes", names(&w.iftypes));
        add("software_iftypes", names(&w.software_iftypes));
        add(
            "commands",
            w.commands
                .iter()
                .map(|c| command_name(*c))
                .collect::<Vec<_>>()
                .join(" "),
        );
        for (label, map) in [
            ("tx_frame_types", &w.tx_frame_types),
            ("rx_frame_types", &w.rx_frame_types),
        ] {
            for (iftype, stypes) in map.iter().filter(|(_, s)| !s.is_empty()) {
                let list = stypes
                    .iter()
                    .map(|s| format!("{s:#06x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                add(&format!("{label}:{}", iftype_name(*iftype)), list);
            }
        }
        add(
            "max_remain_on_channel_ms",
            w.max_remain_on_channel_ms
                .map(|v| v.to_string())
                .unwrap_or_default(),
        );
        add("offchannel_tx_ok", w.offchannel_tx_ok.to_string());
        for (i, c) in w.combinations.iter().enumerate() {
            let limits = c
                .limits
                .iter()
                .map(|l| format!("{}x[{}]", l.max, names(&l.iftypes)))
                .collect::<Vec<_>>()
                .join(" + ");
            add(
                &format!("combination:{i}"),
                format!(
                    "{limits}; max {} ifaces; {} channels",
                    c.max_interfaces, c.num_channels
                ),
            );
        }
        add("ext_features", ext_feature_names(&w.ext_features).join(" "));
    }
    out
}

/// Driver-advertised capabilities, if the wiphy dump was obtained.
#[derive(Debug)]
pub enum WiphySource {
    /// The dump succeeded.
    Dumped(Vec<crate::nl80211::Wiphy>),
    /// The dump was attempted and failed with this status.
    Failed(Status, String),
    /// The dump was not attempted (the probe is not running on the target).
    NotAttempted,
}

/// Draws conclusions from observations and the wiphy dump. Never above E2:
/// nothing here transmits, so nothing here can show that transmission works.
pub fn assess(observations: &[Observation], wiphy: &WiphySource) -> Vec<Assessment> {
    use Capability::*;
    let mut out = Vec::new();
    match wiphy {
        WiphySource::Dumped(list) => out.extend(assess_wiphy(list)),
        WiphySource::Failed(status, why) => {
            for cap in [
                MonitorRx,
                ManagementFrameTx,
                ManagementFrameRx,
                RemainOnChannel,
                ConcurrentInterfaces,
            ] {
                out.push(Assessment {
                    capability: cap,
                    status: *status,
                    evidence: Evidence::E0,
                    basis: why.clone(),
                });
            }
        }
        WiphySource::NotAttempted => {
            for cap in [
                MonitorRx,
                ManagementFrameTx,
                ManagementFrameRx,
                RemainOnChannel,
                ConcurrentInterfaces,
            ] {
                out.push(Assessment::not_tested(
                    cap,
                    "nl80211 wiphy dump not collected; run the probe on the target (tools/device-probe/run.sh)",
                ));
            }
        }
    }
    for cap in [
        RawDataFrameTx,
        RawDataFrameRx,
        TxCompletion,
        TxAcknowledgement,
        ChannelSwitch,
        HardwareTimestamp,
    ] {
        out.push(Assessment::not_tested(
            cap,
            "needs an opt-in active experiment; this probe is read-only",
        ));
    }
    out.push(assess_mosey_commands(observations));
    out
}

fn assess_wiphy(list: &[crate::nl80211::Wiphy]) -> Vec<Assessment> {
    use crate::nl80211::*;
    use Capability::*;
    let e2 = |capability, ok: bool, basis: String| Assessment {
        capability,
        status: if ok {
            Status::Supported
        } else {
            Status::NotExposed
        },
        evidence: Evidence::E2,
        basis,
    };
    let Some(w) = list.first() else {
        return vec![Assessment {
            capability: MonitorRx,
            status: Status::NotExposed,
            evidence: Evidence::E2,
            basis: "nl80211 dump returned no wiphy".into(),
        }];
    };
    let name = w
        .name
        .clone()
        .unwrap_or_else(|| format!("wiphy{}", w.index));
    let action_tx = w
        .tx_frame_types
        .iter()
        .filter(|(_, s)| s.contains(&STYPE_ACTION))
        .map(|(t, _)| iftype_name(*t))
        .collect::<Vec<_>>();
    let action_rx = w
        .rx_frame_types
        .iter()
        .filter(|(_, s)| s.contains(&STYPE_ACTION))
        .map(|(t, _)| iftype_name(*t))
        .collect::<Vec<_>>();
    let max_ifaces = w
        .combinations
        .iter()
        .map(|c| c.max_interfaces)
        .max()
        .unwrap_or(1);
    vec![
        e2(
            MonitorRx,
            w.iftypes.contains(&IFTYPE_MONITOR),
            format!(
                "{name}: MONITOR in supported iftypes = {}",
                w.iftypes.contains(&IFTYPE_MONITOR)
            ),
        ),
        e2(
            ManagementFrameTx,
            w.commands.contains(&CMD_FRAME) && !action_tx.is_empty(),
            format!(
                "{name}: CMD_FRAME = {}, action TX on {action_tx:?}, offchannel_tx_ok = {}",
                w.commands.contains(&CMD_FRAME),
                w.offchannel_tx_ok
            ),
        ),
        e2(
            ManagementFrameRx,
            !action_rx.is_empty(),
            format!("{name}: action-frame RX registration on {action_rx:?}"),
        ),
        e2(
            RemainOnChannel,
            w.commands.contains(&CMD_REMAIN_ON_CHANNEL),
            format!(
                "{name}: CMD_REMAIN_ON_CHANNEL = {}, max {:?} ms",
                w.commands.contains(&CMD_REMAIN_ON_CHANNEL),
                w.max_remain_on_channel_ms
            ),
        ),
        e2(
            ConcurrentInterfaces,
            max_ifaces > 1,
            format!("{name}: largest interface combination = {max_ifaces}"),
        ),
    ]
}

/// Whether the WLAN driver carries the command strings the Mosey daemon sends.
fn assess_mosey_commands(obs: &[Observation]) -> Assessment {
    let count = |key: &str| {
        obs.iter()
            .find(|o| o.key == key)
            .and_then(|o| match &o.outcome {
                Outcome::Value(v) => v.parse::<u64>().ok(),
                _ => None,
            })
    };
    let control = count("driver_string:P2P_DEV_ADDR");
    let art = [
        "ART_SET_CHAN",
        "ART_BSSID",
        "ART_GET_IF_ADDR",
        "ART_TX_RATE",
    ]
    .map(|m| count(&format!("driver_string:{m}")));
    let client = count("mosey_ffi_string:ART_SET_CHAN");
    let (status, basis) = match (control, art.iter().all(Option::is_some)) {
        (Some(c), true) if c > 0 => {
            let found: u64 = art.iter().flatten().sum();
            let status = if found == 0 {
                Status::Unsupported
            } else {
                Status::Unknown
            };
            (
                status,
                format!(
                    "driver module: ART_* command strings on {found} lines (control P2P_DEV_ADDR: {c} lines); \
                     Mosey daemon library references ART_SET_CHAN: {}",
                    client.map_or("not checked".into(), |n| n.to_string())
                ),
            )
        }
        (Some(0), _) => (
            Status::Unknown,
            "positive control string absent; search inconclusive".into(),
        ),
        _ => (
            Status::NotTested,
            "driver module not searched (not found or not readable)".into(),
        ),
    };
    Assessment {
        capability: Capability::MoseyDriverCommands,
        status,
        evidence: if status == Status::NotTested {
            Evidence::E0
        } else {
            Evidence::E1
        },
        basis,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(stdout: &str, stderr: &str) -> Output {
        Output {
            stdout: stdout.into(),
            stderr: stderr.into(),
            code: Some(0),
        }
    }

    #[test]
    fn classify_distinguishes_failures() {
        assert_eq!(classify(&out("x\n", "")), Outcome::Value("x".into()));
        assert_eq!(classify(&out("", "")), Outcome::Absent);
        assert_eq!(
            classify(&out("", "cat: /x: Permission denied")),
            Outcome::PermissionDenied
        );
        assert_eq!(
            classify(&out("", "/system/bin/sh: iw: inaccessible or not found")),
            Outcome::UtilityUnavailable
        );
        assert_eq!(
            classify(&out("", "sh: 1: iw: not found")),
            Outcome::UtilityUnavailable
        );
        assert_eq!(
            classify(&out("", "cat: /x: No such file or directory")),
            Outcome::Absent
        );
        assert_eq!(classify(&out("", "boom")), Outcome::Failed("boom".into()));
    }

    #[test]
    fn ini_parsing_handles_spacing_comments_and_overrides() {
        let ini = "# c\ngNumVdevs=4\nmonitor_mode_concurrency = 1\ngNumVdevs=5\nEND\n";
        let v = parse_ini(ini);
        assert_eq!(
            v,
            [
                ("gNumVdevs".into(), "5".into()),
                ("monitor_mode_concurrency".into(), "1".into())
            ]
        );
    }

    fn obs(key: &str, value: &str) -> Observation {
        Observation {
            section: "driver",
            key: key.into(),
            outcome: Outcome::Value(value.into()),
            source: String::new(),
        }
    }

    #[test]
    fn mosey_commands_absent_only_with_positive_control() {
        let mut o: Vec<_> = [
            "ART_SET_CHAN",
            "ART_BSSID",
            "ART_GET_IF_ADDR",
            "ART_TX_RATE",
        ]
        .iter()
        .map(|m| obs(&format!("driver_string:{m}"), "0"))
        .collect();
        o.push(obs("driver_string:P2P_DEV_ADDR", "2"));
        let a = assess_mosey_commands(&o);
        assert_eq!((a.status, a.evidence), (Status::Unsupported, Evidence::E1));

        o.last_mut().unwrap().outcome = Outcome::Value("0".into());
        assert_eq!(assess_mosey_commands(&o).status, Status::Unknown);

        assert_eq!(assess_mosey_commands(&[]).status, Status::NotTested);
    }

    #[test]
    fn assessments_never_exceed_e2() {
        let caps = assess(&[], &WiphySource::NotAttempted);
        assert!(caps.iter().all(|a| a.evidence <= Evidence::E2));
        assert!(
            caps.iter().any(
                |a| a.capability == Capability::RawDataFrameTx && a.status == Status::NotTested
            )
        );
    }

    #[test]
    fn wiphy_assessment_reads_advertised_capabilities() {
        use crate::nl80211::*;
        let mut w = Wiphy {
            name: Some("phy0".into()),
            ..Wiphy::default()
        };
        w.iftypes.insert(IFTYPE_STATION);
        w.commands.insert(CMD_FRAME);
        w.tx_frame_types
            .entry(IFTYPE_STATION)
            .or_default()
            .insert(STYPE_ACTION);
        let caps = assess(&[], &WiphySource::Dumped(vec![w]));
        let get = |c| caps.iter().find(|a| a.capability == c).unwrap().status;
        assert_eq!(get(Capability::MonitorRx), Status::NotExposed);
        assert_eq!(get(Capability::ManagementFrameTx), Status::Supported);
        assert_eq!(get(Capability::ManagementFrameRx), Status::NotExposed);
    }
}
