//! `awdl-probe`: read-only Wi-Fi capability probe.

use std::process::ExitCode;

use awdl_probe::model::{Assessment, Observation, Outcome, Report, Status};
use awdl_probe::probe::{self, Section, WiphySource};
use awdl_probe::shell::{Adb, Local, Shell};

const USAGE: &str = "\
usage: awdl-probe [--serial SERIAL | --local] [--json] COMMAND

Reads (never modifies) the target's Wi-Fi stack.

Commands:
  device-info     build, kernel, boot state, privilege
  interfaces      wireless netdevs, wiphys, diagnostic utilities
  driver-info     WLAN modules, module parameters, driver command strings
  firmware-info   driver INI keys, board-data and firmware listings
  android         Wi-Fi features, Binder services, Mosey stack
  capabilities    capability assessment (nl80211 dump needs --local on the target)
  report          everything above

Target:
  --serial SERIAL  probe this ADB device (required if several are attached)
  --local          probe the machine this runs on (default on Android)

Active radio tests (capture, transmission, channel timing) are deliberately
absent: they need privileges this build does not assume. See
research/capability-matrix.md.";

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("awdl-probe: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let mut serial = None;
    let mut local = cfg!(target_os = "android");
    let mut json = false;
    let mut command = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--serial" => serial = Some(it.next().ok_or("--serial needs a value")?),
            "--local" => local = true,
            "--json" => json = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            c if command.is_none() && !c.starts_with('-') => command = Some(arg),
            _ => return Err(format!("unexpected argument {arg:?}\n\n{USAGE}")),
        }
    }
    let command = command.ok_or(USAGE)?;
    let (sections, with_caps): (&[Section], bool) = match command.as_str() {
        "device-info" => (&[Section::Device], false),
        "interfaces" => (&[Section::Interfaces], false),
        "driver-info" => (&[Section::Driver], false),
        "firmware-info" => (&[Section::Firmware], false),
        "android" => (&[Section::Android], false),
        "capabilities" => (&[Section::Driver], true),
        "report" => (&Section::ALL, true),
        other => return Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };

    let shell: Box<dyn Shell> = if local && serial.is_none() {
        Box::new(Local)
    } else {
        Box::new(Adb::select(serial.as_deref()).map_err(|e| e.to_string())?)
    };

    let mut observations: Vec<Observation> = sections
        .iter()
        .flat_map(|s| probe::collect(shell.as_ref(), *s))
        .collect();
    let capabilities = if with_caps {
        let wiphy = if shell.transport() == "local" {
            wiphy_dump()
        } else {
            WiphySource::NotAttempted
        };
        if let WiphySource::Dumped(list) = &wiphy {
            observations.extend(probe::wiphy_observations(list));
        }
        probe::assess(&observations, &wiphy)
    } else {
        Vec::new()
    };
    let report = Report {
        schema: 1,
        tool: concat!("awdl-probe ", env!("CARGO_PKG_VERSION")),
        transport: shell.transport(),
        observations,
        capabilities,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print_summary(&report);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn wiphy_dump() -> WiphySource {
    use awdl_probe::nl80211::{DumpError, dump_wiphys};
    match dump_wiphys() {
        Ok(list) => WiphySource::Dumped(list),
        Err(DumpError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            WiphySource::Failed(Status::PermissionDenied, format!("nl80211 socket: {e}"))
        }
        Err(DumpError::NoNl80211) => {
            WiphySource::Failed(Status::NotExposed, "no nl80211 family".into())
        }
        Err(e) => WiphySource::Failed(Status::Unknown, e.to_string()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn wiphy_dump() -> WiphySource {
    WiphySource::Failed(Status::NotExposed, "this host OS has no nl80211".into())
}

fn print_summary(report: &Report) {
    println!("{} via {}", report.tool, report.transport);
    let mut section = "";
    for o in &report.observations {
        if o.section != section {
            section = o.section;
            println!("\n[{section}]");
        }
        let value = match &o.outcome {
            Outcome::Value(v) => v.clone(),
            Outcome::Absent => "(absent)".into(),
            Outcome::PermissionDenied => "(permission denied)".into(),
            Outcome::UtilityUnavailable => "(utility unavailable)".into(),
            Outcome::Failed(why) => format!("(failed: {why})"),
        };
        println!("  {:<48} {value}", o.key);
    }
    if !report.capabilities.is_empty() {
        println!("\n[capabilities]  (read-only probe: evidence never exceeds E2)");
        for Assessment {
            capability,
            status,
            evidence,
            basis,
        } in &report.capabilities
        {
            println!(
                "  {:<22} {:<18} {:?}  {basis}",
                format!("{capability:?}"),
                format!("{status:?}"),
                evidence
            );
        }
    }
}
