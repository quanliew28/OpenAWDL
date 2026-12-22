//! Running read-only shell commands on the target, locally or over ADB.

use std::fmt;
use std::io;
use std::process::Command;

/// What a command printed and how it exited.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// Standard output, lossily decoded.
    pub stdout: String,
    /// Standard error, lossily decoded.
    pub stderr: String,
    /// Exit code, if the process exited normally.
    pub code: Option<i32>,
}

/// A place to run `sh` scripts. Every script the probe sends is read-only.
pub trait Shell {
    /// Runs `script` with the target's `sh`.
    fn run(&self, script: &str) -> io::Result<Output>;
    /// `adb` or `local`, for the report.
    fn transport(&self) -> &'static str;
}

/// The machine this process runs on (an Android device via `adb shell`, or Linux).
#[derive(Debug, Default)]
pub struct Local;

impl Shell for Local {
    fn run(&self, script: &str) -> io::Result<Output> {
        collect(Command::new("sh").arg("-c").arg(script))
    }

    fn transport(&self) -> &'static str {
        "local"
    }
}

/// A device reached through `adb -s SERIAL shell`.
#[derive(Debug)]
pub struct Adb {
    serial: String,
}

/// Why no ADB device could be chosen.
#[derive(Debug)]
pub enum SelectError {
    /// `adb` could not be run.
    Adb(io::Error),
    /// No device is attached and authorised.
    NoDevice,
    /// More than one device is attached; the user must name one.
    Ambiguous(Vec<String>),
    /// The named serial is not attached.
    NotFound(String),
}

impl fmt::Display for SelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Adb(e) => write!(f, "could not run adb: {e}"),
            Self::NoDevice => f.write_str("no authorised device is attached"),
            Self::Ambiguous(s) => write!(
                f,
                "{} devices are attached; choose one with --serial: {}",
                s.len(),
                s.join(", ")
            ),
            Self::NotFound(s) => write!(f, "device {s} is not attached"),
        }
    }
}

impl std::error::Error for SelectError {}

impl Adb {
    /// Picks the device to probe. With no serial, succeeds only when exactly
    /// one device is attached: the probe never guesses between devices.
    pub fn select(serial: Option<&str>) -> Result<Self, SelectError> {
        let out = collect(Command::new("adb").arg("devices")).map_err(SelectError::Adb)?;
        let attached = parse_adb_devices(&out.stdout);
        let serial = match serial {
            Some(s) if attached.iter().any(|a| a == s) => s.to_owned(),
            Some(s) => return Err(SelectError::NotFound(s.to_owned())),
            None => match attached.as_slice() {
                [] => return Err(SelectError::NoDevice),
                [one] => one.clone(),
                _ => return Err(SelectError::Ambiguous(attached)),
            },
        };
        Ok(Self { serial })
    }
}

impl Shell for Adb {
    fn run(&self, script: &str) -> io::Result<Output> {
        // adb joins its arguments into one remote command line, so the script
        // is passed as a single argument and interpreted by the device's sh.
        collect(Command::new("adb").args(["-s", &self.serial, "shell", script]))
    }

    fn transport(&self) -> &'static str {
        "adb"
    }
}

fn collect(cmd: &mut Command) -> io::Result<Output> {
    let out = cmd.output()?;
    Ok(Output {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code(),
    })
}

/// Serials of authorised devices in `adb devices` output.
fn parse_adb_devices(text: &str) -> Vec<String> {
    text.lines()
        .skip_while(|l| !l.starts_with("List of devices"))
        .skip(1)
        .filter_map(|l| {
            let mut cols = l.split_whitespace();
            match (cols.next(), cols.next()) {
                (Some(serial), Some("device")) => Some(serial.to_owned()),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_adb_devices;

    #[test]
    fn lists_only_authorised_devices() {
        let text = "* daemon started *\nList of devices attached\n\
                    A1\tdevice\nB2\tunauthorized\nC3\toffline\nD4 device product:x\n\n";
        assert_eq!(parse_adb_devices(text), ["A1", "D4"]);
    }

    #[test]
    fn empty_list() {
        assert!(parse_adb_devices("List of devices attached\n\n").is_empty());
    }
}
