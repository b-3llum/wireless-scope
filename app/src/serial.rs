// The serial worker. It owns the port on its own thread so the GUI never blocks, and it speaks the
// same one-JSON-object-per-line protocol that Pocket Claude's USB setup channel already uses.
use serde::Deserialize;
use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub enum Cmd {
    RefreshPorts,
    Connect(String),
    Disconnect,
    Scan(Kind),
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Status,
    Wifi,
    Ble,
}

pub enum Evt {
    Ports(Vec<String>),
    Connected(String),
    Disconnected,
    Status(Status),
    Wifi(Vec<Ap>),
    Ble(Vec<Dev>),
    Log(String),
    Error(String),
}

#[derive(Default, Clone)]
pub struct Status {
    pub model: String,
    pub online: bool,
    pub key: bool,
    pub nets: u32,
    pub heap: u32,
}

#[derive(Clone)]
pub struct Ap {
    pub rssi: i32,
    pub chan: u8,
    pub secured: bool,
    pub ssid: String,
}

#[derive(Clone)]
pub struct Dev {
    pub rssi: i32,
    pub name: String,
}

#[derive(Deserialize)]
struct Reply {
    app: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    ok: bool,
    #[serde(default)]
    key: bool,
    #[serde(default)]
    nets: u32,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    model: String,
    #[serde(default)]
    heap: u32,
    #[serde(default)]
    out: String,
}

pub fn list_ports() -> Vec<String> {
    serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.port_name)
        .filter(|n| n.contains("usbmodem") || n.contains("usbserial") || n.contains("wchusb"))
        .collect()
}

// Parses the human-readable scan text the firmware prints into structured rows.
fn parse_wifi(out: &str) -> Vec<Ap> {
    let mut v = Vec::new();
    for line in out.lines() {
        let mut it = line.splitn(3, ' ');
        let (a, b, rest) = (it.next(), it.next(), it.next());
        let (Some(a), Some(b), Some(rest)) = (a, b, rest) else { continue };
        if !b.starts_with("ch") {
            continue; // skips the "Wi-Fi: N seen" header
        }
        let Ok(rssi) = a.trim_end_matches("dB").parse::<i32>() else { continue };
        let Ok(chan) = b.trim_start_matches("ch").parse::<u8>() else { continue };
        let (secured, ssid) = match rest.strip_prefix("open ") {
            Some(s) => (false, s),
            None => (true, rest),
        };
        v.push(Ap { rssi, chan, secured, ssid: ssid.to_string() });
    }
    v
}

fn parse_ble(out: &str) -> Vec<Dev> {
    let mut v = Vec::new();
    for line in out.lines() {
        let Some((a, rest)) = line.split_once(' ') else { continue };
        let Ok(rssi) = a.trim_end_matches("dB").parse::<i32>() else { continue };
        v.push(Dev { rssi, name: rest.to_string() });
    }
    v
}

// Sends one request line and reads replies until a pocket-claude JSON line arrives or time runs out.
fn request(port: &mut Box<dyn serialport::SerialPort>, kind: Kind, deadline: Duration) -> Result<Reply, String> {
    let cmd = match kind {
        Kind::Status => "{\"cmd\":\"status\"}\n",
        Kind::Wifi => "{\"cmd\":\"wifiscan\"}\n",
        Kind::Ble => "{\"cmd\":\"blescan\"}\n",
    };
    port.clear(serialport::ClearBuffer::Input).ok();
    port.write_all(cmd.as_bytes()).map_err(|e| e.to_string())?;
    port.flush().map_err(|e| e.to_string())?;

    let start = Instant::now();
    let mut acc = String::new();
    let mut buf = [0u8; 1024];
    while start.elapsed() < deadline {
        match port.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => {
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                while let Some(nl) = acc.find('\n') {
                    let line: String = acc.drain(..=nl).collect();
                    let line = line.trim();
                    if line.starts_with('{') && line.contains("pocket-claude") {
                        if let Ok(r) = serde_json::from_str::<Reply>(line) {
                            if r.app.as_deref() == Some("pocket-claude") {
                                return Ok(r);
                            }
                        }
                    }
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("no reply from the device (is Pocket Claude running, not Launcher?)".into())
}

fn deliver(kind: Kind, r: Reply, evt: &Sender<Evt>) {
    match kind {
        Kind::Status => {
            let _ = evt.send(Evt::Status(Status {
                model: r.model,
                online: r.online,
                key: r.key,
                nets: r.nets,
                heap: r.heap,
            }));
        }
        Kind::Wifi => {
            let _ = evt.send(Evt::Wifi(parse_wifi(&r.out)));
            let _ = evt.send(Evt::Log(format!("Wi-Fi scan done, heap {} kB", r.heap / 1024)));
        }
        Kind::Ble => {
            let _ = evt.send(Evt::Ble(parse_ble(&r.out)));
            let _ = evt.send(Evt::Log(format!("BLE scan done, heap {} kB", r.heap / 1024)));
        }
    }
}

pub fn spawn(cmd_rx: Receiver<Cmd>, evt: Sender<Evt>) {
    std::thread::spawn(move || {
        let mut port: Option<Box<dyn serialport::SerialPort>> = None;
        let _ = evt.send(Evt::Ports(list_ports()));
        for cmd in cmd_rx {
            match cmd {
                Cmd::RefreshPorts => {
                    let _ = evt.send(Evt::Ports(list_ports()));
                }
                Cmd::Disconnect => {
                    port = None;
                    let _ = evt.send(Evt::Disconnected);
                }
                Cmd::Connect(path) => {
                    match serialport::new(&path, 115200)
                        .timeout(Duration::from_millis(150))
                        .open()
                    {
                        Ok(mut p) => {
                            // Do not hold the reset lines, so opening the port does not force the
                            // chip into its bootloader. A reset may still happen; we just wait it out.
                            p.write_data_terminal_ready(false).ok();
                            p.write_request_to_send(false).ok();
                            let _ = evt.send(Evt::Log(format!("opened {path}, waiting for the app...")));
                            // Status can take a while right after a reset if the device joins Wi-Fi first.
                            match request(&mut p, Kind::Status, Duration::from_secs(30)) {
                                Ok(r) => {
                                    let _ = evt.send(Evt::Connected(path));
                                    deliver(Kind::Status, r, &evt);
                                    port = Some(p);
                                }
                                Err(e) => {
                                    let _ = evt.send(Evt::Error(e));
                                }
                            }
                        }
                        Err(e) => {
                            let _ = evt.send(Evt::Error(format!("cannot open {path}: {e}")));
                        }
                    }
                }
                Cmd::Scan(kind) => {
                    let Some(p) = port.as_mut() else {
                        let _ = evt.send(Evt::Error("not connected".into()));
                        continue;
                    };
                    let deadline = match kind {
                        Kind::Status => Duration::from_secs(5),
                        _ => Duration::from_secs(20),
                    };
                    match request(p, kind, deadline) {
                        Ok(r) => deliver(kind, r, &evt),
                        Err(e) => {
                            let _ = evt.send(Evt::Error(e));
                            // a failed read usually means the port vanished
                            if !matches!(kind, Kind::Status) {
                                port = None;
                                let _ = evt.send(Evt::Disconnected);
                            }
                        }
                    }
                }
            }
        }
    });
}
