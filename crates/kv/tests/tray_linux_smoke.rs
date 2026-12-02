//! `kv tray` on Linux under a real X server: it starts, opens its window
//! and draws it. CI's Linux job runs it with `KV_GUI_SMOKE=1` and
//! `--ignored`; it needs Xvfb, a Vulkan driver (lavapipe, from
//! mesa-vulkan-drivers) and ImageMagick's `import`.
//!
//! Under Xvfb there is no session bus, so no tray to show the icon in:
//! kv tray then opens its window at start (as on plain GNOME), which is
//! the window this test looks at.

#![cfg(target_os = "linux")]

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const KV: &str = env!("CARGO_BIN_EXE_kv");

/// Kills what it holds when the test ends, however it ends.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A free X display number: one with no lock file.
fn free_display() -> u32 {
    (140..200)
        .find(|n| !Path::new(&format!("/tmp/.X{n}-lock")).exists())
        .expect("a free X display")
}

/// How much the pixels of `area` (WxH+X+Y) of the screen vary: 0 for one
/// flat colour.
fn spread(display: &str, area: &str) -> f64 {
    let shot = Command::new("import")
        .args(["-window", "root", "-crop", area, "png:-"])
        .env("DISPLAY", display)
        .output()
        .expect("ImageMagick's import");
    assert!(shot.status.success(), "import failed");
    let mut measure = Command::new("identify")
        .args(["-format", "%[fx:standard_deviation]", "png:-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("ImageMagick's identify");
    measure
        .stdin
        .take()
        .unwrap()
        .write_all(&shot.stdout)
        .unwrap();
    let out = measure.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("a number")
}

#[test]
#[ignore = "needs Xvfb, lavapipe and ImageMagick: run with KV_GUI_SMOKE=1 and --ignored"]
fn kv_tray_opens_and_draws_its_window() {
    if std::env::var_os("KV_GUI_SMOKE").is_none() {
        eprintln!("KV_GUI_SMOKE is not set: skipped");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let kv_home = home.path().join("kv");
    let runtime = home.path().join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let display = format!(":{}", free_display());
    let kv = |args: &[&str]| {
        let mut command = Command::new(KV);
        command
            .args(args)
            .env("HOME", home.path())
            .env("KV_HOME", &kv_home)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("DISPLAY", &display)
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("KV_NOTIFY", "off")
            .env("KV_UPDATE_CHECK", "off");
        command
    };

    let mut init = kv(&["init", "--insecure-fast-kdf"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    init.stdin
        .take()
        .unwrap()
        .write_all(b"correct horse battery\n")
        .unwrap();
    assert!(init.wait().unwrap().success(), "kv init");

    let _xvfb = Killed(
        Command::new("Xvfb")
            .args([display.as_str(), "-screen", "0", "1280x800x24"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Xvfb"),
    );
    let up = Instant::now();
    while !Path::new(&format!("/tmp/.X11-unix/X{}", &display[1..])).exists() {
        assert!(up.elapsed() < Duration::from_secs(10), "Xvfb did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    // A blank screen first, to tell the window from it.
    assert!(spread(&display, "800x600+240+100") < 0.001);

    let log = home.path().join("tray.log");
    let tray = Killed(
        kv(&["tray"])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    // The window is centred: look at its middle until something is drawn.
    let mut drawn = 0.0;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_secs(1));
        drawn = spread(&display, "600x400+340+200");
        if drawn > 0.02 {
            break;
        }
    }
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        drawn > 0.02,
        "kv tray's window did not draw (spread {drawn}); it said:\n{said}"
    );
    assert!(
        said.contains("opens its window now"),
        "no tray under Xvfb, so the window opens at start: {said}"
    );

    drop(tray);
    let _ = kv(&["stop"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}
