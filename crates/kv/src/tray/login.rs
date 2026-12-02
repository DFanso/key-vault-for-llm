//! The login item that starts `kv tray`: a LaunchAgent on macOS, a value
//! under the Run key on Windows, an XDG autostart entry on Linux. kv only
//! writes or removes it; it takes effect at the next login.

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn is_on() -> bool {
    false
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn set(_on: bool) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "kv tray runs on macOS, Windows and Linux only",
    ))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::path::{Path, PathBuf};

    const FILE: &str = "kv-tray.desktop";

    /// Where autostart entries live: `$XDG_CONFIG_HOME/autostart`, or
    /// `~/.config/autostart`.
    fn autostart_dir() -> Option<PathBuf> {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .or_else(|| dirs::home_dir().map(|home| home.join(".config")))
            .map(|config| config.join("autostart"))
    }

    pub fn is_on() -> bool {
        autostart_dir().is_some_and(|dir| is_on_at(&dir))
    }

    pub fn set(on: bool) -> io::Result<()> {
        let dir = autostart_dir()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory"))?;
        let update_check = std::env::var("KV_UPDATE_CHECK").ok();
        set_at(&dir, &std::env::current_exe()?, update_check.as_deref(), on)
    }

    pub fn entry_path(dir: &Path) -> PathBuf {
        dir.join(FILE)
    }

    pub fn is_on_at(dir: &Path) -> bool {
        entry_path(dir).exists()
    }

    /// Writes (`on`) or removes the autostart entry in `dir`. With
    /// `update_check`, the tray it starts gets `KV_UPDATE_CHECK` set to it:
    /// a login item does not see the shell profile.
    pub fn set_at(dir: &Path, exe: &Path, update_check: Option<&str>, on: bool) -> io::Result<()> {
        let path = entry_path(dir);
        if on {
            std::fs::create_dir_all(dir)?;
            std::fs::write(&path, entry(exe, update_check))
        } else {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            }
        }
    }

    /// A desktop entry that runs `<exe> tray` at login.
    pub fn entry(exe: &Path, update_check: Option<&str>) -> String {
        let mut exec = String::new();
        if let Some(value) = update_check {
            exec.push_str(&format!(
                "env {} ",
                quote(&format!("KV_UPDATE_CHECK={value}"))
            ));
        }
        exec.push_str(&quote(&exe.to_string_lossy()));
        exec.push_str(" tray");
        format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=kv tray\n\
             Comment=Answers agents' requests for kv's secrets\n\
             Exec={exec}\n\
             Terminal=false\n\
             NoDisplay=true\n\
             X-GNOME-Autostart-enabled=true\n"
        )
    }

    /// One argument of `Exec=`, quoted as the Desktop Entry spec asks:
    /// in double quotes, with `"`, `` ` ``, `$` and `\` escaped, and `%`
    /// doubled so it is not a field code. Line breaks cannot be in a
    /// value, so they become spaces.
    fn quote(arg: &str) -> String {
        let mut out = String::from("\"");
        for c in arg.chars() {
            match c {
                // The spec's own escape, then the key-file escape of each
                // backslash: `"` becomes `\\"`, and `\` four of them.
                '"' | '`' | '$' => {
                    out.push_str("\\\\");
                    out.push(c);
                }
                '\\' => out.push_str("\\\\\\\\"),
                '%' => out.push_str("%%"),
                '\n' | '\r' => out.push(' '),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn on_then_off_then_is_on() {
            let home = tempfile::tempdir().unwrap();
            let dir = home.path().join(".config/autostart");
            let exe = Path::new("/home/leo/.cargo/bin/kv");
            assert!(!is_on_at(&dir));
            set_at(&dir, exe, None, true).unwrap();
            assert!(is_on_at(&dir));
            let written = std::fs::read_to_string(entry_path(&dir)).unwrap();
            assert!(written.starts_with("[Desktop Entry]\n"));
            assert!(written.contains("\nExec=\"/home/leo/.cargo/bin/kv\" tray\n"));
            set_at(&dir, exe, None, false).unwrap();
            assert!(!is_on_at(&dir));
            // Off when already off is fine.
            set_at(&dir, exe, None, false).unwrap();
        }

        #[test]
        fn the_command_is_quoted_as_the_spec_asks() {
            let text = entry(Path::new("/opt/my kv/100%/k\"v"), Some("off"));
            let exec = text.lines().find(|l| l.starts_with("Exec=")).unwrap();
            let backslash = entry(Path::new("/opt/a\\b"), None);
            assert!(backslash.contains("Exec=\"/opt/a\\\\\\\\b\" tray"));
            assert_eq!(
                exec,
                "Exec=env \"KV_UPDATE_CHECK=off\" \"/opt/my kv/100%%/k\\\\\"v\" tray"
            );
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::io;
    use std::path::{Path, PathBuf};

    const LABEL: &str = "dev.dfanso.kv.tray";

    pub fn is_on() -> bool {
        dirs::home_dir().is_some_and(|home| is_on_at(&home))
    }

    pub fn set(on: bool) -> io::Result<()> {
        let home = dirs::home_dir()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory"))?;
        let update_check = std::env::var("KV_UPDATE_CHECK").ok();
        set_at(
            &home,
            &std::env::current_exe()?,
            update_check.as_deref(),
            on,
        )
    }

    pub fn plist_path(home: &Path) -> PathBuf {
        home.join("Library/LaunchAgents")
            .join(format!("{LABEL}.plist"))
    }

    pub fn is_on_at(home: &Path) -> bool {
        plist_path(home).exists()
    }

    /// Writes (`on`) or removes the LaunchAgent under `home`. With
    /// `update_check`, the tray it starts gets `KV_UPDATE_CHECK` set to it:
    /// a login item does not see the shell profile.
    pub fn set_at(home: &Path, exe: &Path, update_check: Option<&str>, on: bool) -> io::Result<()> {
        let path = plist_path(home);
        if on {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&path, plist(exe, update_check))
        } else {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            }
        }
    }

    /// A LaunchAgent that runs `<exe> tray` at login, with
    /// `KV_UPDATE_CHECK` set to `update_check` when there is one.
    pub fn plist(exe: &Path, update_check: Option<&str>) -> String {
        let environment = update_check.map_or_else(String::new, |value| {
            format!(
                "\t<key>EnvironmentVariables</key>\n\
                 \t<dict>\n\
                 \t\t<key>KV_UPDATE_CHECK</key>\n\
                 \t\t<string>{}</string>\n\
                 \t</dict>\n",
                escape(value)
            )
        });
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
             \t<key>Label</key>\n\
             \t<string>{LABEL}</string>\n\
             \t<key>ProgramArguments</key>\n\
             \t<array>\n\
             \t\t<string>{}</string>\n\
             \t\t<string>tray</string>\n\
             \t</array>\n\
             \t<key>RunAtLoad</key>\n\
             \t<true/>\n\
             \t<key>ProcessType</key>\n\
             \t<string>Interactive</string>\n\
             {environment}\
             </dict>\n\
             </plist>\n",
            escape(&exe.to_string_lossy())
        )
    }

    fn escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    };

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "kv tray";

    pub fn is_on() -> bool {
        let (key, value) = (wide(RUN_KEY), wide(VALUE));
        // SAFETY: both names are NUL-terminated; no data is asked for.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        status == ERROR_SUCCESS
    }

    pub fn set(on: bool) -> io::Result<()> {
        let (key, value) = (wide(RUN_KEY), wide(VALUE));
        let status = if on {
            let data = wide(&command(&std::env::current_exe()?));
            // SAFETY: the names are NUL-terminated and `data` holds
            // `data.len()` UTF-16 units, NUL included.
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    value.as_ptr(),
                    REG_SZ,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                )
            }
        } else {
            // SAFETY: both names are NUL-terminated.
            match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr()) } {
                ERROR_FILE_NOT_FOUND => ERROR_SUCCESS,
                status => status,
            }
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status as i32))
        }
    }

    /// The command line the Run key starts: `"<exe>" tray`.
    pub fn command(exe: &Path) -> String {
        format!("\"{}\" tray", exe.display())
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
}
