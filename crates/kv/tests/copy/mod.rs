//! A copy of the running test binary, for tests that need a program that
//! isn't kv: run from another path, it is a different program to kv's
//! clients. A hard link would be cheaper, but macOS may report either name
//! of a hard-linked program, including this binary's own.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How old a copy left by an earlier run must be before it is removed.
const STALE: Duration = Duration::from_secs(60 * 60);

/// Copies this test binary to `<CARGO_TARGET_TMPDIR>/<kind>/<pid>/<name>`
/// and returns the copy's path.
///
/// Callers keep it for the life of the test process, so nothing removes it
/// when the process ends. It goes under Cargo's per-target temporary
/// directory (removed by `cargo clean`), not the system one, and each call
/// first removes copies of `kind` older than an hour, which no test run is
/// still using. So copies don't pile up however often the tests run.
pub fn of_this_test(kind: &str, name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(kind);
    std::fs::create_dir_all(&dir).unwrap();
    remove_stale(&dir);
    let run = dir.join(std::process::id().to_string());
    let _ = std::fs::remove_dir_all(&run);
    std::fs::create_dir(&run).unwrap();
    let copy = run.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    copy
}

fn remove_stale(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let age = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok());
        if age.is_some_and(|age| age > STALE) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}
