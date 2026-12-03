//! Secure Event Input (macOS) while a passphrase field has the keyboard:
//! other processes, keyloggers among them, stop seeing what is typed. It is
//! process-wide and must be balanced, so each holder takes a `Guard` and
//! the system's is on while any guard lives. Elsewhere a guard does
//! nothing.

use std::sync::Mutex;

/// How many guards live.
static HELD: Mutex<usize> = Mutex::new(0);

/// Secure Event Input stays on while this lives.
#[derive(Debug)]
pub struct Guard(());

impl Guard {
    pub fn take() -> Self {
        let mut held = HELD.lock().unwrap_or_else(|e| e.into_inner());
        if *held == 0 {
            platform::enable();
        }
        *held += 1;
        Guard(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut held = HELD.lock().unwrap_or_else(|e| e.into_inner());
        *held = held.saturating_sub(1);
        if *held == 0 {
            platform::disable();
        }
    }
}

/// How many guards live; for tests.
pub fn held() -> usize {
    *HELD.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether macOS has Secure Event Input on for this process.
pub fn is_on() -> bool {
    platform::is_on()
}

#[cfg(target_os = "macos")]
mod platform {
    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn EnableSecureEventInput() -> i32;
        fn DisableSecureEventInput() -> i32;
        fn IsSecureEventInputEnabled() -> u8;
    }

    pub fn enable() {
        // SAFETY: no arguments; balanced by `disable` when the last guard
        // goes.
        unsafe { EnableSecureEventInput() };
    }

    pub fn disable() {
        // SAFETY: no arguments; only after a matching `enable`.
        unsafe { DisableSecureEventInput() };
    }

    pub fn is_on() -> bool {
        // SAFETY: no arguments; reads a flag.
        unsafe { IsSecureEventInputEnabled() != 0 }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    pub fn enable() {}
    pub fn disable() {}
    pub fn is_on() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_balance_and_the_last_one_turns_it_off() {
        let base = held();
        let first = Guard::take();
        let second = Guard::take();
        assert_eq!(held(), base + 2);
        if cfg!(target_os = "macos") {
            assert!(is_on());
        }
        drop(first);
        assert_eq!(held(), base + 1);
        drop(second);
        assert_eq!(held(), base);
        if cfg!(target_os = "macos") && base == 0 {
            assert!(!is_on());
        }
    }
}
