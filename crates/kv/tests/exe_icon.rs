//! kv.exe carries kv's mark as its icon on Windows. The taskbar shows a
//! program's own icon for its windows, not the one a window is given, and
//! GPUI gives its windows the program's icon 1; without it Windows draws
//! its blank program icon (build.rs, assets/kv.rc).

#![cfg(windows)]

use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::System::LibraryLoader::{
    FindResourceW, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LoadLibraryExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::RT_GROUP_ICON;

#[test]
fn kv_exe_carries_icon_1() {
    let exe: Vec<u16> = env!("CARGO_BIN_EXE_kv").encode_utf16().chain([0]).collect();
    // SAFETY: `exe` is a NUL-terminated path; loaded as data only, so none
    // of its code runs.
    let module = unsafe {
        LoadLibraryExW(
            exe.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        )
    };
    assert!(!module.is_null(), "cannot read kv.exe's resources");
    // SAFETY: `module` is loaded above; 1 is an integer resource id.
    let found = unsafe { FindResourceW(module, 1 as _, RT_GROUP_ICON) };
    // SAFETY: loaded above, and not used after this.
    unsafe { FreeLibrary(module) };
    assert!(!found.is_null(), "kv.exe has no icon 1");
}
