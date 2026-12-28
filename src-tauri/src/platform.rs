//! Small operating-system helpers: free disk space, local time, which window is
//! in front, and keeping the laptop awake while a long transfer is running.

use std::path::Path;

#[cfg(windows)]
mod sys {
    pub const ES_CONTINUOUS: u32 = 0x8000_0000;
    pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetDiskFreeSpaceExW(
            directory: *const u16,
            available: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
        pub fn SetThreadExecutionState(flags: u32) -> u32;
    }

    pub const GA_ROOTOWNER: u32 = 3;

    #[link(name = "user32")]
    extern "system" {
        pub fn GetForegroundWindow() -> *mut std::ffi::c_void;
        pub fn GetAncestor(window: *mut std::ffi::c_void, flags: u32) -> *mut std::ffi::c_void;
    }
}

/// Bytes the current user can still write to the drive that holds `path`.
/// `None` when the system can't tell, in which case no check is made.
#[cfg(windows)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut available = 0u64;
    // SAFETY: `wide` is NUL-terminated and outlives the call; the unused output
    // pointers are documented as optional.
    let ok = unsafe {
        sys::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(available)
}

#[cfg(unix)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: an all-zero `statvfs` is a valid value to be overwritten.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and both pointers outlive the call.
    let ok = unsafe { libc::statvfs(path.as_ptr(), &mut stats) } == 0;
    // The field widths differ between Unix systems.
    #[allow(clippy::unnecessary_cast)]
    ok.then(|| (stats.f_bavail as u64).saturating_mul(stats.f_frsize as u64))
}

#[cfg(not(any(windows, unix)))]
pub fn free_space(_path: &Path) -> Option<u64> {
    None
}

/// Whether `window`, or a dialog that belongs to it, is the one in front.
#[cfg(windows)]
pub fn is_foreground(window: *mut std::ffi::c_void) -> bool {
    // SAFETY: both calls accept any handle, including null and closed windows.
    let front = unsafe { sys::GetAncestor(sys::GetForegroundWindow(), sys::GA_ROOTOWNER) };
    !front.is_null() && front == window
}

/// Stops the laptop from going to sleep while the value is alive. The display
/// may still turn off.
pub struct KeepAwake {
    #[cfg(windows)]
    _release: std::sync::mpsc::Sender<()>,
}

impl KeepAwake {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            // The request belongs to the thread that made it, so a dedicated
            // thread holds it until this value (the channel's sender) is dropped.
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let _ = std::thread::Builder::new()
                .name("beamdrop-awake".into())
                .spawn(move || {
                    // SAFETY: plain flag call without pointers.
                    unsafe {
                        sys::SetThreadExecutionState(sys::ES_CONTINUOUS | sys::ES_SYSTEM_REQUIRED)
                    };
                    let _ = wait.recv();
                    unsafe { sys::SetThreadExecutionState(sys::ES_CONTINUOUS) };
                });
            Self { _release: release }
        }
        #[cfg(not(windows))]
        Self {}
    }
}

impl Default for KeepAwake {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_free_space() {
        assert!(free_space(&std::env::temp_dir()).unwrap() > 0);
        assert!(free_space(&std::env::temp_dir().join("definitely/missing")).is_none());
        drop(KeepAwake::new());
    }
}
