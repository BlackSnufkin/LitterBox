//! Hidden `--load-dll` mode: load a DLL, call one export with the classic
//! rundll32 signature, and exit. Unlike rundll32.exe, LoadLibrary failures
//! return an error code silently instead of opening a modal RunDLL dialog
//! that would block the run until a human dismisses it.

use std::path::Path;

#[cfg(target_os = "windows")]
pub fn run(dll_path: &Path, entry: &str, cmdline: &str) -> i32 {
    use std::ffi::{c_void, CString};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetErrorMode(u_mode: u32) -> u32;
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
        fn FreeLibrary(h_module: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;

    unsafe {
        // Suppress any loader hard-error dialog for missing dependencies too.
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    }

    let mut wide: Vec<u16> = dll_path.as_os_str().encode_wide().collect();
    wide.push(0);

    let module = unsafe { LoadLibraryW(wide.as_ptr()) };
    if module.is_null() {
        let err = unsafe { GetLastError() };
        eprintln!(
            "LoadLibrary failed for {} (Win32 error {err})",
            dll_path.display()
        );
        return 1;
    }

    let proc_name = if let Some(ordinal) = entry.strip_prefix('#') {
        match ordinal.parse::<u16>() {
            Ok(n) => n as usize as *const u8,
            Err(_) => {
                eprintln!("Invalid DLL export ordinal: {entry}");
                unsafe { FreeLibrary(module) };
                return 1;
            }
        }
    } else {
        match CString::new(entry) {
            Ok(name) => name.into_raw() as *const u8,
            Err(_) => {
                eprintln!("Invalid DLL export name: {entry}");
                unsafe { FreeLibrary(module) };
                return 1;
            }
        }
    };

    let proc_addr = unsafe { GetProcAddress(module, proc_name) };
    if !proc_name.is_null() && !entry.starts_with('#') {
        // Reclaim the CString allocated above via into_raw().
        unsafe { drop(CString::from_raw(proc_name as *mut i8)) };
    }
    if proc_addr.is_null() {
        let err = unsafe { GetLastError() };
        eprintln!(
            "GetProcAddress failed for export '{entry}' in {} (Win32 error {err})",
            dll_path.display()
        );
        unsafe { FreeLibrary(module) };
        return 1;
    }

    let cmdline_c = CString::new(cmdline.replace('\0', " ")).unwrap_or_default();
    type EntryFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *const i8, i32);
    let entry_fn: EntryFn = unsafe { std::mem::transmute(proc_addr) };
    unsafe {
        entry_fn(null_mut(), module, cmdline_c.as_ptr(), 1);
        FreeLibrary(module);
    }
    0
}

#[cfg(not(target_os = "windows"))]
pub fn run(_dll_path: &Path, _entry: &str, _cmdline: &str) -> i32 {
    eprintln!("--load-dll is only supported on Windows");
    1
}
