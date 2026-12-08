#![allow(non_snake_case, dead_code)]
//! Минимальные FFI-объявления Win32 (без внешних крейтов), чтобы сборка не зависела от версий обёрток.

use std::ffi::c_void;

pub type Handle = *mut c_void;
pub const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileIdDescriptor {
    pub dw_size: u32,
    pub ty: i32,
    pub id: i64,
    pub pad: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MemoryBasicInformation {
    pub base: usize,
    pub alloc_base: usize,
    pub alloc_protect: u32,
    pub align1: u32,
    pub region_size: usize,
    pub state: u32,
    pub protect: u32,
    pub ty: u32,
    pub align2: u32,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disposition: u32,
        flags: u32,
        tmpl: Handle,
    ) -> Handle;
    pub fn DeviceIoControl(
        h: Handle,
        code: u32,
        inbuf: *const c_void,
        inlen: u32,
        outbuf: *mut c_void,
        outlen: u32,
        returned: *mut u32,
        ov: *mut c_void,
    ) -> i32;
    pub fn CloseHandle(h: Handle) -> i32;
    pub fn GetFinalPathNameByHandleW(h: Handle, buf: *mut u16, len: u32, flags: u32) -> u32;
    pub fn OpenFileById(
        vol: Handle,
        id: *const FileIdDescriptor,
        access: u32,
        share: u32,
        sa: *mut c_void,
        flags: u32,
    ) -> Handle;
    pub fn GetLogicalDrives() -> u32;
    pub fn GetDriveTypeW(root: *const u16) -> u32;
    pub fn SetConsoleOutputCP(cp: u32) -> i32;
    pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    pub fn VirtualQueryEx(
        h: Handle,
        addr: *const c_void,
        mbi: *mut MemoryBasicInformation,
        len: usize,
    ) -> usize;
    pub fn ReadProcessMemory(
        h: Handle,
        addr: *const c_void,
        buf: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn ShellExecuteW(
        hwnd: *mut c_void,
        op: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> Handle;
    pub fn IsUserAnAdmin() -> i32;
}
