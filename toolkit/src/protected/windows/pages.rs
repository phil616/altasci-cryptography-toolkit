//! AWE pages owned by one input buffer. Page frame numbers are metadata, not secret data.
use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr, slice,
};
use windows_sys::Win32::System::SystemServices::MEM_PHYSICAL;
use windows_sys::Win32::{
    Foundation::{ERROR_NO_TOKEN, ERROR_SUCCESS, GetLastError},
    Security::{
        AdjustTokenPrivileges, ImpersonateSelf, LookupPrivilegeValueW, RevertToSelf,
        SE_LOCK_MEMORY_NAME, SE_PRIVILEGE_ENABLED, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    },
    System::{
        Memory::*,
        SystemInformation::{GetSystemInfo, SYSTEM_INFO},
        Threading::{GetCurrentProcess, GetCurrentThread, OpenThreadToken},
    },
};
use zeroize::Zeroize;

struct Impersonation;
impl Drop for Impersonation {
    fn drop(&mut self) {
        // Never continue GUI execution with a temporary impersonation token.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

fn thread_token(access: u32) -> io::Result<OwnedHandle> {
    let mut raw = ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), access, 1, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn lock_privilege() -> io::Result<Impersonation> {
    match thread_token(TOKEN_QUERY) {
        Err(e) if e.raw_os_error() == Some(ERROR_NO_TOKEN as i32) => {}
        _ => return Err(io::Error::other("当前线程已有令牌或无法检查令牌")),
    }
    if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = Impersonation;
    let token = thread_token(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)?;
    let mut request = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    request.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    unsafe {
        if LookupPrivilegeValueW(
            ptr::null(),
            SE_LOCK_MEMORY_NAME,
            &mut request.Privileges[0].Luid,
        ) == 0
            || AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &request,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            || GetLastError() != ERROR_SUCCESS
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(guard)
}

pub(super) struct AwePages {
    address: *mut c_void,
    frames: Vec<usize>,
    mapped: bool,
    size: usize,
}

impl AwePages {
    pub(super) fn new(size: usize) -> io::Result<Self> {
        let mut info = SYSTEM_INFO::default();
        unsafe {
            GetSystemInfo(&mut info);
        }
        let page_size = info.dwPageSize as usize;
        let count = size.div_ceil(page_size);
        let mut frames = vec![0; count];
        let _privilege = lock_privilege()?;
        let mut granted = count;
        if unsafe {
            AllocateUserPhysicalPages(GetCurrentProcess(), &mut granted, frames.as_mut_ptr())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // On success Windows may return fewer pages. Only those PFNs are ours to free.
        frames.truncate(granted);
        let mut pages = Self {
            address: ptr::null_mut(),
            frames,
            mapped: false,
            size,
        };
        if granted != count {
            return Err(io::Error::other("AWE 物理页配额不足"));
        }
        unsafe {
            pages.address = VirtualAlloc(
                ptr::null(),
                size,
                MEM_RESERVE | MEM_PHYSICAL,
                PAGE_READWRITE,
            );
            if pages.address.is_null()
                || MapUserPhysicalPages(pages.address, count, pages.frames.as_ptr()) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        pages.mapped = true;
        Ok(pages)
    }
    pub(super) fn bytes(&mut self) -> &mut [u8] {
        // Only fully mapped instances escape new(). The exclusive borrow spans the slice.
        unsafe { slice::from_raw_parts_mut(self.address.cast(), self.size) }
    }
}
impl Drop for AwePages {
    fn drop(&mut self) {
        unsafe {
            if self.mapped {
                self.bytes().zeroize();
            }
            // FreeUserPhysicalPages also unmaps any PFNs still in the AWE window.
            let mut count = self.frames.len();
            if count != 0 {
                FreeUserPhysicalPages(GetCurrentProcess(), &mut count, self.frames.as_ptr());
            }
            if !self.address.is_null() {
                VirtualFree(self.address, 0, MEM_RELEASE);
            }
        }
    }
}
