//! Operating-system protection for interactive secret entry and raw key bytes.
use crate::crypto::Result;
use memmap2::MmapMut;
use std::ops::{Deref, DerefMut};
use zeroize::Zeroize;

/// A dedicated anonymous mapping, locked before the first secret is written.
pub struct LockedBytes(MmapMut);

impl LockedBytes {
    pub fn new(size: usize) -> Result<Self> {
        let map = MmapMut::map_anon(size)?;
        #[cfg(unix)]
        map.lock()
            .map_err(|e| format!("锁页失败，请检查 memlock 限额：{e}"))?;
        #[cfg(target_os = "linux")]
        map.advise(memmap2::Advice::DontDump)?;
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Memory::VirtualLock;
            // The mapping is committed and remains at this address until drop.
            if unsafe { VirtualLock(map.as_ptr().cast(), map.len()) } == 0 {
                return Err(format!(
                    "VirtualLock 失败，请检查进程工作集配额：{}",
                    std::io::Error::last_os_error()
                )
                .into());
            }
        }
        Ok(Self(map))
    }
}
impl Deref for LockedBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl DerefMut for LockedBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}
impl Drop for LockedBytes {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
        // Unmapping also releases the OS page lock.
    }
}

#[cfg(target_os = "linux")]
fn check_platform() -> Result<()> {
    let swaps = std::fs::read_to_string("/proc/swaps")?;
    if swaps
        .lines()
        .next()
        .is_none_or(|line| !line.starts_with("Filename"))
        || swaps.lines().skip(1).any(|line| !line.trim().is_empty())
    {
        return Err("无法确认 swap 已关闭。请在关闭 swap 的离线工作站上输入秘密。".into());
    }
    // This flag applies to our own process and requires no elevated identity.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(windows)]
fn check_platform() -> Result<()> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::ProcessStatus::{ENUM_PAGE_FILE_INFORMATION, EnumPageFilesW};
    unsafe extern "system" fn found(
        context: *mut c_void,
        _: *mut ENUM_PAGE_FILE_INFORMATION,
        _: *const u16,
    ) -> i32 {
        // EnumPageFilesW invokes the callback synchronously with our local flag.
        unsafe {
            *context.cast::<bool>() = true;
        }
        1
    }
    let mut active = false;
    if unsafe { EnumPageFilesW(Some(found), (&raw mut active).cast()) } == 0 {
        return Err(format!(
            "无法检查 Windows 分页文件：{}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    if active {
        return Err("检测到 Windows 分页文件。请在无活动分页文件的工作站输入秘密，以覆盖输入框及 OpenSSL 的临时副本。".into());
    }
    Ok(())
}

pub fn protect_entry() -> Result<()> {
    if openssl::version::number() >> 28 != 3 {
        return Err("真实密钥模式需要 OpenSSL 3.x".into());
    }
    check_platform()?;
    // Check the actual lock permission before exposing a secret input field.
    LockedBytes::new(32)?;
    Ok(())
}
