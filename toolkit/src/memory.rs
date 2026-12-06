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
pub fn check_platform() -> Result<()> {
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

#[cfg(target_os = "linux")]
pub fn protect_entry() -> Result<()> {
    if openssl::version::number() >> 28 != 3 {
        return Err("真实密钥模式需要 OpenSSL 3.x".into());
    }
    check_platform()?;
    // Check the actual lock permission before exposing a secret input field.
    LockedBytes::new(32)?;
    Ok(())
}
