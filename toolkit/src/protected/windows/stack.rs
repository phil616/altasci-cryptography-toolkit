//! Run the stack-only RustCrypto KDFs on committed, locked pages. The caller
//! passes references to the input/output buffers and receives only status.
use corosensei::{
    on_stack,
    stack::{DefaultStack, Stack},
};
use std::{io, slice};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_DECOMMIT, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock,
    VirtualProtect,
};
use zeroize::Zeroize;

const CAPACITY: usize = 128 * 1024;

pub(super) struct LockedStack {
    stack: DefaultStack,
    low: *mut u8,
}

impl LockedStack {
    pub(super) fn new() -> io::Result<Self> {
        let mut stack = DefaultStack::new(CAPACITY)?;
        let low = (stack.base().get() - CAPACITY) as *mut u8;
        // DefaultStack reserves additional inaccessible pages below this range.
        // Commit the entire usable stack up-front and replace its old soft guard.
        // The reserved bottom is a hard guard: it cannot grow into pageable space.
        let bottom = stack.limit().get();
        let guard = (low as usize)
            .checked_sub(bottom)
            .filter(|&size| size > 0)
            .ok_or_else(|| io::Error::other("缺少计算栈保护页"))?;
        let mut old = 0;
        unsafe {
            if VirtualAlloc(low.cast(), CAPACITY, MEM_COMMIT, PAGE_READWRITE).is_null()
                || VirtualProtect(low.cast(), CAPACITY, PAGE_READWRITE, &mut old) == 0
                || VirtualFree(bottom as *mut _, guard, MEM_DECOMMIT) == 0
                || VirtualLock(low.cast(), CAPACITY) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        stack.update_teb_fields(low as usize, 0);
        Ok(Self { stack, low })
    }
    pub(super) fn run<R>(&mut self, f: impl FnOnce() -> R) -> R {
        let result = on_stack(&mut self.stack, f);
        self.wipe();
        result
    }
    fn wipe(&mut self) {
        // We are back on the caller stack; nothing on the alternate stack is live.
        unsafe { slice::from_raw_parts_mut(self.low, CAPACITY) }.zeroize();
    }
}
impl Drop for LockedStack {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn switches_to_locked_region_and_erases_scratch() {
        let mut stack = LockedStack::new().unwrap();
        let addr = stack.run(|| {
            let scratch = std::hint::black_box([0xa5u8; 64]);
            std::hint::black_box(&scratch).as_ptr() as usize
        });
        assert!((stack.low as usize..stack.low as usize + CAPACITY).contains(&addr));
        let cleared = unsafe { slice::from_raw_parts(stack.low, CAPACITY) };
        assert!(cleared.iter().all(|&b| b == 0));
    }
}
