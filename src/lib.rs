#![cfg_attr(not(windows), allow(dead_code))]

// build 6916 / revision 11359858
const CLIENT_TIMESTAMP: u32 = 0x6b274c7c;
const CLIENT_SIZE: u32 = 0x447e000;
const CREATE_MOVE: usize = 0x1994e30;
const TEAM_COUNT: usize = 0x33fe7a8;
const TEAM_DATA: usize = 0x33fe7b0;
const FOW_COUNT: usize = 0x6c8;
const FOW_DATA: usize = 0x6d0;
const FOW_STRIDE: usize = 0x60;
const VISIBLE: usize = 0x41;
const MAX_TEAMS: i32 = 64;
const MAX_ENTRIES: i32 = 8192;
const ENTRIES_PER_READ: usize = 64;

fn entry_address(data: usize, count: i32, index: usize) -> Option<usize> {
    if data < 0x10000 || !(1..=MAX_ENTRIES).contains(&count) || index >= count as usize {
        return None;
    }
    data.checked_add(index.checked_mul(FOW_STRIDE)?)?
        .checked_add(VISIBLE)
}

fn hidden_entries(snapshot: &[u8]) -> impl Iterator<Item = usize> + '_ {
    snapshot
        .chunks(FOW_STRIDE)
        .enumerate()
        .filter_map(|(i, entry)| (entry.get(VISIBLE) == Some(&0)).then_some(i))
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::{
        ffi::c_void,
        mem::{size_of, MaybeUninit},
        ptr::null_mut,
        sync::atomic::{AtomicUsize, Ordering},
    };
    type Handle = *mut c_void;
    type CreateMove = unsafe extern "system" fn(*mut c_void, u32, u8);
    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
    static CLIENT: AtomicUsize = AtomicUsize::new(0);

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Handle;
        fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn ReadProcessMemory(
            process: Handle,
            base: *const c_void,
            out: *mut c_void,
            size: usize,
            done: *mut usize,
        ) -> i32;
        fn WriteProcessMemory(
            process: Handle,
            base: *mut c_void,
            data: *const c_void,
            size: usize,
            done: *mut usize,
        ) -> i32;
        fn CreateThread(
            attr: Handle,
            size: usize,
            start: unsafe extern "system" fn(Handle) -> u32,
            arg: Handle,
            flags: u32,
            id: *mut u32,
        ) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn DisableThreadLibraryCalls(h: Handle) -> i32;
        fn OutputDebugStringA(s: *const u8);
        fn Sleep(ms: u32);
    }
    extern "system" {
        fn MH_Initialize() -> i32;
        fn MH_CreateHook(
            target: *mut c_void,
            detour: *mut c_void,
            original: *mut *mut c_void,
        ) -> i32;
        fn MH_EnableHook(target: *mut c_void) -> i32;
    }
    unsafe fn read<T: Copy>(address: usize) -> Option<T> {
        if address < 0x10000 {
            return None;
        }
        let mut v = MaybeUninit::<T>::uninit();
        let mut done = 0;
        if ReadProcessMemory(
            GetCurrentProcess(),
            address as _,
            v.as_mut_ptr() as _,
            size_of::<T>(),
            &mut done,
        ) != 0
            && done == size_of::<T>()
        {
            Some(v.assume_init())
        } else {
            None
        }
    }
    unsafe fn set_visible(address: usize) {
        if read::<u8>(address) == Some(0) {
            let value = 1u8;
            let mut done = 0;
            WriteProcessMemory(
                GetCurrentProcess(),
                address as _,
                &value as *const u8 as _,
                1,
                &mut done,
            );
        }
    }
    unsafe fn read_bytes(address: usize, buffer: &mut [u8]) -> bool {
        if address < 0x10000 {
            return false;
        }
        let mut done = 0;
        ReadProcessMemory(
            GetCurrentProcess(),
            address as _,
            buffer.as_mut_ptr() as _,
            buffer.len(),
            &mut done,
        ) != 0
            && done == buffer.len()
    }
    unsafe fn client() -> Option<usize> {
        let name: Vec<u16> = "client.dll\0".encode_utf16().collect();
        let base = GetModuleHandleW(name.as_ptr()) as usize;
        let pe: i32 = read(base.checked_add(0x3c)?)?;
        if !(1..=0x1000).contains(&pe) {
            return None;
        }
        let nt = base.checked_add(pe as usize)?;
        if read::<u32>(nt)? != 0x4550
            || read::<u32>(nt + 8)? != CLIENT_TIMESTAMP
            || read::<u32>(nt + 0x50)? != CLIENT_SIZE
        {
            return None;
        }
        let start = base.checked_add(CREATE_MOVE)?;
        let sig: [u8; 15] = read(start)?;
        if sig[..4] != [0x85, 0xd2, 0x0f, 0x85]
            || sig[8..] != [0x48, 0x8b, 0xc4, 0x44, 0x88, 0x40, 0x18]
        {
            return None;
        }
        Some(base)
    }
    unsafe fn reveal(base: usize) {
        let Some(count) = read::<i32>(base + TEAM_COUNT) else {
            return;
        };
        if !(1..=MAX_TEAMS).contains(&count) {
            return;
        }
        let Some(teams) = read::<usize>(base + TEAM_DATA) else {
            return;
        };
        if teams < 0x10000 {
            return;
        }
        let mut snapshot = [0u8; ENTRIES_PER_READ * FOW_STRIDE];
        for i in 0..count as usize {
            let Some(team_slot) = teams.checked_add(i * size_of::<usize>()) else {
                break;
            };
            let Some(team) = read::<usize>(team_slot) else {
                continue;
            };
            if team < 0x10000 {
                continue;
            }
            let (Some(count_addr), Some(data_addr)) =
                (team.checked_add(FOW_COUNT), team.checked_add(FOW_DATA))
            else {
                continue;
            };
            let (Some(n), Some(data)) = (read::<i32>(count_addr), read::<usize>(data_addr)) else {
                continue;
            };
            if entry_address(data, n, n.saturating_sub(1) as usize).is_none() {
                continue;
            }
            for first in (0..n as usize).step_by(ENTRIES_PER_READ) {
                let entries = (n as usize - first).min(ENTRIES_PER_READ);
                let Some(start) = data.checked_add(first * FOW_STRIDE) else {
                    break;
                };
                let len = (entries - 1) * FOW_STRIDE + VISIBLE + 1;
                if !read_bytes(start, &mut snapshot[..len]) {
                    continue;
                }
                if read::<usize>(team_slot) != Some(team)
                    || read::<i32>(count_addr) != Some(n)
                    || read::<usize>(data_addr) != Some(data)
                {
                    break;
                }
                for j in hidden_entries(&snapshot[..len]) {
                    if let Some(address) = entry_address(data, n, first + j) {
                        set_visible(address);
                    }
                }
            }
        }
    }
    unsafe extern "system" fn create_move(input: *mut c_void, slot: u32, arg: u8) {
        let original = ORIGINAL.load(Ordering::Acquire);
        if original == 0 {
            return;
        }
        let call: CreateMove = std::mem::transmute(original);
        call(input, slot, arg);
        let base = CLIENT.load(Ordering::Acquire);
        if base != 0 {
            reveal(base);
        }
    }
    unsafe extern "system" fn worker(_: Handle) -> u32 {
        let mut pinned = null_mut();
        if GetModuleHandleExW(0x1 | 0x4, worker as *const () as *const u16, &mut pinned) == 0 {
            return 1;
        }
        let name: Vec<u16> = "client.dll\0".encode_utf16().collect();
        while GetModuleHandleW(name.as_ptr()).is_null() {
            Sleep(500);
        }
        let Some(base) = client() else {
            OutputDebugStringA(
                b"Minimap: unsupported client build or CreateMove signature.\0".as_ptr(),
            );
            return 1;
        };
        let target = (base + CREATE_MOVE) as *mut c_void;
        if MH_Initialize() != 0 {
            OutputDebugStringA(b"Minimap: MinHook initialization failed.\0".as_ptr());
            return 1;
        }
        let mut original: *mut c_void = null_mut();
        if MH_CreateHook(target, create_move as *mut c_void, &mut original) != 0
            || original.is_null()
        {
            OutputDebugStringA(b"Minimap: failed to create hook.\0".as_ptr());
            return 1;
        }
        ORIGINAL.store(original as usize, Ordering::Release);
        CLIENT.store(base, Ordering::Release);
        if MH_EnableHook(target) != 0 {
            OutputDebugStringA(b"Minimap: failed to enable hook.\0".as_ptr());
            return 1;
        }
        OutputDebugStringA(b"Minimap: visibility hook enabled.\0".as_ptr());
        0
    }
    #[no_mangle]
    pub unsafe extern "system" fn DllMain(module: Handle, reason: u32, _: Handle) -> i32 {
        if reason == 1 {
            DisableThreadLibraryCalls(module);
            let thread = CreateThread(null_mut(), 0, worker, null_mut(), 0, null_mut());
            if thread.is_null() {
                return 0;
            }
            CloseHandle(thread);
        }
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_and_offsets() {
        assert_eq!(entry_address(0x10000, 2, 0), Some(0x10041));
        assert_eq!(entry_address(0x10000, 2, 1), Some(0x100a1));
        assert_eq!(entry_address(0x10000, 2, 2), None);
        assert_eq!(entry_address(0x10000, 8193, 0), None);
        assert_eq!(entry_address(usize::MAX, 1, 0), None);
    }

    #[test]
    fn scan_visibility_bytes_including_partial_last_entry() {
        let mut bytes = vec![0xff; FOW_STRIDE * 2 + VISIBLE + 1];
        bytes[VISIBLE] = 0;
        bytes[FOW_STRIDE * 2 + VISIBLE] = 0;
        assert_eq!(hidden_entries(&bytes).collect::<Vec<_>>(), vec![0, 2]);
        bytes.truncate(FOW_STRIDE * 2 + VISIBLE);
        assert_eq!(hidden_entries(&bytes).collect::<Vec<_>>(), vec![0]);
    }
}
