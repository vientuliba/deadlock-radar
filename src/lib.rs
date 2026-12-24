#![cfg_attr(not(windows), allow(dead_code))]

// Deadlock build 6957 / revision 11367257.
const CLIENT_TIMESTAMP: u32 = 0x6b2cca9d;
const CLIENT_SIZE: u32 = 0x4659000;
const MINIMAP_VISIBLE_GETTER: usize = 0x9a4d00;
const MINIMAP_HEALTH_GETTER: usize = 0x993f70;
const ENTITY_LIST: usize = 0x37c5828;
const PAWN_VTABLE: usize = 0x28df7b0;
const CONTROLLER_VTABLE: usize = 0x29558c8;
const FOW_ENTITY_INDEX: usize = 0x30;
const FOW_CLASS: usize = 0x38;
const PAWN_CONTROLLER: usize = 0x1050;
const CONTROLLER_PAWN: usize = 0x8c0;
const PLAYER_DATA: usize = 0x908;
const PLAYER_MAX_HEALTH: usize = 0x10;
const PLAYER_HEALTH: usize = 0x54;
const PLAYER_ALIVE: usize = 0x74;
const CLASS_PLAYER: u32 = 0x1;
const CLASS_PLAYER_ALLY: u32 = 0x2;

fn is_player_class(class: u32) -> bool {
    matches!(class, CLASS_PLAYER | CLASS_PLAYER_ALLY)
}

fn alive_health_ratio(alive: u8, health: i32, maximum: i32) -> Option<f32> {
    if alive != 1 || health <= 0 || maximum <= 0 {
        return None;
    }
    Some((health as f32 / maximum as f32).min(1.0))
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
    type VisibleGetter = unsafe extern "system" fn(*const c_void) -> u8;
    type HealthGetter = unsafe extern "system" fn(*const c_void) -> f32;
    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
    static ORIGINAL_HEALTH: AtomicUsize = AtomicUsize::new(0);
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
        let mut value = MaybeUninit::<T>::uninit();
        let mut done = 0;
        if ReadProcessMemory(
            GetCurrentProcess(),
            address as _,
            value.as_mut_ptr() as _,
            size_of::<T>(),
            &mut done,
        ) != 0
            && done == size_of::<T>()
        {
            Some(value.assume_init())
        } else {
            None
        }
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
        // movzx eax, byte ptr [rcx+0x41]; ret
        if read::<[u8; 5]>(base.checked_add(MINIMAP_VISIBLE_GETTER)?)?
            != [0x0f, 0xb6, 0x41, 0x41, 0xc3]
        {
            return None;
        }
        Some(base)
    }

    // Entity identities are grouped into chunks of 512, with a 0x70-byte stride.
    unsafe fn entity(base: usize, index: u32) -> Option<(usize, u32)> {
        if index == 0 || index >= 0x7fff {
            return None;
        }
        let system: usize = read(base.checked_add(ENTITY_LIST)?)?;
        let chunk: usize = read(system.checked_add((index as usize >> 9) * 8)?)?;
        let identity = chunk.checked_add((index as usize & 0x1ff) * 0x70)?;
        let handle: u32 = read(identity.checked_add(0x10)?)?;
        if handle == u32::MAX || handle & 0x7fff != index {
            return None;
        }
        let object: usize = read(identity)?;
        if object < 0x10000 {
            return None;
        }
        Some((object, handle))
    }

    unsafe fn controller_health(entry: usize, base: usize) -> Option<f32> {
        if !is_player_class(read(entry.checked_add(FOW_CLASS)?)?) {
            return None;
        }
        let index: u32 = read(entry.checked_add(FOW_ENTITY_INDEX)?)?;
        let (pawn, pawn_handle) = entity(base, index)?;
        if read::<usize>(pawn)? != base.checked_add(PAWN_VTABLE)? {
            return None;
        }
        let controller_handle: u32 = read(pawn.checked_add(PAWN_CONTROLLER)?)?;
        let (controller, identity_handle) = entity(base, controller_handle & 0x7fff)?;
        if controller_handle != identity_handle
            || read::<usize>(controller)? != base.checked_add(CONTROLLER_VTABLE)?
            || read::<u32>(controller.checked_add(CONTROLLER_PAWN)?)? != pawn_handle
        {
            return None;
        }
        let data = controller.checked_add(PLAYER_DATA)?;
        alive_health_ratio(
            read(data.checked_add(PLAYER_ALIVE)?)?,
            read(data.checked_add(PLAYER_HEALTH)?)?,
            read(data.checked_add(PLAYER_MAX_HEALTH)?)?,
        )
    }

    unsafe extern "system" fn visible(entry: *const c_void) -> u8 {
        let class = (entry as usize)
            .checked_add(FOW_CLASS)
            .and_then(|address| read::<u32>(address));
        if class.is_some_and(is_player_class) {
            return 1;
        }
        let original = ORIGINAL.load(Ordering::Acquire);
        if original == 0 {
            return 0;
        }
        let call: VisibleGetter = std::mem::transmute(original);
        call(entry)
    }

    unsafe extern "system" fn health(entry: *const c_void) -> f32 {
        let original = ORIGINAL_HEALTH.load(Ordering::Acquire);
        if original == 0 {
            return 0.0;
        }
        let call: HealthGetter = std::mem::transmute(original);
        let value = call(entry);
        if value == 0.0 {
            let base = CLIENT.load(Ordering::Acquire);
            if base != 0 {
                if let Some(alive_health) = controller_health(entry as usize, base) {
                    return alive_health;
                }
            }
        }
        value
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
                b"Minimap: unsupported client build or visibility getter.\0".as_ptr(),
            );
            return 1;
        };
        let target = (base + MINIMAP_VISIBLE_GETTER) as *mut c_void;
        if MH_Initialize() != 0 {
            OutputDebugStringA(b"Minimap: MinHook initialization failed.\0".as_ptr());
            return 1;
        }
        let mut original: *mut c_void = null_mut();
        if MH_CreateHook(target, visible as *mut c_void, &mut original) != 0 || original.is_null() {
            OutputDebugStringA(b"Minimap: failed to create hook.\0".as_ptr());
            return 1;
        }
        ORIGINAL.store(original as usize, Ordering::Release);
        CLIENT.store(base, Ordering::Release);
        if MH_EnableHook(target) != 0 {
            OutputDebugStringA(b"Minimap: failed to enable hook.\0".as_ptr());
            return 1;
        }
        let health_target = (base + MINIMAP_HEALTH_GETTER) as *mut c_void;
        if read::<[u8; 5]>(health_target as usize) != Some([0x48, 0x83, 0xec, 0x38, 0xf3]) {
            OutputDebugStringA(
                b"Minimap: unsupported health getter; visibility hook remains active.\0".as_ptr(),
            );
            return 1;
        }
        let mut original_health: *mut c_void = null_mut();
        if MH_CreateHook(health_target, health as *mut c_void, &mut original_health) != 0
            || original_health.is_null()
        {
            OutputDebugStringA(b"Minimap: health hook creation failed.\0".as_ptr());
            return 1;
        }
        ORIGINAL_HEALTH.store(original_health as usize, Ordering::Release);
        if MH_EnableHook(health_target) != 0 {
            OutputDebugStringA(b"Minimap: health hook enable failed.\0".as_ptr());
            return 1;
        }
        OutputDebugStringA(b"Minimap: player visibility and health hooks enabled.\0".as_ptr());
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
    fn reveals_players_but_not_objectives_or_camps() {
        assert!(is_player_class(1));
        assert!(is_player_class(2));
        for class in [0, 5, 28, 29, 34, 35, 36, 37, 38, 45, 92, u32::MAX] {
            assert!(!is_player_class(class), "unexpected class {class}");
        }
    }

    #[test]
    fn health_fallback_requires_a_living_player_and_valid_health() {
        assert_eq!(alive_health_ratio(1, 50, 100), Some(0.5));
        assert_eq!(alive_health_ratio(1, 120, 100), Some(1.0));
        assert_eq!(alive_health_ratio(0, 50, 100), None);
        assert_eq!(alive_health_ratio(1, 0, 100), None);
        assert_eq!(alive_health_ratio(1, 50, 0), None);
    }
}
