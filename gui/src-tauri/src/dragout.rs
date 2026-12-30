// Native Explorer drag-out for ARK-PS.
//
// WebView2 cannot hand real file paths to the Windows shell through HTML5
// drag-and-drop. The selected entries are extracted to a private temp
// directory and handed to OLE `DoDragDrop` via `SHCreateDataObject`, which
// produces a real `CF_HDROP` data object. The temp directory is removed once
// the drag finishes.
//
// The COM calls are raw `windows-sys` FFI because the high-level `windows`
// 0.62 binding for `SHCreateDataObject` no longer accepts the documented
// nullable inner data object.
//
// Security notes:
// - temp directory is per drag, under the user's %TEMP%, and is deleted;
// - only the explicitly selected entries are extracted;
// - extraction still goes through the core's path/ADS/symlink checks;
// - no password or key material is written anywhere.

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkps_core::{ArchiveSession, CancellationToken};
use windows_sys::core::{GUID, BOOL, HRESULT};
use windows_sys::Win32::Foundation::{
    DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, S_OK,
};
use windows_sys::Win32::System::Ole::{
    DoDragDrop, OleInitialize, OleUninitialize, DROPEFFECT_COPY, DROPEFFECT_NONE,
};
use windows_sys::Win32::UI::Shell::Common::ITEMIDLIST;
use windows_sys::Win32::UI::Shell::{ILFindLastID, ILFree, SHCreateDataObject, SHParseDisplayName};

use crate::UiError;

const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const IID_IDROPSOURCE: GUID = GUID::from_u128(0x00000121_0000_0000_c000_000000000046);
const IID_IDATAOBJECT: GUID = GUID::from_u128(0x0000010e_0000_0000_c000_000000000046);
const E_NOINTERFACE: HRESULT = 0x80004002_u32 as HRESULT;

#[repr(C)]
struct IDropSourceVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    query_continue_drag: unsafe extern "system" fn(*mut c_void, BOOL, u32) -> HRESULT,
    give_feedback: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
}

#[repr(C)]
struct DropSource {
    vtbl: *const IDropSourceVtbl,
    refs: u32,
}

unsafe extern "system" fn ds_query_interface(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return 0x80004003_u32 as HRESULT; // E_POINTER
    }
    let iid = &*iid;
    if guids_equal(iid, &IID_IUNKNOWN) || guids_equal(iid, &IID_IDROPSOURCE) {
        let src = this as *mut DropSource;
        (*src).refs += 1;
        *out = this;
        S_OK
    } else {
        *out = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn ds_add_ref(this: *mut c_void) -> u32 {
    let src = this as *mut DropSource;
    (*src).refs += 1;
    (*src).refs
}

unsafe extern "system" fn ds_release(this: *mut c_void) -> u32 {
    let src = this as *mut DropSource;
    (*src).refs = (*src).refs.saturating_sub(1);
    (*src).refs
}

unsafe extern "system" fn ds_query_continue_drag(
    _this: *mut c_void,
    escape_pressed: BOOL,
    key_state: u32,
) -> HRESULT {
    if escape_pressed != 0 {
        return DRAGDROP_S_CANCEL;
    }
    // MK_LBUTTON = 0x0001. No button means the user released -> drop.
    if key_state & 0x0001 == 0 {
        DRAGDROP_S_DROP
    } else {
        S_OK
    }
}

unsafe extern "system" fn ds_give_feedback(_this: *mut c_void, _effect: u32) -> HRESULT {
    DRAGDROP_S_USEDEFAULTCURSORS
}

static DROP_SOURCE_VTBL: IDropSourceVtbl = IDropSourceVtbl {
    query_interface: ds_query_interface,
    add_ref: ds_add_ref,
    release: ds_release,
    query_continue_drag: ds_query_continue_drag,
    give_feedback: ds_give_feedback,
};

fn guids_equal(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

fn drag_root() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("arkps-drag-{}-{}", std::process::id(), stamp))
}

/// Remove abandoned drag temp folders older than 24 hours. A drag that is
/// still in progress keeps its folder young, so this only sweeps leftovers
/// from a previous crash or an app that stayed open across days.
fn cleanup_stale_temp_dirs() {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let cutoff = Duration::from_secs(24 * 60 * 60);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("arkps-drag-") {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let Ok(modified) = meta.modified() else { continue };
        if modified
            .elapsed()
            .map(|age| age > cutoff)
            .unwrap_or(false)
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn top_level_children(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root)? {
        out.push(entry?.path());
    }
    out.sort();
    Ok(out)
}

/// Extract `paths` from the session into a private temp folder and return the
/// top-level items to hand to OLE. The session lock is released before the
/// drag starts, so the UI thread stays responsive.
pub fn prepare_drag(
    session: &mut ArchiveSession,
    paths: &[String],
) -> Result<(PathBuf, Vec<PathBuf>), UiError> {
    if paths.is_empty() {
        return Err(UiError::new("USAGE", "没有选择要拖出的条目。"));
    }

    cleanup_stale_temp_dirs();
    let root = drag_root();
    fs::create_dir_all(&root)
        .map_err(|e| UiError::new("IO", format!("无法创建临时拖出目录: {e}")))?;

    let cancel = CancellationToken::new();
    if let Err(e) = session.extract(&root, paths, &cancel, None) {
        let _ = fs::remove_dir_all(&root);
        return Err(e.into());
    }

    let children = match top_level_children(&root) {
        Ok(c) if !c.is_empty() => c,
        Ok(_) => {
            let _ = fs::remove_dir_all(&root);
            return Err(UiError::new("IO", "拖出失败：没有生成可拖动文件。"));
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&root);
            return Err(UiError::new("IO", format!("读取临时拖出目录失败: {e}")));
        }
    };
    Ok((root, children))
}

/// Start the native drag on the Tauri main thread and return immediately.
/// `DoDragDrop` runs its own message loop, so the Tauri main thread must not
/// wait for it. Cleanup runs on a background thread after a generous grace
/// period: Explorer copies asynchronously, so deleting the source as soon as
/// `DoDragDrop` returns can race a slow copy (large file, USB target) and
/// truncate or abort it. Leftovers from a crash are swept after 24 hours.
pub fn start_drag_on_main(root: PathBuf, children: Vec<PathBuf>) {
    let result = unsafe { run_ole_drag(&root, &children) };
    if let Err(e) = &result {
        eprintln!("arkps drag-out: {e}");
    }
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(15 * 60));
        let _ = fs::remove_dir_all(&root);
    });
}

unsafe fn run_ole_drag(root: &Path, children: &[PathBuf]) -> Result<(), String> {
    // OLE drag requires an STA. S_OK (0) means we initialized it and must
    // balance it; S_FALSE means it was already initialized by the host.
    let ole_owned = OleInitialize(std::ptr::null()) == S_OK;

    // SHCreateDataObject wants the containing folder PIDL plus child PIDLs
    // relative to that folder. Absolute PIDLs with a null folder are not
    // understood by Explorer's drop target.
    let mut folder_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
    let root_w = wide(root);
    let hr = SHParseDisplayName(
        root_w.as_ptr(),
        std::ptr::null_mut(),
        &mut folder_pidl,
        0,
        std::ptr::null_mut(),
    );
    if hr < 0 || folder_pidl.is_null() {
        if ole_owned {
            OleUninitialize();
        }
        return Err(format!("SHParseDisplayName(folder) failed: 0x{:08x}", hr as u32));
    }

    let mut absolute: Vec<*const ITEMIDLIST> = Vec::with_capacity(children.len());
    let mut relative: Vec<*const ITEMIDLIST> = Vec::with_capacity(children.len());
    for child in children {
        let w = wide(child);
        let mut pidl: *mut ITEMIDLIST = std::ptr::null_mut();
        let hr = SHParseDisplayName(
            w.as_ptr(),
            std::ptr::null_mut(),
            &mut pidl,
            0,
            std::ptr::null_mut(),
        );
        if hr < 0 || pidl.is_null() {
            for p in absolute.drain(..) {
                ILFree(p);
            }
            ILFree(folder_pidl);
            if ole_owned {
                OleUninitialize();
            }
            return Err(format!("SHParseDisplayName failed: 0x{:08x}", hr as u32));
        }
        relative.push(ILFindLastID(pidl) as *const ITEMIDLIST);
        absolute.push(pidl as *const ITEMIDLIST);
    }

    let mut data: *mut c_void = std::ptr::null_mut();
    let hr = SHCreateDataObject(
        folder_pidl,
        relative.len() as u32,
        relative.as_ptr(),
        std::ptr::null_mut(),
        &IID_IDATAOBJECT,
        &mut data,
    );
    if hr < 0 || data.is_null() {
        for p in absolute.drain(..) {
            ILFree(p);
        }
        ILFree(folder_pidl);
        if ole_owned {
            OleUninitialize();
        }
        return Err(format!("SHCreateDataObject failed: 0x{:08x}", hr as u32));
    }

    let mut source = DropSource {
        vtbl: &DROP_SOURCE_VTBL,
        refs: 1,
    };
    let mut effect: u32 = DROPEFFECT_COPY;
    let hr = DoDragDrop(
        data,
        &mut source as *mut DropSource as *mut c_void,
        DROPEFFECT_COPY,
        &mut effect,
    );

    // Release the shell data object.
    let vtbl = *(data as *const *const IUnknownVtbl);
    if !vtbl.is_null() {
        ((*vtbl).release)(data);
    }
    for p in absolute {
        ILFree(p);
    }
    ILFree(folder_pidl);
    if ole_owned {
        OleUninitialize();
    }

    if hr == DRAGDROP_S_DROP
        || hr == DRAGDROP_S_CANCEL
        || hr == S_OK
        || effect == DROPEFFECT_NONE
    {
        Ok(())
    } else {
        Err(format!(
            "DoDragDrop failed: hr=0x{:08x} effect={}",
            hr as u32, effect
        ))
    }
}




