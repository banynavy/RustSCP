//! Dragging files that are not on this computer out to Explorer and other programs.
//!
//! The data object offers "virtual files": a list of names and, for each file, a stream that is
//! read only when the drop target asks for it. Nothing is downloaded before the drop, and the
//! target writes the files itself, with its own progress window and conflict questions.
//!
//! The object lives in the multithreaded COM apartment. `DoDragDrop` has to run on the window
//! thread, but the target then calls the object on RPC threads, so reading from a slow server never
//! blocks the window. For the same reason the object is not agile: an agile one would be bound to
//! the window thread when it is handed to another process.

use crate::{DragContents, DragFile, DragOutcome, WinShellError, WinShellResult};
use std::io::Read;
use std::mem::ManuallyDrop;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::SystemTime;
use windows::Win32::Foundation::{
    DATA_S_SAMEFORMATETC, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS,
    DV_E_FORMATETC, DV_E_LINDEX, E_FAIL, E_NOTIMPL, E_POINTER, E_UNEXPECTED, FILETIME, HGLOBAL,
    HWND, OLE_E_ADVISENOTSUPPORTED, POINT, STG_E_ACCESSDENIED, STG_E_INVALIDFUNCTION,
    STG_E_READFAULT, S_FALSE, S_OK,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
use windows::Win32::System::Com::{
    CoIncrementMTAUsage, CoInitializeEx, CoTaskMemAlloc, CoUninitialize, IAdviseSink, IBindCtx,
    IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA, ISequentialStream_Impl, IStream,
    IStream_Impl, COINIT_MULTITHREADED, DATADIR_GET, DVASPECT_CONTENT, FORMATETC, LOCKTYPE,
    STATFLAG, STATFLAG_NONAME, STATSTG, STGC, STGMEDIUM, STGMEDIUM_0, STGTY_STREAM, STREAM_SEEK,
    STREAM_SEEK_CUR, STREAM_SEEK_SET, TYMED_HGLOBAL, TYMED_ISTREAM,
};
use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GHND};
use windows::Win32::System::Ole::{
    DoDragDrop, IDropSource, IDropSource_Impl, OleInitialize, OleUninitialize, DROPEFFECT,
    DROPEFFECT_COPY, DROPEFFECT_NONE,
};
use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
use windows::Win32::UI::Input::KeyboardAndMouse::SetCapture;
use windows::Win32::UI::Shell::{
    IDataObjectAsyncCapability, IDataObjectAsyncCapability_Impl, SHCreateStdEnumFmtEtc,
    CFSTR_FILECONTENTS, CFSTR_FILEDESCRIPTORW, CFSTR_PREFERREDDROPEFFECT, FD_ATTRIBUTES,
    FD_FILESIZE, FD_PROGRESSUI, FD_UNICODE, FD_WRITESTIME, FILEDESCRIPTORW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetCursorPos, WindowFromPoint, GA_ROOT,
};
use windows_core::{implement, AgileReference, Ref, BOOL, HRESULT, PWSTR};

type ComResult<T> = windows_core::Result<T>;

/// Characters in `FILEDESCRIPTORW::cFileName`, with the terminating zero.
const MAX_NAME_UNITS: usize = 260;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A panic must not cross the COM boundary, e.g. when the program is just being closed.
fn no_panic<T>(call: impl FnOnce() -> Result<T, HRESULT>) -> Result<T, HRESULT> {
    catch_unwind(AssertUnwindSafe(call)).unwrap_or(Err(E_UNEXPECTED))
}

/// 100 ns units since 1601, as in `FILETIME`.
fn to_filetime(time: SystemTime) -> Option<FILETIME> {
    const UNIX_EPOCH_SECS: u64 = 11_644_473_600;
    let since_epoch = time.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    let ticks = (since_epoch.as_secs().checked_add(UNIX_EPOCH_SECS)?)
        .checked_mul(10_000_000)?
        .checked_add(u64::from(since_epoch.subsec_nanos()) / 100)?;
    Some(FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    })
}

fn describe(file: &DragFile) -> Option<FILEDESCRIPTORW> {
    let mut out = FILEDESCRIPTORW::default();
    let name: Vec<u16> = file.path.encode_utf16().collect();
    if name.is_empty() || name.len() >= MAX_NAME_UNITS {
        return None;
    }
    let mut buffer = [0u16; MAX_NAME_UNITS];
    buffer[..name.len()].copy_from_slice(&name);
    out.cFileName = buffer;

    let mut flags = FD_ATTRIBUTES.0 | FD_PROGRESSUI.0 | FD_UNICODE.0;
    out.dwFileAttributes = if file.is_dir {
        FILE_ATTRIBUTE_DIRECTORY.0
    } else {
        FILE_ATTRIBUTE_NORMAL.0
    };
    if let Some(size) = file.size.filter(|_| !file.is_dir) {
        flags |= FD_FILESIZE.0;
        out.nFileSizeHigh = (size >> 32) as u32;
        out.nFileSizeLow = size as u32;
    }
    if let Some(time) = file.modified.and_then(to_filetime) {
        flags |= FD_WRITESTIME.0;
        out.ftLastWriteTime = time;
    }
    out.dwFlags = flags as u32;
    Some(out)
}

fn global_from_bytes(parts: &[&[u8]]) -> Result<HGLOBAL, HRESULT> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    // SAFETY: The block is `total` bytes long and stays locked while it is being filled.
    unsafe {
        let block = GlobalAlloc(GHND, total.max(1)).map_err(|e| e.code())?;
        let mut target = GlobalLock(block).cast::<u8>();
        if target.is_null() {
            return Err(E_FAIL);
        }
        for part in parts {
            std::ptr::copy_nonoverlapping(part.as_ptr(), target, part.len());
            target = target.add(part.len());
        }
        let _ = GlobalUnlock(block);
        Ok(block)
    }
}

fn file_group_descriptor(files: &[DragFile]) -> Result<HGLOBAL, HRESULT> {
    let items: Vec<FILEDESCRIPTORW> = files
        .iter()
        .map(describe)
        .collect::<Option<_>>()
        .ok_or(E_FAIL)?;
    let count = u32::try_from(items.len()).map_err(|_| E_FAIL)?.to_ne_bytes();
    // SAFETY: FILEDESCRIPTORW is packed plain data. FILEGROUPDESCRIPTORW is the count followed by
    // the items without any padding.
    let bytes = unsafe {
        std::slice::from_raw_parts(items.as_ptr().cast::<u8>(), std::mem::size_of_val(&items[..]))
    };
    global_from_bytes(&[&count, bytes])
}

#[derive(Clone, Copy)]
struct Formats {
    descriptor: u16,
    contents: u16,
    preferred_effect: u16,
}

impl Formats {
    fn get() -> Self {
        // SAFETY: The names are zero-terminated constants. Registered formats are 0xC000..=0xFFFF.
        unsafe {
            Self {
                descriptor: RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW) as u16,
                contents: RegisterClipboardFormatW(CFSTR_FILECONTENTS) as u16,
                preferred_effect: RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT) as u16,
            }
        }
    }

    fn list(self) -> [FORMATETC; 3] {
        let format = |cf: u16, tymed: i32| FORMATETC {
            cfFormat: cf,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: tymed as u32,
        };
        [
            format(self.descriptor, TYMED_HGLOBAL.0),
            format(self.contents, TYMED_ISTREAM.0),
            format(self.preferred_effect, TYMED_HGLOBAL.0),
        ]
    }
}

/// What the dragging side has to know about the fate of the data object.
#[derive(Default)]
struct DropState {
    /// The target copies in the background and reports the end itself.
    async_started: AtomicBool,
    in_operation: AtomicBool,
}

#[implement(IDataObject, IDataObjectAsyncCapability, Agile = false)]
struct VirtualFiles {
    contents: Arc<dyn DragContents>,
    files: OnceLock<Option<Vec<DragFile>>>,
    formats: Formats,
    async_mode: AtomicBool,
    state: Arc<DropState>,
}

impl VirtualFiles {
    fn files(&self) -> Result<&[DragFile], HRESULT> {
        self.files
            .get_or_init(|| {
                let files = self.contents.files()?;
                if let Some(long) = files.iter().find(|f| describe(f).is_none()) {
                    self.contents.failed(&format!(
                        "The path is too long to be dropped to another program: {}",
                        long.path
                    ));
                    return None;
                }
                Some(files)
            })
            .as_deref()
            .ok_or(E_FAIL)
    }

    fn check(&self, format: &FORMATETC) -> Result<(), HRESULT> {
        self.formats
            .list()
            .iter()
            .any(|f| {
                f.cfFormat == format.cfFormat
                    && f.dwAspect == format.dwAspect
                    && f.tymed & format.tymed != 0
            })
            .then_some(())
            .ok_or(DV_E_FORMATETC)
    }

    fn data(&self, format: &FORMATETC) -> Result<STGMEDIUM, HRESULT> {
        self.check(format)?;
        let global = |block: HGLOBAL| STGMEDIUM {
            tymed: TYMED_HGLOBAL.0 as u32,
            u: STGMEDIUM_0 { hGlobal: block },
            pUnkForRelease: ManuallyDrop::new(None),
        };
        if format.cfFormat == self.formats.preferred_effect {
            return global_from_bytes(&[&DROPEFFECT_COPY.0.to_ne_bytes()]).map(global);
        }
        let files = self.files()?;
        if format.cfFormat == self.formats.descriptor {
            return file_group_descriptor(files).map(global);
        }

        // Some targets do not give an index when there is only one file.
        let index = match usize::try_from(format.lindex) {
            Ok(index) => index,
            Err(_) if files.len() == 1 => 0,
            Err(_) => return Err(DV_E_LINDEX),
        };
        let file = files
            .get(index)
            .filter(|f| !f.is_dir)
            .ok_or(DV_E_LINDEX)?;
        let reader = self.contents.open(index).ok_or(STG_E_ACCESSDENIED)?;
        let stream: IStream = RemoteStream {
            contents: Arc::clone(&self.contents),
            index,
            file: file.clone(),
            state: Mutex::new(StreamState {
                reader: Some(reader),
                position: 0,
            }),
        }
        .into();
        Ok(STGMEDIUM {
            tymed: TYMED_ISTREAM.0 as u32,
            u: STGMEDIUM_0 {
                pstm: ManuallyDrop::new(Some(stream)),
            },
            pUnkForRelease: ManuallyDrop::new(None),
        })
    }
}

#[allow(non_snake_case)]
impl IDataObject_Impl for VirtualFiles_Impl {
    fn GetData(&self, format: *const FORMATETC) -> ComResult<STGMEDIUM> {
        // SAFETY: COM passes a valid pointer or null.
        let format = unsafe { format.as_ref() }.ok_or(E_POINTER)?;
        Ok(no_panic(|| self.data(format))?)
    }

    fn GetDataHere(&self, _format: *const FORMATETC, _medium: *mut STGMEDIUM) -> ComResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, format: *const FORMATETC) -> HRESULT {
        // SAFETY: COM passes a valid pointer or null.
        match unsafe { format.as_ref() } {
            Some(format) => self.check(format).err().unwrap_or(S_OK),
            None => E_POINTER,
        }
    }

    fn GetCanonicalFormatEtc(&self, _input: *const FORMATETC, output: *mut FORMATETC) -> HRESULT {
        // SAFETY: COM passes a valid pointer or null.
        if let Some(output) = unsafe { output.as_mut() } {
            output.ptd = std::ptr::null_mut();
        }
        DATA_S_SAMEFORMATETC
    }

    fn SetData(&self, _: *const FORMATETC, _: *const STGMEDIUM, _: BOOL) -> ComResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, direction: u32) -> ComResult<IEnumFORMATETC> {
        if direction != DATADIR_GET.0 as u32 {
            return Err(E_NOTIMPL.into());
        }
        // SAFETY: The formats are copied by the callee.
        unsafe { SHCreateStdEnumFmtEtc(&self.formats.list()) }
    }

    fn DAdvise(&self, _: *const FORMATETC, _: u32, _: Ref<IAdviseSink>) -> ComResult<u32> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn DUnadvise(&self, _connection: u32) -> ComResult<()> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn EnumDAdvise(&self) -> ComResult<IEnumSTATDATA> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
}

/// Lets Explorer copy on a background thread instead of blocking its window.
#[allow(non_snake_case)]
impl IDataObjectAsyncCapability_Impl for VirtualFiles_Impl {
    fn SetAsyncMode(&self, enable: BOOL) -> ComResult<()> {
        self.async_mode.store(enable.as_bool(), Ordering::Release);
        Ok(())
    }

    fn GetAsyncMode(&self) -> ComResult<BOOL> {
        Ok(self.async_mode.load(Ordering::Acquire).into())
    }

    fn StartOperation(&self, _reserved: Ref<IBindCtx>) -> ComResult<()> {
        self.state.async_started.store(true, Ordering::Release);
        self.state.in_operation.store(true, Ordering::Release);
        Ok(())
    }

    fn InOperation(&self) -> ComResult<BOOL> {
        Ok(self.state.in_operation.load(Ordering::Acquire).into())
    }

    fn EndOperation(&self, result: HRESULT, _: Ref<IBindCtx>, _effects: u32) -> ComResult<()> {
        self.state.in_operation.store(false, Ordering::Release);
        let _ = no_panic(|| {
            self.contents.finished(result.is_ok());
            Ok(())
        });
        Ok(())
    }
}

struct StreamState {
    reader: Option<Box<dyn Read + Send>>,
    position: u64,
}

#[implement(IStream, Agile = false)]
struct RemoteStream {
    contents: Arc<dyn DragContents>,
    index: usize,
    file: DragFile,
    state: Mutex<StreamState>,
}

impl RemoteStream {
    /// Fills the whole buffer unless the file ends, because some targets take a short read for
    /// the end of the file.
    fn fill(&self, buffer: &mut [u8]) -> Result<usize, HRESULT> {
        let mut state = lock(&self.state);
        let mut filled = 0;
        while filled < buffer.len() {
            let reader = state.reader.as_mut().ok_or(STG_E_READFAULT)?;
            match reader.read(&mut buffer[filled..]) {
                Ok(0) => {
                    let end = state.position + filled as u64;
                    if self.file.size.is_some_and(|size| end < size) {
                        // Without the error the target would keep a truncated file.
                        state.reader = None;
                        self.contents.failed(&format!(
                            "{}: the server sent only {end} bytes",
                            self.file.path
                        ));
                        return Err(STG_E_READFAULT);
                    }
                    break;
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    state.reader = None;
                    self.contents.failed(&format!("{}: {e}", self.file.path));
                    return Err(STG_E_READFAULT);
                }
            }
        }
        state.position += filled as u64;
        Ok(filled)
    }
}

#[allow(non_snake_case)]
impl ISequentialStream_Impl for RemoteStream_Impl {
    fn Read(&self, target: *mut core::ffi::c_void, size: u32, read: *mut u32) -> HRESULT {
        if target.is_null() {
            return E_POINTER;
        }
        // SAFETY: The caller provides a buffer of `size` bytes.
        let buffer = unsafe { std::slice::from_raw_parts_mut(target.cast::<u8>(), size as usize) };
        let result = no_panic(|| self.fill(buffer));
        if !read.is_null() {
            // SAFETY: Checked for null; the caller provides a writable counter.
            unsafe { *read = result.unwrap_or(0) as u32 };
        }
        match result {
            Ok(n) if n < size as usize => S_FALSE,
            Ok(_) => S_OK,
            Err(code) => code,
        }
    }

    fn Write(&self, _: *const core::ffi::c_void, _: u32, _: *mut u32) -> HRESULT {
        STG_E_ACCESSDENIED
    }
}

#[allow(non_snake_case)]
impl IStream_Impl for RemoteStream_Impl {
    /// Only what targets use in practice: asking for the position and starting over.
    fn Seek(&self, offset: i64, origin: STREAM_SEEK, new_position: *mut u64) -> ComResult<()> {
        let position = no_panic(|| {
            let mut state = lock(&self.state);
            let current = i64::try_from(state.position).unwrap_or(i64::MAX);
            let wanted = match origin {
                STREAM_SEEK_SET => offset,
                STREAM_SEEK_CUR => current.saturating_add(offset),
                _ => return Err(STG_E_INVALIDFUNCTION),
            };
            if wanted == 0 && current != 0 {
                state.reader = Some(self.contents.open(self.index).ok_or(STG_E_ACCESSDENIED)?);
                state.position = 0;
            } else if wanted != current {
                return Err(STG_E_INVALIDFUNCTION);
            }
            Ok(state.position)
        })?;
        if !new_position.is_null() {
            // SAFETY: Checked for null; the caller provides a writable position.
            unsafe { *new_position = position };
        }
        Ok(())
    }

    fn SetSize(&self, _size: u64) -> ComResult<()> {
        Err(STG_E_ACCESSDENIED.into())
    }

    fn CopyTo(
        &self,
        target: Ref<IStream>,
        size: u64,
        read: *mut u64,
        written: *mut u64,
    ) -> ComResult<()> {
        let target = target.ok()?;
        let mut buffer = vec![0u8; 256 * 1024];
        let mut copied = 0u64;
        let mut result = Ok(());
        while copied < size {
            let want = usize::try_from(size - copied).map_or(buffer.len(), |n| n.min(buffer.len()));
            let got = match no_panic(|| self.fill(&mut buffer[..want])) {
                Ok(got) => got,
                Err(code) => {
                    result = Err(code.into());
                    break;
                }
            };
            let mut stored = 0;
            // SAFETY: The buffer holds `got` bytes.
            let code = unsafe {
                target.Write(buffer.as_ptr().cast(), got as u32, Some(&mut stored))
            };
            copied += u64::from(stored);
            if code.is_err() || (stored as usize) < got {
                result = Err(if code.is_err() { code } else { E_FAIL }.into());
                break;
            }
            if got < want {
                break;
            }
        }
        // SAFETY: Checked for null; the caller provides writable counters.
        unsafe {
            if !read.is_null() {
                *read = copied;
            }
            if !written.is_null() {
                *written = copied;
            }
        }
        result
    }

    fn Commit(&self, _flags: &STGC) -> ComResult<()> {
        Ok(())
    }

    fn Revert(&self) -> ComResult<()> {
        Ok(())
    }

    fn LockRegion(&self, _offset: u64, _size: u64, _kind: &LOCKTYPE) -> ComResult<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn UnlockRegion(&self, _offset: u64, _size: u64, _kind: u32) -> ComResult<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn Stat(&self, target: *mut STATSTG, flags: &STATFLAG) -> ComResult<()> {
        // SAFETY: COM passes a valid pointer or null.
        let target = unsafe { target.as_mut() }.ok_or(E_POINTER)?;
        *target = STATSTG {
            r#type: STGTY_STREAM.0 as u32,
            cbSize: self.file.size.unwrap_or(0),
            mtime: self.file.modified.and_then(to_filetime).unwrap_or_default(),
            ..Default::default()
        };
        if *flags != STATFLAG_NONAME {
            let name: Vec<u16> = self.file.path.encode_utf16().chain([0]).collect();
            // SAFETY: The block has room for `name`; the caller frees it with CoTaskMemFree.
            unsafe {
                let block = CoTaskMemAlloc(std::mem::size_of_val(&name[..])).cast::<u16>();
                if !block.is_null() {
                    std::ptr::copy_nonoverlapping(name.as_ptr(), block, name.len());
                    target.pwcsName = PWSTR(block);
                }
            }
        }
        Ok(())
    }

    fn Clone(&self) -> ComResult<IStream> {
        Err(E_NOTIMPL.into())
    }
}

#[implement(IDropSource)]
struct DragSource {
    window: isize,
    returned: Arc<AtomicBool>,
}

#[allow(non_snake_case)]
impl IDropSource_Impl for DragSource_Impl {
    fn QueryContinueDrag(&self, escape: BOOL, keys: MODIFIERKEYS_FLAGS) -> HRESULT {
        let over_own_window = !cursor_outside_window(self.window);
        if escape.as_bool() {
            DRAGDROP_S_CANCEL
        } else if keys.0 & MK_LBUTTON.0 == 0 {
            if over_own_window {
                DRAGDROP_S_CANCEL
            } else {
                DRAGDROP_S_DROP
            }
        } else if over_own_window {
            // Inside its own window the program drags on its own, e.g. to the local panel.
            self.returned.store(true, Ordering::Release);
            DRAGDROP_S_CANCEL
        } else {
            S_OK
        }
    }

    fn GiveFeedback(&self, _effect: DROPEFFECT) -> HRESULT {
        DRAGDROP_S_USEDEFAULTCURSORS
    }
}

fn hwnd(window: isize) -> HWND {
    HWND(window as *mut core::ffi::c_void)
}

/// `true` when the mouse is not over `window`, or when another window covers it at that point.
pub fn cursor_outside_window(window: isize) -> bool {
    let mut pos = POINT::default();
    // SAFETY: `pos` is writable; stale window handles are tolerated by these functions.
    unsafe {
        GetCursorPos(&mut pos).is_ok()
            && GetAncestor(WindowFromPoint(pos), GA_ROOT) != hwnd(window)
    }
}

fn com_error(context: &str) -> impl Fn(windows_core::Error) -> WinShellError + '_ {
    move |e| WinShellError::ShellOpen(format!("{context}: {}", e.message()))
}

/// Creates the data object in the multithreaded apartment.
fn create_data_object(
    contents: Arc<dyn DragContents>,
    state: Arc<DropState>,
) -> WinShellResult<AgileReference<IDataObject>> {
    // Keeps that apartment alive for targets that go on copying after the drop.
    static MTA: OnceLock<bool> = OnceLock::new();
    // SAFETY: No preconditions; the usage count is kept until the program ends.
    if !*MTA.get_or_init(|| unsafe { CoIncrementMTAUsage() }.is_ok()) {
        return Err(WinShellError::ShellOpen("COM is not available".into()));
    }
    std::thread::spawn(move || {
        // SAFETY: Balanced by CoUninitialize on the same thread.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok()?;
        let object: IDataObject = VirtualFiles {
            contents,
            files: OnceLock::new(),
            formats: Formats::get(),
            async_mode: AtomicBool::new(true),
            state,
        }
        .into();
        let reference = AgileReference::new(&object);
        drop(object);
        // SAFETY: See above.
        unsafe { CoUninitialize() };
        reference
    })
    .join()
    .map_err(|_| WinShellError::ShellOpen("Cannot create the drag data".into()))?
    .map_err(com_error("Cannot create the drag data"))
}

/// Runs a drag that has left `window`, until the drop, a cancel, or the return to the window.
///
/// The window does not see the release of the mouse button that ends the drag.
pub fn drag_files_out(window: isize, contents: Arc<dyn DragContents>) -> WinShellResult<DragOutcome> {
    let state = Arc::new(DropState::default());
    let data = create_data_object(Arc::clone(&contents), Arc::clone(&state))?;
    let returned = Arc::new(AtomicBool::new(false));

    // SAFETY: Runs on the window thread. OleInitialize is balanced below, after the interfaces
    // used in between are released.
    let result = unsafe {
        OleInitialize(None).map_err(com_error("OLE is not available"))?;
        let result = (|| {
            let data = data.resolve()?;
            let source: IDropSource = DragSource {
                window,
                returned: Arc::clone(&returned),
            }
            .into();
            let mut effect = DROPEFFECT_NONE;
            let code = DoDragDrop(&data, &source, DROPEFFECT_COPY, &mut effect);
            code.ok().map(|()| (code, effect))
        })();
        drop(data);
        OleUninitialize();
        result
    };

    if returned.load(Ordering::Acquire) {
        // The drag took the mouse away; without it the release outside would go unnoticed.
        // SAFETY: Plain call on the window thread.
        unsafe { SetCapture(hwnd(window)) };
        return Ok(DragOutcome::ReturnedToWindow);
    }
    let (code, effect) = result.map_err(com_error("Drag and drop failed"))?;
    if code != DRAGDROP_S_DROP || effect == DROPEFFECT_NONE {
        return Ok(DragOutcome::Cancelled);
    }
    if !state.async_started.load(Ordering::Acquire) {
        contents.finished(true);
    }
    Ok(DragOutcome::Dropped)
}

#[cfg(test)]
#[path = "drag_out_tests.rs"]
mod tests;
