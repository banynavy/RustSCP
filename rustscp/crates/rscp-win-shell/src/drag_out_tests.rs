//! The drops go to the drop target that Explorer itself uses for folders.

use super::*;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::POINTL;
use windows::Win32::System::Com::Marshal::{CoMarshalInterface, CoUnmarshalInterface};
use windows::Win32::System::Com::StructuredStorage::{
    CreateStreamOnHGlobal, GetHGlobalFromStream,
};
use windows::Win32::System::Com::{MSHCTX_LOCAL, MSHLFLAGS_NORMAL};
use windows::Win32::System::Memory::GlobalSize;
use windows::Win32::System::Ole::{IDropTarget, ReleaseStgMedium};
use windows::Win32::UI::Shell::{BHID_SFUIObject, IShellItem, SHCreateItemFromParsingName};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
};
use windows_core::{Interface, HSTRING};

const CHILD_ENV: &str = "RSCP_TEST_DROP_CHILD";

/// Delivers small, slow pieces, as a network connection does.
struct SlowReader {
    data: Vec<u8>,
    position: usize,
    fail_at: Option<usize>,
}

impl Read for SlowReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.fail_at.is_some_and(|at| self.position >= at) {
            return Err(std::io::Error::other("connection lost"));
        }
        let n = buffer.len().min(32_000).min(self.data.len() - self.position);
        buffer[..n].copy_from_slice(&self.data[self.position..self.position + n]);
        self.position += n;
        if self.position % 640_000 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(n)
    }
}

struct TestContents {
    files: Vec<(DragFile, Vec<u8>)>,
    fail_at: Option<usize>,
    listed: AtomicUsize,
    errors: Mutex<Vec<String>>,
    finished: Mutex<Option<bool>>,
}

impl TestContents {
    fn new(fail_at: Option<usize>) -> Arc<Self> {
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let item = |path: &str, data: Option<Vec<u8>>| {
            (
                DragFile {
                    path: path.into(),
                    is_dir: data.is_none(),
                    size: data.as_ref().map(|d| d.len() as u64),
                    modified: data.is_some().then_some(modified),
                },
                data.unwrap_or_default(),
            )
        };
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        Arc::new(Self {
            files: vec![
                item("site", None),
                item(r"site\Báo cáo.txt", Some("xin chào".into())),
                item(r"site\deep", None),
                item(r"site\deep\big.bin", Some(big)),
                item(r"site\empty dir", None),
                item("empty.txt", Some(Vec::new())),
            ],
            fail_at,
            listed: AtomicUsize::new(0),
            errors: Mutex::default(),
            finished: Mutex::default(),
        })
    }

    fn assert_dropped_to(&self, dir: &Path) {
        for (file, data) in &self.files {
            let path = dir.join(&file.path);
            if file.is_dir {
                assert!(path.is_dir(), "{}", file.path);
            } else {
                assert!(std::fs::read(&path).unwrap() == *data, "{}", file.path);
                assert_eq!(
                    std::fs::metadata(&path).unwrap().modified().ok(),
                    file.modified,
                    "{}",
                    file.path
                );
            }
        }
        assert_eq!(*lock(&self.errors), Vec::<String>::new());
    }
}

impl DragContents for TestContents {
    fn files(&self) -> Option<Vec<DragFile>> {
        self.listed.fetch_add(1, Ordering::Relaxed);
        Some(self.files.iter().map(|(f, _)| f.clone()).collect())
    }

    fn open(&self, index: usize) -> Option<Box<dyn Read + Send>> {
        Some(Box::new(SlowReader {
            data: self.files[index].1.clone(),
            position: 0,
            fail_at: self.fail_at,
        }))
    }

    fn failed(&self, message: &str) {
        lock(&self.errors).push(message.into());
    }

    fn finished(&self, ok: bool) {
        *lock(&self.finished) = Some(ok);
    }
}

/// Runs `test` on a thread like the window thread of a program.
fn on_window_thread(test: impl FnOnce() + Send + 'static) {
    let result = std::thread::spawn(|| {
        unsafe { OleInitialize(None) }.unwrap();
        test();
        unsafe { OleUninitialize() };
    })
    .join();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

fn pump_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(20), "the drop did not finish");
        let mut msg = MSG::default();
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What `DoDragDrop` does with the drop target below the mouse.
fn drop_on_folder(data: &IDataObject, dir: &Path) -> DROPEFFECT {
    unsafe {
        let folder: IShellItem =
            SHCreateItemFromParsingName(&HSTRING::from(dir.as_os_str()), None).unwrap();
        let target: IDropTarget = folder.BindToHandler(None, &BHID_SFUIObject).unwrap();
        let pos = POINTL::default();
        let mut effect = DROPEFFECT_COPY;
        target.DragEnter(data, MK_LBUTTON, pos, &mut effect).unwrap();
        assert_eq!(effect, DROPEFFECT_COPY, "the folder refuses the files");
        effect = DROPEFFECT_COPY;
        target.DragOver(MK_LBUTTON, pos, &mut effect).unwrap();
        effect = DROPEFFECT_COPY;
        target.Drop(data, MODIFIERKEYS_FLAGS(0), pos, &mut effect).unwrap();
        effect
    }
}

fn in_operation(data: &IDataObject) -> bool {
    let data: IDataObjectAsyncCapability = data.cast().unwrap();
    unsafe { data.InOperation() }.unwrap().as_bool()
}

fn format(cf: u16, tymed: i32, index: i32) -> FORMATETC {
    FORMATETC {
        cfFormat: cf,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex: index,
        tymed: tymed as u32,
    }
}

#[test]
fn offers_virtual_files_and_lists_them_only_when_asked() {
    on_window_thread(|| {
        let contents = TestContents::new(None);
        let data = create_data_object(contents.clone(), Arc::default()).unwrap();
        let data = data.resolve().unwrap();
        let formats = Formats::get();
        unsafe {
            for f in formats.list() {
                assert_eq!(data.QueryGetData(&f), S_OK);
            }
            // CF_HDROP would promise files that are not on this computer.
            assert_eq!(data.QueryGetData(&format(15, TYMED_HGLOBAL.0, -1)), DV_E_FORMATETC);
            let list = data.EnumFormatEtc(DATADIR_GET.0 as u32).unwrap();
            let mut found = [FORMATETC::default(); 8];
            let mut count = 0;
            let _ = list.Next(&mut found, Some(&mut count));
            assert_eq!(count, 3);
            assert_eq!(contents.listed.load(Ordering::Relaxed), 0, "listed before the drop");

            let mut medium = data
                .GetData(&format(formats.contents, TYMED_ISTREAM.0, 1))
                .unwrap();
            let stream = (*medium.u.pstm).clone().unwrap();
            let mut buffer = [0u8; 64];
            let mut read = 0;
            for _ in 0..2 {
                stream.Seek(0, STREAM_SEEK_SET, None).unwrap();
                let code = stream.Read(buffer.as_mut_ptr().cast(), 64, Some(&mut read));
                assert_eq!(code, S_FALSE);
                assert_eq!(&buffer[..read as usize], "xin chào".as_bytes());
            }
            drop(stream);
            ReleaseStgMedium(&mut medium);
            // Directories have no contents.
            assert!(data.GetData(&format(formats.contents, TYMED_ISTREAM.0, 0)).is_err());
            assert!(data.GetData(&format(formats.contents, TYMED_ISTREAM.0, 99)).is_err());
        }
        assert_eq!(contents.listed.load(Ordering::Relaxed), 1);
    });
}

#[test]
fn explorer_folder_receives_the_whole_tree() {
    on_window_thread(|| {
        let dir = tempfile::tempdir().unwrap();
        let contents = TestContents::new(None);
        let state = Arc::new(DropState::default());
        let data = create_data_object(contents.clone(), Arc::clone(&state)).unwrap();
        let data = data.resolve().unwrap();
        drop_on_folder(&data, dir.path());
        if state.async_started.load(Ordering::Acquire) {
            pump_until(|| lock(&contents.finished).is_some());
            assert_eq!(*lock(&contents.finished), Some(true));
        }
        contents.assert_dropped_to(dir.path());
    });
}

/// Stands for Explorer in the next test: another process, with its own window thread.
#[test]
fn child_process_drops_the_files() {
    let Ok(args) = std::env::var(CHILD_ENV) else {
        return;
    };
    let (object, dir) = args.split_once('|').unwrap();
    let object: Vec<u8> = (0..object.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&object[i..i + 2], 16).unwrap())
        .collect();
    let dir = std::path::PathBuf::from(dir);
    on_window_thread(move || {
        let data: IDataObject = unsafe {
            let stream = CreateStreamOnHGlobal(HGLOBAL::default(), true).unwrap();
            stream
                .Write(object.as_ptr().cast(), object.len() as u32, None)
                .unwrap();
            stream.Seek(0, STREAM_SEEK_SET, None).unwrap();
            CoUnmarshalInterface(&stream).unwrap()
        };
        drop_on_folder(&data, &dir);
        pump_until(|| !in_operation(&data));
    });
}

#[test]
fn another_process_receives_the_files_while_this_thread_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let contents = TestContents::new(None);
    let data = create_data_object(contents.clone(), Arc::default()).unwrap();
    let object = std::thread::spawn(move || unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).unwrap();
        let object = data.resolve().unwrap();
        let stream = CreateStreamOnHGlobal(HGLOBAL::default(), true).unwrap();
        CoMarshalInterface(
            &stream,
            &IDataObject::IID,
            &object,
            MSHCTX_LOCAL.0 as u32,
            None,
            MSHLFLAGS_NORMAL.0 as u32,
        )
        .unwrap();
        let block = GetHGlobalFromStream(&stream).unwrap();
        let bytes = std::slice::from_raw_parts(GlobalLock(block).cast::<u8>(), GlobalSize(block));
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let _ = GlobalUnlock(block);
        hex
    })
    .join()
    .unwrap();

    // `output` blocks this thread, as a busy window would be. The drop has to work regardless.
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["drag_out::tests::child_process_drops_the_files", "--exact", "--nocapture"])
        .env(CHILD_ENV, format!("{object}|{}", dir.path().display()))
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    contents.assert_dropped_to(dir.path());
}

#[test]
fn lost_connection_is_an_error_and_not_a_short_file() {
    on_window_thread(|| {
        // Fails in the middle of the file.
        let contents = TestContents::new(Some(1_000_000));
        let data = create_data_object(contents.clone(), Arc::default()).unwrap();
        let data = data.resolve().unwrap();
        let formats = Formats::get();
        let read_all = |data: &IDataObject| unsafe {
            let mut medium = data
                .GetData(&format(formats.contents, TYMED_ISTREAM.0, 3))
                .unwrap();
            let stream = (*medium.u.pstm).clone().unwrap();
            let mut buffer = vec![0u8; 700_000];
            let codes: Vec<HRESULT> = (0..3)
                .map(|_| stream.Read(buffer.as_mut_ptr().cast(), 700_000, None))
                .collect();
            drop(stream);
            ReleaseStgMedium(&mut medium);
            codes
        };
        assert_eq!(read_all(&data), [S_OK, STG_E_READFAULT, STG_E_READFAULT]);
        assert_eq!(lock(&contents.errors).len(), 1);

        // The server ends the file early without an error.
        let mut short = Arc::into_inner(TestContents::new(None)).unwrap();
        short.files[3].1.truncate(1_000_000);
        let short = Arc::new(short);
        let data = create_data_object(short.clone(), Arc::default()).unwrap();
        assert_eq!(
            read_all(&data.resolve().unwrap()),
            [S_OK, STG_E_READFAULT, STG_E_READFAULT]
        );
        assert!(lock(&short.errors)[0].contains("only 1000000 bytes"));
    });
}

#[test]
fn too_long_paths_are_refused_before_anything_is_written() {
    let long = format!("dir\\{}.txt", "n".repeat(260));
    let mut contents = Arc::into_inner(TestContents::new(None)).unwrap();
    contents.files[1].0.path = long;
    let contents = Arc::new(contents);
    let data = create_data_object(contents.clone(), Arc::default()).unwrap();
    on_window_thread(move || {
        let data = data.resolve().unwrap();
        let formats = Formats::get();
        assert!(unsafe { data.GetData(&format(formats.descriptor, TYMED_HGLOBAL.0, -1)) }.is_err());
    });
    assert!(lock(&contents.errors)[0].contains("too long"));
}

/// A window right below the mouse, wherever it is, so that a real drag ends in it without any
/// simulated input. Drops are passed on to the folder `dir`.
mod below_mouse {
    use super::*;
    use windows::Win32::System::Ole::{IDropTarget_Impl, RegisterDragDrop, RevokeDragDrop};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, SW_SHOWNOACTIVATE, ShowWindow, WINDOW_EX_STYLE,
        WINDOW_STYLE, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    };

    pub struct Window(pub HWND);

    impl Window {
        pub fn new(below_mouse: bool) -> Self {
            let mut pos = POINT::default();
            unsafe {
                GetCursorPos(&mut pos).unwrap();
                let window = CreateWindowExW(
                    WINDOW_EX_STYLE(WS_EX_TOPMOST.0 | WS_EX_TOOLWINDOW.0 | WS_EX_NOACTIVATE.0),
                    windows_core::w!("STATIC"),
                    windows_core::w!("RustSCP drag test"),
                    WINDOW_STYLE(WS_POPUP.0 | 0x100), // SS_NOTIFY: takes part in hit testing
                    pos.x - 60,
                    pos.y - 60,
                    120,
                    120,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
                if below_mouse {
                    let _ = ShowWindow(window, SW_SHOWNOACTIVATE);
                }
                Self(window)
            }
        }

        pub fn id(&self) -> isize {
            self.0 .0 as isize
        }

        pub fn accept_drops(&self, dir: &Path) {
            let folder: IShellItem = unsafe {
                SHCreateItemFromParsingName(&HSTRING::from(dir.as_os_str()), None).unwrap()
            };
            let target: IDropTarget = Forward {
                folder: unsafe { folder.BindToHandler(None, &BHID_SFUIObject) }.unwrap(),
            }
            .into();
            unsafe { RegisterDragDrop(self.0, &target) }.unwrap();
        }
    }

    impl Drop for Window {
        fn drop(&mut self) {
            unsafe {
                let _ = RevokeDragDrop(self.0);
                let _ = DestroyWindow(self.0);
            }
        }
    }

    #[implement(IDropTarget)]
    struct Forward {
        folder: IDropTarget,
    }

    #[allow(non_snake_case)]
    impl IDropTarget_Impl for Forward_Impl {
        fn DragEnter(
            &self,
            data: Ref<IDataObject>,
            _keys: MODIFIERKEYS_FLAGS,
            pos: &POINTL,
            effect: *mut DROPEFFECT,
        ) -> ComResult<()> {
            unsafe { self.folder.DragEnter(data.ok()?, MK_LBUTTON, *pos, effect) }
        }

        fn DragOver(
            &self,
            _keys: MODIFIERKEYS_FLAGS,
            pos: &POINTL,
            effect: *mut DROPEFFECT,
        ) -> ComResult<()> {
            unsafe { self.folder.DragOver(MK_LBUTTON, *pos, effect) }
        }

        fn DragLeave(&self) -> ComResult<()> {
            unsafe { self.folder.DragLeave() }
        }

        fn Drop(
            &self,
            data: Ref<IDataObject>,
            _keys: MODIFIERKEYS_FLAGS,
            pos: &POINTL,
            effect: *mut DROPEFFECT,
        ) -> ComResult<()> {
            unsafe {
                self.folder
                    .Drop(data.ok()?, MODIFIERKEYS_FLAGS(0), *pos, effect)
            }
        }
    }
}

#[test]
#[ignore = "shows a small window below the mouse for a moment; needs an unlocked desktop"]
fn whole_drag_ends_in_the_window_below_the_mouse() {
    on_window_thread(|| {
        let dir = tempfile::tempdir().unwrap();
        let contents = TestContents::new(None);
        let source = below_mouse::Window::new(false);
        let target = below_mouse::Window::new(true);
        target.accept_drops(dir.path());
        assert!(cursor_outside_window(source.id()));

        // The button is not held, so the drag ends at once, as a drop where the mouse is.
        let outcome = drag_files_out(source.id(), contents.clone()).unwrap();
        assert_eq!(outcome, DragOutcome::Dropped);
        pump_until(|| lock(&contents.finished).is_some());
        assert_eq!(*lock(&contents.finished), Some(true));
        contents.assert_dropped_to(dir.path());
        assert_eq!(contents.listed.load(Ordering::Relaxed), 1);
    });
}

#[test]
#[ignore = "shows a small window below the mouse for a moment; needs an unlocked desktop"]
fn drag_over_the_own_window_goes_back_to_the_program() {
    on_window_thread(|| {
        let contents = TestContents::new(None);
        let source = below_mouse::Window::new(true);
        assert!(!cursor_outside_window(source.id()));
        assert_eq!(
            drag_files_out(source.id(), contents.clone()).unwrap(),
            DragOutcome::Cancelled
        );

        // What the system asks while the button is held cannot be staged without real input.
        let ask = |window: isize, escape: bool, keys: MODIFIERKEYS_FLAGS| {
            let returned = Arc::new(AtomicBool::new(false));
            let drag: IDropSource = DragSource {
                window,
                returned: Arc::clone(&returned),
            }
            .into();
            let code = unsafe { drag.QueryContinueDrag(escape, keys) };
            (code, returned.load(Ordering::Acquire))
        };
        let elsewhere = below_mouse::Window::new(false);
        let released = MODIFIERKEYS_FLAGS(0);
        assert_eq!(ask(source.id(), false, MK_LBUTTON), (DRAGDROP_S_CANCEL, true));
        assert_eq!(ask(source.id(), false, released), (DRAGDROP_S_CANCEL, false));
        assert_eq!(ask(elsewhere.id(), false, MK_LBUTTON), (S_OK, false));
        assert_eq!(ask(elsewhere.id(), false, released), (DRAGDROP_S_DROP, false));
        assert_eq!(ask(elsewhere.id(), true, MK_LBUTTON), (DRAGDROP_S_CANCEL, false));
        assert_eq!(contents.listed.load(Ordering::Relaxed), 0);
        assert_eq!(*lock(&contents.finished), None);
    });
}
