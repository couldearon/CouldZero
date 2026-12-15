use eframe::egui;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{mpsc, Arc};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW, LoadIconW, PostMessageW,
    PostQuitMessage, RegisterClassW, SetForegroundWindow, ShowWindow, TrackPopupMenu,
    TranslateMessage, CS_HREDRAW, CS_VREDRAW, MF_SEPARATOR, MF_STRING, MSG, SW_HIDE, SW_RESTORE,
    SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_RBUTTONUP, WNDCLASSW,
};

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_SHUTDOWN: u32 = WM_APP + 2;
const CMD_OPEN: usize = 1001;
const CMD_EXIT: usize = 1002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Quit,
}

struct TrayContext {
    tx: mpsc::Sender<TrayAction>,
    egui_ctx: egui::Context,
    app_hwnd: Arc<AtomicIsize>,
}

pub struct TrayController {
    rx: mpsc::Receiver<TrayAction>,
    tray_hwnd: Arc<AtomicIsize>,
    app_hwnd: Arc<AtomicIsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TrayController {
    pub fn start(egui_ctx: egui::Context) -> Self {
        let (tx, rx) = mpsc::channel();
        let tray_hwnd = Arc::new(AtomicIsize::new(0));
        let app_hwnd = Arc::new(AtomicIsize::new(0));

        let thread_tray_hwnd = Arc::clone(&tray_hwnd);
        let thread_app_hwnd = Arc::clone(&app_hwnd);

        let thread = std::thread::Builder::new()
            .name("tray-win32".into())
            .spawn(move || {
                run_tray_loop(tx, egui_ctx, thread_tray_hwnd, thread_app_hwnd);
            })
            .ok();

        Self {
            rx,
            tray_hwnd,
            app_hwnd,
            thread,
        }
    }

    /// Captures the main eframe window handle once it is created.
    pub fn ensure_app_hwnd(&self) {
        if self.app_hwnd.load(Ordering::Relaxed) != 0 {
            return;
        }
        let title: Vec<u16> = "CouldZero\0".encode_utf16().collect();
        let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !hwnd.is_null() {
            self.app_hwnd.store(hwnd as isize, Ordering::Relaxed);
        }
    }

    pub fn hide_to_tray(&self) {
        self.ensure_app_hwnd();
        let raw = self.app_hwnd.load(Ordering::Relaxed);
        if raw != 0 {
            unsafe {
                ShowWindow(raw as HWND, SW_HIDE);
            }
        }
        trim_working_set();
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
        self.rx.try_recv().ok()
    }
}

pub fn trim_working_set() {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        let raw = self.tray_hwnd.load(Ordering::Relaxed);
        if raw != 0 {
            unsafe {
                PostMessageW(raw as HWND, WM_TRAY_SHUTDOWN, 0, 0);
            }
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn show_app_window(app_hwnd: &AtomicIsize) {
    let raw = app_hwnd.load(Ordering::Relaxed);
    if raw != 0 {
        let hwnd = raw as HWND;
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

fn run_tray_loop(
    tx: mpsc::Sender<TrayAction>,
    egui_ctx: egui::Context,
    tray_hwnd_out: Arc<AtomicIsize>,
    app_hwnd: Arc<AtomicIsize>,
) {
    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name: Vec<u16> = "CouldZeroTrayClass\0".encode_utf16().collect();

        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(tray_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: std::mem::size_of::<isize>() as i32,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let ctx_box = Box::new(TrayContext {
            tx,
            egui_ctx,
            app_hwnd,
        });
        let ctx_ptr = Box::into_raw(ctx_box);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            ctx_ptr as *const _,
        );

        if hwnd.is_null() {
            let _ = Box::from_raw(ctx_ptr);
            return;
        }

        // Store context pointer in GWLP_USERDATA via SetWindowLongPtrW? No extra import needed:
        // pass via global or CREATESTRUCT in WM_NCCREATE. Instead, we handle WM_NCCREATE below!
        tray_hwnd_out.store(hwnd as isize, Ordering::Relaxed);

        let hicon = LoadIconW(hinstance, 1usize as *const u16);
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = hicon;

        let tip: Vec<u16> = "CouldZero".encode_utf16().collect();
        let copy_len = tip.len().min(nid.szTip.len() - 1);
        nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);

        Shell_NotifyIconW(NIM_ADD, &nid);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        Shell_NotifyIconW(NIM_DELETE, &nid);
        DestroyWindow(hwnd);
        let _ = Box::from_raw(ctx_ptr);
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongPtrW, SetWindowLongPtrW, CREATESTRUCTW, GWLP_USERDATA, WM_NCCREATE,
    };

    if msg == WM_NCCREATE {
        let cs = &*(lparam as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        return 1;
    }

    let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayContext;
    if ctx_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let ctx = &*ctx_ptr;

    match msg {
        WM_TRAY_CALLBACK => {
            let ev = (lparam & 0xFFFF) as u32;
            match ev {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    show_app_window(&ctx.app_hwnd);
                    let _ = ctx.tx.send(TrayAction::Show);
                    ctx.egui_ctx.request_repaint();
                }
                WM_RBUTTONUP => {
                    show_context_menu(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            let cmd = wparam & 0xFFFF;
            if cmd == CMD_OPEN {
                show_app_window(&ctx.app_hwnd);
                let _ = ctx.tx.send(TrayAction::Show);
                ctx.egui_ctx.request_repaint();
            } else if cmd == CMD_EXIT {
                let _ = ctx.tx.send(TrayAction::Quit);
                ctx.egui_ctx.request_repaint();
            }
            0
        }
        WM_TRAY_SHUTDOWN => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_context_menu(hwnd: HWND) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let open_txt: Vec<u16> = "Открыть CouldZero\0".encode_utf16().collect();
    let exit_txt: Vec<u16> = "Выход\0".encode_utf16().collect();
    AppendMenuW(menu, MF_STRING, CMD_OPEN, open_txt.as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    AppendMenuW(menu, MF_STRING, CMD_EXIT, exit_txt.as_ptr());

    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, std::ptr::null());
    DestroyMenu(menu);
}
