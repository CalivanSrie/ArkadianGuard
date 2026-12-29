use crate::WinSecError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderPage {
    pub title: String,
    pub lead: String,
    pub text: String,
    pub status_reading: String,
    pub status_read: String,
    pub primary: String,
    pub secondary: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderAnswer {
    Primary,
    Secondary,
    Closed,
}

pub fn show_reader(page: &ReaderPage, icon: Option<&[u8]>) -> Result<ReaderAnswer, WinSecError> {
    imp::show(page, icon)
}

#[cfg(windows)]
mod imp {
    use super::{ReaderAnswer, ReaderPage};
    use crate::WinSecError;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_CLASS_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT,
        POINT, RECT, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        COLOR_3DFACE, COLOR_BTNTEXT, COLOR_WINDOW, COLOR_WINDOWTEXT, CreateFontIndirectW,
        DEFAULT_CHARSET, DT_CALCRECT, DT_NOPREFIX, DT_WORDBREAK, DeleteObject, DrawTextW, FillRect,
        GetDC, GetMonitorInfoW, GetSysColor, GetSysColorBrush, HDC, HFONT, InvalidateRect,
        LOGFONTW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint, ReleaseDC, SelectObject,
        SetBkColor, SetTextColor, UpdateWindow,
    };
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        ACTCTXW, ActivateActCtx, CreateActCtxW, DeactivateActCtx, ReleaseActCtx,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::SystemServices::{SS_LEFT, SS_NOPREFIX};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Controls::{
        EM_GETFIRSTVISIBLELINE, EM_GETLINECOUNT, EM_GETRECT, EM_LINEFROMCHAR, EM_LINEINDEX,
        EM_LINESCROLL, EM_POSFROMCHAR, EM_SETRECT, EM_SETSEL,
    };
    use windows_sys::Win32::UI::HiDpi::{
        AdjustWindowRectExForDpi, DPI_AWARENESS_CONTEXT, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE,
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetThreadDpiAwarenessContext,
        SystemParametersInfoForDpi,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        EnableWindow, GetDoubleClickTime, GetFocus, GetKeyState, SetFocus, VK_CONTROL, VK_DOWN,
        VK_END, VK_HOME, VK_NEXT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BN_CLICKED, BS_PUSHBUTTON, CW_USEDEFAULT, CallWindowProcW, CreateIconFromResourceEx,
        CreateWindowExW, DLGC_WANTARROWS, DLGC_WANTCHARS, DefWindowProcW, DestroyIcon,
        DestroyWindow, DispatchMessageW, ES_AUTOVSCROLL, ES_LEFT, ES_MULTILINE, ES_READONLY,
        FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx, GWL_STYLE, GWLP_WNDPROC,
        GetClientRect, GetCursorPos, GetForegroundWindow, GetMessageW, GetWindowLongPtrW, HICON,
        HMENU, HWND_NOTOPMOST, HWND_TOPMOST, ICON_BIG, ICON_SMALL, IDC_ARROW, IDCANCEL,
        IMAGE_FLAGS, IsChild, IsDialogMessageW, IsIconic, LoadCursorW, MINMAXINFO, MSG,
        NONCLIENTMETRICSW, PostQuitMessage, PostThreadMessageW, RegisterClassExW,
        SPI_GETNONCLIENTMETRICS, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
        SWP_SHOWWINDOW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos,
        SetWindowTextW, TranslateMessage, UnregisterClassW, WA_ACTIVE, WA_INACTIVE, WM_ACTIVATE,
        WM_CHAR, WM_CLOSE, WM_COMMAND, WM_CTLCOLORBTN, WM_CTLCOLORSTATIC, WM_DESTROY,
        WM_DPICHANGED, WM_ERASEBKGND, WM_GETDLGCODE, WM_GETMINMAXINFO, WM_KEYDOWN, WM_MOUSEWHEEL,
        WM_NULL, WM_PAINT, WM_SETFOCUS, WM_SETFONT, WM_SETICON, WM_SETTINGCHANGE, WM_SIZE,
        WM_SYSCOLORCHANGE, WM_THEMECHANGED, WNDCLASSEXW, WNDPROC, WS_CHILD, WS_CLIPCHILDREN,
        WS_DISABLED, WS_EX_CLIENTEDGE, WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
    };

    pub(super) const CLASS: &str = "ArkadianGuardReader";
    pub(super) const TEXT_ID: i32 = 1001;
    pub(super) const PRIMARY_ID: i32 = 1002;
    pub(super) const SECONDARY_ID: i32 = 1003;
    pub(super) const LEAD_ID: i32 = 1004;
    pub(super) const STATUS_ID: i32 = 1005;

    const ACTCTX_FLAG_RESOURCE_NAME_VALID: u32 = 0x8;
    const SHELL_STYLES_RESOURCE: usize = 124;
    const ICON_VERSION: u32 = 0x0003_0000;
    const WANTED_WIDTH: i32 = 720;
    const WANTED_HEIGHT: i32 = 640;
    const LEAST_WIDTH: i32 = 400;
    const LEAST_LINES: i32 = 4;

    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct Place {
        pub(super) dpi: Option<u32>,
        pub(super) work: Option<(i32, i32)>,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16()
            .map(|u| if u == 0 { 0xFFFD } else { u })
            .chain(Some(0))
            .collect()
    }

    fn wide_lines(s: &str) -> Vec<u16> {
        wide(&s.replace("\r\n", "\n").trim_end().replace('\n', "\r\n"))
    }

    fn wide_label(s: &str) -> Vec<u16> {
        wide(&s.replace('&', "&&"))
    }

    fn last_error(call: &'static str) -> WinSecError {
        WinSecError::Os {
            call,
            code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        }
    }

    fn size_of<T>() -> u32 {
        u32::try_from(std::mem::size_of::<T>()).unwrap_or(0)
    }

    fn px(dip: i32, dpi: u32) -> i32 {
        i32::try_from(i64::from(dip) * i64::from(dpi) / 96).unwrap_or(dip)
    }

    fn low(value: usize) -> u32 {
        u32::try_from(value & 0xFFFF).unwrap_or(0)
    }

    fn high(value: usize) -> u32 {
        u32::try_from((value >> 16) & 0xFFFF).unwrap_or(0)
    }

    #[derive(Debug, Clone, Copy)]
    pub(super) struct Measures {
        pub(super) dpi: u32,
        pub(super) line: i32,
        pub(super) lead: i32,
        pub(super) status_width: i32,
        pub(super) status_wrapped: i32,
        pub(super) primary: i32,
        pub(super) secondary: Option<i32>,
    }

    #[derive(Clone, Copy)]
    pub(super) struct Parts {
        pub(super) lead: RECT,
        pub(super) text: RECT,
        pub(super) status: RECT,
        pub(super) primary: RECT,
        pub(super) secondary: RECT,
        pub(super) footer: i32,
        pub(super) least_height: i32,
    }

    fn margin(dpi: u32) -> i32 {
        px(16, dpi)
    }

    fn gap(dpi: u32) -> i32 {
        px(10, dpi)
    }

    fn buttons_width(m: &Measures) -> i32 {
        m.primary + m.secondary.map_or(0, |s| s + px(8, m.dpi))
    }

    pub(super) fn least_width(m: &Measures) -> i32 {
        (buttons_width(m) + 2 * margin(m.dpi)).max(px(LEAST_WIDTH, m.dpi))
    }

    pub(super) fn arrange(width: i32, height: i32, m: &Measures) -> Parts {
        let (margin, gap) = (margin(m.dpi), gap(m.dpi));
        let button = (m.line + px(14, m.dpi)).max(px(28, m.dpi));
        let buttons = buttons_width(m);
        let one_row = m.status_width + gap + buttons + 2 * margin <= width;
        let status_height = if one_row { m.line } else { m.status_wrapped };
        let footer_height = if one_row {
            button + 2 * gap
        } else {
            status_height + button + 3 * gap
        };
        let lead_top = margin;
        let text_top = lead_top + m.lead + gap;
        let least_text = LEAST_LINES * m.line + 2 * text_padding(m.dpi);
        let least_height = text_top + least_text + margin + footer_height;
        let footer = (height - footer_height).max(0);
        let inner = (width - 2 * margin).max(0);
        let text_height = (footer - margin - text_top).max(0);
        let button_top = height - gap - button;
        let place = |left: i32, top: i32, wide: i32, tall: i32| RECT {
            left,
            top,
            right: left + wide.max(0),
            bottom: top + tall.max(0),
        };
        let secondary_width = m.secondary.unwrap_or(0);
        let secondary_left = width - margin - secondary_width;
        let primary_left = width - margin - buttons;
        let status = if one_row {
            place(
                margin,
                button_top + (button - status_height) / 2,
                primary_left - gap - margin,
                status_height,
            )
        } else {
            place(margin, footer + gap, inner, status_height)
        };
        Parts {
            lead: place(margin, lead_top, inner, m.lead),
            text: place(margin, text_top, inner, text_height),
            status,
            primary: place(primary_left, button_top, m.primary, button),
            secondary: place(secondary_left, button_top, secondary_width, button),
            footer,
            least_height,
        }
    }

    fn text_padding(dpi: u32) -> i32 {
        px(8, dpi)
    }

    #[derive(Clone, Copy)]
    struct Fonts {
        body: HFONT,
        lead: HFONT,
    }

    struct Live {
        window: HWND,
        lead: HWND,
        text: HWND,
        status: HWND,
        primary: HWND,
        secondary: HWND,
        text_proc: WNDPROC,
        lead_words: Vec<u16>,
        status_words: [Vec<u16>; 2],
        primary_words: Vec<u16>,
        secondary_words: Option<Vec<u16>>,
        place: Place,
        dpi: Cell<u32>,
        fonts: Cell<Fonts>,
        footer: Cell<i32>,
        end_seen: Cell<bool>,
        answer: Cell<Option<ReaderAnswer>>,
        calm_since: Cell<Option<Instant>>,
        typed_at: Cell<Option<Instant>>,
        focus: Cell<HWND>,
        passing_wheel: Cell<bool>,
    }

    thread_local! {
        static LIVE: RefCell<Option<Rc<Live>>> = const { RefCell::new(None) };
    }

    fn live() -> Option<Rc<Live>> {
        LIVE.with(|l| l.try_borrow().ok().and_then(|l| l.clone()))
    }

    pub(super) struct Awareness(DPI_AWARENESS_CONTEXT);

    impl Awareness {
        #[allow(
            unsafe_code,
            reason = "changes how this thread's new windows are scaled; a null result means the value was refused"
        )]
        pub(super) fn per_monitor() -> Awareness {
            let mut before =
                unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
            if before.is_null() {
                before = unsafe {
                    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE)
                };
            }
            Awareness(before)
        }
    }

    impl Drop for Awareness {
        #[allow(unsafe_code, reason = "puts back the value this thread had")]
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { SetThreadDpiAwarenessContext(self.0) };
            }
        }
    }

    struct Style {
        context: HANDLE,
        cookie: usize,
    }

    impl Style {
        #[allow(
            unsafe_code,
            reason = "uses the manifest inside Windows' own shell32.dll by its full path; every failure leaves the classic look"
        )]
        fn of_windows() -> Option<Style> {
            let shell = crate::system_folder().ok()?.join("shell32.dll");
            let source = wide(shell.to_str()?);
            let mut request: ACTCTXW = unsafe { std::mem::zeroed() };
            request.cbSize = size_of::<ACTCTXW>();
            request.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
            request.lpSource = source.as_ptr();
            request.lpResourceName = SHELL_STYLES_RESOURCE as *const u16;
            let context = unsafe { CreateActCtxW(&raw const request) };
            if context == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut cookie = 0usize;
            if unsafe { ActivateActCtx(context, &raw mut cookie) } == 0 {
                unsafe { ReleaseActCtx(context) };
                return None;
            }
            Some(Style { context, cookie })
        }
    }

    impl Drop for Style {
        #[allow(unsafe_code, reason = "ends the activation this type owns, once")]
        fn drop(&mut self) {
            unsafe {
                DeactivateActCtx(0, self.cookie);
                ReleaseActCtx(self.context);
            }
        }
    }

    struct Class {
        name: Vec<u16>,
        instance: HINSTANCE,
    }

    impl Class {
        #[allow(
            unsafe_code,
            reason = "registers a window class whose name and procedure live as long as the program"
        )]
        fn register() -> Result<Class, WinSecError> {
            let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
            let name = wide(CLASS);
            let mut class: WNDCLASSEXW = unsafe { std::mem::zeroed() };
            class.cbSize = size_of::<WNDCLASSEXW>();
            class.lpfnWndProc = Some(window_proc);
            class.hInstance = instance;
            class.hCursor = unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) };
            class.lpszClassName = name.as_ptr();
            if unsafe { RegisterClassExW(&raw const class) } == 0 {
                let e = last_error("RegisterClassExW");
                let exists = matches!(e, WinSecError::Os { code, .. } if u32::try_from(code) == Ok(ERROR_CLASS_ALREADY_EXISTS));
                if !exists {
                    return Err(e);
                }
            }
            Ok(Class { name, instance })
        }
    }

    impl Drop for Class {
        #[allow(
            unsafe_code,
            reason = "removes the class after its only window is gone"
        )]
        fn drop(&mut self) {
            unsafe { UnregisterClassW(self.name.as_ptr(), self.instance) };
        }
    }

    struct Icon(HICON);

    impl Icon {
        #[allow(
            unsafe_code,
            reason = "Windows checks the picture and returns null when it cannot use it"
        )]
        fn from_picture(bytes: &[u8]) -> Option<Icon> {
            let len = u32::try_from(bytes.len()).ok()?;
            let icon = unsafe {
                CreateIconFromResourceEx(
                    bytes.as_ptr(),
                    len,
                    1,
                    ICON_VERSION,
                    0,
                    0,
                    IMAGE_FLAGS::default(),
                )
            };
            (!icon.is_null()).then_some(Icon(icon))
        }
    }

    impl Drop for Icon {
        #[allow(unsafe_code, reason = "frees the icon this type owns, once")]
        fn drop(&mut self) {
            unsafe { DestroyIcon(self.0) };
        }
    }

    struct Frame(HWND);

    impl Drop for Frame {
        #[allow(
            unsafe_code,
            reason = "destroys the window this type owns, then frees its fonts"
        )]
        fn drop(&mut self) {
            unsafe { DestroyWindow(self.0) };
            let live = LIVE.with(|l| l.try_borrow_mut().ok().and_then(|mut l| l.take()));
            if let Some(live) = live {
                delete_fonts(live.fonts.get());
            }
        }
    }

    #[allow(unsafe_code, reason = "frees fonts that no window uses any more")]
    fn delete_fonts(fonts: Fonts) {
        unsafe {
            DeleteObject(fonts.body);
            DeleteObject(fonts.lead);
        }
    }

    #[allow(
        unsafe_code,
        reason = "SystemParametersInfoForDpi fills a structure of the size given; CreateFontIndirectW copies its input"
    )]
    fn make_fonts(dpi: u32) -> Fonts {
        let mut metrics: NONCLIENTMETRICSW = unsafe { std::mem::zeroed() };
        metrics.cbSize = size_of::<NONCLIENTMETRICSW>();
        let ok = unsafe {
            SystemParametersInfoForDpi(
                SPI_GETNONCLIENTMETRICS,
                metrics.cbSize,
                (&raw mut metrics).cast(),
                0,
                dpi,
            )
        };
        let mut face: LOGFONTW = if ok != 0 {
            metrics.lfMessageFont
        } else {
            let mut plain: LOGFONTW = unsafe { std::mem::zeroed() };
            plain.lfHeight = -px(12, dpi);
            plain.lfCharSet = DEFAULT_CHARSET;
            for (to, from) in plain.lfFaceName.iter_mut().zip("Segoe UI".encode_utf16()) {
                *to = from;
            }
            plain
        };
        let height = face.lfHeight;
        face.lfHeight = height * 10 / 9;
        let body = unsafe { CreateFontIndirectW(&raw const face) };
        face.lfHeight = height * 11 / 9;
        let lead = unsafe { CreateFontIndirectW(&raw const face) };
        Fonts { body, lead }
    }

    #[allow(
        unsafe_code,
        reason = "measures text on the device context of a live window and gives the context back"
    )]
    fn text_size(window: HWND, font: HFONT, words: &[u16], width: i32) -> (i32, i32) {
        let mut area = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: 0,
        };
        unsafe {
            let dc = GetDC(window);
            let before = SelectObject(dc, font);
            DrawTextW(
                dc,
                words.as_ptr(),
                -1,
                &raw mut area,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(dc, before);
            ReleaseDC(window, dc);
        }
        (area.right - area.left, area.bottom - area.top)
    }

    const UNBROKEN: i32 = 100_000;

    fn measure(live: &Live, width: i32) -> Measures {
        let dpi = live.dpi.get();
        let fonts = live.fonts.get();
        let one = |words: &[u16]| text_size(live.window, fonts.body, words, UNBROKEN);
        let inner = (width - 2 * margin(dpi)).max(1);
        let button = |words: &[u16]| (one(words).0 + px(32, dpi)).max(px(96, dpi));
        let status_wrapped = live
            .status_words
            .iter()
            .map(|words| text_size(live.window, fonts.body, words, inner).1)
            .max()
            .unwrap_or(0);
        let status_width = live
            .status_words
            .iter()
            .map(|words| one(words).0)
            .max()
            .unwrap_or(0);
        Measures {
            dpi,
            line: one(&wide("Xg")).1,
            lead: text_size(live.window, fonts.lead, &live.lead_words, inner).1,
            status_width,
            status_wrapped,
            primary: button(&live.primary_words),
            secondary: live.secondary_words.as_deref().map(button),
        }
    }

    #[allow(
        unsafe_code,
        reason = "fills a rectangle; an invalid window leaves it empty"
    )]
    fn client(window: HWND) -> (i32, i32) {
        let mut area = RECT::default();
        unsafe { GetClientRect(window, &raw mut area) };
        (area.right, area.bottom)
    }

    #[allow(unsafe_code, reason = "sends plain numbers to a child of this window")]
    fn send(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        unsafe { SendMessageW(window, message, wparam, lparam) }
    }

    #[allow(
        unsafe_code,
        reason = "moves the live children and gives the text box a rectangle that lives for the call"
    )]
    fn lay_out(live: &Live) {
        let (width, height) = client(live.window);
        if width <= 0 || height <= 0 {
            return;
        }
        let parts = arrange(width, height, &measure(live, width));
        live.footer.set(parts.footer);
        for (child, at) in [
            (live.lead, parts.lead),
            (live.text, parts.text),
            (live.status, parts.status),
            (live.primary, parts.primary),
            (live.secondary, parts.secondary),
        ] {
            if child.is_null() {
                continue;
            }
            unsafe {
                SetWindowPos(
                    child,
                    std::ptr::null_mut(),
                    at.left,
                    at.top,
                    at.right - at.left,
                    at.bottom - at.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                )
            };
        }
        let (inner_width, inner_height) = client(live.text);
        let pad = text_padding(live.dpi.get());
        let area = RECT {
            left: pad,
            top: pad,
            right: (inner_width - pad).max(pad),
            bottom: (inner_height - pad).max(pad),
        };
        unsafe {
            SendMessageW(live.text, EM_SETRECT, 0, (&raw const area) as LPARAM);
            InvalidateRect(live.window, std::ptr::null(), 1);
        }
    }

    fn change_fonts(live: &Live) {
        let before = live.fonts.replace(make_fonts(live.dpi.get()));
        set_fonts(live);
        delete_fonts(before);
    }

    fn set_fonts(live: &Live) {
        let fonts = live.fonts.get();
        for (child, font) in [
            (live.lead, fonts.lead),
            (live.text, fonts.body),
            (live.status, fonts.body),
            (live.primary, fonts.body),
            (live.secondary, fonts.body),
        ] {
            if !child.is_null() {
                send(child, WM_SETFONT, font as WPARAM, 1);
            }
        }
    }

    #[allow(unsafe_code, reason = "reads the state of a live window")]
    pub(super) fn is_on_screen(window: HWND) -> bool {
        let style = unsafe { GetWindowLongPtrW(window, GWL_STYLE) };
        let visible = low_dword(style) & WS_VISIBLE != 0;
        visible && unsafe { IsIconic(window) } == 0
    }

    fn low_dword(value: isize) -> u32 {
        u32::try_from(value & 0xFFFF_FFFF).unwrap_or(0)
    }

    struct View {
        count: i64,
        first: i64,
        rows: i64,
        line: i64,
    }

    #[allow(
        unsafe_code,
        reason = "asks a live text box for plain numbers and one rectangle that lives for the call"
    )]
    fn view(live: &Live) -> Option<View> {
        let count = i64::try_from(send(live.text, EM_GETLINECOUNT, 0, 0)).ok()?;
        let first = i64::try_from(send(live.text, EM_GETFIRSTVISIBLELINE, 0, 0)).ok()?;
        let mut area = RECT::default();
        unsafe { SendMessageW(live.text, EM_GETRECT, 0, (&raw mut area) as LPARAM) };
        let line = line_height(live, first, count);
        let rows = i64::from(area.bottom - area.top).checked_div(line)?;
        (rows > 0).then_some(View {
            count,
            first,
            rows,
            line,
        })
    }

    fn spare_height(live: &Live) -> i32 {
        view(live)
            .map(|v| (v.rows - v.count).max(0) * v.line)
            .and_then(|spare| i32::try_from(spare).ok())
            .unwrap_or(0)
    }

    fn end_is_visible(live: &Live) -> bool {
        is_on_screen(live.window) && view(live).is_some_and(|v| v.count - v.first <= v.rows)
    }

    fn line_height(live: &Live, first: i64, count: i64) -> i64 {
        let top_of = |line: i64| {
            let line = usize::try_from(line).ok()?;
            let index = usize::try_from(send(live.text, EM_LINEINDEX, line, 0)).ok()?;
            let at = usize::try_from(send(live.text, EM_POSFROMCHAR, index, 0)).ok()?;
            Some(i64::from(high(at)))
        };
        let measured = (first + 1 < count)
            .then(|| Some(top_of(first + 1)? - top_of(first)?))
            .flatten()
            .filter(|h| *h > 0);
        measured.unwrap_or_else(|| {
            i64::from(text_size(live.text, live.fonts.get().body, &wide("Xg"), UNBROKEN).1)
        })
    }

    #[allow(
        unsafe_code,
        reason = "turns on a live button and sets the text of a live label from a NUL-terminated buffer"
    )]
    fn note_end(live: &Live) {
        if live.end_seen.get() || live.calm_since.get().is_none() || !end_is_visible(live) {
            return;
        }
        live.end_seen.set(true);
        wait_again(live);
        unsafe {
            EnableWindow(live.primary, 1);
            SetWindowTextW(live.status, live.status_words[1].as_ptr());
        }
    }

    #[allow(
        unsafe_code,
        reason = "wakes this thread's own message loop with a message that does nothing"
    )]
    fn answer(live: &Live, with: ReaderAnswer) {
        if live.answer.get().is_none() {
            live.answer.set(Some(with));
            unsafe { PostThreadMessageW(GetCurrentThreadId(), WM_NULL, 0, 0) };
        }
    }

    #[allow(unsafe_code, reason = "reads one system setting")]
    fn double_click_time() -> Duration {
        Duration::from_millis(u64::from(unsafe { GetDoubleClickTime() }))
    }

    fn wait_again(live: &Live) {
        live.calm_since.set(Some(Instant::now()));
    }

    fn is_calm(live: &Live) -> bool {
        live.calm_since
            .get()
            .is_some_and(|at| at.elapsed() >= double_click_time())
    }

    fn follows_typing(live: &Live) -> bool {
        live.typed_at
            .get()
            .is_some_and(|at| at.elapsed() < double_click_time())
    }

    fn note_typing(live: &Live, message: &MSG) {
        if message.message != WM_CHAR {
            return;
        }
        let space = WPARAM::from(b' ');
        if message.wParam > space {
            wait_again(live);
            live.typed_at.set(live.calm_since.get());
        } else if message.wParam == space && message.hwnd == live.text {
            wait_again(live);
        }
    }

    fn command(live: &Live, id: i32, code: u32) {
        if code != BN_CLICKED || !is_calm(live) {
            return;
        }
        match id {
            PRIMARY_ID if live.end_seen.get() => answer(live, ReaderAnswer::Primary),
            SECONDARY_ID => answer(live, ReaderAnswer::Secondary),
            IDCANCEL => answer(live, ReaderAnswer::Closed),
            _ => {}
        }
    }

    #[allow(
        unsafe_code,
        reason = "Windows passes a device context that is valid for this message; system brushes are never freed"
    )]
    fn paint_background(live: &Live, dc: HDC) {
        let (width, height) = client(live.window);
        let footer = live.footer.get();
        let top = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: footer,
        };
        let bottom = RECT {
            left: 0,
            top: footer,
            right: width,
            bottom: height,
        };
        unsafe {
            FillRect(dc, &raw const top, GetSysColorBrush(COLOR_WINDOW));
            FillRect(dc, &raw const bottom, GetSysColorBrush(COLOR_3DFACE));
        }
    }

    #[allow(
        unsafe_code,
        reason = "Windows passes a device context that is valid for this message; system brushes are never freed"
    )]
    fn colours(live: &Live, dc: HDC, child: HWND) -> LRESULT {
        let (back, ink) =
            if child == live.status || child == live.primary || child == live.secondary {
                (COLOR_3DFACE, COLOR_BTNTEXT)
            } else {
                (COLOR_WINDOW, COLOR_WINDOWTEXT)
            };
        unsafe {
            SetBkColor(dc, GetSysColor(back));
            SetTextColor(dc, GetSysColor(ink));
            GetSysColorBrush(back) as LRESULT
        }
    }

    const STYLE: u32 = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;

    #[allow(unsafe_code, reason = "changes a rectangle that lives for the call")]
    fn outer(width: i32, height: i32, dpi: u32) -> (i32, i32) {
        let mut area = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        };
        unsafe { AdjustWindowRectExForDpi(&raw mut area, STYLE, 0, 0, dpi) };
        (area.right - area.left, area.bottom - area.top)
    }

    #[allow(
        unsafe_code,
        reason = "fills structures of the size given; a failure leaves an empty screen that is replaced"
    )]
    fn work_area(place: &Place) -> RECT {
        if let Some((right, bottom)) = place.work {
            return RECT {
                left: 0,
                top: 0,
                right,
                bottom,
            };
        }
        let mut pointer = POINT::default();
        let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
        info.cbSize = size_of::<MONITORINFO>();
        let ok = unsafe {
            GetCursorPos(&raw mut pointer);
            GetMonitorInfoW(
                MonitorFromPoint(pointer, MONITOR_DEFAULTTONEAREST),
                &raw mut info,
            )
        };
        if ok == 0 || info.rcWork.right <= info.rcWork.left {
            return RECT {
                left: 0,
                top: 0,
                right: 1024,
                bottom: 768,
            };
        }
        info.rcWork
    }

    fn least_outer(live: &Live) -> (i32, i32) {
        let dpi = live.dpi.get();
        let least = least_width(&measure(live, px(LEAST_WIDTH, dpi)));
        let tall = arrange(least, 0, &measure(live, least)).least_height;
        let (width, height) = outer(least, tall, dpi);
        let work = work_area(&live.place);
        (
            width.min(work.right - work.left),
            height.min(work.bottom - work.top),
        )
    }

    #[allow(
        unsafe_code,
        reason = "Windows calls this with the message's own arguments; pointers are read only for the messages that define them"
    )]
    unsafe extern "system" fn window_proc(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let Some(live) = live().filter(|l| l.window == window) else {
            return unsafe { DefWindowProcW(window, message, wparam, lparam) };
        };
        match message {
            WM_SIZE => {
                lay_out(&live);
                return 0;
            }
            WM_GETMINMAXINFO if lparam != 0 => {
                let (width, height) = least_outer(&live);
                let info = lparam as *mut MINMAXINFO;
                unsafe {
                    (*info).ptMinTrackSize = POINT {
                        x: width,
                        y: height,
                    };
                }
                return 0;
            }
            WM_DPICHANGED if live.place.dpi.is_none() && lparam != 0 => {
                live.dpi.set(low(wparam).max(96));
                change_fonts(&live);
                let to = unsafe { *(lparam as *const RECT) };
                unsafe {
                    SetWindowPos(
                        window,
                        std::ptr::null_mut(),
                        to.left,
                        to.top,
                        to.right - to.left,
                        to.bottom - to.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    )
                };
                lay_out(&live);
                return 0;
            }
            WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
                change_fonts(&live);
                lay_out(&live);
            }
            WM_COMMAND => {
                command(&live, i32::try_from(low(wparam)).unwrap_or(0), high(wparam));
                return 0;
            }
            WM_CLOSE => {
                answer(&live, ReaderAnswer::Closed);
                return 0;
            }
            WM_DESTROY => answer(&live, ReaderAnswer::Closed),
            WM_ERASEBKGND => {
                paint_background(&live, wparam as HDC);
                return 1;
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                return colours(&live, wparam as HDC, lparam as HWND);
            }
            WM_ACTIVATE if low(wparam) == WA_INACTIVE => {
                let focus = unsafe { GetFocus() };
                if unsafe { IsChild(window, focus) } != 0 {
                    live.focus.set(focus);
                }
            }
            WM_ACTIVATE if low(wparam) == WA_ACTIVE => wait_again(&live),
            WM_SETFOCUS => {
                unsafe { SetFocus(live.focus.get()) };
                return 0;
            }
            WM_MOUSEWHEEL => {
                if !live.passing_wheel.replace(true) {
                    send(live.text, WM_MOUSEWHEEL, wparam, lparam);
                    live.passing_wheel.set(false);
                }
                return 0;
            }
            _ => {}
        }
        unsafe { DefWindowProcW(window, message, wparam, lparam) }
    }

    #[allow(
        unsafe_code,
        reason = "Windows calls this for the text box; everything but a few keys goes on to the box's own procedure"
    )]
    unsafe extern "system" fn text_proc(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let Some(live) = live().filter(|l| l.text == window) else {
            return unsafe { DefWindowProcW(window, message, wparam, lparam) };
        };
        if message == WM_GETDLGCODE {
            return LRESULT::try_from(DLGC_WANTARROWS | DLGC_WANTCHARS).unwrap_or(0);
        }
        if message == WM_CHAR && wparam >= WPARAM::from(b' ') {
            return 0;
        }
        let key = (message == WM_KEYDOWN && no_modifier_is_held())
            .then(|| u16::try_from(wparam).ok())
            .flatten();
        let wparam = if key == Some(VK_SPACE) {
            WPARAM::from(VK_NEXT)
        } else {
            wparam
        };
        if let Some(end) = match key {
            Some(VK_HOME) => Some(false),
            Some(VK_END) => Some(true),
            _ => None,
        } {
            jump(&live, end);
            return 0;
        }
        let lines = match key {
            Some(VK_UP) => -1,
            Some(VK_DOWN) => 1,
            _ => 0,
        };
        if lines != 0 {
            bring_caret_into_view(&live);
        }
        let result = unsafe { CallWindowProcW(live.text_proc, window, message, wparam, lparam) };
        if lines != 0 {
            send(window, EM_LINESCROLL, 0, lines);
        }
        if message == WM_PAINT {
            note_end(&live);
        }
        result
    }

    #[allow(unsafe_code, reason = "reads the keyboard state of this thread")]
    fn no_modifier_is_held() -> bool {
        [VK_CONTROL, VK_SHIFT]
            .iter()
            .all(|key| unsafe { GetKeyState(i32::from(*key)) } >= 0)
    }

    fn put_caret(live: &Live, at: i32) {
        send(
            live.text,
            EM_SETSEL,
            WPARAM::try_from(at).unwrap_or(0),
            LPARAM::try_from(at).unwrap_or(0),
        );
    }

    fn jump(live: &Live, end: bool) {
        put_caret(live, if end { i32::MAX } else { 0 });
        if let Some(view) = view(live) {
            let to = if end { view.count - view.rows } else { 0 };
            let lines = LPARAM::try_from(to - view.first).unwrap_or(0);
            send(live.text, EM_LINESCROLL, 0, lines);
        }
        note_end(live);
    }

    fn bring_caret_into_view(live: &Live) {
        let Some(view) = view(live) else {
            return;
        };
        let caret = i64::try_from(send(live.text, EM_LINEFROMCHAR, WPARAM::MAX, 0)).unwrap_or(0);
        if (view.first..view.first + view.rows).contains(&caret) {
            return;
        }
        let first = WPARAM::try_from(view.first).unwrap_or(0);
        let index = send(live.text, EM_LINEINDEX, first, 0);
        put_caret(live, i32::try_from(index).unwrap_or(0));
    }

    struct Child<'a> {
        class: &'a str,
        words: &'a [u16],
        style: u32,
        edge: u32,
        id: i32,
    }

    #[allow(
        unsafe_code,
        reason = "creates a child of a live window from NUL-terminated buffers that live for the call"
    )]
    fn child(parent: HWND, class: &Class, what: &Child<'_>) -> Result<HWND, WinSecError> {
        let name = wide(what.class);
        let id = usize::try_from(what.id).unwrap_or(0) as HMENU;
        let made = unsafe {
            CreateWindowExW(
                what.edge,
                name.as_ptr(),
                what.words.as_ptr(),
                WS_CHILD | WS_VISIBLE | what.style,
                0,
                0,
                10,
                10,
                parent,
                id,
                class.instance,
                std::ptr::null(),
            )
        };
        if made.is_null() {
            return Err(last_error("CreateWindowExW (part)"));
        }
        Ok(made)
    }

    fn style(bits: i32) -> u32 {
        u32::try_from(bits).unwrap_or(0)
    }

    #[allow(
        unsafe_code,
        reason = "creates the window and its parts from buffers that live for the calls; the frame owns the window from its first line"
    )]
    fn build(page: &ReaderPage, place: &Place, class: &Class) -> Result<Frame, WinSecError> {
        let title = wide(&page.title);
        let work = work_area(place);
        let window = unsafe {
            CreateWindowExW(
                0,
                class.name.as_ptr(),
                title.as_ptr(),
                STYLE,
                work.left,
                work.top,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                class.instance,
                std::ptr::null(),
            )
        };
        if window.is_null() {
            return Err(last_error("CreateWindowExW"));
        }
        let frame = Frame(window);
        let lead_words = wide(&page.lead);
        let status_words = [wide(&page.status_reading), wide(&page.status_read)];
        let label = SS_LEFT | SS_NOPREFIX;
        let button = WS_TABSTOP | style(BS_PUSHBUTTON);
        let make = |what: Child<'_>| child(window, class, &what);
        let lead = make(Child {
            class: "STATIC",
            words: &lead_words,
            style: label,
            edge: 0,
            id: LEAD_ID,
        })?;
        let text = make(Child {
            class: "EDIT",
            words: &wide_lines(&page.text),
            style: WS_TABSTOP
                | WS_VSCROLL
                | style(ES_LEFT | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL),
            edge: WS_EX_CLIENTEDGE,
            id: TEXT_ID,
        })?;
        let status = make(Child {
            class: "STATIC",
            words: &status_words[0],
            style: label,
            edge: 0,
            id: STATUS_ID,
        })?;
        let primary = make(Child {
            class: "BUTTON",
            words: &wide_label(&page.primary),
            style: button | WS_DISABLED,
            edge: 0,
            id: PRIMARY_ID,
        })?;
        let secondary = match &page.secondary {
            Some(words) => make(Child {
                class: "BUTTON",
                words: &wide_label(words),
                style: button,
                edge: 0,
                id: SECONDARY_ID,
            })?,
            None => std::ptr::null_mut(),
        };
        let dpi = place
            .dpi
            .unwrap_or_else(|| unsafe { GetDpiForWindow(window) })
            .max(96);
        let before = unsafe {
            SetWindowLongPtrW(
                text,
                GWLP_WNDPROC,
                (text_proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT
                    as usize)
                    .cast_signed(),
            )
        };
        if before == 0 {
            return Err(last_error("SetWindowLongPtrW"));
        }
        let live = Rc::new(Live {
            window,
            lead,
            text,
            status,
            primary,
            secondary,
            text_proc: unsafe { std::mem::transmute::<isize, WNDPROC>(before) },
            lead_words,
            status_words,
            primary_words: wide(&page.primary),
            secondary_words: page.secondary.as_deref().map(wide),
            place: *place,
            dpi: Cell::new(dpi),
            fonts: Cell::new(make_fonts(dpi)),
            footer: Cell::new(0),
            end_seen: Cell::new(false),
            answer: Cell::new(None),
            calm_since: Cell::new(None),
            typed_at: Cell::new(None),
            focus: Cell::new(text),
            passing_wheel: Cell::new(false),
        });
        LIVE.with(|l| {
            if let Ok(mut l) = l.try_borrow_mut() {
                *l = Some(Rc::clone(&live));
            }
        });
        set_fonts(&live);
        Ok(frame)
    }

    #[allow(
        unsafe_code,
        reason = "shows, raises and paints the live window; every refusal by Windows only leaves it less prominent"
    )]
    fn bring_up(live: &Live) {
        let work = work_area(&live.place);
        let (room_width, room_height) = (work.right - work.left, work.bottom - work.top);
        let dpi = live.dpi.get();
        let (width, height) = outer(px(WANTED_WIDTH, dpi), px(WANTED_HEIGHT, dpi), dpi);
        let (width, height) = (width.min(room_width), height.min(room_height));
        let put = |height: i32, flags| unsafe {
            SetWindowPos(
                live.window,
                HWND_TOPMOST,
                work.left + (room_width - width) / 2,
                work.top + (room_height - height) / 2,
                width,
                height,
                flags,
            );
        };
        put(height, SWP_NOACTIVATE);
        lay_out(live);
        let enough = (height - spare_height(live)).max(least_outer(live).1);
        put(enough.min(height), SWP_SHOWWINDOW);
        lay_out(live);
        send(live.text, EM_SETSEL, 0, 0);
        wait_again(live);
        unsafe {
            SetForegroundWindow(live.window);
            SetWindowPos(
                live.window,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
            SetFocus(live.text);
            UpdateWindow(live.window);
            if GetForegroundWindow() != live.window {
                let flash = FLASHWINFO {
                    cbSize: size_of::<FLASHWINFO>(),
                    hwnd: live.window,
                    dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                    uCount: 0,
                    dwTimeout: 0,
                };
                FlashWindowEx(&raw const flash);
            }
        }
        note_end(live);
    }

    #[cfg(test)]
    #[allow(
        unsafe_code,
        reason = "tests only: empties this thread's own table of held keys, so a key held on the real keyboard changes no test"
    )]
    fn forget_held_keys() {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetKeyboardState;
        unsafe { SetKeyboardState([0u8; 256].as_ptr()) };
    }

    #[allow(
        unsafe_code,
        reason = "a standard message loop over a message structure that lives for the loop"
    )]
    fn wait_for_answer(live: &Live) -> Result<ReaderAnswer, WinSecError> {
        let mut message: MSG = unsafe { std::mem::zeroed() };
        loop {
            if let Some(answer) = live.answer.get() {
                return Ok(answer);
            }
            match unsafe { GetMessageW(&raw mut message, std::ptr::null_mut(), 0, 0) } {
                -1 => return Err(last_error("GetMessageW")),
                0 => {
                    unsafe { PostQuitMessage(i32::try_from(message.wParam).unwrap_or(0)) };
                    return Ok(ReaderAnswer::Closed);
                }
                _ => {}
            }
            #[cfg(test)]
            forget_held_keys();
            note_typing(live, &message);
            let tab = message.message == WM_KEYDOWN && message.wParam == WPARAM::from(VK_TAB);
            if tab && follows_typing(live) {
                continue;
            }
            if unsafe { IsDialogMessageW(live.window, &raw const message) } == 0 {
                unsafe {
                    TranslateMessage(&raw const message);
                    DispatchMessageW(&raw const message);
                }
            }
            note_end(live);
        }
    }

    pub(super) fn show(
        page: &ReaderPage,
        icon: Option<&[u8]>,
    ) -> Result<ReaderAnswer, WinSecError> {
        show_at(page, icon, &Place::default())
    }

    pub(super) fn show_at(
        page: &ReaderPage,
        icon: Option<&[u8]>,
        place: &Place,
    ) -> Result<ReaderAnswer, WinSecError> {
        let _awareness = Awareness::per_monitor();
        let _style = Style::of_windows();
        let class = Class::register()?;
        let icon = icon.and_then(Icon::from_picture);
        let _frame = build(page, place, &class)?;
        let Some(live) = live() else {
            return Err(WinSecError::Os {
                call: "reader window",
                code: 0,
            });
        };
        if let Some(icon) = &icon {
            for size in [ICON_BIG, ICON_SMALL] {
                send(live.window, WM_SETICON, size as WPARAM, icon.0 as LPARAM);
            }
        }
        bring_up(&live);
        wait_for_answer(&live)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{ReaderAnswer, ReaderPage};
    use crate::WinSecError;

    pub(super) fn show(
        _page: &ReaderPage,
        _icon: Option<&[u8]>,
    ) -> Result<ReaderAnswer, WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(all(test, windows))]
mod tests {
    #![allow(
        unsafe_code,
        reason = "drives the window from another thread on a hidden desktop"
    )]
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "a test fails loudly on any Windows error"
    )]
    use super::imp::{
        self, CLASS, LEAD_ID, Measures, PRIMARY_ID, Place, SECONDARY_ID, STATUS_ID, TEXT_ID,
    };
    use super::{ReaderAnswer, ReaderPage};
    use crate::hidden::{HiddenStart, Isolated, serial};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, HWND, INVALID_HANDLE_VALUE, LPARAM, POINT, RECT, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
        DeleteDC, DeleteObject, GdiFlush, GetObjectW, LOGFONTW, MapWindowPoints, SelectObject,
    };
    use windows_sys::Win32::Storage::Xps::PrintWindow;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::{
        AttachThreadInput, GetCurrentProcess, GetCurrentThreadId,
    };
    use windows_sys::Win32::UI::Controls::{
        EM_GETFIRSTVISIBLELINE, EM_GETLIMITTEXT, EM_GETLINECOUNT, EM_LINESCROLL, EM_SETLIMITTEXT,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, IsWindowEnabled, SetKeyboardState, VK_CONTROL, VK_DOWN, VK_END, VK_ESCAPE,
        VK_HOME, VK_NEXT, VK_RETURN, VK_SHIFT, VK_SPACE, VK_TAB,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BM_CLICK, FindWindowW, GUITHREADINFO, GetClientRect, GetDlgItem, GetGUIThreadInfo,
        GetSystemMetrics, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
        GetWindowThreadProcessId, IsIconic, PW_RENDERFULLCONTENT, PostMessageW, PostThreadMessageW,
        SB_BOTTOM, SB_PAGEDOWN, SC_CLOSE, SM_CYMAXTRACK, SM_CYVIRTUALSCREEN, SW_MINIMIZE,
        SW_RESTORE, SWP_NOMOVE, SWP_NOZORDER, SendMessageW, SetWindowPos, ShowWindowAsync,
        WA_ACTIVE, WA_CLICKACTIVE, WA_INACTIVE, WM_ACTIVATE, WM_CLOSE, WM_COMMAND, WM_GETFONT,
        WM_KEYDOWN, WM_KEYUP, WM_MOUSEWHEEL, WM_QUIT, WM_SYSCOMMAND, WM_VSCROLL,
    };

    const WAIT: Duration = Duration::from_secs(10);

    fn words(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn page(title: &str, lines: usize) -> ReaderPage {
        let text: Vec<String> = (1..=lines)
            .map(|n| format!("Line {n} of the text that has to be read"))
            .collect();
        ReaderPage {
            title: format!("{title} {}", std::process::id()),
            lead: "Why this window is here, in one plain sentence.".to_owned(),
            text: text.join("\n"),
            status_reading: "Scroll to the end to turn on Accept.".to_owned(),
            status_read: "You have reached the end.".to_owned(),
            primary: "Accept & go".to_owned(),
            secondary: Some("Not now".to_owned()),
        }
    }

    struct Probe {
        window: HWND,
        text: HWND,
        primary: HWND,
        secondary: HWND,
        status: HWND,
        lead: HWND,
        marks: AtomicUsize,
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            unsafe { PostMessageW(self.window, WM_CLOSE, 0, 0) };
        }
    }

    fn until(what: &str, met: impl Fn() -> bool) {
        let limit = Instant::now() + WAIT;
        while !met() {
            assert!(Instant::now() < limit, "{what} did not happen in time");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    impl Probe {
        fn find(title: &str) -> Probe {
            let (class, title) = (words(CLASS), words(title));
            let find = || unsafe { FindWindowW(class.as_ptr(), title.as_ptr()) };
            until("the window", || !find().is_null());
            let window = find();
            until("the window being shown", || imp::is_on_screen(window));
            let part = |id| unsafe { GetDlgItem(window, id) };
            let probe = Probe {
                window,
                text: part(TEXT_ID),
                primary: part(PRIMARY_ID),
                secondary: part(SECONDARY_ID),
                status: part(STATUS_ID),
                lead: part(LEAD_ID),
                marks: AtomicUsize::new(50_000),
            };
            assert!(!probe.text.is_null() && !probe.primary.is_null());
            until("the first focus", || !probe.focus().is_null());
            probe.settle();
            probe
        }

        fn ask(&self, message: u32) -> isize {
            unsafe { SendMessageW(self.text, message, 0, 0) }
        }

        fn settle(&self) {
            let mark = self.marks.fetch_add(1, Ordering::SeqCst);
            self.post(self.text, EM_SETLIMITTEXT, mark, 0);
            until("the window reading its messages", || {
                usize::try_from(self.ask(EM_GETLIMITTEXT)) == Ok(mark)
            });
        }

        fn post(&self, to: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) {
            assert_ne!(unsafe { PostMessageW(to, message, wparam, lparam) }, 0);
        }

        fn focus(&self) -> HWND {
            unsafe {
                let thread = GetWindowThreadProcessId(self.window, std::ptr::null_mut());
                let mut info: GUITHREADINFO = std::mem::zeroed();
                info.cbSize = u32::try_from(std::mem::size_of::<GUITHREADINFO>()).unwrap();
                assert_ne!(GetGUIThreadInfo(thread, &raw mut info), 0);
                info.hwndFocus
            }
        }

        fn key(&self, key: u16) {
            let to = self.focus();
            assert!(!to.is_null(), "no part of the window has the focus");
            self.post(to, WM_KEYDOWN, usize::from(key), 1);
            self.post(to, WM_KEYUP, usize::from(key), 0xC000_0001);
            self.settle();
        }

        fn hold(&self, key: u16) {
            let mut keys = [0u8; 256];
            keys[usize::from(key)] = 0x80;
            unsafe {
                let window = GetWindowThreadProcessId(self.window, std::ptr::null_mut());
                let here = GetCurrentThreadId();
                assert_ne!(AttachThreadInput(here, window, 1), 0);
                assert_ne!(SetKeyboardState(keys.as_ptr()), 0);
                assert!(GetKeyState(i32::from(key)) < 0);
            }
        }

        fn last_key(&self, key: u16) {
            self.post(self.focus(), WM_KEYDOWN, usize::from(key), 1);
        }

        fn letter(&self) {
            self.key(u16::from(b'A'));
        }

        fn stays_open_after(&self, what: &str, act: impl FnOnce()) {
            act();
            std::thread::sleep(Duration::from_millis(120));
            assert!(imp::is_on_screen(self.window), "{what} answered the window");
        }

        fn enabled(&self) -> bool {
            (unsafe { IsWindowEnabled(self.primary) }) != 0
        }

        fn words_of(&self, part: HWND) -> String {
            unsafe {
                let len = usize::try_from(GetWindowTextLengthW(part)).unwrap();
                let mut buffer = vec![0u16; len + 1];
                let got = GetWindowTextW(
                    part,
                    buffer.as_mut_ptr(),
                    i32::try_from(buffer.len()).unwrap(),
                );
                String::from_utf16(&buffer[..usize::try_from(got).unwrap()]).unwrap()
            }
        }

        fn scroll_lines(&self, lines: isize) {
            unsafe { SendMessageW(self.text, EM_LINESCROLL, 0, lines) };
            self.settle();
        }

        fn wait_out_a_double_click(&self) {
            std::thread::sleep(Duration::from_millis(700));
        }

        fn click(&self, part: HWND) {
            unsafe { SendMessageW(part, BM_CLICK, 0, 0) };
        }

        fn area(&self, part: HWND) -> RECT {
            let mut area = RECT::default();
            unsafe {
                assert_ne!(GetWindowRect(part, &raw mut area), 0);
                MapWindowPoints(
                    std::ptr::null_mut(),
                    self.window,
                    (&raw mut area).cast::<POINT>(),
                    2,
                );
            }
            area
        }

        fn client(&self) -> (i32, i32) {
            let mut area = RECT::default();
            unsafe { GetClientRect(self.window, &raw mut area) };
            (area.right, area.bottom)
        }

        fn shrink(&self) {
            let flags = SWP_NOMOVE | SWP_NOZORDER;
            unsafe { SetWindowPos(self.window, std::ptr::null_mut(), 0, 0, 1, 1, flags) };
            self.settle();
        }

        fn letter_height(&self, part: HWND) -> i32 {
            unsafe {
                let font = SendMessageW(part, WM_GETFONT, 0, 0);
                assert_ne!(font, 0, "this part draws with the old system font");
                let mut face: LOGFONTW = std::mem::zeroed();
                let size = i32::try_from(std::mem::size_of::<LOGFONTW>()).unwrap();
                let got = GetObjectW(font as _, size, (&raw mut face).cast());
                assert_eq!(got, size);
                face.lfHeight.abs()
            }
        }

        fn picture(&self, to: &Path) {
            std::thread::sleep(Duration::from_millis(250));
            let mut area = RECT::default();
            unsafe {
                assert_ne!(GetWindowRect(self.window, &raw mut area), 0);
                let (width, height) = (area.right - area.left, area.bottom - area.top);
                let mut info: BITMAPINFO = std::mem::zeroed();
                info.bmiHeader.biSize =
                    u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>()).unwrap();
                info.bmiHeader.biWidth = width;
                info.bmiHeader.biHeight = height;
                info.bmiHeader.biPlanes = 1;
                info.bmiHeader.biBitCount = 32;
                info.bmiHeader.biCompression = BI_RGB;
                let dc = CreateCompatibleDC(std::ptr::null_mut());
                let mut bits = std::ptr::null_mut();
                let bitmap = CreateDIBSection(
                    dc,
                    &raw const info,
                    DIB_RGB_COLORS,
                    &raw mut bits,
                    std::ptr::null_mut(),
                    0,
                );
                assert!(!bitmap.is_null() && !bits.is_null());
                let before = SelectObject(dc, bitmap);
                assert_ne!(PrintWindow(self.window, dc, PW_RENDERFULLCONTENT), 0);
                GdiFlush();
                let bytes = usize::try_from(width * height * 4).unwrap();
                let pixels = std::slice::from_raw_parts(bits.cast::<u8>(), bytes).to_vec();
                SelectObject(dc, before);
                DeleteObject(bitmap);
                DeleteDC(dc);
                let mut file = Vec::new();
                file.extend(b"BM");
                file.extend(u32::try_from(54 + bytes).unwrap().to_le_bytes());
                file.extend([0u8; 4]);
                file.extend(54u32.to_le_bytes());
                file.extend(40u32.to_le_bytes());
                file.extend(width.to_le_bytes());
                file.extend(height.to_le_bytes());
                file.extend(1u16.to_le_bytes());
                file.extend(32u16.to_le_bytes());
                file.extend([0u8; 24]);
                file.extend(&pixels);
                std::fs::write(to, file).unwrap();
            }
        }
    }

    fn drive(
        page: &ReaderPage,
        place: Place,
        script: impl FnOnce(&Probe) + Send + 'static,
    ) -> ReaderAnswer {
        let isolated = Isolated::enter();
        drive_on(&isolated, page, None, place, script)
    }

    fn drive_on(
        isolated: &Isolated,
        page: &ReaderPage,
        icon: Option<&[u8]>,
        place: Place,
        script: impl FnOnce(&Probe) + Send + 'static,
    ) -> ReaderAnswer {
        struct EndOnFailure(u32);
        impl Drop for EndOnFailure {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    unsafe { PostThreadMessageW(self.0, WM_QUIT, 0, 0) };
                }
            }
        }
        let desktop = isolated.desktop();
        let title = page.title.clone();
        let window_thread = unsafe { GetCurrentThreadId() };
        let driver = std::thread::spawn(move || {
            let _end = EndOnFailure(window_thread);
            Isolated::join(desktop);
            let _awareness = imp::Awareness::per_monitor();
            script(&Probe::find(&title));
        });
        let answer = imp::show_at(page, icon, &place);
        driver.join().unwrap();
        answer.unwrap()
    }

    fn at_96() -> Place {
        Place {
            dpi: Some(96),
            work: Some((1920, 1040)),
        }
    }

    #[test]
    fn rel_7_accept_turns_on_only_after_the_end_of_the_text_was_visible() {
        let _serial = serial();
        let answer = drive(&page("arkguard test end", 200), at_96(), |w| {
            assert!(!w.enabled(), "Accept is on before anything was read");
            assert_eq!(w.words_of(w.status), "Scroll to the end to turn on Accept.");
            assert_eq!(w.words_of(w.primary), "Accept && go");
            w.scroll_lines(60);
            assert!(w.ask(EM_GETFIRSTVISIBLELINE) >= 60);
            assert!(!w.enabled(), "Accept is on in the middle of the text");
            w.wait_out_a_double_click();
            w.click(w.primary);
            w.post(
                w.window,
                WM_COMMAND,
                usize::try_from(PRIMARY_ID).unwrap(),
                0,
            );
            w.settle();
            assert!(!w.enabled());
            let lines = w.ask(EM_GETLINECOUNT);
            let mut steps = 0;
            while !w.enabled() {
                let first = w.ask(EM_GETFIRSTVISIBLELINE);
                w.scroll_lines(1);
                steps += 1;
                assert!(steps < 200, "the end was never reported");
                if !w.enabled() {
                    assert!(first + 5 < lines);
                }
            }
            let first = w.ask(EM_GETFIRSTVISIBLELINE);
            assert!(first > 60 && first < lines - 5, "{first} of {lines}");
            assert_eq!(w.words_of(w.status), "You have reached the end.");
            w.scroll_lines(-500);
            assert_eq!(w.ask(EM_GETFIRSTVISIBLELINE), 0);
            assert!(w.enabled(), "scrolling back must not turn Accept off");
            w.wait_out_a_double_click();
            w.click(w.primary);
        });
        assert_eq!(answer, ReaderAnswer::Primary);
    }

    #[test]
    fn rel_7_every_way_of_scrolling_reaches_the_end() {
        let _serial = serial();
        type Way = (&'static str, fn(&Probe));
        let ways: [Way; 8] = [
            ("PageDown", |w| w.key(VK_NEXT)),
            ("Space", |w| w.key(VK_SPACE)),
            ("Down", |w| w.key(VK_DOWN)),
            ("End", |w| w.key(VK_END)),
            ("wheel", |w| {
                w.post(w.text, WM_MOUSEWHEEL, 0xFF88_0000, 0);
                w.settle();
            }),
            ("wheel over the rest of the window", |w| {
                w.post(w.window, WM_MOUSEWHEEL, 0xFF88_0000, 0);
                w.settle();
            }),
            ("scroll bar page", |w| {
                w.post(w.text, WM_VSCROLL, usize::try_from(SB_PAGEDOWN).unwrap(), 0);
                w.settle();
            }),
            ("scroll bar end", |w| {
                w.post(w.text, WM_VSCROLL, usize::try_from(SB_BOTTOM).unwrap(), 0);
                w.settle();
            }),
        ];
        for (name, step) in ways {
            let answer = drive(&page("arkguard test ways", 120), at_96(), move |w| {
                assert_eq!(w.focus(), w.text, "{name}: the text has the first focus");
                assert!(!w.enabled(), "{name}");
                let mut steps = 0;
                while !w.enabled() {
                    step(w);
                    steps += 1;
                    assert!(steps <= 130, "{name} never reached the end");
                }
                w.key(VK_HOME);
                assert_eq!(w.ask(EM_GETFIRSTVISIBLELINE), 0, "{name}");
                w.last_key(VK_ESCAPE);
            });
            assert_eq!(answer, ReaderAnswer::Closed, "{name}");
        }
    }

    #[test]
    fn rel_7_escape_close_and_not_now_never_accept() {
        let _serial = serial();
        let escape = drive(&page("arkguard test escape", 3), at_96(), |w| {
            assert!(w.enabled());
            w.wait_out_a_double_click();
            w.last_key(VK_ESCAPE);
            until("Escape closing it", || !imp::is_on_screen(w.window));
        });
        assert_eq!(escape, ReaderAnswer::Closed);
        let close = drive(&page("arkguard test close", 3), at_96(), |w| {
            unsafe { SendMessageW(w.window, WM_CLOSE, 0, 0) };
        });
        assert_eq!(close, ReaderAnswer::Closed);
        let not_now = drive(&page("arkguard test not now", 200), at_96(), |w| {
            w.wait_out_a_double_click();
            w.click(w.secondary);
        });
        assert_eq!(not_now, ReaderAnswer::Secondary);
    }

    #[test]
    fn rel_7_enter_does_nothing_while_accept_is_off() {
        let _serial = serial();
        let answer = drive(&page("arkguard test enter", 200), at_96(), |w| {
            w.wait_out_a_double_click();
            for _ in 0..3 {
                w.key(VK_RETURN);
                w.key(VK_SPACE);
            }
            assert_eq!(w.focus(), w.text);
            assert!(!w.enabled());
            w.key(VK_TAB);
            assert_eq!(
                w.focus(),
                w.secondary,
                "Tab must pass over a button that is off"
            );
            w.key(VK_TAB);
            assert_eq!(w.focus(), w.text);
            w.key(VK_END);
            assert!(w.enabled());
            w.key(VK_RETURN);
            assert_eq!(
                w.focus(),
                w.text,
                "Enter in the text must not answer, even when Accept is on"
            );
            w.key(VK_TAB);
            assert_eq!(w.focus(), w.primary);
            w.wait_out_a_double_click();
            w.last_key(VK_RETURN);
        });
        assert_eq!(answer, ReaderAnswer::Primary);
    }

    #[test]
    fn rel_7_a_short_text_turns_accept_on_at_once() {
        let _serial = serial();
        let answer = drive(&page("arkguard test short", 4), at_96(), |w| {
            assert!(w.enabled());
            assert_eq!(w.words_of(w.status), "You have reached the end.");
            w.wait_out_a_double_click();
            w.click(w.primary);
        });
        assert_eq!(answer, ReaderAnswer::Primary);
    }

    #[test]
    fn rel_7_the_second_click_of_a_double_click_does_not_answer_the_next_window() {
        let _serial = serial();
        let answer = drive(&page("arkguard test double", 3), at_96(), |w| {
            assert!(w.enabled());
            w.click(w.primary);
            w.settle();
            assert!(imp::is_on_screen(w.window));
            w.wait_out_a_double_click();
            w.click(w.primary);
        });
        assert_eq!(answer, ReaderAnswer::Primary);
    }

    #[test]
    fn rel_7_typing_that_goes_on_in_the_window_never_accepts() {
        let _serial = serial();
        let answer = drive(&page("arkguard test typing", 120), at_96(), |w| {
            w.wait_out_a_double_click();
            let mut typed = 0;
            while !w.enabled() {
                w.letter();
                w.letter();
                w.key(VK_SPACE);
                typed += 1;
                assert!(typed < 100, "the spaces never reached the end");
            }
            for _ in 0..8 {
                w.letter();
                std::thread::sleep(Duration::from_millis(100));
            }
            w.key(VK_TAB);
            w.stays_open_after("typing, Tab and Enter", || w.last_key(VK_RETURN));
            w.wait_out_a_double_click();
            w.stays_open_after("typing, Tab, a pause and Enter", || w.last_key(VK_RETURN));
            assert_eq!(w.focus(), w.text, "Tab right after a letter was typed text");
            w.key(VK_TAB);
            assert_eq!(w.focus(), w.primary);
            w.letter();
            w.stays_open_after("a letter and Enter on the button", || w.last_key(VK_RETURN));
            w.wait_out_a_double_click();
            w.last_key(VK_RETURN);
        });
        assert_eq!(answer, ReaderAnswer::Primary, "a calm Enter still accepts");
    }

    #[test]
    fn rel_7_the_buttons_wait_after_the_end_is_reached_and_after_the_window_is_activated() {
        let _serial = serial();
        let answer = drive(&page("arkguard test calm", 120), at_96(), |w| {
            w.wait_out_a_double_click();
            w.key(VK_END);
            assert!(w.enabled());
            w.key(VK_TAB);
            assert_eq!(w.focus(), w.primary);
            w.stays_open_after("End, Tab and Enter at once", || w.last_key(VK_RETURN));
            w.wait_out_a_double_click();
            let activate = |how: u32| unsafe {
                SendMessageW(w.window, WM_ACTIVATE, usize::try_from(how).unwrap(), 0);
            };
            activate(WA_INACTIVE);
            activate(WA_ACTIVE);
            w.stays_open_after("Enter right after the window came to the front", || {
                w.last_key(VK_RETURN)
            });
            w.wait_out_a_double_click();
            activate(WA_INACTIVE);
            activate(WA_CLICKACTIVE);
            w.click(w.primary);
        });
        assert_eq!(
            answer,
            ReaderAnswer::Primary,
            "the click that brings the window to the front counts"
        );
    }

    #[test]
    fn rel_7_a_key_held_on_the_real_keyboard_does_not_change_a_test_of_the_window() {
        let _serial = serial();
        for held in [VK_SHIFT, VK_CONTROL] {
            let answer = drive(&page("arkguard test held", 120), at_96(), move |w| {
                w.hold(held);
                w.key(VK_END);
                assert!(w.enabled(), "key {held}");
                w.hold(held);
                w.key(VK_TAB);
                assert_eq!(w.focus(), w.primary, "key {held}");
            });
            assert_eq!(answer, ReaderAnswer::Closed);
        }
    }

    #[test]
    fn rel_7_not_now_and_escape_wait_like_accept_but_the_close_box_does_not() {
        let _serial = serial();
        for button in ["Not now", "Escape"] {
            let answer = drive(&page("arkguard test early no", 120), at_96(), move |w| {
                w.stays_open_after("Not now at once", || w.click(w.secondary));
                w.stays_open_after("Escape at once", || w.last_key(VK_ESCAPE));
                w.wait_out_a_double_click();
                if button == "Escape" {
                    w.last_key(VK_ESCAPE);
                } else {
                    w.click(w.secondary);
                }
                until("the window closing by itself", || {
                    !imp::is_on_screen(w.window)
                });
            });
            let expected = if button == "Escape" {
                ReaderAnswer::Closed
            } else {
                ReaderAnswer::Secondary
            };
            assert_eq!(answer, expected, "{button}");
        }
        let closed = drive(&page("arkguard test close box", 120), at_96(), |w| {
            unsafe { SendMessageW(w.window, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0) };
            until("closing at once", || !imp::is_on_screen(w.window));
        });
        assert_eq!(closed, ReaderAnswer::Closed);
    }

    const MEMORY: &str = "ARKGUARD_TEST_READER_MEMORY";
    const MEMORY_TITLE: &str = "arkguard test memory";

    fn private_bytes() -> usize {
        let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of_val(&counters)).unwrap();
        counters.cb = size;
        let ok = unsafe {
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(),
                size,
            )
        };
        assert_ne!(ok, 0);
        counters.PrivateUsage
    }

    #[test]
    fn helper_opens_and_closes_many_windows() {
        if std::env::var_os(MEMORY).is_none() {
            return;
        }
        assert!(!crate::desktop_is_visible());
        let mut page = page("", 1);
        page.title = MEMORY_TITLE.to_owned();
        page.text = "word word word word word\n".repeat(2_000);
        let show = |times: usize| {
            for _ in 0..times {
                let closer = std::thread::spawn(|| {
                    let title = words(MEMORY_TITLE);
                    let find = || unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
                    until("the window", || imp::is_on_screen(find()));
                    unsafe { PostMessageW(find(), WM_CLOSE, 0, 0) };
                });
                assert_eq!(super::show_reader(&page, None), Ok(ReaderAnswer::Closed));
                closer.join().unwrap();
            }
        };
        show(5);
        let before = private_bytes();
        show(20);
        let grown = private_bytes().saturating_sub(before) / 1024;
        println!("grown {grown} KB");
        assert!(grown < 1_024, "20 windows left {grown} KB behind");
    }

    #[test]
    fn rel_7_a_closed_window_leaves_no_memory_behind() {
        let _serial = serial();
        let isolated = Isolated::enter();
        let folder = std::env::temp_dir().join(format!("arkguard-memory-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let run = isolated.run(&HiddenStart {
            program: &std::env::current_exe().unwrap(),
            args: &[
                "--exact",
                "reader::tests::helper_opens_and_closes_many_windows",
                "--nocapture",
            ],
            set: &[(MEMORY, "1")],
            unset: &[],
            folder: &folder,
            files: &folder,
            input: b"",
            count_processes: false,
        });
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!(run.code, 0, "{} {}", run.out, run.err);
        assert!(run.out.contains("grown "), "{}", run.out);
    }

    #[test]
    fn rel_7_a_minimized_or_larger_window_is_judged_by_what_it_shows() {
        let _serial = serial();
        let small = Place {
            dpi: Some(96),
            work: Some((900, 420)),
        };
        let answer = drive(&page("arkguard test size", 24), small, |w| {
            assert!(!w.enabled());
            unsafe { ShowWindowAsync(w.window, SW_MINIMIZE) };
            until("minimizing", || (unsafe { IsIconic(w.window) }) != 0);
            w.scroll_lines(1000);
            assert!(!w.enabled(), "a minimized window shows nothing");
            w.scroll_lines(-1000);
            unsafe { ShowWindowAsync(w.window, SW_RESTORE) };
            until("restoring", || (unsafe { IsIconic(w.window) }) == 0);
            w.settle();
            assert!(!w.enabled());
            let limits = || unsafe {
                (
                    GetSystemMetrics(SM_CYVIRTUALSCREEN),
                    GetSystemMetrics(SM_CYMAXTRACK),
                )
            };
            let before = limits();
            let asked = unsafe {
                SetWindowPos(
                    w.window,
                    std::ptr::null_mut(),
                    0,
                    0,
                    900,
                    700,
                    SWP_NOMOVE | SWP_NOZORDER,
                )
            };
            let why = std::io::Error::last_os_error();
            assert_ne!(asked, 0, "Windows refused the new size: {why}");
            w.settle();
            let mut outer: RECT = unsafe { std::mem::zeroed() };
            let read = unsafe { GetWindowRect(w.window, &raw mut outer) };
            let minimized = unsafe { IsIconic(w.window) } != 0;
            assert!(
                w.client().1 > 600,
                "the window did not grow: inside {:?}, outside {} x {} (read {read}), minimized {minimized}, screen and largest height {before:?} before, {:?} after",
                w.client(),
                outer.right - outer.left,
                outer.bottom - outer.top,
                limits()
            );
            assert_eq!(w.ask(EM_GETFIRSTVISIBLELINE), 0, "nothing was scrolled");
            assert!(w.enabled(), "the whole text is on screen now");
        });
        assert_eq!(answer, ReaderAnswer::Closed);
    }

    fn inside_and_apart(w: &Probe, what: &str) {
        let (width, height) = w.client();
        let parts = [w.lead, w.text, w.status, w.primary, w.secondary];
        let areas: Vec<RECT> = parts.iter().map(|p| w.area(*p)).collect();
        for (n, a) in areas.iter().enumerate() {
            assert!(
                a.left >= 0 && a.top >= 0 && a.right <= width && a.bottom <= height,
                "{what}: part {n} is outside the window"
            );
            assert!(
                a.right > a.left && a.bottom > a.top,
                "{what}: part {n} is empty"
            );
            for (m, b) in areas.iter().enumerate().skip(n + 1) {
                let apart = a.right <= b.left
                    || b.right <= a.left
                    || a.bottom <= b.top
                    || b.bottom <= a.top;
                assert!(apart, "{what}: parts {n} and {m} overlap");
            }
        }
    }

    fn terms_page(title: &str) -> ReaderPage {
        ReaderPage {
            lead: "ArkadianGuard checks what AI tools do on this computer. It starts only after you agree to these terms, so until then every tool call stays blocked.".to_owned(),
            text: include_str!("../../../legal/TERMS-OF-USE.md").to_owned(),
            primary: "Accept".to_owned(),
            ..page(title, 1)
        }
    }

    const SCREENS: [(&str, u32, (i32, i32)); 4] = [
        ("100-percent", 96, (1920, 1040)),
        ("200-percent", 192, (3840, 2080)),
        ("200-percent-1280x720", 192, (1280, 624)),
        ("500-percent", 480, (3840, 2080)),
    ];

    #[test]
    fn rel_7_the_window_fits_from_a_small_screen_at_200_percent_to_a_large_one() {
        let _serial = serial();
        let page = terms_page("arkguard test fit");
        for (name, dpi, work) in SCREENS {
            let place = Place {
                dpi: Some(dpi),
                work: Some(work),
            };
            let answer = drive(&page, place, move |w| {
                inside_and_apart(w, name);
                assert!(!w.enabled(), "{name}");
                let least = i32::try_from(dpi).unwrap() * 12 / 96;
                assert!(w.letter_height(w.text) >= least, "{name}: small letters");
                assert!(w.letter_height(w.lead) > w.letter_height(w.text), "{name}");
                w.shrink();
                inside_and_apart(w, &format!("{name}, as small as it goes"));
                w.key(VK_END);
                assert!(
                    w.enabled(),
                    "{name}: the end was not reached, line {} of {} is first",
                    w.ask(EM_GETFIRSTVISIBLELINE),
                    w.ask(EM_GETLINECOUNT)
                );
                assert!(
                    w.ask(EM_GETLINECOUNT) - w.ask(EM_GETFIRSTVISIBLELINE) >= 3,
                    "{name}: End shows the last page, not only the last line"
                );
            });
            assert_eq!(answer, ReaderAnswer::Closed);
        }
    }

    const PICTURES: &str = "ARKGUARD_READER_PICTURES";

    fn page_from(folder: &Path, name: &str) -> Option<ReaderPage> {
        let read = |part: &str| {
            std::fs::read_to_string(folder.join(format!("{name}.{part}.txt")))
                .ok()
                .map(|t| t.trim_end().to_owned())
        };
        Some(ReaderPage {
            title: read("title")?,
            lead: read("lead")?,
            text: read("text")?,
            status_reading: read("reading")?,
            status_read: read("read")?,
            primary: read("primary")?,
            secondary: read("secondary"),
        })
    }

    #[test]
    fn helper_takes_pictures_of_the_pages_in_a_folder() {
        let Some(folder) = std::env::var_os(PICTURES).map(PathBuf::from) else {
            return;
        };
        let icon = include_bytes!("../../../extensions/vscode/media/icon.png");
        let _serial = serial();
        let isolated = Isolated::enter_drawn();
        for name in ["terms", "project", "done", "problem"] {
            let Some(page) = page_from(&folder, name) else {
                continue;
            };
            for (screen, dpi, work) in [
                ("100-percent", 96, (1920, 1020)),
                ("200-percent", 192, (1920, 1020)),
                ("200-percent-1280x720", 192, (1280, 624)),
            ] {
                let place = Place {
                    dpi: Some(dpi),
                    work: Some(work),
                };
                let to = folder.clone();
                drive_on(&isolated, &page, Some(icon), place, move |w| {
                    let file = |what: &str| to.join(format!("{name}-{screen}-{what}.bmp"));
                    w.picture(&file("start"));
                    if !w.enabled() {
                        w.key(VK_END);
                        w.picture(&file("end"));
                    }
                    w.key(VK_TAB);
                    w.shrink();
                    w.picture(&file("smallest"));
                });
            }
        }
    }

    #[test]
    fn rel_7_the_parts_never_overlap_at_any_size() {
        for dpi in [96, 120, 144, 192, 288, 480] {
            let scale = |n: i32| n * i32::try_from(dpi).unwrap() / 96;
            for status_width in [180, 260, 900] {
                for secondary in [None, Some(scale(96))] {
                    let m = Measures {
                        dpi,
                        line: scale(17),
                        lead: scale(40),
                        status_width: scale(status_width),
                        status_wrapped: scale(34),
                        primary: scale(96),
                        secondary,
                    };
                    let least = imp::least_width(&m);
                    for width in [least, least + 1, scale(700), scale(2000)] {
                        let tall = imp::arrange(width, 0, &m).least_height;
                        for height in [tall, tall + 7, scale(1500)] {
                            let p = imp::arrange(width, height, &m);
                            assert!(p.text.bottom - p.text.top >= 4 * m.line);
                            assert!(p.lead.bottom <= p.text.top);
                            assert!(p.text.bottom <= p.footer);
                            assert!(p.status.top >= p.footer && p.status.bottom <= height);
                            assert!(p.primary.top >= p.footer && p.primary.bottom <= height);
                            assert!(p.primary.left >= 0 && p.primary.right <= width);
                            let beside = p.status.right <= p.primary.left;
                            let above = p.status.bottom <= p.primary.top;
                            assert!(beside || above);
                            if secondary.is_some() {
                                assert!(p.primary.right <= p.secondary.left);
                                assert!(p.secondary.right <= width);
                            }
                        }
                    }
                }
            }
        }
    }

    const HELPER: &str = "ARKGUARD_TEST_READER_TITLE";

    #[test]
    fn helper_shows_a_page() {
        let Some(title) = std::env::var(HELPER).ok() else {
            return;
        };
        assert!(!crate::desktop_is_visible());
        crate::limit_dll_search_to_system32().unwrap();
        let mut page = page("", 200);
        page.title = title;
        let icon = include_bytes!("../../../extensions/vscode/media/icon.png");
        let answer = super::show_reader(&page, Some(icon)).unwrap();
        println!("controls: {}", controls_library());
        assert_eq!(answer, ReaderAnswer::Secondary);
    }

    fn controls_library() -> String {
        let mut found = Vec::new();
        unsafe {
            let list = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
            assert_ne!(list, INVALID_HANDLE_VALUE);
            let mut entry: MODULEENTRY32W = std::mem::zeroed();
            entry.dwSize = u32::try_from(std::mem::size_of::<MODULEENTRY32W>()).unwrap();
            let mut more = Module32FirstW(list, &raw mut entry);
            while more != 0 {
                let end = entry.szExePath.iter().position(|&u| u == 0).unwrap();
                let path = String::from_utf16_lossy(&entry.szExePath[..end]).to_lowercase();
                if path.ends_with("comctl32.dll") {
                    found.push(path);
                }
                more = Module32NextW(list, &raw mut entry);
            }
            CloseHandle(list);
        }
        found.join(" ")
    }

    #[test]
    fn rel_7_the_window_shows_even_when_its_program_was_started_hidden() {
        let _serial = serial();
        let isolated = Isolated::enter();
        let title = format!("arkguard test hidden start {}", std::process::id());
        let desktop = isolated.desktop();
        let wanted = title.clone();
        let driver = std::thread::spawn(move || {
            Isolated::join(desktop);
            let w = Probe::find(&wanted);
            assert!(imp::is_on_screen(w.window));
            w.wait_out_a_double_click();
            w.click(w.secondary);
        });
        let folder = std::env::temp_dir().join(format!("arkguard-reader-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let run = isolated.run(&HiddenStart {
            program: &std::env::current_exe().unwrap(),
            args: &[
                "--exact",
                "reader::tests::helper_shows_a_page",
                "--nocapture",
            ],
            set: &[(HELPER, &title)],
            unset: &[],
            folder: &folder,
            files: &folder,
            input: b"",
            count_processes: false,
        });
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!(run.code, 0, "{} {}", run.out, run.err);
        driver.join().unwrap();
        assert!(
            run.out.contains(r"\winsxs\")
                && run.out.contains("common-controls_6595b64144ccf1df_6.0."),
            "the window must use today's controls, loaded from Windows' own store: {}",
            run.out
        );
    }
}
