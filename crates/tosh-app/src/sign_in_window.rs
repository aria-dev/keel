//! Sign-in in the system's own window over Tosh (`ASWebAuthenticationSession`).
//! The page runs outside the app, so Tosh cannot read what is typed into it.
//! The provider still returns to our loopback address; we then close the window.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2_app_kit::NSWindow;
use objc2_authentication_services::{
    ASWebAuthenticationPresentationContextProviding, ASWebAuthenticationSession,
};
use objc2_foundation::{NSError, NSObject, NSObjectProtocol, NSString, NSURL};
use tauri::{AppHandle, Manager, WebviewWindow};

define_class!(
    /// Tells the system which window the sign-in belongs to.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Retained<NSWindow>]
    struct Anchor;

    unsafe impl NSObjectProtocol for Anchor {}

    unsafe impl ASWebAuthenticationPresentationContextProviding for Anchor {
        #[unsafe(method_id(presentationAnchorForWebAuthenticationSession:))]
        fn anchor(&self, _session: &ASWebAuthenticationSession) -> Retained<NSWindow> {
            self.ivars().clone()
        }
    }
);

struct Open {
    session: Retained<ASWebAuthenticationSession>,
    /// The session only holds this weakly.
    _anchor: Retained<Anchor>,
    /// Set before we close it, so that only the user closing it counts as cancelling.
    finished: Arc<AtomicBool>,
}

impl Open {
    fn close(self) {
        self.finished.store(true, Ordering::Relaxed);
        // SAFETY: called on the main thread, on a session we started.
        unsafe { self.session.cancel() };
    }
}

thread_local! {
    /// Lives on the main thread, like the objects in it.
    static CURRENT: RefCell<Option<Open>> = const { RefCell::new(None) };
}

/// Closes the sign-in window when dropped.
pub(crate) struct Shown(AppHandle);

impl Drop for Shown {
    fn drop(&mut self) {
        // Nothing left to close if the app is already shutting down.
        let _ = self.0.run_on_main_thread(|| {
            if let Some(open) = CURRENT.take() {
                open.close();
            }
        });
    }
}

/// Shows the sign-in page. `cancelled` is set if the user closes the window.
/// `None` if the system would not show it. Must not be called on the main thread.
pub(crate) fn open(window: &WebviewWindow, url: &str, cancelled: Arc<AtomicBool>) -> Option<Shown> {
    let (shown, answer) = mpsc::channel();
    let (target, url) = (window.clone(), url.to_owned());
    window
        .run_on_main_thread(move || {
            let _ = shown.send(start(&target, &url, cancelled));
        })
        .ok()?;
    answer
        .recv()
        .ok()?
        .then(|| Shown(window.app_handle().clone()))
}

fn start(window: &WebviewWindow, url: &str, cancelled: Arc<AtomicBool>) -> bool {
    let Some(main) = MainThreadMarker::new() else {
        return false;
    };
    let Some(url) = NSURL::URLWithString(&NSString::from_str(url)) else {
        return false;
    };
    let Ok(handle) = window.ns_window() else {
        return false;
    };
    // SAFETY: Tauri returns this window's NSWindow, alive while `window` is.
    let Some(handle) = (unsafe { Retained::retain(handle.cast::<NSWindow>()) }) else {
        return false;
    };
    let anchor = Anchor::alloc(main).set_ivars(handle);
    // SAFETY: NSObject's plain initialiser.
    let anchor: Retained<Anchor> = unsafe { msg_send![super(anchor), init] };

    let finished = Arc::new(AtomicBool::new(false));
    let over = Arc::clone(&finished);
    let closed = RcBlock::new(move |_: *mut NSURL, _: *mut NSError| {
        if !over.load(Ordering::Relaxed) {
            cancelled.store(true, Ordering::Relaxed);
        }
    });
    // The redirect goes to our loopback listener, so this scheme is never used.
    let scheme = NSString::from_str("tosh-signin");
    if let Some(previous) = CURRENT.take() {
        previous.close();
    }
    // SAFETY: the block is valid and the session copies it; all calls are on the
    // main thread. The newer initialiser needs macOS 14.4.
    #[allow(deprecated)]
    let session = unsafe {
        let session = ASWebAuthenticationSession::initWithURL_callbackURLScheme_completionHandler(
            ASWebAuthenticationSession::alloc(),
            &url,
            Some(&scheme),
            RcBlock::as_ptr(&closed),
        );
        session.setPresentationContextProvider(Some(ProtocolObject::from_ref(&*anchor)));
        // No Safari cookies: every sign-in asks who it is, with no consent alert first.
        session.setPrefersEphemeralWebBrowserSession(true);
        if !session.start() {
            return false;
        }
        session
    };
    CURRENT.set(Some(Open {
        session,
        _anchor: anchor,
        finished,
    }));
    true
}
