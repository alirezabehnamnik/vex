//! The text on the Windows clipboard. Read only when the Add dialog opens, and
//! never logged: it may hold a subscription address or a password.

use std::ptr::null_mut;

use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

use crate::commands::Clipboard;

/// The clipboard format of UTF-16 text.
const CF_UNICODETEXT: u32 = 13;
/// Longer than any list of server links; a longer text is left alone.
const MAX_CHARS: usize = 4 * 1024 * 1024;

pub struct WindowsClipboard;

impl Clipboard for WindowsClipboard {
    fn text(&self) -> Option<String> {
        // SAFETY: every handle is checked, the memory is read only while locked
        // and within the size Windows reports, and the clipboard is closed.
        unsafe {
            if OpenClipboard(null_mut()) == 0 {
                return None;
            }
            let mut text = None;
            let memory = GetClipboardData(CF_UNICODETEXT);
            if !memory.is_null() {
                let start = GlobalLock(memory).cast::<u16>();
                if !start.is_null() {
                    let chars = std::slice::from_raw_parts(start, GlobalSize(memory) / 2);
                    let end = chars.iter().position(|c| *c == 0).unwrap_or(chars.len());
                    if end <= MAX_CHARS {
                        text = Some(String::from_utf16_lossy(&chars[..end]));
                    }
                    GlobalUnlock(memory);
                }
            }
            CloseClipboard();
            text
        }
    }
}
