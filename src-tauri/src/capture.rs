//! Pictures of the screens, to read a QR code on one of them.

use std::io::Cursor;
use std::ptr::{null, null_mut};

use vex_core::import::decode_qr;
use windows_sys::Win32::Foundation::{LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleDC, CreateDIBSection,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, EnumDisplayMonitors, GetDC, HDC, HMONITOR, ReleaseDC,
    SRCCOPY, SelectObject,
};

pub fn screens() -> Vec<Vec<u8>> {
    monitors().iter().filter_map(capture).collect()
}

pub fn qr_texts(pictures: &[Vec<u8>]) -> Vec<String> {
    pictures.iter().filter_map(|p| decode_qr(p).ok()).collect()
}

fn monitors() -> Vec<RECT> {
    /// # Safety
    /// `rect` is valid for the call and `list` is the `Vec` passed below.
    unsafe extern "system" fn add(_: HMONITOR, _: HDC, rect: *mut RECT, list: LPARAM) -> i32 {
        // SAFETY: as above.
        unsafe { (*(list as *mut Vec<RECT>)).push(*rect) };
        1
    }
    let mut list: Vec<RECT> = Vec::new();
    // SAFETY: the callback runs only during the call, while `list` lives.
    unsafe {
        EnumDisplayMonitors(null_mut(), null(), Some(add), &raw mut list as LPARAM);
    }
    list
}

fn capture(area: &RECT) -> Option<Vec<u8>> {
    let (width, height) = (area.right - area.left, area.bottom - area.top);
    if width <= 0 || height <= 0 {
        return None;
    }
    // SAFETY: every handle is checked before use and released once. `bits`
    // points at `width * height` 32-bit pixels while the bitmap lives, and is
    // copied before it is deleted.
    let pixels = unsafe {
        let screen = GetDC(null_mut());
        if screen.is_null() {
            return None;
        }
        let memory = CreateCompatibleDC(screen);
        let mut info: BITMAPINFO = std::mem::zeroed();
        info.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            // Negative: the first row is the top one.
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..std::mem::zeroed()
        };
        let mut bits = null_mut();
        let bitmap = CreateDIBSection(memory, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        let mut pixels = None;
        if !memory.is_null() && !bitmap.is_null() && !bits.is_null() {
            let old = SelectObject(memory, bitmap);
            let copied = BitBlt(
                memory,
                0,
                0,
                width,
                height,
                screen,
                area.left,
                area.top,
                SRCCOPY | CAPTUREBLT,
            );
            if copied != 0 {
                let length = width as usize * height as usize * 4;
                pixels = Some(std::slice::from_raw_parts(bits.cast::<u8>(), length).to_vec());
            }
            SelectObject(memory, old);
        }
        if !bitmap.is_null() {
            DeleteObject(bitmap);
        }
        DeleteDC(memory);
        ReleaseDC(null_mut(), screen);
        pixels?
    };
    grey_png(&pixels, width as u32, height as u32)
}

/// A greyscale PNG of BGRA pixels. Colour is not needed to read a QR code.
fn grey_png(bgra: &[u8], width: u32, height: u32) -> Option<Vec<u8>> {
    let grey = bgra
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| ((u32::from(p[0]) * 29 + u32::from(p[1]) * 150 + u32::from(p[2]) * 77) >> 8) as u8)
        .collect();
    let picture = image::GrayImage::from_raw(width, height, grey)?;
    let mut png = Cursor::new(Vec::new());
    picture.write_to(&mut png, image::ImageFormat::Png).ok()?;
    Some(png.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up QR code as the pixels a screen would give.
    #[test]
    fn a_qr_code_in_captured_pixels_is_read() {
        let code = qrcode::QrCode::new("vless://made-up").unwrap();
        let cells = code.width();
        let colors = code.to_colors();
        let side = (cells + 8) * 4;
        let mut bgra = vec![255; side * side * 4];
        for y in 0..cells * 4 {
            for x in 0..cells * 4 {
                if colors[y / 4 * cells + x / 4] == qrcode::Color::Dark {
                    let at = ((y + 16) * side + x + 16) * 4;
                    bgra[at..at + 3].fill(0);
                }
            }
        }
        let png = grey_png(&bgra, side as u32, side as u32).unwrap();
        assert_eq!(qr_texts(&[png, b"junk".to_vec()]), ["vless://made-up"]);
    }
}
