//! The name and icon a program file carries.

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::{ptr, slice};

use base64::{Engine, engine::general_purpose::STANDARD};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC,
    DeleteObject, GetDIBits, HBITMAP, HDC,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, HICON, ICONINFO, PrivateExtractIconsW,
};

/// The name and the icon, each if the file has one.
type Face = (Option<String>, Option<String>);

/// The icon's side in pixels.
const SIDE: i32 = 48;

/// `None` if there is no such file. What was read once is kept while Vex runs.
pub(super) fn of(path: &str) -> Option<Face> {
    static READ: OnceLock<Mutex<HashMap<String, Face>>> = OnceLock::new();
    let cache = READ.get_or_init(Mutex::default);
    // Only a local file: a share could keep the list waiting.
    let local = path.as_bytes().get(1) == Some(&b':');
    if !local || !std::path::Path::new(path).is_file() {
        return None;
    }
    let key = path.to_lowercase();
    if let Some(face) = cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return Some(face.clone());
    }
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let face = (name(&wide), icon(&wide));
    cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, face.clone());
    Some(face)
}

/// The first of the two that says something.
fn pick(description: Option<String>, product: Option<String>) -> Option<String> {
    [description, product]
        .into_iter()
        .flatten()
        .map(|text| text.trim().to_owned())
        .find(|text| !text.is_empty())
}

/// From the file's version resource.
fn name(path: &[u16]) -> Option<String> {
    let mut ignored = 0;
    // SAFETY: the path ends in zero.
    let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &mut ignored) };
    if size == 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: `data` is `size` long.
    if unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) } == 0 {
        return None;
    }
    // The language and code page the texts are filed under.
    let listed = query(&data, r"\VarFileInfo\Translation", 1)
        .filter(|t| t.len() >= 2)
        .map(|t| format!("{:04x}{:04x}", t[0], t[1]));
    let tables = [listed, Some("040904b0".into()), Some("040904e4".into())];
    let text = |key: &str| {
        tables.iter().flatten().find_map(|table| {
            let units = query(&data, &format!(r"\StringFileInfo\{table}\{key}"), 2)?;
            let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            let text = String::from_utf16_lossy(&units[..end]);
            (!text.trim().is_empty()).then_some(text)
        })
    };
    pick(text("FileDescription"), text("ProductName"))
}

/// The value at `key`. `bytes` is the size of one unit of the length Windows
/// reports: bytes for binary values, characters for texts.
fn query(data: &[u8], key: &str, bytes: usize) -> Option<Vec<u16>> {
    let key: Vec<u16> = key.encode_utf16().chain([0]).collect();
    let mut value = ptr::null_mut();
    let mut length = 0;
    // SAFETY: `data` is what GetFileVersionInfoW filled, the key ends in zero.
    let found =
        unsafe { VerQueryValueW(data.as_ptr().cast(), key.as_ptr(), &mut value, &mut length) };
    if found == 0 || value.is_null() || length == 0 {
        return None;
    }
    // A translation's length is in bytes, a text's in characters.
    let units = if bytes == 1 {
        length as usize / 2
    } else {
        length as usize
    };
    let start = (value as usize).checked_sub(data.as_ptr() as usize)?;
    let found = data.get(start..start.checked_add(units * 2)?)?;
    Some(
        found
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

fn icon(path: &[u16]) -> Option<String> {
    let mut handle: HICON = ptr::null_mut();
    let mut id = 0;
    // The function takes a path of at most MAX_PATH.
    if path.len() > 260 {
        return None;
    }
    // SAFETY: the path ends in zero, and there is room for one icon.
    let count =
        unsafe { PrivateExtractIconsW(path.as_ptr(), 0, SIDE, SIDE, &mut handle, &mut id, 1, 0) };
    if count != 1 || handle.is_null() {
        return None;
    }
    let pixels = pixels(handle);
    // SAFETY: ours, and destroyed once.
    unsafe { DestroyIcon(handle) };
    let (width, height, rgba) = pixels?;
    let image = image::RgbaImage::from_raw(width, height, rgba)?;
    let mut png = Cursor::new(Vec::new());
    image.write_to(&mut png, image::ImageFormat::Png).ok()?;
    Some(format!(
        "data:image/png;base64,{}",
        STANDARD.encode(png.into_inner())
    ))
}

/// The icon as rows of RGBA, top first.
fn pixels(icon: HICON) -> Option<(u32, u32, Vec<u8>)> {
    let mut info = ICONINFO::default();
    // SAFETY: the icon is live and `info` is filled.
    if unsafe { GetIconInfo(icon, &mut info) } == 0 {
        return None;
    }
    // SAFETY: takes no pointer.
    let dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
    let colour = bits(dc, info.hbmColor);
    let mask = bits(dc, info.hbmMask);
    // SAFETY: GetIconInfo gave the two bitmaps to us; deleting null does nothing.
    unsafe {
        DeleteObject(info.hbmColor);
        DeleteObject(info.hbmMask);
        DeleteDC(dc);
    }
    let mut rgba = colour?;
    // An old icon has no alpha; its mask says what is see-through.
    let opaque = rgba.chunks_exact(4).all(|p| p[3] == 0);
    for (i, pixel) in rgba.chunks_exact_mut(4).enumerate() {
        pixel.swap(0, 2);
        if opaque {
            let hidden = mask
                .as_ref()
                .and_then(|m| m.get(i * 4))
                .is_some_and(|&b| b != 0);
            pixel[3] = if hidden { 0 } else { 255 };
        }
    }
    Some((SIDE as u32, SIDE as u32, rgba))
}

/// A bitmap's pixels as BGRA, at the icon's size.
fn bits(dc: HDC, bitmap: HBITMAP) -> Option<Vec<u8>> {
    if dc.is_null() || bitmap.is_null() {
        return None;
    }
    let mut info = BITMAPINFO::default();
    info.bmiHeader = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: SIDE,
        // Top row first.
        biHeight: -SIDE,
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        ..Default::default()
    };
    let mut buffer = vec![0u8; (SIDE * SIDE * 4) as usize];
    // SAFETY: the buffer holds SIDE rows of SIDE pixels of four bytes.
    let rows = unsafe {
        let data = slice::from_mut(&mut info);
        GetDIBits(
            dc,
            bitmap,
            0,
            SIDE as u32,
            buffer.as_mut_ptr().cast(),
            data.as_mut_ptr(),
            DIB_RGB_COLORS,
        )
    };
    (rows == SIDE).then_some(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_description_is_the_name_then_the_product() {
        let some = |t: &str| Some(t.to_owned());
        assert_eq!(pick(some("A "), some("B")), some("A"));
        assert_eq!(pick(some("  "), some("B")), some("B"));
        assert_eq!(pick(None, None), None);
        // A file that is gone is named after itself.
        let app = crate::apps::describe(r"C:\nowhere\ts3client_win64.exe".into());
        assert_eq!((app.name.as_str(), app.icon), ("ts3client_win64", None));
    }

    #[test]
    fn a_program_says_its_name_and_shows_its_icon() {
        let windows = std::env::var("SystemRoot").unwrap();
        let (name, icon) = of(&format!(r"{windows}\System32\cmd.exe")).unwrap();
        assert!(name.is_some_and(|n| n != "cmd"));
        assert!(icon.is_some_and(|i| i.starts_with("data:image/png;base64,")));
    }
}
