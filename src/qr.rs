//! QR codes as SVG pictures (`POST /api/v1/qr`), for the codes that share a device with another
//! ecosystem. The drawing follows HomeSM's (`homesm-core/src/qr.rs`).

use std::fmt::Write;

use qrcode::{Color, EcLevel, QrCode};

/// The longest text drawn.
pub const MAX_TEXT: usize = 500;
/// The light border every QR code needs, in modules.
const QUIET: usize = 4;

/// The QR code of a text as SVG: black on white, a quiet zone of 4 modules, one unit of the
/// view box per module, each run of dark modules in a row one rectangle of the path. Error
/// correction level M.
pub fn svg(text: &str) -> Result<String, String> {
    if text.is_empty() {
        return Err("a QR code needs a text".into());
    }
    if text.chars().count() > MAX_TEXT {
        return Err(format!("a QR code holds at most {MAX_TEXT} characters"));
    }
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).map_err(|e| e.to_string())?;
    let width = code.width();
    let size = width + 2 * QUIET;
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" shape-rendering=\"crispEdges\">\
         <rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/><path fill=\"#000\" d=\""
    );
    for (y, row) in code.to_colors().chunks(width).enumerate() {
        let mut run = None;
        for (x, c) in row.iter().chain([&Color::Light]).enumerate() {
            match (c, run) {
                (Color::Dark, None) => run = Some(x),
                (Color::Light, Some(start)) => {
                    let (x0, y0) = (start + QUIET, y + QUIET);
                    let _ = write!(out, "M{x0} {y0}h{}v1H{x0}z", x - start);
                    run = None;
                }
                _ => {}
            }
        }
    }
    out.push_str("\"/></svg>");
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn draws() {
        let s = super::svg("MT:Y.K90AFN00KA0648G00").unwrap();
        assert!(s.starts_with("<svg"));
        assert!(super::svg("").is_err());
    }
}
