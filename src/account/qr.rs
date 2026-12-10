// SPDX-License-Identifier: GPL-3.0-only
//! Turns the passport QR PNG into `PixelGrid` rows (`'1'` dark, `'0'` light).
//!
//! The PNG is decoded with `flate2` (non-interlaced, any bit depth / color type), thresholded,
//! and sampled at module centers. The module count is snapped to a valid QR size (`17 + 4v`)
//! and checked against the finder and timing patterns, so a bad decode never shows a broken code.

use std::io::Read;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_DIMENSION: usize = 1024;
const MAX_QR_VERSION: usize = 40;
/// Maximum mismatched finder / timing modules tolerated for an accepted grid.
const MAX_PATTERN_MISMATCHES: usize = 4;

struct LumaImage {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

/// Decodes `png` and samples the QR modules it shows.
pub fn png_to_qr_rows(png: &[u8]) -> Result<Vec<String>, String> {
    let image = decode_png_luma(png)?;
    sample_qr_modules(&image)
}

fn be_u32(b: &[u8]) -> usize {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
}

fn decode_png_luma(png: &[u8]) -> Result<LumaImage, String> {
    if png.len() < 8 || &png[..8] != PNG_SIGNATURE {
        return Err("QR image is not a PNG".to_string());
    }
    let mut pos = 8;
    let mut header: Option<(usize, usize, u8, u8)> = None;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut palette_alpha: Vec<u8> = Vec::new();
    let mut idat = Vec::new();
    while pos + 12 <= png.len() {
        let len = be_u32(&png[pos..pos + 4]);
        let kind = &png[pos + 4..pos + 8];
        let data_end = pos
            .checked_add(8 + len)
            .filter(|&e| e + 4 <= png.len())
            .ok_or_else(|| "truncated PNG chunk".to_string())?;
        let data = &png[pos + 8..data_end];
        match kind {
            b"IHDR" => {
                if data.len() != 13 {
                    return Err("bad PNG header".to_string());
                }
                let (w, h) = (be_u32(&data[0..4]), be_u32(&data[4..8]));
                let (depth, color, interlace) = (data[8], data[9], data[12]);
                if w == 0 || h == 0 || w > MAX_DIMENSION || h > MAX_DIMENSION {
                    return Err("unsupported PNG size".to_string());
                }
                if interlace != 0 {
                    return Err("interlaced PNG is not supported".to_string());
                }
                let depth_ok = match color {
                    0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
                    3 => matches!(depth, 1 | 2 | 4 | 8),
                    2 | 4 | 6 => matches!(depth, 8 | 16),
                    _ => false,
                };
                if !depth_ok {
                    return Err("unsupported PNG pixel format".to_string());
                }
                header = Some((w, h, depth, color));
            }
            b"PLTE" => {
                palette = data.as_chunks::<3>().0.to_vec();
            }
            b"tRNS" => palette_alpha = data.to_vec(),
            b"IDAT" => idat.extend_from_slice(data),
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }
    let (width, height, depth, color) = header.ok_or_else(|| "PNG missing header".to_string())?;
    let channels = match color {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        _ => 4,
    };
    let bits_per_pixel = channels * depth as usize;
    let stride = (width * bits_per_pixel).div_ceil(8);
    let filter_unit = (bits_per_pixel / 8).max(1);
    let expected = height * (stride + 1);

    let mut raw = Vec::with_capacity(expected);
    flate2::read::ZlibDecoder::new(idat.as_slice())
        .take(expected as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("PNG data: {e}"))?;
    if raw.len() < expected {
        return Err("PNG data truncated".to_string());
    }

    let mut pixels = Vec::with_capacity(width * height);
    let mut prev = vec![0u8; stride];
    let mut line = vec![0u8; stride];
    for y in 0..height {
        let row = &raw[y * (stride + 1)..(y + 1) * (stride + 1)];
        line.copy_from_slice(&row[1..]);
        unfilter(row[0], &mut line, &prev, filter_unit)?;
        for x in 0..width {
            pixels.push(pixel_luma(
                &line,
                x,
                depth,
                color,
                &palette,
                &palette_alpha,
            )?);
        }
        std::mem::swap(&mut prev, &mut line);
    }
    Ok(LumaImage {
        width,
        height,
        pixels,
    })
}

fn unfilter(kind: u8, line: &mut [u8], prev: &[u8], unit: usize) -> Result<(), String> {
    match kind {
        0 => {}
        1 => {
            for i in unit..line.len() {
                line[i] = line[i].wrapping_add(line[i - unit]);
            }
        }
        2 => {
            for (cur, up) in line.iter_mut().zip(prev) {
                *cur = cur.wrapping_add(*up);
            }
        }
        3 => {
            for i in 0..line.len() {
                let left = if i >= unit { line[i - unit] } else { 0 };
                line[i] = line[i].wrapping_add(((left as u16 + prev[i] as u16) / 2) as u8);
            }
        }
        4 => {
            for i in 0..line.len() {
                let (a, c) = if i >= unit {
                    (line[i - unit], prev[i - unit])
                } else {
                    (0, 0)
                };
                line[i] = line[i].wrapping_add(paeth(a, prev[i], c));
            }
        }
        _ => return Err("bad PNG filter".to_string()),
    }
    Ok(())
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = a as i16 + b as i16 - c as i16;
    let (pa, pb, pc) = (
        (p - a as i16).abs(),
        (p - b as i16).abs(),
        (p - c as i16).abs(),
    );
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Sample `index` of a scanline as an 8-bit value (sub-byte samples scaled, 16-bit truncated).
fn sample(line: &[u8], index: usize, depth: u8) -> u8 {
    match depth {
        8 => line[index],
        16 => line[index * 2],
        _ => {
            let bits = depth as usize;
            let bit_pos = index * bits;
            let byte = line[bit_pos / 8];
            let shift = 8 - bits - (bit_pos % 8);
            let max = (1u16 << bits) - 1;
            let v = (byte >> shift) as u16 & max;
            (v * 255 / max) as u8
        }
    }
}

fn pixel_luma(
    line: &[u8],
    x: usize,
    depth: u8,
    color: u8,
    palette: &[[u8; 3]],
    palette_alpha: &[u8],
) -> Result<u8, String> {
    let rgb_luma =
        |r: u8, g: u8, b: u8| ((r as u32 * 299 + g as u32 * 587 + b as u32 * 114) / 1000) as u8;
    let over_white = |l: u8, a: u8| ((l as u32 * a as u32 + 255 * (255 - a as u32)) / 255) as u8;
    Ok(match color {
        0 => sample(line, x, depth),
        2 => rgb_luma(
            sample(line, x * 3, depth),
            sample(line, x * 3 + 1, depth),
            sample(line, x * 3 + 2, depth),
        ),
        3 => {
            let raw_index = if depth == 8 {
                line[x] as usize
            } else {
                let bits = depth as usize;
                let bit_pos = x * bits;
                let shift = 8 - bits - (bit_pos % 8);
                ((line[bit_pos / 8] >> shift) & ((1u8 << bits) - 1)) as usize
            };
            let [r, g, b] = *palette
                .get(raw_index)
                .ok_or_else(|| "PNG palette index out of range".to_string())?;
            over_white(
                rgb_luma(r, g, b),
                palette_alpha.get(raw_index).copied().unwrap_or(255),
            )
        }
        4 => over_white(sample(line, x * 2, depth), sample(line, x * 2 + 1, depth)),
        _ => over_white(
            rgb_luma(
                sample(line, x * 4, depth),
                sample(line, x * 4 + 1, depth),
                sample(line, x * 4 + 2, depth),
            ),
            sample(line, x * 4 + 3, depth),
        ),
    })
}

fn sample_qr_modules(img: &LumaImage) -> Result<Vec<String>, String> {
    let (min, max) = img
        .pixels
        .iter()
        .fold((u8::MAX, 0u8), |(lo, hi), &p| (lo.min(p), hi.max(p)));
    if max.saturating_sub(min) < 64 {
        return Err("QR image has no contrast".to_string());
    }
    let threshold = ((min as u16 + max as u16) / 2) as u8;
    let dark = |x: usize, y: usize| img.pixels[y * img.width + x] < threshold;

    let (mut left, mut right, mut top, mut bottom) = (usize::MAX, 0, usize::MAX, 0);
    for y in 0..img.height {
        for x in 0..img.width {
            if dark(x, y) {
                left = left.min(x);
                right = right.max(x);
                top = top.min(y);
                bottom = bottom.max(y);
            }
        }
    }
    if left == usize::MAX {
        return Err("QR image is blank".to_string());
    }
    let span_w = (right - left + 1) as f64;
    let span_h = (bottom - top + 1) as f64;
    if span_w < 21.0 || (span_w - span_h).abs() > span_w * 0.05 + 2.0 {
        return Err("QR image is not square".to_string());
    }

    // The top-left finder's first module row is a 7-module dark run.
    let run_at = |y: usize| (left..=right).take_while(|&x| dark(x, y)).count() as f64;
    let first = run_at(top).max(run_at((top + 1).min(bottom)));
    let module_guess = (run_at((top + (first / 14.0) as usize).min(bottom)).max(first)) / 7.0;
    if module_guess < 1.0 {
        return Err("QR modules are too small".to_string());
    }
    let size_guess = span_w / module_guess;
    let version_guess = ((size_guess - 17.0) / 4.0).round().max(1.0) as usize;

    let mut best: Option<(usize, Vec<Vec<bool>>)> = None;
    for version in version_guess.saturating_sub(2).max(1)..=(version_guess + 2).min(MAX_QR_VERSION)
    {
        let n = 17 + 4 * version;
        let (mx, my) = (span_w / n as f64, span_h / n as f64);
        let grid: Vec<Vec<bool>> = (0..n)
            .map(|i| {
                (0..n)
                    .map(|j| {
                        let x = (left as f64 + (j as f64 + 0.5) * mx) as usize;
                        let y = (top as f64 + (i as f64 + 0.5) * my) as usize;
                        dark(x.min(right), y.min(bottom))
                    })
                    .collect()
            })
            .collect();
        let score = pattern_mismatches(&grid);
        if best.as_ref().is_none_or(|(s, _)| score < *s) {
            best = Some((score, grid));
        }
    }
    let (score, grid) = best.ok_or_else(|| "QR size not recognised".to_string())?;
    if score > MAX_PATTERN_MISMATCHES {
        return Err("QR finder patterns not found".to_string());
    }
    Ok(grid
        .iter()
        .map(|row| row.iter().map(|&d| if d { '1' } else { '0' }).collect())
        .collect())
}

/// Counts modules that disagree with the three finder patterns and both timing patterns.
fn pattern_mismatches(grid: &[Vec<bool>]) -> usize {
    let n = grid.len();
    let finder = |r: usize, c: usize| {
        let ring = r == 0 || r == 6 || c == 0 || c == 6;
        let core = (2..=4).contains(&r) && (2..=4).contains(&c);
        ring || core
    };
    let mut miss = 0;
    for (r0, c0) in [(0, 0), (0, n - 7), (n - 7, 0)] {
        for r in 0..7 {
            for c in 0..7 {
                miss += usize::from(grid[r0 + r][c0 + c] != finder(r, c));
            }
        }
    }
    for k in 8..n - 8 {
        miss += usize::from(grid[6][k] != (k % 2 == 0));
        miss += usize::from(grid[k][6] != (k % 2 == 0));
    }
    miss
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    /// Deterministic QR-shaped grid: finders, timing, pseudo-random data and a light center.
    fn synthetic_grid(version: usize, seed: u64) -> Vec<Vec<bool>> {
        let n = 17 + 4 * version;
        let mut state = seed | 1;
        let mut grid: Vec<Vec<bool>> = (0..n)
            .map(|_| {
                (0..n)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        state & 1 == 1
                    })
                    .collect()
            })
            .collect();
        for (r0, c0) in [(0, 0), (0, n - 7), (n - 7, 0)] {
            for r in 0..7 {
                for c in 0..7 {
                    grid[r0 + r][c0 + c] = r == 0
                        || r == 6
                        || c == 0
                        || c == 6
                        || ((2..=4).contains(&r) && (2..=4).contains(&c));
                }
            }
        }
        for k in 0..8 {
            grid[7][k] = false;
            grid[k][7] = false;
            grid[7][n - 1 - k] = false;
            grid[k][n - 8] = false;
            grid[n - 8][k] = false;
            grid[n - 1 - k][7] = false;
        }
        for k in 8..n - 8 {
            grid[6][k] = k % 2 == 0;
            grid[k][6] = k % 2 == 0;
        }
        let (lo, hi) = (n / 2 - n / 8, n / 2 + n / 8);
        for row in grid.iter_mut().take(hi + 1).skip(lo) {
            for cell in row.iter_mut().take(hi + 1).skip(lo) {
                *cell = false;
            }
        }
        grid
    }

    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(data);
        out.extend_from_slice(&crc.sum().to_be_bytes());
    }

    /// Encodes packed scanlines (without filter bytes) cycling through all five PNG filters.
    fn encode_png(
        width: usize,
        height: usize,
        depth: u8,
        color: u8,
        lines: &[Vec<u8>],
        extra: &[(&[u8; 4], Vec<u8>)],
    ) -> Vec<u8> {
        let unit = match (color, depth) {
            (2, 8) => 3,
            (6, 8) => 4,
            _ => 1,
        };
        let mut filtered = Vec::new();
        let mut prev = vec![0u8; lines[0].len()];
        for (y, line) in lines.iter().enumerate() {
            let kind = (y % 5) as u8;
            filtered.push(kind);
            for i in 0..line.len() {
                let a = if i >= unit { line[i - unit] } else { 0 };
                let c = if i >= unit { prev[i - unit] } else { 0 };
                let pred = match kind {
                    0 => 0,
                    1 => a,
                    2 => prev[i],
                    3 => ((a as u16 + prev[i] as u16) / 2) as u8,
                    _ => paeth(a, prev[i], c),
                };
                filtered.push(line[i].wrapping_sub(pred));
            }
            prev = line.clone();
        }
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&filtered).unwrap();
        let idat = z.finish().unwrap();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&(width as u32).to_be_bytes());
        ihdr.extend_from_slice(&(height as u32).to_be_bytes());
        ihdr.extend_from_slice(&[depth, color, 0, 0, 0]);
        let mut png = PNG_SIGNATURE.to_vec();
        chunk(&mut png, b"IHDR", &ihdr);
        for (kind, data) in extra {
            chunk(&mut png, kind, data);
        }
        let mid = idat.len() / 2;
        chunk(&mut png, b"IDAT", &idat[..mid]);
        chunk(&mut png, b"IDAT", &idat[mid..]);
        chunk(&mut png, b"IEND", &[]);
        png
    }

    fn rows_of(grid: &[Vec<bool>]) -> Vec<String> {
        grid.iter()
            .map(|r| r.iter().map(|&d| if d { '1' } else { '0' }).collect())
            .collect()
    }

    #[test]
    fn decodes_rgb_qr_with_fractional_modules_and_tiny_margin() {
        // Mirrors the passport image: 512x512 RGB, version 13 (69 modules), ~2 px margin.
        let grid = synthetic_grid(13, 0x5eed);
        assert_eq!(pattern_mismatches(&grid), 0);
        let (size, margin) = (512usize, 2.0f64);
        let module = (size as f64 - 2.0 * margin) / 69.0;
        let lines: Vec<Vec<u8>> = (0..size)
            .map(|y| {
                (0..size)
                    .flat_map(|x| {
                        let (fx, fy) = ((x as f64 - margin) / module, (y as f64 - margin) / module);
                        let on = fx >= 0.0
                            && fy >= 0.0
                            && fx < 69.0
                            && fy < 69.0
                            && grid[fy as usize][fx as usize];
                        if on {
                            [20u8, 20, 24]
                        } else {
                            [255u8, 255, 255]
                        }
                    })
                    .collect()
            })
            .collect();
        let png = encode_png(size, size, 8, 2, &lines, &[]);
        assert_eq!(png_to_qr_rows(&png).unwrap(), rows_of(&grid));
    }

    /// A small QR image (version 1, 1-bit palette, 4-module quiet zone), also used by the login
    /// flow tests.
    pub(crate) fn sample_qr_png() -> Vec<u8> {
        let grid = synthetic_grid(1, 7);
        let (scale, quiet) = (4usize, 4usize);
        let size = (21 + 2 * quiet) * scale;
        let lines: Vec<Vec<u8>> = (0..size)
            .map(|y| {
                let mut packed = vec![0u8; size.div_ceil(8)];
                for x in 0..size {
                    let (mx, my) = (
                        (x / scale) as isize - quiet as isize,
                        (y / scale) as isize - quiet as isize,
                    );
                    let on =
                        mx >= 0 && my >= 0 && mx < 21 && my < 21 && grid[my as usize][mx as usize];
                    // Palette index 1 = black, 0 = white.
                    if on {
                        packed[x / 8] |= 0x80 >> (x % 8);
                    }
                }
                packed
            })
            .collect();
        encode_png(
            size,
            size,
            1,
            3,
            &lines,
            &[(b"PLTE", vec![255, 255, 255, 0, 0, 0])],
        )
    }

    #[test]
    fn decodes_one_bit_palette_qr_with_quiet_zone() {
        assert_eq!(
            png_to_qr_rows(&sample_qr_png()).unwrap(),
            rows_of(&synthetic_grid(1, 7))
        );
    }

    #[test]
    fn rejects_non_qr_images() {
        assert!(png_to_qr_rows(b"GIF89a").is_err());
        let white: Vec<Vec<u8>> = (0..40).map(|_| vec![255u8; 40]).collect();
        assert!(png_to_qr_rows(&encode_png(40, 40, 8, 0, &white, &[])).is_err());
        // A dark rectangle (no finder patterns) is not accepted.
        let blob: Vec<Vec<u8>> = (0..60)
            .map(|y| {
                (0..60)
                    .map(|x| {
                        if (5..55).contains(&x) && (5..55).contains(&y) {
                            0
                        } else {
                            255
                        }
                    })
                    .collect()
            })
            .collect();
        assert!(png_to_qr_rows(&encode_png(60, 60, 8, 0, &blob, &[])).is_err());
        // Truncated data is rejected instead of panicking.
        let grid = synthetic_grid(1, 3);
        let lines: Vec<Vec<u8>> = (0..21)
            .map(|y| (0..21).map(|x| if grid[y][x] { 0 } else { 255 }).collect())
            .collect();
        let png = encode_png(21, 21, 8, 0, &lines, &[]);
        assert!(png_to_qr_rows(&png[..png.len() / 2]).is_err());
        assert_eq!(png_to_qr_rows(&png).unwrap(), rows_of(&grid));
    }
}
