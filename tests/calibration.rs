use rs_fvalidity::sensor::calibration::{Geometry, average, process_calibration_results};
use std::process::Command;

#[test]
fn synthetic_frames_match_legacy_calibration() {
    let output = Command::new(std::env::var_os("PYTHON").unwrap_or_else(|| "python3".into()))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-B", "scripts/calibration-reference.py"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = String::from_utf8(output.stdout).unwrap();
    let mut lines = expected.lines();
    for (width, lines_per_frame, calibration_lines, frames) in
        [(120, 224, 112, 3), (152, 144, 144, 6)]
    {
        let geometry = Geometry {
            bytes_per_line: width,
            lines_per_frame,
            calibration_lines,
            frames,
        };
        let raw: Vec<_> = (0..width * lines_per_frame * frames)
            .map(|i| ((i * 37 + i / 127) % 256) as u8)
            .collect();
        let prior: Vec<_> = (0..width * calibration_lines)
            .map(|i| ((i * 13 + i / 41) % 256) as u8)
            .collect();
        let cooked = average(&raw, geometry).unwrap();
        let first = process_calibration_results(&cooked, &[], width).unwrap();
        let combined = process_calibration_results(&cooked, &prior, width).unwrap();
        for actual in [cooked, first, combined] {
            let expected = lines.next().unwrap().as_bytes();
            assert_eq!(actual.len() * 2, expected.len());
            for (offset, (&actual, hex)) in actual.iter().zip(expected.chunks_exact(2)).enumerate()
            {
                let expected = u8::from_str_radix(std::str::from_utf8(hex).unwrap(), 16).unwrap();
                assert_eq!(actual, expected, "calibration byte {offset}, width {width}");
            }
        }
    }
    assert!(lines.next().is_none());
}
