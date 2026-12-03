const WILDCARD: u32 = 0xffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rom {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub u1: u32,
}

#[derive(Debug)]
pub struct SensorType {
    pub sensor_type: u32,
    pub bytes_per_line: usize,
    pub repeat_multiplier: usize,
    pub lines_per_calibration_data: usize,
    pub line_width: usize,
    pub calibration_blob: &'static [u8],
}

struct CaptureProgram {
    major: u32,
    minor: u32,
    build: u32,
    u1: u32,
    dev_type: u32,
    a0: u32,
    a1: u32,
    bytes: &'static [u8],
}

pub struct DeviceBlobs {
    pub init_hardcoded: &'static [u8],
    pub init_hardcoded_clean_slate: &'static [u8],
    pub reset_blob: &'static [u8],
    pub db_write_enable: &'static [u8],
}

include!(concat!(env!("OUT_DIR"), "/sensor_tables.rs"));

pub fn sensor_type(id: u32) -> Option<&'static SensorType> {
    SENSOR_TYPES.iter().find(|row| row.sensor_type == id)
}

pub fn device_blobs(vendor: u16, product: u16) -> Option<&'static DeviceBlobs> {
    DEVICE_BLOBS
        .iter()
        .find_map(|(id, blobs)| (*id == (vendor, product)).then_some(blobs))
}

pub fn capture_program(rom: Rom, sensor: u32, a0: u32, a1: u32) -> Option<&'static [u8]> {
    let mut best_score = 0;
    let mut selected = None;
    for row in CAPTURE_PROGRAMS {
        let required = [
            (row.major, rom.major),
            (row.dev_type, sensor),
            (row.a0, a0),
            (row.a1, a1),
        ];
        if required
            .iter()
            .any(|&(table, requested)| table != WILDCARD && table != requested)
        {
            continue;
        }
        let rom_fields = [
            (row.major, rom.major),
            (row.minor, rom.minor),
            (row.build, rom.build),
            (row.u1, rom.u1),
        ];
        let score = rom_fields.iter().fold(0, |score, &(table, actual)| {
            (score << 2)
                | if table == actual {
                    2
                } else {
                    u32::from(table == WILDCARD)
                }
        });
        if score > best_score {
            best_score = score;
            selected = Some(row.bytes);
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fmt::Write, process::Command};

    fn append_hex(output: &mut String, bytes: &[u8]) {
        for byte in bytes {
            write!(output, "{byte:02x}").unwrap();
        }
        output.push('\n');
    }

    #[test]
    fn embedded_tables_match_python_bytes() {
        let python = std::env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
        let result = Command::new(python)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "-B",
                "-c",
                r#"
from validitysensor import generated_tables, blobs_90, blobs_97, blobs_9d, blobs_9a
for row in generated_tables.SensorTypeInfo.table:
    print(row.calibration_blob.hex())
for row in generated_tables.SensorCaptureProg.table:
    print(b''.join(row.blobs).hex())
for module in [blobs_90, blobs_97, blobs_9d, blobs_9a]:
    for name in ['init_hardcoded', 'init_hardcoded_clean_slate', 'reset_blob', 'db_write_enable']:
        print(getattr(module, name).hex())
"#,
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let mut actual = String::new();
        for row in SENSOR_TYPES {
            append_hex(
                &mut actual,
                sensor_type(row.sensor_type).unwrap().calibration_blob,
            );
        }
        for row in CAPTURE_PROGRAMS {
            append_hex(&mut actual, row.bytes);
        }
        for (id, _) in DEVICE_BLOBS {
            let blobs = device_blobs(id.0, id.1).unwrap();
            for bytes in [
                blobs.init_hardcoded,
                blobs.init_hardcoded_clean_slate,
                blobs.reset_blob,
                blobs.db_write_enable,
            ] {
                append_hex(&mut actual, bytes);
            }
        }
        assert_eq!(actual.as_bytes(), result.stdout);
    }
}

pub fn sensor_model(major: u16, version: u16) -> Option<u32> {
    let mut fallback = None;
    for &(model, revision, mask, sensor) in SENSOR_MODELS {
        if model != major {
            continue;
        }
        let masked = revision & mask;
        if version == 0 || masked == 0 {
            fallback = Some(sensor);
        } else if version == masked {
            return Some(sensor);
        }
    }
    fallback
}

pub fn finger_name(subtype: u16) -> &'static str {
    FINGER_NAMES
        .iter()
        .find_map(|&(id, name)| (id == subtype).then_some(name))
        .unwrap_or("Unknown")
}
