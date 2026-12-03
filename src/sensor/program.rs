use super::tables::{Rom, capture_program, sensor_type};
use std::{error::Error, fmt};

#[derive(Debug, PartialEq, Eq)]
pub enum ProgramError {
    UnsupportedSensor,
    InvalidProgram,
    InvalidCalibration,
}

impl fmt::Display for ProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedSensor => "no compatible capture program for the sensor and ROM",
            Self::InvalidProgram => "invalid capture program",
            Self::InvalidCalibration => "missing or invalid sensor calibration",
        })
    }
}

impl Error for ProgramError {}

#[derive(Clone, Copy)]
pub enum ScanMode {
    Verify,
    Enroll,
}

fn chunk(output: &mut Vec<u8>, kind: u16, data: &[u8]) -> Result<(), ProgramError> {
    let size = u16::try_from(data.len()).map_err(|_| ProgramError::InvalidProgram)?;
    output.extend(kind.to_le_bytes());
    output.extend(size.to_le_bytes());
    output.extend(data);
    Ok(())
}

fn patch_prefix(table: &mut [u8], repeats: usize) -> Result<(), ProgramError> {
    let mut pc = 0;
    while pc + 3 < table.len() {
        match table[pc] {
            0x10..=0x17 => {
                if table[pc + 2] > 1 {
                    table[pc + 2] = u8::try_from(usize::from(table[pc + 2]) * repeats)
                        .map_err(|_| ProgramError::InvalidProgram)?;
                    table[pc + 1] = table[pc + 1]
                        .checked_add(1)
                        .ok_or(ProgramError::InvalidProgram)?;
                }
                pc += 3;
            }
            0 => pc += 1,
            7 => pc += 2,
            _ => break,
        }
    }
    Ok(())
}

fn instruction_length(opcode: u8) -> usize {
    match opcode {
        5..=11 | 0xc0..=0xff => 2,
        0x10..=0x17 | 0x40..=0x7f => 3,
        _ => 1,
    }
}

fn instructions(table: &[u8], start: usize) -> impl Iterator<Item = (usize, &[u8])> {
    let mut pc = start;
    std::iter::from_fn(move || {
        let length = instruction_length(*table.get(pc)?);
        let result = (pc, table.get(pc..pc + length)?);
        pc += length;
        Some(result)
    })
}

fn patch_factory(table: &mut [u8], key: u8) -> Result<(), ProgramError> {
    let last_call = instructions(table, 0)
        .take_while(|(_, bytes)| !matches!(bytes[0], 1 | 2 | 4))
        .filter(|(_, bytes)| matches!(bytes[0], 0x10..=0x17))
        .map(|(_, bytes)| usize::from(bytes[1]) * 4)
        .last();
    if let Some(destination) = last_call {
        let last_register = instructions(table, destination)
            .take_while(|(_, bytes)| !matches!(bytes[0], 1 | 2 | 4))
            .filter(|(_, bytes)| bytes[0] == 0x4f)
            .map(|(offset, _)| offset)
            .last();
        if let Some(offset) = last_register {
            table[offset + 1] = key;
        }
    }
    Ok(())
}

fn transform(factory: &[u8]) -> Result<Vec<u8>, ProgramError> {
    let min = *factory
        .iter()
        .min()
        .ok_or(ProgramError::InvalidCalibration)?;
    let max = *factory
        .iter()
        .max()
        .ok_or(ProgramError::InvalidCalibration)?;
    let width = (max - min)
        .checked_ilog2()
        .ok_or(ProgramError::InvalidCalibration)?
        + 1;
    let bit_count = width as usize * factory.len();
    let mut result = vec![(width as u8 - 1) | 8, min, 0, 0];
    let padding = bit_count.div_ceil(8).next_multiple_of(4);
    result.resize(result.len() + padding, 0);
    for (pixel, &value) in factory.iter().enumerate() {
        let offset = pixel * width as usize;
        for bit in 0..width as usize {
            result[4 + (offset + bit) / 8] |= ((value - min) >> bit & 1) << ((offset + bit) % 8);
        }
    }
    Ok(result)
}

fn position(table: &[u8], opcode: u8, occurrence: usize) -> Result<u32, ProgramError> {
    let (offset, _) = instructions(table, 0)
        .filter(|(_, bytes)| bytes[0] == opcode)
        .nth(occurrence - 1)
        .ok_or(ProgramError::InvalidProgram)?;
    u32::try_from(offset + 1).map_err(|_| ProgramError::InvalidProgram)
}

fn line_flags(update: &mut Vec<u8>, mask: u32, flags: u32) {
    update.extend(mask.to_le_bytes());
    update.extend(flags.to_le_bytes());
}

fn append_aligned(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend(bytes);
    output.resize(output.len() + (4 - bytes.len() % 4) % 4, 0);
}

pub fn scan_command(
    rom: Rom,
    product: u8,
    sensor_id: u32,
    factory: &[u8],
    factory_image: Option<&[u8]>,
    calibration: &[u8],
    mode: ScanMode,
) -> Result<Vec<u8>, ProgramError> {
    let (key_index, type_one) = match (product, sensor_id) {
        (0x30, 0x199) => (0x38, true),
        (0x30, 0xdb) => (0x48, false),
        _ => return Err(ProgramError::UnsupportedSensor),
    };
    let details = sensor_type(sensor_id).ok_or(ProgramError::UnsupportedSensor)?;
    let mut chunks =
        capture_program(rom, sensor_id, 0x18, 0x19).ok_or(ProgramError::UnsupportedSensor)?;
    let calibration_stride = calibration.len() / details.lines_per_calibration_data;
    let key_line = 8 + calibration_stride * key_index;
    let mut command = vec![2];
    command.extend((details.bytes_per_line as u16).to_le_bytes());
    command.extend([0, 0]);
    let mut timeslots = None;
    while !chunks.is_empty() {
        let (header, remaining) = chunks
            .split_at_checked(4)
            .ok_or(ProgramError::InvalidProgram)?;
        let kind = u16::from_le_bytes(header[..2].try_into().unwrap());
        let length = u16::from_le_bytes(header[2..].try_into().unwrap());
        let (data, rest) = remaining
            .split_at_checked(length.into())
            .ok_or(ProgramError::InvalidProgram)?;
        chunks = rest;
        if kind == 0x34 {
            let mut table = data.to_vec();
            patch_prefix(&mut table, details.repeat_multiplier)?;
            patch_factory(
                &mut table,
                *factory
                    .get(key_index)
                    .ok_or(ProgramError::InvalidCalibration)?,
            )?;
            if type_one {
                let line = calibration
                    .get(key_line..key_line + details.line_width)
                    .ok_or(ProgramError::InvalidCalibration)?;
                let mut adjusted = Vec::with_capacity(table.len());
                adjusted.extend(line.iter().map(|&byte| if byte == 5 { 4 } else { byte }));
                adjusted.extend(
                    table
                        .get(details.line_width..)
                        .ok_or(ProgramError::InvalidProgram)?,
                );
                chunk(&mut command, kind, &adjusted)?;
            } else {
                chunk(&mut command, kind, &table)?;
            }
            timeslots = Some(table);
        } else {
            chunk(&mut command, kind, data)?;
        }
    }
    let table = timeslots.ok_or(ProgramError::InvalidProgram)?;
    chunk(&mut command, 0x17, &[])?;
    let (detect_kind, detect_tail, reconstruction_mode) = match mode {
        ScanMode::Verify => (0x4e, [0x88, 0x13, 0xb8, 0x0b], 2),
        ScanMode::Enroll => (0x26, [0x50, 0xc3, 0x60, 0xea], 0x23),
    };
    let mut detect = vec![0xfb, 0xb2, 0x0f, 0, 0, 0, 0x0f, 0, 0x30, 0, 0, 0];
    detect.extend(if type_one {
        [0x87, 0, 2, 0, 0x67, 0]
    } else {
        [0x60, 1, 2, 0, 0x40, 1]
    });
    detect.extend([0x0a, 0, 1, 0x80, 0, 0, 0x0a, 2, 0, 0, 0x0b, 0x19, 0, 0]);
    detect.extend(detect_tail);
    detect.extend([1, 9, 0x10, 0]);
    chunk(&mut command, detect_kind, &detect)?;
    let mut reconstruction = vec![2, 0, 0x18, 0, reconstruction_mode, 0, 0, 0];
    reconstruction.extend(if type_one {
        [
            0x70, 0, 0x70, 0, 0x4d, 1, 0, 0, 0xa0, 0, 0x8c, 0, 0x3c, 0x32, 0x32, 0x1e, 0x3c, 0x0a,
            2, 2,
        ]
    } else {
        [
            0x90, 0, 0x90, 0, 0x4d, 1, 0, 0, 0x90, 1, 0x7c, 1, 0x3c, 0x32, 0x32, 0x32, 0x64, 0x0a,
            2, 1,
        ]
    });
    chunk(&mut command, 0x2e, &reconstruction)?;
    let enable_rx = position(&table, 6, 2)?;
    let register_3c = position(&table, 0x4f, 1)?;
    if type_one {
        chunk(&mut command, 0x44, &1_u32.to_le_bytes())?;
        let mut update = 30_u32.to_le_bytes().to_vec();
        line_flags(&mut update, 0xff, enable_rx | 0x0720_0000);
        line_flags(&mut update, 0xff, register_3c | 0x0730_0000);
        for i in (0..112).step_by(4) {
            line_flags(&mut update, u32::MAX, 0x8500_0000 | i);
        }
        for i in (0..112).step_by(4) {
            for j in 0..112 {
                let from = 8 + j * calibration_stride + i;
                let line = calibration
                    .get(from..from + 4)
                    .ok_or(ProgramError::InvalidCalibration)?;
                update.extend(line);
            }
        }
        chunk(&mut command, 0x30, &update)?;
        let mut transforms = vec![0xf, 0, 0, 0];
        append_aligned(&mut transforms, details.calibration_blob);
        transforms.extend(transform(factory)?);
        chunk(&mut command, 0x43, &transforms)?;
    } else {
        let register_fc = position(&table, 0x7f, 1)?;
        let mut update = 3_u32.to_le_bytes().to_vec();
        for offset in [enable_rx, register_fc, register_3c] {
            line_flags(&mut update, 0xff, 0x0300_0000 | offset);
        }
        for bytes in [
            details.calibration_blob,
            factory_image.ok_or(ProgramError::InvalidCalibration)?,
            factory,
        ] {
            append_aligned(&mut update, bytes);
        }
        chunk(&mut command, 0x30, &update)?;
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn capture_programs_match_python_with_synthetic_calibration() {
        let python = std::env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
        let expected = Command::new(python)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["-B", "scripts/check-capture-program.py"])
            .output()
            .unwrap();
        assert!(
            expected.status.success(),
            "{}",
            String::from_utf8_lossy(&expected.stderr)
        );
        let mut expected = std::str::from_utf8(&expected.stdout).unwrap().lines();
        let rom = Rom {
            major: 6,
            minor: 0,
            build: 0,
            u1: 0,
        };
        for (sensor, width) in [(0x199, 112), (0xdb, 144)] {
            let factory: Vec<u8> = (0..width).map(|i| 0x70 + (i % 16) as u8).collect();
            let image: Vec<u8> = (0..width).map(|i| (i % 19) as u8).collect();
            let calibration: Vec<u8> = (0..width * (width + 8)).map(|i| (i % 17) as u8).collect();
            for mode in [ScanMode::Verify, ScanMode::Enroll] {
                let actual = scan_command(
                    rom,
                    0x30,
                    sensor,
                    &factory,
                    Some(&image),
                    &calibration,
                    mode,
                )
                .unwrap();
                let expected = expected.next().unwrap();
                assert_eq!(actual.len() * 2, expected.len(), "sensor 0x{sensor:x}");
                for (i, byte) in actual.iter().enumerate() {
                    let expected = u8::from_str_radix(&expected[i * 2..i * 2 + 2], 16).unwrap();
                    assert_eq!(*byte, expected, "sensor 0x{sensor:x}, byte {i}");
                }
            }
        }
        assert!(expected.next().is_none());
    }
}
