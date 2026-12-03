#[derive(Debug, Clone, Copy)]
pub struct Geometry {
    pub bytes_per_line: usize,
    pub lines_per_frame: usize,
    pub calibration_lines: usize,
    pub frames: usize,
}

pub fn average(raw: &[u8], geometry: Geometry) -> Option<Vec<u8>> {
    let Geometry {
        bytes_per_line,
        lines_per_frame,
        calibration_lines,
        frames,
    } = geometry;
    if bytes_per_line == 0
        || calibration_lines == 0
        || lines_per_frame == 0
        || !lines_per_frame.is_multiple_of(calibration_lines)
    {
        return None;
    }

    let frame_size = lines_per_frame.checked_mul(bytes_per_line)?;
    let interleave = lines_per_frame / calibration_lines;
    let frame = |index: usize| {
        let offset = index.checked_mul(frame_size)?;
        raw.get(offset..offset.checked_add(frame_size)?)
    };

    if interleave > 1 {
        if frames <= 1 {
            return None;
        }
        let groups = frame(1)?.chunks_exact(bytes_per_line * interleave);
        let mut result = Vec::with_capacity(frame_size / interleave);
        for group in groups {
            for column in 0..bytes_per_line {
                let sum: usize = group[column..]
                    .iter()
                    .step_by(bytes_per_line)
                    .map(|&byte| usize::from(byte))
                    .sum();
                result.push((sum / interleave) as u8);
            }
        }
        return Some(result);
    }

    let samples = frames.checked_sub(2)?;
    if samples == 0 {
        return None;
    }
    let mut sums = vec![0_usize; frame_size];
    for index in 2..frames {
        for (sum, &value) in sums.iter_mut().zip(frame(index)?) {
            *sum += usize::from(value);
        }
    }
    Some(sums.into_iter().map(|sum| (sum / samples) as u8).collect())
}

pub fn process_calibration_results(
    cooked: &[u8],
    previous: &[u8],
    bytes_per_line: usize,
) -> Option<Vec<u8>> {
    if bytes_per_line < 8
        || cooked.is_empty()
        || !cooked.len().is_multiple_of(bytes_per_line)
        || (!previous.is_empty() && previous.len() != cooked.len())
    {
        return None;
    }

    Some(
        cooked
            .iter()
            .enumerate()
            .map(|(index, &value)| {
                if index % bytes_per_line < 8 {
                    return previous.get(index).copied().unwrap_or(value);
                }
                let scaled = ((i16::from(value) - 128) * 10 / 34) as i8;
                let prior = previous.get(index).copied().unwrap_or(0) as i8;
                prior.saturating_add(scaled) as u8
            })
            .collect(),
    )
}
