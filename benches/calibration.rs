use nix::time::{ClockId, clock_gettime};
use rs_fvalidity::sensor::calibration::{Geometry, average, process_calibration_results};
use std::hint::black_box;

fn cpu_ns() -> i64 {
    let now = clock_gettime(ClockId::CLOCK_PROCESS_CPUTIME_ID).unwrap();
    now.tv_sec() * 1_000_000_000 + now.tv_nsec()
}

fn median(mut operation: impl FnMut()) -> f64 {
    let mut samples: Vec<_> = (0..30)
        .map(|_| {
            let start = cpu_ns();
            operation();
            cpu_ns() - start
        })
        .collect();
    samples.sort_unstable();
    let middle = samples.len() / 2;
    (samples[middle - 1] + samples[middle]) as f64 / 2.0
}

fn main() {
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

        let average_ns = median(|| {
            black_box(average(black_box(&raw), geometry).unwrap());
        });
        let process_ns = median(|| {
            black_box(
                process_calibration_results(black_box(&cooked), black_box(&prior), width).unwrap(),
            );
        });
        println!(
            "{{\"geometry\":[{width},{lines_per_frame},{calibration_lines},{frames}],\"trials\":30,\"average_cpu_ns_median\":{average_ns},\"process_cpu_ns_median\":{process_ns}}}"
        );
    }
}
