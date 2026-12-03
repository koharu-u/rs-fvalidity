#!/usr/bin/env python3
import argparse
import ast
import json
from pathlib import Path
from statistics import median
from struct import pack, unpack
from time import process_time_ns
from types import SimpleNamespace


GEOMETRIES = ((120, 224, 112, 3), (152, 144, 144, 6))


def load_reference():
    source = Path(__file__).resolve().parents[1] / 'validitysensor/sensor.py'
    tree = ast.parse(source.read_text())
    nodes = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in {'clip', 'scale', 'add', 'chunks'}:
            nodes.append(node)
        if isinstance(node, ast.ClassDef) and node.name == 'Sensor':
            node.body = [method for method in node.body if getattr(method, 'name', '') in
                         {'average', 'process_calibration_results'}]
            nodes.append(node)
    namespace = {'pack': pack, 'unpack': unpack}
    exec(compile(ast.Module(nodes, type_ignores=[]), str(source), 'exec'), namespace)
    return namespace['Sensor']


def inputs(sensor_type, geometry):
    width, lines, calibration_lines, frames = geometry
    sensor = sensor_type()
    sensor.bytes_per_line = width
    sensor.lines_per_frame = lines
    sensor.type_info = SimpleNamespace(lines_per_calibration_data=calibration_lines)
    sensor.calibration_frames = frames
    raw = bytes((i * 37 + i // 127) % 256 for i in range(width * lines * frames))
    prior = bytes((i * 13 + i // 41) % 256 for i in range(width * calibration_lines))
    return sensor, raw, prior


def benchmark(trials, operation):
    durations = []
    for _ in range(trials):
        start = process_time_ns()
        operation()
        durations.append(process_time_ns() - start)
    return median(durations)


def main():
    parser = argparse.ArgumentParser(description='Run legacy calibration on synthetic frames')
    parser.add_argument('--trials', type=int)
    args = parser.parse_args()
    if args.trials is not None and args.trials < 1:
        parser.error('--trials must be positive')
    sensor_type = load_reference()
    for geometry in GEOMETRIES:
        sensor, raw, prior = inputs(sensor_type, geometry)
        cooked = sensor.average(raw)

        def process(previous):
            sensor.calib_data = previous
            sensor.process_calibration_results(cooked)
            return sensor.calib_data

        if args.trials is None:
            for output in (cooked, process(b''), process(prior)):
                print(output.hex())
        else:
            print(json.dumps({
                'geometry': geometry,
                'trials': args.trials,
                'average_cpu_ns_median': benchmark(args.trials, lambda: sensor.average(raw)),
                'process_cpu_ns_median': benchmark(args.trials, lambda: process(prior)),
            }))


if __name__ == '__main__':
    main()
