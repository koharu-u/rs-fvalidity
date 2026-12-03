#!/usr/bin/env python3
import argparse
import ast
import binascii
import json
import logging
import subprocess
import time
import tracemalloc
import typing
from pathlib import Path
from statistics import median
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
BASELINE = 'a6bbc21dce7b8b3c3cd92378a0b2579a2fb45920'
COMMAND = bytes(140)
REPLY = bytes(1024)


class FakeReader:
    def write(self, _endpoint, _message):
        return len(_message)

    def read(self, _endpoint, _size):
        return REPLY


def load(source):
    tree = ast.parse(source)
    reader = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Usb')
    reader.body = [method for method in reader.body if getattr(method, 'name', None) in ('cmd', 'trace')]
    namespace = {'logging': logging, 'typing': typing, 'hexlify': binascii.hexlify,
                 'contract': SimpleNamespace(event=lambda _: None)}
    exec(compile(ast.Module([reader], type_ignores=[]), '<usb codec>', 'exec'), namespace)
    return namespace


def measure(namespace, enabled, iterations, repeats):
    reader = namespace['Usb']()
    reader.dev = FakeReader()
    reader.trace_enabled = enabled

    def sample():
        response = reader.cmd(COMMAND)
        if response != REPLY:
            raise ValueError('command reply changed')

    def run():
        for _ in range(iterations):
            sample()

    run()
    timings = []
    for _ in range(repeats):
        start = time.process_time_ns()
        run()
        timings.append((time.process_time_ns() - start) / iterations)

    tracemalloc.start()
    run()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    hex_buffers = 0

    def count_hex(message):
        nonlocal hex_buffers
        hex_buffers += 1
        return binascii.hexlify(message)

    namespace['hexlify'] = count_hex
    try:
        run()
    finally:
        namespace['hexlify'] = binascii.hexlify
    return {
        'cpu_ns_per_command_median': round(median(timings), 1),
        'cpu_ns_per_command_samples': [round(value, 1) for value in timings],
        'python_peak_traced_bytes': peak,
        'hex_buffers_allocated_per_command': hex_buffers / iterations,
    }


def main():
    parser = argparse.ArgumentParser(description='Measure the Python command hot path with synthetic USB replies')
    parser.add_argument('--iterations', type=int, default=25000)
    parser.add_argument('--repeats', type=int, default=7)
    args = parser.parse_args()
    if min(args.iterations, args.repeats) < 1:
        parser.error('iterations and repeats must be positive')
    before = subprocess.check_output(['git', 'show', f'{BASELINE}:validitysensor/usb.py'], cwd=ROOT, text=True)
    after = (ROOT / 'validitysensor/usb.py').read_text()
    logging.basicConfig(level=logging.DEBUG, handlers=[logging.NullHandler()])
    sides = {'baseline': load(before), 'current': load(after)}
    metrics = {}
    for label, modes in [('tracing_disabled', (False, False)), ('installed_defaults', (True, False))]:
        metrics[label] = {
            side: measure(namespace, enabled, args.iterations, args.repeats)
            for (side, namespace), enabled in zip(sides.items(), modes)
        }
    print(json.dumps({'iterations': args.iterations, 'repeats': args.repeats, 'results': metrics}, indent=2))


if __name__ == '__main__':
    main()
