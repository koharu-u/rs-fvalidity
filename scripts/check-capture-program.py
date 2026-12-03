#!/usr/bin/env python3
import ast
import sys
import typing
from binascii import unhexlify
from enum import Enum
from pathlib import Path
from struct import pack
from types import SimpleNamespace


root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))

from validitysensor import timeslot
from validitysensor.table_types import SensorCaptureProg, SensorTypeInfo


def main():
    path = root / 'validitysensor/sensor.py'
    tree = ast.parse(path.read_text())
    methods = {'patch_timeslot_table', 'patch_timeslot_again', 'get_key_line',
               'line_update_type_1', 'line_update_type_2', 'build_cmd_02'}
    definitions = []
    for node in tree.body:
        if getattr(node, 'name', None) in ('CaptureMode', 'bitpack', 'Line', 'Sensor'):
            if node.name == 'Sensor':
                node.body = [method for method in node.body if getattr(method, 'name', None) in methods]
            definitions.append(node)
    namespace = {'typing': typing, 'Enum': Enum, 'prg': timeslot, 'unhexlify': unhexlify,
                 'pack': pack, 'line_update_type1_devices': [0x199]}
    exec(compile(ast.Module(definitions, type_ignores=[]), str(path), 'exec'), namespace)
    sensor = namespace['Sensor']()
    for sensor_id, key_index, width in [(0x199, 0x38, 112), (0xdb, 0x48, 144)]:
        sensor.device_info = SimpleNamespace(type=sensor_id)
        sensor.rom_info = SimpleNamespace(major=6, minor=0, build=0, u1=0, product=0x30)
        sensor.type_info = SensorTypeInfo.get_by_type(sensor_id)
        sensor.bytes_per_line = sensor.type_info.bytes_per_line
        sensor.hardcoded_prog = SensorCaptureProg.get(sensor.rom_info, sensor_id, 0x18, 0x19)
        sensor.key_calibration_line = key_index
        sensor.factory_calibration_values = bytes(0x70 + i % 16 for i in range(width))
        sensor.factory_calib_data = bytes(i % 19 for i in range(width))
        sensor.calib_data = bytes(i % 17 for i in range(width * (width + 8)))
        for mode in ['IDENTIFY', 'ENROLL']:
            print(sensor.build_cmd_02(namespace['CaptureMode'][mode]).hex())


if __name__ == '__main__':
    main()
