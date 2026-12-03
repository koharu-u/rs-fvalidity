#!/usr/bin/env python3
import sys
from importlib import import_module
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from validitysensor import generated_tables, hw_tables
from validitysensor.fingerprint_constants import finger_names


DEVICES = [(0x138a, 0x90), (0x138a, 0x97), (0x138a, 0x9d), (0x06cb, 0x9a)]


def generate(output):
    def blob(name, data):
        (output / name).write_bytes(data)
        return f'include_bytes!("{name}")'

    def fields(row, names):
        return ', '.join(f'{name}: {getattr(row, name)}' for name in names.split())

    lines = ['pub static SENSOR_TYPES: &[SensorType] = &[']
    for row in generated_tables.SensorTypeInfo.table:
        data = blob(f'calibration-{row.sensor_type:x}.bin', row.calibration_blob)
        values = fields(row, 'sensor_type bytes_per_line repeat_multiplier lines_per_calibration_data line_width')
        lines.append(f'    SensorType {{ {values}, calibration_blob: {data} }},')

    lines += ['];', 'static CAPTURE_PROGRAMS: &[CaptureProgram] = &[']
    for index, row in enumerate(generated_tables.SensorCaptureProg.table):
        data = blob(f'capture-{index}.bin', b''.join(row.blobs))
        values = fields(row, 'major minor build u1 dev_type a0 a1')
        lines.append(f'    CaptureProgram {{ {values}, bytes: {data} }},')

    lines += ['];', 'static DEVICE_BLOBS: &[((u16, u16), DeviceBlobs)] = &[']
    for vendor, product in DEVICES:
        legacy = import_module(f'validitysensor.blobs_{product:x}')
        values = []
        for name in ('init_hardcoded', 'init_hardcoded_clean_slate', 'reset_blob', 'db_write_enable'):
            data = blob(f'device-{product:x}-{name}.bin', getattr(legacy, name))
            values.append(f'{name}: {data}')
        lines.append(f'    (({vendor}, {product}), DeviceBlobs {{ {", ".join(values)} }}),')
    lines += ['];', 'static SENSOR_MODELS: &[(u16, u16, u16, u32)] = &[']
    lines += [f'    ({row.major}, {row.version}, {row.version_mask}, {row.type}),' for row in hw_tables.dev_info_table]
    lines += ['];', 'pub static FINGER_NAMES: &[(u16, &str)] = &[']
    lines += [f'    ({subtype}, "{name}"),' for subtype, name in finger_names.items()]
    lines += ['];', '']
    (output / 'sensor_tables.rs').write_text('\n'.join(lines), encoding='utf-8')


if __name__ == '__main__':
    generate(Path(sys.argv[1]))
