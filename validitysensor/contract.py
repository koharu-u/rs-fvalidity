import json
import os
from threading import Lock
from time import monotonic_ns, process_time_ns


_lock = Lock()
_output = None


def enable_from_environment():
    global _output
    path = os.environ.get('VALIDITY_CONTRACT_PATH')
    if path:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        _output = os.fdopen(fd, 'w', buffering=1, encoding='utf-8')


def event(name):
    if _output is not None:
        with _lock:
            _output.write(json.dumps({
                'event': name,
                'monotonic_ns': monotonic_ns(),
                'process_cpu_ns': process_time_ns(),
            }, separators=(',', ':')) + '\n')
