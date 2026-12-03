#!/usr/bin/env python3
import sys
from pathlib import Path
from struct import pack
from types import ModuleType, SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def stub(name, **members):
    module = ModuleType(name)
    vars(module).update(members)
    sys.modules[name] = module


def main():
    directory = ROOT / 'tests/fixtures/database'
    directory.mkdir(parents=True, exist_ok=True)

    def save(name, data):
        (directory / (name + '.hex')).write_text(data.hex() + '\n', encoding='ascii')

    name = b'StgWindsor\0'
    storage_id, user_id = 0x0123, 0x0456
    storage_reply = pack('<5H2H', 0, storage_id, 1, len(name), 0, user_id, 0x4c) + name

    def command(data):
        if data[0] == 0x4b:
            save('storage-command', data)
            return storage_reply
        if data[0] == 0x4a:
            save('user-command', data)
            return user_reply
        raise AssertionError('unexpected command')

    stub('validitysensor.blobs', db_write_enable=None)
    stub('validitysensor.flash', call_cleanups=None)
    stub('validitysensor.tls', tls=SimpleNamespace(cmd=command))
    from validitysensor.db import db, identity_to_bytes
    from validitysensor.sid import sid_from_string

    sid = sid_from_string('S-1-5-21-111111111-1111111111-1111111111-1234')
    identity = identity_to_bytes(sid)
    user_reply = (pack('<5H4H', 0, user_id, 1, 0, len(identity), 0x789, 2, storage_id, 56)
                  + identity)
    user = db.lookup_user(sid)
    assert user.dbid == user_id and user.fingers[0]['subtype'] == 2
    save('storage-reply', storage_reply)
    save('user-reply', user_reply)


if __name__ == '__main__':
    main()
