#!/usr/bin/env python3
import ast
import hmac
from binascii import unhexlify
from hashlib import sha256
from pathlib import Path
from struct import pack
from types import SimpleNamespace


path = Path(__file__).resolve().parents[1] / 'validitysensor/tls.py'
tree = ast.parse(path.read_text())
module_functions = {'prf', 'with_1byte_size', 'with_2bytes_size', 'with_3bytes_size', 'pad'}
methods = {'make_client_hello', 'make_ext', 'with_neg_hdr', 'sign'}
definitions = []
for node in tree.body:
    if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id in {'password_hardcoded', 'gwk_sign_hardcoded'}
            for target in node.targets):
        definitions.append(node)
    if isinstance(node, ast.FunctionDef) and node.name in module_functions:
        definitions.append(node)
    if isinstance(node, ast.ClassDef) and node.name == 'Tls':
        node.body = [method for method in node.body if getattr(method, 'name', None) in methods]
        definitions.append(node)
namespace = {'hmac': hmac, 'sha256': sha256, 'pack': pack, 'unhexlify': unhexlify,
             'os': SimpleNamespace(urandom=lambda length: bytes(range(length)))}
exec(compile(ast.Module(definitions, type_ignores=[]), str(path), 'exec'), namespace)
tls = namespace['Tls']()
tls.update_neg = lambda _: None
tls.trace = lambda *_: None
tls.sign_key = bytes(range(32))
print(tls.make_client_hello().hex())
print(namespace['prf'](b'synthetic key', b'key expansion' + bytes(range(64)), 75).hex())
print(namespace['pad'](tls.sign(0x17, b'synthetic application message')).hex())
print(namespace['password_hardcoded'].hex())
print(namespace['gwk_sign_hardcoded'].hex())
