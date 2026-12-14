# Control flow: a name keeps a type only where every path agrees on it.
import hashlib
import ssl

try:
    from hashlib import sha3_256 as preferred
except ImportError:
    from hashlib import sha256 as preferred

CONTEXT = ssl.create_default_context()  # expect: TLS | protocol | configure |


def digest(chunks: list[bytes], strong: bool) -> bytes:
    if strong:
        h = hashlib.sha512()  # expect: SHA-512 | hash | hash |
    else:
        h = hashlib.sha256()  # expect: SHA-256 | hash | hash |
    for chunk in chunks:
        h.update(chunk)  # expect: | hash | hash |
    other = preferred()
    other.update(b"")
    return h.digest()  # expect: | hash | hash |


def mixed(flag: bool) -> None:
    h = hashlib.md5()  # expect: MD5 | hash | hash |
    if flag:
        h = ssl.create_default_context()  # expect: TLS | protocol | configure |
    h.update(b"")
    h.wrap_socket(None)


def loop(items: list[bytes]) -> None:
    h = hashlib.sha1()  # expect: SHA-1 | hash | hash |
    for item in items:
        h.update(item)
        h = hashlib.sha256()  # expect: SHA-256 | hash | hash |


class Client:
    def __init__(self) -> None:
        self.context = ssl.create_default_context()  # expect: TLS | protocol | configure |
        self.hash = hashlib.sha256()  # expect: SHA-256 | hash | hash |

    def connect(self, sock: object) -> None:
        self.context.wrap_socket(sock)  # expect: TLS | protocol | |
        self.hash.update(b"")  # expect: | hash | hash |
        CONTEXT.load_default_certs()


def configured() -> None:
    global CONTEXT
    CONTEXT = None
