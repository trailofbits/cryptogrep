import bcrypt


def store(password: bytes) -> bytes:
    return bcrypt.hashpw(password, bcrypt.gensalt(rounds=12))  # expect: bcrypt | hash |, bcrypt | generate-random |


def check(password: bytes, hashed: bytes) -> bool:
    return bcrypt.checkpw(password, hashed)  # expect: bcrypt | verify |


def derive(password: bytes, salt: bytes) -> bytes:
    return bcrypt.kdf(password, salt, desired_key_bytes=32, rounds=100)  # expect: bcrypt-pbkdf | derive-key |
