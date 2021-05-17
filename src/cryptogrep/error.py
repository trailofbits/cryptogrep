


class CryptoGrepError(Exception):
    """
    Base class for cryptogrep errors.
    """
    pass


class LanguageError(CryptoGrepError):
    """
    Error type for language parser errors.
    """
    pass

class KeywordMatcherError(CryptoGrepError):
    """
    Error type for errors realted to the crypto-detector based keyword search.
    """
    pass

class TypePropagationError(CryptoGrepError):
    """
    Error type for type propagation errors.
    """
    pass


class AsciiTableError(CryptoGrepError):
    """
    Error type for ascii table layout.
    """
    pass
