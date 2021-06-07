class CryptoGrepError(Exception):
    """
    Base class for cryptogrep errors.
    """

    pass


class SourceFileError(CryptoGrepError):
    """
    Base type for errors related to source file parsing.
    """

    pass


class SourceFileNotFound(SourceFileError, FileNotFoundError):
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


class AsciiTableError(CryptoGrepError):
    """
    Error type for ascii table layout.
    """

    pass


class EvidenceCacheError(CryptoGrepError):
    """
    Error type for errors raised by the evidence cache.
    """

    pass
