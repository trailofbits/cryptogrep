from typing import Optional, Iterable, List, Union
from pathlib import PurePath, Path
from datetime import datetime
from peewee import (
    PeeweeException,
    SqliteDatabase,
    DateTimeField,
    Model,
)

from .evidence import Evidence, PathField

from . import logger
from . import error


DEFAULT_DB_PATH = Path.cwd() / "cryptogrep.db"


# Since SourceFile cannot subclass both ABC and Model we redefine SourceFile
# here in order not to pollute too much of the code with the internals of
# caching implementation.
class SourceFile(Model):
    class Meta:
        table_name = "source_file"

    source_path = PathField(primary_key=True)
    modified_time = DateTimeField()


class EvidenceCache:
    def __init__(self, database_path: Optional[Union[Path, str]] = DEFAULT_DB_PATH):
        if database_path == ":memory:":
            logger.debug(f"connecting to in-memory database")
        else:
            logger.debug(f"connecting to database {database_path}")
        self.database = SqliteDatabase(database_path)
        self.database.connect()
        self.database.bind([SourceFile, Evidence])
        self.database.create_tables([SourceFile, Evidence], safe=True)

    def get_modified_time(self, source_path: PurePath) -> Optional[datetime]:
        """
        Loads the evidence cache's view of the modified time for the given
        source path.
        """
        try:
            logger.debug(f"loading modified time for {source_path} from cache")
            source_files = (
                SourceFile.select()
                .where(SourceFile.source_path == source_path)
                .limit(1)
            )
            return source_files[0].modified_time if source_files else None
        except PeeweeException:
            raise error.EvidenceCacheError("failed to read from evidence cache")

    def set_modified_time(self, source_path: PurePath, modified_time: datetime):
        """
        Stores the modified time for the given source path in the cache.
        """
        try:
            logger.debug(f"storing modified time for {source_path} in cache")
            (
                SourceFile.replace(
                    source_path=source_path, modified_time=modified_time
                ).execute()
            )
        except PeeweeException:
            raise error.EvidenceCacheError("failed to write to evidence cache")

    def get_evidence(self, source_path: PurePath) -> List[Evidence]:
        """
        Load evidence from cache for the given source path
        """
        try:
            logger.debug(f"loading evidence for {source_path} from cache")
            return list(Evidence.select().where(Evidence.source_path == source_path))
        except PeeweeException:
            raise error.EvidenceCacheError("failed to read from evidence cache")

    def set_evidence(self, source_path: PurePath, evidence: Iterable[Evidence]):
        """
        Store evidence in the cache for the given source path.
        """
        with self.database.transaction() as transaction:
            try:
                logger.debug(f"storing evidence for {source_path} in cache")
                (Evidence.delete().where(Evidence.source_path == source_path).execute())
                Evidence.bulk_create(evidence, batch_size=100)
                transaction.commit()
            except PeeweeException:
                transaction.rollback()
                raise error.EvidenceCacheError("failed to write to evidence cache")
