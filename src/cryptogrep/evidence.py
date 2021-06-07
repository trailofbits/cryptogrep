from playhouse.shortcuts import model_to_dict
from datetime import datetime
from pathlib import PurePath
from json import JSONEncoder
from typing import List
from enum import Enum
from peewee import (
    DatabaseProxy,
    IntegerField,
    AutoField,
    CharField,
    Model,
    Field,
)


class ApiType(str, Enum):
    """
    Enum representing the type of API represented by a piece of evidence.
    """

    FUNCTION_CALL = "api/FunctionCall"
    TYPE_DEFINITION = "api/TypeDefinition"


class PathField(Field):
    field_type = "path"

    def db_value(self, value: PurePath) -> str:
        return str(value)

    def python_value(self, value: str) -> PurePath:
        return PurePath(value)


class ApiTypeField(Field):
    def db_value(self, value: ApiType) -> str:
        return value.value

    def python_value(self, value: str) -> ApiType:
        return ApiType(value)


class Evidence(Model):
    class Meta:
        database = DatabaseProxy()

    # TODO: Enforce non-null values in the database.
    _id = AutoField()
    source_path = PathField()
    root_path = PathField()
    start_line = IntegerField()
    start_column = IntegerField()
    end_line = IntegerField()
    end_column = IntegerField()
    library_name = CharField()
    module_name = CharField()
    evidence_type = CharField()
    matching_str = CharField()
    api_type = ApiTypeField()

    @property
    def public_field_names(self) -> List[str]:
        """
        Returns a list of field names, ignoring the id.
        """
        return list(
            filter(lambda field: field != "_id", Evidence._meta.sorted_field_names)
        )

    def __eq__(self, other):
        """
        Override __eq__ to ignore the id.
        """
        if isinstance(other, Evidence):
            return all(
                getattr(self, field) == getattr(other, field)
                for field in self.public_field_names
            )
        else:
            return False

    def __hash__(self):
        """
        Override __hash__ to ignore the id.
        """
        return hash(tuple(getattr(self, field) for field in self.public_field_names))

    def __repr__(self):
        result = f"<{self.__class__.__name__}:\n"
        for field in self.public_field_names:
            result += f"    {field}: {getattr(self, field)}\n"
        result + ">"
        return result


class EvidenceEncoder(JSONEncoder):
    def default(self, value):
        if isinstance(value, PurePath):
            return str(value)
        elif isinstance(value, datetime):
            return value.replace(microsecond=0).isoformat(sep=" ")
        elif isinstance(value, Evidence):
            return model_to_dict(value, exclude=[Evidence.id])
        else:
            return JSONEncoder.default(self, value)
