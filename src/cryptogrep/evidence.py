from dataclasses import dataclass, is_dataclass, asdict
from json import JSONEncoder
from pathlib import Path
from typing import Tuple

@dataclass
class Evidence:
    source_path: Path
    start_point: Tuple[int, int]
    end_point: Tuple[int, int]
    library_name: str
    module_name: str
    evidence_type: str


@dataclass
class FunctionCallEvidence(Evidence):
    function_name: str
    api_type: str = "api/FunctionCall"



@dataclass
class TypeDefinitionEvidence(Evidence):
    type_name: str
    api_type: str = "api/TypeDefinition"


class EvidenceEncoder(JSONEncoder):
    def default(self, value):
        if isinstance(value, Path):
            return str(value)
        elif is_dataclass(value):
            return asdict(value)
        else:
            return JSONEncoder.default(self, value)
