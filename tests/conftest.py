import sys
from pathlib import Path

# Make the scripts under tools/ importable from tests.
sys.path.insert(0, str(Path(__file__).parent.parent / "tools"))
