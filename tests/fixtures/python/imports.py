# Imports and names of modules that no catalog describes: no findings.
import importlib
import os.path as osp
from collections import OrderedDict
from . import sibling

json = importlib.import_module("json")
json.dumps(OrderedDict(), default=sibling.default)
osp.join("a", "b")
