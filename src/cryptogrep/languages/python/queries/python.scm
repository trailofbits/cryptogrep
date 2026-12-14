; Imports, and dynamic imports by name. A file without any of these cannot
; name a library symbol. (`importlib.import_module` needs `import importlib`.)
(import_statement) @import
(import_from_statement) @import
(call
  function: (identifier) @import.dynamic
  (#eq? @import.dynamic "__import__"))
