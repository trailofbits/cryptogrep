; Imports, with an optional alias (an identifier, "." or "_").
(import_spec
  name: (_)? @import.alias
  path: (_) @import.path)

; Definitions, for building catalogs.
(function_declaration
  name: (identifier) @def.name)
