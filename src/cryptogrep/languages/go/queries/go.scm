; Imports, with an optional alias (an identifier, "." or "_").
(import_spec
  name: (_)? @import.alias
  path: (_) @import.path)

; The package name, for building catalogs.
(package_clause
  (package_identifier) @package)
