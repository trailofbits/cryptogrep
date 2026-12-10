; Imports, with an optional alias (an identifier, "." or "_").
(import_spec
  name: (_)? @import.alias
  path: (_) @import.path)

; Unqualified calls, e.g. `Sum256(data)` after a dot import.
(call_expression
  function: (identifier) @use.name @use)

; Package-qualified names, e.g. `sha256.Sum256` in `sha256.Sum256(data)`, or
; `sha256.New` used as a function value in `hmac.New(sha256.New, key)`. This
; covers calls too, since the function of a qualified call is this selector.
(selector_expression
  operand: (identifier) @use.receiver
  field: (field_identifier) @use.name) @use

; Generic calls with explicit type arguments, e.g. `kdf.Derive[Key](x)`.
; Without type information these parse as conversions to a generic type.
; Catalogs only list functions, so treating them as calls is safe.
(type_conversion_expression
  type: (generic_type
    type: (qualified_type
      package: (package_identifier) @use.receiver
      name: (type_identifier) @use.name)) @use)

(type_conversion_expression
  type: (generic_type
    type: (type_identifier) @use.name) @use)

; Definitions, for building catalogs.
(package_clause
  (package_identifier) @package)

(function_declaration
  name: (identifier) @def.name)
