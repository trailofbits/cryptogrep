; Imports, with an optional alias (an identifier, "." or "_").
(import_spec
  name: (_)? @import.alias
  path: (_) @import.path)

; Unqualified calls, e.g. `Sum256(data)` after a dot import.
(call_expression
  function: (identifier) @call.name @call.callee)

; Package-qualified calls, e.g. `sha256.Sum256(data)`.
(call_expression
  function: (selector_expression
    operand: (identifier) @call.receiver
    field: (field_identifier) @call.name) @call.callee)

; Generic calls with explicit type arguments, e.g. `kdf.Derive[Key](x)`.
; Without type information these parse as conversions to a generic type.
; Catalogs only list functions, so treating them as calls is safe.
(type_conversion_expression
  type: (generic_type
    type: (qualified_type
      package: (package_identifier) @call.receiver
      name: (type_identifier) @call.name)) @call.callee)

(type_conversion_expression
  type: (generic_type
    type: (type_identifier) @call.name) @call.callee)
