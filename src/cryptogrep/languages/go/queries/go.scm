; Imports, with an optional alias (an identifier, "." or "_").
(import_spec
  name: (_)? @import.alias
  path: (_) @import.path)

; The package name, for building catalogs.
(package_clause
  (package_identifier) @package)

; Names that are assigned, incremented or decremented, or whose address is
; taken: locals with these names carry no known value in their function.
(assignment_statement
  left: (expression_list (identifier) @assigned))
(inc_statement (identifier) @assigned)
(dec_statement (identifier) @assigned)
(unary_expression
  operator: "&"
  operand: (identifier) @assigned)
(range_clause
  left: (expression_list (identifier) @assigned)
  "=")
(receive_statement
  left: (expression_list (identifier) @assigned)
  "=")

; Names declared with `:=`: declaring a name again in the same block assigns it.
(short_var_declaration
  left: (expression_list (identifier) @declared))
