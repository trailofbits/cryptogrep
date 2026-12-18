; Imports, with an optional alias (an identifier, "." or "_").
(import_spec
  name: (_)? @import.alias
  path: (_) @import.path)

; The package name, for building catalogs.
(package_clause
  (package_identifier) @package)

; Names that are assigned, incremented or decremented, or whose address is
; taken, also in parentheses. A pointer or nested function can
; change the value later, outside the sequence of direct assignments.
(assignment_statement
  left: (expression_list (_) @assigned))
(inc_statement (_) @assigned)
(dec_statement (_) @assigned)
(unary_expression
  operator: "&"
  operand: (_) @assigned) @escape
(func_literal) @escape
(range_clause
  left: (expression_list (_) @assigned)
  "=")
(receive_statement
  left: (expression_list (_) @assigned)
  "=")

; Names declared with `:=`: declaring a name again in the same block assigns it.
(short_var_declaration
  left: (expression_list (identifier) @declared))

(goto_statement (label_name) @jump)
(labeled_statement (label_name) @destination)
