; Includes and imports: `<...>` is a `system_lib_string`, `"..."` a
; `string_literal`. `#include MACRO` names no header and is ignored.
(preproc_include
  path: [(string_literal) (system_lib_string)] @import.path)

; `@import Security;` and `@import Security.SecKey;`, which import a
; framework's module: its umbrella header, `<Security/Security.h>`.
(module_import) @import.module

; Names that are assigned, incremented or decremented, have their address
; taken or are written by `asm`, also in parentheses; calls of named
; functions, whose arguments a function-like macro can change; macros and
; their `#undef`s.
(assignment_expression left: (_) @assigned)
(update_expression argument: (_) @assigned)
(pointer_expression operator: "&" argument: (_) @assigned)
(gnu_asm_output_operand value: (_) @assigned)
(call_expression function: (identifier)) @call
(preproc_def name: (identifier) @macro)
(preproc_function_def name: (identifier) @function_macro)
(preproc_call
  directive: (preproc_directive) @directive
  argument: (preproc_arg) @argument)

(goto_statement (statement_identifier) @jump)
(labeled_statement (statement_identifier) @destination)
[(return_statement) (break_statement) (continue_statement)] @exit
