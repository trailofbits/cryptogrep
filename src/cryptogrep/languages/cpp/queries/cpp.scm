; Includes: `<...>` is a `system_lib_string`, `"..."` a `string_literal`.
; `#include MACRO` names no header and is ignored.
(preproc_include
  path: [(string_literal) (system_lib_string)] @import.path)

; Names that are assigned, incremented or decremented, have their address
; taken, are written by `asm`, are operands of `>>` or have a reference bound
; to them, also in parentheses; calls, which can change the names passed to
; them and the objects of member calls; macros and their `#undef`s.
(assignment_expression left: (_) @assigned)
(update_expression argument: (_) @assigned)
(pointer_expression operator: "&" argument: (_) @assigned)
(gnu_asm_output_operand value: (_) @assigned)
(binary_expression left: (_) @assigned operator: ">>" right: (_) @assigned)
(init_declarator
  declarator: (reference_declarator)
  value: (_) @assigned)
(init_declarator
  declarator: (reference_declarator)
  value: (initializer_list (_) @assigned))
(init_declarator
  declarator: (reference_declarator)
  value: (argument_list (_) @assigned))
(declaration
  declarator: (reference_declarator
    (function_declarator
      parameters: (parameter_list
        (parameter_declaration type: (type_identifier) @assigned)))))
(call_expression) @call
(preproc_def name: (identifier) @macro)
(preproc_function_def name: (identifier) @function_macro)
(preproc_call
  directive: (preproc_directive) @directive
  argument: (preproc_arg) @argument)

(goto_statement (statement_identifier) @jump)
(labeled_statement (statement_identifier) @destination)
[(return_statement) (break_statement) (continue_statement)] @exit
(throw_statement) @exit
