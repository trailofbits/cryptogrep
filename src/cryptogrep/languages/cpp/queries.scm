; Includes: `<...>` is a `system_lib_string`, `"..."` a `string_literal`.
; `#include MACRO` names no header and is ignored.
(preproc_include
  path: [(string_literal) (system_lib_string)] @import.path)

; Plain calls, e.g. `EVP_EncryptInit(...)`.
(call_expression
  function: (identifier) @call.name @call.callee)

; Template calls, e.g. `make_shared<T>(...)`.
(call_expression
  function: (template_function
    name: (identifier) @call.name) @call.callee)

; Qualified calls, e.g. `Botan::HashFunction::create(...)` or `::EVP_x(...)`.
(call_expression
  function: (qualified_identifier) @call.qualified @call.callee)

; Function declarations and definitions, for building catalogs.
(function_declarator
  declarator: (identifier) @def.name)
