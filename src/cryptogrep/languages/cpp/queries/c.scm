; Includes: `<...>` is a `system_lib_string`, `"..."` a `string_literal`.
; `#include MACRO` names no header and is ignored.
(preproc_include
  path: [(string_literal) (system_lib_string)] @import.path)

; Plain calls, e.g. `EVP_EncryptInit(...)`.
(call_expression
  function: (identifier) @call.name @call.callee)

; Function declarations and definitions, for building catalogs.
(function_declarator
  declarator: (identifier) @def.name)
