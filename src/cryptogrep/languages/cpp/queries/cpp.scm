; Includes: `<...>` is a `system_lib_string`, `"..."` a `string_literal`.
; `#include MACRO` names no header and is ignored.
(preproc_include
  path: [(string_literal) (system_lib_string)] @import.path)
