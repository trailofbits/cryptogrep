; Imports: static, CommonJS and dynamic. The walker reads the tree itself;
; this query only checks that the grammar loads.
(import_statement) @import
(call_expression
  function: (identifier) @import.require
  (#eq? @import.require "require"))
(call_expression
  function: (import)) @import.dynamic
