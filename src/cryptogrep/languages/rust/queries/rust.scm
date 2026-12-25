; Declarations are visible throughout their block, even before the use item.
(use_declaration argument: (_) @import.path) @import
(extern_crate_declaration name: (identifier) @import.crate) @import
(mod_item name: (identifier) @def.name) @module

; Names that a later loop iteration or a deferred body may change.
(assignment_expression left: (_) @write)
(reference_expression (mutable_specifier) value: (_) @write)
