let dump_ast filename =
  match Lang.langs_of_filename filename with
  | lang :: _ ->
      let { Parse_target.ast; errors; _ } =
        Parse_target.parse_and_resolve_name_use_pfff_or_treesitter lang filename in
      let str = AST_generic.show_any (AST_generic.Pr ast) in
      Common.pr str;
      if errors <> [] then Common.pr2 (Common.spf "WARNING: failed to parse %s" filename)
  | [] -> failwith (Common.spf "unknown file type %s" filename)

open Cmdliner

let filename =
  let doc = "Path to input source file." in
  Arg.(value & pos 0 string "" & info [] ~docv:"PATH" ~doc)

let dump_t = Term.(const dump_ast $ filename)

let () = Term.(exit @@ eval (dump_t, info "cryptogrep"))
