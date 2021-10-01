type t = {
  path: string;
}

let target_of_path path =
  { path }

let targets_of_paths paths =
  List.map (fun path -> { path }) (Common.files_of_dir_or_files_no_vcs_nofilter paths)

let targets_of_paths_filter_by_lang lang paths =
  let target_of_path path = { path } in
  List.map target_of_path (Lang.files_of_dirs_or_files lang paths)

let langs_of_target t =
  Lang.langs_of_filename t.path

(*
 This function attempts to parse the target at the given path. Internally it
 uses `Parse_target.parse_and_resolve_name_use_pfff_or_treesitter` to parse the
 file. This function also does name resolution by calling

     - `Naming_AST.resolve`

 and constant propagation by calling the two functions

     - `Constant_propagation.propagate_basic`
     - `Constant_propagation.propagate_dataflow`.
 *)
let ast_of_target t =
  match langs_of_target t with
  | lang :: _ ->
      Logs.info (fun m -> m "parsing target %s" t.path);
      let { Parse_target.ast; errors; _ } =
        Parse_target.parse_and_resolve_name_use_pfff_or_treesitter lang t.path in
      if errors <> [] then
        Logs.debug (fun m -> m "failed to completely parse %s" t.path);
      Ok(ast)
  | [] ->
      Error(Format.sprintf "unknown file type %s" t.path)

