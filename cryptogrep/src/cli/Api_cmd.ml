open Cmdliner
open Default_cmd

(** Build an API definition from a set of root paths
 *
 *    @param [name] API name
 *    @param [version] API version used to generate definitions
 *    @param [root_paths] A list of root paths to source files
 *)
let do_build name version root_paths =
  let targets = Target.targets_of_paths root_paths in
  let api = Api.from_targets name version targets in
  Format.printf "%s\n" (Api.to_string api)

let do_action action root_paths =
  match action with
  | Build -> do_build root_paths

let action_t =
  let doc =
    "The action to perform. Currently, the value of $(docv) must be `build'."
  in
  let api_action =
    Arg.enum ["build", Build]
  in
  let info =
    Arg.info [] ~docv:"ACTION" ~doc
  in
  Arg.required (Arg.pos 0 (Arg.some api_action) None info)

let name_t =
  let doc =
    "When building a new API definition, this is the name of the parsed
    library."
  in
  let info =
    Arg.info [] ~docv:"NAME" ~doc
  in
  Arg.required (Arg.pos 1 (Arg.some Arg.string) None info)

let version_t =
  let doc =
    "When building a new API definition, this is the version of the parsed
    library."
  in
  let info =
    Arg.info [] ~docv:"VERSION" ~doc
  in
  Arg.required (Arg.pos 2 (Arg.some Arg.string) None info)

let root_paths_t =
  let doc =
    "A list of paths to source files or directories. (Defaults to the current
    directory if no path is given.)"
  in
  let info =
    Arg.info [] ~docv:"PATHS" ~doc
  in
  Arg.value (Arg.pos_right 2 Arg.string ["."] info)

let api_t =
  let combine style_renderer log_level action name version root_paths =
    setup_log style_renderer log_level;
    do_action action name version root_paths
  in
  let doc =
    "Build and update cryptogrep API definitions to support new libraries."
  in
  let man = [
    `S Manpage.s_description;
    `P "A long section about cryptogrep API"
  ] in
  let info =
    Term.info "api" ~doc ~man
  in
  let term =
    Term.(const combine $ Fmt_cli.style_renderer () $ Logs_cli.level () $action_t $ name_t $ version_t $ root_paths_t)
  in
  (term, info)

