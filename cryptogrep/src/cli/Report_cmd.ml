open Cmdliner

let do_report _config =
  ()

let report_fmt_t =
  let doc =
    "The type of audit report to generate. The value $(docv) must be either
    `json' or `context'."
  in
  let report_fmt =
    Arg.enum ["json", Default_cmd.Json; "context", Default_cmd.Context]
  in
  let info =
    Arg.info [] ~docv:"FORMAT" ~doc
  in
  Arg.required (Arg.pos 0 (Arg.some report_fmt) None info)

let root_paths_t =
  let doc =
    "A list of paths to source files or directories. (Defaults to the current
    directory if no path is given.)"
  in
  let info =
    Arg.info [] ~docv:"PATHS" ~doc
  in
  Arg.value (Arg.pos_right 0 Arg.string ["."] info)

let report_t =
  let combine style_renderer log_level report_fmt root_paths =
    Default_cmd.setup_log style_renderer log_level;
    let config = Default_cmd.Report { report_fmt; root_paths } in
    do_report config
  in
  let doc =
    "Audit your codebase for use of known cryptographic APIs."
  in
  let man = [
    `S Manpage.s_description;
    `P "The $(b,report) subcommand can be used to generate various reports
    about the use of cryptographic APIs in the given codebase."
  ] in
  let info =
    Term.info "report" ~doc ~man
  in
  let term =
    Term.(const combine $ Fmt_cli.style_renderer () $ Logs_cli.level () $ report_fmt_t $ root_paths_t)
  in
  (term, info)
