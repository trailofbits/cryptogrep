open Cmdliner

let setup_log style_renderer level =
  Fmt_tty.setup_std_outputs ?style_renderer ();
  Logs.set_level level;
  Logs.set_reporter (Logs_fmt.reporter ());
  ()

type api_action =
| Build

type api_cfg = {
  action: api_action;
  name: string;
  version: string;
  root_paths: string list;
}

type report_fmt =
| Json
| Context

type report_cfg = {
  report_fmt: report_fmt;
  root_paths: string list;
}

type command =
  | Api of api_cfg
  | Report of report_cfg

let default_t =
  let combine style_renderer log_level =
    setup_log style_renderer log_level;
    (`Help (`Pager, None))
  in
  let doc =
    "Audit use of cryptographic APIs with style."
  in
  let man = [
    `S Manpage.s_synopsis;
    `P "cryptogrep $(b,api) ACTION";
    `P "cryptogrep $(b,report) FORMAT";
    `S Manpage.s_description;
    `P "Cryptogrep can be used to audit your codebase for use of cryptographic
    APIs. It comes with a long list of built-in APIs, and it is simple to add
    more.";
    `P "To run cryptogrep on your codebase, see the $(b,report) subcommand.";
    `P "To generate API definitions for a new library, see the $(b,api)
    subcommand."
  ] in
  let info =
    Term.info "cryptogrep" ~doc ~man ~version:"%%VERSION%%"
  in
  let term =
    Term.(ret (const combine $ Fmt_cli.style_renderer () $ Logs_cli.level ()))
  in
  (term, info)

