let logger = Logging.get_logger [__MODULE__]

let build_api api_name api_version root_paths =
  let targets = Target.targets_of_paths root_paths in
  let api = Api.of_targets api_name api_version targets in
  Format.printf "%s\n" (Api.to_string api)

open Cmdliner

(** The sub-commands supported by the application. *)
type build_config = {
  api_name: string;
  api_version: string;
  root_paths: string list;
}

type command =
  | Build of build_config

(** Runs a single sub-command. *)
let run command =
  match command with
  | Build config -> build_api config.api_name config.api_version config.root_paths

let api_name_t =
  let doc = "Library or API name." in
  let info =
    Arg.info ["n"; "api-name"] ~docv:"API_NAME" ~doc
  in
  Arg.required (Arg.opt (Arg.some Arg.string) None info)

let api_version_t =
  let doc = "Library or API version." in
  let info =
    Arg.info ["v"; "api-version"] ~docv:"API_VERSION" ~doc
  in
  Arg.required (Arg.opt (Arg.some Arg.string) None info)

let root_path_t =
  let default =
    Filename.current_dir_name
  in
  let doc = (
    "Path to source file(s), or the root directory of the source tree. " ^
    "If absent, this defaults to the current directory."
  )
  in
  Arg.(value & (pos_all string [default]) & info [] ~docv:"ROOT_PATHS" ~doc)

let build_t =
  let term =
    let combine api_name api_version root_paths =
      Build { api_name; api_version; root_paths }
    in
    Term.(const combine $ api_name_t $ api_version_t $ root_path_t)
  in
  let doc =
    "Build a new API definition"
  in
  let man = [
    `S Manpage.s_description;
    `P "Build a new API definition from the given root path.";
  ]
  in
  let info =
    Term.info "build" ~doc ~man
  in
  (term, info)

let commands = [
  build_t
]

let root_t =
  let term =
    Term.ret (Term.const (`Help (`Pager, None)))
  in
  let doc =
    "Find and audit use of cryptographic APIs in your code base"
  in
  let man = [
    `S Manpage.s_description;
    `P (
      "Cryptogrep uses semgrep-core to parse your code base and then tries " ^
      "to match function calls against APIs of known cryptographic librarie" ^
      "s. It comes with built in support for a large number of cryptographi" ^
      "c APIs."
    );
  ]
  in
  let info =
    Term.info "cryptogrep" ~doc ~man
  in
  (term, info)

let setup_logging level =
  Fmt_tty.setup_std_outputs ();
  Logs.set_level level;
  Logs.set_reporter (Logs_fmt.reporter ());
  ()

let parse_command_line () : command =
  match Term.eval_choice ~help:Format.std_formatter root_t commands with
  | `Error _ -> exit 1
  | `Version | `Help -> exit 0
  | `Ok conf -> conf

let () =
  setup_logging (Some Logs.Debug);
  let config = parse_command_line () in run config;
  exit (if Logs.err_count () > 0 then 1 else 0)

