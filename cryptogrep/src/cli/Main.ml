(* Cryptogrep command line interface *)
open Cmdliner

let commands = [
  Api_cmd.api_t;
  Report_cmd.report_t
]

let main () =
  match Term.(eval_choice Default_cmd.default_t commands) with
  | `Error _ -> exit 1
  | _ -> exit (if Logs.err_count () > 0 then 1 else 0)

let () = main ()
