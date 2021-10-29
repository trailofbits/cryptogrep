(** Get the platform default data directory.
 *
 * TODO: This requires directories which has a naming conflict with
 * semgrep-core.
 *)
let platform_data_dir () =
  (*
    let module App_id = struct
    let qualifier = "com"
    let organization = "trailofbits"
    let application = "cryptogrep"
  end in
  let module M = Directories.Project_dirs (App_id) in
  M.data_dir *)
  None

let env_data_dir () =
  Sys.getenv_opt "CRYPTOGREP_DATA_DIR"

(** Get the project data directory.
 *
 * This function returns the value of the environment variable
 * `CRYPTOGREP_DATA_DIR` if it is defined. Otherwise it attempts to get the
 * default data directory for the platform using the `directories` library. If
 * this fails it defaults to the current directory.
 *)
let data_dir () =
  match (env_data_dir (), platform_data_dir ()) with
  | (Some path, _) -> path
  | (_, Some path) -> path
  | (None, None) -> Filename.current_dir_name
