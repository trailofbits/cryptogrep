let logger = Logging.get_logger [__MODULE__]

(** API definitions for a module *)
type t = {
  name: string;
  version: string option;
  mutable functions: string list;
  mutable types: string list;
  mutable submodules: t list;  (** We use a list here since ppx_deriving_yojson does not support Hashtbl.t. *)
} [@@deriving yojson]

(** Create a new empty API for the given [path] *)
let create name version: t = {
  name = name;
  version = version;
  functions = [];
  types = [];
  submodules = [];
}

(** Serialize the API to JSON (using Yojson).
 *
 *    @param [api] The API definition to serialize.
 *)
let to_string api =
  Yojson.Safe.pretty_to_string (to_yojson api)

(** Deserialize the API from JSON (using Yojson).
 *
 *    @param [str] A JSON string.
 *    @return A (t, string) result.
 *)
let of_string str =
  of_yojson (Yojson.Safe.from_string str)

(** Serialize the API to file (using Yojson).
 *
 *    @param [api] The API definition to serialize.
 *)
let to_file api path =
  let ch = open_out path in
  Printf.fprintf ch "%s\n" (to_string api);
  close_out ch

(** Deserialize the API from file (using Yojson).
 *
 *    @param [path] A path to a file containing a serialized API.
 *    @return A (t, string) result.
 *)
let of_file path =
  of_yojson (Yojson.Safe.from_file path)

(** Get the project data directory.
 *
 *  TODO: This should be refactored into a separate module.
 *)
let data_dir () =
  match Sys.getenv_opt "CG_DATA_DIR" with
  | Some path -> path
  | None -> Filename.current_dir_name

(** Get the path to the API directory.
 *
 *  TODO: This should be refactored into a separate module.
 *)
let api_dir () =
  Filename.concat (data_dir ()) "apis"

(** Load API definitions from the given root directory. The function iterates
 *  through all known languages and for each language l, it attempts to load
 *  all API definitions under root_dir / l.
 *
 *    @param [root_dir] The root directory to load API definitions from.
 *                      Defaults to [Api.api_dir].
 *)
let load_apis ?root_dir () =
  let apis = Hashtbl.create (List.length Lang.keys) in
  let root_dir = Option.value root_dir ~default:(api_dir ()) in
  Lang.keys |> List.iter (fun lang ->
    Logs.info (fun m -> m "loading all API definitions for %s" lang);
    let lang_dir = Filename.concat root_dir lang in
    let load_api = (fun path ->
      Logs.info (fun m -> m "loading API definition from %s" path);
      of_file path
    ) in
    let lang_apis = Sys.readdir lang_dir
      |> Array.to_list
      |> List.filter (fun path -> Filename.extension path = "json")
      |> List.map load_api
    in
    Hashtbl.add apis lang lang_apis
  );
  apis

(** Returns the name of the given entity as a string.
 *
 *    @param [entity] An object of type [AST_generic.entity].
 *    @return The name of the given [entity] as a [string].
 *    @raise [Common.Todo] This function will raise an exception if the entity
 *    name is not of the form specified below.
 *)
let name_of_entity entity =
  AST_generic.(
    match entity.name with
    | EN (Id ((name, _token), _info)) -> name
    | EN _ | EDynamic _ -> raise Common.Todo)

(** Parse the definition and add any new function or type to the API.
 *
 *    @param [api] An object of type [Api.t].
 *    @param [entity] An [AST_generic.entity].
 *    @param [kind] An {AST_generic.definition_kind]
 *)
let update_with_def api entity kind =
  match kind with
  | AST_generic.FuncDef _def ->
      let name = name_of_entity entity in
      Logs.debug (fun m -> m "adding function (FuncDef) definition for '%s'" name);
      api.functions <- name :: api.functions

  | AST_generic.TypeDef _def ->
      let name = name_of_entity entity in
      Logs.debug (fun m -> m "adding type (TypeDef) definition for '%s'" name);
      api.types <- name :: api.functions
  | AST_generic.VarDef _def ->
      (* Note that this node type is used for C/C++ function declarations. *)
      let name = name_of_entity entity in
      Logs.debug (fun m -> m "adding function (VarDef) definition for '%s'" name);
      api.functions <- name :: api.functions
  | _ ->
      let name = name_of_entity entity in
      Logs.debug (fun m -> m "ignoring definition for '%s'" name)

(** Parse the file at the target path and generate an API definition for it.
 *
 *    @param [api] Optional api to add to
 *    @param [target] Target to generate API definition from
 *)
let of_target ?api (target: Target.t) =
  let api = Option.value api ~default:(create target.path None)
  in
  let api_of_ast ast =
    let visitor = Visitor_AST.(mk_visitor { default_visitor with
        kdef = (fun (_k, _) (entity, kind) -> update_with_def api entity kind)
    })
    in
    visitor (AST_generic.Ss ast);
    api
  in
  Result.map api_of_ast (Target.ast_of_target target)

let of_targets name version targets =
  let api = create name (Some version) in
  targets |> List.iter (fun target ->
    try match of_target ~api target with
    | Ok _ -> ()
    | Error msg -> Logs.warn (fun m -> m "%s" msg)
    with
    | Common.Todo -> Logs.err (fun m -> m "failed to parse target %s" target.path)
  );
  api

