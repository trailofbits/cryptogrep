(** API definitions for a set of modules *)
type t = {
  name: string;
  version: string;
  mutable modules: (string, Module.t) Hashtbl.t;
}

(** Create a new empty API with the given [name] and [version] *)
let create name version: t = {
  name = name;
  version = version;
  modules = Hashtbl.create 0;
}

let list_of_hashtbl h =
  Hashtbl.fold (fun k v acc -> (k, v) :: acc) h []

let yojson_of t =
  let yojson_of_modules ms =
    let ml = list_of_hashtbl ms in
    let yol = ml |> List.map (fun (name, m) ->
      (name, Module.yojson_of m)
    ) in
    `Assoc yol
  in
  `Assoc [
    ("name", `String t.name);
    ("version", `String t.version);
    ("modules", yojson_of_modules t.modules)
  ]

let of_yojson_exn json =
  let extract_modules_exn json =
    match Yojson.Basic.Util.member "modules" json with
    | `Assoc modules -> modules
        |> List.map (fun (name, t) -> (name, Module.of_yojson_exn t))
        |> JSON_utils.hashtbl_of_list
    | `Null -> raise (JSON_utils.Parse_error ("'modules' field missing from API definition", `Null))
    | node -> raise (JSON_utils.Parse_error ("invalid 'modules' field in API definition", node))
  in
  {
    name = JSON_utils.extract_string_exn "name" json;
    version = JSON_utils.extract_string_exn "version" json;
    modules = extract_modules_exn json;
  }

let of_yojson json =
  try
    Ok (of_yojson_exn json)
  with
  | JSON_utils.Parse_error (msg, _) ->
      Error (Format.sprintf "failed to parse API definition (%s)" , msg)

(** Serialize the API to JSON (using Yojson).
 *
 *    @param [api] The API definition to serialize.
 *)
let to_string api =
  Yojson.Basic.pretty_to_string ~std:true (yojson_of api)

(** Deserialize the API from JSON (using Yojson).
 *
 *    @param [str] A JSON string.
 *    @return A (t, string) result.
 *)
let from_string str =
  of_yojson (Yojson.Basic.from_string str)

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
let from_file path =
  of_yojson (Yojson.Basic.from_file path)

(** Get the default path to the API directory.
 *
 *)
let default_dir () =
  Filename.concat (Env_utils.data_dir ()) "apis"

(** Load API definitions from the given root directory. The function iterates
 *  through all known languages and for each language l, it attempts to load
 *  all API definitions under root_dir / l.
 *
 *    @param [root_dir] The root directory to load API definitions from.
 *                      Defaults to [Api.api_dir].
 *)
let load_apis ?root_dir () =
  let apis = Hashtbl.create (List.length Lang.keys) in
  let root_dir = Option.value root_dir ~default:(default_dir ()) in
  Lang.keys |> List.iter (fun lang ->
    Logs.info (fun m -> m "loading all API definitions for %s" lang);
    let lang_dir = Filename.concat root_dir lang in
    let load_api = (fun path ->
      Logs.info (fun m -> m "loading API definition from %s" path);
      from_file path
    ) in
    let lang_apis = Sys.readdir lang_dir
      |> Array.to_list
      |> List.filter (fun path -> Filename.extension path = "json")
      |> List.map load_api
    in
    Hashtbl.add apis lang lang_apis
  );
  apis


(** Parse the files at the target paths and update the given API definition.
 *
 *    @param [api] api to add to
 *    @param [keywords] A [Keywords.t] keyword set
 *    @param [targets] List of [Target.t]s to generate API definition from
 *)
let update_with_targets t keywords targets =
  targets |> List.iter (fun target ->
    let result = Module.of_target keywords target in
    try match result with
    | Ok m -> Hashtbl.add t.modules m.name m
    | Error msg -> Logs.warn (fun m -> m "%s" msg)
    with
    | Common.Todo -> Logs.err (fun m -> m "failed to parse target %s" target.path)
  );
  t

(** Parse the files at the target paths and generate a corresponding API definition.
 *
 *    @param [name] Name of the API
 *    @param [version] Version of the API
 *    @param [targets] List of [Target]s to generate API definition from
 *)
let from_targets name version targets =
  let t = create name version in
  let keywords = Keywords.load_keywords_exn () in
  update_with_targets t keywords targets
