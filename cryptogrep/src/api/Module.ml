(** API definitions for a single module *)
type t = {
  name: string;
  mutable finalized: bool;
  mutable functions: (string, string list) Hashtbl.t;
  mutable submodules: (string, t) Hashtbl.t;
  mutable regexp_of_type: (string, Str.regexp) Hashtbl.t;
}

(** Create a new empty module with the given [name] *)
let create name: t = {
  name = name;
  finalized = false;
  functions = Hashtbl.create 0;
  submodules = Hashtbl.create 0;
  regexp_of_type = Hashtbl.create 0;
}

let rec yojson_of t =
  let yojson_of_functions functions =
    let fl = JSON_utils.list_of_hashtbl functions in
    let yol = fl |> List.map (fun (api_type, names) ->
      (api_type, `List (List.map (fun n -> `String n) names))
  ) in
    `Assoc yol
  in
  let yojson_of_submodules submodules =
    let sml = JSON_utils.list_of_hashtbl submodules in
    let yol = sml |> List.map (fun (name, t) ->
      (name, yojson_of t)
    ) in
    `Assoc yol
  in
  `Assoc [
    ("name", `String t.name);
    ("functions", yojson_of_functions t.functions);
    ("submodules", yojson_of_submodules t.submodules)
  ]

let rec of_yojson_exn json =
  let extract_name json =
    match json with
    | `String name -> name
    | node -> raise (JSON_utils.Parse_error ("invalid function name in module", node))
  in
  let extract_names json =
    match json with
    | `List names ->
        List.map (fun name -> extract_name name) names
    | node -> raise (JSON_utils.Parse_error ("invalid api type in module", node))
  in
  let extract_functions json = Yojson.Basic.Util.(
    match member "functions" json with
    | `Assoc api_types -> api_types
        |> List.map (fun (api_type, names) -> (api_type, extract_names names))
        |> JSON_utils.hashtbl_of_list
    | node -> raise (JSON_utils.Parse_error ("invalid api type in module", node))
  ) in
  let extract_submodules json = Yojson.Basic.Util.(
    match member "submodules" json with
    | `Assoc submodules -> submodules
        |> List.map (fun (name, t) -> (name, of_yojson_exn t))
        |> JSON_utils.hashtbl_of_list
    | `Null -> raise (JSON_utils.Parse_error ("'functions' field missing from module", `Null))
    | node -> raise (JSON_utils.Parse_error ("invalid 'functions' field in module", node))
  ) in
  {
    name = JSON_utils.extract_string_exn "name" json;
    finalized = false;
    functions = extract_functions json;
    submodules = extract_submodules json;
    regexp_of_type = Hashtbl.create 0;
  }

let of_yojson json =
  try
    Ok (of_yojson_exn json)
  with
  | JSON_utils.Parse_error (msg, _) ->
      Error (Format.sprintf "failed to parse module (%s)" , msg)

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
    | EN _ | EDynamic _ ->
        Logs.err (fun m -> m "failed to parse name of entity");
        raise Common.Todo
  )

(** Add a new function name for the given API type.
 *    @param [t] An object of type [Module.t]
 *    @param [api_type] An API type (a [string])
 *    @param [name] A function name (a [string])
 *)
let update_with_name t api_type name =
  let names_opt = Hashtbl.find_opt t.functions api_type in
  let names = Option.value names_opt ~default:[] in
  Hashtbl.replace t.functions api_type (name :: names)


(** Parse the definition and add any new function or type to the module.
 *
 *    @param [t] An object of type [Module.t]
 *    @param [keywords] A [Keywords.t] keyword set
 *    @param [def] A pair [(AST_generic.entity * AST_generic.definition_kind)]
 *)
let update_with_def t keywords def =
  let (entity, kind) = def
  in
  match kind with
  | AST_generic.FuncDef _def ->
      let name = name_of_entity entity in
      Keywords.matches keywords name
      |> List.iter (fun api_type ->
        Logs.debug (fun m -> m "adding function '%s' (FuncDef) of type %s" name api_type);
        update_with_name t api_type name
      )
  | AST_generic.VarDef _def ->
      (* This node type is used for C/C++ function declarations. *)
      let name = name_of_entity entity in
      Keywords.matches keywords name
      |> List.iter (fun api_type ->
        Logs.debug (fun m -> m "adding function '%s' (VarDef) of type %s" name api_type);
        update_with_name t api_type name
      )
  | _ ->
      let name = name_of_entity entity in
      Logs.debug (fun m -> m "ignoring definition for '%s'" name)

(** Parse the file at the target path and update the module API definition.
 *
 *    @param [t] An object of type [Module.t].
 *    @param [keywords] A [Keywords.t] keyword set
 *    @param [target] A [Target.t] to update the module API definition with.
 *)
let update_with_target t keywords target =
  let t_of_ast ast =
    let visitor = Visitor_AST.(mk_visitor { default_visitor with
        kdef = (fun (_k, _) def -> update_with_def t keywords def)
    })
    in
    visitor (AST_generic.Ss ast);
    t
  in
  Result.map t_of_ast (Target.ast_of target)

(** Parse the file at the target path and create a module API definition.
 *
 *    @param [keywords] A [Keywords.t] keyword set
 *    @param [target] A [Target.t] to parse
 *
 * TODO: Handle module names.
 *)
let of_target keywords target =
  let name = Filename.basename (Target.path_of target)
  in
  update_with_target (create name) keywords target
