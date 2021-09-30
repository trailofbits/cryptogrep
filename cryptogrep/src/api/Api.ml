let logger = Logging.get_logger [__MODULE__]

(** API definitions for a module *)
type t = {
  name: string;
  mutable functions: string list;
  mutable types: string list;
  mutable submodules: t list;  (** We use a list here since ppx_deriving_yojson does not support Hashtbl.t. *)
} [@@deriving yojson]

(** Create a new empty API for the given [path] *)
let create name: t = {
  name = name;
  functions = [];
  types = [];
  submodules = [];
}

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
      Logs.info (fun m -> m "[+]: adding function definition for '%s'\n" name);
      api.functions <- name :: api.functions

  | AST_generic.TypeDef _def ->
      let name = name_of_entity entity in
      Logs.info (fun m -> m "[+]: adding type definition for '%s'\n" name);
      api.types <- name :: api.functions
  | AST_generic.VarDef _def ->
      (* Note that this node type is used for C/C++ function declarations. *)
      let name = name_of_entity entity in
      Logs.info (fun m -> m "[+]: adding function definition for '%s'\n" name);
      api.functions <- name :: api.functions
  | _ ->
      let name = name_of_entity entity in
      Logs.info (fun m -> m "[+]: ignoring definition for '%s'\n" name)

(** Parse the file at the target path and generate an API definition for it.
 *
 *    @param [api] Optional api to add to
 *    @param [target] Target to generate API definition from
 *)
let api_of_target ?api (target: Target.t) =
  let api = Option.value api ~default:(create target.path)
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

let api_of_targets name targets =
  let api = create name in
  targets |> List.iter (fun target ->
    try match api_of_target ~api target with
    | Ok _ -> ()
    | Error msg -> Logs.warn (fun m -> m "[!]: %s.\n" msg)
    with
    | Common.Todo -> Logs.info (fun m -> m "TODO")
  );
  api

let show_api api =
  Yojson.Safe.pretty_to_string (to_yojson api)
