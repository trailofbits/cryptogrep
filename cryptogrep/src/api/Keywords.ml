type t = {
  mutable impl: (string, Str.regexp) Hashtbl.t
}

(** Create an empty keyword set. *)
let create (): t = { impl = Hashtbl.create 0 }

(** Update Keyword set.
 *
 *)
let update_with_keywords t api_type keywords =
  let regexp = String.concat " \\| " keywords in
  Hashtbl.add t.impl api_type (Str.regexp_case_fold regexp)

(** Returns a list of API types matching the given name.
 *
 *)
let matches t name =
  let filter_on_regexp = (fun api_type regexp matches ->
    (* We use Str.search_forward since we want to find internal matches as well. *)
    try let _ = Str.search_forward regexp name 0 in
    api_type :: matches
    with
    | Not_found ->
        matches
  ) in
  Hashtbl.fold filter_on_regexp t.impl []

let parse_error expected actual =
  let msg =
    Format.sprintf "expected JSON %s, found %s" expected (JSON_utils.name_of_node actual) in
  JSON_utils.Parse_error (msg, actual)

let of_yojson json =
  let t = create () in
  (* Convert a list of Yojson Strings to a list of Ocaml strings. *)
  let extract_keywords keyword_list =
    List.fold_left (fun strings keyword ->
      match keyword with
      | `String keyword_str -> keyword_str :: strings
      | json -> raise (parse_error "string" json);
    ) [] keyword_list in
  (* Expects a JSON dictionary mapping strings to lists of strings. *)
  try match json with
    | `Assoc keywords_of_types ->
      keywords_of_types |> List.iter (fun keywords_of_type ->
        match keywords_of_type with
        | (api_type, `List keywords) ->
            let keywords = extract_keywords keywords in
            update_with_keywords t api_type keywords
        | (_, json) ->
            raise (parse_error "list" json);
      );
        Ok t
    | json ->
        raise (parse_error "dictionary" json);
  with
  | JSON_utils.Parse_error (msg, _) ->
      Error msg

(** Deserialize a Keyword set from JSON (using Yojson).
 *
 *    @param [str] A JSON string.
 *    @return A (t, string) result.
 *)
let from_string str =
  of_yojson (Yojson.Basic.from_string str)

(** Deserialize a Keyword set from file (using Yojson).
 *
 *    @param [path] A path to a file containing a serialized [Keyword.t].
 *    @return A (t, string) result.
 *)
let from_file path =
  try
    of_yojson (Yojson.Basic.from_file path)
  with
    (* Yojson raises Sys_error if the file does not exist. *)
    Sys_error msg -> Error msg

(** Get the default path to the API directory.
 *
 *)
let default_dir () =
  Filename.concat (Env_utils.data_dir ()) "keywords"

(** Get the default path to keyword.json.
 *
 *)
let default_path () =
  Filename.concat (default_dir ()) "keywords.json"

(** Load a [Keywords.t] from file.
 *
 * If no [path] is given, the default path is used.
 *
 *    @param [path] An optional path to a file containing a serialized [Keyword.t]
 *    @return A [(Keywords.t, string) result]
 *)
let load_keywords ?path () =
  let default_path = default_path () in
  from_file (Option.value path ~default:default_path)

(* Raised if we fail to load the keyword file. *)
exception Keywords_error of string

  (** Load a [Keywords.t] from file.
 *
 * If no [path] is given, the default path is used.
 *
 *    @param [path] An optional path to a file containing a serialized [Keyword.t]
 *    @return A [Keywords.t]
 *    @raises [Keywords_error] on error
 *)
let load_keywords_exn ?path () =
  match load_keywords ?path () with
  | Ok t -> t
  | Error msg -> raise (Keywords_error msg)
