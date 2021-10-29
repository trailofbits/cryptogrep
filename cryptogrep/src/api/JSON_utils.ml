exception Parse_error of (string * Yojson.Basic.t)

(* Returns a string representation of the node type. *)
let name_of_node node =
  match node with
  | `Null -> "null"
  | `Bool _ -> "boolean"
  | `Int _ -> "integer"
  | `Float _ -> "float"
  | `String _ -> "string"
  | `Assoc _ -> "dictionary"
  | `List _ -> "list"

(* Create a new [Hashtbl.t] from a list of (key, value) pairs. *)
let hashtbl_of_list l =
  let h = Hashtbl.create (List.length l) in
  List.iter (fun (key, value) -> Hashtbl.add h key value) l;
  h

(* Create a [list] of (key, value) pairs from a [Hashtbl.t]. *)
let list_of_hashtbl h =
  Hashtbl.fold (fun key value acc -> (key, value) :: acc) h []

(* Extract a string field from a [Yojson.Basic.t]. *)
let extract_string_exn key json =
  Yojson.Basic.Util.(
    match member key json with
    | `String value -> value
    | `Null -> raise (Parse_error (Format.sprintf "'%s' field missing" key, `Null))
    | node -> raise (Parse_error (Format.sprintf "invalid '%s' field" key, node))
  )
