open Core

let lang_of_string s =
  match Lang.lang_of_string_opt s with
  | Some x -> x
  | None -> failwith (Lang.unsupported_language_message s)


let print_lang s =
  let lang = lang_of_string s in
  print_endline (Lang.string_of_lang lang)

let parse_command = Command.basic
    ~summary: "language"
    ~readme: (fun () -> "source language")
    (Command.Param.(map
      (anon ("language" %: string))
      ~f: (fun lang -> (fun () -> print_lang lang))))

let () = Command.run parse_command
