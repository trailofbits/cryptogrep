open Core

let do_parse file_path =
  Md5.digest_file_blocking file_path
  |> Md5.to_hex
  |> print_endline

let parse_command = Command.basic
    ~summary: "path to source file"
    ~readme: (fun () -> "parse the given source file and return the AST")
    (Command.Param.(map
      (anon ("file_path" %: string))
      ~f: (fun file_path -> (fun () -> do_parse file_path))))

let () = Command.run parse_command
