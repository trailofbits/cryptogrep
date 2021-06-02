# Development


## Setting up the Environment

To set up your development environment install `pipenv` and run `pipenv shell`.

```
  pip3 install pipenv --user
  pipenv shell
```

This will install `pipenv`, create a virtual environment containing all (build
and development) dependencies specified in `Pipfile.lock`, and drop you into
a development shell. (To exit this shell simply type `ctrl-d` when you're
done.)

To test that everything is working correctly run the following commands from
the project root directory.

```
  PYTHONPATH=src pytest && python src/cli.py
```

This should run the unit tests under the `tests` directory and display the help
message for Cryptogrep.


## Setting up Pre-Commit Hooks

The Cryptogrep repository has a workflow installed which runs `pytest` and
`flake8` on each pull request. To run `black` (for uniform code formatting),
`flake8` (for PEP8 code standards), and Toml file validation on each new commit
install the pre-commit hook defined in `.pre-commit-hook.yaml` by running the
following command in the project root.

```
  pre-commit install
```

(The `pre-commit` command and any dependencies should be automatically
installed by `pipenv`.)

To run the pre-commit hook on a set of files from the command line, run the
following command.

```
  pre-commit run --files <FILES TO TEST>
```

To test against the files staged for commit, you can simply run `pre-commit`.


## Testing and Code Coverage

Cryptogrep uses `pytest` for unit testing the code base to get a code coverage
report, run the following command.

```
  PYTHONPATH=src pytest --cov=cryptogrep
```


## Troubleshooting

If `git commit` fails because `black` has reformatted one or more files you
will get the following message.

```
black....................................................................Failed
- hook id: black
- files were modified by this hook
```

To commit you need to re-add the reformatted files using `git add` (since they
have been updated by `black`).
