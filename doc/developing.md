# Development


## Setting up the Environment

To set up your development environment install `pipenv` and run `pipenv shell`.

```
  pip3 install pipenv --user
  pipenv shell
```

This will install `pipenv` and create a virtual environment containing all
dependencies specified in `Pipfile.lock`. To test that everything is working
correctly run the following commands from the project root directory.

```
  PYTHONPATH=src pytest
  python src/cli.py
```

This should run the unit tests under the `tests` directory and display the help
message for Cryptogrep.


## Setting up Pre-Commit Hooks

The Cryptogrep repository has a workflow installed which runs `pytest` and
`flake8` on each pull request. To run `black` (for uniform code formatting) and
`flake8` on each new commit install the pre-commit hook defined in
`.pre-commit-hook.yaml` by running the following command in the project root.

```
  pre-commit install
```

(The `pre-commit` command and any dependencies should be automatically
installed by `pipenv`.)
