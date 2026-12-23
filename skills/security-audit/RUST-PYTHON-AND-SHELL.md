# Rust, Python, and Shell Hunting
Signals: unwrap\s*\(, \.expect\(", tokio::, select!, unwrap_or, Command::new, read_to_end, overflow-checks, axum, hyper, serde_json, std::(fs|net|process|env), subprocess, os\.system, os\.environ, pickle, yaml\.load, extractall, shell=True, set -[eu], pipefail, mktemp, \$\{\w+:[-?=], \[\[, curl -, xargs, #!/bin/(ba)?sh, #!/usr/bin/env (ba)?sh
Path signals: \.(rs|py|sh|bash)$, (^|/)Cargo\.toml$, (^|/)(scripts|bin)/[^/.]+$

#### When to use this file

Reach for this file when the target has code in Rust, Python, or a POSIX shell. It holds the defects that come from the language and its common libraries and that a general reviewer reads past. Use `MEMORY-SAFETY-AND-BINARY.md` for `unsafe`, FFI, and layout, `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md` for cost and quotas, and this file for failure handling, process start, parsing, and language defaults.

## Core discipline (include in every agent prompt for this domain)

```
- Start from input that crosses a boundary, not from a pattern. An `unwrap`, a `shell=True`, or an unquoted variable is a candidate only when an untrusted value reaches it.
- Read the build that ships: the release profile, the features, the `-O` flag, the shell that the first line names, and the minimum language version.
- For each error, find what the code does next. An ignored, defaulted, or masked error at a security check is a missing check.
- For a crash, show what ends: the task, the request, the worker, or the process, and who else uses it.
```

## Rust failure and arithmetic attack classes (subagent_type: `general`)
Signals: unwrap, expect, panic, unwrap_or, unwrap_or_default, tokio, spawn, select, wrapping, checked, mutex, lock, arc, usize, u32, u16

**Panic that untrusted input reaches**
`unwrap`, `expect`, indexing, slicing on a byte index inside a character, division, `RefCell` borrows, and `copy_from_slice` with a wrong length. Decide the effect: a panic in a spawned Tokio task ends that task, but `panic = "abort"`, a panic in the accept loop, or a poisoned `Mutex` that each later request unwraps stops the service for all.

**Error turned into permission**
`unwrap_or(true)`, `unwrap_or_default()`, `.ok()`, `let _ =`, `if let Ok(...)` with no `else`, and `#[serde(default)]` on a field that restricts. Follow the failure value to the decision.

**Integer wrap and truncating cast**
Release builds wrap on overflow unless `overflow-checks` is on. `as` truncates and changes the sign without an error. Look at lengths, offsets, ports, expiry times, and quotas; safe Rust then gives a wrong decision or a panic, not memory corruption.

**Cancellation in the middle of a change**
`select!`, `timeout`, or a dropped connection drops a future at any `.await`. Look for state that is half written, a permit or counter that is not returned, and bytes lost from a read that is not cancel-safe. A lock guard of `std` held over `.await` can block the runtime.

## Rust service and process attack classes (subagent_type: `general`)
Signals: axum, hyper, tower, reqwest, serde, command, router, layer, body, stream, read_to_end, join, pathbuf, untagged, tonic

**Reader with no limit**
`read_to_end`, `read_line`, `collect` on a stream, length-prefixed frames that allocate the claimed length, and channels with no bound. In axum the default body limit covers the extractors that use `Bytes`, not a handler that reads the raw body. In hyper the header read timeout works only with a timer set.

**Layer that does not cover the route**
In axum, `.layer` and `.route_layer` cover the routes that were added before the call. Routes, fallbacks, and merged or nested routers that come later have no authentication layer.

**Path and process arguments**
`Path::join` with an absolute path drops the base. `Command` uses no shell, but a value that starts with `-` is an option, and `sh -c` with `format!` is a shell. A relative program name comes from `PATH`.

**Data shape that serde accepts**
Unknown fields are ignored by default, `untagged` takes the first variant that fits, and `flatten` hides unknown names. Compare what the validator read with what the consumer reads. A derived `Debug` on a type with a secret puts the secret in the log.

## Shell script attack classes (subagent_type: `general`)
Signals: bash, sh, eval, mktemp, curl, xargs, sudo, trap, pipefail, ssh, source, ifs, declare, printf

**Value evaluated as code**
`eval`, `bash -c "... $x"`, `source` of a file that a lower user writes, `ssh host "cmd $x"` (the remote shell parses it again), and `find -exec sh -c '... {} ...'`. In Bash, arithmetic runs commands from a value: `(( x ))`, `[[ $x -eq 1 ]]`, and an array index evaluate `a[$(cmd)]`. Quotes do not stop this; a check for digits does.

**Unquoted, option, and pattern confusion**
An unquoted value is split and expanded as a file pattern. A name that starts with `-` is an option without `--`. In `[[ $input == $secret ]]` the right side without quotes is a pattern, so `*` in it matches everything. File names with a line break break `xargs` without `-0` and `while read`.

**Failure that is not seen**
`set -e` does nothing in a function that is called in an `if`, `&&`, `||`, or `!`. `local x=$(cmd)` hides the exit status, and without `pipefail` a pipe has the status of its last command, so `verify file | tee log && install` always installs. An empty variable makes `rm -rf "$dir"/*` work on `/`; use `${dir:?}`.

**Download, temporary file, and secret handling**
`curl | sh` runs a part of a cut-off file and has no check of the content; `curl` without `-f` saves an error page. A fixed name in `/tmp` lets a local user plant a link. Secrets in arguments are in `/proc`, and `set -x` prints them to the CI log.

## Python runtime attack classes (subagent_type: `general`)
Signals: subprocess, shell, pickle, yaml, tarfile, zipfile, extractall, urllib, requests, assert, ipaddress, re, format, jinja2, asyncio, tempfile

**Object loaders on untrusted bytes**
`pickle`, `shelve`, `joblib`, `dill`, `yaml.unsafe_load` or an unsafe `Loader`, and `torch.load` without `weights_only`. Find who can write the file, cache entry, or queue message.

**Process start and import path**
`shell=True` or `os.system` with a value; an argument list still allows options that start with `-`. Python puts the directory of the script, or with `-m` the current directory, first on `sys.path`: a root job that runs in a directory that others can write imports their module.

**Archive and path handling**
`tarfile.extractall` uses the `data` filter by default only from Python 3.14; before, give `filter="data"`. `os.path.join` with an absolute part drops the base. Compare a resolved path with `is_relative_to`, not `startswith`.

**Checks that a build or a value skips**
`assert` is removed with `-O`. `re.match` does not anchor the end, and `$` also matches before a last line break: use `fullmatch`. `str.format` on a template from input reads attributes of the arguments. An address check on the host name and a second lookup by the HTTP client are two different answers; also check redirects.

## More attack classes

**Build script and macro execution**
Signals: build_rs, proc_macro, setuptools, cargo, setup_py, pyproject
`build.rs`, procedural macros, and `setup.py` run at build time with the authority of the builder. Follow what they download, read, and write, and whether CI runs them for an untrusted change with a secret.

**Secret comparison and random values**
Signals: hmac, token, secret, compare_digest, constant_time_eq, subtle, thread_rng, random, smallrng, fastrand
`==` on a MAC or a token that a remote party can try many times; `random` in Python, `SmallRng`, `fastrand`, or `$RANDOM` for a token, a key, or a file name. `rand::rng`, `thread_rng`, `OsRng`, `secrets`, and `os.urandom` are suitable.

**Proxy headers trusted by the server process**
Signals: forwarded_allow_ips, proxy_headers, uvicorn, gunicorn, x_forwarded_for, trusted_proxy
`--forwarded-allow-ips='*'` or a similar setting takes the client address from anyone who reaches the port. Check the listener, the proxy that sets the header, and each decision on the address.

## Universal moves (apply across the above)

- List each place where text becomes a command, a path, a pattern, a number, or an object, and name the function that decides the form.
- Compare the failure path of each security check with its success path, also on timeout and cancellation.
- Read the wrapper scripts and units that start the program: flags, user, directory, and environment change its defaults.

## Validation rules (apply before reporting ANY finding here)

1. Give the untrusted source and each step to the sink. A script that only its operator runs, with the operator's own arguments, has no attacker.
2. Do not report memory corruption in safe Rust or in pure Python. Name the `unsafe` block, the native extension, or the FFI call, or report the panic or wrong value that the code shows.
3. Do not report a panic as a denial of service when a supervisor or the task boundary limits it to the sender's own request. Show the shared process, the lock, or the cost of the restart that others lose.
4. Validate in the sandbox with a unit test or a small call to the real function, built with the release profile when the claim depends on it. Use a harmless marker file as the effect of a command.
5. Use `needs_validation` when the language version, a feature flag, or the unit that starts the program decides and is not in the repository.
