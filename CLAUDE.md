# HTTP::Cookies::Chrome

A subclass of HTTP::Cookies that loads and saves the SQLite cookie
database from Google Chrome and its relatives, including encrypted values.

This file is in the repo but not in the distribution (see `MANIFEST.SKIP`).

## Layout

* `lib/HTTP/Cookies/Chrome.pm` is the whole module, including the internal
  `HTTP::Cookies::Chrome::Record` class. `$VERSION` lives here.
* `Makefile.PL` is a modulino. Run it to build, or `require` it and call
  `arguments` to get the `WriteMakefile` data.
* `t/` holds the tests. `t/test_manifest` (Test::Manifest) sets which tests
  `make test` runs and in what order, so add new test files there.
* `t/lib/TestUtils.pm` has the shared test functions.
* `xt/` holds author tests.
* `test-corpus/` has sample databases for Chrome schema versions 13 and 24.
* `util/v13-to-v24.pl` made the version 24 sample. It isn't distributed.
* `MANIFEST` lists the files in the distribution. Add new files to it.

## Perl and prerequisites

* The minimum perl is v5.12, because DBI requires it.
* Crypt::Rijndael and PBKDF2::Tiny are loaded only when there's a password.

## Tests

* `prove -l t` runs the tests. So do `perl Makefile.PL` and `make test`.
* `guess_password` reads the system keychain. No test calls it.
* The sample databases were encrypted with the macOS iteration count, so
  their values don't decrypt on other systems.

## The database

* In version 24, the encrypted plaintext is the SHA-256 of `host_key`
  followed by the value. Earlier versions have only the value.
* Padding is always added: 16 bytes if the length is a multiple of 16.
* Chrome times are microseconds since 1601-01-01, not the Unix epoch.
* Chrome columns that HTTP::Cookies doesn't know about go in the "rest"
  hash of each cookie.
* `set_cookie` is copied from HTTP::Cookies with the port check turned off,
  because Chrome uses -1 for "no port". That's deliberate.
* `save` with no argument rebuilds the tables in the file it loaded.

## Versions

* 1.x is for Chrome before version 80, 2.x added encrypted values, 3.x
  added database version 24, and 4.x raised the minimum perl.
