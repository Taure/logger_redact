# Configuration

The policy is a map, passed to `logger_redact:install/1` or set as the `policy`
key of the `logger_redact` application environment. Every key is optional. An
unknown option, an action other than `drop`, `hmac` or `keep`, or two
spellings of one `key_classes` key with different classes raises, and nothing
is installed. Class names are not checked, since `classify/2` can introduce
any class, so a misspelt class in `actions` is ignored. Keys inside `hmac`
other than `key_provider` and `bytes` are ignored. With the application's
`install` set to `true`, an invalid `policy` stops the application from
starting.

`deny_keys`, `deny_stems`, `deny_suffixes`, `key_classes`, `allow_keys`,
`detectors` and `otp_summarise` add to their defaults, so configuring one key
keeps the built-in rules. A detector configured as `{Module, Opts}` replaces
the default entry for that module. To start from nothing, set the option and
name it in `replace`; naming an option in `replace` without setting it keeps
its defaults:

```erlang
#{deny_suffixes => [~"pass"], replace => [deny_suffixes]}
```

To drop one default, start from `logger_redact_policy:defaults/0`, remove it,
and replace the option:

```erlang
#{detectors := Detectors} = logger_redact_policy:defaults(),
#{detectors => Detectors -- [logger_redact_detect_phone], replace => [detectors]}
```

`key_classes` keys are compared after normalising, so `~"IP"` overrides the
default `ip`.

| Key | Default | Meaning |
|---|---|---|
| `deny_keys` | `password`, `pass`, `passphrase`, `secret`, `credentials`, `token`, `api_key`, `authorization`, `cookie`, `session_id`, `pin_code` and others | Keys whose values are always dropped as class `secret` |
| `deny_stems` | `passw`, `secret`, `token`, `apikey`, `privatekey`, `authoriz` | Substrings that mark a key as `secret` |
| `deny_suffixes` | `pass`, `pwd`, `pin`, `cookie`, `credentials`, `dsn`, `sessionid`, `accesskey`, `signingkey`, `bearer`, `jwt`, `cvc`, `cvv`, `otp`, `ssn` and others | Endings that mark a key as `secret`, such as `db_pass`, `card_cvv` or `user_otp` |
| `key_classes` | `email`, `phone`, `msisdn`, `ip`, `device_id`, `personnummer`, `card_number`, `iban` and others | Maps a key to a class |
| `allow_keys` | `[]` | Keys whose values are kept as they are, without scanning |
| `actions` | see below | Maps a class to `drop`, `hmac` or `keep` |
| `detectors` | all built-ins except IP | Detector modules, or `{Module, Opts}` |
| `otp_summarise` | `state`, `last_message`, `message`, `queue`, `postponed`, `messages`, `dictionary`, `log`, `timeouts`, `mfargs` | Fields summarised in events with domain `[otp]` |
| `hmac` | `#{bytes => 10}` | `key_provider => {Module, Opts}` and the pseudonym length in bytes (4 to 32) |
| `match_limit` | `100000` | Regex match limit; hitting it redacts the whole binary |
| `max_depth` | `12` | Nesting depth after which terms are replaced |
| `max_elements` | `2000` | Elements per list, map or tuple after which the rest is replaced |
| `max_scan_bytes` | `16384` | Bytes scanned per binary; the rest is replaced |
| `max_event_bytes` | `65536` | Bytes scanned per event, counting text in a list again when the list is scanned joined; text after that is replaced. The message, the metadata and the `report_cb` output each get this budget |
| `max_event_terms` | `20000` | List, map and tuple elements walked per event; containers after that are replaced |
| `replace` | `[]` | Options whose defaults are dropped when the option is also set |

Keys are compared after lowercasing ASCII and removing `_`, `-`, spaces and
`.`, so `password`, `Password`, `"pass-word"` and `<<"Pass Word">>` are the
same key. Atom, binary and charlist keys are treated alike. A binary or
charlist key longer than 256 bytes is treated as `secret`. Suffixes match any
key that ends with them, so `rootp` ends in `otp`; list such keys in
`allow_keys` to keep their values.

## What is scanned

Detectors scan binaries, charlists and other chardata (a list of text pieces is
also scanned joined), atoms, and integers and floats of ten digits or more.
Integers too large to be an identifier are replaced. Bitstrings that are not
binaries are replaced. Node names are kept, and atoms used as map keys or as
the first element of a pair are not scanned.

A `{Format, Args}` message is rendered with the redacted arguments and the
result scanned, since text can be split between the format string and the
arguments. If anything is found, the message becomes `{string, Text}`;
otherwise it is passed on unchanged. The `format` and `args` of an
`error_logger` report are treated the same way. A format whose field width or
precision exceeds `max_scan_bytes` is not rendered, and the message is
replaced. The width of `~p` and `~P` is a line length rather than padding, so
a line such as Ranch's `~999999p` is rendered.

A `report_cb` in the metadata would run after the filter, so it is run on the
redacted report in the filter and replaced by its scanned output. A
`report_cb` that captures variables, crashes or does not return text is
removed, and the formatter prints the redacted report. The `hmac` action
pseudonymises values up to 512 bytes; longer values are dropped.

A list that is not text, such as a charlist ending in an atom, is printed
with its characters as integers, so those characters are scanned as text.
A report too large to walk becomes `#{logger_redact => Summary}`, keeping the
metadata.

Text is scanned up to `max_scan_bytes`, including text scanned joined from a
list. The cut moves back to the last whitespace in the final 256 bytes, so no
partial value is left before the marker.

In events with domain `[otp]`, the arguments of `{Module, Function, Args}`
tuples, such as the request in a `gen_server:call` timeout, are replaced but
keep their count. In any event, the arguments of a stack frame
`{Module, Function, Args, Location}`, where `Location` is a list of pairs with
atom keys, are replaced by their count.

Two non-atom map keys that redact to the same text, such as two email
addresses, become one key, so only one of their values is kept.

## Actions

| Class | Default | Source |
|---|---|---|
| `secret` | `drop` | deny keys, PEM, URL credentials, API keys |
| `credential` | `drop` | JWT, bearer and basic credentials |
| `national_id` | `drop` | personnummer key or detector |
| `pan` | `drop` | card key or detector |
| `iban` | `drop` | IBAN key or detector |
| `email` | `hmac` | email key or detector |
| `phone` | `hmac` | phone key or detector |
| `ip` | `hmac` | IP key, or the opt-in detector |
| `device_id` | `hmac` | device and push token keys |

`drop` gives `[REDACTED:Class]`. `hmac` gives `[Class:KeyId:Hex]`, or falls
back to `drop` when no key is loaded. `keep` leaves the value to the other
rules. Unknown classes are dropped.

## HMAC keys

Pseudonyms are HMAC-SHA256 over the class and the value, so the same value
gives different pseudonyms in different classes. Keys come from a
`logger_redact_key` provider and must be at least 32 bytes.
`logger_redact_key_env` reads a base64-encoded key, for example from
`openssl rand -base64 32`. Use a separate key
per environment and rotate it on the same cadence as log retention. A
pseudonym is still personal data for whoever holds the key.

## Custom detectors

Implement the `logger_redact_detector` behaviour and add the module to
`detectors`. `keywords/1` should return literal anchors so most text is never
scanned.

## Formatter wrapper

`logger_redact_formatter` redacts again before an inner formatter runs, and
returns a fixed line if that formatter fails. Use it on handlers that ship logs
off the node.

## Application environment

| Key | Default | Meaning |
|---|---|---|
| `policy` | `#{}` | The policy installed when the application starts |
| `install` | `true` | Install the filter and start the guard when the application starts. With `false`, the filter is not installed until `logger_redact:install/1` is called, and the guard starts only if the filter is already configured, for example in `sys.config` |
| `guard_interval` | `1000` | Milliseconds between the guard's checks |

`logger_redact:uninstall/0` stops the guard before removing the filter, so the
filter stays out until the next install.

## Elixir

Not yet tested with Elixir's Logger. If anything prepends a primary filter
after install, the guard moves this filter back to the front within
`guard_interval` milliseconds.
