-module(logger_redact_detect_pem).
-moduledoc "PEM and PGP private key blocks, including truncated ones. Class `secret`.".
-behaviour(logger_redact_detector).

-export([init/1, keywords/1, scan/2, class/1]).

-doc false.
init(Opts) ->
    logger_redact_detector:compile(
        ~"(?s)-----BEGIN[A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END[A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)",
        Opts
    ).

-doc false.
keywords(_State) -> [~"-----BEGIN"].

-doc false.
scan(Text, State) -> logger_redact_detector:regex(Text, State).

-doc false.
class(_State) -> secret.
