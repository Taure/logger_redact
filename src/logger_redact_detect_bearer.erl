-module(logger_redact_detect_bearer).
-moduledoc """
Credentials after an HTTP `Bearer` or `Basic` scheme. The scheme is kept. Class
`credential`. A credential holds a digit, `+`, `/`, `=` or an uppercase letter
after its first character, so ordinary words such as "basic configuration" are
not matched.
""".
-behaviour(logger_redact_detector).

-export([init/1, keywords/1, scan/2, class/1]).

init(Opts) ->
    logger_redact_detector:compile(
        ~"\\b(?i:bearer|basic)\\s+((?=[A-Za-z0-9._~+/=-]*?[0-9+/=]|[A-Za-z0-9._~+/=-]+?[A-Z])[A-Za-z0-9._~+/=-]{8,})",
        Opts
    ).

keywords(_State) -> cases(~"bearer") ++ cases(~"basic").

cases(<<>>) -> [<<>>];
cases(<<C, Rest/binary>>) -> [<<V, Tail/binary>> || V <- [C, C - 32], Tail <- cases(Rest)].

scan(Text, State) -> logger_redact_detector:regex(Text, State, 1).

class(_State) -> credential.
