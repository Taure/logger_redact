-module(logger_redact_detect_bearer).
-moduledoc """
Credentials after an HTTP `Bearer` or `Basic` scheme. The scheme is kept. Class
`credential`. After an `Authorization` or `Proxy-Authorization` header name,
any credential is matched. Elsewhere a credential needs a digit, `+`, `/`, `=`
or an uppercase letter after its first character, or at least 20 characters,
so ordinary words such as "basic configuration" are not matched. A short
lowercase credential in free text, such as `Bearer kxqzvmrtplwnhsjd`, is
missed.
""".
-behaviour(logger_redact_detector).

-export([init/1, keywords/1, scan/2, class/1]).

-doc false.
init(Opts) ->
    logger_redact_detector:compile(
        ~"(?|(?i:\\bproxy-authorization|\\bauthorization)[\"']?\\s*[:=]\\s*[\"']?(?i:bearer|basic)\\s+([A-Za-z0-9._~+/=-]+)|\\b(?i:bearer|basic)\\s+((?=[A-Za-z0-9._~+/=-]*?[0-9+/=]|[A-Za-z0-9._~+/=-]+?[A-Z]|[A-Za-z0-9._~+/=-]{20})[A-Za-z0-9._~+/=-]{8,}))",
        Opts
    ).

-doc false.
keywords(_State) -> cases(~"bearer") ++ cases(~"basic").

cases(<<>>) -> [<<>>];
cases(<<C, Rest/binary>>) -> [<<V, Tail/binary>> || V <- [C, C - 32], Tail <- cases(Rest)].

-doc false.
scan(Text, State) -> logger_redact_detector:regex(Text, State, 1).

-doc false.
class(_State) -> credential.
