-module(logger_redact_detect_email).
-moduledoc "Email addresses, including internationalised ones. Class `email`.".
-behaviour(logger_redact_detector).

-export([init/1, keywords/1, scan/2, class/1]).

-doc false.
init(Opts) ->
    logger_redact_detector:compile(
        ~"(?<![A-Za-z0-9._%+\\x80-\\xff-])[A-Za-z0-9._%+\\x80-\\xff-]++@[A-Za-z0-9\\x80-\\xff-]{1,63}(?:\\.[A-Za-z0-9\\x80-\\xff-]{1,63}){0,8}\\.(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{1,59}|[\\x80-\\xff]{4,96})(?![A-Za-z0-9-])",
        Opts
    ).

-doc false.
keywords(_State) -> [~"@"].

-doc false.
scan(Text, State) -> logger_redact_detector:regex(Text, State).

-doc false.
class(_State) -> email.
