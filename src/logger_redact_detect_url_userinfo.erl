-module(logger_redact_detect_url_userinfo).
-moduledoc "The `user:password` part of a URL such as `postgres://user:password@host/db`. Class `secret`.".
-behaviour(logger_redact_detector).

-export([init/1, keywords/1, scan/2, class/1]).

-doc false.
init(Opts) ->
    logger_redact_detector:compile(
        ~"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://([^/\\s:@]+:\\S+)@", Opts
    ).

-doc false.
keywords(_State) -> [~"://"].

-doc false.
scan(Text, State) -> logger_redact_detector:regex(Text, State, 1).

-doc false.
class(_State) -> secret.
