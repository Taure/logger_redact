-module(logger_redact_detector).
-moduledoc ~"""
Behaviour for value detectors that find sensitive spans in text.

A detector is configured as `Module` or `{Module, Opts}` in the policy's
`detectors` list. `init/1` runs once when the policy is compiled; the other
callbacks run per scanned binary and must be cheap.

`keywords/1` returns literal anchors. Text that contains none of them is never
passed to `scan/2`. Return `[]` to be called for every binary.

`scan/2` returns the byte spans to redact, or `error` when the scan could not
complete (for example a regex match limit). An error, a crash or any invalid span
redacts the whole binary.

Text is not guaranteed to be valid UTF-8. `compile/2` therefore compiles
byte-oriented patterns, which match ASCII in UTF-8 text as expected.

```erlang
-module(my_detect_ticket).
-behaviour(logger_redact_detector).
-export([init/1, keywords/1, scan/2, class/1]).

init(Opts) -> logger_redact_detector:compile(~"TCK-[0-9]{8}", Opts).
keywords(_State) -> [~"TCK-"].
scan(Text, State) -> logger_redact_detector:regex(Text, State).
class(_State) -> ticket.
```
""".

-export([compile/2, regex/2, regex/3, luhn/1, digits/1]).

-export_type([span/0, regex_state/0]).

-doc "A byte span to redact: zero-based start offset and length in bytes.".
-type span() :: {Start :: non_neg_integer(), Length :: pos_integer()}.
-doc "A pattern compiled by `compile/2`, for use with `regex/2,3`.".
-opaque regex_state() :: #{mp := re:mp(), match_limit := pos_integer()}.

-doc """
Runs once when the policy is compiled. `Opts` are the detector's options, with
the policy's `match_limit` added unless set. Returns the state passed to the
other callbacks.
""".
-callback init(Opts :: map()) -> State :: term().
-doc """
Literal anchors. Text that contains none of them is never passed to `scan/2`.
Return `[]` to be called for every binary.
""".
-callback keywords(State :: term()) -> [binary()].
-doc """
The byte spans to redact, or `error` when the scan could not complete. An
error, a crash or any invalid span redacts the whole binary.
""".
-callback scan(Text :: binary(), State :: term()) -> [span()] | error.
-doc "The class of the values this detector finds, which selects the action.".
-callback class(State :: term()) -> atom().

-doc "Compiles `Pattern` for use with `regex/2,3`, taking `match_limit` from `Opts`.".
-spec compile(iodata(), map()) -> regex_state().
compile(Pattern, Opts) ->
    {ok, {re_pattern, _, _, _, _} = MP} = re:compile(Pattern),
    case maps:get(match_limit, Opts, 100000) of
        Limit when is_integer(Limit), Limit > 0 -> #{mp => MP, match_limit => Limit}
    end.

-doc """
All match spans of the compiled pattern. A match limit hit returns `error`.

```erlang
1> State = logger_redact_detector:compile(~"TCK-[0-9]{8}", #{}).
2> logger_redact_detector:regex(~"ticket TCK-12345678 closed", State).
[{7,12}]
```
""".
-spec regex(binary(), regex_state()) -> [span()] | error.
regex(Text, State) ->
    regex(Text, State, 0).

-doc """
All spans of capture group `Group` (0 is the whole match).

```erlang
1> State = logger_redact_detector:compile(~"id=([0-9]+)", #{}).
2> logger_redact_detector:regex(~"id=42 id=7", State, 1).
[{3,2},{9,1}]
```
""".
-spec regex(binary(), regex_state(), non_neg_integer()) -> [span()] | error.
regex(Text, #{mp := MP, match_limit := Limit}, Group) ->
    case
        re:run(Text, MP, [global, {capture, [Group], index}, {match_limit, Limit}, report_errors])
    of
        nomatch -> [];
        {match, Matches} -> [Span || [{_, Length} = Span] <- Matches, Length > 0];
        {error, _} -> error
    end.

-doc """
True if the digit list passes the Luhn checksum.

```erlang
1> logger_redact_detector:luhn([4,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]).
true
2> logger_redact_detector:luhn([4,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2]).
false
```
""".
-spec luhn([0..9]) -> boolean().
luhn(Digits) ->
    luhn(lists:reverse(Digits), 0, 0) rem 10 =:= 0.

luhn([], _Index, Sum) ->
    Sum;
luhn([D | Rest], Index, Sum) when Index rem 2 =:= 0 ->
    luhn(Rest, Index + 1, Sum + D);
luhn([D | Rest], Index, Sum) when D * 2 > 9 ->
    luhn(Rest, Index + 1, Sum + D * 2 - 9);
luhn([D | Rest], Index, Sum) ->
    luhn(Rest, Index + 1, Sum + D * 2).

-doc """
The decimal digits of a binary as integers, ignoring separators.

```erlang
1> logger_redact_detector:digits(~"4111 1111-1111 1111").
[4,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]
```
""".
-spec digits(binary()) -> [0..9].
digits(Binary) ->
    [C - $0 || <<C>> <= Binary, C >= $0, C =< $9].
