-module(logger_redact_event).

-moduledoc false.

-export([redact/2, term/2, summarise/1]).

-define(MARKER, '$logger_redact').
-define(REDACTED, ~"[REDACTED]").
-define(TRUNCATED, ~"[TRUNCATED]").
-define(MIN_SCANNED_INTEGER, 1000000000).
-define(IS_CLASS(Atom), (Atom =:= error orelse Atom =:= exit orelse Atom =:= throw)).
-define(META_PASSTHROUGH, [
    time, pid, gl, mfa, file, line, domain, report_cb, error_logger, logger_formatter
]).

-spec redact(logger:log_event(), logger_redact_policy:policy()) -> logger:log_event().
redact(#{msg := Msg, meta := Meta} = Event, Policy) ->
    Ctx = budgeted(Policy#{otp := is_otp(Meta)}),
    Event#{msg := msg(Msg, Ctx), meta := meta(Meta, Ctx#{otp := false})}.

-spec term(term(), logger_redact_policy:policy()) -> term().
term(Term, Policy) ->
    walk(Term, budgeted(Policy), 0).

budgeted(#{max_event_bytes := Bytes, max_event_terms := Terms} = Policy) ->
    Policy#{budget := logger_redact_text:budget(Bytes, Terms)}.

is_otp(#{domain := [otp | _]}) -> true;
is_otp(_Meta) -> false.

msg({report, Report}, Ctx) ->
    {report, walk(Report, Ctx, 0)};
msg({string, String}, Ctx) ->
    {string, chardata(String, Ctx)};
msg({Format, Args}, Ctx) when is_list(Args) ->
    Redacted = [walk(Arg, Ctx, 1) || Arg <- Args],
    case format_text(Format) of
        {ok, Text} ->
            case text(Text, Ctx) of
                Text -> {Format, Redacted};
                RedactedFormat -> {string, formatted(Format, Redacted, RedactedFormat, Ctx)}
            end;
        error ->
            {string, ?REDACTED}
    end.

format_text(Format) when is_atom(Format) ->
    {ok, atom_to_binary(Format)};
format_text(Format) ->
    case characters(Format) of
        {ok, Text} -> {ok, Text};
        error -> error
    end.

%% A format string that itself holds sensitive text cannot be passed on, since
%% formatters print the raw format when the arguments do not match it.
formatted(Format, Args, RedactedFormat, #{max_scan_bytes := Max} = Ctx) ->
    try io_lib:format(Format, Args, [{chars_limit, Max}]) of
        Chars ->
            case characters(Chars) of
                {ok, Text} -> text(Text, Ctx);
                error -> RedactedFormat
            end
    catch
        _:_ -> RedactedFormat
    end.

meta(Meta, Policy) ->
    #{K => meta_value(K, V, Policy) || K := V <- Meta}.

meta_value(Key, Value, Policy) ->
    case lists:member(Key, ?META_PASSTHROUGH) of
        true -> Value;
        false -> pair(Key, Value, Policy, 0)
    end.

walk(_Term, #{max_depth := Max}, Depth) when Depth > Max ->
    ?TRUNCATED;
walk({?MARKER, Class, Value}, Ctx, Depth) when is_atom(Class) ->
    classified(Class, Value, Ctx, Depth);
walk(Map, #{max_elements := Max}, _Depth) when is_map(Map), map_size(Map) > Max ->
    summarise(Map);
walk(Map, Ctx, Depth) when is_map(Map) ->
    case logger_redact_text:spend(terms, map_size(Map), Ctx) of
        true -> #{key(K, Ctx, Depth + 1) => pair(K, V, Ctx, Depth + 1) || K := V <- Map};
        false -> ?TRUNCATED
    end;
walk(List, #{max_elements := Max} = Ctx, Depth) when is_list(List) ->
    case flat(List) of
        true ->
            charlist(List, Ctx, Depth);
        false ->
            case logger_redact_text:spend(terms, bounded_length(List, Max, 0), Ctx) of
                true -> joined(elements(List, Ctx, Depth + 1, 0), Ctx);
                false -> ?TRUNCATED
            end
    end;
walk({Module, Function, Args, Location}, Ctx, Depth) when
    is_atom(Module), is_atom(Function), is_list(Args), is_list(Location)
->
    {Module, Function, length(Args), walk(Location, Ctx, Depth + 1)};
walk({Module, Function, Args}, #{otp := true} = Ctx, _Depth) when
    is_atom(Module), is_atom(Function), is_list(Args), not ?IS_CLASS(Module)
->
    {Module, Function, [argument(Arg, Ctx) || Arg <- Args]};
walk(Tuple, #{max_elements := Max}, _Depth) when is_tuple(Tuple), tuple_size(Tuple) > Max ->
    summarise(Tuple);
walk(Tuple, Ctx, Depth) when is_tuple(Tuple) ->
    case logger_redact_text:spend(terms, tuple_size(Tuple), Ctx) of
        true -> tuple(Tuple, Ctx, Depth);
        false -> ?TRUNCATED
    end;
walk(Binary, Ctx, _Depth) when is_binary(Binary) ->
    text(Binary, Ctx);
walk(Bitstring, _Ctx, _Depth) when is_bitstring(Bitstring) ->
    ?REDACTED;
walk(Integer, Ctx, _Depth) when is_integer(Integer), abs(Integer) >= ?MIN_SCANNED_INTEGER ->
    unchanged(Integer, integer_to_binary(Integer), Ctx);
walk(Atom, Ctx, _Depth) when is_atom(Atom) ->
    atom(Atom, Ctx);
walk(Term, _Ctx, _Depth) ->
    Term.

%% Call arguments in OTP reasons such as {timeout, {gen_server, call, Args}}
%% keep their arity, which proc_lib prints as M:F/N.
argument(Atom, Ctx) when is_atom(Atom) -> atom(Atom, Ctx);
argument(Term, _Ctx) -> marker(Term).

tuple({Key, Value}, Ctx, Depth) ->
    {key(Key, Ctx, Depth + 1), pair(Key, Value, Ctx, Depth + 1)};
tuple(Tuple, Ctx, Depth) ->
    list_to_tuple([walk(E, Ctx, Depth + 1) || E <- tuple_to_list(Tuple)]).

%% Atom keys name fields rather than hold values, and scanning every one would
%% double the cost of a typical report.
key(Key, _Ctx, _Depth) when is_atom(Key) -> Key;
key(Key, Ctx, Depth) -> walk(Key, Ctx, Depth).

bounded_length([_ | Tail], Max, Count) when Count < Max -> bounded_length(Tail, Max, Count + 1);
bounded_length(_List, _Max, Count) -> Count.

pair(Key, Value, Ctx, Depth) ->
    case key_action(Key, Ctx) of
        {class, Class} -> classified(Class, Value, Ctx, Depth);
        allow -> Value;
        summarise -> summarise(Value);
        walk -> walk(Value, Ctx, Depth)
    end.

classified(Class, Value, #{actions := Actions} = Ctx, Depth) ->
    case maps:get(Class, Actions, drop) of
        keep ->
            walk(Value, Ctx, Depth);
        _ ->
            case textual(Value) of
                {ok, Text} -> logger_redact_text:replacement(Class, Text, Ctx);
                error -> logger_redact_text:dropped(Class)
            end
    end.

textual(Binary) when is_binary(Binary) ->
    {ok, Binary};
textual(Integer) when is_integer(Integer) ->
    {ok, integer_to_binary(Integer)};
textual(Atom) when is_atom(Atom) ->
    {ok, atom_to_binary(Atom)};
textual(List) when is_list(List) ->
    characters(List);
textual(_Term) ->
    error.

key_action(Key, #{otp := true, otp_summarise := Otp} = Ctx) when is_atom(Key) ->
    case maps:is_key(Key, Otp) of
        true -> summarise;
        false -> key_rule(Key, Ctx)
    end;
key_action(Key, Ctx) ->
    key_rule(Key, Ctx).

key_rule(Key, Ctx) when is_atom(Key); is_binary(Key) ->
    normalised_rule(logger_redact_policy:normalise_key(Key), Ctx);
key_rule([Char | _] = Key, Ctx) when is_integer(Char) ->
    normalised_rule(logger_redact_policy:normalise_key(Key), Ctx);
key_rule(_Key, _Ctx) ->
    walk.

normalised_rule(undefined, _Ctx) ->
    walk;
normalised_rule(Key, #{keys := Keys, stems := Stems}) ->
    case Keys of
        #{Key := Rule} -> Rule;
        #{} when Stems =/= none -> stem_rule(binary:match(Key, Stems));
        #{} -> walk
    end.

stem_rule(nomatch) -> walk;
stem_rule(_Match) -> {class, secret}.

elements([], _Ctx, _Depth, _Count) ->
    [];
elements(_List, #{max_elements := Max}, _Depth, Count) when Count >= Max ->
    [?TRUNCATED];
elements([Head | Tail], Ctx, Depth, Count) ->
    [walk(Head, Ctx, Depth) | elements(Tail, Ctx, Depth, Count + 1)];
elements(Tail, Ctx, Depth, _Count) ->
    walk(Tail, Ctx, Depth).

%% OTP's report_cb functions pattern match on the shape of these fields (a list
%% they comprehend over, a {StateName, Data} tuple), so a summary keeps the
%% outer shape and record or state names while dropping every value.
-spec summarise(term()) -> term().
summarise(Tuple) when is_tuple(Tuple) ->
    list_to_tuple([marker(E) || E <- tuple_to_list(Tuple)]);
summarise([]) ->
    [];
summarise(List) when is_list(List) ->
    [~"[REDACTED list]"];
summarise(Term) ->
    marker(Term).

marker(Atom) when is_atom(Atom) ->
    Atom;
marker(Map) when is_map(Map) ->
    iolist_to_binary([~"[REDACTED map size=", integer_to_binary(map_size(Map)), ~"]"]);
marker(Tuple) when is_tuple(Tuple) ->
    iolist_to_binary([~"[REDACTED tuple size=", integer_to_binary(tuple_size(Tuple)), ~"]"]);
marker(Binary) when is_binary(Binary) ->
    iolist_to_binary([~"[REDACTED binary size=", integer_to_binary(byte_size(Binary)), ~"]"]);
marker(List) when is_list(List) ->
    ~"[REDACTED list]";
marker(_Term) ->
    ?REDACTED.

chardata(String, Ctx) ->
    case characters(String) of
        {ok, Text} -> unchanged(String, Text, Ctx);
        error -> ?REDACTED
    end.

charlist(List, Ctx, Depth) ->
    case characters(List) of
        {ok, Text} -> unchanged(List, Text, Ctx);
        error -> elements(List, Ctx, Depth + 1, 0)
    end.

%% Text split across list elements, such as [~"Bearer ", Token], is only found
%% when the elements are scanned joined. Each element is scanned on its own
%% first, so a match that the join would hide is still caught, and so the
%% joined text is built from values already cut down by the budget.
joined([_, _ | _] = Walked, Ctx) ->
    case characters(Walked) of
        {ok, Text} -> unchanged(Walked, Text, Ctx);
        error -> Walked
    end;
joined(Walked, _Ctx) ->
    Walked.

flat([Char | Rest]) when is_integer(Char) -> flat(Rest);
flat([]) -> true;
flat(_List) -> false.

%% Node names look like email addresses, and are not personal data.
atom(Atom, Ctx) ->
    case unchanged(Atom, atom_to_binary(Atom), Ctx) of
        Atom -> Atom;
        Redacted -> known_node(Atom, Redacted)
    end.

known_node(Atom, Redacted) ->
    case lists:member(Atom, [node() | nodes(known)]) of
        true -> Atom;
        false -> Redacted
    end.

unchanged(Term, Text, Ctx) ->
    case text(Text, Ctx) of
        Text -> Term;
        Redacted -> Redacted
    end.

characters(Chardata) ->
    try unicode:characters_to_binary(Chardata) of
        Text when is_binary(Text) -> {ok, Text};
        _Invalid -> error
    catch
        error:badarg -> error
    end.

text(Binary, Ctx) ->
    logger_redact_text:scan(Binary, Ctx).
