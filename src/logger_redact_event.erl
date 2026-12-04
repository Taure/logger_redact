-module(logger_redact_event).

-moduledoc false.

-export([redact/2, term/2, summarise/1]).

-define(MARKER, '$logger_redact').
-define(REDACTED, ~"[REDACTED]").
-define(TRUNCATED, ~"[TRUNCATED]").
-define(MIN_SCANNED_INTEGER, 1000000000).
-define(MAX_SCANNED_INTEGER, (1 bsl 128)).
-define(MAX_KEY_BYTES, 256).
-define(MAX_PSEUDONYM_BYTES, 512).
-define(IS_CLASS(Atom), (Atom =:= error orelse Atom =:= exit orelse Atom =:= throw)).
-define(META_PASSTHROUGH, [
    time, pid, gl, mfa, file, line, domain, report_cb, error_logger, logger_formatter
]).

-spec redact(logger:log_event(), logger_redact_policy:policy()) -> logger:log_event().
redact(#{msg := Msg, meta := Meta} = Event, Policy) ->
    Ctx = budgeted(Policy#{otp := is_otp(Meta)}),
    Redacted = msg(Msg, Ctx),
    RedactedMeta = meta(Meta, budgeted(Policy#{otp := false})),
    Event#{msg := Redacted, meta := report_cb(Redacted, RedactedMeta, budgeted(Ctx))}.

-spec term(term(), logger_redact_policy:policy()) -> term().
term(Term, Policy) ->
    walk(Term, budgeted(Policy), 0).

budgeted(#{max_event_bytes := Bytes, max_event_terms := Terms} = Policy) ->
    Policy#{budget := logger_redact_text:budget(Bytes, Terms)}.

is_otp(#{domain := [otp | _]}) -> true;
is_otp(_Meta) -> false.

%% error_logger reports carry a format and arguments that formatters such as
%% nova_jsonlogger render themselves, so they are scanned rendered. Other
%% reports with these keys are never rendered, so neither are they here.
msg({report, #{label := {error_logger, _}, format := Format, args := Args} = Report}, Ctx) when
    is_list(Args)
->
    case {walk(maps:without([format, args], Report), Ctx, 0), msg({Format, Args}, Ctx)} of
        {#{} = Walked, {string, Text}} -> {report, Walked#{format => "~ts", args => [Text]}};
        {#{} = Walked, {F, A}} -> {report, Walked#{format => F, args => A}};
        {Summary, _Msg} -> {report, #{logger_redact => Summary}}
    end;
msg({report, Report}, Ctx) ->
    case walk(Report, Ctx, 0) of
        Walked when is_map(Walked); is_list(Walked) -> {report, Walked};
        Summary -> {report, #{logger_redact => Summary}}
    end;
msg({string, String}, Ctx) ->
    {string, chardata(String, Ctx)};
msg({Format, Args}, Ctx) when is_list(Args) ->
    Redacted = elements(Args, Ctx, 1, 0),
    case format_text(Format, Ctx) of
        {ok, Text} -> formatted(Format, Text, Redacted, Ctx);
        {cut, Text} -> {string, cut(Text, Ctx)};
        error -> {string, ?REDACTED}
    end.

format_text(Format, _Ctx) when is_atom(Format) ->
    {ok, atom_to_binary(Format)};
format_text(Format, #{max_scan_bytes := Max}) ->
    prefix(Format, Max).

%% Text can be split between the format string and its arguments, as in
%% {"~s@~s", [User, Domain]}, so the rendered line is scanned. The event keeps
%% its format and arguments when nothing is found.
formatted(Format, Text, Args, Ctx) ->
    case rendered(Format, Args, Ctx) of
        {ok, Rendered} ->
            case {text(Rendered, Ctx), text(Text, Ctx)} of
                {Rendered, Text} -> {Format, Args};
                {Scanned, _} -> {string, Scanned}
            end;
        oversized ->
            {string, ?TRUNCATED};
        error ->
            format_only(Format, Text, Args, Ctx)
    end.

%% Formatters print the raw format string when the arguments do not match it,
%% so a format string with sensitive text is never passed on.
format_only(Format, Text, Args, Ctx) ->
    case text(Text, Ctx) of
        Text -> {Format, Args};
        RedactedFormat -> {string, RedactedFormat}
    end.

%% A chars_limit would shorten the earlier arguments and keep the later ones,
%% hiding a join that the formatter prints in full. The arguments are already
%% bounded by the walk, but a field width or precision is not, so a format
%% that would pad beyond what is scanned is not rendered. The width of `~p` and
%% `~P` is a line length, not padding, so Ranch's `~999999p` is rendered.
rendered(Format, Args, #{max_scan_bytes := Max}) ->
    try io_lib:scan_format(Format, Args) of
        Directives ->
            case [D || D <- Directives, is_map(D), wider(D, Max)] of
                [] -> characters(io_lib:build_text(Directives));
                _Padded -> oversized
            end
    catch
        _:_ -> error
    end.

wider(#{control_char := C, precision := P}, Max) when C =:= $p; C =:= $P ->
    over(P, Max);
wider(#{width := W, precision := P}, Max) ->
    over(W, Max) orelse over(P, Max).

over(N, Max) -> is_integer(N) andalso N > Max.

%% A report_cb runs in the formatter, after this filter, and can rebuild
%% sensitive text from redacted fields, print what its closure captured, or
%% crash in a way the formatter prints with its arguments. It is run here
%% instead and replaced by its scanned output. A report_cb that captures
%% variables or does not return text is removed, and the formatter prints the
%% redacted report.
report_cb({report, Report}, #{report_cb := Fun} = Meta, Ctx) when is_function(Fun) ->
    case erlang:fun_info(Fun, module) =:= {module, ?MODULE} of
        true -> Meta;
        false -> rendered_report_cb(Fun, Report, Meta, Ctx)
    end;
report_cb(_Msg, #{report_cb := Fun} = Meta, _Ctx) when not is_function(Fun) ->
    maps:remove(report_cb, Meta);
report_cb(_Msg, Meta, _Ctx) ->
    Meta.

rendered_report_cb(Fun, Report, Meta, Ctx) ->
    case erlang:fun_info(Fun, env) of
        {env, []} -> rendered_report(report_text(Fun, Report, Ctx), Meta, Ctx);
        {env, _Captured} -> maps:remove(report_cb, Meta)
    end.

rendered_report({ok, Text}, Meta, Ctx) ->
    Scanned = text(Text, Ctx),
    Meta#{report_cb := fun(_Report) -> {"~ts", [Scanned]} end};
rendered_report(_Failed, Meta, _Ctx) ->
    maps:remove(report_cb, Meta).

report_text(Fun, Report, Ctx) when is_function(Fun, 1) ->
    try Fun(Report) of
        {Format, Args} when is_list(Args) -> rendered(Format, Args, Ctx);
        _Other -> error
    catch
        _:_ -> error
    end;
report_text(Fun, Report, _Ctx) when is_function(Fun, 2) ->
    try Fun(Report, #{depth => unlimited, chars_limit => unlimited, single_line => true}) of
        Chars -> characters(Chars)
    catch
        _:_ -> error
    end;
report_text(_Fun, _Report, _Ctx) ->
    error.

%% A stack frame's location is a list of `{Key, Value}` pairs with atom keys,
%% such as `file`, `line` and `error_info`. Matching any such list keeps a
%% frame with a location key added later from printing its arguments.
location([], _Left) -> true;
location(_Location, 0) -> false;
location([{Key, _Value} | Rest], Left) when is_atom(Key) -> location(Rest, Left - 1);
location(_Location, _Left) -> false.

tuple_term(Tuple, #{max_elements := Max}, _Depth) when tuple_size(Tuple) > Max ->
    summarise(Tuple);
tuple_term(Tuple, Ctx, Depth) ->
    case logger_redact_text:spend(terms, tuple_size(Tuple), Ctx) of
        true -> tuple(Tuple, Ctx, Depth);
        false -> ?TRUNCATED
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
walk(List, Ctx, Depth) when is_list(List) ->
    case logger_redact_text:spent(Ctx) of
        true -> ?TRUNCATED;
        false -> list(List, Ctx, Depth)
    end;
walk({Module, Function, Args, Location} = Tuple, #{max_elements := Max} = Ctx, Depth) when
    is_atom(Module), is_atom(Function), is_list(Args), is_list(Location)
->
    case location(Location, Max) of
        true -> {Module, Function, bounded_length(Args, Max, 0), walk(Location, Ctx, Depth + 1)};
        false -> tuple_term(Tuple, Ctx, Depth)
    end;
walk({Module, Function, Args}, #{otp := true} = Ctx, _Depth) when
    is_atom(Module), is_atom(Function), is_list(Args), not ?IS_CLASS(Module)
->
    {Module, Function, arguments(Args, Ctx)};
walk(Tuple, Ctx, Depth) when is_tuple(Tuple) ->
    tuple_term(Tuple, Ctx, Depth);
walk(Binary, Ctx, _Depth) when is_binary(Binary) ->
    text(Binary, Ctx);
walk(Bitstring, _Ctx, _Depth) when is_bitstring(Bitstring) ->
    ?REDACTED;
walk(Integer, _Ctx, _Depth) when is_integer(Integer), abs(Integer) >= ?MAX_SCANNED_INTEGER ->
    ~"[REDACTED integer]";
walk(Integer, Ctx, _Depth) when is_integer(Integer), abs(Integer) >= ?MIN_SCANNED_INTEGER ->
    unchanged(Integer, integer_to_binary(Integer), Ctx);
walk(Float, Ctx, _Depth) when is_float(Float), abs(Float) >= ?MIN_SCANNED_INTEGER ->
    unchanged(Float, float_to_binary(Float, [short]), Ctx);
walk(Atom, Ctx, _Depth) when is_atom(Atom) ->
    atom(Atom, Ctx);
walk(Term, _Ctx, _Depth) ->
    Term.

%% Call arguments in OTP reasons such as {timeout, {gen_server, call, Args}}
%% keep their arity, which proc_lib prints as M:F/N.
arguments([Arg | Args], Ctx) -> [argument(Arg, Ctx) | arguments(Args, Ctx)];
arguments([], _Ctx) -> [];
arguments(Tail, _Ctx) -> marker(Tail).

argument(Atom, Ctx) when is_atom(Atom) -> atom(Atom, Ctx);
argument(Term, _Ctx) -> marker(Term).

tuple({Key, Value}, Ctx, Depth) ->
    {key(Key, Ctx, Depth + 1), pair(Key, Value, Ctx, Depth + 1)};
tuple(Tuple, Ctx, Depth) ->
    list_to_tuple([walk(E, Ctx, Depth + 1) || E <- tuple_to_list(Tuple)]).

%% Atom keys name fields rather than hold values, and scanning every one would
%% double the cost of a typical report. The same holds for the first element
%% of a pair.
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
        hmac ->
            case textual(Value, Ctx) of
                {ok, Text} -> pseudonym(Class, Text, Ctx);
                error -> logger_redact_text:dropped(Class)
            end;
        _Drop ->
            logger_redact_text:dropped(Class)
    end.

pseudonym(Class, Text, Ctx) ->
    case logger_redact_text:spend(bytes, byte_size(Text), Ctx) of
        true -> logger_redact_text:replacement(Class, Text, Ctx);
        false -> logger_redact_text:dropped(Class)
    end.

%% Pseudonyms are for identifiers, so a longer value is dropped instead.
textual(Binary, _Ctx) when is_binary(Binary), byte_size(Binary) =< ?MAX_PSEUDONYM_BYTES ->
    {ok, Binary};
textual(Integer, _Ctx) when is_integer(Integer), abs(Integer) < ?MAX_SCANNED_INTEGER ->
    {ok, integer_to_binary(Integer)};
textual(Atom, _Ctx) when is_atom(Atom) ->
    {ok, atom_to_binary(Atom)};
textual(List, _Ctx) when is_list(List) ->
    case prefix(List, ?MAX_PSEUDONYM_BYTES) of
        {ok, Text} -> {ok, Text};
        _CutOrNotText -> error
    end;
textual(_Term, _Ctx) ->
    error.

key_action(Key, #{otp := true, otp_summarise := Otp} = Ctx) when is_atom(Key) ->
    case maps:is_key(Key, Otp) of
        true -> summarise;
        false -> key_rule(Key, Ctx)
    end;
key_action(Key, Ctx) ->
    key_rule(Key, Ctx).

%% A key too long to name a field is treated as a secret rather than
%% normalised, which would cost more than the budget allows.
key_rule(Key, Ctx) when is_atom(Key) ->
    normalised_rule(logger_redact_policy:normalise_key(Key), Ctx);
key_rule(Key, Ctx) when is_binary(Key), byte_size(Key) =< ?MAX_KEY_BYTES ->
    normalised_rule(logger_redact_policy:normalise_key(Key), Ctx);
key_rule(Key, _Ctx) when is_binary(Key) ->
    {class, secret};
key_rule([Char | _] = Key, Ctx) when is_integer(Char) ->
    case prefix(Key, ?MAX_KEY_BYTES + 1) of
        {ok, Text} when byte_size(Text) =< ?MAX_KEY_BYTES -> key_rule(Text, Ctx);
        _LongOrNotText -> {class, secret}
    end;
key_rule(_Key, _Ctx) ->
    walk.

normalised_rule(undefined, _Ctx) ->
    walk;
normalised_rule(Key, #{keys := Keys, stems := Stems, suffixes := Suffixes}) ->
    case Keys of
        #{Key := Rule} -> Rule;
        #{} when Stems =/= none -> stem_rule(binary:match(Key, Stems), Key, Suffixes);
        #{} -> suffix_rule(Key, Suffixes)
    end.

stem_rule(nomatch, Key, Suffixes) -> suffix_rule(Key, Suffixes);
stem_rule(_Match, _Key, _Suffixes) -> {class, secret}.

suffix_rule(_Key, none) ->
    walk;
suffix_rule(Key, Suffixes) ->
    Size = byte_size(Key),
    case [Pos || {Pos, Length} <- binary:matches(Key, Suffixes), Pos + Length =:= Size] of
        [] -> walk;
        _Suffix -> {class, secret}
    end.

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

chardata(String, #{max_scan_bytes := Max} = Ctx) ->
    case prefix(String, Max) of
        {ok, Text} -> unchanged(String, Text, Ctx);
        {cut, Text} -> cut(Text, Ctx);
        error -> ?REDACTED
    end.

list(List, #{max_elements := MaxElements, max_scan_bytes := Max} = Ctx, Depth) ->
    case flat(List, Max) of
        true ->
            charlist(List, Ctx, Depth);
        long ->
            long_charlist(List, Ctx, Depth);
        false ->
            case logger_redact_text:spend(terms, bounded_length(List, MaxElements, 0), Ctx) of
                true -> joined(elements(List, Ctx, Depth + 1, 0), Ctx);
                false -> ?TRUNCATED
            end
    end.

%% A charlist with an invalid code point is printed as integers, which still
%% decode to the text, so its valid characters are scanned too.
charlist(List, #{max_scan_bytes := Max} = Ctx, Depth) ->
    case characters(List) of
        {ok, Text} ->
            unchanged(List, Text, Ctx);
        error ->
            case prefix(List, Max) of
                {ok, Text} -> invalid_charlist(List, Text, Ctx, Depth);
                {cut, Text} -> cut(Text, Ctx);
                error -> elements(List, Ctx, Depth + 1, 0)
            end
    end.

invalid_charlist(List, Text, Ctx, Depth) ->
    case text(Text, Ctx) of
        Text -> elements(List, Ctx, Depth + 1, 0);
        Redacted -> Redacted
    end.

long_charlist(List, #{max_scan_bytes := Max} = Ctx, Depth) ->
    case prefix(List, Max) of
        {cut, Text} -> cut(Text, Ctx);
        _Short -> charlist(List, Ctx, Depth)
    end.

cut(Text, Ctx) ->
    <<(text(logger_redact_text:head(Text), Ctx))/binary, (?TRUNCATED)/binary>>.

%% Text split across list elements, such as [~"Bearer " | Token], is only found
%% when the elements are scanned joined. Each element is scanned on its own
%% first, so a match that the join would hide is still caught, and so the
%% joined text is built from values already cut down by the budget.
joined([_ | Tail] = Walked, #{max_scan_bytes := Max} = Ctx) when Tail =/= [] ->
    case prefix(Walked, Max) of
        {ok, Text} -> unchanged(Walked, Text, Ctx);
        {cut, Text} -> cut(Text, Ctx);
        error -> integer_text(Walked, Ctx)
    end;
joined(Walked, _Ctx) ->
    Walked.

%% A list that is not text, such as a charlist ending in an atom, prints its
%% characters as integers, which still decode to the text read past the other
%% elements.
integer_text(Walked, #{max_scan_bytes := Max} = Ctx) ->
    case has_char(Walked) of
        true -> codes_text(Walked, prefix(codes(Walked), Max), Ctx);
        false -> Walked
    end.

codes_text(Walked, {ok, Text}, Ctx) -> unchanged(Walked, Text, Ctx);
codes_text(_Walked, {cut, Text}, Ctx) -> cut(Text, Ctx);
codes_text(Walked, error, _Ctx) -> Walked.

has_char([Char | _Tail]) when is_integer(Char) -> true;
has_char([_Term | Tail]) -> has_char(Tail);
has_char(_Tail) -> false.

codes([Char | Tail]) when is_integer(Char) -> [Char | codes(Tail)];
codes([_Term | Tail]) -> codes(Tail);
codes(_Tail) -> [].

flat([Char | Rest], Left) when is_integer(Char), Left > 0 -> flat(Rest, Left - 1);
flat([], _Left) -> true;
flat([Char | _], 0) when is_integer(Char) -> long;
flat(_List, _Left) -> false.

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

%% Up to Max bytes of chardata as one binary, without converting more than
%% that. Detectors are byte-oriented, so invalid UTF-8 is kept. Invalid code
%% points are dropped, as a reader of the printed integers would skip them.
%% Empty and nested lists count against a cell limit, so a deep or shared
%% structure with little text is bounded too. Returns error for anything that
%% is not text.
prefix(Chardata, Max) ->
    try take([Chardata], Max, 4 * Max, []) of
        {Status, Pieces} -> {Status, iolist_to_binary(Pieces)}
    catch
        throw:not_text -> error
    end.

-spec take([term()], integer(), integer(), iolist()) -> {ok | cut, iolist()}.
take([], _Left, _Cells, Acc) ->
    {ok, Acc};
take(_Stack, Left, Cells, Acc) when Left =< 0; Cells =< 0 -> {cut, Acc};
take([[] | Stack], Left, Cells, Acc) ->
    take(Stack, Left, Cells - 1, Acc);
take([[Head | Tail] | Stack], Left, Cells, Acc) ->
    take([Head, Tail | Stack], Left, Cells - 1, Acc);
take([Binary | Stack], Left, Cells, Acc) when is_binary(Binary) ->
    take(Stack, Left - byte_size(Binary), Cells, [Acc, Binary]);
take([Char | Stack], Left, Cells, Acc) when is_integer(Char) ->
    Encoded = codepoint(Char),
    take(Stack, Left - byte_size(Encoded), Cells, [Acc, Encoded]);
take(_Stack, _Left, _Cells, _Acc) ->
    throw(not_text).

codepoint(Char) when Char >= 0, Char < 16#D800; Char > 16#DFFF, Char =< 16#10FFFF -> <<Char/utf8>>;
codepoint(_Char) -> <<>>.

text(Binary, Ctx) ->
    logger_redact_text:scan(Binary, Ctx).
