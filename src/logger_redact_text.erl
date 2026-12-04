-module(logger_redact_text).
-moduledoc false.

-export([scan/2, replacement/3, dropped/1, budget/2, spend/3, spent/1, head/1]).

-define(BYTES, 1).
-define(TERMS, 2).
-define(CUT_WINDOW, 256).
-define(TRUNCATED(Bytes), iolist_to_binary([~"[TRUNCATED bytes=", integer_to_binary(Bytes), ~"]"])).

-spec scan(binary(), logger_redact_policy:policy()) -> binary().
scan(Binary, #{max_scan_bytes := Max} = Policy) ->
    case spend(bytes, min(byte_size(Binary), Max), Policy) of
        true -> bounded(Binary, Policy);
        false -> ?TRUNCATED(byte_size(Binary))
    end.

-spec budget(pos_integer(), pos_integer()) -> counters:counters_ref().
budget(Bytes, Terms) ->
    Budget = counters:new(2, []),
    ok = counters:put(Budget, ?BYTES, Bytes),
    ok = counters:put(Budget, ?TERMS, Terms),
    Budget.

%% The per-event work budget: bytes scanned by detectors and terms walked.
-spec spend(bytes | terms, non_neg_integer(), logger_redact_policy:policy()) -> boolean().
spend(_Kind, _Amount, #{budget := none}) ->
    true;
spend(Kind, Amount, #{budget := Budget}) ->
    Index = index(Kind),
    case counters:get(Budget, Index) >= Amount of
        true ->
            ok = counters:sub(Budget, Index, Amount),
            true;
        false ->
            exhaust(Budget)
    end.

%% Once either budget runs out the rest of the event is truncated, so an
%% oversized event costs no more than the budget it was given.
exhaust(Budget) ->
    ok = counters:put(Budget, ?BYTES, 0),
    ok = counters:put(Budget, ?TERMS, 0),
    false.

-spec spent(logger_redact_policy:policy()) -> boolean().
spent(#{budget := none}) -> false;
spent(#{budget := Budget}) -> counters:get(Budget, ?BYTES) =:= 0.

index(bytes) -> ?BYTES;
index(terms) -> ?TERMS.

bounded(Binary, #{max_scan_bytes := Max} = Policy) when byte_size(Binary) > Max ->
    Head = head(binary:part(Binary, 0, Max)),
    Dropped = byte_size(Binary) - byte_size(Head),
    <<(bounded(Head, Policy))/binary, (?TRUNCATED(Dropped))/binary>>;
bounded(Binary, #{prefilter := none}) ->
    Binary;
bounded(Binary, #{prefilter := Prefilter, detectors := Detectors} = Policy) ->
    case Prefilter =:= all orelse binary:match(Binary, Prefilter) =/= nomatch of
        true -> detect(Binary, Detectors, [], Policy);
        false -> Binary
    end.

-spec replacement(logger_redact_policy:class(), binary(), logger_redact_policy:policy()) ->
    binary().
replacement(Class, Value, #{actions := Actions, hmac_bytes := Bytes}) ->
    case maps:get(Class, Actions, drop) of
        keep ->
            Value;
        hmac ->
            case logger_redact_key:pseudonym(Class, Value, Bytes) of
                {ok, Pseudonym} -> iolist_to_binary([$[, atom_to_binary(Class), $:, Pseudonym, $]]);
                error -> dropped(Class)
            end;
        _Drop ->
            dropped(Class)
    end.

-spec dropped(logger_redact_policy:class()) -> binary().
dropped(Class) ->
    iolist_to_binary([~"[REDACTED:", atom_to_binary(Class), $]]).

detect(Binary, [], Spans, Policy) ->
    case Spans of
        [] -> Binary;
        _ -> splice(Binary, 0, merge(lists:sort(Spans)), Policy)
    end;
detect(
    Binary,
    [#{module := Module, state := State, class := Class, keywords := Keywords} | Rest],
    Spans,
    Policy
) ->
    case Keywords =:= all orelse binary:match(Binary, Keywords) =/= nomatch of
        false ->
            detect(Binary, Rest, Spans, Policy);
        true ->
            case found(Module, Binary, State) of
                error -> dropped(Class);
                Found -> detect(Binary, Rest, [{S, L, Class} || {S, L} <- Found] ++ Spans, Policy)
            end
    end.

found(Module, Binary, State) ->
    try Module:scan(Binary, State) of
        Spans when is_list(Spans) -> checked(Spans, Binary, []);
        _Error -> error
    catch
        _:_ -> error
    end.

checked([{Start, Length} | Rest], Binary, Acc) when
    is_integer(Start),
    is_integer(Length),
    Start >= 0,
    Length > 0,
    Start + Length =< byte_size(Binary)
->
    checked(Rest, Binary, [{Start, Length} | Acc]);
checked([], _Binary, Acc) ->
    Acc;
checked(_Invalid, _Binary, _Acc) ->
    error.

%% Overlapping spans are joined, so no part of either match survives.
merge([{S1, L1, Class}, {S2, L2, _} | Rest]) when S2 < S1 + L1 ->
    merge([{S1, max(L1, S2 + L2 - S1), Class} | Rest]);
merge([Span | Rest]) ->
    [Span | merge(Rest)];
merge([]) ->
    [].

splice(Binary, At, [], _Policy) ->
    binary:part(Binary, At, byte_size(Binary) - At);
splice(Binary, At, [{Start, Length, Class} | Rest], Policy) ->
    Replacement = replacement(Class, binary:part(Binary, Start, Length), Policy),
    Tail = splice(Binary, Start + Length, Rest, Policy),
    <<(binary:part(Binary, At, Start - At))/binary, Replacement/binary, Tail/binary>>.

%% A cut through the middle of a value would leave part of it, such as
%% "anna@exam", for no detector to find. The cut moves back to the last
%% whitespace near the limit that does not continue a number such as a spaced
%% card number, or drops the whole window if there is none.
cut(Head) ->
    Window = min(?CUT_WINDOW, byte_size(Head)),
    Keep = byte_size(Head) - Window,
    Tail = binary:part(Head, Keep, Window),
    Spaces = binary:matches(Tail, [~" ", ~"\n", ~"\t", ~"\r"]),
    binary:part(Head, 0, Keep + boundary(lists:reverse(Spaces), Tail)).

boundary([{Pos, _} | Rest], Tail) when is_integer(Pos) ->
    case Tail of
        <<_:Pos/binary, _, Next, _/binary>> when Next >= $0, Next =< $9 -> boundary(Rest, Tail);
        <<_:Pos/binary, _, $+, _/binary>> -> boundary(Rest, Tail);
        _ -> Pos + 1
    end;
boundary(_None, _Tail) ->
    0.

%% Text cut at a byte limit ends at the last whitespace before it, so no partial
%% value is left before the marker.
-spec head(binary()) -> binary().
head(Binary) ->
    utf8_prefix(cut(Binary)).

utf8_prefix(Binary) ->
    case unicode:characters_to_binary(Binary) of
        {incomplete, Valid, _} -> Valid;
        _ -> Binary
    end.
