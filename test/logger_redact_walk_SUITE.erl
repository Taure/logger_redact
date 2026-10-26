-module(logger_redact_walk_SUITE).

-include_lib("common_test/include/ct.hrl").

-export([
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    text_split_across_list_elements/1,
    list_of_values_keeps_shape/1,
    control_character_does_not_hide_text/1,
    format_string_is_scanned/1,
    format_string_with_bad_args_is_not_passed_on/1,
    four_tuple_location_is_walked/1,
    event_budget_truncates_later_text/1,
    adversarial_event_is_bounded/1,
    event_term_budget_truncates_later_containers/1,
    invalid_utf8_redacts_only_that_binary/1,
    integers_atoms_and_bitstrings/1,
    otp_message_and_call_arguments/1,
    otp_stacktrace_is_kept/1
]).

all() ->
    [
        text_split_across_list_elements,
        list_of_values_keeps_shape,
        control_character_does_not_hide_text,
        format_string_is_scanned,
        format_string_with_bad_args_is_not_passed_on,
        four_tuple_location_is_walked,
        event_budget_truncates_later_text,
        adversarial_event_is_bounded,
        event_term_budget_truncates_later_containers,
        invalid_utf8_redacts_only_that_binary,
        integers_atoms_and_bitstrings,
        otp_message_and_call_arguments,
        otp_stacktrace_is_kept
    ].

init_per_testcase(_Case, Config) ->
    ok = logger_redact:install(),
    Config.

end_per_testcase(_Case, _Config) ->
    logger_redact:uninstall().

text_split_across_list_elements(_Config) ->
    #{msg := {"auth ~s", [Token]}} = filter({"auth ~s", [[~"Bearer ", ~"opaqueTOKEN123456"]]}),
    ~"Bearer [REDACTED:credential]" = Token,
    #{msg := {"to ~s", [To]}} = filter({"to ~s", [[~"anna", $@, ~"example.se"]]}),
    absent(To, ~"anna").

list_of_values_keeps_shape(_Config) ->
    [~"[REDACTED:email]", ~"[REDACTED:email]"] = r([~"a@x.se", ~"b@y.se"]),
    [~"[REDACTED:email]", ~"-foo"] = r([~"anna@example.se", ~"-foo"]),
    [~"a", ~"b"] = r([~"a", ~"b"]),
    [1, 2, 3] = r([1, 2, 3]).

control_character_does_not_hide_text(_Config) ->
    #{msg := {"x ~s", [Out]}} = filter({"x ~s", [[1 | "anna@example.se"]]}),
    absent(Out, ~"anna").

format_string_is_scanned(_Config) ->
    #{msg := {string, Out}} = filter({"login failed for anna@example.se Bearer abcdefgh12345", []}),
    absent(Out, ~"anna"),
    absent(Out, ~"abcdefgh12345"),
    {match, _} = re:run(Out, ~"^login failed for \\[REDACTED:email\\]"),
    #{msg := {string, Split}} = filter({"user ~s@example.se", ["anna"]}),
    absent(Split, ~"example.se"),
    #{msg := {string, Atom}} = filter({'mail anna@example.se', []}),
    absent(Atom, ~"anna"),
    #{msg := {"plain ~p", [1]}} = filter({"plain ~p", [1]}).

format_string_with_bad_args_is_not_passed_on(_Config) ->
    #{msg := {string, Out}} = filter({"to anna@example.se ~p ~p", [1]}),
    ~"to [REDACTED:email] ~p ~p" = Out.

four_tuple_location_is_walked(_Config) ->
    {creds, oauth, 0, Location} =
        r({creds, oauth, [], [{password, ~"hunter2"}, ~"anna@example.se"]}),
    absent(term_to_binary(Location), ~"hunter2"),
    absent(term_to_binary(Location), ~"anna"),
    {m, f, 2, [{file, "m.erl"}, {line, 3}]} = r({m, f, [a, b], [{file, "m.erl"}, {line, 3}]}).

event_budget_truncates_later_text(_Config) ->
    ok = logger_redact:install(#{max_event_bytes => 64}),
    Big = binary:copy(~"x", 60),
    {Big, ~"[TRUNCATED bytes=60]", ~"[TRUNCATED bytes=15]"} = r({Big, Big, ~"anna@example.se"}),
    <<"[TRUNCATED bytes=", _/binary>> = r([Big, ~"x"]),
    true = Big =:= r(Big),
    true = Big =:= r(Big).

adversarial_event_is_bounded(_Config) ->
    Dense = binary:copy(~"anna@example.se ", 1024),
    Event = [lists:duplicate(2000, Dense) || _ <- lists:seq(1, 50)],
    {Micros, Out} = timer:tc(fun() -> r(Event) end),
    ct:log("~p ms", [Micros div 1000]),
    true = Micros < 2000000,
    absent(term_to_binary(Out), ~"anna@").

event_term_budget_truncates_later_containers(_Config) ->
    ok = logger_redact:install(#{max_event_terms => 4}),
    [[a, b], ~"[TRUNCATED]"] = r([[a, b], [c, d]]),
    ~"[TRUNCATED]" = r(#{a => 1, b => 2, c => 3, d => 4, e => 5}),
    "flat text is not counted" = r("flat text is not counted").

invalid_utf8_redacts_only_that_binary(_Config) ->
    #{msg := {report, #{note := Note, other := ~"ok"}}} =
        filter_report(#{note => <<"anna@example.se ", 255>>, other => ~"ok"}),
    absent(Note, ~"anna").

integers_atoms_and_bitstrings(_Config) ->
    #{card := ~"[REDACTED:pan]", pnr := ~"[REDACTED:national_id]", count := 42} =
        r(#{card => 4111111111111111, pnr => 191212121212, count => 42}),
    ~"[REDACTED:email]" = r_drop('anna@example.se'),
    ok = r(ok),
    ~"[REDACTED]" = r(<<"anna@example.se", 1:1>>),
    true = node() =:= r(node()).

otp_message_and_call_arguments(_Config) ->
    Report = #{
        label => {gen_server, no_handle_info},
        message => {login, ~"hunter2"},
        reason => {timeout, {gen_server, call, [srv, {login, ~"hunter2"}]}}
    },
    #{msg := {report, Out}} = filter_report(Report, #{domain => [otp]}),
    absent(term_to_binary(Out), ~"hunter2"),
    #{label := {gen_server, no_handle_info}, reason := {timeout, {gen_server, call, [srv, _]}}} =
        Out,
    #{msg := {report, #{reason := {timeout, {gen_server, call, [_, {login, ~"hunter2"}]}}}}} =
        filter_report(maps:with([reason], Report)).

otp_stacktrace_is_kept(_Config) ->
    Stack = [{m, f, 1, [{file, "m.erl"}, {line, 3}]}],
    #{msg := {report, #{error_info := {error, badarg, Stack}}}} =
        filter_report(#{error_info => {error, badarg, Stack}}, #{domain => [otp]}).

filter(Msg) ->
    logger_redact_filter:filter(#{level => error, msg => Msg, meta => #{}}, []).

filter_report(Report) ->
    filter_report(Report, #{}).

filter_report(Report, Meta) ->
    logger_redact_filter:filter(#{level => error, msg => {report, Report}, meta => Meta}, []).

r(Term) ->
    logger_redact:redact(Term).

r_drop(Term) ->
    ok = logger_redact:install(#{actions => #{email => drop}}),
    r(Term).

absent(Binary, Canary) when is_binary(Binary) ->
    nomatch = binary:match(Binary, Canary),
    ok;
absent(Chardata, Canary) ->
    absent(unicode:characters_to_binary(Chardata), Canary).
