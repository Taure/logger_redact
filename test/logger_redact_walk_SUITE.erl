-module(logger_redact_walk_SUITE).

-include_lib("common_test/include/ct.hrl").

-export([
    suite/0,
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
    otp_stacktrace_is_kept/1,
    format_and_arguments_are_scanned_joined/1,
    improper_iolist_is_joined/1,
    invalid_byte_does_not_skip_join/1,
    huge_values_are_bounded/1,
    large_fields_do_not_blank_others/1,
    report_cb_with_captured_data_is_removed/1,
    report_cb_output_is_scanned/1,
    clean_report_cb_output_is_kept/1,
    failing_report_cb_is_removed/1,
    report_cb_survives_formatter/1,
    render_is_not_shortened/1,
    error_logger_report_is_scanned_rendered/1,
    long_keys_are_bounded/1,
    drop_does_not_convert/1,
    shared_lists_are_bounded/1,
    integer_printed_text_is_scanned/1,
    format_without_args_is_rendered/1,
    oversized_report_keeps_metadata/1,
    wide_formats_are_not_rendered/1,
    node_names_are_kept/1,
    only_stack_frames_lose_arguments/1,
    non_function_report_cb_is_removed/1,
    invalid_code_point_charlist_is_scanned/1,
    cut_does_not_leave_partial_value/1,
    improper_lists_keep_the_event/1,
    floats_are_scanned/1,
    ranch_line_width_is_rendered/1,
    frame_location_is_walked/1,
    integer_text_is_cut_or_kept/1
]).

suite() ->
    [{timetrap, {seconds, 5}}].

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
        otp_stacktrace_is_kept,
        format_and_arguments_are_scanned_joined,
        improper_iolist_is_joined,
        invalid_byte_does_not_skip_join,
        huge_values_are_bounded,
        large_fields_do_not_blank_others,
        report_cb_with_captured_data_is_removed,
        report_cb_output_is_scanned,
        clean_report_cb_output_is_kept,
        failing_report_cb_is_removed,
        report_cb_survives_formatter,
        render_is_not_shortened,
        error_logger_report_is_scanned_rendered,
        long_keys_are_bounded,
        drop_does_not_convert,
        shared_lists_are_bounded,
        integer_printed_text_is_scanned,
        format_without_args_is_rendered,
        oversized_report_keeps_metadata,
        wide_formats_are_not_rendered,
        node_names_are_kept,
        only_stack_frames_lose_arguments,
        non_function_report_cb_is_removed,
        invalid_code_point_charlist_is_scanned,
        cut_does_not_leave_partial_value,
        improper_lists_keep_the_event,
        floats_are_scanned,
        ranch_line_width_is_rendered,
        frame_location_is_walked,
        integer_text_is_cut_or_kept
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
    {creds, oauth, [], Location} =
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

format_and_arguments_are_scanned_joined(_Config) ->
    #{msg := {string, Bearer}} = filter({"Authorization: Bearer ~s", [~"opaqueTOKEN123456"]}),
    absent(Bearer, ~"opaqueTOKEN"),
    #{msg := {string, Email}} = filter({"~s@~s", ["anna", "example.se"]}),
    absent(Email, ~"anna"),
    #{msg := {string, Card}} = filter({"card ~w ~w ~w ~w", [4111, 1111, 1111, 1111]}),
    ~"card [REDACTED:pan]" = Card,
    #{msg := {"user ~s logged in", ["anna"]}} = filter({"user ~s logged in", ["anna"]}).

improper_iolist_is_joined(_Config) ->
    ~"Bearer [REDACTED:credential]" = r(improper(~"Bearer ", ~"opaqueTOKEN123456")),
    absent(r(improper(~"anna@", ~"example.se")), ~"anna").

invalid_byte_does_not_skip_join(_Config) ->
    Out = r([~"anna@", ~"example.se", <<255>>]),
    absent(Out, ~"anna"),
    #{msg := {"to ~s", [Line]}} = filter({"to ~s", [[~"anna@", ~"example.se", <<255>>]]}),
    absent(Line, ~"anna").

huge_values_are_bounded(_Config) ->
    Huge = binary_to_integer(binary:copy(~"7", 1000000)),
    Long = lists:duplicate(1000000, $a),
    Bad = Long ++ [-1],
    Event = #{
        int => Huge,
        ints => lists:duplicate(50, Huge),
        chars => lists:duplicate(2000, Long),
        bad => lists:duplicate(2000, Bad)
    },
    {Micros, Out} = timer:tc(fun() -> r(Event) end),
    ct:log("~p ms", [Micros div 1000]),
    true = Micros < 500000,
    #{int := ~"[REDACTED integer]"} = Out.

large_fields_do_not_blank_others(_Config) ->
    Big = binary:copy(~"x", 140000),
    Out = logger_redact_filter:filter(
        #{
            level => error,
            msg => {report, #{a => Big, b => Big, user_id => ~"u-123"}},
            meta => #{request_id => ~"r-456", header => Big}
        },
        []
    ),
    #{msg := {report, #{user_id := ~"u-123"}}, meta := #{request_id := ~"r-456"}} = Out.

report_cb_with_captured_data_is_removed(_Config) ->
    Secret = integer_to_binary(erlang:unique_integer([positive])),
    Fun = fun(_Report) -> {"~s", [Secret]} end,
    #{meta := Meta} = filter_report(#{what => login}, #{report_cb => Fun}),
    false = maps:is_key(report_cb, Meta).

report_cb_output_is_scanned(_Config) ->
    Report = #{u => ~"anna", d => ~"example.se"},
    [
        begin
            #{meta := #{report_cb := Kept}} = filter_report(Report, #{report_cb => Fun}),
            {"~ts", [Text]} = Kept(Report),
            absent(Text, ~"anna"),
            {_, _} = binary:match(Text, ~"[REDACTED:email]")
        end
     || Fun <- [fun lr_test_fun:join_report/1, fun lr_test_fun:join_report/2]
    ].

clean_report_cb_output_is_kept(_Config) ->
    #{meta := #{report_cb := Kept}} =
        filter_report(#{u => ~"anna", d => ~"local"}, #{report_cb => fun lr_test_fun:join_report/1}),
    {"~ts", [~"anna@local"]} = Kept(#{}).

failing_report_cb_is_removed(_Config) ->
    Report = #{u => ~"anna", d => ~"example.se"},
    [
        begin
            #{meta := Meta} = filter_report(Report, #{report_cb => Fun}),
            false = maps:is_key(report_cb, Meta)
        end
     || Fun <- [
            fun lr_test_fun:crash_report/1,
            fun lr_test_fun:text_report/1,
            fun lr_test_fun:error_report/2
        ]
    ].

report_cb_survives_formatter(_Config) ->
    Event = filter_report(
        #{u => ~"anna", d => ~"example.se"}, #{report_cb => fun lr_test_fun:join_report/1}
    ),
    Out = to_binary(
        logger_redact_formatter:format(
            Event#{meta := (maps:get(meta, Event))#{time => logger:timestamp()}},
            #{formatter => {logger_formatter, #{}}}
        )
    ),
    absent(Out, ~"anna"),
    {_, _} = binary:match(Out, ~"[REDACTED:email]").

render_is_not_shortened(_Config) ->
    Pad = binary:copy(~"x", 9000),
    #{msg := {string, Bearer}} = filter(
        {"~s~s", [<<Pad/binary, " Bearer ">>, ~"opaqueTOKEN123456"]}
    ),
    absent(Bearer, ~"opaqueTOKEN"),
    #{msg := {string, Url}} = filter({"~s~s", [<<Pad/binary, " postgres://app:">>, ~"pw@db/x"]}),
    absent(Url, ~"app:pw").

error_logger_report_is_scanned_rendered(_Config) ->
    Report = #{
        label => {error_logger, error_msg}, format => "~s@~s", args => ["anna", "example.se"]
    },
    #{msg := {report, #{label := {error_logger, error_msg}, format := "~ts", args := [Text]}}} =
        filter_report(Report),
    absent(Text, ~"anna"),
    #{msg := {report, #{format := "~s@~s", args := ["anna", "local"]}}} =
        filter_report(Report#{args := ["anna", "local"]}).

long_keys_are_bounded(_Config) ->
    Big = binary:copy(~"k", 1002000),
    Keys = #{binary:part(Big, I, 1000000) => 1 || I <- lists:seq(1, 1000)},
    Tail = lists:duplicate(100000, $k),
    Lists = #{[I | Tail] => 1 || I <- lists:seq($a, $z)},
    {Micros, _Out} = timer:tc(fun() -> {r(Keys), r(Lists), filter_report(#{}, Keys)} end),
    ct:log("~p ms", [Micros div 1000]),
    true = Micros < 1000000,
    #{} = Long = r(#{binary:copy(~"k", 300) => ~"v"}),
    [~"[REDACTED:secret]"] = maps:values(Long).

drop_does_not_convert(_Config) ->
    Shared = lists:duplicate(100000, $a),
    Values = lists:duplicate(2000, Shared),
    {Micros, Out} = timer:tc(fun() ->
        {r(#{password => Values}), r(logger_redact:classify(email, Values))}
    end),
    ct:log("~p ms", [Micros div 1000]),
    true = Micros < 100000,
    {#{password := ~"[REDACTED:secret]"}, ~"[REDACTED:email]"} = Out.

shared_lists_are_bounded(_Config) ->
    Dag = dag(40),
    {Micros, _Out} = timer:tc(fun() -> {r({string_like, Dag}), filter({string, Dag})} end),
    ct:log("~p ms", [Micros div 1000]),
    true = Micros < 500000.

integer_printed_text_is_scanned(_Config) ->
    absent(r("anna@example.se" ++ [ok]), ~"anna"),
    absent(r(appended("anna@example.se", ok)), ~"anna"),
    absent(r("4111111111111111" ++ [ok]), ~"4111111111111111"),
    absent(r("anna" ++ [-1] ++ "@example.se"), ~"example.se"),
    absent(r(appended("anna" ++ [x], "@example.se")), ~"anna"),
    [~"a", ok] = r([~"a", ok]).

format_without_args_is_rendered(_Config) ->
    #{msg := {string, Out}} = filter({"Authorization: Bearer~nopaqueTOKEN123456", []}),
    absent(Out, ~"opaqueTOKEN"),
    #{msg := {"plain~n", []}} = filter({"plain~n", []}).

oversized_report_keeps_metadata(_Config) ->
    ok = logger_redact:install(#{max_elements => 10}),
    Report = #{N => ~"anna@example.se" || N <- lists:seq(1, 20)},
    #{msg := {report, #{logger_redact := Summary}}, meta := #{request_id := ~"r-1"}} =
        filter_report(Report, #{request_id => ~"r-1"}),
    absent(term_to_binary(Summary), ~"anna").

invalid_code_point_charlist_is_scanned(_Config) ->
    absent(r("anna@example.se" ++ [-1]), ~"anna"),
    absent(r([16#D800 | "4111111111111111"]), ~"4111111111111111").

cut_does_not_leave_partial_value(_Config) ->
    Pad = binary:copy(~"x ", 8188),
    Out = r(<<Pad/binary, "anna@example.se tail">>),
    nomatch = binary:match(Out, ~"anna"),
    Card = r(<<(binary:copy(~"x ", 8186))/binary, "4111 1111 1111 1111">>),
    nomatch = binary:match(Card, ~"4111"),
    {_, _} = binary:match(Out, ~"[TRUNCATED bytes=").

improper_lists_keep_the_event(_Config) ->
    Improper = improper(a, b),
    {m, f, 1, []} = r({m, f, Improper, []}),
    #{msg := {report, #{reason := {gen_server, call, [a | _]}}}} =
        filter_report(#{reason => {gen_server, call, Improper}}, #{domain => [otp]}),
    #{msg := {"~p", Args}} = filter({"~p", Improper}),
    true = Args =:= Improper.

floats_are_scanned(_Config) ->
    #{card := <<"[REDACTED:pan]", _/binary>>, ratio := 0.5} =
        r(#{card => 4111111111111111.0, ratio => 0.5}).

filter(Msg) ->
    filter(Msg, #{}).

filter(Msg, Meta) ->
    logger_redact_filter:filter(#{level => error, msg => Msg, meta => Meta}, []).

filter_report(Report) ->
    filter_report(Report, #{}).

filter_report(Report, Meta) ->
    logger_redact_filter:filter(#{level => error, msg => {report, Report}, meta => Meta}, []).

r(Term) ->
    logger_redact:redact(Term).

wide_formats_are_not_rendered(_Config) ->
    {Micros, Out} = timer:tc(fun() ->
        {
            filter({"~50000000~", []}),
            filter({"~*c", [20000000, $x]}),
            filter({"~.*f", [2000000, 1.0]}),
            filter_report(#{event => export, format => ~"~50000000~", args => []})
        }
    end),
    ct:log("~p ms", [Micros div 1000]),
    true = Micros < 100000,
    {
        #{msg := {string, ~"[TRUNCATED]"}},
        #{msg := {string, ~"[TRUNCATED]"}},
        #{msg := {string, ~"[TRUNCATED]"}},
        #{msg := {report, #{format := ~"~50000000~", args := []}}}
    } = Out,
    #{msg := {"~10s|~5.2f", ["ab", 1.0]}} = filter({"~10s|~5.2f", ["ab", 1.0]}).

node_names_are_kept(_Config) ->
    _ = os:cmd("epmd -daemon"),
    Name = list_to_atom("lr_" ++ os:getpid() ++ "@host.example.com"),
    case net_kernel:start(Name, #{name_domain => longnames}) of
        {ok, _Pid} ->
            try
                known_node()
            after
                net_kernel:stop()
            end;
        {error, {already_started, _Pid}} ->
            known_node();
        {error, Reason} ->
            ct:fail({no_distribution, Reason})
    end.

known_node() ->
    true = node() =:= r(node()),
    ~"[REDACTED:email]" = r('app@host.example.com').

only_stack_frames_lose_arguments(_Config) ->
    {user, created, [a, b], [c]} = r({user, created, [a, b], [c]}),
    {m, f, 1, []} = r({m, f, [~"hunter2"], []}),
    {m, f, 1, [{error_info, #{}}]} = r({m, f, [~"hunter2"], [{error_info, #{}}]}).

non_function_report_cb_is_removed(_Config) ->
    #{meta := Meta} = filter_report(#{a => 1}, #{
        report_cb => {"secret", ~"Bearer opaqueTOKEN123456"}
    }),
    false = maps:is_key(report_cb, Meta),
    #{meta := StringMeta} = filter({string, "x"}, #{report_cb => ~"Bearer opaqueTOKEN123456"}),
    false = maps:is_key(report_cb, StringMeta).

dag(0) ->
    [];
dag(N) ->
    Shared = dag(N - 1),
    [Shared | Shared].

-spec appended(list(), dynamic()) -> dynamic().
appended(List, Tail) ->
    List ++ Tail.

to_binary(Chardata) ->
    case unicode:characters_to_binary(Chardata) of
        Binary when is_binary(Binary) -> Binary
    end.

-spec improper(term(), dynamic()) -> dynamic().
improper(Head, Tail) ->
    [Head | Tail].

r_drop(Term) ->
    ok = logger_redact:install(#{actions => #{email => drop}}),
    r(Term).

absent(Binary, Canary) when is_binary(Binary) ->
    nomatch = binary:match(Binary, Canary),
    ok;
absent(Chardata, Canary) ->
    case unicode:characters_to_binary(Chardata) of
        Binary when is_binary(Binary) -> absent(Binary, Canary);
        _Invalid -> absent(iolist_to_binary(Chardata), Canary)
    end.

ranch_line_width_is_rendered(_Config) ->
    Format =
        "Ranch listener ~p had connection process started with ~p:start_link/3 at ~p exit "
        "with reason: ~999999p~n",
    #{msg := {Format, [ref, mod, pid, {badarg, ~"[REDACTED:email]"}]}} =
        filter({Format, [ref, mod, pid, {badarg, ~"anna@example.se"}]}),
    #{msg := {"~999999p~n", [badarg]}} = filter({"~999999p~n", [badarg]}),
    #{msg := {string, ~"[TRUNCATED]"}} = filter({"~999999s", ["a"]}).

frame_location_is_walked(_Config) ->
    {m, f, 1, [{error_info, #{cause := ~"[REDACTED:email]"}}]} =
        r({m, f, [~"hunter2"], [{error_info, #{cause => ~"anna@example.se"}}]}),
    {m, f, 1, [{file, "m.erl"}, {password, ~"[REDACTED:secret]"}]} =
        r({m, f, [a], [{file, "m.erl"}, {password, ~"hunter2"}]}),
    {auth, login, 2, [{column, 1}]} = r({auth, login, [~"anna", ~"hunter2"], [{column, 1}]}).

integer_text_is_cut_or_kept(_Config) ->
    ok = logger_redact:install(#{max_scan_bytes => 12}),
    ~"x [TRUNCATED]" = r("x anna@example.se and more" ++ [x]),
    [16#110000, $a, x] = r([16#110000, $a, x]).
