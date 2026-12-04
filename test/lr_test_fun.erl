-module(lr_test_fun).

-export([only_ok/1, join_report/1, join_report/2, crash_report/1, text_report/1, error_report/2]).

only_ok(ok) ->
    ok.

join_report(#{u := User, d := Domain}) ->
    {"~s@~s", [User, Domain]}.

join_report(#{u := User, d := Domain}, #{single_line := true}) ->
    [User, $@, Domain];
join_report(_Report, _Config) ->
    "multi-line".

crash_report(#{u := User, d := Domain}) ->
    ok = <<User/binary, "@", Domain/binary>>.

text_report(#{u := User, d := Domain}) ->
    <<User/binary, "@", Domain/binary>>.

error_report(#{u := User, d := Domain}, _Config) ->
    error({bad_addr, <<User/binary, "@", Domain/binary>>}).
