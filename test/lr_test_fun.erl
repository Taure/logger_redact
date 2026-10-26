-module(lr_test_fun).

-export([only_ok/1, join_report/1]).

only_ok(ok) ->
    ok.

join_report(#{u := User, d := Domain}) ->
    {"~s@~s", [User, Domain]}.
