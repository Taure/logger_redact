-module(logger_redact_sup).
-moduledoc false.
-behaviour(supervisor).

-export([start_link/1, init/1, start_guard/0, stop_guard/0]).

-define(GUARD, logger_redact_guard).

start_link(Guard) ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, Guard).

init(Guard) ->
    {ok, {#{strategy => one_for_one, intensity => 10, period => 10}, [guard() || Guard]}}.

-spec start_guard() -> ok | {error, {guard_not_started, term()}}.
start_guard() ->
    case whereis(?MODULE) of
        undefined -> ok;
        _Pid -> started(supervisor:restart_child(?MODULE, ?GUARD))
    end.

-spec stop_guard() -> ok.
stop_guard() ->
    case whereis(?MODULE) of
        undefined ->
            ok;
        _Pid ->
            stopped(supervisor:terminate_child(?MODULE, ?GUARD))
    end.

started({ok, _Pid}) -> ok;
started({error, running}) -> ok;
started({error, not_found}) -> started(supervisor:start_child(?MODULE, guard()));
started({error, {already_started, _Pid}}) -> ok;
started({error, Reason}) -> {error, {guard_not_started, Reason}}.

stopped(ok) -> ok;
stopped({error, not_found}) -> ok.

guard() ->
    Interval = application:get_env(logger_redact, guard_interval, 1000),
    #{id => ?GUARD, start => {?GUARD, start_link, [Interval]}}.
