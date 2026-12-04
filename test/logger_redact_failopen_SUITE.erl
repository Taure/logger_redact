-module(logger_redact_failopen_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("kernel/include/logger.hrl").

-export([
    suite/0,
    all/0,
    init_per_testcase/2,
    end_per_testcase/2,
    crashing_filter/2,
    bad_return_filter/2,
    passthrough_filter/2,
    stock_crashing_filter_is_removed_and_event_passes_raw/1,
    stock_bad_return_is_removed_and_event_passes_raw/1,
    add_primary_filter_prepends/1,
    missing_policy_falls_back_to_defaults/1,
    redactor_survives_invalid_utf8_key/1,
    assert_installed_detects_displacement/1,
    crashing_detector_redacts_value/1,
    foreign_filter_under_our_id_is_not_installed/1,
    crashing_key_provider_installs_with_drop/1,
    bad_return_key_provider_does_not_log_key/1,
    key_provider_error_reason_is_not_logged/1,
    malformed_event_is_stopped/1,
    env_key_provider/1,
    provider_options_must_be_a_map/1,
    failed_event_keeps_only_safe_meta/1,
    valid_messages_pass/1
]).

suite() ->
    [{timetrap, {seconds, 5}}].

all() ->
    [
        stock_crashing_filter_is_removed_and_event_passes_raw,
        stock_bad_return_is_removed_and_event_passes_raw,
        add_primary_filter_prepends,
        missing_policy_falls_back_to_defaults,
        redactor_survives_invalid_utf8_key,
        assert_installed_detects_displacement,
        crashing_detector_redacts_value,
        foreign_filter_under_our_id_is_not_installed,
        crashing_key_provider_installs_with_drop,
        bad_return_key_provider_does_not_log_key,
        key_provider_error_reason_is_not_logged,
        malformed_event_is_stopped,
        env_key_provider,
        provider_options_must_be_a_map,
        failed_event_keeps_only_safe_meta,
        valid_messages_pass
    ].

init_per_testcase(_Case, Config) ->
    #{level := Level} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, debug),
    ok = lr_capture_h:start(),
    [{primary_level, Level} | Config].

end_per_testcase(_Case, Config) ->
    _ = lr_capture_h:stop(),
    _ = logger:remove_primary_filter(crashing),
    _ = logger:remove_primary_filter(bad_return),
    _ = logger:remove_primary_filter(other),
    logger_redact:uninstall(),
    logger:set_primary_config(level, ?config(primary_level, Config)).

crashing_filter(_Event, _Args) ->
    error(boom).

bad_return_filter(_Event, _Args) ->
    not_an_event.

passthrough_filter(_Event, _Args) ->
    ignore.

stock_crashing_filter_is_removed_and_event_passes_raw(_Config) ->
    ok = logger:add_primary_filter(crashing, {fun ?MODULE:crashing_filter/2, []}),
    Canary = ~"canary-crashing-filter",
    ?LOG_ERROR(#{note => Canary}),
    removed_and_leaked(crashing, Canary).

stock_bad_return_is_removed_and_event_passes_raw(_Config) ->
    ok = logger:add_primary_filter(bad_return, {fun ?MODULE:bad_return_filter/2, []}),
    Canary = ~"canary-bad-return",
    ?LOG_ERROR(#{note => Canary}),
    removed_and_leaked(bad_return, Canary).

removed_and_leaked(FilterId, Canary) ->
    Events = lr_capture_h:collect(200),
    #{filters := Filters} = logger:get_primary_config(),
    false = lists:keymember(FilterId, 1, Filters),
    Raw = [E || #{msg := {report, #{note := C}}} = E <- Events, C =:= Canary],
    Debug = [E || #{msg := {report, [{logger, removed_failing_filter} | _]}} = E <- Events],
    ct:log("raw: ~p~ndebug: ~p", [Raw, Debug]),
    [_] = Raw,
    [_] = Debug,
    ok.

add_primary_filter_prepends(_Config) ->
    ok = logger_redact:install(),
    ok = logger:add_primary_filter(other, {fun ?MODULE:passthrough_filter/2, []}),
    #{filters := [{other, _}, {logger_redact, _} | _]} = logger:get_primary_config(),
    ok.

missing_policy_falls_back_to_defaults(_Config) ->
    ok = logger_redact:install(),
    _ = persistent_term:erase({logger_redact, policy}),
    Canary = ~"canary-missing-policy",
    ?LOG_ERROR(#{password => Canary}),
    survived(Canary).

redactor_survives_invalid_utf8_key(_Config) ->
    ok = logger_redact:install(),
    Canary = ~"canary-invalid-utf8",
    ?LOG_ERROR(#{<<255, 254>> => Canary}),
    Events = lr_capture_h:collect(200),
    ok = logger_redact:assert_installed(),
    [] = [E || #{msg := {report, [{logger, removed_failing_filter} | _]}} = E <- Events],
    ct:log("~p", [Events]),
    ok.

survived(Canary) ->
    Events = lr_capture_h:collect(200),
    ok = logger_redact:assert_installed(),
    [] = [E || E <- Events, binary:match(term_to_binary(E), Canary) =/= nomatch],
    [] = [E || #{msg := {report, [{logger, removed_failing_filter} | _]}} = E <- Events],
    ct:log("~p", [Events]),
    ok.

assert_installed_detects_displacement(_Config) ->
    {error, not_installed} = logger_redact:assert_installed(),
    ok = logger_redact:install(),
    ok = logger_redact:assert_installed(),
    ok = logger:add_primary_filter(other, {fun ?MODULE:passthrough_filter/2, []}),
    {error, not_first} = logger_redact:assert_installed(),
    ok = logger_redact:install(),
    ok = logger_redact:assert_installed().

crashing_detector_redacts_value(_Config) ->
    ok = logger_redact:install(#{detectors => [{lr_test_detector, #{mode => crash}}]}),
    Canary = ~"canary-TCK-12345678",
    ?LOG_ERROR(#{note => Canary, other => ~"kept"}),
    Events = lr_capture_h:collect(200),
    ok = logger_redact:assert_installed(),
    [#{msg := {report, #{note := ~"[REDACTED:ticket]", other := ~"kept"}}}] = Events,
    survived(Canary, Events).

foreign_filter_under_our_id_is_not_installed(_Config) ->
    ok = logger:add_primary_filter(logger_redact, {fun ?MODULE:passthrough_filter/2, []}),
    {error, not_installed} = logger_redact:assert_installed(),
    ok = logger_redact:install(),
    ok = logger_redact:assert_installed().

crashing_key_provider_installs_with_drop(_Config) ->
    ok = logger_redact:install(#{hmac => #{key_provider => {lr_test_key, #{crash => true}}}}),
    ok = logger_redact:assert_installed(),
    #{email := ~"[REDACTED:email]"} = logger_redact:redact(#{email => ~"anna@example.se"}).

bad_return_key_provider_does_not_log_key(_Config) ->
    Key = ~"canary-raw-key-0123456789abcdef0123",
    {error, invalid_return} = logger_redact_key:load({lr_test_key, #{bare => Key}}),
    ok = logger_redact:install(#{hmac => #{key_provider => {lr_test_key, #{bare => Key}}}}),
    Events = lr_capture_h:collect(200),
    [_ | _] = [E || #{msg := {report, #{what := logger_redact_key_unavailable}}} = E <- Events],
    survived(Key, Events).

malformed_event_is_stopped(_Config) ->
    stop = apply(logger_redact_filter, filter, [#{level => error}, []]),
    stop = apply(logger_redact_filter, filter, [not_an_event, []]),
    #{msg := {report, #{logger_redact := failed}}} =
        apply(logger_redact_filter, filter, [#{level => error, msg => bogus, meta => #{}}, []]).

key_provider_error_reason_is_not_logged(_Config) ->
    Key = ~"canary-rejected-key-0123456789abcdef",
    ok = logger_redact:install(#{
        hmac => #{key_provider => {lr_test_key, #{fail => {bad_key, Key}}}}
    }),
    Events = lr_capture_h:collect(200),
    [_] = [E || #{msg := {report, #{reason := provider_error}}} = E <- Events],
    survived(Key, Events).

env_key_provider(_Config) ->
    Name = "LOGGER_REDACT_TEST_KEY",
    {error, not_set} = logger_redact_key_env:load(#{env => Name}),
    true = os:putenv(Name, "not base64!"),
    {error, invalid} = logger_redact_key_env:load(#{env => Name}),
    {error, invalid_key_id} = apply(logger_redact_key_env, load, [#{env => Name, key_id => "k1"}]),
    true = os:putenv(Name, binary_to_list(base64:encode(binary:copy(~"k", 32))) ++ "\n"),
    try
        {ok, ~"k1", Key} = logger_redact_key_env:load(#{env => Name}),
        32 = byte_size(Key),
        ok = logger_redact:install(#{
            hmac => #{key_provider => {logger_redact_key_env, #{env => Name}}}
        }),
        #{email := <<"[email:k1:", _/binary>>} = logger_redact:redact(#{email => ~"a@b.se"})
    after
        os:unsetenv(Name)
    end.

provider_options_must_be_a_map(_Config) ->
    Secret = ~"canary-vault-token-0123456789",
    Provider = {lr_test_key, [{token, Secret}]},
    {error, invalid_provider} = logger_redact_key:load(Provider),
    ok = apply(logger_redact, install, [#{hmac => #{key_provider => Provider}}]),
    Events = lr_capture_h:collect(200),
    [_] = [E || #{msg := {report, #{reason := invalid_provider}}} = E <- Events],
    survived(Secret, Events).

failed_event_keeps_only_safe_meta(_Config) ->
    Meta = #{pid => self(), line => 7, request_id => ~"canary-meta-secret"},
    #{msg := {report, #{logger_redact := failed}}, meta := #{} = Safe} =
        apply(logger_redact_filter, filter, [#{level => error, msg => bogus, meta => Meta}, []]),
    [line, pid] = lists:sort(maps:keys(Safe)).

valid_messages_pass(_Config) ->
    ok = logger_redact:install(),
    Pass = fun(Msg) ->
        #{msg := Msg} = logger_redact_filter:filter(#{level => info, msg => Msg, meta => #{}}, [])
    end,
    Pass({report, #{a => 1}}),
    Pass({report, [{a, 1}]}),
    Pass({string, "plain"}),
    Pass({string, ~"plain"}),
    Pass({"plain ~p", [1]}),
    Pass({~"plain ~p", [1]}),
    Pass({'plain ~p', [1]}),
    ok.

survived(Canary, Events) ->
    [] = [E || E <- Events, binary:match(term_to_binary(E), Canary) =/= nomatch],
    ok.
