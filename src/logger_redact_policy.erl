-module(logger_redact_policy).
-moduledoc ~"""
Compiles a policy configuration into the form the walker uses, and holds the
active policy in `persistent_term`.

Every key is optional. Omitted keys take the defaults listed in the
[configuration guide](configuration.html). Rule lists, `key_classes`,
`detectors` and `otp_summarise` add to the defaults; `replace` names the
options whose defaults are dropped instead.
""".

-export([compile/1, current/0, store/1, erase/0, normalise_key/1, defaults/0]).

-export_type([config/0, policy/0, action/0, class/0]).

-define(PERSISTENT_KEY, {logger_redact, policy}).

-define(DENY_KEYS, [
    password,
    passwd,
    pwd,
    pass,
    passphrase,
    credential,
    credentials,
    secret,
    client_secret,
    api_key,
    apikey,
    private_key,
    token,
    access_token,
    refresh_token,
    id_token,
    session,
    session_id,
    sid,
    cookie,
    set_cookie,
    authorization,
    proxy_authorization,
    x_api_key,
    x_auth,
    otp,
    cvv,
    cvc,
    pin,
    pin_code,
    dsn
]).
-define(DENY_SUFFIXES, [
    ~"pass",
    ~"pwd",
    ~"passwd",
    ~"pin",
    ~"cookie",
    ~"credential",
    ~"credentials",
    ~"dsn",
    ~"sessionid",
    ~"sessionkey",
    ~"accesskey",
    ~"signingkey",
    ~"bearer",
    ~"jwt",
    ~"cvc",
    ~"cvv",
    ~"cvv2",
    ~"otp",
    ~"otpcode",
    ~"mfacode",
    ~"recoverycode",
    ~"ssn"
]).
-define(DENY_STEMS, [~"passw", ~"secret", ~"token", ~"apikey", ~"privatekey", ~"authoriz"]).
-define(KEY_CLASSES, #{
    email => email,
    e_mail => email,
    email_address => email,
    phone => phone,
    phone_number => phone,
    mobile => phone,
    msisdn => phone,
    ip => ip,
    ip_address => ip,
    remote_ip => ip,
    remote_addr => ip,
    client_ip => ip,
    device_id => device_id,
    push_token => device_id,
    personnummer => national_id,
    samordningsnummer => national_id,
    ssn => national_id,
    national_id => national_id,
    card_number => pan,
    pan => pan,
    iban => iban
}).
-define(ACTIONS, #{
    secret => drop,
    credential => drop,
    national_id => drop,
    pan => drop,
    iban => drop,
    email => hmac,
    phone => hmac,
    ip => hmac,
    device_id => hmac
}).
-define(DETECTORS, [
    logger_redact_detect_email,
    logger_redact_detect_jwt,
    logger_redact_detect_bearer,
    logger_redact_detect_pem,
    logger_redact_detect_url_userinfo,
    logger_redact_detect_api_key,
    logger_redact_detect_pan,
    logger_redact_detect_iban,
    logger_redact_detect_personnummer,
    logger_redact_detect_phone
]).
-define(EXTENDED, [
    deny_keys, deny_stems, deny_suffixes, key_classes, allow_keys, detectors, otp_summarise
]).
-define(OTP_SUMMARISE, [
    state, last_message, message, queue, postponed, messages, dictionary, log, timeouts, mfargs
]).

-doc "A category of sensitive value, such as `email` or `secret`. Its action decides the replacement.".
-type class() :: atom().
-doc "What happens to a value of a class: `drop` replaces it with `[REDACTED:Class]`, `hmac` with a keyed pseudonym, and `keep` leaves it.".
-type action() :: drop | hmac | keep.
-doc "Policy options, all optional. See the [configuration guide](configuration.html).".
-type config() :: #{
    deny_keys => [atom() | binary() | string()],
    deny_stems => [atom() | binary() | string()],
    deny_suffixes => [atom() | binary() | string()],
    key_classes => #{atom() | binary() | string() => class()},
    allow_keys => [atom() | binary() | string()],
    actions => #{class() => action()},
    detectors => [module() | {module(), map()}],
    otp_summarise => [atom()],
    hmac => #{key_provider => {module(), map()}, bytes => pos_integer()},
    match_limit => pos_integer(),
    max_depth => pos_integer(),
    max_elements => pos_integer(),
    max_scan_bytes => pos_integer(),
    max_event_bytes => pos_integer(),
    max_event_terms => pos_integer(),
    replace => [atom()]
}.
-doc "A compiled policy, as returned by `compile/1`. Treat it as opaque.".
-type policy() :: #{
    keys := #{binary() => {class, class()} | allow},
    stems := binary:cp() | none,
    suffixes := binary:cp() | none,
    actions := #{class() => action()},
    detectors := [
        #{module := module(), state := term(), class := class(), keywords := binary:cp() | all}
    ],
    prefilter := binary:cp() | all | none,
    otp_summarise := #{atom() => true},
    hmac_bytes := 4..32,
    max_depth := pos_integer(),
    max_elements := pos_integer(),
    max_scan_bytes := pos_integer(),
    max_event_bytes := pos_integer(),
    max_event_terms := pos_integer(),
    budget := counters:counters_ref() | none,
    otp := boolean()
}.

-doc "The default configuration. Options passed to `compile/1` add to these unless named in `replace`.".
-spec defaults() -> config().
defaults() ->
    #{
        deny_keys => ?DENY_KEYS,
        deny_stems => ?DENY_STEMS,
        deny_suffixes => ?DENY_SUFFIXES,
        key_classes => ?KEY_CLASSES,
        allow_keys => [],
        actions => ?ACTIONS,
        detectors => ?DETECTORS,
        otp_summarise => ?OTP_SUMMARISE,
        hmac => #{bytes => 10},
        match_limit => 100000,
        max_depth => 12,
        max_elements => 2000,
        max_scan_bytes => 16384,
        max_event_bytes => 65536,
        max_event_terms => 20000
    }.

-doc "Compiles a configuration. Raises on invalid input, so call it before installing.".
-spec compile(config()) -> policy().
compile(Config) when is_map(Config) ->
    #{
        deny_keys := DenyKeys,
        deny_stems := DenyStems,
        deny_suffixes := DenySuffixes,
        key_classes := KeyClasses,
        allow_keys := AllowKeys,
        actions := Actions,
        detectors := Detectors,
        otp_summarise := OtpSummarise,
        hmac := Hmac,
        match_limit := MatchLimit
    } = Merged = configured(Config),
    Keys = maps:merge(
        #{N => {class, Class} || N := Class <- key_classes(KeyClasses)},
        #{N => {class, secret} || K <- DenyKeys, N <- [normalise_key(K)], is_binary(N)}
    ),
    Compiled = [detector(D, MatchLimit) || D <- Detectors],
    #{
        keys => maps:merge(
            Keys, #{N => allow || K <- AllowKeys, N <- [normalise_key(K)], is_binary(N)}
        ),
        stems => stems([N || S <- DenyStems, N <- [normalise_key(S)], is_binary(N)]),
        suffixes => stems([
            N
         || S <- DenySuffixes, N <- [normalise_key(S)], is_binary(N), N =/= <<>>
        ]),
        actions => actions(maps:merge(?ACTIONS, Actions)),
        detectors => Compiled,
        prefilter => prefilter(Compiled),
        otp_summarise => maps:from_keys(OtpSummarise, true),
        hmac_bytes => clamp(positive(maps:get(bytes, Hmac, 10))),
        max_depth => positive(maps:get(max_depth, Merged)),
        max_elements => positive(maps:get(max_elements, Merged)),
        max_scan_bytes => positive(maps:get(max_scan_bytes, Merged)),
        max_event_bytes => positive(maps:get(max_event_bytes, Merged)),
        max_event_terms => positive(maps:get(max_event_terms, Merged)),
        budget => none,
        otp => false
    }.

-doc """
The active policy. If none is stored yet, for example because the filter was
configured in `sys.config` and runs before the application starts, the default
policy is compiled and stored.
""".
-spec current() -> policy().
current() ->
    case stored() of
        undefined -> default();
        Policy -> Policy
    end.

%% Replacing a persistent term costs a node-wide scan, so concurrent first
%% events check again after compiling instead of each storing a copy.
default() ->
    Policy = compile(#{}),
    case stored() of
        undefined ->
            store(Policy),
            Policy;
        Stored ->
            Stored
    end.

-spec stored() -> dynamic().
stored() ->
    persistent_term:get(?PERSISTENT_KEY, undefined).

-doc false.
-spec store(policy()) -> ok.
store(Policy) ->
    persistent_term:put(?PERSISTENT_KEY, Policy).

-doc false.
-spec erase() -> ok.
erase() ->
    _ = persistent_term:erase(?PERSISTENT_KEY),
    ok.

-doc """
Lowercases ASCII and drops `_`, `-`, spaces and `.`. Returns `undefined` for
keys that are not text.

```erlang
1> logger_redact_policy:normalise_key('X-Api-Key').
<<"xapikey">>
2> logger_redact_policy:normalise_key("Session ID").
<<"sessionid">>
3> logger_redact_policy:normalise_key(42).
undefined
```
""".
-spec normalise_key(term()) -> binary() | undefined.
normalise_key(Key) when is_atom(Key) ->
    normalise_key(atom_to_binary(Key));
normalise_key(Key) when is_binary(Key) ->
    <<<<(fold(C))>> || <<C>> <= Key, not separator(C)>>;
normalise_key(Key) when is_list(Key) ->
    case io_lib:printable_unicode_list(Key) of
        true -> <<<<(fold(C))/utf8>> || C <- Key, is_integer(C), not separator(C)>>;
        false -> undefined
    end;
normalise_key(_Key) ->
    undefined.

separator(C) -> C =:= $_ orelse C =:= $- orelse C =:= $\s orelse C =:= $..

fold(C) when C >= $A, C =< $Z -> C + 32;
fold(C) -> C.

stems([]) -> none;
stems(Stems) -> binary:compile_pattern(Stems).

%% Configuring one key must not drop the built-in rules, which would weaken
%% redaction without any sign of it.
configured(Config) ->
    Replace = replaced(maps:get(replace, Config, [])),
    Defaults = defaults(),
    maps:merge(
        Defaults,
        #{
            Key => combined(Key, default_of(Key, Defaults), Value, Replace)
         || Key := Value <- maps:remove(replace, Config)
        }
    ).

replaced(Replace) when is_list(Replace) ->
    [option(Key, ?EXTENDED) || Key <- Replace].

default_of(Key, Defaults) ->
    case Defaults of
        #{Key := Default} -> Default;
        #{} -> error({unknown_option, Key})
    end.

option(Key, Options) ->
    case lists:member(Key, Options) of
        true -> Key;
        false -> error({unknown_option, Key})
    end.

combined(Key, Default, Value, Replace) ->
    case lists:member(Key, ?EXTENDED) andalso not lists:member(Key, Replace) of
        true -> extended(Key, Default, Value);
        false -> Value
    end.

extended(key_classes, Default, Value) when is_map(Default), is_map(Value) ->
    maps:merge(key_classes(Default), key_classes(Value));
extended(detectors, Default, Value) when is_list(Default), is_list(Value) ->
    Configured = [detector_module(D) || D <- Value],
    [D || D <- Default, not lists:member(detector_module(D), Configured)] ++ Value;
extended(_Key, Default, Value) when is_list(Default), is_list(Value) ->
    Default ++ Value.

%% Keys are merged after normalising, so `~"ip"` overrides the default `ip`. Two
%% spellings of one key with different classes would otherwise be decided by
%% map order.
key_classes(KeyClasses) ->
    Pairs = [{N, Class} || K := Class <- KeyClasses, N <- [normalise_key(K)], is_binary(N)],
    Merged = maps:from_list(Pairs),
    case lists:usort([N || {N, Class} <- Pairs, map_get(N, Merged) =/= Class]) of
        [] -> Merged;
        Conflicting -> error({conflicting_key_classes, Conflicting})
    end.

detector_module({Module, _Opts}) -> Module;
detector_module(Module) -> Module.

actions(Actions) ->
    #{Class => action(Class, Action) || Class := Action <- Actions}.

action(_Class, Action) when Action =:= drop; Action =:= hmac; Action =:= keep -> Action;
action(Class, Action) -> error({invalid_action, Class, Action}).

detector({Module, Opts}, MatchLimit) when is_atom(Module), is_map(Opts) ->
    State = Module:init(maps:merge(#{match_limit => MatchLimit}, Opts)),
    #{
        module => Module,
        state => State,
        class => Module:class(State),
        keywords => keywords(Module:keywords(State))
    };
detector(Module, MatchLimit) when is_atom(Module) ->
    detector({Module, #{}}, MatchLimit).

keywords(Keywords) ->
    case [K || K <- Keywords, is_binary(K)] of
        [] -> all;
        Binaries -> binary:compile_pattern(Binaries)
    end.

prefilter([]) ->
    none;
prefilter(Detectors) ->
    case [K || #{keywords := K} <- Detectors, K =:= all] of
        [] -> keywords(lists:append([D:keywords(S) || #{module := D, state := S} <- Detectors]));
        _ -> all
    end.

clamp(N) when N < 4 -> 4;
clamp(N) when N > 32 -> 32;
clamp(N) -> N.

positive(N) when is_integer(N), N > 0 -> N.
