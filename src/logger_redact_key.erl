-module(logger_redact_key).
-moduledoc ~"""
Behaviour for HMAC key providers, and the private store for the active key.

Classes whose action is `hmac` are replaced by a keyed pseudonym such as
`[email:k1:9f2c1a04b7e3d6c58a10]`. The key ID prefix shows which rotation
window a pseudonym belongs to. Without a loaded key, `hmac` falls back to
`drop`; values are never hashed without a key.

```erlang
-module(my_vault_key).
-behaviour(logger_redact_key).
-export([load/1]).

load(#{path := Path}) ->
    case my_vault:read(Path) of
        {ok, Key} -> {ok, ~"2026-10", Key};
        {error, _} = Error -> Error
    end.
```

Configure it as `#{hmac => #{key_provider => {my_vault_key, #{path => ...}}}}`.
Keys must be at least 32 bytes and key IDs binaries, or the load fails with
`{error, invalid_key}`. A provider that crashes or returns anything else is
treated as `{error, provider_failed}` or `{error, invalid_return}`, and a
provider that is not `{Module, Map}` as `{error, invalid_provider}`.

The key is held in a closure in `persistent_term`, which keeps it out of
printed terms and crash reports. Code running on the node can still read it.
""".

-export([load/1, pseudonym/3, erase/0]).

-define(PERSISTENT_KEY, {logger_redact, hmac_key}).
-define(MIN_KEY_BYTES, 32).

-doc """
Returns the key and its ID. Keys must be at least 32 bytes and key IDs
binaries. `Opts` is the map from the `{Module, Opts}` provider.
""".
-callback load(Opts :: map()) -> {ok, KeyId :: binary(), Key :: binary()} | {error, term()}.

-doc "Loads a key from a provider and makes it active.".
-spec load(term()) -> ok | {error, term()}.
load({Module, Opts}) when is_atom(Module), is_map(Opts) ->
    try Module:load(Opts) of
        {ok, KeyId, Key} when is_binary(KeyId), is_binary(Key), byte_size(Key) >= ?MIN_KEY_BYTES ->
            persistent_term:put(?PERSISTENT_KEY, {KeyId, fun() -> Key end});
        {ok, _KeyId, _Key} ->
            {error, invalid_key};
        {error, Reason} ->
            {error, Reason};
        _Other ->
            {error, invalid_return}
    catch
        _:_ -> {error, provider_failed}
    end;
load(_Provider) ->
    {error, invalid_provider}.

-doc false.
-spec pseudonym(atom(), iodata(), 1..32) -> {ok, binary()} | error.
pseudonym(Class, Value, Bytes) ->
    case persistent_term:get(?PERSISTENT_KEY, undefined) of
        undefined ->
            error;
        {KeyId, Secret} when is_binary(KeyId), is_function(Secret, 0) ->
            <<Short:Bytes/binary, _/binary>> =
                crypto:mac(hmac, sha256, secret(Secret), [atom_to_binary(Class), 0, Value]),
            {ok, <<KeyId/binary, ":", (binary:encode_hex(Short, lowercase))/binary>>}
    end.

secret(Secret) ->
    case Secret() of
        Key when is_binary(Key) -> Key
    end.

-doc "Removes the active key, so `hmac` falls back to `drop`.".
-spec erase() -> ok.
erase() ->
    _ = persistent_term:erase(?PERSISTENT_KEY),
    ok.
