-module(logger_redact_key_env).
-moduledoc ~"""
Key provider that reads a base64-encoded HMAC key from an OS environment
variable. Generate one with `openssl rand -base64 32`.

```erlang
#{hmac => #{key_provider => {logger_redact_key_env, #{env => "LOG_PSEUDONYM_KEY", key_id => ~"k1"}}}}
```

`key_id` defaults to `k1`. Rotate by deploying a new key with a new ID.
""".
-behaviour(logger_redact_key).

-export([load/1]).

-doc false.
-spec load(#{env := string(), key_id => binary()}) ->
    {ok, binary(), binary()} | {error, not_set | invalid | invalid_key_id}.
load(#{env := Name} = Opts) ->
    case os:getenv(Name) of
        false -> {error, not_set};
        Value -> key(maps:get(key_id, Opts, ~"k1"), decode(Value))
    end.

decode(Value) ->
    case unicode:characters_to_binary(string:trim(Value)) of
        Trimmed when is_binary(Trimmed) -> base64(Trimmed);
        _Invalid -> invalid
    end.

base64(Encoded) ->
    try
        base64:decode(Encoded)
    catch
        error:_ -> invalid
    end.

key(KeyId, _Key) when not is_binary(KeyId) -> {error, invalid_key_id};
key(KeyId, Key) when is_binary(Key) -> {ok, KeyId, Key};
key(_KeyId, _Invalid) -> {error, invalid}.
