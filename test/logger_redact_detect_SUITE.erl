-module(logger_redact_detect_SUITE).

-include_lib("common_test/include/ct.hrl").

-export([
    suite/0,
    all/0,
    end_per_testcase/2,
    init_per_testcase/2,
    email/1,
    jwt/1,
    bearer_keeps_scheme/1,
    pem_block/1,
    pem_truncated/1,
    pgp_private_key/1,
    url_userinfo/1,
    api_keys/1,
    pan_requires_luhn/1,
    iban_requires_mod97/1,
    personnummer_requires_date_and_luhn/1,
    phone_international/1,
    ip_is_opt_in/1,
    clean_text_is_untouched/1,
    overlapping_matches/1,
    oversize_binary_is_truncated/1,
    match_limit_redacts_whole_binary/1,
    detector_error_redacts_whole_binary/1,
    invalid_span_redacts_whole_binary/1,
    international_email/1,
    bearer_any_case/1,
    custom_detector/1,
    charlist_and_format_args/1,
    bearer_after_header_or_long/1,
    match_limit_fails_closed_per_detector/1
]).

suite() ->
    [{timetrap, {seconds, 5}}].

all() ->
    [
        email,
        jwt,
        bearer_keeps_scheme,
        pem_block,
        pem_truncated,
        pgp_private_key,
        url_userinfo,
        api_keys,
        pan_requires_luhn,
        iban_requires_mod97,
        personnummer_requires_date_and_luhn,
        phone_international,
        ip_is_opt_in,
        clean_text_is_untouched,
        overlapping_matches,
        oversize_binary_is_truncated,
        match_limit_redacts_whole_binary,
        detector_error_redacts_whole_binary,
        invalid_span_redacts_whole_binary,
        international_email,
        bearer_any_case,
        custom_detector,
        charlist_and_format_args,
        bearer_after_header_or_long,
        match_limit_fails_closed_per_detector
    ].

end_per_testcase(_Case, _Config) ->
    logger_redact:uninstall().

init_per_testcase(_Case, Config) ->
    ok = logger_redact:install(#{actions => #{email => drop, phone => drop, ip => drop}}),
    Config.

email(_Config) ->
    ~"to [REDACTED:email] and [REDACTED:email]." = r(~"to anna.b+tag@example.se and x@y.co."),
    ~"user@localhost" = r(~"user@localhost").

jwt(_Config) ->
    ~"t=[REDACTED:credential];" = r(~"t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2ln;").

bearer_keeps_scheme(_Config) ->
    ~"Authorization: Bearer [REDACTED:credential]" = r(~"Authorization: Bearer abc.def-123_456"),
    ~"basic [REDACTED:credential]" = r(~"basic dXNlcjpwYXNzd29yZA=="),
    ~"bearer short" = r(~"bearer short"),
    ~"basic configuration loaded" = r(~"basic configuration loaded"),
    ~"Basic Configuration loaded" = r(~"Basic Configuration loaded"),
    ~"bearer [REDACTED:credential]" = r(~"bearer opaqueTOKENabcdef").

pem_block(_Config) ->
    Pem = ~"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----",
    ~"key [REDACTED:secret] done" = r(<<"key ", Pem/binary, " done">>),
    Cert = ~"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
    true = Cert =:= r(Cert).

pem_truncated(_Config) ->
    ~"x [REDACTED:secret]" = r(~"x -----BEGIN EC PRIVATE KEY-----\nMHcCAQEE").

pgp_private_key(_Config) ->
    Pgp = ~"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF\n-----END PGP PRIVATE KEY BLOCK-----",
    ~"k [REDACTED:secret] end" = r(<<"k ", Pgp/binary, " end">>),
    Public = ~"-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBF\n-----END PGP PUBLIC KEY BLOCK-----",
    true = Public =:= r(Public).

url_userinfo(_Config) ->
    ~"postgres://[REDACTED:secret]@db:5432/app" = r(~"postgres://app:hunter2@db:5432/app"),
    ~"https://example.se/a:b@c" = r(~"https://example.se/a:b@c"),
    ~"postgres://[REDACTED:secret]@db" = r(~"postgres://app:pa/ss@db"),
    ~"postgres://[REDACTED:secret]@db/app" = r(~"postgres://app:p@ss/w0rd@db/app"),
    Long = <<(binary:copy(~"a", 20000))/binary, "://">>,
    {Micros, _} = timer:tc(fun() -> r(Long) end),
    true = Micros < 50000.

api_keys(_Config) ->
    Keys = [
        ~"AKIAIOSFODNN7EXAMPLE",
        <<"ghp_", (binary:copy(~"a", 36))/binary>>,
        <<"github_pat_", (binary:copy(~"B", 30))/binary>>,
        <<"sk_live_", (binary:copy(~"9", 24))/binary>>,
        ~"xoxb-1234567890-abcdef"
    ],
    [~"k=[REDACTED:secret]" = r(<<"k=", K/binary>>) || K <- Keys],
    ~"AKIA short" = r(~"AKIA short").

pan_requires_luhn(_Config) ->
    ~"[REDACTED:pan]" = r(~"4111111111111111"),
    ~"[REDACTED:pan] ok" = r(~"5555-5555-5555-4444 ok"),
    ~"4111111111111112" = r(~"4111111111111112"),
    ~"[REDACTED:pan]" = r(~"4222222222222"),
    ~"order 1234567890123" = r(~"order 1234567890123").

iban_requires_mod97(_Config) ->
    ~"[REDACTED:iban]" = r(~"SE45 5000 0000 0583 9825 7466"),
    ~"[REDACTED:iban]" = r(~"GB82WEST12345698765432"),
    ~"SE45 5000 0000 0583 9825 7467" = r(~"SE45 5000 0000 0583 9825 7467"),
    ~"[REDACTED:iban]" = r(~"NO93 8601 1117 947"),
    ~"AA21 1234 5678 90" = r(~"AA21 1234 5678 90").

%% Valid numbers are from Skatteverket's published test personnummer and
%% samordningsnummer. The rejected ones have dates no person can have.
personnummer_requires_date_and_luhn(_Config) ->
    Valid = [
        ~"20181231-2385",
        ~"181231-2385",
        ~"201812312385",
        ~"230101-2395",
        ~"20230101-2395",
        ~"901231+9803",
        ~"160161-2383",
        ~"19160391-2385"
    ],
    [~"[REDACTED:national_id]" = r(V) || V <- Valid],
    Invalid = [
        ~"900031-9807",
        ~"901331-9802",
        ~"901200-9800",
        ~"901232-9802",
        ~"901260-9807",
        ~"901292-9809",
        ~"181231-2386"
    ],
    [I = r(I) || I <- Invalid].

phone_international(_Config) ->
    ~"call [REDACTED:phone] now" = r(~"call +46 70 123 45 67 now"),
    ~"[REDACTED:phone]" = r(~"+4670-1234567"),
    ~"070-123 45 67" = r(~"070-123 45 67"),
    ~"1+1=2" = r(~"1+1=2").

ip_is_opt_in(_Config) ->
    ~"from 10.1.2.3" = r(~"from 10.1.2.3"),
    ok = logger_redact:install(#{
        detectors => [logger_redact_detect_ip], actions => #{ip => drop}
    }),
    ~"from [REDACTED:ip] and [REDACTED:ip]" = r(~"from 10.1.2.3 and 2001:db8::1"),
    ~"[REDACTED:ip] [REDACTED:ip]" = r(~"fe80::1 2001:db8:0:0:0:0:0:1"),
    ~"v1.2.3 999.1.1.1 at 12:30:45 Mod::fun" = r(~"v1.2.3 999.1.1.1 at 12:30:45 Mod::fun").

clean_text_is_untouched(_Config) ->
    Texts = [
        ~"match 0192c3a4-5b6c-7d8e-9f01-23456789abcd ended at 1729850000123",
        ~"tick 42 took 1.25 ms on node asobi@host",
        ~"version 29.1.2 build 20261025"
    ],
    [] = [T || T <- Texts, r(T) =/= T],
    ok.

overlapping_matches(_Config) ->
    ~"redis://[REDACTED:secret]@cache" = r(~"redis://admin:pw@example.se@cache").

oversize_binary_is_truncated(_Config) ->
    ok = logger_redact:install(#{max_scan_bytes => 32}),
    Text = <<"a@b.se ", (binary:copy(~"x", 100))/binary, " tail@example.se">>,
    Out = r(Text),
    nomatch = binary:match(Out, ~"@"),
    {_, _} = binary:match(Out, ~"[TRUNCATED bytes="),
    Utf8 = binary:copy(~"ö", 40),
    <<_/binary>> = unicode:characters_to_binary(r(Utf8)).

match_limit_redacts_whole_binary(_Config) ->
    ok = logger_redact:install(#{match_limit => 1}),
    ~"[REDACTED:email]" = r(~"contact anna@example.se").

detector_error_redacts_whole_binary(_Config) ->
    ok = logger_redact:install(#{detectors => [{lr_test_detector, #{mode => error}}]}),
    ~"[REDACTED:ticket]" = r(~"see TCK-12345678"),
    ~"no anchor" = r(~"no anchor").

invalid_span_redacts_whole_binary(_Config) ->
    ok = logger_redact:install(#{detectors => [{lr_test_detector, #{mode => bad_span}}]}),
    ~"[REDACTED:ticket]" = r(~"TCK-12345678 customer ticket").

international_email(_Config) ->
    [~"[REDACTED:email]" = r(E) || E <- [~"andré@example.com", ~"anna@exämple.se", ~"a@b.рф"]],
    ~"hej [REDACTED:email]" = r(~"hej björn@example.se").

bearer_any_case(_Config) ->
    ~"bEaReR [REDACTED:credential]" = r(~"bEaReR opaqueTOKEN123456").

custom_detector(_Config) ->
    ok = logger_redact:install(#{detectors => [{lr_test_detector, #{}}]}),
    ~"see [REDACTED:ticket] ok" = r(~"see TCK-12345678 ok").

charlist_and_format_args(_Config) ->
    ~"[REDACTED:email]" = r("anna@example.se"),
    "plain" = r("plain"),
    [~"[REDACTED:email]", 42, ~"x"] = r([~"anna@example.se", 42, ~"x"]).

r(Term) ->
    logger_redact:redact(Term).

bearer_after_header_or_long(_Config) ->
    ~"Authorization: Bearer [REDACTED:credential]" =
        r(~"Authorization: Bearer correcthorsebatterystaple"),
    ~"authorization: basic [REDACTED:credential]" = r(~"authorization: basic secretsecret"),
    ~"proxy-authorization=\"Bearer [REDACTED:credential]\"" =
        r(~"proxy-authorization=\"Bearer abc\""),
    ~"Bearer [REDACTED:credential]" = r(~"Bearer my_static_service_secret"),
    ~"Bearer kxqzvmrtplwnhsjd" = r(~"Bearer kxqzvmrtplwnhsjd"),
    ~"the bearer tokens expired" = r(~"the bearer tokens expired").

match_limit_fails_closed_per_detector(_Config) ->
    Cases = [
        {logger_redact_detect_personnummer, ~"pnr 181231-2385", ~"[REDACTED:national_id]"},
        {logger_redact_detect_pan, ~"card 4111111111111111", ~"[REDACTED:pan]"},
        {logger_redact_detect_iban, ~"iban NO9386011117947", ~"[REDACTED:iban]"}
    ],
    [
        begin
            ok = logger_redact:install(#{
                match_limit => 1, detectors => [Detector], replace => [detectors]
            }),
            Out = r(In)
        end
     || {Detector, In, Out} <- Cases
    ],
    ok.
