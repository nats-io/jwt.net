// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using NATS.Jwt.Models;
using NATS.NKeys;
using Xunit;

namespace NATS.Jwt.Tests;

// Post-quantum JWTs against testvectors/jwt_pq_vectors.json from Go jwt v2.10.0-0.
public class PqVectorTests
{
    private static readonly JsonElement Root = Load();

    public static IEnumerable<object[]> Valid => Cases("valid");

    public static IEnumerable<object[]> Invalid => Cases("invalid");

    // The platform ML-DSA where there is one, and BouncyCastle everywhere.
    public static IEnumerable<string> Providers =>
        PlatformMLDsa.Instance.IsSupported ? ["platform", "bouncycastle"] : ["bouncycastle"];

    public static IMLDsaProvider Provider(string name) => name == "platform" ? PlatformMLDsa.Instance : BouncyCastleMLDsa.Instance;

    [Fact]
    public void Vector_file_uses_the_empty_context()
    {
        Assert.Equal("1", Root.GetProperty("version").GetString());
        Assert.Equal(string.Empty, Root.GetProperty("mldsa_context").GetString());
    }

    [Theory]
    [MemberData(nameof(Valid))]
    public void Go_tokens_verify(string name, string provider)
    {
        var v = Find("valid", name);
        var token = Str(v, "token");
        var type = Str(v, "claim_type");
        var mldsa = Provider(provider);

        var claims = Decode(type, token, new NatsJwtDecodeOptions { IssuerPublicKey = Str(v, "issuer_public_key"), MLDsaProvider = mldsa });

        // Whitespace around a token is ignored, as Go does.
        Decode(type, " \r\n" + token + "\n", new NatsJwtDecodeOptions { IssuerPublicKey = Str(v, "issuer_public_key"), MLDsaProvider = mldsa });
        Assert.Equal(Str(v, "issuer_id"), claims.Issuer);
        Assert.Equal(Str(v, "subject"), claims.Subject);

        if (v.TryGetProperty("subject_public_key", out var subjectPublicKey))
        {
            var publicKey = claims switch
            {
                NatsOperatorClaims o => o.Operator.PublicKey,
                NatsAccountClaims a => a.Account.PublicKey,
                NatsUserClaims u => u.User.PublicKey,
                _ => null,
            };
            Assert.Equal(subjectPublicKey.GetString(), publicKey);
        }

        // The issuer key comes from a resolver as well as from the options directly.
        var resolved = Decode(type, token, new NatsJwtDecodeOptions { KeyResolver = id => id == Str(v, "issuer_id") ? Str(v, "issuer_public_key") : null, MLDsaProvider = mldsa });
        Assert.Equal(claims.Id, resolved.Id);

        // Without a key only a token that carries its issuer key verifies.
        var noKey = new NatsJwtDecodeOptions { MLDsaProvider = mldsa };
        if (v.GetProperty("self_verifying").GetBoolean())
        {
            Assert.Equal(claims.Id, Decode(type, token, noKey).Id);
        }
        else
        {
            var e = Assert.Throws<NatsJwtException>(() => Decode(type, token, noKey));
            Assert.Contains("issuer public key required", e.Message);
        }

        // A resolver that does not know the issuer refuses the token, self-verifying or not.
        var unknown = Assert.Throws<NatsJwtException>(() => Decode(type, token, new NatsJwtDecodeOptions { KeyResolver = _ => null, MLDsaProvider = mldsa }));
        Assert.Contains("unknown issuer", unknown.Message);

        // One changed payload character breaks the signature or the token.
        var parts = token.Split('.');
        var at = parts[1].Length / 2;
        var changed = parts[1].Substring(0, at) + (parts[1][at] == 'A' ? 'B' : 'A') + parts[1].Substring(at + 1);
        Assert.Throws<NatsJwtException>(() => Decode(type, $"{parts[0]}.{changed}.{parts[2]}", new NatsJwtDecodeOptions { IssuerPublicKey = Str(v, "issuer_public_key"), MLDsaProvider = mldsa }));
    }

    [Theory]
    [MemberData(nameof(Invalid))]
    public void Go_invalid_tokens_are_refused(string name, string provider)
    {
        var v = Find("invalid", name);
        var token = Str(v, "token");
        var options = new NatsJwtDecodeOptions { MLDsaProvider = Provider(provider) };
        if (v.TryGetProperty("issuer_key", out var issuerKey))
        {
            options.IssuerPublicKey = issuerKey.GetString();
        }

        if (v.TryGetProperty("allowed_algs", out var allowed))
        {
            options.AllowedAlgorithms = allowed.EnumerateArray().Select(a => a.GetString()!).ToList();
        }

        var e = Assert.Throws<NatsJwtException>(() => Decode(TypeOf(token), token, options));

        // The Go error each vector names, as this library words it.
        var expected = Str(v, "expected_error") switch
        {
            "ErrAlgorithmMismatch" => "token algorithm does not match key",
            "ErrAlgorithmNotAllowed" => "algorithm not allowed",
            "illegal base64" => "base64",
            var other => other,
        };
        Assert.Contains(expected, e.Message, StringComparison.OrdinalIgnoreCase);
    }

    internal static JwtClaimsData Decode(string type, string token, NatsJwtDecodeOptions options) => type switch
    {
        "operator" => NatsJwt.DecodeOperatorClaims(token, options),
        "account" => NatsJwt.DecodeAccountClaims(token, options),
        "user" => NatsJwt.DecodeUserClaims(token, options),
        "activation" => NatsJwt.DecodeActivationClaims(token, options),
        "authorization_request" => NatsJwt.DecodeClaims<NatsAuthorizationRequestClaims>(token, options),
        "authorization_response" => NatsJwt.DecodeClaims<NatsAuthorizationResponseClaims>(token, options),
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, null),
    };

    // The claim type of an invalid vector, read from its payload.
    private static string TypeOf(string token)
    {
        using var payload = JsonDocument.Parse(EncodingUtils.FromBase64UrlEncoded(token.Split('.')[1]));
        return payload.RootElement.GetProperty("nats").GetProperty("type").GetString()!;
    }

    private static string Str(JsonElement v, string property) => v.GetProperty(property).GetString()!;

    private static JsonElement Find(string array, string name) =>
        Root.GetProperty(array).EnumerateArray().Single(v => Str(v, "name") == name);

    private static IEnumerable<object[]> Cases(string array) =>
        (from v in Root.GetProperty(array).EnumerateArray()
         from provider in Providers
         select new object[] { Str(v, "name"), provider }).ToList();

    private static JsonElement Load()
    {
        using var document = JsonDocument.Parse(File.ReadAllText("jwt_pq_vectors.json", Encoding.UTF8));
        return document.RootElement.Clone();
    }
}
