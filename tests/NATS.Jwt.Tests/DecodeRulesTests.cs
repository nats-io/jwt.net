// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Text;
using NATS.Jwt.Models;
using NATS.NKeys;
using Xunit;

namespace NATS.Jwt.Tests;

// Rules the decode and encode methods share with the Go library, and what a caller sees when
// a token cannot be checked.
public class DecodeRulesTests
{
    [Theory]
    [InlineData("""["@@KEY@@",{"kind":"user_scope","key":"@@KEY@@","role":"r","template":{}}]""", "duplicate signing key")]
    [InlineData("""[{"kind":"user_scope","key":"@@KEY@@","role":"r","template":{}},"@@KEY@@"]""", "duplicate signing key")]
    [InlineData("""[{"kind":"bogus","key":"@@KEY@@"}]""", "unknown signing key scope")]
    [InlineData("""[{"key":"@@KEY@@","role":"r","template":{}}]""", "unknown signing key scope")]
    public void Account_signing_key_list_is_read_as_in_go(string signingKeys, string error)
    {
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.Ed25519);
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        using var signingKey = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);

        var jwt = AccountToken(op, account.GetPublicKey(), signingKeys.Replace("@@KEY@@", signingKey.GetPublicKey()));

        var exception = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt));
        Assert.Contains(error, exception.Message);
    }

    [Theory]
    [InlineData("""["@@KEY@@","@@KEY@@"]""", 2)]
    [InlineData("""[{"kind":"user_scope","key":"@@KEY@@","role":"a","template":{}},{"kind":"user_scope","key":"@@KEY@@","role":"b","template":{}}]""", 2)]
    [InlineData("""["@@KEY@@"]""", 1)]
    public void Classical_signing_key_repeated_in_one_form_still_reads(string signingKeys, int count)
    {
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.Ed25519);
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        using var signingKey = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);

        var jwt = AccountToken(op, account.GetPublicKey(), signingKeys.Replace("@@KEY@@", signingKey.GetPublicKey()));

        var claims = NatsJwt.DecodeAccountClaims(jwt);
        Assert.Equal(count, claims.Account.SigningKeys.Count);
    }

    [Fact]
    public void Signing_key_listed_plain_and_scoped_does_not_encode()
    {
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.Ed25519);
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        using var signingKey = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);

        var claims = NatsJwt.NewAccountClaims(account.GetPublicKey());
        claims.Account.SigningKeys =
        [
            signingKey.GetPublicKey(),
            new NatsAccountScopedSigningKey { Key = signingKey.GetPublicKey(), Role = "r" },
        ];

        var exception = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(claims, op));
        Assert.Contains("duplicate signing key", exception.Message);

        claims.Account.SigningKeys = [new NatsAccountScopedSigningKey { Key = signingKey.GetPublicKey(), Kind = "bogus" }];
        exception = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(claims, op));
        Assert.Contains("unknown signing key scope", exception.Message);
    }

    [Fact]
    public void Account_subject_is_checked_on_encode_as_on_decode()
    {
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.Ed25519);
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519);

        foreach (var subject in new[] { "foo", user.GetPublicKey() })
        {
            var exception = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(subject), op));
            Assert.Contains("is not a valid account ID", exception.Message);

            // The same subject in a token from elsewhere is refused with the same words.
            var jwt = AccountToken(op, subject, "[]");
            exception = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt));
            Assert.Contains("is not a valid account ID", exception.Message);
        }
    }

    [Fact]
    public void Empty_issuer_public_key_is_not_the_same_as_none()
    {
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        var jwt = NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(account.GetPublicKey()), account);

        // Without a key the token verifies against its own issuer.
        Assert.Equal(account.GetPublicKey(), NatsJwt.DecodeAccountClaims(jwt).Subject);
        Assert.Equal(account.GetPublicKey(), NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { IssuerPublicKey = null }).Subject);

        var exception = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { IssuerPublicKey = string.Empty }));
        Assert.Contains("issuer public key required", exception.Message);

        // An empty key is refused even when a resolver could answer.
        exception = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions
        {
            IssuerPublicKey = string.Empty,
            KeyResolver = _ => account.GetPublicKey(),
        }));
        Assert.Contains("issuer public key required", exception.Message);
    }

    [Fact]
    public void Exception_from_the_key_resolver_reaches_the_caller()
    {
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.Ed25519);
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        var jwt = NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(account.GetPublicKey()), op);

        var timeout = Assert.Throws<TimeoutException>(() => NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions
        {
            KeyResolver = _ => throw new TimeoutException("lookup timed out"),
        }));
        Assert.Equal("lookup timed out", timeout.Message);

        Assert.Throws<OperationCanceledException>(() => NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions
        {
            KeyResolver = _ => throw new OperationCanceledException(),
        }));

        // A resolver that answers still decides the outcome.
        Assert.Equal(account.GetPublicKey(), NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { KeyResolver = _ => op.GetPublicKey() }).Subject);
        Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { KeyResolver = _ => null }));
    }

    [Fact]
    public void Token_that_cannot_be_checked_on_this_platform_is_a_jwt_exception()
    {
        // A post-quantum account that signed its own claims: the token carries its key, so the
        // decode gets as far as importing it without any options from the caller.
        var signing = new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Instance };
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, signing);
        var jwt = NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(account.GetPublicKey()), account);

        var options = new NatsJwtDecodeOptions { MLDsaProvider = new NoMLDsa() };
        var exception = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt, options));
        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
        Assert.Contains("cannot be verified", exception.Message);

        exception = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeClaims<NatsAccountClaims>(jwt, options));
        Assert.IsType<PlatformNotSupportedException>(exception.InnerException);
    }

    [Fact]
    public void Classical_issuer_cannot_sign_for_a_post_quantum_seed_as_subject()
    {
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = BouncyCastleMLDsa.Instance });

        var payload = $$$"""{"jti":"x","iat":1,"iss":"{{{account.GetPublicKey()}}}","sub":"{{{user.GetSeed()}}}","nats":{"type":"user","version":2}}""";
        var jwt = Token(account, payload);

        var exception = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeUserClaims(jwt));
        Assert.Contains("classical issuer cannot sign post-quantum user", exception.Message);
    }

    private static string AccountToken(KeyPair issuer, string subject, string signingKeys) =>
        Token(issuer, $$$"""{"jti":"x","iat":1,"iss":"{{{issuer.GetPublicKey()}}}","sub":"{{{subject}}}","nats":{"signing_keys":{{{signingKeys}}},"type":"account","version":2}}""");

    // A token over the given payload, signed as the library signs: header and payload.
    private static string Token(KeyPair issuer, string payload)
    {
        var header = EncodingUtils.ToBase64UrlEncoded(Encoding.ASCII.GetBytes("""{"typ":"JWT","alg":"ed25519-nkey"}"""));
        var body = EncodingUtils.ToBase64UrlEncoded(Encoding.UTF8.GetBytes(payload));
        var signature = new byte[64];
        issuer.Sign(Encoding.ASCII.GetBytes(header + "." + body), signature);
        return header + "." + body + "." + EncodingUtils.ToBase64UrlEncoded(signature);
    }

    // A platform without ML-DSA, as PlatformMLDsa is where the operating system has none.
    private sealed class NoMLDsa : IMLDsaProvider
    {
        public bool IsSupported => false;

        public IMLDsaKey ImportSeed(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed) =>
            throw new PlatformNotSupportedException("ML-DSA is not supported on this platform.");

        public IMLDsaKey ImportPublicKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey) =>
            throw new PlatformNotSupportedException("ML-DSA is not supported on this platform.");
    }
}
