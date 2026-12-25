// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using NATS.Jwt.Models;
using NATS.NKeys;
using Xunit;

namespace NATS.Jwt.Tests;

// JWTs signed with ML-DSA keys: an ID as issuer and subject, the key in public_key.
public class PqJwtTests
{
    public static IEnumerable<object[]> Cases =>
        (from provider in PqVectorTests.Providers
         from algorithm in new[] { NKeysAlgorithm.MLDsa44, NKeysAlgorithm.MLDsa65, NKeysAlgorithm.MLDsa87 }
         select new object[] { provider, algorithm }).ToList();

    public static IEnumerable<object[]> Providers => PqVectorTests.Providers.Select(p => new object[] { p }).ToList();

    [Theory]
    [MemberData(nameof(Cases))]
    public void Operator_account_user_chain(string provider, NKeysAlgorithm algorithm)
    {
        var mldsa = PqVectorTests.Provider(provider);
        var options = new NatsJwtDecodeOptions { MLDsaProvider = mldsa };

        // The operator signs its own claims, so its token carries the key that verifies it.
        using var okp = KeyPair.CreatePair(PrefixByte.Operator, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        using var oskp = KeyPair.CreatePair(PrefixByte.Operator, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        var oc = NatsJwt.NewOperatorClaims(okp.GetPublicKey());
        Assert.Equal(okp.GetId(), oc.Subject);
        Assert.Equal(okp.GetId(), oc.Issuer);
        Assert.Equal(okp.GetPublicKey(), oc.Operator.PublicKey);
        oc.Operator.SigningKeys = [oskp.GetPublicKey()];
        var operatorJwt = NatsJwt.EncodeOperatorClaims(oc, okp);
        Assert.Equal(HeaderAlgorithm(algorithm), Header(operatorJwt));

        var operatorClaims = NatsJwt.DecodeOperatorClaims(operatorJwt, options);
        Assert.Equal(okp.GetId(), operatorClaims.Issuer);
        Assert.Equal(okp.GetId(), operatorClaims.Subject);
        Assert.Equal(okp.GetPublicKey(), operatorClaims.Operator.PublicKey);
        Assert.Equal(okp.GetPublicKey(), operatorClaims.ResolveKey(okp.GetId()));
        Assert.Equal(oskp.GetPublicKey(), operatorClaims.ResolveKey(oskp.GetId()));
        Assert.Null(operatorClaims.ResolveKey(okp.GetPublicKey()));

        // The account is signed by an operator signing key: the issuer is an ID, and the key
        // comes from the operator claims.
        using var akp = KeyPair.CreatePair(PrefixByte.Account, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        using var askp = KeyPair.CreatePair(PrefixByte.Account, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        var ac = NatsJwt.NewAccountClaims(akp.GetPublicKey());
        ac.Account.SigningKeys = [askp.GetPublicKey()];
        var accountJwt = NatsJwt.EncodeAccountClaims(ac, oskp);

        var noKey = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(accountJwt, options));
        Assert.Contains("issuer public key required", noKey.Message);
        Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(accountJwt));

        var accountClaims = NatsJwt.DecodeAccountClaims(accountJwt, new NatsJwtDecodeOptions { KeyResolver = operatorClaims.ResolveKey, MLDsaProvider = mldsa });
        Assert.Equal(oskp.GetId(), accountClaims.Issuer);
        Assert.Equal(akp.GetId(), accountClaims.Subject);
        Assert.Equal(akp.GetPublicKey(), accountClaims.Account.PublicKey);

        // A key that is not the issuer's is refused before any signature check.
        var wrongKey = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(accountJwt, new NatsJwtDecodeOptions { IssuerPublicKey = okp.GetPublicKey(), MLDsaProvider = mldsa }));
        Assert.Contains("does not match issuer ID", wrongKey.Message);

        // The user is signed by an account signing key.
        using var ukp = KeyPair.CreatePair(PrefixByte.User, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        var uc = NatsJwt.NewUserClaims(ukp.GetPublicKey());
        uc.User.IssuerAccount = akp.GetPublicKey();
        var userJwt = NatsJwt.EncodeUserClaims(uc, askp);

        var userClaims = NatsJwt.DecodeUserClaims(userJwt, new NatsJwtDecodeOptions { KeyResolver = accountClaims.ResolveKey, MLDsaProvider = mldsa });
        Assert.Equal(askp.GetId(), userClaims.Issuer);
        Assert.Equal(ukp.GetId(), userClaims.Subject);
        Assert.Equal(ukp.GetPublicKey(), userClaims.User.PublicKey);
        Assert.Equal(akp.GetId(), userClaims.User.IssuerAccount);

        // The credentials file takes the post-quantum token and seed as it takes classical ones.
        var creds = NatsJwt.FormatUserConfig(userJwt, ukp.GetSeed());
        Assert.Contains("-----BEGIN USER NKEY SEED-----", creds);
        Assert.Contains(ukp.GetSeed(), creds);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Account_signing_its_own_claims_verifies_from_the_token(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var akp = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var jwt = NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(akp.GetPublicKey()), akp);

        var claims = NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { MLDsaProvider = mldsa });
        Assert.Equal(akp.GetId(), claims.Issuer);
        Assert.Equal(akp.GetPublicKey(), claims.ResolveKey(akp.GetId()));
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Classical_and_post_quantum_keys_mix_one_way(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var pqAccount = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var pqUser = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var account = KeyPair.CreatePair(PrefixByte.Account);
        using var user = KeyPair.CreatePair(PrefixByte.User);
        using var op = KeyPair.CreatePair(PrefixByte.Operator);

        // A post-quantum account may sign for an Ed25519 user.
        var jwt = NatsJwt.EncodeUserClaims(NatsJwt.NewUserClaims(user.GetPublicKey()), pqAccount);
        var claims = NatsJwt.DecodeUserClaims(jwt, new NatsJwtDecodeOptions { IssuerPublicKey = pqAccount.GetPublicKey(), MLDsaProvider = mldsa });
        Assert.Equal(user.GetPublicKey(), claims.Subject);
        Assert.Null(claims.User.PublicKey);

        // An Ed25519 key may not sign for a post-quantum subject, nor an account with post-quantum signing keys.
        var e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeUserClaims(NatsJwt.NewUserClaims(pqUser.GetPublicKey()), account));
        Assert.Contains("classical issuer cannot sign post-quantum user", e.Message);
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(pqAccount.GetPublicKey()), op));
        Assert.Contains("classical issuer cannot sign post-quantum account", e.Message);
        var withPqSigningKey = NatsJwt.NewAccountClaims(account.GetPublicKey());
        withPqSigningKey.Account.SigningKeys = [pqAccount.GetPublicKey()];
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(withPqSigningKey, op));
        Assert.Contains("post-quantum signing keys", e.Message);
        var operatorWithPqSigningKey = NatsJwt.NewOperatorClaims(op.GetPublicKey());
        using var pqOperator = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        operatorWithPqSigningKey.Operator.SigningKeys = [pqOperator.GetPublicKey()];
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeOperatorClaims(operatorWithPqSigningKey, op));
        Assert.Contains("classical operator cannot have post-quantum signing keys", e.Message);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Subject_and_public_key_are_held_together(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var other = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });

        // An ID alone does not say what the key is.
        var e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeUserClaims(new NatsUserClaims { Subject = user.GetId() }, account));
        Assert.Contains("post-quantum subject requires public_key", e.Message);

        // The full key as the subject is put in canonical form on encode.
        var jwt = NatsJwt.EncodeUserClaims(new NatsUserClaims { Subject = user.GetPublicKey() }, account);
        var claims = NatsJwt.DecodeUserClaims(jwt, new NatsJwtDecodeOptions { IssuerPublicKey = account.GetPublicKey(), MLDsaProvider = mldsa });
        Assert.Equal(user.GetId(), claims.Subject);
        Assert.Equal(user.GetPublicKey(), claims.User.PublicKey);

        // A public key of another key, or a user key where an account is expected.
        var mismatch = new NatsUserClaims { Subject = user.GetId(), User = { PublicKey = other.GetPublicKey() } };
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeUserClaims(mismatch, account));
        Assert.Contains("public_key does not match subject ID", e.Message);
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(user.GetPublicKey()), account));
        Assert.Contains("is not a valid account ID", e.Message);

        // The account key itself is not also a signing key.
        var principalAsSigningKey = NatsJwt.NewAccountClaims(account.GetPublicKey());
        principalAsSigningKey.Account.SigningKeys = [account.GetPublicKey()];
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(principalAsSigningKey, account));
        Assert.Contains("cannot also be listed in signing_keys", e.Message);

        // A post-quantum signing key is listed once, plain or scoped.
        using var signing = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var listedTwice = NatsJwt.NewAccountClaims(account.GetPublicKey());
        listedTwice.Account.SigningKeys = [signing.GetPublicKey(), new NatsAccountScopedSigningKey { Key = signing.GetPublicKey() }];
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(listedTwice, account));
        Assert.Contains("duplicate signing key", e.Message);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void References_to_other_keys_become_ids(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var exporter = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa65, new NKeysOptions { MLDsaProvider = mldsa });
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var server = KeyPair.CreatePair(PrefixByte.Server, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var options = new NatsJwtDecodeOptions { MLDsaProvider = mldsa };

        var oc = NatsJwt.NewOperatorClaims(op.GetPublicKey());
        oc.Operator.SystemAccount = account.GetPublicKey();
        var decodedOperator = NatsJwt.DecodeOperatorClaims(NatsJwt.EncodeOperatorClaims(oc, op), options);
        Assert.Equal(account.GetId(), decodedOperator.Operator.SystemAccount);

        var ac = NatsJwt.NewAccountClaims(account.GetPublicKey());
        ac.Account.Imports = [new NatsImport { Name = "i", Subject = "a.>", Account = exporter.GetPublicKey(), Type = NatsExportType.Stream }];
        ac.Account.Authorization = new NatsExternalAuthorization { AuthUsers = [user.GetPublicKey()], AllowedAccounts = [NatsJwt.AnyAccount, exporter.GetPublicKey()] };
        var decodedAccount = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(ac, account), options);
        Assert.Equal(exporter.GetId(), decodedAccount.Account.Imports![0].Account);
        Assert.Equal([user.GetId()], decodedAccount.Account.Authorization.AuthUsers);
        Assert.Equal([NatsJwt.AnyAccount, exporter.GetId()], decodedAccount.Account.Authorization.AllowedAccounts);

        var withKey = new NatsJwtDecodeOptions { IssuerPublicKey = account.GetPublicKey(), MLDsaProvider = mldsa };
        var activation = NatsJwt.NewActivationClaims(exporter.GetPublicKey());
        Assert.Equal(exporter.GetId(), activation.Subject);
        activation.Activation.ImportSubject = "a.>";
        activation.Activation.ImportType = NatsExportType.Stream;
        activation.Activation.IssuerAccount = account.GetPublicKey();
        var decodedActivation = NatsJwt.DecodeActivationClaims(NatsJwt.EncodeActivationClaims(activation, account), withKey);
        Assert.Equal(exporter.GetId(), decodedActivation.Subject);
        Assert.Equal(account.GetId(), decodedActivation.Activation.IssuerAccount);

        var response = NatsJwt.NewAuthorizationResponseClaims(user.GetPublicKey());
        Assert.Equal(user.GetId(), response.Subject);
        response.Audience = server.GetPublicKey();
        response.AuthorizationResponse.Jwt = "a.b.c";
        var decodedResponse = NatsJwt.DecodeClaims<NatsAuthorizationResponseClaims>(NatsJwt.EncodeAuthorizationResponseClaims(response, account), withKey);
        Assert.Equal(user.GetId(), decodedResponse.Subject);
        Assert.Equal(server.GetId(), decodedResponse.Audience);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Authorization_request_carries_the_server_key(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var server = KeyPair.CreatePair(PrefixByte.Server, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });

        var request = NatsJwt.NewAuthorizationRequestClaims(user.GetPublicKey());
        request.AuthorizationRequest.UserNKey = user.GetPublicKey();
        request.AuthorizationRequest.NatsServer = new NatsServerId { Name = "s" };
        var jwt = NatsJwt.EncodeAuthorizationRequestClaims(request, server);

        var claims = NatsJwt.DecodeClaims<NatsAuthorizationRequestClaims>(jwt, new NatsJwtDecodeOptions { MLDsaProvider = mldsa });
        Assert.Equal(server.GetId(), claims.Issuer);
        Assert.Equal(user.GetId(), claims.Subject);
        Assert.Equal(server.GetId(), claims.AuthorizationRequest.NatsServer.Id);
        Assert.Equal(server.GetPublicKey(), claims.AuthorizationRequest.NatsServer.PublicKey);

        // A server ID that is not the signing server is refused.
        using var otherServer = KeyPair.CreatePair(PrefixByte.Server, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        request.AuthorizationRequest.NatsServer = new NatsServerId { Id = otherServer.GetId() };
        var e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAuthorizationRequestClaims(request, server));
        Assert.Contains("does not match signing server ID", e.Message);

        // An Ed25519 server has no separate public key to carry.
        using var classical = KeyPair.CreatePair(PrefixByte.Server);
        request.AuthorizationRequest.NatsServer = new NatsServerId { Id = classical.GetPublicKey(), PublicKey = classical.GetPublicKey() };
        var classicalClaims = NatsJwt.DecodeClaims<NatsAuthorizationRequestClaims>(NatsJwt.EncodeAuthorizationRequestClaims(request, classical));
        Assert.Null(classicalClaims.AuthorizationRequest.NatsServer.PublicKey);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Allowed_algorithms_limit_what_verifies(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var jwt = NatsJwt.EncodeOperatorClaims(NatsJwt.NewOperatorClaims(op.GetPublicKey()), op);
        using var classical = KeyPair.CreatePair(PrefixByte.Operator);
        var classicalJwt = NatsJwt.EncodeOperatorClaims(NatsJwt.NewOperatorClaims(classical.GetPublicKey()), classical);

        NatsJwtDecodeOptions Only(params string[] algorithms) => new() { AllowedAlgorithms = algorithms, MLDsaProvider = mldsa };

        Assert.NotNull(NatsJwt.DecodeOperatorClaims(jwt, Only(NatsJwt.AlgorithmMLDsa44, NatsJwt.AlgorithmMLDsa87)));
        Assert.NotNull(NatsJwt.DecodeOperatorClaims(classicalJwt, Only(NatsJwt.AlgorithmNkey)));
        Assert.Contains("Algorithm not allowed", Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeOperatorClaims(jwt, Only(NatsJwt.AlgorithmNkey))).Message);
        Assert.Contains("Algorithm not allowed", Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeOperatorClaims(classicalJwt, Only(NatsJwt.AlgorithmMLDsa44))).Message);
        Assert.Contains("unsupported algorithm", Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeOperatorClaims(jwt, Only("ml-dsa-44"))).Message);
        Assert.Contains("Algorithm not allowed", Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeOperatorClaims(jwt, Only())).Message);
    }

    // A post-quantum key ID that is one byte short is not a valid ID, but its header still says
    // post-quantum. A token from an Ed25519 issuer that names one is refused like any other
    // post-quantum key under a classical issuer, as the Go library refuses it.
    [Theory]
    [MemberData(nameof(Providers))]
    public void Classical_issuer_cannot_name_a_short_post_quantum_id(string provider)
    {
        var options = new NKeysOptions { MLDsaProvider = PqVectorTests.Provider(provider) };
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.Ed25519);
        using var otherOp = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.Ed25519);
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        using var otherAccount = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.Ed25519);
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.Ed25519);
        using var pqOp = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, options);
        using var pqAccount = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, options);
        using var pqUser = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, options);

        var shortUser = OneByteShort(pqUser.GetId());
        var shortAccount = OneByteShort(pqAccount.GetId());
        var shortOp = OneByteShort(pqOp.GetId());
        Assert.False(KeyPair.IsValidId(PrefixByte.User, shortUser.AsSpan()));
        Assert.False(KeyPair.TryGetKeyInfo(shortUser.AsSpan(), out _, out _));
        Assert.True(KeyPair.TryGetKeyHeader(shortUser.AsSpan(), out var role, out var algorithm));
        Assert.Equal(PrefixByte.User, role);
        Assert.Equal(NKeysAlgorithm.MLDsa44, algorithm);

        // A user whose subject is the short ID, issued by an Ed25519 account.
        var userJwt = NatsJwt.EncodeUserClaims(NatsJwt.NewUserClaims(user.GetPublicKey()), account);
        Assert.NotNull(NatsJwt.DecodeUserClaims(Resign(userJwt, account, user.GetPublicKey(), user.GetPublicKey())));
        var e = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeUserClaims(Resign(userJwt, account, user.GetPublicKey(), shortUser)));
        Assert.Contains("classical issuer cannot sign post-quantum user", e.Message);

        // An account with the short ID among its signing keys, issued by an Ed25519 operator.
        var ac = NatsJwt.NewAccountClaims(account.GetPublicKey());
        ac.Account.SigningKeys = [otherAccount.GetPublicKey()];
        var accountJwt = NatsJwt.EncodeAccountClaims(ac, op);
        Assert.NotNull(NatsJwt.DecodeAccountClaims(Resign(accountJwt, op, otherAccount.GetPublicKey(), otherAccount.GetPublicKey())));
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(Resign(accountJwt, op, otherAccount.GetPublicKey(), shortAccount)));
        Assert.Contains("post-quantum signing keys", e.Message);

        // A self-signed Ed25519 operator with the short ID among its signing keys.
        var oc = NatsJwt.NewOperatorClaims(op.GetPublicKey());
        oc.Operator.SigningKeys = [otherOp.GetPublicKey()];
        var operatorJwt = NatsJwt.EncodeOperatorClaims(oc, op);
        Assert.NotNull(NatsJwt.DecodeOperatorClaims(Resign(operatorJwt, op, otherOp.GetPublicKey(), otherOp.GetPublicKey())));
        e = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeOperatorClaims(Resign(operatorJwt, op, otherOp.GetPublicKey(), shortOp)));
        Assert.Contains("post-quantum signing keys", e.Message);

        // The same three are refused when the claims are encoded.
        Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeUserClaims(NatsJwt.NewUserClaims(shortUser), account));
        ac.Account.SigningKeys = [shortAccount];
        Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(ac, op));
        oc.Operator.SigningKeys = [shortOp];
        Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeOperatorClaims(oc, op));
    }

    [Fact]
    public void Ed25519_tokens_are_unchanged()
    {
        using var op = KeyPair.CreatePair(PrefixByte.Operator);
        using var account = KeyPair.CreatePair(PrefixByte.Account);
        var ac = NatsJwt.NewAccountClaims(account.GetPublicKey());
        var jwt = NatsJwt.EncodeAccountClaims(ac, op);

        Assert.Equal(NatsJwt.AlgorithmNkey, Header(jwt));
        var claims = NatsJwt.DecodeAccountClaims(jwt);
        Assert.Equal(op.GetPublicKey(), claims.Issuer);
        Assert.Equal(account.GetPublicKey(), claims.Subject);
        Assert.Null(claims.Account.PublicKey);
        Assert.False(claims.Account.StrictSigningKeyUsage);
        Assert.Equal(account.GetPublicKey(), claims.ResolveKey(account.GetPublicKey()));

        // The key options apply to Ed25519 tokens as well.
        Assert.NotNull(NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { IssuerPublicKey = op.GetPublicKey() }));
        Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { IssuerPublicKey = account.GetPublicKey() }));
        Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(jwt, new NatsJwtDecodeOptions { KeyResolver = _ => null }));
    }

    private static string HeaderAlgorithm(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa44 => NatsJwt.AlgorithmMLDsa44,
        NKeysAlgorithm.MLDsa65 => NatsJwt.AlgorithmMLDsa65,
        NKeysAlgorithm.MLDsa87 => NatsJwt.AlgorithmMLDsa87,
        _ => NatsJwt.AlgorithmNkey,
    };

    // The same ID with the last byte of its digest removed and the CRC16 computed again.
    private static string OneByteShort(string id)
    {
        var raw = new byte[Base32.GetDataLength(id.AsSpan())];
        var length = Base32.FromBase32(id.AsSpan(), raw);
        var cut = new byte[length - 1];
        Array.Copy(raw, cut, length - 3);

        var crc = 0;
        for (var i = 0; i < length - 3; i++)
        {
            crc ^= cut[i] << 8;
            for (var bit = 0; bit < 8; bit++)
                crc = (crc & 0x8000) != 0 ? ((crc << 1) ^ 0x1021) & 0xFFFF : (crc << 1) & 0xFFFF;
        }

        cut[length - 3] = (byte)crc;
        cut[length - 2] = (byte)(crc >> 8);
        var chars = new char[Base32.GetEncodedLength(cut)];
        return new string(chars, 0, Base32.ToBase32(cut, chars));
    }

    // The token with one string of its claims replaced, signed again by the Ed25519 issuer.
    private static string Resign(string jwt, KeyPair issuer, string from, string to)
    {
        var parts = jwt.Split('.');
        var claims = System.Text.Encoding.UTF8.GetString(EncodingUtils.FromBase64UrlEncoded(parts[1]));
        Assert.Contains(from, claims);
        var body = parts[0] + "." + EncodingUtils.ToBase64UrlEncoded(System.Text.Encoding.UTF8.GetBytes(claims.Replace(from, to)));
        var signature = new byte[64];
        issuer.Sign(System.Text.Encoding.ASCII.GetBytes(body), signature);
        return body + "." + EncodingUtils.ToBase64UrlEncoded(signature);
    }

    private static string Header(string jwt)
    {
        using var header = JsonDocument.Parse(EncodingUtils.FromBase64UrlEncoded(jwt.Split('.')[0]));
        return header.RootElement.GetProperty("alg").GetString()!;
    }
}
