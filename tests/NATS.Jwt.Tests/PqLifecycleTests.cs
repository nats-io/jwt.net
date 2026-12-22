// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using NATS.Jwt.Models;
using NATS.NKeys;
using Xunit;

namespace NATS.Jwt.Tests;

// What a tool that manages operators, accounts and users does to tokens over time, with
// post-quantum keys: edit and sign again, move an account to a new key, scope a signing
// key, revoke, and share between accounts.
public class PqLifecycleTests
{
    public static IEnumerable<object[]> Providers => PqVectorTests.Providers.Select(p => new object[] { p }).ToList();

    [Theory]
    [MemberData(nameof(Providers))]
    public void Decoded_claims_sign_again_unchanged(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var signing = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var scoped = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var exporter = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa65, new NKeysOptions { MLDsaProvider = mldsa });
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var operatorKey = new NatsJwtDecodeOptions { IssuerPublicKey = op.GetPublicKey(), MLDsaProvider = mldsa };

        var oc = NatsJwt.NewOperatorClaims(op.GetPublicKey());
        oc.Name = "O";
        oc.Operator.AccountServerUrl = "nats://localhost:4222";
        oc.Operator.SystemAccount = account.GetPublicKey();
        var operatorJwt = NatsJwt.EncodeOperatorClaims(oc, op);
        var operatorAgain = NatsJwt.EncodeOperatorClaims(NatsJwt.DecodeOperatorClaims(operatorJwt, operatorKey), op);
        Assert.Equal(Payload(operatorJwt), Payload(operatorAgain));

        var ac = NatsJwt.NewAccountClaims(account.GetPublicKey());
        ac.Name = "A";
        ac.Expires = DateTimeOffset.UtcNow.AddDays(30);
        ac.Account.Limits.Conn = 100;
        ac.Account.Exports = [new NatsExport { Name = "orders", Subject = "orders.>", Type = NatsExportType.Stream, TokenReq = true }];
        ac.Account.Imports = [new NatsImport { Name = "prices", Subject = "prices.>", Account = exporter.GetPublicKey(), Type = NatsExportType.Stream }];
        ac.Account.SigningKeys =
        [
            signing.GetPublicKey(),
            new NatsAccountScopedSigningKey { Key = scoped.GetPublicKey(), Role = "workers", Template = new NatsUser { Pub = new NatsPermission { Allow = ["jobs.>"] } } },
        ];
        ac.Account.Revocations = new Dictionary<string, long> { [user.GetId()] = 1700000000 };
        var accountJwt = NatsJwt.EncodeAccountClaims(ac, op);

        // Nothing is lost or added by reading a token and signing what was read.
        var decoded = NatsJwt.DecodeAccountClaims(accountJwt, operatorKey);
        var accountAgain = NatsJwt.EncodeAccountClaims(decoded, op);
        Assert.Equal(Payload(accountJwt), Payload(accountAgain));

        // An edit changes what was edited and nothing else.
        decoded.Name = "A2";
        decoded.Account.Limits.Conn = 200;
        decoded.Account.SigningKeys.RemoveAt(0);
        var edited = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(decoded, op), operatorKey);
        Assert.Equal("A2", edited.Name);
        Assert.Equal(200, edited.Account.Limits.Conn);
        Assert.Equal(account.GetId(), edited.Subject);
        Assert.Equal(account.GetPublicKey(), edited.Account.PublicKey);
        Assert.Null(edited.ResolveKey(signing.GetId()));
        Assert.Equal(scoped.GetPublicKey(), edited.ResolveKey(scoped.GetId()));
        var scope = Assert.IsType<NatsAccountScopedSigningKey>(Assert.Single(edited.Account.SigningKeys));
        Assert.Equal("workers", scope.Role);
        Assert.Equal(["jobs.>"], scope.Template.Pub.Allow);
        Assert.Equal(exporter.GetId(), edited.Account.Imports[0].Account);
        Assert.True(edited.Account.Exports[0].TokenReq);
        Assert.Equal(1700000000, edited.Account.Revocations[user.GetId()]);

        var uc = NatsJwt.NewUserClaims(user.GetPublicKey());
        uc.Name = "U";
        uc.User.Pub.Allow = ["a.>"];
        uc.User.Sub.Deny = ["b.>"];
        uc.User.IssuerAccount = account.GetPublicKey();
        var userJwt = NatsJwt.EncodeUserClaims(uc, signing);
        var signingKey = new NatsJwtDecodeOptions { IssuerPublicKey = signing.GetPublicKey(), MLDsaProvider = mldsa };
        var userAgain = NatsJwt.EncodeUserClaims(NatsJwt.DecodeUserClaims(userJwt, signingKey), signing);
        Assert.Equal(Payload(userJwt), Payload(userAgain));
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Ed25519_account_moves_to_a_post_quantum_key(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var classicalOperator = KeyPair.CreatePair(PrefixByte.Operator);
        using var old = KeyPair.CreatePair(PrefixByte.Account);
        using var principal = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var signing = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var legacyUser = KeyPair.CreatePair(PrefixByte.User);
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var operatorKey = new NatsJwtDecodeOptions { IssuerPublicKey = op.GetPublicKey(), MLDsaProvider = mldsa };

        // The account as it was: Ed25519, signed by an Ed25519 operator.
        var before = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(old.GetPublicKey()), classicalOperator));
        var legacyUserJwt = NatsJwt.EncodeUserClaims(NatsJwt.NewUserClaims(legacyUser.GetPublicKey()), old);

        // Step 1: the subject stays, the account gets a post-quantum key, and the old key is
        // listed as a signing key so tokens it signed keep working.
        before.Account.PublicKey = principal.GetPublicKey();
        before.Account.SigningKeys = [old.GetPublicKey(), signing.GetPublicKey()];

        // An Ed25519 operator cannot vouch for a post-quantum key.
        var e = Assert.Throws<NatsJwtException>(() => NatsJwt.EncodeAccountClaims(before, classicalOperator));
        Assert.Contains("classical issuer cannot sign", e.Message);

        var migrated = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(before, op), operatorKey);
        Assert.Equal(old.GetPublicKey(), migrated.Subject);
        Assert.Equal(principal.GetPublicKey(), migrated.Account.PublicKey);
        Assert.Equal(principal.GetPublicKey(), migrated.ResolveKey(principal.GetId()));
        Assert.Equal(old.GetPublicKey(), migrated.ResolveKey(old.GetPublicKey()));
        Assert.Equal(signing.GetPublicKey(), migrated.ResolveKey(signing.GetId()));

        var resolver = new NatsJwtDecodeOptions { KeyResolver = migrated.ResolveKey, MLDsaProvider = mldsa };
        Assert.Equal(legacyUser.GetPublicKey(), NatsJwt.DecodeUserClaims(legacyUserJwt, resolver).Subject);

        // New users are signed by the new keys and name the account by its unchanged subject.
        var uc = NatsJwt.NewUserClaims(user.GetPublicKey());
        uc.User.IssuerAccount = old.GetPublicKey();
        var byPrincipal = NatsJwt.DecodeUserClaims(NatsJwt.EncodeUserClaims(uc, principal), resolver);
        Assert.Equal(principal.GetId(), byPrincipal.Issuer);
        Assert.Equal(old.GetPublicKey(), byPrincipal.User.IssuerAccount);
        var bySigningKey = NatsJwt.DecodeUserClaims(NatsJwt.EncodeUserClaims(uc, signing), resolver);
        Assert.Equal(signing.GetId(), bySigningKey.Issuer);

        // Step 2: the old key is retired. Its tokens no longer resolve.
        migrated.Account.SigningKeys.RemoveAll(k => ClaimKey(k) == old.GetPublicKey());
        migrated.Account.StrictSigningKeyUsage = true;
        var final = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(migrated, op), operatorKey);
        Assert.True(final.Account.StrictSigningKeyUsage);
        Assert.Equal(old.GetPublicKey(), final.Subject);
        Assert.Null(final.ResolveKey(old.GetPublicKey()));
        var retired = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeUserClaims(legacyUserJwt, new NatsJwtDecodeOptions { KeyResolver = final.ResolveKey, MLDsaProvider = mldsa }));
        Assert.Contains("unknown issuer", retired.Message);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Account_key_rotation_keeps_the_subject(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var first = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var second = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa87, new NKeysOptions { MLDsaProvider = mldsa });
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var operatorKey = new NatsJwtDecodeOptions { IssuerPublicKey = op.GetPublicKey(), MLDsaProvider = mldsa };

        var born = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(first.GetPublicKey()), op), operatorKey);
        var uc = NatsJwt.NewUserClaims(user.GetPublicKey());
        var oldUserJwt = NatsJwt.EncodeUserClaims(uc, first);

        born.Account.PublicKey = second.GetPublicKey();
        var rotated = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(born, op), operatorKey);
        Assert.Equal(first.GetId(), rotated.Subject);
        Assert.Equal(second.GetPublicKey(), rotated.Account.PublicKey);
        Assert.Equal(second.GetPublicKey(), rotated.ResolveKey(second.GetId()));
        Assert.Null(rotated.ResolveKey(first.GetId()));

        // A user signed by the replaced key does not resolve; one signed by the new key does.
        var resolver = new NatsJwtDecodeOptions { KeyResolver = rotated.ResolveKey, MLDsaProvider = mldsa };
        Assert.Contains("unknown issuer", Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeUserClaims(oldUserJwt, resolver)).Message);
        uc.User.IssuerAccount = first.GetId();
        var newUser = NatsJwt.DecodeUserClaims(NatsJwt.EncodeUserClaims(uc, second), resolver);
        Assert.Equal(second.GetId(), newUser.Issuer);
        Assert.Equal(first.GetId(), newUser.User.IssuerAccount);

        // The account can sign its own claims with the new key, and that token carries the key.
        var selfSigned = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(rotated, second), new NatsJwtDecodeOptions { MLDsaProvider = mldsa });
        Assert.Equal(second.GetId(), selfSigned.Issuer);
        Assert.Equal(first.GetId(), selfSigned.Subject);

        // The replaced key cannot.
        var e = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(rotated, first), new NatsJwtDecodeOptions { MLDsaProvider = mldsa }));
        Assert.Contains("issuer public key required", e.Message);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Scoped_signing_key_signs_users(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var scoped = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });

        var ac = NatsJwt.NewAccountClaims(account.GetPublicKey());
        ac.Account.SigningKeys = [ScopedKey(scoped)];
        var accountClaims = NatsJwt.DecodeAccountClaims(
            NatsJwt.EncodeAccountClaims(ac, op),
            new NatsJwtDecodeOptions { IssuerPublicKey = op.GetPublicKey(), MLDsaProvider = mldsa });

        var scope = Assert.IsType<NatsAccountScopedSigningKey>(Assert.Single(accountClaims.Account.SigningKeys));
        Assert.Equal(scoped.GetPublicKey(), scope.Key);
        Assert.Equal("user_scope", scope.Kind);
        Assert.Equal("workers", scope.Role);
        Assert.Equal(["jobs.>"], scope.Template.Pub.Allow);
        Assert.Equal(scoped.GetPublicKey(), accountClaims.ResolveKey(scoped.GetId()));

        var userClaims = NatsJwt.DecodeUserClaims(
            NatsJwt.EncodeUserClaims(ScopedUser(user, account), scoped),
            new NatsJwtDecodeOptions { KeyResolver = accountClaims.ResolveKey, MLDsaProvider = mldsa });
        Assert.Equal(scoped.GetId(), userClaims.Issuer);
        Assert.Equal(account.GetId(), userClaims.User.IssuerAccount);
        Assert.Equal(user.GetPublicKey(), userClaims.User.PublicKey);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Revocations_are_kept_by_id(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var account = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var importer = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var other = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var classical = KeyPair.CreatePair(PrefixByte.User);

        // A revocation entered by full key is stored under the ID a user token carries as its subject.
        var ac = NatsJwt.NewAccountClaims(account.GetPublicKey());
        ac.Account.Revocations = new Dictionary<string, long>
        {
            [user.GetPublicKey()] = 200,
            [user.GetId()] = 100,
            [other.GetId()] = 300,
            [classical.GetPublicKey()] = 400,
            ["*"] = 50,
        };
        ac.Account.Exports =
        [
            new NatsExport
            {
                Name = "svc",
                Subject = "svc",
                Type = NatsExportType.Service,
                TokenReq = true,
                Revocations = new Dictionary<string, long> { [importer.GetPublicKey()] = 500 },
            },
        ];
        var decoded = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(ac, account), new NatsJwtDecodeOptions { MLDsaProvider = mldsa });

        Assert.Equal(4, decoded.Account.Revocations.Count);
        Assert.Equal(200, decoded.Account.Revocations[user.GetId()]);
        Assert.Equal(300, decoded.Account.Revocations[other.GetId()]);
        Assert.Equal(400, decoded.Account.Revocations[classical.GetPublicKey()]);
        Assert.Equal(50, decoded.Account.Revocations["*"]);
        Assert.Equal(500, Assert.Single(decoded.Account.Exports[0].Revocations).Value);
        Assert.Equal(importer.GetId(), decoded.Account.Exports[0].Revocations.Keys.Single());
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void Private_export_is_imported_with_an_activation(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var exporter = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var exporterSigning = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var importer = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa65, new NKeysOptions { MLDsaProvider = mldsa });
        var operatorKey = new NatsJwtDecodeOptions { IssuerPublicKey = op.GetPublicKey(), MLDsaProvider = mldsa };

        var ec = NatsJwt.NewAccountClaims(exporter.GetPublicKey());
        ec.Account.SigningKeys = [exporterSigning.GetPublicKey()];
        ec.Account.Exports = [new NatsExport { Name = "orders", Subject = "orders.>", Type = NatsExportType.Stream, TokenReq = true }];
        var exporterClaims = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(ec, op), operatorKey);

        // The exporter grants the importer, signing with a signing key and naming itself.
        var activation = NatsJwt.NewActivationClaims(importer.GetPublicKey());
        activation.Activation.ImportSubject = "orders.eu.>";
        activation.Activation.ImportType = NatsExportType.Stream;
        activation.Activation.IssuerAccount = exporter.GetPublicKey();
        var token = NatsJwt.EncodeActivationClaims(activation, exporterSigning);

        var ic = NatsJwt.NewAccountClaims(importer.GetPublicKey());
        ic.Account.Imports = [new NatsImport { Name = "orders", Subject = "orders.eu.>", Account = exporter.GetPublicKey(), Token = token, Type = NatsExportType.Stream }];
        var importerClaims = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(ic, op), operatorKey);

        // The importing side checks the embedded token against the exporter's keys.
        var import = Assert.Single(importerClaims.Account.Imports);
        Assert.Equal(exporter.GetId(), import.Account);
        var granted = NatsJwt.DecodeActivationClaims(import.Token, new NatsJwtDecodeOptions { KeyResolver = exporterClaims.ResolveKey, MLDsaProvider = mldsa });
        Assert.Equal(importer.GetId(), granted.Subject);
        Assert.Equal(exporterSigning.GetId(), granted.Issuer);
        Assert.Equal(exporter.GetId(), granted.Activation.IssuerAccount);
        Assert.Equal("orders.eu.>", granted.Activation.ImportSubject);

        // A token from an account that is not the exporter does not resolve.
        using var stranger = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var forged = NatsJwt.EncodeActivationClaims(activation, stranger);
        var e = Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeActivationClaims(forged, new NatsJwtDecodeOptions { KeyResolver = exporterClaims.ResolveKey, MLDsaProvider = mldsa }));
        Assert.Contains("unknown issuer", e.Message);
    }

    // A signing key that limits its users to the template: the user carries no permissions of its own.
    internal static NatsAccountScopedSigningKey ScopedKey(KeyPair key) => new()
    {
        Key = key.GetPublicKey(),
        Role = "workers",
        Template = new NatsUser { Pub = new NatsPermission { Allow = ["jobs.>"] }, Subs = 10 },
    };

    internal static NatsUserClaims ScopedUser(KeyPair user, KeyPair account)
    {
        var claims = NatsJwt.NewUserClaims(user.GetPublicKey());
        claims.User.IssuerAccount = account.GetPublicKey();
        claims.User.Subs = 0;
        claims.User.Data = 0;
        claims.User.Payload = 0;
        return claims;
    }

    private static string ClaimKey(NatsAccountSigningKey key) => key is NatsAccountScopedSigningKey scoped ? scoped.Key : key;

    // The payload without the ID and issue time, which every signing sets.
    private static string Payload(string jwt)
    {
        var payload = JsonNode.Parse(EncodingUtils.FromBase64UrlEncoded(jwt.Split('.')[1]))!.AsObject();
        payload.Remove("jti");
        payload.Remove("iat");
        return payload.ToJsonString();
    }
}
