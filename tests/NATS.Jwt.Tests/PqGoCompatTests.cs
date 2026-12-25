// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using NATS.Jwt.Models;
using NATS.NKeys;
using Synadia.Orbit.Testing.GoHarness;
using Xunit;
using Xunit.Abstractions;

namespace NATS.Jwt.Tests;

// Post-quantum JWTs exchanged with the Go implementation in both directions.
public class PqGoCompatTests(ITestOutputHelper output)
{
    private static readonly string[] GoModules =
    [
        "github.com/nats-io/jwt/v2@v2.10.0-0",
        "github.com/nats-io/nkeys@v1.0.0-0",
    ];

    // lang=go
    private const string GoCode = """
        package main

        import (
            "bufio"
            "encoding/json"
            "fmt"
            "os"
            "time"

            "github.com/nats-io/jwt/v2"
            "github.com/nats-io/nkeys"
        )

        type Msg struct {
            Type      string   `json:"type"`
            Alg       int      `json:"alg,omitempty"`
            JWT       string   `json:"jwt,omitempty"`
            IssuerKey string   `json:"issuer_key,omitempty"`
            OK        bool     `json:"ok,omitempty"`
            Error     string   `json:"error,omitempty"`
            Issuer    string   `json:"issuer,omitempty"`
            Subject   string   `json:"subject,omitempty"`
            Claim     string   `json:"claim,omitempty"`
            Issues    []string `json:"issues,omitempty"`
        }

        type Chain struct {
            Type        string `json:"type"`
            Error       string `json:"error,omitempty"`
            OperatorJWT string `json:"operator_jwt"`
            AccountJWT  string `json:"account_jwt"`
            UserJWT     string `json:"user_jwt"`
            RequestJWT  string `json:"request_jwt"`
            OperatorPub string `json:"operator_pub"`
            OperatorID  string `json:"operator_id"`
            AccountPub  string `json:"account_pub"`
            AccountID   string `json:"account_id"`
            SigningPub  string `json:"signing_pub"`
            SigningID   string `json:"signing_id"`
            UserPub     string `json:"user_pub"`
            UserID      string `json:"user_id"`
            ServerPub   string `json:"server_pub"`
            ServerID    string `json:"server_id"`
        }

        func writeLine(v interface{}) {
            data, _ := json.Marshal(v)
            fmt.Println(string(data))
        }

        func pair(prefix nkeys.PrefixByte, alg nkeys.Alg) (nkeys.KeyPair, string, string, error) {
            kp, err := nkeys.CreatePair(prefix, alg)
            if err != nil {
                return nil, "", "", err
            }
            pub, err := kp.PublicKey()
            if err != nil {
                return nil, "", "", err
            }
            id, err := kp.ID()
            return kp, pub, id, err
        }

        func chain(alg nkeys.Alg) (*Chain, error) {
            c := &Chain{Type: "chain"}
            okp, oPub, oID, err := pair(nkeys.PrefixByteOperator, alg)
            if err != nil {
                return nil, err
            }
            akp, aPub, aID, err := pair(nkeys.PrefixByteAccount, alg)
            if err != nil {
                return nil, err
            }
            skp, sPub, sID, err := pair(nkeys.PrefixByteAccount, alg)
            if err != nil {
                return nil, err
            }
            _, uPub, uID, err := pair(nkeys.PrefixByteUser, alg)
            if err != nil {
                return nil, err
            }
            nkp, nPub, nID, err := pair(nkeys.PrefixByteServer, alg)
            if err != nil {
                return nil, err
            }
            c.OperatorPub, c.OperatorID, c.AccountPub, c.AccountID = oPub, oID, aPub, aID
            c.SigningPub, c.SigningID, c.UserPub, c.UserID, c.ServerPub, c.ServerID = sPub, sID, uPub, uID, nPub, nID

            oc := jwt.NewOperatorClaims(oPub)
            oc.Name = "GoOperator"
            oc.SystemAccount = aPub
            if c.OperatorJWT, err = oc.Encode(okp); err != nil {
                return nil, err
            }

            ac := jwt.NewAccountClaims(aPub)
            ac.Name = "GoAccount"
            ac.SigningKeys.Add(sPub)
            ac.StrictSigningKeyUsage = true
            if c.AccountJWT, err = ac.Encode(okp); err != nil {
                return nil, err
            }
            _ = akp

            uc := jwt.NewUserClaims(uPub)
            uc.Name = "GoUser"
            uc.IssuerAccount = aPub
            if c.UserJWT, err = uc.Encode(skp); err != nil {
                return nil, err
            }

            rc := jwt.NewAuthorizationRequestClaims(uPub)
            rc.UserNkey = uPub
            rc.Server.Name = "go-server"
            if c.RequestJWT, err = rc.Encode(nkp); err != nil {
                return nil, err
            }
            return c, nil
        }

        type Check struct {
            Type          string   `json:"type"`
            AccountJWT    string   `json:"account_jwt,omitempty"`
            OperatorKey   string   `json:"operator_key,omitempty"`
            JWT           string   `json:"jwt,omitempty"`
            Error         string   `json:"error,omitempty"`
            Issues        []string `json:"issues"`
            AccountID     string   `json:"account_id"`
            PrincipalID   string   `json:"principal_id"`
            ChildError    string   `json:"child_error"`
            DidSign       bool     `json:"did_sign"`
            DidSignStrict bool     `json:"did_sign_strict"`
            Revoked       bool     `json:"revoked"`
            Scope         string   `json:"scope"`
        }

        // check reads an account token with the operator key, validates it, and says what the
        // account makes of a user token: signed by it or not, revoked or not, within its scope or not.
        func check(req Check) Check {
            res := Check{Type: "check", Issues: []string{}}
            claims, err := jwt.DecodeWithKey(req.AccountJWT, req.OperatorKey)
            if err != nil {
                res.Error = err.Error()
                return res
            }
            ac, ok := claims.(*jwt.AccountClaims)
            if !ok {
                res.Error = "not an account token"
                return res
            }
            vr := jwt.CreateValidationResults()
            ac.Validate(vr)
            for _, issue := range vr.Issues {
                if issue.Blocking {
                    res.Issues = append(res.Issues, issue.Description)
                }
            }
            res.AccountID, res.PrincipalID = ac.AccountID(), ac.PrincipalID()
            if req.JWT == "" {
                return res
            }
            child, err := jwt.DecodeWithResolver(req.JWT, ac.ResolveKey)
            if err != nil {
                // A token of a key the account no longer lists still parses when it is Ed25519.
                res.ChildError = err.Error()
                if child, err = jwt.Decode(req.JWT); err != nil {
                    return res
                }
            }
            uc, ok := child.(*jwt.UserClaims)
            if !ok {
                res.Error = "not a user token"
                return res
            }
            res.DidSign = ac.DidSign(uc)
            res.DidSignStrict = ac.DidSignWithStrict(uc, true)
            res.Revoked = ac.IsClaimRevoked(uc)
            res.Scope = "none"
            if scope, ok := ac.SigningKeys.GetScope(uc.Issuer); ok && scope != nil {
                res.Scope = "ok"
                if err := scope.ValidateScopedSigner(uc); err != nil {
                    res.Scope = err.Error()
                }
            }
            return res
        }

        // lifecycle makes the tokens of an account that moves from Ed25519 to a post-quantum key,
        // retires the old key, and of a post-quantum account whose key is replaced.
        func lifecycle() (map[string]string, error) {
            out := map[string]string{"type": "lifecycle"}
            op, opPub, _, err := pair(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
            if err != nil {
                return nil, err
            }
            old, oldPub, _, err := pair(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
            if err != nil {
                return nil, err
            }
            p1, p1Pub, p1ID, err := pair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
            if err != nil {
                return nil, err
            }
            _, p2Pub, p2ID, err := pair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA87)
            if err != nil {
                return nil, err
            }
            sk, skPub, skID, err := pair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
            if err != nil {
                return nil, err
            }
            scoped, scopedPub, scopedID, err := pair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
            if err != nil {
                return nil, err
            }
            _, uEdPub, _, err := pair(nkeys.PrefixByteUser, nkeys.AlgEd25519)
            if err != nil {
                return nil, err
            }
            _, uPub, uID, err := pair(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
            if err != nil {
                return nil, err
            }
            _, revokedPub, revokedID, err := pair(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
            if err != nil {
                return nil, err
            }
            out["operator_pub"], out["old_pub"] = opPub, oldPub
            out["p1_pub"], out["p1_id"], out["p2_pub"], out["p2_id"] = p1Pub, p1ID, p2Pub, p2ID
            out["sk_pub"], out["sk_id"], out["scoped_pub"], out["scoped_id"] = skPub, skID, scopedPub, scopedID
            out["user_pub"], out["user_id"], out["revoked_id"] = uPub, uID, revokedID

            ac := jwt.NewAccountClaims(oldPub)
            ac.Name = "MIGRATED"
            if err := ac.SetPrincipal(p1Pub); err != nil {
                return nil, err
            }
            ac.SigningKeys.Add(oldPub, skPub)
            scope := jwt.NewUserScope()
            scope.Key = scopedPub
            scope.Role = "workers"
            scope.Template.Pub.Allow.Add("jobs.>")
            ac.SigningKeys.AddScopedSigner(scope)
            ac.RevokeAt(revokedPub, time.Unix(1900000000, 0))
            if out["migrated_jwt"], err = ac.Encode(op); err != nil {
                return nil, err
            }

            legacy := jwt.NewUserClaims(uEdPub)
            if out["legacy_user_jwt"], err = legacy.Encode(old); err != nil {
                return nil, err
            }
            byP1 := jwt.NewUserClaims(uPub)
            byP1.IssuerAccount = oldPub
            if out["p1_user_jwt"], err = byP1.Encode(p1); err != nil {
                return nil, err
            }
            bySK := jwt.NewUserClaims(uPub)
            bySK.IssuerAccount = oldPub
            if out["sk_user_jwt"], err = bySK.Encode(sk); err != nil {
                return nil, err
            }
            scopedUser := jwt.NewUserClaims(uPub)
            scopedUser.SetScoped(true)
            scopedUser.IssuerAccount = oldPub
            if out["scoped_user_jwt"], err = scopedUser.Encode(scoped); err != nil {
                return nil, err
            }

            ac.SigningKeys.Remove(oldPub)
            ac.StrictSigningKeyUsage = true
            if out["final_jwt"], err = ac.Encode(op); err != nil {
                return nil, err
            }

            born := jwt.NewAccountClaims(p1Pub)
            if err := born.SetPrincipal(p2Pub); err != nil {
                return nil, err
            }
            if out["rotated_jwt"], err = born.Encode(op); err != nil {
                return nil, err
            }
            return out, nil
        }

        func main() {
            scanner := bufio.NewScanner(os.Stdin)
            scanner.Buffer(make([]byte, 1024*1024), 4*1024*1024)
            for scanner.Scan() {
                line := scanner.Text()
                if line == "" {
                    continue
                }

                var msg Msg
                if err := json.Unmarshal([]byte(line), &msg); err != nil {
                    writeLine(Msg{Type: "error", Error: fmt.Sprintf("parse error: %v", err)})
                    continue
                }

                switch msg.Type {
                case "chain":
                    c, err := chain(nkeys.Alg(msg.Alg))
                    if err != nil {
                        writeLine(Chain{Type: "chain", Error: err.Error()})
                    } else {
                        writeLine(c)
                    }

                case "decode":
                    // With no key only a token that carries its issuer key verifies.
                    var claims jwt.Claims
                    var err error
                    if msg.IssuerKey == "" {
                        claims, err = jwt.Decode(msg.JWT)
                    } else {
                        claims, err = jwt.DecodeWithKey(msg.JWT, msg.IssuerKey)
                    }
                    if err != nil {
                        writeLine(Msg{Type: "result", Error: err.Error()})
                        continue
                    }
                    vr := jwt.CreateValidationResults()
                    claims.Validate(vr)
                    issues := []string{}
                    for _, issue := range vr.Issues {
                        if issue.Blocking {
                            issues = append(issues, issue.Description)
                        }
                    }
                    writeLine(Msg{Type: "result", OK: true, Issuer: claims.Claims().Issuer, Subject: claims.Claims().Subject, Claim: string(claims.ClaimType()), Issues: issues})

                case "check":
                    var req Check
                    if err := json.Unmarshal([]byte(line), &req); err != nil {
                        writeLine(Check{Type: "check", Error: err.Error()})
                    } else {
                        writeLine(check(req))
                    }

                case "lifecycle":
                    out, err := lifecycle()
                    if err != nil {
                        writeLine(map[string]string{"type": "lifecycle", "error": err.Error()})
                    } else {
                        writeLine(out)
                    }

                case "done":
                    return

                default:
                    writeLine(Msg{Type: "error", Error: "unknown type: " + msg.Type})
                }
            }
        }
        """;

    public static IEnumerable<object[]> Cases =>
        (from provider in PqVectorTests.Providers
         from algorithm in new[] { NKeysAlgorithm.MLDsa44, NKeysAlgorithm.MLDsa65, NKeysAlgorithm.MLDsa87 }
         select new object[] { provider, algorithm }).ToList();

    public static IEnumerable<object[]> Providers => PqVectorTests.Providers.Select(p => new object[] { p }).ToList();

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task Decode_Go_encoded_post_quantum_claims(string provider, NKeysAlgorithm algorithm)
    {
        var mldsa = PqVectorTests.Provider(provider);
        await using var go = await GoProcess.RunCodeAsync(GoCode, output.WriteLine, GoModules);

        var chain = await Send(go, new { type = "chain", alg = (int)algorithm });
        Assert.True(chain["error"] == null, chain["error"]?.GetValue<string>());
        string Field(string name) => chain[name]!.GetValue<string>();

        var op = NatsJwt.DecodeOperatorClaims(Field("operator_jwt"), new NatsJwtDecodeOptions { MLDsaProvider = mldsa });
        Assert.Equal("GoOperator", op.Name);
        Assert.Equal(Field("operator_id"), op.Subject);
        Assert.Equal(Field("operator_id"), op.Issuer);
        Assert.Equal(Field("operator_pub"), op.Operator.PublicKey);
        Assert.Equal(Field("account_id"), op.Operator.SystemAccount);

        var account = NatsJwt.DecodeAccountClaims(Field("account_jwt"), new NatsJwtDecodeOptions { KeyResolver = op.ResolveKey, MLDsaProvider = mldsa });
        Assert.Equal("GoAccount", account.Name);
        Assert.Equal(Field("account_id"), account.Subject);
        Assert.Equal(Field("account_pub"), account.Account.PublicKey);
        Assert.True(account.Account.StrictSigningKeyUsage);
        Assert.Equal(Field("signing_pub"), account.ResolveKey(Field("signing_id")));

        var user = NatsJwt.DecodeUserClaims(Field("user_jwt"), new NatsJwtDecodeOptions { KeyResolver = account.ResolveKey, MLDsaProvider = mldsa });
        Assert.Equal("GoUser", user.Name);
        Assert.Equal(Field("signing_id"), user.Issuer);
        Assert.Equal(Field("user_id"), user.Subject);
        Assert.Equal(Field("user_pub"), user.User.PublicKey);
        Assert.Equal(Field("account_id"), user.User.IssuerAccount);

        var request = NatsJwt.DecodeClaims<NatsAuthorizationRequestClaims>(Field("request_jwt"), new NatsJwtDecodeOptions { MLDsaProvider = mldsa });
        Assert.Equal(Field("server_id"), request.Issuer);
        Assert.Equal(Field("user_id"), request.Subject);
        Assert.Equal(Field("server_id"), request.AuthorizationRequest.NatsServer.Id);
        Assert.Equal(Field("server_pub"), request.AuthorizationRequest.NatsServer.PublicKey);

        await SendDone(go);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task Go_decodes_DotNet_encoded_post_quantum_claims(string provider, NKeysAlgorithm algorithm)
    {
        var mldsa = PqVectorTests.Provider(provider);
        await using var go = await GoProcess.RunCodeAsync(GoCode, output.WriteLine, GoModules);

        using var okp = KeyPair.CreatePair(PrefixByte.Operator, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        using var akp = KeyPair.CreatePair(PrefixByte.Account, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        using var askp = KeyPair.CreatePair(PrefixByte.Account, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        using var ukp = KeyPair.CreatePair(PrefixByte.User, algorithm, new NKeysOptions { MLDsaProvider = mldsa });
        using var skp = KeyPair.CreatePair(PrefixByte.Server, algorithm, new NKeysOptions { MLDsaProvider = mldsa });

        var oc = NatsJwt.NewOperatorClaims(okp.GetPublicKey());
        oc.Name = "DotNetOperator";
        oc.Operator.SystemAccount = akp.GetPublicKey();
        await GoAccepts(go, NatsJwt.EncodeOperatorClaims(oc, okp), null, "operator", okp.GetId(), okp.GetId());
        await GoAccepts(go, NatsJwt.EncodeOperatorClaims(oc, okp), okp.GetPublicKey(), "operator", okp.GetId(), okp.GetId());

        var ac = NatsJwt.NewAccountClaims(akp.GetPublicKey());
        ac.Name = "DotNetAccount";
        ac.Account.SigningKeys = [askp.GetPublicKey()];
        ac.Account.StrictSigningKeyUsage = true;
        var accountJwt = NatsJwt.EncodeAccountClaims(ac, okp);
        await GoAccepts(go, accountJwt, okp.GetPublicKey(), "account", okp.GetId(), akp.GetId());

        // Go needs the issuer key for a token that does not carry it, as this library does.
        var noKey = await Send(go, new { type = "decode", jwt = accountJwt });
        Assert.Contains("issuer public key required", noKey["error"]!.GetValue<string>());

        var uc = NatsJwt.NewUserClaims(ukp.GetPublicKey());
        uc.Name = "DotNetUser";
        uc.User.IssuerAccount = akp.GetPublicKey();
        await GoAccepts(go, NatsJwt.EncodeUserClaims(uc, askp), askp.GetPublicKey(), "user", askp.GetId(), ukp.GetId());

        var activation = NatsJwt.NewActivationClaims(akp.GetPublicKey());
        activation.Activation.ImportSubject = "a.>";
        activation.Activation.ImportType = NatsExportType.Stream;
        await GoAccepts(go, NatsJwt.EncodeActivationClaims(activation, askp), askp.GetPublicKey(), "activation", askp.GetId(), akp.GetId());

        var request = NatsJwt.NewAuthorizationRequestClaims(ukp.GetPublicKey());
        request.AuthorizationRequest.UserNKey = ukp.GetPublicKey();
        request.AuthorizationRequest.NatsServer = new NatsServerId { Name = "dotnet-server" };
        await GoAccepts(go, NatsJwt.EncodeAuthorizationRequestClaims(request, skp), null, "authorization_request", skp.GetId(), ukp.GetId());

        var response = NatsJwt.NewAuthorizationResponseClaims(ukp.GetPublicKey());
        response.Audience = skp.GetPublicKey();
        response.AuthorizationResponse.Jwt = "a.b.c";
        await GoAccepts(go, NatsJwt.EncodeAuthorizationResponseClaims(response, akp), akp.GetPublicKey(), "authorization_response", akp.GetId(), ukp.GetId());

        await SendDone(go);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task Decode_Go_tokens_of_a_migrated_and_a_rotated_account(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        await using var go = await GoProcess.RunCodeAsync(GoCode, output.WriteLine, GoModules);

        var made = await Send(go, new { type = "lifecycle" });
        Assert.True(made["error"] == null, made["error"]?.GetValue<string>());
        string Field(string name) => made[name]!.GetValue<string>();
        var operatorKey = new NatsJwtDecodeOptions { IssuerPublicKey = Field("operator_pub"), MLDsaProvider = mldsa };

        // Ed25519 subject, post-quantum key, old key still listed.
        var migrated = NatsJwt.DecodeAccountClaims(Field("migrated_jwt"), operatorKey);
        Assert.Equal("MIGRATED", migrated.Name);
        Assert.Equal(Field("old_pub"), migrated.Subject);
        Assert.Equal(Field("p1_pub"), migrated.Account.PublicKey);
        Assert.Equal(Field("p1_pub"), migrated.ResolveKey(Field("p1_id")));
        Assert.Equal(Field("old_pub"), migrated.ResolveKey(Field("old_pub")));
        Assert.Equal(Field("sk_pub"), migrated.ResolveKey(Field("sk_id")));
        Assert.Equal(Field("scoped_pub"), migrated.ResolveKey(Field("scoped_id")));
        Assert.Equal(1900000000, migrated.Account.Revocations[Field("revoked_id")]);
        var scope = Assert.Single(migrated.Account.SigningKeys.OfType<NatsAccountScopedSigningKey>());
        Assert.Equal(Field("scoped_pub"), scope.Key);
        Assert.Equal("workers", scope.Role);
        Assert.Equal(["jobs.>"], scope.Template.Pub.Allow);

        var resolver = new NatsJwtDecodeOptions { KeyResolver = migrated.ResolveKey, MLDsaProvider = mldsa };
        Assert.Equal(Field("old_pub"), NatsJwt.DecodeUserClaims(Field("legacy_user_jwt"), resolver).Issuer);
        foreach (var (token, issuer) in new[] { ("p1_user_jwt", "p1_id"), ("sk_user_jwt", "sk_id"), ("scoped_user_jwt", "scoped_id") })
        {
            var user = NatsJwt.DecodeUserClaims(Field(token), resolver);
            Assert.Equal(Field(issuer), user.Issuer);
            Assert.Equal(Field("user_id"), user.Subject);
            Assert.Equal(Field("user_pub"), user.User.PublicKey);
            Assert.Equal(Field("old_pub"), user.User.IssuerAccount);
        }

        // Old key retired: it no longer resolves, the rest does.
        var final = NatsJwt.DecodeAccountClaims(Field("final_jwt"), operatorKey);
        Assert.True(final.Account.StrictSigningKeyUsage);
        Assert.Null(final.ResolveKey(Field("old_pub")));
        Assert.Equal(Field("sk_pub"), final.ResolveKey(Field("sk_id")));
        var finalResolver = new NatsJwtDecodeOptions { KeyResolver = final.ResolveKey, MLDsaProvider = mldsa };
        Assert.Throws<NatsJwtException>(() => NatsJwt.DecodeUserClaims(Field("legacy_user_jwt"), finalResolver));
        Assert.Equal(Field("sk_id"), NatsJwt.DecodeUserClaims(Field("sk_user_jwt"), finalResolver).Issuer);

        // Post-quantum account under a second key: subject is still the ID of the first.
        var rotated = NatsJwt.DecodeAccountClaims(Field("rotated_jwt"), operatorKey);
        Assert.Equal(Field("p1_id"), rotated.Subject);
        Assert.Equal(Field("p2_pub"), rotated.Account.PublicKey);
        Assert.Equal(Field("p2_pub"), rotated.ResolveKey(Field("p2_id")));
        Assert.Null(rotated.ResolveKey(Field("p1_id")));

        await SendDone(go);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task Go_accepts_DotNet_tokens_of_a_migrated_and_a_rotated_account(string provider)
    {
        var mldsa = PqVectorTests.Provider(provider);
        await using var go = await GoProcess.RunCodeAsync(GoCode, output.WriteLine, GoModules);

        using var op = KeyPair.CreatePair(PrefixByte.Operator, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var old = KeyPair.CreatePair(PrefixByte.Account);
        using var p1 = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var p2 = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa87, new NKeysOptions { MLDsaProvider = mldsa });
        using var sk = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var scoped = KeyPair.CreatePair(PrefixByte.Account, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var legacyUser = KeyPair.CreatePair(PrefixByte.User);
        using var user = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        using var revokedUser = KeyPair.CreatePair(PrefixByte.User, NKeysAlgorithm.MLDsa44, new NKeysOptions { MLDsaProvider = mldsa });
        var operatorKey = new NatsJwtDecodeOptions { IssuerPublicKey = op.GetPublicKey(), MLDsaProvider = mldsa };

        var ac = NatsJwt.NewAccountClaims(old.GetPublicKey());
        ac.Name = "MIGRATED";
        ac.Account.PublicKey = p1.GetPublicKey();
        ac.Account.SigningKeys = [old.GetPublicKey(), sk.GetPublicKey(), PqLifecycleTests.ScopedKey(scoped)];
        ac.Account.Revocations = new Dictionary<string, long> { [revokedUser.GetPublicKey()] = 1900000000 };
        var migratedJwt = NatsJwt.EncodeAccountClaims(ac, op);

        var legacyJwt = NatsJwt.EncodeUserClaims(NatsJwt.NewUserClaims(legacyUser.GetPublicKey()), old);
        var uc = NatsJwt.NewUserClaims(user.GetPublicKey());
        uc.User.IssuerAccount = old.GetPublicKey();
        var byP1 = NatsJwt.EncodeUserClaims(uc, p1);
        var bySk = NatsJwt.EncodeUserClaims(uc, sk);
        var noHint = NatsJwt.EncodeUserClaims(NatsJwt.NewUserClaims(user.GetPublicKey()), p1);
        var byScoped = NatsJwt.EncodeUserClaims(PqLifecycleTests.ScopedUser(user, old), scoped);
        var withPermissions = PqLifecycleTests.ScopedUser(user, old);
        withPermissions.User.Pub.Allow = ["other.>"];
        var byScopedWithPermissions = NatsJwt.EncodeUserClaims(withPermissions, scoped);
        var revokedClaims = NatsJwt.NewUserClaims(revokedUser.GetPublicKey());
        revokedClaims.User.IssuerAccount = old.GetPublicKey();
        var revoked = NatsJwt.EncodeUserClaims(revokedClaims, sk);

        async Task<JsonNode> Check(string accountJwt, string? jwt = null)
        {
            var result = await Send(go, new { type = "check", account_jwt = accountJwt, operator_key = op.GetPublicKey(), jwt = jwt ?? string.Empty });
            Assert.True(result["error"] == null, result["error"]?.GetValue<string>());
            Assert.Empty(result["issues"]!.AsArray().Select(i => i!.GetValue<string>()));
            return result;
        }

        static (bool Signed, bool Strict, bool Revoked, string Scope) Verdict(JsonNode r) =>
            (r["did_sign"]!.GetValue<bool>(), r["did_sign_strict"]!.GetValue<bool>(), r["revoked"]!.GetValue<bool>(), r["scope"]!.GetValue<string>());

        // Step 1 of the move: every key signs, and only the account's own key fails a strict check.
        var account = await Check(migratedJwt);
        Assert.Equal(old.GetPublicKey(), account["account_id"]!.GetValue<string>());
        Assert.Equal(p1.GetId(), account["principal_id"]!.GetValue<string>());
        Assert.Equal((true, true, false, "none"), Verdict(await Check(migratedJwt, legacyJwt)));
        Assert.Equal((true, false, false, "none"), Verdict(await Check(migratedJwt, byP1)));
        Assert.Equal((true, true, false, "none"), Verdict(await Check(migratedJwt, bySk)));
        Assert.Equal((false, false, false, "none"), Verdict(await Check(migratedJwt, noHint)));
        Assert.Equal((true, true, false, "ok"), Verdict(await Check(migratedJwt, byScoped)));
        Assert.Equal((true, true, false, "scoped users require no permissions or limits set"), Verdict(await Check(migratedJwt, byScopedWithPermissions)));
        Assert.Equal((true, true, true, "none"), Verdict(await Check(migratedJwt, revoked)));

        // Step 2: read, retire the old key, turn strict on, sign again.
        var edit = NatsJwt.DecodeAccountClaims(migratedJwt, operatorKey);
        edit.Account.SigningKeys.RemoveAt(0);
        edit.Account.StrictSigningKeyUsage = true;
        var finalJwt = NatsJwt.EncodeAccountClaims(edit, op);
        account = await Check(finalJwt);
        Assert.Equal(old.GetPublicKey(), account["account_id"]!.GetValue<string>());
        Assert.Equal(p1.GetId(), account["principal_id"]!.GetValue<string>());
        var legacy = await Check(finalJwt, legacyJwt);
        Assert.Contains("unknown issuer", legacy["child_error"]!.GetValue<string>());
        Assert.False(legacy["did_sign"]!.GetValue<bool>());
        Assert.Equal((false, false, false, "none"), Verdict(await Check(finalJwt, byP1)));
        Assert.Equal((true, true, false, "none"), Verdict(await Check(finalJwt, bySk)));
        Assert.Equal((true, true, false, "ok"), Verdict(await Check(finalJwt, byScoped)));
        Assert.Equal((true, true, true, "none"), Verdict(await Check(finalJwt, revoked)));

        // A post-quantum account under a second key.
        var born = NatsJwt.DecodeAccountClaims(NatsJwt.EncodeAccountClaims(NatsJwt.NewAccountClaims(p1.GetPublicKey()), op), operatorKey);
        born.Account.PublicKey = p2.GetPublicKey();
        account = await Check(NatsJwt.EncodeAccountClaims(born, op));
        Assert.Equal(p1.GetId(), account["account_id"]!.GetValue<string>());
        Assert.Equal(p2.GetId(), account["principal_id"]!.GetValue<string>());

        await SendDone(go);
    }

    // Go verifies the token and its own validation reports no blocking issue.
    private static async Task GoAccepts(GoProcess go, string jwt, string? issuerKey, string claim, string issuer, string subject)
    {
        var result = await Send(go, new { type = "decode", jwt, issuer_key = issuerKey ?? string.Empty });
        Assert.True(result["ok"]?.GetValue<bool>() ?? false, result["error"]?.GetValue<string>() ?? "unknown error");
        Assert.Equal(claim, result["claim"]!.GetValue<string>());
        Assert.Equal(issuer, result["issuer"]!.GetValue<string>());
        Assert.Equal(subject, result["subject"]!.GetValue<string>());
        Assert.Empty(result["issues"]?.AsArray().Select(i => i!.GetValue<string>()) ?? []);
    }

    private static async Task<JsonNode> Send(GoProcess go, object msg)
    {
        await go.WriteLineAsync(JsonSerializer.Serialize(msg));
        var line = await go.ReadLineAsync();
        return JsonSerializer.Deserialize<JsonNode>(line)!;
    }

    private static async Task SendDone(GoProcess go) =>
        await go.WriteLineAsync(JsonSerializer.Serialize(new { type = "done" }));
}
