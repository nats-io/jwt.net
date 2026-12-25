// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Collections.Generic;
using NATS.Jwt.Models;
using NATS.NKeys;

namespace NATS.Jwt.Internal;

// Internal helpers carry a summary where one is needed, not full parameter documentation.
#pragma warning disable SA1600, SA1611, SA1615

/// <summary>
/// Subject, public key and signing key rules for claims that involve post-quantum keys.
/// A post-quantum subject is the ID of its key, and the full key travels in public_key.
/// </summary>
internal static class ClaimIdentity
{
    private const string PublicKeyRequired = "post-quantum subject requires public_key";

    /// <summary>
    /// A post-quantum public key given as the subject becomes its ID, with the key kept as the
    /// public key unless one is already set. A public key that repeats a classical subject is cleared.
    /// </summary>
    public static (string Subject, string PublicKey) Normalize(string subject, string publicKey)
    {
        if (NKeyStrings.IsPostQuantum(subject) && NKeyStrings.TryGetId(subject, out var id))
        {
            if (string.IsNullOrEmpty(publicKey))
            {
                publicKey = subject;
            }

            subject = id;
        }

        if (!string.IsNullOrEmpty(publicKey) && publicKey == subject && !NKeyStrings.IsPostQuantum(subject))
        {
            publicKey = null!;
        }

        return (subject, publicKey);
    }

    public static void Normalize(NatsOperatorClaims claims)
    {
        (claims.Subject, claims.Operator.PublicKey) = Normalize(claims.Subject, claims.Operator.PublicKey);
        claims.Operator.SystemAccount = IdIfPublicKey(claims.Operator.SystemAccount, PrefixByte.Account);
    }

    public static void Normalize(NatsAccountClaims claims)
    {
        (claims.Subject, claims.Account.PublicKey) = Normalize(claims.Subject, claims.Account.PublicKey);
        if (claims.Account.Imports != null)
        {
            foreach (var import in claims.Account.Imports)
            {
                if (import != null)
                {
                    import.Account = IdIfPublicKey(import.Account, PrefixByte.Account);
                }
            }
        }

        NormalizeRevocations(claims.Account.Revocations, PrefixByte.User);
        if (claims.Account.Exports != null)
        {
            foreach (var export in claims.Account.Exports)
            {
                NormalizeRevocations(export?.Revocations, PrefixByte.Account);
            }
        }

        var authorization = claims.Account.Authorization;
        if (authorization == null)
        {
            return;
        }

        NormalizeList(authorization.AuthUsers, PrefixByte.User);
        NormalizeList(authorization.AllowedAccounts, PrefixByte.Account);
    }

    public static void Normalize(NatsUserClaims claims)
    {
        (claims.Subject, claims.User.PublicKey) = Normalize(claims.Subject, claims.User.PublicKey);
        claims.User.IssuerAccount = IdIfPublicKey(claims.User.IssuerAccount, PrefixByte.Account);
    }

    public static void Normalize(NatsActivationClaims claims)
    {
        claims.Subject = IdIfPublicKey(claims.Subject, PrefixByte.Account);
        claims.Activation.IssuerAccount = IdIfPublicKey(claims.Activation.IssuerAccount, PrefixByte.Account);
    }

    public static void Normalize(NatsAuthorizationResponseClaims claims)
    {
        claims.Subject = IdIfPublicKey(claims.Subject, PrefixByte.User);
        claims.Audience = IdIfPublicKey(claims.Audience, PrefixByte.Server);
        claims.AuthorizationResponse.IssuerAccount = IdIfPublicKey(claims.AuthorizationResponse.IssuerAccount, PrefixByte.Account);
    }

    public static void Normalize(NatsAuthorizationRequestClaims claims)
    {
        if (NKeyStrings.TryGetId(claims.Subject, out var id))
        {
            claims.Subject = id;
        }
    }

    /// <summary>
    /// Sets the server ID and public key of an authorization request from the signing server key,
    /// or checks the values already there against it.
    /// </summary>
    public static void BindServer(NatsAuthorizationRequestClaims claims, KeyPair keyPair)
    {
        var server = claims.AuthorizationRequest.NatsServer;
        var serverId = keyPair.GetId();
        if (NKeyStrings.IsPostQuantum(keyPair.Algorithm))
        {
            var serverPublicKey = keyPair.GetPublicKey();
            if (string.IsNullOrEmpty(server.Id) || server.Id == serverPublicKey)
            {
                server.Id = serverId;
            }
            else if (server.Id != serverId)
            {
                throw new NatsJwtException($"server_id.id \"{server.Id}\" does not match signing server ID \"{serverId}\"");
            }

            if (string.IsNullOrEmpty(server.PublicKey))
            {
                server.PublicKey = serverPublicKey;
            }
            else if (server.PublicKey != serverPublicKey)
            {
                throw new NatsJwtException("server_id.public_key does not match signing server key");
            }
        }
        else if (!string.IsNullOrEmpty(server.PublicKey))
        {
            if (server.PublicKey != serverId)
            {
                throw new NatsJwtException("server_id.public_key does not match classical server key");
            }

            server.PublicKey = null!;
        }
    }

    /// <summary>Puts a claim in canonical form and checks it against the key that is about to sign it.</summary>
    public static void PrepareEncode(JwtClaimsData claims, KeyPair keyPair)
    {
        switch (claims)
        {
            case NatsOperatorClaims o:
                Normalize(o);
                break;
            case NatsAccountClaims a:
                Normalize(a);
                break;
            case NatsUserClaims u:
                Normalize(u);
                break;
            case NatsActivationClaims activation:
                Normalize(activation);
                break;
            case NatsAuthorizationResponseClaims response:
                Normalize(response);
                break;
            case NatsAuthorizationRequestClaims request:
                Normalize(request);
                BindServer(request, keyPair);
                break;
        }

        CheckEncode(claims, keyPair.Algorithm);
    }

    /// <summary>
    /// The checks made before signing. A claim with a classical signer, a classical subject and
    /// no public key is not checked, as before post-quantum keys.
    /// </summary>
    public static void CheckEncode(JwtClaimsData claims, NKeysAlgorithm signer)
    {
        string? error = null;
        switch (claims)
        {
            case NatsOperatorClaims o:
                if (IsBound(o.Subject, o.Operator.PublicKey, signer))
                {
                    error = SubjectPublicKeyIssue(o.Subject, o.Operator.PublicKey, PrefixByte.Operator)
                            ?? AlgorithmBindingIssue(o, signer);
                }

                error ??= OperatorSigningKeysIssue(o);
                break;
            case NatsAccountClaims a:
                // The subject is checked for every account, as on decode and as in Go.
                error = AccountPublicKeyIssue(a.Subject, a.Account.PublicKey)
                        ?? AlgorithmBindingIssue(a, signer)
                        ?? AccountSigningKeysIssue(a);
                break;
            case NatsUserClaims u:
                if (IsBound(u.Subject, u.User.PublicKey, signer))
                {
                    error = SubjectPublicKeyIssue(u.Subject, u.User.PublicKey, PrefixByte.User)
                            ?? AlgorithmBindingIssue(u, signer);
                }

                break;
        }

        if (error == PublicKeyRequired)
        {
            error += ": create the claims from the full public key";
        }

        if (error != null)
        {
            throw new NatsJwtException(error);
        }
    }

    /// <summary>The checks made on a decoded claim before its signature is verified.</summary>
    public static void CheckDecode(JwtClaimsData claims, NKeysAlgorithm headerAlgorithm)
    {
        var error = claims switch
        {
            NatsOperatorClaims o => AlgorithmBindingIssue(o, headerAlgorithm)
                                    ?? DecodedSubjectIssue(o.Subject, o.Operator.PublicKey, PrefixByte.Operator)
                                    ?? OperatorSigningKeysIssue(o),
            NatsAccountClaims a => AlgorithmBindingIssue(a, headerAlgorithm)
                                   ?? AccountPublicKeyIssue(a.Subject, a.Account.PublicKey)
                                   ?? AccountSigningKeysIssue(a),
            NatsUserClaims u => AlgorithmBindingIssue(u, headerAlgorithm)
                                ?? DecodedSubjectIssue(u.Subject, u.User.PublicKey, PrefixByte.User),
            NatsAuthorizationRequestClaims r => ServerIssue(r, headerAlgorithm),
            _ => null,
        };

        if (error != null)
        {
            throw new NatsJwtException("Invalid JWT: " + error);
        }
    }

    /// <summary>
    /// The public key a token carries for its own issuer, or null when the issuer key has to
    /// come from the caller. An Ed25519 issuer ID is the key.
    /// </summary>
    public static string? SelfVerifyKey(JwtClaimsData claims, NKeysAlgorithm headerAlgorithm)
    {
        if (headerAlgorithm == NKeysAlgorithm.Ed25519)
        {
            return claims.Issuer;
        }

        var key = claims switch
        {
            NatsOperatorClaims o when o.Issuer == o.Subject => o.Operator.PublicKey,
            NatsAccountClaims a when a.Issuer == PrincipalId(a) => a.Account.PublicKey,
            NatsAuthorizationRequestClaims r => r.AuthorizationRequest.NatsServer?.PublicKey,
            _ => null,
        };

        return string.IsNullOrEmpty(key) ? null : key;
    }

    /// <summary>
    /// The ID of the key that signs for the account itself: the ID of public_key when set,
    /// otherwise the subject. Empty when public_key is set and is not a public key.
    /// </summary>
    public static string PrincipalId(NatsAccountClaims claims)
    {
        var publicKey = claims.Account.PublicKey;
        if (string.IsNullOrEmpty(publicKey))
        {
            return claims.Subject ?? string.Empty;
        }

        return NKeyStrings.TryGetId(publicKey, out var id) ? id : string.Empty;
    }

    public static string? ResolveKey(NatsOperatorClaims claims, string issuerId)
    {
        if (string.IsNullOrEmpty(issuerId))
        {
            return null;
        }

        if (issuerId == claims.Subject)
        {
            return FullKey(claims.Operator.PublicKey, claims.Subject);
        }

        return FindSigningKey(claims.Operator.SigningKeys, issuerId);
    }

    public static string? ResolveKey(NatsAccountClaims claims, string issuerId)
    {
        if (string.IsNullOrEmpty(issuerId))
        {
            return null;
        }

        var principalId = PrincipalId(claims);
        if (principalId.Length != 0 && issuerId == principalId)
        {
            return FullKey(claims.Account.PublicKey, claims.Subject);
        }

        return FindSigningKey(SigningKeys(claims), issuerId);
    }

    public static string SigningKey(NatsAccountSigningKey signingKey) =>
        signingKey is NatsAccountScopedSigningKey scoped ? scoped.Key : signingKey;

    private static bool IsBound(string subject, string publicKey, NKeysAlgorithm signer) =>
        NKeyStrings.IsPostQuantum(signer) || NKeyStrings.IsPostQuantum(subject) || !string.IsNullOrEmpty(publicKey);

    private static string IdIfPublicKey(string value, PrefixByte prefix) =>
        string.IsNullOrEmpty(value) ? value : NKeyStrings.IdIfPublicKey(value, prefix);

    private static void NormalizeList(List<string>? values, PrefixByte prefix)
    {
        if (values == null)
        {
            return;
        }

        for (var i = 0; i < values.Count; i++)
        {
            if (values[i] != NatsJwt.AnyAccount)
            {
                values[i] = IdIfPublicKey(values[i], prefix);
            }
        }
    }

    // A revocation entered by full public key is kept under the key's ID. When both are
    // present the later time stays, as a revocation only ever moves forward.
    private static void NormalizeRevocations(Dictionary<string, long>? revocations, PrefixByte prefix)
    {
        if (revocations == null || revocations.Count == 0)
        {
            return;
        }

        List<string>? fullKeys = null;
        foreach (var key in revocations.Keys)
        {
            if (IdIfPublicKey(key, prefix) != key)
            {
                (fullKeys ??= new List<string>()).Add(key);
            }
        }

        if (fullKeys == null)
        {
            return;
        }

        foreach (var key in fullKeys)
        {
            var id = IdIfPublicKey(key, prefix);
            var time = revocations[key];
            revocations.Remove(key);
            revocations[id] = revocations.TryGetValue(id, out var existing) ? Math.Max(existing, time) : time;
        }
    }

    private static List<string> SigningKeys(NatsAccountClaims claims)
    {
        var keys = new List<string>();
        if (claims.Account.SigningKeys != null)
        {
            foreach (var signingKey in claims.Account.SigningKeys)
            {
                var key = signingKey == null ? null : SigningKey(signingKey);
                if (!string.IsNullOrEmpty(key))
                {
                    keys.Add(key!);
                }
            }
        }

        return keys;
    }

    // The full public key for a subject: public_key when it is a key, else a classical subject.
    private static string? FullKey(string publicKey, string subject)
    {
        if (!string.IsNullOrEmpty(publicKey))
        {
            return NKeyStrings.TryGetId(publicKey, out _) ? publicKey : null;
        }

        return NKeyStrings.TryGetId(subject, out _) ? subject : null;
    }

    // An entry equal to the ID first, else a full public key whose ID it is.
    private static string? FindSigningKey(List<string>? signingKeys, string issuerId)
    {
        if (signingKeys == null)
        {
            return null;
        }

        foreach (var key in signingKeys)
        {
            if (key == issuerId)
            {
                return key;
            }
        }

        foreach (var key in signingKeys)
        {
            if (NKeyStrings.Matches(key, issuerId))
            {
                return key;
            }
        }

        return null;
    }

    private static bool HasPostQuantumPrincipal(NatsAccountClaims claims) =>
        NKeyStrings.IsPostQuantum(claims.Subject) || NKeyStrings.IsPostQuantum(claims.Account.PublicKey);

    private static string? SubjectPublicKeyIssue(string subject, string publicKey, PrefixByte prefix)
    {
        if (!NKeyStrings.IsValidId(subject, prefix))
        {
            return $"subject \"{subject}\" is not a valid {prefix.ToString().ToLowerInvariant()} ID";
        }

        if (NKeyStrings.IsPostQuantum(subject))
        {
            if (string.IsNullOrEmpty(publicKey))
            {
                return PublicKeyRequired;
            }

            return NKeyStrings.Matches(publicKey, subject) ? null : "public_key does not match subject ID";
        }

        if (!string.IsNullOrEmpty(publicKey) && publicKey != subject)
        {
            return "public_key does not match classical subject";
        }

        return null;
    }

    // On decode a classical subject is only held to its public_key, not checked as an ID.
    private static string? DecodedSubjectIssue(string subject, string publicKey, PrefixByte prefix)
    {
        if (NKeyStrings.IsPostQuantum(subject))
        {
            return SubjectPublicKeyIssue(subject, publicKey, prefix);
        }

        if (!string.IsNullOrEmpty(publicKey) && publicKey != subject)
        {
            return "public_key does not match classical subject";
        }

        return null;
    }

    // An account keeps its subject when its key changes, so public_key is not held to the subject ID.
    private static string? AccountPublicKeyIssue(string subject, string publicKey)
    {
        if (!NKeyStrings.IsValidId(subject, PrefixByte.Account))
        {
            return $"subject \"{subject}\" is not a valid account ID";
        }

        var isPostQuantumKey = NKeyStrings.IsValidPublicKey(publicKey, PrefixByte.Account) && NKeyStrings.IsPostQuantum(publicKey);
        if (NKeyStrings.IsPostQuantum(subject))
        {
            if (string.IsNullOrEmpty(publicKey))
            {
                return PublicKeyRequired;
            }

            return isPostQuantumKey ? null : "public_key must be a valid post-quantum account public key";
        }

        if (string.IsNullOrEmpty(publicKey) || publicKey == subject || isPostQuantumKey)
        {
            return null;
        }

        return "public_key on classical account subject must be a valid post-quantum account public key";
    }

    // A classical signer cannot sign a post-quantum subject or principal key, nor an account
    // that lists post-quantum signing keys.
    private static string? AlgorithmBindingIssue(JwtClaimsData claims, NKeysAlgorithm signer)
    {
        if (NKeyStrings.IsPostQuantum(signer))
        {
            return null;
        }

        var account = claims as NatsAccountClaims;
        if (NKeyStrings.IsPostQuantum(claims.Subject) || (account != null && HasPostQuantumPrincipal(account)))
        {
            return $"token algorithm does not match key: classical issuer cannot sign post-quantum {Noun(claims)}";
        }

        if (account != null)
        {
            foreach (var key in SigningKeys(account))
            {
                if (NKeyStrings.IsPostQuantum(key))
                {
                    return "token algorithm does not match key: classical issuer cannot sign account with post-quantum signing keys";
                }
            }
        }

        return null;
    }

    private static string Noun(JwtClaimsData claims) => claims switch
    {
        NatsOperatorClaims => "operator",
        NatsAccountClaims => "account",
        NatsUserClaims => "user",
        _ => "claim",
    };

    private static string? OperatorSigningKeysIssue(NatsOperatorClaims claims)
    {
        if (claims.Operator.SigningKeys == null)
        {
            return null;
        }

        var subjectIsPostQuantum = NKeyStrings.IsPostQuantum(claims.Subject);
        foreach (var key in claims.Operator.SigningKeys)
        {
            if (!NKeyStrings.IsPostQuantum(key))
            {
                continue;
            }

            if (!subjectIsPostQuantum)
            {
                return "classical operator cannot have post-quantum signing keys";
            }

            if (!NKeyStrings.IsValidPublicKey(key, PrefixByte.Operator))
            {
                return $"\"{key}\" is not a valid operator public signing key";
            }
        }

        return null;
    }

    private static string? AccountSigningKeysIssue(NatsAccountClaims claims)
    {
        if (SigningKeyListIssue(claims) is { } listIssue)
        {
            return listIssue;
        }

        var principalId = PrincipalId(claims);
        var hasPostQuantumPrincipal = HasPostQuantumPrincipal(claims);
        foreach (var key in SigningKeys(claims))
        {
            var keyIsPostQuantum = NKeyStrings.IsPostQuantum(key);
            if ((hasPostQuantumPrincipal || keyIsPostQuantum)
                && principalId.Length != 0
                && (key == principalId || NKeyStrings.Matches(key, principalId)))
            {
                return $"account principal key \"{principalId}\" cannot also be listed in signing_keys";
            }

            if (keyIsPostQuantum && !NKeyStrings.IsValidPublicKey(key, PrefixByte.Account))
            {
                return $"\"{key}\" is not a valid account public signing key";
            }
        }

        return null;
    }

    // The list as Go reads it into a map: a post-quantum key is listed once, a classical key is
    // not listed both plain and scoped, and a scope is of a known kind.
    private static string? SigningKeyListIssue(NatsAccountClaims claims)
    {
        if (claims.Account.SigningKeys == null)
        {
            return null;
        }

        Dictionary<string, bool>? scopedByKey = null;
        foreach (var signingKey in claims.Account.SigningKeys)
        {
            if (signingKey == null)
            {
                continue;
            }

            var isScoped = signingKey is NatsAccountScopedSigningKey;
            if (signingKey is NatsAccountScopedSigningKey { Kind: not NatsAccountSigningKeyConverter.UserScope } scoped)
            {
                return $"unknown signing key scope \"{scoped.Kind}\"";
            }

            var key = SigningKey(signingKey);
            if (string.IsNullOrEmpty(key))
            {
                continue;
            }

            scopedByKey ??= new Dictionary<string, bool>(StringComparer.Ordinal);
            if (scopedByKey.TryGetValue(key, out var wasScoped) && (wasScoped != isScoped || NKeyStrings.IsPostQuantum(key)))
            {
                return $"duplicate signing key \"{key}\"";
            }

            scopedByKey[key] = isScoped;
        }

        return null;
    }

    private static string? ServerIssue(NatsAuthorizationRequestClaims claims, NKeysAlgorithm headerAlgorithm)
    {
        var server = claims.AuthorizationRequest.NatsServer;
        var publicKey = server?.PublicKey;
        if (NKeyStrings.IsPostQuantum(headerAlgorithm))
        {
            if (string.IsNullOrEmpty(publicKey))
            {
                return "post-quantum authorization request requires server_id.public_key";
            }

            if (server!.Id != claims.Issuer)
            {
                return "post-quantum authorization request requires server_id.id to match issuer";
            }

            return NKeyStrings.Matches(publicKey, claims.Issuer) ? null : "server_id.public_key does not match issuer ID";
        }

        if (!string.IsNullOrEmpty(publicKey) && publicKey != claims.Issuer)
        {
            return "server_id.public_key does not match classical server issuer";
        }

        return null;
    }
}
