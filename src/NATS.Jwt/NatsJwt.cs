// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Collections.Generic;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using NATS.Jwt.Internal;
using NATS.Jwt.Models;
using NATS.NKeys;

namespace NATS.Jwt;

#pragma warning disable SA1303
#pragma warning disable SA1202
#pragma warning disable SA1204

/// <summary>
/// Class for managing NATS JWT encoding and decoding.
/// </summary>
public static class NatsJwt
{
    /// <summary>
    /// Represents the JSON Web Token (JWT) header of NATS JWT claims signed with an Ed25519 key.
    /// Claims signed with a post-quantum key carry the algorithm of that key.
    /// </summary>
    public static readonly JwtHeader NatsJwtHeader = new() { Type = TokenTypeJwt, Algorithm = AlgorithmNkey };

    private const int LibraryVersion = 2;

    /// <summary>
    /// Maximum accepted size of an encoded JWT string, in characters.
    /// </summary>
    public const int MaxTokenSize = 1024 * 1024;

    /// <summary>
    /// Represents the value that indicates no limit.
    /// </summary>
    public const long NoLimit = -1;

    /// <summary>
    /// Represents the JSON Web Token (JWT) header used for encoding NATS JWT claims.
    /// </summary>
    public const string AnyAccount = "*";

    /// <summary>
    /// The OperatorClaim constant represents the type of an operator JWT.
    /// </summary>
    public const string OperatorClaim = "operator";

    /// <summary>
    /// Represents the "account" claim used for encoding NATS account claims in a JSON Web Token (JWT).
    /// </summary>
    public const string AccountClaim = "account";

    /// <summary>
    /// Represents the user claim used for encoding NATS JWT claims.
    /// </summary>
    public const string UserClaim = "user";

    /// <summary>
    /// Represents the activation claim used for encoding activation-related NATS JWT claims.
    /// </summary>
    public const string ActivationClaim = "activation";

    /// <summary>
    /// Represents the claim used for authorization requests.
    /// </summary>
    public const string AuthorizationRequestClaim = "authorization_request";

    /// <summary>
    /// Represents the claim indicating an authorization response.
    /// </summary>
    public const string AuthorizationResponseClaim = "authorization_response";

    /// <summary>
    /// Represents the constant value of the "generic" claim.
    /// </summary>
    public const string GenericClaim = "generic";

    /// <summary>
    /// Represents the JWT token type supported by JWT tokens encoded and decoded by this library.
    /// The JWT token type is defined in RFC7519 5.1 with the "typ" field.
    /// It is RECOMMENDED that "JWT" always be spelled using uppercase characters for compatibility.
    /// </summary>
    public const string TokenTypeJwt = "JWT";

    /// <summary>
    /// Represents the algorithm used for encoding NATS NKEY JWT claims.
    /// </summary>
    public const string AlgorithmNkey = "ed25519-nkey";

    /// <summary>
    /// Represents the algorithm of a JWT signed with an ML-DSA-44 NKey (RFC 9964).
    /// </summary>
    public const string AlgorithmMLDsa44 = "ML-DSA-44";

    /// <summary>
    /// Represents the algorithm of a JWT signed with an ML-DSA-65 NKey (RFC 9964).
    /// </summary>
    public const string AlgorithmMLDsa65 = "ML-DSA-65";

    /// <summary>
    /// Represents the algorithm of a JWT signed with an ML-DSA-87 NKey (RFC 9964).
    /// </summary>
    public const string AlgorithmMLDsa87 = "ML-DSA-87";

    private static readonly NatsExportComparer ExportComparer = new();

    private static readonly NatsImportComparer ImportComparer = new();

    private static readonly Dictionary<string, Type> ClaimTypes = new()
    {
        { UserClaim, typeof(NatsUserClaims) },
        { OperatorClaim, typeof(NatsOperatorClaims) },
        { AccountClaim, typeof(NatsAccountClaims) },
        { ActivationClaim, typeof(NatsActivationClaims) },
        { AuthorizationRequestClaim, typeof(NatsAuthorizationRequestClaims) },
        { AuthorizationResponseClaim, typeof(NatsAuthorizationResponseClaims) },
        { GenericClaim, typeof(NatsGenericClaims) },
    };

    /// <summary>
    /// Formats the user configuration.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The formatted user configuration.</returns>
    /// <exception cref="NatsJwtException">Thrown when the seed is not an operator, account, or user seed.</exception>
    public static string FormatUserConfig(string jwt, string? seed = null)
    {
        if (jwt == null)
        {
            throw new NatsJwtException("JWT is null");
        }

        // Whitespace around the token, as files and templates add, is not part of it.
        jwt = jwt.Trim();

        if (jwt.Length > MaxTokenSize)
        {
            throw new NatsJwtException($"JWT exceeds maximum allowed size of {MaxTokenSize} bytes");
        }

        var parts = jwt.Split('.');
        if (parts.Length != 3)
        {
            throw new NatsJwtException("Invalid JWT format");
        }

        var json = EncodingUtils.FromBase64UrlEncoded(parts[1]);
        var fields = JsonSerializer.Deserialize(json, JsonContext.Default.NatsGenericFieldsClaims);
        var type = fields!.GenericFields.Type;
        if (type != UserClaim)
        {
            throw new NatsJwtException($"{type} can't be serialized as a user config");
        }

        var jwtKind = type.ToUpperInvariant();

        if (seed == null)
        {
            return $"""
                    -----BEGIN NATS {jwtKind} JWT-----
                    {jwt}
                    ------END NATS {jwtKind} JWT------
                    """;
        }

        PrefixByte seedPrefix;
        try
        {
            using var kp = KeyPair.FromSeed(seed.AsSpan());
            seedPrefix = kp.Prefix;
        }
        catch (PlatformNotSupportedException)
        {
            // A post-quantum seed on a platform without ML-DSA: the role is still in the seed text.
            if (!KeyPair.TryGetSeedInfo(seed.AsSpan().Trim(), out seedPrefix, out _))
            {
                throw;
            }
        }
        catch (Exception ex)
        {
            throw new NatsJwtException("Invalid seed: " + ex.Message, ex);
        }

        var seedKind = seedPrefix switch
        {
            PrefixByte.User => "USER",
            PrefixByte.Account => "ACCOUNT",
            PrefixByte.Operator => "OPERATOR",
            _ => throw new NatsJwtException("Seed is not an operator, account or user seed"),
        };

        return $"""
                -----BEGIN NATS {jwtKind} JWT-----
                {jwt}
                ------END NATS {jwtKind} JWT------

                ************************* IMPORTANT *************************
                NKEY Seed printed below can be used to sign and prove identity.
                NKEYs are sensitive and should be treated as secrets.

                -----BEGIN {seedKind} NKEY SEED-----
                {seed}
                ------END {seedKind} NKEY SEED------

                *************************************************************
                """;
    }

    /// <summary>
    /// Creates new instances of NatsActivationClaims with the specified subject.
    /// </summary>
    /// <param name="subject">The subject for the activation claims.</param>
    /// <returns>A new instance of NatsActivationClaims with the specified subject.</returns>
    public static NatsActivationClaims NewActivationClaims(string subject) => new() { Subject = NKeyStrings.IdIfPublicKey(subject, PrefixByte.Account) };

    /// <summary>
    /// Creates a new instance of the NatsAuthorizationRequestClaims class with the specified subject.
    /// </summary>
    /// <param name="subject">The subject of the authorization request.</param>
    /// <returns>A new instance of the NatsAuthorizationRequestClaims class.</returns>
    public static NatsAuthorizationRequestClaims NewAuthorizationRequestClaims(string subject) => new() { Subject = NKeyStrings.TryGetId(subject, out var id) ? id : subject };

    /// <summary>
    /// Creates a new instance of NatsAuthorizationResponseClaims with the specified subject.
    /// </summary>
    /// <param name="subject">The subject of the claims.</param>
    /// <returns>A new instance of NatsAuthorizationResponseClaims.</returns>
    public static NatsAuthorizationResponseClaims NewAuthorizationResponseClaims(string subject) => new() { Subject = NKeyStrings.IdIfPublicKey(subject, PrefixByte.User) };

    /// <summary>
    /// Creates a new instance of NatsGenericClaims with the specified subject.
    /// </summary>
    /// <param name="subject">The subject of the claim.</param>
    /// <returns>A new instance of NatsGenericClaims.</returns>
    public static NatsGenericClaims NewGenericClaims(string subject) => new() { Subject = subject };

    /// <summary>
    /// Creates new operator claims for generating a NATS JWT token.
    /// </summary>
    /// <param name="subject">The operator public key. For a post-quantum key pass the full public key: the subject becomes its ID and the key is kept in the claims.</param>
    /// <returns>A new instance of the <see cref="NatsOperatorClaims"/> class.</returns>
    public static NatsOperatorClaims NewOperatorClaims(string subject)
    {
        var (id, publicKey) = ClaimIdentity.Normalize(subject, null!);
        return new() { Subject = id, Issuer = id, Operator = { PublicKey = publicKey } };
    }

    /// <summary>
    /// Creates a new instance of the NatsUserClaims class with the specified subject.
    /// </summary>
    /// <param name="subject">The user public key. For a post-quantum key pass the full public key: the subject becomes its ID and the key is kept in the claims.</param>
    /// <returns>A new instance of the NatsUserClaims class.</returns>
    public static NatsUserClaims NewUserClaims(string subject)
    {
        var (id, publicKey) = ClaimIdentity.Normalize(subject, null!);
        return new() { Subject = id, User = { PublicKey = publicKey } };
    }

    /// <summary>
    /// Creates a new instance of the NatsAccountClaims class with the specified subject.
    /// </summary>
    /// <param name="subject">The account public key. For a post-quantum key pass the full public key: the subject becomes its ID and the key is kept in the claims.</param>
    /// <returns>A new instance of NatsAccountClaims.</returns>
    public static NatsAccountClaims NewAccountClaims(string subject)
    {
        var (id, publicKey) = ClaimIdentity.Normalize(subject, null!);
        return new() { Subject = id, Account = { PublicKey = publicKey } };
    }

    /// <summary>
    /// Encodes the activation claims into a JWT token.
    /// </summary>
    /// <param name="activationClaims">The activation claims.</param>
    /// <param name="keyPair">The key pair used for signing the JWT token.</param>
    /// <param name="issuedAt">The optional issued at timestamp. If not provided, the current time will be used.</param>
    /// <returns>The encoded JWT token.</returns>
    public static string EncodeActivationClaims(NatsActivationClaims activationClaims, KeyPair keyPair, DateTimeOffset? issuedAt = null)
    {
        SetVersion(activationClaims.Activation, ActivationClaim);
        return DoEncode(keyPair, activationClaims, JsonContext.Default.NatsActivationClaims, issuedAt);
    }

    /// <summary>
    /// Encodes the authorization request claims into a JWT token.
    /// </summary>
    /// <param name="authorizationRequestClaims">The authorization request claims.</param>
    /// <param name="keyPair">The key pair used for signing the token.</param>
    /// <param name="issuedAt">The optional issued At timestamp for the token. If not provided, the current timestamp will be used.</param>
    /// <returns>The encoded JWT token.</returns>
    public static string EncodeAuthorizationRequestClaims(NatsAuthorizationRequestClaims authorizationRequestClaims, KeyPair keyPair, DateTimeOffset? issuedAt = null)
    {
        SetVersion(authorizationRequestClaims.AuthorizationRequest, AuthorizationRequestClaim);
        return DoEncode(keyPair, authorizationRequestClaims, JsonContext.Default.NatsAuthorizationRequestClaims, issuedAt);
    }

    /// <summary>
    /// Encodes the authorization response claims and returns the encoded string representation.
    /// </summary>
    /// <param name="authorizationResponseClaims">The authorization response claims to encode.</param>
    /// <param name="keyPair">The key pair to use for encryption.</param>
    /// <param name="issuedAt">The optional issued at date and time.</param>
    /// <returns>The encoded string representation of the authorization response claims.</returns>
    public static string EncodeAuthorizationResponseClaims(NatsAuthorizationResponseClaims authorizationResponseClaims, KeyPair keyPair, DateTimeOffset? issuedAt = null)
    {
        SetVersion(authorizationResponseClaims.AuthorizationResponse, AuthorizationResponseClaim);
        return DoEncode(keyPair, authorizationResponseClaims, JsonContext.Default.NatsAuthorizationResponseClaims, issuedAt);
    }

    /// <summary>
    /// Encodes the generic claims into a JWT token.
    /// </summary>
    /// <param name="genericClaims">The generic claims to encode.</param>
    /// <param name="keyPair">The key pair used for encoding.</param>
    /// <param name="issuedAt">The optional issued at datetime offset.</param>
    /// <returns>The encoded JWT token.</returns>
    public static string EncodeGenericClaims(NatsGenericClaims genericClaims, KeyPair keyPair, DateTimeOffset? issuedAt = null)
    {
        genericClaims.Data["type"] = GenericClaim;
        genericClaims.Data["version"] = LibraryVersion;
        return DoEncode(keyPair, genericClaims, JsonContext.Default.NatsGenericClaims, issuedAt);
    }

    /// <summary>
    /// Encodes the operator claims into a JWT token.
    /// </summary>
    /// <param name="operatorClaims">The operator claims to be encoded.</param>
    /// <param name="keyPair">The key pair used for signing the token.</param>
    /// <param name="issuedAt">The optional issued at timestamp.</param>
    /// <returns>The encoded JWT token.</returns>
    public static string EncodeOperatorClaims(NatsOperatorClaims operatorClaims, KeyPair keyPair, DateTimeOffset? issuedAt = null)
    {
        SetVersion(operatorClaims.Operator, OperatorClaim);
        return DoEncode(keyPair, operatorClaims, JsonContext.Default.NatsOperatorClaims, issuedAt);
    }

    /// <summary>
    /// Encodes the user claims into a JWT token.
    /// </summary>
    /// <param name="userClaims">The user claims to encode.</param>
    /// <param name="keyPair">The key pair to sign the JWT token.</param>
    /// <param name="issuedAt">The optional issued at datetime offset.</param>
    /// <returns>The encoded JWT token.</returns>
    public static string EncodeUserClaims(NatsUserClaims userClaims, KeyPair keyPair, DateTimeOffset? issuedAt = null)
    {
        SetVersion(userClaims.User, UserClaim);
        return DoEncode(keyPair, userClaims, JsonContext.Default.NatsUserClaims, issuedAt);
    }

    /// <summary>
    /// Encodes the account claims into a JWT token.
    /// </summary>
    /// <param name="accountClaims">The account claims data.</param>
    /// <param name="keyPair">The key pair used for signing the token.</param>
    /// <param name="issuedAt">The optional time when the token was issued. If not specified, the current time will be used.</param>
    /// <returns>The encoded JWT token.</returns>
    public static string EncodeAccountClaims(NatsAccountClaims accountClaims, KeyPair keyPair, DateTimeOffset? issuedAt = null)
    {
        SetVersion(accountClaims.Account, AccountClaim);
        accountClaims.Account.Imports?.Sort(ImportComparer);
        accountClaims.Account.Exports?.Sort(ExportComparer);
        return DoEncode(keyPair, accountClaims, JsonContext.Default.NatsAccountClaims, issuedAt);
    }

    /// <summary>
    /// Decodes the claims data from a JWT token.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <typeparam name="T">The type of the claims data.</typeparam>
    /// <returns>The decoded claims data.</returns>
    /// <exception cref="NatsJwtException">Thrown if the JWT format is invalid, deserialization fails, or signature verification fails.</exception>
    /// <remarks>
    /// The JWT token is expected to be in the format "header.payload.signature".
    /// The payload is base64-encoded JSON representing the claims data.
    /// The method verifies the signature by comparing it against the signing input generated from the header and payload.
    /// </remarks>
    public static T DecodeClaims<T>(string jwt)
        where T : JwtClaimsData
    {
        return DecodeClaims(jwt, (JsonTypeInfo<T>)JsonContext.Default.GetTypeInfo(typeof(T))!, null);
    }

    /// <summary>
    /// Decodes the claims data from a JWT token, using the given options to verify it.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <param name="options">The issuer key, key resolver, accepted algorithms and ML-DSA implementation to verify with.</param>
    /// <typeparam name="T">The type of the claims data.</typeparam>
    /// <returns>The decoded claims data.</returns>
    /// <exception cref="NatsJwtException">Thrown if the JWT format is invalid, deserialization fails, or signature verification fails.</exception>
    /// <remarks>
    /// A token signed with a post-quantum key names its issuer by key ID. Unless the token carries
    /// the issuer public key (an operator or account signing its own claims, or an authorization
    /// request), the issuer key has to come from the options.
    /// </remarks>
    public static T DecodeClaims<T>(string jwt, NatsJwtDecodeOptions options)
        where T : JwtClaimsData
    {
        return DecodeClaims(jwt, (JsonTypeInfo<T>)JsonContext.Default.GetTypeInfo(typeof(T))!, options);
    }

    /// <summary>
    /// Decodes the operator claims from a JWT token.
    /// </summary>
    /// <param name="jwt">The JWT token to decode.</param>
    /// <returns>The decoded operator claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the operator claim type is invalid.</exception>
    public static NatsOperatorClaims DecodeOperatorClaims(string jwt) => DecodeOperatorClaims(jwt, null!);

    /// <summary>
    /// Decodes the operator claims from a JWT token, using the given options to verify it.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <param name="options">The issuer key, key resolver, accepted algorithms and ML-DSA implementation to verify with.</param>
    /// <returns>The decoded operator claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the token is not valid, is not of the expected type, or cannot be verified.</exception>
    public static NatsOperatorClaims DecodeOperatorClaims(string jwt, NatsJwtDecodeOptions options)
    {
        var claims = DecodeClaims(jwt, JsonContext.Default.NatsOperatorClaims, options);
        if (claims.Operator.Type != OperatorClaim)
        {
            throw new NatsJwtException($"Expected operator claim, but got {claims.Operator.Type}");
        }

        return claims;
    }

    /// <summary>
    /// Decodes the account claims from a JWT token.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <returns>The decoded account claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the account claims type is not as expected.</exception>
    public static NatsAccountClaims DecodeAccountClaims(string jwt) => DecodeAccountClaims(jwt, null!);

    /// <summary>
    /// Decodes the account claims from a JWT token, using the given options to verify it.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <param name="options">The issuer key, key resolver, accepted algorithms and ML-DSA implementation to verify with.</param>
    /// <returns>The decoded account claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the token is not valid, is not of the expected type, or cannot be verified.</exception>
    public static NatsAccountClaims DecodeAccountClaims(string jwt, NatsJwtDecodeOptions options)
    {
        var claims = DecodeClaims(jwt, JsonContext.Default.NatsAccountClaims, options);
        if (claims.Account.Type != AccountClaim)
        {
            throw new NatsJwtException($"Expected account claim, but got {claims.Account.Type}");
        }

        return claims;
    }

    /// <summary>
    /// Decodes the user claims from a JWT token.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <returns>The decoded user claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the user claim is not found or has an invalid type.</exception>
    public static NatsUserClaims DecodeUserClaims(string jwt) => DecodeUserClaims(jwt, null!);

    /// <summary>
    /// Decodes the user claims from a JWT token, using the given options to verify it.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <param name="options">The issuer key, key resolver, accepted algorithms and ML-DSA implementation to verify with.</param>
    /// <returns>The decoded user claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the token is not valid, is not of the expected type, or cannot be verified.</exception>
    public static NatsUserClaims DecodeUserClaims(string jwt, NatsJwtDecodeOptions options)
    {
        var claims = DecodeClaims(jwt, JsonContext.Default.NatsUserClaims, options);
        if (claims.User.Type != UserClaim)
        {
            throw new NatsJwtException($"Expected user claim, but got {claims.User.Type}");
        }

        return claims;
    }

    /// <summary>
    /// Decodes the activation claims from a JWT token.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <returns>The decoded activation claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the activation type in the claims is not as expected.</exception>
    public static NatsActivationClaims DecodeActivationClaims(string jwt) => DecodeActivationClaims(jwt, null!);

    /// <summary>
    /// Decodes the activation claims from a JWT token, using the given options to verify it.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <param name="options">The issuer key, key resolver, accepted algorithms and ML-DSA implementation to verify with.</param>
    /// <returns>The decoded activation claims.</returns>
    /// <exception cref="NatsJwtException">Thrown when the token is not valid, is not of the expected type, or cannot be verified.</exception>
    public static NatsActivationClaims DecodeActivationClaims(string jwt, NatsJwtDecodeOptions options)
    {
        var claims = DecodeClaims(jwt, JsonContext.Default.NatsActivationClaims, options);
        if (claims.Activation.Type != ActivationClaim)
        {
            throw new NatsJwtException($"Expected user claim, but got {claims.Activation.Type}");
        }

        return claims;
    }

    /// <summary>
    /// Decodes the claims data from a JWT token.
    /// </summary>
    /// <param name="jwt">The JWT token.</param>
    /// <param name="jsonTypeInfo">The JSON type information for deserialization.</param>
    /// <param name="options">How to find the issuer key and what to accept, or null for a token that carries its issuer key.</param>
    /// <typeparam name="T">The type of the claims data.</typeparam>
    /// <returns>The decoded claims data.</returns>
    /// <exception cref="NatsJwtException">Thrown if the JWT format is invalid, deserialization fails, or signature verification fails.</exception>
    /// <remarks>
    /// The JWT token is expected to be in the format "header.payload.signature".
    /// The payload is base64-encoded JSON representing the claims data.
    /// The method verifies the signature by comparing it against the signing input generated from the header and payload.
    /// </remarks>
    private static T DecodeClaims<T>(string jwt, JsonTypeInfo<T> jsonTypeInfo, NatsJwtDecodeOptions? options)
        where T : JwtClaimsData
    {
        if (jwt == null)
        {
            throw new NatsJwtException("JWT is null");
        }

        // Whitespace around the token, as files and templates add, is not part of it.
        jwt = jwt.Trim();

        if (jwt.Length > MaxTokenSize)
        {
            throw new NatsJwtException($"JWT exceeds maximum allowed size of {MaxTokenSize} bytes");
        }

        try
        {
            string[] parts = jwt.Split('.');
            if (parts.Length != 3)
            {
                throw new NatsJwtException("Invalid JWT format");
            }

            var (algorithmName, algorithm, signatureLength) = ParseHeader(parts[0]);
            var isPostQuantum = NKeyStrings.IsPostQuantum(algorithm);

            // A post-quantum token has one valid encoding only.
            var payloadJson = isPostQuantum ? EncodingUtils.FromBase64UrlStrict(parts[1]) : EncodingUtils.FromBase64UrlEncoded(parts[1]);
            var signature = isPostQuantum ? EncodingUtils.FromBase64UrlStrict(parts[2]) : EncodingUtils.FromBase64UrlEncoded(parts[2]);

            using var json = JsonDocument.Parse(payloadJson);
            var jsonRoot = json.RootElement;
            (string kind, int version) = GetClaimsKindAndVersion(jsonRoot);

            if (version > LibraryVersion)
            {
                throw new NatsJwtException("JWT was generated by a newer version");
            }

            // A type with no claims of its own is read as generic claims, as the Go library does.
            if (kind is "cluster" or "server")
            {
                throw new NatsJwtException("Unsupported claim type " + kind);
            }

            if (!ClaimTypes.TryGetValue(kind, out var claimType))
            {
                claimType = typeof(NatsGenericClaims);
            }

            if (typeof(T) != claimType)
            {
                throw new NatsJwtException($"Claim type mismatch: requested {typeof(T)} but found {claimType} (for {kind}) in JWT");
            }

            // The legacy "ed25519" header on a version 1 payload is a version 1 token, signed over
            // the payload alone. Every other token is signed over header and payload. There is no
            // post-quantum version 1, and only generic claims, which may carry no version, can
            // have a version 1 payload under the current header.
            var isOldHeader = algorithmName == JwtAlgorithms.NkeyOld;
            var isV1 = isOldHeader && version <= 1;
            if (isPostQuantum && version < LibraryVersion)
            {
                throw new NatsJwtException($"Invalid JWT: post-quantum JWT requires version {LibraryVersion}, got {version}");
            }

            if (!isPostQuantum && !isOldHeader && version <= 1 && claimType != typeof(NatsGenericClaims))
            {
                throw new NatsJwtException($"Invalid JWT: version {version} JWT cannot use {algorithmName} algorithm");
            }

            var claims = jsonRoot.Deserialize(jsonTypeInfo)!;

            string issuer = claims.Issuer;
            if (string.IsNullOrWhiteSpace(issuer))
            {
                throw new NatsJwtException("Invalid JWT: can't find issuer");
            }

            if (NKeyStrings.Algorithm(issuer) != algorithm)
            {
                throw new NatsJwtException($"Invalid JWT: token algorithm does not match key: header {algorithmName} does not match issuer algorithm");
            }

            PrefixByte[] expectedPrefixes = claims.ExpectedPrefixes();
            if (expectedPrefixes.Length > 0 && !NKeyStrings.IsValidId(issuer, expectedPrefixes))
            {
                throw new NatsJwtException($"Invalid issuer key for {claims.GetType().Name}: expected one of '{string.Join(",", expectedPrefixes)}'");
            }

            if (isPostQuantum && signature.Length != signatureLength)
            {
                throw new NatsJwtException("JWT signature verification failed");
            }

            ClaimIdentity.CheckDecode(claims, algorithm);

            CheckAllowedAlgorithm(options, algorithmName);
            var issuerPublicKey = IssuerPublicKey(claims, algorithm, options);
            if (!NKeyStrings.Matches(issuerPublicKey, issuer))
            {
                throw new NatsJwtException("Invalid JWT: token algorithm does not match key: issuer public key does not match issuer ID");
            }

            using KeyPair kp = options?.MLDsaProvider == null
                ? KeyPair.FromPublicKey(issuerPublicKey.AsSpan())
                : KeyPair.FromPublicKey(issuerPublicKey.AsSpan(), new NKeysOptions { MLDsaProvider = options.MLDsaProvider });
            var signingInput = isV1 ? parts[1] : parts[0] + "." + parts[1];
            if (!kp.Verify(Encoding.ASCII.GetBytes(signingInput), signature))
            {
                throw new NatsJwtException("JWT signature verification failed");
            }

            return claims;
        }
        catch (NatsJwtException)
        {
            throw;
        }
        catch (KeyResolverFailure failure)
        {
            // The caller's resolver failed: that is its exception to see, not an invalid token.
            failure.Rethrow();
            throw;
        }
        catch (PlatformNotSupportedException ex)
        {
            // No ML-DSA on this platform, so the token was not checked. It is refused with the
            // exception the decode methods document, and the cause is kept inside.
            throw new NatsJwtException("JWT cannot be verified: " + ex.Message, ex);
        }
        catch (Exception ex)
        {
            throw new NatsJwtException("Invalid JWT: " + ex.Message, ex);
        }
    }

    // Reads "typ" and "alg" by their exact names, so "ALG" or "TYP" cannot stand in for them.
    private static (string Name, NKeysAlgorithm Algorithm, int SignatureLength) ParseHeader(string part)
    {
        using var json = JsonDocument.Parse(EncodingUtils.FromBase64UrlEncoded(part));
        var root = json.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new NatsJwtException("Can't parse JWT header");
        }

        if (root.TryGetProperty("crit", out _))
        {
            throw new NatsJwtException("Invalid JWT header: critical header parameter crit is not supported");
        }

        if (root.TryGetProperty("b64", out var b64) && b64.ValueKind != JsonValueKind.True)
        {
            throw new NatsJwtException("Invalid JWT header: unencoded payload option b64 is not supported");
        }

        var header = new JwtHeader { Type = HeaderString(root, "typ"), Algorithm = HeaderString(root, "alg") };
        header.Validate();
        JwtAlgorithms.TryLookup(header.Algorithm, out var name, out var algorithm, out var signatureLength);
        if (NKeyStrings.IsPostQuantum(algorithm))
        {
            EncodingUtils.FromBase64UrlStrict(part);
        }

        return (name, algorithm, signatureLength);
    }

    private static string HeaderString(JsonElement header, string name)
    {
        if (!header.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return string.Empty;
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            throw new NatsJwtException($"Invalid JWT header: {name} is not a string");
        }

        return value.GetString()!;
    }

    private static void CheckAllowedAlgorithm(NatsJwtDecodeOptions? options, string algorithmName)
    {
        if (options?.AllowedAlgorithms == null)
        {
            return;
        }

        var allowed = false;
        foreach (var entry in options.AllowedAlgorithms)
        {
            if (!JwtAlgorithms.TryLookup(entry, out var name, out _, out _))
            {
                throw new NatsJwtException($"Algorithm not allowed: unsupported algorithm {entry}");
            }

            allowed |= name == algorithmName;
        }

        if (!allowed)
        {
            throw new NatsJwtException($"Algorithm not allowed: {algorithmName}");
        }
    }

    // The key from the options when they give one, else the key the token carries for its own issuer.
    private static string IssuerPublicKey(JwtClaimsData claims, NKeysAlgorithm algorithm, NatsJwtDecodeOptions? options)
    {
        // An empty key is a key that was asked for and not found, not the absence of one.
        if (options?.IssuerPublicKey is { } given)
        {
            return given.Length != 0 ? given : throw new NatsJwtException("Invalid JWT: issuer public key required");
        }

        if (options?.KeyResolver != null)
        {
            string? resolved;
            try
            {
                resolved = options.KeyResolver(claims.Issuer);
            }
            catch (Exception ex)
            {
                throw new KeyResolverFailure(ex);
            }

            if (string.IsNullOrEmpty(resolved))
            {
                throw new NatsJwtException("Invalid JWT: unknown issuer: issuer public key required");
            }

            return resolved!;
        }

        return ClaimIdentity.SelfVerifyKey(claims, algorithm)
               ?? throw new NatsJwtException("Invalid JWT: issuer public key required");
    }

    private static void SetVersion<T>(T claims, string type)
        where T : NatsGenericFields
    {
        claims.Type = type;
        claims.Version = LibraryVersion;
    }

    private static string DoEncode<T>(KeyPair keyPair, T claim, JsonTypeInfo<T> typeInfo, DateTimeOffset? now)
        where T : JwtClaimsData
    {
        // The header algorithm is that of the signing key.
        var h = Serialize(new JwtHeader { Type = TokenTypeJwt, Algorithm = JwtAlgorithms.ForKey(keyPair.Algorithm) }, JsonContext.Default.JwtHeader);

        var c = claim;

        if (string.IsNullOrWhiteSpace(c.Subject))
        {
            throw new NatsJwtException("Subject is not set");
        }

        PrefixByte[] expectedPrefixes = c.ExpectedPrefixes();
        if (expectedPrefixes.Length > 0 && Array.IndexOf(expectedPrefixes, keyPair.Prefix) < 0)
        {
            throw new NatsJwtException($"Invalid signing key of '{keyPair.Prefix}': expected one of '{string.Join(",", expectedPrefixes)}'");
        }

        ClaimIdentity.PrepareEncode(c, keyPair);

        // The issuer is the ID of the signing key: the public key for Ed25519, its hash for ML-DSA.
        c.Issuer = keyPair.GetId();
        c.IssuedAt = now ?? DateTimeOffset.UtcNow;
        c.Id = Hash(c, JsonContext.Default.JwtClaimsData);

        var payload = Serialize(c, typeInfo);
        var toSign = $"{h}.{payload}";
        var sig = Encoding.ASCII.GetBytes(toSign);
        var signature = new byte[keyPair.SignatureSize];
        keyPair.Sign(sig, signature);
        var eSig = EncodingUtils.ToBase64UrlEncoded(signature);

        var token = $"{toSign}.{eSig}";
        if (token.Length > MaxTokenSize)
        {
            throw new NatsJwtException($"JWT exceeds maximum allowed size of {MaxTokenSize} bytes");
        }

        return token;
    }

    private static string Hash<T>(T c, JsonTypeInfo<T> typeInfo)
    {
        using var writer = new NatsBufferWriter<byte>();
        var jsonWriter = new Utf8JsonWriter(writer);
        JsonSerializer.Serialize(jsonWriter, c, typeInfo);
        var bytes = writer.WrittenMemory.ToArray();

        // TODO: ID generation same as Go implementation
        // It's just an ID so we can use SHA-256
        // var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        // hasher.AppendData(bytes);
        // var hashResult = hasher.GetHashAndReset();
        var hashResult = Sha512256.ComputeHash(bytes);

        Span<char> hashResultChars = stackalloc char[Base32.GetEncodedLength(hashResult)];
        Base32.ToBase32(hashResult, hashResultChars);
        return hashResultChars.ToString();
    }

    private static string Serialize<T>(T data, JsonTypeInfo<T> typeInfo)
    {
        using var writer = new NatsBufferWriter<byte>();
        var jsonWriter = new Utf8JsonWriter(writer);
        JsonSerializer.Serialize(jsonWriter, data, typeInfo);
        return EncodingUtils.ToBase64UrlEncoded(writer.WrittenMemory.ToArray());
    }

    private static (string Kind, int Version) GetClaimsKindAndVersion(JsonElement json)
    {
        if (json.TryGetProperty("type", out var typeElement))
        {
            string? type = typeElement.GetString();
            if (!string.IsNullOrWhiteSpace(type))
            {
                return (type!, 1);
            }
        }

        // A token without "nats", or without a version in it, is a generic claim of version 0,
        // as the Go library reads it.
        if (!json.TryGetProperty("nats", out var natsElement))
        {
            return (GenericClaim, 0);
        }

        if (natsElement.ValueKind != JsonValueKind.Object)
        {
            throw new NatsJwtException("Failed to get nats element");
        }

        var version = 0;
        if (natsElement.TryGetProperty("version", out var versionElement) && !versionElement.TryGetInt32(out version))
        {
            throw new NatsJwtException("Failed to get nats.version as integer");
        }

        if (!natsElement.TryGetProperty("type", out var natsTypeElement))
        {
            return (GenericClaim, version);
        }

        string? natsType = natsTypeElement.GetString();

        if (string.IsNullOrWhiteSpace(natsType))
        {
            return (GenericClaim, version);
        }

        return (natsType!, version);
    }

    // Carries an exception thrown by NatsJwtDecodeOptions.KeyResolver out of the decode unchanged.
    private sealed class KeyResolverFailure(Exception cause) : Exception
    {
        private readonly ExceptionDispatchInfo _cause = ExceptionDispatchInfo.Capture(cause);

        public void Rethrow() => _cause.Throw();
    }
}
