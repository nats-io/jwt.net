// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using NATS.NKeys;

namespace NATS.Jwt.Internal;

// Internal helpers carry a summary where one is needed, not full parameter documentation.
#pragma warning disable SA1600, SA1611, SA1615

/// <summary>
/// Checks on encoded NKeys public keys and key IDs. An ID is the public key itself for an
/// Ed25519 key and the hash of the public key for a post-quantum key.
/// </summary>
internal static class NKeyStrings
{
    public static bool IsPostQuantum(NKeysAlgorithm algorithm) =>
        algorithm is NKeysAlgorithm.MLDsa44 or NKeysAlgorithm.MLDsa65 or NKeysAlgorithm.MLDsa87 or NKeysAlgorithm.XWingMLDsa44;

    /// <summary>
    /// The algorithm the header of a public key or ID names, or null when the text has no such header.
    /// The payload length is not checked, as in Go nkeys Algorithm: a post-quantum key or ID of the
    /// wrong length is still post-quantum for the rules on what a classical issuer may sign.
    /// A seed names its algorithm too, as in Go, so that a seed put where a key belongs is held
    /// to the same rules.
    /// </summary>
    public static NKeysAlgorithm? Algorithm(string? key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return null;
        }

        if (KeyPair.TryGetKeyHeader(key.AsSpan(), out _, out var algorithm)
            || KeyPair.TryGetSeedInfo(key.AsSpan(), out _, out algorithm))
        {
            return algorithm;
        }

        return null;
    }

    public static bool IsPostQuantum(string? key) => Algorithm(key) is { } algorithm && IsPostQuantum(algorithm);

    public static bool IsValidId(string? id, PrefixByte prefix) =>
        !string.IsNullOrEmpty(id) && KeyPair.IsValidId(prefix, id.AsSpan());

    public static bool IsValidId(string? id, PrefixByte[] prefixes)
    {
        foreach (var prefix in prefixes)
        {
            if (IsValidId(id, prefix))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The ID of a full public key. False for a hash ID or any other text.</summary>
    public static bool TryGetId(string? publicKey, out string id)
    {
        id = string.Empty;
        return !string.IsNullOrEmpty(publicKey) && KeyPair.TryGetId(publicKey.AsSpan(), out id);
    }

    public static bool IsValidPublicKey(string? publicKey, PrefixByte prefix) =>
        TryGetId(publicKey, out _) && KeyPair.TryGetKeyInfo(publicKey.AsSpan(), out var role, out _) && role == prefix;

    /// <summary>True when publicKey is a full public key and id is its ID.</summary>
    public static bool Matches(string? publicKey, string? id) =>
        TryGetId(publicKey, out var want) && want == id;

    /// <summary>A full public key of the given role becomes its ID. Anything else is returned as is.</summary>
    public static string IdIfPublicKey(string value, PrefixByte prefix)
    {
        if (TryGetId(value, out var id) && IsValidId(id, prefix))
        {
            return id;
        }

        return value;
    }
}
