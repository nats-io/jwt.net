// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using NATS.NKeys;

namespace NATS.Jwt.Internal;

// Internal helpers carry a summary where one is needed, not full parameter documentation.
#pragma warning disable SA1600, SA1611, SA1615

/// <summary>
/// The JOSE "alg" header values this library knows, with the NKeys algorithm and signature
/// length of each.
/// </summary>
internal static class JwtAlgorithms
{
    // The legacy Ed25519 name. Decode only, on version 1 and version 2 tokens.
    public const string NkeyOld = "ed25519";

    /// <summary>
    /// Finds a header algorithm. ML-DSA names match in exact case (RFC 9964); the Ed25519
    /// names match in any case.
    /// </summary>
    public static bool TryLookup(string? header, out string name, out NKeysAlgorithm algorithm, out int signatureLength)
    {
        switch (header)
        {
            case NatsJwt.AlgorithmMLDsa44:
                (name, algorithm, signatureLength) = (NatsJwt.AlgorithmMLDsa44, NKeysAlgorithm.MLDsa44, 2420);
                return true;
            case NatsJwt.AlgorithmMLDsa65:
                (name, algorithm, signatureLength) = (NatsJwt.AlgorithmMLDsa65, NKeysAlgorithm.MLDsa65, 3309);
                return true;
            case NatsJwt.AlgorithmMLDsa87:
                (name, algorithm, signatureLength) = (NatsJwt.AlgorithmMLDsa87, NKeysAlgorithm.MLDsa87, 4627);
                return true;
        }

        (algorithm, signatureLength) = (NKeysAlgorithm.Ed25519, 64);
        if (string.Equals(NatsJwt.AlgorithmNkey, header, StringComparison.OrdinalIgnoreCase))
        {
            name = NatsJwt.AlgorithmNkey;
            return true;
        }

        if (string.Equals(NkeyOld, header, StringComparison.OrdinalIgnoreCase))
        {
            name = NkeyOld;
            return true;
        }

        name = string.Empty;
        return false;
    }

    /// <summary>The header algorithm written for a signing key.</summary>
    public static string ForKey(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.Ed25519 => NatsJwt.AlgorithmNkey,
        NKeysAlgorithm.MLDsa44 => NatsJwt.AlgorithmMLDsa44,
        NKeysAlgorithm.MLDsa65 => NatsJwt.AlgorithmMLDsa65,
        NKeysAlgorithm.MLDsa87 => NatsJwt.AlgorithmMLDsa87,
        _ => throw new NatsJwtException($"Unsupported signing key algorithm {algorithm}"),
    };
}
