// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using NATS.NKeys;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace NATS.Jwt.Tests;

// A second ML-DSA implementation for the tests: it runs where the platform has no ML-DSA.
internal sealed class BouncyCastleMLDsa : IMLDsaProvider
{
    public static readonly BouncyCastleMLDsa Instance = new();

    public bool IsSupported => true;

    public IMLDsaKey ImportSeed(NKeysAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        var parameters = Parameters(algorithm);
        var privateKey = MLDsaPrivateKeyParameters.FromSeed(parameters, seed.ToArray());
        return new Key(parameters, privateKey.GetPublicKey(), privateKey);
    }

    public IMLDsaKey ImportPublicKey(NKeysAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        var parameters = Parameters(algorithm);
        return new Key(parameters, MLDsaPublicKeyParameters.FromEncoding(parameters, publicKey.ToArray()), null);
    }

    private static MLDsaParameters Parameters(NKeysAlgorithm algorithm) => algorithm switch
    {
        NKeysAlgorithm.MLDsa44 => MLDsaParameters.ml_dsa_44,
        NKeysAlgorithm.MLDsa65 => MLDsaParameters.ml_dsa_65,
        NKeysAlgorithm.MLDsa87 => MLDsaParameters.ml_dsa_87,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    private sealed class Key(MLDsaParameters parameters, MLDsaPublicKeyParameters publicKey, MLDsaPrivateKeyParameters? privateKey) : IMLDsaKey
    {
        public byte[] ExportPublicKey() => publicKey.GetEncoded();

        public void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature)
        {
            var signer = new MLDsaSigner(parameters, deterministic: false);
            signer.Init(true, new ParametersWithContext(privateKey ?? throw new InvalidOperationException("No private key"), context.ToArray()));
            var data = message.ToArray();
            signer.BlockUpdate(data, 0, data.Length);
            signer.GenerateSignature().CopyTo(signature);
        }

        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
        {
            var signer = new MLDsaSigner(parameters, deterministic: false);
            signer.Init(false, new ParametersWithContext((ICipherParameters)publicKey, context.ToArray()));
            var data = message.ToArray();
            signer.BlockUpdate(data, 0, data.Length);
            return signer.VerifySignature(signature.ToArray());
        }

        public void Dispose()
        {
        }
    }
}
