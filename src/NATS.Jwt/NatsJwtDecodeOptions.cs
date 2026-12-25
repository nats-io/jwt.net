// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System;
using System.Collections.Generic;
using NATS.NKeys;

namespace NATS.Jwt;

/// <summary>
/// Options for decoding and verifying a JWT.
/// </summary>
/// <remarks>
/// A token signed with an Ed25519 key names its issuer by public key, so it can be verified
/// from the token alone. A token signed with a post-quantum key names its issuer by key ID.
/// The issuer public key is in the token only for an operator or account that signs its own
/// claims and for an authorization request. For any other post-quantum token set
/// <see cref="IssuerPublicKey"/> or <see cref="KeyResolver"/>.
/// </remarks>
public sealed class NatsJwtDecodeOptions
{
    /// <summary>
    /// Gets or sets the full encoded public key of the issuer. The token is verified with this
    /// key, which must match the issuer ID in the token.
    /// </summary>
    public string? IssuerPublicKey { get; set; }

    /// <summary>
    /// Gets or sets a function that returns the full encoded public key for an issuer ID, or
    /// <c>null</c> when the issuer is not known. Not used when <see cref="IssuerPublicKey"/> is set.
    /// When set, a token whose issuer it does not know is refused.
    /// </summary>
    public Func<string, string?>? KeyResolver { get; set; }

    /// <summary>
    /// Gets or sets the "alg" header values to accept. All known algorithms are accepted when
    /// this is <c>null</c>.
    /// </summary>
    public IReadOnlyCollection<string>? AllowedAlgorithms { get; set; }

    /// <summary>
    /// Gets or sets the ML-DSA implementation used to verify a post-quantum signature. The
    /// platform implementation is used when this is <c>null</c>.
    /// </summary>
    public IMLDsaProvider? MLDsaProvider { get; set; }
}
