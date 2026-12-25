// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System.Text.Json.Serialization;
using NATS.Jwt.Internal;

namespace NATS.Jwt.Models;

/// <summary>
/// Represents the claims for a NATS operator.
/// </summary>
public record NatsOperatorClaims : JwtClaimsData
{
    /// <summary>
    /// Gets or sets the operator information in the NATS operator claims.
    /// </summary>
    [JsonPropertyName("nats")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    [JsonPropertyOrder(1)]
    public NatsOperator Operator { get; set; } = new();

    /// <summary>
    /// Finds the full public key for an issuer ID among the operator key and its signing keys.
    /// Use it as <see cref="NatsJwtDecodeOptions.KeyResolver"/> to verify a token this operator signed.
    /// </summary>
    /// <param name="issuerId">The issuer ID of the token to verify.</param>
    /// <returns>The full encoded public key, or <c>null</c> when the ID is not one of the operator's keys.</returns>
    /// <remarks>This only finds the key. It does not decide whether the key is allowed to sign the token.</remarks>
    public string? ResolveKey(string issuerId) => ClaimIdentity.ResolveKey(this, issuerId);
}
