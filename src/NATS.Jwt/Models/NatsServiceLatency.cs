// Copyright (c) The NATS Authors.
// Licensed under the Apache License, Version 2.0.

using System.Text.Json.Serialization;
using NATS.Jwt.Internal;

namespace NATS.Jwt.Models;

/// <summary>
/// Represents the latency settings for a NATS service.
/// </summary>
public record NatsServiceLatency
{
    /// <summary>
    /// Gets or sets the sampling property for a NATS service latency: a percentage from 1 to
    /// 100, or 0 to sample by header, which is read from JSON as the string "headers" too.
    /// </summary>
    [JsonPropertyName("sampling")]
    [JsonConverter(typeof(NatsSamplingRateConverter))]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public int Sampling { get; set; }

    /// <summary>
    /// Gets or sets the results property for a NATS service latency.
    /// </summary>
    [JsonPropertyName("results")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public string Results { get; set; }
}
